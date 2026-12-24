//! SARAB-ASYM: asymmetric spoofed-downlink mode (separate mode, owner decision 2026-12-24).
//!
//! Topology: the Entry sits on the Iran server whose *upload* is free; the Exit is abroad.
//! Requests, ACKs and control travel the normal Entry -> Exit UDP path (small, upload-side).
//! Bulk download travels Exit -> downlink endpoint *directly*, with the IPv4 source forged to
//! the Iran server's address (`spoof=`), so the download never transits (or is billed to) the
//! Iran server and the receiving NAT/ISP sees replies coming from the Iran IP it already has a
//! flow with. The downlink endpoint must be a Peyvand-aware receiver (the Entry process itself,
//! or a co-located receiver): bulk payloads are SARAB-ASYM frames, not raw inner traffic.
//!
//! Wire format reuses the SARAB codec (rotating PolyFrame cover, epoch keys, replay guard)
//! with its own direction bytes, so SARAB and SARAB-ASYM frames can never be confused or
//! replayed across modes. Reliability is the same model as SARAB: sequenced DATA, cumulative
//! ACK + 32-bit SACK, RFC 6298 RTO, retransmit window. TCP payloads ride inside the reliable
//! stream exactly like every other carrier; there is no separate TCP seq/ACK machinery because
//! the stream abstraction absorbs the path asymmetry (the design doc's TCP caveat applies to
//! raw L3/L4 forwarding, which this mode deliberately does not do).
//!
//! Two external facts decide whether the spoofed path works at all, and neither can be assumed:
//! (1) the Exit's datacenter may drop forged-source egress (BCP38 filtering), and
//! (2) the receiver's ISP may drop the packet on strict uRPF (source not routed via that link).
//! So the mode starts with a spoof-capability probe: the Entry asks the Exit (over the control
//! path) to fire N authenticated probe frames at the downlink endpoint with the forged source;
//! the Entry counts how many arrive, and from which source. Verdicts distinguish raw-socket
//! unavailable (no CAP_NET_RAW on the Exit), filtered (Exit sent, nothing arrived), source
//! rewritten, partial, and capable. When the spoofed path is unusable the session falls back
//! to carrying bulk download on the control path too (plain SARAB-like split-less operation)
//! instead of failing — unless the operator set `fallback=off`. The same fallback engages
//! mid-session if bulk DATA stays unacknowledged through several retransmits.
//!
//! Status: implemented and unit/loopback tested; NOT live-verified. The spoof probe against a
//! real Exit and an Iran <-> Exit live test are still pending an owner-supplied server.

use crate::sarab::{SarabCodec, SarabFrame, SARAB_MAX_PAYLOAD};
use crate::spoof_carrier::{build_spoof_ipv4_packet, SpoofTransport};
use crate::util::{now_unix, rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, timeout, MissedTickBehavior};

/// Direction bytes, distinct from SARAB's 0x01/0x02/0x03 so frames never cross modes.
pub const DIR_ASYM_UP: u8 = 0x11;
pub const DIR_ASYM_DOWN: u8 = 0x12;
pub const DIR_ASYM_PROBE: u8 = 0x13;

const AFLAG_DATA: u8 = 1 << 0;
const AFLAG_ACK: u8 = 1 << 1;
const AFLAG_FIN: u8 = 1 << 2;
const AFLAG_CTRL: u8 = 1 << 4;

const ASYM_IDLE_TIMEOUT: Duration = Duration::from_secs(75);
const ASYM_KEEPALIVE: Duration = Duration::from_secs(18);
const MAX_ASYM_SESSIONS: usize = 1024;
const MAX_ASYM_SESSIONS_PER_IP: usize = 32;
/// Bulk DATA retransmits before the Exit gives up on the spoofed path for this session and
/// flips bulk download onto the control path (mid-session uRPF/BCP38 change, NAT rebinding...).
const SPOOF_FALLBACK_AFTER_RETRIES: u8 = 6;
pub const DEFAULT_PROBE_COUNT: u8 = 8;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Which path bulk download (Exit -> receiver DATA frames) takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownPath {
    /// Direct Exit -> downlink endpoint, source forged to the Iran server address.
    Spoof,
    /// Bulk rides the normal control path (Exit -> Entry), like plain SARAB without split.
    Fallback,
}

impl DownPath {
    fn to_byte(self) -> u8 {
        match self {
            DownPath::Spoof => 1,
            DownPath::Fallback => 2,
        }
    }
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(DownPath::Spoof),
            2 => Some(DownPath::Fallback),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            DownPath::Spoof => "spoof",
            DownPath::Fallback => "fallback",
        }
    }
}

/// Parsed `sarab-asym://EXIT_HOST:EXIT_PORT[?spoof=IP[:PORT]&down=IP:PORT&probe=on|off&
/// fallback=on|off&probes=N&mtu=N]`.
///
/// * `spoof=` — the Iran server address forged as the bulk-download source. Port defaults to
///   the `down=` port, else 443 (the port a receiver most plausibly already has a flow with).
/// * `down=` — public IPv4 endpoint the Exit sends bulk download to; the Entry binds its
///   downlink socket on that port. When omitted, the advertised endpoint is
///   `spoof_ip:<bound downlink port>` (correct when the Entry itself is the receiver and
///   `spoof=` is its public IP).
/// * `probe=` (default on) — run the spoof-capability probe before choosing the down path.
/// * `fallback=` (default on) — carry bulk on the control path when spoofing is unusable,
///   instead of failing the dial.
/// * `mtu=` — max DATA payload per frame, 256..=1024 (SARAB frame ceiling).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsymConfig {
    pub exit_hostport: String,
    pub spoof_src: Option<SocketAddrV4>,
    pub down_endpoint: Option<SocketAddrV4>,
    pub probe: bool,
    pub fallback: bool,
    pub probe_count: u8,
    pub mtu: usize,
}

impl Default for AsymConfig {
    fn default() -> Self {
        Self {
            exit_hostport: String::new(),
            spoof_src: None,
            down_endpoint: None,
            probe: true,
            fallback: true,
            probe_count: DEFAULT_PROBE_COUNT,
            mtu: SARAB_MAX_PAYLOAD,
        }
    }
}

fn parse_bool(v: &str, key: &str) -> Result<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        other => bail!("sarab-asym: {key}={other} is not on|off"),
    }
}

fn parse_v4_endpoint(v: &str, key: &str, default_port: Option<u16>) -> Result<SocketAddrV4> {
    let v = v.trim();
    if let Ok(sa) = v.parse::<SocketAddrV4>() {
        return Ok(sa);
    }
    if let Ok(ip) = v.parse::<Ipv4Addr>() {
        let port = default_port
            .ok_or_else(|| anyhow::anyhow!("sarab-asym: {key}={v} needs an explicit port"))?;
        return Ok(SocketAddrV4::new(ip, port));
    }
    bail!("sarab-asym: {key}={v} is not an IPv4 address or IPv4:port (SARAB-ASYM v1 is IPv4-only: forged-source raw sockets)")
}

pub fn parse_asym_uri(addr: &str) -> Result<AsymConfig> {
    let rest = addr
        .strip_prefix("sarab-asym://")
        .ok_or_else(|| anyhow::anyhow!("not a sarab-asym:// URI: {addr}"))?;
    let (hostport, query) = match rest.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (rest, None),
    };
    let hostport = hostport.trim().trim_end_matches('/');
    if hostport.is_empty() || !hostport.contains(':') {
        bail!("sarab-asym:// requires EXIT_HOST:EXIT_PORT, got '{hostport}'");
    }
    let mut cfg = AsymConfig {
        exit_hostport: hostport.to_string(),
        ..AsymConfig::default()
    };
    // Two passes so spoof= can default its port from down= regardless of order.
    let mut spoof_raw: Option<String> = None;
    if let Some(q) = query {
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').ok_or_else(|| {
                anyhow::anyhow!("sarab-asym: bad query item '{pair}' (want key=value)")
            })?;
            match k.trim() {
                "spoof" => spoof_raw = Some(v.trim().to_string()),
                "down" => cfg.down_endpoint = Some(parse_v4_endpoint(v, "down", None)?),
                "probe" => cfg.probe = parse_bool(v, "probe")?,
                "fallback" => cfg.fallback = parse_bool(v, "fallback")?,
                "probes" => {
                    cfg.probe_count = v
                        .trim()
                        .parse::<u8>()
                        .map_err(|_| anyhow::anyhow!("sarab-asym: probes={v} is not a number"))?;
                }
                "mtu" => {
                    cfg.mtu = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| anyhow::anyhow!("sarab-asym: mtu={v} is not a number"))?;
                }
                other => bail!(
                    "sarab-asym: unknown query key '{other}' (want spoof|down|probe|fallback|probes|mtu)"
                ),
            }
        }
    }
    if let Some(s) = spoof_raw {
        let default_port = cfg.down_endpoint.map(|d| d.port()).unwrap_or(443);
        cfg.spoof_src = Some(parse_v4_endpoint(&s, "spoof", Some(default_port))?);
    }
    cfg.validate()?;
    Ok(cfg)
}

impl AsymConfig {
    pub fn validate(&self) -> Result<()> {
        if self.exit_hostport.is_empty() {
            bail!("sarab-asym: missing EXIT_HOST:EXIT_PORT");
        }
        if self.spoof_src.is_none() && self.down_endpoint.is_none() {
            bail!(
                "sarab-asym: need spoof=<iran-ip> (forged bulk source) and/or down=<ip:port> \
                 (bulk receiver endpoint); with neither there is no asymmetric path to build"
            );
        }
        for (name, ep) in [("spoof", self.spoof_src), ("down", self.down_endpoint)] {
            if let Some(ep) = ep {
                if ep.port() == 0 {
                    bail!("sarab-asym: {name} port must not be 0");
                }
                if ep.ip().is_unspecified() {
                    bail!("sarab-asym: {name} IP must not be 0.0.0.0");
                }
            }
        }
        if !(1..=64).contains(&self.probe_count) {
            bail!(
                "sarab-asym: probes must be 1..=64, got {}",
                self.probe_count
            );
        }
        if !(256..=SARAB_MAX_PAYLOAD).contains(&self.mtu) {
            bail!(
                "sarab-asym: mtu must be 256..={SARAB_MAX_PAYLOAD}, got {}",
                self.mtu
            );
        }
        Ok(())
    }

    /// The endpoint advertised to the Exit for bulk download, given the local downlink
    /// socket's bound port. Explicit `down=` wins; otherwise the spoof IP (the Entry's
    /// public Iran address) with the bound port.
    pub fn advertised_down(&self, bound_down_port: u16) -> Result<SocketAddrV4> {
        if let Some(d) = self.down_endpoint {
            return Ok(d);
        }
        let spoof = self
            .spoof_src
            .ok_or_else(|| anyhow::anyhow!("sarab-asym: no down= and no spoof= to advertise"))?;
        Ok(SocketAddrV4::new(*spoof.ip(), bound_down_port))
    }

    /// The forged source for bulk download. Explicit `spoof=` wins; otherwise the advertised
    /// down endpoint itself (receiver sees its own expected peer address).
    pub fn effective_spoof_src(&self, advertised_down: SocketAddrV4) -> SocketAddrV4 {
        self.spoof_src.unwrap_or(advertised_down)
    }
}

/// Exit-side configuration for `--sarab-asym-listen`.
#[derive(Clone, Debug, Default)]
pub struct AsymExitConfig {
    /// When set, Register/Probe requests whose forged source IP differs are refused.
    /// Strongly recommended: without it, anyone holding the carrier secret could ask the
    /// Exit to emit forged-source traffic at arbitrary endpoints.
    pub pinned_spoof_ip: Option<Ipv4Addr>,
}

impl AsymExitConfig {
    pub fn check_spoof_src(&self, spoof_src: SocketAddrV4) -> Result<()> {
        if let Some(pin) = self.pinned_spoof_ip {
            if *spoof_src.ip() != pin {
                bail!(
                    "sarab-asym: forged source {} refused (exit pins --sarab-asym-spoof-src {pin})",
                    spoof_src.ip()
                );
            }
        }
        if spoof_src.ip().is_unspecified() || spoof_src.port() == 0 {
            bail!("sarab-asym: invalid forged source {spoof_src}");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Control messages (payload of AFLAG_CTRL frames)
// ---------------------------------------------------------------------------

const CTRL_MAGIC: &[u8; 3] = b"SA1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AsymControl {
    /// Entry -> Exit: session registration / path (re)selection.
    Register {
        down: SocketAddrV4,
        spoof_src: SocketAddrV4,
        path: DownPath,
    },
    /// Exit -> Entry: registration accepted, echoing the path the Exit will use.
    RegisterAck { path: DownPath },
    /// Entry -> Exit: fire `count` forged-source probe frames at `down`.
    ProbeReq {
        nonce: u64,
        down: SocketAddrV4,
        spoof_src: SocketAddrV4,
        count: u8,
    },
    /// Exit -> Entry (control path): how the probe burst went on the Exit side.
    /// `err_code`: 0 = raw send ok, 1 = raw socket unavailable (EPERM/no CAP_NET_RAW),
    /// 2 = refused (pinned-source mismatch / invalid), 3 = other send error.
    ProbeReply { nonce: u64, sent: u8, err_code: u8 },
}

fn put_v4(out: &mut Vec<u8>, ep: SocketAddrV4) {
    out.extend_from_slice(&ep.ip().octets());
    out.extend_from_slice(&ep.port().to_be_bytes());
}

fn get_v4(b: &[u8]) -> Option<SocketAddrV4> {
    if b.len() < 6 {
        return None;
    }
    Some(SocketAddrV4::new(
        Ipv4Addr::new(b[0], b[1], b[2], b[3]),
        u16::from_be_bytes([b[4], b[5]]),
    ))
}

impl AsymControl {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24);
        out.extend_from_slice(CTRL_MAGIC);
        match self {
            AsymControl::Register {
                down,
                spoof_src,
                path,
            } => {
                out.push(1);
                put_v4(&mut out, *down);
                put_v4(&mut out, *spoof_src);
                out.push(path.to_byte());
            }
            AsymControl::RegisterAck { path } => {
                out.push(2);
                out.push(path.to_byte());
            }
            AsymControl::ProbeReq {
                nonce,
                down,
                spoof_src,
                count,
            } => {
                out.push(3);
                out.extend_from_slice(&nonce.to_be_bytes());
                put_v4(&mut out, *down);
                put_v4(&mut out, *spoof_src);
                out.push(*count);
            }
            AsymControl::ProbeReply {
                nonce,
                sent,
                err_code,
            } => {
                out.push(4);
                out.extend_from_slice(&nonce.to_be_bytes());
                out.push(*sent);
                out.push(*err_code);
            }
        }
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 4 || &b[..3] != CTRL_MAGIC {
            return None;
        }
        let body = &b[4..];
        match b[3] {
            1 => {
                if body.len() != 13 {
                    return None;
                }
                Some(AsymControl::Register {
                    down: get_v4(&body[0..6])?,
                    spoof_src: get_v4(&body[6..12])?,
                    path: DownPath::from_byte(body[12])?,
                })
            }
            2 => {
                if body.len() != 1 {
                    return None;
                }
                Some(AsymControl::RegisterAck {
                    path: DownPath::from_byte(body[0])?,
                })
            }
            3 => {
                if body.len() != 21 {
                    return None;
                }
                Some(AsymControl::ProbeReq {
                    nonce: u64::from_be_bytes(body[0..8].try_into().ok()?),
                    down: get_v4(&body[8..14])?,
                    spoof_src: get_v4(&body[14..20])?,
                    count: body[20],
                })
            }
            4 => {
                if body.len() != 10 {
                    return None;
                }
                Some(AsymControl::ProbeReply {
                    nonce: u64::from_be_bytes(body[0..8].try_into().ok()?),
                    sent: body[8],
                    err_code: body[9],
                })
            }
            _ => None,
        }
    }
}

/// Probe frame payload (DIR_ASYM_PROBE): nonce + index + total, so the receiver can count
/// arrivals and match them to the burst it asked for.
pub fn encode_probe_payload(nonce: u64, idx: u8, total: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(11);
    out.extend_from_slice(b"SP1");
    out.extend_from_slice(&nonce.to_be_bytes());
    out.push(idx);
    out.push(total);
    out
}

pub fn decode_probe_payload(b: &[u8]) -> Option<(u64, u8, u8)> {
    if b.len() != 13 || &b[..3] != b"SP1" {
        return None;
    }
    Some((u64::from_be_bytes(b[3..11].try_into().ok()?), b[11], b[12]))
}

// ---------------------------------------------------------------------------
// Spoof-capability probe verdict
// ---------------------------------------------------------------------------

/// What the Exit reported about the probe burst (from ProbeReply), if it reported at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    pub sent: u8,
    pub err_code: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpoofVerdict {
    /// Forged-source probes arrived from the expected Iran source: path usable.
    Capable { received: u32, sent: u32 },
    /// Some probes arrived (lossy path); ARQ can ride it, bulk still wins vs control path.
    Partial { received: u32, sent: u32 },
    /// Exit sent the burst but nothing arrived: BCP38 egress filtering at the Exit DC
    /// and/or strict uRPF at the receiver ISP. The two cannot be told apart from here.
    Filtered { sent: u32 },
    /// Probes arrived but not from the forged source (middlebox rewrote it): NAT/session
    /// expectations on the receiver side will not hold.
    SourceRewritten { received: u32, sent: u32 },
    /// Exit could not open/send on a raw socket (needs root / CAP_NET_RAW), or refused.
    RawUnavailable { err_code: u8 },
    /// No ProbeReply on the control path: Exit unreachable, wrong secret, or old build.
    Inconclusive,
}

impl SpoofVerdict {
    /// Whether bulk download should use the spoofed path given this verdict.
    pub fn usable(&self) -> bool {
        matches!(
            self,
            SpoofVerdict::Capable { .. } | SpoofVerdict::Partial { .. }
        )
    }

    pub fn describe(&self) -> String {
        match self {
            SpoofVerdict::Capable { received, sent } => {
                format!("spoof capable ({received}/{sent} probes arrived from forged source)")
            }
            SpoofVerdict::Partial { received, sent } => {
                format!("spoof partially usable ({received}/{sent} probes arrived; lossy path)")
            }
            SpoofVerdict::Filtered { sent } => format!(
                "spoof filtered (exit sent {sent} probes, none arrived: BCP38 egress filtering \
                 at exit DC and/or strict uRPF at receiver ISP)"
            ),
            SpoofVerdict::SourceRewritten { received, sent } => format!(
                "spoof source rewritten ({received}/{sent} probes arrived but not from the \
                 forged Iran source)"
            ),
            SpoofVerdict::RawUnavailable { err_code } => match err_code {
                1 => "exit cannot open raw socket (needs root / CAP_NET_RAW)".to_string(),
                2 => "exit refused the forged source (pinned --sarab-asym-spoof-src mismatch)"
                    .to_string(),
                _ => format!("exit raw send failed (err_code={err_code})"),
            },
            SpoofVerdict::Inconclusive => {
                "probe inconclusive (no reply from exit on control path)".to_string()
            }
        }
    }
}

/// Pure verdict logic: `report` = Exit's ProbeReply (None = never heard back),
/// `received` = probe frames that arrived at the downlink endpoint,
/// `src_matched` = of those, how many carried the forged Iran source IP.
pub fn probe_verdict(report: Option<ProbeReport>, received: u32, src_matched: u32) -> SpoofVerdict {
    let Some(rep) = report else {
        return SpoofVerdict::Inconclusive;
    };
    if rep.err_code != 0 {
        return SpoofVerdict::RawUnavailable {
            err_code: rep.err_code,
        };
    }
    let sent = rep.sent as u32;
    if received == 0 {
        return SpoofVerdict::Filtered { sent };
    }
    if src_matched == 0 {
        return SpoofVerdict::SourceRewritten { received, sent };
    }
    if src_matched * 2 >= sent.max(1) {
        SpoofVerdict::Capable {
            received: src_matched,
            sent,
        }
    } else {
        SpoofVerdict::Partial {
            received: src_matched,
            sent,
        }
    }
}

// ---------------------------------------------------------------------------
// Raw forged-source sender (Exit side)
// ---------------------------------------------------------------------------

/// Userspace forged-source UDP sender: raw IPv4 socket with IP_HDRINCL, packets built by
/// the existing spoof carrier builder (RFC 1071 checksums). No eBPF/XDP: at Peyvand's
/// per-session rates a raw socket is not the bottleneck, and it keeps the mode deployable
/// anywhere CAP_NET_RAW is available. Opening fails loudly without privilege.
pub struct SpoofSender {
    sock: Socket,
    ip_id: AtomicU16,
}

impl SpoofSender {
    pub fn open() -> Result<Self> {
        let sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(255)))
            .map_err(|e| raw_socket_error("open IPPROTO_RAW socket", e))?;
        #[allow(deprecated)]
        sock.set_header_included(true)
            .map_err(|e| raw_socket_error("setsockopt IP_HDRINCL", e))?;
        Ok(Self {
            sock,
            ip_id: AtomicU16::new(1),
        })
    }

    pub fn send_udp(
        &self,
        spoof_src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: &[u8],
    ) -> Result<()> {
        let ip_id = self.ip_id.fetch_add(1, Ordering::Relaxed);
        let pkt = build_spoof_ipv4_packet(
            *spoof_src.ip(),
            *dst.ip(),
            spoof_src.port(),
            dst.port(),
            SpoofTransport::Udp,
            ip_id,
            payload,
        )?;
        let dst_sa = SockAddr::from(dst);
        self.sock
            .send_to(&pkt, &dst_sa)
            .map_err(|e| raw_socket_error("raw send_to", e))?;
        Ok(())
    }
}

fn raw_socket_error(what: &str, e: std::io::Error) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(libc::EPERM) {
        anyhow::anyhow!(
            "sarab-asym: {what} denied ({e}); forged-source sending needs root or CAP_NET_RAW \
             on the Exit (e.g. setcap cap_net_raw+ep on the binary, or run the exit unit as root)"
        )
    } else {
        anyhow::anyhow!("sarab-asym: {what} failed: {e}")
    }
}

/// Probe error code for a raw-sender failure, matching ProbeReply's err_code space.
fn raw_err_code(e: &anyhow::Error) -> u8 {
    let msg = format!("{e}");
    if msg.contains("CAP_NET_RAW") {
        1
    } else if msg.contains("refused") {
        2
    } else {
        3
    }
}

// ---------------------------------------------------------------------------
// Session engine (shared Entry/Exit; only the TX path differs)
// ---------------------------------------------------------------------------

enum InboundAsym {
    Frame(SarabFrame),
}

#[derive(Clone)]
struct DownState {
    path: DownPath,
    down: SocketAddrV4,
    spoof_src: SocketAddrV4,
    control_peer: SocketAddr,
}

/// How this side transmits. Entry side is always plain control-path UDP. Exit side sends
/// DATA (bulk) on the spoofed path when selected, everything else (ACK/FIN/CTRL) on the
/// control path — control stays reachable even when the spoofed path is filtered, which is
/// what makes probe reporting and mid-session fallback possible at all.
#[derive(Clone)]
enum TxPath {
    Control {
        sock: Arc<UdpSocket>,
        peer: SocketAddr,
    },
    AsymDown {
        control_sock: Arc<UdpSocket>,
        state: Arc<StdMutex<DownState>>,
        spoof: Arc<StdMutex<Option<Arc<SpoofSender>>>>,
    },
    /// Test-only in-process wire: forwards sealed frames to a harness task that decodes
    /// and delivers them to the peer session, so the ARQ data plane is provable in
    /// sandboxes that block unconnected UDP `sendto` (EPERM) where loopback cannot run.
    #[cfg(test)]
    TestWire(mpsc::UnboundedSender<Vec<u8>>),
}

impl TxPath {
    async fn send_wire(&self, frame: &SarabFrame, wire: &[u8]) {
        match self {
            TxPath::Control { sock, peer } => {
                let _ = sock.send_to(wire, *peer).await;
            }
            #[cfg(test)]
            TxPath::TestWire(tx) => {
                let _ = tx.send(wire.to_vec());
            }
            TxPath::AsymDown {
                control_sock,
                state,
                spoof,
            } => {
                let (path, down, spoof_src, control_peer) = {
                    let g = state.lock().unwrap_or_else(|e| e.into_inner());
                    (g.path, g.down, g.spoof_src, g.control_peer)
                };
                let bulk = (frame.flags & AFLAG_DATA) != 0 && frame.seq > 0;
                if bulk && path == DownPath::Spoof {
                    let sender = {
                        let mut g = spoof.lock().unwrap_or_else(|e| e.into_inner());
                        if g.is_none() {
                            match SpoofSender::open() {
                                Ok(s) => *g = Some(Arc::new(s)),
                                Err(e) => {
                                    eprintln!("[sarab-asym] {e}; bulk falls back to control path");
                                }
                            }
                        }
                        g.clone()
                    };
                    if let Some(sender) = sender {
                        match sender.send_udp(spoof_src, down, wire) {
                            Ok(()) => return,
                            Err(e) => {
                                eprintln!(
                                    "[sarab-asym] spoofed send failed ({e}); bulk falls back to control path"
                                );
                                self.flip_to_fallback("raw send error");
                            }
                        }
                    } else {
                        self.flip_to_fallback("raw socket unavailable");
                    }
                }
                let _ = control_sock.send_to(wire, control_peer).await;
            }
        }
    }

    fn flip_to_fallback(&self, why: &str) {
        if let TxPath::AsymDown { state, .. } = self {
            let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
            if g.path == DownPath::Spoof {
                g.path = DownPath::Fallback;
                eprintln!(
                    "[sarab-asym] downlink path spoof -> fallback ({why}); session continues on control path"
                );
            }
        }
    }

    fn is_spoof_path(&self) -> bool {
        match self {
            TxPath::Control { .. } => false,
            #[cfg(test)]
            TxPath::TestWire(_) => false,
            TxPath::AsymDown { state, .. } => {
                state.lock().unwrap_or_else(|e| e.into_inner()).path == DownPath::Spoof
            }
        }
    }
}

struct AsymSent {
    frame: SarabFrame,
    last_sent: Instant,
    retries: u8,
}

fn build_asym_sack(next_rx: u32, ooo: &BTreeMap<u32, Vec<u8>>) -> u32 {
    let mut bits = 0u32;
    for bit in 0..32u32 {
        if ooo.contains_key(&next_rx.wrapping_add(1 + bit)) {
            bits |= 1u32 << bit;
        }
    }
    bits
}

#[allow(clippy::too_many_arguments)]
fn spawn_asym_session(
    session_id: u64,
    tx_dir: u8,
    secret: Vec<u8>,
    tx: TxPath,
    mtu: usize,
    mut rx_net: mpsc::Receiver<InboundAsym>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
) -> BoxRw {
    let (user, internal) = duplex(256 * 1024);
    let (mut app_r, mut app_w) = split(internal);
    let chunk = mtu.clamp(256, SARAB_MAX_PAYLOAD);

    tokio::spawn(async move {
        let codec = SarabCodec::from_secret(&secret);
        let mut next_tx_seq: u32 = 1;
        let mut next_rx_seq: u32 = 1;
        let mut next_mode: usize = 0;
        let mut unacked: BTreeMap<u32, AsymSent> = BTreeMap::new();
        let mut rx_ooo: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut app_buf = vec![0u8; chunk];
        let mut last_rx = Instant::now();
        let mut last_ka = Instant::now();
        // Worst networks first: RTO from the shared RFC 6298 estimator, seeded like SARAB.
        let mut rtt = crate::rtt_est::RttEstimator::new(80, 1_500);
        rtt.on_sample(120.0);
        let mut tick = interval(Duration::from_millis(40));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        macro_rules! send_frame {
            ($f:expr) => {{
                let f = $f;
                let wire = codec.seal(tx_dir, now_unix(), next_mode, &f);
                next_mode = next_mode.wrapping_add(1);
                tx.send_wire(&f, &wire).await;
            }};
        }

        loop {
            let can_tx = unacked.len() < 96;
            tokio::select! {
                n_res = app_r.read(&mut app_buf), if can_tx => {
                    match n_res {
                        Ok(0) | Err(_) => {
                            let fin = SarabFrame {
                                session_id, flags: AFLAG_FIN, seq: next_tx_seq,
                                ack: next_rx_seq.saturating_sub(1),
                                sack_bits: build_asym_sack(next_rx_seq, &rx_ooo),
                                payload: Vec::new(),
                            };
                            send_frame!(fin);
                            let _ = next_mode;
                            break;
                        }
                        Ok(n) => {
                            let seq = next_tx_seq;
                            next_tx_seq = next_tx_seq.wrapping_add(1).max(1);
                            let f = SarabFrame {
                                session_id, flags: AFLAG_DATA | AFLAG_ACK, seq,
                                ack: next_rx_seq.saturating_sub(1),
                                sack_bits: build_asym_sack(next_rx_seq, &rx_ooo),
                                payload: app_buf[..n].to_vec(),
                            };
                            send_frame!(f.clone());
                            unacked.insert(seq, AsymSent { frame: f, last_sent: Instant::now(), retries: 0 });
                        }
                    }
                }
                maybe_in = rx_net.recv() => {
                    let Some(InboundAsym::Frame(frame)) = maybe_in else { break };
                    last_rx = Instant::now();
                    if (frame.flags & AFLAG_CTRL) != 0 {
                        continue;
                    }
                    let ack_frontier = frame.ack;
                    let sack = frame.sack_bits;
                    let ack_now = Instant::now();
                    let is_acked = |s: u32| -> bool {
                        if s <= ack_frontier {
                            return true;
                        }
                        let diff = s.wrapping_sub(ack_frontier);
                        (1..=32).contains(&diff) && (sack & (1u32 << (diff - 1))) != 0
                    };
                    for (&s, ent) in unacked.iter() {
                        if ent.retries == 0 && is_acked(s) {
                            rtt.on_sample(ack_now.saturating_duration_since(ent.last_sent).as_secs_f64() * 1000.0);
                        }
                    }
                    unacked.retain(|&s, _| !is_acked(s));
                    if (frame.flags & AFLAG_FIN) != 0 {
                        break;
                    }
                    if (frame.flags & AFLAG_DATA) != 0 && frame.seq > 0 {
                        let s = frame.seq;
                        if s >= next_rx_seq && rx_ooo.len() < 256 {
                            rx_ooo.entry(s).or_insert(frame.payload);
                        }
                        let mut write_failed = false;
                        while let Some(pl) = rx_ooo.remove(&next_rx_seq) {
                            if app_w.write_all(&pl).await.is_err() { write_failed = true; break; }
                            next_rx_seq = next_rx_seq.wrapping_add(1).max(1);
                        }
                        if write_failed { break; }
                        let ack_f = SarabFrame {
                            session_id, flags: AFLAG_ACK, seq: 0,
                            ack: next_rx_seq.saturating_sub(1),
                            sack_bits: build_asym_sack(next_rx_seq, &rx_ooo),
                            payload: Vec::new(),
                        };
                        send_frame!(ack_f);
                    }
                }
                _ = tick.tick() => {
                    if last_rx.elapsed() >= ASYM_IDLE_TIMEOUT {
                        break;
                    }
                    let now = Instant::now();
                    let mut dead = false;
                    let mut any_timeout = false;
                    let rto = Duration::from_millis(rtt.rto_ms());
                    let mut spoof_starving = false;
                    for entry in unacked.values_mut() {
                        if now.duration_since(entry.last_sent) >= rto {
                            if entry.retries >= 20 { dead = true; break; }
                            let wire = codec.seal(tx_dir, now_unix(), next_mode, &entry.frame);
                            next_mode = next_mode.wrapping_add(1);
                            tx.send_wire(&entry.frame, &wire).await;
                            entry.last_sent = now;
                            entry.retries += 1;
                            any_timeout = true;
                            if entry.retries == SPOOF_FALLBACK_AFTER_RETRIES {
                                spoof_starving = true;
                            }
                        }
                    }
                    if dead { break; }
                    // Bulk DATA unacked through several RTOs while control clearly works
                    // (we are still receiving): the spoofed path died under us. Flip bulk
                    // to the control path instead of retransmitting into a filter.
                    if spoof_starving && tx.is_spoof_path() {
                        tx.flip_to_fallback("bulk data unacknowledged on spoofed path");
                    }
                    if any_timeout {
                        rtt.on_timeout();
                    }
                    if last_ka.elapsed() >= ASYM_KEEPALIVE {
                        last_ka = now;
                        let ka = SarabFrame {
                            session_id, flags: AFLAG_ACK, seq: 0,
                            ack: next_rx_seq.saturating_sub(1),
                            sack_bits: build_asym_sack(next_rx_seq, &rx_ooo),
                            payload: Vec::new(),
                        };
                        send_frame!(ka);
                    }
                }
            }
        }
        let _ = app_w.shutdown().await;
        if let Some(cb) = on_close {
            cb();
        }
    });

    Box::new(user)
}

// ---------------------------------------------------------------------------
// Entry side: probe + connect
// ---------------------------------------------------------------------------

struct ProbeOutcome {
    verdict: SpoofVerdict,
    received: u32,
    src_matched: u32,
}

/// Run one probe burst against an Exit over already-bound sockets. Sends ProbeReq on the
/// control socket (retrying until the Exit reports), collects forged-source probe frames
/// on the downlink socket until the report is in and a short drain window passes.
#[allow(clippy::too_many_arguments)]
async fn run_probe(
    control: &UdpSocket,
    down_sock: &UdpSocket,
    exit_peer: SocketAddr,
    secret: &[u8],
    session_id: u64,
    down: SocketAddrV4,
    spoof_src: SocketAddrV4,
    count: u8,
    budget: Duration,
) -> ProbeOutcome {
    let nonce = u64::from_be_bytes(rand_bytes::<8>());
    let tx_codec = SarabCodec::from_secret(secret);
    let mut rx_codec = SarabCodec::from_secret(secret);
    let req = SarabFrame {
        session_id,
        flags: AFLAG_CTRL,
        seq: 0,
        ack: 0,
        sack_bits: 0,
        payload: AsymControl::ProbeReq {
            nonce,
            down,
            spoof_src,
            count,
        }
        .encode(),
    };
    let deadline = Instant::now() + budget;
    let mut report: Option<ProbeReport> = None;
    let mut received: u32 = 0;
    let mut src_matched: u32 = 0;
    let mut seen_idx: Vec<u8> = Vec::new();
    let mut last_req = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let mut drain_until: Option<Instant> = None;
    let mut cbuf = vec![0u8; 2048];
    let mut dbuf = vec![0u8; 2048];
    let mut mode = 0usize;

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if let Some(d) = drain_until {
            if now >= d {
                break;
            }
        }
        if report.is_none() && now.duration_since(last_req) >= Duration::from_millis(300) {
            last_req = now;
            let wire = tx_codec.seal(DIR_ASYM_UP, now_unix(), mode, &req);
            mode = mode.wrapping_add(1);
            let _ = control.send_to(&wire, exit_peer).await;
        }
        let wait = Duration::from_millis(50);
        tokio::select! {
            r = timeout(wait, control.recv_from(&mut cbuf)) => {
                if let Ok(Ok((n, _src))) = r {
                    if let Some((_m, f)) = rx_codec.open_any(DIR_ASYM_DOWN, now_unix(), &cbuf[..n]) {
                        if f.session_id == session_id && (f.flags & AFLAG_CTRL) != 0 {
                            if let Some(AsymControl::ProbeReply { nonce: rn, sent, err_code }) =
                                AsymControl::decode(&f.payload)
                            {
                                if rn == nonce && report.is_none() {
                                    report = Some(ProbeReport { sent, err_code });
                                    // Probes may still be in flight behind the report.
                                    drain_until = Some(Instant::now() + Duration::from_millis(600));
                                }
                            }
                        }
                    }
                }
            }
            r = timeout(wait, down_sock.recv_from(&mut dbuf)) => {
                if let Ok(Ok((n, src))) = r {
                    if let Some((_m, f)) = rx_codec.open_any(DIR_ASYM_PROBE, now_unix(), &dbuf[..n]) {
                        if f.session_id == session_id {
                            if let Some((pn, idx, _total)) = decode_probe_payload(&f.payload) {
                                if pn == nonce && !seen_idx.contains(&idx) {
                                    seen_idx.push(idx);
                                    received += 1;
                                    if src.ip() == IpAddr::V4(*spoof_src.ip()) {
                                        src_matched += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    ProbeOutcome {
        verdict: probe_verdict(report, received, src_matched),
        received,
        src_matched,
    }
}

async fn resolve_exit(hostport: &str) -> Result<SocketAddr> {
    tokio::net::lookup_host(hostport)
        .await
        .with_context(|| format!("sarab-asym resolve exit {hostport}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("sarab-asym: no address for exit {hostport}"))
}

/// Standalone spoof-capability probe (`peyvand sarab-asym-probe`): the first live step on a
/// new Exit, before trusting the mode with a session. Does not register a session.
pub async fn probe_spoof(addr: &str, secret: &[u8], budget: Duration) -> Result<SpoofVerdict> {
    if secret.is_empty() {
        bail!("sarab-asym requires a shared carrier secret (--camo-secret)");
    }
    let cfg = parse_asym_uri(addr)?;
    let exit_peer = resolve_exit(&cfg.exit_hostport).await?;
    let control = UdpSocket::bind("0.0.0.0:0").await?;
    let down_bind_port = cfg.down_endpoint.map(|d| d.port()).unwrap_or(0);
    let down_sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, down_bind_port))
        .await
        .with_context(|| format!("sarab-asym bind downlink port {down_bind_port}"))?;
    let bound_port = down_sock.local_addr()?.port();
    let down = cfg.advertised_down(bound_port)?;
    let spoof_src = cfg.effective_spoof_src(down);
    let session_id = u64::from_be_bytes(rand_bytes::<8>()).max(1);
    let outcome = run_probe(
        &control,
        &down_sock,
        exit_peer,
        secret,
        session_id,
        down,
        spoof_src,
        cfg.probe_count,
        budget,
    )
    .await;
    let _ = (outcome.received, outcome.src_matched);
    Ok(outcome.verdict)
}

/// Dials `sarab-asym://`. Runs the spoof probe (unless `probe=off`), picks the down path,
/// registers with the Exit, and returns the reliable stream. Bulk download then arrives on
/// the downlink socket from the forged Iran source; requests/ACKs leave on the control path.
pub async fn connect(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    if secret.is_empty() {
        bail!("sarab-asym:// requires a shared carrier secret (--camo-secret)");
    }
    let cfg = parse_asym_uri(addr)?;
    let exit_peer = resolve_exit(&cfg.exit_hostport).await?;
    let control = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let down_bind_port = cfg.down_endpoint.map(|d| d.port()).unwrap_or(0);
    let down_sock = Arc::new(
        UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, down_bind_port))
            .await
            .with_context(|| format!("sarab-asym bind downlink port {down_bind_port}"))?,
    );
    let bound_port = down_sock.local_addr()?.port();
    let down = cfg.advertised_down(bound_port)?;
    let spoof_src = cfg.effective_spoof_src(down);
    let session_id = u64::from_be_bytes(rand_bytes::<8>()).max(1);
    let started = Instant::now();

    let path = if cfg.probe {
        let probe_budget =
            (connect_timeout / 2).clamp(Duration::from_millis(800), Duration::from_secs(4));
        let outcome = run_probe(
            &control,
            &down_sock,
            exit_peer,
            secret,
            session_id,
            down,
            spoof_src,
            cfg.probe_count,
            probe_budget,
        )
        .await;
        eprintln!(
            "[sarab-asym] probe: {} (received {}, source-matched {})",
            outcome.verdict.describe(),
            outcome.received,
            outcome.src_matched
        );
        if outcome.verdict.usable() {
            DownPath::Spoof
        } else if cfg.fallback {
            eprintln!("[sarab-asym] bulk download falls back to control path for this session");
            DownPath::Fallback
        } else {
            bail!(
                "sarab-asym: spoofed downlink unusable and fallback=off: {}",
                outcome.verdict.describe()
            );
        }
    } else if cfg.fallback {
        // No probe: start optimistic; mid-session starvation flips to fallback.
        DownPath::Spoof
    } else {
        DownPath::Spoof
    };

    // Register (retry until RegisterAck) with whatever timeout budget remains.
    let remaining = connect_timeout
        .checked_sub(started.elapsed())
        .unwrap_or(Duration::from_millis(500))
        .max(Duration::from_millis(500));
    let tx_codec = SarabCodec::from_secret(secret);
    let mut rx_codec = SarabCodec::from_secret(secret);
    let reg = SarabFrame {
        session_id,
        flags: AFLAG_CTRL,
        seq: 0,
        ack: 0,
        sack_bits: 0,
        payload: AsymControl::Register {
            down,
            spoof_src,
            path,
        }
        .encode(),
    };
    let mut cbuf = vec![0u8; 2048];
    timeout(remaining, async {
        let mut retry = interval(Duration::from_millis(240));
        retry.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut mode = 0usize;
        loop {
            tokio::select! {
                _ = retry.tick() => {
                    let wire = tx_codec.seal(DIR_ASYM_UP, now_unix(), mode, &reg);
                    mode = mode.wrapping_add(1);
                    let _ = control.send_to(&wire, exit_peer).await;
                }
                r = control.recv_from(&mut cbuf) => {
                    let (n, _src) = r?;
                    if let Some((_m, f)) = rx_codec.open_any(DIR_ASYM_DOWN, now_unix(), &cbuf[..n]) {
                        if f.session_id == session_id {
                            return Ok::<(), anyhow::Error>(());
                        }
                    }
                }
            }
        }
    })
    .await
    .context("sarab-asym register timeout (exit unreachable, wrong --camo-secret, or --sarab-asym-listen not enabled)")??;

    let (tx_in, rx_in) = mpsc::channel::<InboundAsym>(512);
    // Control-path reader: ACKs, FIN, and bulk too when on the fallback path.
    {
        let sock_rd = control.clone();
        let secret_rd = secret.to_vec();
        let tx_in = tx_in.clone();
        tokio::spawn(async move {
            let mut codec = SarabCodec::from_secret(&secret_rd);
            let mut b = vec![0u8; 2048];
            while let Ok((n, _src)) = sock_rd.recv_from(&mut b).await {
                if let Some((_m, frame)) = codec.open_any(DIR_ASYM_DOWN, now_unix(), &b[..n]) {
                    if frame.session_id == session_id
                        && tx_in.send(InboundAsym::Frame(frame)).await.is_err()
                    {
                        break;
                    }
                }
            }
        });
    }
    // Downlink reader: bulk DATA arriving directly from the Exit with the forged Iran
    // source. Source is not trusted for routing (frames are authenticated); it is only
    // observed during the probe.
    {
        let sock_rd = down_sock.clone();
        let secret_rd = secret.to_vec();
        let tx_in = tx_in.clone();
        tokio::spawn(async move {
            let mut codec = SarabCodec::from_secret(&secret_rd);
            let mut b = vec![0u8; 2048];
            while let Ok((n, _src)) = sock_rd.recv_from(&mut b).await {
                if let Some((_m, frame)) = codec.open_any(DIR_ASYM_DOWN, now_unix(), &b[..n]) {
                    if frame.session_id == session_id
                        && tx_in.send(InboundAsym::Frame(frame)).await.is_err()
                    {
                        break;
                    }
                }
            }
        });
    }

    Ok(spawn_asym_session(
        session_id,
        DIR_ASYM_UP,
        secret.to_vec(),
        TxPath::Control {
            sock: control,
            peer: exit_peer,
        },
        cfg.mtu,
        rx_in,
        None,
    ))
}

// ---------------------------------------------------------------------------
// Exit side: listener
// ---------------------------------------------------------------------------

struct AsymSessionHandle {
    peer_ip: IpAddr,
    tx_in: mpsc::Sender<InboundAsym>,
    state: Arc<StdMutex<DownState>>,
}

pub struct AsymCarrierListener {
    rx_accept: mpsc::Receiver<(BoxRw, SocketAddr)>,
}

impl AsymCarrierListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>, cfg: AsymExitConfig) -> Result<Self> {
        let sock = Arc::new(UdpSocket::bind(listen_addr).await?);
        let (tx_accept, rx_accept) = mpsc::channel::<(BoxRw, SocketAddr)>(64);
        let sessions: Arc<StdMutex<HashMap<u64, AsymSessionHandle>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let spoof_sender: Arc<StdMutex<Option<Arc<SpoofSender>>>> = Arc::new(StdMutex::new(None));
        // Probe rate limit per source IP: a probe burst is forged-source traffic, so even
        // authenticated requests must not turn the Exit into a reflector.
        let last_probe: Arc<StdMutex<HashMap<IpAddr, Instant>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        let sock_loop = sock.clone();
        tokio::spawn(async move {
            let mut rx_codec = SarabCodec::from_secret(&secret);
            let tx_codec = SarabCodec::from_secret(&secret);
            let mut buf = vec![0u8; 2048];
            let mut mode = 0usize;
            while let Ok((n, src)) = sock_loop.recv_from(&mut buf).await {
                let Some((_m, frame)) = rx_codec.open_any(DIR_ASYM_UP, now_unix(), &buf[..n])
                else {
                    continue;
                };
                let sid = frame.session_id;

                if (frame.flags & AFLAG_CTRL) != 0 {
                    match AsymControl::decode(&frame.payload) {
                        Some(AsymControl::ProbeReq {
                            nonce,
                            down,
                            spoof_src,
                            count,
                        }) => {
                            let count = count.clamp(1, 64);
                            let rate_ok = {
                                let mut g = last_probe.lock().unwrap_or_else(|e| e.into_inner());
                                let now = Instant::now();
                                match g.get(&src.ip()) {
                                    Some(t) if now.duration_since(*t) < Duration::from_secs(2) => {
                                        false
                                    }
                                    _ => {
                                        g.insert(src.ip(), now);
                                        true
                                    }
                                }
                            };
                            let (sock_c, secret_c, cfg_c, sender_c) = (
                                sock_loop.clone(),
                                secret.clone(),
                                cfg.clone(),
                                spoof_sender.clone(),
                            );
                            tokio::spawn(async move {
                                let (sent, err_code) = if !rate_ok {
                                    (0, 2)
                                } else if let Err(e) = cfg_c.check_spoof_src(spoof_src) {
                                    eprintln!("[sarab-asym] probe refused: {e}");
                                    (0, 2)
                                } else {
                                    send_probe_burst(
                                        &sender_c, &secret_c, sid, nonce, down, spoof_src, count,
                                    )
                                    .await
                                };
                                let reply = SarabFrame {
                                    session_id: sid,
                                    flags: AFLAG_CTRL,
                                    seq: 0,
                                    ack: 0,
                                    sack_bits: 0,
                                    payload: AsymControl::ProbeReply {
                                        nonce,
                                        sent,
                                        err_code,
                                    }
                                    .encode(),
                                };
                                let codec = SarabCodec::from_secret(&secret_c);
                                let wire = codec.seal(DIR_ASYM_DOWN, now_unix(), 0, &reply);
                                let _ = sock_c.send_to(&wire, src).await;
                            });
                        }
                        Some(AsymControl::Register {
                            down,
                            spoof_src,
                            path,
                        }) => {
                            if let Err(e) = cfg.check_spoof_src(spoof_src) {
                                eprintln!("[sarab-asym] register refused from {src}: {e}");
                                continue;
                            }
                            // Existing session: refresh path/endpoints (re-register after
                            // NAT rebinding or a path flip) and re-ack.
                            let existing_state = {
                                let g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                                g.get(&sid).map(|h| h.state.clone())
                            };
                            if let Some(state) = existing_state {
                                {
                                    let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
                                    g.path = path;
                                    g.down = down;
                                    g.spoof_src = spoof_src;
                                    g.control_peer = src;
                                }
                            } else {
                                {
                                    let g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                                    if g.len() >= MAX_ASYM_SESSIONS {
                                        continue;
                                    }
                                    if g.values().filter(|h| h.peer_ip == src.ip()).count()
                                        >= MAX_ASYM_SESSIONS_PER_IP
                                    {
                                        continue;
                                    }
                                }
                                let state = Arc::new(StdMutex::new(DownState {
                                    path,
                                    down,
                                    spoof_src,
                                    control_peer: src,
                                }));
                                let (tx_in, rx_in) = mpsc::channel::<InboundAsym>(512);
                                {
                                    let mut g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                                    g.insert(
                                        sid,
                                        AsymSessionHandle {
                                            peer_ip: src.ip(),
                                            tx_in,
                                            state: state.clone(),
                                        },
                                    );
                                }
                                let cleanup = sessions.clone();
                                let stream = spawn_asym_session(
                                    sid,
                                    DIR_ASYM_DOWN,
                                    secret.clone(),
                                    TxPath::AsymDown {
                                        control_sock: sock_loop.clone(),
                                        state,
                                        spoof: spoof_sender.clone(),
                                    },
                                    SARAB_MAX_PAYLOAD,
                                    rx_in,
                                    Some(Box::new(move || {
                                        let mut g =
                                            cleanup.lock().unwrap_or_else(|e| e.into_inner());
                                        g.remove(&sid);
                                    })),
                                );
                                eprintln!(
                                    "[sarab-asym] session {sid} from {src}: bulk path {}, down {down}, forged source {spoof_src}",
                                    path.as_str()
                                );
                                if tx_accept.send((stream, src)).await.is_err() {
                                    break;
                                }
                            }
                            let ack = SarabFrame {
                                session_id: sid,
                                flags: AFLAG_CTRL,
                                seq: 0,
                                ack: 0,
                                sack_bits: 0,
                                payload: AsymControl::RegisterAck { path }.encode(),
                            };
                            let wire = tx_codec.seal(DIR_ASYM_DOWN, now_unix(), mode, &ack);
                            mode = mode.wrapping_add(1);
                            let _ = sock_loop.send_to(&wire, src).await;
                        }
                        _ => {}
                    }
                    continue;
                }

                let existing = {
                    let g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    g.get(&sid).map(|h| h.tx_in.clone())
                };
                if let Some(tx) = existing {
                    let _ = tx.try_send(InboundAsym::Frame(frame));
                }
                // Unregistered DATA is dropped: Register must come first, so the Exit
                // always knows the down endpoint + forged source before bulk flows.
            }
        });

        Ok(Self { rx_accept })
    }

    pub async fn accept(&mut self) -> Option<(BoxRw, SocketAddr)> {
        self.rx_accept.recv().await
    }
}

/// Fire the forged-source probe burst. Returns (sent, err_code) for ProbeReply.
async fn send_probe_burst(
    sender_slot: &Arc<StdMutex<Option<Arc<SpoofSender>>>>,
    secret: &[u8],
    session_id: u64,
    nonce: u64,
    down: SocketAddrV4,
    spoof_src: SocketAddrV4,
    count: u8,
) -> (u8, u8) {
    let sender = {
        let mut g = sender_slot.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            match SpoofSender::open() {
                Ok(s) => *g = Some(Arc::new(s)),
                Err(e) => {
                    eprintln!("[sarab-asym] probe: {e}");
                    return (0, raw_err_code(&e));
                }
            }
        }
        g.clone()
    };
    let Some(sender) = sender else {
        return (0, 1);
    };
    let codec = SarabCodec::from_secret(secret);
    let mut sent: u8 = 0;
    for idx in 0..count {
        let frame = SarabFrame {
            session_id,
            flags: AFLAG_CTRL,
            seq: 0,
            ack: 0,
            sack_bits: 0,
            payload: encode_probe_payload(nonce, idx, count),
        };
        let wire = codec.seal(DIR_ASYM_PROBE, now_unix(), idx as usize, &frame);
        match sender.send_udp(spoof_src, down, &wire) {
            Ok(()) => sent += 1,
            Err(e) => {
                eprintln!("[sarab-asym] probe send failed: {e}");
                return (sent, raw_err_code(&e));
            }
        }
        // Pace slightly: a burst that arrives as one clump tells us less about loss.
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    (sent, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn uri_parse_full_and_defaults() {
        let cfg = parse_asym_uri(
            "sarab-asym://exit.example.com:4447?spoof=203.0.113.7&down=198.51.100.9:8443&probe=off&fallback=off&probes=12&mtu=900",
        )
        .unwrap();
        assert_eq!(cfg.exit_hostport, "exit.example.com:4447");
        // spoof port defaults to the down port.
        assert_eq!(cfg.spoof_src, Some("203.0.113.7:8443".parse().unwrap()));
        assert_eq!(
            cfg.down_endpoint,
            Some("198.51.100.9:8443".parse().unwrap())
        );
        assert!(!cfg.probe && !cfg.fallback);
        assert_eq!(cfg.probe_count, 12);
        assert_eq!(cfg.mtu, 900);

        let cfg = parse_asym_uri("sarab-asym://1.2.3.4:4447?spoof=203.0.113.7:443").unwrap();
        assert!(cfg.probe && cfg.fallback);
        assert_eq!(cfg.probe_count, DEFAULT_PROBE_COUNT);
        assert_eq!(cfg.mtu, SARAB_MAX_PAYLOAD);
        // No down=: advertised endpoint is spoof IP + bound port.
        assert_eq!(
            cfg.advertised_down(51234).unwrap(),
            "203.0.113.7:51234".parse::<SocketAddrV4>().unwrap()
        );
        assert_eq!(
            cfg.effective_spoof_src(cfg.advertised_down(51234).unwrap()),
            "203.0.113.7:443".parse::<SocketAddrV4>().unwrap()
        );
    }

    #[test]
    fn uri_parse_rejects_bad_configs() {
        for bad in [
            "sarab://1.2.3.4:4447?spoof=203.0.113.7", // wrong scheme (plain SARAB)
            "sarab-asym://1.2.3.4:4447",              // neither spoof nor down
            "sarab-asym://1.2.3.4?spoof=203.0.113.7", // no exit port
            "sarab-asym://1.2.3.4:4447?spoof=0.0.0.0:443",
            "sarab-asym://1.2.3.4:4447?spoof=203.0.113.7:0",
            "sarab-asym://1.2.3.4:4447?down=198.51.100.9", // down needs port
            "sarab-asym://1.2.3.4:4447?spoof=[2001:db8::1]:443", // v6 not in v1
            "sarab-asym://1.2.3.4:4447?spoof=203.0.113.7&mtu=100",
            "sarab-asym://1.2.3.4:4447?spoof=203.0.113.7&mtu=4096",
            "sarab-asym://1.2.3.4:4447?spoof=203.0.113.7&probes=0",
            "sarab-asym://1.2.3.4:4447?spoof=203.0.113.7&bogus=1",
            "sarab-asym://1.2.3.4:4447?spoof=203.0.113.7&probe=maybe",
        ] {
            assert!(parse_asym_uri(bad).is_err(), "should reject: {bad}");
        }
    }

    #[test]
    fn control_roundtrip_and_rejects_garbage() {
        let cases = [
            AsymControl::Register {
                down: "198.51.100.9:8443".parse().unwrap(),
                spoof_src: "203.0.113.7:443".parse().unwrap(),
                path: DownPath::Spoof,
            },
            AsymControl::Register {
                down: "198.51.100.9:8443".parse().unwrap(),
                spoof_src: "203.0.113.7:443".parse().unwrap(),
                path: DownPath::Fallback,
            },
            AsymControl::RegisterAck {
                path: DownPath::Fallback,
            },
            AsymControl::ProbeReq {
                nonce: 0xdead_beef_cafe_f00d,
                down: "198.51.100.9:8443".parse().unwrap(),
                spoof_src: "203.0.113.7:443".parse().unwrap(),
                count: 8,
            },
            AsymControl::ProbeReply {
                nonce: 42,
                sent: 8,
                err_code: 0,
            },
        ];
        let mut truncated = cases[0].encode();
        for c in cases {
            assert_eq!(AsymControl::decode(&c.encode()), Some(c));
        }
        assert_eq!(AsymControl::decode(b""), None);
        assert_eq!(AsymControl::decode(b"SA1"), None);
        assert_eq!(AsymControl::decode(b"XX1\x01...."), None);
        truncated.pop();
        assert_eq!(AsymControl::decode(&truncated), None);

        let p = encode_probe_payload(12345, 3, 8);
        assert_eq!(decode_probe_payload(&p), Some((12345, 3, 8)));
        assert_eq!(decode_probe_payload(b"SP1short"), None);
    }

    #[test]
    fn probe_verdict_matrix() {
        let ok = Some(ProbeReport {
            sent: 8,
            err_code: 0,
        });
        assert_eq!(
            probe_verdict(ok, 8, 8),
            SpoofVerdict::Capable {
                received: 8,
                sent: 8
            }
        );
        assert!(probe_verdict(ok, 8, 8).usable());
        assert_eq!(
            probe_verdict(ok, 2, 2),
            SpoofVerdict::Partial {
                received: 2,
                sent: 8
            }
        );
        assert!(probe_verdict(ok, 2, 2).usable());
        assert_eq!(probe_verdict(ok, 0, 0), SpoofVerdict::Filtered { sent: 8 });
        assert!(!probe_verdict(ok, 0, 0).usable());
        assert_eq!(
            probe_verdict(ok, 8, 0),
            SpoofVerdict::SourceRewritten {
                received: 8,
                sent: 8
            }
        );
        assert_eq!(
            probe_verdict(
                Some(ProbeReport {
                    sent: 0,
                    err_code: 1
                }),
                0,
                0
            ),
            SpoofVerdict::RawUnavailable { err_code: 1 }
        );
        assert_eq!(probe_verdict(None, 0, 0), SpoofVerdict::Inconclusive);
        assert!(!probe_verdict(None, 5, 5).usable());
    }

    #[test]
    fn exit_pin_check() {
        let cfg = AsymExitConfig {
            pinned_spoof_ip: Some("203.0.113.7".parse().unwrap()),
        };
        assert!(cfg
            .check_spoof_src("203.0.113.7:443".parse().unwrap())
            .is_ok());
        assert!(cfg
            .check_spoof_src("203.0.113.8:443".parse().unwrap())
            .is_err());
        let open = AsymExitConfig::default();
        assert!(open
            .check_spoof_src("203.0.113.8:443".parse().unwrap())
            .is_ok());
        assert!(open
            .check_spoof_src("0.0.0.0:443".parse().unwrap())
            .is_err());
    }

    #[test]
    fn asym_frames_do_not_cross_with_sarab_directions() {
        let secret = b"asym-test-secret-0123456789";
        let tx = SarabCodec::from_secret(secret);
        let frame = SarabFrame {
            session_id: 7,
            flags: AFLAG_DATA | AFLAG_ACK,
            seq: 1,
            ack: 0,
            sack_bits: 0,
            payload: b"bulk".to_vec(),
        };
        let wire = tx.seal(DIR_ASYM_DOWN, now_unix(), 0, &frame);
        let mut rx = SarabCodec::from_secret(secret);
        let (_m, got) = rx.open_any(DIR_ASYM_DOWN, now_unix(), &wire).unwrap();
        assert_eq!(got.payload, b"bulk");
        // Plain SARAB downlink direction and the asym uplink direction must both reject it.
        let mut rx2 = SarabCodec::from_secret(secret);
        assert!(rx2
            .open_any(crate::sarab::DIR_DOWNLINK, now_unix(), &wire)
            .is_none());
        let mut rx3 = SarabCodec::from_secret(secret);
        assert!(rx3.open_any(DIR_ASYM_UP, now_unix(), &wire).is_none());
    }

    #[test]
    fn spoofed_packet_carries_forged_source_and_valid_checksums() {
        let pkt = build_spoof_ipv4_packet(
            "203.0.113.7".parse().unwrap(),
            "198.51.100.9".parse().unwrap(),
            443,
            8443,
            SpoofTransport::Udp,
            0x1234,
            b"payload",
        )
        .unwrap();
        assert_eq!(&pkt[12..16], &[203, 0, 113, 7]); // forged Iran source
        assert_eq!(&pkt[16..20], &[198, 51, 100, 9]);
        assert_eq!(crate::spoof_carrier::inet_checksum(&pkt[..20]), 0);
        let payload =
            crate::spoof_carrier::parse_spoof_ipv4_packet(&pkt, SpoofTransport::Udp, 8443).unwrap();
        assert_eq!(payload, b"payload");
    }

    /// In-process data-plane proof: two sessions wired through sealed-frame channels
    /// (real codec, real ARQ/ACK/SACK), bulk echo both ways. Runs anywhere, including
    /// sandboxes that block unconnected UDP sendto where the loopback test cannot.
    #[tokio::test]
    async fn in_process_session_echoes_bulk_both_ways() {
        let secret = b"asym-inproc-secret-0123456789".to_vec();
        let sid = 0xA57A_0001u64;
        let (a_wire_tx, mut a_wire_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (b_wire_tx, mut b_wire_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (a_in_tx, a_in_rx) = mpsc::channel::<InboundAsym>(512);
        let (b_in_tx, b_in_rx) = mpsc::channel::<InboundAsym>(512);
        // Harness: decode each side's sealed wire with its direction and deliver to peer.
        {
            let secret = secret.clone();
            tokio::spawn(async move {
                let mut codec = SarabCodec::from_secret(&secret);
                while let Some(wire) = a_wire_rx.recv().await {
                    if let Some((_m, f)) = codec.open_any(DIR_ASYM_UP, now_unix(), &wire) {
                        if b_in_tx.send(InboundAsym::Frame(f)).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
        {
            let secret = secret.clone();
            tokio::spawn(async move {
                let mut codec = SarabCodec::from_secret(&secret);
                while let Some(wire) = b_wire_rx.recv().await {
                    if let Some((_m, f)) = codec.open_any(DIR_ASYM_DOWN, now_unix(), &wire) {
                        if a_in_tx.send(InboundAsym::Frame(f)).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
        let mut client = spawn_asym_session(
            sid,
            DIR_ASYM_UP,
            secret.clone(),
            TxPath::TestWire(a_wire_tx),
            SARAB_MAX_PAYLOAD,
            a_in_rx,
            None,
        );
        let mut server = spawn_asym_session(
            sid,
            DIR_ASYM_DOWN,
            secret,
            TxPath::TestWire(b_wire_tx),
            SARAB_MAX_PAYLOAD,
            b_in_rx,
            None,
        );
        tokio::spawn(async move {
            let mut b = [0u8; 4096];
            loop {
                match server.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if server.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let msg: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&msg).await.unwrap();
        let mut got = vec![0u8; msg.len()];
        timeout(Duration::from_secs(10), client.read_exact(&mut got))
            .await
            .expect("in-process echo timed out")
            .expect("in-process echo read failed");
        assert_eq!(got, msg);
    }

    /// Loopback end-to-end over the fallback path (no raw privilege needed): register,
    /// probe verdict will be RawUnavailable or Filtered in most sandboxes, bulk must still
    /// flow both ways. This is the data-plane proof that does not depend on CAP_NET_RAW.
    /// Skips only when the environment itself blocks unconnected UDP sendto (EPERM, seen
    /// in restricted sandboxes); the in-process test above still proves the data plane
    /// there, and CI/normal hosts run this test in full.
    #[tokio::test]
    async fn loopback_fallback_session_echoes_both_ways() {
        {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let target = probe.local_addr().unwrap();
            let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            if let Err(e) = sender.send_to(b"udp-capability-probe", target) {
                eprintln!(
                    "skipping loopback test: unconnected UDP sendto blocked here ({e}); \
                     in-process session test covers the data plane"
                );
                return;
            }
        }
        let secret = b"asym-loopback-secret-0123456789".to_vec();
        // Pick a free port first: the listener owns its socket and does not expose the
        // ephemeral port it bound.
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);
        let mut listener = AsymCarrierListener::bind(
            &format!("127.0.0.1:{port}"),
            secret.clone(),
            AsymExitConfig::default(),
        )
        .await
        .unwrap();
        tokio::spawn(async move {
            while let Some((mut stream, _peer)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 4096];
                    loop {
                        match stream.read(&mut b).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&b[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // down=127.0.0.1:<free-ish port>: pick via a temporary bind, then release.
        let tmp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let down_port = tmp.local_addr().unwrap().port();
        drop(tmp);
        let uri =
            format!("sarab-asym://127.0.0.1:{port}?spoof=127.0.0.1:443&down=127.0.0.1:{down_port}");
        let mut client = timeout(
            Duration::from_secs(10),
            connect(&uri, &secret, Duration::from_secs(8)),
        )
        .await
        .expect("connect timed out")
        .expect("connect failed");

        // Small request (uplink/control) and a bulk-sized echo (downlink) in chunks.
        let msg: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&msg).await.unwrap();
        let mut got = vec![0u8; msg.len()];
        timeout(Duration::from_secs(10), client.read_exact(&mut got))
            .await
            .expect("echo timed out")
            .expect("echo read failed");
        assert_eq!(got, msg);
    }

    #[tokio::test]
    async fn probe_against_silent_exit_is_inconclusive() {
        // Nothing listening: no ProbeReply, verdict must be Inconclusive (not Filtered).
        let tmp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_port = tmp.local_addr().unwrap().port();
        drop(tmp);
        let tmp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let down_port = tmp.local_addr().unwrap().port();
        drop(tmp);
        let uri = format!(
            "sarab-asym://127.0.0.1:{dead_port}?spoof=127.0.0.1:443&down=127.0.0.1:{down_port}"
        );
        let verdict = probe_spoof(
            &uri,
            b"asym-loopback-secret-0123456789",
            Duration::from_millis(900),
        )
        .await
        .unwrap();
        assert_eq!(verdict, SpoofVerdict::Inconclusive);
    }
}
