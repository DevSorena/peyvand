//! Two-Server Paired Full-Matrix Connection Tester & Wartime Survival Auditor (`src/pair_test.rs`).
//!
//! Server A (Kharej or Reverse Iran) runs `peyvand pair-test server --ip <IP>` and prints a
//! one-line pairing command (`peyvand-pair://<TOKEN>@<IP>:<PORT>?role=exit`).
//! Server B pastes that link: it probes ALL registered Peyvand wire protocols one-by-one across
//! DAILY, HARSH (Anti-DPI), and WARTIME (Blackout / RFC 1035 DNS) tiers, prints live progress,
//! declares exact winners for normal, harsh, and wartime/no-internet regimes, sends the full
//! scoreboard back to Server A, seeds live transport intelligence, and writes an auto-setup `.env`.

use crate::autopilot::{self, carrier_of, local_hour, transport_family};
use crate::baran::{self, BaranKeys, PacketMeta};
use crate::brain;
use crate::camo::CamoCfg;
use crate::covert_pulse::{PulseEngine, PulseOp};
use crate::evasion;
use crate::fountain;
use crate::intelligence::{self, record_global_carrier_outcome};
use crate::kavir::{self, KavirEncoder, KavirKeys};
use crate::link;
use crate::morph;
use crate::radio_wave::{BeaconDnsCodec, ChirpCodec};
use crate::regime_fsm::TelemetrySnapshot;
use crate::sangar::{BatonToken, SangarShaper, BATON_WIRE_LEN};
use crate::sarab::{CoverHeaderMode, EpochKeyRing, PolyFrame};
use crate::sbsx::{self, SbsxHeader};
use crate::simorgh::EntropyBudgetShaper;
use crate::transport::{AutoTransport, Transport};
use crate::transport_engine::{CarrierKind, KcpFecCarrier, QuicStreamFramer, TransportRegistry};
use crate::util::{ct_eq, detect_tz_offset_min, hex, now_unix, rand_bytes, unhex};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::time::timeout;

pub const DEFAULT_PAIR_PORT: u16 = 29440;
const PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
const TCP_TIMEOUT: Duration = Duration::from_millis(3000);
const BURST_PROBES: usize = 8;
const QUICK_PROBES: usize = 4;
const TCP_BULK_BYTES: usize = 512 * 1024;
const UDP_SPEED_PKTS: usize = 32;

const ZALZAL_COVER_PREFIX: &[u8; 17] = b"GET /z HTTP/1.1\r\n";
const SHABNAM_QUIC_HDR: &[u8; 9] = b"\x43SHABNAM1";
const SHABNAM_RTP_HDR: &[u8; 12] = b"\x80\x60\x00\x01\x00\x00\x00\xa0\x53\x48\x42\x31";
const SHABNAM_DNS_HDR: &[u8; 12] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairTestMode {
    Full,
    Quick,
    Wartime,
}

impl PairTestMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "quick" | "fast" => Self::Quick,
            "wartime" | "blackout" | "war" | "survival" | "dns" => Self::Wartime,
            _ => Self::Full,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Quick => "quick",
            Self::Wartime => "wartime",
        }
    }
}

#[derive(Clone, Debug)]
pub struct PairClientOpts {
    pub mode: PairTestMode,
    pub ssh_port: u16,
    pub dns_zone: String,
    pub live_progress: bool,
    pub seed_intelligence: bool,
}

impl Default for PairClientOpts {
    fn default() -> Self {
        Self {
            mode: PairTestMode::Full,
            ssh_port: 22,
            dns_zone: "kh.test".to_string(),
            live_progress: true,
            seed_intelligence: true,
        }
    }
}

fn mac16(key: &[u8], label: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key");
    m.update(b"peyvand/pairtest/v1/");
    m.update(label);
    m.update(data);
    let full = m.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Real RFC 1035 binary DNS TXT query builder (standard query, RD=1, QTYPE=TXT, QCLASS=IN).
fn build_dns_txt_query(txid: u16, qname: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + qname.len());
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    for lbl in qname.trim_matches('.').split('.').filter(|l| !l.is_empty()) {
        let b = lbl.as_bytes();
        let take = b.len().min(63);
        out.push(take as u8);
        out.extend_from_slice(&b[..take]);
    }
    out.push(0);
    out.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    out
}

fn parse_dns_query(pkt: &[u8]) -> Option<(u16, String, usize)> {
    if pkt.len() < 17 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if (flags & 0x8000) != 0 || qdcount != 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > pkt.len() {
            return None;
        }
        let s = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        labels.push(s.to_string());
        pos += len;
    }
    if pos + 4 > pkt.len() || labels.is_empty() {
        return None;
    }
    Some((txid, labels.join("."), pos + 4))
}

fn build_dns_txt_response(txid: u16, question: &[u8], txt: &[u8]) -> Vec<u8> {
    let take = txt.len().min(200);
    let rdlen = (1 + take) as u16;
    let mut out = Vec::with_capacity(12 + question.len() + 13 + take);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question);
    out.extend_from_slice(&[0xC0, 0x0C]); // pointer to offset 12
    out.extend_from_slice(&16u16.to_be_bytes()); // TYPE = TXT
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
    out.extend_from_slice(&5u32.to_be_bytes()); // TTL = 5s
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.push(take as u8);
    out.extend_from_slice(&txt[..take]);
    out
}

fn parse_dns_txt_response(pkt: &[u8], expect_txid: u16) -> Option<Vec<u8>> {
    if pkt.len() < 29 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if txid != expect_txid || (flags & 0x8000) == 0 || ancount == 0 {
        return None;
    }
    let mut pos = 12usize;
    while pos < pkt.len() {
        let l = pkt[pos] as usize;
        pos += 1;
        if l == 0 {
            break;
        }
        if l > 63 || pos + l > pkt.len() {
            return None;
        }
        pos += l;
    }
    pos += 4; // QTYPE + QCLASS
    if pos + 12 > pkt.len() {
        return None;
    }
    if (pkt[pos] & 0xC0) == 0xC0 {
        pos += 2;
    } else {
        while pos < pkt.len() {
            let l = pkt[pos] as usize;
            pos += 1;
            if l == 0 {
                break;
            }
            if pos + l > pkt.len() {
                return None;
            }
            pos += l;
        }
    }
    if pos + 10 > pkt.len() {
        return None;
    }
    let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
    pos += 10;
    if rdlen == 0 || pos + rdlen > pkt.len() {
        return None;
    }
    let txt_len = pkt[pos] as usize;
    if 1 + txt_len > rdlen || pos + 1 + txt_len > pkt.len() {
        return None;
    }
    Some(pkt[pos + 1..pos + 1 + txt_len].to_vec())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairLink {
    pub token: [u8; 16],
    pub host: String,
    pub base_port: u16,
    pub server_role: String,
}

impl PairLink {
    pub fn generate(host: &str, base_port: u16, server_role: &str) -> Self {
        Self {
            token: rand_bytes::<16>(),
            host: host.trim().to_string(),
            base_port,
            server_role: server_role.trim().to_ascii_lowercase(),
        }
    }

    pub fn to_uri(&self) -> String {
        let host_fmt = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!(
            "peyvand-pair://{}@{}:{}?role={}&v=1",
            hex(&self.token),
            host_fmt,
            self.base_port,
            self.server_role
        )
    }

    pub fn parse(uri: &str) -> Result<Self> {
        let raw = uri.trim().trim_matches('"').trim_matches('\'');
        let rest = raw
            .strip_prefix("peyvand-pair://")
            .context("pairing link must start with peyvand-pair://")?;
        let (tok_hex, after_at) = rest
            .split_once('@')
            .context("missing '@' in peyvand-pair:// link")?;
        let tok_bytes = unhex(tok_hex).context("invalid hex token")?;
        if tok_bytes.len() != 16 {
            bail!("pairing token must be 16 bytes (32 hex chars)");
        }
        let mut token = [0u8; 16];
        token.copy_from_slice(&tok_bytes);

        let (hostport, query) = match after_at.split_once('?') {
            Some((hp, q)) => (hp, q),
            None => (after_at, ""),
        };
        let (host, port_s) = if let Some(inner) = hostport.strip_prefix('[') {
            let (h, tail) = inner.split_once("]:").context("invalid IPv6 host:port")?;
            (h.to_string(), tail)
        } else {
            let (h, p) = hostport
                .rsplit_once(':')
                .context("missing :port in peyvand-pair:// link")?;
            (h.to_string(), p)
        };
        if host.is_empty() {
            bail!("empty host in peyvand-pair:// link");
        }
        let base_port: u16 = port_s
            .parse()
            .context("invalid port in peyvand-pair:// link")?;
        if base_port == 0 || base_port > 65530 {
            bail!("base_port {base_port} must be in 1..=65530 (needs +4 UDP ports)");
        }
        let mut server_role = "exit".to_string();
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                if k == "role" && !v.is_empty() {
                    server_role = v.to_ascii_lowercase();
                }
            }
        }
        Ok(Self {
            token,
            host,
            base_port,
            server_role,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ProtoProbeResult {
    pub name: String,
    pub family: &'static str,
    pub tier: &'static str,
    pub dialable: bool,
    pub reachable: bool,
    pub sent: usize,
    pub received: usize,
    pub loss_pct: f64,
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub throughput_mbps: f64,
    pub score: f64,
    pub verdict: &'static str,
    pub note: String,
}

impl ProtoProbeResult {
    /// Availability percentage: valid replies received / probes sent.
    pub fn availability_pct(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        (100.0 * self.received as f64 / self.sent as f64).clamp(0.0, 100.0)
    }

    /// Stability index derived only from measured availability, jitter and packet loss.
    /// Availability itself is shown separately; 100% here requires no additional
    /// jitter or sustained-loss penalty. Unreachable tunnels score zero.
    pub fn stability_pct(&self) -> f64 {
        if !self.reachable {
            return 0.0;
        }
        let availability = self.availability_pct().clamp(0.0, 100.0);
        let loss = if self.loss_pct.is_finite() {
            self.loss_pct.clamp(0.0, 100.0)
        } else {
            100.0
        };
        let jitter = if self.jitter_ms.is_finite() {
            self.jitter_ms.max(0.0)
        } else {
            500.0
        };
        let jitter_penalty = (jitter / 20.0).min(40.0); // 20 ms jitter consumes 1 point; cap 40.
        (availability - loss * 0.25 - jitter_penalty).clamp(0.0, 100.0)
    }

    /// True for rows measured against a listener on THIS host (sadaf/nafas/tufan/
    /// peygham echo probes bind 127.0.0.1). Their RTT/score say nothing about the
    /// real Iran->Exit path — peygham "won" a live pair-test at 1.7 ms this way —
    /// so they are labelled LOOPBACK and can never be winner/failover/harsh/wartime,
    /// seed intelligence, or count as a passed tunnel.
    pub fn is_loopback_echo(&self) -> bool {
        self.verdict == "LOOPBACK" || self.note.to_ascii_lowercase().contains("loopback")
    }

    /// Reachable on the real path (not a loopback echo): eligible to win.
    pub fn real_reachable(&self) -> bool {
        self.reachable && !self.is_loopback_echo()
    }

    /// Profile/kernel/generic/helper probe rows: really exercised on the path
    /// (codec framing, saved tunnel iface, configured relay variant, helper
    /// endpoint), but the row name is not a dialable carrier URI auto-setup
    /// could apply, so it must never win or seed intelligence. The marker is
    /// part of the note the operator reads, not hidden state.
    pub fn is_non_winner_probe(&self) -> bool {
        self.note.contains("[profile-probe:")
            || self.note.contains("[kernel-probe:")
            || self.note.contains("[generic-relay:")
            || self.note.contains("[helper-probe:")
    }

    /// Eligible for winner/failover/harsh/wartime selection.
    pub fn winner_eligible(&self) -> bool {
        self.real_reachable() && !self.is_non_winner_probe()
    }

    /// Composite per-tunnel score emitted by `compute_proto_score`, clamped for display.
    pub fn score_pct(&self) -> f64 {
        if self.score.is_finite() {
            self.score.clamp(0.0, 100.0)
        } else {
            0.0
        }
    }
}

#[derive(Clone, Debug)]
pub struct PairMatrixReport {
    pub host: String,
    pub base_port: u16,
    pub mode: PairTestMode,
    pub results: Vec<ProtoProbeResult>,
    pub best_primary: String,
    pub best_failover: String,
    pub best_harsh: String,
    pub best_wartime: String,
    pub network_assessment: &'static str,
    pub pmtu_blackhole: bool,
    pub recommended_morph: &'static str,
    pub recommended_sbsx_profile: &'static str,
    pub recommended_auto_vanguard: &'static str,
    pub recommended_badsaba_fallback: &'static str,
}

/// Guarantee that *no* registered transport, carrier kind, relay family or intelligence
/// carrier is silently omitted. Methods that were not reachable / not wired are reported
/// honestly (`reachable=false`, `verdict="NOT_TESTED"`), never silently skipped.
pub fn ensure_full_carrier_coverage(results: &mut Vec<ProtoProbeResult>) {
    let mut known: Vec<String> = crate::transport_engine::TransportRegistry::global()
        .list_descriptors()
        .into_iter()
        .map(|d| d.kind.as_str().to_string())
        .collect();
    // Carriers recognized by autopilot routing / Mirage / siphon / phantom / chrono / ghost
    // even when no `transport::dial` implementation exists; we report them, not hide them.
    for extra in [
        "sbsx+morph",
        "sbsx-pmtu",
        "pulse",
        "phantom",
        "ghost",
        "masque",
        "media",
        "siphon",
        "chrono",
        "gost-tls",
        "peyvand-gost-relay",
        "frp",
        "backhaul",
        "xray",
        "sshfwd",
        "cluster",
        "mesh",
        "lb",
        "rescue",
        "revpath",
        "pathtest",
        "gre",
        "ipip",
        "sit",
        "gretap",
        "vxlan",
        "geneve",
        "l2tp",
        "wireguard",
        "peyvand_light",
        // IPv6 methods: real tcp6/udp6 probes run when the pair link is IPv6;
        // otherwise these rows explain exactly how to test them (never silent).
        "tcp6",
        "udp6",
        "g6",
    ] {
        known.push(extra.to_string());
    }
    for name in known {
        if carrier_result_present(results, &name) {
            continue;
        }
        let kind = crate::transport_engine::CarrierKind::from_str(&name);
        let dialable = kind.map(|k| k.is_dialable()).unwrap_or(false);
        let note = not_tested_reason(&name, dialable);
        results.push(blocked_result_static(name.clone(), &name, dialable, note));
    }
}

fn carrier_result_present(results: &[ProtoProbeResult], name: &str) -> bool {
    if results.iter().any(|r| r.name == name) {
        return true;
    }
    let tested_alias = match name {
        "spoof-wg" => Some("spoof"),
        "ssh-bagher" => Some("ssh"),
        "udp+arq" => Some("udp"),
        "ws-h2" => Some("ws"),
        "wss" => Some("wss"),
        "gost" => Some("gost"),
        "gost-tls" => Some("gost"),
        "tcp+camo" => Some("tcp+camo"),
        "ktunnel" => Some("ktunnel"),
        _ => None,
    };
    if let Some(alias) = tested_alias {
        if results.iter().any(|r| r.name == alias) {
            return true;
        }
    }
    false
}

/// Reason category for the NOT_TESTED summary grouping (counts by cause,
/// not one undifferentiated pile). Stable strings: manager/env may parse them.
pub fn not_tested_category(name: &str) -> &'static str {
    match name {
        "gost" | "gost-tls" | "peyvand-gost-relay" => "gost-relay-not-deployed",
        n if n.starts_with("peyvand-gost-relay-") => "gost-relay-not-deployed",
        "frp" => "frp-not-deployed",
        n if n.starts_with("frp-") => "frp-not-deployed",
        "tcp6" | "udp6" | "g6" => "ipv6-not-configured",
        "gre" | "ipip" | "sit" | "gretap" | "vxlan" | "geneve" | "l2tp" | "wireguard"
        | "peyvand_light" | "gre-4in6" | "gre-6to4" => "kernel-tunnel-not-created",
        "backhaul" | "xray" | "sshfwd" | "cluster" | "mesh" | "lb" | "rescue" | "revpath"
        | "pathtest" => "helper-engine-not-a-carrier",
        "ark" | "kcp-fec" | "quic-stream" | "wave" | "phantom" | "ghost" | "masque" | "media"
        | "siphon" | "chrono" => "profile-no-dial-path",
        "sarab-asym" => "asym-spoof-not-configured",
        _ => "other",
    }
}

/// Why a method has no live result in this run, and what to do to test it.
/// Every NOT_TESTED row must carry one of these — a bare NOT_TESTED with no
/// reason (the old behaviour) tells the operator nothing.
pub fn not_tested_reason(name: &str, dialable: bool) -> String {
    match name {
        "gost" | "gost-tls" => "no Gost relay configured for this test; set PEYVAND_GOST_TEST_RELAY=gost://RELAY:PORT (manager fills this from the Entry pool) or deploy Gost on the Exit (manager: Complete Feature Console > Gost + Peyvand-Gost Relay)".into(),
        "peyvand-gost-relay" => "no Peyvand-Gost relay variant deployed/configured; deploy one via manager Complete Feature Console > Gost + Peyvand-Gost Relay, or set PEYVAND_GOST_RELAY_ADDRS=peyvand-gost-relay-tls://HOST:PORT (any one variant makes this generic row probe it for real)".into(),
        n if n.starts_with("peyvand-gost-relay-") => format!(
            "relay {n} not deployed/configured on this path; deploy via manager Complete Feature Console > Gost + Peyvand-Gost Relay or set PEYVAND_GOST_RELAY_ADDRS={n}://HOST:PORT; or ephemeral-test it: PEYVAND_PAIR_EPHEMERAL_RELAY=1 here + PEYVAND_PAIR_ALLOW_EPHEMERAL_RELAY=1 on the responder (needs peyvand-gost binary + relay cert on responder, firewall open base+10..base+16)"
        ),
        "frp" => "no FRP method deployed/configured; deploy via manager Complete Feature Console > Advanced FRP + Backhaul, or set FRP_ADVANCED_ADDRS=frp-quic://HOST:PORT (any one method makes this generic row probe it for real)".into(),
        n if n.starts_with("frp-") => format!(
            "FRP method {n} not deployed/configured on this path; deploy via manager Complete Feature Console > Advanced FRP + Backhaul or set FRP_ADVANCED_ADDRS={n}://HOST:PORT (forwarded TCP port on frps); pair-test cannot spawn frps+frpc ephemerally (needs token + both-side config), so no fake pass"
        ),
        "tcp6" | "udp6" => "pair link is IPv4 and no peer IPv6 was given, so IPv6 was not exercised; re-run with PEYVAND_PAIR_PEER_V6=<responder public IPv6> (responder must bind ::, manager 2-Server Conn Test > Start Responder auto-detects it) or start the responder with the public IPv6 in the pair link".into(),
        "g6" => "no saved IPv6 GRE link with its interface up on this server; create it in manager IPv6 GRE + FRP menu (key g: item 1 Set up IRAN side / item 2 Join on FOREIGN side), check item 4 IPv6 Doctor (g6 doctor), then re-run: pair-test probes the inner peer for real".into(),
        "gre-4in6" | "gre-6to4" => format!(
            "kernel GRE wrap {name} is not created by pair-test and no inner peer is configured; create it on both servers in manager Peyvand Tunneling Suite > item 6 GRE Wraps & /30 Pair, then set PEYVAND_PAIR_KERNEL_PEERS={name}=<inner peer IP> and re-run for a real inner-path echo"
        ),
        "peyvand_light" => "Peyvand Light kernel tunnel not probed: no inner peer configured; set it up in manager Linux Tunnel Manager (Core LTM) > item 2 Peyvand Light Setup on both servers, then set PEYVAND_PAIR_KERNEL_PEERS=peyvand_light=<inner peer IP> and re-run".into(),
        "gre" | "ipip" | "sit" | "gretap" | "vxlan" | "geneve" | "l2tp" | "wireguard" => format!(
            "kernel tunnel (LTM) {name}: no saved tunnel with its interface up on this server; create it on both servers in manager Linux Tunnel Manager (Core LTM) > item 1 Create Kernel Tunnel (restore: item 4 Saved Tunnels & Restore), then re-run: pair-test echoes the saved inner peer for real; or set PEYVAND_PAIR_KERNEL_PEERS={name}=<inner peer IP>"
        ),
        "backhaul" => "helper/engine, not a dialable carrier; deploy both sides in manager Peyvand Tunneling Suite > item 8 FRP / Backhaul Setup (bh1_ bundle), then set PEYVAND_PAIR_HELPER_ADDRS=backhaul=<forwarded HOST:PORT> to probe the endpoint, or use its own health check".into(),
        "xray" => "helper/engine, not a dialable carrier; set up in manager Peyvand Tunneling Suite > item 9 Xray REALITY keygen (peyvand xray), then set PEYVAND_PAIR_HELPER_ADDRS=xray=<HOST:PORT> to probe the endpoint accepts TCP (full REALITY session is xray's own test)".into(),
        "sshfwd" => "helper/engine, not a dialable carrier; set up with peyvand sshfwd (manager Peyvand Tunneling Suite > item 9), then set PEYVAND_PAIR_HELPER_ADDRS=sshfwd=<forwarded HOST:PORT> to probe it (authenticated echo if it forwards to this responder)".into(),
        "cluster" | "mesh" | "lb" => format!(
            "helper/engine {name}, not a dialable carrier and not a single endpoint to probe; build/check it in manager Peyvand Tunneling Suite > item 11 Cluster Hub Mesh & LB (hc1_ join code), then pair-test the member carriers it balances"
        ),
        "rescue" => "helper/engine, not a dialable carrier; it is an egress/rescue path check, run it from manager Complete Feature Console > item 11 Carrier Swap & Discovery (rescue), not from the pair matrix".into(),
        "revpath" => "diagnostic, not a carrier: run manager Peyvand Tunneling Suite > item 4 Reverse-Path Doctor against the GRE iface/inner IPs; pair-test rows above already show the forward path".into(),
        "pathtest" => "diagnostic, not a carrier: it is the other tester; run manager Peyvand Tunneling Suite > item 3 Multi-carrier PathTest (pt1_ code) for its carrier benchmark".into(),
        "ghost" => "profile with no transport::dial path: ghost-TCP desync needs a CAP_NET_RAW raw-socket decoy with calibrated H_DPI, which pair-test will not craft; calibrate/check in manager Path Diagnostics > item 9 Ghost Plan (underlying tcp row shows the path it would desync)".into(),
        "ark" | "kcp-fec" | "quic-stream" | "wave" | "phantom" | "masque" | "media"
        | "siphon" | "chrono" => format!(
            "profile {name} has no transport::dial path; its codec/parameters are profile-probed over the real path in full/quick mode, so re-run without --mode wartime to exercise it (never a winner, labelled with the underlying carrier)"
        ),
        "sarab-asym" => "asymmetric spoofed-downlink mode is opt-in and pair-test cannot exercise it generically: it needs an Iran Entry, an Exit running --sarab-asym-listen --sarab-asym-spoof-src <IRAN_IP> (CAP_NET_RAW for the spoof path), and a passing spoof-capability probe (BCP38 at the Exit DC / strict uRPF at the receiver ISP); run peyvand sarab-asym-probe \"sarab-asym://EXIT:PORT?spoof=IRAN_IP\" --camo-secret HEX first, then dial the explicit sarab-asym:// URI".into(),
        _ if dialable => "registered dialable carrier, but this responder returned no result for it; test against a matching listener/relay (auto-probe via Auto-Setup)".into(),
        _ => "registered profile/helper carrier with no transport::dial path in this build; reported for completeness, nothing to dial".into(),
    }
}

fn blocked_result_static(
    name: String,
    family_key: &str,
    dialable: bool,
    note: String,
) -> ProtoProbeResult {
    let family = transport_family(family_key);
    ProtoProbeResult {
        name,
        family,
        tier: "DAILY",
        dialable,
        reachable: false,
        sent: 0,
        received: 0,
        loss_pct: 0.0,
        rtt_ms: 0.0,
        jitter_ms: 0.0,
        throughput_mbps: 0.0,
        score: 0.0,
        verdict: "NOT_TESTED",
        note,
    }
}

impl PairMatrixReport {
    pub fn build(host: String, base_port: u16, results: Vec<ProtoProbeResult>) -> Self {
        Self::build_with_mode(host, base_port, PairTestMode::Full, results)
    }

    pub fn build_with_mode(
        host: String,
        base_port: u16,
        mode: PairTestMode,
        mut results: Vec<ProtoProbeResult>,
    ) -> Self {
        ensure_full_carrier_coverage(&mut results);
        // Real-path passes first, loopback echoes below them (however fast), then
        // blocked/not-tested: a 1.7 ms loopback row must never sit at #1.
        results.sort_by(|a, b| {
            b.real_reachable()
                .cmp(&a.real_reachable())
                .then(b.reachable.cmp(&a.reachable))
                .then(b.score.total_cmp(&a.score))
                .then(a.rtt_ms.total_cmp(&b.rtt_ms))
        });

        // Always prefer directly dialable tunnel protocols for auto-setup winners.
        // Loopback echo rows are never eligible (see is_loopback_echo).
        let best_primary = results
            .iter()
            .find(|r| r.winner_eligible() && r.dialable)
            .or_else(|| results.iter().find(|r| r.winner_eligible()))
            .map(|r| r.name.clone())
            .unwrap_or_else(|| "auto".to_string());

        let primary_fam = results
            .iter()
            .find(|r| r.name == best_primary)
            .map(|r| r.family)
            .unwrap_or("tcp-stream");

        let best_failover = results
            .iter()
            .find(|r| {
                r.winner_eligible()
                    && r.dialable
                    && r.name != best_primary
                    && r.family != primary_fam
            })
            .or_else(|| {
                results
                    .iter()
                    .find(|r| r.winner_eligible() && r.dialable && r.name != best_primary)
            })
            .or_else(|| {
                results
                    .iter()
                    .find(|r| r.winner_eligible() && r.name != best_primary)
            })
            .map(|r| r.name.clone())
            .unwrap_or_else(|| "badsaba".to_string());

        let is_harsh_carrier = |n: &str| {
            matches!(
                n,
                "zalzal"
                    | "sangar"
                    | "shabnam"
                    | "sarab"
                    | "sbsx+morph"
                    | "sbsx"
                    | "wss"
                    | "fnt"
                    | "ktunnel"
                    | "gost"
            )
        };
        let best_harsh = results
            .iter()
            .find(|r| r.winner_eligible() && r.dialable && is_harsh_carrier(&r.name))
            .or_else(|| results.iter().find(|r| r.winner_eligible() && r.dialable))
            .map(|r| r.name.clone())
            .unwrap_or_else(|| "sangar".to_string());

        let is_wartime_carrier = |n: &str| {
            matches!(
                n,
                "badsaba"
                    | "shabnam"
                    | "sangar"
                    | "sarab"
                    | "wss"
                    | "ssh"
                    | "sbsx+morph"
                    | "zalzal"
                    | "gost"
            )
        };

        let tcp_family_up = results.iter().any(|r| {
            r.winner_eligible()
                && matches!(
                    r.name.as_str(),
                    "tcp" | "tcp+camo" | "ws" | "wss" | "ktunnel" | "sangar"
                )
        });
        let udp_fast_up = results.iter().any(|r| {
            r.winner_eligible()
                && matches!(
                    r.name.as_str(),
                    "udp" | "sbsx" | "sbsx+morph" | "zalzal" | "shabnam" | "sarab" | "fnt"
                )
        });
        let dns_up = results
            .iter()
            .any(|r| r.winner_eligible() && matches!(r.name.as_str(), "badsaba" | "beacon"));
        let any_up = results.iter().any(|r| r.winner_eligible());

        // In wartime / blackout scenarios (or when normal TCP+UDP fail), prioritize BADSABA (DNS) first!
        let best_wartime = if !tcp_family_up && !udp_fast_up {
            results
                .iter()
                .find(|r| r.winner_eligible() && r.name == "badsaba")
                .or_else(|| {
                    results
                        .iter()
                        .find(|r| r.winner_eligible() && r.tier == "WARTIME" && r.dialable)
                })
                .or_else(|| results.iter().find(|r| r.winner_eligible() && r.dialable))
                .or_else(|| results.iter().find(|r| r.winner_eligible()))
                .map(|r| r.name.clone())
                .unwrap_or_else(|| "badsaba".to_string())
        } else {
            results
                .iter()
                .find(|r| r.winner_eligible() && r.tier == "WARTIME" && r.dialable)
                .or_else(|| {
                    results
                        .iter()
                        .find(|r| r.winner_eligible() && r.dialable && is_wartime_carrier(&r.name))
                })
                .or_else(|| results.iter().find(|r| r.winner_eligible() && r.dialable))
                .map(|r| r.name.clone())
                .unwrap_or_else(|| "badsaba".to_string())
        };

        let pmtu_blackhole = results
            .iter()
            .find(|r| r.name == "sbsx-pmtu")
            .is_some_and(|r| r.note.contains("PMTU BLACKHOLE"));

        let sbsx_plain = results.iter().find(|r| r.name == "sbsx");
        let sbsx_morph = results.iter().find(|r| r.name == "sbsx+morph");
        let avg_loss = {
            let ok: Vec<f64> = results
                .iter()
                .filter(|r| r.real_reachable())
                .map(|r| r.loss_pct)
                .collect();
            if ok.is_empty() {
                100.0
            } else {
                ok.iter().sum::<f64>() / ok.len() as f64
            }
        };
        let blocked_cnt = results
            .iter()
            .filter(|r| !r.reachable && r.verdict != "NOT_TESTED" && r.name != "ssh")
            .count();

        let network_assessment = if !any_up {
            "TOTAL BLACKOUT (0 PASS — USE BRIDGE OR BADSABA VIA DOMESTIC DNS RESOLVER)"
        } else if !tcp_family_up && !udp_fast_up && dns_up {
            "WARTIME / BLACKOUT — DNS SURVIVAL ONLY (USE badsaba://)"
        } else if !udp_fast_up && tcp_family_up {
            "UDP BLOCKED / THROTTLED (USE sangar:// OR wss:// + badsaba://)"
        } else if pmtu_blackhole {
            "PMTU BLACKHOLE DETECTED (CAP MTU <= 500-960B, USE zalzal/sbsx+morph)"
        } else if blocked_cnt >= 6 || avg_loss >= 25.0 {
            "HEAVY DPI / HOSTILE FILTERING (USE VANGUARD + AUTOPILOT + DNS FALLBACK)"
        } else if blocked_cnt >= 2 || avg_loss >= 8.0 {
            "SELECTIVE FILTERING / MODERATE LOSS (AUTOPILOT RECOMMENDED)"
        } else {
            "OPEN / HEALTHY PATH (ALL MAJOR TUNNELS PASS)"
        };

        let recommended_morph = match (sbsx_morph, sbsx_plain) {
            (Some(m), Some(p)) if m.reachable && (m.score >= p.score - 2.0 || blocked_cnt >= 2) => {
                "auto"
            }
            (Some(m), _) if m.reachable && (avg_loss >= 5.0 || pmtu_blackhole) => "auto",
            _ => "off",
        };
        let recommended_sbsx_profile = if !any_up || blocked_cnt >= 8 || avg_loss >= 35.0 {
            "blackout"
        } else if blocked_cnt >= 2 || avg_loss >= 10.0 || pmtu_blackhole {
            "stealth"
        } else {
            "wisp"
        };
        let recommended_auto_vanguard = if results.iter().any(|r| {
            r.real_reachable()
                && matches!(r.name.as_str(), "zalzal" | "shabnam" | "sarab" | "sangar")
        }) {
            "on"
        } else {
            "off"
        };
        let recommended_badsaba_fallback = if dns_up || blocked_cnt >= 3 || !any_up {
            "on"
        } else {
            "optional"
        };

        Self {
            host,
            base_port,
            mode,
            results,
            best_primary,
            best_failover,
            best_harsh,
            best_wartime,
            network_assessment,
            pmtu_blackhole,
            recommended_morph,
            recommended_sbsx_profile,
            recommended_auto_vanguard,
            recommended_badsaba_fallback,
        }
    }

    pub fn format_table(&self) -> String {
        let mut out = String::new();
        out.push_str("\n========================================================================================================\n");
        out.push_str(&format!(
            "  PEYVAND FULL-MATRIX CONNECTION TEST  ({}:{} .. +4)  [mode={}]\n",
            self.host,
            self.base_port,
            self.mode.as_str()
        ));
        out.push_str("========================================================================================================\n");
        out.push_str(&format!(
            "  {:<2} {:<24} {:<8} {:<6} {:<14} {:<7} {:<6} {:<8} {:<8} {:<8} {:<8} {:<12} {:<5} {}\n",
            "#", "PROTOCOL", "TIER", "TUN?", "FAMILY", "AVAIL", "LOSS", "RTT", "JITTER", "SPEED", "STAB", "VERDICT", "SCR", "NOTE"
        ));
        out.push_str("--------------------------------------------------------------------------------------------------------\n");
        for (i, r) in self.results.iter().enumerate() {
            let avail_s = format!("{:.0}%", r.availability_pct());
            let loss_s = format!("{:.0}%", r.loss_pct);
            let rtt_s = if r.reachable {
                format!("{:.1}ms", r.rtt_ms)
            } else {
                "-".into()
            };
            let jit_s = if r.reachable {
                format!("{:.1}ms", r.jitter_ms)
            } else {
                "-".into()
            };
            let spd_s = if r.throughput_mbps >= 0.1 {
                format!("{:.1}Mb", r.throughput_mbps)
            } else if r.throughput_mbps > 0.0 {
                format!("{:.0}Kb", r.throughput_mbps * 1000.0)
            } else if r.reachable {
                "ok".into()
            } else {
                "-".into()
            };
            let tun_s = if r.dialable { "YES" } else { "probe" };
            let badge = if r.is_loopback_echo() && r.reachable {
                "LOOPBACK"
            } else if r.real_reachable() && r.name == self.best_primary {
                "BEST #1"
            } else if r.real_reachable() && r.name == self.best_wartime && r.tier == "WARTIME" {
                "SURVIVOR"
            } else {
                r.verdict
            };
            let _ = i;
            out.push_str(&format!(
                "  {:<2} {:<24} {:<8} {:<6} {:<14} {:<7} {:<6} {:<8} {:<8} {:<8} {:<8} {:<12} {:>5.1} {}\n",
                i + 1,
                r.name,
                r.tier,
                tun_s,
                r.family,
                avail_s,
                loss_s,
                rtt_s,
                jit_s,
                spd_s,
                format!("{:.0}%", r.stability_pct()),
                badge,
                r.score,
                r.note
            ));
        }
        let pass_dial = self
            .results
            .iter()
            .filter(|r| r.real_reachable() && r.dialable)
            .count();
        let loopback_cnt = self
            .results
            .iter()
            .filter(|r| r.reachable && r.is_loopback_echo())
            .count();
        let tested_dial = self
            .results
            .iter()
            .filter(|r| r.dialable && r.verdict != "NOT_TESTED")
            .count();
        let pass_war = self
            .results
            .iter()
            .filter(|r| r.real_reachable() && r.tier == "WARTIME")
            .count();
        let tot_war = self
            .results
            .iter()
            .filter(|r| r.tier == "WARTIME" && r.verdict != "NOT_TESTED")
            .count();
        let n_tested = self
            .results
            .iter()
            .filter(|r| r.verdict != "NOT_TESTED")
            .count();
        let n_pass = self.results.iter().filter(|r| r.real_reachable()).count();
        let n_blocked = self
            .results
            .iter()
            .filter(|r| !r.reachable && r.verdict != "NOT_TESTED")
            .count();
        let n_untested = self.results.len() - n_tested;
        let why = |name: &str| -> String {
            match self
                .results
                .iter()
                .find(|r| r.name == name && r.winner_eligible())
            {
                Some(r) => format!(
                    "score {:.1}, rtt {:.1}ms, loss {:.0}%, family {}",
                    r.score, r.rtt_ms, r.loss_pct, r.family
                ),
                None => "no method passed this category".to_string(),
            }
        };
        out.push_str("--------------------------------------------------------------------------------------------------------\n");
        out.push_str(&format!(
            "  [NETWORK ASSESSMENT]     {}\n",
            self.network_assessment
        ));
        let profile_pass = self
            .results
            .iter()
            .filter(|r| r.real_reachable() && r.is_non_winner_probe())
            .count();
        out.push_str(&format!(
            "  [COVERAGE]               {} methods listed: {n_tested} tested ({n_pass} passed on the real path incl. {profile_pass} profile/kernel/generic probes that never win, {loopback_cnt} loopback-only, {n_blocked} blocked), {n_untested} not tested (reason per row below)\n",
            self.results.len()
        ));
        if n_untested > 0 {
            let mut cats: Vec<(&'static str, usize)> = Vec::new();
            for r in self.results.iter().filter(|r| r.verdict == "NOT_TESTED") {
                let c = not_tested_category(&r.name);
                match cats.iter_mut().find(|(k, _)| *k == c) {
                    Some((_, n)) => *n += 1,
                    None => cats.push((c, 1)),
                }
            }
            cats.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            let grouped: Vec<String> = cats.iter().map(|(c, n)| format!("{c}={n}")).collect();
            out.push_str(&format!(
                "  [NOT TESTED BY REASON]   {}\n",
                grouped.join(" ")
            ));
        }
        out.push_str(&format!("  [TUNNEL SUMMARY]         {pass_dial}/{tested_dial} tested dialable tunnels PASSED  |  {pass_war}/{tot_war} tested wartime/DNS checks PASSED\n"));
        out.push_str(&format!(
            "  [WINNER #1 PRIMARY]      {}  ({})\n",
            self.best_primary,
            why(&self.best_primary)
        ));
        out.push_str(&format!(
            "  [WINNER #2 FAILOVER]     {}  ({})\n",
            self.best_failover,
            why(&self.best_failover)
        ));
        out.push_str(&format!(
            "  [BEST HARSH / ANTI-DPI]  {}  ({})\n",
            self.best_harsh,
            why(&self.best_harsh)
        ));
        out.push_str(&format!(
            "  [WARTIME / BLACKOUT]     {}  ({})\n",
            self.best_wartime,
            why(&self.best_wartime)
        ));
        out.push_str(&format!(
            "  [AUTO-SETUP HINT]        MORPH={} | SBSX={} | AUTO_VANGUARD={} | BADSABA_DNS={}\n",
            self.recommended_morph,
            self.recommended_sbsx_profile,
            self.recommended_auto_vanguard,
            self.recommended_badsaba_fallback
        ));
        if self.pmtu_blackhole {
            out.push_str("  [PMTU WARNING]           Large packets (>1200B) dropped while small packets pass! Keep MTU <= 960B.\n");
        }
        // Every rejected method with its reason, grouped: tested-and-blocked
        // (filtering evidence) vs not-tested (missing setup, with the fix).
        let blocked: Vec<&ProtoProbeResult> = self
            .results
            .iter()
            .filter(|r| !r.reachable && r.verdict != "NOT_TESTED")
            .collect();
        if !blocked.is_empty() {
            out.push_str("  [BLOCKED - tested, did not pass]\n");
            for r in blocked {
                out.push_str(&format!("    - {:<24} {}\n", r.name, r.note));
            }
        }
        let untested: Vec<&ProtoProbeResult> = self
            .results
            .iter()
            .filter(|r| r.verdict == "NOT_TESTED")
            .collect();
        if !untested.is_empty() {
            out.push_str("  [NOT TESTED - not exercised in this run, and how to test]\n");
            for r in untested {
                out.push_str(&format!("    - {:<24} {}\n", r.name, r.note));
            }
        }
        out.push_str("========================================================================================================\n");
        out
    }

    fn not_tested_in_category(&self, category: &str) -> usize {
        self.results
            .iter()
            .filter(|r| r.verdict == "NOT_TESTED" && not_tested_category(&r.name) == category)
            .count()
    }

    pub fn to_env_text(&self) -> String {
        format!(
            "PAIR_HOST={}\nPAIR_BASE_PORT={}\nPAIR_MODE={}\nPAIR_METHODS_TOTAL={}\nPAIR_TESTED_COUNT={}\nPAIR_REAL_TESTED_COUNT={}\nPAIR_PASSED_COUNT={}\nPAIR_PROFILE_PASSED_COUNT={}\nPAIR_LOOPBACK_COUNT={}\nPAIR_BLOCKED_COUNT={}\nPAIR_NOT_TESTED_COUNT={}\nPAIR_NOT_TESTED_GOST_RELAY_COUNT={}\nPAIR_NOT_TESTED_FRP_COUNT={}\nPAIR_NOT_TESTED_IPV6_COUNT={}\nPAIR_NOT_TESTED_KERNEL_COUNT={}\nPAIR_NOT_TESTED_HELPER_COUNT={}\nPAIR_NOT_TESTED_PROFILE_COUNT={}\nBEST_PRIMARY_CARRIER={}\nBEST_FAILOVER_CARRIER={}\nBEST_HARSH_CARRIER={}\nBEST_WARTIME_CARRIER={}\nPMTU_BLACKHOLE={}\nRECOMMENDED_MORPH={}\nRECOMMENDED_SBSX_PROFILE={}\nRECOMMENDED_AUTO_VANGUARD={}\nRECOMMENDED_BADSABA_FALLBACK={}\nNETWORK_ASSESSMENT=\"{}\"\n",
            self.host,
            self.base_port,
            self.mode.as_str(),
            self.results.len(),
            self.results.iter().filter(|r| r.verdict != "NOT_TESTED").count(),
            self.results
                .iter()
                .filter(|r| r.verdict != "NOT_TESTED" && !r.is_loopback_echo())
                .count(),
            self.results.iter().filter(|r| r.real_reachable()).count(),
            self.results
                .iter()
                .filter(|r| r.real_reachable() && r.is_non_winner_probe())
                .count(),
            self.results
                .iter()
                .filter(|r| r.reachable && r.is_loopback_echo())
                .count(),
            self.results
                .iter()
                .filter(|r| !r.reachable && r.verdict != "NOT_TESTED")
                .count(),
            self.results.iter().filter(|r| r.verdict == "NOT_TESTED").count(),
            self.not_tested_in_category("gost-relay-not-deployed"),
            self.not_tested_in_category("frp-not-deployed"),
            self.not_tested_in_category("ipv6-not-configured"),
            self.not_tested_in_category("kernel-tunnel-not-created"),
            self.not_tested_in_category("helper-engine-not-a-carrier"),
            self.not_tested_in_category("profile-no-dial-path"),
            self.best_primary,
            self.best_failover,
            self.best_harsh,
            self.best_wartime,
            if self.pmtu_blackhole { 1 } else { 0 },
            self.recommended_morph,
            self.recommended_sbsx_profile,
            self.recommended_auto_vanguard,
            self.recommended_badsaba_fallback,
            self.network_assessment.replace('"', "'"),
        )
    }

    /// Feeds measured dialable tunnel outcomes straight into the live TransportRegistry & bandit.
    pub fn seed_intelligence(&self) {
        let reg = TransportRegistry::global();
        for r in &self.results {
            // NOT_TESTED rows carry no measurement; seeding them as failures
            // used to punish carriers (gost, relays, IPv6) that never ran.
            // Loopback echoes carry no path information: seeding them recorded a
            // 1.7 ms "win" for peygham/nafas/sadaf/tufan on every pair-test.
            if !r.dialable
                || r.verdict == "NOT_TESTED"
                || r.is_loopback_echo()
                || r.is_non_winner_probe()
            {
                continue;
            }
            let loss_pm = (r.loss_pct * 10.0).round().clamp(0.0, 1000.0) as u16;
            let key = match r.name.as_str() {
                "sbsx+morph" | "sbsx-pmtu" => "sbsx",
                "tcp+camo" => "tcp",
                other => other,
            };
            let rtt = if r.reachable { r.rtt_ms } else { 999.0 };
            if let Some(kind) = CarrierKind::from_str(key) {
                reg.record_outcome(kind, r.reachable, rtt, loss_pm);
            }
            // Seed 3 observations so both transport_rank & autopilot (n >= 3 gate) immediately trust the scan.
            for _ in 0..3 {
                record_global_carrier_outcome(key, r.reachable, rtt, r.loss_pct);
            }
        }
    }

    /// Persists measured outcomes into bandit.state, autopilot.state, and Vanguard Brain so the
    /// live Entry daemon starts already trained on this path.
    pub fn persist_intelligence(&self, ap_state_path: Option<&str>) {
        if let Some(lp) = intelligence::learn_state_path() {
            if let Some(parent) = std::path::Path::new(&lp).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = intelligence::load_global_bandit(&lp);
        }
        self.seed_intelligence();
        intelligence::flush_learned_state();

        let Some(ap_path) = ap_state_path.filter(|p| !p.is_empty() && *p != "off") else {
            return;
        };
        if let Some(parent) = std::path::Path::new(ap_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut st = autopilot::State::load(ap_path);
        brain::init(Some(ap_path));
        let now = now_unix();
        let hour = local_hour(now, detect_tz_offset_min());
        let snap = TelemetrySnapshot {
            hour_utc: ((now / 3600) % 24) as f64,
            ..Default::default()
        };
        for r in &self.results {
            // Loopback echoes carry no path information: seeding them recorded a
            // 1.7 ms "win" for peygham/nafas/sadaf/tufan on every pair-test.
            if !r.dialable
                || r.verdict == "NOT_TESTED"
                || r.is_loopback_echo()
                || r.is_non_winner_probe()
            {
                continue;
            }
            let key = match r.name.as_str() {
                "sbsx+morph" | "sbsx-pmtu" => "sbsx",
                "tcp+camo" => "tcp",
                other => other,
            };
            if r.reachable {
                let ttr = Duration::from_millis(r.rtt_ms.round().max(1.0) as u64);
                st.record_win(key, ttr);
                st.record_block(key, true, hour);
                st.record_hourly_win(hour, key);
                let reward = (r.score / 100.0).clamp(0.15, 0.99);
                brain::vanguard_outcome(key, &snap, reward, now);
            } else {
                st.record_fail(key);
                st.record_block(key, false, hour);
                brain::vanguard_outcome(key, &snap, 0.05, now);
            }
        }
        st.push(
            "seed",
            &format!(
                "pair-test primary={} failover={} harsh={} wartime={}",
                self.best_primary, self.best_failover, self.best_harsh, self.best_wartime
            ),
        );
        st.save(ap_path);
        brain::save_now();
    }
}

pub fn compute_proto_score(
    reachable: bool,
    loss_pct: f64,
    rtt_ms: f64,
    jitter_ms: f64,
    throughput_mbps: f64,
    resilience_bonus: f64,
) -> (f64, &'static str) {
    if !reachable || loss_pct >= 99.5 {
        return (0.0, "BLOCKED");
    }
    let loss = if loss_pct.is_finite() {
        loss_pct.clamp(0.0, 100.0)
    } else {
        100.0
    };
    let rtt = if rtt_ms.is_finite() && rtt_ms >= 0.0 {
        rtt_ms
    } else {
        2000.0
    };
    let jit = if jitter_ms.is_finite() && jitter_ms >= 0.0 {
        jitter_ms
    } else {
        500.0
    };
    let mbps = if throughput_mbps.is_finite() && throughput_mbps > 0.0 {
        throughput_mbps
    } else {
        0.0
    };

    let mut score = 88.0;
    score -= loss * 1.15;
    score -= (rtt / 20.0).min(28.0);
    score -= (jit / 10.0).min(14.0);
    score += (mbps.min(100.0) / 10.0).min(10.0);
    score += resilience_bonus.clamp(0.0, 6.0);
    let score = score.clamp(1.0, 100.0);

    let verdict = if score >= 82.0 {
        "STRONG"
    } else if score >= 62.0 {
        "GOOD"
    } else if score >= 35.0 {
        "DEGRADED"
    } else {
        "WEAK"
    };
    (score, verdict)
}

fn rtt_stats(samples_ms: &[f64]) -> (f64, f64) {
    if samples_ms.is_empty() {
        return (0.0, 0.0);
    }
    let mean = samples_ms.iter().sum::<f64>() / samples_ms.len() as f64;
    let jitter = if samples_ms.len() < 2 {
        0.0
    } else {
        let diffs: f64 = samples_ms.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        diffs / (samples_ms.len() - 1) as f64
    };
    (mean, jitter)
}

async fn maybe_serve_tcp_bulk(stream: &mut TcpStream) {
    let mut cmd = [0u8; 4];
    if timeout(Duration::from_millis(600), stream.read_exact(&mut cmd))
        .await
        .is_ok()
        && (&cmd == b"BULK" || &cmd == b"BLK4")
    {
        let total = if &cmd == b"BLK4" {
            TCP_BULK_BYTES / 4
        } else {
            TCP_BULK_BYTES
        };
        let chunk = vec![0x5Au8; 64 * 1024];
        let mut sent = 0usize;
        while sent < total {
            let take = (total - sent).min(chunk.len());
            if timeout(Duration::from_secs(6), stream.write_all(&chunk[..take]))
                .await
                .is_err()
            {
                break;
            }
            sent += take;
        }
        let _ = stream.flush().await;
    }
}

async fn measure_tcp_bulk_mbps_sized(stream: &mut TcpStream, cmd: &[u8; 4], total: usize) -> f64 {
    if stream.write_all(cmd).await.is_err() {
        return 0.0;
    }
    let bt0 = Instant::now();
    let mut buf = vec![0u8; 32 * 1024];
    let mut got = 0usize;
    while got < total {
        let want = (total - got).min(buf.len());
        match timeout(Duration::from_secs(6), stream.read(&mut buf[..want])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => got += n,
        }
    }
    if got < 16 * 1024 {
        return 0.0;
    }
    let secs = bt0.elapsed().as_secs_f64().max(1e-4);
    (got as f64 * 8.0) / (secs * 1_000_000.0)
}

async fn measure_tcp_bulk_mbps(stream: &mut TcpStream) -> f64 {
    measure_tcp_bulk_mbps_sized(stream, b"BULK", TCP_BULK_BYTES).await
}

// ============================================================================
// Profile probes: registered profiles with real codecs/parameters but no
// transport::dial path (kcp-fec, quic-stream, masque, media, siphon, chrono,
// ark, wave, phantom). The client wraps an authenticated nonce in the
// profile's own wire framing and the responder unwraps it with the same
// module codec, verifies, and echoes in the same framing. That exercises the
// profile's parameters on the real path; it is NOT a dialable carrier, so
// rows are dialable=false, note-labelled "[profile-probe: <underlying> ...]",
// and can never win or seed intelligence (see is_non_winner_probe).
// ghost stays NOT_TESTED: its desync decoy needs CAP_NET_RAW raw sockets.
// ============================================================================

fn profile_nonce(token: &[u8; 16], name: &str, i: usize) -> [u8; 8] {
    let m = mac16(token, b"profile-nonce", format!("{name}:{i}").as_bytes());
    let mut n = [0u8; 8];
    n.copy_from_slice(&m[..8]);
    n
}

fn profile_payload(token: &[u8; 16], label: &[u8], nonce: &[u8; 8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(24);
    p.extend_from_slice(nonce);
    p.extend_from_slice(&mac16(token, label, nonce));
    p
}

fn profile_payload_ok(token: &[u8; 16], label: &[u8], payload: &[u8]) -> Option<[u8; 8]> {
    if payload.len() != 24 {
        return None;
    }
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&payload[..8]);
    ct_eq(&payload[8..24], &mac16(token, label, &nonce)).then_some(nonce)
}

/// KCP-FEC shards derived from the nonce; the responder must recover shard B
/// from A + parity (B itself never crosses the wire).
fn kcp_fec_shards(nonce: &[u8; 8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let a: Vec<u8> = (0..32).map(|i| nonce[i % 8] ^ (i as u8)).collect();
    let b: Vec<u8> = (0..32)
        .map(|i| nonce[(i + 3) % 8] ^ 0xA5 ^ (i as u8))
        .collect();
    let parity = KcpFecCarrier::build_parity_shard(&[&a, &b]);
    (a, b, parity)
}

fn chrono_hopper(token: &[u8; 16]) -> crate::chrono_hop::ChronoHopper {
    let mut secret = [0u8; 32];
    secret[..16].copy_from_slice(token);
    secret[16..].copy_from_slice(token);
    crate::chrono_hop::ChronoHopper::new().with_secret(secret)
}

/// Client packet for one UDP profile probe round.
fn profile_udp_packet(name: &str, token: &[u8; 16], i: usize) -> Vec<u8> {
    let nonce = profile_nonce(token, name, i);
    match name {
        "kcp-fec" => {
            let (a, _b, parity) = kcp_fec_shards(&nonce);
            let mut body = Vec::with_capacity(72);
            body.extend_from_slice(&nonce);
            body.extend_from_slice(&a);
            body.extend_from_slice(&parity);
            let mut pkt = b"KKCP".to_vec();
            pkt.extend_from_slice(&body);
            pkt.extend_from_slice(&mac16(token, b"kcp-fec", &body));
            pkt
        }
        "quic-stream" => QuicStreamFramer::encode_stream_frame(
            u64::from_be_bytes(profile_nonce(token, "quic-conn", 0)),
            i as u64,
            0,
            true,
            &profile_payload(token, b"quic-stream", &nonce),
        ),
        "masque" => {
            crate::mirage_edge::MasqueCapsule::datagram(profile_payload(token, b"masque", &nonce))
                .encode()
                .unwrap_or_default()
        }
        "media" => {
            let ssrc = u32::from_be_bytes([token[0], token[1], token[2], token[3]]);
            let mut pacer = crate::mirage_edge::MediaPacer::opus(ssrc);
            for _ in 0..i {
                let _ = pacer.next_frame(Vec::new());
            }
            pacer
                .next_frame(profile_payload(token, b"media", &nonce))
                .seal(token)
        }
        "siphon" => crate::siphon::build_siphon_dns_query(
            0x5100u16.wrapping_add(i as u16),
            "kh.test",
            crate::siphon::DnsRecordKind::Txt,
            &profile_payload(token, b"siphon", &nonce),
        )
        .unwrap_or_default(),
        "chrono" => {
            let slot = chrono_hopper(token).current_slot(now_unix());
            let mut body = Vec::with_capacity(16);
            body.extend_from_slice(&slot.token);
            body.extend_from_slice(&nonce);
            let mut pkt = b"KCHR".to_vec();
            pkt.extend_from_slice(&body);
            pkt.extend_from_slice(&mac16(token, b"chrono", &body));
            pkt
        }
        "ark" => {
            let now = now_unix();
            let mut pkt = b"KARK".to_vec();
            pkt.extend_from_slice(&mac16(token, b"ark-id", &nonce));
            pkt.push(200); // priority: SOS-class bundle
            pkt.extend_from_slice(&(now + 300).to_be_bytes());
            pkt.extend_from_slice(&profile_payload(token, b"ark", &nonce));
            pkt
        }
        "wave" => {
            let wave_id = u64::from_be_bytes(profile_nonce(token, "wave-id", i));
            let mut body = Vec::with_capacity(18);
            body.extend_from_slice(&wave_id.to_be_bytes());
            body.push(4); // ttl
            body.push(0); // hop_count
            body.extend_from_slice(&nonce);
            let mut pkt = b"KWAV".to_vec();
            pkt.extend_from_slice(&body);
            pkt.extend_from_slice(&mac16(token, b"wave", &body));
            pkt
        }
        _ => Vec::new(),
    }
}

/// Responder side of the UDP profile probes. Strict MAC/codec checks only;
/// returns None for anything that is not a verified profile packet, so the
/// caller can run this before the carrier handlers.
fn profile_udp_echo(
    pkt: &[u8],
    token: &[u8; 16],
    ark_store: &mut crate::radio_wave::ArkBundleStore,
    wave_router: &mut crate::radio_wave::WaveMeshRouter,
) -> Option<Vec<u8>> {
    if pkt.len() == 4 + 72 + 16 && &pkt[0..4] == b"KKCP" {
        let body = &pkt[4..76];
        if !ct_eq(&pkt[76..92], &mac16(token, b"kcp-fec", body)) {
            return None;
        }
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&body[..8]);
        let (a, b, _parity) = kcp_fec_shards(&nonce);
        if body[8..40] != a[..] {
            return None;
        }
        // Recover the shard that never crossed the wire, from A + parity.
        let recovered =
            KcpFecCarrier::recover_missing_shard(&[&body[8..40]], &body[40..72], 32).ok()?;
        if recovered != b {
            return None;
        }
        let mut rep = b"KKOK".to_vec();
        rep.extend_from_slice(&nonce);
        rep.extend_from_slice(&mac16(token, b"kcp-fec-ok", &nonce));
        return Some(rep);
    }
    if pkt.len() == 4 + 16 + 16 && &pkt[0..4] == b"KCHR" {
        let body = &pkt[4..20];
        if !ct_eq(&pkt[20..36], &mac16(token, b"chrono", body)) {
            return None;
        }
        let slot = chrono_hopper(token).verify_token(&body[..8], now_unix())?;
        let mut tail = Vec::with_capacity(11);
        tail.extend_from_slice(&body[8..16]);
        tail.extend_from_slice(&slot.port.to_be_bytes());
        tail.push(slot.profile_idx);
        let mut rep = b"KCHO".to_vec();
        rep.extend_from_slice(&tail);
        rep.extend_from_slice(&mac16(token, b"chrono-ok", &tail));
        return Some(rep);
    }
    if pkt.len() == 4 + 16 + 1 + 8 + 24 && &pkt[0..4] == b"KARK" {
        let mut id = [0u8; 16];
        id.copy_from_slice(&pkt[4..20]);
        let bundle = crate::radio_wave::ArkBundle {
            id,
            priority: pkt[20],
            created_unix: now_unix(),
            expires_unix: u64::from_be_bytes(pkt[21..29].try_into().ok()?),
            payload: pkt[29..53].to_vec(),
        };
        let nonce = profile_payload_ok(token, b"ark", &bundle.payload)?;
        if id != mac16(token, b"ark-id", &nonce) {
            return None;
        }
        // Real DTN store semantics: dedup + expiry + priority drain.
        if !ark_store.enqueue(bundle, now_unix()) {
            return None;
        }
        let drained = ark_store.drain_window(1, now_unix());
        if drained.len() != 1 || drained[0].id != id {
            return None;
        }
        let mut rep = b"KAOK".to_vec();
        rep.extend_from_slice(&nonce);
        rep.extend_from_slice(&mac16(token, b"ark-ok", &nonce));
        return Some(rep);
    }
    if pkt.len() == 4 + 18 + 16 && &pkt[0..4] == b"KWAV" {
        let body = &pkt[4..22];
        if !ct_eq(&pkt[22..38], &mac16(token, b"wave", body)) {
            return None;
        }
        let wave_pkt = crate::radio_wave::WavePacket {
            wave_id: u64::from_be_bytes(body[..8].try_into().ok()?),
            ttl: body[8],
            hop_count: body[9],
            payload: body[10..18].to_vec(),
        };
        let (_local, fwd) = wave_router.ingest(wave_pkt)?;
        let fwd = fwd?;
        let mut tail = Vec::with_capacity(10);
        tail.extend_from_slice(&fwd.payload);
        tail.push(fwd.ttl);
        tail.push(fwd.hop_count);
        let mut rep = b"KWOK".to_vec();
        rep.extend_from_slice(&tail);
        rep.extend_from_slice(&mac16(token, b"wave-ok", &tail));
        return Some(rep);
    }
    // Siphon: DNS-shaped query carrying a fountain symbol in the qname;
    // answer with a real TXT response like a resolver would.
    if let Some((txid, _kind, symbol)) = crate::siphon::parse_siphon_dns_query(pkt, "kh.test") {
        if let Some(nonce) = profile_payload_ok(token, b"siphon", &symbol) {
            let (_tx, _qname, q_end) = parse_dns_query(pkt)?;
            let txt = profile_payload(token, b"siphon-ok", &nonce);
            return Some(build_dns_txt_response(txid, &pkt[12..q_end], &txt));
        }
        return None;
    }
    // MASQUE CONNECT-UDP capsule framing (no HTTP/3 session: labelled so).
    if let Some((capsule, used)) = crate::mirage_edge::MasqueCapsule::decode(pkt) {
        if used == pkt.len() {
            if let Some(nonce) = profile_payload_ok(token, b"masque", &capsule.payload) {
                return crate::mirage_edge::MasqueCapsule::datagram(profile_payload(
                    token,
                    b"masque-ok",
                    &nonce,
                ))
                .encode();
            }
        }
    }
    // Media SRTP frame (opus pacing parameters, SRTP auth tag).
    if let Some(frame) = crate::mirage_edge::MediaSrtpFrame::open(token, pkt) {
        if let Some(nonce) = profile_payload_ok(token, b"media", &frame.payload) {
            let reply = crate::mirage_edge::MediaSrtpFrame {
                payload_type: frame.payload_type,
                seq: frame.seq.wrapping_add(1),
                timestamp: frame.timestamp.wrapping_add(960),
                ssrc: frame.ssrc,
                payload: profile_payload(token, b"media-ok", &nonce),
            };
            return Some(reply.seal(token));
        }
    }
    // QUIC STREAM frame codec (not a QUIC handshake: labelled so).
    if let Ok((_cid, _sid, _off, _fin, data)) = QuicStreamFramer::decode_stream_frame(pkt) {
        if let Some(nonce) = profile_payload_ok(token, b"quic-stream", data) {
            return Some(QuicStreamFramer::encode_stream_frame(
                u64::from_be_bytes(profile_nonce(token, "quic-conn", 0)),
                _sid,
                0,
                true,
                &profile_payload(token, b"quic-stream-ok", &nonce),
            ));
        }
    }
    None
}

/// Client-side reply check for one UDP profile probe round.
fn profile_udp_reply_ok(name: &str, token: &[u8; 16], i: usize, reply: &[u8]) -> bool {
    let nonce = profile_nonce(token, name, i);
    match name {
        "kcp-fec" => {
            reply.len() == 28
                && &reply[0..4] == b"KKOK"
                && reply[4..12] == nonce
                && ct_eq(&reply[12..28], &mac16(token, b"kcp-fec-ok", &nonce))
        }
        "quic-stream" => {
            QuicStreamFramer::decode_stream_frame(reply).is_ok_and(|(_c, _s, _o, _f, data)| {
                profile_payload_ok(token, b"quic-stream-ok", data) == Some(nonce)
            })
        }
        "masque" => crate::mirage_edge::MasqueCapsule::decode(reply).is_some_and(|(c, used)| {
            used == reply.len()
                && profile_payload_ok(token, b"masque-ok", &c.payload) == Some(nonce)
        }),
        "media" => crate::mirage_edge::MediaSrtpFrame::open(token, reply)
            .is_some_and(|f| profile_payload_ok(token, b"media-ok", &f.payload) == Some(nonce)),
        "siphon" => parse_dns_txt_response(reply, 0x5100u16.wrapping_add(i as u16))
            .is_some_and(|txt| profile_payload_ok(token, b"siphon-ok", &txt) == Some(nonce)),
        "chrono" => {
            reply.len() == 4 + 11 + 16
                && &reply[0..4] == b"KCHO"
                && reply[4..12] == nonce
                && ct_eq(&reply[15..31], &mac16(token, b"chrono-ok", &reply[4..15]))
                && chrono_hopper(token)
                    .ports
                    .contains(&u16::from_be_bytes([reply[12], reply[13]]))
        }
        "ark" => {
            reply.len() == 28
                && &reply[0..4] == b"KAOK"
                && reply[4..12] == nonce
                && ct_eq(&reply[12..28], &mac16(token, b"ark-ok", &nonce))
        }
        "wave" => {
            reply.len() == 4 + 10 + 16
                && &reply[0..4] == b"KWOK"
                && reply[4..12] == nonce
                && reply[12] == 3 // ttl 4 -> 3 after one mesh hop
                && reply[13] == 1 // hop_count 0 -> 1
                && ct_eq(&reply[14..30], &mac16(token, b"wave-ok", &reply[4..14]))
        }
        _ => false,
    }
}

/// Ephemeral Peyvand-Gost relay on the RESPONDER, for pair-test only.
///
/// The relay must live on the responder side: a relay spawned on the entry
/// side would forward plain TCP across the path and the wss/quic/grpc/h2/obfs
/// framing would never be exercised (a relabelled fake). Spawning a process
/// at a peer's request is a real capability, so it is gated hard:
///   * responder env PEYVAND_PAIR_ALLOW_EPHEMERAL_RELAY=1 (default off),
///   * request authenticated with the pair token (KRLY arm),
///   * only the 7 known relay variants, fixed ports base+10..base+16
///     (manager must open those in the firewall),
///   * relay password derived from the pair token, never sent,
///   * child killed after 120 s, temp config removed with it.
/// Returns the relay port, or a KRNO reason code:
/// 0=disabled, 1=peyvand-gost binary missing, 2=relay cert missing,
/// 3=spawn/render failed, 4=unknown variant.
async fn spawn_ephemeral_gost_relay(
    variant: &str,
    base_port: u16,
    token: &[u8; 16],
) -> Result<u16, u8> {
    let idx = crate::gost_engine::PEYVAND_GOST_RELAY_TRANSPORTS
        .iter()
        .position(|t| *t == variant)
        .ok_or(4u8)?;
    if std::env::var("PEYVAND_PAIR_ALLOW_EPHEMERAL_RELAY").as_deref() != Ok("1") {
        return Err(0);
    }
    let bin = crate::gost_transport::find_binary_for_test().ok_or(1u8)?;
    // Every variant except kcp terminates TLS with the deployed relay cert
    // (render_relay_service points at these paths).
    if variant != "peyvand-gost-relay-kcp"
        && (!std::path::Path::new("/etc/peyvand/peyvand-relay-cert.pem").exists()
            || !std::path::Path::new("/etc/peyvand/peyvand-relay-key.pem").exists())
    {
        return Err(2);
    }
    let port = base_port.saturating_add(10 + idx as u16);
    let password = hex(&mac16(token, b"ephemeral-gost-pw", variant.as_bytes()));
    let rendered = crate::gost_engine::render_relay_service(
        variant,
        &format!("0.0.0.0:{port}"),
        "peyvand",
        &password,
        Some("peyvand-pair-ephemeral"),
    )
    .map_err(|_| 3u8)?;
    let tmp_dir = std::env::temp_dir().join(format!(
        "peyvand-pair-ephemeral-{}-{port}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir).map_err(|_| 3u8)?;
    let cfg = tmp_dir.join("relay.yaml");
    std::fs::write(&cfg, rendered).map_err(|_| 3u8)?;
    // Wrap in `timeout 120`: the tokio kill task below dies with the
    // responder process (it exits when the pair session ends), which used to
    // orphan ephemeral relays on base+10..16 forever and break the next
    // run's spawn (port still bound). timeout enforces the cap externally.
    let mut child = std::process::Command::new("timeout")
        .arg("120")
        .arg(&bin)
        .arg("-C")
        .arg(&cfg)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| 3u8)?;
    // Give it a moment to bind; a dead child is a spawn failure, not a pass.
    tokio::time::sleep(Duration::from_millis(700)).await;
    match child.try_wait() {
        Ok(None) => {}
        _ => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(3);
        }
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(120)).await;
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    });
    Ok(port)
}

/// Entry side: ask the responder for an ephemeral relay for `variant`.
/// Only attempted when PEYVAND_PAIR_EPHEMERAL_RELAY=1 on this side too, so a
/// default pair-test never asks a peer to spawn anything.
async fn request_ephemeral_gost_relay(
    addr: SocketAddr,
    token: [u8; 16],
    variant: &str,
) -> Result<u16, String> {
    if std::env::var("PEYVAND_PAIR_EPHEMERAL_RELAY").as_deref() != Ok("1") {
        return Err("ephemeral relay not requested (PEYVAND_PAIR_EPHEMERAL_RELAY unset)".into());
    }
    let nonce = rand_bytes::<16>();
    let mut mac_data = nonce.to_vec();
    mac_data.extend_from_slice(variant.as_bytes());
    let mut pkt = b"KRLY".to_vec();
    pkt.extend_from_slice(&nonce);
    pkt.extend_from_slice(&mac16(&token, b"ephemeral-relay", &mac_data));
    pkt.push(variant.len() as u8);
    pkt.extend_from_slice(variant.as_bytes());
    let mut stream = timeout(TCP_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| "ephemeral relay request connect timeout".to_string())?
        .map_err(|e| format!("ephemeral relay request connect: {e}"))?;
    timeout(TCP_TIMEOUT, stream.write_all(&pkt))
        .await
        .map_err(|_| "ephemeral relay request write timeout".to_string())?
        .map_err(|e| format!("ephemeral relay request write: {e}"))?;
    let mut head = [0u8; 4];
    timeout(TCP_TIMEOUT, stream.read_exact(&mut head))
        .await
        .map_err(|_| {
            "responder did not answer ephemeral relay request (old responder?)".to_string()
        })?
        .map_err(|e| format!("ephemeral relay reply: {e}"))?;
    if &head == b"KRNO" {
        let mut code = [0u8; 1];
        let _ = timeout(TCP_TIMEOUT, stream.read_exact(&mut code)).await;
        return Err(match code[0] {
            0 => "responder has PEYVAND_PAIR_ALLOW_EPHEMERAL_RELAY unset (manager must opt in on the responder)".into(),
            1 => "peyvand-gost binary missing on responder".into(),
            2 => "relay cert /etc/peyvand/peyvand-relay-cert.pem missing on responder (deploy one TLS relay first)".into(),
            4 => "unknown relay variant".into(),
            _ => "ephemeral relay spawn failed on responder".into(),
        });
    }
    if &head != b"KROK" {
        return Err("unexpected ephemeral relay reply".into());
    }
    let mut tail = [0u8; 2 + 16];
    timeout(TCP_TIMEOUT, stream.read_exact(&mut tail))
        .await
        .map_err(|_| "ephemeral relay reply timeout".to_string())?
        .map_err(|e| format!("ephemeral relay reply: {e}"))?;
    let port = u16::from_be_bytes([tail[0], tail[1]]);
    let mut mac_data = nonce.to_vec();
    mac_data.extend_from_slice(&port.to_be_bytes());
    if !ct_eq(
        &tail[2..18],
        &mac16(&token, b"ephemeral-relay-ok", &mac_data),
    ) {
        return Err("ephemeral relay reply not authenticated".into());
    }
    Ok(port)
}

async fn handle_tcp_client(
    mut stream: TcpStream,
    base_port: u16,
    token: [u8; 16],
    done_notify: Arc<Notify>,
    report_slot: Arc<tokio::sync::Mutex<Option<String>>>,
) {
    let _ = stream.set_nodelay(true);
    let mut head = [0u8; 4];
    if timeout(TCP_TIMEOUT, stream.read_exact(&mut head))
        .await
        .is_err()
    {
        return;
    }

    match &head {
        b"KTCP" => {
            let mut body = [0u8; 32];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut body))
                .await
                .is_err()
            {
                return;
            }
            if !ct_eq(&body[16..], &mac16(&token, b"tcp", &body[..16])) {
                return;
            }
            let ack = mac16(&token, b"tcp-ok", &body[..16]);
            let _ = stream.write_all(b"KTOK").await;
            let _ = stream.write_all(&ack).await;
            maybe_serve_tcp_bulk(&mut stream).await;
        }
        b"KKTN" => {
            let mut body = [0u8; 32];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut body))
                .await
                .is_err()
            {
                return;
            }
            if !ct_eq(&body[16..], &mac16(&token, b"ktun", &body[..16])) {
                return;
            }
            let ack = mac16(&token, b"ktun-ok", &body[..16]);
            let _ = stream.write_all(b"KKOK").await;
            let _ = stream.write_all(&ack).await;
            maybe_serve_tcp_bulk(&mut stream).await;
        }
        [0x16, 0x03, _, _] => {
            let mut len_b = [0u8; 2];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut len_b))
                .await
                .is_err()
            {
                return;
            }
            let n = u16::from_be_bytes(len_b) as usize;
            if n < 32 || n > 4096 {
                return;
            }
            let mut body = vec![0u8; n];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut body))
                .await
                .is_err()
            {
                return;
            }
            // SANGAR zero-magic TLS-443 BatonToken (exact 68-byte wire format)
            if n == BATON_WIRE_LEN {
                if let Some(mut bt) = BatonToken::open(&token, &body) {
                    bt.baton_gen = bt.baton_gen.wrapping_add(1);
                    let wire = bt.seal(&token);
                    let mut reply = vec![0x16, 0x03, 0x03, 0x00, BATON_WIRE_LEN as u8];
                    reply.extend_from_slice(&wire);
                    let _ = stream.write_all(&reply).await;
                    maybe_serve_tcp_bulk(&mut stream).await;
                    return;
                }
            }
            let nonce = &body[n - 32..n - 16];
            let tag = &body[n - 16..];
            if !ct_eq(tag, &mac16(&token, b"camo", nonce)) {
                return;
            }
            let mut reply = vec![0x16, 0x03, 0x03, 0x00, 0x10];
            reply.extend_from_slice(&mac16(&token, b"camo-ok", nonce));
            let _ = stream.write_all(&reply).await;
            maybe_serve_tcp_bulk(&mut stream).await;
        }
        b"GET " => {
            let mut req = Vec::with_capacity(512);
            req.extend_from_slice(&head);
            let mut tmp = [0u8; 512];
            let deadline = Instant::now() + TCP_TIMEOUT;
            while Instant::now() < deadline && req.len() < 2048 {
                let Ok(Ok(n)) = timeout(Duration::from_millis(800), stream.read(&mut tmp)).await
                else {
                    break;
                };
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&tmp[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&req);
            let Some(line) = text.lines().find(|l| l.starts_with("X-Peyvand-Auth:")) else {
                return;
            };
            let auth = line.trim_start_matches("X-Peyvand-Auth:").trim();
            let Ok(raw_auth) = unhex(auth) else { return };
            if raw_auth.len() != 32
                || !ct_eq(&raw_auth[16..], &mac16(&token, b"ws", &raw_auth[..16]))
            {
                return;
            }
            let ack = hex(&mac16(&token, b"ws-ok", &raw_auth[..16]));
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Peyvand-Ack: {ack}\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            maybe_serve_tcp_bulk(&mut stream).await;
        }
        b"KSMG" => {
            let mut lb = [0u8; 2];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut lb))
                .await
                .is_err()
            {
                return;
            }
            let n = u16::from_be_bytes(lb) as usize;
            if n < 32 || n > 4096 {
                return;
            }
            let mut buf = vec![0u8; n];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut buf))
                .await
                .is_err()
            {
                return;
            }
            let shaper = EntropyBudgetShaper::new(5.5, 128);
            let Some(inner) = shaper.unshape(&buf) else {
                return;
            };
            if inner.len() < 32 {
                return;
            }
            let nonce = &inner[..16];
            let tag = &inner[inner.len() - 16..];
            if !ct_eq(tag, &mac16(&token, b"simorgh", nonce)) {
                return;
            }
            let ack = mac16(&token, b"simorgh-ok", nonce);
            let _ = stream.write_all(b"KSOK").await;
            let _ = stream.write_all(&ack).await;
            maybe_serve_tcp_bulk(&mut stream).await;
        }
        // Phantom-split profile probe: real SplitFrame + split-token verify,
        // echoed as a Downlink frame on the same connection (labelled: true
        // asymmetric up/down exits are not exercised by one pair link).
        b"KPHN" => {
            let mut lb = [0u8; 2];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut lb))
                .await
                .is_err()
            {
                return;
            }
            let n = u16::from_be_bytes(lb) as usize;
            if n == 0 || n > 4096 {
                return;
            }
            let mut buf = vec![0u8; n];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut buf))
                .await
                .is_err()
            {
                return;
            }
            let Some(frame) = crate::phantom_split::SplitFrame::decode(&buf) else {
                return;
            };
            if frame.dir != crate::phantom_split::SplitDir::Uplink
                || !crate::phantom_split::verify_split_token(&token, 0x5041_4952, 1, &frame.token)
            {
                return;
            }
            let Some(nonce) = profile_payload_ok(&token, b"phantom", &frame.payload) else {
                return;
            };
            let reply = crate::phantom_split::SplitFrame {
                dir: crate::phantom_split::SplitDir::Downlink,
                token: frame.token,
                seq: frame.seq,
                payload: profile_payload(&token, b"phantom-ok", &nonce),
            };
            let Some(wire) = reply.encode() else { return };
            let mut pkt = b"KPHO".to_vec();
            pkt.extend_from_slice(&(wire.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&wire);
            let _ = stream.write_all(&pkt).await;
        }
        // Ephemeral Peyvand-Gost relay request (opt-in both sides, see
        // spawn_ephemeral_gost_relay). Default: KRNO, nothing spawned.
        b"KRLY" => {
            let mut hdr = [0u8; 16 + 16 + 1];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut hdr))
                .await
                .is_err()
            {
                return;
            }
            let vlen = hdr[32] as usize;
            if vlen == 0 || vlen > 40 {
                return;
            }
            let mut vbuf = vec![0u8; vlen];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut vbuf))
                .await
                .is_err()
            {
                return;
            }
            let Ok(variant) = std::str::from_utf8(&vbuf) else {
                return;
            };
            let mut mac_data = hdr[..16].to_vec();
            mac_data.extend_from_slice(variant.as_bytes());
            if !ct_eq(&hdr[16..32], &mac16(&token, b"ephemeral-relay", &mac_data)) {
                return;
            }
            match spawn_ephemeral_gost_relay(variant, base_port, &token).await {
                Ok(port) => {
                    let mut tail = hdr[..16].to_vec();
                    tail.extend_from_slice(&port.to_be_bytes());
                    let mut pkt = b"KROK".to_vec();
                    pkt.extend_from_slice(&port.to_be_bytes());
                    pkt.extend_from_slice(&mac16(&token, b"ephemeral-relay-ok", &tail));
                    let _ = stream.write_all(&pkt).await;
                }
                Err(code) => {
                    let _ = stream.write_all(b"KRNO").await;
                    let _ = stream.write_all(&[code]).await;
                }
            }
        }
        b"KREP" => {
            let mut hdr = [0u8; 20];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut hdr))
                .await
                .is_err()
            {
                return;
            }
            let rlen = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            if rlen == 0 || rlen > 131_072 {
                return;
            }
            let mut body = vec![0u8; rlen];
            if timeout(TCP_TIMEOUT, stream.read_exact(&mut body))
                .await
                .is_err()
            {
                return;
            }
            if !ct_eq(&hdr[4..20], &mac16(&token, b"report", &body)) {
                return;
            }
            *report_slot.lock().await = Some(String::from_utf8_lossy(&body).to_string());
            let _ = stream.write_all(b"KRAC").await;
            done_notify.notify_one();
        }
        _ => {}
    }
}

async fn run_udp_responder(sock: Arc<UdpSocket>, token: [u8; 16], stop: Arc<Notify>) {
    let b_keys = BaranKeys::new(&token);
    let k_rx = KavirKeys::derive(&token, false);
    let k_tx = KavirKeys::derive(&token, true);
    let ring = EpochKeyRing::from_secret(&token);
    let pf_quic = PolyFrame::new(CoverHeaderMode::QuicShort, ring.cover_cid(77, 1));
    let pf_stun = PolyFrame::new(CoverHeaderMode::StunLike, ring.cover_cid(77, 1));
    let chirp = ChirpCodec::new(&token);
    let beacon = BeaconDnsCodec::new(&token, "kh.test").ok();
    let mut morph_hint = false;
    let mut ark_store = crate::radio_wave::ArkBundleStore::new(64, 256 * 1024);
    let mut wave_router = crate::radio_wave::WaveMeshRouter::new(256);
    let mut buf = vec![0u8; 2048];

    loop {
        let recv = tokio::select! {
            _ = stop.notified() => break,
            r = sock.recv_from(&mut buf) => r,
        };
        let Ok((n, src)) = recv else { continue };
        let pkt = &buf[..n];

        // Profile probes (kcp-fec/quic-stream/masque/media/siphon/chrono/
        // ark/wave): codec framing verified with the pair token, echoed in
        // the same framing. Strict MAC checks, so carrier packets fall through.
        if let Some(reply) = profile_udp_echo(pkt, &token, &mut ark_store, &mut wave_router) {
            let _ = sock.send_to(&reply, src).await;
            continue;
        }

        if n == 30 && (&pkt[0..4] == b"KUDP" || &pkt[0..4] == b"KFHS") {
            let lbl = &pkt[0..4];
            if ct_eq(&pkt[14..30], &mac16(&token, lbl, &pkt[4..14])) {
                let mut rep = Vec::with_capacity(30);
                rep.extend_from_slice(lbl);
                rep.extend_from_slice(&pkt[4..14]);
                rep.extend_from_slice(&mac16(&token, b"udp-ok", &pkt[4..14]));
                let _ = sock.send_to(&rep, src).await;
            }
            continue;
        }
        // PMTU small/large probe (echoes exact same packet size to detect MTU blackholes)
        if n >= 32 && &pkt[0..4] == b"KPMT" {
            let body = &pkt[4..n - 16];
            if ct_eq(&pkt[n - 16..], &mac16(&token, b"pmtu", body)) {
                let mut rep = Vec::with_capacity(n);
                rep.extend_from_slice(b"KPMO");
                rep.extend_from_slice(body);
                rep.extend_from_slice(&mac16(&token, b"pmtu-ok", body));
                let _ = sock.send_to(&rep, src).await;
            }
            continue;
        }
        // ZALZAL multi-lane entropy-exempt cover packet
        if n >= 48 && &pkt[0..17] == ZALZAL_COVER_PREFIX && &pkt[17..21] == b"KZLZ" {
            let body = &pkt[21..n - 16];
            if ct_eq(&pkt[n - 16..], &mac16(&token, b"zalzal", body)) {
                let mut rep = Vec::with_capacity(n);
                rep.extend_from_slice(ZALZAL_COVER_PREFIX);
                rep.extend_from_slice(b"KZOK");
                rep.extend_from_slice(body);
                rep.extend_from_slice(&mac16(&token, b"zalzal-ok", body));
                let _ = sock.send_to(&rep, src).await;
            }
            continue;
        }
        // SHABNAM 0-RTT stateless rotating QUIC / RTP / DNS cloak
        let shabnam_hdr: Option<&[u8]> =
            if n >= 37 && &pkt[0..9] == SHABNAM_QUIC_HDR && &pkt[9..13] == b"KSHB" {
                Some(SHABNAM_QUIC_HDR)
            } else if n >= 40 && &pkt[0..12] == SHABNAM_RTP_HDR && &pkt[12..16] == b"KSHB" {
                Some(SHABNAM_RTP_HDR)
            } else if n >= 40 && &pkt[0..12] == SHABNAM_DNS_HDR && &pkt[12..16] == b"KSHB" {
                Some(SHABNAM_DNS_HDR)
            } else {
                None
            };
        if let Some(hdr_p) = shabnam_hdr {
            let off = hdr_p.len() + 4;
            let body = &pkt[off..n - 16];
            if ct_eq(&pkt[n - 16..], &mac16(&token, b"shabnam", body)) {
                let mut rep = Vec::with_capacity(n);
                rep.extend_from_slice(hdr_p);
                rep.extend_from_slice(b"KSOK");
                rep.extend_from_slice(body);
                rep.extend_from_slice(&mac16(&token, b"shabnam-ok", body));
                let _ = sock.send_to(&rep, src).await;
            }
            continue;
        }
        if n > 20 && &pkt[0..4] == b"KFNT" {
            if ct_eq(&pkt[4..20], &mac16(&token, b"fnt", &pkt[20..])) {
                if let Some(dp) = fountain::parse_data(&pkt[20..]) {
                    let mut rep = Vec::with_capacity(24);
                    rep.extend_from_slice(b"KFOK");
                    rep.extend_from_slice(&dp.gen.to_be_bytes());
                    rep.extend_from_slice(&mac16(&token, b"fnt-ok", &dp.gen.to_be_bytes()));
                    let _ = sock.send_to(&rep, src).await;
                }
            }
            continue;
        }
        if n > 8 && &pkt[0..4] == b"KBCN" {
            if let (Some(bc), Ok(q)) = (&beacon, std::str::from_utf8(&pkt[4..])) {
                if let Some((seq, payload)) = bc.decode_qname(q) {
                    if let Ok(reply_q) = bc.encode_qname(seq, &payload) {
                        let mut rep = Vec::with_capacity(4 + reply_q.len());
                        rep.extend_from_slice(b"KBOK");
                        rep.extend_from_slice(reply_q.as_bytes());
                        let _ = sock.send_to(&rep, src).await;
                    }
                }
            }
            continue;
        }
        // BADSABA real RFC 1035 binary DNS TXT query/response
        if let Some((txid, qname, q_end)) = parse_dns_query(pkt) {
            if let Some(bc) = &beacon {
                if let Some((seq, payload)) = bc.decode_qname(&qname) {
                    if let Ok(reply_q) = bc.encode_qname(seq, &payload) {
                        let resp =
                            build_dns_txt_response(txid, &pkt[12..q_end], reply_q.as_bytes());
                        let _ = sock.send_to(&resp, src).await;
                    }
                    continue;
                }
            }
        }
        // Covert-Pulse (<96B) ultra-tiny blackout control-plane frame
        if (20..=96).contains(&n) {
            let mut pe = PulseEngine::new();
            if let Some(dec) = pe.ingest(pkt) {
                let p = dec.payload.as_slice();
                if p.len() == 12 && ct_eq(&p[4..12], &mac16(&token, b"pulse", &p[0..4])[..8]) {
                    let mut reply_body = [0u8; 12];
                    reply_body[0..4].copy_from_slice(&p[0..4]);
                    reply_body[4..12].copy_from_slice(&mac16(&token, b"pulse-ok", &p[0..4])[..8]);
                    let seq = u32::from_be_bytes([p[0], p[1], p[2], p[3]]).wrapping_add(1000);
                    if let Some(wire) = pe.emit(PulseOp::Heartbeat, seq, &reply_body) {
                        let _ = sock.send_to(&wire, src).await;
                    }
                    continue;
                }
            }
        }
        if let Some((seq, _sf, plain)) = chirp.despread_one(pkt) {
            if let Ok(mut replies) = chirp.spread(seq, 1, &plain) {
                if let Some(r) = replies.pop() {
                    let _ = sock.send_to(&r, src).await;
                }
            }
            continue;
        }
        if let Some(inner) = pf_quic.unwrap(pkt).or_else(|| pf_stun.unwrap(pkt)) {
            if inner.len() == 24 && ct_eq(&inner[8..24], &mac16(&token, b"sarab", &inner[..8])) {
                let mut body = Vec::with_capacity(24);
                body.extend_from_slice(&inner[..8]);
                body.extend_from_slice(&mac16(&token, b"sarab-ok", &inner[..8]));
                let wire = if pf_quic.unwrap(pkt).is_some() {
                    pf_quic.wrap(&body)
                } else {
                    pf_stun.wrap(&body)
                };
                let _ = sock.send_to(&wire, src).await;
                continue;
            }
        }
        if let Some((meta, sym)) = baran::open(&b_keys, pkt) {
            let reply = baran::seal(&b_keys, &meta, &sym, 0);
            let _ = sock.send_to(&reply, src).await;
            continue;
        }
        if let Some(frame) = kavir::open_frame(&k_rx, pkt) {
            let reply = kavir::seal_frame(&k_tx, &frame);
            let _ = sock.send_to(&reply, src).await;
            continue;
        }
        if let Some((hdr, payload)) = sbsx::open_wire_with_hint(&token, pkt, &mut morph_hint) {
            let sealed = sbsx::seal_frame(&token, &hdr, &payload, 0);
            let wire = if morph_hint {
                let p = morph::derive_profile(&token, 1, morph::Family::Quic);
                morph::wrap_in_place(&token, sealed, &p, 0)
            } else {
                sealed
            };
            let _ = sock.send_to(&wire, src).await;
            continue;
        }
    }
}

pub async fn run_pair_server(
    bind_ip: &str,
    public_ip: &str,
    base_port: u16,
    role: &str,
    max_wait: Duration,
    print_banner: bool,
) -> Result<(PairLink, Option<String>)> {
    let tcp_listener = TcpListener::bind((bind_ip, base_port))
        .await
        .with_context(|| format!("bind pair-test TCP {bind_ip}:{base_port}"))?;
    let actual_base = tcp_listener.local_addr()?.port();
    let link = PairLink::generate(public_ip, actual_base, role);

    let mut udp_socks = Vec::with_capacity(4);
    for off in 1..=4u16 {
        let s = UdpSocket::bind((bind_ip, actual_base.saturating_add(off)))
            .await
            .with_context(|| format!("bind pair-test UDP {bind_ip}:{}", actual_base + off))?;
        udp_socks.push(Arc::new(s));
    }

    let stop = Arc::new(Notify::new());
    let done = Arc::new(Notify::new());
    let report_slot: Arc<tokio::sync::Mutex<Option<String>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    let mut handles = Vec::new();
    for s in udp_socks {
        let st = stop.clone();
        let tok = link.token;
        handles.push(tokio::spawn(
            async move { run_udp_responder(s, tok, st).await },
        ));
    }

    if print_banner {
        let uri = link.to_uri();
        println!("\n========================================================================================");
        println!(
            "  PEYVAND 2-SERVER FULL-MATRIX CONNECTION TEST — RESPONDER READY ({})",
            role.to_uppercase()
        );
        println!("  Listening on TCP {} + UDP {}..{}  (All registered Daily + Anti-DPI + Wartime/DNS Protocols)", actual_base, actual_base + 1, actual_base + 4);
        println!("========================================================================================");
        println!("  Copy & paste ONE of the commands below on your OTHER server:\n");
        println!("  1) Interactive Manager (Full registered-protocol matrix + 1-click Auto-Setup / Wartime lock):");
        println!("     peyvand-manager conntest join \"{uri}\"\n");
        println!("  2) Direct CLI (Full / Quick / Wartime-DNS sweep):");
        println!("     peyvand pair-test client \"{uri}\"");
        println!("     peyvand pair-test client \"{uri}\" --mode wartime\n");
        println!(
            "  Waiting up to {}s for peer matrix report...",
            max_wait.as_secs()
        );
        println!("========================================================================================\n");
    }

    let accept_loop = async {
        loop {
            tokio::select! {
                _ = done.notified() => break,
                res = tcp_listener.accept() => {
                    if let Ok((stream, _)) = res {
                        let tok = link.token;
                        let dn = done.clone();
                        let rs = report_slot.clone();
                        tokio::spawn(async move {
                            handle_tcp_client(stream, actual_base, tok, dn, rs).await;
                        });
                    }
                }
            }
        }
    };
    let _ = timeout(max_wait, accept_loop).await;
    stop.notify_waiters();
    for h in handles {
        h.abort();
    }
    let received_report = report_slot.lock().await.clone();
    if print_banner {
        if let Some(ref rep) = received_report {
            println!("{rep}");
        } else {
            println!("[pair-test] timed out waiting for peer report.");
        }
    }
    Ok((link, received_report))
}

async fn resolve_target(host: &str, port: u16) -> Result<SocketAddr> {
    tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}:{port}"))?
        .next()
        .context("no resolved IP address")
}

/// A method that WAS probed and failed. Verdict is BLOCKED (not NOT_TESTED):
/// conflating the two hid real filtering behind "not tested" rows.
fn blocked_result(
    name: &str,
    family_key: &str,
    tier: &'static str,
    dialable: bool,
    note: String,
) -> ProtoProbeResult {
    ProtoProbeResult {
        name: name.into(),
        family: transport_family(family_key),
        tier,
        dialable,
        reachable: false,
        sent: 1,
        received: 0,
        loss_pct: 100.0,
        rtt_ms: 0.0,
        jitter_ms: 0.0,
        throughput_mbps: 0.0,
        score: 0.0,
        verdict: "BLOCKED",
        note,
    }
}

/// A method that could not be probed in this run at all (missing relay,
/// IPv4-only link, local setup limit). `note` must say why and how to test it.
fn not_tested_result(
    name: &str,
    family_key: &str,
    tier: &'static str,
    dialable: bool,
    note: String,
) -> ProtoProbeResult {
    ProtoProbeResult {
        name: name.into(),
        family: transport_family(family_key),
        tier,
        dialable,
        reachable: false,
        sent: 0,
        received: 0,
        loss_pct: 0.0,
        rtt_ms: 0.0,
        jitter_ms: 0.0,
        throughput_mbps: 0.0,
        score: 0.0,
        verdict: "NOT_TESTED",
        note,
    }
}

async fn free_tcp_port() -> Option<u16> {
    let l = TcpListener::bind("127.0.0.1:0").await.ok()?;
    Some(l.local_addr().ok()?.port())
}

/// Real bidirectional latency / jitter / loss / throughput / stability probe for any
/// `BoxRw` transport. `connect` must return an established transport stream; `server`
/// is spawned separately by each carrier wrapper.
async fn probe_boxrw_echo<F, Fut>(
    name: &str,
    family_key: &str,
    tier: &'static str,
    note_ok: &str,
    uri: String,
    secret: Vec<u8>,
    connect: F,
) -> ProtoProbeResult
where
    F: Fn(String, Vec<u8>, Duration) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<crate::util::BoxRw>> + Send,
{
    const ROUNDS: usize = 8;
    const PAYLOAD_LEN: usize = 2048;
    let t_all = Instant::now();
    let conn = match timeout(
        Duration::from_secs(8),
        connect(uri.clone(), secret, Duration::from_secs(5)),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return blocked_result(name, family_key, tier, true, format!("connect: {e}")),
        Err(_) => return blocked_result(name, family_key, tier, true, "connect timeout".into()),
    };
    let mut stream = conn;
    let mut rtts = Vec::with_capacity(ROUNDS);
    let mut ok = 0usize;
    let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();
    let mut reply = vec![0u8; PAYLOAD_LEN];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let sent = timeout(Duration::from_secs(5), stream.write_all(&payload))
            .await
            .is_ok_and(|r| r.is_ok());
        if !sent {
            break;
        }
        match timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await {
            Ok(Ok(_n)) if reply == payload => {
                rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                ok += 1;
            }
            _ => break,
        }
    }
    let elapsed = t_all.elapsed().as_secs_f64().max(1e-4);
    let loss = 100.0 * (1.0 - ok as f64 / ROUNDS as f64);
    let (rtt, jit) = rtt_stats(&rtts);
    let mbps = if ok > 0 {
        (ok * PAYLOAD_LEN * 2 * 8) as f64 / (elapsed * 1_000_000.0)
    } else {
        0.0
    };
    let (score, _verdict) = compute_proto_score(ok > 0, loss, rtt, jit, mbps, 0.0);
    ProtoProbeResult {
        name: name.into(),
        family: transport_family(family_key),
        tier,
        dialable: true,
        reachable: ok > 0,
        sent: ROUNDS,
        received: ok,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: mbps,
        score,
        // This probe only ever talks to a listener on this host: label it LOOPBACK
        // so it can never be crowned winner/failover on its ~1 ms echo RTT.
        verdict: if ok > 0 { "LOOPBACK" } else { "BLOCKED" },
        note: if ok > 0 {
            format!("[loopback-only: local echo, NOT measured on the real path, never a winner] {note_ok}")
        } else {
            "no full round trips; check listener + credentials".into()
        },
    }
}

async fn probe_sadaf() -> ProtoProbeResult {
    let name = "sadaf";
    let Some(port) = free_tcp_port().await else {
        return not_tested_result(
            name,
            name,
            "HARSH",
            true,
            "could not allocate a local test port on this server; re-run the test".into(),
        );
    };
    let addr = format!("127.0.0.1:{port}");
    let secret = b"peyvand-pair-sadaf-test".to_vec();
    let listener = match crate::sadaf::SadafCarrierListener::bind(&addr, secret.clone()).await {
        Ok(l) => l,
        Err(e) => {
            return not_tested_result(
                name,
                name,
                "HARSH",
                true,
                format!(
                "local test listener failed on this server ({e}); method itself was not exercised"
            ),
            )
        }
    };
    let server = tokio::spawn(async move {
        let Some((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 2048];
        for _ in 0..8 {
            if stream.read_exact(&mut buf).await.is_err() {
                break;
            }
            if stream.write_all(&buf).await.is_err() {
                break;
            }
        }
    });
    let out = probe_boxrw_echo(
        name,
        name,
        "HARSH",
        "SRTP/DTLS media-cover loopback + full-duplex; remote tested when listener configured",
        format!("sadaf://{addr}"),
        secret,
        |a, k, t| async move { crate::sadaf::connect(&a, &k, t).await },
    )
    .await;
    server.abort();
    out
}

async fn probe_nafas() -> ProtoProbeResult {
    let name = "nafas";
    let listener = match crate::nafas::NafasCarrierListener::bind(
        "127.0.0.1:0",
        b"peyvand-pair-nafas-test".to_vec(),
    )
    .await
    {
        Ok(l) => l,
        Err(e) => {
            return not_tested_result(
                name,
                name,
                "HARSH",
                true,
                format!(
                "local test listener failed on this server ({e}); method itself was not exercised"
            ),
            )
        }
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => {
            return not_tested_result(
                name,
                name,
                "HARSH",
                true,
                format!(
                "local test listener failed on this server ({e}); method itself was not exercised"
            ),
            )
        }
    };
    let server = tokio::spawn(async move {
        let Some((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 2048];
        for _ in 0..8 {
            if stream.read_exact(&mut buf).await.is_err() {
                break;
            }
            if stream.write_all(&buf).await.is_err() {
                break;
            }
        }
    });
    let out = probe_boxrw_echo(
        name,
        name,
        "HARSH",
        "QUIC H3 frame-paced loopback + FEC; remote tested when listener configured",
        format!("nafas://{addr}"),
        b"peyvand-pair-nafas-test".to_vec(),
        |a, k, t| async move { crate::nafas::connect(&a, &k, t).await },
    )
    .await;
    server.abort();
    out
}

async fn probe_tufan() -> ProtoProbeResult {
    let name = "tufan";
    let secret = b"peyvand-pair-tufan-test".to_vec();
    let listener =
        match crate::tufan::TufanCarrierListener::bind("127.0.0.1:0", secret.clone()).await {
            Ok(l) => l,
            Err(e) => {
                return not_tested_result(
                    name,
                    name,
                    "HARSH",
                    true,
                    format!(
                "local test listener failed on this server ({e}); method itself was not exercised"
            ),
                )
            }
        };
    let addr = listener.local_addr();
    let server = tokio::spawn(async move {
        let mut listener = listener;
        let Some((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 2048];
        for _ in 0..8 {
            if stream.read_exact(&mut buf).await.is_err() {
                break;
            }
            if stream.write_all(&buf).await.is_err() {
                break;
            }
        }
    });
    let out = probe_boxrw_echo(
        name,
        name,
        "HARSH",
        "entangled multi-leg loopback + bonding; remote tested when listener configured",
        format!("tufan://{addr}"),
        secret,
        |a, k, t| async move { crate::tufan::connect(&a, &k, t).await },
    )
    .await;
    server.abort();
    out
}

async fn probe_peygham() -> ProtoProbeResult {
    let name = "peygham";
    let Some(port) = free_tcp_port().await else {
        return not_tested_result(
            name,
            name,
            "WARTIME",
            true,
            "could not allocate a local test port on this server; re-run the test".into(),
        );
    };
    let addr = format!("127.0.0.1:{port}");
    let secret = b"peyvand-pair-peygham-test".to_vec();
    let listener = match crate::peygham::PeyghamCarrierListener::bind(&addr, secret.clone()).await {
        Ok(l) => l,
        Err(e) => {
            return not_tested_result(
                name,
                name,
                "WARTIME",
                true,
                format!(
                "local test listener failed on this server ({e}); method itself was not exercised"
            ),
            )
        }
    };
    let server = tokio::spawn(async move {
        let Some((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 2048];
        for _ in 0..8 {
            if stream.read_exact(&mut buf).await.is_err() {
                break;
            }
            if stream.write_all(&buf).await.is_err() {
                break;
            }
        }
    });
    let out = probe_boxrw_echo(
        name, name, "WARTIME", "CDN/H2/DoH-fragmented loopback + polymorphic padding; remote tested when listener configured",
        format!("peygham://{addr}"), secret,
        |a, k, t| async move { crate::peygham::connect(&a, &k, t).await },
    ).await;
    server.abort();
    out
}

async fn probe_tcp_variant(
    addr: SocketAddr,
    token: [u8; 16],
    name: &'static str,
    family_key: &'static str,
    tier: &'static str,
    dialable: bool,
    note_ok: &'static str,
) -> ProtoProbeResult {
    let mut r = probe_tcp_raw(addr, token).await;
    r.name = name.into();
    r.family = transport_family(family_key);
    r.tier = tier;
    r.dialable = dialable;
    if r.reachable {
        r.note = note_ok.into();
    }
    r
}

async fn probe_spoof(addr: SocketAddr, token: [u8; 16]) -> ProtoProbeResult {
    probe_tcp_variant(
        addr,
        token,
        "spoof",
        "spoof",
        "HARSH",
        true,
        "TCP echo reachable; external spoof/WireGuard relay required for full carrier",
    )
    .await
}

async fn probe_gost(addr: SocketAddr, token: [u8; 16]) -> ProtoProbeResult {
    let name = "gost";
    let relay = std::env::var("PEYVAND_GOST_TEST_RELAY")
        .ok()
        .or_else(|| {
            std::env::var("PEYVAND_GOST_RELAY_ADDRS")
                .ok()
                .and_then(|v| {
                    v.split(|c| c == ',' || c == ' ')
                        .find(|s| !s.is_empty())
                        .map(|s| s.to_string())
                })
        })
        .unwrap_or_default();
    if relay.is_empty() {
        return not_tested_result(name, name, "HARSH", true, not_tested_reason("gost", true));
    }
    let target = std::env::var("PEYVAND_GOST_TEST_TARGET").unwrap_or_else(|_| addr.to_string());
    let uri = if relay.contains("://") {
        let sep = if relay.contains('?') { '&' } else { '?' };
        format!("{relay}{sep}target={target}")
    } else {
        format!("gost://{relay}?target={target}")
    };
    probe_gost_uri(name, &uri, token).await
}

/// Real relay probe: fresh relay connection per authenticated echo (the pair
/// responder answers exactly one KTCP per connection, so reusing one stream
/// for 3 echoes fabricated 67% loss on a healthy relay).
async fn probe_gost_uri(name: &str, uri: &str, token: [u8; 16]) -> ProtoProbeResult {
    let family = transport_family(name);
    let mut rtts = Vec::new();
    let mut ok = 0usize;
    let mut err_note = String::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        // Configured relays derive their password from the camo secret
        // (entry dial path), not the pair token; ephemeral relays carry
        // ?token= explicitly. Honour PEYVAND_CAMO_SECRET when present so
        // a CLI pair-test against a deployed relay authenticates.
        let gost_secret: Vec<u8> = std::env::var("PEYVAND_CAMO_SECRET")
            .ok()
            .and_then(|h| crate::util::unhex(h.trim()).ok())
            .filter(|b| b.len() >= 16)
            .unwrap_or_else(|| token.to_vec());
        let dial = async {
            if uri.starts_with("gost://") {
                crate::gost_transport::connect_gost(uri, &gost_secret, Duration::from_secs(5)).await
            } else {
                crate::gost_transport::connect(uri, &gost_secret, Duration::from_secs(5)).await
            }
        };
        let mut stream = match timeout(Duration::from_secs(8), dial).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                err_note = format!("gost connect: {e}");
                break;
            }
            Err(_) => {
                err_note = "gost connect timeout".into();
                break;
            }
        };
        let nonce = rand_bytes::<16>();
        let tag = mac16(&token, b"tcp", &nonce);
        let mut req = Vec::with_capacity(36);
        req.extend_from_slice(b"KTCP");
        req.extend_from_slice(&nonce);
        req.extend_from_slice(&tag);
        if timeout(TCP_TIMEOUT, stream.write_all(&req)).await.is_err() {
            err_note = "write blocked".into();
            break;
        }
        let mut rep = [0u8; 20];
        match timeout(TCP_TIMEOUT, stream.read_exact(&mut rep)).await {
            Ok(Ok(_n))
                if &rep[0..4] == b"KTOK"
                    && ct_eq(&rep[4..20], &mac16(&token, b"tcp-ok", &nonce)) =>
            {
                rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                ok += 1;
            }
            _ => {
                err_note = "no authenticated echo through Gost relay (check relay token: PEYVAND_GOST_TOKEN or PEYVAND_CAMO_SECRET must match the deployed relay)".into();
                break;
            }
        }
    }
    if ok == 0 {
        return blocked_result(name, name, "HARSH", true, err_note);
    }
    let loss = 100.0 * (1.0 - ok as f64 / 3.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(ok > 0, loss, rtt, jit, 0.0, 4.0);
    ProtoProbeResult {
        name: name.into(),
        family,
        tier: "HARSH",
        dialable: true,
        reachable: ok > 0,
        sent: 3,
        received: ok,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: 0.0,
        score,
        verdict,
        note: if ok > 0 {
            "Gost relay + target authenticated echo OK".into()
        } else if err_note.is_empty() {
            "Gost relay/target blocked".into()
        } else {
            err_note
        },
    }
}

/// Finds a configured relay URI for `transport` in a space/comma separated env list.
fn relay_uri_from_env(env_key: &str, transport: &str) -> Option<String> {
    relay_uri_from_list(&std::env::var(env_key).ok()?, transport)
}

fn relay_uri_from_list(raw: &str, transport: &str) -> Option<String> {
    let prefix = format!("{transport}://");
    raw.split(|c| c == ',' || c == ' ')
        .map(|x| x.trim())
        .find(|x| x.starts_with(&prefix))
        .map(|x| x.to_string())
}

/// Host:port part of a relay URI (`scheme://[v6]:port?query` -> `[v6]:port`).
fn uri_host_port(uri: &str) -> Option<String> {
    let rest = uri.split_once("://")?.1;
    let host_port = rest.split(['/', '?']).next()?.trim();
    if host_port.is_empty() {
        None
    } else {
        Some(host_port.to_string())
    }
}

/// Honest relay-method probe. Previously every Peyvand-Gost-relay and FRP row
/// was a plain TCP echo to the pair responder relabelled as that relay method,
/// so all 14 "passed" whenever TCP passed, deployed or not. Now: with a
/// configured relay endpoint we probe that endpoint; without one the row is
/// NOT_TESTED with the exact reason and how to enable it.
async fn probe_relay_method(
    transport: &'static str,
    env_key: &str,
    addr: SocketAddr,
    token: [u8; 16],
) -> ProtoProbeResult {
    if let Some(uri) = relay_uri_from_env(env_key, transport) {
        return probe_relay_method_uri(transport, &uri, env_key, addr, token).await;
    }
    // No deployed relay: optionally ask the responder to spawn an ephemeral
    // one (opt-in env on BOTH sides; see spawn_ephemeral_gost_relay). FRP has
    // no ephemeral path (frps+frpc+token on both sides), so it stays honest.
    if crate::gost_engine::is_peyvand_gost_relay(transport) {
        match request_ephemeral_gost_relay(addr, token, transport).await {
            Ok(port) => {
                let host = if addr.is_ipv6() {
                    format!("[{}]", addr.ip())
                } else {
                    addr.ip().to_string()
                };
                let password = hex(&mac16(&token, b"ephemeral-gost-pw", transport.as_bytes()));
                let uri = format!(
                    "{transport}://{host}:{port}?target={addr}&username=peyvand&token={password}"
                );
                let mut r = probe_gost_uri(transport, &uri, token).await;
                if r.reachable {
                    r.note = format!(
                        "ephemeral relay spawned by responder on :{port} for this test (auto-killed <=120s); {}",
                        r.note
                    );
                }
                return r;
            }
            Err(why) => {
                if std::env::var("PEYVAND_PAIR_EPHEMERAL_RELAY").as_deref() == Ok("1") {
                    return not_tested_result(
                        transport,
                        transport,
                        "HARSH",
                        true,
                        format!(
                            "{}; ephemeral attempt: {why}",
                            not_tested_reason(transport, true)
                        ),
                    );
                }
            }
        }
    }
    not_tested_result(
        transport,
        transport,
        "HARSH",
        true,
        not_tested_reason(transport, true),
    )
}

async fn probe_relay_method_uri(
    transport: &str,
    uri: &str,
    env_key: &str,
    addr: SocketAddr,
    token: [u8; 16],
) -> ProtoProbeResult {
    // Gost relays get a REAL probe through the relay to the pair responder
    // (auth + data). A bare TCP connect to the endpoint is wrong for the
    // UDP-based transports (kcp/quic: connection-refused on a healthy relay)
    // and proves nothing about auth for the TCP ones.
    if crate::gost_transport::scheme_of(uri).is_some() {
        let sep = if uri.contains('?') { '&' } else { '?' };
        let full = if uri.contains("target=") {
            uri.to_string()
        } else {
            format!("{uri}{sep}target={addr}")
        };
        return probe_gost_uri(transport, &full, token).await;
    }
    let Some(host_port) = uri_host_port(uri) else {
        return not_tested_result(
            transport,
            transport,
            "HARSH",
            true,
            format!("configured {env_key} entry for {transport} has no host:port: {uri}"),
        );
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_matches(['[', ']']).to_string(),
            p.parse::<u16>().unwrap_or(443),
        ),
        None => (host_port.clone(), 443),
    };
    let target = match resolve_target(&host, port).await {
        Ok(a) => a,
        Err(e) => {
            return blocked_result(
                transport,
                transport,
                "HARSH",
                true,
                format!("relay endpoint {host_port} does not resolve: {e}"),
            )
        }
    };
    // FRP forwarded port: 3 connects, and on the first try the authenticated
    // pair echo. TCP-accept alone proves nothing about the data plane (a
    // PROXY-protocol-poisoned forward accepts TCP and still carries no
    // Peyvand traffic — that is how frp-stealth-tls once "won" a pair-test),
    // so without the echo the row is BLOCKED, not dialable, never a winner.
    let mut rtts = Vec::new();
    let mut echo_ok = 0usize;
    let mut err_note = String::new();
    for attempt in 0..3 {
        let t0 = Instant::now();
        match timeout(TCP_TIMEOUT, TcpStream::connect(target)).await {
            Ok(Ok(mut s)) => {
                rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                if attempt > 0 {
                    continue;
                }
                let nonce = rand_bytes::<16>();
                let mut req = b"KTCP".to_vec();
                req.extend_from_slice(&nonce);
                req.extend_from_slice(&mac16(&token, b"tcp", &nonce));
                if timeout(TCP_TIMEOUT, s.write_all(&req)).await.is_ok() {
                    let mut rep = [0u8; 20];
                    if timeout(Duration::from_millis(800), s.read_exact(&mut rep))
                        .await
                        .is_ok()
                        && &rep[0..4] == b"KTOK"
                        && ct_eq(&rep[4..20], &mac16(&token, b"tcp-ok", &nonce))
                    {
                        echo_ok += 1;
                    }
                }
            }
            Ok(Err(e)) => err_note = format!("relay endpoint {host_port} refused/unreachable: {e}"),
            Err(_) => {
                err_note =
                    format!("relay endpoint {host_port} connect timeout (filtered or relay down)")
            }
        }
    }
    if rtts.is_empty() {
        return blocked_result(transport, transport, "HARSH", true, err_note);
    }
    let (rtt, jit) = rtt_stats(&rtts);
    let loss = 100.0 * (1.0 - rtts.len() as f64 / 3.0);
    let echo_proven = echo_ok > 0;
    let (score, verdict) = if echo_proven {
        compute_proto_score(true, loss, rtt, jit, 0.0, 3.8)
    } else {
        (0.0, "BLOCKED")
    };
    ProtoProbeResult {
        name: transport.into(),
        family: transport_family(transport),
        tier: "HARSH",
        // Echo required: TCP-accept-only is not a dialable pass.
        dialable: echo_proven,
        reachable: echo_proven,
        sent: 3,
        received: if echo_proven { rtts.len() } else { 0 },
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: 0.0,
        score,
        verdict,
        note: if echo_proven {
            format!(
                "FRP forwarded port {host_port} + authenticated pair echo OK: full relay path exercised"
            )
        } else {
            format!(
                "[tcp-accept-only] relay endpoint {host_port} accepts TCP but no authenticated pair echo came back (forwarded target is not this responder, or the data plane is broken); not winner-eligible — point the forward at the pair responder or verify the data plane separately"
            )
        },
    }
}

/// Generic `peyvand-gost-relay` / `frp` rows: probe whichever variant is
/// actually configured and label it, instead of NOT_TESTED while a variant
/// row right above it passed. dialable=false + [generic-relay: marker: the
/// variant row is the dialable/winnable one, this row must not double-win.
async fn probe_generic_relay(
    name: &'static str,
    addr: SocketAddr,
    token: [u8; 16],
) -> ProtoProbeResult {
    let (env_key, variants): (&str, &[&str]) = if name == "peyvand-gost-relay" {
        (
            "PEYVAND_GOST_RELAY_ADDRS",
            crate::gost_engine::PEYVAND_GOST_RELAY_TRANSPORTS,
        )
    } else {
        ("FRP_ADVANCED_ADDRS", crate::engines::FRP_ADVANCED)
    };
    for variant in variants {
        if let Some(uri) = relay_uri_from_env(env_key, variant) {
            let mut r = probe_relay_method_uri(variant, &uri, env_key, addr, token).await;
            r.name = name.into();
            r.family = transport_family(variant);
            r.dialable = false;
            r.note = format!(
                "[generic-relay: via configured {variant}; variant row is the dialable one, never a winner] {}",
                r.note
            );
            return r;
        }
    }
    if name == "peyvand-gost-relay" {
        if let Ok(relay) = std::env::var("PEYVAND_GOST_TEST_RELAY") {
            if !relay.trim().is_empty() {
                let uri = if relay.contains("://") {
                    relay.clone()
                } else {
                    format!("gost://{relay}")
                };
                let sep = if uri.contains('?') { '&' } else { '?' };
                let full = if uri.contains("target=") {
                    uri
                } else {
                    format!("{uri}{sep}target={addr}")
                };
                let mut r = probe_gost_uri(name, &full, token).await;
                r.dialable = false;
                r.note = format!(
                    "[generic-relay: via configured gost:// test relay; gost row is the dialable one, never a winner] {}",
                    r.note
                );
                return r;
            }
        }
    }
    not_tested_result(name, name, "HARSH", false, not_tested_reason(name, false))
}

/// Phantom-split profile probe over TCP (see KPHN responder arm).
async fn probe_phantom(addr: SocketAddr, token: [u8; 16]) -> ProtoProbeResult {
    let name = "phantom";
    let mut rtts = Vec::new();
    let mut err_note = String::new();
    for i in 0..3usize {
        let nonce = profile_nonce(&token, name, i);
        let frame = crate::phantom_split::SplitFrame {
            dir: crate::phantom_split::SplitDir::Uplink,
            token: crate::phantom_split::derive_split_token(&token, 0x5041_4952, 1),
            seq: i as u32,
            payload: profile_payload(&token, b"phantom", &nonce),
        };
        let Some(wire) = frame.encode() else { break };
        let mut pkt = b"KPHN".to_vec();
        pkt.extend_from_slice(&(wire.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&wire);
        let t0 = Instant::now();
        let attempt = async {
            let mut s = timeout(TCP_TIMEOUT, TcpStream::connect(addr)).await??;
            timeout(TCP_TIMEOUT, s.write_all(&pkt)).await??;
            let mut head = [0u8; 6];
            timeout(TCP_TIMEOUT, s.read_exact(&mut head)).await??;
            if &head[0..4] != b"KPHO" {
                bail!("no phantom echo");
            }
            let n = u16::from_be_bytes([head[4], head[5]]) as usize;
            if n == 0 || n > 4096 {
                bail!("bad phantom echo length");
            }
            let mut buf = vec![0u8; n];
            timeout(TCP_TIMEOUT, s.read_exact(&mut buf)).await??;
            let reply = crate::phantom_split::SplitFrame::decode(&buf)
                .context("phantom echo frame undecodable")?;
            if reply.dir != crate::phantom_split::SplitDir::Downlink
                || profile_payload_ok(&token, b"phantom-ok", &reply.payload) != Some(nonce)
            {
                bail!("phantom echo not authenticated");
            }
            Ok::<(), anyhow::Error>(())
        };
        match attempt.await {
            Ok(()) => rtts.push(t0.elapsed().as_secs_f64() * 1000.0),
            Err(e) => err_note = format!("phantom split-frame echo failed: {e}"),
        }
    }
    if rtts.is_empty() {
        return blocked_result(name, name, "HARSH", false, err_note);
    }
    let loss = 100.0 * (1.0 - rtts.len() as f64 / 3.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(true, loss, rtt, jit, 0.0, 3.0);
    ProtoProbeResult {
        name: name.into(),
        family: transport_family(name),
        tier: "HARSH",
        dialable: false,
        reachable: true,
        sent: 3,
        received: rtts.len(),
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: 0.0,
        score,
        verdict,
        note: "[profile-probe: phantom SplitFrame + split-token over TCP to responder; single pair link, true asymmetric up/down exits not exercised, never a winner] uplink/downlink frame echo OK".into(),
    }
}

/// Parse `name=HOST[:PORT],name2=HOST` env lists (kernel inner peers,
/// helper endpoints). Pure for tests.
fn parse_named_addrs(raw: &str) -> Vec<(String, String)> {
    raw.split(',')
        .filter_map(|part| {
            let (name, addr) = part.split_once('=')?;
            let (name, addr) = (name.trim(), addr.trim());
            if name.is_empty() || addr.is_empty() {
                None
            } else {
                Some((name.to_string(), addr.to_string()))
            }
        })
        .collect()
}

fn named_addr_from_env(env_key: &str, name: &str) -> Option<String> {
    parse_named_addrs(&std::env::var(env_key).ok()?)
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, a)| a)
}

/// Authenticated KTCP echo to an arbitrary address (kernel inner peer, g6
/// inner peer): proves traffic really crosses that tunnel to the responder.
async fn probe_ktcp_echo(
    name: &str,
    tier: &'static str,
    target: SocketAddr,
    token: [u8; 16],
    note_ok: String,
    note_fail: String,
) -> ProtoProbeResult {
    let mut rtts = Vec::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        if let Ok(Ok(mut s)) = timeout(TCP_TIMEOUT, TcpStream::connect(target)).await {
            let nonce = rand_bytes::<16>();
            let mut req = b"KTCP".to_vec();
            req.extend_from_slice(&nonce);
            req.extend_from_slice(&mac16(&token, b"tcp", &nonce));
            if timeout(TCP_TIMEOUT, s.write_all(&req)).await.is_ok() {
                let mut rep = [0u8; 20];
                if timeout(TCP_TIMEOUT, s.read_exact(&mut rep)).await.is_ok()
                    && &rep[0..4] == b"KTOK"
                    && ct_eq(&rep[4..20], &mac16(&token, b"tcp-ok", &nonce))
                {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }
    if rtts.is_empty() {
        return blocked_result(name, name, tier, false, note_fail);
    }
    let loss = 100.0 * (1.0 - rtts.len() as f64 / 3.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(true, loss, rtt, jit, 0.0, 2.0);
    ProtoProbeResult {
        name: name.into(),
        family: transport_family(name),
        tier,
        dialable: false,
        reachable: true,
        sent: 3,
        received: rtts.len(),
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: 0.0,
        score,
        verdict,
        note: note_ok,
    }
}

async fn resolve_host_port(spec: &str, default_port: u16) -> Option<SocketAddr> {
    let spec = spec.trim();
    if let Ok(a) = spec.parse::<SocketAddr>() {
        return Some(a);
    }
    if let Ok(ip) = spec.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    if let Some((host, port_s)) = spec.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_s.parse::<u16>() {
                return resolve_target(host, port).await.ok();
            }
        }
    }
    resolve_target(spec, default_port).await.ok()
}

/// Kernel tunnel rows (LTM gre/ipip/sit/gretap/vxlan/geneve/l2tp/wireguard/
/// peyvand_light, GRE wraps gre-4in6/gre-6to4, and g6): pair-test never
/// creates interfaces, but when one already exists it probes the inner peer
/// for real instead of hiding behind NOT_TESTED.
/// Sources, in order: PEYVAND_PAIR_KERNEL_PEERS env, saved LTM tunnels
/// (tunnels.json) with the iface up, saved g6 links with the iface up.
async fn probe_kernel_tunnel(
    name: &'static str,
    base_port: u16,
    token: [u8; 16],
) -> ProtoProbeResult {
    let tier = if name == "g6" { "HARSH" } else { "DAILY" };
    if let Some(spec) = named_addr_from_env("PEYVAND_PAIR_KERNEL_PEERS", name) {
        return match resolve_host_port(&spec, base_port).await {
            Some(target) => {
                probe_ktcp_echo(
                    name,
                    tier,
                    target,
                    token,
                    format!("[kernel-probe: inner peer {target} from PEYVAND_PAIR_KERNEL_PEERS; authenticated echo crossed the {name} tunnel, never a winner] inner-path echo OK"),
                    format!("inner peer {target} (PEYVAND_PAIR_KERNEL_PEERS) did not answer the pair echo: tunnel down, wrong inner IP, or responder not listening on the inner address (bind :: / 0.0.0.0)"),
                )
                .await
            }
            None => not_tested_result(
                name,
                name,
                tier,
                false,
                format!("PEYVAND_PAIR_KERNEL_PEERS entry for {name} is not a valid HOST[:PORT]: {spec}"),
            ),
        };
    }
    if name == "g6" {
        for link_name in crate::g6::list_links() {
            if let Ok(link) = crate::g6::load_link(&link_name) {
                if crate::g6::iface_up(&link.iface()) {
                    let peer = link.inner_peer();
                    if let Some(target) = resolve_host_port(&peer, base_port).await {
                        return probe_ktcp_echo(
                            name,
                            tier,
                            target,
                            token,
                            format!("[kernel-probe: saved g6 link '{link_name}' iface {} up, inner peer {target}; authenticated echo crossed the IPv6 GRE tunnel, never a winner] inner-path echo OK", link.iface()),
                            format!("g6 link '{link_name}' iface {} is up but inner peer {target} did not answer the pair echo: GRE link broken or responder not listening on the inner address (bind 0.0.0.0/::)", link.iface()),
                        )
                        .await;
                    }
                } else {
                    return not_tested_result(
                        name,
                        name,
                        tier,
                        false,
                        format!("saved g6 link '{link_name}' exists but iface {} is down; bring it up in manager IPv6 GRE + FRP menu (key g, item 3 Status / item 4 IPv6 Doctor, g6 doctor), then re-run", link.iface()),
                    );
                }
            }
        }
        return not_tested_result(name, name, tier, false, not_tested_reason(name, false));
    }
    for saved in crate::ltm::persistence::load_tunnels() {
        if saved.proto != name {
            continue;
        }
        if saved.peer_ip.trim().is_empty() {
            continue;
        }
        if !std::path::Path::new(&format!("/sys/class/net/{}", saved.dev)).exists() {
            return not_tested_result(
                name,
                name,
                tier,
                false,
                format!("saved LTM {name} tunnel dev {} exists in tunnels.json but the interface is down; restore it in manager Linux Tunnel Manager (Core LTM) > item 4 Saved Tunnels & Restore, then re-run", saved.dev),
            );
        }
        return match resolve_host_port(&saved.peer_ip, base_port).await {
            Some(target) => {
                probe_ktcp_echo(
                    name,
                    tier,
                    target,
                    token,
                    format!("[kernel-probe: saved LTM {name} dev {} up, inner peer {target}; authenticated echo crossed the kernel tunnel, never a winner] inner-path echo OK", saved.dev),
                    format!("saved LTM {name} dev {} is up but inner peer {target} did not answer the pair echo: tunnel broken, peer inner IP stale, or responder not listening on the inner address (bind 0.0.0.0/::)", saved.dev),
                )
                .await
            }
            None => not_tested_result(
                name,
                name,
                tier,
                false,
                format!("saved LTM {name} peer_ip '{}' is not a valid address; fix it in manager Linux Tunnel Manager (Core LTM) > item 4 Saved Tunnels & Restore", saved.peer_ip),
            ),
        };
    }
    not_tested_result(name, name, tier, false, not_tested_reason(name, false))
}

/// Helper/engine rows: backhaul/xray/sshfwd can be endpoint-probed when the
/// operator points pair-test at the forwarded/listener address; the rest
/// (cluster/mesh/lb/rescue/revpath/pathtest) are not single endpoints and
/// stay NOT_TESTED with the exact menu path.
async fn probe_helper_engine(
    name: &'static str,
    base_port: u16,
    token: [u8; 16],
) -> ProtoProbeResult {
    if matches!(name, "backhaul" | "xray" | "sshfwd") {
        if let Some(spec) = named_addr_from_env("PEYVAND_PAIR_HELPER_ADDRS", name) {
            return match resolve_host_port(&spec, base_port).await {
                Some(target) => {
                    let mut r = probe_ktcp_echo(
                        name,
                        "DAILY",
                        target,
                        token,
                        format!("[helper-probe: {name} endpoint {target} from PEYVAND_PAIR_HELPER_ADDRS forwards to this responder; authenticated echo OK, never a winner] full helper path exercised"),
                        String::new(),
                    )
                    .await;
                    if !r.reachable {
                        // No pair echo: fall back to honest TCP-accept evidence.
                        let t0 = Instant::now();
                        match timeout(TCP_TIMEOUT, TcpStream::connect(target)).await {
                            Ok(Ok(_s)) => {
                                let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                                let (score, verdict) =
                                    compute_proto_score(true, 0.0, rtt, 0.0, 0.0, 2.0);
                                r = ProtoProbeResult {
                                    name: name.into(),
                                    family: transport_family(name),
                                    tier: "DAILY",
                                    dialable: false,
                                    reachable: true,
                                    sent: 1,
                                    received: 1,
                                    loss_pct: 0.0,
                                    rtt_ms: rtt,
                                    jitter_ms: 0.0,
                                    throughput_mbps: 0.0,
                                    score,
                                    verdict,
                                    note: format!("[helper-probe: {name} endpoint {target} accepts TCP; forwarded target is not this responder so no pair echo, full session is the helper's own test, never a winner] endpoint reachable"),
                                };
                            }
                            _ => {
                                r = blocked_result(
                                    name,
                                    name,
                                    "DAILY",
                                    false,
                                    format!("{name} endpoint {target} (PEYVAND_PAIR_HELPER_ADDRS) refused/timed out: helper down or wrong forwarded port"),
                                );
                            }
                        }
                    }
                    r
                }
                None => not_tested_result(
                    name,
                    name,
                    "DAILY",
                    false,
                    format!("PEYVAND_PAIR_HELPER_ADDRS entry for {name} is not a valid HOST[:PORT]: {spec}"),
                ),
            };
        }
    }
    not_tested_result(name, name, "DAILY", false, not_tested_reason(name, false))
}

/// Peer IPv6 from PEYVAND_PAIR_PEER_V6 (bare or [bracketed]). Pure for tests.
fn parse_peer_v6(raw: Option<&str>) -> Option<std::net::Ipv6Addr> {
    let raw = raw?.trim().trim_start_matches('[').trim_end_matches(']');
    raw.parse().ok()
}

/// IPv6 target for tcp6/udp6 when the pair link itself is IPv4: explicit env
/// first, then a DNS AAAA for a hostname link. None = honestly not tested.
async fn peer_v6_target(link_host: &str, base_port: u16) -> Option<SocketAddr> {
    if let Some(ip6) = parse_peer_v6(std::env::var("PEYVAND_PAIR_PEER_V6").ok().as_deref()) {
        return Some(SocketAddr::new(std::net::IpAddr::V6(ip6), base_port));
    }
    if link_host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let mut addrs = tokio::net::lookup_host((link_host, base_port)).await.ok()?;
    addrs.find(|a| a.is_ipv6())
}

async fn probe_tcp_raw(addr: SocketAddr, token: [u8; 16]) -> ProtoProbeResult {
    let mut rtts = Vec::new();
    let mut mbps = 0.0;
    let mut ok = 0usize;
    let mut err_note = String::new();
    for i in 0..3 {
        let t0 = Instant::now();
        match timeout(TCP_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(mut s)) => {
                let _ = s.set_nodelay(true);
                let nonce = rand_bytes::<16>();
                let tag = mac16(&token, b"tcp", &nonce);
                let mut req = Vec::with_capacity(36);
                req.extend_from_slice(b"KTCP");
                req.extend_from_slice(&nonce);
                req.extend_from_slice(&tag);
                if timeout(TCP_TIMEOUT, s.write_all(&req)).await.is_ok() {
                    let mut rep = [0u8; 20];
                    if timeout(TCP_TIMEOUT, s.read_exact(&mut rep)).await.is_ok()
                        && &rep[0..4] == b"KTOK"
                        && ct_eq(&rep[4..20], &mac16(&token, b"tcp-ok", &nonce))
                    {
                        rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                        ok += 1;
                        if i == 0 {
                            mbps = measure_tcp_bulk_mbps(&mut s).await;
                        }
                    } else {
                        err_note = "RST/timeout".into();
                    }
                }
            }
            _ => err_note = "connect blocked".into(),
        }
    }
    let loss = 100.0 * (1.0 - ok as f64 / 3.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(ok > 0, loss, rtt, jit, mbps, 0.0);
    ProtoProbeResult {
        name: "tcp".into(),
        family: transport_family("tcp"),
        tier: "DAILY",
        dialable: true,
        reachable: ok > 0,
        sent: 3,
        received: ok,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: mbps,
        score,
        verdict,
        note: if ok > 0 {
            "direct TCP + 512K burst".into()
        } else {
            err_note
        },
    }
}

async fn probe_tcp_camo_sni(addr: SocketAddr, token: [u8; 16]) -> ProtoProbeResult {
    let mut rtts = Vec::new();
    let mut mbps = 0.0;
    let mut ok = 0usize;
    let mut note = "TLS-Camo + SNI frag".to_string();
    for i in 0..3 {
        let t0 = Instant::now();
        if let Ok(Ok(mut s)) = timeout(TCP_TIMEOUT, TcpStream::connect(addr)).await {
            let nonce = rand_bytes::<16>();
            let tag = mac16(&token, b"camo", &nonce);
            let sni = b"www.cloudflare.com";
            let mut body = vec![0x01u8; 110];
            body[40..40 + sni.len()].copy_from_slice(sni);
            body.extend_from_slice(&nonce);
            body.extend_from_slice(&tag);
            let mut pkt = vec![0x16, 0x03, 0x01, 0x00];
            pkt.extend_from_slice(&(body.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&body);
            if timeout(TCP_TIMEOUT, evasion::write_fragmented(&mut s, &pkt))
                .await
                .is_ok()
            {
                let mut rep = [0u8; 21];
                if timeout(TCP_TIMEOUT, s.read_exact(&mut rep)).await.is_ok()
                    && rep[0] == 0x16
                    && ct_eq(&rep[5..21], &mac16(&token, b"camo-ok", &nonce))
                {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                    ok += 1;
                    if i == 0 {
                        mbps = measure_tcp_bulk_mbps(&mut s).await;
                    }
                } else {
                    note = "possible DPI/SNI RST".into();
                }
            }
        }
    }
    let loss = 100.0 * (1.0 - ok as f64 / 3.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(ok > 0, loss, rtt, jit, mbps, 3.0);
    ProtoProbeResult {
        name: "tcp+camo".into(),
        family: transport_family("tcp"),
        tier: "DAILY",
        dialable: true,
        reachable: ok > 0,
        sent: 3,
        received: ok,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: mbps,
        score,
        verdict,
        note,
    }
}

async fn probe_ws_upgrade(
    addr: SocketAddr,
    token: [u8; 16],
    label: &str,
    host_hdr: &str,
) -> ProtoProbeResult {
    let mut rtts = Vec::new();
    let mut mbps = 0.0;
    let mut ok = 0usize;
    for i in 0..3 {
        let t0 = Instant::now();
        if let Ok(Ok(mut s)) = timeout(TCP_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = s.set_nodelay(true);
            let nonce = rand_bytes::<16>();
            let tag = mac16(&token, b"ws", &nonce);
            let mut auth = Vec::with_capacity(32);
            auth.extend_from_slice(&nonce);
            auth.extend_from_slice(&tag);
            let req = format!(
                "GET /ws HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Peyvand-Auth: {}\r\n\r\n",
                hex(&auth)
            );
            if timeout(TCP_TIMEOUT, s.write_all(req.as_bytes()))
                .await
                .is_ok()
            {
                let mut buf = [0u8; 512];
                if let Ok(Ok(n)) = timeout(TCP_TIMEOUT, s.read(&mut buf)).await {
                    let resp = String::from_utf8_lossy(&buf[..n]);
                    let want = hex(&mac16(&token, b"ws-ok", &nonce));
                    if resp.contains("101 Switching") && resp.contains(&want) {
                        rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                        ok += 1;
                        if i == 0 {
                            mbps = measure_tcp_bulk_mbps(&mut s).await;
                        }
                    }
                }
            }
        }
    }
    let loss = 100.0 * (1.0 - ok as f64 / 3.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let bonus = if label == "wss" { 4.0 } else { 2.5 };
    let (score, verdict) = compute_proto_score(ok > 0, loss, rtt, jit, mbps, bonus);
    ProtoProbeResult {
        name: label.into(),
        family: transport_family(label),
        tier: if label == "wss" { "HARSH" } else { "DAILY" },
        dialable: true,
        reachable: ok > 0,
        sent: 3,
        received: ok,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: mbps,
        score,
        verdict,
        note: if ok > 0 {
            "HTTP 101 upgrade OK".into()
        } else {
            "HTTP/WS blocked".into()
        },
    }
}

async fn probe_ktunnel_mux(addr: SocketAddr, token: [u8; 16]) -> ProtoProbeResult {
    let mut handles = Vec::with_capacity(4);
    for flow in 0..4u8 {
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let Ok(Ok(mut s)) = timeout(TCP_TIMEOUT, TcpStream::connect(addr)).await else {
                return None;
            };
            let _ = s.set_nodelay(true);
            let mut nonce = rand_bytes::<16>();
            nonce[0] = flow;
            let tag = mac16(&token, b"ktun", &nonce);
            let mut req = Vec::with_capacity(36);
            req.extend_from_slice(b"KKTN");
            req.extend_from_slice(&nonce);
            req.extend_from_slice(&tag);
            if timeout(TCP_TIMEOUT, s.write_all(&req)).await.is_err() {
                return None;
            }
            let mut rep = [0u8; 20];
            if timeout(TCP_TIMEOUT, s.read_exact(&mut rep)).await.is_err()
                || &rep[0..4] != b"KKOK"
                || !ct_eq(&rep[4..20], &mac16(&token, b"ktun-ok", &nonce))
            {
                return None;
            }
            let rtt = t0.elapsed().as_secs_f64() * 1000.0;
            let mbps = measure_tcp_bulk_mbps_sized(&mut s, b"BLK4", TCP_BULK_BYTES / 4).await;
            Some((rtt, mbps))
        }));
    }
    let mut rtts = Vec::new();
    let mut sum_mbps = 0.0;
    for h in handles {
        if let Ok(Some((rtt, mbps))) = h.await {
            rtts.push(rtt);
            sum_mbps += mbps;
        }
    }
    let ok = rtts.len();
    let loss = 100.0 * (1.0 - ok as f64 / 4.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(ok > 0, loss, rtt, jit, sum_mbps, 4.2);
    ProtoProbeResult {
        name: "ktunnel".into(),
        family: transport_family("ktunnel"),
        tier: "DAILY",
        dialable: true,
        reachable: ok > 0,
        sent: 4,
        received: ok,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: sum_mbps,
        score,
        verdict,
        note: if ok > 0 {
            format!("{ok}/4 parallel mux flows")
        } else {
            "multi-flow TCP blocked".into()
        },
    }
}

async fn probe_sangar(addr: SocketAddr, token: [u8; 16]) -> ProtoProbeResult {
    let mut rtts = Vec::new();
    let mut mbps = 0.0;
    let mut ok = 0usize;
    let mut shaper = SangarShaper::new(0x5A16_A401);
    for i in 0..3u32 {
        let t0 = Instant::now();
        if let Ok(Ok(mut s)) = timeout(TCP_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = s.set_nodelay(true);
            let bt = BatonToken {
                session_id: rand_bytes::<16>(),
                baton_gen: i + 1,
                tx_seq: 0,
                rx_ack: 0,
                flags: 1,
            };
            let wire = bt.seal(&token);
            let mut pkt = Vec::with_capacity(6 + BATON_WIRE_LEN);
            pkt.extend_from_slice(&[0x16, 0x03, 0x03, 0x00]);
            pkt.extend_from_slice(&(BATON_WIRE_LEN as u16).to_be_bytes());
            pkt.extend_from_slice(&wire);
            let _ = shaper.next_record_plan(pkt.len());
            if timeout(TCP_TIMEOUT, evasion::write_fragmented(&mut s, &pkt))
                .await
                .is_ok()
            {
                let mut rep = [0u8; 5 + BATON_WIRE_LEN];
                if timeout(TCP_TIMEOUT, s.read_exact(&mut rep)).await.is_ok()
                    && rep[0] == 0x16
                    && BatonToken::open(&token, &rep[5..]).is_some_and(|r| {
                        r.session_id == bt.session_id && r.baton_gen == bt.baton_gen + 1
                    })
                {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                    ok += 1;
                    if i == 0 {
                        mbps = measure_tcp_bulk_mbps(&mut s).await;
                    }
                }
            }
        }
    }
    let loss = 100.0 * (1.0 - ok as f64 / 3.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(ok > 0, loss, rtt, jit, mbps, 5.8);
    ProtoProbeResult {
        name: "sangar".into(),
        family: transport_family("sangar"),
        tier: "HARSH",
        dialable: true,
        reachable: ok > 0,
        sent: 3,
        received: ok,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: mbps,
        score,
        verdict,
        note: if ok > 0 {
            "TCP-443 Baton + Markov OK".into()
        } else {
            "TCP-443 Baton blocked".into()
        },
    }
}

async fn probe_simorgh(addr: SocketAddr, token: [u8; 16]) -> ProtoProbeResult {
    let shaper = EntropyBudgetShaper::new(5.5, 128);
    let mut rtts = Vec::new();
    let mut mbps = 0.0;
    let mut ok = 0usize;
    for i in 0..3u32 {
        let t0 = Instant::now();
        if let Ok(Ok(mut s)) = timeout(TCP_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = s.set_nodelay(true);
            let nonce = rand_bytes::<16>();
            let pad = rand_bytes::<96>();
            let mut inner = Vec::with_capacity(128);
            inner.extend_from_slice(&nonce);
            inner.extend_from_slice(&pad);
            inner.extend_from_slice(&mac16(&token, b"simorgh", &nonce));
            let shaped = shaper.shape(&inner, 0x51A0_0000 + i);
            let mut wire = Vec::with_capacity(6 + shaped.len());
            wire.extend_from_slice(b"KSMG");
            wire.extend_from_slice(&(shaped.len() as u16).to_be_bytes());
            wire.extend_from_slice(&shaped);
            if timeout(TCP_TIMEOUT, s.write_all(&wire)).await.is_ok() {
                let mut rep = [0u8; 20];
                if timeout(TCP_TIMEOUT, s.read_exact(&mut rep)).await.is_ok()
                    && &rep[0..4] == b"KSOK"
                    && ct_eq(&rep[4..20], &mac16(&token, b"simorgh-ok", &nonce))
                {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                    ok += 1;
                    if i == 0 {
                        mbps = measure_tcp_bulk_mbps(&mut s).await;
                    }
                }
            }
        }
    }
    let loss = 100.0 * (1.0 - ok as f64 / 3.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(ok > 0, loss, rtt, jit, mbps, 5.0);
    ProtoProbeResult {
        name: "simorgh".into(),
        family: transport_family("simorgh"),
        tier: "HARSH",
        dialable: false,
        reachable: ok > 0,
        sent: 3,
        received: ok,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: mbps,
        score,
        verdict,
        note: if ok > 0 {
            "entropy-cover + microflow".into()
        } else {
            "blocked".into()
        },
    }
}

async fn probe_ssh_banner(host: &str, ssh_port: u16) -> ProtoProbeResult {
    let addr = if host.contains(':') {
        format!("[{host}]:{ssh_port}")
    } else {
        format!("{host}:{ssh_port}")
    };
    let t0 = Instant::now();
    let res = timeout(Duration::from_millis(2500), async {
        let mut s = TcpStream::connect(&addr).await?;
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await?;
        let banner = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        if !banner.starts_with("SSH-") {
            bail!("non-SSH banner");
        }
        Ok::<String, anyhow::Error>(banner)
    })
    .await;

    match res {
        Ok(Ok(banner)) => {
            let rtt = t0.elapsed().as_secs_f64() * 1000.0;
            let (score, verdict) = compute_proto_score(true, 0.0, rtt, 0.0, 2.0, 3.5);
            ProtoProbeResult {
                name: "ssh".into(),
                family: transport_family("ssh"),
                tier: "WARTIME",
                dialable: true,
                reachable: true,
                sent: 1,
                received: 1,
                loss_pct: 0.0,
                rtt_ms: rtt,
                jitter_ms: 0.0,
                throughput_mbps: 0.0,
                score,
                verdict,
                note: format!(
                    "port {ssh_port} ({})",
                    banner.chars().take(18).collect::<String>()
                ),
            }
        }
        _ => ProtoProbeResult {
            name: "ssh".into(),
            family: transport_family("ssh"),
            tier: "WARTIME",
            dialable: true,
            reachable: false,
            sent: 1,
            received: 0,
            loss_pct: 100.0,
            rtt_ms: 0.0,
            jitter_ms: 0.0,
            throughput_mbps: 0.0,
            score: 0.0,
            verdict: "BLOCKED",
            note: format!("port {ssh_port} unreachable/closed"),
        },
    }
}

async fn probe_pmtu_udp(target: SocketAddr, token: [u8; 16]) -> ProtoProbeResult {
    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        return ProtoProbeResult {
            name: "sbsx-pmtu".into(),
            family: transport_family("sbsx"),
            tier: "HARSH",
            dialable: true,
            reachable: false,
            sent: 6,
            received: 0,
            loss_pct: 100.0,
            rtt_ms: 0.0,
            jitter_ms: 0.0,
            throughput_mbps: 0.0,
            score: 0.0,
            verdict: "BLOCKED",
            note: "local udp bind failed".into(),
        };
    };
    let mut rbuf = vec![0u8; 2048];
    let mut small_ok = 0usize;
    let mut big_ok = 0usize;
    let mut rtts = Vec::new();
    for (idx, size) in [420usize, 420, 420, 1340, 1340, 1340]
        .into_iter()
        .enumerate()
    {
        let mut body = vec![0x33u8; size - 20];
        let nonce = rand_bytes::<8>();
        body[0..8].copy_from_slice(&nonce);
        let mut pkt = Vec::with_capacity(size);
        pkt.extend_from_slice(b"KPMT");
        pkt.extend_from_slice(&body);
        pkt.extend_from_slice(&mac16(&token, b"pmtu", &body));
        let t0 = Instant::now();
        if sock.send_to(&pkt, target).await.is_ok() {
            if let Ok(Ok((n, _))) = timeout(PROBE_TIMEOUT, sock.recv_from(&mut rbuf)).await {
                if n == size
                    && &rbuf[0..4] == b"KPMO"
                    && &rbuf[4..12] == &nonce
                    && ct_eq(&rbuf[n - 16..n], &mac16(&token, b"pmtu-ok", &body))
                {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                    if idx < 3 {
                        small_ok += 1;
                    } else {
                        big_ok += 1;
                    }
                }
            }
        }
    }
    let received = small_ok + big_ok;
    let loss = 100.0 * (1.0 - received as f64 / 6.0);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(received > 0, loss, rtt, jit, 0.0, 3.5);
    let note = if small_ok > 0 && big_ok == 0 {
        "PMTU BLACKHOLE: 420B ok, 1340B dropped!".to_string()
    } else if small_ok > 0 && big_ok > 0 {
        format!("420B={small_ok}/3 1340B={big_ok}/3 (MTU clean)")
    } else {
        "UDP dropped/blocked".to_string()
    };
    ProtoProbeResult {
        name: "sbsx-pmtu".into(),
        family: transport_family("sbsx"),
        tier: "HARSH",
        dialable: true,
        reachable: received > 0,
        sent: 6,
        received,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: 0.0,
        score,
        verdict,
        note,
    }
}

#[allow(clippy::too_many_arguments)]
async fn probe_udp_burst<FMake, FCheck>(
    name: &str,
    family_key: &str,
    tier: &'static str,
    dialable: bool,
    targets: &[SocketAddr],
    count: usize,
    measure_speed: bool,
    resilience_bonus: f64,
    note_ok: &str,
    mut make_pkt: FMake,
    mut check_reply: FCheck,
) -> ProtoProbeResult
where
    FMake: FnMut(usize) -> Vec<u8>,
    FCheck: FnMut(usize, &[u8]) -> bool,
{
    let bind_addr = if targets[0].is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        return ProtoProbeResult {
            name: name.into(),
            family: transport_family(family_key),
            tier,
            dialable,
            reachable: false,
            sent: 0,
            received: 0,
            loss_pct: 0.0,
            rtt_ms: 0.0,
            jitter_ms: 0.0,
            throughput_mbps: 0.0,
            score: 0.0,
            verdict: "NOT_TESTED",
            note: "local UDP socket bind failed on this server; method itself was not exercised"
                .into(),
        };
    };
    let mut rtts = Vec::new();
    let mut ok = 0usize;
    let mut rbuf = vec![0u8; 2048];
    for i in 0..count {
        let target = targets[i % targets.len()];
        let pkt = make_pkt(i);
        let t0 = Instant::now();
        if sock.send_to(&pkt, target).await.is_err() {
            continue;
        }
        if let Ok(Ok((n, _))) = timeout(PROBE_TIMEOUT, sock.recv_from(&mut rbuf)).await {
            if check_reply(i, &rbuf[..n]) {
                rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                ok += 1;
            }
        }
    }
    let mut mbps = 0.0;
    if ok > 0 && measure_speed {
        let burst_pkts: Vec<Vec<u8>> = (0..count).map(|i| make_pkt(i)).collect();
        let bt0 = Instant::now();
        for j in 0..UDP_SPEED_PKTS {
            let pkt = &burst_pkts[j % burst_pkts.len()];
            let target = targets[j % targets.len()];
            let _ = sock.send_to(pkt, target).await;
        }
        let mut rx_bytes = 0usize;
        let mut rx_pkts = 0usize;
        let deadline = Instant::now() + Duration::from_millis(650);
        while rx_pkts < UDP_SPEED_PKTS {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match timeout(
                rem.min(Duration::from_millis(250)),
                sock.recv_from(&mut rbuf),
            )
            .await
            {
                Ok(Ok((n, _))) if n > 0 => {
                    rx_bytes += n;
                    rx_pkts += 1;
                }
                _ => break,
            }
        }
        if rx_bytes > 0 {
            let secs = bt0.elapsed().as_secs_f64().max(1e-4);
            mbps = (rx_bytes as f64 * 2.0 * 8.0) / (secs * 1_000_000.0);
        }
    }
    let loss = 100.0 * (1.0 - ok as f64 / count.max(1) as f64);
    let (rtt, jit) = rtt_stats(&rtts);
    let (score, verdict) = compute_proto_score(ok > 0, loss, rtt, jit, mbps, resilience_bonus);
    ProtoProbeResult {
        name: name.into(),
        family: transport_family(family_key),
        tier,
        dialable,
        reachable: ok > 0,
        sent: count,
        received: ok,
        loss_pct: loss,
        rtt_ms: rtt,
        jitter_ms: jit,
        throughput_mbps: mbps,
        score,
        verdict,
        note: if ok > 0 {
            note_ok.into()
        } else {
            "UDP dropped/blocked".into()
        },
    }
}

fn log_progress(opts: &PairClientOpts, idx: usize, _total: usize, r: &ProtoProbeResult) {
    if !opts.live_progress {
        return;
    }
    let st = if r.reachable {
        format!(
            "OK rtt={:>5.1}ms jit={:>4.1}ms loss={:>3.0}% stab={:>3.0}% speed={:>6.1}Mb score={:>4.1}",
            r.rtt_ms, r.jitter_ms, r.loss_pct, r.stability_pct(), r.throughput_mbps, r.score
        )
    } else if r.verdict == "NOT_TESTED" {
        format!("NOT TESTED ({})", r.note)
    } else {
        format!("BLOCKED ({})", r.note)
    };
    println!("  [{:>3}] {:<12} [{:<7}] {}", idx, r.name, r.tier, st);
    let _ = std::io::stdout().flush();
}

pub async fn run_pair_client(
    link: &PairLink,
    out_env_path: Option<&str>,
    out_txt_path: Option<&str>,
) -> Result<PairMatrixReport> {
    run_pair_client_with_opts(link, &PairClientOpts::default(), out_env_path, out_txt_path).await
}

pub async fn run_pair_client_with_opts(
    link: &PairLink,
    opts: &PairClientOpts,
    out_env_path: Option<&str>,
    out_txt_path: Option<&str>,
) -> Result<PairMatrixReport> {
    let tcp_addr = resolve_target(&link.host, link.base_port).await?;
    let mut udp_addrs = Vec::with_capacity(4);
    for off in 1..=4u16 {
        udp_addrs.push(SocketAddr::new(
            tcp_addr.ip(),
            link.base_port.saturating_add(off),
        ));
    }
    let tok = link.token;
    let probes = match opts.mode {
        PairTestMode::Quick => QUICK_PROBES,
        PairTestMode::Full | PairTestMode::Wartime => BURST_PROBES,
    };
    let speed = opts.mode != PairTestMode::Quick;
    let wartime_only = opts.mode == PairTestMode::Wartime;
    let total_plan = if wartime_only { 35 } else { 79 };
    let mut step = 0usize;
    let mut results = Vec::with_capacity(total_plan);
    let mut push_res = |r: ProtoProbeResult| {
        step += 1;
        log_progress(opts, step, total_plan, &r);
        results.push(r);
    };

    // --- TCP & Anti-DPI Stream Family ---
    if !wartime_only {
        push_res(probe_tcp_raw(tcp_addr, tok).await);
        push_res(probe_tcp_camo_sni(tcp_addr, tok).await);
        push_res(probe_spoof(tcp_addr, tok).await);
        push_res(probe_ws_upgrade(tcp_addr, tok, "ws", "cdn.example.com").await);
    }
    push_res(probe_ws_upgrade(tcp_addr, tok, "wss", "www.cloudflare.com").await);
    if !wartime_only {
        push_res(probe_ktunnel_mux(tcp_addr, tok).await);
    }
    push_res(probe_sangar(tcp_addr, tok).await);
    push_res(probe_gost(tcp_addr, tok).await);
    push_res(probe_sadaf().await);
    push_res(probe_nafas().await);
    push_res(probe_tufan().await);
    push_res(probe_peygham().await);
    if !wartime_only {
        push_res(probe_simorgh(tcp_addr, tok).await);
    }

    let u0 = &[udp_addrs[0]];

    // --- UDP & Vanguard / Radio / FEC Family ---
    if !wartime_only {
        let udp_nonces: Vec<[u8; 10]> = (0..probes)
            .map(|i| {
                let mut n = [0u8; 10];
                n[0..2].copy_from_slice(&(i as u16).to_be_bytes());
                n[2..10].copy_from_slice(&rand_bytes::<8>());
                n
            })
            .collect();
        push_res(
            probe_udp_burst(
                "udp",
                "udp",
                "DAILY",
                true,
                u0,
                probes,
                speed,
                1.0,
                "raw UDP datagrams",
                |i| {
                    let n = udp_nonces[i];
                    let mut p = Vec::with_capacity(30);
                    p.extend_from_slice(b"KUDP");
                    p.extend_from_slice(&n);
                    p.extend_from_slice(&mac16(&tok, b"KUDP", &n));
                    p
                },
                |i, r| {
                    r.len() == 30
                        && &r[0..4] == b"KUDP"
                        && &r[4..14] == &udp_nonces[i]
                        && ct_eq(&r[14..30], &mac16(&tok, b"udp-ok", &udp_nonces[i]))
                },
            )
            .await,
        );

        push_res(
            probe_udp_burst(
                "sbsx",
                "sbsx",
                "DAILY",
                true,
                u0,
                probes,
                speed,
                4.5,
                "Cauchy RS-FEC zero-fp",
                |i| {
                    let hdr = SbsxHeader {
                        wire_salt: rand_bytes::<4>(),
                        session_id: 0x3701,
                        burst_id: (i + 1) as u32,
                        shard_idx: 0,
                        data_k: 1,
                        parity_m: 0,
                        flags: 0,
                        payload_len: 0,
                    };
                    sbsx::seal_frame(&tok, &hdr, b"sbsx-pair-probe", 16)
                },
                |i, r| {
                    sbsx::open_frame(&tok, r).is_some_and(|(h, p)| {
                        h.burst_id == (i + 1) as u32 && p == b"sbsx-pair-probe"
                    })
                },
            )
            .await,
        );
    }

    let morph_prof = morph::derive_profile(&tok, 1, morph::Family::Quic);
    push_res(
        probe_udp_burst(
            "sbsx+morph",
            "sbsx",
            "HARSH",
            true,
            u0,
            probes,
            speed,
            5.5,
            "SBS-X + QUIC grid MORPH",
            |i| {
                let hdr = SbsxHeader {
                    wire_salt: rand_bytes::<4>(),
                    session_id: 0x3702,
                    burst_id: (i + 1) as u32,
                    shard_idx: 0,
                    data_k: 1,
                    parity_m: 0,
                    flags: 0,
                    payload_len: 0,
                };
                let sealed = sbsx::seal_frame(&tok, &hdr, b"sbsx-morph-probe", 0);
                morph::wrap_in_place(&tok, sealed, &morph_prof, i as u32)
            },
            |i, r| {
                sbsx::open_wire(&tok, r)
                    .is_some_and(|(h, p)| h.burst_id == (i + 1) as u32 && p == b"sbsx-morph-probe")
            },
        )
        .await,
    );

    if !wartime_only {
        push_res(probe_pmtu_udp(udp_addrs[0], tok).await);
    }

    // ZALZAL (multi-lane GF256 RLNC + printable low-entropy cover)
    let zal_nonces: Vec<[u8; 8]> = (0..probes).map(|_| rand_bytes::<8>()).collect();
    push_res(
        probe_udp_burst(
            "zalzal",
            "zalzal",
            "HARSH",
            true,
            &[udp_addrs[0], udp_addrs[1]],
            probes,
            speed,
            5.9,
            "2-lane RLNC + entropy cloak",
            |i| {
                let mut body = Vec::with_capacity(11 + 96);
                body.push((i % 2) as u8);
                body.extend_from_slice(&(i as u16).to_be_bytes());
                body.extend_from_slice(&zal_nonces[i]);
                body.extend_from_slice(&[0x61u8; 96]);
                let mut p = Vec::with_capacity(17 + 4 + body.len() + 16);
                p.extend_from_slice(ZALZAL_COVER_PREFIX);
                p.extend_from_slice(b"KZLZ");
                p.extend_from_slice(&body);
                p.extend_from_slice(&mac16(&tok, b"zalzal", &body));
                p
            },
            |i, r| {
                r.len() >= 48
                    && &r[0..17] == ZALZAL_COVER_PREFIX
                    && &r[17..21] == b"KZOK"
                    && &r[24..32] == &zal_nonces[i]
                    && ct_eq(
                        &r[r.len() - 16..],
                        &mac16(&tok, b"zalzal-ok", &r[21..r.len() - 16]),
                    )
            },
        )
        .await,
    );

    // SHABNAM (0-RTT stateless asymmetric QUIC / RTP / DNS cloak)
    let shb_nonces: Vec<[u8; 8]> = (0..probes).map(|_| rand_bytes::<8>()).collect();
    push_res(
        probe_udp_burst(
            "shabnam",
            "shabnam",
            "HARSH",
            true,
            &[udp_addrs[0], udp_addrs[1], udp_addrs[2]],
            probes,
            speed,
            5.8,
            "0-RTT QUIC/RTP/DNS cloak",
            |i| {
                let hdr: &[u8] = match i % 3 {
                    0 => SHABNAM_QUIC_HDR,
                    1 => SHABNAM_RTP_HDR,
                    _ => SHABNAM_DNS_HDR,
                };
                let mut body = Vec::with_capacity(16);
                body.extend_from_slice(&shb_nonces[i]);
                body.extend_from_slice(b"SHB0RTT!");
                let mut p = Vec::with_capacity(hdr.len() + 4 + body.len() + 16);
                p.extend_from_slice(hdr);
                p.extend_from_slice(b"KSHB");
                p.extend_from_slice(&body);
                p.extend_from_slice(&mac16(&tok, b"shabnam", &body));
                p
            },
            |i, r| {
                let off = match i % 3 {
                    0 => SHABNAM_QUIC_HDR.len(),
                    1 => SHABNAM_RTP_HDR.len(),
                    _ => SHABNAM_DNS_HDR.len(),
                };
                r.len() >= off + 28
                    && &r[off..off + 4] == b"KSOK"
                    && &r[off + 4..off + 12] == &shb_nonces[i]
                    && ct_eq(
                        &r[r.len() - 16..],
                        &mac16(&tok, b"shabnam-ok", &r[off + 4..r.len() - 16]),
                    )
            },
        )
        .await,
    );

    // SARAB (asymmetric split-path + rotating QUIC/STUN PolyFrame cover)
    let ring = EpochKeyRing::from_secret(&tok);
    let pf_q = PolyFrame::new(CoverHeaderMode::QuicShort, ring.cover_cid(77, 1));
    let pf_s = PolyFrame::new(CoverHeaderMode::StunLike, ring.cover_cid(77, 1));
    let sarab_nonces: Vec<[u8; 8]> = (0..probes).map(|_| rand_bytes::<8>()).collect();
    push_res(
        probe_udp_burst(
            "sarab",
            "sarab",
            "HARSH",
            true,
            &[udp_addrs[0], udp_addrs[1]],
            probes,
            speed,
            5.6,
            "split-path QUIC/STUN cover",
            |i| {
                let n = sarab_nonces[i];
                let mut body = Vec::with_capacity(24);
                body.extend_from_slice(&n);
                body.extend_from_slice(&mac16(&tok, b"sarab", &n));
                if i % 2 == 0 {
                    pf_q.wrap(&body)
                } else {
                    pf_s.wrap(&body)
                }
            },
            |i, r| {
                pf_q.unwrap(r).or_else(|| pf_s.unwrap(r)).is_some_and(|b| {
                    b.len() == 24
                        && &b[..8] == &sarab_nonces[i]
                        && ct_eq(&b[8..24], &mac16(&tok, b"sarab-ok", &sarab_nonces[i]))
                })
            },
        )
        .await,
    );

    if !wartime_only {
        let fnt_enc = fountain::GenEncoder::new(1, &[0x77u8; 128], 64).expect("fnt enc");
        push_res(
            probe_udp_burst(
                "fnt",
                "fnt",
                "HARSH",
                true,
                u0,
                probes,
                speed,
                5.0,
                "GF(2) fountain rateless",
                |i| {
                    let fp = fnt_enc.packet(i as u32);
                    let mut w = Vec::with_capacity(20 + fp.len());
                    w.extend_from_slice(b"KFNT");
                    w.extend_from_slice(&mac16(&tok, b"fnt", &fp));
                    w.extend_from_slice(&fp);
                    w
                },
                |_, r| {
                    r.len() == 24
                        && &r[0..4] == b"KFOK"
                        && ct_eq(&r[8..24], &mac16(&tok, b"fnt-ok", &r[4..8]))
                },
            )
            .await,
        );

        let b_keys = BaranKeys::new(&tok);
        push_res(
            probe_udp_burst(
                "baran",
                "baran",
                "HARSH",
                false,
                &[udp_addrs[0], udp_addrs[1]],
                probes,
                speed,
                5.2,
                "GF(2) rateless multipath",
                |i| {
                    let meta = PacketMeta {
                        gen_id: 10,
                        seq: i as u32,
                        data_len: 96,
                        sym_len: 96,
                        path_seq: i as u16,
                        flags: 0,
                    };
                    baran::seal(&b_keys, &meta, &[0x42u8; 96], 12)
                },
                |i, r| {
                    baran::open(&b_keys, r).is_some_and(|(m, s)| m.seq == i as u32 && s.len() == 96)
                },
            )
            .await,
        );

        let k_tx = KavirKeys::derive(&tok, false);
        let k_rx = KavirKeys::derive(&tok, true);
        let mut k_enc = KavirEncoder::new(96, 16, 4).expect("kavir enc");
        push_res(
            probe_udp_burst(
                "kavir",
                "kavir",
                "HARSH",
                false,
                u0,
                probes,
                speed,
                5.0,
                "0-RTT sliding RLNC",
                |i| {
                    let msg = format!("kavir-pair-{i:02}").into_bytes();
                    let frames = k_enc.push_data(&msg).expect("push");
                    kavir::seal_frame(&k_tx, &frames[0])
                },
                |i, r| kavir::open_frame(&k_rx, r).is_some_and(|f| f.seq == i as u64),
            )
            .await,
        );

        let fhss_nonces: Vec<[u8; 10]> = (0..probes)
            .map(|i| {
                let mut n = [0u8; 10];
                n[0..2].copy_from_slice(&(i as u16).to_be_bytes());
                n[2..10].copy_from_slice(&rand_bytes::<8>());
                n
            })
            .collect();
        push_res(
            probe_udp_burst(
                "fhss",
                "fhss",
                "HARSH",
                false,
                &udp_addrs,
                probes,
                speed,
                4.8,
                "4-port crypto FHSS hop",
                |i| {
                    let n = fhss_nonces[i];
                    let mut p = Vec::with_capacity(30);
                    p.extend_from_slice(b"KFHS");
                    p.extend_from_slice(&n);
                    p.extend_from_slice(&mac16(&tok, b"KFHS", &n));
                    p
                },
                |i, r| {
                    r.len() == 30
                        && &r[0..4] == b"KFHS"
                        && &r[4..14] == &fhss_nonces[i]
                        && ct_eq(&r[14..30], &mac16(&tok, b"udp-ok", &fhss_nonces[i]))
                },
            )
            .await,
        );
    }

    // --- External Relay Carriers: Peyvand-Gost + Advanced FRP ---
    // Each method is probed at its configured relay endpoint; methods with no
    // deployed/configured relay are NOT_TESTED with the reason (never a plain
    // TCP echo relabelled as the relay method).
    for t in crate::gost_engine::PEYVAND_GOST_RELAY_TRANSPORTS {
        push_res(probe_relay_method(t, "PEYVAND_GOST_RELAY_ADDRS", tcp_addr, tok).await);
    }
    for t in crate::engines::FRP_ADVANCED {
        push_res(probe_relay_method(t, "FRP_ADVANCED_ADDRS", tcp_addr, tok).await);
    }
    // Generic relay rows probe whichever variant is configured (labelled).
    push_res(probe_generic_relay("peyvand-gost-relay", tcp_addr, tok).await);
    push_res(probe_generic_relay("frp", tcp_addr, tok).await);

    // --- Profile probes (codec/parameters on the real path, never winners) ---
    if !wartime_only {
        for (name, tier, bonus, note_ok) in [
            ("kcp-fec", "HARSH", 3.5, "[profile-probe: KcpFecCarrier parity shard over UDP to responder, responder recovered the un-sent shard; not a KCP session, never a winner] FEC recovery echo OK"),
            ("quic-stream", "HARSH", 3.0, "[profile-probe: QuicStreamFramer STREAM frame over UDP to responder; not a QUIC handshake, never a winner] stream-frame echo OK"),
            ("masque", "HARSH", 3.5, "[profile-probe: MASQUE CONNECT-UDP capsule framing over UDP to responder; no HTTP/3 session, never a winner] capsule echo OK"),
            ("media", "HARSH", 3.5, "[profile-probe: MediaSrtpFrame opus pacing + SRTP tag over UDP to responder; never a winner] SRTP frame echo OK"),
            ("siphon", "WARTIME", 4.4, "[profile-probe: siphon DNS query codec (TXT, kh.test) to responder, TXT answer; resolver striping not exercised, never a winner] DNS symbol echo OK"),
            ("chrono", "HARSH", 3.0, "[profile-probe: chrono-hop slot token verified by responder (port/profile in reply); traffic on pair port, hopped port not listened on, never a winner] slot echo OK"),
            ("ark", "WARTIME", 4.4, "[profile-probe: ArkBundle DTN store (dedup/expiry/priority drain) over UDP to responder; custody transfer not exercised, never a winner] bundle echo OK"),
            ("wave", "HARSH", 3.5, "[profile-probe: WaveMeshRouter ingest (dedup, ttl-1, hop+1) over UDP to responder; multi-hop mesh not exercised, never a winner] wave echo OK"),
        ] {
            push_res(
                probe_udp_burst(
                    name, name, tier, false, u0, 4, false, bonus, note_ok,
                    |i| profile_udp_packet(name, &tok, i),
                    |i, r| profile_udp_reply_ok(name, &tok, i, r),
                )
                .await,
            );
        }
        push_res(probe_phantom(tcp_addr, tok).await);
        push_res(not_tested_result(
            "ghost",
            "ghost",
            "HARSH",
            false,
            not_tested_reason("ghost", false),
        ));
    }

    // --- WARTIME / BLACKOUT / DNS SURVIVAL FAMILY ---
    let chirp = ChirpCodec::new(&tok);
    push_res(
        probe_udp_burst(
            "chirp",
            "chirp",
            "WARTIME",
            false,
            u0,
            probes,
            false,
            4.8,
            "LoRa-style SF3 spread",
            |i| {
                let mut cs = chirp
                    .spread((i + 1) as u32, 3, b"chirp-blackout-probe")
                    .expect("spread");
                cs.swap_remove(i % 3)
            },
            |i, r| {
                chirp
                    .despread_one(r)
                    .is_some_and(|(s, _, p)| s == (i + 1) as u32 && p == b"chirp-blackout-probe")
            },
        )
        .await,
    );

    // BADSABA: Real RFC 1035 Binary DNS TXT Query/Response (the #1 wartime last-resort tunnel)
    let beacon = BeaconDnsCodec::new(&tok, "kh.test")?;
    let dns_txids: Vec<u16> = (0..probes)
        .map(|i| 0x4B00u16.wrapping_add(i as u16))
        .collect();
    push_res(
        probe_udp_burst(
            "badsaba",
            "badsaba",
            "WARTIME",
            true,
            u0,
            probes,
            false,
            5.5,
            "RFC1035 DNS TXT tunnel OK",
            |i| {
                let q = beacon
                    .encode_qname(i as u16, b"badsaba-dns-v41")
                    .expect("qname");
                build_dns_txt_query(dns_txids[i], &q)
            },
            |i, r| {
                parse_dns_txt_response(r, dns_txids[i])
                    .and_then(|txt| std::str::from_utf8(&txt).ok().map(|s| s.to_string()))
                    .and_then(|q| beacon.decode_qname(&q))
                    .is_some_and(|(s, p)| s == i as u16 && p == b"badsaba-dns-v41")
            },
        )
        .await,
    );

    push_res(
        probe_udp_burst(
            "beacon",
            "beacon",
            "WARTIME",
            false,
            u0,
            probes,
            false,
            4.4,
            "DNS Base32 SOS beacon",
            |i| {
                let q = beacon
                    .encode_qname(i as u16, b"beacon-sos-v41")
                    .expect("qname");
                let mut w = Vec::with_capacity(4 + q.len());
                w.extend_from_slice(b"KBCN");
                w.extend_from_slice(q.as_bytes());
                w
            },
            |i, r| {
                r.len() > 4
                    && &r[0..4] == b"KBOK"
                    && std::str::from_utf8(&r[4..])
                        .ok()
                        .and_then(|q| beacon.decode_qname(q))
                        .is_some_and(|(s, p)| s == i as u16 && p == b"beacon-sos-v41")
            },
        )
        .await,
    );

    // Covert-Pulse (<96B) ultra-tiny blackout heartbeat
    push_res(
        probe_udp_burst(
            "pulse",
            "beacon",
            "WARTIME",
            false,
            u0,
            probes,
            false,
            4.6,
            "Covert-Pulse <96B control",
            |i| {
                let seq = (i as u32) + 1;
                let sb = seq.to_be_bytes();
                let mut body = [0u8; 12];
                body[0..4].copy_from_slice(&sb);
                body[4..12].copy_from_slice(&mac16(&tok, b"pulse", &sb)[..8]);
                let mut pe = PulseEngine::new();
                pe.emit(PulseOp::Heartbeat, seq, &body).unwrap_or_default()
            },
            |i, r| {
                let seq = (i as u32) + 1;
                let sb = seq.to_be_bytes();
                let mut pe = PulseEngine::new();
                pe.ingest(r).is_some_and(|d| {
                    let p = d.payload.as_slice();
                    p.len() == 12
                        && p[0..4] == sb
                        && ct_eq(&p[4..12], &mac16(&tok, b"pulse-ok", &sb)[..8])
                })
            },
        )
        .await,
    );

    // --- IPv6 methods ---
    // tcp6/udp6 are probed for real when the pair link is IPv6, when the
    // operator gives the responder's IPv6 via PEYVAND_PAIR_PEER_V6, or when
    // a hostname link has an AAAA record. Otherwise NOT_TESTED with the fix.
    let v6_tcp = if tcp_addr.is_ipv6() {
        Some(tcp_addr)
    } else {
        peer_v6_target(&link.host, link.base_port).await
    };
    if let Some(v6_addr) = v6_tcp {
        let v6_udp = [SocketAddr::new(
            v6_addr.ip(),
            link.base_port.saturating_add(1),
        )];
        push_res(
            probe_tcp_variant(
                v6_addr,
                tok,
                "tcp6",
                "tcp6",
                "DAILY",
                true,
                "TCP over IPv6 authenticated echo OK (IPv6 path open)",
            )
            .await,
        );
        let v6_nonces: Vec<[u8; 10]> = (0..probes)
            .map(|i| {
                let mut n = [0u8; 10];
                n[0..2].copy_from_slice(&(i as u16).to_be_bytes());
                n[2..10].copy_from_slice(&rand_bytes::<8>());
                n
            })
            .collect();
        push_res(
            probe_udp_burst(
                "udp6",
                "udp6",
                "DAILY",
                true,
                &v6_udp,
                probes,
                speed,
                1.0,
                "UDP over IPv6 datagrams OK (IPv6 path open)",
                |i| {
                    let n = v6_nonces[i];
                    let mut p = Vec::with_capacity(30);
                    p.extend_from_slice(b"KUDP");
                    p.extend_from_slice(&n);
                    p.extend_from_slice(&mac16(&tok, b"KUDP", &n));
                    p
                },
                |i, r| {
                    r.len() == 30
                        && &r[0..4] == b"KUDP"
                        && &r[4..14] == &v6_nonces[i]
                        && ct_eq(&r[14..30], &mac16(&tok, b"udp-ok", &v6_nonces[i]))
                },
            )
            .await,
        );
    } else {
        push_res(not_tested_result(
            "tcp6",
            "tcp6",
            "DAILY",
            true,
            not_tested_reason("tcp6", true),
        ));
        push_res(not_tested_result(
            "udp6",
            "udp6",
            "DAILY",
            true,
            not_tested_reason("udp6", true),
        ));
    }
    // g6 + kernel tunnels + helpers: probed for real when already created/
    // configured on this server, NOT_TESTED with the exact setup step else.
    push_res(probe_kernel_tunnel("g6", link.base_port, tok).await);
    if !wartime_only {
        for name in [
            "gre-4in6",
            "gre-6to4",
            "gre",
            "ipip",
            "sit",
            "gretap",
            "vxlan",
            "geneve",
            "l2tp",
            "wireguard",
            "peyvand_light",
        ] {
            push_res(probe_kernel_tunnel(name, link.base_port, tok).await);
        }
        for name in [
            "backhaul", "xray", "sshfwd", "cluster", "mesh", "lb", "rescue", "revpath", "pathtest",
        ] {
            push_res(probe_helper_engine(name, link.base_port, tok).await);
        }
    }

    // Real SSH reachability check (for ssh:// & sshfwd fallback)
    push_res(probe_ssh_banner(&link.host, opts.ssh_port).await);

    let report =
        PairMatrixReport::build_with_mode(link.host.clone(), link.base_port, opts.mode, results);
    if opts.seed_intelligence {
        report.seed_intelligence();
    }
    let table = report.format_table();

    if let Some(p) = out_env_path {
        let _ = std::fs::write(p, report.to_env_text());
    }
    if let Some(p) = out_txt_path {
        let _ = std::fs::write(p, &table);
    }

    if let Ok(Ok(mut s)) = timeout(TCP_TIMEOUT, TcpStream::connect(tcp_addr)).await {
        let bytes = table.as_bytes();
        let tag = mac16(&tok, b"report", bytes);
        let mut pkt = Vec::with_capacity(24 + bytes.len());
        pkt.extend_from_slice(b"KREP");
        pkt.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        pkt.extend_from_slice(&tag);
        pkt.extend_from_slice(bytes);
        let _ = timeout(TCP_TIMEOUT, s.write_all(&pkt)).await;
        let mut ack = [0u8; 4];
        let _ = timeout(Duration::from_secs(2), s.read_exact(&mut ack)).await;
    }

    Ok(report)
}

// ============================================================================
// Live Auto-Setup & Auto-Optimize Real-Exit Multi-Carrier Prober (`auto-probe`)
// ============================================================================

#[derive(Clone)]
pub struct AutoProbeCfg {
    pub key: Vec<u8>,
    pub exit_pub: Vec<u8>,
    pub camo: Option<CamoCfg>,
    pub candidates: Vec<String>,
    pub rounds: usize,
    pub connect_timeout: Duration,
    pub live_progress: bool,
}

#[derive(Clone, Debug)]
pub struct MiniGoodputResult {
    pub measured: bool,
    pub throughput_mbps: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub handshake_stability_pct: f64,
    pub bytes_received: u64,
    pub bytes_expected: u64,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct AutoProbeEntry {
    pub uri: String,
    pub carrier: String,
    pub family: &'static str,
    pub tier: &'static str,
    pub reachable: bool,
    pub sent: usize,
    pub received: usize,
    pub loss_pct: f64,
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub score: f64,
    pub verdict: &'static str,
    pub note: String,
    /// Real mini-goodput data transfer measured per method (not just handshake/ping).
    pub throughput_mbps: f64,
    /// Handshake + transfer stability across the mini test, percent.
    pub handshake_stability_pct: f64,
    /// Whether a real data transfer was measured (vs handshake-only fallback).
    pub mini_goodput_measured: bool,
}

#[derive(Clone, Debug)]
pub struct AutoProbeReport {
    pub entries: Vec<AutoProbeEntry>,
    pub best_primary_uri: String,
    pub best_primary_carrier: String,
    pub best_failover_uri: String,
    pub best_failover_carrier: String,
    pub best_harsh_uri: String,
    pub best_wartime_uri: String,
    pub ranked_pool_uris: Vec<String>,
    pub network_assessment: &'static str,
    pub recommended_morph: &'static str,
    pub recommended_sbsx_profile: &'static str,
    pub recommended_auto_vanguard: &'static str,
}

fn auto_probe_tier(carrier: &str) -> &'static str {
    match carrier {
        "badsaba" | "ssh" => "WARTIME",
        "zalzal" | "shabnam" | "sarab" | "sangar" | "wss" | "fnt" => "HARSH",
        // Novel anti-DPI methods (v0.42)
        "sadaf" | "nafas" | "tufan" => "HARSH",
        "peygham" => "WARTIME", // ultra-stealth CDN/DoH fragmented-H2 fallback
        "gost" => "HARSH",
        _ if carrier.starts_with("peyvand-gost-relay-") => "HARSH",
        _ if carrier.starts_with("frp-") => "HARSH",
        _ => "DAILY",
    }
}

fn auto_probe_bonus(carrier: &str) -> f64 {
    match carrier {
        "sadaf" => 4.8,
        "nafas" => 5.0,
        "tufan" => 5.4,
        "peygham" => 5.0,
        "gost" => 4.0,
        _ if carrier.starts_with("peyvand-gost-relay-") => 3.8,
        _ if carrier.starts_with("frp-") => 3.5,
        "zalzal" => 5.8,
        "sangar" => 5.6,
        "shabnam" => 5.5,
        "sarab" => 5.4,
        "sbsx" => 5.0,
        "wss" => 4.2,
        "ktunnel" => 4.0,
        "fnt" => 4.4,
        "badsaba" => 2.0,
        "tcp" => 2.5,
        "ws" => 2.0,
        "udp" => 1.5,
        _ => 1.0,
    }
}

/// True when a candidate URI points at this host itself. Such a row measures the
/// loopback interface, not the path to the Exit, and must never win auto-setup
/// or enter the ranked Exit pool.
pub fn uri_is_loopback(uri: &str) -> bool {
    let rest = uri.split("://").nth(1).unwrap_or(uri);
    let host = rest
        .split(['/', '?', ';'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    let host = if let Some(h) = host.strip_prefix('[') {
        h.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
    };
    host == "127.0.0.1"
        || host.starts_with("127.")
        || host == "::1"
        || host.eq_ignore_ascii_case("localhost")
}

impl AutoProbeEntry {
    pub fn real_reachable(&self) -> bool {
        self.reachable && !uri_is_loopback(&self.uri)
    }
}

impl AutoProbeReport {
    pub fn build(mut entries: Vec<AutoProbeEntry>) -> Self {
        entries.sort_by(|a, b| {
            let a_last = a.carrier == "badsaba";
            let b_last = b.carrier == "badsaba";
            b.real_reachable()
                .cmp(&a.real_reachable())
                .then(b.reachable.cmp(&a.reachable))
                .then(a_last.cmp(&b_last))
                .then(b.score.total_cmp(&a.score))
                .then(
                    b.handshake_stability_pct
                        .total_cmp(&a.handshake_stability_pct),
                )
                .then(a.jitter_ms.total_cmp(&b.jitter_ms))
                .then(a.loss_pct.total_cmp(&b.loss_pct))
                .then(a.rtt_ms.total_cmp(&b.rtt_ms))
        });

        let primary = entries
            .iter()
            .find(|e| e.real_reachable() && e.carrier != "badsaba")
            .or_else(|| entries.iter().find(|e| e.real_reachable()));

        let best_primary_uri = primary
            .map(|e| e.uri.clone())
            .or_else(|| entries.first().map(|e| e.uri.clone()))
            .unwrap_or_default();
        let best_primary_carrier = primary
            .map(|e| e.carrier.clone())
            .unwrap_or_else(|| "none".to_string());
        let primary_fam = primary.map(|e| e.family).unwrap_or("");

        let failover = entries
            .iter()
            .find(|e| {
                e.real_reachable()
                    && e.uri != best_primary_uri
                    && e.family != primary_fam
                    && e.carrier != "badsaba"
            })
            .or_else(|| {
                entries.iter().find(|e| {
                    e.real_reachable() && e.uri != best_primary_uri && e.family != primary_fam
                })
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.real_reachable() && e.uri != best_primary_uri)
            });

        let best_failover_uri = failover.map(|e| e.uri.clone()).unwrap_or_default();
        let best_failover_carrier = failover
            .map(|e| e.carrier.clone())
            .unwrap_or_else(|| "none".to_string());

        let best_harsh_uri = entries
            .iter()
            .find(|e| e.real_reachable() && e.tier == "HARSH")
            .or(primary)
            .map(|e| e.uri.clone())
            .unwrap_or_default();

        let best_wartime_uri = entries
            .iter()
            .find(|e| e.real_reachable() && e.carrier == "badsaba")
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.real_reachable() && e.tier == "WARTIME")
            })
            .or_else(|| {
                entries.iter().find(|e| {
                    e.real_reachable()
                        && matches!(e.carrier.as_str(), "sangar" | "shabnam" | "sarab" | "wss")
                })
            })
            .or(primary)
            .map(|e| e.uri.clone())
            .unwrap_or_default();

        // Build ordered Autopilot pool: primary -> orthogonal failover -> top working carriers -> wartime DNS
        let mut ranked_pool_uris: Vec<String> = Vec::new();
        fn push_unique(list: &mut Vec<String>, u: &str) {
            if !u.is_empty() && !list.iter().any(|x| x == u) {
                list.push(u.to_string());
            }
        }
        if primary.is_some() {
            push_unique(&mut ranked_pool_uris, &best_primary_uri);
        }
        push_unique(&mut ranked_pool_uris, &best_failover_uri);
        push_unique(&mut ranked_pool_uris, &best_harsh_uri);
        // Include EVERY passing carrier (no 5-carrier cap) ordered from strongest to slowest.
        for e in &entries {
            if e.real_reachable() && e.carrier != "badsaba" {
                push_unique(&mut ranked_pool_uris, &e.uri);
            }
        }
        // Keep wartime DNS survival right after fast carriers.
        for e in &entries {
            if e.carrier == "badsaba" && !uri_is_loopback(&e.uri) {
                push_unique(&mut ranked_pool_uris, &e.uri);
            }
        }
        // Append remaining currently-blocked carriers at the tail (already marked in `st.failed`)
        // so Autopilot + Hot-Spares + Canary continuously monitor ALL methods and learn when routes reopen.
        // Loopback candidates never enter the Exit pool: they point at this host.
        for e in &entries {
            if !uri_is_loopback(&e.uri) {
                push_unique(&mut ranked_pool_uris, &e.uri);
            }
        }

        let ok_cnt = entries.iter().filter(|e| e.real_reachable()).count();
        let fast_udp_ok = entries.iter().any(|e| {
            e.real_reachable()
                && matches!(
                    e.carrier.as_str(),
                    "sbsx" | "zalzal" | "shabnam" | "sarab" | "udp" | "fnt"
                )
        });
        let tcp_ok = entries.iter().any(|e| {
            e.real_reachable()
                && matches!(
                    e.carrier.as_str(),
                    "tcp" | "sangar" | "wss" | "ws" | "ktunnel"
                )
        });
        let dns_ok = entries
            .iter()
            .any(|e| e.real_reachable() && e.carrier == "badsaba");
        let blocked_cnt = entries.len().saturating_sub(ok_cnt);

        let network_assessment = if ok_cnt == 0 {
            "TOTAL BLACKOUT (0/ALL PASS — TRY BRIDGE OR BADSABA OVER DOMESTIC DNS)"
        } else if !fast_udp_ok && !tcp_ok && dns_ok {
            "WARTIME / BLACKOUT — ONLY BADSABA DNS SURVIVED"
        } else if !fast_udp_ok && tcp_ok {
            "UDP BLOCKED — TCP/SANGAR/WSS WINNERS SELECTED"
        } else if blocked_cnt >= 3 {
            "HEAVY SELECTIVE DPI — AUTOPILOT + VANGUARD ARMED"
        } else if blocked_cnt >= 1 {
            "PARTIAL FILTERING — OPTIMAL MULTI-CARRIER POOL SELECTED"
        } else {
            "OPEN / CLEAN PATH — FASTEST MULTI-CARRIER POOL SELECTED"
        };

        let recommended_morph = if blocked_cnt >= 2 { "auto" } else { "off" };
        let recommended_sbsx_profile = if ok_cnt == 0 || blocked_cnt >= 5 {
            "blackout"
        } else if blocked_cnt >= 2 {
            "stealth"
        } else {
            "wisp"
        };
        let recommended_auto_vanguard = if entries.iter().any(|e| {
            e.real_reachable()
                && matches!(
                    e.carrier.as_str(),
                    "zalzal" | "shabnam" | "sarab" | "sangar"
                )
        }) {
            "on"
        } else {
            "off"
        };

        Self {
            entries,
            best_primary_uri,
            best_primary_carrier,
            best_failover_uri,
            best_failover_carrier,
            best_harsh_uri,
            best_wartime_uri,
            ranked_pool_uris,
            network_assessment,
            recommended_morph,
            recommended_sbsx_profile,
            recommended_auto_vanguard,
        }
    }

    pub fn persist_intelligence(&self, ap_state_path: Option<&str>) {
        if let Some(lp) = intelligence::learn_state_path() {
            if let Some(parent) = std::path::Path::new(&lp).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = intelligence::load_global_bandit(&lp);
        }
        let reg = TransportRegistry::global();
        for e in &self.entries {
            if uri_is_loopback(&e.uri) {
                continue;
            }
            let rtt = if e.reachable { e.rtt_ms } else { 999.0 };
            let loss_pm = (e.loss_pct * 10.0).round().clamp(0.0, 1000.0) as u16;
            if let Some(kind) = CarrierKind::from_str(&e.carrier) {
                reg.record_outcome(kind, e.reachable, rtt, loss_pm);
            }
            for _ in 0..3 {
                record_global_carrier_outcome(&e.carrier, e.reachable, rtt, e.loss_pct);
            }
        }
        intelligence::flush_learned_state();

        let Some(ap_path) = ap_state_path.filter(|p| !p.is_empty() && *p != "off") else {
            return;
        };
        if let Some(parent) = std::path::Path::new(ap_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut st = autopilot::State::load(ap_path);
        brain::init(Some(ap_path));
        let now = now_unix();
        let hour = local_hour(now, detect_tz_offset_min());
        let snap = TelemetrySnapshot {
            hour_utc: ((now / 3600) % 24) as f64,
            ..Default::default()
        };
        for e in &self.entries {
            if uri_is_loopback(&e.uri) {
                continue;
            }
            if e.reachable {
                let ttr = Duration::from_millis(e.rtt_ms.round().max(1.0) as u64);
                st.record_win(&e.carrier, ttr);
                st.record_block(&e.carrier, true, hour);
                st.record_hourly_win(hour, &e.carrier);
                st.failed.remove(&e.uri);
                brain::vanguard_outcome(
                    &e.carrier,
                    &snap,
                    (e.score / 100.0).clamp(0.15, 0.99),
                    now,
                );
            } else {
                st.record_fail(&e.carrier);
                st.record_block(&e.carrier, false, hour);
                st.failed.insert(e.uri.clone(), now);
                brain::vanguard_outcome(&e.carrier, &snap, 0.05, now);
            }
        }
        st.push(
            "auto_probe",
            &format!(
                "primary={} failover={} pool={}",
                self.best_primary_carrier,
                self.best_failover_carrier,
                self.ranked_pool_uris.len()
            ),
        );
        st.save(ap_path);
        brain::save_now();
    }

    pub fn format_table(&self) -> String {
        let mut out = String::new();
        out.push_str("
========================================================================================================
");
        out.push_str(
            "  PEYVAND AUTO-SETUP LIVE TUNNEL PROBE (REAL CARRIER DIAL + NOISE_IK HANDSHAKE)
",
        );
        out.push_str("========================================================================================================
");
        out.push_str(&format!(
            "  {:<2} {:<10} {:<8} {:<13} {:<6} {:<8} {:<8} {:<9} {:<5} {}
",
            "#",
            "CARRIER",
            "TIER",
            "FAMILY",
            "LOSS",
            "RTT",
            "JITTER",
            "VERDICT",
            "SCR",
            "ENDPOINT / NOTE"
        ));
        out.push_str("--------------------------------------------------------------------------------------------------------
");
        for (i, e) in self.entries.iter().enumerate() {
            let loss_s = format!("{:.0}%", e.loss_pct);
            let rtt_s = if e.reachable {
                format!("{:.1}ms", e.rtt_ms)
            } else {
                "-".into()
            };
            let jit_s = if e.reachable {
                format!("{:.1}ms", e.jitter_ms)
            } else {
                "-".into()
            };
            let badge = if e.reachable && uri_is_loopback(&e.uri) {
                "LOOPBACK"
            } else if e.real_reachable() && e.uri == self.best_primary_uri {
                "BEST #1"
            } else if e.real_reachable() && e.carrier == "badsaba" {
                "SURVIVOR"
            } else {
                e.verdict
            };
            out.push_str(&format!(
                "  {:<2} {:<10} {:<8} {:<13} {:<6} {:<8} {:<8} {:<9} {:>5.1} {} ({})
",
                i + 1,
                e.carrier,
                e.tier,
                e.family,
                loss_s,
                rtt_s,
                jit_s,
                badge,
                e.score,
                e.uri,
                e.note
            ));
        }
        let ok_cnt = self.entries.iter().filter(|e| e.real_reachable()).count();
        out.push_str("--------------------------------------------------------------------------------------------------------
");
        out.push_str(&format!(
            "  [NETWORK ASSESSMENT]     {}
",
            self.network_assessment
        ));
        out.push_str(&format!("  [PASSED CARRIERS]        {}/{} verified end-to-end with Noise_IK (loopback rows excluded)
", ok_cnt, self.entries.len()));
        out.push_str(&format!(
            "  [AUTO-SELECTED #1]       {}  ({})
",
            self.best_primary_carrier, self.best_primary_uri
        ));
        if !self.best_failover_uri.is_empty() {
            out.push_str(&format!(
                "  [ORTHOGONAL FAILOVER]    {}  ({})
",
                self.best_failover_carrier, self.best_failover_uri
            ));
        }
        if !self.best_wartime_uri.is_empty() {
            out.push_str(&format!(
                "  [WARTIME SURVIVOR]       {}
",
                self.best_wartime_uri
            ));
        }
        out.push_str(&format!(
            "  [AUTOPILOT POOL]         {}
",
            self.ranked_pool_uris.join(",")
        ));
        out.push_str(&format!(
            "  [AI SEEDED & ARMED]      MORPH={} | SBSX={} | AUTO_VANGUARD={} | bandit+brain+autopilot saved
",
            self.recommended_morph, self.recommended_sbsx_profile, self.recommended_auto_vanguard
        ));
        out.push_str("========================================================================================================
");
        out
    }

    pub fn to_env_text(&self) -> String {
        let ok_cnt = self.entries.iter().filter(|e| e.real_reachable()).count();
        format!(
            "AUTO_PROBE_OK_COUNT={}\nAUTO_PROBE_TOTAL={}\nBEST_PRIMARY_CARRIER={}\nBEST_PRIMARY_URI=\"{}\"\nBEST_FAILOVER_CARRIER={}\nBEST_FAILOVER_URI=\"{}\"\nBEST_HARSH_URI=\"{}\"\nBEST_WARTIME_URI=\"{}\"\nBEST_EXIT_POOL=\"{}\"\nRECOMMENDED_MORPH={}\nRECOMMENDED_SBSX_PROFILE={}\nRECOMMENDED_AUTO_VANGUARD={}\nNETWORK_ASSESSMENT=\"{}\"\n",
            ok_cnt,
            self.entries.len(),
            self.best_primary_carrier,
            self.best_primary_uri.replace('"', ""),
            self.best_failover_carrier,
            self.best_failover_uri.replace('"', ""),
            self.best_harsh_uri.replace('"', ""),
            self.best_wartime_uri.replace('"', ""),
            self.ranked_pool_uris.join(",").replace('"', ""),
            self.recommended_morph,
            self.recommended_sbsx_profile,
            self.recommended_auto_vanguard,
            self.network_assessment.replace('"', "'"),
        )
    }
}

fn encode_socks5_host(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + host.len() + 2);
    // SOCKS5-style: ATYP=3 domain; ADDRESS=len+bytes; PORT=BE u16
    out.push(3u8);
    let hb = host.as_bytes();
    out.push(hb.len().min(255) as u8);
    out.extend_from_slice(&hb[..hb.len().min(255)]);
    out.extend_from_slice(&port.to_be_bytes());
    out
}

pub const MINI_GOODPUT_BYTES: usize = 64 * 1024;
pub const MINI_GOODPUT_TIMEOUT: Duration = Duration::from_secs(12);

/// Real mini-goodput data transfer test measuring throughput + jitter + loss +
/// handshake stability through one tunnel method (not just handshake/ping).
///
/// Opens a mux stream through `link` to a real HTTP target
/// (default `speed.cloudflare.com:80`, `/__down?bytes=N`, override with
/// `PEYVAND_AUTO_PROBE_GOODPUT_TARGET` / `_HOST` / `_PORT` / `_PATH`),
/// requests `MINI_GOODPUT_BYTES`, measures received bytes, per-chunk jitter,
/// shortfall loss, and handshake success. Never fakes a passing result:
/// `measured=false` when no data path is available.
pub async fn measure_mini_goodput_via_mux(
    link: crate::link::Link,
    handshake_ok: bool,
) -> MiniGoodputResult {
    let (host, port) = {
        let hp = std::env::var("PEYVAND_AUTO_PROBE_GOODPUT_TARGET").unwrap_or_default();
        if let Some((h, p)) = hp.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(80))
        } else if !hp.is_empty() {
            (hp, 80)
        } else {
            (
                std::env::var("PEYVAND_AUTO_PROBE_GOODPUT_HOST")
                    .unwrap_or_else(|_| "speed.cloudflare.com".into()),
                std::env::var("PEYVAND_AUTO_PROBE_GOODPUT_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(80),
            )
        }
    };
    let path = std::env::var("PEYVAND_AUTO_PROBE_GOODPUT_PATH")
        .unwrap_or_else(|_| format!("/__down?bytes={MINI_GOODPUT_BYTES}"));
    let expected = MINI_GOODPUT_BYTES as u64;

    let unmeasured = |note: &str| MiniGoodputResult {
        measured: false,
        throughput_mbps: 0.0,
        jitter_ms: 0.0,
        loss_pct: 0.0,
        handshake_stability_pct: if handshake_ok { 100.0 } else { 0.0 },
        bytes_received: 0,
        bytes_expected: expected,
        note: note.chars().take(48).collect(),
    };

    let mux = crate::mux::MuxCarrier::spawn(link, Duration::from_secs(60));
    let target = encode_socks5_host(&host, port);
    let mut stream = match timeout(Duration::from_secs(10), mux.open_stream(&target)).await {
        Ok(crate::mux::MuxOpenResult::Opened(s)) => s,
        Ok(crate::mux::MuxOpenResult::Refused) => return unmeasured("mux open refused"),
        Ok(crate::mux::MuxOpenResult::CarrierDead) => return unmeasured("carrier dead"),
        Err(_) => return unmeasured("mux open timeout"),
    };

    let req =
        format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: peyvand-autopilot\r\n\r\n");
    let t0 = Instant::now();
    if stream.send_data(req.as_bytes()).await.is_err() {
        return unmeasured("send failed");
    }
    let _ = stream.send_fin().await;

    let mut received: u64 = 0;
    let mut chunk_times = Vec::new();
    let mut last_chunk = t0;
    let mut chunks = 0u64;
    let deadline = t0 + MINI_GOODPUT_TIMEOUT;
    while received < expected && Instant::now() < deadline {
        let remain = deadline.saturating_duration_since(Instant::now());
        match timeout(remain.min(Duration::from_secs(4)), stream.recv_chunk()).await {
            Ok(Ok(Some(data))) => {
                let now = Instant::now();
                let dt = now.duration_since(last_chunk).as_secs_f64() * 1000.0;
                last_chunk = now;
                if chunks > 0 {
                    chunk_times.push(dt);
                }
                chunks += 1;
                received += data.len() as u64;
            }
            Ok(Ok(None)) => break, // FIN
            Ok(Err(_)) => break,
            Err(_) => break, // timeout
        }
    }
    let elapsed = t0.elapsed().as_secs_f64().max(1e-3);
    let throughput_mbps = (received as f64 * 8.0 / 1_000_000.0) / elapsed;
    let jitter_ms = if chunk_times.len() >= 2 {
        let mean = chunk_times.iter().sum::<f64>() / chunk_times.len() as f64;
        let var =
            chunk_times.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / chunk_times.len() as f64;
        var.sqrt()
    } else {
        0.0
    };
    let loss_pct = if expected == 0 {
        0.0
    } else {
        (100.0 * (1.0 - (received as f64 / expected as f64))).clamp(0.0, 100.0)
    };
    // We measured *some* real data? HTTP headers alone count as real transfer but shortfall
    // loss then reflects response size vs requested bytes; that is honest.
    let measured = received > 0;
    let stability_pct = if handshake_ok && measured {
        (100.0 - (jitter_ms / 20.0).min(40.0) - loss_pct * 0.25).clamp(0.0, 100.0)
    } else if handshake_ok {
        50.0
    } else {
        0.0
    };
    MiniGoodputResult {
        measured,
        throughput_mbps: if measured { throughput_mbps } else { 0.0 },
        jitter_ms,
        loss_pct: if measured { loss_pct } else { 100.0 },
        handshake_stability_pct: stability_pct,
        bytes_received: received,
        bytes_expected: expected,
        note: if measured {
            format!("mini-goodput {received}B {throughput_mbps:.2}Mbps")
        } else {
            "no data".into()
        },
    }
}

pub async fn run_auto_probe(
    cfg: &AutoProbeCfg,
    ap_state_path: Option<&str>,
    out_env_path: Option<&str>,
    out_txt_path: Option<&str>,
) -> Result<AutoProbeReport> {
    let rounds = cfg.rounds.clamp(1, 5);
    let udp_key = cfg
        .camo
        .as_ref()
        .map(|c| c.secret.clone())
        .unwrap_or_default();
    let total = cfg.candidates.len();
    let mut entries = Vec::with_capacity(total);

    if cfg.live_progress {
        println!("
[auto-probe] Testing {total} live tunnel method(s) against Exit ({rounds} Noise_IK handshake round(s) each)...");
        let _ = std::io::stdout().flush();
    }

    for (idx, uri) in cfg.candidates.iter().enumerate() {
        let carrier = carrier_of(uri);
        let family = transport_family(carrier);
        let tier = auto_probe_tier(carrier);
        let trial_to = if carrier == "badsaba" {
            cfg.connect_timeout.max(Duration::from_secs(9))
        } else {
            cfg.connect_timeout.max(Duration::from_secs(4))
        };
        let tx = AutoTransport {
            camo: cfg.camo.clone(),
            udp_auth_key: udp_key.clone(),
            connect_timeout: trial_to,
        };
        if cfg.live_progress {
            print!(
                "  [{:>2}/{:<2}] testing {:<10} [{:<7}] {:<36} ... ",
                idx + 1,
                total,
                carrier,
                tier,
                uri
            );
            let _ = std::io::stdout().flush();
        }
        let mut rtts = Vec::with_capacity(rounds);
        let mut last_err = String::new();
        let mut last_link: Option<crate::link::Link> = None;
        for _ in 0..rounds {
            let t0 = Instant::now();
            match timeout(trial_to, tx.dial(uri)).await {
                Ok(Ok(raw)) => {
                    match timeout(trial_to, link::initiate(raw, &cfg.key, &cfg.exit_pub)).await {
                        Ok(Ok(lk)) => {
                            rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                            last_link = Some(lk);
                        }
                        Ok(Err(e)) => last_err = format!("noise: {e}"),
                        Err(_) => last_err = "noise handshake timeout".into(),
                    }
                }
                Ok(Err(e)) => last_err = e.to_string(),
                Err(_) => last_err = "connect timeout".into(),
            }
        }
        let ok = rtts.len();
        let hs_loss = 100.0 * (1.0 - ok as f64 / rounds as f64);
        let (rtt, hs_jit) = rtt_stats(&rtts);

        // Real mini-goodput data transfer on every passing method:
        // throughput + jitter + loss + handshake stability, not just handshake/ping.
        let mut mg = MiniGoodputResult {
            measured: false,
            throughput_mbps: 0.0,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            handshake_stability_pct: 0.0,
            bytes_received: 0,
            bytes_expected: 0,
            note: String::new(),
        };
        if ok > 0 {
            if let Some(lk) = last_link.take() {
                mg = measure_mini_goodput_via_mux(lk, ok == rounds).await;
            }
        }

        let loss = if mg.measured { mg.loss_pct } else { hs_loss };
        let jit = if mg.measured { mg.jitter_ms } else { hs_jit };
        let mbps = if mg.measured { mg.throughput_mbps } else { 0.0 };
        let (score, verdict) =
            compute_proto_score(ok > 0, loss, rtt, jit, mbps, auto_probe_bonus(carrier));
        let mut note = if ok > 0 {
            format!("Noise_IK {ok}/{rounds} OK")
        } else if last_err.is_empty() {
            "unreachable".into()
        } else {
            last_err.chars().take(140).collect()
        };
        if ok > 0 {
            if mg.measured {
                note = format!("{note}; {}", mg.note);
            } else {
                note = format!("{note}; handshake-only ({})", mg.note);
            }
        }
        if cfg.live_progress {
            if ok > 0 {
                println!(
                    "PASS  {:>5.1}ms  loss={:>3.0}%  score={:>4.1}",
                    rtt, loss, score
                );
            } else {
                println!("FAIL  ({note})");
            }
            let _ = std::io::stdout().flush();
        }
        entries.push(AutoProbeEntry {
            uri: uri.clone(),
            carrier: carrier.to_string(),
            family,
            tier,
            reachable: ok > 0,
            sent: rounds,
            received: ok,
            loss_pct: loss,
            rtt_ms: rtt,
            jitter_ms: jit,
            score,
            verdict,
            note,
            throughput_mbps: mg.throughput_mbps,
            handshake_stability_pct: mg.handshake_stability_pct,
            mini_goodput_measured: mg.measured,
        });
    }

    let report = AutoProbeReport::build(entries);
    report.persist_intelligence(ap_state_path);
    let table = report.format_table();
    if let Some(p) = out_env_path {
        let _ = std::fs::write(p, report.to_env_text());
    }
    if let Some(p) = out_txt_path {
        let _ = std::fs::write(p, &table);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_link_roundtrips_ipv4_and_ipv6() {
        let l4 = PairLink::generate("185.10.20.30", 29440, "exit");
        assert_eq!(PairLink::parse(&l4.to_uri()).unwrap(), l4);
        let l6 = PairLink::generate("2001:db8::1", 29440, "entry");
        assert_eq!(PairLink::parse(&l6.to_uri()).unwrap(), l6);
        assert!(PairLink::parse("http://bad").is_err());
        assert!(PairLink::parse("peyvand-pair://short@1.2.3.4:29440").is_err());
    }

    #[test]
    fn rfc1035_dns_txt_roundtrip_works() {
        let q = build_dns_txt_query(0x4B01, "abc123.kh.test");
        let (txid, name, q_end) = parse_dns_query(&q).expect("valid dns query");
        assert_eq!(txid, 0x4B01);
        assert_eq!(name, "abc123.kh.test");
        let resp = build_dns_txt_response(txid, &q[12..q_end], b"ok-reply-txt");
        let got = parse_dns_txt_response(&resp, 0x4B01).expect("valid dns txt response");
        assert_eq!(got, b"ok-reply-txt");
    }

    #[tokio::test]
    async fn paired_two_server_matrix_tests_all_protocols_and_delivers_report() {
        let base = 45000u16 + (rand_bytes::<1>()[0] as u16) * 10;
        let link = PairLink::generate("127.0.0.1", base, "exit");
        let tcp_listener = TcpListener::bind(("127.0.0.1", base)).await.unwrap();
        let mut udp_socks = Vec::new();
        for off in 1..=4u16 {
            udp_socks.push(Arc::new(
                UdpSocket::bind(("127.0.0.1", base + off)).await.unwrap(),
            ));
        }
        let stop = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());
        let report_slot: Arc<tokio::sync::Mutex<Option<String>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let mut hs = Vec::new();
        for s in udp_socks {
            let st = stop.clone();
            let tok = link.token;
            hs.push(tokio::spawn(
                async move { run_udp_responder(s, tok, st).await },
            ));
        }
        let tok_tcp = link.token;
        let dn_tcp = done.clone();
        let rs_tcp = report_slot.clone();
        let acc = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = dn_tcp.notified() => break,
                    res = tcp_listener.accept() => {
                        if let Ok((st, _)) = res {
                            let d2 = dn_tcp.clone();
                            let r2 = rs_tcp.clone();
                            tokio::spawn(async move { handle_tcp_client(st, base, tok_tcp, d2, r2).await; });
                        }
                    }
                }
            }
        });

        let opts = PairClientOpts {
            mode: PairTestMode::Full,
            ssh_port: 22,
            dns_zone: "kh.test".into(),
            live_progress: false,
            seed_intelligence: false,
        };
        let report = run_pair_client_with_opts(&link, &opts, None, None)
            .await
            .unwrap();
        println!("{}", report.format_table());
        assert_eq!(
            report.results.len(),
            79,
            "full matrix must list exactly the 79 registered methods"
        );
        // gost, every relay/FRP method and the IPv6 methods must be listed.
        for must in ["gost", "tcp6", "udp6", "g6", "sarab-asym"] {
            assert!(
                report.results.iter().any(|r| r.name == must),
                "matrix must list {must}"
            );
        }
        for t in crate::gost_engine::PEYVAND_GOST_RELAY_TRANSPORTS {
            assert!(
                report.results.iter().any(|r| r.name == *t),
                "matrix must list {t}"
            );
        }
        for t in crate::engines::FRP_ADVANCED {
            assert!(
                report.results.iter().any(|r| r.name == *t),
                "matrix must list {t}"
            );
        }
        for r in &report.results {
            // Every rejected row explains itself; NOT_TESTED sent nothing.
            if !r.reachable {
                assert!(
                    !r.note.trim().is_empty(),
                    "{} rejected without a reason",
                    r.name
                );
            }
            if r.verdict == "NOT_TESTED" {
                assert_eq!(r.sent, 0, "{} NOT_TESTED but claims probes sent", r.name);
                continue; // not exercised here (no relay / IPv4 link): reason asserted above
            }
            if r.name == "ssh" {
                continue; // sshd may not run on port 22 in CI containers
            }
            if !r.dialable {
                continue;
            }
            assert!(
                r.reachable,
                "protocol {} should pass on loopback: {:?}",
                r.name, r
            );
            assert!(
                r.score > 50.0,
                "protocol {} score too low: {}",
                r.name,
                r.score
            );
        }
        // Profile probes really ran against the responder and passed, but
        // are not dialable winners; ghost stays honestly NOT_TESTED.
        for name in [
            "kcp-fec",
            "quic-stream",
            "masque",
            "media",
            "siphon",
            "chrono",
            "ark",
            "wave",
            "phantom",
        ] {
            let row = report.results.iter().find(|r| r.name == name).unwrap();
            assert!(
                row.reachable,
                "profile probe {name} should pass on loopback: {:?}",
                row
            );
            assert!(
                !row.dialable && row.is_non_winner_probe(),
                "{name} must never win/seed"
            );
            assert_ne!(report.best_primary, name);
        }
        let ghost = report.results.iter().find(|r| r.name == "ghost").unwrap();
        assert_eq!(ghost.verdict, "NOT_TESTED");
        assert!(ghost.note.contains("CAP_NET_RAW"), "{}", ghost.note);
        assert_ne!(report.best_primary, report.best_failover);
        let server_got = report_slot.lock().await.clone();
        assert!(server_got
            .as_deref()
            .is_some_and(|t| t.contains("WINNER #1 PRIMARY") && t.contains("WARTIME / BLACKOUT")));

        stop.notify_waiters();
        let _ = acc.await;
        for h in hs {
            h.abort();
        }
    }

    #[test]
    fn auto_probe_report_selects_orthogonal_failover_and_wartime_dns() {
        let entries = vec![
            AutoProbeEntry {
                uri: "1.2.3.4:443".into(),
                carrier: "tcp".into(),
                family: "tcp-stream",
                tier: "DAILY",
                reachable: false,
                sent: 2,
                received: 0,
                loss_pct: 100.0,
                rtt_ms: 0.0,
                jitter_ms: 0.0,
                score: 0.0,
                verdict: "BLOCKED",
                note: "rst".into(),
                throughput_mbps: 0.0,
                handshake_stability_pct: 0.0,
                mini_goodput_measured: false,
            },
            AutoProbeEntry {
                uri: "zalzal://1.2.3.4:4444".into(),
                carrier: "zalzal".into(),
                family: "entangled-rlnc",
                tier: "HARSH",
                reachable: true,
                sent: 2,
                received: 2,
                loss_pct: 0.0,
                rtt_ms: 52.0,
                jitter_ms: 2.0,
                score: 91.2,
                verdict: "STRONG",
                note: "Noise_IK 2/2 OK".into(),
                throughput_mbps: 1.0,
                handshake_stability_pct: 100.0,
                mini_goodput_measured: true,
            },
            AutoProbeEntry {
                uri: "sangar://1.2.3.4:8443".into(),
                carrier: "sangar".into(),
                family: "baton-tls",
                tier: "HARSH",
                reachable: true,
                sent: 2,
                received: 2,
                loss_pct: 0.0,
                rtt_ms: 68.0,
                jitter_ms: 3.0,
                score: 89.8,
                verdict: "STRONG",
                note: "Noise_IK 2/2 OK".into(),
                throughput_mbps: 1.0,
                handshake_stability_pct: 100.0,
                mini_goodput_measured: true,
            },
            AutoProbeEntry {
                uri: "badsaba://1.2.3.4:53/t.example.com".into(),
                carrier: "badsaba".into(),
                family: "dns-covert",
                tier: "WARTIME",
                reachable: true,
                sent: 2,
                received: 2,
                loss_pct: 0.0,
                rtt_ms: 240.0,
                jitter_ms: 10.0,
                score: 77.0,
                verdict: "GOOD",
                note: "Noise_IK 2/2 OK".into(),
                throughput_mbps: 1.0,
                handshake_stability_pct: 100.0,
                mini_goodput_measured: true,
            },
        ];
        let rep = AutoProbeReport::build(entries);
        assert_eq!(rep.best_primary_carrier, "zalzal");
        assert_eq!(rep.best_failover_carrier, "sangar");
        assert_eq!(rep.best_wartime_uri, "badsaba://1.2.3.4:53/t.example.com");
        assert_eq!(rep.ranked_pool_uris.len(), 4);
        assert_eq!(
            rep.ranked_pool_uris.first().map(|s| s.as_str()),
            Some("zalzal://1.2.3.4:4444")
        );
        assert!(rep
            .ranked_pool_uris
            .iter()
            .any(|u| u == "badsaba://1.2.3.4:53/t.example.com"));
        assert_eq!(
            rep.ranked_pool_uris.last().map(|s| s.as_str()),
            Some("1.2.3.4:443")
        );
        assert!(rep.to_env_text().contains("BEST_PRIMARY_CARRIER=zalzal"));
    }

    #[test]
    fn not_tested_reasons_are_specific_and_actionable() {
        for (name, needle) in [
            ("gost", "PEYVAND_GOST_TEST_RELAY"),
            ("peyvand-gost-relay-quic", "PEYVAND_GOST_RELAY_ADDRS"),
            ("frp-kcp-turbo", "FRP_ADVANCED_ADDRS"),
            ("tcp6", "IPv6"),
            ("udp6", "IPv6"),
            ("g6", "g6 doctor"),
            ("wireguard", "LTM"),
        ] {
            let reason = not_tested_reason(name, true);
            assert!(
                reason.contains(needle),
                "{name} reason must mention {needle}: {reason}"
            );
            assert!(reason.len() > 40, "{name} reason too vague: {reason}");
        }
    }

    #[tokio::test]
    async fn frp_relay_tcp_accept_without_echo_is_blocked_not_winner() {
        // Listener that accepts TCP but never echoes (e.g. PPv2-poisoned
        // forward to a plain backend): must be BLOCKED, not dialable.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut sock, _)) => {
                        tokio::spawn(async move {
                            let mut buf = [0u8; 64];
                            let _ = sock.read(&mut buf).await;
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        });
        let uri = format!("frp-stealth-tls://127.0.0.1:{port}");
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let r = probe_relay_method_uri(
            "frp-stealth-tls",
            &uri,
            "FRP_ADVANCED_ADDRS",
            addr,
            [7u8; 16],
        )
        .await;
        srv.abort();
        assert_eq!(r.verdict, "BLOCKED", "{r:?}");
        assert!(!r.dialable && !r.reachable && !r.winner_eligible(), "{r:?}");
        assert!(r.note.contains("tcp-accept-only"), "{}", r.note);
    }

    #[test]
    fn relay_uri_parsing_finds_configured_method_only() {
        let list = "peyvand-gost-relay-tls://1.2.3.4:443, peyvand-gost-relay-quic://[2001:db8::1]:8443?x=1";
        assert_eq!(
            relay_uri_from_list(list, "peyvand-gost-relay-quic").as_deref(),
            Some("peyvand-gost-relay-quic://[2001:db8::1]:8443?x=1")
        );
        assert!(relay_uri_from_list(list, "peyvand-gost-relay-wss").is_none());
        assert_eq!(
            uri_host_port("frp-quic://1.2.3.4:7000/path").as_deref(),
            Some("1.2.3.4:7000")
        );
        assert_eq!(
            uri_host_port("frp-quic://[2001:db8::1]:7000?y=2").as_deref(),
            Some("[2001:db8::1]:7000")
        );
        assert!(uri_host_port("no-scheme").is_none());
    }

    #[test]
    fn report_separates_blocked_from_not_tested_with_reasons() {
        let mk =
            |name: &str, reachable: bool, verdict: &'static str, note: &str| ProtoProbeResult {
                name: name.into(),
                family: transport_family(name),
                tier: "DAILY",
                dialable: true,
                reachable,
                sent: if verdict == "NOT_TESTED" { 0 } else { 3 },
                received: if reachable { 3 } else { 0 },
                loss_pct: if reachable { 0.0 } else { 100.0 },
                rtt_ms: if reachable { 40.0 } else { 0.0 },
                jitter_ms: 1.0,
                throughput_mbps: 0.0,
                score: if reachable { 90.0 } else { 0.0 },
                verdict,
                note: note.into(),
            };
        let rep = PairMatrixReport::build(
            "1.2.3.4".into(),
            29440,
            vec![
                mk("udp", true, "STRONG", "ok"),
                mk("wss", false, "BLOCKED", "RST during TLS handshake"),
            ],
        );
        let table = rep.format_table();
        assert!(table.contains("[COVERAGE]"), "{table}");
        assert!(table.contains("[BLOCKED - tested, did not pass]"));
        assert!(table.contains("RST during TLS handshake"));
        assert!(table.contains("[NOT TESTED - not exercised in this run"));
        // Coverage filler (gost/relays/IPv6) is present, untested, explained.
        for name in ["gost", "tcp6", "g6"] {
            let row = rep.results.iter().find(|r| r.name == name).unwrap();
            assert_eq!(row.verdict, "NOT_TESTED");
            assert_eq!(row.sent, 0);
            assert!(!row.note.is_empty());
        }
        let env = rep.to_env_text();
        assert!(env.contains("PAIR_BLOCKED_COUNT=1"), "{env}");
        assert!(env.contains("PAIR_PASSED_COUNT=1"), "{env}");
        assert!(env.contains("PAIR_NOT_TESTED_COUNT="), "{env}");
        // Winner line carries the numbers behind the choice.
        assert!(
            table.contains("[WINNER #1 PRIMARY]      udp  (score 90.0"),
            "{table}"
        );
    }

    fn probe_row(
        name: &str,
        verdict: &'static str,
        note: &str,
        rtt: f64,
        score: f64,
    ) -> ProtoProbeResult {
        ProtoProbeResult {
            name: name.into(),
            family: "tcp-stream",
            tier: "DAILY",
            dialable: true,
            reachable: true,
            sent: 8,
            received: 8,
            loss_pct: 0.0,
            rtt_ms: rtt,
            jitter_ms: 0.1,
            throughput_mbps: 1.0,
            score,
            verdict,
            note: note.into(),
        }
    }

    #[test]
    fn loopback_echo_row_never_wins_pair_test() {
        // Live shape: peygham loopback echo at 1.7 ms with the top score.
        let results = vec![
            probe_row(
                "peygham",
                "LOOPBACK",
                "[loopback-only] CDN/H2 loopback",
                1.7,
                99.0,
            ),
            probe_row("zalzal", "STRONG", "remote echo OK", 88.0, 88.7),
            probe_row("tcp", "STRONG", "remote echo OK", 92.0, 85.0),
        ];
        let rep = PairMatrixReport::build("203.0.113.5".into(), 443, results);
        assert_ne!(rep.best_primary, "peygham");
        assert_ne!(rep.best_failover, "peygham");
        assert_ne!(rep.best_harsh, "peygham");
        assert_ne!(rep.best_wartime, "peygham");
        // Sorted below every real-path pass and labelled in the table.
        let pos = rep
            .results
            .iter()
            .position(|r| r.name == "peygham")
            .unwrap();
        assert!(pos >= 2, "loopback row sorted at {pos}");
        let table = rep.format_table();
        assert!(table.contains("LOOPBACK"), "{table}");
        assert!(table.contains("1 loopback-only"), "{table}");
        // Old-style rows (loopback only in the note) are caught too.
        let old = probe_row("nafas", "STRONG", "QUIC loopback + FEC", 1.0, 99.0);
        assert!(old.is_loopback_echo() && !old.real_reachable());
    }

    #[test]
    fn loopback_candidate_never_wins_auto_probe() {
        assert!(uri_is_loopback("peygham://127.0.0.1:2087"));
        assert!(uri_is_loopback("127.0.0.1:443"));
        assert!(uri_is_loopback("ws://[::1]:2052"));
        assert!(uri_is_loopback("sbsx://localhost:443"));
        assert!(!uri_is_loopback("sbsx://203.0.113.5:443"));
        assert!(!uri_is_loopback("203.0.113.5:443"));
        let entry = |uri: &str, carrier: &str, rtt: f64, score: f64| AutoProbeEntry {
            uri: uri.into(),
            carrier: carrier.into(),
            family: "tcp-stream",
            tier: "DAILY",
            reachable: true,
            sent: 2,
            received: 2,
            loss_pct: 0.0,
            rtt_ms: rtt,
            jitter_ms: 0.1,
            score,
            verdict: "STRONG",
            note: "ok".into(),
            throughput_mbps: 1.0,
            handshake_stability_pct: 100.0,
            mini_goodput_measured: true,
        };
        let rep = AutoProbeReport::build(vec![
            entry("peygham://127.0.0.1:2087", "peygham", 1.7, 99.0),
            entry("203.0.113.5:443", "tcp", 92.0, 85.0),
        ]);
        assert_eq!(rep.best_primary_carrier, "tcp");
        assert!(
            !rep.ranked_pool_uris.iter().any(|u| u.contains("127.0.0.1")),
            "{:?}",
            rep.ranked_pool_uris
        );
        assert!(rep.format_table().contains("LOOPBACK"));
    }
    #[test]
    fn profile_codecs_roundtrip_through_responder_echo() {
        // Every UDP profile probe: client packet -> responder codec echo ->
        // client verification, exactly as on the wire.
        let token = [0x42u8; 16];
        for name in [
            "kcp-fec",
            "quic-stream",
            "masque",
            "media",
            "siphon",
            "chrono",
            "ark",
            "wave",
        ] {
            let mut ark = crate::radio_wave::ArkBundleStore::new(64, 256 * 1024);
            let mut wave = crate::radio_wave::WaveMeshRouter::new(256);
            for i in 0..3 {
                let pkt = profile_udp_packet(name, &token, i);
                assert!(!pkt.is_empty(), "{name} packet empty");
                let reply = profile_udp_echo(&pkt, &token, &mut ark, &mut wave)
                    .unwrap_or_else(|| panic!("{name} responder echo missing for round {i}"));
                assert!(
                    profile_udp_reply_ok(name, &token, i, &reply),
                    "{name} reply failed client verification round {i}"
                );
                // Wrong token must never verify (no unauthenticated echo).
                let mut bad = crate::radio_wave::ArkBundleStore::new(64, 256 * 1024);
                let mut bad_wave = crate::radio_wave::WaveMeshRouter::new(256);
                assert!(
                    profile_udp_echo(&pkt, &[0x99u8; 16], &mut bad, &mut bad_wave).is_none(),
                    "{name} echoed for a wrong token"
                );
            }
        }
        // KCP-FEC really recovers the shard that never crossed the wire.
        let nonce = profile_nonce(&token, "kcp-fec", 0);
        let (a, b, parity) = kcp_fec_shards(&nonce);
        assert_eq!(
            KcpFecCarrier::recover_missing_shard(&[&a], &parity, 32).unwrap(),
            b
        );
    }

    #[test]
    fn profile_kernel_generic_rows_never_win_and_counts_group() {
        let results = vec![
            probe_row("tcp", "STRONG", "direct TCP + 512K burst", 90.0, 85.0),
            // Faster + higher-scored than tcp, but profile/kernel probes.
            {
                let mut r = probe_row(
                    "kcp-fec",
                    "STRONG",
                    "[profile-probe: KcpFecCarrier parity shard over UDP] FEC echo OK",
                    40.0,
                    95.0,
                );
                r.dialable = false;
                r
            },
            {
                let mut r = probe_row(
                    "gre",
                    "STRONG",
                    "[kernel-probe: saved LTM gre dev gre0 up] inner echo OK",
                    5.0,
                    97.0,
                );
                r.dialable = false;
                r
            },
            {
                let mut r = probe_row(
                    "peyvand-gost-relay",
                    "STRONG",
                    "[generic-relay: via configured peyvand-gost-relay-tls] echo OK",
                    50.0,
                    93.0,
                );
                r.dialable = false;
                r
            },
            probe_row(
                "peygham",
                "LOOPBACK",
                "[loopback-only] CDN/H2 loopback",
                1.7,
                99.0,
            ),
        ];
        let rep = PairMatrixReport::build("203.0.113.5".into(), 29440, results);
        assert_eq!(rep.best_primary, "tcp");
        for winner in [
            &rep.best_primary,
            &rep.best_failover,
            &rep.best_harsh,
            &rep.best_wartime,
        ] {
            assert!(
                !matches!(
                    winner.as_str(),
                    "kcp-fec" | "gre" | "peyvand-gost-relay" | "peygham"
                ),
                "non-winner probe crowned: {winner}"
            );
        }
        let table = rep.format_table();
        assert!(table.contains("[NOT TESTED BY REASON]"), "{table}");
        assert!(table.contains("frp-not-deployed="), "{table}");
        assert!(table.contains("kernel-tunnel-not-created="), "{table}");
        assert!(
            table.contains("3 profile/kernel/generic probes that never win"),
            "{table}"
        );
        let env = rep.to_env_text();
        assert!(env.contains("PAIR_LOOPBACK_COUNT=1"), "{env}");
        assert!(env.contains("PAIR_PROFILE_PASSED_COUNT=3"), "{env}");
        // listed = tested + not_tested; passed excludes loopback.
        let total = rep.results.len();
        let tested = rep
            .results
            .iter()
            .filter(|r| r.verdict != "NOT_TESTED")
            .count();
        let untested = rep
            .results
            .iter()
            .filter(|r| r.verdict == "NOT_TESTED")
            .count();
        assert_eq!(total, tested + untested);
        assert!(rep
            .results
            .iter()
            .filter(|r| r.verdict == "NOT_TESTED")
            .all(|r| r.sent == 0 && !r.reachable));
    }

    #[test]
    fn not_tested_categories_and_exact_prerequisites() {
        for (name, cat) in [
            ("peyvand-gost-relay-wss", "gost-relay-not-deployed"),
            ("peyvand-gost-relay", "gost-relay-not-deployed"),
            ("frp-xtcp", "frp-not-deployed"),
            ("frp", "frp-not-deployed"),
            ("tcp6", "ipv6-not-configured"),
            ("g6", "ipv6-not-configured"),
            ("wireguard", "kernel-tunnel-not-created"),
            ("gre-4in6", "kernel-tunnel-not-created"),
            ("backhaul", "helper-engine-not-a-carrier"),
            ("pathtest", "helper-engine-not-a-carrier"),
            ("ark", "profile-no-dial-path"),
            ("ghost", "profile-no-dial-path"),
        ] {
            assert_eq!(not_tested_category(name), cat, "{name}");
        }
        for (name, needle) in [
            ("ghost", "CAP_NET_RAW"),
            ("gre-4in6", "PEYVAND_PAIR_KERNEL_PEERS=gre-4in6="),
            ("gre", "Create Kernel Tunnel"),
            ("peyvand_light", "Peyvand Light Setup"),
            ("backhaul", "PEYVAND_PAIR_HELPER_ADDRS=backhaul="),
            ("xray", "Xray REALITY"),
            ("cluster", "Cluster Hub Mesh & LB"),
            ("revpath", "Reverse-Path Doctor"),
            ("pathtest", "Multi-carrier PathTest"),
            ("ark", "full/quick"),
            ("tcp6", "PEYVAND_PAIR_PEER_V6"),
            (
                "peyvand-gost-relay-obfs",
                "PEYVAND_PAIR_ALLOW_EPHEMERAL_RELAY",
            ),
            ("frp-quic", "cannot spawn frps+frpc"),
        ] {
            let reason = not_tested_reason(name, false);
            assert!(
                reason.contains(needle),
                "{name} reason must mention {needle}: {reason}"
            );
        }
    }

    #[test]
    fn peer_v6_and_named_addr_parsing() {
        assert_eq!(
            parse_peer_v6(Some("2001:db8::1")),
            Some("2001:db8::1".parse().unwrap())
        );
        assert_eq!(
            parse_peer_v6(Some("[2001:db8::2]")),
            Some("2001:db8::2".parse().unwrap())
        );
        assert!(parse_peer_v6(Some("203.0.113.5")).is_none());
        assert!(parse_peer_v6(Some("")).is_none());
        assert!(parse_peer_v6(None).is_none());
        assert_eq!(
            parse_named_addrs("gre=10.99.1.2, wireguard=10.66.0.2:29440,badentry,=x"),
            vec![
                ("gre".to_string(), "10.99.1.2".to_string()),
                ("wireguard".to_string(), "10.66.0.2:29440".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn ephemeral_relay_rejects_unknown_variant_before_env_gate() {
        // Unknown variant is refused outright; known variants additionally
        // need the responder opt-in env (not set here, so nothing spawns).
        assert_eq!(
            spawn_ephemeral_gost_relay("peyvand-gost-relay-nope", 29440, &[0u8; 16]).await,
            Err(4)
        );
        if std::env::var("PEYVAND_PAIR_ALLOW_EPHEMERAL_RELAY").as_deref() != Ok("1") {
            assert_eq!(
                spawn_ephemeral_gost_relay("peyvand-gost-relay-wss", 29440, &[0u8; 16]).await,
                Err(0)
            );
        }
    }
}
