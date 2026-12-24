//! Authenticated Reliable UDP Carrier Transport (`udp://HOST:PORT`) with XOR-Parity FEC.
//!
//! Eliminates TCP-over-TCP Head-of-Line blocking under packet loss by running an MTU-safe
//! (1180-byte payload), HMAC-SHA256 authenticated Selective-Repeat ARQ + XOR-Parity FEC stream
//! over UDP with session-ID roaming and adaptive retransmission.
//!
//! Forward Error Correction (FEC):
//!   * Every group of `FEC_GROUP_SIZE = 4` consecutive `FLAG_DATA` packets emits 1 authenticated
//!     `FLAG_FEC` parity packet (`seq = base_seq`, payload = `[len0..len3: 8B][XOR parity]`).
//!   * If any 1 of the 4 data packets is lost in transit, the receiver reconstructs the missing
//!     packet in **0-RTT** immediately upon receiving the parity shard without waiting for ARQ.
//!
//! Datagram wire format (28-byte header + payload + 16-byte HMAC-SHA256 tag):
//!   `[session_id: u64 BE][flags: u8][reserved: u8][len: u16 BE][seq: u32 BE][ack: u32 BE][ack_bits: u32 BE][ts_ms: u32 BE][payload][tag: 16B]`

use crate::stats;
use crate::util::{ct_eq, now_unix, rand_bytes, rand_range, BoxRw};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, timeout};

const HDR_LEN: usize = 28;
const TAG_LEN: usize = 16;
/// MTU-safe UDP payload (28B hdr + 1180B data + 16B tag + 28B IP/UDP = 1252B < 1280B IPv6 min MTU).
const MAX_UDP_PAYLOAD: usize = 1180;
const WINDOW_SIZE: usize = 64;
const WINDOW_MIN: usize = 16;
const WINDOW_MAX: usize = 512;

/// Pure parser for `PEYVAND_UDP_WINDOW` (packets in flight): default 64, clamped to 16..=512.
fn parse_window(v: Option<&str>) -> usize {
    v.and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(WINDOW_SIZE)
        .clamp(WINDOW_MIN, WINDOW_MAX)
}

/// Send window / reorder budget. Throughput is capped at roughly `window * 1180 B / RTT`, so the
/// default 64 gives about 3 Mbit/s at 200 ms RTT. Raise it on BOTH ends (`PEYVAND_UDP_WINDOW=256`)
/// for long fat lines; there is no congestion control, so only raise it with measurements.
fn window_size() -> usize {
    static W: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *W.get_or_init(|| parse_window(std::env::var("PEYVAND_UDP_WINDOW").ok().as_deref()))
}
/// Carrier idle death. Was 60 s with NO keepalive, while the mux layer above
/// pinged a quiet carrier only every 60 s (Idle) / 90 s (WeakIdle): the
/// carrier died of old age before the next mux ping, every idle period, on
/// every member at once (live 2026-12-18). Now 180 s, with an authenticated
/// keepalive every 10-15 s (below), so a live carrier never approaches this
/// and a dead one is still reaped in bounded time. SBS-X parity: 20 s
/// keepalive / 75 s idle; UDP keeps a wider idle margin because pooled
/// links ride it through long quiet stretches.
pub const IDLE_TIMEOUT_SECS: u64 = 180;
const IDLE_TIMEOUT: Duration = Duration::from_secs(IDLE_TIMEOUT_SECS);
/// Authenticated keepalive cadence when the carrier is otherwise idle:
/// jittered 10-15 s, both ends. Keeps NAT pinholes open (typical UDP NAT
/// timeout ~30 s) and proves carrier liveness independently of mux ping.
const KEEPALIVE_MIN: Duration = Duration::from_secs(10);
const KEEPALIVE_MAX: Duration = Duration::from_secs(15);
const RETX_INTERVAL: Duration = Duration::from_millis(60);
const DEFAULT_RTO: Duration = Duration::from_millis(240);
/// Session caps per source IP / total. Was 32 per IP with a *silent* SYN
/// drop at the cap: one Entry behind one NAT IP legitimately holds a whole
/// pool of carriers (128 links) plus burst dials, so 32 guaranteed that
/// most SYNs vanished with no log, no counter and a 60 s orphan pinning
/// each slot. 256 per IP covers a full pool + hedges + churn; at the cap
/// the oldest idle/half-open session is evicted instead of dropping the
/// new SYN (see `pick_eviction_victim`).
const MAX_UDP_SESSIONS_PER_IP: usize = 256;
const MAX_UDP_SESSIONS_TOTAL: usize = 4096;
/// A session that has only ever sent SYN (SYNACK lost / client gave up) is
/// half-open: expire it this long after its last SYN instead of pinning a
/// slot for the full idle timeout. Established sessions (any authenticated
/// non-SYN packet, including the client's post-handshake keepalive) are
/// exempt and live by IDLE_TIMEOUT.
const HALF_OPEN_EXPIRY: Duration = Duration::from_secs(5);
/// Kernel UDP socket buffers (SO_RCVBUF/SO_SNDBUF), SBS-X parity (4 MiB)
/// and beyond: the 208 KiB defaults dropped bursts under FEC+retransmit
/// load (live Exit2 SndbufErrors=1552). The kernel caps this at
/// net.core.{r,w}mem_max; asking for more is harmless.
const UDP_SOCK_BUF_BYTES: usize = 8 * 1024 * 1024;
/// Per-session packet channel depth. Was 128: a burst of FEC parity +
/// retransmits overflowed it and the listener silently dropped packets
/// the ARQ then had to recover. 1024 with a drop counter.
const SESSION_CHANNEL_CAP: usize = 1024;
/// Legacy / default FEC group size (wire-compatible with v0.10.0 peers).
pub const FEC_GROUP_SIZE: usize = 4;
/// Smallest / largest group size the adaptive FEC may use.
pub const FEC_MIN_K: usize = 2;
pub const FEC_MAX_K: usize = 16;
/// Marker byte that starts a v2 (variable-k) parity payload. A legacy payload starts with a
/// big-endian shard length <= 1196, so its first byte is always <= 0x04 and can never be 0xFE.
const FEC_V2_MARKER: u8 = 0xFE;

const FLAG_SYN: u8 = 1 << 0;
const FLAG_ACK: u8 = 1 << 1;
const FLAG_DATA: u8 = 1 << 2;
const FLAG_FIN: u8 = 1 << 3;
const FLAG_FEC: u8 = 1 << 4;
/// Keepalive ping (always sent with FLAG_ACK so it also carries the
/// selective-ACK state). The peer answers with a plain FLAG_ACK. Older
/// peers ignore the unknown bit and still process the ACK, so this is
/// wire-compatible in both directions.
const FLAG_PING: u8 = 1 << 5;

#[derive(Clone, Debug)]
struct Packet {
    session_id: u64,
    flags: u8,
    seq: u32,
    ack: u32,
    ack_bits: u32,
    ts_ms: u32,
    payload: Vec<u8>,
}

fn compute_tag(key: &[u8], body: &[u8]) -> [u8; TAG_LEN] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key");
    m.update(b"peyvand/udp/v1");
    m.update(body);
    let full = m.finalize().into_bytes();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&full[..TAG_LEN]);
    tag
}

fn encode_packet(key: &[u8], p: &Packet) -> Vec<u8> {
    let mut out = Vec::with_capacity(HDR_LEN + p.payload.len() + TAG_LEN);
    out.extend_from_slice(&p.session_id.to_be_bytes());
    out.push(p.flags);
    out.push(0);
    out.extend_from_slice(&(p.payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&p.seq.to_be_bytes());
    out.extend_from_slice(&p.ack.to_be_bytes());
    out.extend_from_slice(&p.ack_bits.to_be_bytes());
    out.extend_from_slice(&p.ts_ms.to_be_bytes());
    out.extend_from_slice(&p.payload);
    let tag = compute_tag(key, &out);
    out.extend_from_slice(&tag);
    out
}

fn decode_packet(key: &[u8], raw: &[u8]) -> Option<Packet> {
    if raw.len() < HDR_LEN + TAG_LEN {
        return None;
    }
    let body_len = raw.len() - TAG_LEN;
    let body = &raw[..body_len];
    let tag = &raw[body_len..];
    let expected = compute_tag(key, body);
    if !ct_eq(tag, &expected) {
        return None;
    }
    let plen = u16::from_be_bytes([body[10], body[11]]) as usize;
    if HDR_LEN + plen != body_len || plen > MAX_UDP_PAYLOAD + 16 {
        return None;
    }
    Some(Packet {
        session_id: u64::from_be_bytes(body[0..8].try_into().ok()?),
        flags: body[8],
        seq: u32::from_be_bytes(body[12..16].try_into().ok()?),
        ack: u32::from_be_bytes(body[16..20].try_into().ok()?),
        ack_bits: u32::from_be_bytes(body[20..24].try_into().ok()?),
        ts_ms: u32::from_be_bytes(body[24..28].try_into().ok()?),
        payload: body[HDR_LEN..].to_vec(),
    })
}

/// Tune UDP socket send/receive kernel buffers (SBS-X pattern). Best-effort:
/// the kernel silently caps at rmem_max/wmem_max.
fn tune_udp_socket(sock: &UdpSocket) {
    let sref = socket2::SockRef::from(sock);
    let _ = sref.set_recv_buffer_size(UDP_SOCK_BUF_BYTES);
    let _ = sref.set_send_buffer_size(UDP_SOCK_BUF_BYTES);
}

/// Next keepalive delay: uniform jitter in [KEEPALIVE_MIN, KEEPALIVE_MAX]
/// so a fleet of carriers never pings in lockstep (beacon + thundering herd).
fn next_keepalive_delay() -> Duration {
    Duration::from_millis(rand_range(
        KEEPALIVE_MIN.as_millis() as usize,
        KEEPALIVE_MAX.as_millis() as usize,
    ) as u64)
}

/// Handshake retransmit wait for attempt `attempt` (0-based): 200 ms
/// doubling to a 2 s ceiling, scaled by `jitter_permille` (750..=1250).
/// Pure so the schedule is unit-testable. The old schedule was 8 identical
/// 400 ms waits (~3.2 s ceiling) regardless of the caller's connect
/// timeout, so a slow-but-alive path was abandoned early and every retry
/// hit the same NAT mapping at the same cadence.
fn handshake_backoff(attempt: u32, jitter_permille: u64) -> Duration {
    let base_ms = (200u64 << attempt.min(4)).min(2_000);
    Duration::from_millis(base_ms * jitter_permille.clamp(750, 1_250) / 1_000)
}

fn jittered_handshake_backoff(attempt: u32) -> Duration {
    handshake_backoff(attempt, rand_range(750, 1_250) as u64)
}

/// Build a bare ACK / keepalive packet (seq 0, no payload).
fn ack_packet(session_id: u64, flags: u8, ack: u32, ack_bits: u32, ts_ms: u32) -> Packet {
    Packet {
        session_id,
        flags,
        seq: 0,
        ack,
        ack_bits,
        ts_ms,
        payload: Vec::new(),
    }
}

/// Listener-visible session state shared with the session engine, so the
/// listener can expire half-open sessions and evict the *oldest idle* one
/// at the cap instead of silently dropping new SYNs. Times are unix
/// seconds (eviction granularity does not need more).
struct SessionShared {
    /// Last authenticated packet of any kind (SYN refreshes half-open life).
    last_any_secs: AtomicU64,
    /// Last DATA/FIN packet either direction. Keepalives deliberately do
    /// NOT refresh this: an idle pooled carrier pinging every 12 s must
    /// still read as idle for eviction, or the cap can never reclaim it.
    last_data_secs: AtomicU64,
    /// Any authenticated non-SYN packet seen (data, FIN, ACK or keepalive).
    established: AtomicBool,
}

impl SessionShared {
    fn new() -> Self {
        let now = now_unix();
        Self {
            last_any_secs: AtomicU64::new(now),
            last_data_secs: AtomicU64::new(now),
            established: AtomicBool::new(false),
        }
    }
    fn touch_any(&self) {
        self.last_any_secs.store(now_unix(), Relaxed);
    }
    fn touch_data(&self) {
        let now = now_unix();
        self.last_any_secs.store(now, Relaxed);
        self.last_data_secs.store(now, Relaxed);
    }
}

/// One eviction candidate: (session_id, established, last_data_secs,
/// last_any_secs). Pure selection so the policy is unit-testable:
/// half-open sessions go first (oldest last-any), then the established
/// session idle longest by last-data — but only if it has been data-idle
/// for at least `min_idle_secs`; if every session at the cap is actively
/// transferring, return None and the caller drops (and counts) the new
/// SYN rather than killing a live transfer.
fn pick_eviction_victim(
    candidates: &[(u64, bool, u64, u64)],
    now_secs: u64,
    min_idle_secs: u64,
) -> Option<u64> {
    if let Some(&(id, _, _, _)) = candidates
        .iter()
        .filter(|(_, established, _, _)| !established)
        .min_by_key(|(_, _, _, last_any)| *last_any)
    {
        return Some(id);
    }
    candidates
        .iter()
        .filter(|(_, _, last_data, _)| now_secs.saturating_sub(*last_data) >= min_idle_secs)
        .min_by_key(|(_, _, last_data, _)| *last_data)
        .map(|&(id, _, _, _)| id)
}

/// FEC operating mode of the sender (`PEYVAND_FEC=off|light|moderate|aggressive|auto`).
///
/// * `off`        — no parity packets (lowest overhead)
/// * `light`      — 1 parity per 8 data packets (12.5% overhead)
/// * `moderate`   — 1 parity per 4 data packets (25%, default, wire-compatible with v0.10.0)
/// * `aggressive` — 1 parity per 2 data packets (50%)
/// * `auto`       — measures the retransmit rate and moves between the levels above
///
/// The receiver needs no configuration: every parity packet carries its own group size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FecMode {
    Off,
    Light,
    Moderate,
    Aggressive,
    Auto,
}

impl FecMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "0" => Some(Self::Off),
            "light" | "low" => Some(Self::Light),
            "moderate" | "medium" | "default" => Some(Self::Moderate),
            "aggressive" | "high" => Some(Self::Aggressive),
            "auto" | "adaptive" => Some(Self::Auto),
            _ => None,
        }
    }

    pub fn from_env() -> Self {
        std::env::var("PEYVAND_FEC")
            .ok()
            .and_then(|v| Self::parse(&v))
            .unwrap_or(Self::Moderate)
    }

    /// Group size to start with (`0` = FEC disabled).
    pub fn initial_k(self) -> usize {
        match self {
            Self::Off => 0,
            Self::Light => 8,
            Self::Moderate => FEC_GROUP_SIZE,
            Self::Aggressive => 2,
            Self::Auto => FEC_GROUP_SIZE,
        }
    }
}

/// Map a smoothed loss estimate (0.0..=1.0) to an FEC group size for `auto` mode.
///
/// Smaller k => more frequent parity => higher overhead, faster single-loss recovery.
pub fn auto_k_for_loss(loss: f64) -> usize {
    if loss < 0.01 {
        8
    } else if loss < 0.04 {
        4
    } else if loss < 0.10 {
        3
    } else {
        2
    }
}

/// Auto FEC with hysteresis so group size does not flap every eval tick.
///
/// - Loss getting *worse* (target k smaller): switch immediately for protection.
/// - Loss getting *better* (target k larger): only relax after loss is clearly
///   inside a safer band, so brief calm windows do not drop protection.
pub fn auto_k_for_loss_stable(loss: f64, current_k: usize) -> usize {
    let target = auto_k_for_loss(loss);
    if target == current_k {
        return current_k;
    }
    if target < current_k {
        return target;
    }
    // Relax thresholds sit below the nominal band edges used by `auto_k_for_loss`.
    let can_relax = match current_k {
        2 => loss < 0.08,
        3 => loss < 0.03,
        4 => loss < 0.008,
        _ => true,
    };
    if can_relax {
        target
    } else {
        current_k
    }
}

/// Smoothed loss estimator driven by the data/retransmit counters of one session.
pub struct LossEstimator {
    ewma: f64,
    sent: u32,
    retx: u32,
}

impl LossEstimator {
    pub fn new() -> Self {
        Self {
            ewma: 0.0,
            sent: 0,
            retx: 0,
        }
    }
    pub fn record_sent(&mut self) {
        self.sent = self.sent.saturating_add(1);
    }
    pub fn record_retx(&mut self) {
        self.retx = self.retx.saturating_add(1);
    }
    /// Fold the current window into the EWMA and reset it. Returns `None` when the window is
    /// too small (< 20 data packets) to say anything useful.
    pub fn update(&mut self) -> Option<f64> {
        if self.sent < 20 {
            return None;
        }
        let sample = (self.retx as f64 / self.sent as f64).min(1.0);
        self.ewma = 0.6 * self.ewma + 0.4 * sample;
        self.sent = 0;
        self.retx = 0;
        Some(self.ewma)
    }
}

/// Build an XOR-parity payload for `k = shards.len()` data shards (`FEC_MIN_K..=FEC_MAX_K`).
/// `k == 4` produces the legacy v0.10.0 format `[len0..len3: u16 BE][xor]`; any other `k`
/// produces `[0xFE][k][len0..len(k-1): u16 BE][xor]`.
pub fn encode_fec_parity_k(shards: &[&[u8]]) -> Vec<u8> {
    let k = shards.len();
    let max_len = shards.iter().map(|s| s.len()).max().unwrap_or(0);
    let mut out = Vec::with_capacity(2 + k * 2 + max_len);
    if k != FEC_GROUP_SIZE {
        out.push(FEC_V2_MARKER);
        out.push(k as u8);
    }
    for s in shards {
        out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    }
    let off = out.len();
    out.resize(off + max_len, 0);
    for s in shards {
        for (i, &b) in s.iter().enumerate() {
            out[off + i] ^= b;
        }
    }
    out
}

/// Build an XOR-parity FEC payload from `FEC_GROUP_SIZE` (4) data shards (legacy format).
pub fn encode_fec_parity(shards: &[&[u8]; FEC_GROUP_SIZE]) -> Vec<u8> {
    encode_fec_parity_k(&shards[..])
}

/// Parse a parity payload into `(k, shard_lengths, xor_bytes)`.
fn parse_fec_parity(p: &[u8]) -> Option<(usize, Vec<usize>, &[u8])> {
    let (k, rest) = if p.first() == Some(&FEC_V2_MARKER) {
        if p.len() < 2 {
            return None;
        }
        let k = p[1] as usize;
        if !(FEC_MIN_K..=FEC_MAX_K).contains(&k) {
            return None;
        }
        (k, &p[2..])
    } else {
        (FEC_GROUP_SIZE, p)
    };
    if rest.len() < k * 2 {
        return None;
    }
    let mut lens = Vec::with_capacity(k);
    for i in 0..k {
        let l = u16::from_be_bytes([rest[i * 2], rest[i * 2 + 1]]) as usize;
        if l > MAX_UDP_PAYLOAD + 16 {
            return None;
        }
        lens.push(l);
    }
    Some((k, lens, &rest[k * 2..]))
}

/// Recover the single missing shard of a group of any supported size `k`.
/// `present.len()` must equal the `k` announced by the parity payload.
pub fn recover_fec_shard_k(
    present: &[Option<&[u8]>],
    fec_payload: &[u8],
) -> Option<(usize, Vec<u8>)> {
    let (k, lens, parity) = parse_fec_parity(fec_payload)?;
    if present.len() != k {
        return None;
    }
    let mut missing_idx = None;
    for (idx, item) in present.iter().enumerate() {
        if item.is_none() {
            if missing_idx.is_some() {
                return None; // more than 1 lost in this group -> ARQ handles it
            }
            missing_idx = Some(idx);
        }
    }
    let m_idx = missing_idx?;
    let target_len = lens[m_idx];
    if parity.len() < target_len {
        return None;
    }
    let mut recovered = parity[..target_len].to_vec();
    for (idx, item) in present.iter().enumerate() {
        if idx == m_idx {
            continue;
        }
        let s = (*item)?;
        if s.len() != lens[idx] {
            return None;
        }
        for i in 0..target_len.min(s.len()) {
            recovered[i] ^= s[i];
        }
    }
    Some((m_idx, recovered))
}

/// Recover a single missing shard in a 4-packet FEC group (legacy fixed-size API).
pub fn recover_fec_shard(
    present: &[Option<&[u8]>; FEC_GROUP_SIZE],
    fec_payload: &[u8],
) -> Option<(usize, Vec<u8>)> {
    recover_fec_shard_k(&present[..], fec_payload)
}

/// Receiver-side FEC state. Works for any group size: data shards are kept in a small
/// sequence-indexed cache and a parity packet names its own `base_seq` and `k`.
struct FecReceiver {
    data: BTreeMap<u32, Vec<u8>>,
    parities: BTreeMap<u32, Vec<u8>>,
    done: BTreeSet<u32>,
}

impl FecReceiver {
    fn new() -> Self {
        Self {
            data: BTreeMap::new(),
            parities: BTreeMap::new(),
            done: BTreeSet::new(),
        }
    }

    fn prune(&mut self, min_seq: u32) {
        // Shards just below `min_seq` may still be needed as XOR partners of a missing one.
        let floor = min_seq.saturating_sub(FEC_MAX_K as u32);
        self.data.retain(|&s, _| s >= floor);
        self.parities.retain(|&b, _| b >= floor);
        self.done.retain(|&b| b >= floor);
        while self.data.len() > 512 {
            if let Some(&k) = self.data.keys().next() {
                self.data.remove(&k);
            }
        }
        while self.parities.len() > 64 {
            if let Some(&k) = self.parities.keys().next() {
                self.parities.remove(&k);
            }
        }
        while self.done.len() > 64 {
            if let Some(&k) = self.done.iter().next() {
                self.done.remove(&k);
            }
        }
    }

    fn record_data(&mut self, seq: u32, data: &[u8]) -> Option<(u32, Vec<u8>)> {
        if seq == 0 {
            return None;
        }
        self.data.insert(seq, data.to_vec());
        while self.data.len() > 512 {
            if let Some(&k) = self.data.keys().next() {
                self.data.remove(&k);
            }
        }
        // The group that could contain `seq` is the parity with the greatest base <= seq.
        let base = self.parities.range(..=seq).next_back().map(|(&b, _)| b)?;
        self.try_recover(base)
    }

    fn record_parity(&mut self, base_seq: u32, parity_payload: Vec<u8>) -> Option<(u32, Vec<u8>)> {
        if base_seq == 0 {
            return None;
        }
        self.parities.insert(base_seq, parity_payload);
        while self.parities.len() > 64 {
            if let Some(&k) = self.parities.keys().next() {
                self.parities.remove(&k);
            }
        }
        self.try_recover(base_seq)
    }

    fn try_recover(&mut self, base: u32) -> Option<(u32, Vec<u8>)> {
        if self.done.contains(&base) {
            return None;
        }
        let payload = self.parities.get(&base)?;
        let (k, _, _) = parse_fec_parity(payload)?;
        let refs: Vec<Option<&[u8]>> = (0..k as u32)
            .map(|i| self.data.get(&base.wrapping_add(i)).map(|v| v.as_slice()))
            .collect();
        let (m_idx, recovered) = recover_fec_shard_k(&refs, payload)?;
        let rec_seq = base.wrapping_add(m_idx as u32);
        self.data.insert(rec_seq, recovered.clone());
        self.done.insert(base);
        stats::UDP_FEC_RECOVERED.fetch_add(1, Relaxed);
        Some((rec_seq, recovered))
    }
}

struct InFlight {
    pkt: Packet,
    last_sent: Instant,
    retries: u32,
}

fn spawn_session_engine(
    session_id: u64,
    key: Vec<u8>,
    sock: Arc<UdpSocket>,
    initial_peer: SocketAddr,
    mut rx_net: mpsc::Receiver<(Packet, SocketAddr)>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
    shared: Option<Arc<SessionShared>>,
) -> BoxRw {
    let (user, internal) = duplex(128 * 1024);
    let (mut app_r, mut app_w) = split(internal);

    stats::UDP_TRANSPORT_SESSIONS.fetch_add(1, Relaxed);

    tokio::spawn(async move {
        let mut peer = initial_peer;
        let mut next_seq: u32 = 1;
        let mut expected_rx_seq: u32 = 1;
        let mut inflight: BTreeMap<u32, InFlight> = BTreeMap::new();
        let mut reorder_buf: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let fec_mode = FecMode::from_env();
        let mut fec_k: usize = fec_mode.initial_k();
        let mut loss_est = LossEstimator::new();
        let mut last_fec_eval = Instant::now();
        stats::UDP_FEC_GROUP_K.store(fec_k as u64, Relaxed);
        let mut fec_tx_group: Vec<(u32, Vec<u8>)> = Vec::with_capacity(FEC_MAX_K);
        let mut fec_rx = FecReceiver::new();
        let mut last_activity = Instant::now();
        let mut app_eof = false;
        let mut peer_fin = false;
        let mut last_keepalive = Instant::now();
        let mut next_keepalive = next_keepalive_delay();
        // Immediate authenticated ping: establishes the session at the
        // peer's listener (half-open expiry is 5 s, first data may be
        // later), opens/refreshes the NAT pinhole in both directions, and
        // proves the return path before the Noise handshake rides it.
        {
            let ping = ack_packet(session_id, FLAG_PING | FLAG_ACK, 1, 0, 0);
            let _ = sock.send_to(&encode_packet(&key, &ping), peer).await;
            stats::UDP_KEEPALIVES_SENT.fetch_add(1, Relaxed);
        }
        let mut srtt_ms: f64 = DEFAULT_RTO.as_millis() as f64;
        let mut rttvar_ms: f64 = 60.0;
        let mut rto_base = DEFAULT_RTO;
        let start = Instant::now();
        let mut tick = interval(RETX_INTERVAL);
        let mut read_buf = vec![0u8; MAX_UDP_PAYLOAD];

        let build_ack_bits = |exp: u32, rbuf: &BTreeMap<u32, Vec<u8>>| -> u32 {
            let mut bits = 0u32;
            for offset in 1..=32u32 {
                if rbuf.contains_key(&exp.wrapping_add(offset)) {
                    bits |= 1u32 << (offset - 1);
                }
            }
            bits
        };

        loop {
            if last_activity.elapsed() > IDLE_TIMEOUT {
                break;
            }
            if app_eof && peer_fin && inflight.is_empty() {
                break;
            }
            // Half-close grace: one side finished and everything we sent is
            // ACKed, but the peer never completes the close (hedged-loser
            // and abandoned carriers). Reap after a quiet grace instead of
            // pinning the session slot until the full idle timeout. The
            // last_activity guard keeps a legitimate long response after
            // our FIN (data still arriving) alive.
            if inflight.is_empty()
                && ((peer_fin && last_activity.elapsed() > Duration::from_secs(10))
                    || (app_eof && last_activity.elapsed() > Duration::from_secs(30)))
            {
                break;
            }
            let can_read_app = !app_eof && inflight.len() < window_size();

            tokio::select! {
                _ = tick.tick() => {
                    let now = Instant::now();
                    let mut dead = false;
                    for item in inflight.values_mut() {
                        let rto = rto_base * (1u32 << item.retries.min(3));
                        if now.saturating_duration_since(item.last_sent) >= rto {
                            if item.retries >= 12 {
                                dead = true;
                                break;
                            }
                            item.retries += 1;
                            item.last_sent = now;
                            item.pkt.ack = expected_rx_seq;
                            item.pkt.ack_bits = build_ack_bits(expected_rx_seq, &reorder_buf);
                            let wire = encode_packet(&key, &item.pkt);
                            let _ = sock.send_to(&wire, peer).await;
                            stats::UDP_RETRANSMITS.fetch_add(1, Relaxed);
                            loss_est.record_retx();
                        }
                    }
                    if dead {
                        break;
                    }
                    // Authenticated keepalive when otherwise idle. Sending
                    // does NOT refresh last_activity: only the peer's ACK
                    // reply (or real traffic) does, so a dead peer still
                    // idles out instead of being kept alive by our own pings.
                    if !app_eof
                        && !peer_fin
                        && last_keepalive.elapsed() >= next_keepalive
                        && last_activity.elapsed() >= KEEPALIVE_MIN
                    {
                        last_keepalive = Instant::now();
                        next_keepalive = next_keepalive_delay();
                        let ping = ack_packet(
                            session_id,
                            FLAG_PING | FLAG_ACK,
                            expected_rx_seq,
                            build_ack_bits(expected_rx_seq, &reorder_buf),
                            start.elapsed().as_millis() as u32,
                        );
                        let _ = sock.send_to(&encode_packet(&key, &ping), peer).await;
                        stats::UDP_KEEPALIVES_SENT.fetch_add(1, Relaxed);
                    }
                    if last_fec_eval.elapsed() >= Duration::from_secs(1) {
                        last_fec_eval = Instant::now();
                        if let Some(loss) = loss_est.update() {
                            stats::UDP_LOSS_PER_MILLE.store((loss * 1000.0).round().clamp(0.0, 1000.0) as u64, Relaxed);
                            if fec_mode == FecMode::Auto {
                                let nk = auto_k_for_loss_stable(loss, fec_k);
                                if nk != fec_k {
                                    fec_k = nk;
                                    fec_tx_group.clear();
                                    stats::UDP_FEC_GROUP_K.store(nk as u64, Relaxed);
                                }
                            }
                        }
                    }
                }
                res = app_r.read(&mut read_buf), if can_read_app => {
                    match res {
                        Ok(0) => {
                            app_eof = true;
                            let seq = next_seq;
                            next_seq = next_seq.wrapping_add(1);
                            let pkt = Packet {
                                session_id,
                                flags: FLAG_FIN | FLAG_ACK,
                                seq,
                                ack: expected_rx_seq,
                                ack_bits: build_ack_bits(expected_rx_seq, &reorder_buf),
                                ts_ms: start.elapsed().as_millis() as u32,
                                payload: Vec::new(),
                            };
                            let wire = encode_packet(&key, &pkt);
                            let _ = sock.send_to(&wire, peer).await;
                            inflight.insert(seq, InFlight { pkt, last_sent: Instant::now(), retries: 0 });
                            last_activity = Instant::now();
                        }
                        Ok(n) => {
                            let seq = next_seq;
                            next_seq = next_seq.wrapping_add(1);
                            let chunk = read_buf[..n].to_vec();
                            let pkt = Packet {
                                session_id,
                                flags: FLAG_DATA | FLAG_ACK,
                                seq,
                                ack: expected_rx_seq,
                                ack_bits: build_ack_bits(expected_rx_seq, &reorder_buf),
                                ts_ms: start.elapsed().as_millis() as u32,
                                payload: chunk.clone(),
                            };
                            let wire = encode_packet(&key, &pkt);
                            let _ = sock.send_to(&wire, peer).await;
                            inflight.insert(seq, InFlight { pkt, last_sent: Instant::now(), retries: 0 });
                            if let Some(sh) = &shared {
                                sh.touch_data();
                            }

                            loss_est.record_sent();

                            // Emit 1 XOR-parity FEC packet per `fec_k` consecutive data packets
                            if fec_k >= FEC_MIN_K {
                                if fec_tx_group.last().map_or(false, |(prev_s, _)| seq != prev_s.wrapping_add(1)) {
                                    fec_tx_group.clear();
                                }
                                fec_tx_group.push((seq, chunk));
                                if fec_tx_group.len() >= fec_k {
                                    let base_seq = fec_tx_group[0].0;
                                    let parity_payload = {
                                        let shards: Vec<&[u8]> =
                                            fec_tx_group.iter().map(|(_, d)| d.as_slice()).collect();
                                        encode_fec_parity_k(&shards)
                                    };
                                    let fec_pkt = Packet {
                                        session_id,
                                        flags: FLAG_FEC | FLAG_ACK,
                                        seq: base_seq,
                                        ack: expected_rx_seq,
                                        ack_bits: build_ack_bits(expected_rx_seq, &reorder_buf),
                                        ts_ms: start.elapsed().as_millis() as u32,
                                        payload: parity_payload,
                                    };
                                    let _ = sock.send_to(&encode_packet(&key, &fec_pkt), peer).await;
                                    fec_tx_group.clear();
                                }
                            }

                            last_activity = Instant::now();
                        }
                        Err(_) => break,
                    }
                }
                maybe = rx_net.recv() => {
                    let Some((pkt, src)) = maybe else { break };
                    peer = src; // Session-ID roaming support across NAT rebinding
                    last_activity = Instant::now();
                    if let Some(sh) = &shared {
                        if pkt.flags & (FLAG_DATA | FLAG_FIN) != 0 {
                            sh.touch_data();
                        } else {
                            sh.touch_any();
                        }
                    }

                    // Process cumulative ACK + selective ACK bitmap (RFC 1982 serial arithmetic)
                    if pkt.flags & FLAG_ACK != 0 {
                        let ack_now = Instant::now();
                        for (&s, item) in &inflight {
                            if (s.wrapping_sub(pkt.ack) as i32) < 0 && item.retries == 0 {
                                let sample = ack_now.saturating_duration_since(item.last_sent).as_secs_f64() * 1000.0;
                                rttvar_ms = 0.75 * rttvar_ms + 0.25 * (srtt_ms - sample).abs();
                                srtt_ms = 0.875 * srtt_ms + 0.125 * sample;
                                let rto_ms = (srtt_ms + 4.0 * rttvar_ms).clamp(120.0, 2000.0) as u64;
                                rto_base = Duration::from_millis(rto_ms);
                            }
                        }
                        inflight.retain(|&s, _| (s.wrapping_sub(pkt.ack) as i32) >= 0);
                        for offset in 1..=32u32 {
                            if pkt.ack_bits & (1u32 << (offset - 1)) != 0 {
                                inflight.remove(&pkt.ack.wrapping_add(offset));
                            }
                        }
                    }

                    // Keepalive ping: answer with a plain ACK carrying our
                    // selective-ACK state. The reply is what refreshes the
                    // peer's idle timer; our own last_activity was refreshed
                    // by the ping itself above.
                    if pkt.flags & FLAG_PING != 0 {
                        let ack_pkt = ack_packet(
                            session_id,
                            FLAG_ACK,
                            expected_rx_seq,
                            build_ack_bits(expected_rx_seq, &reorder_buf),
                            start.elapsed().as_millis() as u32,
                        );
                        let _ = sock.send_to(&encode_packet(&key, &ack_pkt), peer).await;
                    }

                    // Process incoming FEC parity packet (0-RTT lost-packet reconstruction)
                    if pkt.flags & FLAG_FEC != 0 && !pkt.payload.is_empty() {
                        if let Some((rec_seq, rec_data)) = fec_rx.record_parity(pkt.seq, pkt.payload.clone()) {
                            if rec_seq == expected_rx_seq {
                                if app_w.write_all(&rec_data).await.is_err() {
                                    break;
                                }
                                expected_rx_seq = expected_rx_seq.wrapping_add(1);
                                while let Some(next_data) = reorder_buf.remove(&expected_rx_seq) {
                                    if app_w.write_all(&next_data).await.is_err() {
                                        break;
                                    }
                                    expected_rx_seq = expected_rx_seq.wrapping_add(1);
                                }
                            } else if (rec_seq.wrapping_sub(expected_rx_seq) as i32) > 0 && reorder_buf.len() < window_size() * 2 {
                                reorder_buf.entry(rec_seq).or_insert(rec_data);
                            }
                            fec_rx.prune(expected_rx_seq);
                            // ACK the FEC recovery immediately: without this
                            // the sender's retransmit timer fires for a
                            // packet we already reconstructed, wasting the
                            // scarcest resource on a bad path (uplink) and
                            // polluting the loss estimate that drives FEC.
                            let ack_pkt = ack_packet(
                                session_id,
                                FLAG_ACK,
                                expected_rx_seq,
                                build_ack_bits(expected_rx_seq, &reorder_buf),
                                start.elapsed().as_millis() as u32,
                            );
                            let _ = sock.send_to(&encode_packet(&key, &ack_pkt), peer).await;
                        }
                    }

                    // Process incoming DATA
                    if pkt.flags & FLAG_DATA != 0 && !pkt.payload.is_empty() {
                        let recovered_pair = fec_rx.record_data(pkt.seq, &pkt.payload);
                        if pkt.seq == expected_rx_seq {
                            if app_w.write_all(&pkt.payload).await.is_err() {
                                break;
                            }
                            expected_rx_seq = expected_rx_seq.wrapping_add(1);
                            while let Some(next_data) = reorder_buf.remove(&expected_rx_seq) {
                                if app_w.write_all(&next_data).await.is_err() {
                                    break;
                                }
                                expected_rx_seq = expected_rx_seq.wrapping_add(1);
                            }
                        } else if (pkt.seq.wrapping_sub(expected_rx_seq) as i32) > 0 && reorder_buf.len() < window_size() * 2 {
                            reorder_buf.entry(pkt.seq).or_insert(pkt.payload);
                        }

                        if let Some((rec_seq, rec_data)) = recovered_pair {
                            if rec_seq == expected_rx_seq {
                                if app_w.write_all(&rec_data).await.is_err() {
                                    break;
                                }
                                expected_rx_seq = expected_rx_seq.wrapping_add(1);
                                while let Some(next_data) = reorder_buf.remove(&expected_rx_seq) {
                                    if app_w.write_all(&next_data).await.is_err() {
                                        break;
                                    }
                                    expected_rx_seq = expected_rx_seq.wrapping_add(1);
                                }
                            } else if (rec_seq.wrapping_sub(expected_rx_seq) as i32) > 0 && reorder_buf.len() < window_size() * 2 {
                                reorder_buf.entry(rec_seq).or_insert(rec_data);
                            }
                        }
                        fec_rx.prune(expected_rx_seq);

                        // Send immediate ACK (also covers a data-triggered
                        // FEC recovery above: expected_rx_seq already moved).
                        let ack_pkt = ack_packet(
                            session_id,
                            FLAG_ACK,
                            expected_rx_seq,
                            build_ack_bits(expected_rx_seq, &reorder_buf),
                            start.elapsed().as_millis() as u32,
                        );
                        let _ = sock.send_to(&encode_packet(&key, &ack_pkt), peer).await;
                    }

                    // Process FIN
                    if pkt.flags & FLAG_FIN != 0 {
                        if pkt.seq == expected_rx_seq {
                            expected_rx_seq = expected_rx_seq.wrapping_add(1);
                        }
                        peer_fin = true;
                        let _ = app_w.shutdown().await;
                        let ack_pkt = ack_packet(
                            session_id,
                            FLAG_ACK,
                            expected_rx_seq,
                            0,
                            start.elapsed().as_millis() as u32,
                        );
                        let _ = sock.send_to(&encode_packet(&key, &ack_pkt), peer).await;
                    }
                }
            }
        }

        let _ = app_w.shutdown().await;
        stats::UDP_TRANSPORT_SESSIONS.fetch_sub(1, Relaxed);
        if let Some(cb) = on_close {
            cb();
        }
    });

    Box::new(user)
}

/// Dial an authenticated reliable UDP carrier to `addr` (e.g. `1.2.3.4:443`).
///
/// Handshake: authenticated SYN retransmitted with jittered exponential
/// backoff (200 ms -> 2 s) until the caller's full `connect_timeout`
/// budget is spent — the old fixed 8x400 ms schedule abandoned slow paths
/// at ~3.2 s no matter what budget the caller granted. Non-matching
/// packets (stale session, junk, a late SYNACK for another attempt) are
/// ignored *without* consuming an attempt or extending the wait. After
/// every 3 unanswered attempts the client rebinds a fresh source port:
/// a poisoned/blocked NAT mapping or a port-specific filter then gets a
/// new mapping instead of 10 s of SYNs into a black hole (session_id is
/// unchanged, and the Exit roams the session to the new source).
///
/// Future work (deliberately not half-implemented): multi-port UDP
/// fallback (try HOST:443, then HOST:8443, ...) needs Exit-side multi-port
/// listen config plus entry `--exit` spec syntax to name the extra ports;
/// today the config names exactly one UDP port per member, so a client-only
/// guess at alternate ports would dial ports nothing listens on.
pub async fn connect(addr: &str, key: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    let target: SocketAddr = tokio::net::lookup_host(addr)
        .await?
        .next()
        .context("UDP transport: DNS lookup returned no address")?;
    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let session_id = u64::from_be_bytes(rand_bytes::<8>());
    let key_vec = key.to_vec();
    let syn_wire = encode_packet(
        &key_vec,
        &Packet {
            session_id,
            flags: FLAG_SYN,
            seq: 0,
            ack: 0,
            ack_bits: 0,
            ts_ms: 0,
            payload: Vec::new(),
        },
    );

    let deadline = Instant::now() + connect_timeout;
    let mut sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    tune_udp_socket(&sock);
    let mut buf = vec![0u8; 2048];
    let mut attempt: u32 = 0;
    let peer = loop {
        if Instant::now() >= deadline {
            bail!(
                "UDP carrier handshake timeout after {attempt} SYN attempt(s) \
                 in {:?}",
                connect_timeout
            );
        }
        sock.send_to(&syn_wire, target).await?;
        let wait_until = (Instant::now() + jittered_handshake_backoff(attempt)).min(deadline);
        let mut matched: Option<SocketAddr> = None;
        while Instant::now() < wait_until {
            let left = wait_until.saturating_duration_since(Instant::now());
            match timeout(left, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, src))) => {
                    if let Some(pkt) = decode_packet(&key_vec, &buf[..n]) {
                        if pkt.session_id == session_id
                            && pkt.flags & (FLAG_SYN | FLAG_ACK) == (FLAG_SYN | FLAG_ACK)
                        {
                            matched = Some(src);
                            break;
                        }
                    }
                    // Non-matching packet: ignore it and keep waiting out
                    // this attempt's window; it is not evidence about the
                    // path and must not consume a retransmit attempt.
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break, // this attempt's window elapsed
            }
        }
        if let Some(src) = matched {
            break src;
        }
        attempt += 1;
        if attempt % 3 == 0 && Instant::now() < deadline {
            // Fresh source port => fresh NAT mapping / filter state.
            match UdpSocket::bind(bind_addr).await {
                Ok(fresh) => {
                    tune_udp_socket(&fresh);
                    sock = Arc::new(fresh);
                }
                Err(_) => {} // keep the old socket; still better than giving up
            }
        }
    };

    let (tx_net, rx_net) = mpsc::channel::<(Packet, SocketAddr)>(SESSION_CHANNEL_CAP);
    let (closed_tx, mut closed_rx) = watch::channel(false);
    let sock_rx = sock.clone();
    let key_rx = key_vec.clone();
    tokio::spawn(async move {
        let mut rbuf = vec![0u8; 2048];
        loop {
            tokio::select! {
                _ = async {
                    while !*closed_rx.borrow() {
                        if closed_rx.changed().await.is_err() {
                            return;
                        }
                    }
                } => break,
                res = sock_rx.recv_from(&mut rbuf) => {
                    let Ok((n, src)) = res else { break };
                    if let Some(pkt) = decode_packet(&key_rx, &rbuf[..n]) {
                        if pkt.session_id == session_id {
                            // try_send, never block the socket reader on a
                            // full session channel: a blocked reader stalls
                            // every later packet in the kernel buffer,
                            // while a counted drop is recovered by ARQ/FEC.
                            match tx_net.try_send((pkt, src)) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    stats::UDP_CHANNEL_DROPS.fetch_add(1, Relaxed);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                    }
                }
            }
        }
    });

    Ok(spawn_session_engine(
        session_id,
        key_vec,
        sock,
        peer,
        rx_net,
        Some(Box::new(move || {
            let _ = closed_tx.send(true);
        })),
        None,
    ))
}

/// One listener-side session-table entry.
struct SessionEntry {
    ip: IpAddr,
    tx: mpsc::Sender<(Packet, SocketAddr)>,
    shared: Arc<SessionShared>,
}

/// Server-side UDP carrier listener: demultiplexes authenticated sessions by `session_id`
/// and yields each accepted session as `(BoxRw, SocketAddr)`.
pub struct UdpCarrierListener {
    rx_accepted: mpsc::Receiver<(BoxRw, SocketAddr)>,
}

impl UdpCarrierListener {
    pub async fn bind(listen_addr: &str, key: Vec<u8>) -> Result<Self> {
        let sock = Arc::new(UdpSocket::bind(listen_addr).await?);
        tune_udp_socket(&sock);
        let (tx_acc, rx_acc) = mpsc::channel::<(BoxRw, SocketAddr)>(256);
        let sessions: Arc<StdMutex<HashMap<u64, SessionEntry>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let mut sweep = interval(Duration::from_secs(1));
            loop {
                let (n, src) = tokio::select! {
                    _ = sweep.tick() => {
                        // Expire half-open sessions (SYN only, never
                        // established) HALF_OPEN_EXPIRY after their last
                        // SYN. Removing the table entry drops the only
                        // channel sender, which ends the engine task and
                        // frees the slot. An actively-retrying client
                        // refreshes last_any with each SYN, so this only
                        // reaps orphans (lost SYNACK + client gave up).
                        let now = now_unix();
                        let expired: Vec<u64> = {
                            let guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                            guard
                                .iter()
                                .filter(|(_, e)| {
                                    !e.shared.established.load(Relaxed)
                                        && now.saturating_sub(
                                            e.shared.last_any_secs.load(Relaxed),
                                        ) >= HALF_OPEN_EXPIRY.as_secs()
                                })
                                .map(|(&id, _)| id)
                                .collect()
                        };
                        if !expired.is_empty() {
                            let mut guard =
                                sessions.lock().unwrap_or_else(|e| e.into_inner());
                            let mut reaped = 0u64;
                            for id in expired {
                                if guard.remove(&id).is_some() {
                                    reaped += 1;
                                }
                            }
                            if reaped > 0 {
                                stats::UDP_HALF_OPEN_EXPIRED
                                    .fetch_add(reaped, Relaxed);
                            }
                        }
                        continue;
                    }
                    res = sock.recv_from(&mut buf) => match res {
                        Ok(v) => v,
                        Err(e) => {
                            // A transient recv error must not kill the
                            // listener for the life of the process.
                            stats::log_err_rl(&format!("[udp] listener recv error: {e}"));
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        }
                    },
                };
                let Some(pkt) = decode_packet(&key, &buf[..n]) else {
                    continue;
                };
                let existing = sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&pkt.session_id)
                    .map(|e| (e.tx.clone(), e.shared.clone()));
                if let Some((s_tx, shared)) = existing {
                    if pkt.flags & FLAG_SYN != 0 {
                        // SYN retransmit (lost SYNACK or fresh source
                        // port): refresh half-open life, re-answer, and
                        // forward to the engine so its peer address roams
                        // to the new source immediately.
                        shared.touch_any();
                        let syn_ack =
                            ack_packet(pkt.session_id, FLAG_SYN | FLAG_ACK, 1, 0, pkt.ts_ms);
                        let _ = sock.send_to(&encode_packet(&key, &syn_ack), src).await;
                        let _ = s_tx.try_send((pkt, src));
                    } else {
                        shared.established.store(true, Relaxed);
                        if pkt.flags & (FLAG_DATA | FLAG_FIN) != 0 {
                            shared.touch_data();
                        } else {
                            shared.touch_any();
                        }
                        let sid = pkt.session_id;
                        match s_tx.try_send((pkt, src)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                stats::UDP_CHANNEL_DROPS.fetch_add(1, Relaxed);
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                // Engine already gone; drop the stale entry
                                // so a fresh SYN can recreate the session.
                                sessions
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&sid);
                            }
                        }
                    }
                    continue;
                }
                if pkt.flags & FLAG_SYN == 0 {
                    continue;
                }
                // New session: enforce per-IP and total caps by evicting
                // the oldest idle/half-open session, never by silently
                // dropping the SYN (the old behaviour: no log, no counter,
                // client retransmitting into a full table for 60 s).
                {
                    let mut guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    let now = now_unix();
                    loop {
                        let per_ip = guard.values().filter(|e| e.ip == src.ip()).count();
                        let over_total = guard.len() >= MAX_UDP_SESSIONS_TOTAL;
                        let over_ip = per_ip >= MAX_UDP_SESSIONS_PER_IP;
                        if !over_total && !over_ip {
                            break;
                        }
                        let candidates: Vec<(u64, bool, u64, u64)> = guard
                            .iter()
                            .filter(|(_, e)| !over_ip || e.ip == src.ip())
                            .map(|(&id, e)| {
                                (
                                    id,
                                    e.shared.established.load(Relaxed),
                                    e.shared.last_data_secs.load(Relaxed),
                                    e.shared.last_any_secs.load(Relaxed),
                                )
                            })
                            .collect();
                        match pick_eviction_victim(&candidates, now, 10) {
                            Some(victim) => {
                                guard.remove(&victim);
                                stats::UDP_SESSIONS_EVICTED.fetch_add(1, Relaxed);
                                stats::log_err_rl(&format!(
                                    "[udp] session cap (per_ip={per_ip}/{MAX_UDP_SESSIONS_PER_IP}, \
                                     total={}/{MAX_UDP_SESSIONS_TOTAL}): evicted oldest idle \
                                     session for new SYN from {}",
                                    guard.len(),
                                    src.ip()
                                ));
                            }
                            None => {
                                stats::UDP_SESSIONS_DROPPED_CAP.fetch_add(1, Relaxed);
                                stats::log_err_rl(&format!(
                                    "[udp] session cap (per_ip={per_ip}/{MAX_UDP_SESSIONS_PER_IP}, \
                                     total={}/{MAX_UDP_SESSIONS_TOTAL}): all sessions recently \
                                     active, dropping SYN from {}",
                                    guard.len(),
                                    src.ip()
                                ));
                                break;
                            }
                        }
                    }
                    let per_ip = guard.values().filter(|e| e.ip == src.ip()).count();
                    if guard.len() >= MAX_UDP_SESSIONS_TOTAL || per_ip >= MAX_UDP_SESSIONS_PER_IP {
                        continue;
                    }
                }
                // Insert + spawn BEFORE answering, so the client's first
                // data/keepalive can never race a missing table entry.
                let (s_tx, s_rx) = mpsc::channel::<(Packet, SocketAddr)>(SESSION_CHANNEL_CAP);
                let sid = pkt.session_id;
                let shared = Arc::new(SessionShared::new());
                sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(
                    sid,
                    SessionEntry {
                        ip: src.ip(),
                        tx: s_tx,
                        shared: shared.clone(),
                    },
                );
                let sessions_rm = sessions.clone();
                let stream = spawn_session_engine(
                    sid,
                    key.clone(),
                    sock.clone(),
                    src,
                    s_rx,
                    Some(Box::new(move || {
                        sessions_rm
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&sid);
                    })),
                    Some(shared),
                );
                let syn_ack = ack_packet(sid, FLAG_SYN | FLAG_ACK, 1, 0, pkt.ts_ms);
                if sock
                    .send_to(&encode_packet(&key, &syn_ack), src)
                    .await
                    .is_err()
                {
                    sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid);
                    continue;
                }
                if tx_acc.send((stream, src)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            rx_accepted: rx_acc,
        })
    }

    pub async fn accept(&mut self) -> Option<(BoxRw, SocketAddr)> {
        self.rx_accepted.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_fec_parity_recovers_any_missing_shard_in_group() {
        let s0 = b"packet-zero-alpha";
        let s1 = b"packet-one-bravo-longer";
        let s2 = b"pkt-2";
        let s3 = b"packet-three-delta-12345";
        let parity = encode_fec_parity(&[s0, s1, s2, s3]);

        // Drop packet #1 -> recovers exact bytes of s1
        let (idx, rec) = recover_fec_shard(&[Some(s0), None, Some(s2), Some(s3)], &parity).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(rec, s1);

        // Drop 2 packets -> returns None (defers to Selective-Repeat ARQ)
        assert!(recover_fec_shard(&[Some(s0), None, None, Some(s3)], &parity).is_none());
    }

    #[test]
    fn handshake_backoff_doubles_to_ceiling_with_jitter_bounds() {
        assert_eq!(handshake_backoff(0, 1000), Duration::from_millis(200));
        assert_eq!(handshake_backoff(1, 1000), Duration::from_millis(400));
        assert_eq!(handshake_backoff(2, 1000), Duration::from_millis(800));
        assert_eq!(handshake_backoff(3, 1000), Duration::from_millis(1600));
        assert_eq!(handshake_backoff(4, 1000), Duration::from_millis(2000));
        assert_eq!(handshake_backoff(30, 1000), Duration::from_millis(2000));
        // Jitter is clamped to 0.75x..=1.25x of the base wait.
        assert_eq!(handshake_backoff(0, 1), Duration::from_millis(150));
        assert_eq!(handshake_backoff(0, 99_999), Duration::from_millis(250));
    }

    #[test]
    fn eviction_prefers_half_open_then_oldest_idle_never_active() {
        let now = 1_000u64;
        // (id, established, last_data, last_any)
        let cands = vec![
            (1, true, now - 500, now - 5),  // established, long data-idle
            (2, false, now - 10, now - 10), // half-open
            (3, true, now - 2, now - 2),    // actively transferring
        ];
        assert_eq!(pick_eviction_victim(&cands, now, 10), Some(2));
        let cands = vec![(1, true, now - 500, now - 5), (3, true, now - 2, now - 2)];
        assert_eq!(pick_eviction_victim(&cands, now, 10), Some(1));
        // Everything recently active: no victim, caller drops+counts the SYN.
        let cands = vec![(3, true, now - 2, now - 2), (4, true, now - 9, now - 9)];
        assert_eq!(pick_eviction_victim(&cands, now, 10), None);
        assert_eq!(pick_eviction_victim(&[], now, 10), None);
        // Session caps cover a full Entry pool behind one NAT IP.
        assert!(MAX_UDP_SESSIONS_PER_IP >= 256);
        // Keepalive cadence is far below idle death and NAT timeouts.
        assert!(KEEPALIVE_MAX < IDLE_TIMEOUT / 4);
    }

    #[tokio::test]
    async fn handshake_ignores_junk_and_uses_full_connect_budget() {
        // Regression: old handshake was 8x400ms (~3.2s ceiling) and a
        // non-matching packet consumed an attempt. Here the SYNACK only
        // comes after 3.8s and junk arrives first; a 6s budget must win.
        let key = b"peyvand-udp-test-secret-key-32b".to_vec();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let srv_key = key.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let (n, src) = server.recv_from(&mut buf).await.unwrap();
            let _syn = decode_packet(&srv_key, &buf[..n]).unwrap();
            // Junk: valid HMAC, wrong session.
            let junk = ack_packet(999, FLAG_ACK, 1, 0, 0);
            let _ = server.send_to(&encode_packet(&srv_key, &junk), src).await;
            tokio::time::sleep(Duration::from_millis(3_800)).await;
            // Answer every later SYN (client may have rebound its port).
            loop {
                let (n, src) = match server.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(_) => return,
                };
                if let Some(pkt) = decode_packet(&srv_key, &buf[..n]) {
                    if pkt.flags & FLAG_SYN != 0 {
                        let syn_ack = ack_packet(pkt.session_id, FLAG_SYN | FLAG_ACK, 1, 0, 0);
                        let _ = server
                            .send_to(&encode_packet(&srv_key, &syn_ack), src)
                            .await;
                    }
                }
            }
        });
        let t0 = Instant::now();
        let cli = connect(&addr.to_string(), &key, Duration::from_secs(6)).await;
        assert!(
            cli.is_ok(),
            "slow SYNACK within budget must connect: {:?}",
            cli.err()
        );
        assert!(t0.elapsed() >= Duration::from_millis(3_800));
    }

    #[tokio::test]
    async fn half_open_session_expires_and_slot_is_reusable() {
        let key = b"peyvand-udp-test-secret-key-32b".to_vec();
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let mut listener = UdpCarrierListener::bind(&addr.to_string(), key.clone())
            .await
            .unwrap();
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sid = 0xABCD_1234u64;
        let syn = Packet {
            session_id: sid,
            flags: FLAG_SYN,
            seq: 0,
            ack: 0,
            ack_bits: 0,
            ts_ms: 0,
            payload: Vec::new(),
        };
        raw.send_to(&encode_packet(&key, &syn), addr).await.unwrap();
        // Accepted (half-open) but never established: no data/keepalive.
        let (_stream, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let before = stats::UDP_HALF_OPEN_EXPIRED.load(Relaxed);
        tokio::time::sleep(HALF_OPEN_EXPIRY + Duration::from_millis(1_500)).await;
        assert!(
            stats::UDP_HALF_OPEN_EXPIRED.load(Relaxed) > before,
            "half-open session must expire instead of pinning the slot"
        );
        // The same session_id can SYN again and gets a fresh session.
        raw.send_to(&encode_packet(&key, &syn), addr).await.unwrap();
        let again = timeout(Duration::from_secs(2), listener.accept()).await;
        assert!(matches!(again, Ok(Some(_))), "slot reusable after expiry");
    }

    #[tokio::test]
    async fn udp_carrier_reliable_128k_roundtrip() {
        let key = b"peyvand-udp-test-secret-key-32b".to_vec();
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let mut listener = UdpCarrierListener::bind(&addr.to_string(), key.clone())
            .await
            .unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            s.write_all(&got[..64]).await.unwrap();
            s.shutdown().await.unwrap();
            got
        });

        let mut cli = connect(&addr.to_string(), &key, Duration::from_secs(3))
            .await
            .unwrap();
        let payload: Vec<u8> = (0..131_072u32).map(|i| (i % 251) as u8).collect();
        cli.write_all(&payload).await.unwrap();
        cli.shutdown().await.unwrap();
        let mut ack = vec![0u8; 64];
        cli.read_exact(&mut ack).await.unwrap();
        let got = srv.await.unwrap();
        assert_eq!(got, payload);
        assert_eq!(ack, payload[..64]);
    }
}

#[cfg(test)]
mod fec_v2_tests {
    use super::*;

    fn shards(k: usize) -> Vec<Vec<u8>> {
        (0..k)
            .map(|i| (0..(20 + i * 7)).map(|j| (i * 31 + j) as u8).collect())
            .collect()
    }

    #[test]
    fn variable_group_size_roundtrip_for_every_k() {
        for k in FEC_MIN_K..=FEC_MAX_K {
            let sh = shards(k);
            let refs: Vec<&[u8]> = sh.iter().map(|v| v.as_slice()).collect();
            let parity = encode_fec_parity_k(&refs);
            for miss in 0..k {
                let present: Vec<Option<&[u8]>> = (0..k)
                    .map(|i| {
                        if i == miss {
                            None
                        } else {
                            Some(sh[i].as_slice())
                        }
                    })
                    .collect();
                let (idx, rec) = recover_fec_shard_k(&present, &parity).unwrap();
                assert_eq!(idx, miss);
                assert_eq!(rec, sh[miss]);
            }
        }
    }

    #[test]
    fn k4_uses_legacy_wire_format() {
        let sh = shards(4);
        let refs: Vec<&[u8]> = sh.iter().map(|v| v.as_slice()).collect();
        let parity = encode_fec_parity_k(&refs);
        assert_ne!(parity[0], FEC_V2_MARKER);
        assert_eq!(parity.len(), 8 + sh.iter().map(|s| s.len()).max().unwrap());
    }

    #[test]
    fn two_losses_or_wrong_k_are_rejected() {
        let sh = shards(8);
        let refs: Vec<&[u8]> = sh.iter().map(|v| v.as_slice()).collect();
        let parity = encode_fec_parity_k(&refs);
        let mut present: Vec<Option<&[u8]>> = sh.iter().map(|v| Some(v.as_slice())).collect();
        present[1] = None;
        present[5] = None;
        assert!(recover_fec_shard_k(&present, &parity).is_none());
        let short: Vec<Option<&[u8]>> = present[..4].to_vec();
        assert!(recover_fec_shard_k(&short, &parity).is_none());
    }

    #[test]
    fn receiver_recovers_regardless_of_arrival_order() {
        for k in [2usize, 3, 4, 8] {
            let sh = shards(k);
            let refs: Vec<&[u8]> = sh.iter().map(|v| v.as_slice()).collect();
            let parity = encode_fec_parity_k(&refs);
            let base = 100u32;

            // parity first, then data (one shard never arrives)
            let mut rx = FecReceiver::new();
            assert!(rx.record_parity(base, parity.clone()).is_none());
            let lost = k - 1;
            let mut got = None;
            for i in 0..k {
                if i == lost {
                    continue;
                }
                if let Some(r) = rx.record_data(base + i as u32, &sh[i]) {
                    got = Some(r);
                }
            }
            let (seq, data) = got.expect("recovered after last data shard");
            assert_eq!(seq, base + lost as u32);
            assert_eq!(data, sh[lost]);

            // data first, parity last
            let mut rx = FecReceiver::new();
            for i in 1..k {
                assert!(rx.record_data(base + i as u32, &sh[i]).is_none());
            }
            let (seq, data) = rx.record_parity(base, parity).unwrap();
            assert_eq!(seq, base);
            assert_eq!(data, sh[0]);
        }
    }

    #[test]
    fn window_env_is_clamped_with_safe_default() {
        assert_eq!(parse_window(None), 64);
        assert_eq!(parse_window(Some("256")), 256);
        assert_eq!(parse_window(Some(" 128 ")), 128);
        assert_eq!(parse_window(Some("1")), WINDOW_MIN);
        assert_eq!(parse_window(Some("999999")), WINDOW_MAX);
        assert_eq!(parse_window(Some("abc")), 64);
    }

    #[test]
    fn mode_parsing_and_auto_levels() {
        assert_eq!(FecMode::parse("OFF"), Some(FecMode::Off));
        assert_eq!(FecMode::parse("auto"), Some(FecMode::Auto));
        assert_eq!(FecMode::parse("nope"), None);
        assert_eq!(FecMode::Off.initial_k(), 0);
        assert_eq!(FecMode::Moderate.initial_k(), FEC_GROUP_SIZE);
        let levels: Vec<usize> = [0.0, 0.02, 0.06, 0.3]
            .iter()
            .map(|&l| auto_k_for_loss(l))
            .collect();
        assert_eq!(levels, vec![8, 4, 3, 2]);
        // Spike to high loss: protect immediately (k=2).
        assert_eq!(auto_k_for_loss_stable(0.20, 8), 2);
        // Brief improvement while still in the aggressive band: hold k=2.
        assert_eq!(auto_k_for_loss_stable(0.09, 2), 2);
        // Clear recovery: allow relax toward lighter FEC.
        assert_eq!(auto_k_for_loss_stable(0.02, 2), 4);
        assert_eq!(auto_k_for_loss_stable(0.0, 4), 8);
    }

    #[test]
    fn loss_estimator_needs_enough_samples() {
        let mut e = LossEstimator::new();
        for _ in 0..10 {
            e.record_sent();
        }
        assert!(e.update().is_none());
        for _ in 0..30 {
            e.record_sent();
        }
        for _ in 0..8 {
            e.record_retx();
        }
        let l = e.update().unwrap();
        assert!(l > 0.05 && l < 0.2, "ewma {l}");
    }
}
