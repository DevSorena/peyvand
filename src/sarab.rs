//! SARAB (سراب): Asymmetric Uplink/Downlink Decoupling, Low-Entropy PolyFrame & Chaff Pacer.
//!
//! v0.41 completes SARAB into a full `sarab://` carrier (`SarabCodec`, `connect`,
//! `SarabCarrierListener`). Previously only the primitives below (`EpochKeyRing`, `PolyFrame`,
//! `ChaffPacer`) existed and were used solely as a synthetic probe shape in `pair_test.rs`;
//! `transport_engine`/`autopilot` already advertised `sarab://` as a selectable carrier with a
//! full capability profile, but nothing could actually dial it. Three properties distinguish the
//! finished carrier from the other UDP carriers in this suite:
//!   1. **Per-packet PolyFrame rotation.** Every other cover carrier (SHABNAM, ZALZAL) commits to
//!      one wire shape for the life of a session. SARAB round-robins `QuicShort -> StunLike ->
//!      Dtls13AppData` on every single packet, so a classifier that fingerprints "this flow is
//!      always QUIC-shaped" never gets a stable signal; the receiver cheaply blind-tries all three
//!      shapes (as `shabnam.rs` already does for its one shape) across a ±1 epoch window.
//!   2. **Shared (non-per-session) epoch keys.** Mirroring SHABNAM's own model, the symmetric key
//!      for a given (direction, epoch) is derived from the carrier secret alone; `session_id` is
//!      read only from the authenticated plaintext, never required to begin decryption. This keeps
//!      0-RTT receive cheap (no per-session key lookup before authentication) and keeps uplink and
//!      downlink fully independent key schedules (`DIR_UPLINK` vs `DIR_DOWNLINK`), so correlating
//!      uplink and downlink ciphertext buys an observer nothing.
//!   3. **True physical path split + chaff, not just an in-band return address.** When the URI
//!      carries a `+DOWNLINK_HOST:PORT` lane, the client opens a *second* UDP socket and sends
//!      small `DIR_PILOT_DOWN`-keyed pilot frames on it purely to punch/refresh NAT state; the
//!      Exit learns the downlink peer from the pilot's source address (no address is ever carried
//!      in the plaintext) and sends all S2C data there, splitting the flow onto a different
//!      5-tuple from C2S traffic. `ChaffPacer` (already defined below) injects budget-capped,
//!      randomly-sized decoy datagrams on both sides whenever the link is idle, so on/off silence
//!      durations stop being a distinguishing feature between "live session" and "gone quiet".

use crate::replay_guard::EpochReplayGuard;
use crate::util::{ct_eq, now_unix, rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, timeout, MissedTickBehavior};

pub const EPOCH_SECS: u64 = 60;
pub const TOKEN_LEN: usize = 12;
pub const DIR_UPLINK: u8 = 0x01;
pub const DIR_DOWNLINK: u8 = 0x02;
/// Direction byte for client->exit NAT-punch/path-registration pilot frames sent on the
/// (optional) dedicated downlink socket. Kept distinct from `DIR_UPLINK` so a pilot frame can
/// never be mistaken for, or replay-collide with, real uplink application data.
pub const DIR_PILOT_DOWN: u8 = 0x03;

pub const SARAB_TAG_LEN: usize = 16;
pub const SARAB_MAX_PAYLOAD: usize = 1024;
const SFLAG_DATA: u8 = 1 << 0;
const SFLAG_ACK: u8 = 1 << 1;
const SFLAG_FIN: u8 = 1 << 2;
const SFLAG_CHAFF: u8 = 1 << 3;
const SARAB_IDLE_TIMEOUT: Duration = Duration::from_secs(75);
const SARAB_KEEPALIVE: Duration = Duration::from_secs(18);
const SARAB_PILOT_INTERVAL: Duration = Duration::from_secs(12);
const MAX_SARAB_SESSIONS: usize = 1024;
const MAX_SARAB_SESSIONS_PER_IP: usize = 32;

#[derive(Clone)]
pub struct EpochKeyRing {
    master: [u8; 32],
}

impl EpochKeyRing {
    pub fn new(master: [u8; 32]) -> Self {
        Self { master }
    }

    pub fn from_secret(secret: &[u8]) -> Self {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"peyvand/sarab/kdf/v1")
            .expect("hmac accepts any key");
        mac.update(secret);
        let out: [u8; 32] = mac.finalize().into_bytes().into();
        Self { master: out }
    }

    pub fn epoch_of(unix_secs: u64) -> u64 {
        unix_secs / EPOCH_SECS
    }

    pub fn derive_token(&self, session_id: u64, direction: u8, epoch: u64) -> [u8; TOKEN_LEN] {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.master).expect("hmac accepts 32-byte key");
        mac.update(b"peyvand/sarab/epoch/v1");
        mac.update(&session_id.to_be_bytes());
        mac.update(&[direction]);
        mac.update(&epoch.to_be_bytes());
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; TOKEN_LEN];
        out.copy_from_slice(&full[..TOKEN_LEN]);
        out
    }

    pub fn token_now(&self, session_id: u64, direction: u8) -> [u8; TOKEN_LEN] {
        self.derive_token(session_id, direction, Self::epoch_of(now_unix()))
    }

    pub fn verify_at(
        &self,
        session_id: u64,
        direction: u8,
        candidate: &[u8],
        unix_secs: u64,
    ) -> bool {
        if candidate.len() != TOKEN_LEN {
            return false;
        }
        let ep = Self::epoch_of(unix_secs);
        let mut ok = false;
        for cand_ep in [ep.saturating_sub(1), ep, ep.saturating_add(1)] {
            let expected = self.derive_token(session_id, direction, cand_ep);
            if ct_eq(candidate, &expected) {
                ok = true;
            }
        }
        ok
    }

    pub fn verify_now(&self, session_id: u64, direction: u8, candidate: &[u8]) -> bool {
        self.verify_at(session_id, direction, candidate, now_unix())
    }

    pub fn cover_cid(&self, session_id: u64, epoch: u64) -> [u8; 8] {
        let tok = self.derive_token(session_id, 0xCC, epoch);
        [
            tok[0], tok[1], tok[2], tok[3], tok[4], tok[5], tok[6], tok[7],
        ]
    }

    /// Cover-channel CID shared by *every* session on this carrier secret for a given epoch
    /// (direction 0xDD, session slot 0 — never collides with `cover_cid`'s 0xCC domain or any
    /// real `derive_token` direction byte such as `DIR_UPLINK`/`DIR_DOWNLINK`/`DIR_PILOT_DOWN`).
    /// Needed because the receiver must locate the PolyFrame boundary *before* it has decrypted
    /// far enough to learn which session a packet belongs to.
    pub fn cover_cid_shared(&self, epoch: u64) -> [u8; 8] {
        let tok = self.derive_token(0, 0xDD, epoch);
        [
            tok[0], tok[1], tok[2], tok[3], tok[4], tok[5], tok[6], tok[7],
        ]
    }

    /// Full 32-byte keystream/MAC key for a (direction, epoch) pair, independent of session_id —
    /// matches the `ShabnamCodec::epoch_key` model so uplink and downlink never share key material.
    pub fn derive_stream_key(&self, direction: u8, epoch: u64) -> [u8; 32] {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.master).expect("hmac accepts 32-byte key");
        mac.update(b"peyvand/sarab/stream/v1");
        mac.update(&[direction]);
        mac.update(&epoch.to_be_bytes());
        mac.finalize().into_bytes().into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverHeaderMode {
    QuicShort,
    StunLike,
    Dtls13AppData,
}

#[derive(Clone, Copy, Debug)]
pub struct PolyFrame {
    mode: CoverHeaderMode,
    cid: [u8; 8],
}

impl PolyFrame {
    pub fn new(mode: CoverHeaderMode, cid: [u8; 8]) -> Self {
        Self { mode, cid }
    }

    pub fn overhead(&self) -> usize {
        match self.mode {
            CoverHeaderMode::QuicShort => 9,
            CoverHeaderMode::StunLike => 20,
            CoverHeaderMode::Dtls13AppData => 13,
        }
    }

    fn stun_len_mask(&self) -> u32 {
        u32::from_be_bytes([self.cid[0], self.cid[1], self.cid[2], self.cid[3]]) ^ 0x5A3C_96F1
    }

    pub fn wrap_into(&self, payload: &[u8], out: &mut Vec<u8>) {
        out.clear();
        match self.mode {
            CoverHeaderMode::QuicShort => {
                out.reserve(9 + payload.len());
                // RFC 9000 Short Header: fixed bit 0x40 set, remaining 6 bits randomized per packet
                let r = crate::util::rand_bytes::<1>()[0];
                out.push(0x40 | (r & 0x3F));
                out.extend_from_slice(&self.cid);
                out.extend_from_slice(payload);
            }
            CoverHeaderMode::StunLike => {
                let pad = (4 - (payload.len() % 4)) % 4;
                let total_attr = (payload.len() + pad).min(u16::MAX as usize) as u16;
                let masked_len = (payload.len() as u32) ^ self.stun_len_mask();
                out.reserve(20 + payload.len() + pad);
                out.extend_from_slice(&0x0001u16.to_be_bytes());
                out.extend_from_slice(&total_attr.to_be_bytes());
                out.extend_from_slice(&0x2112_A442u32.to_be_bytes());
                out.extend_from_slice(&self.cid);
                out.extend_from_slice(&masked_len.to_be_bytes());
                out.extend_from_slice(payload);
                for _ in 0..pad {
                    out.push(0);
                }
            }
            CoverHeaderMode::Dtls13AppData => {
                // RFC 6347 / DTLS 1.2/1.3 AppData record: 0x17 0xfe 0xfd + 8B epoch/seq(cid) + 2B len
                out.reserve(13 + payload.len());
                out.extend_from_slice(&[0x17, 0xFE, 0xFD]);
                out.extend_from_slice(&self.cid);
                out.extend_from_slice(&(payload.len().min(u16::MAX as usize) as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
        }
    }

    pub fn wrap(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.overhead() + payload.len() + 3);
        self.wrap_into(payload, &mut out);
        out
    }

    pub fn unwrap<'a>(&self, wire: &'a [u8]) -> Option<&'a [u8]> {
        match self.mode {
            CoverHeaderMode::QuicShort => {
                if wire.len() < 9 || (wire[0] & 0x40) == 0 || wire[1..9] != self.cid {
                    return None;
                }
                Some(&wire[9..])
            }
            CoverHeaderMode::StunLike => {
                if wire.len() < 20
                    || wire[0..2] != [0x00, 0x01]
                    || wire[4..8] != [0x21, 0x12, 0xA4, 0x42]
                    || wire[8..16] != self.cid
                {
                    return None;
                }
                let inner = &wire[20..];
                let raw_word = u32::from_be_bytes([wire[16], wire[17], wire[18], wire[19]]);
                let declared = (raw_word ^ self.stun_len_mask()) as usize;
                if declared > inner.len() || inner.len() - declared > 3 {
                    return None;
                }
                Some(&inner[..declared])
            }
            CoverHeaderMode::Dtls13AppData => {
                if wire.len() < 13 || wire[0..3] != [0x17, 0xFE, 0xFD] || wire[3..11] != self.cid {
                    return None;
                }
                let declared = u16::from_be_bytes([wire[11], wire[12]]) as usize;
                let inner = &wire[13..];
                if declared != inner.len() {
                    return None;
                }
                Some(inner)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct ChaffPacer {
    min_gap: Duration,
    max_gap: Duration,
    last_tx: Instant,
    budget_bytes_per_sec: usize,
    spent_bytes: usize,
    window_start: Instant,
    enabled: bool,
}

impl ChaffPacer {
    pub fn new(
        min_gap: Duration,
        max_gap: Duration,
        budget_bytes_per_sec: usize,
        now: Instant,
    ) -> Self {
        Self {
            min_gap,
            max_gap: max_gap.max(min_gap),
            last_tx: now,
            budget_bytes_per_sec,
            spent_bytes: 0,
            window_start: now,
            enabled: budget_bytes_per_sec > 0,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn note_real_tx(&mut self, now: Instant) {
        self.last_tx = now;
    }

    pub fn maybe_chaff(&mut self, now: Instant, rng_u64: u64) -> Option<usize> {
        if !self.enabled || self.budget_bytes_per_sec == 0 {
            return None;
        }
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.spent_bytes = 0;
        }
        let span_ms = self.max_gap.saturating_sub(self.min_gap).as_millis() as u64;
        let jitter = if span_ms == 0 {
            0
        } else {
            rng_u64 % (span_ms + 1)
        };
        let target_gap = self.min_gap + Duration::from_millis(jitter);
        if now.duration_since(self.last_tx) < target_gap {
            return None;
        }
        let size = 96 + ((rng_u64 >> 16) as usize % 160);
        if self.spent_bytes.saturating_add(size) > self.budget_bytes_per_sec {
            return None;
        }
        self.spent_bytes += size;
        self.last_tx = now;
        Some(size)
    }
}

fn sarab_xor_stream(key: &[u8; 32], nonce: &[u8; 8], buf: &mut [u8]) {
    let mut off = 0usize;
    let mut ctr = 0u32;
    while off < buf.len() {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts 32-byte key");
        m.update(b"peyvand/sarab/ks/v1");
        m.update(nonce);
        m.update(&ctr.to_be_bytes());
        let blk = m.finalize().into_bytes();
        let take = (buf.len() - off).min(32);
        for i in 0..take {
            buf[off + i] ^= blk[i];
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
}

fn sarab_mac(key: &[u8; 32], cid: &[u8; 8], nonce: &[u8; 8], body_ct: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts 32-byte key");
    m.update(b"peyvand/sarab/mac/v1");
    m.update(cid);
    m.update(nonce);
    m.update(body_ct);
    m.finalize().into_bytes().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarabFrame {
    pub session_id: u64,
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub sack_bits: u32,
    pub payload: Vec<u8>,
}

/// Codec for the completed `sarab://` wire format: per-packet PolyFrame rotation over shared,
/// direction-keyed epochs (see module docs above for why this is not session-keyed).
pub struct SarabCodec {
    ring: EpochKeyRing,
    seen: EpochReplayGuard,
}

const SARAB_MODE_CYCLE: [CoverHeaderMode; 3] = [
    CoverHeaderMode::QuicShort,
    CoverHeaderMode::StunLike,
    CoverHeaderMode::Dtls13AppData,
];

impl SarabCodec {
    pub fn from_secret(secret: &[u8]) -> Self {
        Self {
            ring: EpochKeyRing::from_secret(secret),
            seen: EpochReplayGuard::new(524_288),
        }
    }

    /// `mode_idx` is any monotonically-advancing per-session counter; the sender need not agree
    /// on it with the receiver, which blind-tries all three shapes on open.
    pub fn seal(&self, dir: u8, unix_secs: u64, mode_idx: usize, frame: &SarabFrame) -> Vec<u8> {
        let epoch = EpochKeyRing::epoch_of(unix_secs);
        let key = self.ring.derive_stream_key(dir, epoch);
        let cid = self.ring.cover_cid_shared(epoch);
        let nonce = rand_bytes::<8>();

        let mut body = Vec::with_capacity(23 + frame.payload.len());
        body.extend_from_slice(&frame.session_id.to_be_bytes());
        body.push(frame.flags);
        body.extend_from_slice(&frame.seq.to_be_bytes());
        body.extend_from_slice(&frame.ack.to_be_bytes());
        body.extend_from_slice(&frame.sack_bits.to_be_bytes());
        body.extend_from_slice(&(frame.payload.len() as u16).to_be_bytes());
        body.extend_from_slice(&frame.payload);
        sarab_xor_stream(&key, &nonce, &mut body);

        let tag = sarab_mac(&key, &cid, &nonce, &body);
        let mut inner = Vec::with_capacity(8 + body.len() + SARAB_TAG_LEN);
        inner.extend_from_slice(&nonce);
        inner.extend_from_slice(&body);
        inner.extend_from_slice(&tag[..SARAB_TAG_LEN]);

        let mode = SARAB_MODE_CYCLE[mode_idx % SARAB_MODE_CYCLE.len()];
        PolyFrame::new(mode, cid).wrap(&inner)
    }

    fn open_one(
        &mut self,
        mode: CoverHeaderMode,
        dir: u8,
        epoch: u64,
        cur_epoch: u64,
        wire: &[u8],
    ) -> Option<SarabFrame> {
        let cid = self.ring.cover_cid_shared(epoch);
        let inner = PolyFrame::new(mode, cid).unwrap(wire)?;
        if inner.len() < 8 + 23 + SARAB_TAG_LEN {
            return None;
        }
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&inner[..8]);
        if self.seen.contains(&nonce) {
            return None;
        }
        let body_ct = &inner[8..inner.len() - SARAB_TAG_LEN];
        let tag = &inner[inner.len() - SARAB_TAG_LEN..];
        let key = self.ring.derive_stream_key(dir, epoch);
        let expected = sarab_mac(&key, &cid, &nonce, body_ct);
        if !ct_eq(tag, &expected[..SARAB_TAG_LEN]) {
            return None;
        }
        self.seen.insert(cur_epoch, epoch, nonce);

        let mut pt = body_ct.to_vec();
        sarab_xor_stream(&key, &nonce, &mut pt);
        if pt.len() < 23 {
            return None;
        }
        let session_id = u64::from_be_bytes(pt[0..8].try_into().ok()?);
        let flags = pt[8];
        let seq = u32::from_be_bytes(pt[9..13].try_into().ok()?);
        let ack = u32::from_be_bytes(pt[13..17].try_into().ok()?);
        let sack_bits = u32::from_be_bytes(pt[17..21].try_into().ok()?);
        let plen = u16::from_be_bytes([pt[21], pt[22]]) as usize;
        if 23 + plen != pt.len() || plen > SARAB_MAX_PAYLOAD {
            return None;
        }
        Some(SarabFrame {
            session_id,
            flags,
            seq,
            ack,
            sack_bits,
            payload: pt[23..].to_vec(),
        })
    }

    /// Blind-tries every cover shape across a ±1 epoch clock-skew window (9 trials worst case,
    /// same order of magnitude as `ShabnamCodec::open_any`'s 3 candidates x normal decrypt cost).
    pub fn open_any(
        &mut self,
        dir: u8,
        unix_secs: u64,
        wire: &[u8],
    ) -> Option<(CoverHeaderMode, SarabFrame)> {
        let cur = EpochKeyRing::epoch_of(unix_secs);
        for ep in [cur, cur.saturating_sub(1), cur.saturating_add(1)] {
            for &mode in &SARAB_MODE_CYCLE {
                if let Some(f) = self.open_one(mode, dir, ep, cur, wire) {
                    return Some((mode, f));
                }
            }
        }
        None
    }
}

/// `sarab://UP_HOST:UP_PORT[+DOWN_HOST:DOWN_PORT]` — the optional `+DOWN` lane is the asymmetric
/// downlink path; without it, uplink and downlink share one socket (still gains per-packet
/// PolyFrame rotation + chaff, just not the physical path split).
pub fn parse_sarab_uri(addr: &str) -> (String, Option<String>) {
    let clean = addr.strip_prefix("sarab://").unwrap_or(addr);
    let mut parts = clean.splitn(2, '+');
    let up = parts.next().unwrap_or("").trim().to_string();
    let down = parts
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (up, down)
}

/// Inbound event fed from the socket-reader task(s) into a running session.
enum InboundSarab {
    /// An authenticated DATA/ACK/FIN/chaff frame.
    Data { frame: SarabFrame, src: SocketAddr },
    /// A `DIR_PILOT_DOWN` frame arriving for an *already-running* session: (re)points where this
    /// session's outbound (server->client) traffic should be sent.
    PilotUpdate { src: SocketAddr },
}

struct SarabSent {
    frame: SarabFrame,
    last_sent: Instant,
    retries: u8,
}

fn build_sarab_sack(next_rx: u32, ooo: &BTreeMap<u32, Vec<u8>>) -> u32 {
    let mut bits = 0u32;
    for bit in 0..32u32 {
        if ooo.contains_key(&next_rx.wrapping_add(1 + bit)) {
            bits |= 1u32 << bit;
        }
    }
    bits
}

/// Drives one SARAB session's reliability/chaff/pilot loop. `tx_sock`/`tx_peer` is where this
/// side's DATA/ACK/FIN/chaff frames go (for the client: always the fixed URI uplink address,
/// never updated from inbound traffic — see module docs on why pinning beats trusting replies;
/// for the server: the learned downlink peer if one was registered, else the uplink source,
/// tracked via `down_pinned`). `pilot`, when `Some`, is the client's dedicated downlink socket +
/// address to periodically re-punch NAT / (re)register the split path on.
#[allow(clippy::too_many_arguments)]
fn spawn_sarab_session(
    session_id: u64,
    tx_dir: u8,
    secret: Vec<u8>,
    tx_sock: Arc<UdpSocket>,
    mut tx_peer: SocketAddr,
    mut down_pinned: bool,
    pilot: Option<(Arc<UdpSocket>, SocketAddr)>,
    mut rx_net: mpsc::Receiver<InboundSarab>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
) -> BoxRw {
    let (user, internal) = duplex(256 * 1024);
    let (mut app_r, mut app_w) = split(internal);

    tokio::spawn(async move {
        let codec = SarabCodec::from_secret(&secret);
        let mut next_tx_seq: u32 = 1;
        let mut next_rx_seq: u32 = 1;
        let mut next_mode: usize = 0;
        let mut unacked: BTreeMap<u32, SarabSent> = BTreeMap::new();
        let mut rx_ooo: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut app_buf = vec![0u8; SARAB_MAX_PAYLOAD];
        let mut last_rx = Instant::now();
        let mut last_ka = Instant::now();
        // checked_sub: `Instant - Duration` panics near boot, and release builds abort on panic.
        let mut last_pilot = Instant::now()
            .checked_sub(SARAB_PILOT_INTERVAL)
            .unwrap_or_else(Instant::now);
        let now0 = Instant::now();
        let mut pacer = ChaffPacer::new(
            Duration::from_millis(900),
            Duration::from_millis(3200),
            1800,
            now0,
        );
        // RFC 6298 SRTT/RTTVAR estimator (previously defined in `rtt_est.rs` but never wired into
        // any carrier): a fixed retransmit timer is either wastefully slow on a clean low-RTT link
        // or a retransmit storm on a jittery/high-RTT one, exactly the "harshest conditions" case
        // this carrier exists for. Bounds are generous for a covert UDP carrier that may ride a
        // satellite or heavily-shaped path.
        let mut rtt = crate::rtt_est::RttEstimator::new(80, 1_500);
        // Seed with a plausible 120 ms sample: an unseeded estimator starts at a 1 s RTO, slower than
        // the old fixed timer for the very first loss; the first real ACK replaces the seed.
        rtt.on_sample(120.0);
        let mut tick = interval(Duration::from_millis(40));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        macro_rules! send_main {
            ($f:expr) => {{
                let wire = codec.seal(tx_dir, now_unix(), next_mode, &$f);
                next_mode = next_mode.wrapping_add(1);
                let _ = tx_sock.send_to(&wire, tx_peer).await;
            }};
        }

        loop {
            let can_tx = unacked.len() < 96;
            tokio::select! {
                n_res = app_r.read(&mut app_buf), if can_tx => {
                    match n_res {
                        Ok(0) | Err(_) => {
                            let fin = SarabFrame {
                                session_id, flags: SFLAG_FIN, seq: next_tx_seq,
                                ack: next_rx_seq.saturating_sub(1),
                                sack_bits: build_sarab_sack(next_rx_seq, &rx_ooo),
                                payload: Vec::new(),
                            };
                            let wire = codec.seal(tx_dir, now_unix(), next_mode, &fin);
                            let _ = tx_sock.send_to(&wire, tx_peer).await;
                            break;
                        }
                        Ok(n) => {
                            pacer.note_real_tx(Instant::now());
                            let seq = next_tx_seq;
                            next_tx_seq = next_tx_seq.wrapping_add(1).max(1);
                            let f = SarabFrame {
                                session_id, flags: SFLAG_DATA | SFLAG_ACK, seq,
                                ack: next_rx_seq.saturating_sub(1),
                                sack_bits: build_sarab_sack(next_rx_seq, &rx_ooo),
                                payload: app_buf[..n].to_vec(),
                            };
                            send_main!(f.clone());
                            unacked.insert(seq, SarabSent { frame: f, last_sent: Instant::now(), retries: 0 });
                        }
                    }
                }
                maybe_in = rx_net.recv() => {
                    let Some(inc) = maybe_in else { break };
                    let frame = match inc {
                        InboundSarab::PilotUpdate { src } => {
                            tx_peer = src;
                            down_pinned = true;
                            continue;
                        }
                        InboundSarab::Data { frame, src } => {
                            last_rx = Instant::now();
                            if !down_pinned {
                                tx_peer = src;
                            }
                            frame
                        }
                    };
                    if (frame.flags & SFLAG_CHAFF) != 0 {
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
                    // Karn's rule: only a never-retransmitted packet's ack gives a clean RTT sample
                    // (an ack for a retransmitted packet cannot tell which copy it actually acks).
                    for (&s, ent) in unacked.iter() {
                        if ent.retries == 0 && is_acked(s) {
                            rtt.on_sample(ack_now.saturating_duration_since(ent.last_sent).as_secs_f64() * 1000.0);
                        }
                    }
                    unacked.retain(|&s, _| !is_acked(s));
                    if (frame.flags & SFLAG_FIN) != 0 {
                        break;
                    }
                    if (frame.flags & SFLAG_DATA) != 0 && frame.seq > 0 {
                        let s = frame.seq;
                        if s >= next_rx_seq && rx_ooo.len() < 256 {
                            rx_ooo.entry(s).or_insert(frame.payload);
                        }
                        let mut delivered = false;
                        while let Some(pl) = rx_ooo.remove(&next_rx_seq) {
                            if app_w.write_all(&pl).await.is_err() { break; }
                            next_rx_seq = next_rx_seq.wrapping_add(1).max(1);
                            delivered = true;
                        }
                        // Always ACK DATA, duplicates included (see the matching fix in shabnam.rs).
                        let _ = delivered;
                        {
                            let ack_f = SarabFrame {
                                session_id, flags: SFLAG_ACK, seq: 0,
                                ack: next_rx_seq.saturating_sub(1),
                                sack_bits: build_sarab_sack(next_rx_seq, &rx_ooo),
                                payload: Vec::new(),
                            };
                            send_main!(ack_f);
                        }
                    }
                }
                _ = tick.tick() => {
                    if last_rx.elapsed() >= SARAB_IDLE_TIMEOUT {
                        break;
                    }
                    let now = Instant::now();
                    let mut dead = false;
                    let mut any_timeout = false;
                    let rto = Duration::from_millis(rtt.rto_ms());
                    for entry in unacked.values_mut() {
                        if now.duration_since(entry.last_sent) >= rto {
                            if entry.retries >= 20 { dead = true; break; }
                            let wire = codec.seal(tx_dir, now_unix(), next_mode, &entry.frame);
                            next_mode = next_mode.wrapping_add(1);
                            let _ = tx_sock.send_to(&wire, tx_peer).await;
                            entry.last_sent = now;
                            entry.retries += 1;
                            any_timeout = true;
                        }
                    }
                    if dead { break; }
                    // One backoff step per firing of the shared timer, not per packet it caught,
                    // so a single RTT spike that times out a whole window doesn't compound.
                    if any_timeout {
                        rtt.on_timeout();
                    }
                    if last_ka.elapsed() >= SARAB_KEEPALIVE {
                        last_ka = now;
                        let ka = SarabFrame {
                            session_id, flags: SFLAG_ACK, seq: 0,
                            ack: next_rx_seq.saturating_sub(1),
                            sack_bits: build_sarab_sack(next_rx_seq, &rx_ooo),
                            payload: Vec::new(),
                        };
                        send_main!(ka);
                    }
                    if let Some((ps, pp)) = pilot.as_ref() {
                        if last_pilot.elapsed() >= SARAB_PILOT_INTERVAL {
                            last_pilot = now;
                            let pf = SarabFrame { session_id, flags: SFLAG_ACK, seq: 0, ack: 0, sack_bits: 0, payload: Vec::new() };
                            let wire = codec.seal(DIR_PILOT_DOWN, now_unix(), next_mode, &pf);
                            next_mode = next_mode.wrapping_add(1);
                            let _ = ps.send_to(&wire, *pp).await;
                        }
                    }
                    if let Some(size) = pacer.maybe_chaff(now, u64::from_be_bytes(rand_bytes::<8>())) {
                        let junk = SarabFrame {
                            session_id, flags: SFLAG_CHAFF, seq: 0, ack: 0, sack_bits: 0,
                            payload: rand_bytes::<1>().iter().cycle().take(size).copied().collect(),
                        };
                        send_main!(junk);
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

/// Dials `sarab://`. `secret` is the shared carrier secret (same `--camo-secret` convention the
/// other carriers use); it never touches the wire, only epoch keys derived from it.
pub async fn connect(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    if secret.is_empty() {
        bail!("sarab:// requires a shared carrier secret (--camo-secret)");
    }
    let (up_hostport, down_hostport) = parse_sarab_uri(addr);
    let up_peer = tokio::net::lookup_host(&up_hostport)
        .await
        .with_context(|| format!("sarab resolve uplink {up_hostport}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("sarab no address for uplink {up_hostport}"))?;

    let bind_addr = if up_peer.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let up_sock = Arc::new(UdpSocket::bind(bind_addr).await?);

    let mut pilot: Option<(Arc<UdpSocket>, SocketAddr)> = None;
    if let Some(dh) = down_hostport {
        let dp = tokio::net::lookup_host(&dh)
            .await
            .with_context(|| format!("sarab resolve downlink {dh}"))?
            .next()
            .ok_or_else(|| anyhow::anyhow!("sarab no address for downlink {dh}"))?;
        let dbind = if dp.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let ds = Arc::new(UdpSocket::bind(dbind).await?);
        pilot = Some((ds, dp));
    }

    let session_id = u64::from_be_bytes(rand_bytes::<8>()).max(1);
    let tx_codec = SarabCodec::from_secret(secret);
    let mut rx_codec_handshake = SarabCodec::from_secret(secret);

    let pulse = SarabFrame {
        session_id,
        flags: SFLAG_ACK,
        seq: 0,
        ack: 0,
        sack_bits: 0,
        payload: Vec::new(),
    };
    if let Some((ds, dp)) = pilot.as_ref() {
        // Punch/register the downlink path before the uplink handshake even starts, so the Exit
        // already knows where to send its first reply.
        let wire = tx_codec.seal(DIR_PILOT_DOWN, now_unix(), 0, &pulse);
        let _ = ds.send_to(&wire, *dp).await;
    }

    let mut up_buf = vec![0u8; 2048];
    let mut down_buf = vec![0u8; 2048];
    timeout(connect_timeout, async {
        let mut retry = interval(Duration::from_millis(240));
        retry.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut mode = 1usize;
        loop {
            tokio::select! {
                _ = retry.tick() => {
                    let wire = tx_codec.seal(DIR_UPLINK, now_unix(), mode, &pulse);
                    mode = mode.wrapping_add(1);
                    let _ = up_sock.send_to(&wire, up_peer).await;
                }
                r = up_sock.recv_from(&mut up_buf) => {
                    let (n, _src) = r?;
                    if let Some((_m, f)) = rx_codec_handshake.open_any(DIR_DOWNLINK, now_unix(), &up_buf[..n]) {
                        if f.session_id == session_id {
                            return Ok::<(), anyhow::Error>(());
                        }
                    }
                }
                r = async {
                    match pilot.as_ref() {
                        Some((ds, _)) => ds.recv_from(&mut down_buf).await,
                        None => std::future::pending::<std::io::Result<(usize, SocketAddr)>>().await,
                    }
                } => {
                    let (n, _src) = r?;
                    if let Some((_m, f)) = rx_codec_handshake.open_any(DIR_DOWNLINK, now_unix(), &down_buf[..n]) {
                        if f.session_id == session_id {
                            return Ok::<(), anyhow::Error>(());
                        }
                    }
                }
            }
        }
    })
    .await
    .context("sarab reachability timeout")??;

    let (tx_in, rx_in) = mpsc::channel::<InboundSarab>(512);

    // Reader for the primary (uplink) socket; carries downlink data too when no split path is
    // configured, since the Exit then has nowhere else to send it.
    {
        let sock_rd = up_sock.clone();
        let secret_rd = secret.to_vec();
        let tx_in = tx_in.clone();
        tokio::spawn(async move {
            let mut rx_codec = SarabCodec::from_secret(&secret_rd);
            let mut b = vec![0u8; 2048];
            while let Ok((n, src)) = sock_rd.recv_from(&mut b).await {
                if let Some((_m, frame)) = rx_codec.open_any(DIR_DOWNLINK, now_unix(), &b[..n]) {
                    if frame.session_id == session_id
                        && tx_in.send(InboundSarab::Data { frame, src }).await.is_err()
                    {
                        break;
                    }
                }
            }
        });
    }
    // Reader for the dedicated downlink socket, when the URI requested a split path — this is
    // where the Exit's actual S2C application data will arrive.
    if let Some((ds, _)) = pilot.as_ref() {
        let ds = ds.clone();
        let secret_rd = secret.to_vec();
        let tx_in = tx_in.clone();
        tokio::spawn(async move {
            let mut rx_codec = SarabCodec::from_secret(&secret_rd);
            let mut b = vec![0u8; 2048];
            while let Ok((n, src)) = ds.recv_from(&mut b).await {
                if let Some((_m, frame)) = rx_codec.open_any(DIR_DOWNLINK, now_unix(), &b[..n]) {
                    if frame.session_id == session_id
                        && tx_in.send(InboundSarab::Data { frame, src }).await.is_err()
                    {
                        break;
                    }
                }
            }
        });
    }

    // The client always sends its own uplink traffic to the fixed URI address — never to
    // whatever source a reply happens to carry (pinning here is a deliberate hardening over the
    // "trust the last sender" model other carriers use: it denies an off-path attacker who
    // somehow produced one authenticated-looking reply any ability to redirect future uplink
    // traffic). Hence `down_pinned = true` unconditionally on the client side.
    Ok(spawn_sarab_session(
        session_id,
        DIR_UPLINK,
        secret.to_vec(),
        up_sock,
        up_peer,
        true,
        pilot,
        rx_in,
        None,
    ))
}

pub struct SarabCarrierListener {
    rx_accept: mpsc::Receiver<(BoxRw, SocketAddr)>,
}

impl SarabCarrierListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>) -> Result<Self> {
        let sock = Arc::new(UdpSocket::bind(listen_addr).await?);
        let (tx_accept, rx_accept) = mpsc::channel::<(BoxRw, SocketAddr)>(64);
        let sessions: Arc<StdMutex<HashMap<u64, (std::net::IpAddr, mpsc::Sender<InboundSarab>)>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        // Pilot frames that arrive before the matching session's first uplink packet: staged here
        // so the session, once created, starts with its downlink path already pinned.
        let staged_down: Arc<StdMutex<HashMap<u64, SocketAddr>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        let sock_loop = sock.clone();
        let sess_loop = sessions.clone();
        let staged_loop = staged_down.clone();
        tokio::spawn(async move {
            let mut rx_codec = SarabCodec::from_secret(&secret);
            let tx_codec = SarabCodec::from_secret(&secret);
            let mut buf = vec![0u8; 2048];
            while let Ok((n, src)) = sock_loop.recv_from(&mut buf).await {
                if let Some((_m, pf)) = rx_codec.open_any(DIR_PILOT_DOWN, now_unix(), &buf[..n]) {
                    let existing_tx = {
                        let g = sess_loop.lock().unwrap_or_else(|e| e.into_inner());
                        g.get(&pf.session_id).map(|(_, tx)| tx.clone())
                    };
                    if let Some(tx) = existing_tx {
                        let _ = tx.try_send(InboundSarab::PilotUpdate { src });
                    } else {
                        let mut g = staged_loop.lock().unwrap_or_else(|e| e.into_inner());
                        if g.len() < MAX_SARAB_SESSIONS {
                            g.insert(pf.session_id, src);
                        }
                    }
                    continue;
                }
                let Some((_mode, frame)) = rx_codec.open_any(DIR_UPLINK, now_unix(), &buf[..n])
                else {
                    continue;
                };
                let sid = frame.session_id;
                let existing = {
                    let g = sess_loop.lock().unwrap_or_else(|e| e.into_inner());
                    g.get(&sid).map(|(_, tx)| tx.clone())
                };
                if let Some(tx) = existing {
                    let _ = tx.try_send(InboundSarab::Data { frame, src });
                    continue;
                }
                {
                    let g = sess_loop.lock().unwrap_or_else(|e| e.into_inner());
                    if g.len() >= MAX_SARAB_SESSIONS {
                        continue;
                    }
                    if g.values().filter(|(ip, _)| *ip == src.ip()).count()
                        >= MAX_SARAB_SESSIONS_PER_IP
                    {
                        continue;
                    }
                }
                let pinned_down = {
                    let mut g = staged_loop.lock().unwrap_or_else(|e| e.into_inner());
                    g.remove(&sid)
                };
                let tx_peer0 = pinned_down.unwrap_or(src);
                let down_pinned0 = pinned_down.is_some();

                let ack = SarabFrame {
                    session_id: sid,
                    flags: SFLAG_ACK,
                    seq: 0,
                    ack: 0,
                    sack_bits: 0,
                    payload: Vec::new(),
                };
                let ack_wire = tx_codec.seal(DIR_DOWNLINK, now_unix(), 0, &ack);
                let _ = sock_loop.send_to(&ack_wire, tx_peer0).await;

                let (tx_in, rx_in) = mpsc::channel::<InboundSarab>(512);
                let _ = tx_in.try_send(InboundSarab::Data { frame, src });
                {
                    let mut g = sess_loop.lock().unwrap_or_else(|e| e.into_inner());
                    g.insert(sid, (src.ip(), tx_in));
                }
                let cleanup = sess_loop.clone();
                let stream = spawn_sarab_session(
                    sid,
                    DIR_DOWNLINK,
                    secret.clone(),
                    sock_loop.clone(),
                    tx_peer0,
                    down_pinned0,
                    None,
                    rx_in,
                    Some(Box::new(move || {
                        let mut g = cleanup.lock().unwrap_or_else(|e| e.into_inner());
                        g.remove(&sid);
                    })),
                );
                if tx_accept.send((stream, src)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self { rx_accept })
    }

    pub async fn accept(&mut self) -> Option<(BoxRw, SocketAddr)> {
        self.rx_accept.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn epoch_tokens_handle_clock_skew_and_reject_wrong_dir_or_old_epoch() {
        let ring = EpochKeyRing::from_secret(b"super-secret-sarab");
        let base_ts = 1_700_000_000u64;
        let ep = EpochKeyRing::epoch_of(base_ts);
        let tok_up = ring.derive_token(42, DIR_UPLINK, ep);
        assert!(ring.verify_at(42, DIR_UPLINK, &tok_up, base_ts));
        assert!(ring.verify_at(42, DIR_UPLINK, &tok_up, base_ts + EPOCH_SECS));
        assert!(ring.verify_at(42, DIR_UPLINK, &tok_up, base_ts - EPOCH_SECS));
        assert!(!ring.verify_at(42, DIR_UPLINK, &tok_up, base_ts + 2 * EPOCH_SECS));
        assert!(!ring.verify_at(42, DIR_DOWNLINK, &tok_up, base_ts));
        assert!(!ring.verify_at(99, DIR_UPLINK, &tok_up, base_ts));
    }

    #[test]
    fn polyframe_quic_and_stun_roundtrip_and_reject_tampering() {
        let ring = EpochKeyRing::from_secret(b"poly-key");
        let cid = ring.cover_cid(7, 100);
        for mode in [CoverHeaderMode::QuicShort, CoverHeaderMode::StunLike] {
            let pf = PolyFrame::new(mode, cid);
            let inner = b"encrypted-baran-payload-bytes";
            let wire = pf.wrap(inner);
            assert_eq!(pf.unwrap(&wire), Some(&inner[..]));
            let mut bad = wire.clone();
            bad[0] ^= 0xFF;
            assert!(pf.unwrap(&bad).is_none());
            assert!(pf.unwrap(&wire[..4]).is_none());
        }
    }

    fn frame(sid: u64, flags: u8, seq: u32, payload: &[u8]) -> SarabFrame {
        SarabFrame {
            session_id: sid,
            flags,
            seq,
            ack: 7,
            sack_bits: 0b101,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn sarab_codec_roundtrips_every_rotating_cover_shape() {
        let tx = SarabCodec::from_secret(b"sarab-carrier-secret");
        let mut rx = SarabCodec::from_secret(b"sarab-carrier-secret");
        let ts = 1_760_000_000u64;
        let mut seen_modes = HashSet::new();
        for i in 0..9usize {
            let f = frame(
                0xAABB_CCDD_0011_2233,
                SFLAG_DATA,
                i as u32 + 1,
                b"hello-through-the-mirage",
            );
            let wire = tx.seal(DIR_UPLINK, ts, i, &f);
            let (mode, got) = rx.open_any(DIR_UPLINK, ts, &wire).expect("must open");
            assert_eq!(got, f);
            seen_modes.insert(format!("{mode:?}"));
        }
        assert_eq!(
            seen_modes.len(),
            3,
            "all three PolyFrame shapes must actually be used"
        );
    }

    #[test]
    fn sarab_directions_are_key_separated_and_replay_is_dropped() {
        let tx = SarabCodec::from_secret(b"k1");
        let mut rx = SarabCodec::from_secret(b"k1");
        let ts = 1_760_000_000u64;
        let f = frame(5, SFLAG_DATA, 1, b"x");
        let wire = tx.seal(DIR_UPLINK, ts, 0, &f);
        assert!(
            rx.open_any(DIR_DOWNLINK, ts, &wire).is_none(),
            "wrong direction key must fail"
        );
        assert!(
            rx.open_any(DIR_PILOT_DOWN, ts, &wire).is_none(),
            "pilot key must differ from uplink"
        );
        assert!(rx.open_any(DIR_UPLINK, ts, &wire).is_some());
        assert!(
            rx.open_any(DIR_UPLINK, ts, &wire).is_none(),
            "replayed packet must be dropped"
        );
        let mut other = SarabCodec::from_secret(b"k2");
        let w2 = tx.seal(DIR_UPLINK, ts, 1, &f);
        assert!(
            other.open_any(DIR_UPLINK, ts, &w2).is_none(),
            "wrong secret must fail"
        );
    }

    #[test]
    fn sarab_epoch_skew_window_and_tamper_rejection() {
        let tx = SarabCodec::from_secret(b"skew");
        let mut rx = SarabCodec::from_secret(b"skew");
        let ts = 1_760_000_000u64;
        let f = frame(9, SFLAG_ACK, 0, b"");
        let w = tx.seal(DIR_DOWNLINK, ts, 0, &f);
        assert!(rx.open_any(DIR_DOWNLINK, ts + EPOCH_SECS, &w).is_some());
        let w = tx.seal(DIR_DOWNLINK, ts, 1, &f);
        assert!(rx.open_any(DIR_DOWNLINK, ts + 3 * EPOCH_SECS, &w).is_none());
        for idx in 0..3usize {
            let w = tx.seal(DIR_DOWNLINK, ts, idx, &f);
            let mut bad = w.clone();
            // 5 bytes from the end is inside the 16-byte tag for every shape (StunLike may append
            // up to 3 unauthenticated alignment-pad bytes after the payload).
            let in_tag = bad.len() - 5;
            bad[in_tag] ^= 0x01;
            assert!(
                rx.open_any(DIR_DOWNLINK, ts, &bad).is_none(),
                "flipped tag bit must fail"
            );
            let mut bad2 = w.clone();
            let mid = bad2.len() / 2;
            bad2[mid] ^= 0x80;
            assert!(
                rx.open_any(DIR_DOWNLINK, ts, &bad2).is_none(),
                "flipped body bit must fail"
            );
            assert!(rx.open_any(DIR_DOWNLINK, ts, &w[..w.len() / 2]).is_none());
        }
    }

    #[test]
    fn sarab_max_payload_and_uri_parse() {
        let tx = SarabCodec::from_secret(b"big");
        let mut rx = SarabCodec::from_secret(b"big");
        let ts = 1_760_000_000u64;
        let big = vec![0xA5u8; SARAB_MAX_PAYLOAD];
        let f = frame(1, SFLAG_DATA, 1, &big);
        for i in 0..3 {
            let w = tx.seal(DIR_UPLINK, ts, i, &f);
            assert_eq!(
                rx.open_any(DIR_UPLINK, ts, &w)
                    .map(|(_, x)| x.payload.len()),
                Some(SARAB_MAX_PAYLOAD)
            );
        }
        assert_eq!(
            parse_sarab_uri("sarab://1.2.3.4:443"),
            ("1.2.3.4:443".to_string(), None)
        );
        assert_eq!(
            parse_sarab_uri("sarab://1.2.3.4:443+5.6.7.8:8443"),
            ("1.2.3.4:443".to_string(), Some("5.6.7.8:8443".to_string()))
        );
        assert_eq!(parse_sarab_uri("sarab://h:1+").1, None);
    }

    #[test]
    fn sarab_sack_bitmap_marks_out_of_order_frames() {
        let mut ooo: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        ooo.insert(12, vec![1]);
        ooo.insert(14, vec![1]);
        assert_eq!(build_sarab_sack(10, &ooo), (1 << 1) | (1 << 3));
    }

    #[test]
    fn chaff_pacer_respects_idle_gap_and_budget() {
        let t0 = Instant::now();
        let mut p = ChaffPacer::new(
            Duration::from_millis(100),
            Duration::from_millis(200),
            300,
            t0,
        );
        assert!(p.maybe_chaff(t0 + Duration::from_millis(50), 123).is_none());
        assert!(p
            .maybe_chaff(t0 + Duration::from_millis(250), 0x0001_0000)
            .is_some());
        p.note_real_tx(t0 + Duration::from_millis(260));
        assert!(p
            .maybe_chaff(t0 + Duration::from_millis(300), 999)
            .is_none());
        p.set_enabled(false);
        assert!(p.maybe_chaff(t0 + Duration::from_secs(5), 999).is_none());
    }
}
