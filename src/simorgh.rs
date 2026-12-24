//! SIMORGH (سیمرغ): Ephemeral Micro-Flow Swarm, Speculative Tail-Latency Hedging,
//! 0-RTT Cross-Carrier Teleportation & Entropy-Budget DPI Mimicry.
//!
//! Defeats four advanced censorship patterns that degrade ordinary tunnels:
//!   1. **Flow Guillotine (byte/time flow caps):** `FlowLifeController` rotates underlying
//!      transport flows before ISP per-flow byte limits (4-10 MiB) or time limits (45-110s)
//!      trigger, using Make-Before-Break pre-rotation at 85% budget.
//!   2. **Tail-Latency & Path Blackholes:** `HedgeEngine` tracks a sliding p90 RTT quantile and
//!      speculatively duplicates stalled interactive frames onto an orthogonal carrier family,
//!      bounded strictly to <= 10% overhead so it never causes congestion collapse.
//!   3. **Mid-Stream Carrier Swap Drops:** `TeleportSyncFrame` is a compact 60-byte HMAC-SHA256
//!      authenticated handoff frame carrying `(session_id, epoch, last_rx_seq, sack_bitmap)` so
//!      active sessions migrate across carriers (`baran`/`kavir`/`wss`/`sarab`) in 0-RTT.
//!   4. **Entropy-Threshold Firewalls:** `EntropyBudgetShaper` computes Shannon entropy of
//!      outgoing wire prefixes and wraps high-entropy payloads in valid low-entropy HTTP/ASCII
//!      cover preambles whenever entropy crosses the DPI threshold.

use crate::baran::SplitMix;
use crate::util::{ct_eq, rand_bytes};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const TELEPORT_MAGIC: &[u8; 4] = b"KTP1";
const TELEPORT_BODY_LEN: usize = 44; // 4 + 16 + 4 + 8 + 8 + 1 + 1 + 2
const TELEPORT_TAG_LEN: usize = 16;
pub const TELEPORT_WIRE_LEN: usize = TELEPORT_BODY_LEN + TELEPORT_TAG_LEN; // 60 bytes
pub const TELEPORT_V2_NONCE_LEN: usize = 8;
pub const TELEPORT_V2_WIRE_LEN: usize =
    TELEPORT_V2_NONCE_LEN + TELEPORT_BODY_LEN + TELEPORT_TAG_LEN; // 68 bytes

const COVER_MARKER: &[u8] = b"POST /api/v2/sync HTTP/1.1\r\nHost: cdn.edge-static.net\r\nContent-Type: application/octet-stream\r\nX-Req: ";
const COVER_SEP: &[u8] = b"\r\n\r\n";

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

// ---------------------------------------------------------------------------------------------
// 1. Ephemeral Micro-Flow Rotation (Anti-Flow-Guillotine)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowAction {
    /// Current flow is well within safe age/byte limits.
    Keep,
    /// Flow crossed 85% of randomized byte/time budget: open replacement flow now (Make-Before-Break).
    PrewarmNext,
    /// Budget exhausted: cut over traffic to the warmed flow and retire the old one.
    RotateNow,
}

/// Controls randomized ephemeral flow lifetimes to stay under stateful ISP flow-guillotine limits.
#[derive(Clone, Debug)]
pub struct FlowLifeController {
    min_bytes: u64,
    max_bytes: u64,
    min_age: Duration,
    max_age: Duration,
    flow_id: u64,
    started_at: Instant,
    bytes_sent: u64,
    byte_limit: u64,
    age_limit: Duration,
    rng: SplitMix,
}

impl FlowLifeController {
    pub fn new(
        min_bytes: u64,
        max_bytes: u64,
        min_age: Duration,
        max_age: Duration,
        seed: u64,
        now: Instant,
    ) -> Self {
        let min_bytes = min_bytes.max(64 * 1024);
        let max_bytes = max_bytes.max(min_bytes);
        let min_age = min_age.max(Duration::from_secs(10));
        let max_age = max_age.max(min_age);
        let mut s = Self {
            min_bytes,
            max_bytes,
            min_age,
            max_age,
            flow_id: 1,
            started_at: now,
            bytes_sent: 0,
            byte_limit: min_bytes,
            age_limit: min_age,
            rng: SplitMix(seed ^ 0x51A0_A944_1234_5678),
        };
        s.roll_limits();
        s
    }

    /// Sensible default for hostile ISP throttlers: 4-9 MiB or 45-105 seconds per ephemeral flow.
    pub fn hostile_default(seed: u64, now: Instant) -> Self {
        Self::new(
            4 * 1024 * 1024,
            9 * 1024 * 1024,
            Duration::from_secs(45),
            Duration::from_secs(105),
            seed,
            now,
        )
    }

    fn roll_limits(&mut self) {
        let b_span = self.max_bytes.saturating_sub(self.min_bytes);
        self.byte_limit = self.min_bytes
            + if b_span == 0 {
                0
            } else {
                self.rng.next_u64() % (b_span + 1)
            };
        let t_span = self.max_age.saturating_sub(self.min_age).as_millis() as u64;
        let extra_ms = if t_span == 0 {
            0
        } else {
            self.rng.next_u64() % (t_span + 1)
        };
        self.age_limit = self.min_age + Duration::from_millis(extra_ms);
    }

    pub fn flow_id(&self) -> u64 {
        self.flow_id
    }

    pub fn record_tx(&mut self, bytes: usize) {
        self.bytes_sent = self.bytes_sent.saturating_add(bytes as u64);
    }

    pub fn evaluate(&self, now: Instant) -> FlowAction {
        let age = now.saturating_duration_since(self.started_at);
        if self.bytes_sent >= self.byte_limit || age >= self.age_limit {
            return FlowAction::RotateNow;
        }
        let prewarm_bytes = (self.byte_limit.saturating_mul(85)) / 100;
        let prewarm_age = Duration::from_millis((self.age_limit.as_millis() as u64 * 85) / 100);
        if self.bytes_sent >= prewarm_bytes || age >= prewarm_age {
            FlowAction::PrewarmNext
        } else {
            FlowAction::Keep
        }
    }

    /// Commits a flow rotation, advancing `flow_id` and drawing fresh randomized byte/age limits.
    pub fn commit_rotation(&mut self, now: Instant) -> u64 {
        self.flow_id = self.flow_id.saturating_add(1);
        self.started_at = now;
        self.bytes_sent = 0;
        self.roll_limits();
        self.flow_id
    }
}

// ---------------------------------------------------------------------------------------------
// 2. Speculative Tail-Latency Hedge Engine (<= 10% bounded overhead)
// ---------------------------------------------------------------------------------------------

/// Decides when to fire a speculative hedged copy of an interactive packet on a secondary path.
#[derive(Clone, Debug)]
pub struct HedgeEngine {
    samples_ms: VecDeque<f64>,
    cap: usize,
    srtt_ms: f64,
    total_primary: u64,
    total_hedges: u64,
    max_hedge_ratio: f64,
}

impl HedgeEngine {
    pub fn new(window: usize, max_hedge_ratio: f64) -> Self {
        Self {
            samples_ms: VecDeque::with_capacity(window.clamp(8, 256)),
            cap: window.clamp(8, 256),
            srtt_ms: 80.0,
            total_primary: 0,
            total_hedges: 0,
            max_hedge_ratio: if max_hedge_ratio.is_finite() {
                max_hedge_ratio.clamp(0.01, 0.25)
            } else {
                0.10
            },
        }
    }

    pub fn observe_rtt(&mut self, rtt_ms: f64) {
        if !rtt_ms.is_finite() || rtt_ms <= 0.0 {
            return;
        }
        let r = rtt_ms.clamp(1.0, 10_000.0);
        self.srtt_ms = 0.80 * self.srtt_ms + 0.20 * r;
        if self.samples_ms.len() >= self.cap {
            self.samples_ms.pop_front();
        }
        self.samples_ms.push_back(r);
    }

    pub fn note_primary_send(&mut self) {
        self.total_primary = self.total_primary.saturating_add(1);
    }

    /// Live p90 RTT from the sliding window (or `1.5 * srtt` during cold start).
    pub fn p90_ms(&self) -> f64 {
        if self.samples_ms.len() < 5 {
            return self.srtt_ms * 1.5;
        }
        let mut sorted: Vec<f64> = self.samples_ms.iter().copied().collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let idx = ((sorted.len() * 90) / 100).min(sorted.len() - 1);
        sorted[idx]
    }

    /// Adaptive timer after which an unacked interactive frame should be hedged on a backup family.
    pub fn hedge_after(&self) -> Duration {
        let ms = self.p90_ms().min(self.srtt_ms * 1.35).clamp(25.0, 1_500.0);
        Duration::from_millis(ms.round() as u64)
    }

    /// Returns `true` and consumes hedge budget if elapsed >= hedge timer and ratio <= cap.
    pub fn try_consume_hedge(&mut self, elapsed: Duration) -> bool {
        if elapsed < self.hedge_after() {
            return false;
        }
        let denom = self.total_primary.max(10) as f64;
        if (self.total_hedges as f64 / denom) >= self.max_hedge_ratio {
            return false;
        }
        self.total_hedges = self.total_hedges.saturating_add(1);
        true
    }

    pub fn hedge_ratio(&self) -> f64 {
        if self.total_primary == 0 {
            0.0
        } else {
            self.total_hedges as f64 / self.total_primary as f64
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 3. Zero-RTT Cross-Carrier Teleport Sync Frame (HMAC-SHA256 authenticated)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TeleportSyncFrame {
    pub session_id: [u8; 16],
    pub epoch: u32,
    pub last_rx_seq: u64,
    pub sack_bitmap: u64,
    pub target_family: u8,
    pub flags: u8,
    pub nonce: [u8; 2],
}

impl TeleportSyncFrame {
    pub fn new(
        session_id: [u8; 16],
        epoch: u32,
        last_rx_seq: u64,
        sack_bitmap: u64,
        target_family: u8,
        flags: u8,
    ) -> Self {
        Self {
            session_id,
            epoch,
            last_rx_seq,
            sack_bitmap,
            target_family,
            flags,
            nonce: rand_bytes::<2>(),
        }
    }

    /// Encodes and authenticates a 60-byte cross-carrier teleport handoff frame.
    pub fn seal(&self, session_key: &[u8]) -> [u8; TELEPORT_WIRE_LEN] {
        let mut body = [0u8; TELEPORT_BODY_LEN];
        body[0..4].copy_from_slice(TELEPORT_MAGIC);
        body[4..20].copy_from_slice(&self.session_id);
        body[20..24].copy_from_slice(&self.epoch.to_be_bytes());
        body[24..32].copy_from_slice(&self.last_rx_seq.to_be_bytes());
        body[32..40].copy_from_slice(&self.sack_bitmap.to_be_bytes());
        body[40] = self.target_family;
        body[41] = self.flags;
        body[42..44].copy_from_slice(&self.nonce);

        let tag = hmac_sha256(session_key, &[b"peyvand/simorgh/teleport/v1", &body]);
        let mut wire = [0u8; TELEPORT_WIRE_LEN];
        wire[..TELEPORT_BODY_LEN].copy_from_slice(&body);
        wire[TELEPORT_BODY_LEN..].copy_from_slice(&tag[..TELEPORT_TAG_LEN]);
        wire
    }

    /// Verifies MAC in constant time and parses a 60-byte teleport frame.
    pub fn open(session_key: &[u8], wire: &[u8]) -> Option<Self> {
        if wire.len() != TELEPORT_WIRE_LEN || &wire[0..4] != TELEPORT_MAGIC {
            return None;
        }
        let body = &wire[..TELEPORT_BODY_LEN];
        let tag = &wire[TELEPORT_BODY_LEN..];
        let expected = hmac_sha256(session_key, &[b"peyvand/simorgh/teleport/v1", body]);
        if !ct_eq(tag, &expected[..TELEPORT_TAG_LEN]) {
            return None;
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&body[4..20]);
        let epoch = u32::from_be_bytes([body[20], body[21], body[22], body[23]]);
        let last_rx_seq = u64::from_be_bytes([
            body[24], body[25], body[26], body[27], body[28], body[29], body[30], body[31],
        ]);
        let sack_bitmap = u64::from_be_bytes([
            body[32], body[33], body[34], body[35], body[36], body[37], body[38], body[39],
        ]);
        Some(Self {
            session_id,
            epoch,
            last_rx_seq,
            sack_bitmap,
            target_family: body[40],
            flags: body[41],
            nonce: [body[42], body[43]],
        })
    }

    fn v2_keystream(
        session_key: &[u8],
        nonce: &[u8; TELEPORT_V2_NONCE_LEN],
    ) -> [u8; TELEPORT_BODY_LEN] {
        let b0 = hmac_sha256(session_key, &[b"peyvand/simorgh/tp-v2-ks/0", nonce]);
        let b1 = hmac_sha256(session_key, &[b"peyvand/simorgh/tp-v2-ks/1", nonce]);
        let mut out = [0u8; TELEPORT_BODY_LEN];
        out[..32].copy_from_slice(&b0);
        out[32..].copy_from_slice(&b1[..TELEPORT_BODY_LEN - 32]);
        out
    }

    /// v0.40 stealth encoding: encrypts entire body (including internal magic) under per-packet
    /// 8-byte nonce so zero static `KTP1` bytes ever appear on the wire.
    pub fn seal_v2(&self, session_key: &[u8]) -> [u8; TELEPORT_V2_WIRE_LEN] {
        let nonce = rand_bytes::<TELEPORT_V2_NONCE_LEN>();
        let mut body = [0u8; TELEPORT_BODY_LEN];
        body[0..4].copy_from_slice(TELEPORT_MAGIC);
        body[4..20].copy_from_slice(&self.session_id);
        body[20..24].copy_from_slice(&self.epoch.to_be_bytes());
        body[24..32].copy_from_slice(&self.last_rx_seq.to_be_bytes());
        body[32..40].copy_from_slice(&self.sack_bitmap.to_be_bytes());
        body[40] = self.target_family;
        body[41] = self.flags;
        body[42..44].copy_from_slice(&self.nonce);

        let ks = Self::v2_keystream(session_key, &nonce);
        for i in 0..TELEPORT_BODY_LEN {
            body[i] ^= ks[i];
        }
        let tag = hmac_sha256(
            session_key,
            &[b"peyvand/simorgh/teleport/v2", &nonce, &body],
        );
        let mut wire = [0u8; TELEPORT_V2_WIRE_LEN];
        wire[..TELEPORT_V2_NONCE_LEN].copy_from_slice(&nonce);
        wire[TELEPORT_V2_NONCE_LEN..TELEPORT_V2_NONCE_LEN + TELEPORT_BODY_LEN]
            .copy_from_slice(&body);
        wire[TELEPORT_V2_NONCE_LEN + TELEPORT_BODY_LEN..].copy_from_slice(&tag[..TELEPORT_TAG_LEN]);
        wire
    }

    /// Verifies and decrypts a zero-magic 68-byte v2 teleport handoff frame.
    pub fn open_v2(session_key: &[u8], wire: &[u8]) -> Option<Self> {
        if wire.len() != TELEPORT_V2_WIRE_LEN {
            return None;
        }
        let mut nonce = [0u8; TELEPORT_V2_NONCE_LEN];
        nonce.copy_from_slice(&wire[..TELEPORT_V2_NONCE_LEN]);
        let ct = &wire[TELEPORT_V2_NONCE_LEN..TELEPORT_V2_NONCE_LEN + TELEPORT_BODY_LEN];
        let tag = &wire[TELEPORT_V2_NONCE_LEN + TELEPORT_BODY_LEN..];
        let expected = hmac_sha256(session_key, &[b"peyvand/simorgh/teleport/v2", &nonce, ct]);
        if !ct_eq(tag, &expected[..TELEPORT_TAG_LEN]) {
            return None;
        }
        let ks = Self::v2_keystream(session_key, &nonce);
        let mut body = [0u8; TELEPORT_BODY_LEN];
        for i in 0..TELEPORT_BODY_LEN {
            body[i] = ct[i] ^ ks[i];
        }
        if &body[0..4] != TELEPORT_MAGIC {
            return None;
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&body[4..20]);
        Some(Self {
            session_id,
            epoch: u32::from_be_bytes([body[20], body[21], body[22], body[23]]),
            last_rx_seq: u64::from_be_bytes([
                body[24], body[25], body[26], body[27], body[28], body[29], body[30], body[31],
            ]),
            sack_bitmap: u64::from_be_bytes([
                body[32], body[33], body[34], body[35], body[36], body[37], body[38], body[39],
            ]),
            target_family: body[40],
            flags: body[41],
            nonce: [body[42], body[43]],
        })
    }
}

// ---------------------------------------------------------------------------------------------
// 4. Entropy-Budget Shaper (Defeats ML / Shannon-Entropy DPI Filters)
// ---------------------------------------------------------------------------------------------

/// Computes exact Shannon entropy in bits/byte (`0.0` = constant, `8.0` = uniform random).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Wraps high-entropy tunnel packets with a low-entropy HTTP-like ASCII preamble whenever their
/// first-window Shannon entropy exceeds `max_entropy_bits` (e.g. `7.2`), lowering prefix entropy
/// well below typical firewall cutoff thresholds while staying 100% lossless.
#[derive(Clone, Copy, Debug)]
pub struct EntropyBudgetShaper {
    max_entropy_bits: f64,
    inspect_prefix_len: usize,
}

impl Default for EntropyBudgetShaper {
    fn default() -> Self {
        Self {
            max_entropy_bits: 7.2,
            inspect_prefix_len: 128,
        }
    }
}

impl EntropyBudgetShaper {
    pub fn new(max_entropy_bits: f64, inspect_prefix_len: usize) -> Self {
        let th = if max_entropy_bits.is_finite() {
            max_entropy_bits.clamp(3.0, 7.95)
        } else {
            7.2
        };
        Self {
            max_entropy_bits: th,
            inspect_prefix_len: inspect_prefix_len.clamp(32, 512),
        }
    }

    /// Shapes `payload` into a wire frame with 1-byte mode tag (`0x00` raw, `0x01` HTTP cover).
    pub fn shape(&self, payload: &[u8], req_id: u32) -> Vec<u8> {
        let prefix = &payload[..payload.len().min(self.inspect_prefix_len)];
        let ent = shannon_entropy(prefix);
        if ent <= self.max_entropy_bits {
            let mut out = Vec::with_capacity(1 + payload.len());
            out.push(0x00);
            out.extend_from_slice(payload);
            return out;
        }
        let id_str = format!("{req_id:08x}");
        let mut out = Vec::with_capacity(
            1 + COVER_MARKER.len() + id_str.len() + COVER_SEP.len() + payload.len(),
        );
        out.push(0x01);
        out.extend_from_slice(COVER_MARKER);
        out.extend_from_slice(id_str.as_bytes());
        out.extend_from_slice(COVER_SEP);
        out.extend_from_slice(payload);
        out
    }

    /// Losslessly unwraps a shaped frame back to the original payload slice.
    pub fn unshape<'a>(&self, wire: &'a [u8]) -> Option<&'a [u8]> {
        let (&mode, rest) = wire.split_first()?;
        match mode {
            0x00 => Some(rest),
            0x01 => {
                if !rest.starts_with(COVER_MARKER) {
                    return None;
                }
                let after_marker = &rest[COVER_MARKER.len()..];
                if after_marker.len() < 8 + COVER_SEP.len() {
                    return None;
                }
                if &after_marker[8..8 + COVER_SEP.len()] != COVER_SEP {
                    return None;
                }
                Some(&after_marker[8 + COVER_SEP.len()..])
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_life_controller_prewarms_then_rotates_and_resets() {
        let t0 = Instant::now();
        let mut fc = FlowLifeController::new(
            100_000,
            100_000,
            Duration::from_secs(60),
            Duration::from_secs(60),
            77,
            t0,
        );
        assert_eq!(fc.evaluate(t0), FlowAction::Keep);
        fc.record_tx(86_000);
        assert_eq!(
            fc.evaluate(t0 + Duration::from_secs(1)),
            FlowAction::PrewarmNext
        );
        fc.record_tx(20_000);
        assert_eq!(
            fc.evaluate(t0 + Duration::from_secs(2)),
            FlowAction::RotateNow
        );
        let next_id = fc.commit_rotation(t0 + Duration::from_secs(2));
        assert_eq!(next_id, 2);
        assert_eq!(fc.evaluate(t0 + Duration::from_secs(3)), FlowAction::Keep);
        assert_eq!(
            fc.evaluate(t0 + Duration::from_secs(65)),
            FlowAction::RotateNow
        );
    }

    #[test]
    fn hedge_engine_respects_p90_timer_and_overhead_budget() {
        let mut he = HedgeEngine::new(32, 0.10);
        for _ in 0..20 {
            he.observe_rtt(40.0);
        }
        he.observe_rtt(200.0);
        he.observe_rtt(250.0);
        for _ in 0..50 {
            he.note_primary_send();
        }
        let timer = he.hedge_after();
        assert!(!he.try_consume_hedge(Duration::from_millis(5)));
        let mut fired = 0;
        for _ in 0..20 {
            if he.try_consume_hedge(timer + Duration::from_millis(10)) {
                fired += 1;
            }
        }
        assert!(
            fired > 0 && fired <= 5,
            "hedges must be strictly bounded to <=10%: {fired}"
        );
    }

    #[test]
    fn teleport_sync_frame_authenticates_and_rejects_tampering() {
        let key = b"simorgh-session-secret-key";
        let f = TeleportSyncFrame::new([0xAB; 16], 7, 123456, 0x0F0F_00FF, 2, 0x01);
        let wire = f.seal(key);
        assert_eq!(wire.len(), TELEPORT_WIRE_LEN);
        let opened = TeleportSyncFrame::open(key, &wire).expect("valid teleport frame");
        assert_eq!(opened, f);
        assert!(TeleportSyncFrame::open(b"wrong-key", &wire).is_none());
        let mut bad = wire;
        bad[25] ^= 0x01;
        assert!(TeleportSyncFrame::open(key, &bad).is_none());
    }

    #[test]
    fn entropy_shaper_drops_prefix_entropy_and_unwraps_losslessly() {
        let mut rng = SplitMix(0xCAFE_BABE);
        let high_ent: Vec<u8> = (0..256).map(|_| rng.next_u64() as u8).collect();
        let raw_e = shannon_entropy(&high_ent[..128]);
        assert!(
            raw_e > 6.5,
            "random prefix should have high entropy: {raw_e}"
        );

        let shaper = EntropyBudgetShaper::new(6.2, 128);
        let wrapped = shaper.shape(&high_ent, 0x1234_5678);
        assert_eq!(wrapped[0], 0x01);
        let shaped_e = shannon_entropy(&wrapped[1..129]);
        assert!(
            shaped_e < raw_e - 1.0,
            "HTTP cover preamble must cut prefix entropy: {raw_e} -> {shaped_e}"
        );
        assert_eq!(shaper.unshape(&wrapped), Some(high_ent.as_slice()));

        let low_ent = vec![b'A'; 200];
        let passthrough = shaper.shape(&low_ent, 1);
        assert_eq!(passthrough[0], 0x00);
        assert_eq!(shaper.unshape(&passthrough), Some(low_ent.as_slice()));
    }
}
