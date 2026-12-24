//! BARAN (باران, "rain"): a rateless, path-agnostic spray carrier core.
//!
//! SBS-X sends a burst as `K` data + `M` parity shards: the `M` you pick is a bet on the loss rate,
//! and when the bet is wrong the burst is lost and has to be retransmitted (a full RTT on a link
//! that may already be dying). BARAN removes the bet:
//!
//! * A *generation* of up to 64 symbols is sent as the `k` original symbols followed by an
//!   endless stream of random GF(2) combinations ("rain"). The receiver decodes as soon as it holds
//!   any `k` independent packets (about `k + 2` on average), whichever packets they are.
//! * No packet is special, so packets can be sprayed over any number of paths (IPs, ports,
//!   carriers) without coordination: the decoder never cares which path delivered what.
//! * The sender keeps raining until a tiny ACK says "done" (closed loop), or sends a planned
//!   budget (`packets_to_send`, open loop) when the return path is dead or censored.
//!
//! This module is the pure core: wire format, coder, repair planner, multipath scheduler with
//! quarantine, per-path loss meter, traffic-shape profiles and ACK codec. It opens no sockets and is
//! not wired into `auto://` yet; see CHANGELOG for the integration plan.
//!
//! Wire format (no static byte, every field masked, Encrypt-then-MAC):
//! `salt(8) | meta(18) ^ mask | (symbol | pad) ^ keystream | tag(16)`.
//! Three subkeys are derived from the master key with distinct labels (encryption, MAC, header
//! mask), and an 8-byte random salt makes keystream reuse a 2^-32-per-billion-packets event.

use crate::util::{ct_eq, rand_bytes};
use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// Most symbols in one generation (coefficients are a `u64` bitmask).
pub const MAX_K: usize = 64;
pub const MIN_SYMBOL: usize = 64;
pub const MAX_SYMBOL: usize = 1100;
/// Largest random padding per packet (it is length-prefixed by one byte).
pub const MAX_PAD: usize = 255;
const SALT_LEN: usize = 8;
const META_LEN: usize = 18;
const TAG_LEN: usize = 16;
/// Bytes a packet adds around its symbol.
pub const WIRE_OVERHEAD: usize = SALT_LEN + META_LEN + TAG_LEN;
pub const MAX_GEN_BYTES: usize = MAX_K * MAX_SYMBOL;
pub const FLAG_ACK: u8 = 0x01;
pub const FLAG_DONE: u8 = 0x02;
const MAX_ACK_PATHS: usize = 16;
const MAX_ACK_BYTES: usize = 1 + 4 * MAX_ACK_PATHS;
/// Upper bound of the repair planner (packets per generation).
pub const MAX_SEND: usize = 512;
/// A path that delivers nothing for this many consecutive packets is quarantined.
const QUARANTINE_AFTER: u32 = 12;

// ---------------------------------------------------------------------------------------------
// Small deterministic PRNG (coefficients must be reproducible on both sides)
// ---------------------------------------------------------------------------------------------

/// SplitMix64. Used for coding coefficients (public, reproducible) and for tests.
/// Never use it for secrets.
#[derive(Clone, Debug)]
pub struct SplitMix(pub u64);

impl SplitMix {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, 1)`.
    pub fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn full_mask(k: usize) -> u64 {
    if k >= 64 {
        u64::MAX
    } else {
        (1u64 << k) - 1
    }
}

/// Which symbols the repair packet `seq` (>= k) combines. Dense (p = 1/2): a random binary matrix
/// of `k` rows needs only ~2 extra rows to be full rank. Never empty.
pub fn repair_mask(gen_id: u32, seq: u32, k: usize) -> u64 {
    let k = k.clamp(1, MAX_K);
    let mut rng = SplitMix((((gen_id as u64) << 32) | seq as u64) ^ 0xA5A5_5A5A_C3C3_3C3C);
    let m = rng.next_u64() & full_mask(k);
    if m == 0 {
        1u64 << (rng.next_u64() % k as u64)
    } else {
        m
    }
}

#[inline]
fn xor_into(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    let (dst, src) = (&mut dst[..len], &src[..len]);
    let mut dc = dst.chunks_exact_mut(8);
    let mut sc = src.chunks_exact(8);
    for (d, s) in (&mut dc).zip(&mut sc) {
        let a = u64::from_ne_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        let b = u64::from_ne_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        d.copy_from_slice(&(a ^ b).to_ne_bytes());
    }
    for (d, s) in dc.into_remainder().iter_mut().zip(sc.remainder()) {
        *d ^= *s;
    }
}

// ---------------------------------------------------------------------------------------------
// Encoder / decoder (systematic prefix + dense GF(2) rain, incremental Gaussian elimination)
// ---------------------------------------------------------------------------------------------

pub struct Encoder {
    gen_id: u32,
    k: usize,
    sym_len: usize,
    data_len: usize,
    symbols: Vec<Vec<u8>>,
}

impl Encoder {
    pub fn new(gen_id: u32, data: &[u8], sym_len: usize) -> Result<Self> {
        if !(MIN_SYMBOL..=MAX_SYMBOL).contains(&sym_len) {
            bail!("symbol length {sym_len} outside {MIN_SYMBOL}..={MAX_SYMBOL}");
        }
        if data.is_empty() {
            bail!("empty generation");
        }
        let k = data.len().div_ceil(sym_len);
        if k > MAX_K {
            bail!("generation needs {k} symbols, at most {MAX_K} allowed");
        }
        let mut symbols = Vec::with_capacity(k);
        for chunk in data.chunks(sym_len) {
            let mut s = chunk.to_vec();
            s.resize(sym_len, 0);
            symbols.push(s);
        }
        Ok(Self {
            gen_id,
            k,
            sym_len,
            data_len: data.len(),
            symbols,
        })
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn meta(&self, seq: u32, path_seq: u16) -> PacketMeta {
        PacketMeta {
            gen_id: self.gen_id,
            seq,
            data_len: self.data_len as u32,
            sym_len: self.sym_len as u16,
            path_seq,
            flags: 0,
        }
    }

    /// Payload of packet `seq`: the original symbol for `seq < k`, a random combination after.
    pub fn symbol(&self, seq: u32) -> Vec<u8> {
        if (seq as usize) < self.k {
            return self.symbols[seq as usize].clone();
        }
        let mut out = vec![0u8; self.sym_len];
        let mut rest = repair_mask(self.gen_id, seq, self.k);
        while rest != 0 {
            let j = rest.trailing_zeros() as usize;
            if let Some(s) = self.symbols.get(j) {
                xor_into(&mut out, s);
            }
            rest &= rest - 1;
        }
        out
    }
}

struct Row {
    mask: u64,
    data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    /// Raised the rank: the packet carried new information.
    Innovative,
    /// Already implied by what we have (duplicate, replay, or unlucky combination).
    Redundant,
    /// This packet completed the generation: call `finish`.
    Complete,
}

pub struct Decoder {
    gen_id: u32,
    k: usize,
    sym_len: usize,
    data_len: usize,
    /// `rows[p]` is the row whose lowest set bit is `p`.
    rows: Vec<Option<Row>>,
    rank: usize,
}

impl Decoder {
    pub fn new(gen_id: u32, data_len: usize, sym_len: usize) -> Result<Self> {
        if !(MIN_SYMBOL..=MAX_SYMBOL).contains(&sym_len) {
            bail!("symbol length {sym_len} outside {MIN_SYMBOL}..={MAX_SYMBOL}");
        }
        if data_len == 0 || data_len > MAX_GEN_BYTES {
            bail!("generation length {data_len} outside 1..={MAX_GEN_BYTES}");
        }
        let k = data_len.div_ceil(sym_len);
        if k > MAX_K {
            bail!("generation needs {k} symbols, at most {MAX_K} allowed");
        }
        let mut rows = Vec::with_capacity(k);
        rows.resize_with(k, || None);
        Ok(Self {
            gen_id,
            k,
            sym_len,
            data_len,
            rows,
            rank: 0,
        })
    }

    /// Starts a decoder from the first authenticated packet of a generation.
    pub fn from_meta(m: &PacketMeta) -> Result<Self> {
        Self::new(m.gen_id, m.data_len as usize, m.sym_len as usize)
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn rank(&self) -> usize {
        self.rank
    }

    /// Independent packets still missing.
    pub fn needed(&self) -> usize {
        self.k - self.rank
    }

    pub fn is_complete(&self) -> bool {
        self.rank == self.k
    }

    pub fn push(&mut self, seq: u32, symbol: &[u8]) -> Result<Push> {
        if symbol.len() != self.sym_len {
            bail!(
                "symbol length {} != generation symbol length {}",
                symbol.len(),
                self.sym_len
            );
        }
        if self.is_complete() {
            return Ok(Push::Redundant);
        }
        let mut mask = if (seq as usize) < self.k {
            1u64 << seq
        } else {
            repair_mask(self.gen_id, seq, self.k)
        };
        // Fast zero-alloc rank check on bitmasks before allocating or XORing payload bytes.
        let mut probe_mask = mask;
        let mut has_pivot = false;
        while probe_mask != 0 {
            let p = probe_mask.trailing_zeros() as usize;
            if p >= self.k {
                break;
            }
            if let Some(row) = self.rows.get(p).and_then(|r| r.as_ref()) {
                probe_mask ^= row.mask;
            } else {
                has_pivot = true;
                break;
            }
        }
        if !has_pivot {
            return Ok(Push::Redundant);
        }
        let mut data = symbol.to_vec();
        loop {
            if mask == 0 {
                return Ok(Push::Redundant);
            }
            let p = mask.trailing_zeros() as usize;
            if let Some(row) = self.rows.get(p).and_then(|r| r.as_ref()) {
                mask ^= row.mask;
                xor_into(&mut data, &row.data);
                continue;
            }
            if p >= self.k {
                return Ok(Push::Redundant);
            }
            self.rows[p] = Some(Row { mask, data });
            self.rank += 1;
            return Ok(if self.is_complete() {
                Push::Complete
            } else {
                Push::Innovative
            });
        }
    }

    /// The decoded generation (`None` until the rank is full).
    pub fn finish(&self) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        let mut solved: Vec<Vec<u8>> = vec![Vec::new(); self.k];
        for p in (0..self.k).rev() {
            let row = self.rows[p].as_ref()?;
            let mut d = row.data.clone();
            let mut rest = row.mask & !(1u64 << p);
            while rest != 0 {
                let j = rest.trailing_zeros() as usize;
                xor_into(&mut d, solved.get(j)?);
                rest &= rest - 1;
            }
            solved[p] = d;
        }
        let mut out = Vec::with_capacity(self.k * self.sym_len);
        for s in &solved {
            out.extend_from_slice(s);
        }
        out.truncate(self.data_len);
        Some(out)
    }
}

// ---------------------------------------------------------------------------------------------
// Idea: exact repair budget (open loop, when the return path is dead or censored)
// ---------------------------------------------------------------------------------------------

/// `P(Binomial(n, s) >= need)`, summed exactly.
fn binom_tail_ge(n: usize, s: f64, need: usize) -> f64 {
    if need == 0 {
        return 1.0;
    }
    if need > n {
        return 0.0;
    }
    if s >= 1.0 {
        return 1.0;
    }
    if s <= 0.0 {
        return 0.0;
    }
    let q = 1.0 - s;
    let ratio = s / q;
    let mut pmf = q.powi(n as i32);
    let mut cdf = 0.0;
    for i in 0..need {
        cdf += pmf;
        pmf *= (n - i) as f64 / (i + 1) as f64 * ratio;
    }
    (1.0 - cdf).clamp(0.0, 1.0)
}

/// How many packets of a `k`-symbol generation to send so it decodes with roughly `confidence`
/// probability on a link losing `loss` (0..1), with no feedback at all.
///
/// Two independent things must go right, so each gets `sqrt(confidence)`: enough packets must
/// arrive (exact binomial tail), and the arrived rows must be full rank (random GF(2) matrices
/// are, with probability `1 - 2^-extra` for `extra` rows beyond `k`).
pub fn packets_to_send(k: usize, loss: f64, confidence: f64) -> usize {
    let k = k.clamp(1, MAX_K);
    let loss = if loss.is_finite() {
        loss.clamp(0.0, 0.95)
    } else {
        0.95
    };
    let conf = if confidence.is_finite() {
        confidence.clamp(0.5, 0.9999)
    } else {
        0.99
    };
    let c = conf.sqrt();
    let extra = (-(1.0 - c).log2()).ceil().max(1.0) as usize;
    let need = k + extra;
    if loss < 1e-6 {
        return need;
    }
    let s = 1.0 - loss;
    for n in need..=MAX_SEND {
        if binom_tail_ge(n, s, need) >= c {
            return n;
        }
    }
    MAX_SEND
}

// ---------------------------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------------------------

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Subkeys derived once from the master key; each purpose has its own key.
#[derive(Clone)]
pub struct BaranKeys {
    enc: [u8; 32],
    mac: [u8; 32],
    meta: [u8; 32],
}

impl BaranKeys {
    pub fn new(master: &[u8]) -> Self {
        Self {
            enc: hmac(master, &[b"peyvand/baran/enc/v1"]),
            mac: hmac(master, &[b"peyvand/baran/mac/v1"]),
            meta: hmac(master, &[b"peyvand/baran/meta/v1"]),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketMeta {
    pub gen_id: u32,
    /// `< k` systematic, `>= k` rain. Free-form for ACK frames.
    pub seq: u32,
    /// Generation length in bytes (0 for ACK frames).
    pub data_len: u32,
    pub sym_len: u16,
    /// Per-path counter (wrapping) so the receiver can measure loss on each path.
    pub path_seq: u16,
    pub flags: u8,
}

fn xor_keystream(keys: &BaranKeys, salt: &[u8; SALT_LEN], gen_id: u32, seq: u32, buf: &mut [u8]) {
    let seed = hmac(
        &keys.enc,
        &[salt, &gen_id.to_be_bytes(), &seq.to_be_bytes()],
    );
    for (ctr, chunk) in buf.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(seed);
        h.update((ctr as u32).to_be_bytes());
        let block = h.finalize();
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= *k;
        }
    }
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// Seals one packet. `symbol` must be `meta.sym_len` bytes long (ACK frames: the ACK payload).
pub fn seal(keys: &BaranKeys, meta: &PacketMeta, symbol: &[u8], pad: usize) -> Vec<u8> {
    let pad = pad.min(MAX_PAD);
    let salt = rand_bytes::<SALT_LEN>();
    let mut m = [0u8; META_LEN];
    m[0..4].copy_from_slice(&meta.gen_id.to_be_bytes());
    m[4..8].copy_from_slice(&meta.seq.to_be_bytes());
    m[8..12].copy_from_slice(&meta.data_len.to_be_bytes());
    m[12..14].copy_from_slice(&meta.sym_len.to_be_bytes());
    m[14..16].copy_from_slice(&meta.path_seq.to_be_bytes());
    m[16] = meta.flags;
    m[17] = pad as u8;
    let mask = hmac(&keys.meta, &[&salt]);

    let mut out = Vec::with_capacity(WIRE_OVERHEAD + symbol.len() + pad);
    out.extend_from_slice(&salt);
    out.extend(m.iter().zip(mask.iter()).map(|(a, b)| a ^ b));
    let body = out.len();
    out.extend_from_slice(symbol);
    if pad > 0 {
        let mut p = vec![0u8; pad];
        let _ = getrandom::getrandom(&mut p);
        out.extend_from_slice(&p);
    }
    xor_keystream(keys, &salt, meta.gen_id, meta.seq, &mut out[body..]);
    let tag = hmac(&keys.mac, &[&out]);
    out.extend_from_slice(&tag[..TAG_LEN]);
    out
}

/// Authenticates (constant time, before parsing anything), unmasks and decrypts one packet.
pub fn open(keys: &BaranKeys, raw: &[u8]) -> Option<(PacketMeta, Vec<u8>)> {
    if raw.len() < WIRE_OVERHEAD {
        return None;
    }
    let (body, tag) = raw.split_at(raw.len() - TAG_LEN);
    let expected = hmac(&keys.mac, &[body]);
    if !ct_eq(tag, &expected[..TAG_LEN]) {
        return None;
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&body[..SALT_LEN]);
    let mask = hmac(&keys.meta, &[&salt]);
    let mut m = [0u8; META_LEN];
    for (i, b) in m.iter_mut().enumerate() {
        *b = body[SALT_LEN + i] ^ mask[i];
    }
    let meta = PacketMeta {
        gen_id: be32(&m[0..4]),
        seq: be32(&m[4..8]),
        data_len: be32(&m[8..12]),
        sym_len: be16(&m[12..14]),
        path_seq: be16(&m[14..16]),
        flags: m[16],
    };
    let pad = m[17] as usize;
    let sym_len = meta.sym_len as usize;
    let enc = &body[SALT_LEN + META_LEN..];
    if enc.len() != sym_len + pad {
        return None;
    }
    if meta.flags & FLAG_ACK != 0 {
        if meta.data_len != 0 || sym_len > MAX_ACK_BYTES {
            return None;
        }
    } else if !(MIN_SYMBOL..=MAX_SYMBOL).contains(&sym_len)
        || meta.data_len == 0
        || meta.data_len as usize > MAX_GEN_BYTES
    {
        return None;
    }
    let mut plain = enc.to_vec();
    xor_keystream(keys, &salt, meta.gen_id, meta.seq, &mut plain);
    plain.truncate(sym_len);
    Some((meta, plain))
}

// ---------------------------------------------------------------------------------------------
// Idea: ACK codec carrying per-path counters (feeds the sprayer and the intelligence core)
// ---------------------------------------------------------------------------------------------

/// `(sent_estimate, received)` for one path, saturated to 16 bits.
pub fn ack_entry(sent: u32, received: u32) -> (u16, u16) {
    (
        sent.min(u16::MAX as u32) as u16,
        received.min(u16::MAX as u32) as u16,
    )
}

pub fn encode_ack(paths: &[(u16, u16)]) -> Vec<u8> {
    let n = paths.len().min(MAX_ACK_PATHS);
    let mut v = Vec::with_capacity(1 + 4 * n);
    v.push(n as u8);
    for &(sent, recv) in &paths[..n] {
        v.extend_from_slice(&sent.to_be_bytes());
        v.extend_from_slice(&recv.to_be_bytes());
    }
    v
}

pub fn decode_ack(b: &[u8]) -> Option<Vec<(u16, u16)>> {
    let n = *b.first()? as usize;
    if n > MAX_ACK_PATHS || b.len() != 1 + 4 * n {
        return None;
    }
    Some(
        (0..n)
            .map(|i| {
                let o = 1 + 4 * i;
                (be16(&b[o..o + 2]), be16(&b[o + 2..o + 4]))
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------------------------
// Idea: loss-weighted multipath sprayer with quarantine and probing
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PathState {
    loss: f64,
    rtt_ms: f64,
    pmtu: usize,
    dead_run: u32,
    backoff: u32,
    quarantined_until: Option<Instant>,
    credit: f64,
}

/// Chooses the path of every outgoing packet. Shares are proportional to
/// `(1 - loss)^2 * clamp(base_rtt / rtt, 0.25, 1.0)` (never below 5 %, so recovering paths keep
/// being measured). Dead paths are quarantined with exponential backoff and later probed at a
/// neutral estimate. Zero heap allocations per packet.
#[derive(Debug, Clone)]
pub struct Sprayer {
    paths: Vec<PathState>,
}

impl Sprayer {
    pub fn new(n: usize) -> Self {
        let p = PathState {
            loss: 0.0,
            rtt_ms: 60.0,
            pmtu: 1252,
            dead_run: 0,
            backoff: 0,
            quarantined_until: None,
            credit: 0.0,
        };
        Self { paths: vec![p; n] }
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    pub fn loss(&self, i: usize) -> Option<f64> {
        self.paths.get(i).map(|p| p.loss)
    }

    pub fn rtt_ms(&self, i: usize) -> Option<f64> {
        self.paths.get(i).map(|p| p.rtt_ms)
    }

    pub fn report_rtt(&mut self, i: usize, rtt_ms: f64) {
        if let Some(p) = self.paths.get_mut(i) {
            if rtt_ms.is_finite() && rtt_ms > 0.0 {
                p.rtt_ms = 0.75 * p.rtt_ms + 0.25 * rtt_ms.clamp(1.0, 10_000.0);
            }
        }
    }

    pub fn set_pmtu(&mut self, i: usize, pmtu: usize) {
        if let Some(p) = self.paths.get_mut(i) {
            p.pmtu = pmtu.clamp(WIRE_OVERHEAD + MIN_SYMBOL, 1500);
        }
    }

    /// Smallest PMTU among active paths so sprayed packets avoid IP fragmentation.
    pub fn safe_wire_mtu(&self, now: Instant) -> usize {
        self.paths
            .iter()
            .filter(|p| !matches!(p.quarantined_until, Some(t) if now < t))
            .map(|p| p.pmtu)
            .min()
            .or_else(|| self.paths.iter().map(|p| p.pmtu).min())
            .unwrap_or(1252)
    }

    pub fn is_quarantined(&self, i: usize, now: Instant) -> bool {
        self.paths
            .get(i)
            .map(|p| matches!(p.quarantined_until, Some(t) if now < t))
            .unwrap_or(false)
    }

    pub fn all_quarantined(&self, now: Instant) -> bool {
        !self.paths.is_empty()
            && self
                .paths
                .iter()
                .all(|p| matches!(p.quarantined_until, Some(t) if now < t))
    }

    /// Feedback for one path: of `sent` packets the receiver saw `received`.
    pub fn report_window(&mut self, i: usize, sent: u32, received: u32, now: Instant) {
        let Some(p) = self.paths.get_mut(i) else {
            return;
        };
        if sent == 0 {
            return;
        }
        let received = received.min(sent);
        let lost_frac = 1.0 - received as f64 / sent as f64;
        if lost_frac.is_finite() {
            p.loss = (0.7 * p.loss + 0.3 * lost_frac).clamp(0.0, 1.0);
        }
        if received == 0 {
            p.dead_run = p.dead_run.saturating_add(sent);
            if p.dead_run >= QUARANTINE_AFTER {
                p.backoff = p.backoff.saturating_add(1);
                let shift = p.backoff.saturating_sub(1).min(5);
                p.quarantined_until = Some(now + Duration::from_secs(5u64 << shift));
                p.dead_run = 0;
            }
        } else {
            p.dead_run = 0;
            if lost_frac < 0.5 {
                p.backoff = 0;
            }
        }
    }

    /// Zero-allocation path selection (`None` only when there are no paths at all).
    pub fn pick(&mut self, now: Instant) -> Option<usize> {
        if self.paths.is_empty() {
            return None;
        }
        let mut eligible_count = 0usize;
        let mut base_rtt = f64::INFINITY;
        for p in self.paths.iter_mut() {
            if let Some(t) = p.quarantined_until {
                if now >= t {
                    p.quarantined_until = None;
                    p.loss = p.loss.min(0.5);
                    p.dead_run = 0;
                }
            }
            if p.quarantined_until.is_none() {
                eligible_count += 1;
                if p.rtt_ms.is_finite() && p.rtt_ms < base_rtt {
                    base_rtt = p.rtt_ms;
                }
            }
        }
        if eligible_count == 0 {
            return (0..self.paths.len()).min_by_key(|&i| self.paths[i].quarantined_until);
        }
        let base_rtt = if base_rtt.is_finite() {
            base_rtt.max(1.0)
        } else {
            60.0
        };
        let weight = |p: &PathState| -> f64 {
            let delivery = ((1.0 - p.loss).max(0.0)).powi(2);
            let rtt_factor = (base_rtt / p.rtt_ms.max(base_rtt)).clamp(0.25, 1.0);
            (delivery * rtt_factor).max(0.05)
        };
        let mut total = 0.0;
        for p in &self.paths {
            if p.quarantined_until.is_none() {
                total += weight(p);
            }
        }
        let mut best = 0usize;
        let mut best_credit = f64::NEG_INFINITY;
        for (i, p) in self.paths.iter_mut().enumerate() {
            if p.quarantined_until.is_some() {
                continue;
            }
            p.credit += weight(p);
            if p.credit.total_cmp(&best_credit).is_gt() {
                best_credit = p.credit;
                best = i;
            }
        }
        self.paths[best].credit -= total;
        Some(best)
    }
}

/// 64-packet per-path anti-replay guard checked before entering `Decoder::push`.
#[derive(Debug, Clone, Default)]
pub struct PathReplayGuard {
    started: bool,
    highest: u16,
    bitmap: u64,
}

impl PathReplayGuard {
    pub fn accept(&mut self, path_seq: u16) -> bool {
        if !self.started {
            self.started = true;
            self.highest = path_seq;
            self.bitmap = 1;
            return true;
        }
        let d = seq_diff(path_seq, self.highest);
        if d > 0 {
            let shift = d as u32;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = path_seq;
            true
        } else {
            let back = (-d) as u32;
            if back >= 64 {
                return false;
            }
            let bit = 1u64 << back;
            if self.bitmap & bit != 0 {
                return false;
            }
            self.bitmap |= bit;
            true
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaranSuspectCause {
    None,
    RandomLoss,
    BurstCensorship,
    AsymmetricBlackhole,
    TotalBlackout,
}

#[derive(Clone, Copy, Debug)]
pub struct BaranLinkSnapshot {
    pub loss_pct: f64,
    pub redundancy_ratio: f64,
    pub ack_timeouts: u32,
    pub cause: BaranSuspectCause,
}

/// Closed-loop / open-loop rain rate controller linking BARAN to `intelligence.rs` and `autopilot.rs`.
#[derive(Clone, Debug, Default)]
pub struct AdaptiveRainController {
    innovative: u32,
    redundant: u32,
    ack_timeouts: u32,
}

impl AdaptiveRainController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_push(&mut self, outcome: Push) {
        match outcome {
            Push::Innovative | Push::Complete => {
                self.innovative = self.innovative.saturating_add(1)
            }
            Push::Redundant => self.redundant = self.redundant.saturating_add(1),
        }
    }

    pub fn record_ack_timeout(&mut self) {
        self.ack_timeouts = self.ack_timeouts.saturating_add(1);
    }

    pub fn record_ack_received(&mut self) {
        self.ack_timeouts = 0;
    }

    pub fn plan_for_mode(
        &self,
        mode: crate::intelligence::NetworkMode,
        k: usize,
        est_loss: f64,
    ) -> (usize, bool) {
        let open_loop =
            matches!(mode, crate::intelligence::NetworkMode::Critical) || self.ack_timeouts >= 3;
        let (conf, floor) = match mode {
            crate::intelligence::NetworkMode::Normal => (0.95, 0.0),
            crate::intelligence::NetworkMode::Watch => (0.975, 0.08),
            crate::intelligence::NetworkMode::Degraded => (0.99, 0.18),
            crate::intelligence::NetworkMode::Critical => (0.999, 0.45),
        };
        let loss = if est_loss.is_finite() {
            est_loss.clamp(floor, 0.92)
        } else {
            0.50
        };
        (packets_to_send(k, loss, conf).min(MAX_SEND), open_loop)
    }

    pub fn should_continue_rain(&self, completed: bool, sent: usize, cap: usize) -> bool {
        if completed || sent >= cap {
            return false;
        }
        let total = self.innovative.saturating_add(self.redundant);
        if total < 8 {
            return true;
        }
        (self.innovative as f64 / total as f64) >= 0.20
    }

    pub fn take_snapshot(
        &mut self,
        sent_total: u32,
        recv_total: u32,
        all_paths_quarantined: bool,
    ) -> BaranLinkSnapshot {
        let lp = loss_pct(sent_total, recv_total);
        let total_push = self.innovative.saturating_add(self.redundant);
        let red_ratio = if total_push == 0 {
            0.0
        } else {
            self.redundant as f64 / total_push as f64
        };
        let cause = if all_paths_quarantined {
            BaranSuspectCause::TotalBlackout
        } else if self.ack_timeouts >= 3 && lp < 60.0 {
            BaranSuspectCause::AsymmetricBlackhole
        } else if lp >= 35.0 && red_ratio < 0.10 {
            BaranSuspectCause::BurstCensorship
        } else if lp >= 5.0 {
            BaranSuspectCause::RandomLoss
        } else {
            BaranSuspectCause::None
        };
        self.innovative = 0;
        self.redundant = 0;
        BaranLinkSnapshot {
            loss_pct: lp,
            redundancy_ratio: red_ratio,
            ack_timeouts: self.ack_timeouts,
            cause,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Idea: sequence-gap loss meter (exact per-path loss without probes)
// ---------------------------------------------------------------------------------------------

fn seq_diff(a: u16, b: u16) -> i32 {
    (a.wrapping_sub(b) as i16) as i32
}

/// Receiver-side meter for one path, fed with the `path_seq` of every authenticated packet that
/// arrived on it. Gaps in the sequence are losses, so the loss rate is measured on live traffic
/// (no probe packets) and survives reordering (a 64-packet bitmap) and duplicates.
#[derive(Debug, Clone, Default)]
pub struct SeqLossMeter {
    started: bool,
    highest: u16,
    bitmap: u64,
    window_base: u16,
    window_received: u32,
}

impl SeqLossMeter {
    pub fn observe(&mut self, seq: u16) {
        if !self.started {
            self.started = true;
            self.highest = seq;
            self.bitmap = 1;
            self.window_base = seq;
            self.window_received = 1;
            return;
        }
        let d = seq_diff(seq, self.highest);
        if d > 0 {
            let shift = d as u32;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = seq;
            self.window_received += 1;
        } else {
            let back = (-d) as u32;
            if back >= 64 {
                return;
            }
            let bit = 1u64 << back;
            if self.bitmap & bit != 0 {
                return;
            }
            self.bitmap |= bit;
            self.window_received += 1;
        }
    }

    /// `(packets the sender must have sent, packets received)` since the last call.
    pub fn take_window(&mut self) -> (u32, u32) {
        if !self.started {
            return (0, 0);
        }
        let span = seq_diff(self.highest, self.window_base);
        let sent = if span >= 0 { span as u32 + 1 } else { 0 };
        let received = self.window_received.min(sent);
        self.window_base = self.highest.wrapping_add(1);
        self.window_received = 0;
        (sent, received)
    }
}

/// Loss in percent for the intelligence core (`NetworkSample::loss_pct`).
pub fn loss_pct(sent: u32, received: u32) -> f64 {
    if sent == 0 {
        0.0
    } else {
        100.0 * (1.0 - received.min(sent) as f64 / sent as f64)
    }
}

// ---------------------------------------------------------------------------------------------
// Idea: traffic-shape profiles (the rain looks like the traffic you choose, not like a tunnel)
// ---------------------------------------------------------------------------------------------

/// A weighted distribution of on-the-wire packet lengths. Each generation draws its packet size
/// from it, so over time the flow's packet-size histogram follows the profile (granularity: one
/// generation). The built-in profiles are hand-set approximations, NOT measurements: capture the
/// traffic you want to blend into and build your own with `ShapeProfile::new`.
#[derive(Clone, Debug)]
pub struct ShapeProfile {
    bins: Vec<(usize, u32)>,
}

impl ShapeProfile {
    /// `bins` are `(wire_len, weight)`; lengths must fit `WIRE_OVERHEAD + MIN_SYMBOL ..= 1500`.
    pub fn new(bins: &[(usize, u32)]) -> Option<Self> {
        let lo = WIRE_OVERHEAD + MIN_SYMBOL;
        if bins.is_empty() || bins.iter().any(|&(l, w)| l < lo || l > 1500 || w == 0) {
            return None;
        }
        Some(Self {
            bins: bins.to_vec(),
        })
    }

    /// Mostly full-size packets with a tail of small ones (bulk HTTPS/QUIC download).
    pub fn bulk_https() -> Self {
        Self {
            bins: vec![(1252, 70), (1100, 15), (540, 8), (140, 7)],
        }
    }

    /// Small, regular packets (VoIP-like).
    pub fn voip() -> Self {
        Self {
            bins: vec![(120, 35), (172, 45), (214, 20)],
        }
    }

    /// Draws a wire length from the profile using the random value `r`.
    pub fn sample_wire_len(&self, r: u64) -> usize {
        let total: u64 = self.bins.iter().map(|&(_, w)| w as u64).sum();
        if total == 0 {
            return self.bins[0].0;
        }
        let mut x = r % total;
        for &(len, w) in &self.bins {
            if x < w as u64 {
                return len;
            }
            x -= w as u64;
        }
        self.bins[0].0
    }
}

/// Symbol length that makes a packet `wire_len` bytes long (before padding).
pub fn symbol_len_for_wire(wire_len: usize) -> usize {
    wire_len
        .saturating_sub(WIRE_OVERHEAD)
        .clamp(MIN_SYMBOL, MAX_SYMBOL)
}

/// Padding that brings a packet with `sym_len` bytes of symbol up to `wire_len` (capped).
pub fn pad_for_wire(wire_len: usize, sym_len: usize) -> usize {
    wire_len
        .saturating_sub(WIRE_OVERHEAD + sym_len)
        .min(MAX_PAD)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(len: usize, seed: u64) -> Vec<u8> {
        let mut r = SplitMix(seed);
        (0..len).map(|_| r.next_u64() as u8).collect()
    }

    fn keys() -> BaranKeys {
        BaranKeys::new(b"unit-test-master-key")
    }

    #[test]
    fn packets_round_trip_and_reject_tampering() {
        let k = keys();
        let meta = PacketMeta {
            gen_id: 7,
            seq: 3,
            data_len: 500,
            sym_len: 100,
            path_seq: 9,
            flags: 0,
        };
        let sym = data(100, 1);
        let raw = seal(&k, &meta, &sym, 40);
        assert_eq!(raw.len(), WIRE_OVERHEAD + 100 + 40);
        let (m, s) = open(&k, &raw).expect("valid packet");
        assert_eq!(m, meta);
        assert_eq!(s, sym);
        // wrong key, every single flipped bit, truncation and garbage are all rejected
        assert!(open(&BaranKeys::new(b"other"), &raw).is_none());
        for i in 0..raw.len() {
            let mut bad = raw.clone();
            bad[i] ^= 0x01;
            assert!(open(&k, &bad).is_none(), "bit flip at byte {i} accepted");
        }
        assert!(open(&k, &raw[..raw.len() - 1]).is_none());
        assert!(open(&k, &[0u8; 10]).is_none());
        assert!(open(&k, &[]).is_none());
    }

    #[test]
    fn wire_has_no_static_bytes() {
        let k = keys();
        let meta = PacketMeta {
            gen_id: 1,
            seq: 0,
            data_len: 100,
            sym_len: 100,
            path_seq: 0,
            flags: 0,
        };
        let sym = data(100, 2);
        let a = seal(&k, &meta, &sym, 0);
        let b = seal(&k, &meta, &sym, 0);
        assert_ne!(a[..SALT_LEN], b[..SALT_LEN], "salts must differ");
        let same = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
        assert!(
            same < a.len() / 4,
            "two seals of one packet share {same} of {} bytes",
            a.len()
        );
    }

    #[test]
    fn open_validates_geometry_even_with_a_valid_tag() {
        // A peer holding the key can still send nonsense: the receiver must not trust the sizes.
        let k = keys();
        let bad_sym = PacketMeta {
            gen_id: 1,
            seq: 0,
            data_len: 100,
            sym_len: 10,
            path_seq: 0,
            flags: 0,
        };
        assert!(open(&k, &seal(&k, &bad_sym, &data(10, 3), 0)).is_none());
        let bad_len = PacketMeta {
            gen_id: 1,
            seq: 0,
            data_len: 0,
            sym_len: 100,
            path_seq: 0,
            flags: 0,
        };
        assert!(open(&k, &seal(&k, &bad_len, &data(100, 3), 0)).is_none());
        let huge = PacketMeta {
            gen_id: 1,
            seq: 0,
            data_len: u32::MAX,
            sym_len: 100,
            path_seq: 0,
            flags: 0,
        };
        assert!(open(&k, &seal(&k, &huge, &data(100, 3), 0)).is_none());
        let ack_with_data = PacketMeta {
            gen_id: 1,
            seq: 0,
            data_len: 5,
            sym_len: 9,
            path_seq: 0,
            flags: FLAG_ACK,
        };
        assert!(open(&k, &seal(&k, &ack_with_data, &data(9, 3), 0)).is_none());
    }

    #[test]
    fn decodes_from_systematic_packets_alone() {
        let d = data(5_000, 11);
        let e = Encoder::new(1, &d, 100).unwrap();
        assert_eq!(e.k(), 50);
        let mut dec = Decoder::new(1, d.len(), 100).unwrap();
        for seq in 0..50u32 {
            let r = dec.push(seq, &e.symbol(seq)).unwrap();
            assert_eq!(
                r,
                if seq == 49 {
                    Push::Complete
                } else {
                    Push::Innovative
                }
            );
        }
        assert_eq!(dec.finish().unwrap(), d);
    }

    #[test]
    fn decodes_when_every_original_symbol_is_lost() {
        // Only rain arrives: any k independent packets are enough, none of them special.
        let d = data(3_210, 12); // not a multiple of the symbol size
        let e = Encoder::new(9, &d, 100).unwrap();
        let mut dec = Decoder::new(9, d.len(), 100).unwrap();
        let mut seq = e.k() as u32;
        let mut pushed = 0;
        while !dec.is_complete() {
            dec.push(seq, &e.symbol(seq)).unwrap();
            seq += 1;
            pushed += 1;
            assert!(
                pushed < e.k() + 40,
                "rank must fill after a few extra packets"
            );
        }
        assert_eq!(dec.finish().unwrap(), d);
    }

    #[test]
    fn duplicates_and_mismatched_lengths_are_handled() {
        let d = data(1_000, 13);
        let e = Encoder::new(2, &d, 100).unwrap();
        let mut dec = Decoder::new(2, d.len(), 100).unwrap();
        assert_eq!(dec.push(0, &e.symbol(0)).unwrap(), Push::Innovative);
        assert_eq!(dec.push(0, &e.symbol(0)).unwrap(), Push::Redundant);
        assert!(dec.push(1, &[0u8; 99]).is_err());
        assert!(dec.finish().is_none());
        assert_eq!(dec.needed(), dec.k() - 1);
        assert!(Encoder::new(1, &[], 100).is_err());
        assert!(Encoder::new(1, &data(100 * 65, 1), 100).is_err()); // k = 65 > 64
        assert!(Encoder::new(1, &data(10, 1), 10).is_err()); // symbol too small
        assert!(Decoder::new(1, 0, 100).is_err());
    }

    #[test]
    fn repair_masks_are_reproducible_and_never_empty() {
        for k in [1usize, 2, 7, 33, 64] {
            for seq in 0..500u32 {
                let a = repair_mask(5, seq, k);
                assert_eq!(a, repair_mask(5, seq, k));
                assert_ne!(a, 0);
                assert_eq!(a & !full_mask(k), 0, "mask escapes k={k}");
            }
        }
    }

    #[test]
    fn planner_matches_the_loss_and_stays_bounded() {
        let clean = packets_to_send(32, 0.0, 0.99);
        assert!(
            clean > 32 && clean <= 32 + 10,
            "lossless needs only a few spare rows: {clean}"
        );
        let mut last = clean;
        for loss in [0.1, 0.3, 0.5, 0.7] {
            let n = packets_to_send(32, loss, 0.99);
            assert!(n >= last, "more loss must never mean fewer packets");
            assert!(
                n as f64 >= 32.0 / (1.0 - loss),
                "cannot beat the Shannon bound"
            );
            last = n;
        }
        assert_eq!(packets_to_send(64, 0.95, 0.9999), MAX_SEND);
        // garbage in, bounded answer out
        assert!(packets_to_send(0, f64::NAN, f64::NAN) <= MAX_SEND);
        assert!(packets_to_send(1000, -3.0, 5.0) <= MAX_SEND);
    }

    #[test]
    fn planned_budget_decodes_with_the_promised_probability() {
        // 200 independent generations over a 30 % loss link, open loop (no ACK, no feedback).
        let mut rng = SplitMix(0xDEAD_BEEF);
        let mut ok = 0;
        for gen in 0..200u32 {
            let d = data(3_000, gen as u64 + 100);
            let e = Encoder::new(gen, &d, 100).unwrap();
            let n = packets_to_send(e.k(), 0.30, 0.99);
            let mut dec = Decoder::new(gen, d.len(), 100).unwrap();
            for seq in 0..n as u32 {
                if rng.unit() >= 0.30 {
                    let _ = dec.push(seq, &e.symbol(seq)).unwrap();
                }
            }
            if dec.finish().as_deref() == Some(d.as_slice()) {
                ok += 1;
            }
        }
        assert!(
            ok >= 190,
            "only {ok}/200 generations decoded with a 0.99 plan"
        );
    }

    #[test]
    fn ack_codec_round_trips_and_rejects_malformed_input() {
        let a = vec![ack_entry(100, 90), ack_entry(70_000, 5), (0, 0)];
        let enc = encode_ack(&a);
        let dec = decode_ack(&enc).unwrap();
        assert_eq!(dec, vec![(100, 90), (65535, 5), (0, 0)]);
        assert!(decode_ack(&[]).is_none());
        assert!(decode_ack(&[2, 0, 0, 0, 0]).is_none()); // claims 2 paths, carries 1
        assert!(decode_ack(&[17]).is_none()); // more than MAX_ACK_PATHS
        let k = keys();
        let meta = PacketMeta {
            gen_id: 4,
            seq: 1,
            data_len: 0,
            sym_len: enc.len() as u16,
            path_seq: 0,
            flags: FLAG_ACK | FLAG_DONE,
        };
        let (m, body) = open(&k, &seal(&k, &meta, &enc, 12)).expect("ack frame");
        assert!(m.flags & FLAG_DONE != 0);
        assert_eq!(decode_ack(&body).unwrap(), dec);
    }

    #[test]
    fn sprayer_follows_loss_and_quarantines_dead_paths() {
        let t0 = Instant::now();
        let mut s = Sprayer::new(3);
        for _ in 0..20 {
            s.report_window(1, 100, 50, t0); // path 1 loses about half
        }
        s.report_window(2, 10, 0, t0);
        assert!(
            !s.is_quarantined(2, t0),
            "10 silent packets are not enough yet"
        );
        s.report_window(2, 10, 0, t0);
        assert!(
            s.is_quarantined(2, t0),
            "20 silent packets in a row must quarantine"
        );
        assert!(!s.is_quarantined(2, t0 + Duration::from_secs(6)));

        let mut count = [0u32; 3];
        for _ in 0..300 {
            count[s.pick(t0).unwrap()] += 1;
        }
        assert_eq!(count[2], 0, "quarantined path must get nothing");
        assert!(
            count[0] > 2 * count[1],
            "clean path should clearly out-carry the lossy one: {count:?}"
        );
        assert!(count[1] > 0, "the lossy path still carries something");

        // after the quarantine the path is probed again, at a neutral estimate
        let later = t0 + Duration::from_secs(6);
        let mut probed = 0;
        for _ in 0..100 {
            if s.pick(later) == Some(2) {
                probed += 1;
            }
        }
        assert!(probed > 5, "recovered path must be probed: {probed}");
    }

    #[test]
    fn sprayer_never_goes_silent() {
        let t0 = Instant::now();
        assert!(Sprayer::new(0).pick(t0).is_none());
        let mut s = Sprayer::new(2);
        s.report_window(0, 20, 0, t0);
        s.report_window(1, 20, 0, t0);
        assert!(s.is_quarantined(0, t0) && s.is_quarantined(1, t0));
        assert!(
            s.pick(t0).is_some(),
            "with every path down it must still pick one"
        );
        s.report_window(9, 5, 5, t0); // unknown path: ignored, no panic
    }

    #[test]
    fn loss_meter_measures_gaps_reordering_duplicates_and_wraparound() {
        let mut m = SeqLossMeter::default();
        assert_eq!(m.take_window(), (0, 0));
        for s in [100u16, 101, 103, 104, 107] {
            m.observe(s); // 102, 105 and 106 never arrive
        }
        m.observe(104); // duplicate
        assert_eq!(m.take_window(), (8, 5));
        // reordering inside the window is not loss
        m.observe(110);
        m.observe(109);
        m.observe(108);
        assert_eq!(m.take_window(), (3, 3));
        // sequence wrap 65534, 65535, 0, 1 with one gap
        let mut w = SeqLossMeter::default();
        for s in [65534u16, 0, 1] {
            w.observe(s);
        }
        assert_eq!(w.take_window(), (4, 3));
        assert!((loss_pct(8, 5) - 37.5).abs() < 1e-9);
        assert_eq!(loss_pct(0, 0), 0.0);
        assert_eq!(loss_pct(5, 9), 0.0);
    }

    #[test]
    fn shape_profiles_follow_their_weights_and_validate_input() {
        let p = ShapeProfile::voip();
        let mut r = SplitMix(5);
        let mut hist = std::collections::HashMap::new();
        for _ in 0..10_000 {
            *hist.entry(p.sample_wire_len(r.next_u64())).or_insert(0u32) += 1;
        }
        assert_eq!(hist.len(), 3);
        assert!(
            hist[&172] > hist[&120] && hist[&120] > hist[&214],
            "{hist:?}"
        );
        for len in [120usize, 172, 214, 1252, 1100, 540, 140] {
            let sym = symbol_len_for_wire(len);
            assert!((MIN_SYMBOL..=MAX_SYMBOL).contains(&sym));
            assert!(
                WIRE_OVERHEAD + sym + pad_for_wire(len, sym) >= len.min(WIRE_OVERHEAD + MAX_SYMBOL)
            );
        }
        assert!(ShapeProfile::new(&[]).is_none());
        assert!(ShapeProfile::new(&[(50, 1)]).is_none()); // below the minimum packet
        assert!(ShapeProfile::new(&[(900, 0)]).is_none());
        assert!(ShapeProfile::new(&[(900, 3), (600, 1)]).is_some());
        assert_eq!(pad_for_wire(1400, 1000), MAX_PAD);
        assert_eq!(pad_for_wire(10, 1000), 0);
    }

    #[test]
    fn end_to_end_spray_over_three_paths_one_of_them_dead() {
        // 6 000 bytes in 60 symbols, sprayed over: clean path, 40 % loss path, dead path.
        let true_loss = [0.05f64, 0.40, 1.0];
        let k = keys();
        let payload = data(6_000, 77);
        let enc = Encoder::new(42, &payload, 100).unwrap();
        let mut sprayer = Sprayer::new(3);
        let mut meters = [
            SeqLossMeter::default(),
            SeqLossMeter::default(),
            SeqLossMeter::default(),
        ];
        let mut path_seq = [0u16; 3];
        let (mut sent, mut got) = ([0u32; 3], [0u32; 3]);
        let mut rng = SplitMix(2024);
        let t0 = Instant::now();
        let mut dec: Option<Decoder> = None;
        let mut total = 0u32;
        let mut seq = 0u32;
        while dec.as_ref().map(|d| !d.is_complete()).unwrap_or(true) {
            total += 1;
            assert!(total < 1_500, "generation did not complete");
            let p = sprayer.pick(t0).unwrap();
            let meta = enc.meta(seq, path_seq[p]);
            path_seq[p] = path_seq[p].wrapping_add(1);
            let raw = seal(&k, &meta, &enc.symbol(seq), pad_for_wire(180, 100));
            seq += 1;
            sent[p] += 1;
            if rng.unit() >= true_loss[p] {
                got[p] += 1;
                let (m, sym) = open(&k, &raw).expect("packet authenticates");
                meters[p].observe(m.path_seq);
                let d = dec.get_or_insert_with(|| Decoder::from_meta(&m).unwrap());
                d.push(m.seq, &sym).unwrap();
            }
            if total % 30 == 0 {
                for i in 0..3 {
                    sprayer.report_window(i, sent[i], got[i], t0);
                    sent[i] = 0;
                    got[i] = 0;
                }
            }
        }
        assert_eq!(dec.unwrap().finish().unwrap(), payload);
        assert!(
            sprayer.is_quarantined(2, t0),
            "dead path must have been quarantined"
        );
        // the receiver-side meter agrees with the truth on the lossy path (within sampling noise)
        let (s1, r1) = meters[1].take_window();
        if s1 >= 30 {
            let measured = loss_pct(s1, r1);
            assert!(
                (measured - 40.0).abs() < 25.0,
                "measured {measured}% on a 40 % path"
            );
        }
    }

    #[test]
    fn sprayer_rtt_pmtu_and_replay_guard_work() {
        let t0 = Instant::now();
        let mut s = Sprayer::new(2);
        s.set_pmtu(0, 1280);
        s.set_pmtu(1, 900);
        assert_eq!(s.safe_wire_mtu(t0), 900);
        for _ in 0..10 {
            s.report_rtt(0, 35.0);
            s.report_rtt(1, 400.0);
        }
        let mut cnt = [0u32; 2];
        for _ in 0..200 {
            cnt[s.pick(t0).unwrap()] += 1;
        }
        assert!(
            cnt[0] > cnt[1] * 2,
            "lower-RTT path must carry significantly more: {cnt:?}"
        );

        let mut rg = PathReplayGuard::default();
        assert!(rg.accept(10));
        assert!(!rg.accept(10));
        assert!(rg.accept(12));
        assert!(rg.accept(11));
        assert!(!rg.accept(11));
        assert!(rg.accept(100));
        assert!(!rg.accept(10));
    }

    #[test]
    fn adaptive_rain_controller_detects_asymmetric_blackhole_and_plans_open_loop() {
        let mut ctrl = AdaptiveRainController::new();
        ctrl.record_ack_timeout();
        ctrl.record_ack_timeout();
        ctrl.record_ack_timeout();
        let (budget, open_loop) =
            ctrl.plan_for_mode(crate::intelligence::NetworkMode::Degraded, 16, 0.25);
        assert!(open_loop);
        assert!(budget >= 24 && budget <= MAX_SEND);
        let snap = ctrl.take_snapshot(100, 80, false);
        assert_eq!(snap.cause, BaranSuspectCause::AsymmetricBlackhole);
        ctrl.record_ack_received();
        let snap2 = ctrl.take_snapshot(100, 0, true);
        assert_eq!(snap2.cause, BaranSuspectCause::TotalBlackout);
    }
}
