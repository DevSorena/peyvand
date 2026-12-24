//! Fountain (rateless) erasure carrier core, "FNT" — pure logic, std only.
//!
//! Why: SBS-X uses a fixed `(K, M)` Reed-Solomon code plus ARQ. That is optimal while the loss rate
//! is known and small. On a link that drops 40-70 % of the packets (international throttling, RF
//! fading, a congested satellite hop), the fixed `M` is either too small (ARQ storms, one RTT per
//! lost burst) or far too large (permanent waste). A fountain code has no `M`: the sender streams
//! as many repair symbols as the channel needs and the receiver completes a generation from ANY
//! `K + small` symbols. Nothing about *which* symbols were lost matters.
//!
//! Construction (RaptorQ-lite, K <= 64 per generation, symbols of equal length):
//! * symbols `0..K` are the source symbols themselves (systematic: no decode cost on a clean link);
//! * symbol `i >= K` is the XOR of a pseudo-random subset of the sources. The subset is a pure
//!   function of `(generation, i)`, so only `i` travels on the wire;
//! * the decoder does incremental Gaussian elimination over GF(2) on 64-bit masks. A dense random
//!   subset (p = 1/2) completes with K + 2 symbols on average, K + 10 with probability > 99.9 %.
//!
//! Feedback is a tiny, idempotent, loss-tolerant ack (`Receiver::make_ack`): the sender may lose
//! 90 % of acks and still converge. The repair rate adapts to a loss estimate derived from the
//! acks, so a clean link pays about 2 extra symbols per generation and a 60 % link about 2.5x.
//!
//! This file contains no sockets and no crypto: wrap each packet with `sbsx::seal_frame` (zero
//! fingerprint, encrypt-then-MAC) when putting it on a wire.

use std::collections::{BTreeMap, VecDeque};

/// Max source symbols per generation (one bit each in a `u64` mask).
pub const K_MAX: usize = 64;
/// Data packet header: kind(1) gen(4) idx(2) k(1) glen(4).
pub const DATA_HDR_LEN: usize = 12;
pub const KIND_DATA: u8 = 0x51;
pub const KIND_ACK: u8 = 0x52;
/// Hard cap on symbols emitted for one generation (also bounds `idx`, which is a u16 on the wire).
pub const MAX_SYMBOLS_PER_GEN: u32 = 6000;
/// Receiver keeps at most this many generations ahead of the first undelivered one.
pub const MAX_GEN_AHEAD: u32 = 64;
const ACK_ENTRIES: usize = 8;
const ACK_ENTRY_LEN: usize = 9;
const SLOW_START_GENS: usize = 2;
/// Acks per state change (return path loss tolerance: 1 - p^4).
pub const ACK_REPEATS: u8 = 4;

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

struct Prng(u64);

impl Prng {
    fn new(seed: u64) -> Self {
        Prng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    /// splitmix64
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Which source symbols are XORed into symbol `idx` of generation `gen` (bit i = source i).
pub fn symbol_mask(gen: u32, idx: u32, k: usize) -> u64 {
    let k = k.clamp(1, K_MAX);
    let valid = if k >= 64 { u64::MAX } else { (1u64 << k) - 1 };
    if (idx as usize) < k {
        return 1u64 << idx;
    }
    let mut r = Prng::new(((gen as u64) << 32) | idx as u64);
    let m = r.next() & valid;
    if m == 0 {
        1u64 << (r.next() as usize % k)
    } else {
        m
    }
}

/// Encoder for one generation.
pub struct GenEncoder {
    gen: u32,
    k: usize,
    glen: u32,
    src: Vec<Vec<u8>>,
}

impl GenEncoder {
    /// `data` must be non-empty and at most `K_MAX * sym_len` bytes.
    pub fn new(gen: u32, data: &[u8], sym_len: usize) -> Option<Self> {
        if data.is_empty() || sym_len == 0 || data.len() > K_MAX * sym_len {
            return None;
        }
        let k = data.len().div_ceil(sym_len);
        let mut src = Vec::with_capacity(k);
        for c in data.chunks(sym_len) {
            let mut s = c.to_vec();
            s.resize(sym_len, 0);
            src.push(s);
        }
        Some(Self {
            gen,
            k,
            glen: data.len() as u32,
            src,
        })
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn symbol(&self, idx: u32) -> Vec<u8> {
        let mask = symbol_mask(self.gen, idx, self.k);
        let mut out = vec![0u8; self.src[0].len()];
        let mut m = mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            xor_into(&mut out, &self.src[i]);
            m &= m - 1;
        }
        out
    }

    pub fn packet(&self, idx: u32) -> Vec<u8> {
        let sym = self.symbol(idx);
        let mut p = Vec::with_capacity(DATA_HDR_LEN + sym.len());
        p.push(KIND_DATA);
        p.extend_from_slice(&self.gen.to_be_bytes());
        p.extend_from_slice(&(idx.min(u16::MAX as u32) as u16).to_be_bytes());
        p.push(self.k as u8);
        p.extend_from_slice(&self.glen.to_be_bytes());
        p.extend_from_slice(&sym);
        p
    }
}

/// A validated data packet.
#[derive(Debug, PartialEq, Eq)]
pub struct DataPacket<'a> {
    pub gen: u32,
    pub idx: u32,
    pub k: usize,
    pub glen: u32,
    pub sym: &'a [u8],
}

pub fn parse_data(p: &[u8]) -> Option<DataPacket<'_>> {
    if p.len() <= DATA_HDR_LEN || p[0] != KIND_DATA {
        return None;
    }
    let gen = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    let idx = u16::from_be_bytes([p[5], p[6]]) as u32;
    let k = p[7] as usize;
    let glen = u32::from_be_bytes([p[8], p[9], p[10], p[11]]);
    let sym = &p[DATA_HDR_LEN..];
    if k == 0 || k > K_MAX {
        return None;
    }
    // glen must be consistent with k and the symbol length (rejects crafted/corrupt headers)
    let max = (k * sym.len()) as u64;
    let min = ((k - 1) * sym.len()) as u64 + 1;
    if (glen as u64) < min || (glen as u64) > max {
        return None;
    }
    Some(DataPacket {
        gen,
        idx,
        k,
        glen,
        sym,
    })
}

/// Incremental GF(2) Gaussian-elimination decoder for one generation.
pub struct GenDecoder {
    k: usize,
    sym_len: usize,
    glen: u32,
    rows: Vec<Option<(u64, Vec<u8>)>>,
    rank: usize,
    received: u32,
    /// highest symbol index seen + 1: `received / span` measures the real loss rate no matter how
    /// stale the ack is when it reaches the sender
    span: u32,
    result: Option<Vec<u8>>,
}

impl GenDecoder {
    pub fn new(k: usize, sym_len: usize, glen: u32) -> Self {
        Self {
            k,
            sym_len,
            glen,
            rows: vec![None; k],
            rank: 0,
            received: 0,
            span: 0,
            result: None,
        }
    }

    pub fn span(&self) -> u32 {
        self.span
    }

    pub fn rank(&self) -> usize {
        self.rank
    }
    pub fn received(&self) -> u32 {
        self.received
    }
    pub fn is_done(&self) -> bool {
        self.result.is_some()
    }
    pub fn take_result(&mut self) -> Option<Vec<u8>> {
        self.result.take()
    }

    /// Adds one symbol; returns true when it was innovative (raised the rank).
    pub fn push(&mut self, gen: u32, idx: u32, sym: &[u8]) -> bool {
        if self.result.is_some() || sym.len() != self.sym_len {
            return false;
        }
        self.received = self.received.saturating_add(1);
        self.span = self.span.max(idx.saturating_add(1));
        let mut mask = symbol_mask(gen, idx, self.k);
        // Zero-alloc linear-independence pre-check before allocating or XORing payload.
        let mut probe_mask = mask;
        let mut has_pivot = false;
        while probe_mask != 0 {
            let p = probe_mask.trailing_zeros() as usize;
            if p >= self.k {
                break;
            }
            if let Some((pm, _)) = &self.rows[p] {
                probe_mask ^= *pm;
            } else {
                has_pivot = true;
                break;
            }
        }
        if !has_pivot {
            return false;
        }
        let mut data = sym.to_vec();
        while mask != 0 {
            let p = mask.trailing_zeros() as usize;
            match &self.rows[p] {
                Some((pm, pd)) => {
                    mask ^= *pm;
                    xor_into(&mut data, pd);
                }
                None => {
                    self.rows[p] = Some((mask, data));
                    self.rank += 1;
                    if self.rank == self.k {
                        self.solve();
                    }
                    return true;
                }
            }
        }
        false
    }

    fn solve(&mut self) {
        let k = self.k;
        let mut sol: Vec<Vec<u8>> = vec![Vec::new(); k];
        for p in (0..k).rev() {
            let Some((m, mut d)) = self.rows[p].take() else {
                return;
            };
            for q in (p + 1)..k {
                if (m >> q) & 1 == 1 {
                    xor_into(&mut d, &sol[q]);
                }
            }
            sol[p] = d;
        }
        let mut out: Vec<u8> = Vec::with_capacity(k * self.sym_len);
        for s in sol {
            out.extend_from_slice(&s);
        }
        out.truncate(self.glen as usize);
        self.result = Some(out);
    }
}

// ------------------------------------------------------------------------------------------
// Ack
// ------------------------------------------------------------------------------------------

/// Receiver feedback: everything below `next_gen` is delivered, `done_bmp` bit i says generation
/// `next_gen + i` is already decoded, `progress` lists up to 8 unfinished generations.
#[derive(Debug, PartialEq, Eq, Default, Clone)]
pub struct Ack {
    pub next_gen: u32,
    pub done_bmp: u64,
    /// `(gen, rank, received_symbols, span)`; span = highest symbol index seen + 1
    pub progress: Vec<(u32, u8, u16, u16)>,
}

impl Ack {
    pub fn encode(&self) -> Vec<u8> {
        let n = self.progress.len().min(ACK_ENTRIES);
        let mut o = Vec::with_capacity(14 + n * ACK_ENTRY_LEN);
        o.push(KIND_ACK);
        o.extend_from_slice(&self.next_gen.to_be_bytes());
        o.extend_from_slice(&self.done_bmp.to_be_bytes());
        o.push(n as u8);
        for (g, r, c, sp) in self.progress.iter().take(n) {
            o.extend_from_slice(&g.to_be_bytes());
            o.push(*r);
            o.extend_from_slice(&c.to_be_bytes());
            o.extend_from_slice(&sp.to_be_bytes());
        }
        o
    }

    pub fn decode(p: &[u8]) -> Option<Ack> {
        if p.len() < 14 || p[0] != KIND_ACK {
            return None;
        }
        let next_gen = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
        let done_bmp = u64::from_be_bytes([p[5], p[6], p[7], p[8], p[9], p[10], p[11], p[12]]);
        let n = p[13] as usize;
        if n > ACK_ENTRIES || p.len() != 14 + n * ACK_ENTRY_LEN {
            return None;
        }
        let mut progress = Vec::with_capacity(n);
        for i in 0..n {
            let o = 14 + i * ACK_ENTRY_LEN;
            progress.push((
                u32::from_be_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]]),
                p[o + 4],
                u16::from_be_bytes([p[o + 5], p[o + 6]]),
                u16::from_be_bytes([p[o + 7], p[o + 8]]),
            ));
        }
        Some(Ack {
            next_gen,
            done_bmp,
            progress,
        })
    }
}

// ------------------------------------------------------------------------------------------
// Sender
// ------------------------------------------------------------------------------------------

struct TxGen {
    enc: GenEncoder,
    next_idx: u32,
    last_sent_ms: u64,
    rounds: u32,
    peer_rank: u8,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SenderStats {
    pub data_packets: u64,
    pub source_symbols: u64,
    pub gens_done: u64,
    pub repair_rounds: u64,
}

pub struct Sender {
    sym_len: usize,
    gen_syms: usize,
    next_gen: u32,
    gens: BTreeMap<u32, TxGen>,
    pending: VecDeque<u8>,
    max_inflight: usize,
    rto_ms: u64,
    loss_est: f64,
    /// acks received since the estimate was last raised for a silent round
    acks_since_bump: u32,
    /// acks ever received: until the first one arrives only `SLOW_START_GENS` are in flight, so a
    /// wrong initial loss guess costs two generations of waste, not the whole window
    acks_total: u32,
    pub stats: SenderStats,
}

impl Sender {
    /// `sym_len`: payload bytes per packet; `gen_syms`: K per generation (1..=64);
    /// `rto_ms`: how long to wait for an ack before sending another repair round.
    pub fn new(sym_len: usize, gen_syms: usize, max_inflight: usize, rto_ms: u64) -> Self {
        Self {
            sym_len: sym_len.max(16),
            gen_syms: gen_syms.clamp(1, K_MAX),
            next_gen: 0,
            gens: BTreeMap::new(),
            pending: VecDeque::new(),
            max_inflight: max_inflight.max(1),
            rto_ms: rto_ms.max(10),
            loss_est: 0.10,
            acks_since_bump: 1,
            acks_total: 0,
            stats: SenderStats::default(),
        }
    }

    pub fn loss_estimate(&self) -> f64 {
        self.loss_est
    }
    pub fn set_rto_ms(&mut self, rto_ms: u64) {
        self.rto_ms = rto_ms.max(10);
    }
    pub fn push_data(&mut self, data: &[u8]) {
        self.pending.extend(data.iter().copied());
    }
    pub fn is_idle(&self) -> bool {
        self.pending.is_empty() && self.gens.is_empty()
    }
    pub fn backlog_bytes(&self) -> usize {
        self.pending.len()
    }
    /// True when a generation has needed so many repair rounds that the link looks dead.
    pub fn is_stalled(&self, max_rounds: u32) -> bool {
        self.gens.values().any(|g| g.rounds >= max_rounds)
    }

    /// How many symbols to send so that, at loss rate `q`, at least `need + 2` arrive with about
    /// 90 % probability (binomial normal approximation, z = 1.3). The +2 covers the GF(2) rank
    /// deficiency of a random code.
    fn send_count(need: usize, q: f64) -> u32 {
        let p = 1.0 - q.clamp(0.0, 0.92);
        let target = need as f64 + 2.0;
        let mut n = target / p;
        for _ in 0..4 {
            n = (target + 1.3 * (n * p * (1.0 - p)).sqrt()) / p;
        }
        n.ceil() as u32
    }

    /// Returns packets to transmit now. Call regularly (every few ms).
    pub fn poll(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let gen_bytes = self.gen_syms * self.sym_len;
        let window = if self.acks_total == 0 {
            self.max_inflight.min(SLOW_START_GENS)
        } else {
            self.max_inflight
        };
        while self.gens.len() < window && !self.pending.is_empty() {
            let take = self.pending.len().min(gen_bytes);
            let chunk: Vec<u8> = self.pending.drain(..take).collect();
            let Some(enc) = GenEncoder::new(self.next_gen, &chunk, self.sym_len) else {
                break;
            };
            let k = enc.k();
            let mut tg = TxGen {
                enc,
                next_idx: 0,
                last_sent_ms: now_ms,
                rounds: 0,
                peer_rank: 0,
            };
            let total = Self::send_count(k, self.loss_est).max(k as u32 + 1);
            for _ in 0..total {
                out.push(tg.enc.packet(tg.next_idx));
                tg.next_idx += 1;
            }
            self.stats.source_symbols += k as u64;
            self.gens.insert(self.next_gen, tg);
            self.next_gen = self.next_gen.wrapping_add(1);
        }
        let q = self.loss_est;
        let rto = self.rto_ms;
        let mut fired = false;
        for tg in self.gens.values_mut() {
            // exponential backoff per generation (x1, x2): a silent return path must not
            // turn into an ever faster repair storm
            let wait = rto << tg.rounds.min(1);
            if now_ms.saturating_sub(tg.last_sent_ms) < wait || tg.next_idx >= MAX_SYMBOLS_PER_GEN {
                continue;
            }
            let needed = (tg.enc.k()).saturating_sub(tg.peer_rank as usize).max(1);
            let n = Self::send_count(needed, q);
            for _ in 0..n {
                if tg.next_idx >= MAX_SYMBOLS_PER_GEN {
                    break;
                }
                out.push(tg.enc.packet(tg.next_idx));
                tg.next_idx += 1;
            }
            tg.last_sent_ms = now_ms;
            tg.rounds += 1;
            fired = true;
            self.stats.repair_rounds += 1;
        }
        if fired && self.acks_since_bump == 0 {
            // a whole round passed without any ack at all: the channel (or the return path) is
            // worse than we thought. Acks that do arrive carry real samples and take over.
            self.loss_est = (self.loss_est + 0.05).min(0.9);
        }
        if fired {
            self.acks_since_bump = 0;
        }
        self.stats.data_packets += out.len() as u64;
        out
    }

    /// Feed a decoded ack packet.
    pub fn on_ack(&mut self, ack: &Ack) {
        self.acks_since_bump = self.acks_since_bump.saturating_add(1);
        self.acks_total = self.acks_total.saturating_add(1);
        // 1. loss samples (also from generations that just finished)
        for &(g, rank, recv, span) in &ack.progress {
            if let Some(tg) = self.gens.get_mut(&g) {
                tg.peer_rank = tg.peer_rank.max(rank);
                if span >= 8 && recv > 0 {
                    let sample = (1.0 - (recv as f64 / span as f64)).clamp(0.0, 0.95);
                    self.loss_est = (0.5 * self.loss_est + 0.5 * sample).clamp(0.01, 0.9);
                }
            }
        }
        // 2. completed generations
        let done: Vec<u32> = self
            .gens
            .keys()
            .copied()
            .filter(|&g| {
                let d = g.wrapping_sub(ack.next_gen);
                if d >= 0x8000_0000 {
                    true // behind next_gen: delivered
                } else if d < 64 {
                    (ack.done_bmp >> d) & 1 == 1
                } else {
                    false
                }
            })
            .collect();
        for g in done {
            if let Some(tg) = self.gens.remove(&g) {
                self.stats.gens_done += 1;
                if tg.rounds == 0 {
                    // finished without extra rounds: we may be over-sending
                    self.loss_est = (self.loss_est * 0.8).max(0.01);
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------
// Receiver
// ------------------------------------------------------------------------------------------

pub struct Receiver {
    next_gen: u32,
    decoders: BTreeMap<u32, GenDecoder>,
    ready: BTreeMap<u32, Vec<u8>>,
    /// `(gen, k, received, span)` of the last few finished generations, repeated in every ack so a
    /// lost ack does not lose the loss measurement
    recent_done: VecDeque<(u32, u8, u16, u16)>,
    /// how many more acks to send before going quiet: every state change is announced
    /// `ACK_REPEATS` times so one lost ack does not make the sender repeat a whole round
    ack_repeats: u8,
}

impl Default for Receiver {
    fn default() -> Self {
        Self::new()
    }
}

impl Receiver {
    pub fn new() -> Self {
        Self {
            next_gen: 0,
            decoders: BTreeMap::new(),
            ready: BTreeMap::new(),
            recent_done: VecDeque::new(),
            ack_repeats: 0,
        }
    }

    /// True while an ack should still be sent (call `make_ack` every ~10-20 ms or so while true).
    pub fn ack_pending(&self) -> bool {
        self.ack_repeats > 0
    }

    /// Feed one data packet. Returns the in-order bytes that became deliverable (possibly empty).
    pub fn on_packet(&mut self, pkt: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let Some(dp) = parse_data(pkt) else {
            return out;
        };
        let d = dp.gen.wrapping_sub(self.next_gen);
        if d >= 0x8000_0000 {
            // already delivered: the sender missed our ack, tell it again
            self.ack_repeats = ACK_REPEATS;
            return out;
        }
        if d >= MAX_GEN_AHEAD || self.ready.contains_key(&dp.gen) {
            self.ack_repeats = ACK_REPEATS;
            return out;
        }
        let dec = self
            .decoders
            .entry(dp.gen)
            .or_insert_with(|| GenDecoder::new(dp.k, dp.sym.len(), dp.glen));
        // a packet that disagrees with the generation's shape is forged or corrupt
        if dec.k != dp.k || dec.sym_len != dp.sym.len() || dec.glen != dp.glen {
            return out;
        }
        dec.push(dp.gen, dp.idx, dp.sym);
        self.ack_repeats = ACK_REPEATS;
        if dec.is_done() {
            if let Some(mut dec) = self.decoders.remove(&dp.gen) {
                self.recent_done.push_back((
                    dp.gen,
                    dp.k as u8,
                    dec.received().min(u16::MAX as u32) as u16,
                    dec.span().min(u16::MAX as u32) as u16,
                ));
                while self.recent_done.len() > 4 {
                    self.recent_done.pop_front();
                }
                if let Some(bytes) = dec.take_result() {
                    self.ready.insert(dp.gen, bytes);
                }
            }
            while let Some(bytes) = self.ready.remove(&self.next_gen) {
                out.extend_from_slice(&bytes);
                self.next_gen = self.next_gen.wrapping_add(1);
            }
        }
        out
    }

    pub fn make_ack(&mut self) -> Ack {
        self.ack_repeats = self.ack_repeats.saturating_sub(1);
        let mut done_bmp = 0u64;
        for &g in self.ready.keys() {
            let d = g.wrapping_sub(self.next_gen);
            if d < 64 {
                done_bmp |= 1u64 << d;
            }
        }
        let mut progress: Vec<(u32, u8, u16, u16)> = self
            .decoders
            .iter()
            .take(ACK_ENTRIES - 4)
            .map(|(&g, d)| {
                (
                    g,
                    d.rank().min(255) as u8,
                    d.received().min(u16::MAX as u32) as u16,
                    d.span().min(u16::MAX as u32) as u16,
                )
            })
            .collect();
        for &(g, k, r, sp) in &self.recent_done {
            progress.push((g, k, r, sp));
        }
        Ack {
            next_gen: self.next_gen,
            done_bmp,
            progress,
        }
    }
}

// ------------------------------------------------------------------------------------------
// Tests (include a lossy-channel simulation with ack loss and bursty fading)
// ------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn f(&mut self) -> f64 {
            (self.next() >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    /// Two-state (Gilbert-Elliott) loss channel; `p_bad_loss` in bad state, 0 in good state.
    struct Chan {
        bad: bool,
        p_gb: f64,
        p_bg: f64,
        p_bad_loss: f64,
        p_good_loss: f64,
    }
    impl Chan {
        fn bernoulli(p: f64) -> Self {
            Chan {
                bad: false,
                p_gb: 0.0,
                p_bg: 1.0,
                p_bad_loss: p,
                p_good_loss: p,
            }
        }
        fn lose(&mut self, r: &mut Rng) -> bool {
            if self.bad {
                if r.f() < self.p_bg {
                    self.bad = false;
                }
            } else if r.f() < self.p_gb {
                self.bad = true;
            }
            r.f()
                < if self.bad {
                    self.p_bad_loss
                } else {
                    self.p_good_loss
                }
        }
    }

    fn payload(n: usize, seed: u64) -> Vec<u8> {
        let mut r = Rng(seed);
        (0..n).map(|_| (r.next() & 0xFF) as u8).collect()
    }

    /// Runs a transfer; returns (delivered ok, data packets sent, source symbols, sim ms).
    fn run(
        data: &[u8],
        fwd: &mut Chan,
        rev: &mut Chan,
        one_way_ms: u64,
        seed: u64,
    ) -> (bool, u64, u64, u64) {
        let mut rng = Rng(seed);
        let mut tx = Sender::new(1100, 32, 8, 2 * one_way_ms + 120);
        let mut rx = Receiver::new();
        tx.push_data(data);
        let mut got: Vec<u8> = Vec::new();
        let mut to_rx: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
        let mut to_tx: VecDeque<(u64, Ack)> = VecDeque::new();
        let mut now = 0u64;
        let mut last_ack = 0u64;
        while now < 600_000 {
            for p in tx.poll(now) {
                if !fwd.lose(&mut rng) {
                    to_rx.push_back((now + one_way_ms, p));
                }
            }
            while to_rx.front().map_or(false, |(t, _)| *t <= now) {
                let (_, p) = to_rx.pop_front().unwrap();
                got.extend(rx.on_packet(&p));
            }
            if rx.ack_pending() && now - last_ack >= 20 {
                last_ack = now;
                let a = rx.make_ack();
                // exercise the wire codec too
                let a = Ack::decode(&a.encode()).unwrap();
                if !rev.lose(&mut rng) {
                    to_tx.push_back((now + one_way_ms, a));
                }
            }
            while to_tx.front().map_or(false, |(t, _)| *t <= now) {
                let (_, a) = to_tx.pop_front().unwrap();
                tx.on_ack(&a);
            }
            if got.len() == data.len() && tx.is_idle() {
                break;
            }
            now += 5;
        }
        (
            got == data,
            tx.stats.data_packets,
            tx.stats.source_symbols,
            now,
        )
    }

    #[test]
    fn decoder_needs_about_k_symbols_for_any_subset() {
        let data = payload(32 * 500 - 17, 1);
        let enc = GenEncoder::new(7, &data, 500).unwrap();
        let k = enc.k();
        assert_eq!(k, 32);
        // pure-repair decode: skip every systematic symbol
        let mut over = Vec::new();
        for trial in 0..200u32 {
            let mut dec = GenDecoder::new(k, 500, data.len() as u32);
            let mut used = 0;
            let mut idx = k as u32 + trial * 7919 % 1000;
            while !dec.is_done() {
                dec.push(7, idx, &enc.symbol(idx));
                idx += 1;
                used += 1;
                assert!(used < 200, "decoder never finished");
            }
            assert_eq!(dec.take_result().unwrap(), data);
            over.push(used - k);
        }
        let mean = over.iter().sum::<usize>() as f64 / over.len() as f64;
        let worst = *over.iter().max().unwrap();
        assert!(mean < 3.5, "mean overhead {mean}");
        assert!(worst <= 14, "worst overhead {worst}");
    }

    #[test]
    fn clean_link_systematic_symbols_decode_without_repair() {
        let data = payload(10 * 300, 2);
        let enc = GenEncoder::new(0, &data, 300).unwrap();
        let mut dec = GenDecoder::new(10, 300, data.len() as u32);
        for i in (0..10u32).rev() {
            dec.push(0, i, &enc.symbol(i));
        }
        assert_eq!(dec.take_result().unwrap(), data);
    }

    #[test]
    fn short_and_tiny_generations() {
        for len in [1usize, 2, 299, 300, 301, 4000] {
            let data = payload(len, len as u64);
            let enc = GenEncoder::new(3, &data, 300).unwrap();
            let mut dec = GenDecoder::new(enc.k(), 300, len as u32);
            let mut i = 0u32;
            // drop every systematic symbol with an even index to force mixed decoding
            while !dec.is_done() {
                if (i as usize) >= enc.k() || i % 2 == 1 {
                    dec.push(3, i, &enc.symbol(i));
                }
                i += 1;
                assert!(i < 500);
            }
            assert_eq!(dec.take_result().unwrap(), data, "len {len}");
        }
        assert!(GenEncoder::new(0, &[], 300).is_none());
        assert!(GenEncoder::new(0, &vec![0u8; 64 * 300 + 1], 300).is_none());
    }

    #[test]
    fn packet_parsing_rejects_garbage() {
        let enc = GenEncoder::new(9, &payload(900, 3), 300).unwrap();
        let p = enc.packet(1);
        assert!(parse_data(&p).is_some());
        assert!(parse_data(&p[..DATA_HDR_LEN]).is_none());
        let mut bad = p.clone();
        bad[7] = 0; // k = 0
        assert!(parse_data(&bad).is_none());
        let mut bad = p.clone();
        bad[7] = 65; // k > 64
        assert!(parse_data(&bad).is_none());
        let mut bad = p.clone();
        bad[8..12].copy_from_slice(&9_999_999u32.to_be_bytes()); // glen inconsistent
        assert!(parse_data(&bad).is_none());
        let mut bad = p;
        bad[0] = 0x00;
        assert!(parse_data(&bad).is_none());
        assert!(Ack::decode(&[KIND_ACK, 0, 0]).is_none());
    }

    #[test]
    fn ack_roundtrip() {
        let a = Ack {
            next_gen: 5,
            done_bmp: 0b1010,
            progress: vec![(6, 20, 25, 50), (8, 3, 4, 9)],
        };
        assert_eq!(Ack::decode(&a.encode()).unwrap(), a);
    }

    #[test]
    fn forged_shape_mismatch_cannot_poison_a_generation() {
        let data = payload(3 * 300, 4);
        let enc = GenEncoder::new(0, &data, 300).unwrap();
        let mut rx = Receiver::new();
        assert!(rx.on_packet(&enc.packet(3)).is_empty());
        // same generation, different glen/k: ignored
        let other = GenEncoder::new(0, &payload(300, 5), 300).unwrap();
        assert!(rx.on_packet(&other.packet(0)).is_empty());
        let mut out = Vec::new();
        for i in [0u32, 1, 2, 4, 5, 6, 7, 8] {
            out.extend(rx.on_packet(&enc.packet(i)));
            if !out.is_empty() {
                break;
            }
        }
        assert_eq!(out, data);
    }

    #[test]
    fn transfer_is_exact_on_clean_link_with_small_overhead() {
        let data = payload(300_000, 10);
        let (ok, sent, src, _) = run(
            &data,
            &mut Chan::bernoulli(0.0),
            &mut Chan::bernoulli(0.0),
            40,
            1,
        );
        assert!(ok);
        let ratio = sent as f64 / src as f64;
        assert!(ratio < 1.25, "clean-link overhead {ratio}");
    }

    #[test]
    fn transfer_survives_50_percent_loss_both_ways() {
        let mut ratios = Vec::new();
        for seed in 1..=8u64 {
            let data = payload(400_000, 100 + seed);
            let (ok, sent, src, ms) = run(
                &data,
                &mut Chan::bernoulli(0.5),
                &mut Chan::bernoulli(0.5),
                100,
                seed,
            );
            assert!(
                ok,
                "seed {seed}: data corrupted or incomplete after {ms} ms"
            );
            ratios.push(sent as f64 / src as f64);
        }
        let mean = ratios.iter().sum::<f64>() / ratios.len() as f64;
        let worst = ratios.iter().cloned().fold(0.0, f64::max);
        // ideal is 1/(1-0.5) = 2.0
        assert!(
            mean < 3.2 && worst < 4.5,
            "50% loss overhead mean {mean:.2} worst {worst:.2}"
        );
        eprintln!("[fountain] 50% loss both ways: overhead mean {mean:.2}x worst {worst:.2}x (ideal 2.00x)");
    }

    #[test]
    fn transfer_survives_75_percent_loss_and_90_percent_ack_loss() {
        let data = payload(100_000, 12);
        let (ok, sent, src, ms) = run(
            &data,
            &mut Chan::bernoulli(0.75),
            &mut Chan::bernoulli(0.9),
            150,
            3,
        );
        assert!(ok, "failed after {ms} ms");
        eprintln!(
            "[fountain] 75% loss/90% ack loss: overhead {:.2}x, {ms} ms",
            sent as f64 / src as f64
        );
    }

    #[test]
    fn transfer_survives_bursty_fading() {
        let data = payload(300_000, 13);
        // ~25 % of the time in a deep fade that drops 95 % of the packets
        let mut fwd = Chan {
            bad: false,
            p_gb: 0.02,
            p_bg: 0.06,
            p_bad_loss: 0.95,
            p_good_loss: 0.02,
        };
        let mut rev = Chan {
            bad: false,
            p_gb: 0.02,
            p_bg: 0.06,
            p_bad_loss: 0.95,
            p_good_loss: 0.02,
        };
        let (ok, sent, src, ms) = run(&data, &mut fwd, &mut rev, 120, 4);
        assert!(ok, "failed after {ms} ms");
        eprintln!(
            "[fountain] bursty fade: overhead {:.2}x, {ms} ms",
            sent as f64 / src as f64
        );
    }

    #[test]
    fn replayed_and_old_packets_are_harmless() {
        let data = payload(2000, 14);
        let mut tx = Sender::new(1100, 32, 4, 100);
        let mut rx = Receiver::new();
        tx.push_data(&data);
        let pkts = tx.poll(0);
        let mut got = Vec::new();
        for p in &pkts {
            got.extend(rx.on_packet(p));
        }
        assert_eq!(got, data);
        for p in &pkts {
            assert!(rx.on_packet(p).is_empty()); // replay of a delivered generation
        }
        assert!(rx.ack_pending());
        let a = rx.make_ack();
        assert_eq!(a.next_gen, 1);
        tx.on_ack(&a);
        assert!(tx.is_idle());
    }
}
