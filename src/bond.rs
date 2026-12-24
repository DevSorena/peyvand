//! Multipath link bonding core (design idea #4) - **building blocks only, not wired into `mux`**.
//!
//! Bonding sends one stream's data over several carriers at once (like MPTCP) instead of picking
//! one (`race` / `failover`). That needs a protocol change - a capability bit in the handshake and
//! a sequence number in every bonded frame - which cannot be shipped safely without a compiler and
//! two-ended integration tests. What *is* self-contained, and is the hard part to get right, lives
//! here with full unit tests:
//!
//! * [`Scheduler`] - picks the carrier for the next frame: smooth weighted round-robin (the nginx
//!   algorithm) where the weights are the measured throughput of each path (EWMA), with a floor
//!   so a slow path keeps being probed, or fixed weights for the simple `dual` 50/50 mode.
//! * [`Reorder`] - the receiver's re-ordering buffer: releases frames strictly in sequence order,
//!   drops duplicates (the same frame arriving on two paths), and reports when a gap has stayed
//!   open too long so the caller can resynchronise or drop the path.
//! * [`BondFrame`] - the 9-byte header (sequence number + path id) a bonded frame would carry.
//!
//! Integration plan: negotiate the capability in `mux` open, prefix each outgoing mux frame with
//! `BondFrame`, feed incoming frames through `Reorder`, and let `carrier_swap` own path lifetime.
//!
//! `PEYVAND_BOND_MODE=off|dual|auto` is parsed by [`mode_from_env`] for that integration.

use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BondMode {
    Off,
    /// Two paths, fixed split (default 50/50).
    Dual,
    /// Weights follow measured throughput.
    Auto,
}

pub fn parse_mode(s: &str) -> BondMode {
    match s.trim().to_ascii_lowercase().as_str() {
        "dual" | "2" => BondMode::Dual,
        "auto" | "on" | "1" => BondMode::Auto,
        _ => BondMode::Off,
    }
}

pub fn mode_from_env() -> BondMode {
    parse_mode(&std::env::var("PEYVAND_BOND_MODE").unwrap_or_default())
}

// ---------------------------------------------------------------------------------------------
// Scheduler
// ---------------------------------------------------------------------------------------------

/// A path never gets less than this share of the total weight, so its throughput estimate can
/// recover after a bad period (it is probed continuously).
const MIN_SHARE: f64 = 0.08;
const EWMA_ALPHA: f64 = 0.2;

#[derive(Debug)]
pub struct Scheduler {
    mode: BondMode,
    /// Measured throughput per path, bytes/second (EWMA).
    throughput: Vec<f64>,
    /// Fixed weights for `Dual`.
    fixed: Vec<f64>,
    current: Vec<f64>,
    alive: Vec<bool>,
}

impl Scheduler {
    /// `paths` carriers (1..=8). `Dual` uses `fixed` weights (default equal).
    pub fn new(mode: BondMode, paths: usize, fixed: Option<Vec<f64>>) -> Self {
        let n = paths.clamp(1, 8);
        let mut fx = fixed.unwrap_or_else(|| vec![1.0; n]);
        fx.resize(n, 1.0);
        for w in fx.iter_mut() {
            if !w.is_finite() || *w <= 0.0 {
                *w = 1.0;
            }
        }
        Self {
            mode,
            throughput: vec![1.0; n],
            fixed: fx,
            current: vec![0.0; n],
            alive: vec![true; n],
        }
    }

    pub fn paths(&self) -> usize {
        self.throughput.len()
    }

    pub fn set_alive(&mut self, path: usize, alive: bool) {
        if let Some(a) = self.alive.get_mut(path) {
            *a = alive;
        }
    }

    /// Feeds one measurement: `bytes` were acknowledged/delivered on `path` over `dt`.
    pub fn observe(&mut self, path: usize, bytes: u64, dt: Duration) {
        let secs = dt.as_secs_f64();
        if secs <= 0.0 {
            return;
        }
        if let Some(t) = self.throughput.get_mut(path) {
            let sample = bytes as f64 / secs;
            *t += EWMA_ALPHA * (sample - *t);
            if *t < 1.0 {
                *t = 1.0;
            }
        }
    }

    /// Latency- and loss-aware measurement so a slow or lossy bonded path does not stall `Reorder`.
    pub fn observe_quality(
        &mut self,
        path: usize,
        bytes: u64,
        dt: Duration,
        rtt_ms: f64,
        loss_frac: f64,
    ) {
        let secs = dt.as_secs_f64();
        if !secs.is_finite() || secs <= 0.0 {
            return;
        }
        let loss = if loss_frac.is_finite() {
            loss_frac.clamp(0.0, 0.98)
        } else {
            0.98
        };
        let rtt = if rtt_ms.is_finite() && rtt_ms > 0.0 {
            rtt_ms.clamp(1.0, 10_000.0)
        } else {
            500.0
        };
        let quality_scale = (1.0 - loss).powi(2) * (80.0 / (rtt + 80.0));
        if let Some(t) = self.throughput.get_mut(path) {
            let sample = (bytes as f64 / secs) * quality_scale;
            if sample.is_finite() {
                *t += EWMA_ALPHA * (sample - *t);
                if !t.is_finite() || *t < 1.0 {
                    *t = 1.0;
                }
            }
        }
    }

    fn weights(&self) -> Vec<f64> {
        let raw: Vec<f64> = match self.mode {
            BondMode::Auto => self.throughput.clone(),
            _ => self.fixed.clone(),
        };
        let live_sum: f64 = raw
            .iter()
            .zip(&self.alive)
            .filter(|(_, a)| **a)
            .map(|(w, _)| *w)
            .sum();
        if live_sum <= 0.0 {
            return vec![0.0; raw.len()];
        }
        let floor = if self.mode == BondMode::Auto {
            MIN_SHARE * live_sum
        } else {
            0.0
        };
        raw.iter()
            .zip(&self.alive)
            .map(|(w, a)| if *a { w.max(floor) } else { 0.0 })
            .collect()
    }

    /// Path for the next frame (smooth weighted round-robin). Returns `None` when no path is alive.
    pub fn pick(&mut self) -> Option<usize> {
        if self.mode == BondMode::Off {
            return self.alive.iter().position(|a| *a);
        }
        let w = self.weights();
        let total: f64 = w.iter().sum();
        if total <= 0.0 {
            return None;
        }
        let mut best: Option<usize> = None;
        for (i, wi) in w.iter().enumerate() {
            if *wi <= 0.0 {
                continue;
            }
            self.current[i] += wi;
            if best.map_or(true, |b| self.current[i] > self.current[b]) {
                best = Some(i);
            }
        }
        let b = best?;
        self.current[b] -= total;
        Some(b)
    }
}

// ---------------------------------------------------------------------------------------------
// Re-ordering buffer
// ---------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum PushError {
    /// More than `max_pending` frames are waiting behind a missing one: resync or drop the path.
    GapTooLarge { expected: u64 },
}

#[derive(Debug)]
pub struct Reorder<T> {
    next: u64,
    pending: BTreeMap<u64, T>,
    max_pending: usize,
    duplicates: u64,
}

impl<T> Reorder<T> {
    pub fn new(max_pending: usize) -> Self {
        Self {
            next: 0,
            pending: BTreeMap::new(),
            max_pending: max_pending.max(1),
            duplicates: 0,
        }
    }

    pub fn expected(&self) -> u64 {
        self.next
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Accepts frame `seq`; returns every frame that is now deliverable, in order.
    pub fn push(&mut self, seq: u64, item: T) -> Result<Vec<T>, PushError> {
        if seq < self.next || self.pending.contains_key(&seq) {
            self.duplicates += 1;
            return Ok(Vec::new());
        }
        if seq != self.next && self.pending.len() >= self.max_pending {
            return Err(PushError::GapTooLarge {
                expected: self.next,
            });
        }
        self.pending.insert(seq, item);
        let mut out = Vec::new();
        while let Some(v) = self.pending.remove(&self.next) {
            out.push(v);
            self.next += 1;
        }
        Ok(out)
    }

    /// Gives up on the missing frame(s): jumps to the oldest pending frame and delivers from
    /// there. Use after a gap timeout when the loss is acceptable (the stream layer retransmits).
    pub fn skip_gap(&mut self) -> Vec<T> {
        let Some((&first, _)) = self.pending.iter().next() else {
            return Vec::new();
        };
        self.next = first;
        let mut out = Vec::new();
        while let Some(v) = self.pending.remove(&self.next) {
            out.push(v);
            self.next += 1;
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Frame header
// ---------------------------------------------------------------------------------------------

pub const BOND_HEADER_LEN: usize = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BondFrame {
    pub seq: u64,
    pub path: u8,
}

impl BondFrame {
    pub fn encode(&self) -> [u8; BOND_HEADER_LEN] {
        let mut b = [0u8; BOND_HEADER_LEN];
        b[..8].copy_from_slice(&self.seq.to_be_bytes());
        b[8] = self.path;
        b
    }

    pub fn decode(b: &[u8]) -> Option<(BondFrame, &[u8])> {
        if b.len() < BOND_HEADER_LEN {
            return None;
        }
        let mut s = [0u8; 8];
        s.copy_from_slice(&b[..8]);
        Some((
            BondFrame {
                seq: u64::from_be_bytes(s),
                path: b[8],
            },
            &b[BOND_HEADER_LEN..],
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(s: &mut Scheduler, n: usize) -> Vec<usize> {
        let mut c = vec![0usize; s.paths()];
        for _ in 0..n {
            c[s.pick().unwrap()] += 1;
        }
        c
    }

    #[test]
    fn dual_mode_splits_evenly_or_by_configured_weights() {
        let mut s = Scheduler::new(BondMode::Dual, 2, None);
        assert_eq!(share(&mut s, 1000), vec![500, 500]);
        let mut s = Scheduler::new(BondMode::Dual, 2, Some(vec![3.0, 1.0]));
        assert_eq!(share(&mut s, 1000), vec![750, 250]);
    }

    #[test]
    fn auto_mode_follows_measured_throughput_but_keeps_probing_slow_paths() {
        let mut s = Scheduler::new(BondMode::Auto, 2, None);
        for _ in 0..60 {
            s.observe(0, 3_000_000, Duration::from_secs(1)); // 3 MB/s
            s.observe(1, 1_000_000, Duration::from_secs(1)); // 1 MB/s
        }
        let c = share(&mut s, 4000);
        let r = c[0] as f64 / c[1] as f64;
        assert!((2.7..3.3).contains(&r), "ratio {r} counts {c:?}");
        // a collapsed path still gets its floor share
        for _ in 0..200 {
            s.observe(1, 1, Duration::from_secs(1));
        }
        let c = share(&mut s, 4000);
        assert!(c[1] >= (4000.0 * MIN_SHARE * 0.8) as usize, "{c:?}");
    }

    #[test]
    fn dead_paths_are_skipped_and_all_dead_yields_none() {
        let mut s = Scheduler::new(BondMode::Auto, 3, None);
        s.set_alive(1, false);
        let c = share(&mut s, 300);
        assert_eq!(c[1], 0);
        assert!(c[0] > 0 && c[2] > 0);
        s.set_alive(0, false);
        s.set_alive(2, false);
        assert!(s.pick().is_none());
        let mut off = Scheduler::new(BondMode::Off, 2, None);
        off.set_alive(0, false);
        assert_eq!(off.pick(), Some(1));
    }

    #[test]
    fn reorder_delivers_in_order_and_drops_duplicates() {
        let mut r = Reorder::new(16);
        assert_eq!(r.push(1, "b").unwrap(), Vec::<&str>::new());
        assert_eq!(r.push(2, "c").unwrap(), Vec::<&str>::new());
        assert_eq!(r.push(0, "a").unwrap(), vec!["a", "b", "c"]);
        assert_eq!(r.expected(), 3);
        // the same frame arriving on the second path is ignored
        assert!(r.push(1, "b").unwrap().is_empty());
        assert!(r.push(3, "d").unwrap().len() == 1);
        assert!(r.push(3, "d").unwrap().is_empty());
        assert_eq!(r.duplicates(), 2);
    }

    #[test]
    fn reorder_reports_a_gap_that_stays_open_and_can_skip_it() {
        let mut r = Reorder::new(3);
        for s in 1..=3u64 {
            assert!(r.push(s, s).unwrap().is_empty());
        }
        assert_eq!(r.push(4, 4), Err(PushError::GapTooLarge { expected: 0 }));
        assert_eq!(r.skip_gap(), vec![1, 2, 3]);
        assert_eq!(r.expected(), 4);
        assert_eq!(r.push(4, 4).unwrap(), vec![4]);
    }

    #[test]
    fn frame_header_roundtrip_and_short_input() {
        let f = BondFrame {
            seq: 0x0102_0304_0506_0708,
            path: 7,
        };
        let mut buf = f.encode().to_vec();
        buf.extend_from_slice(b"payload");
        let (g, rest) = BondFrame::decode(&buf).unwrap();
        assert_eq!(g, f);
        assert_eq!(rest, b"payload");
        assert!(BondFrame::decode(&buf[..8]).is_none());
        assert_eq!(parse_mode("DUAL"), BondMode::Dual);
        assert_eq!(parse_mode("auto"), BondMode::Auto);
        assert_eq!(parse_mode("whatever"), BondMode::Off);
    }

    #[test]
    fn observe_quality_penalizes_high_rtt_and_lossy_path() {
        let mut sch = Scheduler::new(BondMode::Auto, 2, None);
        for _ in 0..10 {
            sch.observe_quality(0, 100_000, Duration::from_secs(1), 40.0, 0.01);
            sch.observe_quality(1, 100_000, Duration::from_secs(1), 600.0, 0.45);
        }
        let mut counts = [0u32; 2];
        for _ in 0..100 {
            counts[sch.pick().unwrap()] += 1;
        }
        assert!(
            counts[0] > counts[1] * 3,
            "clean low-RTT path must dominate: {counts:?}"
        );
    }
}
