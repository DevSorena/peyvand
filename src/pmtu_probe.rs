//! Active path-MTU probing with black-hole recovery (std only).
//!
//! `censor.rs` can *detect* a PMTU black hole after the fact; this prober *finds* the largest
//! payload that really crosses the path and keeps it current. Many filtering middleboxes drop
//! fragments or any packet above some size silently (no ICMP "frag needed"), so the classic
//! discovery never works and a fixed 1100-byte shard can be a permanent black hole.
//!
//! The caller owns the sockets: it asks `next_probe`, sends a padded probe of that many payload
//! bytes, and reports `on_result(size, answered, now)` (a missing answer after its own timeout is
//! `answered = false`). The prober
//! * binary-searches `[floor, ceil]`, retrying each size `retries` times before calling it too big
//!   (random loss must not be mistaken for an MTU limit);
//! * never settles on a size it has not seen cross the path;
//! * re-opens the search upward every `reprobe_ms` (paths improve, e.g. after a failover);
//! * on data-plane evidence (`on_blackhole`) falls back below the current size immediately.

#[derive(Debug, Clone)]
pub struct PmtuProber {
    floor: usize,
    ceil: usize,
    /// largest size seen to cross (always safe to use)
    lo: usize,
    /// smallest size believed too big (exclusive upper bound of the search)
    hi: usize,
    tol: usize,
    retries: u8,
    fails_at_probe: u8,
    outstanding: Option<usize>,
    settled_at_ms: Option<u64>,
    reprobe_ms: u64,
}

impl PmtuProber {
    /// `floor` must be a size that always works (e.g. 512), `ceil` the largest worth trying.
    pub fn new(floor: usize, ceil: usize) -> Self {
        let floor = floor.max(64);
        let ceil = ceil.max(floor);
        Self {
            floor,
            ceil,
            lo: floor,
            hi: ceil + 1,
            tol: 8,
            retries: 3,
            fails_at_probe: 0,
            outstanding: None,
            settled_at_ms: None,
            reprobe_ms: 10 * 60 * 1000,
        }
    }

    pub fn with_retries(mut self, retries: u8) -> Self {
        self.retries = retries.max(1);
        self
    }

    /// Payload size that is safe to use right now.
    pub fn current(&self) -> usize {
        self.lo
    }

    pub fn is_settled(&self) -> bool {
        self.hi.saturating_sub(self.lo) <= self.tol
    }

    /// Size to probe now, or `None` (probe in flight, settled, or not yet due for a re-probe).
    pub fn next_probe(&mut self, now_ms: u64) -> Option<usize> {
        if self.outstanding.is_some() {
            return None;
        }
        if self.is_settled() {
            match self.settled_at_ms {
                Some(t) if now_ms.saturating_sub(t) >= self.reprobe_ms => {
                    self.hi = self.ceil + 1;
                    self.settled_at_ms = None;
                    self.fails_at_probe = 0;
                    if self.is_settled() {
                        // already at the ceiling: nothing above to try
                        self.settled_at_ms = Some(now_ms);
                        return None;
                    }
                }
                None => {
                    self.settled_at_ms = Some(now_ms);
                    return None;
                }
                _ => return None,
            }
        }
        let size = self.lo + (self.hi - self.lo) / 2;
        let size = size.clamp(self.lo + 1, self.hi - 1);
        self.outstanding = Some(size);
        Some(size)
    }

    pub fn on_result(&mut self, size: usize, answered: bool, now_ms: u64) {
        if self.outstanding != Some(size) {
            return;
        }
        self.outstanding = None;
        if answered {
            self.lo = self.lo.max(size);
            self.fails_at_probe = 0;
        } else {
            self.fails_at_probe += 1;
            if self.fails_at_probe >= self.retries {
                self.hi = self.hi.min(size);
                self.fails_at_probe = 0;
            }
        }
        if self.is_settled() {
            self.settled_at_ms = Some(now_ms);
        }
    }

    /// Data-plane evidence of a black hole (several large packets lost while small ones pass):
    /// drop back immediately and search again below the current size.
    pub fn on_blackhole(&mut self, now_ms: u64) {
        let was = self.lo;
        self.hi = was.max(self.floor + 1);
        self.lo = self.floor;
        self.outstanding = None;
        self.fails_at_probe = 0;
        self.settled_at_ms = if self.is_settled() {
            Some(now_ms)
        } else {
            None
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn f(&mut self) -> f64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    fn converge(p: &mut PmtuProber, true_mtu: usize, loss: f64, seed: u64, now: &mut u64) -> usize {
        let mut r = Rng(seed);
        let mut probes = 0;
        while let Some(sz) = p.next_probe(*now) {
            let ok = sz <= true_mtu && r.f() >= loss;
            p.on_result(sz, ok, *now);
            *now += 300;
            probes += 1;
            assert!(probes < 400, "does not converge");
        }
        probes
    }

    #[test]
    fn converges_to_the_true_mtu_without_loss() {
        for mtu in [512usize, 600, 1000, 1200, 1280, 1399, 1400] {
            let mut p = PmtuProber::new(512, 1400);
            let mut now = 0;
            let probes = converge(&mut p, mtu, 0.0, 1, &mut now);
            assert!(p.current() <= mtu, "mtu {mtu}: {}", p.current());
            assert!(
                mtu - p.current() <= 8,
                "mtu {mtu}: settled at {}",
                p.current()
            );
            assert!(probes <= 4 * 12, "probes {probes}");
        }
    }

    #[test]
    fn never_exceeds_the_true_mtu_even_with_random_loss() {
        for seed in 0..40u64 {
            let mut p = PmtuProber::new(512, 1400);
            let mut now = 0;
            converge(&mut p, 1180, 0.25, seed, &mut now);
            assert!(p.current() <= 1180, "seed {seed}: {}", p.current());
        }
    }

    #[test]
    fn random_loss_alone_does_not_shrink_the_result_much() {
        let mut sum = 0usize;
        for seed in 0..40u64 {
            let mut p = PmtuProber::new(512, 1400).with_retries(4);
            let mut now = 0;
            converge(&mut p, 1300, 0.2, seed, &mut now);
            sum += p.current();
        }
        let mean = sum as f64 / 40.0;
        assert!(mean > 1240.0, "mean {mean}");
    }

    #[test]
    fn reprobes_upward_when_the_path_improves() {
        let mut p = PmtuProber::new(512, 1400);
        let mut now = 0;
        converge(&mut p, 900, 0.0, 2, &mut now);
        assert!(p.current() >= 892 && p.current() <= 900);
        assert!(p.next_probe(now + 1000).is_none()); // settled, not due
        now += 11 * 60 * 1000;
        converge(&mut p, 1400, 0.0, 3, &mut now);
        assert!(p.current() >= 1392);
    }

    #[test]
    fn blackhole_evidence_falls_back_and_searches_below() {
        let mut p = PmtuProber::new(512, 1400);
        let mut now = 0;
        converge(&mut p, 1400, 0.0, 4, &mut now);
        assert!(p.current() >= 1392);
        p.on_blackhole(now);
        assert_eq!(p.current(), 512);
        converge(&mut p, 1100, 0.0, 5, &mut now);
        assert!(p.current() <= 1100 && p.current() >= 1092);
    }

    #[test]
    fn stale_results_are_ignored() {
        let mut p = PmtuProber::new(512, 1400);
        let s = p.next_probe(0).unwrap();
        p.on_result(s + 1, true, 1);
        assert_eq!(p.current(), 512);
        assert!(p.next_probe(2).is_none()); // still outstanding
        p.on_result(s, true, 3);
        assert_eq!(p.current(), s);
    }

    #[test]
    fn degenerate_ranges_do_not_panic() {
        let mut p = PmtuProber::new(1400, 1400);
        let mut now = 0;
        assert!(p.next_probe(now).is_none());
        assert_eq!(p.current(), 1400);
        now += 20 * 60 * 1000;
        assert!(p.next_probe(now).is_none());
        let mut q = PmtuProber::new(100, 50); // ceil below floor
        assert_eq!(q.current(), 100);
        assert!(q.next_probe(0).is_none());
    }
}
