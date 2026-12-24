//! RTT / RTO estimator with tail-loss-probe and hedge timers (std only).
//!
//! Fixed timers are the wrong tool on a link whose RTT swings from 40 ms to 3 s: too short and
//! every retransmit is spurious (wasted bandwidth that a throttled link does not have), too long
//! and each loss stalls the tunnel. This follows RFC 6298 (SRTT/RTTVAR, exponential backoff) and
//! adds two timers a loss-heavy tunnel needs:
//!
//! * `tlp_ms`: tail-loss probe. When the *last* packets of a burst are lost there is nothing behind
//!   them to trigger a fast retransmit, so one probe is sent after ~2 SRTT, long before the RTO.
//! * `hedge_ms`: when a second path exists, duplicate a still-unacked packet on it after about the
//!   95th percentile of the RTT instead of waiting for loss to be declared.
//!
//! Karn's rule applies: feed only samples from packets that were never retransmitted.

#[derive(Debug, Clone)]
pub struct RttEstimator {
    srtt: Option<f64>,
    rttvar: f64,
    min_rtt: f64,
    rto_min: f64,
    rto_max: f64,
    backoff: u32,
}

impl RttEstimator {
    pub fn new(rto_min_ms: u64, rto_max_ms: u64) -> Self {
        let lo = rto_min_ms.max(10) as f64;
        Self {
            srtt: None,
            rttvar: 0.0,
            min_rtt: f64::INFINITY,
            rto_min: lo,
            rto_max: (rto_max_ms as f64).max(lo),
            backoff: 0,
        }
    }

    /// One clean RTT sample in milliseconds. Non-finite or non-positive samples are ignored (a
    /// clock step must not poison the estimator).
    pub fn on_sample(&mut self, rtt_ms: f64) {
        if !rtt_ms.is_finite() || rtt_ms <= 0.0 {
            return;
        }
        let rtt = rtt_ms.min(60_000.0);
        self.min_rtt = self.min_rtt.min(rtt);
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2.0;
            }
            Some(s) => {
                self.rttvar = 0.75 * self.rttvar + 0.25 * (s - rtt).abs();
                self.srtt = Some(0.875 * s + 0.125 * rtt);
            }
        }
        self.backoff = 0;
    }

    pub fn srtt_ms(&self) -> Option<f64> {
        self.srtt
    }

    pub fn min_rtt_ms(&self) -> Option<f64> {
        self.min_rtt.is_finite().then_some(self.min_rtt)
    }

    /// Retransmission timeout, with backoff applied.
    pub fn rto_ms(&self) -> u64 {
        let base = match self.srtt {
            Some(s) => s + (4.0 * self.rttvar).max(10.0),
            None => 1000.0,
        };
        let scaled = base * (1u64 << self.backoff.min(6)) as f64;
        scaled.clamp(self.rto_min, self.rto_max) as u64
    }

    /// The timer fired without an ack: double the next RTO (up to 64x).
    pub fn on_timeout(&mut self) {
        self.backoff = (self.backoff + 1).min(6);
    }

    /// Tail-loss probe delay: about 2 SRTT (never above the RTO, never below the floor).
    pub fn tlp_ms(&self) -> u64 {
        let rto = self.rto_ms() as f64;
        match self.srtt {
            Some(s) => (2.0 * s + 10.0).clamp(self.rto_min.min(rto), rto) as u64,
            None => (rto / 2.0) as u64,
        }
    }

    /// Duplicate-on-second-path delay, about the 95th percentile of the RTT.
    pub fn hedge_ms(&self) -> u64 {
        match self.srtt {
            Some(s) => {
                (s + 2.0 * self.rttvar).clamp(self.rto_min / 2.0, self.rto_ms() as f64) as u64
            }
            None => self.rto_ms() / 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converges_and_tracks_a_step_change() {
        let mut e = RttEstimator::new(50, 10_000);
        assert_eq!(e.rto_ms(), 1000);
        for _ in 0..60 {
            e.on_sample(100.0);
        }
        let s = e.srtt_ms().unwrap();
        assert!((s - 100.0).abs() < 1.0);
        assert!(e.rto_ms() >= 110 && e.rto_ms() <= 200, "{}", e.rto_ms());
        for _ in 0..60 {
            e.on_sample(800.0);
        }
        assert!((e.srtt_ms().unwrap() - 800.0).abs() < 20.0);
        assert!(e.rto_ms() >= 800);
        assert_eq!(e.min_rtt_ms(), Some(100.0));
    }

    #[test]
    fn garbage_samples_are_ignored() {
        let mut e = RttEstimator::new(50, 10_000);
        e.on_sample(100.0);
        let before = e.rto_ms();
        for bad in [f64::NAN, f64::INFINITY, -5.0, 0.0] {
            e.on_sample(bad);
        }
        assert_eq!(e.rto_ms(), before);
        e.on_sample(1e12); // absurd but finite: clamped, not trusted
        assert!(e.rto_ms() <= 10_000);
    }

    #[test]
    fn backoff_doubles_resets_and_is_capped() {
        let mut e = RttEstimator::new(50, 100_000);
        for _ in 0..20 {
            e.on_sample(100.0);
        }
        let r0 = e.rto_ms();
        e.on_timeout();
        assert_eq!(e.rto_ms(), r0 * 2);
        e.on_timeout();
        assert_eq!(e.rto_ms(), r0 * 4);
        for _ in 0..20 {
            e.on_timeout();
        }
        assert!(e.rto_ms() <= r0 * 64 + 64);
        e.on_sample(100.0);
        assert!(e.rto_ms() <= r0 + 5);
    }

    #[test]
    fn tail_probe_comes_before_the_rto_and_hedge_before_the_probe() {
        let mut e = RttEstimator::new(20, 10_000);
        for i in 0..100 {
            e.on_sample(150.0 + (i % 5) as f64 * 10.0);
        }
        let (h, t, r) = (e.hedge_ms(), e.tlp_ms(), e.rto_ms());
        assert!(h <= t && t <= r, "hedge {h} tlp {t} rto {r}");
        assert!(
            t as f64 >= e.srtt_ms().unwrap(),
            "a probe before one full RTT is spurious: {t}"
        );
        let fresh = RttEstimator::new(20, 10_000);
        assert!(fresh.tlp_ms() <= fresh.rto_ms());
    }

    #[test]
    fn clamps_are_respected() {
        let mut e = RttEstimator::new(200, 400);
        for _ in 0..30 {
            e.on_sample(5.0);
        }
        assert_eq!(e.rto_ms(), 200);
        for _ in 0..30 {
            e.on_sample(5000.0);
        }
        assert_eq!(e.rto_ms(), 400);
    }
}
