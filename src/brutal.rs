//! Brutal (نرخ ثابت با جبران تلفات): hold a target goodput on a lossy link.
//!
//! Loss-based congestion control (CUBIC/BBR-lite) reads loss as "slow down". Under censor
//! throttling or a jammed satellite hop loss is not congestion, so backing off only hands the
//! link to the censor. Hysteria2's "Brutal" idea: pick the rate you *need* and send
//! `target / (1 - loss)` so that after the link eats its share the goodput is still the target.
//! Our fountain codec makes that safe: extra symbols are never wasted work, any `k` of them decode.
//!
//! `compensated_rate` is the formula, `Pacer` is a token bucket that spends it. No sockets, no
//! clock: callers pass milliseconds.

/// Smallest ack fraction we plan around: caps the overhead at `1 / MIN_DELIVERY` (x4 by default),
/// because beyond that the link is dead rather than lossy.
pub const MIN_DELIVERY: f64 = 0.25;

/// Rate to *send* so that `target` survives a link that delivers `1 - loss` of what it gets.
pub fn compensated_rate(target: f64, loss: f64) -> f64 {
    let l = if loss.is_finite() {
        loss.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let delivery = (1.0 - l).max(MIN_DELIVERY);
    if !target.is_finite() || target <= 0.0 {
        return 0.0;
    }
    target / delivery
}

/// Token-bucket pacer; `rate` is in bytes per second.
#[derive(Clone, Debug)]
pub struct Pacer {
    rate: f64,
    burst: f64,
    tokens: f64,
    last_ms: u64,
}

impl Pacer {
    pub fn new(rate_bytes_per_s: f64, burst_bytes: f64, now_ms: u64) -> Pacer {
        let burst = burst_bytes.max(1.0);
        Pacer {
            rate: rate_bytes_per_s.max(0.0),
            burst,
            tokens: burst,
            last_ms: now_ms,
        }
    }

    pub fn rate(&self) -> f64 {
        self.rate
    }

    pub fn set_rate(&mut self, rate_bytes_per_s: f64) {
        self.rate = if rate_bytes_per_s.is_finite() {
            rate_bytes_per_s.max(0.0)
        } else {
            0.0
        };
    }

    /// Follow a loss estimate: send `compensated_rate(target, loss)` from now on.
    pub fn follow_loss(&mut self, target: f64, loss: f64) {
        self.set_rate(compensated_rate(target, loss));
    }

    fn refill(&mut self, now_ms: u64) {
        let dt = now_ms.saturating_sub(self.last_ms) as f64 / 1000.0;
        self.last_ms = self.last_ms.max(now_ms);
        self.tokens = (self.tokens + dt * self.rate).min(self.burst);
    }

    /// Spend `bytes` if the bucket has them. A packet bigger than the burst is allowed once the
    /// bucket is full, otherwise it could never be sent.
    pub fn allow(&mut self, bytes: usize, now_ms: u64) -> bool {
        self.refill(now_ms);
        let need = (bytes as f64).min(self.burst);
        if self.tokens >= need {
            self.tokens -= need;
            true
        } else {
            false
        }
    }

    /// How full the bucket is, 0.0 (saturated link) to 1.0 (idle link).
    pub fn fullness_at(&mut self, now_ms: u64) -> f64 {
        self.refill(now_ms);
        (self.tokens / self.burst).clamp(0.0, 1.0)
    }

    /// Milliseconds until `bytes` can be sent (0 = now). `u64::MAX` when the rate is zero.
    pub fn wait_ms(&mut self, bytes: usize, now_ms: u64) -> u64 {
        self.refill(now_ms);
        let need = (bytes as f64).min(self.burst);
        if self.tokens >= need {
            return 0;
        }
        if self.rate <= 0.0 {
            return u64::MAX;
        }
        (((need - self.tokens) / self.rate) * 1000.0).ceil() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compensation_matches_the_formula() {
        assert!((compensated_rate(100.0, 0.0) - 100.0).abs() < 1e-9);
        assert!((compensated_rate(100.0, 0.2) - 125.0).abs() < 1e-9);
        assert!((compensated_rate(100.0, 0.5) - 200.0).abs() < 1e-9);
    }

    #[test]
    fn compensation_is_capped_and_safe() {
        assert!((compensated_rate(100.0, 0.99) - 400.0).abs() < 1e-9);
        assert!((compensated_rate(100.0, 1.0) - 400.0).abs() < 1e-9);
        assert_eq!(compensated_rate(100.0, f64::NAN), 100.0);
        assert_eq!(compensated_rate(-5.0, 0.1), 0.0);
        assert_eq!(compensated_rate(f64::INFINITY, 0.1), 0.0);
    }

    #[test]
    fn pacer_allows_a_burst_then_refills() {
        let mut p = Pacer::new(1000.0, 3000.0, 0);
        assert!(p.allow(1500, 0));
        assert!(p.allow(1500, 0));
        assert!(!p.allow(1500, 0));
        // 1 s later 1000 bytes are back
        assert!(!p.allow(1500, 1000));
        assert!(p.allow(1500, 1600));
    }

    #[test]
    fn wait_ms_is_consistent_with_allow() {
        let mut p = Pacer::new(1000.0, 1000.0, 0);
        assert!(p.allow(1000, 0));
        let w = p.wait_ms(500, 0);
        assert!(w >= 499 && w <= 501, "{w}");
        assert!(p.allow(500, w));
    }

    #[test]
    fn zero_rate_never_refills_and_oversize_is_clamped() {
        let mut p = Pacer::new(0.0, 100.0, 0);
        assert!(p.allow(5000, 0)); // clamped to the burst, bucket was full
        assert!(!p.allow(10, 10_000));
        assert_eq!(p.wait_ms(10, 10_000), u64::MAX);
    }

    #[test]
    fn fullness_tracks_usage() {
        let mut p = Pacer::new(1000.0, 1000.0, 0);
        assert!((p.fullness_at(0) - 1.0).abs() < 1e-9);
        assert!(p.allow(750, 0));
        assert!((p.fullness_at(0) - 0.25).abs() < 1e-9);
        assert!((p.fullness_at(500) - 0.75).abs() < 1e-9);
    }

    #[test]
    fn follow_loss_raises_the_rate() {
        let mut p = Pacer::new(100.0, 100.0, 0);
        p.follow_loss(1000.0, 0.5);
        assert!((p.rate() - 2000.0).abs() < 1e-9);
    }
}
