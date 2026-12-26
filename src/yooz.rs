//! YOOZ ranks authenticated, warm UDP paths before a session starts.
//! It never replays client packets or migrates an established UDP mapping.
use std::time::Duration;

/// Per-link smoothed response time and variation. Samples come from the
/// existing Noise exchange and idle keepalives, with no extra probes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    rtt_us: u64,
    variation_us: u64,
}

impl Timing {
    pub(crate) fn new(rtt: Duration) -> Self {
        Self {
            rtt_us: micros(rtt),
            variation_us: 0,
        }
    }

    pub(crate) fn observe(&mut self, rtt: Duration) {
        let sample = micros(rtt);
        let error = sample.abs_diff(self.rtt_us);
        self.variation_us = (3 * self.variation_us + error) / 4;
        self.rtt_us = (7 * self.rtt_us + sample) / 8;
    }

    pub(crate) fn score(self) -> u64 {
        self.rtt_us + 2 * self.variation_us
    }

    pub(crate) fn head_start(self) -> Duration {
        Duration::from_micros((self.score() + 8_000).clamp(12_000, 200_000))
    }
}

fn micros(d: Duration) -> u64 {
    d.as_micros().clamp(1, 60_000_000) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_path_beats_lower_mean_with_delay_spikes() {
        let mut a = Timing::new(Duration::from_millis(28));
        let b = Timing::new(Duration::from_millis(42));
        assert!(a.score() < b.score());
        a.observe(Duration::from_millis(72));
        assert!(a.score() > b.score());
        for _ in 0..15 {
            a.observe(Duration::from_millis(28));
        }
        assert!(a.score() < b.score());
    }

    #[test]
    fn hedging_delay_is_bounded_even_on_stale_samples() {
        let mut t = Timing::new(Duration::ZERO);
        assert_eq!(t.head_start(), Duration::from_millis(12));
        t.observe(Duration::MAX);
        assert_eq!(t.head_start(), Duration::from_millis(200));
    }
}
