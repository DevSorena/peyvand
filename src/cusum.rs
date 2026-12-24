//! CUSUM / Page-Hinkley Structural Break Detector & Shadow-Canary Pre-Death Switch (v0.36).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShockMetric {
    RttSpike,
    GoodputCollapse,
    RstSurge,
}

impl ShockMetric {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RttSpike => "rtt_spike",
            Self::GoodputCollapse => "goodput_collapse",
            Self::RstSurge => "rst_surge",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RegimeShock {
    pub metric: ShockMetric,
    pub severity: f64,
    pub fast_forget_factor: f64,
    pub ts: u64,
}

#[derive(Clone, Debug)]
struct PhChannel {
    mean: f64,
    cum: f64,
    min_cum: f64,
    samples: u32,
    delta: f64,
    threshold: f64,
}

impl PhChannel {
    fn new(delta: f64, threshold: f64) -> Self {
        Self {
            mean: 0.0,
            cum: 0.0,
            min_cum: 0.0,
            samples: 0,
            delta,
            threshold,
        }
    }

    fn push_upward(&mut self, x: f64) -> Option<f64> {
        if !x.is_finite() {
            return None;
        }
        self.samples = self.samples.saturating_add(1);
        if self.samples <= 3 {
            let n = self.samples as f64;
            self.mean += (x - self.mean) / n;
            return None;
        }
        let alpha = 0.08;
        self.mean = self.mean * (1.0 - alpha) + x * alpha;
        self.cum += x - self.mean - self.delta;
        if self.cum < self.min_cum {
            self.min_cum = self.cum;
        }
        let ph = self.cum - self.min_cum;
        if ph >= self.threshold {
            self.mean = x;
            self.cum = 0.0;
            self.min_cum = 0.0;
            Some(ph / self.threshold.max(1e-6))
        } else {
            None
        }
    }

    fn reset(&mut self) {
        self.cum = 0.0;
        self.min_cum = 0.0;
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CusumSample {
    pub rtt_ms: f64,
    pub goodput_kbps: f64,
    pub rst_per_min: f64,
    /// Open streams: goodput collapse is only meaningful under demand. An idle
    /// tunnel (0 streams, 0 goodput) used to look like a permanent collapse
    /// and eventually fired a regime shock + bandit fast-forget.
    pub streams_active: u32,
}

#[derive(Clone, Debug)]
pub struct CusumDetector {
    rtt_ph: PhChannel,
    goodput_drop_ph: PhChannel,
    rst_ph: PhChannel,
    last_goodput_base: f64,
    pub shock_count: u64,
    pub last_shock_ts: u64,
}

impl Default for CusumDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl CusumDetector {
    pub fn new() -> Self {
        Self {
            rtt_ph: PhChannel::new(30.0, 140.0),
            goodput_drop_ph: PhChannel::new(0.20, 1.10),
            rst_ph: PhChannel::new(1.5, 6.0),
            last_goodput_base: 0.0,
            shock_count: 0,
            last_shock_ts: 0,
        }
    }

    pub fn observe(&mut self, s: CusumSample, now: u64) -> Option<RegimeShock> {
        if s.goodput_kbps.is_finite() && s.goodput_kbps > 0.0 {
            if self.last_goodput_base <= 0.0 {
                self.last_goodput_base = s.goodput_kbps;
            } else if s.goodput_kbps >= self.last_goodput_base {
                self.last_goodput_base = self.last_goodput_base * 0.7 + s.goodput_kbps * 0.3;
            } else {
                self.last_goodput_base = self.last_goodput_base * 0.96 + s.goodput_kbps * 0.04;
            }
        }
        let drop_ratio = if self.last_goodput_base > 10.0 && s.streams_active > 0 {
            (1.0 - (s.goodput_kbps.max(0.0) / self.last_goodput_base)).clamp(0.0, 1.0)
        } else {
            0.0
        };

        let mut hit: Option<(ShockMetric, f64)> = None;
        if let Some(sev) = self.rst_ph.push_upward(s.rst_per_min.max(0.0)) {
            hit = Some((ShockMetric::RstSurge, sev));
        }
        if let Some(sev) = self.goodput_drop_ph.push_upward(drop_ratio) {
            if hit.map_or(true, |(_, cur)| sev > cur) {
                hit = Some((ShockMetric::GoodputCollapse, sev));
            }
        }
        // rtt 0 = no measurement (link down), not a super-fast path: feeding it
        // dragged the baseline down and made recovery look like an RTT spike.
        if let Some(sev) = if s.rtt_ms > 0.0 {
            self.rtt_ph.push_upward(s.rtt_ms)
        } else {
            None
        } {
            if hit.map_or(true, |(_, cur)| sev > cur) {
                hit = Some((ShockMetric::RttSpike, sev));
            }
        }

        hit.map(|(metric, sev)| {
            self.shock_count = self.shock_count.saturating_add(1);
            self.last_shock_ts = now;
            self.rtt_ph.reset();
            self.goodput_drop_ph.reset();
            self.rst_ph.reset();
            let factor = (0.55 - 0.15 * sev.min(2.5)).clamp(0.15, 0.50);
            RegimeShock {
                metric,
                severity: sev,
                fast_forget_factor: factor,
                ts: now,
            }
        })
    }

    pub fn status(&self) -> String {
        format!(
            "cusum: shocks={} last_ts={}",
            self.shock_count, self.last_shock_ts
        )
    }

    /// Persisted in the brain file: baselines learned before a restart must
    /// not be relearned from scratch (the detector used to reset every boot).
    pub fn to_text(&self) -> String {
        format!(
            "cusum|{}|{}|{:.3}|{:.3}|{:.3}|{:.3}\n",
            self.shock_count,
            self.last_shock_ts,
            self.rtt_ph.mean,
            self.rst_ph.mean,
            self.goodput_drop_ph.mean,
            self.last_goodput_base
        )
    }

    pub fn from_text(text: &str) -> Self {
        let mut d = Self::new();
        for line in text.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() == 7 && p[0] == "cusum" {
                let f = |i: usize| {
                    p[i].parse::<f64>()
                        .ok()
                        .filter(|v| v.is_finite() && *v >= 0.0)
                };
                d.shock_count = p[1].parse().unwrap_or(0);
                d.last_shock_ts = p[2].parse().unwrap_or(0);
                if let Some(v) = f(3) {
                    d.rtt_ph.mean = v;
                    d.rtt_ph.samples = 4;
                }
                if let Some(v) = f(4) {
                    d.rst_ph.mean = v;
                    d.rst_ph.samples = 4;
                }
                if let Some(v) = f(5) {
                    d.goodput_drop_ph.mean = v.min(1.0);
                    d.goodput_drop_ph.samples = 4;
                }
                if let Some(v) = f(6) {
                    d.last_goodput_base = v;
                }
            }
        }
        d
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanaryState {
    Idle,
    Probing {
        candidate: String,
        started_at: u64,
    },
    ReadyForHotSwap {
        candidate: String,
        verified_kbps: u32,
        verified_at: u64,
    },
}

#[derive(Clone, Debug)]
pub struct ShadowCanary {
    state: CanaryState,
    pub min_verify_kbps: u32,
    pub min_verify_bytes: usize,
    pub probe_timeout_secs: u64,
    pub swaps_prepared: u64,
    pub greyholes_rejected: u64,
}

impl Default for ShadowCanary {
    fn default() -> Self {
        Self::new()
    }
}

impl ShadowCanary {
    pub fn new() -> Self {
        Self {
            state: CanaryState::Idle,
            min_verify_kbps: 48,
            min_verify_bytes: 16 * 1024,
            probe_timeout_secs: 15,
            swaps_prepared: 0,
            greyholes_rejected: 0,
        }
    }

    pub fn state(&self) -> &CanaryState {
        &self.state
    }

    pub fn arm_probe(&mut self, candidate: &str, now: u64) -> bool {
        if candidate.is_empty() {
            return false;
        }
        match &self.state {
            CanaryState::Idle => {
                self.state = CanaryState::Probing {
                    candidate: candidate.to_string(),
                    started_at: now,
                };
                true
            }
            CanaryState::Probing { started_at, .. }
                if now.saturating_sub(*started_at) >= self.probe_timeout_secs =>
            {
                self.state = CanaryState::Probing {
                    candidate: candidate.to_string(),
                    started_at: now,
                };
                true
            }
            _ => false,
        }
    }

    pub fn finish_probe(
        &mut self,
        candidate: &str,
        handshake_ok: bool,
        bytes_transferred: usize,
        measured_kbps: u32,
        now: u64,
    ) -> bool {
        let matches =
            matches!(&self.state, CanaryState::Probing { candidate: c, .. } if c == candidate);
        if !matches {
            return false;
        }
        if !handshake_ok {
            self.state = CanaryState::Idle;
            return false;
        }
        if bytes_transferred < self.min_verify_bytes || measured_kbps < self.min_verify_kbps {
            self.greyholes_rejected = self.greyholes_rejected.saturating_add(1);
            self.state = CanaryState::Idle;
            return false;
        }
        self.swaps_prepared = self.swaps_prepared.saturating_add(1);
        self.state = CanaryState::ReadyForHotSwap {
            candidate: candidate.to_string(),
            verified_kbps: measured_kbps,
            verified_at: now,
        };
        true
    }

    pub fn take_ready_swap(&mut self, now: u64) -> Option<String> {
        let ready = match &self.state {
            CanaryState::ReadyForHotSwap {
                candidate,
                verified_at,
                ..
            } if now.saturating_sub(*verified_at) <= 30 => Some(candidate.clone()),
            _ => None,
        };
        if ready.is_some() {
            self.state = CanaryState::Idle;
        }
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cusum_catches_sudden_choke_within_five_ticks() {
        let mut d = CusumDetector::new();
        for t in 0..8 {
            assert!(d
                .observe(
                    CusumSample {
                        rtt_ms: 85.0,
                        goodput_kbps: 2000.0,
                        rst_per_min: 0.0,
                        streams_active: 2
                    },
                    t
                )
                .is_none());
        }
        let mut triggered_at = None;
        for t in 8..15 {
            if let Some(shock) = d.observe(
                CusumSample {
                    rtt_ms: 260.0,
                    goodput_kbps: 60.0,
                    rst_per_min: 5.0,
                    streams_active: 2,
                },
                t,
            ) {
                triggered_at = Some((t - 8, shock));
                break;
            }
        }
        let (ticks, shock) = triggered_at.expect("CUSUM must fire on sudden choke");
        assert!(ticks <= 4);
        assert!(shock.fast_forget_factor >= 0.15 && shock.fast_forget_factor <= 0.50);
    }

    #[test]
    fn shadow_canary_rejects_greyhole_and_accepts_real_data_carrier() {
        let mut sc = ShadowCanary::new();
        assert!(sc.arm_probe("wss://trap.example:443", 100));
        assert!(!sc.finish_probe("wss://trap.example:443", true, 512, 8, 102));
        assert_eq!(sc.greyholes_rejected, 1);
        assert!(sc.take_ready_swap(103).is_none());

        assert!(sc.arm_probe("masque://good.example:443", 105));
        assert!(sc.finish_probe("masque://good.example:443", true, 65_536, 900, 107));
        assert_eq!(
            sc.take_ready_swap(110).as_deref(),
            Some("masque://good.example:443")
        );
    }
    #[test]
    fn idle_tunnel_is_not_a_goodput_collapse_and_state_persists() {
        let mut d = CusumDetector::new();
        for t in 0..10u64 {
            assert!(d
                .observe(
                    CusumSample {
                        rtt_ms: 60.0,
                        goodput_kbps: 3000.0,
                        rst_per_min: 0.0,
                        streams_active: 3
                    },
                    t
                )
                .is_none());
        }
        // Idle for a long stretch: no demand, no shock.
        for t in 10..80u64 {
            assert!(
                d.observe(
                    CusumSample {
                        rtt_ms: 60.0,
                        goodput_kbps: 0.0,
                        rst_per_min: 0.0,
                        streams_active: 0
                    },
                    t
                )
                .is_none(),
                "idle tick {t} fired a shock"
            );
        }
        let back = CusumDetector::from_text(&d.to_text());
        assert_eq!(back.shock_count, d.shock_count);
        assert!((back.last_goodput_base - d.last_goodput_base).abs() < 1.0);
    }
}
