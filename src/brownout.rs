//! Brownout Sentinel (v0.39): notices a tunnel that is "up" but being strangled.
//!
//! The autopilot treats a tunnel as up when any exit is selectable or any byte moved
//! ("traffic beats ping"). That is right for a link that is merely idle, but it also means a
//! tunnel that a censor throttles to a trickle (bandwidth shaping, SNI-based throttling, a
//! slow RST/drop bleed) is considered healthy forever: keepalives still move bytes, so the
//! autopilot never even looks at it. Hostile networks like to do exactly this because it is
//! harder to notice than a clean block.
//!
//! The Sentinel looks at five independent signals once per autopilot tick:
//!   * goodput collapse     goodput far below the learned healthy baseline while the user wants data
//!   * hard stall           streams are open and we send, but (almost) nothing comes back
//!   * RTT inflation        RTT far above the learned healthy baseline
//!   * loss                 loss above 20 %
//!   * resets               8 or more resets per minute
//! "The user wants data" (`demand`) means at least two open streams, or upstream traffic, or
//! normal goodput: an idle tunnel can never look strangled. The baselines are learned only
//! while the tunnel is healthy and demanded, so a throttle is never learned as normal.
//!
//! Hysteresis: `Healthy -> Degraded` after 3 bad ticks in a row, `-> Strangled` after 6 ticks
//! with two or more signals, back to `Degraded` after 4 ticks without two signals and to
//! `Healthy` after 8 clean ticks. The autopilot only *reports* by default; acting on it
//! (`PEYVAND_AUTOPILOT_BROWNOUT=act`) is an explicit opt-in.

pub const DEMAND_UP_KBPS: f64 = 6.0;
pub const DEMAND_STREAMS: i64 = 2;
pub const BUSY_GOODPUT_KBPS: f64 = 24.0;
/// A baseline below this is too small to say anything about a collapse.
pub const MIN_BASE_GOODPUT_KBPS: f64 = 50.0;
pub const COLLAPSE_RATIO: f64 = 0.2;
pub const RTT_INFLATION_FACTOR: f64 = 3.0;
pub const RTT_INFLATION_MIN_EXTRA_MS: f64 = 400.0;
pub const LOSS_BAD_PCT: f64 = 20.0;
pub const RST_BAD_PER_MIN: f64 = 8.0;
pub const DEGRADE_TICKS: u32 = 3;
pub const STRANGLE_TICKS: u32 = 6;
pub const STRANGLE_RECOVER_TICKS: u32 = 4;
pub const HEALTHY_TICKS: u32 = 8;
const BASELINE_ALPHA: f64 = 0.05;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Brownout {
    Healthy,
    Degraded,
    Strangled,
}

impl Brownout {
    pub fn as_str(self) -> &'static str {
        match self {
            Brownout::Healthy => "healthy",
            Brownout::Degraded => "degraded",
            Brownout::Strangled => "strangled",
        }
    }
}

/// One autopilot tick of link telemetry.
#[derive(Clone, Copy, Debug)]
pub struct Tick {
    pub goodput_kbps: f64,
    pub up_kbps: f64,
    pub rtt_ms: f64,
    pub loss_pct: f64,
    pub rst_per_min: f64,
    pub streams: i64,
}

fn fin(x: f64) -> f64 {
    if x.is_finite() && x > 0.0 {
        x
    } else {
        0.0
    }
}

#[derive(Clone, Debug)]
pub struct BrownoutSentinel {
    state: Brownout,
    base_goodput: f64,
    base_rtt: f64,
    bad_ticks: u32,
    severe_ticks: u32,
    calm_ticks: u32,
    clean_ticks: u32,
    strangled_since: u64,
    pub degraded_events: u64,
    pub strangled_events: u64,
}

impl Default for BrownoutSentinel {
    fn default() -> Self {
        Self::new()
    }
}

impl BrownoutSentinel {
    pub fn new() -> Self {
        BrownoutSentinel {
            state: Brownout::Healthy,
            base_goodput: 0.0,
            base_rtt: 0.0,
            bad_ticks: 0,
            severe_ticks: 0,
            calm_ticks: 0,
            clean_ticks: 0,
            strangled_since: 0,
            degraded_events: 0,
            strangled_events: 0,
        }
    }

    pub fn state(&self) -> Brownout {
        self.state
    }

    pub fn baselines(&self) -> (f64, f64) {
        (self.base_goodput, self.base_rtt)
    }

    /// Seconds spent strangled (0 when not strangled).
    pub fn strangled_secs(&self, now: u64) -> u64 {
        if self.state == Brownout::Strangled {
            now.saturating_sub(self.strangled_since)
        } else {
            0
        }
    }

    /// Does the user currently want data through the tunnel?
    pub fn demand(t: &Tick) -> bool {
        t.streams >= DEMAND_STREAMS
            || fin(t.up_kbps) >= DEMAND_UP_KBPS
            || fin(t.goodput_kbps) >= BUSY_GOODPUT_KBPS
    }

    /// Number of bad signals (0..=5) in this tick, judged against the current baselines.
    pub fn severity(&self, t: &Tick) -> u8 {
        let gp = fin(t.goodput_kbps);
        let up = fin(t.up_kbps);
        let rtt = fin(t.rtt_ms);
        let demand = Self::demand(t);
        let mut sev = 0u8;
        if demand
            && self.base_goodput >= MIN_BASE_GOODPUT_KBPS
            && gp < COLLAPSE_RATIO * self.base_goodput
        {
            sev += 1;
        }
        if t.streams >= DEMAND_STREAMS && gp < 1.0 && up >= 2.0 {
            sev += 1;
        }
        if self.base_rtt > 0.0
            && rtt
                > (RTT_INFLATION_FACTOR * self.base_rtt)
                    .max(self.base_rtt + RTT_INFLATION_MIN_EXTRA_MS)
        {
            sev += 1;
        }
        if fin(t.loss_pct) >= LOSS_BAD_PCT {
            sev += 1;
        }
        if fin(t.rst_per_min) >= RST_BAD_PER_MIN {
            sev += 1;
        }
        sev
    }

    /// Feed one tick. Returns a message when the state changes.
    pub fn observe(&mut self, t: &Tick, now: u64) -> Option<String> {
        let sev = self.severity(t);
        let demand = Self::demand(t);

        // Baselines are learned only from healthy, demanded ticks.
        if self.state == Brownout::Healthy && sev == 0 && demand {
            let gp = fin(t.goodput_kbps);
            if gp >= BUSY_GOODPUT_KBPS {
                self.base_goodput = if self.base_goodput <= 0.0 {
                    gp
                } else {
                    self.base_goodput + BASELINE_ALPHA * (gp - self.base_goodput)
                };
            }
            let rtt = fin(t.rtt_ms);
            if rtt > 0.0 {
                self.base_rtt = if self.base_rtt <= 0.0 {
                    rtt
                } else {
                    self.base_rtt + BASELINE_ALPHA * (rtt - self.base_rtt)
                };
            }
        }

        // Counters.
        if sev >= 1 {
            self.bad_ticks = self.bad_ticks.saturating_add(1);
            self.clean_ticks = 0;
        } else {
            self.bad_ticks = 0;
            self.clean_ticks = self.clean_ticks.saturating_add(1);
        }
        if sev >= 2 {
            self.severe_ticks = self.severe_ticks.saturating_add(1);
            self.calm_ticks = 0;
        } else {
            self.severe_ticks = 0;
            self.calm_ticks = self.calm_ticks.saturating_add(1);
        }

        let prev = self.state;
        let next = match prev {
            Brownout::Healthy => {
                if self.severe_ticks >= STRANGLE_TICKS {
                    Brownout::Strangled
                } else if self.bad_ticks >= DEGRADE_TICKS {
                    Brownout::Degraded
                } else {
                    Brownout::Healthy
                }
            }
            Brownout::Degraded => {
                if self.severe_ticks >= STRANGLE_TICKS {
                    Brownout::Strangled
                } else if self.clean_ticks >= HEALTHY_TICKS {
                    Brownout::Healthy
                } else {
                    Brownout::Degraded
                }
            }
            Brownout::Strangled => {
                if self.calm_ticks >= STRANGLE_RECOVER_TICKS {
                    Brownout::Degraded
                } else {
                    Brownout::Strangled
                }
            }
        };
        if next == prev {
            return None;
        }
        self.state = next;
        match next {
            Brownout::Degraded => {
                if prev == Brownout::Healthy {
                    self.degraded_events = self.degraded_events.saturating_add(1);
                }
            }
            Brownout::Strangled => {
                self.strangled_events = self.strangled_events.saturating_add(1);
                self.strangled_since = now;
            }
            Brownout::Healthy => {}
        }
        Some(format!(
            "brownout: {} -> {} (signals={} goodput={:.0}kbps rtt={:.0}ms loss={:.0}% rst/min={:.0})",
            prev.as_str(),
            next.as_str(),
            sev,
            fin(t.goodput_kbps),
            fin(t.rtt_ms),
            fin(t.loss_pct),
            fin(t.rst_per_min)
        ))
    }

    pub fn status(&self, now: u64) -> String {
        format!(
            "brownout: state={} base_goodput={:.0}kbps base_rtt={:.0}ms strangled_for={}s degraded={} strangled={}",
            self.state.as_str(),
            self.base_goodput,
            self.base_rtt,
            self.strangled_secs(now),
            self.degraded_events,
            self.strangled_events
        )
    }

    /// Only the learned baselines and event counters persist; a restart begins `Healthy`.
    pub fn to_text(&self) -> String {
        format!(
            "brownout|v1|{:.3}|{:.3}|{}|{}\n",
            self.base_goodput, self.base_rtt, self.degraded_events, self.strangled_events
        )
    }

    pub fn from_text(s: &str) -> Self {
        let mut b = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() != 6 || p[0] != "brownout" || p[1] != "v1" {
                continue;
            }
            let (Ok(gp), Ok(rtt), Ok(d), Ok(st)) = (
                p[2].parse::<f64>(),
                p[3].parse::<f64>(),
                p[4].parse::<u64>(),
                p[5].parse::<u64>(),
            ) else {
                continue;
            };
            if gp.is_finite() && rtt.is_finite() && gp >= 0.0 && rtt >= 0.0 {
                b.base_goodput = gp.min(10_000_000.0);
                b.base_rtt = rtt.min(60_000.0);
                b.degraded_events = d;
                b.strangled_events = st;
            }
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_tick() -> Tick {
        Tick {
            goodput_kbps: 2000.0,
            up_kbps: 200.0,
            rtt_ms: 120.0,
            loss_pct: 0.5,
            rst_per_min: 0.0,
            streams: 6,
        }
    }

    fn strangled_tick() -> Tick {
        Tick {
            goodput_kbps: 20.0,
            up_kbps: 30.0,
            rtt_ms: 1500.0,
            loss_pct: 5.0,
            rst_per_min: 1.0,
            streams: 6,
        }
    }

    fn warmed() -> BrownoutSentinel {
        let mut s = BrownoutSentinel::new();
        for i in 0..40 {
            assert!(s.observe(&healthy_tick(), 1000 + i * 10).is_none());
        }
        s
    }

    #[test]
    fn baselines_are_learned_from_healthy_demanded_ticks() {
        let s = warmed();
        let (gp, rtt) = s.baselines();
        assert!((gp - 2000.0).abs() < 1.0);
        assert!((rtt - 120.0).abs() < 1.0);
        assert_eq!(s.state(), Brownout::Healthy);
    }

    #[test]
    fn an_idle_tunnel_never_looks_strangled() {
        let mut s = warmed();
        let idle = Tick {
            goodput_kbps: 0.5,
            up_kbps: 0.2,
            rtt_ms: 120.0,
            loss_pct: 0.0,
            rst_per_min: 0.0,
            streams: 0,
        };
        for i in 0..200 {
            assert!(s.observe(&idle, 5000 + i * 10).is_none());
        }
        assert_eq!(s.state(), Brownout::Healthy);
        assert_eq!(s.severity(&idle), 0);
    }

    #[test]
    fn throttling_walks_healthy_degraded_strangled() {
        let mut s = warmed();
        let bad = strangled_tick();
        assert!(BrownoutSentinel::demand(&bad));
        assert!(s.severity(&bad) >= 2);
        let mut msgs = Vec::new();
        let mut t = 10_000u64;
        for _ in 0..8 {
            if let Some(m) = s.observe(&bad, t) {
                msgs.push(m);
            }
            t += 10;
        }
        // 3 bad ticks degrade, 6 severe ticks strangle
        assert_eq!(s.state(), Brownout::Strangled);
        assert_eq!(msgs.len(), 2);
        assert!(msgs[0].contains("healthy -> degraded"));
        assert!(msgs[1].contains("degraded -> strangled"));
        assert!(s.strangled_secs(t) > 0);
        assert_eq!(s.strangled_events, 1);
    }

    #[test]
    fn baselines_do_not_learn_the_throttle() {
        let mut s = warmed();
        let before = s.baselines();
        for i in 0..60 {
            s.observe(&strangled_tick(), 20_000 + i * 10);
        }
        assert_eq!(s.baselines(), before);
    }

    #[test]
    fn recovery_is_gradual() {
        let mut s = warmed();
        let mut t = 30_000u64;
        for _ in 0..10 {
            s.observe(&strangled_tick(), t);
            t += 10;
        }
        assert_eq!(s.state(), Brownout::Strangled);
        for _ in 0..STRANGLE_RECOVER_TICKS {
            s.observe(&healthy_tick(), t);
            t += 10;
        }
        assert_eq!(s.state(), Brownout::Degraded);
        assert_eq!(s.strangled_secs(t), 0);
        for _ in 0..HEALTHY_TICKS {
            s.observe(&healthy_tick(), t);
            t += 10;
        }
        assert_eq!(s.state(), Brownout::Healthy);
    }

    #[test]
    fn one_signal_alone_only_degrades_never_strangles() {
        let mut s = warmed();
        // only loss is bad: severity 1
        let lossy = Tick {
            goodput_kbps: 1800.0,
            up_kbps: 200.0,
            rtt_ms: 120.0,
            loss_pct: 30.0,
            rst_per_min: 0.0,
            streams: 6,
        };
        assert_eq!(s.severity(&lossy), 1);
        for i in 0..100 {
            s.observe(&lossy, 40_000 + i * 10);
        }
        assert_eq!(s.state(), Brownout::Degraded);
    }

    #[test]
    fn hard_stall_counts_without_any_baseline() {
        let s = BrownoutSentinel::new();
        let stall = Tick {
            goodput_kbps: 0.0,
            up_kbps: 12.0,
            rtt_ms: 0.0,
            loss_pct: 25.0,
            rst_per_min: 0.0,
            streams: 4,
        };
        // hard stall + loss
        assert_eq!(s.severity(&stall), 2);
    }

    #[test]
    fn nan_and_negative_inputs_are_harmless() {
        let mut s = warmed();
        let junk = Tick {
            goodput_kbps: f64::NAN,
            up_kbps: f64::INFINITY,
            rtt_ms: -5.0,
            loss_pct: f64::NAN,
            rst_per_min: f64::NEG_INFINITY,
            streams: -3,
        };
        let _ = s.observe(&junk, 99_999);
        assert_eq!(s.state(), Brownout::Healthy);
        let (gp, rtt) = s.baselines();
        assert!(gp.is_finite() && rtt.is_finite());
    }

    #[test]
    fn text_roundtrip_restores_baselines_but_not_the_state() {
        let mut s = warmed();
        for i in 0..10 {
            s.observe(&strangled_tick(), 50_000 + i * 10);
        }
        let s2 = BrownoutSentinel::from_text(&s.to_text());
        assert_eq!(s2.state(), Brownout::Healthy);
        assert!((s2.baselines().0 - s.baselines().0).abs() < 0.01);
        assert_eq!(s2.strangled_events, s.strangled_events);
        let bad =
            BrownoutSentinel::from_text("brownout|v1|nan|1|2|3\nbrownout|v1|-4|1|2|3\nnope\n");
        assert_eq!(bad.baselines(), (0.0, 0.0));
    }
}
