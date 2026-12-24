//! Vanguard Wave Intelligence Core (`src/regime_fsm.rs`, v0.40.0):
//!   1. **Closed-Loop Censor Regime FSM (`VanguardRegime`)**: classifies live telemetry into
//!      6 actionable censorship regimes with asymmetric hysteresis.
//!   2. **Discounted 6D Contextual Learner (`ContextualArm`)**: exponential forgetting (`0.96`),
//!      time-of-day sin/cos encoding, automatic blackout freeze to prevent memory poisoning.
//!   3. **Mini-Goodput & Orthogonal Diversity Scorer (`MiniGoodputProbe`)**.

use std::collections::BTreeMap;

pub const DEFAULT_GAMMA: f64 = 0.96;
pub const DEFAULT_LR: f64 = 0.14;
const MAX_ARMS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VanguardRegime {
    Normal,
    BurstLoss,
    UdpThrottle,
    FlowGuillotine,
    EntropyOrProbeWall,
    NearBlackout,
}

impl VanguardRegime {
    pub fn code(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::BurstLoss => 1,
            Self::UdpThrottle => 2,
            Self::FlowGuillotine => 3,
            Self::EntropyOrProbeWall => 4,
            Self::NearBlackout => 5,
        }
    }

    pub fn from_code(c: u8) -> Self {
        match c {
            1 => Self::BurstLoss,
            2 => Self::UdpThrottle,
            3 => Self::FlowGuillotine,
            4 => Self::EntropyOrProbeWall,
            5 => Self::NearBlackout,
            _ => Self::Normal,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::BurstLoss => "burst-loss",
            Self::UdpThrottle => "udp-throttle",
            Self::FlowGuillotine => "flow-guillotine",
            Self::EntropyOrProbeWall => "entropy-or-probe-wall",
            Self::NearBlackout => "near-blackout",
        }
    }

    pub fn severity(self) -> u8 {
        self.code()
    }

    pub fn carrier_priority(self) -> &'static [&'static str] {
        match self {
            Self::Normal => &[
                "sbsx", "zalzal", "tcp", "sangar", "wss", "gost", "shabnam", "sarab",
            ],
            Self::BurstLoss => &["zalzal", "sbsx", "kavir", "fnt", "sangar", "wss", "gost"],
            // SARAB's rotating-cover + chaff pair well with active-UDP-probing throttles; ranked
            // just behind SANGAR's TCP-443 baton (which survives even where UDP itself is dead).
            Self::UdpThrottle => &[
                "sangar", "sarab", "wss", "gost", "tcp", "zalzal", "shabnam", "badsaba",
            ],
            Self::FlowGuillotine => &[
                "sangar", "zalzal", "shabnam", "sarab", "wss", "gost", "sbsx",
            ],
            // Per-packet PolyFrame rotation defeats exactly the fixed-fingerprint matching an
            // entropy/probe wall relies on; SARAB sits beside SHABNAM at the top of this list.
            Self::EntropyOrProbeWall => &[
                "shabnam", "sarab", "sangar", "wss", "gost", "zalzal", "sbsx",
            ],
            // BADSABA (DNS-shaped survival carrier) leads in NearBlackout because name resolution
            // is the last channel censors can afford to kill; fast stealth carriers follow right behind.
            Self::NearBlackout => &[
                "badsaba", "shabnam", "sangar", "sarab", "zalzal", "wss", "gost", "sbsx", "fnt",
                "peygham",
            ],
        }
    }

    pub fn carrier_nudge(self, carrier: &str) -> i64 {
        // Keep slow DNS strictly out of normal/fast regimes unless blackout or severe UDP wall hits.
        if carrier == "badsaba" {
            return match self {
                Self::NearBlackout => 850,
                Self::EntropyOrProbeWall => 120,
                Self::UdpThrottle => -150,
                Self::Normal | Self::BurstLoss | Self::FlowGuillotine => -650,
            };
        }
        let prio = self.carrier_priority();
        if let Some(pos) = prio.iter().position(|&c| c == carrier) {
            match pos {
                0 => 650,
                1 => 450,
                2 => 250,
                3 => 100,
                _ => 0,
            }
        } else if self == Self::UdpThrottle && matches!(carrier, "udp" | "sbsx" | "fnt") {
            -450
        } else {
            0
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct TelemetrySnapshot {
    pub hour_utc: f64,
    pub udp_pass_ratio: f64,
    pub tcp_pass_ratio: f64,
    pub loss_ratio: f64,
    pub mean_burst_len: f64,
    pub brownout_active: bool,
    pub fast_rst_on_flight1: bool,
    pub burn_safe_secs: Option<u64>,
    pub rtt_inflation: f64,
    /// Handshake passes but data stops (post-handshake freeze).
    pub frozen_after_handshake: bool,
}

impl Default for TelemetrySnapshot {
    fn default() -> Self {
        Self {
            hour_utc: 12.0,
            udp_pass_ratio: 1.0,
            tcp_pass_ratio: 1.0,
            loss_ratio: 0.0,
            mean_burst_len: 1.0,
            brownout_active: false,
            fast_rst_on_flight1: false,
            burn_safe_secs: None,
            rtt_inflation: 1.0,
            frozen_after_handshake: false,
        }
    }
}

pub fn classify_raw(t: &TelemetrySnapshot) -> VanguardRegime {
    let udp = if t.udp_pass_ratio.is_finite() {
        t.udp_pass_ratio.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let tcp = if t.tcp_pass_ratio.is_finite() {
        t.tcp_pass_ratio.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let loss = if t.loss_ratio.is_finite() {
        t.loss_ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let burst = if t.mean_burst_len.is_finite() {
        t.mean_burst_len.max(0.0)
    } else {
        1.0
    };
    let infl = if t.rtt_inflation.is_finite() {
        t.rtt_inflation.max(1.0)
    } else {
        1.0
    };

    if udp < 0.15 && tcp < 0.15 {
        return VanguardRegime::NearBlackout;
    }
    if t.fast_rst_on_flight1 {
        return VanguardRegime::EntropyOrProbeWall;
    }
    if t.frozen_after_handshake {
        return VanguardRegime::FlowGuillotine;
    }
    if udp < 0.25 && tcp >= 0.60 {
        return VanguardRegime::UdpThrottle;
    }
    if let Some(safe) = t.burn_safe_secs {
        if safe <= 180 {
            return VanguardRegime::FlowGuillotine;
        }
    }
    if burst >= 2.2 || loss >= 0.08 {
        return VanguardRegime::BurstLoss;
    }
    if t.brownout_active && infl >= 2.2 {
        return VanguardRegime::UdpThrottle;
    }
    VanguardRegime::Normal
}

#[derive(Clone, Debug)]
pub struct ContextualArm {
    pub weights: [f64; 6],
    pub visits: f64,
    pub discounted_reward: f64,
    pub gamma: f64,
    pub last_ts: u64,
}

impl Default for ContextualArm {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextualArm {
    pub fn new() -> Self {
        Self {
            weights: [0.0; 6],
            visits: 1.0,
            discounted_reward: 0.5,
            gamma: DEFAULT_GAMMA,
            last_ts: 0,
        }
    }

    pub fn context_vec(t: &TelemetrySnapshot) -> [f64; 6] {
        let h = if t.hour_utc.is_finite() {
            t.hour_utc.rem_euclid(24.0)
        } else {
            12.0
        };
        let rad = 2.0 * std::f64::consts::PI * (h / 24.0);
        let udp = if t.udp_pass_ratio.is_finite() {
            t.udp_pass_ratio.clamp(0.0, 1.0)
        } else {
            1.0
        };
        let loss = if t.loss_ratio.is_finite() {
            t.loss_ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let infl = if t.rtt_inflation.is_finite() {
            (t.rtt_inflation - 1.0).clamp(0.0, 4.0) / 4.0
        } else {
            0.0
        };
        [
            rad.sin(),
            rad.cos(),
            udp,
            loss,
            if t.brownout_active { 1.0 } else { 0.0 },
            infl,
        ]
    }

    pub fn predict_ucb(&self, ctx: &[f64; 6], total_visits: f64) -> f64 {
        let mut linear = 0.0;
        for i in 0..6 {
            linear += self.weights[i] * ctx[i];
        }
        let base = (self.discounted_reward / self.visits.max(1.0)).clamp(0.0, 1.0);
        let explore = (1.5 * total_visits.max(2.0).ln() / self.visits.max(1.0))
            .sqrt()
            .min(0.45);
        (base + 0.35 * linear.tanh() + explore).clamp(0.0, 2.0)
    }

    pub fn update(&mut self, ctx: &[f64; 6], reward: f64, lr: f64, now: u64) {
        if !reward.is_finite() {
            return;
        }
        let r = reward.clamp(0.0, 1.0);
        let g = self.gamma.clamp(0.80, 0.995);
        self.visits = self.visits * g + 1.0;
        self.discounted_reward = self.discounted_reward * g + r;
        let pred = (self.discounted_reward / self.visits.max(1.0)).clamp(0.0, 1.0);
        let err = r - pred;
        for i in 0..6 {
            let next = self.weights[i] * g + lr * err * ctx[i];
            if next.is_finite() {
                self.weights[i] = next.clamp(-2.0, 2.0);
            }
        }
        self.last_ts = now;
    }
}

#[derive(Clone, Copy, Debug)]
pub struct MiniGoodputProbe {
    pub rtt_ms: f64,
    pub goodput_kbps: f64,
    pub burst_loss: f64,
    pub orthogonal_to_failed_family: bool,
}

impl MiniGoodputProbe {
    pub fn score(&self) -> f64 {
        let rtt = if self.rtt_ms.is_finite() {
            self.rtt_ms.clamp(5.0, 10_000.0)
        } else {
            5000.0
        };
        let gp = if self.goodput_kbps.is_finite() {
            self.goodput_kbps.max(0.0)
        } else {
            0.0
        };
        let loss = if self.burst_loss.is_finite() {
            self.burst_loss.clamp(0.0, 1.0)
        } else {
            1.0
        };
        let gp_norm = (gp / 2000.0).min(4.0);
        let latency_factor = 100.0 / (rtt * (1.0 + 3.0 * loss));
        let ortho_bonus = if self.orthogonal_to_failed_family {
            0.65
        } else {
            0.0
        };
        (gp_norm * 1.4 + latency_factor + ortho_bonus - 2.0 * loss).max(0.0)
    }
}

#[derive(Clone, Debug)]
pub struct VanguardCore {
    regime: VanguardRegime,
    pending_regime: Option<VanguardRegime>,
    pending_streak: u8,
    last_transition_ts: u64,
    last_context: [f64; 6],
    arms: BTreeMap<String, ContextualArm>,
}

impl Default for VanguardCore {
    fn default() -> Self {
        Self::new()
    }
}

impl VanguardCore {
    pub fn new() -> Self {
        Self {
            regime: VanguardRegime::Normal,
            pending_regime: None,
            pending_streak: 0,
            last_transition_ts: 0,
            last_context: ContextualArm::context_vec(&TelemetrySnapshot::default()),
            arms: BTreeMap::new(),
        }
    }

    pub fn regime(&self) -> VanguardRegime {
        self.regime
    }

    pub fn is_blackout_frozen(&self) -> bool {
        self.regime == VanguardRegime::NearBlackout
    }

    pub fn observe_tick(&mut self, snap: &TelemetrySnapshot, now: u64) -> Option<String> {
        self.last_context = ContextualArm::context_vec(snap);
        let raw = classify_raw(snap);
        if raw == self.regime {
            self.pending_regime = None;
            self.pending_streak = 0;
            return None;
        }
        let need_ticks = if raw.severity() >= VanguardRegime::EntropyOrProbeWall.severity()
            && raw.severity() > self.regime.severity()
        {
            1
        } else {
            2
        };
        if self.pending_regime == Some(raw) {
            self.pending_streak = self.pending_streak.saturating_add(1);
        } else {
            self.pending_regime = Some(raw);
            self.pending_streak = 1;
        }
        if self.pending_streak >= need_ticks {
            let old = self.regime;
            self.regime = raw;
            self.pending_regime = None;
            self.pending_streak = 0;
            self.last_transition_ts = now;
            return Some(format!(
                "regime {} -> {} (top={})",
                old.as_str(),
                raw.as_str(),
                raw.carrier_priority().first().copied().unwrap_or("sbsx")
            ));
        }
        None
    }

    pub fn observe_outcome(
        &mut self,
        carrier: &str,
        snap: &TelemetrySnapshot,
        reward: f64,
        now: u64,
    ) {
        // Freeze normal carriers in blackout to avoid memory poisoning, but still let DNS survival
        // carriers learn whether DNS punched through the blackout.
        if self.is_blackout_frozen() && !matches!(carrier, "badsaba" | "beacon" | "siphon") {
            // Global blackout events must NOT poison per-carrier learning. During a global
            // blackout, only DNS/survival last-resort carriers receive samples; ordinary carriers'
            // failures are attributable to the blackout, not the carrier.
            return;
        }
        let ctx = ContextualArm::context_vec(snap);
        self.last_context = ctx;
        if self.arms.len() >= MAX_ARMS && !self.arms.contains_key(carrier) {
            if let Some(oldest) = self
                .arms
                .iter()
                .min_by_key(|(_, a)| a.last_ts)
                .map(|(k, _)| k.clone())
            {
                self.arms.remove(&oldest);
            }
        }
        self.arms
            .entry(carrier.to_string())
            .or_default()
            .update(&ctx, reward, DEFAULT_LR, now);
    }

    pub fn carrier_bonus(&self, carrier: &str) -> i64 {
        let regime_nudge = self.regime.carrier_nudge(carrier);
        let total_visits: f64 = self.arms.values().map(|a| a.visits).sum::<f64>().max(2.0);
        let ctx_nudge = match self.arms.get(carrier) {
            Some(arm) if arm.visits >= 1.5 => {
                let ucb = arm.predict_ucb(&self.last_context, total_visits);
                ((ucb - 0.65) * 600.0).clamp(-500.0, 550.0) as i64
            }
            _ => 0,
        };
        (regime_nudge + ctx_nudge).clamp(-700, 1200)
    }

    pub fn status(&self) -> String {
        format!(
            "vanguard: regime={} arms={} frozen={} top={}",
            self.regime.as_str(),
            self.arms.len(),
            if self.is_blackout_frozen() {
                "yes"
            } else {
                "no"
            },
            self.regime
                .carrier_priority()
                .iter()
                .take(3)
                .copied()
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    pub fn to_text(&self) -> String {
        let mut o = format!(
            "regime {} {}\n",
            self.regime.code(),
            self.last_transition_ts
        );
        for (name, a) in &self.arms {
            o.push_str(&format!(
                "arm {} {:.4} {:.4} {} {:.4} {:.4} {:.4} {:.4} {:.4} {:.4}\n",
                name,
                a.visits,
                a.discounted_reward,
                a.last_ts,
                a.weights[0],
                a.weights[1],
                a.weights[2],
                a.weights[3],
                a.weights[4],
                a.weights[5],
            ));
        }
        o
    }

    pub fn from_text(text: &str) -> Self {
        let mut core = Self::new();
        for line in text.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() >= 3 && p[0] == "regime" {
                if let Ok(c) = p[1].parse::<u8>() {
                    core.regime = VanguardRegime::from_code(c);
                }
                if let Ok(ts) = p[2].parse::<u64>() {
                    core.last_transition_ts = ts;
                }
            } else if p.len() >= 11 && p[0] == "arm" {
                let name = p[1].to_string();
                let visits = p[2].parse::<f64>().unwrap_or(1.0);
                let reward = p[3].parse::<f64>().unwrap_or(0.5);
                let last_ts = p[4].parse::<u64>().unwrap_or(0);
                let mut w = [0.0f64; 6];
                for i in 0..6 {
                    w[i] = p[5 + i].parse::<f64>().unwrap_or(0.0).clamp(-2.0, 2.0);
                }
                if visits.is_finite() && reward.is_finite() && core.arms.len() < MAX_ARMS {
                    core.arms.insert(
                        name,
                        ContextualArm {
                            weights: w,
                            visits: visits.clamp(1.0, 10_000.0),
                            discounted_reward: reward.clamp(0.0, 10_000.0),
                            gamma: DEFAULT_GAMMA,
                            last_ts,
                        },
                    );
                }
            }
        }
        core
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regime_fsm_escalates_blackout_immediately_and_debounces_relax() {
        let mut core = VanguardCore::new();
        assert_eq!(core.regime(), VanguardRegime::Normal);
        let blackout = TelemetrySnapshot {
            udp_pass_ratio: 0.05,
            tcp_pass_ratio: 0.05,
            ..Default::default()
        };
        assert!(core.observe_tick(&blackout, 100).is_some());
        assert_eq!(core.regime(), VanguardRegime::NearBlackout);
        assert!(core.is_blackout_frozen());

        let clean = TelemetrySnapshot::default();
        assert!(core.observe_tick(&clean, 110).is_none());
        assert_eq!(core.regime(), VanguardRegime::NearBlackout);
        assert!(core.observe_tick(&clean, 120).is_some());
        assert_eq!(core.regime(), VanguardRegime::Normal);
    }

    #[test]
    fn global_blackout_freezes_normal_carriers_but_lets_survival_learn() {
        let mut core = VanguardCore::new();
        core.regime = VanguardRegime::NearBlackout;
        let snap = TelemetrySnapshot::default();
        let before_normal = core.arms.get("sbsx").map(|a| a.visits).unwrap_or(0.0);
        core.observe_outcome("sbsx", &snap, 1.0, 100);
        let after_normal = core.arms.get("sbsx").map(|a| a.visits).unwrap_or(0.0);
        assert_eq!(
            before_normal, after_normal,
            "global blackout must not poison ordinary carrier learning"
        );
        // survival carriers still receive samples
        core.observe_outcome("badsaba", &snap, 0.8, 100);
        assert!(core.arms.contains_key("badsaba"));
        core.observe_outcome("peygham", &snap, 0.8, 100);
        assert!(
            !core.arms.contains_key("peygham"),
            "ordinary survival-priority carriers don't learn in global blackout"
        );
    }

    #[test]
    fn contextual_learner_forgets_stale_history_and_freezes_in_blackout() {
        let mut core = VanguardCore::new();
        let night_udp_throttle = TelemetrySnapshot {
            hour_utc: 21.0,
            udp_pass_ratio: 0.10,
            tcp_pass_ratio: 0.95,
            brownout_active: true,
            ..Default::default()
        };
        core.observe_tick(&night_udp_throttle, 100);
        core.observe_tick(&night_udp_throttle, 110);
        assert_eq!(core.regime(), VanguardRegime::UdpThrottle);
        for t in 0..25 {
            core.observe_outcome("sangar", &night_udp_throttle, 0.95, 200 + t);
            core.observe_outcome("udp", &night_udp_throttle, 0.05, 200 + t);
        }
        assert!(core.carrier_bonus("sangar") > core.carrier_bonus("udp"));

        let bo = TelemetrySnapshot {
            udp_pass_ratio: 0.0,
            tcp_pass_ratio: 0.0,
            ..Default::default()
        };
        core.observe_tick(&bo, 500);
        let before = core.to_text();
        core.observe_outcome("sangar", &bo, 0.0, 510);
        assert_eq!(core.to_text(), before);
    }

    #[test]
    fn mini_goodput_probe_defeats_fast_ping_throttle_trap() {
        let throttled = MiniGoodputProbe {
            rtt_ms: 35.0,
            goodput_kbps: 24.0,
            burst_loss: 0.25,
            orthogonal_to_failed_family: false,
        };
        let healthy = MiniGoodputProbe {
            rtt_ms: 95.0,
            goodput_kbps: 4500.0,
            burst_loss: 0.01,
            orthogonal_to_failed_family: true,
        };
        assert!(healthy.score() > throttled.score());
    }

    #[test]
    fn vanguard_text_persistence_roundtrip() {
        let mut core = VanguardCore::new();
        let snap = TelemetrySnapshot {
            burn_safe_secs: Some(120),
            ..Default::default()
        };
        core.observe_tick(&snap, 1000);
        core.observe_tick(&snap, 1010);
        core.observe_outcome("sangar", &snap, 0.9, 1020);
        let parsed = VanguardCore::from_text(&core.to_text());
        assert_eq!(parsed.regime(), VanguardRegime::FlowGuillotine);
        assert_eq!(parsed.arms.len(), 1);
    }
    #[test]
    fn frozen_after_handshake_classifies_as_flow_guillotine() {
        let snap = TelemetrySnapshot {
            frozen_after_handshake: true,
            ..Default::default()
        };
        assert_eq!(classify_raw(&snap), VanguardRegime::FlowGuillotine);
        let mut core = VanguardCore::new();
        core.observe_tick(&snap, 100);
        core.observe_tick(&snap, 110);
        assert_eq!(core.regime(), VanguardRegime::FlowGuillotine);
        assert!(core.carrier_bonus("sangar") > core.carrier_bonus("udp"));
    }
}
