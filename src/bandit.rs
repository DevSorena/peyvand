//! Censor-Aware Contextual Bandit with Anti-Greyhole Survival Reward (v0.36).
//!
//! v0.50: learned rewards age. An arm's mean (and its greyhole penalty) decay
//! toward the neutral 0.5 with a 6 h half-life since its last observation, so
//! yesterday's winner does not keep winning after the filter regime changed,
//! and a carrier punished last week gets a fair retest. `score_arm_at` /
//! `select_at` / `bonus_for_at` take `now`; the older entry points keep their
//! exact previous behaviour (no decay).

use crate::censor::CensorRegime;
use std::collections::HashMap;

const MAX_ARMS: usize = 256;
const LAMBDA_VAR: f64 = 0.25;
const MU_RST: f64 = 0.45;
/// Half-life of a learned reward: after this long without a fresh observation
/// the arm's belief is halfway back to neutral.
pub const REWARD_HALF_LIFE_SECS: u64 = 6 * 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContextKey {
    pub regime_code: u8,
    pub hour_block: u8,
    pub tier_code: u8,
}

impl ContextKey {
    pub fn new(regime: CensorRegime, hour_utc: u8, tier_code: u8) -> Self {
        Self {
            regime_code: regime.code(),
            hour_block: (hour_utc % 24) / 4,
            tier_code,
        }
    }

    pub fn label(self) -> String {
        format!(
            "r{}_b{}_t{}",
            self.regime_code, self.hour_block, self.tier_code
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SurvivalOutcome {
    pub handshake_ok: bool,
    pub survival_ratio: f64,
    pub goodput_norm: f64,
    pub rst_killed: bool,
}

#[derive(Clone, Debug)]
pub struct ArmStats {
    pub n: u32,
    pub mean: f64,
    pub m2: f64,
    pub greyhole_strikes: u32,
    pub last_ts: u64,
}

impl Default for ArmStats {
    fn default() -> Self {
        Self {
            n: 0,
            mean: 0.5,
            m2: 0.04,
            greyhole_strikes: 0,
            last_ts: 0,
        }
    }
}

impl ArmStats {
    pub fn variance(&self) -> f64 {
        if self.n <= 1 {
            0.04
        } else {
            (self.m2 / ((self.n - 1) as f64)).clamp(0.0, 1.0)
        }
    }

    pub fn observe(&mut self, out: SurvivalOutcome, now: u64) {
        let var_before = self.variance();
        // NaN would poison the arm mean forever (clamp passes NaN through).
        let surv = if out.survival_ratio.is_finite() {
            out.survival_ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let gp = if out.goodput_norm.is_finite() {
            out.goodput_norm.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let base = if out.handshake_ok { surv * gp } else { 0.0 };
        let rst_pen = if out.rst_killed { 1.0 } else { 0.0 };
        let reward = (base - LAMBDA_VAR * var_before - MU_RST * rst_pen).clamp(0.0, 1.0);

        if out.handshake_ok && (surv < 0.25 || gp < 0.08) {
            self.greyhole_strikes = self.greyhole_strikes.saturating_add(1);
        } else if out.handshake_ok && surv >= 0.7 && gp >= 0.3 {
            self.greyhole_strikes = self.greyhole_strikes.saturating_sub(1);
        }

        self.n = self.n.saturating_add(1);
        let delta = reward - self.mean;
        self.mean += delta / (self.n as f64);
        let delta2 = reward - self.mean;
        self.m2 = (self.m2 + delta * delta2).max(0.0);
        self.last_ts = now;
    }

    /// Belief aged to `now`: mean pulled toward 0.5, greyhole strikes faded by
    /// the same factor. Returns `(mean, greyhole_penalty_strikes)`.
    pub fn decayed(&self, now: u64) -> (f64, f64) {
        let age = now.saturating_sub(self.last_ts);
        if age == 0 || self.last_ts == 0 {
            return (self.mean, self.greyhole_strikes.min(5) as f64);
        }
        let f = 0.5f64.powf(age as f64 / REWARD_HALF_LIFE_SECS as f64);
        (
            0.5 + (self.mean - 0.5) * f,
            self.greyhole_strikes.min(5) as f64 * f,
        )
    }

    pub fn fast_forget(&mut self, factor: f64) {
        let f = if factor.is_finite() {
            factor.clamp(0.1, 0.9)
        } else {
            0.5
        };
        if self.n == 0 {
            return;
        }
        self.n = ((self.n as f64) * f).round().max(1.0) as u32;
        self.m2 *= f;
        self.mean = self.mean * f + 0.5 * (1.0 - f);
    }
}

pub fn stealth_explore_rate(regime: CensorRegime) -> f64 {
    match regime {
        CensorRegime::Clean => 0.12,
        CensorRegime::BandwidthThrottle | CensorRegime::RadioBurstFading => 0.06,
        CensorRegime::TcpRstInjection | CensorRegime::SniTlsBlocking => 0.02,
        CensorRegime::InternationalBlackout | CensorRegime::RouteFlapOrHijack => 0.01,
        _ => 0.04,
    }
}

#[derive(Clone, Debug, Default)]
pub struct ContextualBandit {
    arms: HashMap<String, ArmStats>,
}

impl ContextualBandit {
    pub fn new() -> Self {
        Self {
            arms: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.arms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.arms.is_empty()
    }

    fn key(ctx: ContextKey, arm: &str) -> String {
        format!("{}|{}", ctx.label(), arm)
    }

    pub fn observe(&mut self, ctx: ContextKey, arm: &str, out: SurvivalOutcome, now: u64) {
        let k = Self::key(ctx, arm);
        if self.arms.len() >= MAX_ARMS && !self.arms.contains_key(&k) {
            if let Some(oldest) = self
                .arms
                .iter()
                .min_by_key(|(_, v)| v.last_ts)
                .map(|(k, _)| k.clone())
            {
                self.arms.remove(&oldest);
            }
        }
        self.arms.entry(k).or_default().observe(out, now);
    }

    pub fn fast_forget_all(&mut self, factor: f64) {
        for st in self.arms.values_mut() {
            st.fast_forget(factor);
        }
    }

    pub fn score_arm(
        &self,
        ctx: ContextKey,
        arm: &str,
        regime: CensorRegime,
        rand_u64: u64,
    ) -> f64 {
        // No clock: score the belief exactly as learned (previous behaviour).
        let now = self
            .arms
            .get(&Self::key(ctx, arm))
            .map(|s| s.last_ts)
            .unwrap_or(0);
        self.score_arm_at(ctx, arm, regime, rand_u64, now)
    }

    /// `score_arm` with the belief aged to `now` (see module docs).
    pub fn score_arm_at(
        &self,
        ctx: ContextKey,
        arm: &str,
        regime: CensorRegime,
        rand_u64: u64,
        now: u64,
    ) -> f64 {
        let k = Self::key(ctx, arm);
        let st = match self.arms.get(&k) {
            Some(s) => s,
            None => return 0.50 + stealth_explore_rate(regime) * 0.5,
        };
        let (mean, strikes) = st.decayed(now);
        let std_err = (st.variance() / (st.n.max(1) as f64)).sqrt();
        let u = ((rand_u64 & 0xFFFF) as f64) / 32767.5 - 1.0;
        let explore_scale = 0.35 + stealth_explore_rate(regime) * 4.0;
        let grey_pen = strikes * 0.12;
        (mean + u * std_err * explore_scale - LAMBDA_VAR * st.variance() - grey_pen).clamp(0.0, 1.0)
    }

    pub fn select<'a>(
        &self,
        ctx: ContextKey,
        candidates: &[&'a str],
        regime: CensorRegime,
        seed: u64,
    ) -> Option<&'a str> {
        let mut best: Option<(&'a str, f64)> = None;
        let mut s = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        for &cand in candidates {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let sc = self.score_arm(ctx, cand, regime, s);
            if best.map_or(true, |(_, bs)| sc > bs) {
                best = Some((cand, sc));
            }
        }
        best.map(|(c, _)| c)
    }

    /// `select` with beliefs aged to `now`.
    pub fn select_at<'a>(
        &self,
        ctx: ContextKey,
        candidates: &[&'a str],
        regime: CensorRegime,
        seed: u64,
        now: u64,
    ) -> Option<&'a str> {
        let mut best: Option<(&'a str, f64)> = None;
        let mut s = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        for &cand in candidates {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let sc = self.score_arm_at(ctx, cand, regime, s, now);
            if best.map_or(true, |(_, bs)| sc > bs) {
                best = Some((cand, sc));
            }
        }
        best.map(|(c, _)| c)
    }

    pub fn bonus_for(&self, arm: &str) -> i64 {
        self.bonus_for_at(arm, 0)
    }

    /// `bonus_for` with each arm's belief aged to `now` (`now = 0` disables decay,
    /// matching the original behaviour for callers without a clock).
    pub fn bonus_for_at(&self, arm: &str, now: u64) -> i64 {
        self.bonus_weighted(arm, None, now)
    }

    /// Bonus for the *current* context (regime + hour block + tier): that
    /// context's arm counts triple, other contexts still vote with weight by
    /// evidence and recency. The old plain average let one observation in an
    /// irrelevant regime outvote a hundred in the current one.
    pub fn bonus_for_ctx_at(&self, ctx: ContextKey, arm: &str, now: u64) -> i64 {
        self.bonus_weighted(arm, Some(ctx), now)
    }

    fn bonus_weighted(&self, arm: &str, ctx: Option<ContextKey>, now: u64) -> i64 {
        let ctx_prefix = ctx.map(|c| format!("{}|", c.label()));
        let (mut sum, mut wsum) = (0.0f64, 0.0f64);
        for (k, v) in &self.arms {
            if v.n == 0 || k.rsplit('|').next() != Some(arm) {
                continue;
            }
            let (mean, strikes) = if now == 0 {
                (v.mean, v.greyhole_strikes.min(5) as f64)
            } else {
                v.decayed(now)
            };
            if !mean.is_finite() {
                continue;
            }
            // Evidence weight saturates; stale arms weigh less.
            let age_factor = if now == 0 || v.last_ts == 0 {
                1.0
            } else {
                0.5f64.powf(now.saturating_sub(v.last_ts) as f64 / REWARD_HALF_LIFE_SECS as f64)
            };
            let mut w = ((v.n as f64).sqrt().min(6.0)) * (0.25 + 0.75 * age_factor);
            if let Some(prefix) = &ctx_prefix {
                if k.starts_with(prefix.as_str()) {
                    w *= 3.0;
                }
            }
            sum += (mean - strikes * 0.10) * w;
            wsum += w;
        }
        if wsum <= 0.0 {
            return 0;
        }
        let avg = (sum / wsum).clamp(0.0, 1.0);
        ((avg - 0.5) * 500.0) as i64
    }

    pub fn status(&self) -> String {
        format!("bandit: {} contextual arm(s) learned", self.arms.len())
    }

    pub fn to_text(&self) -> String {
        let mut keys: Vec<&String> = self.arms.keys().collect();
        keys.sort();
        let mut o = String::from("bandit|v1\n");
        for k in keys {
            let v = &self.arms[k];
            o.push_str(&format!(
                "arm|{}|{}|{}|{}|{}|{}\n",
                k,
                v.n,
                (v.mean * 10000.0).round() as i64,
                (v.m2 * 10000.0).round() as i64,
                v.greyhole_strikes,
                v.last_ts
            ));
        }
        o
    }

    pub fn from_text(text: &str) -> Self {
        let mut b = Self::new();
        for line in text.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() == 8 && p[0] == "arm" {
                if let (Ok(n), Ok(mean_i), Ok(m2_i), Ok(strikes), Ok(ts)) = (
                    p[3].parse::<u32>(),
                    p[4].parse::<i64>(),
                    p[5].parse::<i64>(),
                    p[6].parse::<u32>(),
                    p[7].parse::<u64>(),
                ) {
                    if b.arms.len() >= MAX_ARMS {
                        continue;
                    }
                    let full_key = format!("{}|{}", p[1], p[2]);
                    b.arms.insert(
                        full_key,
                        ArmStats {
                            n: n.min(100_000),
                            mean: (mean_i as f64 / 10000.0).clamp(0.0, 1.0),
                            m2: (m2_i as f64 / 10000.0).max(0.0),
                            greyhole_strikes: strikes.min(100),
                            last_ts: ts,
                        },
                    );
                }
            }
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bandit_penalizes_greyhole_trap_and_prefers_survivor() {
        let mut b = ContextualBandit::new();
        let ctx = ContextKey::new(CensorRegime::TcpRstInjection, 21, 0);
        for t in 0..10u64 {
            b.observe(
                ctx,
                "trap_wss",
                SurvivalOutcome {
                    handshake_ok: true,
                    survival_ratio: 0.1,
                    goodput_norm: 0.05,
                    rst_killed: true,
                },
                t,
            );
            b.observe(
                ctx,
                "good_masque",
                SurvivalOutcome {
                    handshake_ok: true,
                    survival_ratio: 0.95,
                    goodput_norm: 0.85,
                    rst_killed: false,
                },
                t,
            );
        }
        let chosen = b
            .select(
                ctx,
                &["trap_wss", "good_masque"],
                CensorRegime::TcpRstInjection,
                12345,
            )
            .unwrap();
        assert_eq!(chosen, "good_masque");
        assert!(b.bonus_for("good_masque") > b.bonus_for("trap_wss"));
        let back = ContextualBandit::from_text(&b.to_text());
        assert_eq!(back.len(), 2);
    }

    fn good() -> SurvivalOutcome {
        SurvivalOutcome {
            handshake_ok: true,
            survival_ratio: 0.95,
            goodput_norm: 0.9,
            rst_killed: false,
        }
    }
    fn bad() -> SurvivalOutcome {
        SurvivalOutcome {
            handshake_ok: true,
            survival_ratio: 0.1,
            goodput_norm: 0.05,
            rst_killed: true,
        }
    }

    #[test]
    fn stale_winner_decays_toward_neutral_and_loses_to_fresh_arm() {
        let mut b = ContextualBandit::new();
        let ctx = ContextKey::new(CensorRegime::Clean, 10, 0);
        let t0 = 1_700_000_000u64;
        for i in 0..10 {
            b.observe(ctx, "old_winner", good(), t0 + i);
        }
        // Fresh, merely decent arm observed a day later.
        let t1 = t0 + 24 * 3600;
        for i in 0..10 {
            b.observe(
                ctx,
                "fresh",
                SurvivalOutcome {
                    handshake_ok: true,
                    survival_ratio: 0.8,
                    goodput_norm: 0.7,
                    rst_killed: false,
                },
                t1 + i,
            );
        }
        // Without a clock the old winner still dominates (legacy behaviour)...
        assert!(b.bonus_for("old_winner") > b.bonus_for("fresh"));
        // ...but aged to t1 its bonus has mostly evaporated.
        assert!(b.bonus_for_at("old_winner", t1) < b.bonus_for_at("fresh", t1));
        let chosen = b
            .select_at(ctx, &["old_winner", "fresh"], CensorRegime::Clean, 7, t1)
            .unwrap();
        assert_eq!(chosen, "fresh");
    }

    #[test]
    fn stale_greyhole_penalty_fades_so_carrier_gets_retest() {
        let mut b = ContextualBandit::new();
        let ctx = ContextKey::new(CensorRegime::Clean, 10, 0);
        let t0 = 1_700_000_000u64;
        for i in 0..8 {
            b.observe(ctx, "once_bad", bad(), t0 + i);
        }
        let fresh_score = b.score_arm_at(ctx, "once_bad", CensorRegime::Clean, 0, t0 + 8);
        let aged_score =
            b.score_arm_at(ctx, "once_bad", CensorRegime::Clean, 0, t0 + 3 * 24 * 3600);
        assert!(
            aged_score > fresh_score + 0.15,
            "aged {aged_score} vs fresh {fresh_score}"
        );
        // Decay is monotonic in age and bounded by the neutral prior.
        let mid = b.score_arm_at(ctx, "once_bad", CensorRegime::Clean, 0, t0 + 12 * 3600);
        assert!(fresh_score < mid && mid < aged_score);
    }
    #[test]
    fn nan_outcome_does_not_poison_arm_and_context_bonus_weights_current_regime() {
        let mut b = ContextualBandit::new();
        let clean = ContextKey::new(CensorRegime::Clean, 10, 0);
        let rst = ContextKey::new(CensorRegime::TcpRstInjection, 10, 0);
        b.observe(
            clean,
            "wss",
            SurvivalOutcome {
                handshake_ok: true,
                survival_ratio: f64::NAN,
                goodput_norm: f64::INFINITY,
                rst_killed: false,
            },
            100,
        );
        assert!(b.bonus_for("wss").abs() <= 250);
        // wss is great in clean, terrible under RST; asking in RST context must
        // not be fooled by the clean history.
        for t in 0..12u64 {
            b.observe(clean, "sbsx", good(), 200 + t);
            b.observe(rst, "sbsx", bad(), 200 + t);
        }
        let in_rst = b.bonus_for_ctx_at(rst, "sbsx", 300);
        let in_clean = b.bonus_for_ctx_at(clean, "sbsx", 300);
        assert!(in_clean > in_rst + 40, "clean {in_clean} rst {in_rst}");
    }
}
