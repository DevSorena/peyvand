//! Lightweight adaptive network intelligence primitives (v0.15.0 unified).
//!
//! Strictly bounded and deterministic: predicts degradation (heuristic trend + optional
//! Platt-calibrated probability), ranks observed paths with evidence weighting, collects
//! horizon-labeled calibration datasets, simulates bounded packet/queue digital-twin scenarios,
//! explains decisions with numeric evidence, and enforces hard count + memory budgets.
//!
//! Never opens sockets, executes shell commands, or weakens authentication, camouflage, or SSRF.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub const MAX_HISTORY: usize = 64;
pub const MAX_PATHS: usize = 64;
pub const MAX_EXPERIMENTS: usize = 32;
pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(20);
/// Severity at which a path in Normal is treated as blacked out: it jumps straight to Critical
/// once the usual 3-sample confirmation holds (Watch already escalates at 70).
pub const BLACKOUT_SEVERITY: u8 = 95;
pub const DEFAULT_CALIBRATION_HORIZON: Duration = Duration::from_secs(30);
const MAX_PENDING_CALIBRATION: usize = 1024;
const MAX_RESOLVED_CALIBRATION: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NetworkSample {
    pub rtt_ms: f64,
    pub baseline_rtt_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub retransmit_pct: f64,
    pub goodput_kbps: f64,
    pub connect_success_pct: f64,
}

impl Default for NetworkSample {
    fn default() -> Self {
        Self {
            rtt_ms: 0.0,
            baseline_rtt_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            retransmit_pct: 0.0,
            goodput_kbps: 0.0,
            connect_success_pct: 100.0,
        }
    }
}

impl NetworkSample {
    pub fn is_valid(&self) -> bool {
        [
            self.rtt_ms,
            self.baseline_rtt_ms,
            self.jitter_ms,
            self.loss_pct,
            self.retransmit_pct,
            self.goodput_kbps,
            self.connect_success_pct,
        ]
        .iter()
        .all(|v| v.is_finite() && *v >= 0.0)
            && self.loss_pct <= 100.0
            && self.retransmit_pct <= 100.0
            && self.connect_success_pct <= 100.0
    }

    /// Deterministic severity heuristic (0 = healthy, 100 = severe).
    /// Tuned for harsh censorship networks: loss, retransmits and connect failures
    /// weigh more heavily than pure RTT, because those dominate under DPI / throttling.
    pub fn severity(&self) -> u8 {
        if !self.is_valid() {
            return 100;
        }
        let rtt_ratio = if self.baseline_rtt_ms > 0.0 {
            (self.rtt_ms / self.baseline_rtt_ms).max(0.0)
        } else {
            1.0
        };
        // RTT still matters but is secondary under Iranian-style paths
        let rtt_score = ((rtt_ratio - 1.0).max(0.0) * 14.0).min(28.0);
        // Loss is the dominant signal on filtered links
        let loss_score = (self.loss_pct * 5.2).min(42.0);
        let jitter_score = (self.jitter_ms / 3.5).min(14.0);
        // Retransmits often appear before full loss under DPI resets
        let retransmit_score = (self.retransmit_pct * 2.8).min(22.0);
        // Connect success collapses under active probing / blackholing
        let success_score = ((100.0 - self.connect_success_pct) * 0.48).min(38.0);
        (rtt_score + loss_score + jitter_score + retransmit_score + success_score)
            .round()
            .clamp(0.0, 100.0) as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetworkMode {
    Normal,
    Watch,
    Degraded,
    Critical,
}

impl NetworkMode {
    /// 0 = Normal .. 3 = Critical (the enum has no `Ord`; this is its severity order).
    pub fn level(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Watch => 1,
            Self::Degraded => 2,
            Self::Critical => 3,
        }
    }

    /// Inverse of `as_str` (used when the learned bandit state is loaded from disk).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "normal" => Some(Self::Normal),
            "watch" => Some(Self::Watch),
            "degraded" => Some(Self::Degraded),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Watch => "watch",
            Self::Degraded => "degraded",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Prediction {
    pub severity_now: u8,
    pub projected_severity: u8,
    pub trend_per_sample: f64,
    pub degradation_likely: bool,
    pub samples_used: usize,
}

#[derive(Clone, Debug)]
pub struct PredictiveEngine {
    history: VecDeque<u8>,
    horizon_samples: usize,
    /// Positive CUSUM drift accumulator catches sudden DPI/radio step-changes faster than slope alone.
    cusum_drift: f64,
    ewma_baseline: f64,
}

impl PredictiveEngine {
    pub fn new(horizon_samples: usize) -> Self {
        Self {
            history: VecDeque::with_capacity(MAX_HISTORY),
            horizon_samples: horizon_samples.clamp(1, 16),
            cusum_drift: 0.0,
            ewma_baseline: 20.0,
        }
    }

    pub fn observe(&mut self, sample: NetworkSample) -> Prediction {
        let severity = sample.severity();
        if self.history.is_empty() {
            self.ewma_baseline = severity as f64;
        }
        if self.history.len() == MAX_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(severity);
        // Slope over the recent window only: over the full 64-sample history a
        // fresh degradation was diluted by an hour of healthy samples.
        let recent: VecDeque<u8> = self.history.iter().rev().take(16).rev().copied().collect();
        let trend = linear_slope(&recent);
        // CUSUM positive drift over baseline (slack = 6 severity pts)
        let delta = (severity as f64) - self.ewma_baseline - 6.0;
        self.cusum_drift = (self.cusum_drift + delta).clamp(0.0, 120.0);
        self.ewma_baseline += 0.12 * ((severity as f64) - self.ewma_baseline);

        let drift_boost = if self.cusum_drift >= 28.0 {
            (self.cusum_drift * 0.25).min(15.0)
        } else {
            0.0
        };
        let projected =
            (severity as f64 + trend.max(0.0) * self.horizon_samples as f64 + drift_boost)
                .round()
                .clamp(0.0, 100.0) as u8;
        let enough = self.history.len() >= 4;
        Prediction {
            severity_now: severity,
            projected_severity: projected,
            trend_per_sample: trend,
            degradation_likely: enough
                && projected >= 55
                && (trend >= 1.5 || severity >= 75 || self.cusum_drift >= 32.0),
            samples_used: self.history.len(),
        }
    }

    pub fn observe_calibrated(
        &mut self,
        sample: NetworkSample,
        calibrator: &RiskCalibrator,
    ) -> CalibratedPrediction {
        let prediction = self.observe(sample);
        let degradation_probability = calibrator.probability(prediction.projected_severity as f64);
        CalibratedPrediction {
            prediction,
            degradation_probability,
        }
    }

    pub fn clear(&mut self) {
        self.history.clear();
        self.cusum_drift = 0.0;
        self.ewma_baseline = 20.0;
    }
}

fn linear_slope(values: &VecDeque<u8>) -> f64 {
    let n = values.len();
    if n < 2 {
        return 0.0;
    }
    let nf = n as f64;
    let mean_x = (nf - 1.0) / 2.0;
    let mean_y = values.iter().map(|v| *v as f64).sum::<f64>() / nf;
    let mut numerator = 0.0;
    let mut denominator = 0.0;
    for (i, value) in values.iter().enumerate() {
        let dx = i as f64 - mean_x;
        numerator += dx * (*value as f64 - mean_y);
        denominator += dx * dx;
    }
    if denominator == 0.0 {
        0.0
    } else {
        numerator / denominator
    }
}

#[derive(Clone, Debug)]
pub struct AdaptiveController {
    mode: NetworkMode,
    candidate: NetworkMode,
    candidate_streak: u8,
    last_transition: Option<Instant>,
    cooldown: Duration,
}

impl AdaptiveController {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            mode: NetworkMode::Normal,
            candidate: NetworkMode::Normal,
            candidate_streak: 0,
            last_transition: None,
            cooldown,
        }
    }

    pub fn mode(&self) -> NetworkMode {
        self.mode
    }

    pub fn observe(&mut self, severity: u8, now: Instant) -> NetworkMode {
        let desired = match self.mode {
            NetworkMode::Normal => {
                // A near-total blackout does not need to pass through Degraded first.
                if severity >= BLACKOUT_SEVERITY {
                    NetworkMode::Critical
                } else if severity >= 45 {
                    NetworkMode::Degraded
                } else if severity >= 25 {
                    NetworkMode::Watch
                } else {
                    NetworkMode::Normal
                }
            }
            NetworkMode::Watch => {
                if severity >= 70 {
                    NetworkMode::Critical
                } else if severity >= 50 {
                    NetworkMode::Degraded
                } else if severity < 15 {
                    NetworkMode::Normal
                } else {
                    NetworkMode::Watch
                }
            }
            NetworkMode::Degraded => {
                if severity >= 78 {
                    NetworkMode::Critical
                } else if severity < 30 {
                    NetworkMode::Watch
                } else {
                    NetworkMode::Degraded
                }
            }
            NetworkMode::Critical => {
                if severity < 55 {
                    NetworkMode::Degraded
                } else {
                    NetworkMode::Critical
                }
            }
        };
        if desired == self.mode {
            self.candidate = desired;
            self.candidate_streak = 0;
            return self.mode;
        }
        if desired == self.candidate {
            self.candidate_streak = self.candidate_streak.saturating_add(1);
        } else {
            self.candidate = desired;
            self.candidate_streak = 1;
        }
        let required = if desired == NetworkMode::Critical {
            3
        } else {
            2
        };
        // Asymmetric hysteresis: getting worse is acted on as soon as the streak confirms it (the
        // cooldown used to delay an escalation by 20 s while the link was already dying); getting
        // better still has to wait out the cooldown so a brief lull cannot relax the tunnel.
        let escalating = desired.level() > self.mode.level();
        let cooldown_ok = escalating
            || self
                .last_transition
                .map(|t| now.saturating_duration_since(t) >= self.cooldown)
                .unwrap_or(true);
        if self.candidate_streak >= required && cooldown_ok {
            self.mode = desired;
            self.last_transition = Some(now);
            self.candidate_streak = 0;
        }
        self.mode
    }
}

#[derive(Clone, Debug, Default)]
pub struct PathProfile {
    pub observations: u64,
    pub ewma_severity: f64,
    pub ewma_rtt_ms: f64,
    pub ewma_goodput_kbps: f64,
    pub ewma_loss_pct: f64,
    pub ewma_jitter_ms: f64,
    /// When this path last produced a valid sample (used to avoid trusting stale data).
    pub last_seen: Option<Instant>,
}

/// A path with no valid sample for this long is not treated as the definitive best path.
pub const PATH_STALE_AFTER: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, PartialEq)]
pub struct PathRanking {
    pub path_id: String,
    pub score: f64,
    pub observations: u64,
}

fn path_quality_score(p: &PathProfile) -> f64 {
    // Stronger throughput term so goodput differences matter more under load
    let throughput = if p.ewma_goodput_kbps <= 0.0 {
        0.0
    } else {
        (p.ewma_goodput_kbps / (p.ewma_goodput_kbps + 1_600.0)) * 18.0
    };
    // Loss and jitter penalties are applied on top of severity for sharper ranking
    let loss_pen = (p.ewma_loss_pct * 0.55).min(18.0);
    let jitter_pen = (p.ewma_jitter_ms / 6.0).min(10.0);
    let evidence = (p.observations as f64 / 4.0).min(1.0);
    let raw = (100.0 - p.ewma_severity + throughput - loss_pen - jitter_pen).clamp(0.0, 100.0);
    // Reach full confidence faster so the selector reacts quicker on harsh links
    (raw * (0.65 + 0.35 * evidence)).clamp(0.0, 100.0)
}

#[derive(Clone, Debug, Default)]
pub struct PathIntelligence {
    paths: HashMap<String, PathProfile>,
}

impl PathIntelligence {
    pub fn observe(&mut self, path_id: &str, sample: NetworkSample) -> Option<PathRanking> {
        self.observe_at(path_id, sample, Instant::now())
    }

    fn observe_at(
        &mut self,
        path_id: &str,
        sample: NetworkSample,
        now: Instant,
    ) -> Option<PathRanking> {
        if !sample.is_valid() || path_id.is_empty() || path_id.len() > 96 {
            return None;
        }
        if !self.paths.contains_key(path_id) && self.paths.len() >= MAX_PATHS {
            return None;
        }
        let p = self.paths.entry(path_id.to_string()).or_default();
        // Measurements before a long outage do not describe the recovered link.
        if p.last_seen
            .is_some_and(|t| now.saturating_duration_since(t) > PATH_STALE_AFTER)
        {
            *p = PathProfile::default();
        }
        // Fast early learning, then settle; spike loss/RTT gets higher alpha so bad paths demote quickly.
        let mut alpha: f64 = if p.observations == 0 {
            1.0
        } else if p.observations < 8 {
            0.35
        } else {
            0.18
        };
        if sample.loss_pct >= 8.0 || sample.rtt_ms > p.ewma_rtt_ms * 1.6 + 40.0 {
            alpha = alpha.max(0.45);
        }
        let sev = sample.severity() as f64;
        p.ewma_severity += alpha * (sev - p.ewma_severity);
        p.ewma_rtt_ms += alpha * (sample.rtt_ms - p.ewma_rtt_ms);
        // Goodput collapses are acted on quickly; recovery uses the normal (slower) alpha so a
        // single lucky sample cannot promote a path that was just throttled.
        // Only a genuinely measured (>0) but collapsed goodput is a fast-attack signal; a zero
        // sample means "idle / not measured" and must not demote a healthy path.
        let alpha_gp = if p.observations > 0
            && sample.goodput_kbps > 0.0
            && sample.goodput_kbps < p.ewma_goodput_kbps * 0.5
        {
            alpha.max(0.45)
        } else {
            alpha
        };
        // Zero goodput = idle / not measured: do not drag the EWMA to zero
        // (the comment above promised this, the code did the opposite).
        if sample.goodput_kbps > 0.0 || p.observations == 0 {
            p.ewma_goodput_kbps += alpha_gp * (sample.goodput_kbps - p.ewma_goodput_kbps);
        }
        p.ewma_loss_pct += alpha * (sample.loss_pct - p.ewma_loss_pct);
        p.ewma_jitter_ms += alpha * (sample.jitter_ms - p.ewma_jitter_ms);
        p.observations = p.observations.saturating_add(1);
        p.last_seen = Some(now);
        Some(PathRanking {
            path_id: path_id.to_string(),
            score: path_quality_score(p),
            observations: p.observations,
        })
    }

    pub fn score_for(&self, path_id: &str) -> Option<(f64, u64)> {
        self.paths
            .get(path_id)
            .filter(|p| p.last_seen.is_some_and(|t| t.elapsed() <= PATH_STALE_AFTER))
            .map(|p| (path_quality_score(p), p.observations))
    }

    pub fn rank(&self) -> Vec<PathRanking> {
        self.rank_at(Instant::now())
    }

    /// Ranking with staleness decay: a path with no sample for a while has its
    /// score pulled toward neutral 50 (half-life = PATH_STALE_AFTER), so a
    /// once-great path nobody has measured lately cannot stay "best" forever.
    pub fn rank_at(&self, now: Instant) -> Vec<PathRanking> {
        let mut out: Vec<_> = self
            .paths
            .iter()
            .map(|(id, p)| {
                let raw = path_quality_score(p);
                let score = match p.last_seen {
                    Some(t) => {
                        let age = now.saturating_duration_since(t).as_secs_f64();
                        let keep = 0.5f64.powf(age / PATH_STALE_AFTER.as_secs_f64());
                        50.0 + (raw - 50.0) * keep
                    }
                    None => 50.0,
                };
                PathRanking {
                    path_id: id.clone(),
                    score,
                    observations: p.observations,
                }
            })
            .collect();
        // v0.15.1: NaN-safe total order with deterministic tie-breaks.
        out.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.observations.cmp(&a.observations))
                .then_with(|| a.path_id.cmp(&b.path_id))
        });
        out
    }

    pub fn remove_path(&mut self, path_id: &str) -> bool {
        self.paths.remove(path_id).is_some()
    }
    pub fn len(&self) -> usize {
        self.paths.len()
    }
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// True when the path produced a valid sample within `PATH_STALE_AFTER`.
    pub fn is_fresh(&self, path_id: &str) -> bool {
        self.paths
            .get(path_id)
            .and_then(|p| p.last_seen)
            .is_some_and(|t| t.elapsed() <= PATH_STALE_AFTER)
    }

    /// Stress signals `(loss_pct, rtt_ms, severity)` of one tracked path.
    pub fn stress_of(&self, path_id: &str) -> Option<(f64, f64, f64)> {
        self.paths
            .get(path_id)
            .map(|p| (p.ewma_loss_pct, p.ewma_rtt_ms, p.ewma_severity))
    }

    /// Aggregate stress signals across all tracked paths (for feeding the optimization core).
    pub fn aggregate_stress(&self) -> (f64, f64, f64) {
        let mut max_loss = 0.0f64;
        let mut max_rtt = 0.0f64;
        let mut max_severity = 0.0f64;
        let now = Instant::now();
        for p in self.paths.values().filter(|p| {
            p.last_seen
                .is_some_and(|t| now.saturating_duration_since(t) <= PATH_STALE_AFTER)
        }) {
            max_loss = max_loss.max(p.ewma_loss_pct);
            max_rtt = max_rtt.max(p.ewma_rtt_ms);
            max_severity = max_severity.max(p.ewma_severity);
        }
        (max_loss, max_rtt, max_severity)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct EvidenceValue {
    pub metric: &'static str,
    pub observed: f64,
    pub threshold: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DecisionExplanation {
    pub mode: NetworkMode,
    pub severity: u8,
    pub reasons: Vec<&'static str>,
    pub evidence: Vec<EvidenceValue>,
    pub alternatives: Vec<&'static str>,
    pub action_advice: &'static str,
    pub executed: bool,
}

pub fn explain(sample: NetworkSample, mode: NetworkMode) -> DecisionExplanation {
    let mut reasons = Vec::new();
    let mut evidence = Vec::new();
    if sample.baseline_rtt_ms > 0.0 {
        let ratio = sample.rtt_ms / sample.baseline_rtt_ms;
        evidence.push(EvidenceValue {
            metric: "rtt_baseline_ratio",
            observed: ratio,
            threshold: 2.0,
        });
        if ratio > 2.0 {
            reasons.push("rtt_above_2x_baseline");
        }
    }
    evidence.push(EvidenceValue {
        metric: "packet_loss_pct",
        observed: sample.loss_pct,
        threshold: 3.0,
    });
    if sample.loss_pct >= 3.0 {
        reasons.push("packet_loss_elevated");
    }
    evidence.push(EvidenceValue {
        metric: "jitter_ms",
        observed: sample.jitter_ms,
        threshold: 50.0,
    });
    if sample.jitter_ms >= 50.0 {
        reasons.push("jitter_elevated");
    }
    evidence.push(EvidenceValue {
        metric: "retransmit_pct",
        observed: sample.retransmit_pct,
        threshold: 3.0,
    });
    if sample.retransmit_pct >= 3.0 {
        reasons.push("retransmissions_elevated");
    }
    evidence.push(EvidenceValue {
        metric: "connect_success_pct",
        observed: sample.connect_success_pct,
        threshold: 95.0,
    });
    if sample.connect_success_pct < 95.0 {
        reasons.push("connection_success_below_95pct");
    }
    if sample.loss_pct >= 6.0 && sample.jitter_ms >= 25.0 {
        reasons.push("radio_burst_loss_sbsx_recommended");
    }
    if sample.connect_success_pct < 70.0 && sample.loss_pct >= 4.0 {
        reasons.push("harsh_censor_sbsx_stealth");
    }
    if reasons.is_empty() {
        reasons.push("no_strong_fault_evidence");
    }
    let (action_advice, alternatives) = match mode {
        NetworkMode::Normal => (
            "observe_only",
            vec!["keep_current_settings", "continue_measurement"],
        ),
        NetworkMode::Watch => (
            "collect_more_samples",
            vec!["wait_for_confirmation", "avoid_disruptive_changes"],
        ),
        NetworkMode::Degraded => (
            "consider_low_risk_reversible_tuning",
            vec!["bounded_frame_adjustment", "bounded_pacing"],
        ),
        NetworkMode::Critical => (
            "request_operator_review_and_recovery_plan",
            vec!["operator_review", "verify_alternate_path_before_use"],
        ),
    };
    DecisionExplanation {
        mode,
        severity: sample.severity(),
        reasons,
        evidence,
        alternatives,
        action_advice,
        executed: false,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResourceSnapshot {
    pub observations_used: usize,
    pub experiments_used: usize,
    pub estimated_bytes_used: usize,
}

#[derive(Clone, Debug)]
pub struct HardResourceBudget {
    max_observations: usize,
    max_experiments: usize,
    max_estimated_bytes: usize,
    snapshot: ResourceSnapshot,
}

impl HardResourceBudget {
    pub fn new(
        max_observations: usize,
        max_experiments: usize,
        max_estimated_bytes: usize,
    ) -> Self {
        Self {
            max_observations: max_observations.max(1),
            max_experiments: max_experiments.max(1),
            max_estimated_bytes: max_estimated_bytes.max(1024),
            snapshot: ResourceSnapshot {
                observations_used: 0,
                experiments_used: 0,
                estimated_bytes_used: 0,
            },
        }
    }
    pub fn reserve_observation(&mut self, estimated_bytes: usize) -> bool {
        if self.snapshot.observations_used >= self.max_observations
            || estimated_bytes
                > self
                    .max_estimated_bytes
                    .saturating_sub(self.snapshot.estimated_bytes_used)
        {
            return false;
        }
        self.snapshot.observations_used += 1;
        self.snapshot.estimated_bytes_used += estimated_bytes;
        true
    }
    pub fn reserve_experiment(&mut self) -> bool {
        if self.snapshot.experiments_used >= self.max_experiments {
            return false;
        }
        self.snapshot.experiments_used += 1;
        true
    }
    pub fn reserve_experiments(&mut self, count: usize) -> bool {
        if count == 0
            || count
                > self
                    .max_experiments
                    .saturating_sub(self.snapshot.experiments_used)
        {
            return false;
        }
        self.snapshot.experiments_used += count;
        true
    }
    pub fn snapshot(&self) -> &ResourceSnapshot {
        &self.snapshot
    }
    pub fn reset_window(&mut self) {
        self.snapshot = ResourceSnapshot {
            observations_used: 0,
            experiments_used: 0,
            estimated_bytes_used: 0,
        };
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CalibrationExample {
    pub score: f64,
    pub degraded_within_horizon: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CalibrationMetrics {
    pub samples: usize,
    pub brier_score: f64,
    pub log_loss: f64,
    pub expected_calibration_error: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RiskCalibrator {
    a: f64,
    b: f64,
    fitted: bool,
    samples: usize,
}

impl Default for RiskCalibrator {
    fn default() -> Self {
        Self {
            a: 0.0,
            b: 0.0,
            fitted: false,
            samples: 0,
        }
    }
}

impl RiskCalibrator {
    pub fn fit(&mut self, examples: &[CalibrationExample]) -> bool {
        let positives = examples
            .iter()
            .filter(|e| e.degraded_within_horizon)
            .count();
        let negatives = examples.len().saturating_sub(positives);
        if examples.len() < 30
            || positives < 5
            || negatives < 5
            || examples
                .iter()
                .any(|e| !e.score.is_finite() || !(0.0..=100.0).contains(&e.score))
        {
            self.fitted = false;
            self.samples = examples.len();
            return false;
        }
        let xs: Vec<f64> = examples.iter().map(|e| (e.score - 50.0) / 20.0).collect();
        let ys: Vec<f64> = examples
            .iter()
            .map(|e| if e.degraded_within_horizon { 1.0 } else { 0.0 })
            .collect();
        let mut a = 0.0;
        let mut b = ((positives as f64 / negatives as f64).ln()).clamp(-4.0, 4.0);
        let lr = 0.03;
        for _ in 0..1200 {
            let mut ga = 0.0;
            let mut gb = 0.0;
            for (&x, &y) in xs.iter().zip(ys.iter()) {
                let z = (a * x + b).clamp(-20.0, 20.0);
                let p = 1.0 / (1.0 + (-z).exp());
                ga += (p - y) * x;
                gb += p - y;
            }
            let n = examples.len() as f64;
            a = (a - lr * (ga / n + 0.001 * a)).clamp(-12.0, 12.0);
            b = (b - lr * gb / n).clamp(-12.0, 12.0);
        }
        if !a.is_finite() || !b.is_finite() {
            self.fitted = false;
            return false;
        }
        self.a = a;
        self.b = b;
        self.samples = examples.len();
        self.fitted = true;
        true
    }

    pub fn probability(&self, score: f64) -> Option<f64> {
        if !self.fitted || !score.is_finite() || !(0.0..=100.0).contains(&score) {
            return None;
        }
        let x = (score - 50.0) / 20.0;
        let z = (self.a * x + self.b).clamp(-20.0, 20.0);
        Some((1.0 / (1.0 + (-z).exp())).clamp(0.001, 0.999))
    }

    pub fn evaluate(&self, holdout: &[CalibrationExample]) -> Option<CalibrationMetrics> {
        if !self.fitted
            || holdout.is_empty()
            || holdout
                .iter()
                .any(|e| !e.score.is_finite() || !(0.0..=100.0).contains(&e.score))
        {
            return None;
        }
        let mut brier = 0.0;
        let mut log_loss = 0.0;
        let mut bins = [(0.0f64, 0.0f64, 0usize); 10];
        for e in holdout {
            let p = self.probability(e.score)?;
            let y = if e.degraded_within_horizon { 1.0 } else { 0.0 };
            brier += (p - y) * (p - y);
            log_loss -= y * p.ln() + (1.0 - y) * (1.0 - p).ln();
            let idx = ((p * 10.0).floor() as usize).min(9);
            bins[idx].0 += p;
            bins[idx].1 += y;
            bins[idx].2 += 1;
        }
        let n = holdout.len() as f64;
        let ece = bins
            .iter()
            .filter(|b| b.2 > 0)
            .map(|b| (b.2 as f64 / n) * ((b.0 / b.2 as f64) - (b.1 / b.2 as f64)).abs())
            .sum();
        Some(CalibrationMetrics {
            samples: holdout.len(),
            brier_score: brier / n,
            log_loss: log_loss / n,
            expected_calibration_error: ece,
        })
    }

    pub fn to_artifact_bytes(&self) -> Result<Vec<u8>, String> {
        if !self.fitted || !self.a.is_finite() || !self.b.is_finite() || self.samples < 30 {
            return Err("calibrator is not fitted".into());
        }
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(b"KTRISK01");
        out.extend_from_slice(&self.a.to_bits().to_be_bytes());
        out.extend_from_slice(&self.b.to_bits().to_be_bytes());
        out.extend_from_slice(&(self.samples as u64).to_be_bytes());
        Ok(out)
    }

    pub fn from_artifact_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() != 32 || &data[..8] != b"KTRISK01" {
            return Err("invalid risk calibrator artifact".into());
        }
        let a = f64::from_bits(u64::from_be_bytes(data[8..16].try_into().unwrap()));
        let b = f64::from_bits(u64::from_be_bytes(data[16..24].try_into().unwrap()));
        let samples = u64::from_be_bytes(data[24..32].try_into().unwrap());
        if !a.is_finite()
            || !b.is_finite()
            || a.abs() > 12.0
            || b.abs() > 12.0
            || samples < 30
            || samples > usize::MAX as u64
        {
            return Err("risk calibrator artifact outside safety limits".into());
        }
        Ok(Self {
            a,
            b,
            fitted: true,
            samples: samples as usize,
        })
    }

    pub fn save_artifact_atomic(&self, path: &std::path::Path) -> Result<(), String> {
        let bytes = self.to_artifact_bytes()?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!(
            "risk-calibrator-{}-{stamp}.tmp",
            std::process::id()
        ));
        let res = (|| -> Result<(), String> {
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)
                    .map_err(|e| format!("create calibrator temp: {e}"))?;
                f.write_all(&bytes)
                    .map_err(|e| format!("write calibrator: {e}"))?;
                f.sync_all().map_err(|e| format!("sync calibrator: {e}"))?;
            }
            #[cfg(not(unix))]
            std::fs::write(&tmp, &bytes).map_err(|e| format!("write calibrator: {e}"))?;
            std::fs::rename(&tmp, path).map_err(|e| format!("replace calibrator: {e}"))?;
            #[cfg(unix)]
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res
    }

    pub fn load_artifact(path: &std::path::Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("stat calibrator: {e}"))?;
        if meta.len() != 32 {
            return Err("risk calibrator artifact must be exactly 32 bytes".into());
        }
        let data = std::fs::read(path).map_err(|e| format!("read calibrator: {e}"))?;
        Self::from_artifact_bytes(&data)
    }

    pub fn is_fitted(&self) -> bool {
        self.fitted
    }
    pub fn samples(&self) -> usize {
        self.samples
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CalibratedPrediction {
    pub prediction: Prediction,
    pub degradation_probability: Option<f64>,
}

/// Bounded collector automatically producing horizon-labeled `score\t0|1` rows from live telemetry.
#[derive(Clone, Debug)]
pub struct CalibrationCollector {
    horizon: Duration,
    sample_interval: Duration,
    last_recorded: Option<Instant>,
    pending: VecDeque<(Instant, f64, bool)>,
    resolved: VecDeque<CalibrationExample>,
}

impl CalibrationCollector {
    pub fn new(horizon: Duration, sample_interval: Duration) -> Self {
        Self {
            horizon: horizon.max(Duration::from_secs(1)),
            sample_interval,
            last_recorded: None,
            pending: VecDeque::with_capacity(64),
            resolved: VecDeque::with_capacity(128),
        }
    }

    pub fn observe(&mut self, projected_severity: f64, degraded_now: bool, now: Instant) {
        if !projected_severity.is_finite() || !(0.0..=100.0).contains(&projected_severity) {
            return;
        }
        if degraded_now {
            for entry in &mut self.pending {
                if now.saturating_duration_since(entry.0) <= self.horizon {
                    entry.2 = true;
                }
            }
        }
        while let Some(&(ts, score, hit)) = self.pending.front() {
            if now.saturating_duration_since(ts) >= self.horizon {
                self.pending.pop_front();
                if self.resolved.len() >= MAX_RESOLVED_CALIBRATION {
                    self.resolved.pop_front();
                }
                self.resolved.push_back(CalibrationExample {
                    score,
                    degraded_within_horizon: hit,
                });
            } else {
                break;
            }
        }
        let due = self
            .last_recorded
            .map(|t| now.saturating_duration_since(t) >= self.sample_interval)
            .unwrap_or(true);
        if due {
            if self.pending.len() >= MAX_PENDING_CALIBRATION {
                self.pending.pop_front();
            }
            self.pending.push_back((now, projected_severity, false));
            self.last_recorded = Some(now);
        }
    }

    pub fn resolved_len(&self) -> usize {
        self.resolved.len()
    }
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
    pub fn resolved(&self) -> &VecDeque<CalibrationExample> {
        &self.resolved
    }

    pub fn export_tsv(&self) -> String {
        let mut out = String::with_capacity(self.resolved.len() * 10);
        for ex in &self.resolved {
            out.push_str(&format!(
                "{:.1}\t{}\n",
                ex.score,
                if ex.degraded_within_horizon { 1 } else { 0 }
            ));
        }
        out
    }
}

impl Default for CalibrationCollector {
    fn default() -> Self {
        Self::new(DEFAULT_CALIBRATION_HORIZON, Duration::from_secs(5))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct IntelligenceReport {
    pub prediction: Prediction,
    pub degradation_probability: Option<f64>,
    pub mode: NetworkMode,
    pub path: PathRanking,
    pub explanation: DecisionExplanation,
}

#[derive(Clone, Copy, Debug)]
struct BanditArm {
    ewma_reward: f64,
    /// Exponentially weighted reward variance (runtime stability penalty for flapping carriers).
    ewma_var: f64,
    pulls: u64,
    /// Unix time of the last update; 0 = never (fresh arm). Drives the staleness decay.
    last_ts: u64,
    /// Observations already accepted in the current second (runtime only, see the flood guard).
    burst: u8,
    /// Tracks last outcome (`true` = ok) so a sudden censorship flip (`ok -> fail`) bypasses
    /// the per-second flood guard once.
    last_ok: bool,
    flip_used: bool,
}

/// Evidence about a carrier loses half its weight after this long. Censorship changes, so an
/// arm that was great last week must not stay on top forever: its reward drifts back to the
/// neutral prior and its pull count shrinks, which raises its exploration bonus and makes the
/// bandit re-test it.
pub const BANDIT_HALF_LIFE_SECS: f64 = 86_400.0;
const BANDIT_PRIOR: f64 = 0.5;
const BANDIT_MAX_ARMS: usize = 128;
const BANDIT_MAX_PULLS: u64 = 1_000_000_000;
/// A failure counts as "shared fate" when another carrier failed within this many seconds: the
/// network (not this carrier) is the likely culprit, so the failure only counts half.
pub const SHARED_FATE_SECS: u64 = 10;
/// One arm accepts at most this many observations beyond the first in one second. A flood of
/// outcomes (a blip failing a hundred streams at once, or an attacker provoking failures) can no
/// longer swamp the learned reward and the pull count.
pub const BANDIT_BURST_MAX: u8 = 4;

impl BanditArm {
    /// The arm as it should be believed at `now` (staleness decay applied, nothing is mutated).
    fn decayed_at(&self, now: u64) -> BanditArm {
        if self.last_ts == 0 || now <= self.last_ts {
            return *self;
        }
        let age = (now - self.last_ts) as f64;
        let keep = 0.5f64.powf(age / BANDIT_HALF_LIFE_SECS);
        if !keep.is_finite() {
            return *self;
        }
        BanditArm {
            ewma_reward: BANDIT_PRIOR + (self.ewma_reward - BANDIT_PRIOR) * keep,
            ewma_var: self.ewma_var * keep,
            pulls: (self.pulls as f64 * keep).round() as u64,
            last_ts: self.last_ts,
            burst: self.burst,
            last_ok: self.last_ok,
            flip_used: self.flip_used,
        }
    }
}

/// Contextual UCB1 + EWMA bandit that learns which carrier performs best under each `NetworkMode`
/// (Normal / Watch / Degraded / Critical) so the tunnel adapts across censorship & radio regimes.
#[derive(Clone, Debug, Default)]
pub struct CarrierBandit {
    arms: HashMap<(NetworkMode, String), BanditArm>,
    /// Per local-hour carrier profile: filtering quality is strongly
    /// time-of-day dependent, and mode alone cannot express "sbsx is great at
    /// noon, dead at 21:00".
    hourly: HashMap<(u8, String), BanditArm>,
    total_pulls: u64,
    /// Carrier -> unix time of its last failure (runtime only; drives the shared-fate discount).
    recent_fails: HashMap<String, u64>,
}

impl CarrierBandit {
    /// Updates the arm for `(mode, carrier)` with a bounded reward in `[0.0, 1.0]`.
    pub fn record(
        &mut self,
        mode: NetworkMode,
        carrier: &str,
        ok: bool,
        rtt_ms: f64,
        loss_pct: f64,
    ) {
        self.record_at(mode, carrier, ok, rtt_ms, loss_pct, crate::util::now_unix());
    }

    /// `record` with an explicit clock (tests, replay).
    pub fn record_at(
        &mut self,
        mode: NetworkMode,
        carrier: &str,
        ok: bool,
        rtt_ms: f64,
        loss_pct: f64,
        now: u64,
    ) {
        if carrier.is_empty() || carrier.len() > 32 {
            return;
        }
        // f64::clamp passes NaN through, and one NaN reward would poison the arm's EWMA for good
        // (every later score is NaN, the arm can never be selected again): treat non-finite
        // measurements as the worst case instead.
        let rtt_ms = if rtt_ms.is_finite() { rtt_ms } else { 400.0 };
        let loss_pct = if loss_pct.is_finite() {
            loss_pct
        } else {
            100.0
        };
        let reward = if ok {
            let rtt_term = ((400.0 - rtt_ms.clamp(0.0, 400.0)) / 400.0) * 0.35;
            let loss_term = ((100.0 - loss_pct.clamp(0.0, 100.0)) / 100.0) * 0.35;
            (0.30 + rtt_term + loss_term).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let key = (mode, carrier.to_string());
        if self.arms.len() >= BANDIT_MAX_ARMS && !self.arms.contains_key(&key) {
            return;
        }
        // Shared fate: if a different carrier failed moments ago the whole network is probably
        // down, which says little about this carrier. A failure while others still work (or
        // nobody failed) keeps its full weight.
        let shared_fate = !ok
            && self.recent_fails.iter().any(|(c, ts)| {
                c.as_str() != carrier && now.saturating_sub(*ts) <= SHARED_FATE_SECS
            });
        let arm = self.arms.entry(key).or_insert(BanditArm {
            ewma_reward: BANDIT_PRIOR,
            ewma_var: 0.0,
            pulls: 0,
            last_ts: 0,
            burst: 0,
            last_ok: true,
            flip_used: false,
        });
        *arm = arm.decayed_at(now);
        // Flood guard with one-time `ok -> fail` flip exception so sudden censorship is recorded.
        if arm.pulls > 0 && arm.last_ts == now {
            if arm.burst >= BANDIT_BURST_MAX {
                if arm.last_ok && !ok && !arm.flip_used {
                    arm.flip_used = true;
                } else {
                    return;
                }
            } else {
                arm.burst += 1;
            }
        } else {
            arm.burst = 0;
            arm.flip_used = false;
        }
        arm.last_ok = ok;
        arm.last_ts = now;
        arm.pulls = arm.pulls.saturating_add(1);
        let mut alpha = if ok {
            (1.0 / (arm.pulls as f64 + 1.0)).max(0.18)
        } else {
            0.36
        };
        if shared_fate {
            alpha *= 0.5;
        }
        let diff = reward - arm.ewma_reward;
        arm.ewma_reward += alpha * diff;
        arm.ewma_var = (1.0 - alpha) * (arm.ewma_var + alpha * diff * diff);
        self.total_pulls = self.total_pulls.saturating_add(1);
        {
            let hour = crate::brain::local_hour(now);
            if self.hourly.len() < 24 * 32 || self.hourly.contains_key(&(hour, carrier.to_string()))
            {
                let h = self
                    .hourly
                    .entry((hour, carrier.to_string()))
                    .or_insert(BanditArm {
                        ewma_reward: BANDIT_PRIOR,
                        ewma_var: 0.0,
                        pulls: 0,
                        last_ts: 0,
                        burst: 0,
                        last_ok: true,
                        flip_used: false,
                    });
                *h = h.decayed_at(now);
                h.pulls = h.pulls.saturating_add(1);
                let ha = if ok { 0.18 } else { 0.36 };
                h.ewma_reward += ha * (reward - h.ewma_reward);
                h.last_ts = now;
                h.last_ok = ok;
            }
        }
        if !ok {
            if self.recent_fails.len() >= 64 {
                self.recent_fails.clear();
            }
            self.recent_fails.insert(carrier.to_string(), now);
        }
        self.recent_fails
            .retain(|_, ts| now.saturating_sub(*ts) <= 60);
        crate::stats::INTELLIGENCE_BANDIT_UPDATES
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Selects the highest-UCB1 carrier from `candidates` for the given `mode`.
    pub fn select(&self, mode: NetworkMode, candidates: &[&str]) -> Option<String> {
        self.select_at(mode, candidates, crate::util::now_unix())
    }

    /// `select` with an explicit clock. Stale arms are decayed first, so a carrier nobody has
    /// tried for days gets a large exploration bonus again.
    pub fn select_at(&self, mode: NetworkMode, candidates: &[&str], now: u64) -> Option<String> {
        let total = (self.total_pulls.max(1)) as f64;
        let mut best: Option<(&str, f64)> = None;
        for &c in candidates {
            let score = match self.arms.get(&(mode, c.to_string())) {
                None => 1.25, // encourage bounded exploration of unseen carriers
                Some(arm) => {
                    let arm = arm.decayed_at(now);
                    let explore = (0.35 * total.ln() / (arm.pulls.max(1) as f64)).sqrt();
                    let stability_pen = 0.10 * arm.ewma_var.max(0.0).sqrt();
                    arm.ewma_reward + explore - stability_pen
                }
            };
            let score = if score.is_finite() { score } else { 0.0 };
            if best.map_or(true, |(_, bs)| score > bs) {
                best = Some((c, score));
            }
        }
        best.map(|(c, _)| c.to_string())
    }

    pub fn arm_reward(&self, mode: NetworkMode, carrier: &str) -> Option<(f64, u64)> {
        self.arms
            .get(&(mode, carrier.to_string()))
            .map(|a| (a.ewma_reward, a.pulls))
    }

    /// Reward of a carrier averaged over every network mode, weighted by (decayed) pulls, plus the
    /// total decayed pull count. `None` when the carrier was never observed. Autopilot uses this
    /// so its switching and the tunnel's own learning stop disagreeing.
    pub fn carrier_reward_at(&self, carrier: &str, now: u64) -> Option<(f64, u64)> {
        let (mut wsum, mut psum) = (0.0f64, 0u64);
        // Real observed pulls, reported to callers; the hourly blend below
        // only weights the average and must not inflate the count.
        let mut real_pulls = 0u64;
        for ((_, c), arm) in self.arms.iter() {
            if c == carrier {
                let a = arm.decayed_at(now);
                wsum += a.ewma_reward * a.pulls as f64;
                psum = psum.saturating_add(a.pulls);
                real_pulls = real_pulls.saturating_add(a.pulls);
            }
        }
        // Blend this local hour's profile (and neighbours at half weight) with
        // double weight: "how does this carrier do at this time of day" is the
        // question ranking actually asks.
        let hour = crate::brain::local_hour(now);
        for (h, weight) in [((hour + 23) % 24, 1.0), (hour, 2.0), ((hour + 1) % 24, 1.0)] {
            if let Some(arm) = self.hourly.get(&(h, carrier.to_string())) {
                let a = arm.decayed_at(now);
                if a.pulls > 0 {
                    wsum += a.ewma_reward * a.pulls as f64 * weight;
                    psum = psum.saturating_add((a.pulls as f64 * weight) as u64);
                }
            }
        }
        if psum == 0 {
            None
        } else {
            Some(((wsum / psum as f64).clamp(0.0, 1.0), real_pulls))
        }
    }

    /// Learned reward of `carrier` in one local hour (decayed), for reports.
    pub fn hourly_reward_at(&self, hour: u8, carrier: &str, now: u64) -> Option<(f64, u64)> {
        self.hourly
            .get(&(hour % 24, carrier.to_string()))
            .map(|a| a.decayed_at(now))
            .filter(|a| a.pulls > 0)
            .map(|a| (a.ewma_reward, a.pulls))
    }

    /// Discounted-UCB decay for network regime shifts.
    pub fn decay_all(&mut self, gamma: f64) {
        let g = if gamma.is_finite() {
            gamma.clamp(0.50, 0.99)
        } else {
            0.85
        };
        let mut new_total = 0u64;
        for arm in self.arms.values_mut() {
            arm.pulls = ((arm.pulls as f64) * g).round().max(1.0) as u64;
            new_total = new_total.saturating_add(arm.pulls);
        }
        self.total_pulls = new_total;
    }

    /// Learned table for operators: `(mode, carrier, reward, pulls)`, best reward first per mode.
    pub fn table_at(&self, now: u64) -> Vec<(NetworkMode, String, f64, u64)> {
        let mut v: Vec<(NetworkMode, String, f64, u64)> = self
            .arms
            .iter()
            .map(|((m, c), a)| {
                let d = a.decayed_at(now);
                (*m, c.clone(), d.ewma_reward, d.pulls)
            })
            .collect();
        v.sort_by(|a, b| {
            a.0.level()
                .cmp(&b.0.level())
                .then(b.2.total_cmp(&a.2))
                .then(a.1.cmp(&b.1))
        });
        v
    }

    /// Text form of the learned state: `P|total` then `B|mode|carrier|reward|pulls|last_ts` lines.
    pub fn to_text(&self) -> String {
        let mut o = format!("P|{}\n", self.total_pulls);
        let mut keys: Vec<&(NetworkMode, String)> = self.arms.keys().collect();
        keys.sort_by(|a, b| a.0.level().cmp(&b.0.level()).then(a.1.cmp(&b.1)));
        for k in keys {
            let a = &self.arms[k];
            let name: String =
                k.1.chars()
                    .map(|ch| {
                        if ch == '|' || ch.is_control() {
                            '_'
                        } else {
                            ch
                        }
                    })
                    .collect();
            o.push_str(&format!(
                "B|{}|{}|{:.6}|{}|{}\n",
                k.0.as_str(),
                name,
                a.ewma_reward,
                a.pulls,
                a.last_ts
            ));
        }
        let mut hkeys: Vec<&(u8, String)> = self.hourly.keys().collect();
        hkeys.sort();
        for k in hkeys {
            let a = &self.hourly[k];
            let name: String =
                k.1.chars()
                    .map(|ch| {
                        if ch == '|' || ch.is_control() {
                            '_'
                        } else {
                            ch
                        }
                    })
                    .collect();
            o.push_str(&format!(
                "H|{}|{}|{:.6}|{}|{}\n",
                k.0, name, a.ewma_reward, a.pulls, a.last_ts
            ));
        }
        o
    }

    /// Parses `to_text`. Anything malformed is skipped (a damaged file must never stop the tunnel),
    /// every number is range-checked, and the arm count stays capped.
    pub fn from_text(s: &str) -> CarrierBandit {
        let mut b = CarrierBandit::default();
        for l in s.lines() {
            let p: Vec<&str> = l.splitn(6, '|').collect();
            match p.as_slice() {
                ["P", n] => {
                    if let Ok(n) = n.parse::<u64>() {
                        b.total_pulls = n.min(BANDIT_MAX_PULLS);
                    }
                }
                ["B", mode, carrier, reward, pulls, ts] => {
                    let (Some(mode), Ok(reward), Ok(pulls), Ok(ts)) = (
                        NetworkMode::parse(mode),
                        reward.parse::<f64>(),
                        pulls.parse::<u64>(),
                        ts.parse::<u64>(),
                    ) else {
                        continue;
                    };
                    if carrier.is_empty()
                        || carrier.len() > 32
                        || !reward.is_finite()
                        || b.arms.len() >= BANDIT_MAX_ARMS
                    {
                        continue;
                    }
                    b.arms.insert(
                        (mode, (*carrier).to_string()),
                        BanditArm {
                            ewma_reward: reward.clamp(0.0, 1.0),
                            ewma_var: 0.0,
                            pulls: pulls.min(BANDIT_MAX_PULLS),
                            last_ts: ts,
                            burst: 0,
                            last_ok: true,
                            flip_used: false,
                        },
                    );
                }
                ["H", hour, carrier, reward, pulls, ts] => {
                    let (Ok(hour), Ok(reward), Ok(pulls), Ok(ts)) = (
                        hour.parse::<u8>(),
                        reward.parse::<f64>(),
                        pulls.parse::<u64>(),
                        ts.parse::<u64>(),
                    ) else {
                        continue;
                    };
                    if hour >= 24
                        || carrier.is_empty()
                        || carrier.len() > 32
                        || !reward.is_finite()
                        || b.hourly.len() >= 24 * 32
                    {
                        continue;
                    }
                    b.hourly.insert(
                        (hour, (*carrier).to_string()),
                        BanditArm {
                            ewma_reward: reward.clamp(0.0, 1.0),
                            ewma_var: 0.0,
                            pulls: pulls.min(BANDIT_MAX_PULLS),
                            last_ts: ts,
                            burst: 0,
                            last_ok: true,
                            flip_used: false,
                        },
                    );
                }
                _ => {}
            }
        }
        b
    }
}

fn global_bandit() -> &'static std::sync::Mutex<CarrierBandit> {
    static B: std::sync::OnceLock<std::sync::Mutex<CarrierBandit>> = std::sync::OnceLock::new();
    B.get_or_init(|| std::sync::Mutex::new(CarrierBandit::default()))
}

fn current_global_mode() -> NetworkMode {
    match crate::stats::INTELLIGENCE_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => NetworkMode::Watch,
        2 => NetworkMode::Degraded,
        3 => NetworkMode::Critical,
        _ => NetworkMode::Normal,
    }
}

/// Feeds a live carrier dial/session outcome into the process-wide contextual regime bandit.
pub fn record_global_carrier_outcome(carrier: &str, ok: bool, rtt_ms: f64, loss_pct: f64) {
    let mode = current_global_mode();
    let mut g = global_bandit().lock().unwrap_or_else(|e| e.into_inner());
    g.record(mode, carrier, ok, rtt_ms, loss_pct);
    BANDIT_VERSION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Returns the bandit's learned preferred carrier for the current network regime.
pub fn recommended_global_carrier(candidates: &[&str]) -> Option<String> {
    let mode = current_global_mode();
    let g = global_bandit().lock().unwrap_or_else(|e| e.into_inner());
    g.select(mode, candidates)
}

/// Reward (0..1) and decayed sample count the process-wide bandit has learned for `carrier`,
/// across all network modes. `None` until the carrier has been observed.
pub fn global_carrier_reward(carrier: &str) -> Option<(f64, u64)> {
    let g = global_bandit().lock().unwrap_or_else(|e| e.into_inner());
    g.carrier_reward_at(carrier, crate::util::now_unix())
}

/// Where the learned bandit is persisted. `PEYVAND_LEARN_STATE=off` disables persistence.
pub fn learn_state_path() -> Option<String> {
    match std::env::var("PEYVAND_LEARN_STATE") {
        Ok(v) if v.eq_ignore_ascii_case("off") || v.is_empty() => None,
        Ok(v) => Some(v),
        Err(_) => Some("/var/lib/peyvand/bandit.state".to_string()),
    }
}

/// Loads the persisted bandit into the process-wide one. Returns the number of arms restored.
/// A missing or damaged file is not an error: the bandit simply starts empty.
pub fn load_global_bandit(path: &str) -> usize {
    let Ok(text) = std::fs::read_to_string(path) else {
        return 0;
    };
    let loaded = CarrierBandit::from_text(&text);
    let n = loaded.arms.len();
    if n > 0 {
        *global_bandit().lock().unwrap_or_else(|e| e.into_inner()) = loaded;
    }
    n
}

/// Writes the process-wide bandit atomically (mode 0600).
pub fn save_global_bandit(path: &str) -> bool {
    let text = global_bandit()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .to_text();
    crate::util::write_atomic(path, text.as_bytes(), 0o600).is_ok()
}

/// Restores the learned carrier knowledge and keeps it saved (every 5 minutes, only when it
/// changed). Before this, everything the bandit learned was lost on each restart.
pub fn spawn_bandit_persistence() {
    let Some(path) = learn_state_path() else {
        return;
    };
    let n = load_global_bandit(&path);
    if n > 0 {
        eprintln!("[intelligence] restored {n} learned carrier arm(s) from {path}");
    }
    tokio::spawn(async move {
        let mut saved_version = BANDIT_VERSION.load(std::sync::atomic::Ordering::Relaxed);
        let mut warned = false;
        loop {
            tokio::time::sleep(Duration::from_secs(300)).await;
            let v = BANDIT_VERSION.load(std::sync::atomic::Ordering::Relaxed);
            if v == saved_version {
                continue;
            }
            if save_global_bandit(&path) {
                saved_version = v;
            } else if !warned {
                warned = true;
                eprintln!("[intelligence] cannot save learned state to {path} (will keep retrying quietly)");
            }
        }
    });
}

/// Saves the learned bandit right now if this process learned anything (used on shutdown, so a
/// restart no longer loses up to 5 minutes of learning). A process that never observed a dial
/// (an Exit without carrier races, say) never overwrites the file.
pub fn flush_learned_state() {
    if BANDIT_VERSION.load(std::sync::atomic::Ordering::Relaxed) == 0 {
        return;
    }
    if let Some(path) = learn_state_path() {
        let _ = save_global_bandit(&path);
    }
}

/// Bumped on every observation so the saver knows whether anything changed.
static BANDIT_VERSION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct NetworkIntelligence {
    predictors: HashMap<String, PredictiveEngine>,
    controllers: HashMap<String, AdaptiveController>,
    paths: PathIntelligence,
    budget: HardResourceBudget,
    calibrator: RiskCalibrator,
    collector: CalibrationCollector,
    bandit: CarrierBandit,
}

impl NetworkIntelligence {
    pub fn new() -> Self {
        let calibrator = match std::env::var_os("PEYVAND_RISK_CALIBRATOR_PATH")
            .map(std::path::PathBuf::from)
        {
            Some(path) => {
                match RiskCalibrator::load_artifact(&path) {
                    Ok(c) => c,
                    Err(err) => {
                        eprintln!("[intelligence] risk calibrator load failed; probabilities disabled: {err}");
                        RiskCalibrator::default()
                    }
                }
            }
            None => RiskCalibrator::default(),
        };
        Self {
            predictors: HashMap::new(),
            controllers: HashMap::new(),
            paths: PathIntelligence::default(),
            budget: HardResourceBudget::new(100_000, 256, 8 * 1024 * 1024),
            calibrator,
            collector: CalibrationCollector::default(),
            bandit: CarrierBandit::default(),
        }
    }

    pub fn observe_carrier_outcome(
        &mut self,
        mode: NetworkMode,
        carrier: &str,
        ok: bool,
        rtt_ms: f64,
        loss_pct: f64,
    ) {
        self.bandit.record(mode, carrier, ok, rtt_ms, loss_pct);
    }

    pub fn recommend_carrier(&self, mode: NetworkMode, candidates: &[&str]) -> Option<String> {
        self.bandit.select(mode, candidates)
    }

    pub fn observe(
        &mut self,
        path_id: &str,
        sample: NetworkSample,
        now: Instant,
    ) -> Option<IntelligenceReport> {
        if !sample.is_valid() || path_id.is_empty() || path_id.len() > 96 {
            return None;
        }
        let est_bytes = std::mem::size_of::<NetworkSample>();
        if !self.budget.reserve_observation(est_bytes) {
            self.budget.reset_window();
            if !self.budget.reserve_observation(est_bytes) {
                return None;
            }
        }
        // Reclaim expired paths together with their predictor/controller state.
        if self
            .paths
            .paths
            .get(path_id)
            .and_then(|p| p.last_seen)
            .is_some_and(|t| now.saturating_duration_since(t) > PATH_STALE_AFTER)
        {
            self.remove_path(path_id);
        }
        if !self.predictors.contains_key(path_id) && self.predictors.len() >= MAX_PATHS {
            let expired = self
                .paths
                .paths
                .iter()
                .filter_map(|(id, p)| Some((p.last_seen?, id)))
                .filter(|(t, _)| now.saturating_duration_since(*t) > PATH_STALE_AFTER)
                .min()
                .map(|(_, id)| id.clone());
            if let Some(id) = expired {
                self.remove_path(&id);
            }
        }
        if !self.predictors.contains_key(path_id) && self.predictors.len() >= MAX_PATHS {
            return None;
        }
        if !self.controllers.contains_key(path_id) && self.controllers.len() >= MAX_PATHS {
            return None;
        }
        let calibrator = self.calibrator;
        let calibrated = self
            .predictors
            .entry(path_id.to_string())
            .or_insert_with(|| PredictiveEngine::new(4))
            .observe_calibrated(sample, &calibrator);
        let prediction = calibrated.prediction;
        let degradation_probability = calibrated.degradation_probability;
        let mode = self
            .controllers
            .entry(path_id.to_string())
            .or_insert_with(|| AdaptiveController::new(DEFAULT_COOLDOWN))
            .observe(
                prediction.projected_severity.max(prediction.severity_now),
                now,
            );
        let path = self.paths.observe_at(path_id, sample, now)?;
        let explanation = explain(sample, mode);
        // Lower threshold so degradation is detected earlier on harsh Iranian links
        let degraded_now = matches!(mode, NetworkMode::Degraded | NetworkMode::Critical)
            || prediction.severity_now >= 55;
        self.collector
            .observe(prediction.projected_severity as f64, degraded_now, now);
        Some(IntelligenceReport {
            prediction,
            degradation_probability,
            mode,
            path,
            explanation,
        })
    }

    /// Build a compact network context suitable for feeding the TransportRegistry
    /// optimization core. Aggregates the strongest signals across all known paths.
    /// Returns (loss_per_mille, max_rtt_ms, censor_pressure 0.0–1.0).
    pub fn network_context(&self) -> (u16, f64, f64) {
        let mut rankings = self.paths.rank();
        rankings.retain(|r| self.paths.is_fresh(&r.path_id));
        let (Some(best), Some(worst)) = (rankings.first(), rankings.last()) else {
            return (0, 0.0, 0.0);
        };
        let (worst_loss, worst_rtt, worst_severity) = self.paths.aggregate_stress();
        // The carrier core will actually use the best path, so weight it more than the worst-case:
        // one dead standby path must not force heavy FEC/pacing onto a healthy primary path.
        let (best_loss, best_rtt, best_severity) =
            self.paths
                .stress_of(&best.path_id)
                .unwrap_or((worst_loss, worst_rtt, worst_severity));
        let max_loss = 0.7 * best_loss + 0.3 * worst_loss;
        let max_rtt = 0.7 * best_rtt + 0.3 * worst_rtt;
        let max_severity = 0.7 * best_severity + 0.3 * worst_severity;

        let mut censor_pressure = 0.0f64;
        if max_severity > 55.0 {
            censor_pressure = ((max_severity - 40.0) / 60.0).clamp(0.0, 1.0);
        }
        // Best path still mediocre → raise pressure
        if best.score < 55.0 {
            censor_pressure = censor_pressure.max(0.55);
        }
        if worst.score < 35.0 {
            // A blocked path is a censorship signal, but if a good path exists the pressure is lower.
            let floor = if best.score >= 75.0 { 0.60 } else { 0.80 };
            censor_pressure = censor_pressure.max(floor);
        }
        // High loss alone is a strong DPI / throttling signal
        if max_loss > 8.0 {
            censor_pressure = censor_pressure.max(0.45);
        }
        let loss_pm = (max_loss * 10.0).round().clamp(0.0, 1000.0) as u16;
        (loss_pm, max_rtt, censor_pressure.clamp(0.0, 1.0))
    }

    /// Recommends the best SBS-X radio/stealth profile from learned path telemetry.
    pub fn recommend_sbsx_profile(&self) -> crate::sbsx::SbsxProfile {
        let (loss_pm, rtt, pressure) = self.network_context();
        if pressure >= 0.75 && loss_pm >= 60 {
            crate::sbsx::SbsxProfile::BlackoutHybrid
        } else if pressure >= 0.60 {
            crate::sbsx::SbsxProfile::HostileStealth
        } else if rtt >= 450.0 && loss_pm >= 80 {
            crate::sbsx::SbsxProfile::RfHalfDuplex
        } else {
            crate::sbsx::SbsxProfile::WispBrutal
        }
    }

    pub fn fit_calibrator(&mut self, examples: &[CalibrationExample]) -> bool {
        let previous = self.calibrator;
        if !self.calibrator.fit(examples) {
            return false;
        }
        if let Some(path) =
            std::env::var_os("PEYVAND_RISK_CALIBRATOR_PATH").map(std::path::PathBuf::from)
        {
            if self.calibrator.save_artifact_atomic(&path).is_err() {
                self.calibrator = previous;
                return false;
            }
        }
        true
    }

    pub fn reload_calibrator(&mut self) -> bool {
        let Some(path) =
            std::env::var_os("PEYVAND_RISK_CALIBRATOR_PATH").map(std::path::PathBuf::from)
        else {
            return false;
        };
        let Ok(calibrator) = RiskCalibrator::load_artifact(&path) else {
            return false;
        };
        self.calibrator = calibrator;
        true
    }

    pub fn score_for_path(&self, path_id: &str) -> Option<(f64, u64)> {
        self.paths.score_for(path_id)
    }
    pub fn rank_paths(&self) -> Vec<PathRanking> {
        self.paths.rank()
    }
    pub fn calibration_samples(&self) -> usize {
        self.collector.resolved_len()
    }
    pub fn export_calibration_tsv(&self) -> String {
        self.collector.export_tsv()
    }
    pub fn remove_path(&mut self, path_id: &str) -> bool {
        let a = self.predictors.remove(path_id).is_some();
        let b = self.controllers.remove(path_id).is_some();
        let c = self.paths.remove_path(path_id);
        a || b || c
    }
    pub fn path_count(&self) -> usize {
        self.paths.len()
    }
    pub fn reset_budget_window(&mut self) {
        self.budget.reset_window();
    }
}

impl Default for NetworkIntelligence {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwinScenario {
    Clean,
    AddedLatency,
    RandomLoss,
    Jitter,
    Throttle,
    IntermittentOutage,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DigitalTwinConfig {
    pub packet_size_bytes: usize,
    pub link_capacity_kbps: f64,
    pub offered_load_kbps: f64,
    pub queue_capacity_packets: usize,
    pub base_latency_ms: f64,
    pub random_seed: u64,
    pub outage_period_steps: usize,
    pub outage_length_steps: usize,
}

impl Default for DigitalTwinConfig {
    fn default() -> Self {
        Self {
            packet_size_bytes: 1200,
            link_capacity_kbps: 10_000.0,
            offered_load_kbps: 2_000.0,
            queue_capacity_packets: 64,
            base_latency_ms: 40.0,
            random_seed: 0x4b48_594d_414c_49,
            outage_period_steps: 40,
            outage_length_steps: 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DigitalTwinReport {
    pub scenario: TwinScenario,
    pub steps: usize,
    pub packets_generated: u64,
    pub packets_delivered: u64,
    pub packets_dropped: u64,
    pub mean_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub peak_queue_packets: usize,
    pub goodput_kbps: f64,
    pub mean_severity: f64,
}

fn next_rng(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state
}

/// v0.15.1: seed-derived outage schedule (phase rng, period, length, first start step).
fn outage_schedule_start(cfg: &DigitalTwinConfig) -> (u64, usize, usize, usize) {
    let mut phase_rng = cfg.random_seed ^ 0x9e37_79b9_7f4a_7c15;
    let period = cfg.outage_period_steps.max(1);
    let outage_len = cfg.outage_length_steps.min(period);
    let start = (next_rng(&mut phase_rng) as usize) % period;
    (phase_rng, period, outage_len, start)
}

pub fn simulate_packet_twin(
    base: NetworkSample,
    scenario: TwinScenario,
    steps: usize,
    cfg: DigitalTwinConfig,
) -> Option<DigitalTwinReport> {
    if !base.is_valid()
        || cfg.packet_size_bytes == 0
        || !cfg.link_capacity_kbps.is_finite()
        || cfg.link_capacity_kbps <= 0.0
        || !cfg.offered_load_kbps.is_finite()
        || cfg.offered_load_kbps <= 0.0
        || !cfg.base_latency_ms.is_finite()
        || cfg.base_latency_ms < 0.0
        || cfg.queue_capacity_packets == 0
    {
        return None;
    }
    let steps = steps.clamp(1, 100_000);
    let packet_bits = cfg.packet_size_bytes as f64 * 8.0;
    let arrivals_per_step = (cfg.offered_load_kbps * 1000.0 / packet_bits / 10.0).max(0.01);
    let service_per_step = (cfg.link_capacity_kbps * 1000.0 / packet_bits / 10.0).max(0.01);

    let mut queue = 0.0f64;
    let mut arrival_credit = 0.0f64;
    let mut service_credit = 0.0f64;
    let mut rng = cfg.random_seed;
    let mut generated = 0u64;
    let mut delivered = 0u64;
    let mut dropped = 0u64;
    let mut peak_queue = 0usize;
    let mut latencies = Vec::with_capacity(steps);
    let mut severity_sum = 0.0;

    // v0.15.1: outage windows start at a seed-derived phase and each period is shifted by a seeded
    // jitter (<= 1/4 period), so strategies cannot overfit a fixed time grid. Deterministic per
    // seed; a separate generator keeps the packet loss/jitter sequence unchanged.
    let (mut phase_rng, period, outage_len, mut outage_start) = outage_schedule_start(&cfg);

    for i in 0..steps {
        if cfg.outage_period_steps > 0 && i >= outage_start + period {
            outage_start += period + (next_rng(&mut phase_rng) as usize) % (period / 4 + 1);
        }
        let outage = scenario == TwinScenario::IntermittentOutage
            && cfg.outage_period_steps > 0
            && i >= outage_start
            && i < outage_start + outage_len;
        let mut loss_pct = base.loss_pct;
        let mut capacity_scale = 1.0;
        let mut latency_add = 0.0;
        match scenario {
            TwinScenario::Clean => {}
            TwinScenario::AddedLatency => latency_add = 150.0,
            TwinScenario::RandomLoss => {
                loss_pct = (loss_pct
                    + if next_rng(&mut rng) % 100 < 8 {
                        8.0
                    } else {
                        1.0
                    })
                .min(100.0)
            }
            TwinScenario::Jitter => latency_add = (next_rng(&mut rng) % 100) as f64,
            TwinScenario::Throttle => capacity_scale = 0.25,
            TwinScenario::IntermittentOutage => {}
        }

        arrival_credit += arrivals_per_step;
        let new_pkts = arrival_credit.floor() as u64;
        arrival_credit -= new_pkts as f64;
        generated += new_pkts;

        let mut step_dropped = 0u64;
        for _ in 0..new_pkts {
            if outage || (next_rng(&mut rng) % 10_000) < (loss_pct * 100.0) as u64 {
                dropped += 1;
                step_dropped += 1;
            } else if queue + 1.0 <= cfg.queue_capacity_packets as f64 {
                queue += 1.0;
            } else {
                dropped += 1;
                step_dropped += 1;
            }
        }
        peak_queue = peak_queue.max(queue.ceil() as usize);

        let effective_service = if outage {
            0.0
        } else {
            service_per_step * capacity_scale
        };
        service_credit = (service_credit + effective_service).min(effective_service);
        let served = service_credit.floor().min(queue).max(0.0);
        service_credit -= served;
        queue = (queue - served).max(0.0);
        delivered += served as u64;

        let eff_cap_kbps = (cfg.link_capacity_kbps * capacity_scale).max(1.0);
        let queue_delay = queue * packet_bits / (eff_cap_kbps * 1000.0) * 1000.0;
        let latency = cfg.base_latency_ms + latency_add + queue_delay;
        latencies.push(latency);

        let mut sample = base;
        sample.rtt_ms = latency;
        sample.loss_pct = if new_pkts > 0 {
            (step_dropped as f64 * 100.0 / new_pkts as f64).max(loss_pct)
        } else {
            loss_pct
        };
        if scenario == TwinScenario::Throttle {
            sample.goodput_kbps = sample.goodput_kbps.min(eff_cap_kbps);
        }
        if scenario == TwinScenario::Jitter {
            sample.jitter_ms += latency_add;
        }
        if outage {
            sample.connect_success_pct = 0.0;
        }
        severity_sum += sample.severity() as f64;
    }

    latencies.sort_by(|a, b| a.total_cmp(b));
    let mean_latency = latencies.iter().sum::<f64>() / latencies.len().max(1) as f64;
    let p95_idx = ((latencies.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(latencies.len().saturating_sub(1));
    let elapsed_secs = steps as f64 / 10.0;
    let goodput_kbps = delivered as f64 * packet_bits / elapsed_secs.max(0.1) / 1000.0;
    Some(DigitalTwinReport {
        scenario,
        steps,
        packets_generated: generated,
        packets_delivered: delivered,
        packets_dropped: dropped,
        mean_latency_ms: mean_latency,
        p95_latency_ms: latencies[p95_idx],
        peak_queue_packets: peak_queue,
        goodput_kbps,
        mean_severity: severity_sum / steps as f64,
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ExperimentObservation {
    pub scenario: TwinScenario,
    pub baseline_severity: f64,
    pub candidate_severity: f64,
    pub samples: usize,
}

#[derive(Clone, Debug)]
pub struct AdaptiveExperimentManager {
    observations: Vec<ExperimentObservation>,
    max_records: usize,
}

impl Default for AdaptiveExperimentManager {
    fn default() -> Self {
        Self {
            observations: Vec::with_capacity(MAX_EXPERIMENTS),
            max_records: MAX_EXPERIMENTS,
        }
    }
}

impl AdaptiveExperimentManager {
    pub fn record(&mut self, observation: ExperimentObservation) -> bool {
        if observation.samples == 0
            || !observation.baseline_severity.is_finite()
            || !observation.candidate_severity.is_finite()
        {
            return false;
        }
        if self.observations.len() == self.max_records {
            self.observations.remove(0);
        }
        self.observations.push(observation);
        true
    }

    pub fn next_scenario(&self) -> TwinScenario {
        let all = [
            TwinScenario::Clean,
            TwinScenario::AddedLatency,
            TwinScenario::RandomLoss,
            TwinScenario::Jitter,
            TwinScenario::Throttle,
            TwinScenario::IntermittentOutage,
        ];
        let mut best = all[0];
        let mut best_score = f64::NEG_INFINITY;
        let total = self.observations.len().max(1) as f64;
        for scenario in all {
            let rows: Vec<_> = self
                .observations
                .iter()
                .filter(|o| o.scenario == scenario)
                .collect();
            let score = if rows.is_empty() {
                1_000.0
            } else {
                let mean_gain = rows
                    .iter()
                    .map(|o| o.baseline_severity - o.candidate_severity)
                    .sum::<f64>()
                    / rows.len() as f64;
                mean_gain + (2.0 * total.ln() / rows.len() as f64).sqrt()
            };
            if score > best_score {
                best_score = score;
                best = scenario;
            }
        }
        best
    }

    pub fn run_next_scenario(
        &mut self,
        base: NetworkSample,
        steps: usize,
        cfg: DigitalTwinConfig,
        budget: &mut HardResourceBudget,
    ) -> Option<DigitalTwinReport> {
        if !budget.reserve_experiments(1)
            || !budget.reserve_observation(std::mem::size_of::<ExperimentObservation>())
        {
            return None;
        }
        let scenario = self.next_scenario();
        let report = simulate_packet_twin(base, scenario, steps, cfg)?;
        let _ = self.record(ExperimentObservation {
            scenario,
            baseline_severity: base.severity() as f64,
            candidate_severity: report.mean_severity,
            samples: report.steps,
        });
        Some(report)
    }

    pub fn compare_configs(
        &mut self,
        base: NetworkSample,
        scenario: TwinScenario,
        steps: usize,
        baseline_cfg: DigitalTwinConfig,
        candidate_cfg: DigitalTwinConfig,
        budget: &mut HardResourceBudget,
    ) -> Option<(DigitalTwinReport, DigitalTwinReport)> {
        if !budget.reserve_experiments(2)
            || !budget.reserve_observation(std::mem::size_of::<ExperimentObservation>())
        {
            return None;
        }
        let candidate_cfg = DigitalTwinConfig {
            random_seed: baseline_cfg.random_seed,
            ..candidate_cfg
        };
        let baseline = simulate_packet_twin(base, scenario, steps, baseline_cfg)?;
        let candidate = simulate_packet_twin(base, scenario, steps, candidate_cfg)?;
        let _ = self.record(ExperimentObservation {
            scenario,
            baseline_severity: baseline.mean_severity,
            candidate_severity: candidate.mean_severity,
            samples: steps.max(1),
        });
        Some((baseline, candidate))
    }

    pub fn observations(&self) -> &[ExperimentObservation] {
        &self.observations
    }
}

/// Unified tactical directive emitted by Intelligence v5 to steer all harsh-network cores
/// (`SIMORGH`, `BARAN`, `FNT`, `KAVIR`, `SARAB`, `SBS-X+MORPH`, `PULSE-FHSS`, `DSSS-CHIRP`, `DTN-ARK`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TacticalAdvice {
    pub mode: NetworkMode,
    pub fec_confidence: f64,
    pub force_open_loop_rain: bool,
    pub enable_low_entropy_cover: bool,
    pub suggested_wire_mtu: usize,
    pub kavir_stride: usize,
    pub require_canary_probe: bool,
    pub micro_survival: bool,
    pub enable_microflow_rotation: bool,
    pub enable_speculative_hedge: bool,
    pub recommended_morph: &'static str,
    pub radio_spread_factor: u8,
    pub dtn_store_forward: bool,
}

impl TacticalAdvice {
    pub fn compute(mode: NetworkMode, loss_pct: f64, ack_timeouts: u32, pmtu_drop: bool) -> Self {
        Self::compute_full(mode, loss_pct, ack_timeouts, pmtu_drop, false, false)
    }

    pub fn compute_full(
        mode: NetworkMode,
        loss_pct: f64,
        ack_timeouts: u32,
        pmtu_drop: bool,
        flow_guillotine: bool,
        drift_detected: bool,
    ) -> Self {
        let loss = if loss_pct.is_finite() {
            loss_pct.clamp(0.0, 100.0)
        } else {
            50.0
        };
        let open_loop = matches!(mode, NetworkMode::Critical) || ack_timeouts >= 3;
        let micro_survival = matches!(mode, NetworkMode::Critical) || loss >= 45.0;
        let microflow =
            flow_guillotine || matches!(mode, NetworkMode::Degraded | NetworkMode::Critical);
        let hedge = drift_detected
            || matches!(
                mode,
                NetworkMode::Watch | NetworkMode::Degraded | NetworkMode::Critical
            );
        match mode {
            NetworkMode::Normal => Self {
                mode,
                fec_confidence: 0.95,
                force_open_loop_rain: open_loop,
                enable_low_entropy_cover: flow_guillotine,
                suggested_wire_mtu: if pmtu_drop { 680 } else { 1240 },
                kavir_stride: 6,
                require_canary_probe: drift_detected,
                micro_survival,
                enable_microflow_rotation: microflow,
                enable_speculative_hedge: hedge,
                recommended_morph: if flow_guillotine { "auto" } else { "off" },
                radio_spread_factor: 1,
                dtn_store_forward: false,
            },
            NetworkMode::Watch => Self {
                mode,
                fec_confidence: 0.975,
                force_open_loop_rain: open_loop,
                enable_low_entropy_cover: true,
                suggested_wire_mtu: if pmtu_drop { 600 } else { 1140 },
                kavir_stride: 4,
                require_canary_probe: true,
                micro_survival,
                enable_microflow_rotation: microflow,
                enable_speculative_hedge: true,
                recommended_morph: "auto",
                radio_spread_factor: 2,
                dtn_store_forward: false,
            },
            NetworkMode::Degraded => Self {
                mode,
                fec_confidence: 0.99,
                force_open_loop_rain: open_loop,
                enable_low_entropy_cover: true,
                suggested_wire_mtu: if pmtu_drop || micro_survival {
                    500
                } else {
                    960
                },
                kavir_stride: 2,
                require_canary_probe: true,
                micro_survival,
                enable_microflow_rotation: true,
                enable_speculative_hedge: true,
                recommended_morph: "auto",
                radio_spread_factor: 3,
                dtn_store_forward: loss >= 65.0,
            },
            NetworkMode::Critical => Self {
                mode,
                fec_confidence: if loss > 50.0 { 0.999 } else { 0.995 },
                force_open_loop_rain: true,
                enable_low_entropy_cover: true,
                suggested_wire_mtu: 500,
                kavir_stride: 1,
                require_canary_probe: true,
                micro_survival: true,
                enable_microflow_rotation: true,
                enable_speculative_hedge: true,
                recommended_morph: "quic",
                radio_spread_factor: 4,
                dtn_store_forward: true,
            },
        }
    }

    /// True when the network is in critical blackout/severe erasure and DNS survival (`badsaba://`)
    /// should be armed or promoted by Autopilot.
    pub fn dns_survival_recommended(&self) -> bool {
        matches!(self.mode, NetworkMode::Critical) && self.dtn_store_forward
    }
}

/// Page's one-sided CUSUM change-point detector for subtle latency/loss drift.
#[derive(Clone, Debug)]
pub struct ChangePointDetector {
    baseline: f64,
    slack: f64,
    threshold: f64,
    cusum: f64,
    samples: u64,
}

impl ChangePointDetector {
    pub fn new(slack: f64, threshold: f64) -> Self {
        Self {
            baseline: 0.0,
            slack: if slack.is_finite() {
                slack.max(0.5)
            } else {
                5.0
            },
            threshold: if threshold.is_finite() {
                threshold.max(1.0)
            } else {
                40.0
            },
            cusum: 0.0,
            samples: 0,
        }
    }

    pub fn observe(&mut self, value: f64) -> bool {
        if !value.is_finite() || value < 0.0 {
            return false;
        }
        self.samples = self.samples.saturating_add(1);
        if self.samples <= 5 {
            self.baseline = if self.samples == 1 {
                value
            } else {
                0.7 * self.baseline + 0.3 * value
            };
            return false;
        }
        let delta = value - self.baseline - self.slack;
        self.cusum = (self.cusum + delta).max(0.0);
        if self.cusum >= self.threshold {
            return true;
        }
        if self.cusum < self.threshold * 0.25 {
            self.baseline = 0.96 * self.baseline + 0.04 * value;
        }
        false
    }

    pub fn reset(&mut self) {
        self.cusum = 0.0;
    }
    pub fn cusum(&self) -> f64 {
        self.cusum
    }
}

/// Detects ISP "Flow Guillotine" censorship (fresh flows fast, older flows throttled > 65%).
#[derive(Clone, Debug, Default)]
pub struct FlowGuillotineDetector {
    early_kbps: f64,
    late_drop_streak: u32,
}

impl FlowGuillotineDetector {
    pub fn observe_flow(&mut self, flow_age_secs: u64, flow_bytes: u64, current_kbps: f64) -> bool {
        if !current_kbps.is_finite() || current_kbps < 0.0 {
            return false;
        }
        if flow_age_secs <= 15 && flow_bytes < 1_500_000 {
            self.early_kbps = if self.early_kbps <= 1.0 {
                current_kbps
            } else {
                0.7 * self.early_kbps + 0.3 * current_kbps
            };
            self.late_drop_streak = 0;
            return false;
        }
        if self.early_kbps >= 400.0 && (flow_age_secs >= 30 || flow_bytes >= 2_500_000) {
            if current_kbps < self.early_kbps * 0.35 {
                self.late_drop_streak = self.late_drop_streak.saturating_add(1);
            } else {
                self.late_drop_streak = 0;
            }
        }
        self.late_drop_streak >= 2
    }
    pub fn is_guillotined(&self) -> bool {
        self.late_drop_streak >= 2
    }
}

/// Detects silent one-way / ACK-drop blackholes where handshake succeeds while return path dies.
#[derive(Clone, Debug, Default)]
pub struct AsymmetricBlackholeDetector {
    consecutive_stalls: u32,
}

impl AsymmetricBlackholeDetector {
    pub fn observe(&mut self, tx_packets: u32, acks_received: u32, rtt_ms: f64) -> bool {
        let rtt_ok = rtt_ms.is_finite() && rtt_ms > 0.0 && rtt_ms < 450.0;
        if tx_packets >= 12 && acks_received == 0 && rtt_ok {
            self.consecutive_stalls = self.consecutive_stalls.saturating_add(1);
        } else if acks_received > 0 {
            self.consecutive_stalls = 0;
        }
        self.consecutive_stalls >= 3
    }
    pub fn is_blackholed(&self) -> bool {
        self.consecutive_stalls >= 3
    }
    pub fn reset(&mut self) {
        self.consecutive_stalls = 0;
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct IncidentRecord {
    pub ts_unix: u64,
    pub category: String,
    pub carrier: String,
    pub detail: String,
    pub loss_pct: f64,
    pub rtt_ms: f64,
}

/// Bounded ring-buffer black box for post-outage forensics without disk bloat.
#[derive(Clone, Debug)]
pub struct FlightRecorder {
    cap: usize,
    entries: VecDeque<IncidentRecord>,
}

impl FlightRecorder {
    pub fn new(cap: usize) -> Self {
        let cap = cap.clamp(16, 1024);
        Self {
            cap,
            entries: VecDeque::with_capacity(cap),
        }
    }

    pub fn record(
        &mut self,
        category: &str,
        carrier: &str,
        detail: &str,
        loss_pct: f64,
        rtt_ms: f64,
    ) {
        if self.entries.len() >= self.cap {
            self.entries.pop_front();
        }
        self.entries.push_back(IncidentRecord {
            ts_unix: crate::util::now_unix(),
            category: category.chars().take(24).collect(),
            carrier: carrier.chars().take(24).collect(),
            detail: detail.chars().take(160).collect(),
            loss_pct: if loss_pct.is_finite() {
                loss_pct.clamp(0.0, 100.0)
            } else {
                0.0
            },
            rtt_ms: if rtt_ms.is_finite() && rtt_ms >= 0.0 {
                rtt_ms
            } else {
                0.0
            },
        });
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn recent(&self, n: usize) -> Vec<IncidentRecord> {
        let skip = self.entries.len().saturating_sub(n);
        self.entries.iter().skip(skip).cloned().collect()
    }

    pub fn summary_text(&self, n: usize) -> String {
        let items = self.recent(n);
        if items.is_empty() {
            return "flight-recorder: no incidents recorded yet\n".to_string();
        }
        let mut out = format!(
            "flight-recorder (last {} of {}):\n",
            items.len(),
            self.entries.len()
        );
        for it in items {
            out.push_str(&format!(
                "  {} [{:<12}] {:<10} loss={:4.1}% rtt={:5.0}ms  {}\n",
                it.ts_unix, it.category, it.carrier, it.loss_pct, it.rtt_ms, it.detail
            ));
        }
        out
    }
}

pub fn global_flight_recorder() -> &'static std::sync::Mutex<FlightRecorder> {
    static REC: std::sync::OnceLock<std::sync::Mutex<FlightRecorder>> = std::sync::OnceLock::new();
    REC.get_or_init(|| std::sync::Mutex::new(FlightRecorder::new(128)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy() -> NetworkSample {
        NetworkSample {
            rtt_ms: 40.0,
            baseline_rtt_ms: 40.0,
            jitter_ms: 4.0,
            loss_pct: 0.0,
            retransmit_pct: 0.0,
            goodput_kbps: 5000.0,
            connect_success_pct: 100.0,
        }
    }

    #[test]
    fn predictor_and_controller_behave_with_hysteresis() {
        let mut p = PredictiveEngine::new(4);
        for loss in [0.0, 2.0, 5.0, 10.0] {
            let mut s = healthy();
            s.loss_pct = loss;
            let _ = p.observe(s);
        }
        let mut s = healthy();
        s.loss_pct = 15.0;
        let result = p.observe(s);
        assert!(result.trend_per_sample > 0.0 && result.projected_severity >= result.severity_now);

        let mut c = AdaptiveController::new(Duration::from_secs(1));
        let now = Instant::now();
        assert_eq!(c.observe(90, now), NetworkMode::Normal);
        assert_eq!(
            c.observe(90, now + Duration::from_secs(2)),
            NetworkMode::Degraded
        );
        assert_eq!(
            c.observe(90, now + Duration::from_secs(4)),
            NetworkMode::Degraded
        );
        assert_eq!(
            c.observe(90, now + Duration::from_secs(6)),
            NetworkMode::Degraded
        );
        assert_eq!(
            c.observe(90, now + Duration::from_secs(8)),
            NetworkMode::Critical
        );
    }

    #[test]
    fn controller_escalates_through_the_cooldown_but_relaxes_only_after_it() {
        let mut c = AdaptiveController::new(Duration::from_secs(1000));
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert_eq!(c.observe(90, at(0)), NetworkMode::Normal);
        assert_eq!(c.observe(90, at(1)), NetworkMode::Degraded);
        assert_eq!(c.observe(90, at(2)), NetworkMode::Degraded);
        assert_eq!(c.observe(90, at(3)), NetworkMode::Degraded);
        // escalation is confirmed by the streak alone, the 1000 s cooldown does not delay it
        assert_eq!(c.observe(90, at(4)), NetworkMode::Critical);
        // relaxing is held back by the cooldown even though the link looks healthy again
        assert_eq!(c.observe(10, at(5)), NetworkMode::Critical);
        assert_eq!(c.observe(10, at(6)), NetworkMode::Critical);
        assert_eq!(c.observe(10, at(2000)), NetworkMode::Degraded);
    }

    #[test]
    fn blackout_goes_straight_to_critical_after_three_samples() {
        let mut c = AdaptiveController::new(Duration::from_secs(20));
        let t0 = Instant::now();
        assert_eq!(c.observe(100, t0), NetworkMode::Normal);
        assert_eq!(
            c.observe(100, t0 + Duration::from_secs(1)),
            NetworkMode::Normal
        );
        assert_eq!(
            c.observe(100, t0 + Duration::from_secs(2)),
            NetworkMode::Critical
        );
        // a lone spike must not do it
        let mut c = AdaptiveController::new(Duration::from_secs(20));
        assert_eq!(c.observe(100, t0), NetworkMode::Normal);
        assert_eq!(
            c.observe(10, t0 + Duration::from_secs(1)),
            NetworkMode::Normal
        );
        assert_eq!(
            c.observe(100, t0 + Duration::from_secs(2)),
            NetworkMode::Normal
        );
    }

    #[test]
    fn mode_levels_are_ordered() {
        assert!(NetworkMode::Normal.level() < NetworkMode::Watch.level());
        assert!(NetworkMode::Watch.level() < NetworkMode::Degraded.level());
        assert!(NetworkMode::Degraded.level() < NetworkMode::Critical.level());
    }

    #[test]
    fn bandit_survives_nan_measurements() {
        let mut b = CarrierBandit::default();
        b.record(NetworkMode::Normal, "wss", true, f64::NAN, f64::NAN);
        b.record(
            NetworkMode::Normal,
            "wss",
            true,
            f64::INFINITY,
            f64::NEG_INFINITY,
        );
        let (reward, pulls) = b.arm_reward(NetworkMode::Normal, "wss").unwrap();
        assert!(
            reward.is_finite() && (0.0..=1.0).contains(&reward),
            "reward poisoned: {reward}"
        );
        assert_eq!(pulls, 2);
        b.record(NetworkMode::Normal, "tcp", true, 40.0, 0.0);
        assert!(b.select(NetworkMode::Normal, &["wss", "tcp"]).is_some());
    }

    #[test]
    fn bandit_cap_does_not_inflate_total_pulls() {
        let mut b = CarrierBandit::default();
        for i in 0..128 {
            b.record(NetworkMode::Normal, &format!("c{i}"), true, 40.0, 0.0);
        }
        let before = b.total_pulls;
        b.record(NetworkMode::Normal, "one-too-many", true, 40.0, 0.0);
        assert_eq!(b.total_pulls, before);
        assert!(b.arm_reward(NetworkMode::Normal, "one-too-many").is_none());
    }

    #[test]
    fn path_registry_is_bounded_and_ranks_healthier_path_first() {
        let mut p = PathIntelligence::default();
        let mut bad = healthy();
        bad.loss_pct = 15.0;
        p.observe("bad", bad).unwrap();
        p.observe("good", healthy()).unwrap();
        assert_eq!(p.rank()[0].path_id, "good");
        for i in 0..MAX_PATHS {
            let _ = p.observe(&format!("p{i}"), healthy());
        }
        assert!(p.len() <= MAX_PATHS);
    }

    #[test]
    fn idle_zero_goodput_sample_does_not_trigger_fast_attack() {
        let mut idle_path = PathIntelligence::default();
        let mut slow_path = PathIntelligence::default();
        for _ in 0..10 {
            idle_path.observe("p", healthy()).unwrap();
            slow_path.observe("p", healthy()).unwrap();
        }
        let mut idle = healthy();
        idle.goodput_kbps = 0.0;
        let mut slow = healthy();
        slow.goodput_kbps = 100.0;
        idle_path.observe("p", idle).unwrap();
        slow_path.observe("p", slow).unwrap();
        let g_idle = idle_path.paths["p"].ewma_goodput_kbps;
        let g_slow = slow_path.paths["p"].ewma_goodput_kbps;
        // idle uses the normal alpha; a measured collapse is punished faster
        assert!(g_idle > 4_000.0, "idle sample demoted the path: {g_idle}");
        assert!(
            g_slow < 3_000.0,
            "measured collapse not reacted to: {g_slow}"
        );
    }

    #[test]
    fn expired_path_cannot_pollute_context_or_keep_registry_full() {
        let mut intel = NetworkIntelligence::new();
        let now = Instant::now();
        let Some(past) = now.checked_sub(PATH_STALE_AFTER + Duration::from_secs(1)) else {
            return;
        };
        for n in 0..MAX_PATHS {
            let mut sample = healthy();
            sample.loss_pct = 80.0;
            assert!(intel.observe(&format!("old{n}"), sample, past).is_some());
        }
        assert_eq!(intel.network_context(), (0, 0.0, 0.0));
        assert!(intel.score_for_path("old1").is_none());
        assert!(intel.observe("live", healthy(), now).is_some());
        assert_eq!(intel.paths.len(), MAX_PATHS);
        assert_eq!(intel.paths.aggregate_stress().0, healthy().loss_pct);
        let fresh = intel.observe("old1", healthy(), now).unwrap();
        assert_eq!(fresh.path.observations, 1);
        assert_eq!(intel.paths.stress_of("old1").unwrap().0, healthy().loss_pct);
    }

    #[test]
    fn stale_paths_are_reported_as_not_fresh() {
        let mut p = PathIntelligence::default();
        p.observe("old", healthy()).unwrap();
        p.observe("new", healthy()).unwrap();
        assert!(p.is_fresh("old") && p.is_fresh("new"));
        assert!(!p.is_fresh("unknown"));
        if let Some(past) = Instant::now().checked_sub(PATH_STALE_AFTER + Duration::from_secs(5)) {
            p.paths.get_mut("old").unwrap().last_seen = Some(past);
            assert!(!p.is_fresh("old"));
            assert!(p.is_fresh("new"));
        }
    }

    #[test]
    fn v0151_outage_phase_depends_on_seed_but_is_deterministic() {
        let mk = |seed| DigitalTwinConfig {
            random_seed: seed,
            outage_period_steps: 40,
            outage_length_steps: 6,
            ..Default::default()
        };
        let a1 =
            simulate_packet_twin(healthy(), TwinScenario::IntermittentOutage, 400, mk(1)).unwrap();
        let a2 =
            simulate_packet_twin(healthy(), TwinScenario::IntermittentOutage, 400, mk(1)).unwrap();
        assert_eq!(a1, a2);
        let first = outage_schedule_start(&mk(1)).3;
        assert!(
            (2..40u64).any(|s| outage_schedule_start(&mk(s)).3 != first),
            "outage phase must depend on the seed"
        );
        assert!((1..40u64).all(|s| outage_schedule_start(&mk(s)).3 < 40));
    }

    #[test]
    fn packet_twin_builds_queue_under_throttle_and_is_deterministic() {
        let cfg = DigitalTwinConfig {
            link_capacity_kbps: 2_500.0,
            offered_load_kbps: 2_000.0,
            queue_capacity_packets: 16,
            ..Default::default()
        };
        let a = simulate_packet_twin(healthy(), TwinScenario::Throttle, 200, cfg).unwrap();
        let b = simulate_packet_twin(healthy(), TwinScenario::Throttle, 200, cfg).unwrap();
        assert_eq!(a, b);
        assert!(a.packets_generated > 200 && a.packets_dropped > 0);
        assert_eq!(a.peak_queue_packets, 16);
        assert!(a.p95_latency_ms >= a.mean_latency_ms);
    }

    #[test]
    fn calibration_collector_labels_horizon_and_exports_tsv() {
        let mut col = CalibrationCollector::new(Duration::from_secs(10), Duration::from_secs(2));
        let t0 = Instant::now();
        col.observe(20.0, false, t0);
        col.observe(75.0, false, t0 + Duration::from_secs(3));
        col.observe(85.0, true, t0 + Duration::from_secs(8));
        col.observe(15.0, false, t0 + Duration::from_secs(14));
        assert_eq!(col.resolved_len(), 2);
        let tsv = col.export_tsv();
        assert!(tsv.contains("20.0\t1\n") && tsv.contains("75.0\t1\n"));
    }

    #[test]
    fn platt_calibration_and_artifact_roundtrip() {
        let mut c = RiskCalibrator::default();
        let examples: Vec<_> = (0..40)
            .map(|i| CalibrationExample {
                score: if i < 20 {
                    10.0 + i as f64
                } else {
                    70.0 + (i - 20) as f64
                },
                degraded_within_horizon: i >= 20,
            })
            .collect();
        assert!(c.fit(&examples));
        let bytes = c.to_artifact_bytes().unwrap();
        let restored = RiskCalibrator::from_artifact_bytes(&bytes).unwrap();
        assert!(restored.probability(90.0).unwrap() > restored.probability(10.0).unwrap());
        assert!(RiskCalibrator::default().probability(90.0).is_none());
        assert!(RiskCalibrator::from_artifact_bytes(&bytes[..31]).is_err());
        let metrics = restored.evaluate(&examples).unwrap();
        assert!(
            metrics.brier_score.is_finite()
                && metrics.log_loss.is_finite()
                && metrics.expected_calibration_error.is_finite()
        );
    }

    #[test]
    fn unified_observer_and_experiments_respect_budget() {
        let mut intelligence = NetworkIntelligence::new();
        let now = Instant::now();
        assert!(intelligence
            .observe("path-a", healthy(), now)
            .unwrap()
            .degradation_probability
            .is_none());
        let examples: Vec<_> = (0..40)
            .map(|i| CalibrationExample {
                score: if i < 20 {
                    10.0 + i as f64
                } else {
                    70.0 + (i - 20) as f64
                },
                degraded_within_horizon: i >= 20,
            })
            .collect();
        assert!(intelligence.fit_calibrator(&examples));
        assert!(intelligence
            .observe("path-a", healthy(), now + Duration::from_secs(1))
            .unwrap()
            .degradation_probability
            .is_some());

        let mut manager = AdaptiveExperimentManager::default();
        let mut budget = HardResourceBudget::new(100, 3, 16_384);
        assert_eq!(manager.next_scenario(), TwinScenario::Clean);
        assert!(manager
            .run_next_scenario(healthy(), 100, DigitalTwinConfig::default(), &mut budget)
            .is_some());
        let base_cfg = DigitalTwinConfig {
            link_capacity_kbps: 500.0,
            offered_load_kbps: 1_500.0,
            queue_capacity_packets: 8,
            ..Default::default()
        };
        let cand_cfg = DigitalTwinConfig {
            link_capacity_kbps: 3_000.0,
            offered_load_kbps: 1_500.0,
            queue_capacity_packets: 8,
            ..Default::default()
        };
        let (a, b) = manager
            .compare_configs(
                healthy(),
                TwinScenario::Throttle,
                200,
                base_cfg,
                cand_cfg,
                &mut budget,
            )
            .unwrap();
        assert_eq!(a.packets_generated, b.packets_generated);
        assert!(b.goodput_kbps >= a.goodput_kbps);
        assert!(!budget.reserve_experiment());
    }
}

#[cfg(test)]
mod bandit_learning_tests {
    use super::*;

    const DAY: u64 = 86_400;

    #[test]
    fn stale_arms_drift_back_to_the_prior() {
        let mut b = CarrierBandit::default();
        for _ in 0..3 {
            b.record_at(NetworkMode::Normal, "udp", true, 40.0, 0.0, 1_000);
        }
        let fresh = b.table_at(1_000);
        assert_eq!(fresh[0].3, 3);
        assert!(fresh[0].2 > 0.75);
        let stale = b.table_at(1_000 + 10 * DAY);
        assert_eq!(
            stale[0].3, 0,
            "after ten half-lives almost nothing is believed"
        );
        assert!((stale[0].2 - 0.5).abs() < 0.01);
        // a clock that goes backwards must not amplify anything
        let back = b.table_at(500);
        assert_eq!(back[0].3, 3);
    }

    #[test]
    fn learned_state_survives_a_text_roundtrip() {
        let mut b = CarrierBandit::default();
        b.record_at(NetworkMode::Normal, "udp", true, 40.0, 0.0, 5_000);
        b.record_at(NetworkMode::Critical, "tcp", false, 400.0, 100.0, 6_000);
        let back = CarrierBandit::from_text(&b.to_text());
        let (r1, n1) = b.arm_reward(NetworkMode::Normal, "udp").unwrap();
        let (r2, n2) = back.arm_reward(NetworkMode::Normal, "udp").unwrap();
        assert!((r1 - r2).abs() < 1e-5 && n1 == n2);
        assert!(back.arm_reward(NetworkMode::Critical, "tcp").is_some());
        assert_eq!(back.total_pulls, b.total_pulls);
    }

    #[test]
    fn damaged_state_files_are_survivable() {
        let text = "P|zz\nB|bogus|x|0.5|1|1\nB|normal||0.5|1|1\nB|normal|nan|NaN|1|1\nB|normal|inf|inf|1|1\nB|normal|y|9.0|5|1\nB|normal|short\nnonsense\n";
        let b = CarrierBandit::from_text(text);
        let (r, n) = b
            .arm_reward(NetworkMode::Normal, "y")
            .expect("the one valid line is kept");
        assert_eq!(r, 1.0, "reward is clamped into 0..=1");
        assert_eq!(n, 5);
        assert!(b.arm_reward(NetworkMode::Normal, "nan").is_none());
        assert!(b.arm_reward(NetworkMode::Normal, "inf").is_none());
        assert!(CarrierBandit::from_text("").table_at(0).is_empty());
        // arm cap holds even for a hostile file
        let mut big = String::new();
        for i in 0..500 {
            big.push_str(&format!("B|normal|c{i}|0.5|1|1\n"));
        }
        assert!(CarrierBandit::from_text(&big).table_at(0).len() <= BANDIT_MAX_ARMS);
    }

    #[test]
    fn carrier_reward_averages_over_modes() {
        let mut b = CarrierBandit::default();
        for _ in 0..3 {
            b.record_at(NetworkMode::Normal, "udp", true, 40.0, 0.0, 100);
        }
        b.record_at(NetworkMode::Critical, "udp", false, 400.0, 100.0, 100);
        let (r, n) = b.carrier_reward_at("udp", 100).unwrap();
        assert_eq!(n, 4);
        assert!(r > 0.0 && r < 1.0);
        assert!(b.carrier_reward_at("never-seen", 100).is_none());
    }

    #[test]
    fn network_mode_names_roundtrip() {
        for m in [
            NetworkMode::Normal,
            NetworkMode::Watch,
            NetworkMode::Degraded,
            NetworkMode::Critical,
        ] {
            assert_eq!(NetworkMode::parse(m.as_str()), Some(m));
        }
        assert_eq!(NetworkMode::parse("???"), None);
    }

    #[test]
    fn shared_fate_failures_count_half_but_independent_ones_do_not() {
        let build = |a_fail_at: Option<u64>| {
            let mut b = CarrierBandit::default();
            for i in 0..10u64 {
                b.record_at(NetworkMode::Normal, "udp", true, 40.0, 0.0, 1_000 + i);
            }
            if let Some(t) = a_fail_at {
                b.record_at(NetworkMode::Normal, "tcp", false, 400.0, 100.0, t);
            }
            b.record_at(NetworkMode::Normal, "udp", false, 400.0, 100.0, 2_000);
            b.arm_reward(NetworkMode::Normal, "udp").unwrap().0
        };
        let alone = build(None);
        let shared = build(Some(1_998)); // tcp failed 2 s earlier: network-wide
        let independent = build(Some(1_970)); // 30 s earlier: unrelated
        assert!(
            shared > alone,
            "shared-fate failure must hurt less ({shared} vs {alone})"
        );
        assert!(
            (independent - alone).abs() < 1e-9,
            "an old failure elsewhere changes nothing"
        );
    }

    #[test]
    fn a_flood_of_outcomes_has_bounded_influence() {
        let mut b = CarrierBandit::default();
        for _ in 0..50 {
            b.record_at(NetworkMode::Normal, "udp", false, 400.0, 100.0, 5_000);
        }
        assert_eq!(
            b.arm_reward(NetworkMode::Normal, "udp").unwrap().1,
            1 + BANDIT_BURST_MAX as u64
        );
        assert_eq!(b.total_pulls, 1 + BANDIT_BURST_MAX as u64);
        // the next second is accepted again
        b.record_at(NetworkMode::Normal, "udp", true, 40.0, 0.0, 5_001);
        assert_eq!(
            b.arm_reward(NetworkMode::Normal, "udp").unwrap().1,
            2 + BANDIT_BURST_MAX as u64
        );
    }

    #[test]
    fn bandit_fast_decays_and_direction_flip_bypasses_flood_guard() {
        let mut b = CarrierBandit::default();
        for i in 0..10u64 {
            b.record_at(NetworkMode::Normal, "udp", true, 30.0, 0.0, 1000 + i);
        }
        let before = b.arm_reward(NetworkMode::Normal, "udp").unwrap().0;
        for i in 0..3u64 {
            b.record_at(NetworkMode::Normal, "udp", false, 0.0, 100.0, 2000 + i);
        }
        let after = b.arm_reward(NetworkMode::Normal, "udp").unwrap().0;
        assert!(
            after < before * 0.35,
            "3 failures must sharply drop reward: {before} -> {after}"
        );

        let mut b2 = CarrierBandit::default();
        for _ in 0..10 {
            b2.record_at(NetworkMode::Normal, "wss", true, 40.0, 0.0, 9000);
        }
        let pulls_before = b2.arm_reward(NetworkMode::Normal, "wss").unwrap().1;
        b2.record_at(NetworkMode::Normal, "wss", false, 400.0, 100.0, 9000);
        assert_eq!(
            b2.arm_reward(NetworkMode::Normal, "wss").unwrap().1,
            pulls_before + 1
        );
    }

    #[test]
    fn tactical_v5_cusum_guillotine_blackhole_and_flight_recorder_work() {
        let adv = TacticalAdvice::compute_full(NetworkMode::Critical, 60.0, 4, true, true, true);
        assert!(adv.force_open_loop_rain && adv.enable_low_entropy_cover && adv.micro_survival);
        assert_eq!(adv.suggested_wire_mtu, 500);
        assert_eq!(adv.radio_spread_factor, 4);
        assert!(adv.dtn_store_forward);
        assert_eq!(adv.recommended_morph, "quic");

        let mut cp = ChangePointDetector::new(5.0, 35.0);
        for _ in 0..8 {
            assert!(!cp.observe(40.0));
        }
        assert!((0..6).any(|_| cp.observe(65.0)));

        let mut fg = FlowGuillotineDetector::default();
        assert!(!fg.observe_flow(5, 200_000, 5000.0));
        assert!(!fg.observe_flow(45, 4_000_000, 600.0));
        assert!(fg.observe_flow(60, 5_000_000, 400.0));

        let mut bh = AsymmetricBlackholeDetector::default();
        assert!(!bh.observe(20, 0, 45.0));
        assert!(!bh.observe(20, 0, 45.0));
        assert!(bh.observe(20, 0, 45.0));

        let mut fr = FlightRecorder::new(16);
        for i in 0..20 {
            fr.record("switch", "baran", &format!("event-{i}"), 12.5, 85.0);
        }
        assert_eq!(fr.len(), 16);
        assert!(fr.summary_text(5).contains("event-19"));
    }
    #[test]
    fn idle_samples_do_not_drag_path_goodput_and_stale_paths_decay_to_neutral() {
        let mut pi = PathIntelligence::default();
        let busy = NetworkSample {
            rtt_ms: 60.0,
            baseline_rtt_ms: 55.0,
            jitter_ms: 3.0,
            loss_pct: 0.0,
            retransmit_pct: 0.0,
            goodput_kbps: 8000.0,
            connect_success_pct: 100.0,
        };
        for _ in 0..6 {
            pi.observe("sbsx://x", busy);
        }
        let score_busy = pi.score_for("sbsx://x").unwrap().0;
        let idle = NetworkSample {
            goodput_kbps: 0.0,
            ..busy
        };
        for _ in 0..10 {
            pi.observe("sbsx://x", idle);
        }
        let score_idle = pi.score_for("sbsx://x").unwrap().0;
        assert!(
            score_idle > score_busy - 3.0,
            "busy {score_busy} idle {score_idle}"
        );
        // Staleness: far-future ranking pulls the score toward 50.
        let later = Instant::now() + Duration::from_secs(3600);
        let stale = pi.rank_at(later)[0].score;
        assert!(
            (stale - 50.0).abs() < (score_idle - 50.0).abs(),
            "stale {stale}"
        );
    }

    #[test]
    fn carrier_bandit_learns_hourly_profile_and_persists_it() {
        let mut b = CarrierBandit::default();
        // 21:00 Tehran = 17:30 UTC; pick a timestamp and derive its local hour
        // through the same helper the code uses, so the test is tz-agnostic.
        let t0 = 1_767_300_000u64;
        let hour = crate::brain::local_hour(t0);
        for i in 0..10u64 {
            b.record_at(NetworkMode::Normal, "sbsx", true, 60.0, 0.0, t0 + i * 61);
            b.record_at(NetworkMode::Normal, "wss", false, 900.0, 90.0, t0 + i * 61);
        }
        let (r_sbsx, n) = b
            .hourly_reward_at(hour, "sbsx", t0 + 700)
            .expect("hourly sbsx");
        let (r_wss, _) = b
            .hourly_reward_at(hour, "wss", t0 + 700)
            .expect("hourly wss");
        assert!(n >= 5 && r_sbsx > r_wss + 0.3, "sbsx {r_sbsx} wss {r_wss}");
        let back = CarrierBandit::from_text(&b.to_text());
        assert!(back.hourly_reward_at(hour, "sbsx", t0 + 700).is_some());
    }
}
