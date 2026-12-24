//! Gilbert loss model + FEC planner (std only).
//!
//! An EWMA of the loss rate cannot tell "10 % random loss" from "10 % loss in 40-packet fades",
//! yet they need completely different FEC. This module learns a two-state Markov (Gilbert) model
//! from the observed packet sequence and then *computes* (not guesses) the residual block-failure
//! probability of any `(K, M, interleave depth)` choice, so the planner can pick the cheapest code
//! that meets a target.
//!
//! * state 0 = packet delivered, state 1 = packet lost;
//!   `p` = P(lost | previous delivered), `r` = P(delivered | previous lost);
//! * average loss = `p / (p + r)`, mean fade length = `1 / r`.
//! * With interleave depth `D` the packets of one burst are `D` steps apart in the channel, so the
//!   chain advances by `T^D` between two shards of the same burst.

/// Online estimator of `p` and `r` with exponential forgetting.
#[derive(Debug, Clone)]
pub struct GeEstimator {
    n_ok_ok: f64,
    n_ok_lost: f64,
    n_lost_ok: f64,
    n_lost_lost: f64,
    prev_lost: Option<bool>,
    decay: f64,
}

impl Default for GeEstimator {
    fn default() -> Self {
        Self::new(0.9995)
    }
}

impl GeEstimator {
    /// `decay` close to 1 remembers longer (0.9995 ~ the last 2000 packets).
    pub fn new(decay: f64) -> Self {
        Self {
            n_ok_ok: 0.0,
            n_ok_lost: 0.0,
            n_lost_ok: 0.0,
            n_lost_lost: 0.0,
            prev_lost: None,
            decay: decay.clamp(0.9, 0.99999),
        }
    }

    /// Feed one packet outcome in sequence order (derive it from sequence-number gaps).
    pub fn observe(&mut self, lost: bool) {
        if let Some(prev) = self.prev_lost {
            let d = self.decay;
            self.n_ok_ok *= d;
            self.n_ok_lost *= d;
            self.n_lost_ok *= d;
            self.n_lost_lost *= d;
            match (prev, lost) {
                (false, false) => self.n_ok_ok += 1.0,
                (false, true) => self.n_ok_lost += 1.0,
                (true, false) => self.n_lost_ok += 1.0,
                (true, true) => self.n_lost_lost += 1.0,
            }
        }
        self.prev_lost = Some(lost);
    }

    /// Feed a run of `n` delivered packets followed by `gap` lost ones (convenience for gap-based
    /// loss detection).
    pub fn observe_run(&mut self, delivered: usize, lost: usize) {
        for _ in 0..delivered {
            self.observe(false);
        }
        for _ in 0..lost {
            self.observe(true);
        }
    }

    pub fn samples(&self) -> f64 {
        self.n_ok_ok + self.n_ok_lost + self.n_lost_ok + self.n_lost_lost
    }

    /// `(p, r)` with a small Bayesian prior so that early estimates are finite and sane.
    pub fn params(&self) -> (f64, f64) {
        let p = (self.n_ok_lost + 0.05) / (self.n_ok_ok + self.n_ok_lost + 1.0);
        let r = (self.n_lost_ok + 0.5) / (self.n_lost_ok + self.n_lost_lost + 1.0);
        (p.clamp(1e-6, 0.999), r.clamp(0.01, 1.0))
    }

    pub fn model(&self) -> Gilbert {
        let (p, r) = self.params();
        Gilbert { p, r }
    }
}

/// A fitted (or hypothesised) Gilbert channel.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Gilbert {
    pub p: f64,
    pub r: f64,
}

type M2 = [[f64; 2]; 2];

fn mat_mul(a: &M2, b: &M2) -> M2 {
    let mut c = [[0.0; 2]; 2];
    for i in 0..2 {
        for j in 0..2 {
            c[i][j] = a[i][0] * b[0][j] + a[i][1] * b[1][j];
        }
    }
    c
}

fn mat_pow(t: &M2, mut e: usize) -> M2 {
    let mut result: M2 = [[1.0, 0.0], [0.0, 1.0]];
    let mut base = *t;
    while e > 0 {
        if e & 1 == 1 {
            result = mat_mul(&result, &base);
        }
        base = mat_mul(&base, &base);
        e >>= 1;
    }
    result
}

impl Gilbert {
    pub fn iid(loss: f64) -> Self {
        let l = loss.clamp(1e-6, 0.999);
        // P(lost | ok) = l and P(ok | lost) = 1 - l  =>  memoryless
        Gilbert { p: l, r: 1.0 - l }
    }

    pub fn avg_loss(&self) -> f64 {
        self.p / (self.p + self.r)
    }

    pub fn mean_fade_len(&self) -> f64 {
        1.0 / self.r
    }

    /// Probability that a block of `n` shards, `depth` channel steps apart, loses MORE than `m`.
    /// Exact dynamic programme over (state, losses so far).
    pub fn block_failure(&self, n: usize, m: usize, depth: usize) -> f64 {
        if n == 0 {
            return 0.0;
        }
        let t: M2 = [[1.0 - self.p, self.p], [self.r, 1.0 - self.r]];
        let step = mat_pow(&t, depth.max(1));
        let pi_lost = self.avg_loss();
        // f[state][losses], losses capped at m + 1 ("too many")
        let cap = m + 1;
        let mut f = vec![[0.0f64; 2]; cap + 1];
        f[0][0] = 1.0 - pi_lost;
        if cap >= 1 {
            f[1][1] = pi_lost;
        }
        for _ in 1..n {
            let mut g = vec![[0.0f64; 2]; cap + 1];
            for l in 0..=cap {
                for s in 0..2 {
                    let mass = f[l][s];
                    if mass == 0.0 {
                        continue;
                    }
                    for ns in 0..2 {
                        let pr = step[s][ns];
                        let nl = (l + ns).min(cap);
                        g[nl][ns] += mass * pr;
                    }
                }
            }
            f = g;
        }
        f[cap][0] + f[cap][1]
    }
}

/// A recommended FEC configuration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FecPlan {
    pub data_k: usize,
    pub parity_m: usize,
    pub depth: usize,
    /// parity / data
    pub overhead: f64,
    pub residual: f64,
}

/// Cheapest `(K, M, depth)` whose block failure probability is <= `target`, preferring low
/// overhead first and low latency (small depth, small K) second. `max_m` is the codec limit (15
/// for SBS-X). Returns the best effort (lowest residual) when nothing meets the target.
pub fn plan_fec(g: &Gilbert, target: f64, max_m: usize, max_depth: usize) -> FecPlan {
    const KS: [usize; 6] = [4, 6, 8, 10, 12, 15];
    let depths: Vec<usize> = [1usize, 2, 4, 8, 16]
        .iter()
        .copied()
        .filter(|d| *d <= max_depth.max(1))
        .collect();
    let mut best_ok: Option<FecPlan> = None;
    let mut best_effort: Option<FecPlan> = None;
    for &d in &depths {
        for &k in &KS {
            for m in 0..=max_m.min(15) {
                let res = g.block_failure(k + m, m, d);
                let plan = FecPlan {
                    data_k: k,
                    parity_m: m,
                    depth: d,
                    overhead: m as f64 / k as f64,
                    residual: res,
                };
                if res <= target {
                    let better = match &best_ok {
                        None => true,
                        Some(b) => {
                            let key = (plan.overhead, plan.depth, plan.data_k);
                            let bkey = (b.overhead, b.depth, b.data_k);
                            key.0 < bkey.0 - 1e-9
                                || ((key.0 - bkey.0).abs() <= 1e-9
                                    && (key.1, key.2) < (bkey.1, bkey.2))
                        }
                    };
                    if better {
                        best_ok = Some(plan);
                    }
                    break; // larger m only costs more for this (k, d)
                }
                if best_effort.map_or(true, |b| res < b.residual) {
                    best_effort = Some(plan);
                }
            }
        }
    }
    best_ok.or(best_effort).unwrap_or(FecPlan {
        data_k: 4,
        parity_m: max_m.min(15),
        depth: 1,
        overhead: 1.0,
        residual: 1.0,
    })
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

    fn sample_channel(g: &Gilbert, n: usize, seed: u64) -> Vec<bool> {
        let mut r = Rng(seed);
        let mut lost = r.f() < g.avg_loss();
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(lost);
            lost = if lost { r.f() >= g.r } else { r.f() < g.p };
        }
        v
    }

    #[test]
    fn estimator_recovers_the_channel() {
        let truth = Gilbert { p: 0.02, r: 0.1 };
        let seq = sample_channel(&truth, 200_000, 7);
        let mut e = GeEstimator::new(0.99999);
        for l in seq {
            e.observe(l);
        }
        let m = e.model();
        assert!((m.p - truth.p).abs() < 0.004, "p {}", m.p);
        assert!((m.r - truth.r).abs() < 0.02, "r {}", m.r);
        assert!((m.avg_loss() - truth.avg_loss()).abs() < 0.02);
        assert!((m.mean_fade_len() - 10.0).abs() < 2.0);
    }

    #[test]
    fn iid_model_matches_binomial_exactly() {
        // n=8, m=2, loss 0.1: P(more than 2 lost) from the binomial formula
        let g = Gilbert::iid(0.1);
        let mut expect = 0.0;
        let c = |n: u64, k: u64| -> f64 {
            let mut r = 1.0;
            for i in 0..k {
                r = r * (n - i) as f64 / (i + 1) as f64;
            }
            r
        };
        for k in 3..=8u64 {
            expect += c(8, k) * 0.1f64.powi(k as i32) * 0.9f64.powi(8 - k as i32);
        }
        let got = g.block_failure(8, 2, 1);
        assert!((got - expect).abs() < 1e-9, "{got} vs {expect}");
    }

    #[test]
    fn dp_agrees_with_monte_carlo_on_a_bursty_channel() {
        let g = Gilbert { p: 0.03, r: 0.15 };
        for depth in [1usize, 4] {
            let (n, m) = (8usize, 2usize);
            let seq = sample_channel(&g, 1_500_000, 11 + depth as u64);
            let mut fails = 0u64;
            let mut blocks = 0u64;
            // blocks of n shards `depth` apart: use start offsets spaced so blocks do not overlap much
            let span = n * depth;
            let mut i = 0;
            while i + span < seq.len() {
                let lost = (0..n).filter(|j| seq[i + j * depth]).count();
                if lost > m {
                    fails += 1;
                }
                blocks += 1;
                i += span;
            }
            let mc = fails as f64 / blocks as f64;
            let dp = g.block_failure(n, m, depth);
            assert!(
                (mc - dp).abs() < 0.15 * dp + 0.002,
                "depth {depth}: mc {mc} dp {dp}"
            );
        }
    }

    #[test]
    fn interleaving_cuts_failure_on_fade_prone_links() {
        // ~1.5 % average loss that arrives in ~5-packet fades: an (8,2) block dies to one fade
        let g = Gilbert { p: 0.003, r: 0.2 };
        let flat = g.block_failure(8, 2, 1);
        let deep = g.block_failure(8, 2, 16);
        assert!(deep < flat / 20.0, "flat {flat} deep {deep}");
        // Honest counter-example: at 17 % loss in 10-packet fades interleaving barely helps,
        // because fades are longer than the whole interleave span. The planner must know that.
        let heavy = Gilbert { p: 0.02, r: 0.1 };
        assert!(heavy.block_failure(8, 2, 16) > heavy.block_failure(8, 2, 1) / 2.0);
    }

    #[test]
    fn planner_meets_target_and_prefers_interleaving_for_fades() {
        let target = 1e-3;
        let iid = plan_fec(&Gilbert::iid(0.10), target, 15, 16);
        assert!(iid.residual <= target, "{iid:?}");
        assert_eq!(
            iid.depth, 1,
            "memoryless loss gains nothing from interleaving: {iid:?}"
        );

        let bursty = Gilbert { p: 0.005, r: 0.1 };
        let with_il = plan_fec(&bursty, target, 15, 16);
        let without = plan_fec(&bursty, target, 15, 1);
        assert!(with_il.residual <= target, "{with_il:?}");
        assert!(
            with_il.overhead < without.overhead / 2.0,
            "{with_il:?} vs {without:?}"
        );
        assert!(with_il.depth > 1, "{with_il:?}");
    }

    #[test]
    fn planner_reports_best_effort_when_impossible() {
        let p = plan_fec(&Gilbert::iid(0.6), 1e-6, 4, 1);
        assert!(p.residual > 1e-6);
        assert!(p.parity_m <= 4);
    }

    #[test]
    fn clean_link_needs_no_parity() {
        let p = plan_fec(&Gilbert::iid(1e-6), 1e-3, 15, 16);
        assert_eq!(p.parity_m, 0);
    }
}
