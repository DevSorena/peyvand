//! Live transport health ranking (design idea #1).
//!
//! `auto://` used to try carriers in a fixed order (udp, ktunnel, wss, tcp+camo). If the first one
//! is throttled or blocked on this particular path, every new dial still pays its timeout first.
//! This module keeps a small in-memory table per `(exit address, carrier kind)`:
//!
//! * an EWMA of the success rate (fast-start: the first samples weigh more),
//! * an EWMA of the connect RTT of successful dials and of its jitter (mean absolute
//!   deviation), so a fast-but-erratic carrier ranks below a steady one,
//! * a consecutive-failure streak (each extra failure in a row costs more, so a carrier
//!   that just died sinks immediately instead of after several dials),
//! * post-handshake freeze strikes (`record_freeze`): a carrier that connects and then
//!   stops moving data is penalised harder than one that merely fails to connect,
//! * the time of the last failure.
//!
//! `order()` sorts the carriers by score. Nothing is ever excluded - the caller still tries every
//! carrier, only the order changes - and both the success estimate and the failure penalty decay
//! with time, so a carrier that failed recently drifts back to its default position within
//! minutes to an hour instead of being buried for good.
//!
//! `PEYVAND_TRANSPORT_RANK=off` restores the fixed order; `PEYVAND_TRANSPORT_RANK_WINDOW=N`
//! (default 20) sets the EWMA window.

use crate::{predict, stats};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Udp,
    Ktunnel,
    Wss,
    Tcp,
    Sbsx,
    Zalzal,
    Shabnam,
    Sarab,
    SarabAsym,
    Sangar,
    Badsaba,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Udp => "udp",
            Kind::Ktunnel => "ktunnel",
            Kind::Wss => "wss",
            Kind::Tcp => "tcp",
            Kind::Sbsx => "sbsx",
            Kind::Zalzal => "zalzal",
            Kind::Shabnam => "shabnam",
            Kind::Sarab => "sarab",
            Kind::SarabAsym => "sarab-asym",
            Kind::Sangar => "sangar",
            Kind::Badsaba => "badsaba",
        }
    }

    /// Transport family for diverse failover: carriers in one family tend to be
    /// blocked by the same filter rule, so the fallback after a failure should
    /// come from a different family when scores are close.
    pub fn family(self) -> &'static str {
        match self {
            Kind::Udp | Kind::Ktunnel => "dgram",
            Kind::Sbsx => "radio",
            Kind::Zalzal => "entangled-rlnc",
            Kind::Shabnam | Kind::Sarab | Kind::SarabAsym => "asymmetric",
            Kind::Sangar => "baton-tls",
            Kind::Wss | Kind::Tcp => "tcp-stream",
            Kind::Badsaba => "dns-covert",
        }
    }
}

/// Success-rate belief for a carrier we have no data about (score 70 of 100).
const PRIOR_OK: f64 = 0.7;
/// A failure's score penalty (40 points) halves every 2 minutes.
const FAIL_HALF_LIFE_SECS: f64 = 120.0;
/// The success estimate drifts back to `PRIOR_OK` with a 5 minute half-life.
const OK_HALF_LIFE_SECS: f64 = 300.0;
const MAX_ENTRIES: usize = 512;
/// Extra score penalty per consecutive failure beyond the first (capped).
const STREAK_PENALTY: f64 = 8.0;
const STREAK_PENALTY_CAP: u32 = 4;
/// A freeze strike costs this much, halving every 10 minutes; strikes stack to 3.
const FREEZE_PENALTY: f64 = 18.0;
const FREEZE_HALF_LIFE_SECS: f64 = 600.0;
/// Score points subtracted for each already-picked carrier of the same family
/// when building a diverse failover order.
const FAMILY_DIVERSITY_PENALTY: f64 = 12.0;

#[derive(Clone, Copy, Debug)]
struct Stat {
    ok: f64,
    rtt_ms: f64,
    /// EWMA of |rtt - rtt_ms| on successful dials (connect jitter).
    jitter_ms: f64,
    last_fail: Option<Instant>,
    /// Consecutive failures since the last success.
    fail_streak: u32,
    /// Post-handshake freezes seen (decays via `last_freeze` age, capped at 3).
    freeze_strikes: u32,
    last_freeze: Option<Instant>,
    updated: Instant,
    n: u32,
}

#[derive(Debug)]
pub struct Ranker {
    map: HashMap<(String, Kind), Stat>,
    alpha: f64,
}

fn half_life(elapsed: Duration, hl_secs: f64) -> f64 {
    0.5f64.powf(elapsed.as_secs_f64() / hl_secs)
}

impl Ranker {
    pub fn new(window: usize) -> Self {
        let w = window.clamp(2, 200) as f64;
        Self {
            map: HashMap::new(),
            alpha: 2.0 / (w + 1.0),
        }
    }

    fn effective_ok(s: &Stat, now: Instant) -> f64 {
        let age = now.saturating_duration_since(s.updated);
        PRIOR_OK + (s.ok - PRIOR_OK) * half_life(age, OK_HALF_LIFE_SECS)
    }

    fn score(s: Option<&Stat>, now: Instant) -> f64 {
        let raw = match s {
            None => 100.0 * PRIOR_OK,
            Some(s) => {
                let mut v = 100.0 * Self::effective_ok(s, now);
                // RTT/jitter beliefs age too (10 min half-life): a carrier that
                // was slow an hour ago must not carry the penalty forever
                // without a fresh sample.
                let age_f = half_life(now.saturating_duration_since(s.updated), 600.0);
                v -= ((s.rtt_ms * age_f) / 50.0).min(20.0);
                // Erratic connect times predict mid-session stalls; cap so jitter
                // alone never buries an otherwise proven carrier.
                v -= ((s.jitter_ms * age_f) / 25.0).min(12.0);
                if let Some(f) = s.last_fail {
                    let decay = half_life(now.saturating_duration_since(f), FAIL_HALF_LIFE_SECS);
                    v -= 40.0 * decay;
                    // Repeated failures in a row escalate: the 2nd..5th consecutive
                    // failure each sink the carrier further (same decay clock).
                    let extra = s.fail_streak.saturating_sub(1).min(STREAK_PENALTY_CAP);
                    v -= STREAK_PENALTY * extra as f64 * decay;
                }
                if let Some(f) = s.last_freeze {
                    let strikes = s.freeze_strikes.min(3) as f64;
                    v -= FREEZE_PENALTY
                        * strikes
                        * half_life(now.saturating_duration_since(f), FREEZE_HALF_LIFE_SECS);
                }
                v
            }
        };
        // Quantize so float noise never breaks ties (default order must win on equal scores).
        (raw * 2.0).round() / 2.0
    }

    /// Evicts the oldest `evict_n` entries by `updated` timestamp (LRU), keeping active exits warm.
    fn evict_lru(&mut self, evict_n: usize) {
        if self.map.is_empty() || evict_n == 0 {
            return;
        }
        let mut by_age: Vec<((String, Kind), Instant)> = self
            .map
            .iter()
            .map(|(k, v)| (k.clone(), v.updated))
            .collect();
        by_age.sort_by_key(|(_, ts)| *ts);
        for (k, _) in by_age.into_iter().take(evict_n) {
            self.map.remove(&k);
        }
    }

    pub fn record_at(&mut self, addr: &str, kind: Kind, ok: bool, rtt: Duration, now: Instant) {
        let key = (addr.to_string(), kind);
        if self.map.len() >= MAX_ENTRIES && !self.map.contains_key(&key) {
            // Evict oldest 12.5% instead of wiping the entire table so active exits keep their history.
            self.evict_lru((MAX_ENTRIES / 8).max(1));
        }
        let alpha = self.alpha;
        let e = self.map.entry(key).or_insert(Stat {
            ok: PRIOR_OK,
            rtt_ms: 0.0,
            jitter_ms: 0.0,
            last_fail: None,
            fail_streak: 0,
            freeze_strikes: 0,
            last_freeze: None,
            updated: now,
            n: 0,
        });
        let cur = Self::effective_ok(e, now);
        // Fast start: the first few samples move the estimate more than the steady-state alpha.
        let a = alpha.max(1.0 / (e.n as f64 + 2.0));
        e.ok = cur + a * ((if ok { 1.0 } else { 0.0 }) - cur);
        if ok {
            let ms = rtt.as_secs_f64() * 1000.0;
            if e.rtt_ms <= 0.0 {
                e.rtt_ms = ms;
            } else {
                let dev = (ms - e.rtt_ms).abs();
                e.jitter_ms += alpha * (dev - e.jitter_ms);
                e.rtt_ms += alpha * (ms - e.rtt_ms);
            }
            e.fail_streak = 0;
            // A real success rehabilitates one freeze strike; without this the
            // strike count stayed at max forever and the next freeze months
            // later instantly cost the full stacked penalty.
            e.freeze_strikes = e.freeze_strikes.saturating_sub(1);
            if e.freeze_strikes == 0 {
                e.last_freeze = None;
            }
        } else {
            e.last_fail = Some(now);
            e.fail_streak = e.fail_streak.saturating_add(1);
        }
        e.updated = now;
        e.n = e.n.saturating_add(1);
    }

    /// Orders `default` carriers by live score plus an optional per-carrier boost function
    /// (used to inject `predict::survivor_boost` during outage-prone windows).
    pub fn order_at_with_boost<F>(
        &self,
        addr: &str,
        default: &[Kind],
        now: Instant,
        boost: F,
    ) -> Vec<Kind>
    where
        F: Fn(Kind) -> f64,
    {
        // One pass over the table for this address instead of allocating a
        // `(String, Kind)` lookup key per carrier on every dial.
        let mut v: Vec<(usize, Kind, f64)> = default
            .iter()
            .enumerate()
            .map(|(i, &k)| (i, k, 100.0 * PRIOR_OK + boost(k)))
            .collect();
        for ((a, k), st) in &self.map {
            if a == addr {
                for slot in v.iter_mut().filter(|(_, kk, _)| kk == k) {
                    slot.2 = Self::score(Some(st), now) + boost(*k);
                }
            }
        }
        for slot in &mut v {
            slot.2 = (slot.2 * 2.0).round() / 2.0;
        }
        v.sort_by(|a, b| {
            b.2.partial_cmp(&a.2)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.0.cmp(&b.0))
        });
        v.into_iter().map(|(_, k, _)| k).collect()
    }

    pub fn order_at(&self, addr: &str, default: &[Kind], now: Instant) -> Vec<Kind> {
        self.order_at_with_boost(addr, default, now, |_| 0.0)
    }

    /// Records a post-handshake freeze (connected, then data stopped) for a carrier.
    /// Worse than a plain connect failure: the dial "succeeded", so without this the
    /// ranker would keep promoting a carrier the filter lets through only to strangle.
    pub fn record_freeze_at(&mut self, addr: &str, kind: Kind, now: Instant) {
        // A freeze is also a failure for streak purposes.
        self.record_at(addr, kind, false, Duration::ZERO, now);
        if let Some(e) = self.map.get_mut(&(addr.to_string(), kind)) {
            e.freeze_strikes = e.freeze_strikes.saturating_add(1).min(3);
            e.last_freeze = Some(now);
        }
    }

    /// Like `order_at_with_boost`, but greedy family-diverse: after each pick, the
    /// remaining carriers of the same family take a score penalty, so the failover
    /// tried second is usually from a different family than the one that just failed
    /// (same-family carriers tend to share the filter rule that blocked the first).
    /// The first pick is always the plain best score; nothing is ever excluded.
    pub fn order_diverse_at_with_boost<F>(
        &self,
        addr: &str,
        default: &[Kind],
        now: Instant,
        boost: F,
    ) -> Vec<Kind>
    where
        F: Fn(Kind) -> f64,
    {
        // One pass over the table for this address: no per-kind key allocation.
        let mut scored: Vec<(usize, Kind, f64)> = default
            .iter()
            .enumerate()
            .map(|(i, &k)| (i, k, 100.0 * PRIOR_OK + boost(k)))
            .collect();
        for ((a, k), st) in &self.map {
            if a == addr {
                for slot in scored.iter_mut().filter(|(_, kk, _)| kk == k) {
                    slot.2 = Self::score(Some(st), now) + boost(*k);
                }
            }
        }
        for slot in &mut scored {
            slot.2 = (slot.2 * 2.0).round() / 2.0;
        }
        let mut picked: Vec<Kind> = Vec::with_capacity(scored.len());
        while !scored.is_empty() {
            let mut best = 0usize;
            let mut best_eff = f64::NEG_INFINITY;
            for (idx, (_, k, sc)) in scored.iter().enumerate() {
                let same_family = picked.iter().filter(|p| p.family() == k.family()).count();
                let eff = sc - FAMILY_DIVERSITY_PENALTY * same_family as f64;
                // Strictly greater wins, so ties keep the default order.
                if eff > best_eff {
                    best_eff = eff;
                    best = idx;
                }
            }
            picked.push(scored.remove(best).1);
        }
        picked
    }

    /// Exports aggregate per-carrier score and success rate to `stats.rs` (Prometheus/Grafana).
    pub fn export_metrics_at(&self, now: Instant) {
        let all = [Kind::Sbsx, Kind::Udp, Kind::Ktunnel, Kind::Wss, Kind::Tcp];
        for kind in all {
            let mut sum_score = 0.0;
            let mut sum_ok = 0.0;
            let mut count = 0u32;
            for ((_, k), st) in &self.map {
                if *k == kind {
                    sum_score += Self::score(Some(st), now);
                    sum_ok += Self::effective_ok(st, now);
                    count += 1;
                }
            }
            if count > 0 {
                let avg_score_tenths = ((sum_score / count as f64) * 10.0)
                    .round()
                    .clamp(0.0, 1500.0) as i64;
                let avg_ok_pm = ((sum_ok / count as f64) * 1000.0)
                    .round()
                    .clamp(0.0, 1000.0) as i64;
                stats::update_transport_rank_metric(kind.as_str(), avg_score_tenths, avg_ok_pm);
            }
        }
    }
}

pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("PEYVAND_TRANSPORT_RANK")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "off" | "false" | "no"
        )
    })
}

fn global() -> &'static Mutex<Ranker> {
    static R: OnceLock<Mutex<Ranker>> = OnceLock::new();
    R.get_or_init(|| {
        let w = std::env::var("PEYVAND_TRANSPORT_RANK_WINDOW")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(20);
        Mutex::new(Ranker::new(w))
    })
}

/// Records the outcome of one dial attempt, exports Grafana metrics, and feeds outage survival
/// back into `predict` during outage/prewarm windows.
pub fn record(addr: &str, kind: Kind, ok: bool, rtt: Duration) {
    if !enabled() {
        return;
    }
    if ok {
        predict::record_carrier_survival(kind.as_str());
    }
    let now = Instant::now();
    let mut g = global().lock().unwrap_or_else(|e| e.into_inner());
    g.record_at(addr, kind, ok, rtt, now);
    g.export_metrics_at(now);
}

/// Records a post-handshake freeze against a carrier (see `Ranker::record_freeze_at`).
pub fn record_freeze(addr: &str, kind: Kind) {
    if !enabled() {
        return;
    }
    let now = Instant::now();
    let mut g = global().lock().unwrap_or_else(|e| e.into_inner());
    g.record_freeze_at(addr, kind, now);
    g.export_metrics_at(now);
}

/// Order in which to try `default` carriers for `addr` right now (incorporating `predict`
/// outage-survivor boost when an outage-prone window is active). Family-diverse: the
/// failover after the best carrier usually comes from a different transport family.
pub fn order(addr: &str, default: &[Kind]) -> Vec<Kind> {
    if !enabled() {
        return default.to_vec();
    }
    // Read lock-free censor regime + vanguard blackout flag before taking the ranker lock.
    let regime = crate::censor::CensorRegime::from_code(
        stats::CENSOR_REGIME
            .load(std::sync::atomic::Ordering::Relaxed)
            .clamp(0, 8) as u8,
    );
    let blackout = regime == crate::censor::CensorRegime::InternationalBlackout
        || crate::brain::with_vanguard(|v| v.is_blackout_frozen());
    let learned: Vec<(Kind, f64)> = default
        .iter()
        .map(|&k| (k, learned_boost(k.as_str())))
        .collect();
    let g = global().lock().unwrap_or_else(|e| e.into_inner());
    g.order_diverse_at_with_boost(addr, default, Instant::now(), |k| {
        let l = learned
            .iter()
            .find(|(lk, _)| *lk == k)
            .map(|(_, b)| *b)
            .unwrap_or(0.0);
        let dns_tier = if k == Kind::Badsaba {
            if blackout {
                36.0
            } else {
                -35.0
            }
        } else {
            0.0
        };
        predict::survivor_boost(k.as_str())
            + l
            + dns_tier
            + crate::autopilot::regime_family_bonus(k.as_str(), regime) as f64 / 50.0
    })
}

/// Score nudge from the learned bandit reward of a carrier: 0 until it has at least 3 recent
/// samples, then `(reward - 0.5) * 20`, so at most +-10 points on the 0..100 scale.
fn learned_boost(carrier: &str) -> f64 {
    match crate::intelligence::global_carrier_reward(carrier) {
        Some((r, n)) if n >= 3 && r.is_finite() => (r.clamp(0.0, 1.0) - 0.5) * 20.0,
        _ => 0.0,
    }
}

/// Returns a concise human-readable live carrier ranking summary for `addr`.
pub fn summary(addr: &str) -> String {
    let all = [
        Kind::Zalzal,
        Kind::Shabnam,
        Kind::Sarab,
        Kind::Sangar,
        Kind::Sbsx,
        Kind::Udp,
        Kind::Ktunnel,
        Kind::Wss,
        Kind::Tcp,
        Kind::Badsaba,
    ];
    let ordered = order(addr, &all);
    ordered
        .into_iter()
        .map(Kind::as_str)
        .collect::<Vec<_>>()
        .join(" > ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEF: [Kind; 4] = [Kind::Udp, Kind::Ktunnel, Kind::Wss, Kind::Tcp];

    #[test]
    fn unseen_carriers_keep_the_default_order() {
        let r = Ranker::new(20);
        assert_eq!(r.order_at("x:1", &DEF, Instant::now()), DEF.to_vec());
    }

    #[test]
    fn failures_sink_and_a_proven_carrier_rises() {
        let mut r = Ranker::new(20);
        let t0 = Instant::now();
        r.record_at("x:1", Kind::Udp, false, Duration::ZERO, t0);
        r.record_at("x:1", Kind::Ktunnel, false, Duration::ZERO, t0);
        r.record_at("x:1", Kind::Wss, true, Duration::from_millis(120), t0);
        let o = r.order_at("x:1", &DEF, t0);
        // proven wss first, untouched tcp second, the two failed carriers last (default order kept)
        assert_eq!(o, vec![Kind::Wss, Kind::Tcp, Kind::Udp, Kind::Ktunnel]);
    }

    #[test]
    fn addresses_are_ranked_independently() {
        let mut r = Ranker::new(20);
        let t0 = Instant::now();
        r.record_at("a:1", Kind::Udp, false, Duration::ZERO, t0);
        assert_eq!(r.order_at("b:1", &DEF, t0), DEF.to_vec());
        assert_ne!(r.order_at("a:1", &DEF, t0), DEF.to_vec());
    }

    #[test]
    fn a_failed_carrier_is_never_buried_forever() {
        let mut r = Ranker::new(20);
        let t0 = Instant::now();
        for _ in 0..5 {
            r.record_at("x:1", Kind::Udp, false, Duration::ZERO, t0);
        }
        assert_ne!(r.order_at("x:1", &DEF, t0)[0], Kind::Udp);
        // two hours later the penalty and the bad success estimate have both decayed away
        let later = t0 + Duration::from_secs(2 * 3600);
        assert_eq!(r.order_at("x:1", &DEF, later), DEF.to_vec());
    }

    #[test]
    fn entries_are_bounded() {
        let mut r = Ranker::new(20);
        let t0 = Instant::now();
        for i in 0..(MAX_ENTRIES + 50) {
            r.record_at(
                &format!("h{i}:1"),
                Kind::Tcp,
                true,
                Duration::from_millis(10),
                t0,
            );
        }
        assert!(r.map.len() <= MAX_ENTRIES);
    }

    #[test]
    fn sbsx_participates_in_live_ranking() {
        let mut r = Ranker::new(20);
        let t0 = Instant::now();
        let all = [Kind::Sbsx, Kind::Udp, Kind::Ktunnel, Kind::Wss, Kind::Tcp];
        r.record_at("radio:4443", Kind::Udp, false, Duration::ZERO, t0);
        r.record_at(
            "radio:4443",
            Kind::Sbsx,
            true,
            Duration::from_millis(55),
            t0,
        );
        let o = r.order_at("radio:4443", &all, t0);
        assert_eq!(o[0], Kind::Sbsx);
        assert_eq!(*o.last().unwrap(), Kind::Udp);
    }

    #[test]
    fn lru_eviction_preserves_recent_active_exits() {
        let mut r = Ranker::new(20);
        let t0 = Instant::now();
        // Insert MAX_ENTRIES old entries
        for i in 0..MAX_ENTRIES {
            r.record_at(
                &format!("old{i}:1"),
                Kind::Tcp,
                true,
                Duration::from_millis(20),
                t0 + Duration::from_secs(i as u64),
            );
        }
        // Keep a hot exit freshly updated
        let hot_t = t0 + Duration::from_secs(MAX_ENTRIES as u64 + 50);
        r.record_at(
            "old511:1",
            Kind::Tcp,
            true,
            Duration::from_millis(10),
            hot_t,
        );
        // Trigger overflow with one new entry
        r.record_at(
            "brand_new:1",
            Kind::Sbsx,
            true,
            Duration::from_millis(15),
            hot_t + Duration::from_secs(1),
        );
        assert!(r.map.len() <= MAX_ENTRIES);
        assert!(
            r.map.contains_key(&("old511:1".to_string(), Kind::Tcp)),
            "hot active exit must survive LRU"
        );
        assert!(r.map.contains_key(&("brand_new:1".to_string(), Kind::Sbsx)));
        assert!(
            !r.map.contains_key(&("old0:1".to_string(), Kind::Tcp)),
            "oldest entry must be evicted"
        );
    }

    #[test]
    fn predict_boost_promotes_outage_survivor_carrier_and_exports_metrics() {
        let mut r = Ranker::new(20);
        let t0 = Instant::now();
        let all = [Kind::Udp, Kind::Sbsx, Kind::Wss, Kind::Tcp];
        r.record_at("e:443", Kind::Udp, true, Duration::from_millis(40), t0);
        r.record_at("e:443", Kind::Sbsx, true, Duration::from_millis(50), t0);
        // Without prewarm boost, Udp wins slightly on lower RTT
        assert_eq!(r.order_at("e:443", &all, t0)[0], Kind::Udp);
        // With predict survivor boost on Sbsx, Sbsx takes priority
        let boosted =
            r.order_at_with_boost(
                "e:443",
                &all,
                t0,
                |k| if k == Kind::Sbsx { 15.0 } else { 0.0 },
            );
        assert_eq!(boosted[0], Kind::Sbsx);
        r.export_metrics_at(t0);
        assert!(stats::RANK_SCORE_SBSX.load(std::sync::atomic::Ordering::Relaxed) > 0);
    }

    #[test]
    fn consecutive_failures_sink_faster_than_spread_out_ones() {
        let t0 = Instant::now();
        let mut streaky = Ranker::new(20);
        let mut spread = Ranker::new(20);
        // Same failure count for udp; in `spread` a success breaks the streak.
        for _ in 0..4 {
            streaky.record_at("x:1", Kind::Udp, false, Duration::ZERO, t0);
        }
        for _ in 0..3 {
            spread.record_at("x:1", Kind::Udp, false, Duration::ZERO, t0);
        }
        spread.record_at("x:1", Kind::Udp, true, Duration::from_millis(50), t0);
        spread.record_at("x:1", Kind::Udp, false, Duration::ZERO, t0);
        let s_streak = Ranker::score(streaky.map.get(&("x:1".to_string(), Kind::Udp)), t0);
        let s_spread = Ranker::score(spread.map.get(&("x:1".to_string(), Kind::Udp)), t0);
        assert!(
            s_streak < s_spread,
            "streak {s_streak} must sink below spread {s_spread}"
        );
        // And a success resets the streak penalty entirely.
        streaky.record_at("x:1", Kind::Udp, true, Duration::from_millis(50), t0);
        assert_eq!(streaky.map[&("x:1".to_string(), Kind::Udp)].fail_streak, 0);
    }

    #[test]
    fn freeze_strikes_penalise_more_than_plain_failure_and_decay() {
        let t0 = Instant::now();
        let mut plain = Ranker::new(20);
        let mut frozen = Ranker::new(20);
        for r in [&mut plain, &mut frozen] {
            r.record_at("x:1", Kind::Wss, true, Duration::from_millis(80), t0);
        }
        plain.record_at("x:1", Kind::Wss, false, Duration::ZERO, t0);
        frozen.record_freeze_at("x:1", Kind::Wss, t0);
        let key = ("x:1".to_string(), Kind::Wss);
        let s_plain = Ranker::score(plain.map.get(&key), t0);
        let s_frozen = Ranker::score(frozen.map.get(&key), t0);
        assert!(
            s_frozen < s_plain - 10.0,
            "freeze {s_frozen} vs plain fail {s_plain}"
        );
        // An hour later the freeze penalty has decayed away (10 min half-life).
        let later = t0 + Duration::from_secs(3600);
        let s_later = Ranker::score(frozen.map.get(&key), later);
        assert!(
            s_later > s_frozen + 15.0,
            "freeze penalty must decay: {s_frozen} -> {s_later}"
        );
    }

    #[test]
    fn jittery_carrier_ranks_below_steady_one_with_same_mean_rtt() {
        let t0 = Instant::now();
        let mut r = Ranker::new(20);
        for _ in 0..12 {
            r.record_at("x:1", Kind::Udp, true, Duration::from_millis(100), t0);
        }
        for i in 0..12 {
            let ms = if i % 2 == 0 { 20 } else { 180 };
            r.record_at("x:1", Kind::Ktunnel, true, Duration::from_millis(ms), t0);
        }
        let o = r.order_at("x:1", &[Kind::Ktunnel, Kind::Udp], t0);
        assert_eq!(o[0], Kind::Udp, "steady carrier must win over jittery one");
    }

    #[test]
    fn diverse_order_picks_cross_family_failover() {
        let t0 = Instant::now();
        let mut r = Ranker::new(20);
        // udp and ktunnel (same dgram family) both proven; wss slightly worse.
        for _ in 0..6 {
            r.record_at("x:1", Kind::Udp, true, Duration::from_millis(40), t0);
            r.record_at("x:1", Kind::Ktunnel, true, Duration::from_millis(45), t0);
            r.record_at("x:1", Kind::Wss, true, Duration::from_millis(120), t0);
        }
        let def = [Kind::Udp, Kind::Ktunnel, Kind::Wss, Kind::Tcp];
        // Plain order: same-family ktunnel is the failover.
        assert_eq!(r.order_at("x:1", &def, t0)[1], Kind::Ktunnel);
        // Diverse order: first pick unchanged, failover crosses family to wss.
        let d = r.order_diverse_at_with_boost("x:1", &def, t0, |_| 0.0);
        assert_eq!(d[0], Kind::Udp);
        assert_eq!(d[1], Kind::Wss, "failover must cross family, got {d:?}");
        assert_eq!(d.len(), def.len(), "nothing is ever excluded");
    }

    #[test]
    fn diverse_order_keeps_default_order_when_unseen() {
        let r = Ranker::new(20);
        let d = r.order_diverse_at_with_boost("x:1", &DEF, Instant::now(), |_| 0.0);
        // All unseen (equal score): diversity may reorder same-family ktunnel
        // after wss/tcp, but udp stays first and every carrier is present.
        assert_eq!(d[0], Kind::Udp);
        assert_ne!(d[1].family(), Kind::Udp.family());
        assert_eq!(d.len(), DEF.len());
    }
    #[test]
    fn stale_rtt_penalty_decays_and_success_clears_freeze_strike() {
        let mut r = Ranker::new(20);
        let t0 = Instant::now();
        for _ in 0..5 {
            r.record_at("x:1", Kind::Udp, true, Duration::from_millis(900), t0);
        }
        let fresh = Ranker::score(r.map.get(&("x:1".to_string(), Kind::Udp)), t0);
        let aged = Ranker::score(
            r.map.get(&("x:1".to_string(), Kind::Udp)),
            t0 + Duration::from_secs(3600),
        );
        // Both beliefs age: the RTT penalty decays away, but so does the
        // success evidence, so after an hour with no sample the carrier
        // sits back at the unseen prior (70) instead of keeping either
        // the fresh bonus or the stale penalty forever.
        assert!(fresh > 70.0, "fresh proven-but-slow beats prior: {fresh}");
        assert!((aged - 70.0).abs() <= 2.0, "fresh {fresh} aged {aged}");
        r.record_freeze_at("x:1", Kind::Udp, t0);
        r.record_freeze_at("x:1", Kind::Udp, t0);
        assert_eq!(r.map[&("x:1".to_string(), Kind::Udp)].freeze_strikes, 2);
        r.record_at("x:1", Kind::Udp, true, Duration::from_millis(80), t0);
        assert_eq!(r.map[&("x:1".to_string(), Kind::Udp)].freeze_strikes, 1);
    }
}
