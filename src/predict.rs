//! Predictive reconnect (design idea #5).
//!
//! Real shutdown regimes are often periodic (nightly throttling, exam-day cuts, scheduled
//! maintenance of the filtering box). `netwatch` reports every outage that lasted at least 20 s;
//! this module keeps those onsets (60 days, persisted atomically) and buckets them by hour of the
//! week. When the bucket we are in - or will be in `lead` seconds from now - had an outage in at
//! least `threshold` of the weeks observed, `prewarm_active()` turns on and the entry fills its
//! link pool to full capacity ahead of time, so the cut finds warm links on several exits and the
//! return finds them already established.
//!
//! No ML, no network: a plain frequency estimate that stays silent until it has at least 14 days
//! of history (and so at least two weeks to show a recurrence).
//!
//! Env: `PEYVAND_PREDICTIVE_RECONNECT=on` (default off), `PEYVAND_PREDICT_STATE=FILE`,
//! `PEYVAND_PREDICT_THRESHOLD=0.5`, `PEYVAND_PREDICT_LEAD_SECS=300`, `PEYVAND_PREDICT_MIN_DAYS=14`.

use crate::stats;
use crate::util::{now_unix, write_atomic};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const HOUR: u64 = 3600;
const WEEK: u64 = 7 * 24 * HOUR;
const KEEP_SECS: u64 = 60 * 24 * HOUR;
const MAX_ONSETS: usize = 2000;
const BUCKETS: u64 = 168;
const DEFAULT_STATE: &str = "/var/lib/peyvand/outage-history.txt";

/// Hour-of-week bucket (any fixed origin works: only recurrence matters, not the weekday name).
pub fn bucket_of(ts: u64) -> u64 {
    (ts / HOUR) % BUCKETS
}

#[derive(Debug, Default, Clone)]
pub struct History {
    onsets: Vec<u64>,
    /// Carriers that survived / recovered during past outage windows (`carrier -> survival_count`).
    survivors: HashMap<String, u32>,
}

impl History {
    pub fn parse(text: &str) -> Self {
        let mut onsets: Vec<u64> = Vec::new();
        let mut survivors: HashMap<String, u32> = HashMap::new();
        for l in text.lines() {
            let t = l.trim();
            if let Some(rest) = t.strip_prefix("S|") {
                if let Some((c, cnt_s)) = rest.split_once('|') {
                    if let Ok(cnt) = cnt_s.parse::<u32>() {
                        if !c.is_empty() && cnt > 0 {
                            survivors.insert(c.to_string(), cnt);
                        }
                    }
                }
            } else if let Ok(ts) = t.parse::<u64>() {
                onsets.push(ts);
            }
        }
        onsets.sort_unstable();
        onsets.dedup();
        if onsets.len() > MAX_ONSETS {
            onsets.drain(..onsets.len() - MAX_ONSETS);
        }
        survivors.retain(|c, n| !c.is_empty() && c.len() <= 32 && *n > 0);
        for n in survivors.values_mut() {
            *n = (*n).min(1000);
        }
        Self { onsets, survivors }
    }

    pub fn to_text(&self) -> String {
        let mut s = String::with_capacity(self.onsets.len() * 11 + self.survivors.len() * 16);
        for t in &self.onsets {
            s.push_str(&t.to_string());
            s.push('\n');
        }
        let mut sv: Vec<(&String, &u32)> = self.survivors.iter().collect();
        sv.sort_by_key(|(k, _)| *k);
        for (c, cnt) in sv {
            s.push_str(&format!("S|{c}|{cnt}\n"));
        }
        s
    }

    pub fn record_survivor(&mut self, carrier: &str) {
        if carrier.is_empty() || carrier.contains(['|', '\n', '\r']) {
            return;
        }
        let e = self.survivors.entry(carrier.to_string()).or_insert(0);
        *e = e.saturating_add(1).min(1000);
        // Decay: survivor counts only ever grew, so a carrier that survived
        // last year's outages kept its boost forever.
        if self.survivors.values().copied().sum::<u32>() > 256 {
            self.survivors.retain(|_, c| {
                *c /= 2;
                *c > 0
            });
        }
    }

    pub fn survivor_count(&self, carrier: &str) -> u32 {
        self.survivors.get(carrier).copied().unwrap_or(0)
    }

    /// Temporary score boost (0.0..=18.0) given to outage-proven carriers during prewarm hours.
    pub fn survivor_boost(&self, carrier: &str, prewarm: bool) -> f64 {
        if !prewarm {
            return 0.0;
        }
        let c = self.survivor_count(carrier);
        if c == 0 {
            return 0.0;
        }
        let total: u32 = self.survivors.values().copied().sum();
        if total == 0 {
            return 0.0;
        }
        let share = (c as f64) / (total as f64);
        let confidence = ((c as f64) / 4.0).min(1.0);
        (share * 18.0 * confidence).clamp(0.0, 18.0)
    }

    pub fn len(&self) -> usize {
        self.onsets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.onsets.is_empty()
    }

    pub fn record(&mut self, onset: u64, now: u64) {
        self.onsets.push(onset);
        self.onsets.sort_unstable();
        self.onsets.dedup();
        self.onsets.retain(|&t| now.saturating_sub(t) <= KEEP_SECS);
        if self.onsets.len() > MAX_ONSETS {
            let drop = self.onsets.len() - MAX_ONSETS;
            self.onsets.drain(..drop);
        }
    }

    /// Share of observed weeks that had an outage onset in (or next to) the bucket of `target`.
    /// `None` until there are `min_days` of history spanning at least two weeks.
    pub fn risk_at(&self, target: u64, now: u64, min_days: u64) -> Option<f64> {
        let first = *self.onsets.first()?;
        let span = now.saturating_sub(first);
        let weeks_observed = span / WEEK;
        if span < min_days * 24 * HOUR || weeks_observed < 2 {
            return None;
        }
        let b = bucket_of(target);
        let near =
            |tb: u64| tb == b || tb == (b + 1) % BUCKETS || tb == (b + BUCKETS - 1) % BUCKETS;
        let weeks: HashSet<u64> = self
            .onsets
            .iter()
            .filter(|&&t| near(bucket_of(t)))
            .map(|&t| t / WEEK)
            .collect();
        Some((weeks.len() as f64 / weeks_observed as f64).min(1.0))
    }
}

fn env_f64(k: &str, d: f64) -> f64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .unwrap_or(d)
}

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(d)
}

pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        matches!(
            std::env::var("PEYVAND_PREDICTIVE_RECONNECT")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "on" | "true" | "yes"
        )
    })
}

fn state_path() -> String {
    std::env::var("PEYVAND_PREDICT_STATE").unwrap_or_else(|_| DEFAULT_STATE.to_string())
}

fn hist() -> &'static Mutex<History> {
    static H: OnceLock<Mutex<History>> = OnceLock::new();
    H.get_or_init(|| Mutex::new(History::default()))
}

static ACTIVE: AtomicBool = AtomicBool::new(false);
static LAST_OUTAGE_ONSET: AtomicU64 = AtomicU64::new(0);
const POST_OUTAGE_LEARNING_SECS: u64 = 600;

/// True while the current (or imminent) hour-of-week historically had an outage.
pub fn prewarm_active() -> bool {
    ACTIVE.load(Relaxed)
}

/// True for 10 minutes after an outage onset so surviving carriers are recorded automatically.
pub fn is_post_outage_window() -> bool {
    let last = LAST_OUTAGE_ONSET.load(Relaxed);
    last > 0 && now_unix().saturating_sub(last) <= POST_OUTAGE_LEARNING_SECS
}

/// Score boost (0..18 pts) fed into `transport_rank` during predicted outage-prone hours.
pub fn survivor_boost(carrier: &str) -> f64 {
    if !prewarm_active() {
        return 0.0;
    }
    let g = hist().lock().unwrap_or_else(|e| e.into_inner());
    g.survivor_boost(carrier, true)
}

/// Records that `carrier` successfully dialed/survived during an outage or prewarm window.
pub fn record_carrier_survival(carrier: &str) {
    if !prewarm_active() && !is_post_outage_window() {
        return;
    }
    let text = {
        let mut g = hist().lock().unwrap_or_else(|e| e.into_inner());
        g.record_survivor(carrier);
        g.to_text()
    };
    if enabled() {
        let _ = write_atomic(&state_path(), text.as_bytes(), 0o600);
    }
}

/// Pure decision used by the ticker and the tests.
pub fn should_prewarm(h: &History, now: u64, lead: u64, threshold: f64, min_days: u64) -> bool {
    let a = h.risk_at(now, now, min_days).unwrap_or(0.0);
    let b = h.risk_at(now + lead, now, min_days).unwrap_or(0.0);
    a.max(b) >= threshold
}

/// Called by `netwatch` after an outage of at least 20 s; `onset` is when it started.
pub fn record_outage(onset: u64) {
    // Window starts when we learn of the outage; a future/clock-skewed onset
    // used to keep the learning window open indefinitely.
    LAST_OUTAGE_ONSET.store(now_unix(), Relaxed);
    if !enabled() {
        return;
    }
    let text = {
        let mut g = hist().lock().unwrap_or_else(|e| e.into_inner());
        g.record(onset, now_unix());
        g.to_text()
    };
    let _ = write_atomic(&state_path(), text.as_bytes(), 0o600);
}

/// Loads the persisted history and starts the 20 s ticker. No-op unless enabled.
pub fn spawn() {
    if !enabled() {
        return;
    }
    if let Ok(text) = std::fs::read_to_string(state_path()) {
        let loaded = History::parse(&text);
        eprintln!(
            "[predict] loaded {} outage onset(s) from history",
            loaded.len()
        );
        *hist().lock().unwrap_or_else(|e| e.into_inner()) = loaded;
    }
    let threshold_raw = env_f64("PEYVAND_PREDICT_THRESHOLD", 0.5);
    let threshold = if threshold_raw.is_finite() {
        threshold_raw.clamp(0.1, 1.0)
    } else {
        0.5
    };
    let lead = env_u64("PEYVAND_PREDICT_LEAD_SECS", 300).min(3600);
    let min_days = env_u64("PEYVAND_PREDICT_MIN_DAYS", 14).max(14);
    tokio::spawn(async move {
        loop {
            let now = now_unix();
            let want = {
                let g = hist().lock().unwrap_or_else(|e| e.into_inner());
                should_prewarm(&g, now, lead, threshold, min_days)
            };
            stats::PREDICT_PREWARM_ACTIVE.store(i64::from(want), Relaxed);
            if ACTIVE.swap(want, Relaxed) != want {
                eprintln!(
                    "[predict] {}",
                    if want {
                        "outage-prone hour ahead: filling the link pool to capacity"
                    } else {
                        "outage-prone window over: back to the adaptive pool size"
                    }
                );
            }
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2024-01-01 00:00:00 UTC + n weeks + `hour` hours
    fn at(week: u64, hour: u64) -> u64 {
        1_704_067_200 + week * WEEK + hour * HOUR + 120
    }

    #[test]
    fn recurring_outage_is_predicted_and_other_hours_are_not() {
        let mut h = History::default();
        let now = at(4, 0) + 10 * HOUR;
        for w in 0..4 {
            h.record(at(w, 22), now);
        }
        let r_hit = h.risk_at(at(4, 22), now, 14).unwrap();
        let r_miss = h.risk_at(at(4, 10), now, 14).unwrap();
        assert!(r_hit >= 0.99, "{r_hit}");
        assert!(r_miss < 0.01, "{r_miss}");
        // adjacent hour tolerance
        assert!(h.risk_at(at(4, 23), now, 14).unwrap() >= 0.99);
        // lead time: 5 minutes before the hour is already "warm"
        let just_before = at(4, 22) - 300 - 120;
        assert!(should_prewarm(&h, just_before, 600, 0.5, 14));
        assert!(!should_prewarm(&h, at(4, 10), 300, 0.5, 14));
    }

    #[test]
    fn stays_silent_without_enough_history() {
        let mut h = History::default();
        let now = at(1, 5);
        h.record(at(0, 22), now);
        assert!(h.risk_at(at(1, 22), now, 14).is_none());
        assert!(!should_prewarm(&h, at(1, 22), 300, 0.5, 14));
    }

    #[test]
    fn old_onsets_are_pruned_and_text_roundtrips() {
        let mut h = History::default();
        let now = at(20, 0);
        h.record(at(0, 3), now); // > 60 days old -> pruned immediately
        h.record(at(19, 3), now);
        assert_eq!(h.len(), 1);
        let h2 = History::parse(&h.to_text());
        assert_eq!(h2.len(), 1);
        assert_eq!(History::parse("junk\n12\n12\n\n").len(), 1);
    }

    #[test]
    fn survivor_tracking_persists_and_boosts_only_during_prewarm() {
        let mut h = History::default();
        for _ in 0..4 {
            h.record_survivor("sbsx");
        }
        h.record_survivor("tcp");
        assert_eq!(h.survivor_boost("sbsx", false), 0.0);
        let b_sbsx = h.survivor_boost("sbsx", true);
        let b_tcp = h.survivor_boost("tcp", true);
        assert!(
            b_sbsx > b_tcp && b_sbsx > 10.0,
            "b_sbsx={b_sbsx}, b_tcp={b_tcp}"
        );

        let reloaded = History::parse(&h.to_text());
        assert_eq!(reloaded.survivor_count("sbsx"), 4);
        assert_eq!(reloaded.survivor_count("tcp"), 1);
    }
    #[test]
    fn survivor_counts_decay_instead_of_growing_forever() {
        let mut h = History::default();
        for _ in 0..300 {
            h.record_survivor("sbsx");
        }
        assert!(
            h.survivor_count("sbsx") <= 200,
            "{}",
            h.survivor_count("sbsx")
        );
        assert!(h.survivor_boost("sbsx", true) > 0.0);
    }
}
