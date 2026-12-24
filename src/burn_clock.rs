//! Burn-Clock (v0.39): learns how long an endpoint survives before the censor burns it.
//!
//! Many hostile networks do not block an Exit at the first connection. They let it work for a
//! while (minutes to hours) and then cut it: RST injection, silent drops, or a handshake that
//! suddenly never completes. The *time to burn* is often fairly stable per destination range.
//! Burn-Clock records, per range label (the same label `brain::probe_tuple` produces), how long
//! each session lasted and whether it ended because the path was burned or because we left on
//! our own (graceful end = right-censored observation).
//!
//! From those observations it builds a Kaplan-Meier survival curve (std-only, a few lines) and
//! answers three questions:
//!   * `safe_lifetime_secs`: after how long had 15 % of the sessions on this range been burned?
//!   * `should_rotate`: is the *current* session old enough that moving on proactively (while
//!     the tunnel still works) is wiser than waiting to be cut?
//!   * `rank_bonus`: a non-positive ranking nudge for the autopilot (old session on a fragile
//!     range, or a range whose sessions mostly end burned).
//!
//! No evidence means no opinion: with fewer than `MIN_DEATHS` burns or `MIN_TOTAL` observations
//! every answer is neutral (`None` / `0.0` / `0`). Observations older than 14 days are dropped
//! (censorship changes), every list is capped, and the text format ignores damaged lines.

use std::collections::{HashMap, VecDeque};

pub const MAX_RANGES: usize = 128;
pub const MAX_OBS_PER_RANGE: usize = 64;
pub const OBS_MAX_AGE_SECS: u64 = 14 * 86_400;
/// Burned sessions needed before the curve is trusted.
pub const MIN_DEATHS: usize = 2;
/// Observations (burned + graceful) needed before the curve is trusted.
pub const MIN_TOTAL: usize = 4;
/// Survival level that defines the "safe lifetime": the first time at which at most this share
/// of the sessions on the range was still alive (that is, 15 % had been burned). Not 0.80 on
/// purpose: `4/5` and `1 - 0.20` are the same number only up to rounding.
pub const SURVIVAL_FLOOR: f64 = 0.85;
/// A session is rotated proactively at this percentage of the safe lifetime.
pub const ROTATE_AT_PCT: u64 = 80;
const KEY_MAX_CHARS: usize = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndCause {
    /// The path was cut (reset, silent drop, handshake no longer completes).
    Burned,
    /// We left on purpose (rotation, shutdown): the session was alive at least this long.
    Graceful,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Obs {
    life: u64,
    burned: bool,
    ts: u64,
}

#[derive(Clone, Debug, Default)]
struct RangeLife {
    obs: VecDeque<Obs>,
    started_at: Option<u64>,
}

impl RangeLife {
    fn last_ts(&self) -> u64 {
        let a = self.obs.back().map(|o| o.ts).unwrap_or(0);
        let b = self.started_at.unwrap_or(0);
        a.max(b)
    }
}

#[derive(Clone, Debug, Default)]
pub struct BurnClock {
    ranges: HashMap<String, RangeLife>,
}

fn clean_key(range: &str) -> String {
    range
        .chars()
        .map(|c| {
            if c == '|' || c.is_whitespace() || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .take(KEY_MAX_CHARS)
        .collect()
}

fn prune(r: &mut RangeLife, now: u64) {
    loop {
        let front_ts = match r.obs.front() {
            Some(o) => o.ts,
            None => break,
        };
        if now.saturating_sub(front_ts) > OBS_MAX_AGE_SECS || r.obs.len() > MAX_OBS_PER_RANGE {
            r.obs.pop_front();
        } else {
            break;
        }
    }
}

/// Kaplan-Meier survival curve: `(time, S(time))` after each burn event. Burns sort before
/// graceful ends at equal times (a graceful end at `t` was still at risk at `t`).
fn km_curve(obs: &VecDeque<Obs>) -> Vec<(u64, f64)> {
    let mut ev: Vec<(u64, bool)> = obs.iter().map(|o| (o.life, o.burned)).collect();
    ev.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut at_risk = ev.len() as f64;
    let mut s = 1.0f64;
    let mut out: Vec<(u64, f64)> = Vec::new();
    for (t, burned) in ev {
        if burned && at_risk > 0.0 {
            s *= (at_risk - 1.0) / at_risk;
            out.push((t, s));
        }
        at_risk -= 1.0;
    }
    out
}

fn evidence_ok(obs: &VecDeque<Obs>) -> bool {
    let deaths = obs.iter().filter(|o| o.burned).count();
    deaths >= MIN_DEATHS && obs.len() >= MIN_TOTAL
}

impl BurnClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn range_count(&self) -> usize {
        self.ranges.len()
    }

    fn evict_oldest(&mut self) {
        let victim = self
            .ranges
            .iter()
            .map(|(k, r)| (k.clone(), r.last_ts()))
            .min_by_key(|(_, t)| *t)
            .map(|(k, _)| k);
        if let Some(k) = victim {
            self.ranges.remove(&k);
        }
    }

    /// A session on `range` began working at `now`. A second start while one is running keeps
    /// the first start time.
    pub fn session_started(&mut self, range: &str, now: u64) {
        let key = clean_key(range);
        if key.is_empty() {
            return;
        }
        if !self.ranges.contains_key(&key) && self.ranges.len() >= MAX_RANGES {
            self.evict_oldest();
        }
        let r = self.ranges.entry(key).or_default();
        if r.started_at.is_none() {
            r.started_at = Some(now);
        }
    }

    /// The running session on `range` ended. Returns its lifetime in seconds, or `None` when no
    /// session was being timed.
    pub fn session_ended(&mut self, range: &str, now: u64, cause: EndCause) -> Option<u64> {
        let key = clean_key(range);
        let r = self.ranges.get_mut(&key)?;
        let start = r.started_at.take()?;
        let life = now.saturating_sub(start).max(1);
        r.obs.push_back(Obs {
            life,
            burned: cause == EndCause::Burned,
            ts: now,
        });
        prune(r, now);
        Some(life)
    }

    /// Age of the session currently running on `range`.
    pub fn age_of(&self, range: &str, now: u64) -> Option<u64> {
        let r = self.ranges.get(&clean_key(range))?;
        r.started_at.map(|s| now.saturating_sub(s))
    }

    /// Seconds after which `1 - SURVIVAL_FLOOR` of the sessions on `range` had been burned, or
    /// `None` without enough evidence (or when sessions on this range never got burned).
    pub fn safe_lifetime_secs(&self, range: &str) -> Option<u64> {
        let r = self.ranges.get(&clean_key(range))?;
        if !evidence_ok(&r.obs) {
            return None;
        }
        km_curve(&r.obs)
            .into_iter()
            .find(|(_, s)| *s <= SURVIVAL_FLOOR)
            .map(|(t, _)| t)
    }

    /// Probability (0..1) that a session of `age_secs` on `range` has been burned by now.
    pub fn burn_risk(&self, range: &str, age_secs: u64) -> f64 {
        let Some(r) = self.ranges.get(&clean_key(range)) else {
            return 0.0;
        };
        if !evidence_ok(&r.obs) {
            return 0.0;
        }
        let mut s = 1.0f64;
        for (t, st) in km_curve(&r.obs) {
            if t <= age_secs {
                s = st;
            } else {
                break;
            }
        }
        (1.0 - s).clamp(0.0, 1.0)
    }

    /// Share of recorded sessions on `range` that ended burned (0 with fewer than 3 samples).
    pub fn fragility(&self, range: &str) -> f64 {
        let Some(r) = self.ranges.get(&clean_key(range)) else {
            return 0.0;
        };
        if r.obs.len() < 3 {
            return 0.0;
        }
        let burned = r.obs.iter().filter(|o| o.burned).count() as f64;
        (burned / r.obs.len() as f64).clamp(0.0, 1.0)
    }

    /// True when the running session is at `ROTATE_AT_PCT` percent of the safe lifetime or older.
    pub fn should_rotate(&self, range: &str, now: u64) -> bool {
        let (Some(age), Some(safe)) = (self.age_of(range, now), self.safe_lifetime_secs(range))
        else {
            return false;
        };
        age.saturating_mul(100) >= safe.saturating_mul(ROTATE_AT_PCT)
    }

    /// Ranking nudge for the autopilot, `<= 0`: up to -700 for a session near its burn age and
    /// up to -400 for a range whose sessions mostly end burned. Zero without evidence.
    pub fn rank_bonus(&self, range: &str, now: u64) -> i64 {
        let age = self.age_of(range, now).unwrap_or(0);
        let risk = self.burn_risk(range, age);
        let frag = self.fragility(range);
        let a = (risk * 700.0) as i64;
        let b = ((frag - 0.5).max(0.0) * 800.0) as i64;
        -(a + b)
    }

    pub fn status(&self) -> String {
        let learned = self
            .ranges
            .keys()
            .filter(|k| self.safe_lifetime_secs(k).is_some())
            .count();
        let obs: usize = self.ranges.values().map(|r| r.obs.len()).sum();
        format!(
            "burn_clock: ranges={} observations={} with_safe_lifetime={}",
            self.ranges.len(),
            obs,
            learned
        )
    }

    /// One line per range with a learned safe lifetime or a fragility above 50 %.
    pub fn report(&self, now: u64) -> String {
        let mut keys: Vec<&String> = self.ranges.keys().collect();
        keys.sort();
        let mut o = String::new();
        for k in keys {
            let safe = self.safe_lifetime_secs(k);
            let frag = self.fragility(k);
            if safe.is_none() && frag <= 0.5 {
                continue;
            }
            let age = self
                .age_of(k, now)
                .map(|a| format!("{a}s"))
                .unwrap_or_else(|| "-".to_string());
            let safe_s = safe
                .map(|s| format!("{s}s"))
                .unwrap_or_else(|| "-".to_string());
            o.push_str(&format!(
                "  {k}: safe_lifetime={safe_s} fragility={:.0}% current_age={age}\n",
                frag * 100.0
            ));
        }
        o
    }

    pub fn to_text(&self) -> String {
        let mut keys: Vec<&String> = self.ranges.keys().collect();
        keys.sort();
        let mut o = String::new();
        for k in keys {
            if let Some(r) = self.ranges.get(k) {
                for ob in &r.obs {
                    o.push_str(&format!(
                        "burn|v1|{}|{}|{}|{}\n",
                        k,
                        if ob.burned { "B" } else { "G" },
                        ob.life,
                        ob.ts
                    ));
                }
            }
        }
        o
    }

    pub fn from_text(s: &str) -> Self {
        let mut bc = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() != 6 || p[0] != "burn" || p[1] != "v1" {
                continue;
            }
            let key = clean_key(p[2]);
            if key.is_empty() {
                continue;
            }
            let burned = match p[3] {
                "B" => true,
                "G" => false,
                _ => continue,
            };
            let (Ok(life), Ok(ts)) = (p[4].parse::<u64>(), p[5].parse::<u64>()) else {
                continue;
            };
            if life == 0 {
                continue;
            }
            if !bc.ranges.contains_key(&key) && bc.ranges.len() >= MAX_RANGES {
                continue;
            }
            let r = bc.ranges.entry(key).or_default();
            if r.obs.len() < MAX_OBS_PER_RANGE {
                r.obs.push_back(Obs { life, burned, ts });
            }
        }
        bc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(bc: &mut BurnClock, range: &str, lives: &[(u64, EndCause)]) {
        let mut t = 1_000u64;
        for (life, cause) in lives {
            bc.session_started(range, t);
            t += *life;
            bc.session_ended(range, t, *cause);
            t += 5;
        }
    }

    #[test]
    fn curve_learns_the_time_to_burn() {
        let mut bc = BurnClock::new();
        feed(
            &mut bc,
            "203.0.0.0/16",
            &[
                (600, EndCause::Burned),
                (620, EndCause::Burned),
                (640, EndCause::Burned),
                (3600, EndCause::Graceful),
                (3600, EndCause::Graceful),
            ],
        );
        assert_eq!(bc.safe_lifetime_secs("203.0.0.0/16"), Some(600));
        assert!(bc.burn_risk("203.0.0.0/16", 100) < 0.01);
        assert!(bc.burn_risk("203.0.0.0/16", 700) > 0.5);
    }

    #[test]
    fn no_evidence_means_no_opinion() {
        let mut bc = BurnClock::new();
        feed(
            &mut bc,
            "r",
            &[(500, EndCause::Burned), (3600, EndCause::Graceful)],
        );
        assert_eq!(bc.safe_lifetime_secs("r"), None);
        assert_eq!(bc.burn_risk("r", 10_000), 0.0);
        assert_eq!(bc.rank_bonus("r", 99_999), 0);
        assert_eq!(bc.safe_lifetime_secs("never-seen"), None);
        assert!(!bc.should_rotate("never-seen", 5));
    }

    #[test]
    fn healthy_range_is_never_rotated() {
        let mut bc = BurnClock::new();
        feed(
            &mut bc,
            "ok",
            &[
                (3600, EndCause::Graceful),
                (3600, EndCause::Graceful),
                (7200, EndCause::Graceful),
                (7200, EndCause::Graceful),
            ],
        );
        assert_eq!(bc.safe_lifetime_secs("ok"), None);
        bc.session_started("ok", 50_000);
        assert!(!bc.should_rotate("ok", 50_000 + 90_000));
    }

    #[test]
    fn rotation_starts_at_eighty_percent_of_the_safe_lifetime() {
        let mut bc = BurnClock::new();
        feed(
            &mut bc,
            "r",
            &[
                (1000, EndCause::Burned),
                (1000, EndCause::Burned),
                (1000, EndCause::Burned),
                (9000, EndCause::Graceful),
                (9000, EndCause::Graceful),
            ],
        );
        assert_eq!(bc.safe_lifetime_secs("r"), Some(1000));
        bc.session_started("r", 100_000);
        assert!(!bc.should_rotate("r", 100_000 + 700));
        assert!(bc.should_rotate("r", 100_000 + 800));
        assert!(bc.should_rotate("r", 100_000 + 2000));
    }

    #[test]
    fn fragile_range_gets_a_negative_bonus_and_unknown_gets_none() {
        let mut bc = BurnClock::new();
        feed(
            &mut bc,
            "bad",
            &[
                (60, EndCause::Burned),
                (70, EndCause::Burned),
                (80, EndCause::Burned),
                (90, EndCause::Burned),
            ],
        );
        assert!(bc.fragility("bad") > 0.99);
        assert!(bc.rank_bonus("bad", 1_000_000) < -300);
        assert_eq!(bc.rank_bonus("unknown", 1_000_000), 0);
    }

    #[test]
    fn session_end_without_start_is_ignored() {
        let mut bc = BurnClock::new();
        assert_eq!(bc.session_ended("x", 10, EndCause::Burned), None);
        bc.session_started("x", 10);
        bc.session_started("x", 20);
        assert_eq!(bc.age_of("x", 30), Some(20));
        assert_eq!(bc.session_ended("x", 30, EndCause::Graceful), Some(20));
        assert_eq!(bc.session_ended("x", 40, EndCause::Graceful), None);
    }

    #[test]
    fn text_roundtrip_and_damaged_lines() {
        let mut bc = BurnClock::new();
        feed(
            &mut bc,
            "a",
            &[
                (600, EndCause::Burned),
                (610, EndCause::Burned),
                (620, EndCause::Burned),
                (5000, EndCause::Graceful),
            ],
        );
        let t = bc.to_text();
        let mut noisy = String::from("garbage\nburn|v1|a|X|10|10\nburn|v1|a|B|zz|10\nburn|v1||B|10|10\nburn|v2|a|B|10|10\nburn|v1|a|B|0|10\n");
        noisy.push_str(&t);
        let bc2 = BurnClock::from_text(&noisy);
        assert_eq!(bc2.safe_lifetime_secs("a"), bc.safe_lifetime_secs("a"));
        assert_eq!(bc2.range_count(), 1);
    }

    #[test]
    fn caps_hold_and_old_observations_expire() {
        let mut bc = BurnClock::new();
        for i in 0..(MAX_RANGES + 20) {
            bc.session_started(&format!("range{i}"), 10 + i as u64);
        }
        assert!(bc.range_count() <= MAX_RANGES);
        let mut bc2 = BurnClock::new();
        for i in 0..(MAX_OBS_PER_RANGE + 30) {
            bc2.session_started("r", 1_000 + i as u64 * 10);
            bc2.session_ended("r", 1_005 + i as u64 * 10, EndCause::Graceful);
        }
        assert!(bc2.to_text().lines().count() <= MAX_OBS_PER_RANGE);
        // an observation far in the past is dropped when a new one arrives
        let mut bc3 = BurnClock::new();
        bc3.session_started("r", 100);
        bc3.session_ended("r", 200, EndCause::Burned);
        bc3.session_started("r", 100 + OBS_MAX_AGE_SECS + 500);
        bc3.session_ended("r", 100 + OBS_MAX_AGE_SECS + 600, EndCause::Graceful);
        assert_eq!(bc3.to_text().lines().count(), 1);
    }

    #[test]
    fn keys_cannot_inject_separators() {
        let mut bc = BurnClock::new();
        bc.session_started("a|b c\nd", 1);
        bc.session_ended("a|b c\nd", 9, EndCause::Burned);
        let t = bc.to_text();
        assert_eq!(t.lines().count(), 1);
        assert_eq!(t.lines().next().map(|l| l.split('|').count()), Some(6));
    }
}
