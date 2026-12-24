//! Thrash-Guard (v0.39): per-carrier circuit breaker + switch ledger for the autopilot.
//!
//! On a hostile network a carrier that failed twice is usually going to fail a third time, and
//! hammering it wastes the (small) number of connections the censor lets through, adds visible
//! retries toward the Exit and starves the carriers that still work. A fixed 6 hour penalty
//! (`autopilot::PENALTY_SECS`) is too blunt in both directions: too long after a one-off glitch,
//! too short for a carrier that is really gone.
//!
//! Thrash-Guard keeps one classic breaker per carrier name:
//!   * `Closed`   normal; consecutive failures are counted.
//!   * `Open`     after `TRIP_AFTER` consecutive failures: the carrier is held back for a random
//!                time chosen with *decorrelated jitter* (`min(cap, rand(base, 3 * previous))`),
//!                so the retry rhythm toward an Exit is neither fixed nor easy to fingerprint.
//!   * `HalfOpen` once the hold time is over exactly one trial is allowed; success closes the
//!                breaker (and halves the next hold time), failure re-opens it, longer.
//!
//! It never *removes* a carrier: the autopilot only asks for a ranking penalty. When every
//! carrier is open the least-penalised one is still tried, because in a blackout the last
//! resort must stay available. The switch ledger also gives voluntary switches (brownout) a
//! dwell time and an hourly budget so the tunnel cannot flap itself to death.
//!
//! The randomness is a parameter (`r: u32`), so the module is deterministic and testable.

use std::collections::{HashMap, VecDeque};

pub const TRIP_AFTER: u32 = 2;
pub const BASE_OPEN_SECS: u64 = 120;
pub const MAX_OPEN_SECS: u64 = 6 * 3600;
pub const MAX_CARRIERS: usize = 64;
pub const SWITCH_WINDOW_SECS: u64 = 3600;
pub const MAX_SWITCHES_PER_WINDOW: usize = 6;
const MAX_SWITCH_LOG: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    pub fn as_str(self) -> &'static str {
        match self {
            BreakerState::Closed => "closed",
            BreakerState::Open => "open",
            BreakerState::HalfOpen => "half_open",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "closed" => Some(BreakerState::Closed),
            "open" => Some(BreakerState::Open),
            "half_open" => Some(BreakerState::HalfOpen),
            _ => None,
        }
    }
}

/// What the guard says about using a carrier right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// Use it normally.
    Go,
    /// Hold time is over: one trial is allowed.
    Trial,
    /// Held back for this many more seconds.
    Hold(u64),
}

#[derive(Clone, Copy, Debug)]
struct Breaker {
    state: BreakerState,
    fails: u32,
    opened_at: u64,
    open_for: u64,
    trips: u32,
}

impl Breaker {
    fn new() -> Self {
        Breaker {
            state: BreakerState::Closed,
            fails: 0,
            opened_at: 0,
            open_for: 0,
            trips: 0,
        }
    }
}

/// Decorrelated jitter: a random hold time in `[BASE_OPEN_SECS, min(MAX_OPEN_SECS, 3 * prev)]`.
pub fn decorrelated_open_secs(prev: u64, r: u32) -> u64 {
    let hi = prev
        .max(BASE_OPEN_SECS)
        .saturating_mul(3)
        .min(MAX_OPEN_SECS);
    if hi <= BASE_OPEN_SECS {
        return BASE_OPEN_SECS;
    }
    BASE_OPEN_SECS + (r as u64) % (hi - BASE_OPEN_SECS + 1)
}

fn clean_key(carrier: &str) -> String {
    carrier
        .chars()
        .map(|c| {
            if c == '|' || c.is_whitespace() || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .take(32)
        .collect()
}

#[derive(Clone, Debug, Default)]
pub struct ThrashGuard {
    breakers: HashMap<String, Breaker>,
    switches: VecDeque<u64>,
}

impl ThrashGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// A use of `carrier` failed. Returns a message when the breaker (re)opens.
    pub fn record_failure(&mut self, carrier: &str, now: u64, r: u32) -> Option<String> {
        let key = clean_key(carrier);
        if key.is_empty() {
            return None;
        }
        if !self.breakers.contains_key(&key) && self.breakers.len() >= MAX_CARRIERS {
            return None;
        }
        let b = self
            .breakers
            .entry(key.clone())
            .or_insert_with(Breaker::new);
        let trip = match b.state {
            BreakerState::Closed => {
                b.fails = b.fails.saturating_add(1);
                b.fails >= TRIP_AFTER
            }
            BreakerState::HalfOpen => true,
            // A failure while open (a forced last-resort try) does not move the clock.
            BreakerState::Open => false,
        };
        if !trip {
            return None;
        }
        b.trips = b.trips.saturating_add(1);
        b.open_for = decorrelated_open_secs(b.open_for, r);
        b.opened_at = now;
        b.state = BreakerState::Open;
        Some(format!(
            "breaker {} open for {}s (trip #{})",
            key, b.open_for, b.trips
        ))
    }

    /// A use of `carrier` worked. Returns a message when an open or half-open breaker closes.
    pub fn record_success(&mut self, carrier: &str) -> Option<String> {
        let key = clean_key(carrier);
        let b = self.breakers.get_mut(&key)?;
        let was = b.state;
        b.state = BreakerState::Closed;
        b.fails = 0;
        b.open_for /= 2;
        if was == BreakerState::Closed {
            return None;
        }
        Some(format!("breaker {key} closed again"))
    }

    /// Non-mutating view of the gate (what `gate` would answer), for ranking.
    pub fn peek(&self, carrier: &str, now: u64) -> Gate {
        let Some(b) = self.breakers.get(&clean_key(carrier)) else {
            return Gate::Go;
        };
        match b.state {
            BreakerState::Closed => Gate::Go,
            BreakerState::HalfOpen => Gate::Trial,
            BreakerState::Open => {
                let until = b.opened_at.saturating_add(b.open_for);
                if now >= until {
                    Gate::Trial
                } else {
                    Gate::Hold(until - now)
                }
            }
        }
    }

    /// Like `peek`, but an expired hold moves the breaker to `HalfOpen` (the trial is taken).
    pub fn gate(&mut self, carrier: &str, now: u64) -> Gate {
        let g = self.peek(carrier, now);
        if g == Gate::Trial {
            if let Some(b) = self.breakers.get_mut(&clean_key(carrier)) {
                b.state = BreakerState::HalfOpen;
            }
        }
        g
    }

    pub fn state_of(&self, carrier: &str) -> BreakerState {
        self.breakers
            .get(&clean_key(carrier))
            .map(|b| b.state)
            .unwrap_or(BreakerState::Closed)
    }

    /// Ranking penalty (`<= 0`): held-back carriers sort far below everything else, a trial a
    /// little below, and a closed breaker with recent failures slightly below clean ones.
    pub fn rank_penalty(&self, carrier: &str, now: u64) -> i64 {
        match self.peek(carrier, now) {
            Gate::Hold(_) => -4000,
            Gate::Trial => -600,
            Gate::Go => {
                let f = self
                    .breakers
                    .get(&clean_key(carrier))
                    .map(|b| b.fails)
                    .unwrap_or(0);
                -(f.min(3) as i64) * 250
            }
        }
    }

    /// Remember a carrier switch.
    pub fn note_switch(&mut self, now: u64) {
        self.switches.push_back(now);
        while self.switches.len() > MAX_SWITCH_LOG {
            self.switches.pop_front();
        }
    }

    pub fn switches_in_window(&self, now: u64) -> usize {
        self.switches
            .iter()
            .filter(|&&t| now.saturating_sub(t) < SWITCH_WINDOW_SECS)
            .count()
    }

    /// True while fewer than `MAX_SWITCHES_PER_WINDOW` switches happened in the last hour.
    pub fn switch_budget_ok(&self, now: u64) -> bool {
        self.switches_in_window(now) < MAX_SWITCHES_PER_WINDOW
    }

    /// True when the last switch is at least `min_dwell_secs` old (or there was none).
    pub fn dwell_ok(&self, now: u64, min_dwell_secs: u64) -> bool {
        match self.switches.back() {
            Some(&t) => now.saturating_sub(t) >= min_dwell_secs,
            None => true,
        }
    }

    pub fn status(&self, now: u64) -> String {
        let mut names: Vec<&String> = self.breakers.keys().collect();
        names.sort();
        let mut parts: Vec<String> = Vec::new();
        for n in names {
            if let Some(b) = self.breakers.get(n) {
                if b.state == BreakerState::Closed && b.fails == 0 {
                    continue;
                }
                let extra = match self.peek(n, now) {
                    Gate::Hold(s) => format!(" hold={s}s"),
                    _ => String::new(),
                };
                parts.push(format!(
                    "{}={}(fails={} trips={}{})",
                    n,
                    b.state.as_str(),
                    b.fails,
                    b.trips,
                    extra
                ));
            }
        }
        let list = if parts.is_empty() {
            "all closed".to_string()
        } else {
            parts.join(" ")
        };
        format!(
            "thrash_guard: {} switches_last_hour={}",
            list,
            self.switches_in_window(now)
        )
    }

    pub fn to_text(&self) -> String {
        let mut names: Vec<&String> = self.breakers.keys().collect();
        names.sort();
        let mut o = String::new();
        for n in names {
            if let Some(b) = self.breakers.get(n) {
                o.push_str(&format!(
                    "thrash|v1|{}|{}|{}|{}|{}|{}\n",
                    n,
                    b.state.as_str(),
                    b.fails,
                    b.opened_at,
                    b.open_for,
                    b.trips
                ));
            }
        }
        for t in &self.switches {
            o.push_str(&format!("thrash-sw|v1|{t}\n"));
        }
        o
    }

    pub fn from_text(s: &str) -> Self {
        let mut g = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() == 8 && p[0] == "thrash" && p[1] == "v1" {
                let key = clean_key(p[2]);
                let Some(state) = BreakerState::parse(p[3]) else {
                    continue;
                };
                let (Ok(fails), Ok(opened_at), Ok(open_for), Ok(trips)) = (
                    p[4].parse::<u32>(),
                    p[5].parse::<u64>(),
                    p[6].parse::<u64>(),
                    p[7].parse::<u32>(),
                ) else {
                    continue;
                };
                if key.is_empty() || g.breakers.len() >= MAX_CARRIERS {
                    continue;
                }
                g.breakers.insert(
                    key,
                    Breaker {
                        state,
                        fails: fails.min(64),
                        opened_at,
                        open_for: open_for.min(MAX_OPEN_SECS),
                        trips: trips.min(1_000),
                    },
                );
            } else if p.len() == 3 && p[0] == "thrash-sw" && p[1] == "v1" {
                if let Ok(t) = p[2].parse::<u64>() {
                    if g.switches.len() < MAX_SWITCH_LOG {
                        g.switches.push_back(t);
                    }
                }
            }
        }
        g
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_failures_open_the_breaker_and_a_success_closes_it() {
        let mut g = ThrashGuard::new();
        assert_eq!(g.peek("udp", 100), Gate::Go);
        assert!(g.record_failure("udp", 100, 7).is_none());
        assert_eq!(g.state_of("udp"), BreakerState::Closed);
        let msg = g
            .record_failure("udp", 110, 7)
            .expect("trips on the second failure");
        assert!(msg.contains("udp"));
        assert_eq!(g.state_of("udp"), BreakerState::Open);
        assert!(matches!(g.peek("udp", 111), Gate::Hold(_)));
        assert!(g.record_success("udp").is_some());
        assert_eq!(g.state_of("udp"), BreakerState::Closed);
        assert_eq!(g.peek("udp", 112), Gate::Go);
    }

    #[test]
    fn hold_expires_into_one_trial_and_a_failed_trial_reopens() {
        let mut g = ThrashGuard::new();
        g.record_failure("wss", 0, 0);
        g.record_failure("wss", 1, 0);
        // r = 0 gives the minimum hold, BASE_OPEN_SECS
        assert_eq!(g.peek("wss", 1 + BASE_OPEN_SECS - 1), Gate::Hold(1));
        assert_eq!(g.gate("wss", 1 + BASE_OPEN_SECS), Gate::Trial);
        assert_eq!(g.state_of("wss"), BreakerState::HalfOpen);
        let again = g
            .record_failure("wss", 500, 5)
            .expect("failed trial re-opens");
        assert!(again.contains("trip #2"));
        assert_eq!(g.state_of("wss"), BreakerState::Open);
        assert!(g.record_success("wss").is_some());
    }

    #[test]
    fn hold_time_stays_inside_decorrelated_bounds() {
        for prev in [0u64, 60, 120, 400, 4000, 21_600, 1_000_000] {
            for r in [0u32, 1, 17, 999, 123_456, u32::MAX] {
                let s = decorrelated_open_secs(prev, r);
                assert!(s >= BASE_OPEN_SECS, "prev={prev} r={r} s={s}");
                assert!(s <= MAX_OPEN_SECS, "prev={prev} r={r} s={s}");
                assert!(s <= prev.max(BASE_OPEN_SECS) * 3, "prev={prev} r={r} s={s}");
            }
        }
        // different random inputs give different hold times (no fixed rhythm)
        assert_ne!(
            decorrelated_open_secs(400, 1),
            decorrelated_open_secs(400, 2)
        );
    }

    #[test]
    fn open_breaker_ranks_last_but_is_not_removed() {
        let mut g = ThrashGuard::new();
        g.record_failure("a", 0, 1);
        g.record_failure("a", 1, 1);
        g.record_failure("b", 0, 1);
        assert!(g.rank_penalty("a", 2) <= -4000);
        assert_eq!(g.rank_penalty("b", 2), -250);
        assert_eq!(g.rank_penalty("c", 2), 0);
        assert!(g.rank_penalty("a", 2) < g.rank_penalty("b", 2));
    }

    #[test]
    fn switch_ledger_enforces_budget_and_dwell() {
        let mut g = ThrashGuard::new();
        assert!(g.dwell_ok(10, 600));
        for i in 0..MAX_SWITCHES_PER_WINDOW {
            assert!(g.switch_budget_ok(100 + i as u64));
            g.note_switch(100 + i as u64);
        }
        assert!(!g.switch_budget_ok(200));
        assert!(g.switch_budget_ok(100 + SWITCH_WINDOW_SECS + 10));
        assert!(!g.dwell_ok(200, 600));
        assert!(g.dwell_ok(100 + MAX_SWITCHES_PER_WINDOW as u64 + 600, 600));
    }

    #[test]
    fn text_roundtrip_keeps_state_and_ignores_damage() {
        let mut g = ThrashGuard::new();
        g.record_failure("udp", 10, 3);
        g.record_failure("udp", 20, 3);
        g.record_failure("tcp", 30, 3);
        g.note_switch(55);
        let mut t = String::from(
            "junk\nthrash|v1|x|weird|1|2|3|4\nthrash|v1|y|open|a|2|3|4\nthrash-sw|v1|zz\n",
        );
        t.push_str(&g.to_text());
        let g2 = ThrashGuard::from_text(&t);
        assert_eq!(g2.state_of("udp"), BreakerState::Open);
        assert_eq!(g2.state_of("tcp"), BreakerState::Closed);
        assert_eq!(g2.rank_penalty("tcp", 40), -250);
        assert_eq!(g2.switches_in_window(60), 1);
        assert_eq!(g2.state_of("x"), BreakerState::Closed);
    }

    #[test]
    fn failure_while_open_does_not_extend_the_hold() {
        let mut g = ThrashGuard::new();
        g.record_failure("k", 0, 0);
        g.record_failure("k", 1, 0);
        let before = g.peek("k", 2);
        assert!(g.record_failure("k", 3, 9).is_none());
        assert_eq!(g.peek("k", 2), before);
    }

    #[test]
    fn carrier_table_is_capped_and_status_mentions_open_ones() {
        let mut g = ThrashGuard::new();
        for i in 0..(MAX_CARRIERS + 10) {
            g.record_failure(&format!("c{i}"), 1, 1);
        }
        assert!(g.to_text().lines().count() <= MAX_CARRIERS);
        let mut h = ThrashGuard::new();
        h.record_failure("ssh", 0, 1);
        h.record_failure("ssh", 1, 1);
        assert!(h.status(2).contains("ssh=open"));
        assert!(ThrashGuard::new().status(2).contains("all closed"));
    }
}
