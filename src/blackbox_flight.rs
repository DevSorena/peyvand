//! Autopilot Flight-Recorder & Self-Healing Zombie Watchdog (v0.38).
//!
//! Keeps an explainable ring-buffer of every Brain/Autopilot/Arbitrator/CUSUM/Deadman
//! decision (persisted inside `.brain`) and tracks idle/half-open tunnel sessions so stale
//! zombie flows can be surgically reaped without restarting the whole service.

use std::collections::{HashMap, VecDeque};

pub const MAX_FLIGHT_EVENTS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightEvent {
    pub ts: u64,
    pub subsystem: String,
    pub action: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct ZombieWatchdog {
    sessions: HashMap<u64, u64>,
    pub reaped_total: u64,
}

impl ZombieWatchdog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn touch(&mut self, session_id: u64, now: u64) {
        self.sessions.insert(session_id, now);
    }

    pub fn remove(&mut self, session_id: u64) {
        self.sessions.remove(&session_id);
    }

    pub fn active_count(&self) -> usize {
        self.sessions.len()
    }

    /// Reap sessions idle for at least `max_idle_secs` and return their IDs for clean teardown.
    pub fn reap_zombies(&mut self, now: u64, max_idle_secs: u64) -> Vec<u64> {
        let mut stale = Vec::new();
        for (&sid, &last) in &self.sessions {
            if now.saturating_sub(last) >= max_idle_secs {
                stale.push(sid);
            }
        }
        stale.sort_unstable();
        for sid in &stale {
            self.sessions.remove(sid);
        }
        self.reaped_total = self.reaped_total.saturating_add(stale.len() as u64);
        stale
    }
}

#[derive(Clone, Debug)]
pub struct FlightRecorder {
    events: VecDeque<FlightEvent>,
    pub total_logged: u64,
    pub watchdog: ZombieWatchdog,
}

impl Default for FlightRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl FlightRecorder {
    pub fn new() -> Self {
        Self {
            events: VecDeque::with_capacity(MAX_FLIGHT_EVENTS),
            total_logged: 0,
            watchdog: ZombieWatchdog::new(),
        }
    }

    pub fn record(&mut self, ts: u64, subsystem: &str, action: &str, detail: &str) {
        if self.events.len() >= MAX_FLIGHT_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(FlightEvent {
            ts,
            subsystem: subsystem.replace('|', "/"),
            action: action.replace('|', "/"),
            detail: detail.replace(['|', '\n', '\r'], " "),
        });
        self.total_logged = self.total_logged.saturating_add(1);
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn recent(&self, limit: usize) -> Vec<FlightEvent> {
        let n = limit.min(self.events.len());
        self.events.iter().rev().take(n).cloned().collect()
    }

    pub fn report(&self, limit: usize) -> String {
        let mut out = format!(
            "=== Peyvand v0.38 Flight-Recorder Blackbox (logged={} buffered={} zombies_reaped={} tracked={}) ===\n",
            self.total_logged,
            self.events.len(),
            self.watchdog.reaped_total,
            self.watchdog.active_count()
        );
        let items = self.recent(limit.max(1));
        if items.is_empty() {
            out.push_str("  (no flight events recorded yet)\n");
            return out;
        }
        for ev in items.into_iter().rev() {
            out.push_str(&format!(
                "  [{}] {:<11} {:<16} {}\n",
                ev.ts, ev.subsystem, ev.action, ev.detail
            ));
        }
        out
    }

    pub fn status(&self) -> String {
        format!(
            "flight: logged={} buffered={} zombies_reaped={}",
            self.total_logged,
            self.events.len(),
            self.watchdog.reaped_total
        )
    }

    pub fn to_text(&self) -> String {
        let mut out = format!(
            "flight_meta|v1|{}|{}\n",
            self.total_logged, self.watchdog.reaped_total
        );
        for ev in self.events.iter().rev().take(48).rev() {
            out.push_str(&format!(
                "fe|{}|{}|{}|{}\n",
                ev.ts, ev.subsystem, ev.action, ev.detail
            ));
        }
        out
    }

    pub fn from_text(s: &str) -> Self {
        let mut fr = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() >= 4 && p[0] == "flight_meta" && p[1] == "v1" {
                fr.total_logged = p[2].parse().unwrap_or(0);
                fr.watchdog.reaped_total = p[3].parse().unwrap_or(0);
            } else if p.len() >= 5 && p[0] == "fe" {
                let ts = p[1].parse().unwrap_or(0);
                if fr.events.len() >= MAX_FLIGHT_EVENTS {
                    fr.events.pop_front();
                }
                fr.events.push_back(FlightEvent {
                    ts,
                    subsystem: p[2].to_string(),
                    action: p[3].to_string(),
                    detail: p[4..].join("|"),
                });
            }
        }
        fr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_and_zombie_reaper_work() {
        let mut fr = FlightRecorder::new();
        for i in 0..140u64 {
            fr.record(1000 + i, "autopilot", "tick", &format!("step-{i}"));
        }
        assert_eq!(fr.len(), MAX_FLIGHT_EVENTS);
        assert_eq!(fr.total_logged, 140);

        fr.watchdog.touch(10, 100);
        fr.watchdog.touch(20, 190);
        let reaped = fr.watchdog.reap_zombies(200, 60);
        assert_eq!(reaped, vec![10]);
        assert_eq!(fr.watchdog.active_count(), 1);
        assert_eq!(fr.watchdog.reaped_total, 1);

        let fr2 = FlightRecorder::from_text(&fr.to_text());
        assert_eq!(fr2.total_logged, 140);
        assert_eq!(fr2.watchdog.reaped_total, 1);
        assert!(!fr2.is_empty());
    }
}
