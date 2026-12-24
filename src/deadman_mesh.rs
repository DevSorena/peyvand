//! Deadman-Mesh (v0.38): Autonomous Blackout Survival Switch & Sunrise Ramp Controller.
//!
//! Combines `WorldOracle`, local probe failure streaks, and Byzantine-tolerant `SwarmLedger`
//! consensus into a single authoritative posture (`Normal`, `GuardRail`, `AllowlistEdge`,
//! `BlackoutSurvival`, `SunriseRamp`). Freezes international learning during blackouts so
//! transient isolation never poisons normal-day carrier rankings.

use crate::world_oracle::WorldMode;

pub const BLACKOUT_FAIL_THRESHOLD: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SurvivalPosture {
    Normal,
    GuardRail,
    AllowlistEdge,
    BlackoutSurvival,
    SunriseRamp(u8),
}

impl SurvivalPosture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::GuardRail => "guard_rail",
            Self::AllowlistEdge => "allowlist_edge",
            Self::BlackoutSurvival => "blackout_survival",
            Self::SunriseRamp(_) => "sunrise_ramp",
        }
    }

    pub fn concurrency_pct(self) -> u8 {
        match self {
            Self::Normal => 100,
            Self::GuardRail => 75,
            Self::AllowlistEdge => 50,
            Self::BlackoutSurvival => 15,
            Self::SunriseRamp(p) => p.clamp(10, 100),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DeadmanSwitch {
    posture: SurvivalPosture,
    pub fail_streak: u32,
    pub blackout_entries: u64,
    pub sunrise_recoveries: u64,
    pub last_transition_ts: u64,
    pub intl_memory_locked: bool,
}

impl Default for DeadmanSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl DeadmanSwitch {
    pub fn new() -> Self {
        Self {
            posture: SurvivalPosture::Normal,
            fail_streak: 0,
            blackout_entries: 0,
            sunrise_recoveries: 0,
            last_transition_ts: 0,
            intl_memory_locked: false,
        }
    }

    pub fn posture(&self) -> SurvivalPosture {
        self.posture
    }

    pub fn should_prefer_siphon(&self) -> bool {
        matches!(self.posture, SurvivalPosture::BlackoutSurvival)
    }

    pub fn should_prefer_mirage(&self) -> bool {
        matches!(self.posture, SurvivalPosture::AllowlistEdge)
    }

    pub fn allowed_concurrency_pct(&self) -> u8 {
        self.posture.concurrency_pct()
    }

    /// Evaluate live posture on each tick; returns an operator alert message on transitions.
    pub fn evaluate(
        &mut self,
        world: WorldMode,
        link_up: bool,
        swarm_blackout_quorum: bool,
        reentry_pct: u8,
        now: u64,
    ) -> Option<String> {
        if link_up {
            self.fail_streak = 0;
        } else {
            self.fail_streak = self.fail_streak.saturating_add(1);
        }

        let next = match world {
            WorldMode::DomesticSurvival | WorldMode::FullIsolation => {
                self.intl_memory_locked = true;
                SurvivalPosture::BlackoutSurvival
            }
            WorldMode::TieredAllowlist => {
                self.intl_memory_locked = false;
                SurvivalPosture::AllowlistEdge
            }
            WorldMode::SunriseReentry => {
                self.intl_memory_locked = false;
                SurvivalPosture::SunriseRamp(reentry_pct.clamp(15, 100))
            }
            WorldMode::InternationalDirect => {
                if (swarm_blackout_quorum && !link_up)
                    || self.fail_streak >= BLACKOUT_FAIL_THRESHOLD
                {
                    self.intl_memory_locked = true;
                    SurvivalPosture::BlackoutSurvival
                } else if !link_up && self.fail_streak >= 2 {
                    self.intl_memory_locked = false;
                    SurvivalPosture::GuardRail
                } else {
                    self.intl_memory_locked = false;
                    SurvivalPosture::Normal
                }
            }
        };

        if next != self.posture {
            let prev = self.posture;
            self.posture = next;
            self.last_transition_ts = now;
            if next == SurvivalPosture::BlackoutSurvival {
                self.blackout_entries = self.blackout_entries.saturating_add(1);
            }
            if matches!(prev, SurvivalPosture::BlackoutSurvival)
                && matches!(
                    next,
                    SurvivalPosture::SunriseRamp(_) | SurvivalPosture::Normal
                )
            {
                self.sunrise_recoveries = self.sunrise_recoveries.saturating_add(1);
            }
            return Some(format!(
                "deadman: {} -> {} (concurrency={}%, intl_lock={})",
                prev.as_str(),
                next.as_str(),
                next.concurrency_pct(),
                self.intl_memory_locked
            ));
        }
        None
    }

    pub fn status(&self) -> String {
        format!(
            "deadman: posture={} concurrency={}% fail_streak={} blackouts={} sunrises={} intl_lock={}",
            self.posture.as_str(),
            self.allowed_concurrency_pct(),
            self.fail_streak,
            self.blackout_entries,
            self.sunrise_recoveries,
            self.intl_memory_locked
        )
    }

    pub fn to_text(&self) -> String {
        format!(
            "deadman|v1|{}|{}|{}|{}|{}|{}\n",
            self.posture.as_str(),
            self.allowed_concurrency_pct(),
            self.fail_streak,
            self.blackout_entries,
            self.sunrise_recoveries,
            self.last_transition_ts
        )
    }

    pub fn from_text(s: &str) -> Self {
        let mut dm = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() >= 7 && p[0] == "deadman" && p[1] == "v1" {
                let pct = p[3].parse::<u8>().unwrap_or(100);
                dm.posture = match p[2] {
                    "guard_rail" => SurvivalPosture::GuardRail,
                    "allowlist_edge" => SurvivalPosture::AllowlistEdge,
                    "blackout_survival" => {
                        dm.intl_memory_locked = true;
                        SurvivalPosture::BlackoutSurvival
                    }
                    "sunrise_ramp" => SurvivalPosture::SunriseRamp(pct),
                    _ => SurvivalPosture::Normal,
                };
                dm.fail_streak = p[4].parse().unwrap_or(0);
                dm.blackout_entries = p[5].parse().unwrap_or(0);
                dm.sunrise_recoveries = p[6].parse().unwrap_or(0);
                if p.len() >= 8 {
                    dm.last_transition_ts = p[7].parse().unwrap_or(0);
                }
            }
        }
        dm
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blackout_locks_memory_and_sunrise_recovers() {
        let mut dm = DeadmanSwitch::new();
        let m1 = dm
            .evaluate(WorldMode::DomesticSurvival, false, false, 15, 100)
            .unwrap();
        assert!(m1.contains("blackout_survival"));
        assert!(dm.intl_memory_locked);
        assert!(dm.should_prefer_siphon());

        let m2 = dm
            .evaluate(WorldMode::SunriseReentry, true, false, 35, 200)
            .unwrap();
        assert!(m2.contains("sunrise_ramp"));
        assert_eq!(dm.allowed_concurrency_pct(), 35);
        assert_eq!(dm.sunrise_recoveries, 1);
    }

    #[test]
    fn text_roundtrip() {
        let mut dm = DeadmanSwitch::new();
        dm.evaluate(WorldMode::TieredAllowlist, false, false, 50, 500);
        let dm2 = DeadmanSwitch::from_text(&dm.to_text());
        assert_eq!(dm2.posture(), SurvivalPosture::AllowlistEdge);
        assert!(dm2.should_prefer_mirage());
    }
}
