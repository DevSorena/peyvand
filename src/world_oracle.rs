//! Two-World Brain, Tri-Zone Oracle & Sunrise Sentinel (v0.36).

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ZoneState {
    Unknown,
    Up,
    Degraded,
    Down,
}

impl ZoneState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Up => "up",
            Self::Degraded => "degraded",
            Self::Down => "down",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "up" => Self::Up,
            "degraded" => Self::Degraded,
            "down" => Self::Down,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorldMode {
    InternationalDirect,
    TieredAllowlist,
    DomesticSurvival,
    FullIsolation,
    SunriseReentry,
}

impl WorldMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InternationalDirect => "international_direct",
            Self::TieredAllowlist => "tiered_allowlist",
            Self::DomesticSurvival => "domestic_survival",
            Self::FullIsolation => "full_isolation",
            Self::SunriseReentry => "sunrise_reentry",
        }
    }

    pub fn title_fa(self) -> &'static str {
        match self {
            Self::InternationalDirect => "بین‌الملل مستقیم",
            Self::TieredAllowlist => "اینترنت طبقاتی / Allowlist",
            Self::DomesticSurvival => "بقای داخلی (Caravan / Siphon)",
            Self::FullIsolation => "انزوای کامل (Mailbag / Gossip)",
            Self::SunriseReentry => "بازگشت پلکانی بین‌الملل (Sunrise)",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "tiered_allowlist" => Self::TieredAllowlist,
            "domestic_survival" => Self::DomesticSurvival,
            "full_isolation" => Self::FullIsolation,
            "sunrise_reentry" => Self::SunriseReentry,
            _ => Self::InternationalDirect,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SunriseSentinel {
    pub next_probe_at: u64,
    pub backoff_secs: u64,
    pub reentry_started_at: Option<u64>,
}

impl Default for SunriseSentinel {
    fn default() -> Self {
        Self::new()
    }
}

impl SunriseSentinel {
    pub fn new() -> Self {
        Self {
            next_probe_at: 0,
            backoff_secs: 20,
            reentry_started_at: None,
        }
    }

    pub fn should_probe(&self, mode: WorldMode, now: u64) -> bool {
        matches!(
            mode,
            WorldMode::DomesticSurvival | WorldMode::FullIsolation | WorldMode::TieredAllowlist
        ) && now >= self.next_probe_at
    }

    pub fn record_probe(&mut self, intl_up: bool, now: u64, rand_byte: u8) {
        if intl_up {
            self.backoff_secs = 20;
            self.next_probe_at = now;
            if self.reentry_started_at.is_none() {
                self.reentry_started_at = Some(now);
            }
        } else {
            self.reentry_started_at = None;
            let jitter_pct = 80u64 + ((rand_byte as u64) % 41);
            let wait = (self.backoff_secs * jitter_pct) / 100;
            self.next_probe_at = now.saturating_add(wait.max(15));
            self.backoff_secs = (self.backoff_secs.saturating_mul(2)).min(600);
        }
    }

    pub fn reentry_concurrency_pct(&self, now: u64) -> u8 {
        let Some(start) = self.reentry_started_at else {
            return 100;
        };
        let elapsed = now.saturating_sub(start);
        if elapsed < 30 {
            15
        } else if elapsed < 75 {
            35
        } else if elapsed < 135 {
            65
        } else {
            100
        }
    }
}

#[derive(Clone, Debug)]
pub struct WorldOracle {
    pub domestic: ZoneState,
    pub allowlist_edge: ZoneState,
    pub international: ZoneState,
    mode: WorldMode,
    since: u64,
    pub sentinel: SunriseSentinel,
}

impl Default for WorldOracle {
    fn default() -> Self {
        Self::new()
    }
}

impl WorldOracle {
    pub fn new() -> Self {
        Self {
            domestic: ZoneState::Unknown,
            allowlist_edge: ZoneState::Unknown,
            international: ZoneState::Unknown,
            mode: WorldMode::InternationalDirect,
            since: 0,
            sentinel: SunriseSentinel::new(),
        }
    }

    pub fn mode(&self) -> WorldMode {
        self.mode
    }

    pub fn since(&self) -> u64 {
        self.since
    }

    pub fn intl_memory_frozen(&self) -> bool {
        matches!(
            self.mode,
            WorldMode::DomesticSurvival | WorldMode::FullIsolation
        )
    }

    pub fn observe_zones(
        &mut self,
        domestic: ZoneState,
        allowlist_edge: ZoneState,
        international: ZoneState,
        now: u64,
    ) -> Option<(WorldMode, WorldMode)> {
        self.domestic = domestic;
        self.allowlist_edge = allowlist_edge;
        self.international = international;

        let next = match (domestic, allowlist_edge, international) {
            (_, _, ZoneState::Up) => {
                if matches!(
                    self.mode,
                    WorldMode::DomesticSurvival | WorldMode::FullIsolation
                ) {
                    self.sentinel.reentry_started_at = Some(now);
                    WorldMode::SunriseReentry
                } else if self.mode == WorldMode::SunriseReentry
                    && self.sentinel.reentry_concurrency_pct(now) < 100
                {
                    WorldMode::SunriseReentry
                } else {
                    self.sentinel.reentry_started_at = None;
                    WorldMode::InternationalDirect
                }
            }
            (_, ZoneState::Up | ZoneState::Degraded, ZoneState::Down | ZoneState::Degraded) => {
                WorldMode::TieredAllowlist
            }
            (
                ZoneState::Up | ZoneState::Degraded,
                ZoneState::Down | ZoneState::Unknown,
                ZoneState::Down,
            ) => WorldMode::DomesticSurvival,
            (ZoneState::Down, ZoneState::Down, ZoneState::Down) => WorldMode::FullIsolation,
            _ => self.mode,
        };

        if next != self.mode {
            let prev = self.mode;
            self.mode = next;
            self.since = now;
            return Some((prev, next));
        }
        None
    }

    pub fn status(&self, now: u64) -> String {
        format!(
            "world: {} ({}) dom={} edge={} intl={} frozen={} reentry={}%",
            self.mode.as_str(),
            self.mode.title_fa(),
            self.domestic.as_str(),
            self.allowlist_edge.as_str(),
            self.international.as_str(),
            self.intl_memory_frozen(),
            self.sentinel.reentry_concurrency_pct(now)
        )
    }

    pub fn to_text(&self) -> String {
        format!(
            "world|v1|{}|{}|{}|{}|{}\n",
            self.mode.as_str(),
            self.since,
            self.domestic.as_str(),
            self.allowlist_edge.as_str(),
            self.international.as_str()
        )
    }

    pub fn from_text(text: &str) -> Self {
        let mut w = Self::new();
        for line in text.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() == 7 && p[0] == "world" {
                w.mode = WorldMode::parse(p[2]);
                w.since = p[3].parse().unwrap_or(0);
                w.domestic = ZoneState::parse(p[4]);
                w.allowlist_edge = ZoneState::parse(p[5]);
                w.international = ZoneState::parse(p[6]);
            }
        }
        w
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freezes_intl_memory_on_domestic_blackout_and_ramps_on_sunrise() {
        let mut wo = WorldOracle::new();
        let flip = wo.observe_zones(ZoneState::Up, ZoneState::Down, ZoneState::Down, 100);
        assert_eq!(
            flip,
            Some((WorldMode::InternationalDirect, WorldMode::DomesticSurvival))
        );
        assert!(wo.intl_memory_frozen());

        let flip2 = wo.observe_zones(ZoneState::Up, ZoneState::Up, ZoneState::Up, 200);
        assert_eq!(
            flip2,
            Some((WorldMode::DomesticSurvival, WorldMode::SunriseReentry))
        );
        assert!(!wo.intl_memory_frozen());
        assert_eq!(wo.sentinel.reentry_concurrency_pct(210), 15);
        assert_eq!(wo.sentinel.reentry_concurrency_pct(250), 35);
        assert_eq!(wo.sentinel.reentry_concurrency_pct(300), 65);
        let flip3 = wo.observe_zones(ZoneState::Up, ZoneState::Up, ZoneState::Up, 400);
        assert_eq!(
            flip3,
            Some((WorldMode::SunriseReentry, WorldMode::InternationalDirect))
        );
        assert_eq!(wo.sentinel.reentry_concurrency_pct(400), 100);
    }

    #[test]
    fn tiered_allowlist_and_text_roundtrip() {
        let mut wo = WorldOracle::new();
        wo.observe_zones(ZoneState::Up, ZoneState::Up, ZoneState::Down, 500);
        assert_eq!(wo.mode(), WorldMode::TieredAllowlist);
        assert!(!wo.intl_memory_frozen());
        let back = WorldOracle::from_text(&wo.to_text());
        assert_eq!(back.mode(), WorldMode::TieredAllowlist);
    }
}
