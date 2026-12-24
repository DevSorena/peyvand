//! Unified Playbook Arbitrator, Tabu Rollback Sandbox & Low-Emission Budget (v0.36).

use crate::causality::{DeathCause, SurgicalFix};
use crate::censor::CensorRegime;
use crate::world_oracle::WorldMode;
use std::collections::{HashMap, VecDeque};

pub const VERIFY_WINDOW_SECS: u64 = 20;
pub const TABU_COOLDOWN_SECS: u64 = 600;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Playbook {
    pub name: String,
    pub carrier: String,
    pub prism_arm: u8,
    pub anytls_padding: bool,
    pub phantom_split: bool,
    pub ghost_desync: bool,
    pub mayfly_cap_mb: u32,
    pub fec_pct: u8,
    pub pacing_kbps: u32,
}

impl Playbook {
    pub fn baseline() -> Self {
        Self {
            name: "pb_balanced".into(),
            carrier: "auto".into(),
            prism_arm: 1,
            anytls_padding: true,
            phantom_split: false,
            ghost_desync: false,
            mayfly_cap_mb: 256,
            fec_pct: 10,
            pacing_kbps: 0,
        }
    }

    pub fn dpi_stealth_split() -> Self {
        Self {
            name: "pb_dpi_stealth_split".into(),
            carrier: "phantom".into(),
            prism_arm: 2,
            anytls_padding: true,
            phantom_split: true,
            ghost_desync: true,
            mayfly_cap_mb: 32,
            fec_pct: 15,
            pacing_kbps: 0,
        }
    }

    pub fn allowlist_mirage() -> Self {
        Self {
            name: "pb_allowlist_mirage".into(),
            carrier: "masque".into(),
            prism_arm: 1,
            anytls_padding: true,
            phantom_split: true,
            ghost_desync: false,
            mayfly_cap_mb: 64,
            fec_pct: 12,
            pacing_kbps: 0,
        }
    }

    pub fn blackout_siphon() -> Self {
        Self {
            name: "pb_blackout_siphon".into(),
            carrier: "siphon".into(),
            prism_arm: 0,
            anytls_padding: false,
            phantom_split: false,
            ghost_desync: false,
            mayfly_cap_mb: 8,
            fec_pct: 35,
            pacing_kbps: 64,
        }
    }

    pub fn harsh_loss_fountain() -> Self {
        Self {
            name: "pb_harsh_loss_fnt".into(),
            carrier: "fnt".into(),
            prism_arm: 0,
            anytls_padding: false,
            phantom_split: false,
            ghost_desync: false,
            mayfly_cap_mb: 128,
            fec_pct: 30,
            pacing_kbps: 1024,
        }
    }

    pub fn chrono_stealth() -> Self {
        Self {
            name: "pb_chrono_stealth".into(),
            carrier: "chrono".into(),
            prism_arm: 2,
            anytls_padding: true,
            phantom_split: true,
            ghost_desync: true,
            mayfly_cap_mb: 24,
            fec_pct: 15,
            pacing_kbps: 0,
        }
    }

    pub fn media_webrtc_edge() -> Self {
        Self {
            name: "pb_media_webrtc".into(),
            carrier: "media".into(),
            prism_arm: 1,
            anytls_padding: true,
            phantom_split: false,
            ghost_desync: false,
            mayfly_cap_mb: 64,
            fec_pct: 20,
            pacing_kbps: 0,
        }
    }

    pub fn by_name(name: &str) -> Option<Self> {
        match name.trim() {
            "pb_balanced" | "balanced" => Some(Self::baseline()),
            "pb_dpi_stealth_split" | "dpi_stealth" | "phantom" => Some(Self::dpi_stealth_split()),
            "pb_allowlist_mirage" | "mirage" | "masque" => Some(Self::allowlist_mirage()),
            "pb_blackout_siphon" | "siphon" | "blackout" => Some(Self::blackout_siphon()),
            "pb_harsh_loss_fnt" | "fnt" | "fountain" => Some(Self::harsh_loss_fountain()),
            "pb_chrono_stealth" | "chrono" => Some(Self::chrono_stealth()),
            "pb_media_webrtc" | "media" | "webrtc" => Some(Self::media_webrtc_edge()),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EvidenceBundle {
    pub regime: CensorRegime,
    pub world: WorldMode,
    pub cause: DeathCause,
    pub fix: SurgicalFix,
    pub cusum_shock: bool,
    pub goodput_kbps: f64,
    pub loss_pct: f64,
    pub rst_per_min: f64,
}

#[derive(Clone, Debug)]
pub struct EmissionBudget {
    stamps: VecDeque<u64>,
}

impl Default for EmissionBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl EmissionBudget {
    pub fn new() -> Self {
        Self {
            stamps: VecDeque::new(),
        }
    }

    pub fn limit_per_min(world: WorldMode) -> usize {
        match world {
            WorldMode::InternationalDirect => 30,
            WorldMode::SunriseReentry => 12,
            WorldMode::TieredAllowlist => 10,
            WorldMode::DomesticSurvival => 4,
            WorldMode::FullIsolation => 2,
        }
    }

    pub fn allow(&mut self, world: WorldMode, now: u64) -> bool {
        while self
            .stamps
            .front()
            .is_some_and(|&t| now.saturating_sub(t) >= 60)
        {
            self.stamps.pop_front();
        }
        if self.stamps.len() >= Self::limit_per_min(world) {
            return false;
        }
        self.stamps.push_back(now);
        true
    }

    pub fn used_last_min(&self, now: u64) -> usize {
        self.stamps
            .iter()
            .filter(|&&t| now.saturating_sub(t) < 60)
            .count()
    }
}

#[derive(Clone, Debug)]
struct PendingTrial {
    previous: Playbook,
    started_at: u64,
    baseline_goodput: f64,
    baseline_rst: f64,
}

#[derive(Clone, Debug)]
pub struct Arbitrator {
    active: Playbook,
    pending: Option<PendingTrial>,
    tabu: HashMap<String, u64>,
    pub emission: EmissionBudget,
    pub commits: u64,
    pub rollbacks: u64,
}

impl Default for Arbitrator {
    fn default() -> Self {
        Self::new()
    }
}

impl Arbitrator {
    pub fn new() -> Self {
        Self {
            active: Playbook::baseline(),
            pending: None,
            tabu: HashMap::new(),
            emission: EmissionBudget::new(),
            commits: 0,
            rollbacks: 0,
        }
    }

    pub fn active(&self) -> &Playbook {
        &self.active
    }

    pub fn is_tabu(&self, name: &str, now: u64) -> bool {
        self.tabu.get(name).is_some_and(|&until| now < until)
    }

    pub fn twin_precheck(pb: &Playbook, ev: &EvidenceBundle) -> i32 {
        let mut score = 50i32;
        if matches!(
            ev.world,
            WorldMode::DomesticSurvival | WorldMode::FullIsolation
        ) {
            if pb.carrier == "siphon" {
                score += 40;
            } else {
                score -= 25;
            }
        }
        if ev.world == WorldMode::TieredAllowlist
            && (pb.carrier == "masque" || pb.carrier == "media")
        {
            score += if pb.carrier == "masque" { 35 } else { 30 };
        }
        if ev.fix == SurgicalFix::TaintAndRotateSni && pb.carrier == "chrono" {
            score += 35;
        }
        if ev.regime == CensorRegime::TcpRstInjection && (pb.ghost_desync || pb.phantom_split) {
            score += 30;
        }
        if ev.loss_pct > 15.0 && pb.fec_pct >= 25 {
            score += 25;
        }
        if ev.fix == SurgicalFix::LowerMayflyBytesAndSplit
            && pb.phantom_split
            && pb.mayfly_cap_mb <= 64
        {
            score += 25;
        }
        if ev.fix == SurgicalFix::EnableGhostDesync && pb.ghost_desync {
            score += 25;
        }
        score.clamp(0, 100)
    }

    pub fn arbitrate(&mut self, ev: &EvidenceBundle, now: u64) -> Option<String> {
        if self.pending.is_some()
            && !matches!(
                ev.world,
                WorldMode::DomesticSurvival | WorldMode::FullIsolation
            )
        {
            return None;
        }

        let candidates = [
            Playbook::baseline(),
            Playbook::dpi_stealth_split(),
            Playbook::allowlist_mirage(),
            Playbook::media_webrtc_edge(),
            Playbook::chrono_stealth(),
            Playbook::blackout_siphon(),
            Playbook::harsh_loss_fountain(),
        ];

        let cur_score = Self::twin_precheck(&self.active, ev);
        let mut best: Option<(Playbook, i32)> = None;
        for cand in candidates {
            if cand.name == self.active.name || self.is_tabu(&cand.name, now) {
                continue;
            }
            let sc = Self::twin_precheck(&cand, ev);
            if best.as_ref().map_or(true, |(_, bs)| sc > *bs) {
                best = Some((cand, sc));
            }
        }

        let (chosen, best_score) = best?;
        let margin = if ev.cusum_shock { 10 } else { 20 };
        if best_score < cur_score + margin {
            return None;
        }

        let prev = self.active.clone();
        self.active = chosen.clone();
        self.pending = Some(PendingTrial {
            previous: prev,
            started_at: now,
            baseline_goodput: ev.goodput_kbps,
            baseline_rst: ev.rst_per_min,
        });
        Some(chosen.name)
    }

    pub fn verify_or_rollback(
        &mut self,
        post_goodput: f64,
        post_rst: f64,
        now: u64,
    ) -> Option<String> {
        let trial = self.pending.as_ref()?;
        if now.saturating_sub(trial.started_at) < VERIFY_WINDOW_SECS {
            return None;
        }
        let trial = self.pending.take()?;
        let goodput_regressed =
            trial.baseline_goodput > 50.0 && post_goodput < trial.baseline_goodput * 0.85;
        let rst_regressed = post_rst > trial.baseline_rst + 3.0;

        if goodput_regressed || rst_regressed {
            let bad_name = self.active.name.clone();
            self.tabu
                .insert(bad_name.clone(), now.saturating_add(TABU_COOLDOWN_SECS));
            self.active = trial.previous;
            self.rollbacks = self.rollbacks.saturating_add(1);
            Some(format!(
                "rollback {} -> {} (tabu {}s)",
                bad_name, self.active.name, TABU_COOLDOWN_SECS
            ))
        } else {
            self.commits = self.commits.saturating_add(1);
            Some(format!("commit {}", self.active.name))
        }
    }

    pub fn force_playbook(&mut self, name: &str) -> Option<String> {
        let pb = Playbook::by_name(name)?;
        self.pending = None;
        self.tabu.remove(&pb.name);
        self.active = pb.clone();
        Some(pb.name)
    }

    pub fn clear_tabu(&mut self) -> usize {
        let n = self.tabu.len();
        self.tabu.clear();
        n
    }

    pub fn to_text(&self) -> String {
        format!(
            "arb|v1|{}|{}|{}\n",
            self.active.name, self.commits, self.rollbacks
        )
    }

    pub fn from_text(s: &str) -> Self {
        let mut a = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() >= 5 && p[0] == "arb" && p[1] == "v1" {
                if let Some(pb) = Playbook::by_name(p[2]) {
                    a.active = pb;
                }
                a.commits = p[3].parse().unwrap_or(0);
                a.rollbacks = p[4].parse().unwrap_or(0);
            }
        }
        a
    }

    pub fn status(&self, world: WorldMode, now: u64) -> String {
        let active_tabus = self.tabu.values().filter(|&&u| now < u).count();
        format!(
            "arbitrator: active={} carrier={} commits={} rollbacks={} tabu={} emission={}/{}",
            self.active.name,
            self.active.carrier,
            self.commits,
            self.rollbacks,
            active_tabus,
            self.emission.used_last_min(now),
            EmissionBudget::limit_per_min(world)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arbitrator_switches_rolls_back_on_regression_and_enforces_tabu() {
        let mut arb = Arbitrator::new();
        let ev = EvidenceBundle {
            regime: CensorRegime::TcpRstInjection,
            world: WorldMode::InternationalDirect,
            cause: DeathCause::VolumeCapTriggered,
            fix: SurgicalFix::LowerMayflyBytesAndSplit,
            cusum_shock: true,
            goodput_kbps: 500.0,
            loss_pct: 5.0,
            rst_per_min: 4.0,
        };
        let picked = arb
            .arbitrate(&ev, 100)
            .expect("should switch to dpi_stealth_split");
        assert_eq!(picked, "pb_dpi_stealth_split");

        let res = arb.verify_or_rollback(200.0, 9.0, 125).unwrap();
        assert!(res.starts_with("rollback"));
        assert_eq!(arb.active().name, "pb_balanced");
        assert!(arb.is_tabu("pb_dpi_stealth_split", 130));
        assert_eq!(arb.rollbacks, 1);
    }

    #[test]
    fn emission_budget_tightens_in_domestic_blackout() {
        let mut eb = EmissionBudget::new();
        for i in 0..4 {
            assert!(eb.allow(WorldMode::DomesticSurvival, 1000 + i));
        }
        assert!(!eb.allow(WorldMode::DomesticSurvival, 1005));
    }
}
