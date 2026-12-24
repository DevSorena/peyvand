//! 8D DPI Causality Profiler & Active-Probe Tainting Loop (v0.36).

use std::collections::{HashMap, VecDeque};

const MAX_DEATHS: usize = 32;
const TAINT_COOLDOWN_SECS: u64 = 1800;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeathStage {
    Dial,
    FirstFlight,
    PostHandshake,
    MidStream,
}

#[derive(Clone, Copy, Debug)]
pub struct DeathVector {
    pub stage: DeathStage,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub age_secs: u64,
    pub size_entropy_milli: u16,
    pub rst_ttl: u8,
    pub sni_hash: u32,
    pub prism_arm: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeathCause {
    Unknown,
    FirstFlightFingerprint,
    VolumeCapTriggered,
    DurationCapTriggered,
    ActiveProbeTainted,
    PmtuBlackhole,
    StatelessRstFlood,
}

impl DeathCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::FirstFlightFingerprint => "first_flight_fingerprint",
            Self::VolumeCapTriggered => "volume_cap_triggered",
            Self::DurationCapTriggered => "duration_cap_triggered",
            Self::ActiveProbeTainted => "active_probe_tainted",
            Self::PmtuBlackhole => "pmtu_blackhole",
            Self::StatelessRstFlood => "stateless_rst_flood",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurgicalFix {
    None,
    RotatePrismAndAnyTls,
    LowerMayflyBytesAndSplit,
    LowerMayflyAge,
    TaintAndRotateSni,
    LowerMtuAndChunk,
    EnableGhostDesync,
}

impl SurgicalFix {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RotatePrismAndAnyTls => "rotate_prism_anytls",
            Self::LowerMayflyBytesAndSplit => "lower_mayfly_bytes_phantom_split",
            Self::LowerMayflyAge => "lower_mayfly_age",
            Self::TaintAndRotateSni => "taint_rotate_sni",
            Self::LowerMtuAndChunk => "lower_mtu_chunk",
            Self::EnableGhostDesync => "enable_ghost_desync",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CausalityProfiler {
    deaths: VecDeque<DeathVector>,
    tainted_sni_ports: HashMap<String, u64>,
    recent_handshakes: HashMap<String, (u64, String)>,
}

impl CausalityProfiler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_death(&mut self, dv: DeathVector) {
        if self.deaths.len() >= MAX_DEATHS {
            self.deaths.pop_front();
        }
        self.deaths.push_back(dv);
    }

    pub fn note_handshake(&mut self, prefix16: &str, sni: &str, port: u16, now: u64) {
        if self.recent_handshakes.len() >= 256 {
            self.recent_handshakes
                .retain(|_, (ts, _)| now.saturating_sub(*ts) <= 30);
        }
        self.recent_handshakes
            .insert(prefix16.to_string(), (now, format!("{sni}:{port}")));
    }

    pub fn note_active_probe(&mut self, prefix16: &str, now: u64) -> Option<String> {
        let (hs_ts, sni_port) = self.recent_handshakes.get(prefix16)?.clone();
        if now.saturating_sub(hs_ts) <= 10 {
            self.tainted_sni_ports
                .insert(sni_port.clone(), now.saturating_add(TAINT_COOLDOWN_SECS));
            return Some(sni_port);
        }
        None
    }

    pub fn is_tainted(&self, sni: &str, port: u16, now: u64) -> bool {
        let key = format!("{sni}:{port}");
        self.tainted_sni_ports
            .get(&key)
            .is_some_and(|until| now < *until)
    }

    pub fn tainted_count(&self, now: u64) -> usize {
        self.tainted_sni_ports
            .values()
            .filter(|&&u| now < u)
            .count()
    }

    pub fn diagnose(&self, now: u64) -> (DeathCause, SurgicalFix) {
        if self.tainted_count(now) > 0 && self.deaths.len() < 3 {
            return (
                DeathCause::ActiveProbeTainted,
                SurgicalFix::TaintAndRotateSni,
            );
        }
        if self.deaths.len() < 3 {
            return (DeathCause::Unknown, SurgicalFix::None);
        }
        let recent: Vec<&DeathVector> = self.deaths.iter().rev().take(8).collect();
        let n = recent.len();

        let ff_kills = recent
            .iter()
            .filter(|d| matches!(d.stage, DeathStage::FirstFlight | DeathStage::PostHandshake))
            .count();
        if ff_kills * 2 >= n {
            let low_ttl_rsts = recent
                .iter()
                .filter(|d| d.rst_ttl > 0 && d.rst_ttl <= 60)
                .count();
            if low_ttl_rsts * 2 >= ff_kills {
                return (
                    DeathCause::StatelessRstFlood,
                    SurgicalFix::EnableGhostDesync,
                );
            }
            return (
                DeathCause::FirstFlightFingerprint,
                SurgicalFix::RotatePrismAndAnyTls,
            );
        }

        let mid: Vec<&DeathVector> = recent
            .iter()
            .copied()
            .filter(|d| d.stage == DeathStage::MidStream)
            .collect();
        if mid.len() >= 3 {
            let vols: Vec<f64> = mid
                .iter()
                .map(|d| (d.bytes_up + d.bytes_down) as f64)
                .collect();
            let ages: Vec<f64> = mid.iter().map(|d| d.age_secs as f64).collect();
            let cv_vol = cv(&vols);
            let cv_age = cv(&ages);
            if cv_vol < 0.28 && cv_vol < cv_age {
                return (
                    DeathCause::VolumeCapTriggered,
                    SurgicalFix::LowerMayflyBytesAndSplit,
                );
            }
            if cv_age < 0.28 && cv_age <= cv_vol {
                return (
                    DeathCause::DurationCapTriggered,
                    SurgicalFix::LowerMayflyAge,
                );
            }
            let small_up = mid
                .iter()
                .filter(|d| d.bytes_up < 8192 && d.bytes_down < 8192)
                .count();
            if small_up * 2 >= mid.len() {
                return (DeathCause::PmtuBlackhole, SurgicalFix::LowerMtuAndChunk);
            }
        }

        if self.tainted_count(now) > 0 {
            return (
                DeathCause::ActiveProbeTainted,
                SurgicalFix::TaintAndRotateSni,
            );
        }
        (DeathCause::Unknown, SurgicalFix::None)
    }

    pub fn status(&self, now: u64) -> String {
        let (cause, fix) = self.diagnose(now);
        format!(
            "causality: deaths={} tainted_snis={} cause={} fix={}",
            self.deaths.len(),
            self.tainted_count(now),
            cause.as_str(),
            fix.as_str()
        )
    }
}

fn cv(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 1e9;
    }
    let m = vals.iter().sum::<f64>() / (vals.len() as f64);
    if m <= 1e-6 {
        return 1e9;
    }
    let var = vals.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (vals.len() as f64);
    var.sqrt() / m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnoses_volume_cap_vs_first_flight_and_active_probe_tainting() {
        let mut cp = CausalityProfiler::new();
        for &(vol, age) in &[
            (10_000_000u64, 40u64),
            (10_400_000, 120),
            (9_800_000, 210),
            (10_100_000, 75),
        ] {
            cp.record_death(DeathVector {
                stage: DeathStage::MidStream,
                bytes_up: vol / 5,
                bytes_down: vol * 4 / 5,
                age_secs: age,
                size_entropy_milli: 6200,
                rst_ttl: 56,
                sni_hash: 1,
                prism_arm: 1,
            });
        }
        let (cause, fix) = cp.diagnose(1000);
        assert_eq!(cause, DeathCause::VolumeCapTriggered);
        assert_eq!(fix, SurgicalFix::LowerMayflyBytesAndSplit);

        cp.note_handshake("5.160.0.0/16", "cdn.example.com", 443, 2000);
        let tainted = cp.note_active_probe("5.160.0.0/16", 2004);
        assert_eq!(tainted.as_deref(), Some("cdn.example.com:443"));
        assert!(cp.is_tainted("cdn.example.com", 443, 2010));
    }
}
