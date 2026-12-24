//! Active-Probe Poison & Decoy Twin (v0.38): Defense Against Stateful Active Probing.
//!
//! Censors frequently replay captured ClientHello / first-flight payloads or send truncated
//! probes seconds after a legitimate connection. This module detects replays and malformed
//! probes, selects a realistic decoy response (`MirrorDecoyFin` vs `MirrorDecoyRstLinger0`),
//! quarantines the probing `/16` prefix, and triggers SNI/port taint rotation.

use std::collections::{HashMap, VecDeque};

const MAX_SEEN_FINGERPRINTS: usize = 512;
const REPLAY_WINDOW_SECS: u64 = 120;
const QUARANTINE_SECS: u64 = 1800;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeVerdict {
    Legitimate,
    SuspiciousReplay,
    MalformedHandshake,
    ActiveProbeConfirmed,
}

impl ProbeVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Legitimate => "legitimate",
            Self::SuspiciousReplay => "suspicious_replay",
            Self::MalformedHandshake => "malformed_handshake",
            Self::ActiveProbeConfirmed => "active_probe_confirmed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecoyAction {
    Allow,
    MirrorDecoyFin,
    MirrorDecoyRstLinger0,
    TaintAndRotate,
}

impl DecoyAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::MirrorDecoyFin => "mirror_decoy_fin",
            Self::MirrorDecoyRstLinger0 => "mirror_decoy_rst_linger0",
            Self::TaintAndRotate => "taint_and_rotate",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ActiveProbeGuard {
    seen: HashMap<u64, u64>,
    seen_order: VecDeque<u64>,
    strikes: HashMap<String, u32>,
    quarantined: HashMap<String, u64>,
    pub replays_caught: u64,
    pub malformed_caught: u64,
    pub taint_triggers: u64,
}

impl ActiveProbeGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_quarantined(&self, prefix16: &str, now: u64) -> bool {
        self.quarantined
            .get(prefix16)
            .is_some_and(|&until| now < until)
    }

    pub fn quarantined_count(&self, now: u64) -> usize {
        self.quarantined.values().filter(|&&u| now < u).count()
    }

    pub fn inspect(
        &mut self,
        prefix16: &str,
        first_flight_hash: u64,
        bytes_len: usize,
        noise_ok: bool,
        now: u64,
    ) -> (ProbeVerdict, DecoyAction) {
        if self.is_quarantined(prefix16, now) {
            return (
                ProbeVerdict::ActiveProbeConfirmed,
                DecoyAction::MirrorDecoyRstLinger0,
            );
        }

        if let Some(&prev_ts) = self.seen.get(&first_flight_hash) {
            if now.saturating_sub(prev_ts) <= REPLAY_WINDOW_SECS {
                self.replays_caught = self.replays_caught.saturating_add(1);
                let st = self.strikes.entry(prefix16.to_string()).or_insert(0);
                *st = st.saturating_add(1);
                if *st >= 2 {
                    self.quarantined
                        .insert(prefix16.to_string(), now.saturating_add(QUARANTINE_SECS));
                    self.taint_triggers = self.taint_triggers.saturating_add(1);
                    return (
                        ProbeVerdict::ActiveProbeConfirmed,
                        DecoyAction::TaintAndRotate,
                    );
                }
                return (ProbeVerdict::SuspiciousReplay, DecoyAction::MirrorDecoyFin);
            }
        }

        if self.seen.len() >= MAX_SEEN_FINGERPRINTS {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.seen.insert(first_flight_hash, now);
        self.seen_order.push_back(first_flight_hash);

        if !noise_ok || bytes_len < 32 {
            self.malformed_caught = self.malformed_caught.saturating_add(1);
            let st = self.strikes.entry(prefix16.to_string()).or_insert(0);
            *st = st.saturating_add(1);
            if *st >= 3 {
                self.quarantined
                    .insert(prefix16.to_string(), now.saturating_add(QUARANTINE_SECS));
                self.taint_triggers = self.taint_triggers.saturating_add(1);
                return (
                    ProbeVerdict::ActiveProbeConfirmed,
                    DecoyAction::TaintAndRotate,
                );
            }
            let action = if bytes_len < 16 {
                DecoyAction::MirrorDecoyRstLinger0
            } else {
                DecoyAction::MirrorDecoyFin
            };
            return (ProbeVerdict::MalformedHandshake, action);
        }

        (ProbeVerdict::Legitimate, DecoyAction::Allow)
    }

    pub fn status(&self, now: u64) -> String {
        format!(
            "decoy_guard: replays={} malformed={} taints={} quarantined={}",
            self.replays_caught,
            self.malformed_caught,
            self.taint_triggers,
            self.quarantined_count(now)
        )
    }

    pub fn to_text(&self) -> String {
        format!(
            "decoy|v1|{}|{}|{}\n",
            self.replays_caught, self.malformed_caught, self.taint_triggers
        )
    }

    pub fn from_text(s: &str) -> Self {
        let mut g = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() >= 5 && p[0] == "decoy" && p[1] == "v1" {
                g.replays_caught = p[2].parse().unwrap_or(0);
                g.malformed_caught = p[3].parse().unwrap_or(0);
                g.taint_triggers = p[4].parse().unwrap_or(0);
            }
        }
        g
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_and_malformed_probes_trigger_decoy_and_quarantine() {
        let mut g = ActiveProbeGuard::new();
        let (v0, a0) = g.inspect("198.51.0.0/16", 0xABCD_1234, 128, true, 1000);
        assert_eq!((v0, a0), (ProbeVerdict::Legitimate, DecoyAction::Allow));

        let (v1, a1) = g.inspect("198.51.0.0/16", 0xABCD_1234, 128, true, 1005);
        assert_eq!(
            (v1, a1),
            (ProbeVerdict::SuspiciousReplay, DecoyAction::MirrorDecoyFin)
        );

        let (v2, a2) = g.inspect("198.51.0.0/16", 0xABCD_1234, 128, true, 1010);
        assert_eq!(
            (v2, a2),
            (
                ProbeVerdict::ActiveProbeConfirmed,
                DecoyAction::TaintAndRotate
            )
        );
        assert!(g.is_quarantined("198.51.0.0/16", 1020));
    }
}
