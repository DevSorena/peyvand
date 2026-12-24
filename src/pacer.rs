//! BBR-Lite Delivery-Rate Pacer, Unequal Error Protection (UEP) & Micro-Survival Profile.

use crate::intelligence::NetworkMode;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FramePriority {
    CriticalInteractive,
    Bulk,
}

impl FramePriority {
    pub fn fec_multiplier(self) -> usize {
        match self {
            FramePriority::CriticalInteractive => 2,
            FramePriority::Bulk => 1,
        }
    }
}

#[inline]
pub fn classify_payload_uep(payload: &[u8]) -> FramePriority {
    if payload.len() <= 280 {
        return FramePriority::CriticalInteractive;
    }
    if payload.len() >= 5
        && payload[0] == 0x16
        && payload[1] == 0x03
        && (1..=3).contains(&payload[2])
    {
        return FramePriority::CriticalInteractive;
    }
    FramePriority::Bulk
}

#[derive(Clone, Debug)]
pub struct BbrLitePacer {
    est_bps: f64,
    min_bps: f64,
    max_bps: f64,
    next_send: Instant,
    gain: f64,
    last_probe: Instant,
}

impl BbrLitePacer {
    pub fn new(initial_bps: f64, min_bps: f64, max_bps: f64, now: Instant) -> Self {
        let min_bps = if min_bps.is_finite() {
            min_bps.max(8_000.0)
        } else {
            8_000.0
        };
        let max_bps = if max_bps.is_finite() {
            max_bps.max(min_bps)
        } else {
            min_bps.max(50_000_000.0)
        };
        let init = if initial_bps.is_finite() {
            initial_bps.clamp(min_bps, max_bps)
        } else {
            min_bps
        };
        Self {
            est_bps: init,
            min_bps,
            max_bps,
            next_send: now,
            gain: 1.0,
            last_probe: now,
        }
    }

    pub fn estimated_bps(&self) -> f64 {
        self.est_bps
    }

    pub fn observe(
        &mut self,
        delivered_bytes: usize,
        window: Duration,
        loss_frac: f64,
        now: Instant,
    ) {
        let secs = window.as_secs_f64();
        if !secs.is_finite() || secs <= 1e-4 {
            return;
        }
        let sample = delivered_bytes as f64 / secs;
        if sample.is_finite() && sample > 0.0 {
            if loss_frac.is_finite() && loss_frac > 0.15 {
                self.est_bps = (self.est_bps * 0.80).clamp(self.min_bps, self.max_bps);
            } else {
                self.est_bps =
                    (0.75 * self.est_bps + 0.25 * sample).clamp(self.min_bps, self.max_bps);
            }
        }
        if now.duration_since(self.last_probe) >= Duration::from_secs(8) {
            self.gain = 1.25;
            self.last_probe = now;
        } else {
            self.gain = 1.0;
        }
    }

    pub fn delay_for(&mut self, wire_bytes: usize, prio: FramePriority, now: Instant) -> Duration {
        let boost = match prio {
            FramePriority::CriticalInteractive => 1.5,
            FramePriority::Bulk => 1.0,
        };
        let eff = (self.est_bps * self.gain * boost).clamp(self.min_bps, self.max_bps * 1.5);
        let wait = self.next_send.saturating_duration_since(now);
        let tx = Duration::from_secs_f64(wire_bytes as f64 / eff);
        let base = if now > self.next_send {
            now
        } else {
            self.next_send
        };
        self.next_send = base + tx;
        wait
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MicroSurvivalProfile {
    pub active: bool,
    pub max_wire_mtu: usize,
    pub target_gen_k: usize,
    pub fec_confidence: f64,
    pub allow_chaff: bool,
    pub drop_bulk_on_congestion: bool,
}

impl MicroSurvivalProfile {
    pub fn evaluate(mode: NetworkMode, loss_pct: f64, goodput_kbps: f64) -> Self {
        let loss = if loss_pct.is_finite() {
            loss_pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        let gp = if goodput_kbps.is_finite() && goodput_kbps >= 0.0 {
            goodput_kbps
        } else {
            0.0
        };
        let extreme =
            matches!(mode, NetworkMode::Critical) || loss >= 45.0 || (gp > 0.0 && gp < 220.0);
        if extreme {
            Self {
                active: true,
                max_wire_mtu: 500,
                target_gen_k: 12,
                fec_confidence: 0.999,
                allow_chaff: false,
                drop_bulk_on_congestion: true,
            }
        } else if matches!(mode, NetworkMode::Degraded) || loss >= 20.0 {
            Self {
                active: false,
                max_wire_mtu: 960,
                target_gen_k: 24,
                fec_confidence: 0.99,
                allow_chaff: false,
                drop_bulk_on_congestion: false,
            }
        } else {
            Self {
                active: false,
                max_wire_mtu: 1252,
                target_gen_k: 48,
                fec_confidence: 0.95,
                allow_chaff: true,
                drop_bulk_on_congestion: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uep_prioritizes_small_and_tls_handshake_frames() {
        assert_eq!(
            classify_payload_uep(&[0u8; 64]),
            FramePriority::CriticalInteractive
        );
        let mut tls_hello = vec![0u8; 512];
        tls_hello[0] = 0x16;
        tls_hello[1] = 0x03;
        tls_hello[2] = 0x01;
        assert_eq!(
            classify_payload_uep(&tls_hello),
            FramePriority::CriticalInteractive
        );
        assert_eq!(classify_payload_uep(&[0xAAu8; 1024]), FramePriority::Bulk);
        assert_eq!(FramePriority::CriticalInteractive.fec_multiplier(), 2);
    }

    #[test]
    fn pacer_backs_off_under_loss_and_probes_bw() {
        let t0 = Instant::now();
        let mut p = BbrLitePacer::new(1_000_000.0, 50_000.0, 20_000_000.0, t0);
        p.observe(
            500_000,
            Duration::from_secs(1),
            0.30,
            t0 + Duration::from_secs(1),
        );
        assert!(p.estimated_bps() < 900_000.0);
        assert_eq!(
            p.delay_for(1200, FramePriority::Bulk, t0 + Duration::from_secs(1)),
            Duration::ZERO
        );
        assert!(
            p.delay_for(
                1200,
                FramePriority::CriticalInteractive,
                t0 + Duration::from_secs(1)
            ) > Duration::ZERO
        );
    }

    #[test]
    fn micro_survival_engages_under_extreme_loss_or_low_goodput() {
        let normal = MicroSurvivalProfile::evaluate(NetworkMode::Normal, 1.0, 10_000.0);
        assert!(!normal.active && normal.max_wire_mtu == 1252);
        let surv = MicroSurvivalProfile::evaluate(NetworkMode::Degraded, 52.0, 150.0);
        assert!(surv.active && surv.max_wire_mtu == 500 && !surv.allow_chaff);
    }
}
