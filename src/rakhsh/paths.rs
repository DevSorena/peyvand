use super::{Fec, Profile};
use crate::autopilot::LiveSelector;
use bytes::Bytes;
use quinn::Connection;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Health {
    rtt: u64,
    variation: u64,
    lost_pm: u64,
    protect_windows: u8,
    baseline: (u64, u64),
    cwnd: u64,
}

impl Health {
    fn sample(&mut self, rtt: Duration, sent: u64, lost: u64, cwnd: u64) {
        let us = rtt.as_micros().clamp(1, 60_000_000) as u64;
        if self.rtt == 0 {
            self.rtt = us;
        }
        self.variation = (3 * self.variation + self.rtt.abs_diff(us)) / 4;
        self.rtt = (3 * self.rtt + us) / 4;
        self.cwnd = cwnd.max(1200);
        let n = sent.saturating_sub(self.baseline.0);
        if n >= 20 {
            let drops = lost.saturating_sub(self.baseline.1);
            let pm = (drops.saturating_mul(1000) / n).min(1000);
            self.lost_pm = (self.lost_pm * 3 + pm) / 4;
            // Avoid oscillating on/off within a burst of sparse loss.
            self.protect_windows = if (7..=100).contains(&self.lost_pm) {
                5
            } else {
                self.protect_windows.saturating_sub(1)
            };
            self.baseline = (sent, lost);
        }
    }

    // Costs are microseconds. Estimate time for one short transfer from
    // the sender's congestion window, without injecting a bandwidth test.
    fn cost(&self, profile: Profile) -> u64 {
        let transfer = self.rtt * 65536 / self.cwnd.max(1200);
        match profile {
            Profile::Gaming => self.rtt + self.variation * 3 + self.lost_pm * 950,
            Profile::Adaptive => self.rtt + self.variation * 2 + self.lost_pm * 650 + transfer / 8,
            Profile::Throughput => self.rtt / 2 + self.variation + self.lost_pm * 250 + transfer,
        }
    }

    fn protect(&self, fec: Fec) -> bool {
        match fec {
            Fec::Off => false,
            Fec::On => true,
            Fec::Auto => self.protect_windows > 0 && self.lost_pm <= 100,
        }
    }

    // Stop assigning new work before tearing down an established TCP stream.
    // Leave two probe intervals plus a margin for the path's measured RTT.
    fn stalled(&self, age: Duration, profile: Profile) -> bool {
        let margin = Duration::from_micros(2 * self.rtt + 4 * self.variation);
        age > Duration::from_millis(2 * profile.interval_ms()) + margin
    }

    fn timeout(&self) -> Duration {
        Duration::from_micros((4 * self.rtt + 6 * self.variation).clamp(900_000, 5_000_000))
    }
}

pub(super) struct Path {
    pub conn: Connection,
    id: usize,
    last_ack: Instant,
    ack: u64,
    ping: u64,
    health: Health,
    stalled: bool,
    streams: u64,
    bulk: bool,
}

impl Path {
    fn sample(&mut self) {
        let stats = self.conn.stats();
        let streams = stats.frame_rx.stream.saturating_add(stats.frame_tx.stream);
        self.bulk = streams.saturating_sub(self.streams) >= 32;
        self.streams = streams;
        let s = stats.path;
        self.health
            .sample(s.rtt, s.sent_packets, s.lost_packets, s.cwnd);
    }

    pub fn fec(&self, mode: Fec) -> bool {
        self.health.protect(mode)
    }
}

#[derive(Default)]
pub(super) struct Paths {
    slots: [Option<Path>; 2],
    selector: LiveSelector,
    pub switches: u64,
}

impl Paths {
    pub fn empty(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }

    pub fn add(&mut self, id: usize, reverse: bool, conn: Connection) {
        let slot = usize::from(reverse);
        let mut p = Path {
            conn,
            id,
            last_ack: Instant::now(),
            ack: 0,
            ping: 0,
            health: Health::default(),
            stalled: false,
            streams: 0,
            bulk: false,
        };
        p.sample();
        if let Some(old) = self.slots[slot].replace(p) {
            old.conn.close(0u32.into(), b"replaced");
        }
        eprintln!("[rakhsh] path_ready slot={slot}");
    }

    pub fn get(&self, flow: u64, profile: Profile) -> Option<&Path> {
        let best = self.selector.active?;
        let primary = self.slots[best].as_ref()?;
        // Striping is per flow to avoid reordering one game's packets.
        if profile == Profile::Throughput && flow & 1 == 1 {
            if let Some(alt) = &self.slots[1 - best] {
                if !alt.stalled && alt.health.cost(profile) <= primary.health.cost(profile) * 2 {
                    return Some(alt);
                }
            }
        }
        Some(primary)
    }

    // Keep downloads off the game connection when a usable second
    // direction exists. The backup still takes UDP after a failure.
    pub fn tcp(&self, n: u64, profile: Profile) -> Option<&Path> {
        let best = self.selector.active?;
        let primary = self.slots[best].as_ref()?;
        if profile == Profile::Gaming {
            if let Some(other) = &self.slots[1 - best] {
                let budget = primary.health.cost(profile) * 2 + 50_000;
                if !other.stalled && other.health.cost(profile) <= budget {
                    return Some(other);
                }
            }
        }
        self.get(n, profile)
    }

    /// Ignore late events from removed or replaced connections. Only a
    /// matching, strictly newer pong proves a working return direction.
    pub fn data(&mut self, id: usize, frame: &Bytes) -> bool {
        let Some(p) = self.slots.iter_mut().flatten().find(|p| p.id == id) else {
            return false;
        };
        match frame.first() {
            Some(0) if frame.len() == 9 => {
                let mut reply = frame.to_vec();
                reply[0] = 1;
                let _ = p.conn.send_datagram(reply.into());
                false
            }
            Some(1) if frame.len() == 9 => {
                if let Ok(v) = frame[1..].try_into() {
                    let n = u64::from_be_bytes(v);
                    if n > p.ack && n <= p.ping {
                        p.ack = n;
                        p.last_ack = Instant::now();
                    }
                }
                false
            }
            _ => true,
        }
    }

    pub fn tick(&mut self, profile: Profile, report: bool) {
        let mut costs = Vec::with_capacity(2);
        for (slot, cell) in self.slots.iter_mut().enumerate() {
            let Some(p) = cell else {
                continue;
            };
            if p.conn.close_reason().is_some() || p.last_ack.elapsed() > p.health.timeout() {
                p.conn.close(0u32.into(), b"path unavailable");
                eprintln!("[rakhsh] path_down slot={slot}");
                *cell = None;
                continue;
            }
            p.sample();
            p.stalled = p.health.stalled(p.last_ack.elapsed(), profile);
            p.ping += 1;
            let mut ping = [0; 9];
            ping[1..].copy_from_slice(&p.ping.to_be_bytes());
            let _ = p.conn.send_datagram(Bytes::copy_from_slice(&ping));
            let busy = profile == Profile::Gaming && p.bulk;
            let cost = p.health.cost(profile) + if busy { 50_000 } else { 0 };
            costs.push((slot, cost));
            if report {
                eprintln!(
                    "[rakhsh] slot={slot} rtt_us={} jitter_us={} loss_pm={} mtu={} cost_us={cost}",
                    p.health.rtt,
                    p.health.variation,
                    p.health.lost_pm,
                    p.conn.max_datagram_size().unwrap_or(0)
                );
            }
        }
        // If both directions are late, keep the best live connection until
        // the hard timeout. A local CPU stall should not discard both paths.
        if self.slots.iter().flatten().any(|p| !p.stalled && p.ack > 0) {
            costs.retain(|(slot, _)| self.slots[*slot].as_ref().is_some_and(|p| !p.stalled));
        }
        let before = self.selector.active;
        let after = self.selector.update(&costs);
        if before != after {
            if before.is_some() && after.is_some() {
                self.switches += 1;
            }
            eprintln!("[rakhsh] active={after:?} switches={}", self.switches);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_loss_does_not_hide_behind_an_old_clean_history() {
        let mut h = Health::default();
        h.sample(Duration::from_millis(40), 1_000_000, 0, 120_000);
        assert!(!h.protect(Fec::Auto));
        h.sample(Duration::from_millis(41), 1_000_100, 8, 120_000);
        assert!(h.protect(Fec::Auto));
        for i in 2..=15 {
            h.sample(Duration::from_millis(42), 1_000_000 + i * 100, 8, 120_000);
        }
        assert!(!h.protect(Fec::Auto));
    }

    #[test]
    fn soft_stall_margin_scales_with_rtt_and_profile() {
        let mut h = Health::default();
        h.sample(Duration::from_millis(10), 40, 0, 100000);
        let pause = Duration::from_millis(260);
        assert!(h.stalled(pause, Profile::Gaming));
        assert!(!h.stalled(pause, Profile::Adaptive));
        assert!(pause < h.timeout());
        h.sample(Duration::from_millis(140), 80, 0, 100000);
        assert!(!h.stalled(pause, Profile::Gaming));
    }

    #[test]
    fn gaming_avoids_jitter_and_bulk_prefers_a_larger_window() {
        let a = Health {
            rtt: 20000,
            cwnd: 6000,
            ..Default::default()
        };
        let b = Health {
            rtt: 17000,
            variation: 7000,
            cwnd: 200000,
            ..Default::default()
        };
        assert!(a.cost(Profile::Gaming) < b.cost(Profile::Gaming));
        assert!(b.cost(Profile::Throughput) < a.cost(Profile::Throughput));
    }
}
