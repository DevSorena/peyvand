//! Hydra (هیدرا): spray rateless fountain symbols over several unlike lanes at once.
//!
//! The `fountain` codec turns a byte stream into symbols of which *any* `k` (plus about two)
//! reconstruct a generation, in any order, from any path. That makes "which lane carried it"
//! irrelevant, so a filter that kills or throttles one lane (a protocol, a port, an SNI, an Exit
//! IP, a jammed satellite hop) only lowers the rate: there is no per-lane retransmission state to
//! stall and no ARQ storm. Hydra is the missing piece above the codec:
//!
//!   * `Hydra::assign` spreads a batch of packets over the lanes by deficit round-robin, weighted
//!     by `configured capacity * (1 - loss)^2`, with a diversity cap (no lane above 70 % while two
//!     or more are alive) so killing the favourite never kills the flow;
//!   * the receiver counts packets per lane (`Tally`) and returns that as a tiny report; the
//!     sender turns the difference between what it sent and what arrived into a per-lane loss
//!     estimate (`apply_report`), which needs no per-packet acknowledgement;
//!   * a lane that delivers almost nothing over two reports is quarantined with exponential
//!     backoff, then re-admitted at a trickle (probing) until it proves itself;
//!   * if every lane is quarantined the sender sprays on all of them anyway (desperation mode):
//!     blind spraying beats silence.
//!
//! No sockets and no clock: callers pass milliseconds. `HydraTx` / `HydraRx` bind the scheduler to
//! `fountain::Sender` / `fountain::Receiver`; wiring real carriers to lanes is the caller's job.

use crate::fountain::{Ack, Receiver, Sender};

pub const MAX_LANES: usize = 16;
/// No lane gets more than this share of the packets while at least two are alive.
pub const MAX_SHARE: f64 = 0.7;
/// Relative weight of a lane that is being re-probed after quarantine.
const PROBE_WEIGHT: f64 = 0.05;
/// A lane never drops below this fraction of its configured weight, so a dead lane keeps being
/// sampled (about 1.5 % of the packets) and its recovery is noticed.
const MIN_WEIGHT: f64 = 0.03;
/// Minimum packets sent since the last sample before a loss sample is taken.
const MIN_SAMPLE: u32 = 8;
const QUARANTINE_BASE_MS: u64 = 30_000;
const QUARANTINE_MAX_MS: u64 = 600_000;
const REPORT_MAGIC: u8 = 0x48;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LaneKind {
    Tls,
    Quic,
    Dns,
    Http,
    Udp,
    Other,
}

impl LaneKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LaneKind::Tls => "tls",
            LaneKind::Quic => "quic",
            LaneKind::Dns => "dns",
            LaneKind::Http => "http",
            LaneKind::Udp => "udp",
            LaneKind::Other => "other",
        }
    }

    pub fn parse(s: &str) -> LaneKind {
        match s.trim().to_ascii_lowercase().as_str() {
            "tls" | "https" | "camo" => LaneKind::Tls,
            "quic" | "h3" => LaneKind::Quic,
            "dns" => LaneKind::Dns,
            "http" | "ws" | "wss" => LaneKind::Http,
            "udp" | "sbsx" | "fnt" => LaneKind::Udp,
            _ => LaneKind::Other,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LaneCfg {
    pub name: String,
    pub kind: LaneKind,
    /// Which Exit IP / provider this lane ends at; lanes sharing it die together.
    pub exit: String,
    /// Relative capacity (1.0 = a normal lane; a DNS lane might be 0.1).
    pub weight: f64,
}

impl LaneCfg {
    pub fn new(name: &str, kind: LaneKind, exit: &str, weight: f64) -> LaneCfg {
        LaneCfg {
            name: name.to_string(),
            kind,
            exit: exit.to_string(),
            weight,
        }
    }
}

#[derive(Clone, Debug)]
struct Lane {
    cfg: LaneCfg,
    credit: f64,
    sent_total: u32,
    sent_at_report: u32,
    recv_at_report: u32,
    loss: f64,
    samples: u32,
    bad_streak: u32,
    strikes: u32,
    probing: bool,
    quarantined_until_ms: u64,
}

#[derive(Clone, Debug)]
pub struct Hydra {
    lanes: Vec<Lane>,
}

impl Hydra {
    pub fn new(cfgs: Vec<LaneCfg>) -> Hydra {
        let lanes = cfgs
            .into_iter()
            .take(MAX_LANES)
            .map(|cfg| Lane {
                cfg,
                credit: 0.0,
                sent_total: 0,
                sent_at_report: 0,
                recv_at_report: 0,
                loss: 0.0,
                samples: 0,
                bad_streak: 0,
                strikes: 0,
                probing: false,
                quarantined_until_ms: 0,
            })
            .collect();
        Hydra { lanes }
    }

    pub fn lane_count(&self) -> usize {
        self.lanes.len()
    }

    pub fn lane_name(&self, i: usize) -> &str {
        self.lanes.get(i).map(|l| l.cfg.name.as_str()).unwrap_or("")
    }

    pub fn loss_of(&self, i: usize) -> f64 {
        self.lanes.get(i).map(|l| l.loss).unwrap_or(1.0)
    }

    pub fn is_quarantined(&self, i: usize, now_ms: u64) -> bool {
        self.lanes
            .get(i)
            .map_or(false, |l| now_ms < l.quarantined_until_ms)
    }

    pub fn live_lanes(&self, now_ms: u64) -> usize {
        self.lanes
            .iter()
            .filter(|l| now_ms >= l.quarantined_until_ms)
            .count()
    }

    /// Normalised share of traffic per lane right now (sums to 1 unless there are no lanes).
    pub fn shares(&self, now_ms: u64) -> Vec<f64> {
        let n = self.lanes.len();
        if n == 0 {
            return Vec::new();
        }
        let mut w: Vec<f64> = Vec::with_capacity(n);
        let mut any_live = false;
        for l in &self.lanes {
            if now_ms < l.quarantined_until_ms {
                w.push(0.0);
                continue;
            }
            any_live = true;
            let q = (1.0 - l.loss).clamp(0.02, 1.0);
            let wcfg = l.cfg.weight.max(0.01);
            let mut x = (wcfg * q * q).max(wcfg * MIN_WEIGHT);
            if l.probing {
                x = x.min(PROBE_WEIGHT);
            }
            w.push(x);
        }
        if !any_live {
            // desperation: nothing is trusted, so spray on everything
            w = vec![1.0; n];
        }
        let total: f64 = w.iter().sum();
        if total <= 0.0 {
            return vec![1.0 / n as f64; n];
        }
        for x in w.iter_mut() {
            *x /= total;
        }
        let live = w.iter().filter(|x| **x > 0.0).count();
        if live >= 2 {
            for _ in 0..4 {
                let mut excess = 0.0f64;
                let mut free = 0.0f64;
                for x in w.iter_mut() {
                    if *x > MAX_SHARE {
                        excess += *x - MAX_SHARE;
                        *x = MAX_SHARE;
                    } else if *x > 0.0 {
                        free += *x;
                    }
                }
                if excess <= 1e-12 || free <= 1e-12 {
                    break;
                }
                for x in w.iter_mut() {
                    if *x > 0.0 && *x < MAX_SHARE {
                        *x += excess * (*x / free);
                    }
                }
            }
        }
        w
    }

    /// Lane index for each of `n` packets (deficit round-robin on the current shares).
    pub fn assign(&mut self, n: usize, now_ms: u64) -> Vec<usize> {
        let sh = self.shares(now_ms);
        let mut out = Vec::with_capacity(n);
        if sh.is_empty() {
            return out;
        }
        for _ in 0..n {
            for (l, s) in self.lanes.iter_mut().zip(sh.iter()) {
                l.credit += *s;
            }
            let mut best = 0usize;
            let mut best_credit = f64::MIN;
            for (i, l) in self.lanes.iter().enumerate() {
                if sh[i] > 0.0 && l.credit > best_credit {
                    best_credit = l.credit;
                    best = i;
                }
            }
            self.lanes[best].credit -= 1.0;
            self.lanes[best].sent_total = self.lanes[best].sent_total.wrapping_add(1);
            out.push(best);
        }
        out
    }

    /// Small per-lane send delay so lanes never fire in lockstep (a fingerprint of its own).
    pub fn stagger_ms(&self, lane: usize, r: u8) -> u64 {
        5 + 15 * (lane as u64 % 3) + (r as u64 % 20)
    }

    /// Fold the receiver's cumulative per-lane counts into loss estimates and quarantine state.
    pub fn apply_report(&mut self, recv_counts: &[u32], now_ms: u64) {
        for (i, l) in self.lanes.iter_mut().enumerate() {
            let Some(&recv) = recv_counts.get(i) else {
                continue;
            };
            let d_sent = l.sent_total.wrapping_sub(l.sent_at_report);
            if d_sent < MIN_SAMPLE {
                continue;
            }
            let d_recv = recv.wrapping_sub(l.recv_at_report);
            let ratio = (d_recv as f64 / d_sent as f64).min(1.0);
            let sample = 1.0 - ratio;
            l.sent_at_report = l.sent_total;
            l.recv_at_report = recv;
            l.loss = if l.samples == 0 {
                sample
            } else {
                l.loss * 0.5 + sample * 0.5
            };
            l.samples = l.samples.saturating_add(1);
            if sample < 0.5 {
                l.bad_streak = 0;
                l.strikes = 0;
                l.probing = false;
            } else if sample > 0.9 {
                l.bad_streak += 1;
                let limit = if l.probing { 1 } else { 2 };
                if l.bad_streak >= limit {
                    l.strikes = l.strikes.saturating_add(1);
                    let backoff = QUARANTINE_BASE_MS << (l.strikes - 1).min(5);
                    l.quarantined_until_ms = now_ms + backoff.min(QUARANTINE_MAX_MS);
                    l.bad_streak = 0;
                    l.probing = true;
                }
            }
        }
    }

    /// Share-weighted loss across the live lanes.
    pub fn aggregate_loss(&self, now_ms: u64) -> f64 {
        let sh = self.shares(now_ms);
        self.lanes
            .iter()
            .zip(sh.iter())
            .map(|(l, s)| l.loss * *s)
            .sum()
    }

    pub fn status(&self, now_ms: u64) -> String {
        let sh = self.shares(now_ms);
        let mut o = String::from("hydra lanes:\n");
        for (i, l) in self.lanes.iter().enumerate() {
            let state = if now_ms < l.quarantined_until_ms {
                "quarantined"
            } else if l.probing {
                "probing"
            } else {
                "live"
            };
            o.push_str(&format!(
                "  {:<14} {:<5} exit {:<14} loss {:>3.0}%  share {:>3.0}%  {}\n",
                l.cfg.name,
                l.cfg.kind.as_str(),
                l.cfg.exit,
                l.loss * 100.0,
                sh.get(i).copied().unwrap_or(0.0) * 100.0,
                state
            ));
        }
        o
    }
}

// ---------------------------------------------------------------------------------------------
// Receiver-side counting and the report wire format
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct Tally {
    counts: Vec<u32>,
}

impl Tally {
    pub fn new(lanes: usize) -> Tally {
        Tally {
            counts: vec![0; lanes.min(MAX_LANES)],
        }
    }

    pub fn on_packet(&mut self, lane: usize) {
        if let Some(c) = self.counts.get_mut(lane) {
            *c = c.wrapping_add(1);
        }
    }

    pub fn counts(&self) -> &[u32] {
        &self.counts
    }

    /// `0x48, n, n * u32 big-endian` (cumulative counts, so a lost report costs nothing).
    pub fn encode_report(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(2 + 4 * self.counts.len());
        o.push(REPORT_MAGIC);
        o.push(self.counts.len() as u8);
        for c in &self.counts {
            o.extend_from_slice(&c.to_be_bytes());
        }
        o
    }
}

pub fn decode_report(b: &[u8]) -> Option<Vec<u32>> {
    if b.len() < 2 || b[0] != REPORT_MAGIC {
        return None;
    }
    let n = b[1] as usize;
    if n > MAX_LANES || b.len() != 2 + 4 * n {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let o = 2 + 4 * i;
        out.push(u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]));
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Binding to the fountain codec
// ---------------------------------------------------------------------------------------------

/// Sending side: the codec decides *what* to send, Hydra decides *where*.
pub struct HydraTx {
    pub tx: Sender,
    pub hydra: Hydra,
}

impl HydraTx {
    pub fn new(tx: Sender, hydra: Hydra) -> HydraTx {
        HydraTx { tx, hydra }
    }

    pub fn push_data(&mut self, data: &[u8]) {
        self.tx.push_data(data);
    }

    /// Packets due now, each tagged with the lane it must go out on.
    pub fn poll(&mut self, now_ms: u64) -> Vec<(usize, Vec<u8>)> {
        let pkts = self.tx.poll(now_ms);
        let lanes = self.hydra.assign(pkts.len(), now_ms);
        lanes.into_iter().zip(pkts.into_iter()).collect()
    }

    pub fn on_ack(&mut self, ack: &Ack) {
        self.tx.on_ack(ack);
    }

    pub fn on_report(&mut self, report: &[u8], now_ms: u64) {
        if let Some(c) = decode_report(report) {
            self.hydra.apply_report(&c, now_ms);
        }
    }

    pub fn is_idle(&self) -> bool {
        self.tx.is_idle()
    }
}

/// Receiving side: lane-agnostic decoding plus the per-lane tally for the report.
pub struct HydraRx {
    pub rx: Receiver,
    pub tally: Tally,
}

impl HydraRx {
    pub fn new(lanes: usize) -> HydraRx {
        HydraRx {
            rx: Receiver::new(),
            tally: Tally::new(lanes),
        }
    }

    /// Feed a packet that arrived on `lane`; returns bytes delivered in order (maybe empty).
    pub fn on_packet(&mut self, lane: usize, pkt: &[u8]) -> Vec<u8> {
        self.tally.on_packet(lane);
        self.rx.on_packet(pkt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn f(&mut self) -> f64 {
            (self.next() >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    fn three_lanes() -> Hydra {
        Hydra::new(vec![
            LaneCfg::new("tls", LaneKind::Tls, "exit-a", 1.0),
            LaneCfg::new("quic", LaneKind::Quic, "exit-b", 1.0),
            LaneCfg::new("dns", LaneKind::Dns, "exit-c", 1.0),
        ])
    }

    #[test]
    fn equal_lanes_share_equally() {
        let mut h = three_lanes();
        let a = h.assign(300, 0);
        let mut c = [0usize; 3];
        for i in a {
            c[i] += 1;
        }
        for x in c {
            assert!((98..=102).contains(&x), "{x}");
        }
    }

    #[test]
    fn diversity_cap_limits_a_favourite() {
        let mut h = Hydra::new(vec![
            LaneCfg::new("big", LaneKind::Tls, "a", 10.0),
            LaneCfg::new("s1", LaneKind::Quic, "b", 1.0),
            LaneCfg::new("s2", LaneKind::Dns, "c", 1.0),
        ]);
        let sh = h.shares(0);
        assert!((sh.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        assert!(sh[0] <= MAX_SHARE + 1e-9, "{:?}", sh);
        assert!(sh[1] > 0.1 && sh[2] > 0.1, "{:?}", sh);
        let a = h.assign(1000, 0);
        let big = a.iter().filter(|&&i| i == 0).count();
        assert!((650..=750).contains(&big), "{big}");
    }

    #[test]
    fn a_single_lane_gets_everything() {
        let mut h = Hydra::new(vec![LaneCfg::new("only", LaneKind::Tls, "a", 1.0)]);
        assert!(h.assign(50, 0).iter().all(|&i| i == 0));
        assert_eq!(Hydra::new(vec![]).assign(5, 0).len(), 0);
    }

    #[test]
    fn dead_lane_is_quarantined_then_probed() {
        let mut h = three_lanes();
        // lanes 0 and 1 deliver everything, lane 2 nothing
        let mut now = 0u64;
        for _ in 0..3 {
            h.assign(1000, now);
            let recv: Vec<u32> = (0..3)
                .map(|i| if i == 2 { 0 } else { h.lanes[i].sent_total })
                .collect();
            now += 1000;
            h.apply_report(&recv, now);
        }
        assert!(h.is_quarantined(2, now), "{}", h.status(now));
        assert!(!h.is_quarantined(0, now) && !h.is_quarantined(1, now));
        let sh = h.shares(now);
        assert_eq!(sh[2], 0.0);
        // after the quarantine the lane comes back as a trickle only
        let later = now + 31_000;
        assert!(!h.is_quarantined(2, later));
        let sh2 = h.shares(later);
        assert!(sh2[2] > 0.0 && sh2[2] < 0.1, "{:?}", sh2);
    }

    #[test]
    fn repeated_failure_backs_off_exponentially_and_recovery_clears_it() {
        let mut h = three_lanes();
        let mut now = 0u64;
        // first quarantine (lane 2 delivers nothing)
        for _ in 0..2 {
            h.assign(1000, now);
            let recv = vec![h.lanes[0].sent_total, h.lanes[1].sent_total, 0];
            now += 1000;
            h.apply_report(&recv, now);
        }
        let first_until = h.lanes[2].quarantined_until_ms;
        assert!(first_until > now, "{}", h.status(now));
        // wait it out; the probing lane fails again at once (bad_streak limit is 1 while probing)
        now = first_until + 1;
        h.assign(1000, now);
        let recv = vec![h.lanes[0].sent_total, h.lanes[1].sent_total, 0];
        h.apply_report(&recv, now + 1000);
        let second_until = h.lanes[2].quarantined_until_ms;
        assert!(
            second_until - (now + 1000) > first_until - 2000,
            "backoff must grow"
        );
        // now it recovers: everything sent on lane 2 in this window arrives
        now = second_until + 1;
        let before = h.lanes[2].sent_total;
        h.assign(2000, now);
        let got2 = h.lanes[2].sent_total.wrapping_sub(before);
        let recv = vec![h.lanes[0].sent_total, h.lanes[1].sent_total, got2];
        h.apply_report(&recv, now + 1000);
        assert!(!h.lanes[2].probing, "{}", h.status(now + 1000));
        assert_eq!(h.lanes[2].strikes, 0);
    }

    #[test]
    fn all_lanes_dead_means_spray_everywhere() {
        let mut h = three_lanes();
        for l in h.lanes.iter_mut() {
            l.quarantined_until_ms = 10_000;
        }
        let sh = h.shares(5_000);
        for s in sh {
            assert!((s - 1.0 / 3.0).abs() < 1e-9);
        }
    }

    #[test]
    fn report_wire_format_roundtrips_and_rejects_garbage() {
        let mut t = Tally::new(3);
        t.on_packet(0);
        t.on_packet(0);
        t.on_packet(2);
        t.on_packet(9); // out of range, ignored
        let b = t.encode_report();
        assert_eq!(decode_report(&b), Some(vec![2, 0, 1]));
        assert_eq!(decode_report(&b[..b.len() - 1]), None);
        assert_eq!(decode_report(&[0x00, 0x00]), None);
        assert_eq!(decode_report(&[REPORT_MAGIC, 17]), None);
        assert_eq!(decode_report(&[]), None);
    }

    /// Whole-stack simulation: three lanes (5 % loss, 40 % loss, dead after 2 s), a lossy return
    /// path, and the real fountain codec on top. The stream must arrive intact, the dead lane
    /// must be quarantined and the healthy lane must carry the most.
    #[test]
    fn stream_survives_a_dying_lane_over_the_real_codec() {
        let mut rng = Rng(7);
        let mut tx = HydraTx::new(Sender::new(1100, 32, 8, 200), three_lanes());
        let mut rx = HydraRx::new(3);
        let data: Vec<u8> = (0..320_000usize)
            .map(|i| (i.wrapping_mul(31) % 251) as u8)
            .collect();
        let mut pushed = 0usize;
        let mut next_push = 0u64;
        let one_way = 40u64;
        let mut got: Vec<u8> = Vec::new();
        let mut to_rx: VecDeque<(u64, usize, Vec<u8>)> = VecDeque::new();
        let mut to_tx: VecDeque<(u64, Ack)> = VecDeque::new();
        let mut reports: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
        let mut last_ack = 0u64;
        let mut last_report = 0u64;
        let mut now = 0u64;
        let mut saw_quarantine = false;
        while now < 300_000 {
            if pushed < data.len() && now >= next_push {
                let end = (pushed + 16_000).min(data.len());
                tx.push_data(&data[pushed..end]);
                pushed = end;
                next_push = now + 150;
            }
            for (lane, p) in tx.poll(now) {
                let loss = match lane {
                    0 => 0.05,
                    1 => 0.40,
                    _ => {
                        if now >= 400 {
                            1.0
                        } else {
                            0.05
                        }
                    }
                };
                if rng.f() >= loss {
                    to_rx.push_back((now + one_way, lane, p));
                }
            }
            while to_rx.front().map_or(false, |(t, _, _)| *t <= now) {
                let (_, lane, p) = to_rx.pop_front().unwrap();
                got.extend(rx.on_packet(lane, &p));
            }
            if rx.rx.ack_pending() && now - last_ack >= 20 {
                last_ack = now;
                let a = rx.rx.make_ack();
                if rng.f() >= 0.10 {
                    to_tx.push_back((now + one_way, a));
                }
            }
            if now - last_report >= 200 {
                last_report = now;
                reports.push_back((now + one_way, rx.tally.encode_report()));
            }
            while to_tx.front().map_or(false, |(t, _)| *t <= now) {
                let (_, a) = to_tx.pop_front().unwrap();
                tx.on_ack(&a);
            }
            while reports.front().map_or(false, |(t, _)| *t <= now) {
                let (_, r) = reports.pop_front().unwrap();
                tx.on_report(&r, now);
            }
            if tx.hydra.is_quarantined(2, now) {
                saw_quarantine = true;
            }
            if pushed == data.len() && got.len() == data.len() && tx.is_idle() {
                break;
            }
            now += 5;
        }
        assert!(
            got == data,
            "stream not delivered: {} of {} bytes at {} ms",
            got.len(),
            data.len(),
            now
        );
        assert!(saw_quarantine, "dead lane was never quarantined");
        let c = rx.tally.counts();
        assert!(
            c[0] > c[2],
            "healthy lane should carry more than the dead one: {:?}",
            c
        );
    }
}
