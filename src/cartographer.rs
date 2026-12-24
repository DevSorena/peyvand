//! Cartographer (نقشه‌بردار): learn which tuples the national allowlist lets through.
//!
//! Since 2025 the Iranian filter is increasingly an allowlist (only DNS/HTTP/HTTPS pass, and in
//! tiered mode only certain services and data-centre ranges). Under an allowlist the question is
//! not "which protocol is least recognisable" but "which (protocol, port, SNI, destination range)
//! is permitted *right now*". The autopilot already learns when the link dies; this module learns
//! *what is open*:
//!
//!   * every real outcome (path test, camo handshake) is recorded against a `Tuple`;
//!   * `pick_sni` biases the camo SNI pool toward names that worked on this range (with 15 %
//!     exploration so a changed allowlist is noticed);
//!   * `range_report` ranks destination ranges per protocol: the answer to "where should the next
//!     Exit be rented" (an allowlist is applied per data centre, so the host decides);
//!   * a probe planner hands out a few probes per hour, jittered, so mapping never becomes a
//!     scanner-looking fingerprint of its own;
//!   * the map can be shared inside a fleet as an Ed25519-signed `kc1` line (separate from the
//!     `kb2` exit bundle, so exit consumers never see it).
//!
//! Scores decay toward "unknown" (0.5) with a 6 h half-life: an allowlist changes, old evidence
//! must fade. Pure logic; the process-wide handle is at the bottom.

use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};

pub const MAX_CELLS: usize = 512;
pub const HALF_LIFE_SECS: f64 = 6.0 * 3600.0;
const ALPHA_MIN: f64 = 0.3;
pub const PROBE_BASE_SECS: u64 = 20 * 60;
pub const PROBES_PER_HOUR: usize = 6;
pub const MIN_SAMPLES: u32 = 3;
const SHARE_MAX_CELLS: usize = 40;
const SHARE_MAX_AGE_SECS: u64 = 24 * 3600;
const REMOTE_N_CAP: u32 = 5;
const EXPLORE_BELOW: u32 = 38; // of 256, about 15 %

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_whitespace() || matches!(c, '|' | ',' | '~' | ':' | ';') {
                '_'
            } else {
                c
            }
        })
        .collect()
}

/// One thing the allowlist may or may not pass.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tuple {
    pub proto: String,
    pub port: u16,
    pub sni: String,
    pub range: String,
}

impl Tuple {
    pub fn new(proto: &str, port: u16, sni: &str, range: &str) -> Tuple {
        Tuple {
            proto: clean(proto).to_ascii_lowercase(),
            port,
            sni: clean(sni).to_ascii_lowercase(),
            range: clean(range),
        }
    }

    pub fn key(&self) -> String {
        format!("{}|{}|{}|{}", self.proto, self.port, self.sni, self.range)
    }
}

/// Coarse destination label: /16 for IPv4, /32 for IPv6 (an allowlist works per provider range,
/// not per host).
pub fn range_label(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.0.0/16", o[0], o[1])
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            format!("{:x}_{:x}_/32", s[0], s[1])
        }
    }
}

#[derive(Clone, Debug)]
pub struct Cell {
    pub t: Tuple,
    /// Smoothed success rate 0..1.
    pub ok: f64,
    pub n: u32,
    pub last_ok: u64,
    pub last_fail: u64,
    pub last_probe: u64,
}

impl Cell {
    fn last_seen(&self) -> u64 {
        self.last_ok.max(self.last_fail)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RangeScore {
    pub range: String,
    pub score: f64,
    pub samples: u32,
}

#[derive(Default, Clone, Debug)]
pub struct Cartographer {
    cells: HashMap<String, Cell>,
    probe_log: VecDeque<u64>,
}

impl Cartographer {
    pub fn new() -> Cartographer {
        Cartographer::default()
    }

    pub fn len(&self) -> usize {
        self.cells.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    fn evict_if_full(&mut self) {
        while self.cells.len() > MAX_CELLS {
            let oldest = self
                .cells
                .iter()
                .min_by_key(|(_, c)| c.last_seen().max(c.last_probe))
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.cells.remove(&k);
                }
                None => break,
            }
        }
    }

    pub fn observe(&mut self, t: &Tuple, ok: bool, now: u64) {
        let key = t.key();
        let c = self.cells.entry(key).or_insert_with(|| Cell {
            t: t.clone(),
            ok: 0.5,
            n: 0,
            last_ok: 0,
            last_fail: 0,
            last_probe: 0,
        });
        let alpha = (1.0 / ((c.n + 1) as f64)).max(ALPHA_MIN);
        let x = if ok { 1.0 } else { 0.0 };
        c.ok = c.ok * (1.0 - alpha) + alpha * x;
        c.n = c.n.saturating_add(1);
        if ok {
            c.last_ok = now;
        } else {
            c.last_fail = now;
        }
        self.evict_if_full();
    }

    /// 0..1 belief that the tuple passes now. Unknown or long-stale evidence reads as 0.5.
    pub fn score(&self, t: &Tuple, now: u64) -> f64 {
        match self.cells.get(&t.key()) {
            None => 0.5,
            Some(c) => {
                if c.n == 0 {
                    return 0.5;
                }
                let age = now.saturating_sub(c.last_seen()) as f64;
                let decay = 0.5f64.powf(age / HALF_LIFE_SECS);
                0.5 + (c.ok - 0.5) * decay
            }
        }
    }

    /// SNI candidates best first.
    pub fn rank_sni(
        &self,
        proto: &str,
        port: u16,
        range: &str,
        candidates: &[&str],
        now: u64,
    ) -> Vec<(String, f64)> {
        let mut v: Vec<(String, f64)> = candidates
            .iter()
            .map(|s| {
                (
                    s.to_string(),
                    self.score(&Tuple::new(proto, port, s, range), now),
                )
            })
            .collect();
        v.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        v
    }

    /// Epsilon-greedy choice from an SNI pool. `r` decides explore/exploit, `rr` picks the
    /// explored entry. Always returns one of `candidates` (or "" for an empty pool).
    pub fn pick_sni<'a>(
        &self,
        proto: &str,
        port: u16,
        range: &str,
        candidates: &[&'a str],
        now: u64,
        r: u8,
        rr: u8,
    ) -> &'a str {
        match candidates.len() {
            0 => return "",
            1 => return candidates[0],
            _ => {}
        }
        if (r as u32) < EXPLORE_BELOW {
            return candidates[rr as usize % candidates.len()];
        }
        let mut best = 0usize;
        let mut best_score = f64::MIN;
        for (i, s) in candidates.iter().enumerate() {
            let sc = self.score(&Tuple::new(proto, port, s, range), now);
            if sc > best_score {
                best_score = sc;
                best = i;
            }
        }
        candidates[best]
    }

    /// Destination ranges for `proto:port`, best first; ranges with fewer than `MIN_SAMPLES`
    /// samples are left out (not enough evidence to advise renting there).
    pub fn range_report(&self, proto: &str, port: u16, now: u64) -> Vec<RangeScore> {
        let proto = clean(proto).to_ascii_lowercase();
        let mut acc: HashMap<String, (f64, f64, u32)> = HashMap::new();
        for c in self.cells.values() {
            if c.t.proto != proto || c.t.port != port || c.n == 0 {
                continue;
            }
            let w = c.n.min(10) as f64;
            let e = acc.entry(c.t.range.clone()).or_insert((0.0, 0.0, 0));
            e.0 += self.score(&c.t, now) * w;
            e.1 += w;
            e.2 = e.2.saturating_add(c.n);
        }
        let mut out: Vec<RangeScore> = acc
            .into_iter()
            .filter(|(_, (_, _, n))| *n >= MIN_SAMPLES)
            .map(|(range, (s, w, n))| RangeScore {
                range,
                score: if w > 0.0 { s / w } else { 0.5 },
                samples: n,
            })
            .collect();
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(Ordering::Equal)
                .then_with(|| a.range.cmp(&b.range))
        });
        out
    }

    /// Hand out at most `max` probes (and at most `PROBES_PER_HOUR` per rolling hour). `rand`
    /// jitters the re-probe interval between 50 % and 150 % of `PROBE_BASE_SECS`.
    pub fn next_probes(
        &mut self,
        candidates: &[Tuple],
        now: u64,
        rand: u8,
        max: usize,
    ) -> Vec<Tuple> {
        while self
            .probe_log
            .front()
            .map_or(false, |t| now.saturating_sub(*t) >= 3600)
        {
            self.probe_log.pop_front();
        }
        let budget = PROBES_PER_HOUR
            .saturating_sub(self.probe_log.len())
            .min(max);
        if budget == 0 {
            return Vec::new();
        }
        let interval = PROBE_BASE_SECS * (50 + (rand as u64 * 100) / 255) / 100;
        let mut due: Vec<(u64, Tuple)> = Vec::new();
        for t in candidates {
            let last = self.cells.get(&t.key()).map(|c| c.last_probe).unwrap_or(0);
            if last == 0 || now.saturating_sub(last) >= interval {
                due.push((last, t.clone()));
            }
        }
        due.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut out = Vec::new();
        for (_, t) in due.into_iter().take(budget) {
            let c = self.cells.entry(t.key()).or_insert_with(|| Cell {
                t: t.clone(),
                ok: 0.5,
                n: 0,
                last_ok: 0,
                last_fail: 0,
                last_probe: 0,
            });
            c.last_probe = now;
            self.probe_log.push_back(now);
            out.push(t);
        }
        self.evict_if_full();
        out
    }

    /// Human-readable summary for `status`.
    pub fn report(&self, now: u64) -> String {
        let mut o = format!("cartographer: {} cells\n", self.cells.len());
        let mut protos: Vec<(String, u16)> = self
            .cells
            .values()
            .map(|c| (c.t.proto.clone(), c.t.port))
            .collect();
        protos.sort();
        protos.dedup();
        for (p, port) in protos {
            let rr = self.range_report(&p, port, now);
            if rr.is_empty() {
                continue;
            }
            o.push_str(&format!("  {p}:{port} best ranges to host an Exit:\n"));
            for r in rr.iter().take(5) {
                o.push_str(&format!(
                    "    {:<24} {:.2} ({} samples)\n",
                    r.range, r.score, r.samples
                ));
            }
        }
        o
    }

    // -----------------------------------------------------------------------------------------
    // persistence + fleet sharing
    // -----------------------------------------------------------------------------------------

    pub fn to_text(&self) -> String {
        let mut keys: Vec<&String> = self.cells.keys().collect();
        keys.sort();
        let mut o = String::from("cartographer|v1\n");
        for k in keys {
            let c = &self.cells[k];
            o.push_str(&format!(
                "cell|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                c.t.proto,
                c.t.port,
                c.t.sni,
                c.t.range,
                (c.ok * 1000.0).round() as u32,
                c.n,
                c.last_ok,
                c.last_fail,
                c.last_probe
            ));
        }
        o
    }

    pub fn from_text(s: &str) -> Cartographer {
        let mut m = Cartographer::new();
        for line in s.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() != 10 || p[0] != "cell" {
                continue;
            }
            let (Ok(port), Ok(okm), Ok(n), Ok(lo), Ok(lf), Ok(lp)) = (
                p[2].parse::<u16>(),
                p[5].parse::<u32>(),
                p[6].parse::<u32>(),
                p[7].parse::<u64>(),
                p[8].parse::<u64>(),
                p[9].parse::<u64>(),
            ) else {
                continue;
            };
            if port == 0 || okm > 1000 {
                continue;
            }
            let t = Tuple::new(p[1], port, p[3], p[4]);
            m.cells.insert(
                t.key(),
                Cell {
                    t,
                    ok: okm as f64 / 1000.0,
                    n,
                    last_ok: lo,
                    last_fail: lf,
                    last_probe: lp,
                },
            );
        }
        m.evict_if_full();
        m
    }

    /// Cells worth sharing: enough samples, seen within a day, most-sampled first.
    pub fn share_entries(&self, now: u64) -> Vec<String> {
        let mut cs: Vec<&Cell> = self
            .cells
            .values()
            .filter(|c| {
                c.n >= MIN_SAMPLES && now.saturating_sub(c.last_seen()) <= SHARE_MAX_AGE_SECS
            })
            .collect();
        cs.sort_by(|a, b| b.n.cmp(&a.n).then_with(|| a.t.cmp(&b.t)));
        cs.into_iter()
            .take(SHARE_MAX_CELLS)
            .map(|c| {
                format!(
                    "{}~{}~{}~{}~{}~{}~{}",
                    c.t.proto,
                    c.t.port,
                    c.t.sni,
                    c.t.range,
                    (c.ok * 1000.0).round() as u32,
                    c.n,
                    c.last_seen()
                )
            })
            .collect()
    }

    /// Merge shared entries. Remote evidence is capped at `REMOTE_N_CAP` samples of weight so one
    /// noisy peer cannot overwrite what this node measured itself. Returns entries accepted.
    pub fn merge_entries(&mut self, entries: &[String]) -> usize {
        let mut accepted = 0usize;
        for e in entries {
            let p: Vec<&str> = e.split('~').collect();
            if p.len() != 7 {
                continue;
            }
            let (Ok(port), Ok(okm), Ok(n), Ok(ts)) = (
                p[1].parse::<u16>(),
                p[4].parse::<u32>(),
                p[5].parse::<u32>(),
                p[6].parse::<u64>(),
            ) else {
                continue;
            };
            if port == 0 || okm > 1000 || n == 0 {
                continue;
            }
            let t = Tuple::new(p[0], port, p[2], p[3]);
            let rn = n.min(REMOTE_N_CAP);
            let rok = okm as f64 / 1000.0;
            let key = t.key();
            match self.cells.get_mut(&key) {
                None => {
                    let (lo, lf) = if rok >= 0.5 { (ts, 0) } else { (0, ts) };
                    self.cells.insert(
                        key,
                        Cell {
                            t,
                            ok: rok,
                            n: rn,
                            last_ok: lo,
                            last_fail: lf,
                            last_probe: 0,
                        },
                    );
                    accepted += 1;
                }
                Some(c) => {
                    if ts > c.last_seen() {
                        let tot = (c.n + rn) as f64;
                        if tot > 0.0 {
                            c.ok = (c.ok * c.n as f64 + rok * rn as f64) / tot;
                        }
                        c.n = c.n.saturating_add(rn);
                        if rok >= 0.5 {
                            c.last_ok = ts;
                        } else {
                            c.last_fail = ts;
                        }
                        accepted += 1;
                    }
                }
            }
        }
        self.evict_if_full();
        accepted
    }

    /// `kc1|ts|entries,..|ed25519_sig_hex`.
    pub fn sign_line(&self, seed: &[u8; 32], now: u64) -> Option<String> {
        let entries = self.share_entries(now);
        if entries.is_empty() {
            return None;
        }
        let body = format!("kc1|{}|{}", now, entries.join(","));
        let sig = crate::ed25519::sign(seed, body.as_bytes());
        Some(format!("{}|{}", body, crate::util::hex(&sig)))
    }
}

/// Verify a `kc1` line and return its entries.
pub fn verify_line(
    pubkey: &[u8; 32],
    line: &str,
    now: u64,
    min_ts: u64,
) -> Result<Vec<String>, String> {
    let parts: Vec<&str> = line.trim().split('|').collect();
    if parts.len() != 4 || parts[0] != "kc1" {
        return Err("not a kc1 line".to_string());
    }
    let ts: u64 = parts[1].parse().map_err(|_| "bad timestamp".to_string())?;
    if now.abs_diff(ts) > 7 * 24 * 3600 {
        return Err("kc1 line too old or from the future".to_string());
    }
    if ts < min_ts {
        return Err("kc1 line older than one already accepted".to_string());
    }
    let sig_vec = crate::util::unhex(parts[3]).map_err(|_| "bad signature hex".to_string())?;
    let sig: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let body = format!("{}|{}|{}", parts[0], parts[1], parts[2]);
    if !crate::ed25519::verify(pubkey, body.as_bytes(), &sig) {
        return Err("bad signature".to_string());
    }
    Ok(parts[2]
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect())
}

// ---------------------------------------------------------------------------------------------
// Process-wide handle
// ---------------------------------------------------------------------------------------------

static GLOBAL: OnceLock<Mutex<Cartographer>> = OnceLock::new();

fn global() -> &'static Mutex<Cartographer> {
    GLOBAL.get_or_init(|| Mutex::new(Cartographer::new()))
}

fn with<R>(f: impl FnOnce(&mut Cartographer) -> R) -> R {
    let mut g = global().lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g)
}

pub fn observe_global(proto: &str, port: u16, sni: &str, range: &str, ok: bool) {
    let t = Tuple::new(proto, port, sni, range);
    let now = crate::util::now_unix();
    with(|m| m.observe(&t, ok, now));
}

pub fn pick_sni_global<'a>(proto: &str, port: u16, range: &str, candidates: &[&'a str]) -> &'a str {
    let now = crate::util::now_unix();
    let r = crate::util::rand_bytes::<2>();
    with(|m| m.pick_sni(proto, port, range, candidates, now, r[0], r[1]))
}

/// Samples a protocol needs before its average belief may move autopilot scores.
pub const MIN_BONUS_SAMPLES: u32 = 6;

/// Weighted average belief over every tuple of `proto`; `None` until at least
/// `MIN_BONUS_SAMPLES` observations back it (a couple of probes must not steer the autopilot).
pub fn avg_score_for_proto(proto: &str) -> Option<f64> {
    let now = crate::util::now_unix();
    let proto = clean(proto).to_ascii_lowercase();
    with(|m| {
        let mut sum = 0.0;
        let mut w = 0.0;
        let mut samples = 0u32;
        for c in m.cells.values() {
            if c.t.proto == proto && c.n > 0 {
                let wt = c.n.min(10) as f64;
                sum += m.score(&c.t, now) * wt;
                w += wt;
                samples = samples.saturating_add(c.n);
            }
        }
        if w > 0.0 && samples >= MIN_BONUS_SAMPLES {
            Some(sum / w)
        } else {
            None
        }
    })
}

pub fn export_text() -> String {
    with(|m| m.to_text())
}

pub fn import_text(s: &str) {
    let loaded = Cartographer::from_text(s);
    with(|m| *m = loaded);
}

pub fn merge_line_global(pubkey: &[u8; 32], line: &str, min_ts: u64) -> Result<usize, String> {
    let now = crate::util::now_unix();
    let entries = verify_line(pubkey, line, now, min_ts)?;
    Ok(with(|m| m.merge_entries(&entries)))
}

pub fn report_global() -> String {
    let now = crate::util::now_unix();
    with(|m| m.report(now))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(sni: &str, range: &str) -> Tuple {
        Tuple::new("tls", 443, sni, range)
    }

    #[test]
    fn unknown_reads_as_half_and_first_observation_is_decisive() {
        let mut m = Cartographer::new();
        let x = t("www.google.com", "r1");
        assert_eq!(m.score(&x, 1000), 0.5);
        m.observe(&x, true, 1000);
        assert!(m.score(&x, 1000) > 0.99);
        let y = t("blocked.example", "r1");
        m.observe(&y, false, 1000);
        assert!(m.score(&y, 1000) < 0.01);
    }

    #[test]
    fn evidence_fades_toward_unknown() {
        let mut m = Cartographer::new();
        let x = t("a.example", "r1");
        m.observe(&x, true, 0);
        let fresh = m.score(&x, 0);
        let later = m.score(&x, 12 * 3600);
        let ancient = m.score(&x, 30 * 24 * 3600);
        assert!(fresh > later && later > ancient);
        assert!((ancient - 0.5).abs() < 0.01);
    }

    #[test]
    fn rank_and_pick_prefer_working_names() {
        let mut m = Cartographer::new();
        for _ in 0..4 {
            m.observe(&t("good.example", "r1"), true, 100);
            m.observe(&t("bad.example", "r1"), false, 100);
        }
        let pool = ["bad.example", "unknown.example", "good.example"];
        let ranked = m.rank_sni("tls", 443, "r1", &pool, 100);
        assert_eq!(ranked[0].0, "good.example");
        assert_eq!(ranked[2].0, "bad.example");
        // exploit branch (r >= 38) always picks the best
        for rr in 0..=255u8 {
            assert_eq!(
                m.pick_sni("tls", 443, "r1", &pool, 100, 200, rr),
                "good.example"
            );
        }
        // explore branch (r < 38) can pick anything in the pool
        let mut seen = std::collections::HashSet::new();
        for rr in 0..=255u8 {
            seen.insert(m.pick_sni("tls", 443, "r1", &pool, 100, 0, rr));
        }
        assert_eq!(seen.len(), 3);
        assert_eq!(m.pick_sni("tls", 443, "r1", &[], 100, 0, 0), "");
        assert_eq!(
            m.pick_sni("tls", 443, "r1", &["only.example"], 100, 255, 0),
            "only.example"
        );
    }

    #[test]
    fn range_report_needs_evidence_and_orders_by_score() {
        let mut m = Cartographer::new();
        for _ in 0..4 {
            m.observe(&t("x.example", "hetzner"), false, 50);
            m.observe(&t("x.example", "gcp"), true, 50);
        }
        m.observe(&t("x.example", "thin"), true, 50); // 1 sample: not enough
        let r = m.range_report("tls", 443, 50);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].range, "gcp");
        assert_eq!(r[1].range, "hetzner");
        assert!(m.report(50).contains("gcp"));
    }

    #[test]
    fn probe_planner_is_rate_limited_and_not_repetitive() {
        let mut m = Cartographer::new();
        let cands: Vec<Tuple> = (0..20).map(|i| t(&format!("s{i}.example"), "r1")).collect();
        let first = m.next_probes(&cands, 10_000, 128, 100);
        assert_eq!(first.len(), PROBES_PER_HOUR);
        // budget exhausted inside the hour
        assert!(m.next_probes(&cands, 10_100, 128, 100).is_empty());
        // an hour later new probes go to candidates not probed yet first
        let second = m.next_probes(&cands, 10_000 + 3601, 128, 100);
        assert_eq!(second.len(), PROBES_PER_HOUR);
        for s in &second {
            assert!(!first.contains(s));
        }
    }

    #[test]
    fn text_roundtrip_and_garbage_tolerance() {
        let mut m = Cartographer::new();
        for i in 0..5 {
            m.observe(&t("a.example", "r1"), i % 2 == 0, 100 + i);
        }
        let back = Cartographer::from_text(&m.to_text());
        assert_eq!(back.len(), 1);
        let a = m.score(&t("a.example", "r1"), 200);
        let b = back.score(&t("a.example", "r1"), 200);
        assert!((a - b).abs() < 0.002);
        let junk = Cartographer::from_text("cell|x\ncell|tls|0|a|b|1|1|1|1|1\nhello\n");
        assert!(junk.is_empty());
    }

    #[test]
    fn tuple_fields_are_sanitised() {
        let x = Tuple::new("TLS", 443, "Ex ample|.com", "a:b,c");
        assert_eq!(x.sni, "ex_ample_.com");
        assert_eq!(x.range, "a_b_c");
        assert_eq!(x.proto, "tls");
    }

    #[test]
    fn merge_caps_remote_influence_and_ignores_stale() {
        let mut m = Cartographer::new();
        for _ in 0..10 {
            m.observe(&t("a.example", "r1"), true, 1000);
        }
        // a peer claims the opposite with huge n but an older timestamp: ignored
        let stale = vec!["tls~443~a.example~r1~0~999~500".to_string()];
        assert_eq!(m.merge_entries(&stale), 0);
        // newer but capped to REMOTE_N_CAP of weight: score drops but does not collapse
        let newer = vec!["tls~443~a.example~r1~0~999~2000".to_string()];
        assert_eq!(m.merge_entries(&newer), 1);
        let s = m.score(&t("a.example", "r1"), 2000);
        assert!(s > 0.4 && s < 0.9, "{s}");
        // malformed entries are skipped
        assert_eq!(
            m.merge_entries(&["junk".to_string(), "a~b~c~d~e~f~g".to_string()]),
            0
        );
        // unknown cells are adopted
        assert_eq!(
            m.merge_entries(&["tls~443~new.example~r2~1000~3~5".to_string()]),
            1
        );
    }

    #[test]
    fn signed_line_roundtrip_and_rejections() {
        let (seed, pubkey) = crate::ed25519::keygen();
        let mut m = Cartographer::new();
        for _ in 0..4 {
            m.observe(&t("a.example", "r1"), true, 900);
        }
        assert!(Cartographer::new().sign_line(&seed, 1000).is_none());
        let line = m.sign_line(&seed, 1000).expect("has shareable cells");
        let entries = verify_line(&pubkey, &line, 1000, 0).expect("valid");
        assert_eq!(entries.len(), 1);
        // wrong key
        let (_, other) = crate::ed25519::keygen();
        assert!(verify_line(&other, &line, 1000, 0).is_err());
        // tampered body
        let bad = line.replacen("a.example", "b.example", 1);
        assert!(verify_line(&pubkey, &bad, 1000, 0).is_err());
        // replay of an older line
        assert!(verify_line(&pubkey, &line, 1000, 2000).is_err());
        // junk
        assert!(verify_line(&pubkey, "kb2|1|2|3", 1000, 0).is_err());
    }

    #[test]
    fn range_label_is_coarse() {
        let v4: IpAddr = "203.0.113.77".parse().unwrap();
        assert_eq!(range_label(v4), "203.0.0.0/16");
        let v6: IpAddr = "2001:db8:1::5".parse().unwrap();
        assert_eq!(range_label(v6), "2001_db8_/32");
    }

    #[test]
    fn eviction_keeps_the_map_bounded() {
        let mut m = Cartographer::new();
        for i in 0..(MAX_CELLS + 50) {
            m.observe(&t(&format!("s{i}.example"), "r1"), true, i as u64 + 1);
        }
        assert_eq!(m.len(), MAX_CELLS);
    }
}
