//! Prism (منشور): choose first-flight fragmentation by measurement, not by assumption.
//!
//! `evasion.rs` splits the TLS ClientHello into small TCP segments because many national DPIs
//! match the SNI in the first segment and do not reassemble. That assumption is now contested:
//! recent Iranian reports describe DPI that reassembles fragments to read the SNI, while other
//! operators say fragmentation still works on their line. Both can be true on different ISPs and
//! different days, so a fixed policy is wrong somewhere.
//!
//! Prism keeps three arms per destination range, `Off` (one write), `Light` (the original
//! `evasion::plan`, the default) and `Deep` (a 5-byte record header, then 6..24-byte pieces so the
//! SNI itself straddles segments), and scores each by handshake success with a small prior (Light
//! is expected to work) plus an exploration bonus that shrinks as evidence arrives. A failing arm
//! loses to an untried one within a few handshakes; a working arm stays chosen. 5 % of choices are
//! random so a changed filter is noticed.
//!
//! Pure logic; `PEYVAND_FRAGMENT=off` still forces `Off` at the call site.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arm {
    Off = 0,
    Light = 1,
    Deep = 2,
}

impl Arm {
    pub const ALL: [Arm; 3] = [Arm::Off, Arm::Light, Arm::Deep];

    pub fn idx(self) -> usize {
        self as usize
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Arm::Off => "off",
            Arm::Light => "light",
            Arm::Deep => "deep",
        }
    }
}

/// Prior belief that an arm works before any evidence (Light is today's default behaviour).
const PRIOR: [f64; 3] = [0.6, 0.8, 0.6];
const PRIOR_WEIGHT: f64 = 2.0;
const EXPLORE_C: f64 = 0.4;
const RANDOM_BELOW: u32 = 13; // of 256, about 5 %
const MAX_RANGES: usize = 128;

#[derive(Clone, Copy, Debug)]
struct Stat {
    ok: f64,
    n: u32,
}

impl Stat {
    fn new() -> Stat {
        Stat { ok: 0.5, n: 0 }
    }
}

#[derive(Default, Clone, Debug)]
pub struct FragPolicy {
    ranges: HashMap<String, [Stat; 3]>,
}

impl Default for Stat {
    fn default() -> Self {
        Stat::new()
    }
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_whitespace() || c == '|' {
                '_'
            } else {
                c
            }
        })
        .collect()
}

impl FragPolicy {
    pub fn new() -> FragPolicy {
        FragPolicy::default()
    }

    fn stats_of(&self, range: &str) -> [Stat; 3] {
        self.ranges
            .get(range)
            .copied()
            .unwrap_or([Stat::new(), Stat::new(), Stat::new()])
    }

    /// Estimated value of each arm on this range (prior-blended success plus exploration bonus).
    pub fn values(&self, range: &str) -> [f64; 3] {
        let st = self.stats_of(&clean(range));
        let mut out = [0.0f64; 3];
        for i in 0..3 {
            let n = st[i].n as f64;
            let est = (st[i].ok * n + PRIOR[i] * PRIOR_WEIGHT) / (n + PRIOR_WEIGHT);
            out[i] = est + EXPLORE_C / (n + 1.0).sqrt();
        }
        out
    }

    /// Pick an arm. `r` decides random exploration, `rr` picks the random arm.
    pub fn choose(&self, range: &str, r: u8, rr: u8) -> Arm {
        if (r as u32) < RANDOM_BELOW {
            return Arm::ALL[rr as usize % 3];
        }
        let v = self.values(range);
        let mut best = 0usize;
        for i in 1..3 {
            if v[i] > v[best] {
                best = i;
            }
        }
        Arm::ALL[best]
    }

    pub fn record(&mut self, range: &str, arm: Arm, ok: bool) {
        let key = clean(range);
        if !self.ranges.contains_key(&key) && self.ranges.len() >= MAX_RANGES {
            return;
        }
        let e = self
            .ranges
            .entry(key)
            .or_insert([Stat::new(), Stat::new(), Stat::new()]);
        let s = &mut e[arm.idx()];
        let alpha = (1.0 / ((s.n + 1) as f64)).max(0.25);
        s.ok = s.ok * (1.0 - alpha) + alpha * if ok { 1.0 } else { 0.0 };
        s.n = s.n.saturating_add(1);
    }

    pub fn summary(&self) -> String {
        let mut keys: Vec<&String> = self.ranges.keys().collect();
        keys.sort();
        let mut o = String::from("prism (first-flight fragmentation by range):\n");
        for k in keys {
            let st = self.ranges[k];
            o.push_str(&format!(
                "  {:<22} off {:.2}/{}  light {:.2}/{}  deep {:.2}/{}\n",
                k, st[0].ok, st[0].n, st[1].ok, st[1].n, st[2].ok, st[2].n
            ));
        }
        o
    }

    pub fn to_text(&self) -> String {
        let mut keys: Vec<&String> = self.ranges.keys().collect();
        keys.sort();
        let mut o = String::from("prism|v1\n");
        for k in keys {
            let st = self.ranges[k];
            o.push_str(&format!(
                "frag|{}|{}|{}|{}|{}|{}|{}\n",
                k,
                (st[0].ok * 1000.0).round() as u32,
                st[0].n,
                (st[1].ok * 1000.0).round() as u32,
                st[1].n,
                (st[2].ok * 1000.0).round() as u32,
                st[2].n
            ));
        }
        o
    }

    pub fn from_text(s: &str) -> FragPolicy {
        let mut m = FragPolicy::new();
        for line in s.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() != 8 || p[0] != "frag" || m.ranges.len() >= MAX_RANGES {
                continue;
            }
            let mut st = [Stat::new(), Stat::new(), Stat::new()];
            let mut good = true;
            for i in 0..3 {
                match (p[2 + i * 2].parse::<u32>(), p[3 + i * 2].parse::<u32>()) {
                    (Ok(okm), Ok(n)) if okm <= 1000 => {
                        st[i] = Stat {
                            ok: okm as f64 / 1000.0,
                            n,
                        }
                    }
                    _ => good = false,
                }
            }
            if good {
                m.ranges.insert(clean(p[1]), st);
            }
        }
        m
    }
}

// ---------------------------------------------------------------------------------------------
// Process-wide handle
// ---------------------------------------------------------------------------------------------

static GLOBAL: OnceLock<Mutex<FragPolicy>> = OnceLock::new();

fn global() -> &'static Mutex<FragPolicy> {
    GLOBAL.get_or_init(|| Mutex::new(FragPolicy::new()))
}

fn with<R>(f: impl FnOnce(&mut FragPolicy) -> R) -> R {
    let mut g = global().lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g)
}

pub fn choose_global(range: &str) -> Arm {
    let r = crate::util::rand_bytes::<2>();
    with(|m| m.choose(range, r[0], r[1]))
}

pub fn record_global(range: &str, arm: Arm, ok: bool) {
    with(|m| m.record(range, arm, ok));
}

pub fn export_text() -> String {
    with(|m| m.to_text())
}

pub fn import_text(s: &str) {
    let loaded = FragPolicy::from_text(s);
    with(|m| *m = loaded);
}

pub fn summary_global() -> String {
    with(|m| m.summary())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_ranges_use_the_current_default() {
        let m = FragPolicy::new();
        assert_eq!(m.choose("r1", 255, 0), Arm::Light);
    }

    #[test]
    fn a_failing_arm_is_abandoned_within_a_few_handshakes() {
        let mut m = FragPolicy::new();
        for _ in 0..3 {
            m.record("r1", Arm::Light, false);
        }
        assert_ne!(m.choose("r1", 255, 0), Arm::Light);
    }

    #[test]
    fn a_working_arm_stays_chosen_and_others_are_independent() {
        let mut m = FragPolicy::new();
        for _ in 0..3 {
            m.record("r1", Arm::Light, false);
        }
        for _ in 0..6 {
            m.record("r1", Arm::Off, true);
        }
        assert_eq!(m.choose("r1", 255, 0), Arm::Off);
        // another range is untouched
        assert_eq!(m.choose("r2", 255, 0), Arm::Light);
    }

    #[test]
    fn deep_wins_when_everything_else_fails() {
        let mut m = FragPolicy::new();
        for _ in 0..6 {
            m.record("r1", Arm::Off, false);
            m.record("r1", Arm::Light, false);
        }
        for _ in 0..4 {
            m.record("r1", Arm::Deep, true);
        }
        assert_eq!(m.choose("r1", 255, 0), Arm::Deep);
    }

    #[test]
    fn random_branch_reaches_every_arm() {
        let m = FragPolicy::new();
        let mut seen = std::collections::HashSet::new();
        for rr in 0..=255u8 {
            seen.insert(m.choose("r1", 0, rr).idx());
        }
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn text_roundtrip_and_garbage() {
        let mut m = FragPolicy::new();
        m.record("r1", Arm::Off, true);
        m.record("r1", Arm::Deep, false);
        let back = FragPolicy::from_text(&m.to_text());
        let a = m.values("r1");
        let b = back.values("r1");
        for i in 0..3 {
            assert!((a[i] - b[i]).abs() < 0.01);
        }
        let junk = FragPolicy::from_text("frag|r|x|1|2|3|4|5\nfrag|short\nzzz");
        assert!(junk.summary().lines().count() == 1);
        assert!(m.summary().contains("r1"));
    }

    #[test]
    fn range_table_is_bounded() {
        let mut m = FragPolicy::new();
        for i in 0..(MAX_RANGES + 20) {
            m.record(&format!("r{i}"), Arm::Light, true);
        }
        assert_eq!(m.ranges.len(), MAX_RANGES);
    }
}
