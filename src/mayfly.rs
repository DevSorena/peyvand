//! Mayfly (پروانه‌ی یک‌روزه): learn how long a flow lives, rotate before it dies.
//!
//! Field reports from Iran (a long-running single-stream Reality flow cut after a few days while
//! short multi-request flows survived, volume-triggered cuts, SSH servers burned within hours)
//! point to the same weakness: the filter punishes *long or heavy flows*, not one protocol.
//! `mux.rs` already rotates a carrier after a fixed 512 MiB / 15 min (`REKEY_MAX_*`); those two
//! numbers are guesses. Mayfly replaces the guess with a measurement:
//!
//!   * every carrier that dies *abruptly* (not drained by our own rotation) after carrying real
//!     traffic is a data point `(age, bytes)`;
//!   * from the last few deaths it works out which dimension looks like the trigger (the one with
//!     the lower relative spread: a filter threshold is consistent, noise is not) and sets that
//!     limit to 60 % of the 25th percentile of observed deaths;
//!   * after many quiet rotations the limits creep back up (AIMD), never above the old defaults;
//!   * rotation ages get +-12 % jitter so a fleet never rotates in lockstep.
//!
//! Pure logic: no sockets, no clock (callers pass numbers). Process-wide handle at the bottom.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub const DEFAULT_AGE_SECS: u64 = 15 * 60;
pub const DEFAULT_BYTES: u64 = 512 * 1024 * 1024;
pub const MIN_AGE_SECS: u64 = 45;
pub const MIN_BYTES: u64 = 4 * 1024 * 1024;
/// A death before this much traffic is a failed handshake or idle close, not a flow kill.
const MIN_COUNT_BYTES: u64 = 64 * 1024;
const MIN_COUNT_AGE_SECS: u64 = 3;
const WINDOW: usize = 16;
const RECOVER_EVERY: u32 = 20;
const MARGIN: f64 = 0.6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Death {
    pub age_s: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug)]
pub struct Mayfly {
    deaths: VecDeque<Death>,
    limit_age: u64,
    limit_bytes: u64,
    calm: u32,
}

impl Default for Mayfly {
    fn default() -> Self {
        Self::new()
    }
}

fn mean_std(v: &[f64]) -> (f64, f64) {
    if v.is_empty() {
        return (0.0, 0.0);
    }
    let n = v.len() as f64;
    let m = v.iter().sum::<f64>() / n;
    let var = v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / n;
    (m, var.sqrt())
}

/// Coefficient of variation; a huge number when the mean is not positive.
fn cv(v: &[f64]) -> f64 {
    let (m, s) = mean_std(v);
    if m <= 0.0 {
        1.0e9
    } else {
        s / m
    }
}

fn quantile(v: &[f64], q: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let mut s: Vec<f64> = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = (((s.len() - 1) as f64) * q).round() as usize;
    s[idx.min(s.len() - 1)]
}

impl Mayfly {
    pub fn new() -> Self {
        Mayfly {
            deaths: VecDeque::new(),
            limit_age: DEFAULT_AGE_SECS,
            limit_bytes: DEFAULT_BYTES,
            calm: 0,
        }
    }

    /// `(max carrier age in seconds, max carrier bytes)` currently in force.
    pub fn limits(&self) -> (u64, u64) {
        (self.limit_age, self.limit_bytes)
    }

    pub fn death_count(&self) -> usize {
        self.deaths.len()
    }

    /// A carrier died on its own after `age_s` seconds and `bytes` bytes. Returns whether the
    /// observation was counted (tiny or instant deaths are not flow kills).
    pub fn record_death(&mut self, age_s: u64, bytes: u64) -> bool {
        if bytes < MIN_COUNT_BYTES || age_s < MIN_COUNT_AGE_SECS {
            return false;
        }
        self.calm = 0;
        if self.deaths.len() >= WINDOW {
            self.deaths.pop_front();
        }
        self.deaths.push_back(Death { age_s, bytes });
        self.relearn();
        true
    }

    /// A carrier ended through our own graceful rotation: the old limit was safe.
    pub fn record_graceful(&mut self) {
        self.calm = self.calm.saturating_add(1);
        if self.calm >= RECOVER_EVERY {
            self.calm = 0;
            self.limit_age = (self.limit_age + self.limit_age / 10 + 1).min(DEFAULT_AGE_SECS);
            self.limit_bytes = (self.limit_bytes + self.limit_bytes / 10 + 1).min(DEFAULT_BYTES);
            // forget the oldest death so a one-off event does not tighten the limits forever
            self.deaths.pop_front();
        }
    }

    fn clamp_age(x: f64) -> u64 {
        (x.max(0.0) as u64).clamp(MIN_AGE_SECS, DEFAULT_AGE_SECS)
    }

    fn clamp_bytes(x: f64) -> u64 {
        (x.max(0.0) as u64).clamp(MIN_BYTES, DEFAULT_BYTES)
    }

    fn relearn(&mut self) {
        let ages: Vec<f64> = self.deaths.iter().map(|d| d.age_s as f64).collect();
        let byts: Vec<f64> = self.deaths.iter().map(|d| d.bytes as f64).collect();
        let n = ages.len();
        if n == 0 {
            return;
        }
        if n < 4 {
            // too little data to tell which dimension matters: tighten both, mildly
            let min_age = ages.iter().cloned().fold(f64::MAX, f64::min);
            let min_bytes = byts.iter().cloned().fold(f64::MAX, f64::min);
            self.limit_age = self.limit_age.min(Self::clamp_age(min_age * 0.7));
            self.limit_bytes = self.limit_bytes.min(Self::clamp_bytes(min_bytes * 0.7));
            return;
        }
        let cv_a = cv(&ages);
        let cv_b = cv(&byts);
        let ratio = if cv_b > 0.0 { cv_a / cv_b } else { 1.0 };
        let new_age = Self::clamp_age(quantile(&ages, 0.25) * MARGIN);
        let new_bytes = Self::clamp_bytes(quantile(&byts, 0.25) * MARGIN);
        if ratio < 0.7 {
            // age looks like the trigger; the byte limit goes back to its default
            self.limit_age = new_age;
            self.limit_bytes = DEFAULT_BYTES;
        } else if ratio > 1.43 {
            self.limit_bytes = new_bytes;
            self.limit_age = DEFAULT_AGE_SECS;
        } else {
            self.limit_age = new_age;
            self.limit_bytes = new_bytes;
        }
    }

    pub fn to_text(&self) -> String {
        let mut o = format!(
            "mayfly|{}|{}|{}\n",
            self.limit_age, self.limit_bytes, self.calm
        );
        for d in &self.deaths {
            o.push_str(&format!("d|{}|{}\n", d.age_s, d.bytes));
        }
        o
    }

    pub fn from_text(s: &str) -> Mayfly {
        let mut m = Mayfly::new();
        for line in s.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            match p.first().copied() {
                Some("mayfly") if p.len() >= 4 => {
                    if let (Ok(a), Ok(b), Ok(c)) = (
                        p[1].parse::<u64>(),
                        p[2].parse::<u64>(),
                        p[3].parse::<u32>(),
                    ) {
                        m.limit_age = a.clamp(MIN_AGE_SECS, DEFAULT_AGE_SECS);
                        m.limit_bytes = b.clamp(MIN_BYTES, DEFAULT_BYTES);
                        m.calm = c;
                    }
                }
                Some("d") if p.len() >= 3 => {
                    if let (Ok(a), Ok(b)) = (p[1].parse::<u64>(), p[2].parse::<u64>()) {
                        if m.deaths.len() < WINDOW {
                            m.deaths.push_back(Death { age_s: a, bytes: b });
                        }
                    }
                }
                _ => {}
            }
        }
        m
    }
}

/// +-12 % jitter from one random byte (88..=112 percent), never below the floor.
pub fn apply_jitter(secs: u64, r: u8) -> u64 {
    let pct = 88 + (r as u64 % 25);
    (secs.saturating_mul(pct) / 100).max(MIN_AGE_SECS)
}

// ---------------------------------------------------------------------------------------------
// Process-wide handle
// ---------------------------------------------------------------------------------------------

static GLOBAL: OnceLock<Mutex<Mayfly>> = OnceLock::new();
// The hot paths (every frame written on a carrier) read the limits without taking the lock.
static LIM_AGE: AtomicU64 = AtomicU64::new(DEFAULT_AGE_SECS);
static LIM_BYTES: AtomicU64 = AtomicU64::new(DEFAULT_BYTES);

fn global() -> &'static Mutex<Mayfly> {
    GLOBAL.get_or_init(|| Mutex::new(Mayfly::new()))
}

fn with<R>(f: impl FnOnce(&mut Mayfly) -> R) -> R {
    let mut g = global().lock().unwrap_or_else(|e| e.into_inner());
    let r = f(&mut g);
    let (a, b) = g.limits();
    LIM_AGE.store(a, Ordering::Relaxed);
    LIM_BYTES.store(b, Ordering::Relaxed);
    r
}

/// Byte budget for one carrier before it is drained and replaced (lock-free).
pub fn rotate_bytes() -> u64 {
    LIM_BYTES.load(Ordering::Relaxed)
}

/// Age budget for one carrier: `base` capped by the learned limit, then jittered. Call once per
/// carrier, not per frame (it draws randomness).
pub fn rotate_age(base: Duration) -> Duration {
    let lim = LIM_AGE.load(Ordering::Relaxed);
    let secs = base.as_secs().min(lim);
    let r = crate::util::rand_bytes::<1>()[0];
    Duration::from_secs(apply_jitter(secs, r))
}

pub fn note_death(age_s: u64, bytes: u64) -> bool {
    with(|m| m.record_death(age_s, bytes))
}

pub fn note_graceful() {
    with(|m| m.record_graceful())
}

pub fn export_text() -> String {
    with(|m| m.to_text())
}

pub fn import_text(s: &str) {
    let loaded = Mayfly::from_text(s);
    with(|m| *m = loaded);
}

pub fn status_line() -> String {
    with(|m| {
        let (a, b) = m.limits();
        format!(
            "mayfly: rotate after {}s / {} MiB ({} deaths learned)",
            a,
            b / (1024 * 1024),
            m.death_count()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn defaults_match_the_old_constants() {
        let m = Mayfly::new();
        assert_eq!(m.limits(), (900, 512 * MIB));
    }

    #[test]
    fn tiny_or_instant_deaths_are_ignored() {
        let mut m = Mayfly::new();
        assert!(!m.record_death(600, 1000));
        assert!(!m.record_death(1, 50 * MIB));
        assert_eq!(m.death_count(), 0);
        assert_eq!(m.limits(), (900, 512 * MIB));
    }

    #[test]
    fn consistent_age_deaths_tighten_age_only() {
        let mut m = Mayfly::new();
        for (age, mb) in [
            (300u64, 10u64),
            (305, 150),
            (310, 40),
            (315, 400),
            (320, 90),
        ] {
            assert!(m.record_death(age, mb * MIB));
        }
        let (a, b) = m.limits();
        assert!((150..=200).contains(&a), "age limit {a}");
        assert_eq!(b, DEFAULT_BYTES);
    }

    #[test]
    fn consistent_byte_deaths_tighten_bytes_only() {
        let mut m = Mayfly::new();
        for (age, mb) in [
            (60u64, 100u64),
            (800, 102),
            (300, 98),
            (500, 101),
            (120, 99),
        ] {
            assert!(m.record_death(age, mb * MIB));
        }
        let (a, b) = m.limits();
        assert!(b >= 55 * MIB && b <= 65 * MIB, "bytes limit {b}");
        assert_eq!(a, DEFAULT_AGE_SECS);
    }

    #[test]
    fn limits_never_go_below_the_floor() {
        let mut m = Mayfly::new();
        for _ in 0..8 {
            m.record_death(5, 100 * 1024);
        }
        let (a, b) = m.limits();
        assert!(a >= MIN_AGE_SECS);
        assert!(b >= MIN_BYTES);
    }

    #[test]
    fn quiet_rotations_recover_but_never_exceed_defaults() {
        let mut m = Mayfly::new();
        for _ in 0..4 {
            m.record_death(100, 20 * MIB);
        }
        let (a0, _) = m.limits();
        assert!(a0 < DEFAULT_AGE_SECS);
        for _ in 0..(RECOVER_EVERY * 3) {
            m.record_graceful();
        }
        let (a1, b1) = m.limits();
        assert!(a1 > a0);
        assert!(a1 <= DEFAULT_AGE_SECS && b1 <= DEFAULT_BYTES);
        for _ in 0..2000 {
            m.record_graceful();
        }
        assert_eq!(m.limits(), (DEFAULT_AGE_SECS, DEFAULT_BYTES));
    }

    #[test]
    fn text_roundtrip_keeps_limits_and_window() {
        let mut m = Mayfly::new();
        for _ in 0..5 {
            m.record_death(200, 30 * MIB);
        }
        let t = m.to_text();
        let m2 = Mayfly::from_text(&t);
        assert_eq!(m.limits(), m2.limits());
        assert_eq!(m.death_count(), m2.death_count());
        // garbage lines are ignored
        let m3 = Mayfly::from_text("zzz\nd|x|y\nmayfly|1\n");
        assert_eq!(m3.limits(), (DEFAULT_AGE_SECS, DEFAULT_BYTES));
    }

    #[test]
    fn jitter_stays_in_band() {
        for r in 0..=255u8 {
            let j = apply_jitter(1000, r);
            assert!((880..=1120).contains(&j), "{j}");
        }
        assert_eq!(apply_jitter(10, 0), MIN_AGE_SECS);
    }
}
