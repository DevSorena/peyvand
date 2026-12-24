//! Active-probe / junk-flood shield for UDP listeners (std only).
//!
//! A zero-fingerprint listener never answers an unauthenticated datagram, which defeats probing,
//! but every junk datagram still costs one HMAC-SHA256 (plus a hash for the session mask). A scan
//! or a flood from a few prefixes can burn the Exit's CPU and starve real sessions.
//!
//! `ProbeGuard` sits in front of `open_frame`: a prefix (/24 for IPv4, /64 for IPv6) that keeps
//! sending frames which fail authentication is dropped for a short time before any crypto runs,
//! with the ban doubling on every repeat. Spoofed-source poisoning (an attacker making a *real*
//! client's prefix look bad) is bounded: a prefix that authenticated a frame recently is "trusted"
//! and is never banned, so an established user cannot be locked out by forged junk.

use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy)]
pub struct GuardConfig {
    /// bad frames (after decay) that trigger a ban
    pub threshold: f32,
    /// one bad-frame credit is forgiven every `decay_ms`
    pub decay_ms: u64,
    pub base_ban_ms: u64,
    pub max_ban_ms: u64,
    /// an authenticated frame makes the prefix immune to bans for this long
    pub trust_ms: u64,
    pub max_entries: usize,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            threshold: 24.0,
            decay_ms: 2_000,
            base_ban_ms: 30_000,
            max_ban_ms: 3_600_000,
            trust_ms: 120_000,
            max_entries: 8192,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    fails: f32,
    strikes: u8,
    banned_until: u64,
    trusted_until: u64,
    last: u64,
}

#[derive(Debug)]
pub struct ProbeGuard {
    enabled: bool,
    cfg: GuardConfig,
    map: HashMap<u64, Entry>,
    pub dropped: u64,
    pub bans: u64,
}

/// /24 (IPv4) or /64 (IPv6) bucket, folded to a u64.
pub fn prefix_key(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            0x0400_0000_0000_0000 | ((o[0] as u64) << 16) | ((o[1] as u64) << 8) | o[2] as u64
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for seg in &s[..4] {
                h ^= *seg as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01B3);
            }
            (h & 0x0FFF_FFFF_FFFF_FFFF) | 0x0600_0000_0000_0000
        }
    }
}

impl Default for ProbeGuard {
    fn default() -> Self {
        Self::new(GuardConfig::default())
    }
}

impl ProbeGuard {
    pub fn new(cfg: GuardConfig) -> Self {
        Self {
            enabled: true,
            cfg,
            map: HashMap::new(),
            dropped: 0,
            bans: 0,
        }
    }

    /// Default config; `PEYVAND_PROBE_GUARD=off|0|false` disables it (many clients behind one
    /// CGNAT /24 plus a flooder in the same /24 is the case where an operator may prefer that).
    pub fn from_env() -> Self {
        let mut g = Self::default();
        if let Ok(v) = std::env::var("PEYVAND_PROBE_GUARD") {
            if matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "off" | "0" | "false" | "no"
            ) {
                g.enabled = false;
            }
        }
        g
    }

    /// Call before verifying a datagram. `false` = drop it unread (prefix is banned).
    pub fn admit(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        if !self.enabled {
            return true;
        }
        let Some(e) = self.map.get(&prefix_key(ip)) else {
            return true;
        };
        if e.banned_until > now_ms && e.trusted_until <= now_ms {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        true
    }

    /// Call when a datagram failed authentication.
    pub fn bad(&mut self, ip: IpAddr, now_ms: u64) {
        if !self.enabled {
            return;
        }
        let key = prefix_key(ip);
        self.make_room(key, now_ms);
        let cfg = self.cfg;
        let e = self.map.entry(key).or_default();
        let elapsed = now_ms.saturating_sub(e.last);
        e.fails = (e.fails - elapsed as f32 / cfg.decay_ms as f32).max(0.0) + 1.0;
        e.last = now_ms;
        if e.trusted_until > now_ms {
            return;
        }
        if e.fails >= cfg.threshold {
            e.strikes = e.strikes.saturating_add(1).min(16);
            let ban = cfg
                .base_ban_ms
                .saturating_mul(1u64 << (e.strikes - 1).min(20))
                .min(cfg.max_ban_ms);
            e.banned_until = now_ms.saturating_add(ban);
            e.fails = 0.0;
            self.bans = self.bans.saturating_add(1);
        }
    }

    /// Call when a datagram authenticated: the prefix is a real peer.
    pub fn good(&mut self, ip: IpAddr, now_ms: u64) {
        if !self.enabled {
            return;
        }
        let key = prefix_key(ip);
        self.make_room(key, now_ms);
        let trust = self.cfg.trust_ms;
        let e = self.map.entry(key).or_default();
        e.trusted_until = now_ms.saturating_add(trust);
        e.fails = 0.0;
        e.banned_until = 0;
        e.strikes = 0;
        e.last = now_ms;
    }

    pub fn is_banned(&self, ip: IpAddr, now_ms: u64) -> bool {
        self.map.get(&prefix_key(ip)).map_or(false, |e| {
            e.banned_until > now_ms && e.trusted_until <= now_ms
        })
    }

    pub fn tracked(&self) -> usize {
        self.map.len()
    }

    /// Bounded memory: drop idle, unbanned, untrusted entries first, then the least recent.
    fn make_room(&mut self, incoming: u64, now_ms: u64) {
        if self.map.contains_key(&incoming) || self.map.len() < self.cfg.max_entries {
            return;
        }
        self.map.retain(|_, e| {
            e.banned_until > now_ms
                || e.trusted_until > now_ms
                || now_ms.saturating_sub(e.last) < 60_000
        });
        while self.map.len() >= self.cfg.max_entries {
            let Some((&oldest, _)) = self
                .map
                .iter()
                .min_by_key(|(_, e)| (e.banned_until > now_ms, e.last))
            else {
                break;
            };
            self.map.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn flood_of_bad_frames_gets_the_prefix_banned_before_crypto() {
        let mut g = ProbeGuard::new(GuardConfig::default());
        let ip = v4(203, 0, 113, 7);
        let mut t = 0;
        for _ in 0..30 {
            if g.admit(ip, t) {
                g.bad(ip, t); // once banned, the datagram is dropped unread and costs no crypto
            }
            t += 1;
        }
        assert!(!g.admit(ip, t));
        assert!(!g.admit(v4(203, 0, 113, 200), t), "same /24");
        assert!(g.admit(v4(203, 0, 114, 7), t), "other /24 unaffected");
        assert_eq!(g.bans, 1);
        assert!(g.dropped >= 2);
    }

    #[test]
    fn ban_expires_and_doubles_on_repeat() {
        let cfg = GuardConfig::default();
        let mut g = ProbeGuard::new(cfg);
        let ip = v4(198, 51, 100, 1);
        let mut t = 0u64;
        let flood = |g: &mut ProbeGuard, t: &mut u64| {
            for _ in 0..30 {
                g.bad(ip, *t);
                *t += 1;
            }
        };
        flood(&mut g, &mut t);
        assert!(g.is_banned(ip, t));
        assert!(!g.is_banned(ip, t + cfg.base_ban_ms));
        t += cfg.base_ban_ms + 1;
        flood(&mut g, &mut t);
        assert!(g.is_banned(ip, t + cfg.base_ban_ms), "second ban is longer");
        assert!(!g.is_banned(ip, t + 2 * cfg.base_ban_ms + 100));
    }

    #[test]
    fn slow_noise_never_bans() {
        let mut g = ProbeGuard::new(GuardConfig::default());
        let ip = v4(192, 0, 2, 9);
        let mut t = 0;
        for _ in 0..5000 {
            g.bad(ip, t);
            t += 4_000; // one bad frame per 4 s, decay forgives one per 2 s
            assert!(g.admit(ip, t));
        }
        assert_eq!(g.bans, 0);
    }

    #[test]
    fn authenticated_prefix_cannot_be_banned_by_forged_junk() {
        let mut g = ProbeGuard::new(GuardConfig::default());
        let ip = v4(10, 20, 30, 40);
        g.good(ip, 1000);
        for i in 0..500 {
            g.bad(ip, 1000 + i);
        }
        assert!(g.admit(ip, 2000));
        assert_eq!(g.bans, 0);
        // after the trust window the same flood does ban
        let t = 1000 + GuardConfig::default().trust_ms + 10;
        for i in 0..30 {
            g.bad(ip, t + i);
        }
        assert!(g.is_banned(ip, t + 40));
        // and one authenticated frame lifts it again
        g.good(ip, t + 50);
        assert!(g.admit(ip, t + 60));
    }

    #[test]
    fn ipv6_uses_the_64_bit_prefix() {
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0xffff, 0, 0, 9));
        let c = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1));
        assert_eq!(prefix_key(a), prefix_key(b));
        assert_ne!(prefix_key(a), prefix_key(c));
        assert_ne!(prefix_key(v4(1, 2, 3, 4)), prefix_key(a));
    }

    #[test]
    fn memory_is_bounded_under_a_spread_flood() {
        let cfg = GuardConfig {
            max_entries: 256,
            ..GuardConfig::default()
        };
        let mut g = ProbeGuard::new(cfg);
        for i in 0..20_000u32 {
            let ip = v4((i >> 16) as u8, (i >> 8) as u8, i as u8, 1);
            g.bad(ip, i as u64);
        }
        assert!(g.tracked() <= 256, "{}", g.tracked());
    }
}
