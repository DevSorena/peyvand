//! Chrono-Hop (v0.38): Zero-Signaling Synchronized Port, SNI & Padding Profile Hopping.
//!
//! Entry and Exit derive identical `(port, sni, profile_idx, slot_token)` tuples from a shared
//! secret and `floor(unix_time / epoch_secs)` via HMAC-SHA256. A `+-skew_epochs` acceptance
//! window absorbs clock drift without sending any control packets on the wire.

use crate::util::ct_eq;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_EPOCH_SECS: u64 = 300;
pub const DEFAULT_SKEW_EPOCHS: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopSlot {
    pub epoch: u64,
    pub port: u16,
    pub sni: String,
    pub profile_idx: u8,
    pub token: [u8; 8],
}

#[derive(Clone, Debug)]
pub struct ChronoHopper {
    pub enabled: bool,
    pub secret: [u8; 32],
    pub epoch_secs: u64,
    pub skew_epochs: u64,
    pub ports: Vec<u16>,
    pub snis: Vec<String>,
    pub profile_count: u8,
    pub hops_observed: u64,
    pub last_epoch: u64,
}

impl Default for ChronoHopper {
    fn default() -> Self {
        Self::new()
    }
}

impl ChronoHopper {
    pub fn new() -> Self {
        Self {
            enabled: true,
            secret: *b"peyvand-v038-chrono-hop-default!",
            epoch_secs: DEFAULT_EPOCH_SECS,
            skew_epochs: DEFAULT_SKEW_EPOCHS,
            ports: vec![443, 8443, 2053, 2083, 2087, 2096],
            snis: vec![
                "www.cloudflare.com".into(),
                "cdn.jsdelivr.net".into(),
                "api.github.com".into(),
                "www.gstatic.com".into(),
                "dl.google.com".into(),
            ],
            profile_count: 4,
            hops_observed: 0,
            last_epoch: 0,
        }
    }

    pub fn with_secret(mut self, secret: [u8; 32]) -> Self {
        self.secret = secret;
        self
    }

    pub fn epoch_of(&self, now_unix: u64) -> u64 {
        let step = self.epoch_secs.max(30);
        now_unix / step
    }

    pub fn derive_slot(&self, epoch: u64) -> HopSlot {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.secret).expect("HMAC key");
        mac.update(b"peyvand-chrono-hop-v1");
        mac.update(&epoch.to_be_bytes());
        let digest = mac.finalize().into_bytes();

        let p_idx = u16::from_be_bytes([digest[0], digest[1]]) as usize;
        let s_idx = u16::from_be_bytes([digest[2], digest[3]]) as usize;
        let port = if self.ports.is_empty() {
            443
        } else {
            self.ports[p_idx % self.ports.len()]
        };
        let sni = if self.snis.is_empty() {
            "www.cloudflare.com".to_string()
        } else {
            self.snis[s_idx % self.snis.len()].clone()
        };
        let pcnt = self.profile_count.max(1);
        let profile_idx = digest[4] % pcnt;
        let mut token = [0u8; 8];
        token.copy_from_slice(&digest[8..16]);

        HopSlot {
            epoch,
            port,
            sni,
            profile_idx,
            token,
        }
    }

    pub fn current_slot(&self, now_unix: u64) -> HopSlot {
        self.derive_slot(self.epoch_of(now_unix))
    }

    /// Returns valid slots covering `[epoch - skew, epoch + skew]` for zero-signaling skew tolerance.
    pub fn valid_slots(&self, now_unix: u64) -> Vec<HopSlot> {
        let cur = self.epoch_of(now_unix);
        let skew = self.skew_epochs.min(3);
        let lo = cur.saturating_sub(skew);
        let hi = cur.saturating_add(skew);
        let mut out = Vec::with_capacity((hi - lo + 1) as usize);
        for ep in lo..=hi {
            out.push(self.derive_slot(ep));
        }
        out
    }

    pub fn verify_token(&self, token: &[u8], now_unix: u64) -> Option<HopSlot> {
        if token.len() != 8 {
            return None;
        }
        for slot in self.valid_slots(now_unix) {
            if ct_eq(&slot.token, token) {
                return Some(slot);
            }
        }
        None
    }

    /// Advance epoch tracking; returns `Some(slot)` whenever a new epoch boundary is crossed.
    pub fn tick(&mut self, now_unix: u64) -> Option<HopSlot> {
        if !self.enabled {
            return None;
        }
        let ep = self.epoch_of(now_unix);
        if ep != self.last_epoch {
            self.last_epoch = ep;
            self.hops_observed = self.hops_observed.saturating_add(1);
            return Some(self.derive_slot(ep));
        }
        None
    }

    pub fn status(&self, now_unix: u64) -> String {
        let slot = self.current_slot(now_unix);
        format!(
            "chrono_hop: on={} epoch={} ({}s) port={} sni={} prof={} hops={}",
            self.enabled,
            slot.epoch,
            self.epoch_secs.max(30),
            slot.port,
            slot.sni,
            slot.profile_idx,
            self.hops_observed
        )
    }

    pub fn to_text(&self) -> String {
        let ports_s: Vec<String> = self.ports.iter().map(|p| p.to_string()).collect();
        format!(
            "chrono|v1|{}|{}|{}|{}|{}|{}|{}\n",
            if self.enabled { 1 } else { 0 },
            self.epoch_secs,
            self.skew_epochs,
            self.profile_count,
            self.hops_observed,
            ports_s.join(","),
            self.snis.join(",")
        )
    }

    pub fn from_text(s: &str) -> Self {
        let mut ch = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() >= 8 && p[0] == "chrono" && p[1] == "v1" {
                ch.enabled = p[2] == "1";
                if let Ok(ep) = p[3].parse::<u64>() {
                    ch.epoch_secs = ep.max(30);
                }
                if let Ok(sk) = p[4].parse::<u64>() {
                    ch.skew_epochs = sk.min(3);
                }
                if let Ok(pc) = p[5].parse::<u8>() {
                    ch.profile_count = pc.max(1);
                }
                if let Ok(h) = p[6].parse::<u64>() {
                    ch.hops_observed = h;
                }
                let parsed_ports: Vec<u16> = p[7]
                    .split(',')
                    .filter_map(|x| x.trim().parse::<u16>().ok())
                    .filter(|&x| x > 0)
                    .collect();
                if !parsed_ports.is_empty() {
                    ch.ports = parsed_ports;
                }
                if p.len() >= 9 {
                    let parsed_snis: Vec<String> = p[8]
                        .split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect();
                    if !parsed_snis.is_empty() {
                        ch.snis = parsed_snis;
                    }
                }
            }
        }
        ch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_and_exit_derive_identical_slot_and_tolerate_skew() {
        let key = [0x5Au8; 32];
        let entry = ChronoHopper::new().with_secret(key);
        let exit = ChronoHopper::new().with_secret(key);
        let t = 1_760_000_120;
        let s1 = entry.current_slot(t);
        let s2 = exit.current_slot(t);
        assert_eq!(s1, s2);

        let verified = exit
            .verify_token(&s1.token, t + DEFAULT_EPOCH_SECS)
            .unwrap();
        assert_eq!(verified.epoch, s1.epoch);
        assert_eq!(verified.port, s1.port);

        assert!(exit
            .verify_token(&s1.token, t + DEFAULT_EPOCH_SECS * 3)
            .is_none());
    }

    #[test]
    fn text_roundtrip_preserves_config() {
        let mut ch = ChronoHopper::new();
        ch.epoch_secs = 180;
        ch.ports = vec![443, 2053, 8443];
        ch.tick(1_760_000_000);
        let raw = ch.to_text();
        let ch2 = ChronoHopper::from_text(&raw);
        assert_eq!(ch2.epoch_secs, 180);
        assert_eq!(ch2.ports, vec![443, 2053, 8443]);
        assert_eq!(ch2.hops_observed, 1);
    }
}
