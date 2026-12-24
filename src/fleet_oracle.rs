//! Signed Ed25519 Cluster Threat Intelligence Oracle (`FleetPathOracle`) & Active Probe Mimicry.
//!
//! Two release-grade hostile-network defenses built on Peyvand's pure-Rust Ed25519 core:
//!
//! 1. **FleetPathOracle (Early-Warning Gossip):** When one Entry/Bridge node detects carrier
//!    censorship or severe throttling on an operator/ISP, it signs a compact 96-byte advisory with
//!    its Ed25519 seed (`MAGIC(4) | ts(8) | loss_pm(2) | rtt_ms(2) | severity(1) | carrier(15) |
//!    sig(64)`). Peer nodes verify the signature against their trusted cluster public keys,
//!    enforce a 180-second freshness window (±30s clock skew), and compute a quorum penalty so
//!    `autopilot` and `TransportRegistry` steer away *before* users experience a blackout.
//!
//! 2. **ActiveProbeMimic:** Instead of dropping every unauthenticated scanner probe in total
//!    silence (which can itself fingerprint a UDP tunnel), `ActiveProbeMimic` crafts valid
//!    standards-compliant QUIC Version Negotiation or RFC 5389 STUN Error-Response packets
//!    matching the probe's connection/transaction ID.

use crate::ed25519;
use std::collections::{HashMap, HashSet};

pub const ORACLE_MAGIC: &[u8; 4] = b"KFO1";
pub const ORACLE_TTL_SECS: u64 = 180;
pub const ORACLE_MAX_FUTURE_SKEW_SECS: u64 = 30;
const CARRIER_FIELD_LEN: usize = 15;
const BODY_LEN: usize = 4 + 8 + 2 + 2 + 1 + CARRIER_FIELD_LEN; // 32 bytes
pub const ADVISORY_WIRE_LEN: usize = BODY_LEN + 64; // 96 bytes

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetAdvisory {
    pub ts_unix: u64,
    pub loss_per_mille: u16,
    pub rtt_ms: u16,
    pub severity: u8,
    pub carrier: String,
    pub signer_pub: [u8; 32],
}

impl FleetAdvisory {
    fn encode_body(
        ts_unix: u64,
        loss_per_mille: u16,
        rtt_ms: u16,
        severity: u8,
        carrier: &str,
    ) -> [u8; BODY_LEN] {
        let mut body = [0u8; BODY_LEN];
        body[0..4].copy_from_slice(ORACLE_MAGIC);
        body[4..12].copy_from_slice(&ts_unix.to_be_bytes());
        body[12..14].copy_from_slice(&loss_per_mille.min(1000).to_be_bytes());
        body[14..16].copy_from_slice(&rtt_ms.to_be_bytes());
        body[16] = severity.min(100);
        let bytes = carrier.as_bytes();
        let n = bytes.len().min(CARRIER_FIELD_LEN);
        body[17..17 + n].copy_from_slice(&bytes[..n]);
        body
    }

    /// Signs a compact 96-byte binary advisory with an Ed25519 node seed.
    pub fn sign_wire(
        seed: &[u8; 32],
        ts_unix: u64,
        loss_per_mille: u16,
        rtt_ms: u16,
        severity: u8,
        carrier: &str,
    ) -> [u8; ADVISORY_WIRE_LEN] {
        let body = Self::encode_body(ts_unix, loss_per_mille, rtt_ms, severity, carrier);
        let sig = ed25519::sign(seed, &body);
        let mut wire = [0u8; ADVISORY_WIRE_LEN];
        wire[..BODY_LEN].copy_from_slice(&body);
        wire[BODY_LEN..].copy_from_slice(&sig);
        wire
    }

    /// Verifies a 96-byte advisory against a single trusted signer public key.
    pub fn verify_wire(wire: &[u8], trusted_pub: &[u8; 32], now_unix: u64) -> Option<Self> {
        if wire.len() != ADVISORY_WIRE_LEN || &wire[0..4] != ORACLE_MAGIC {
            return None;
        }
        let body = &wire[..BODY_LEN];
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&wire[BODY_LEN..]);
        if !ed25519::verify(trusted_pub, body, &sig) {
            return None;
        }
        let ts_unix = u64::from_be_bytes([
            body[4], body[5], body[6], body[7], body[8], body[9], body[10], body[11],
        ]);
        if ts_unix > now_unix.saturating_add(ORACLE_MAX_FUTURE_SKEW_SECS) {
            return None;
        }
        if now_unix.saturating_sub(ts_unix) > ORACLE_TTL_SECS {
            return None;
        }
        let loss_per_mille = u16::from_be_bytes([body[12], body[13]]).min(1000);
        let rtt_ms = u16::from_be_bytes([body[14], body[15]]);
        let severity = body[16].min(100);
        let raw_c = &body[17..BODY_LEN];
        let end = raw_c
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(CARRIER_FIELD_LEN);
        let carrier = std::str::from_utf8(&raw_c[..end]).ok()?.trim().to_string();
        if carrier.is_empty() {
            return None;
        }
        Some(Self {
            ts_unix,
            loss_per_mille,
            rtt_ms,
            severity,
            carrier,
            signer_pub: *trusted_pub,
        })
    }
}

/// Quorum aggregator for verified cluster threat advisories.
#[derive(Clone, Debug, Default)]
pub struct FleetPathOracle {
    trusted_peers: Vec<[u8; 32]>,
    /// `(carrier, signer_pub) -> latest valid advisory`
    latest: HashMap<(String, [u8; 32]), FleetAdvisory>,
}

impl FleetPathOracle {
    pub fn new(trusted_peers: Vec<[u8; 32]>) -> Self {
        Self {
            trusted_peers,
            latest: HashMap::new(),
        }
    }

    pub fn add_trusted_peer(&mut self, pubkey: [u8; 32]) {
        if !self.trusted_peers.contains(&pubkey) {
            self.trusted_peers.push(pubkey);
        }
    }

    /// Verifies an incoming 96-byte advisory against any trusted peer key and stores it if fresher.
    pub fn ingest_wire(&mut self, wire: &[u8], now_unix: u64) -> Option<FleetAdvisory> {
        let mut verified = None;
        for pk in &self.trusted_peers {
            if let Some(adv) = FleetAdvisory::verify_wire(wire, pk, now_unix) {
                verified = Some(adv);
                break;
            }
        }
        let adv = verified?;
        let key = (adv.carrier.clone(), adv.signer_pub);
        if let Some(prev) = self.latest.get(&key) {
            if adv.ts_unix < prev.ts_unix {
                return None; // anti-replay: reject older timestamp from same peer
            }
        }
        self.latest.insert(key, adv.clone());
        Some(adv)
    }

    pub fn prune(&mut self, now_unix: u64) {
        self.latest
            .retain(|_, v| now_unix.saturating_sub(v.ts_unix) <= ORACLE_TTL_SECS);
    }

    /// Returns `(distinct_reporters, mean_severity_0_to_100, mean_loss_per_mille)` for `carrier`.
    pub fn carrier_threat(&self, carrier: &str, now_unix: u64) -> (usize, f64, u16) {
        let mut reporters: HashSet<[u8; 32]> = HashSet::new();
        let mut sev_sum = 0.0f64;
        let mut loss_sum = 0u64;
        for ((c, pk), adv) in &self.latest {
            if c == carrier && now_unix.saturating_sub(adv.ts_unix) <= ORACLE_TTL_SECS {
                reporters.insert(*pk);
                sev_sum += adv.severity as f64;
                loss_sum += adv.loss_per_mille as u64;
            }
        }
        let n = reporters.len();
        if n == 0 {
            return (0, 0.0, 0);
        }
        (n, sev_sum / n as f64, (loss_sum / n as u64) as u16)
    }

    /// Returns `true` when at least `quorum` distinct trusted nodes report severity >= `min_severity`.
    pub fn is_carrier_under_attack(
        &self,
        carrier: &str,
        quorum: usize,
        min_severity: f64,
        now_unix: u64,
    ) -> bool {
        let (n, mean_sev, _) = self.carrier_threat(carrier, now_unix);
        n >= quorum.max(1) && mean_sev >= min_severity
    }
}

/// Decoy reply builder for unauthenticated active probes (anti-fingerprinting).
pub struct ActiveProbeMimic;

impl ActiveProbeMimic {
    /// If `probe` looks like a QUIC Long Header (Initial), returns a valid QUIC Version
    /// Negotiation packet (`Version = 0x00000000`) advertising QUIC v1 (`0x00000001`).
    pub fn quic_version_negotiation(probe: &[u8]) -> Option<Vec<u8>> {
        if probe.len() < 7 || (probe[0] & 0x80) == 0 {
            return None;
        }
        let dcid_len = probe[5] as usize;
        if probe.len() < 7 + dcid_len {
            return None;
        }
        let dcid = &probe[6..6 + dcid_len];
        let scid_len = probe[6 + dcid_len] as usize;
        if probe.len() < 7 + dcid_len + scid_len {
            return None;
        }
        let scid = &probe[7 + dcid_len..7 + dcid_len + scid_len];

        let mut out = Vec::with_capacity(11 + dcid_len + scid_len);
        out.push(0x80 | (probe[0] & 0x7F)); // Long header form
        out.extend_from_slice(&0u32.to_be_bytes()); // Version = 0 => Version Negotiation
        out.push(scid.len() as u8);
        out.extend_from_slice(scid);
        out.push(dcid.len() as u8);
        out.extend_from_slice(dcid);
        out.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
        Some(out)
    }

    /// If `probe` carries the RFC 5389 STUN Magic Cookie (`0x2112A442`), returns a valid STUN
    /// Binding Error Response (`0x0111`, 400 Bad Request) echoing the probe's Transaction ID.
    pub fn stun_error_response(probe: &[u8]) -> Option<Vec<u8>> {
        if probe.len() < 20 || probe[4..8] != [0x21, 0x12, 0xA4, 0x42] {
            return None;
        }
        // Attribute: ERROR-CODE (0x0009), len=15 ("Bad Request"), padded to 16 bytes
        let attr: [u8; 20] = [
            0x00, 0x09, 0x00, 0x0F, 0x00, 0x00, 0x04, 0x00, // class 4, number 00 => 400
            b'B', b'a', b'd', b' ', b'R', b'e', b'q', b'u', b'e', b's', b't', 0x00,
        ];
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(&0x0111u16.to_be_bytes()); // Binding Error Response
        out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        out.extend_from_slice(&0x2112_A442u32.to_be_bytes());
        out.extend_from_slice(&probe[8..20]); // echo Transaction ID
        out.extend_from_slice(&attr);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oracle_verifies_ed25519_quorum_and_rejects_forgery_or_stale() {
        let (s1, p1) = ed25519::keygen();
        let (s2, p2) = ed25519::keygen();
        let (rogue_s, _rogue_p) = ed25519::keygen();

        let now = 1_750_000_000u64;
        let mut oracle = FleetPathOracle::new(vec![p1, p2]);

        let w1 = FleetAdvisory::sign_wire(&s1, now - 5, 420, 310, 88, "udp");
        let w2 = FleetAdvisory::sign_wire(&s2, now - 2, 510, 380, 92, "udp");
        let w_rogue = FleetAdvisory::sign_wire(&rogue_s, now, 999, 999, 100, "baran");
        let w_stale =
            FleetAdvisory::sign_wire(&s1, now - ORACLE_TTL_SECS - 10, 500, 200, 90, "wss");

        assert!(oracle.ingest_wire(&w1, now).is_some());
        assert!(!oracle.is_carrier_under_attack("udp", 2, 80.0, now));
        assert!(oracle.ingest_wire(&w2, now).is_some());
        assert!(oracle.is_carrier_under_attack("udp", 2, 80.0, now));

        assert!(oracle.ingest_wire(&w_rogue, now).is_none());
        assert!(oracle.ingest_wire(&w_stale, now).is_none());

        // Tampered byte must fail signature verification
        let mut bad = w1;
        bad[16] ^= 0x01;
        assert!(oracle.ingest_wire(&bad, now).is_none());
    }

    #[test]
    fn active_probe_mimic_crafts_valid_quic_and_stun_decoys() {
        let quic_probe = [
            0xC0u8, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 3, 9, 8, 7, 0, 0,
        ];
        let vn = ActiveProbeMimic::quic_version_negotiation(&quic_probe).expect("vn");
        assert_eq!(&vn[1..5], &[0, 0, 0, 0]);
        assert_eq!(&vn[6..9], &[9, 8, 7]); // swapped SCID -> DCID

        let mut stun_probe = [0u8; 20];
        stun_probe[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        stun_probe[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
        stun_probe[8..20].copy_from_slice(b"TXID12345678");
        let err = ActiveProbeMimic::stun_error_response(&stun_probe).expect("stun err");
        assert_eq!(&err[0..2], &0x0111u16.to_be_bytes());
        assert_eq!(&err[8..20], b"TXID12345678");
    }
}
