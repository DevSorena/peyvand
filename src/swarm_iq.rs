//! Swarm-IQ (v0.36 — Byzantine-Resistant Collective Intelligence `ki1`, <= 256 bytes).

use crate::censor::CensorRegime;
use std::collections::{HashMap, HashSet};

pub const KI1_MAGIC: &str = "ki1";
pub const MAX_KI1_BYTES: usize = 256;
pub const DEFAULT_FRESH_SECS: u64 = 1800;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntelPacket {
    pub ts: u64,
    pub asn_tag: String,
    pub regime: CensorRegime,
    pub top_carriers: Vec<String>,
    pub burned_snis: Vec<String>,
    pub live_leaks: Vec<String>,
    pub peer_id: String,
}

impl IntelPacket {
    fn body(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            KI1_MAGIC,
            self.ts,
            self.peer_id,
            self.asn_tag,
            self.regime.code(),
            self.top_carriers.join(","),
            self.burned_snis.join(","),
            self.live_leaks.join(","),
        )
    }

    pub fn sign_line(&self, seed: &[u8; 32]) -> Option<String> {
        let body = self.body();
        let sig = crate::ed25519::sign(seed, body.as_bytes());
        let line = format!("{}|{}", body, crate::util::hex(&sig));
        if line.len() > MAX_KI1_BYTES {
            return None;
        }
        Some(line)
    }

    pub fn verify_line(pubkey: &[u8; 32], line: &str, now: u64) -> Result<Self, String> {
        let trimmed = line.trim();
        if trimmed.len() > MAX_KI1_BYTES {
            return Err("ki1 exceeds 256 byte limit".to_string());
        }
        let p: Vec<&str> = trimmed.split('|').collect();
        if p.len() != 9 || p[0] != KI1_MAGIC {
            return Err("not a ki1 line".to_string());
        }
        let ts: u64 = p[1].parse().map_err(|_| "bad ki1 ts".to_string())?;
        if now.abs_diff(ts) > DEFAULT_FRESH_SECS {
            return Err("ki1 stale or future timestamp".to_string());
        }
        let sig_raw = crate::util::unhex(p[8]).map_err(|_| "bad ki1 sig hex".to_string())?;
        if sig_raw.len() != 64 {
            return Err("bad ki1 sig len".to_string());
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&sig_raw);
        let body = p[..8].join("|");
        if !crate::ed25519::verify(pubkey, body.as_bytes(), &sig) {
            return Err("invalid ki1 signature".to_string());
        }
        let regime_code: u8 = p[4].parse().map_err(|_| "bad regime code".to_string())?;
        let split_csv = |s: &str| -> Vec<String> {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(|x| x.to_string())
                .collect()
        };
        Ok(Self {
            ts,
            peer_id: p[2].to_string(),
            asn_tag: p[3].to_string(),
            regime: CensorRegime::from_code(regime_code),
            top_carriers: split_csv(p[5]),
            burned_snis: split_csv(p[6]),
            live_leaks: split_csv(p[7]),
        })
    }
}

#[derive(Clone, Debug)]
pub struct SwarmLedger {
    trusted_peers: HashMap<String, [u8; 32]>,
    latest_by_peer: HashMap<String, IntelPacket>,
    pub quorum: usize,
}

impl Default for SwarmLedger {
    fn default() -> Self {
        Self::new(2)
    }
}

impl SwarmLedger {
    pub fn new(quorum: usize) -> Self {
        Self {
            trusted_peers: HashMap::new(),
            latest_by_peer: HashMap::new(),
            quorum: quorum.max(1),
        }
    }

    pub fn add_trusted_peer(&mut self, peer_id: &str, pubkey: [u8; 32]) {
        if self.trusted_peers.len() < 128 {
            self.trusted_peers.insert(peer_id.to_string(), pubkey);
        }
    }

    pub fn ingest_line(&mut self, line: &str, now: u64) -> Result<String, String> {
        let p: Vec<&str> = line.trim().split('|').collect();
        if p.len() != 9 || p[0] != KI1_MAGIC {
            return Err("malformed ki1".to_string());
        }
        let peer_id = p[2];
        let pk = self
            .trusted_peers
            .get(peer_id)
            .ok_or_else(|| "untrusted peer".to_string())?;
        let pkt = IntelPacket::verify_line(pk, line, now)?;
        if let Some(prev) = self.latest_by_peer.get(peer_id) {
            if pkt.ts <= prev.ts {
                return Err("older or duplicate ki1".to_string());
            }
        }
        self.latest_by_peer.insert(peer_id.to_string(), pkt);
        Ok(peer_id.to_string())
    }

    fn fresh_packets(&self, now: u64) -> Vec<&IntelPacket> {
        self.latest_by_peer
            .values()
            .filter(|p| now.abs_diff(p.ts) <= DEFAULT_FRESH_SECS)
            .collect()
    }

    pub fn consensus_burned_snis(&self, now: u64) -> Vec<String> {
        let mut counts: HashMap<&str, HashSet<&str>> = HashMap::new();
        for pkt in self.fresh_packets(now) {
            for sni in &pkt.burned_snis {
                counts
                    .entry(sni.as_str())
                    .or_default()
                    .insert(pkt.peer_id.as_str());
            }
        }
        let mut out: Vec<String> = counts
            .into_iter()
            .filter(|(_, voters)| voters.len() >= self.quorum)
            .map(|(sni, _)| sni.to_string())
            .collect();
        out.sort();
        out
    }

    pub fn consensus_live_leaks(&self, now: u64) -> Vec<String> {
        let mut counts: HashMap<&str, HashSet<&str>> = HashMap::new();
        for pkt in self.fresh_packets(now) {
            for leak in &pkt.live_leaks {
                counts
                    .entry(leak.as_str())
                    .or_default()
                    .insert(pkt.peer_id.as_str());
            }
        }
        let mut out: Vec<String> = counts
            .into_iter()
            .filter(|(_, voters)| voters.len() >= self.quorum)
            .map(|(l, _)| l.to_string())
            .collect();
        out.sort();
        out
    }

    pub fn consensus_regime(&self, now: u64) -> Option<CensorRegime> {
        let mut counts: HashMap<CensorRegime, usize> = HashMap::new();
        for pkt in self.fresh_packets(now) {
            *counts.entry(pkt.regime).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .filter(|(_, c)| *c >= self.quorum)
            .max_by_key(|(_, c)| *c)
            .map(|(r, _)| r)
    }

    pub fn status(&self, now: u64) -> String {
        format!(
            "swarm-iq: peers={} fresh={} quorum={} burned_snis={} live_leaks={}",
            self.trusted_peers.len(),
            self.fresh_packets(now).len(),
            self.quorum,
            self.consensus_burned_snis(now).len(),
            self.consensus_live_leaks(now).len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ki1_stays_under_256_bytes_and_enforces_byzantine_quorum() {
        let (s1, pk1) = crate::ed25519::keygen();
        let (s2, pk2) = crate::ed25519::keygen();
        let (s3, pk3) = crate::ed25519::keygen();

        let mut ledger = SwarmLedger::new(2);
        ledger.add_trusted_peer("n1", pk1);
        ledger.add_trusted_peer("n2", pk2);
        ledger.add_trusted_peer("rogue", pk3);

        let p1 = IntelPacket {
            ts: 1000,
            peer_id: "n1".into(),
            asn_tag: "AS58224".into(),
            regime: CensorRegime::InternationalBlackout,
            top_carriers: vec!["siphon".into()],
            burned_snis: vec!["bad.ir".into()],
            live_leaks: vec!["10.1.1.53".into()],
        };
        let p2 = IntelPacket {
            peer_id: "n2".into(),
            ..p1.clone()
        };
        let rogue = IntelPacket {
            ts: 1000,
            peer_id: "rogue".into(),
            asn_tag: "AS58224".into(),
            regime: CensorRegime::Clean,
            top_carriers: vec!["tcp".into()],
            burned_snis: vec!["good.cdn.com".into()],
            live_leaks: vec!["6.6.6.6".into()],
        };

        let l1 = p1.sign_line(&s1).unwrap();
        let l2 = p2.sign_line(&s2).unwrap();
        let l3 = rogue.sign_line(&s3).unwrap();
        assert!(l1.len() <= MAX_KI1_BYTES);

        ledger.ingest_line(&l1, 1010).unwrap();
        ledger.ingest_line(&l2, 1010).unwrap();
        ledger.ingest_line(&l3, 1010).unwrap();

        assert_eq!(
            ledger.consensus_burned_snis(1010),
            vec!["bad.ir".to_string()]
        );
        assert_eq!(
            ledger.consensus_live_leaks(1010),
            vec!["10.1.1.53".to_string()]
        );
        assert_eq!(
            ledger.consensus_regime(1010),
            Some(CensorRegime::InternationalBlackout)
        );
    }
}
