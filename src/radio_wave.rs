//! Radio, Wave & Extreme-Blackout Transport Suite (`src/radio_wave.rs`).
//!
//! Five zero-extra-dependency transport cores engineered for national blackouts, severe jamming,
//! asymmetric filtering, and ultra-short connectivity windows:
//!
//! 1. **PULSE-FHSS (`fhss://`)**: Cryptographic Frequency/Port-Hopping Spread Spectrum with
//!    HMAC-SHA256 deterministic schedules, 3-slot overlap, and jamming-adaptive dwell times.
//! 2. **DSSS-CHIRP (`chirp://`)**: LoRa-inspired Spread-Spectrum Soft-Decision Repetition &
//!    Bit-Level Majority-Vote Codec (`SF1..=SF4`) with orthogonal whitening chips per repetition.
//! 3. **DTN-ARK (`ark://`)**: Delay-Tolerant Store-Carry-Forward Bundle Store with deduplication,
//!    TTL expiry, and priority window burst draining.
//! 4. **BEACON-DNS (`beacon://`)**: RFC 1035 compliant Base32 QNAME covert micro-tunnel framing
//!    (`<= 63` chars/label, `<= 253` total domain length) with authenticated HMAC tags for UDP/53.
//! 5. **WAVE-MESH (`wave://`)**: Opportunistic multi-hop cooperative wave-relay router with TTL
//!    decrement and bounded loop-suppression cache.

use crate::util::{ct_eq, rand_bytes};
use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

// 1. PULSE-FHSS (`fhss://`)
#[derive(Clone, Debug)]
pub struct FhssHopper {
    ports: Vec<u16>,
    key: [u8; 32],
    min_dwell_secs: u64,
    max_dwell_secs: u64,
    dwell_secs: u64,
    jam_streak: u32,
}

impl FhssHopper {
    pub fn new(
        ports: Vec<u16>,
        secret: &[u8],
        min_dwell_secs: u64,
        max_dwell_secs: u64,
    ) -> Result<Self> {
        if ports.is_empty() {
            bail!("fhss requires at least one port");
        }
        let min_d = min_dwell_secs.clamp(2, 300);
        let max_d = max_dwell_secs.clamp(min_d, 600);
        let key = hmac_sha256(secret, &[b"peyvand/fhss/kdf/v1"]);
        Ok(Self {
            ports,
            key,
            min_dwell_secs: min_d,
            max_dwell_secs: max_d,
            dwell_secs: ((min_d + max_d) / 2).max(min_d),
            jam_streak: 0,
        })
    }

    pub fn dwell_secs(&self) -> u64 {
        self.dwell_secs
    }

    fn port_for_slot(&self, slot: u64, channel_offset: u8) -> u16 {
        let d = hmac_sha256(
            &self.key,
            &[b"slot", &slot.to_be_bytes(), &[channel_offset]],
        );
        let idx = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]) as usize
            % self.ports.len();
        self.ports[idx]
    }

    pub fn active_port(&self, now_unix: u64, sub_channel: u8) -> u16 {
        let slot = now_unix / self.dwell_secs.max(1);
        self.port_for_slot(slot, sub_channel)
    }

    pub fn listen_ports(&self, now_unix: u64, sub_channel: u8) -> Vec<u16> {
        let slot = now_unix / self.dwell_secs.max(1);
        let mut out = vec![
            self.port_for_slot(slot.saturating_sub(1), sub_channel),
            self.port_for_slot(slot, sub_channel),
            self.port_for_slot(slot.saturating_add(1), sub_channel),
        ];
        out.sort_unstable();
        out.dedup();
        out
    }

    pub fn adapt_dwell(&mut self, loss_frac: f64) -> u64 {
        let loss = if loss_frac.is_finite() {
            loss_frac.clamp(0.0, 1.0)
        } else {
            1.0
        };
        if loss >= 0.30 {
            self.jam_streak = self.jam_streak.saturating_add(1);
            self.dwell_secs = (self.dwell_secs / 2).max(self.min_dwell_secs);
        } else if loss <= 0.05 {
            self.jam_streak = 0;
            let step = ((self.max_dwell_secs - self.min_dwell_secs) / 6).max(1);
            self.dwell_secs = self
                .dwell_secs
                .saturating_add(step)
                .min(self.max_dwell_secs);
        }
        self.dwell_secs
    }
}

// 2. DSSS-CHIRP (`chirp://`)
const CHIRP_MAGIC: &[u8; 2] = b"CH";
const CHIRP_HDR_LEN: usize = 10;
const CHIRP_TAG_LEN: usize = 8;

#[derive(Clone)]
pub struct ChirpCodec {
    key: [u8; 32],
}

impl ChirpCodec {
    pub fn new(secret: &[u8]) -> Self {
        Self {
            key: hmac_sha256(secret, &[b"peyvand/chirp/kdf/v1"]),
        }
    }

    fn chip_xor(&self, seq: u32, rep_idx: u8, buf: &mut [u8]) {
        let seed = hmac_sha256(&self.key, &[b"chip", &seq.to_be_bytes(), &[rep_idx]]);
        for (ctr, chunk) in buf.chunks_mut(32).enumerate() {
            let mut h = Sha256::new();
            h.update(seed);
            h.update((ctr as u32).to_be_bytes());
            let blk = h.finalize();
            for (b, k) in chunk.iter_mut().zip(blk.iter()) {
                *b ^= *k;
            }
        }
    }

    pub fn spread(&self, seq: u32, sf: u8, payload: &[u8]) -> Result<Vec<Vec<u8>>> {
        let sf = sf.clamp(1, 4);
        if payload.is_empty() || payload.len() > 1024 {
            bail!("chirp payload len {} outside 1..=1024", payload.len());
        }
        let mut chirps = Vec::with_capacity(sf as usize);
        for rep in 0..sf {
            let mut pkt = Vec::with_capacity(CHIRP_HDR_LEN + payload.len() + CHIRP_TAG_LEN);
            pkt.extend_from_slice(CHIRP_MAGIC);
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.push(rep);
            pkt.push(sf);
            pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            let body_start = pkt.len();
            pkt.extend_from_slice(payload);
            self.chip_xor(seq, rep, &mut pkt[body_start..]);
            let tag = hmac_sha256(&self.key, &[b"mac", &pkt]);
            pkt.extend_from_slice(&tag[..CHIRP_TAG_LEN]);
            chirps.push(pkt);
        }
        Ok(chirps)
    }

    pub fn despread_one(&self, raw: &[u8]) -> Option<(u32, u8, Vec<u8>)> {
        if raw.len() < CHIRP_HDR_LEN + 1 + CHIRP_TAG_LEN || &raw[0..2] != CHIRP_MAGIC {
            return None;
        }
        let (body, tag) = raw.split_at(raw.len() - CHIRP_TAG_LEN);
        let expected = hmac_sha256(&self.key, &[b"mac", body]);
        if !ct_eq(tag, &expected[..CHIRP_TAG_LEN]) {
            return None;
        }
        let seq = u32::from_be_bytes([body[2], body[3], body[4], body[5]]);
        let rep = body[6];
        let sf = body[7];
        let plen = u16::from_be_bytes([body[8], body[9]]) as usize;
        if sf == 0 || sf > 4 || rep >= sf || body.len() != CHIRP_HDR_LEN + plen {
            return None;
        }
        let mut plain = body[CHIRP_HDR_LEN..].to_vec();
        self.chip_xor(seq, rep, &mut plain);
        Some((seq, sf, plain))
    }

    pub fn despread_majority(&self, copies: &[&[u8]]) -> Option<(u32, Vec<u8>)> {
        for c in copies {
            if let Some((seq, _, plain)) = self.despread_one(c) {
                return Some((seq, plain));
            }
        }
        if copies.len() < 3 {
            return None;
        }
        let first = copies[0];
        if first.len() < CHIRP_HDR_LEN + 1 + CHIRP_TAG_LEN || &first[0..2] != CHIRP_MAGIC {
            return None;
        }
        let seq = u32::from_be_bytes([first[2], first[3], first[4], first[5]]);
        let plen = u16::from_be_bytes([first[8], first[9]]) as usize;
        if first.len() != CHIRP_HDR_LEN + plen + CHIRP_TAG_LEN {
            return None;
        }
        let mut candidates: Vec<Vec<u8>> = Vec::with_capacity(copies.len());
        for c in copies {
            if c.len() != first.len() || &c[0..2] != CHIRP_MAGIC {
                continue;
            }
            let c_seq = u32::from_be_bytes([c[2], c[3], c[4], c[5]]);
            let rep = c[6];
            if c_seq != seq || rep >= 4 {
                continue;
            }
            let mut plain = c[CHIRP_HDR_LEN..CHIRP_HDR_LEN + plen].to_vec();
            self.chip_xor(seq, rep, &mut plain);
            candidates.push(plain);
        }
        if candidates.len() < 3 {
            return None;
        }
        let half = candidates.len() / 2;
        let mut voted = vec![0u8; plen];
        for byte_i in 0..plen {
            let mut acc = 0u8;
            for bit in 0..8u8 {
                let mask = 1u8 << bit;
                let ones = candidates
                    .iter()
                    .filter(|c| (c[byte_i] & mask) != 0)
                    .count();
                if ones > half {
                    acc |= mask;
                }
            }
            voted[byte_i] = acc;
        }
        Some((seq, voted))
    }
}

// 3. DTN-ARK (`ark://`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArkBundle {
    pub id: [u8; 16],
    pub priority: u8,
    pub created_unix: u64,
    pub expires_unix: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ArkBundleStore {
    max_bundles: usize,
    max_bytes: usize,
    used_bytes: usize,
    queue: Vec<ArkBundle>,
    seen: VecDeque<[u8; 16]>,
    seen_set: HashSet<[u8; 16]>,
}

impl ArkBundleStore {
    pub fn new(max_bundles: usize, max_bytes: usize) -> Self {
        Self {
            max_bundles: max_bundles.clamp(16, 4096),
            max_bytes: max_bytes.clamp(16 * 1024, 64 * 1024 * 1024),
            used_bytes: 0,
            queue: Vec::new(),
            seen: VecDeque::new(),
            seen_set: HashSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let before = self.queue.len();
        self.queue.retain(|b| b.expires_unix > now_unix);
        self.used_bytes = self.queue.iter().map(|b| b.payload.len()).sum();
        before - self.queue.len()
    }

    pub fn enqueue(&mut self, bundle: ArkBundle, now_unix: u64) -> bool {
        if bundle.payload.is_empty()
            || bundle.payload.len() > self.max_bytes
            || bundle.expires_unix <= now_unix
            || self.seen_set.contains(&bundle.id)
        {
            return false;
        }
        self.prune_expired(now_unix);
        while self.queue.len() >= self.max_bundles
            || self.used_bytes.saturating_add(bundle.payload.len()) > self.max_bytes
        {
            let Some((drop_idx, _)) = self
                .queue
                .iter()
                .enumerate()
                .min_by_key(|(_, b)| (b.priority, b.created_unix))
            else {
                break;
            };
            if self.queue[drop_idx].priority > bundle.priority {
                return false;
            }
            let removed = self.queue.remove(drop_idx);
            self.used_bytes = self.used_bytes.saturating_sub(removed.payload.len());
        }
        if self.seen.len() >= self.max_bundles * 2 {
            if let Some(old) = self.seen.pop_front() {
                self.seen_set.remove(&old);
            }
        }
        self.seen.push_back(bundle.id);
        self.seen_set.insert(bundle.id);
        self.used_bytes = self.used_bytes.saturating_add(bundle.payload.len());
        self.queue.push(bundle);
        true
    }

    pub fn drain_window(&mut self, max_items: usize, now_unix: u64) -> Vec<ArkBundle> {
        self.prune_expired(now_unix);
        self.queue.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then(a.created_unix.cmp(&b.created_unix))
        });
        let take = max_items.min(self.queue.len());
        let drained: Vec<ArkBundle> = self.queue.drain(0..take).collect();
        self.used_bytes = self.queue.iter().map(|b| b.payload.len()).sum();
        drained
    }
}

// 4. BEACON-DNS (`beacon://`)
const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn b32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1F) as usize;
            out.push(B32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1F) as usize;
        out.push(B32_ALPHABET[idx] as char);
    }
    out
}

fn b32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((s.len() * 5) / 8);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for ch in s.bytes() {
        let val = match ch {
            b'a'..=b'z' => (ch - b'a') as u32,
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return None,
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[derive(Clone)]
pub struct BeaconDnsCodec {
    key: [u8; 32],
    zone: String,
}

impl BeaconDnsCodec {
    pub fn new(secret: &[u8], zone: &str) -> Result<Self> {
        let z = zone.trim().trim_matches('.').to_ascii_lowercase();
        if z.is_empty() || z.len() > 80 {
            bail!("invalid beacon DNS zone '{zone}'");
        }
        Ok(Self {
            key: hmac_sha256(secret, &[b"peyvand/beacon/dns/v1"]),
            zone: z,
        })
    }

    pub fn encode_qname(&self, seq: u16, payload: &[u8]) -> Result<String> {
        if payload.is_empty() || payload.len() > 96 {
            bail!("beacon payload {} outside 1..=96 bytes", payload.len());
        }
        let salt = rand_bytes::<2>();
        let mut raw = Vec::with_capacity(2 + 2 + 1 + payload.len() + 6);
        raw.extend_from_slice(&salt);
        raw.extend_from_slice(&seq.to_be_bytes());
        raw.push(payload.len() as u8);
        let body_start = raw.len();
        raw.extend_from_slice(payload);

        let ks = hmac_sha256(&self.key, &[b"ks", &salt, &seq.to_be_bytes()]);
        for (i, b) in raw[body_start..].iter_mut().enumerate() {
            let mut h = Sha256::new();
            h.update(ks);
            h.update([(i / 32) as u8]);
            let blk = h.finalize();
            *b ^= blk[i % 32];
        }
        let tag = hmac_sha256(&self.key, &[b"mac", &raw]);
        raw.extend_from_slice(&tag[..6]);

        let encoded = b32_encode(&raw);
        let mut labels: Vec<&str> = Vec::new();
        let mut off = 0;
        while off < encoded.len() {
            let end = (off + 56).min(encoded.len());
            labels.push(&encoded[off..end]);
            off = end;
        }
        let qname = format!("{}.{}", labels.join("."), self.zone);
        if qname.len() > 253 {
            bail!("encoded beacon qname exceeds RFC 1035 limit (253)");
        }
        Ok(qname)
    }

    pub fn decode_qname(&self, qname: &str) -> Option<(u16, Vec<u8>)> {
        let clean = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        let suffix = format!(".{}", self.zone);
        let prefix = clean.strip_suffix(&suffix)?;
        let joined: String = prefix.split('.').collect();
        let raw = b32_decode(&joined)?;
        if raw.len() < 2 + 2 + 1 + 1 + 6 {
            return None;
        }
        let (body, tag) = raw.split_at(raw.len() - 6);
        let expected = hmac_sha256(&self.key, &[b"mac", body]);
        if !ct_eq(tag, &expected[..6]) {
            return None;
        }
        let salt = [body[0], body[1]];
        let seq = u16::from_be_bytes([body[2], body[3]]);
        let plen = body[4] as usize;
        if body.len() != 5 + plen {
            return None;
        }
        let mut plain = body[5..].to_vec();
        let ks = hmac_sha256(&self.key, &[b"ks", &salt, &seq.to_be_bytes()]);
        for (i, b) in plain.iter_mut().enumerate() {
            let mut h = Sha256::new();
            h.update(ks);
            h.update([(i / 32) as u8]);
            let blk = h.finalize();
            *b ^= blk[i % 32];
        }
        Some((seq, plain))
    }
}

// 5. WAVE-MESH (`wave://`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WavePacket {
    pub wave_id: u64,
    pub ttl: u8,
    pub hop_count: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct WaveMeshRouter {
    seen_order: VecDeque<u64>,
    seen_set: HashSet<u64>,
    cap: usize,
}

impl WaveMeshRouter {
    pub fn new(cache_cap: usize) -> Self {
        let cap = cache_cap.clamp(32, 4096);
        Self {
            seen_order: VecDeque::with_capacity(cap),
            seen_set: HashSet::with_capacity(cap),
            cap,
        }
    }

    pub fn ingest(&mut self, pkt: WavePacket) -> Option<(Vec<u8>, Option<WavePacket>)> {
        if self.seen_set.contains(&pkt.wave_id) {
            return None;
        }
        if self.seen_order.len() >= self.cap {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen_set.remove(&old);
            }
        }
        self.seen_order.push_back(pkt.wave_id);
        self.seen_set.insert(pkt.wave_id);
        let local = pkt.payload.clone();
        let fwd = if pkt.ttl > 1 {
            Some(WavePacket {
                wave_id: pkt.wave_id,
                ttl: pkt.ttl - 1,
                hop_count: pkt.hop_count.saturating_add(1),
                payload: pkt.payload,
            })
        } else {
            None
        };
        Some((local, fwd))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fhss_hopper_adapts_dwell_under_jamming_and_keeps_overlap() {
        let ports: Vec<u16> = (20000..20200).collect();
        let mut h = FhssHopper::new(ports, b"fhss-secret", 5, 60).unwrap();
        let now = 1_760_000_000u64;
        let active = h.active_port(now, 0);
        assert!(h.listen_ports(now, 0).contains(&active));
        let d0 = h.dwell_secs();
        let d1 = h.adapt_dwell(0.55);
        assert!(d1 <= d0 && d1 >= 5);
        assert!(h.adapt_dwell(0.01) >= d1);
    }

    #[test]
    fn chirp_survives_75pct_erasure_and_recovers_corrupted_majority() {
        let codec = ChirpCodec::new(b"chirp-blackout-key");
        let msg = b"emergency-control-command-123456";
        let chirps = codec.spread(77, 4, msg).unwrap();
        let (seq, sf, plain) = codec
            .despread_one(&chirps[3])
            .expect("single surviving chirp");
        assert_eq!((seq, sf, plain.as_slice()), (77, 4, &msg[..]));

        let (mut c0, mut c1, mut c2) = (chirps[0].clone(), chirps[1].clone(), chirps[2].clone());
        c0[CHIRP_HDR_LEN + 1] ^= 0xFF;
        c1[CHIRP_HDR_LEN + 5] ^= 0xFF;
        c2[CHIRP_HDR_LEN + 9] ^= 0xFF;
        assert!(codec.despread_one(&c0).is_none());
        let (rseq, rplain) = codec
            .despread_majority(&[&c0, &c1, &c2])
            .expect("majority vote");
        assert_eq!((rseq, rplain.as_slice()), (77, &msg[..]));
    }

    #[test]
    fn dtn_ark_prioritizes_deduplicates_and_expires() {
        let mut store = ArkBundleStore::new(16, 16 * 1024);
        let now = 1_760_000_000u64;
        let b_low = ArkBundle {
            id: [1; 16],
            priority: 10,
            created_unix: now,
            expires_unix: now + 300,
            payload: b"bulk".to_vec(),
        };
        let b_hi = ArkBundle {
            id: [2; 16],
            priority: 250,
            created_unix: now + 1,
            expires_unix: now + 300,
            payload: b"sos".to_vec(),
        };
        let b_exp = ArkBundle {
            id: [3; 16],
            priority: 255,
            created_unix: now,
            expires_unix: now - 1,
            payload: b"old".to_vec(),
        };
        assert!(store.enqueue(b_low.clone(), now));
        assert!(!store.enqueue(b_low, now));
        assert!(store.enqueue(b_hi, now));
        assert!(!store.enqueue(b_exp, now));
        let drained = store.drain_window(1, now + 10);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].payload, b"sos");
    }

    #[test]
    fn beacon_dns_encodes_rfc1035_qname_and_rejects_tampering() {
        let codec = BeaconDnsCodec::new(b"dns-beacon-secret", "t.example.org").unwrap();
        let msg = b"peyvand-emergency-beacon-v37";
        let q = codec.encode_qname(42, msg).unwrap();
        assert!(q.len() <= 253);
        assert!(q.split('.').all(|l| !l.is_empty() && l.len() <= 63));
        let (seq, dec) = codec.decode_qname(&q).expect("valid qname");
        assert_eq!((seq, dec.as_slice()), (42, &msg[..]));
        let mut chars: Vec<char> = q.chars().collect();
        chars[2] = if chars[2] == 'a' { 'b' } else { 'a' };
        let bad: String = chars.into_iter().collect();
        assert!(codec.decode_qname(&bad).is_none());
    }

    #[test]
    fn wave_mesh_suppresses_loops_and_decrements_ttl() {
        let mut r = WaveMeshRouter::new(64);
        let p = WavePacket {
            wave_id: 99,
            ttl: 3,
            hop_count: 0,
            payload: b"hop".to_vec(),
        };
        let (loc, fwd) = r.ingest(p.clone()).expect("first sight");
        assert_eq!(loc, b"hop");
        let f = fwd.expect("should forward");
        assert_eq!((f.ttl, f.hop_count), (2, 1));
        assert!(r.ingest(p).is_none());
    }
}
