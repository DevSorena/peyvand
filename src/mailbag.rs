//! Mailbag (کیف‌پست): store-and-forward bundles for when no stream can exist.
//!
//! The bottom rung of the `ladder`. A bundle is a small message (chat text, a bootstrap line, a
//! short file) that is
//!
//!   * *sealed* with a shared key (PRF-CTR keystream + HMAC-SHA256, encrypt-then-MAC, both keys
//!     derived per bundle from a random nonce), so every carrier on the way sees noise;
//!   * optionally *signed* with Ed25519, so a relay can drop forged bundles without being able to
//!     read them;
//!   * cut into fountain symbols (`crate::fountain`) so it can travel by any mix of media, in any
//!     order, with losses: parts over the tunnel when it blinks up, parts on a USB stick, parts as
//!     QR frames or a Bluetooth hop. Any `k` plus two symbols of a generation rebuild it, and a
//!     `Collector` merges symbols from every medium without knowing which one brought what;
//!   * kept in a bounded `Spool` with expiry and priority until the next window opens.
//!
//! Pure logic: no I/O, no clock (callers pass unix time). The medium adapters are the caller's job.

use crate::fountain::{parse_data, GenDecoder, GenEncoder, K_MAX};
use crate::util::{ct_eq, fill_random, rand_bytes};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};

pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;
const MAGIC: [u8; 3] = [b'M', b'B', 1];
const PKT_MAGIC: u8 = 0x4D;
const PKT_HDR: usize = 1 + 8 + 2;
const MAX_ASSEMBLIES: usize = 16;
const MAX_GENS: usize = 2048;
const MAX_PKT: usize = 4096;
const SEAL_OVERHEAD: usize = 16 + 32;

// ---------------------------------------------------------------------------------------------
// sealing
// ---------------------------------------------------------------------------------------------

fn prf(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn xor_keystream(enc_key: &[u8; 32], data: &mut [u8]) {
    for (blk, chunk) in data.chunks_mut(32).enumerate() {
        let ks = prf(enc_key, &[b"mb-ks", &(blk as u64).to_be_bytes()]);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
    }
}

/// `nonce(16) || ciphertext || tag(32)`.
pub fn seal(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let nonce: [u8; 16] = rand_bytes();
    let enc_key = prf(key, &[b"mb-enc", &nonce]);
    let mac_key = prf(key, &[b"mb-mac", &nonce]);
    let mut ct = plaintext.to_vec();
    xor_keystream(&enc_key, &mut ct);
    let tag = prf(&mac_key, &[&nonce, &ct]);
    let mut out = Vec::with_capacity(SEAL_OVERHEAD + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

pub fn open(key: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < SEAL_OVERHEAD {
        return None;
    }
    let (nonce, rest) = sealed.split_at(16);
    let (ct, tag) = rest.split_at(rest.len() - 32);
    let mac_key = prf(key, &[b"mb-mac", nonce]);
    let want = prf(&mac_key, &[nonce, ct]);
    if !ct_eq(&want, tag) {
        return None;
    }
    let enc_key = prf(key, &[b"mb-enc", nonce]);
    let mut pt = ct.to_vec();
    xor_keystream(&enc_key, &mut pt);
    Some(pt)
}

// ---------------------------------------------------------------------------------------------
// bundle
// ---------------------------------------------------------------------------------------------

/// `kind` doubles as priority: lower is more urgent (0 = chat message, 1 = bootstrap, 2 = file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub id: [u8; 8],
    pub kind: u8,
    pub created: u64,
    pub ttl_secs: u32,
    pub sealed: Vec<u8>,
    pub sig: Option<[u8; 64]>,
}

impl Bundle {
    pub fn new(key: &[u8], kind: u8, payload: &[u8], now: u64, ttl_secs: u32) -> Option<Bundle> {
        if payload.len() + SEAL_OVERHEAD > MAX_BUNDLE_BYTES {
            return None;
        }
        Some(Bundle {
            id: rand_bytes(),
            kind,
            created: now,
            ttl_secs,
            sealed: seal(key, payload),
            sig: None,
        })
    }

    pub fn open(&self, key: &[u8]) -> Option<Vec<u8>> {
        open(key, &self.sealed)
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now.saturating_sub(self.created) > self.ttl_secs as u64
    }

    fn signed_part(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(32 + self.sealed.len());
        v.extend_from_slice(&MAGIC);
        v.extend_from_slice(&self.id);
        v.push(self.kind);
        v.extend_from_slice(&self.created.to_be_bytes());
        v.extend_from_slice(&self.ttl_secs.to_be_bytes());
        v.extend_from_slice(&self.sealed);
        v
    }

    pub fn sign(&mut self, seed: &[u8; 32]) {
        let body = self.signed_part();
        self.sig = Some(crate::ed25519::sign(seed, &body));
    }

    pub fn verify_sig(&self, pubkey: &[u8; 32]) -> bool {
        match &self.sig {
            Some(s) => crate::ed25519::verify(pubkey, &self.signed_part(), s),
            None => false,
        }
    }

    /// `MB1 | id(8) | kind | created(8) | ttl(4) | flags | len(4) | sealed | [sig(64)]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(32 + self.sealed.len() + 64);
        v.extend_from_slice(&MAGIC);
        v.extend_from_slice(&self.id);
        v.push(self.kind);
        v.extend_from_slice(&self.created.to_be_bytes());
        v.extend_from_slice(&self.ttl_secs.to_be_bytes());
        v.push(if self.sig.is_some() { 1 } else { 0 });
        v.extend_from_slice(&(self.sealed.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.sealed);
        if let Some(s) = &self.sig {
            v.extend_from_slice(s);
        }
        v
    }

    pub fn decode(b: &[u8]) -> Option<Bundle> {
        const FIXED: usize = 3 + 8 + 1 + 8 + 4 + 1 + 4;
        if b.len() < FIXED || b[..3] != MAGIC {
            return None;
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&b[3..11]);
        let kind = b[11];
        let created = u64::from_be_bytes(b[12..20].try_into().ok()?);
        let ttl_secs = u32::from_be_bytes(b[20..24].try_into().ok()?);
        let flags = b[24];
        let len = u32::from_be_bytes(b[25..29].try_into().ok()?) as usize;
        if len > MAX_BUNDLE_BYTES || len < SEAL_OVERHEAD {
            return None;
        }
        let want = FIXED + len + if flags & 1 == 1 { 64 } else { 0 };
        if flags > 1 || b.len() != want {
            return None;
        }
        let sealed = b[FIXED..FIXED + len].to_vec();
        let sig = if flags & 1 == 1 {
            let mut s = [0u8; 64];
            s.copy_from_slice(&b[FIXED + len..]);
            Some(s)
        } else {
            None
        };
        Some(Bundle {
            id,
            kind,
            created,
            ttl_secs,
            sealed,
            sig,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// fountain chunking across media
// ---------------------------------------------------------------------------------------------

/// Wire packets for one bundle: `0x4D | bundle id | total generations | fountain packet`.
/// `overhead_pct` adds repair symbols on top of the `k` source symbols of each generation (plus
/// two), so some loss across media is absorbed without any feedback channel.
pub fn packets_for(bundle: &Bundle, sym_len: usize, overhead_pct: u32) -> Vec<Vec<u8>> {
    let bytes = bundle.encode();
    let sym_len = sym_len.clamp(16, 1400);
    let gen_bytes = K_MAX * sym_len;
    let total_gens = bytes.len().div_ceil(gen_bytes);
    let mut out = Vec::new();
    if total_gens == 0 || total_gens > MAX_GENS {
        return out;
    }
    for (g, chunk) in bytes.chunks(gen_bytes).enumerate() {
        let Some(enc) = GenEncoder::new(g as u32, chunk, sym_len) else {
            continue;
        };
        let k = enc.k();
        let extra = (k as u64 * overhead_pct as u64).div_ceil(100) as usize + 2;
        for idx in 0..(k + extra) {
            let fp = enc.packet(idx as u32);
            let mut p = Vec::with_capacity(PKT_HDR + fp.len());
            p.push(PKT_MAGIC);
            p.extend_from_slice(&bundle.id);
            p.extend_from_slice(&(total_gens as u16).to_be_bytes());
            p.extend_from_slice(&fp);
            out.push(p);
        }
    }
    out
}

struct Assembly {
    total_gens: usize,
    decoders: BTreeMap<u32, (usize, u32, usize, GenDecoder)>,
    done: BTreeMap<u32, Vec<u8>>,
    last_seen: u64,
}

/// Merges symbols from any number of media; yields a bundle once every generation decodes.
#[derive(Default)]
pub struct Collector {
    asm: HashMap<[u8; 8], Assembly>,
}

impl Collector {
    pub fn new() -> Collector {
        Collector::default()
    }

    pub fn in_flight(&self) -> usize {
        self.asm.len()
    }

    pub fn push(&mut self, pkt: &[u8], now: u64) -> Option<Bundle> {
        if pkt.len() <= PKT_HDR || pkt.len() > MAX_PKT || pkt[0] != PKT_MAGIC {
            return None;
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&pkt[1..9]);
        let total_gens = u16::from_be_bytes([pkt[9], pkt[10]]) as usize;
        if total_gens == 0 || total_gens > MAX_GENS {
            return None;
        }
        let dp = parse_data(&pkt[PKT_HDR..])?;
        if (dp.gen as usize) >= total_gens {
            return None;
        }
        if !self.asm.contains_key(&id) {
            if self.asm.len() >= MAX_ASSEMBLIES {
                // drop the stalest assembly to make room
                let stale = self
                    .asm
                    .iter()
                    .min_by_key(|(_, a)| a.last_seen)
                    .map(|(k, _)| *k);
                if let Some(k) = stale {
                    self.asm.remove(&k);
                }
            }
            self.asm.insert(
                id,
                Assembly {
                    total_gens,
                    decoders: BTreeMap::new(),
                    done: BTreeMap::new(),
                    last_seen: now,
                },
            );
        }
        let a = self.asm.get_mut(&id)?;
        if a.total_gens != total_gens {
            return None;
        }
        a.last_seen = now;
        if a.done.contains_key(&dp.gen) {
            return None;
        }
        let entry = a.decoders.entry(dp.gen).or_insert_with(|| {
            (
                dp.k,
                dp.glen,
                dp.sym.len(),
                GenDecoder::new(dp.k, dp.sym.len(), dp.glen),
            )
        });
        if entry.0 != dp.k || entry.1 != dp.glen || entry.2 != dp.sym.len() {
            return None;
        }
        entry.3.push(dp.gen, dp.idx, dp.sym);
        if entry.3.is_done() {
            if let Some(data) = entry.3.take_result() {
                a.done.insert(dp.gen, data);
            }
            a.decoders.remove(&dp.gen);
        }
        if a.done.len() == a.total_gens {
            let mut bytes: Vec<u8> = Vec::new();
            for (_, d) in a.done.iter() {
                bytes.extend_from_slice(d);
            }
            self.asm.remove(&id);
            return Bundle::decode(&bytes);
        }
        None
    }

    /// Forget assemblies not touched for `max_idle_secs`.
    pub fn prune(&mut self, now: u64, max_idle_secs: u64) {
        self.asm
            .retain(|_, a| now.saturating_sub(a.last_seen) <= max_idle_secs);
    }
}

// ---------------------------------------------------------------------------------------------
// spool
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Stored {
    bundle: Bundle,
    bytes: usize,
    forwarded: u32,
}

/// Bounded queue of bundles waiting for a window. Urgent kinds are served first and kept longest.
#[derive(Clone, Debug)]
pub struct Spool {
    items: Vec<Stored>,
    cap_bytes: usize,
}

impl Spool {
    pub fn new(cap_bytes: usize) -> Spool {
        Spool {
            items: Vec::new(),
            cap_bytes: cap_bytes.max(1024),
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.items.iter().map(|s| s.bytes).sum()
    }

    pub fn contains(&self, id: &[u8; 8]) -> bool {
        self.items.iter().any(|s| &s.bundle.id == id)
    }

    pub fn purge(&mut self, now: u64) {
        self.items.retain(|s| !s.bundle.is_expired(now));
    }

    /// Store a bundle. Duplicates and expired bundles are refused; when over capacity the least
    /// urgent, then oldest, bundles are evicted (possibly the new one itself).
    pub fn put(&mut self, b: Bundle, now: u64) -> bool {
        if b.is_expired(now) || self.contains(&b.id) {
            return false;
        }
        let bytes = b.sealed.len() + 40;
        let id = b.id;
        self.items.push(Stored {
            bundle: b,
            bytes,
            forwarded: 0,
        });
        while self.total_bytes() > self.cap_bytes && !self.items.is_empty() {
            let mut worst = 0usize;
            for (i, s) in self.items.iter().enumerate() {
                let w = &self.items[worst];
                let worse = s.bundle.kind > w.bundle.kind
                    || (s.bundle.kind == w.bundle.kind && s.bundle.created < w.bundle.created);
                if worse {
                    worst = i;
                }
            }
            self.items.remove(worst);
        }
        self.contains(&id)
    }

    /// Bundles to send in this window, most urgent first, at most `max_bytes` in total.
    pub fn due(&self, now: u64, max_bytes: usize) -> Vec<&Bundle> {
        let mut v: Vec<&Stored> = self
            .items
            .iter()
            .filter(|s| !s.bundle.is_expired(now))
            .collect();
        v.sort_by(|a, b| {
            a.bundle
                .kind
                .cmp(&b.bundle.kind)
                .then_with(|| a.forwarded.cmp(&b.forwarded))
                .then_with(|| a.bundle.created.cmp(&b.bundle.created))
        });
        let mut used = 0usize;
        let mut out = Vec::new();
        for s in v {
            if used + s.bytes > max_bytes {
                continue;
            }
            used += s.bytes;
            out.push(&s.bundle);
        }
        out
    }

    pub fn mark_forwarded(&mut self, id: &[u8; 8]) {
        for s in self.items.iter_mut() {
            if &s.bundle.id == id {
                s.forwarded = s.forwarded.saturating_add(1);
            }
        }
    }

    /// Remove a bundle once its delivery is confirmed.
    pub fn ack(&mut self, id: &[u8; 8]) -> bool {
        let before = self.items.len();
        self.items.retain(|s| &s.bundle.id != id);
        self.items.len() != before
    }

    /// Length-prefixed concatenation of encoded bundles, for a file or a stick.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for s in &self.items {
            let e = s.bundle.encode();
            out.extend_from_slice(&(e.len() as u32).to_be_bytes());
            out.extend_from_slice(&e);
        }
        out
    }

    pub fn from_bytes(cap_bytes: usize, data: &[u8], now: u64) -> Spool {
        let mut sp = Spool::new(cap_bytes);
        let mut off = 0usize;
        while off + 4 <= data.len() {
            let len = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
                as usize;
            off += 4;
            if len > MAX_BUNDLE_BYTES + 256 || off + len > data.len() {
                break;
            }
            if let Some(b) = Bundle::decode(&data[off..off + len]) {
                sp.put(b, now);
            }
            off += len;
        }
        sp
    }
}

/// A random 16-byte filler, handy for padding a QR frame or a bundle slot to a fixed size.
pub fn random_filler(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    fill_random(&mut v);
    v
}

/// QoS Priority kinds for blackout store-and-forward (v0.36).
/// Lower `kind` is more urgent in `Spool::due` and eviction.
pub const KIND_EMERGENCY: u8 = 0;
pub const KIND_INTERACTIVE: u8 = 1;
pub const KIND_BULK: u8 = 2;

/// Classifies raw payload into `KIND_EMERGENCY` (signed control tokens / SOS),
/// `KIND_INTERACTIVE` (short messages <= 512 B), or `KIND_BULK`.
pub fn classify_payload_kind(payload: &[u8]) -> u8 {
    if payload.starts_with(b"ki1|")
        || payload.starts_with(b"kb2|")
        || payload.starts_with(b"kg1|")
        || payload.starts_with(b"kr1|")
        || payload.starts_with(b"SOS:")
    {
        KIND_EMERGENCY
    } else if payload.len() <= 512 {
        KIND_INTERACTIVE
    } else {
        KIND_BULK
    }
}

impl Bundle {
    /// Creates a sealed bundle whose priority `kind` is automatically inferred from the payload.
    pub fn new_prioritized(key: &[u8], payload: &[u8], now: u64, ttl_secs: u32) -> Option<Bundle> {
        let kind = classify_payload_kind(payload);
        Bundle::new(key, kind, payload, now, ttl_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"mailbag-test-key-0123456789abcdef";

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

    fn payload(n: usize, seed: u64) -> Vec<u8> {
        let mut r = Rng(seed);
        (0..n).map(|_| (r.next() & 0xFF) as u8).collect()
    }

    #[test]
    fn seal_open_roundtrip_for_many_lengths() {
        for n in [0usize, 1, 31, 32, 33, 64, 1000, 5000] {
            let p = payload(n, n as u64 + 1);
            let s = seal(KEY, &p);
            assert_eq!(s.len(), n + SEAL_OVERHEAD);
            assert_eq!(open(KEY, &s), Some(p));
        }
    }

    #[test]
    fn seal_hides_plaintext_and_rejects_tampering_and_wrong_keys() {
        let p = vec![0u8; 256];
        let s = seal(KEY, &p);
        // a zero plaintext must not show up as zeros
        assert!(s[16..16 + 256].iter().any(|b| *b != 0));
        assert!(open(b"another-key-another-key-another!", &s).is_none());
        for i in [0usize, 20, s.len() - 1] {
            let mut t = s.clone();
            t[i] ^= 1;
            assert!(open(KEY, &t).is_none(), "flip at {i}");
        }
        assert!(open(KEY, &s[..SEAL_OVERHEAD - 1]).is_none());
        // two seals of the same plaintext differ (random nonce)
        assert_ne!(seal(KEY, &p), seal(KEY, &p));
    }

    #[test]
    fn bundle_encode_decode_and_signature() {
        let (seed, pubkey) = crate::ed25519::keygen();
        let mut b = Bundle::new(KEY, 0, b"salam", 1000, 3600).unwrap();
        assert_eq!(Bundle::decode(&b.encode()), Some(b.clone()));
        assert!(!b.verify_sig(&pubkey));
        b.sign(&seed);
        let back = Bundle::decode(&b.encode()).unwrap();
        assert!(back.verify_sig(&pubkey));
        assert_eq!(back.open(KEY), Some(b"salam".to_vec()));
        let (_, other) = crate::ed25519::keygen();
        assert!(!back.verify_sig(&other));
        // tampering with the sealed part breaks the signature
        let mut t = back.clone();
        t.sealed[20] ^= 1;
        assert!(!t.verify_sig(&pubkey));
    }

    #[test]
    fn decode_rejects_garbage_and_bad_lengths() {
        let b = Bundle::new(KEY, 1, &payload(100, 3), 5, 10).unwrap();
        let e = b.encode();
        assert!(Bundle::decode(&e[..e.len() - 1]).is_none());
        let mut longer = e.clone();
        longer.push(0);
        assert!(Bundle::decode(&longer).is_none());
        assert!(Bundle::decode(&[]).is_none());
        assert!(Bundle::decode(b"XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX").is_none());
        let mut flags = e.clone();
        flags[24] = 7;
        assert!(Bundle::decode(&flags).is_none());
        assert!(Bundle::new(KEY, 0, &vec![0u8; MAX_BUNDLE_BYTES], 0, 1).is_none());
    }

    #[test]
    fn expiry_is_relative_to_creation() {
        let b = Bundle::new(KEY, 0, b"x", 1000, 60).unwrap();
        assert!(!b.is_expired(1060));
        assert!(b.is_expired(1061));
    }

    #[test]
    fn bundle_survives_loss_and_reordering_across_media() {
        let mut rng = Rng(99);
        let msg = payload(30_000, 5);
        let b = Bundle::new(KEY, 2, &msg, 100, 86_400).unwrap();
        let mut pkts = packets_for(&b, 400, 100);
        assert!(pkts.len() > 90);
        // two "media" each lose 20 %, order is scrambled
        let mut keyed: Vec<(u64, Vec<u8>)> = pkts.drain(..).map(|p| (rng.next(), p)).collect();
        keyed.sort_by_key(|(k, _)| *k);
        let mut col = Collector::new();
        let mut got: Option<Bundle> = None;
        for (_, p) in keyed {
            if rng.f() < 0.20 {
                continue;
            }
            if let Some(x) = col.push(&p, 200) {
                got = Some(x);
                break;
            }
        }
        let got = got.expect("bundle should reassemble from 80 % of the symbols");
        assert_eq!(got.id, b.id);
        assert_eq!(got.open(KEY), Some(msg));
        assert_eq!(col.in_flight(), 0);
    }

    #[test]
    fn collector_ignores_garbage_and_mismatched_headers() {
        let b = Bundle::new(KEY, 0, &payload(2000, 8), 0, 100).unwrap();
        let pkts = packets_for(&b, 400, 50);
        let mut col = Collector::new();
        assert!(col.push(&[], 0).is_none());
        assert!(col.push(&[PKT_MAGIC; 11], 0).is_none());
        assert!(col.push(&vec![0u8; 5000], 0).is_none());
        // a packet claiming a different generation count for a known bundle is dropped
        let _ = col.push(&pkts[0], 0);
        let mut forged = pkts[1].clone();
        forged[9] = 0;
        forged[10] = 9;
        assert!(col.push(&forged, 0).is_none());
        // feeding all genuine packets still completes it
        let mut done = None;
        for p in &pkts {
            if let Some(x) = col.push(p, 1) {
                done = Some(x);
                break;
            }
        }
        assert!(done.is_some());
    }

    #[test]
    fn collector_bounds_concurrent_assemblies() {
        let mut col = Collector::new();
        for i in 0..(MAX_ASSEMBLIES + 5) {
            let b = Bundle::new(KEY, 0, &payload(3000, i as u64 + 50), 0, 100).unwrap();
            let p = packets_for(&b, 400, 50);
            col.push(&p[0], i as u64);
        }
        assert!(col.in_flight() <= MAX_ASSEMBLIES);
        col.prune(10_000, 100);
        assert_eq!(col.in_flight(), 0);
    }

    #[test]
    fn spool_dedupes_expires_and_serves_urgent_first() {
        let mut sp = Spool::new(100_000);
        let chat = Bundle::new(KEY, 0, b"hi", 100, 1000).unwrap();
        let file = Bundle::new(KEY, 2, &payload(500, 1), 50, 1000).unwrap();
        let old = Bundle::new(KEY, 0, b"old", 0, 10).unwrap();
        assert!(sp.put(file.clone(), 100));
        assert!(sp.put(chat.clone(), 100));
        assert!(!sp.put(chat.clone(), 100), "duplicate");
        assert!(!sp.put(old, 500), "expired on arrival");
        let due = sp.due(100, 10_000);
        assert_eq!(due.len(), 2);
        assert_eq!(due[0].id, chat.id);
        // a tiny window only fits the small urgent bundle
        let tiny = sp.due(100, chat.sealed.len() + 41);
        assert_eq!(tiny.len(), 1);
        sp.mark_forwarded(&chat.id);
        assert!(sp.ack(&chat.id));
        assert!(!sp.ack(&chat.id));
        sp.purge(5000);
        assert!(sp.is_empty());
    }

    #[test]
    fn spool_evicts_least_urgent_when_full() {
        let mut sp = Spool::new(2000);
        let chat = Bundle::new(KEY, 0, b"hello", 10, 9999).unwrap();
        assert!(sp.put(chat.clone(), 10));
        // big low-priority bundles cannot push the chat out
        for i in 0..5 {
            let f = Bundle::new(KEY, 2, &payload(900, i + 10), 20 + i, 9999).unwrap();
            sp.put(f, 30);
        }
        assert!(sp.contains(&chat.id));
        assert!(sp.total_bytes() <= 2000);
    }

    #[test]
    fn spool_persists_through_bytes() {
        let mut sp = Spool::new(100_000);
        for i in 0..4u8 {
            sp.put(
                Bundle::new(KEY, i % 3, &payload(200, i as u64 + 1), 10, 1000).unwrap(),
                10,
            );
        }
        let blob = sp.to_bytes();
        let back = Spool::from_bytes(100_000, &blob, 10);
        assert_eq!(back.len(), 4);
        // truncated blobs load what is intact and never panic
        let part = Spool::from_bytes(100_000, &blob[..blob.len() - 7], 10);
        assert_eq!(part.len(), 3);
        assert!(Spool::from_bytes(100_000, &[1, 2, 3], 10).is_empty());
    }

    #[test]
    fn filler_has_the_requested_length() {
        assert_eq!(random_filler(33).len(), 33);
    }
}
