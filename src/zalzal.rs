//! ZALZAL (زلزال): Cross-Family Sub-Packet Entangled GF(256) RLNC Carrier (`zalzal://`).
//!
//! Designed for the harshest censorship regimes where individual paths suffer severe burst
//! loss, sudden blackholes, or entropy-based first-flight firewalls:
//!   1. **GF(256) Systematic + Coded RLNC**: every generation of `K` chunks is encoded into
//!      systematic shards plus linearly independent coded repair shards over `GF(256)`
//!      (primitive polynomial `0x11d`). ANY `K` linearly independent shards arriving from ANY
//!      combination of sockets/lanes reconstruct the stream with 0-RTT continuity.
//!   2. **Multi-Lane Spraying (`zalzal://PRIMARY:PORT+SECONDARY:PORT`)**: distributes shards
//!      across orthogonal endpoints/paths using `EntangledScheduler`, sending repair shards
//!      preferentially over secondary lanes so a sudden blackhole on one lane causes zero drops.
//!   3. **Entropy-Exempt Wire Cloak**: prepends a secret-derived printable cover prefix (via
//!      `crate::entropy_guard`) on wire datagrams when enabled (`PEYVAND_ZALZAL_CLOAK`, default on),
//!      while remaining 100% encrypted (`wire_salt` + stream mask + 16B HMAC-SHA256) with zero
//!      plaintext magic bytes.

use crate::entropy_guard;
use crate::util::{ct_eq, rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, timeout, MissedTickBehavior};

pub const ZALZAL_MAX_K: usize = 16;
pub const ZALZAL_SYM_LEN: usize = 960;
pub const ZALZAL_SALT_LEN: usize = 4;
pub const ZALZAL_HDR_LEN: usize = 13;
pub const ZALZAL_TAG_LEN: usize = 16;
pub const ZALZAL_CLOAK_PREFIX_LEN: usize = 12;

pub const ZFLAG_SYSTEMATIC: u8 = 1 << 0;
pub const ZFLAG_CODED: u8 = 1 << 1;
pub const ZFLAG_CTRL: u8 = 1 << 2;
pub const ZFLAG_HAS_PAD: u8 = 1 << 3;

const CTRL_SYN: u8 = 0x01;
const CTRL_SYN_ACK: u8 = 0x02;
const CTRL_ACK_GEN: u8 = 0x03;
const CTRL_FIN: u8 = 0x04;

const IDLE_TIMEOUT: Duration = Duration::from_secs(80);
const KEEPALIVE: Duration = Duration::from_secs(18);
const MAX_SESSIONS: usize = 1024;
const MAX_SESSIONS_PER_IP: usize = 32;

/// Multiplication in GF(256) with primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`).
#[inline]
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    p
}

/// Multiplicative inverse in GF(256) via exponentiation (`a^254`), returning 0 for 0.
pub fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

/// Deterministic non-zero GF(256) coding vector derived from `(gen_id, coeff_seed, k)`.
pub fn derive_coeffs(gen_id: u32, coeff_seed: u16, k: usize) -> Vec<u8> {
    let mut s = ((gen_id as u64) << 16) ^ (coeff_seed as u64) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(k);
    for _ in 0..k {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let c = ((z & 0xFF) as u8).max(1);
        out.push(c);
    }
    out
}

/// Systematic + GF(256) RLNC encoder for a fixed generation of `K` equal-length shards.
pub struct ZalzalGenEncoder {
    gen_id: u32,
    shards: Vec<Vec<u8>>,
    sym_len: usize,
    next_seed: u16,
}

impl ZalzalGenEncoder {
    pub fn new(gen_id: u32, shards: Vec<Vec<u8>>, sym_len: usize) -> Self {
        let mut norm = Vec::with_capacity(shards.len().clamp(1, ZALZAL_MAX_K));
        for mut s in shards.into_iter().take(ZALZAL_MAX_K) {
            s.resize(sym_len, 0);
            norm.push(s);
        }
        Self {
            gen_id,
            shards: norm,
            sym_len,
            next_seed: 1,
        }
    }

    pub fn k(&self) -> usize {
        self.shards.len()
    }

    pub fn systematic_shard(&self, idx: usize) -> Option<&[u8]> {
        self.shards.get(idx).map(|v| v.as_slice())
    }

    /// Generates one linearly-combined GF(256) coded repair shard and its `coeff_seed`.
    pub fn emit_coded(&mut self) -> (u16, Vec<u8>) {
        let seed = self.next_seed;
        self.next_seed = self.next_seed.wrapping_add(1).max(1);
        let coeffs = derive_coeffs(self.gen_id, seed, self.shards.len());
        let mut coded = vec![0u8; self.sym_len];
        for (c, shard) in coeffs.iter().zip(self.shards.iter()) {
            let coeff = *c;
            for (dst, &src) in coded.iter_mut().zip(shard.iter()) {
                *dst ^= gf_mul(coeff, src);
            }
        }
        (seed, coded)
    }
}

/// Incremental GF(256) Gaussian Elimination decoder for one generation.
pub struct ZalzalGenDecoder {
    k: usize,
    sym_len: usize,
    pivots: Vec<Option<(Vec<u8>, Vec<u8>)>>,
    rank: usize,
    created: Instant,
}

impl ZalzalGenDecoder {
    pub fn new(k: usize, sym_len: usize) -> Self {
        let k = k.clamp(1, ZALZAL_MAX_K);
        Self {
            k,
            sym_len,
            pivots: vec![None; k],
            rank: 0,
            created: Instant::now(),
        }
    }

    pub fn is_complete(&self) -> bool {
        self.rank == self.k
    }

    pub fn rank(&self) -> usize {
        self.rank
    }

    pub fn age(&self) -> Duration {
        self.created.elapsed()
    }

    pub fn push_systematic(&mut self, idx: usize, mut data: Vec<u8>) -> bool {
        if idx >= self.k {
            return self.is_complete();
        }
        data.resize(self.sym_len, 0);
        let mut coeffs = vec![0u8; self.k];
        coeffs[idx] = 1;
        self.push_shard(coeffs, data)
    }

    pub fn push_coded(&mut self, gen_id: u32, coeff_seed: u16, mut data: Vec<u8>) -> bool {
        data.resize(self.sym_len, 0);
        let coeffs = derive_coeffs(gen_id, coeff_seed, self.k);
        self.push_shard(coeffs, data)
    }

    pub fn push_shard(&mut self, mut coeffs: Vec<u8>, mut data: Vec<u8>) -> bool {
        if self.is_complete() || coeffs.len() != self.k || data.len() != self.sym_len {
            return self.is_complete();
        }
        for col in 0..self.k {
            let c = coeffs[col];
            if c == 0 {
                continue;
            }
            if let Some((p_coeffs, p_data)) = &self.pivots[col] {
                for j in col..self.k {
                    coeffs[j] ^= gf_mul(c, p_coeffs[j]);
                }
                for j in 0..self.sym_len {
                    data[j] ^= gf_mul(c, p_data[j]);
                }
            } else {
                let inv = gf_inv(c);
                for j in col..self.k {
                    coeffs[j] = gf_mul(coeffs[j], inv);
                }
                for j in 0..self.sym_len {
                    data[j] = gf_mul(data[j], inv);
                }
                self.pivots[col] = Some((coeffs, data));
                self.rank += 1;
                break;
            }
        }
        self.is_complete()
    }

    pub fn solve(&self) -> Option<Vec<Vec<u8>>> {
        if !self.is_complete() {
            return None;
        }
        // is_complete() guarantees full rank; collect via Option so a broken
        // invariant degrades to "not solvable" instead of panic=abort.
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = self
            .pivots
            .iter()
            .map(|p| p.as_ref().cloned())
            .collect::<Option<Vec<_>>>()?;
        for i in (0..self.k).rev() {
            for r in 0..i {
                let factor = rows[r].0[i];
                if factor != 0 {
                    rows[r].0[i] = 0;
                    for b in 0..self.sym_len {
                        let v = rows[i].1[b];
                        rows[r].1[b] ^= gf_mul(factor, v);
                    }
                }
            }
        }
        Some(rows.into_iter().map(|(_, d)| d).collect())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LaneFamily {
    UdpQuicCloak,
    UdpDtlsCloak,
    TcpCamo,
    WssCamo,
    CovertHttp,
}

#[derive(Clone, Debug)]
pub struct LaneWeight {
    pub family: LaneFamily,
    pub ewma_rtt_ms: f64,
    pub delivery_ratio: f64,
    pub alive: bool,
}

impl LaneWeight {
    pub fn new(family: LaneFamily, rtt_ms: f64, delivery_ratio: f64) -> Self {
        Self {
            family,
            ewma_rtt_ms: rtt_ms.max(1.0),
            delivery_ratio: delivery_ratio.clamp(0.0, 1.0),
            alive: true,
        }
    }

    pub fn score(&self) -> f64 {
        if !self.alive {
            return 0.0;
        }
        let rtt_term = 100.0 / self.ewma_rtt_ms.max(15.0);
        (self.delivery_ratio.clamp(0.05, 1.0).powi(2) * rtt_term).max(0.01)
    }
}

pub struct EntangledScheduler {
    pub lanes: Vec<LaneWeight>,
    rr_cursor: usize,
}

impl EntangledScheduler {
    pub fn new(lanes: Vec<LaneWeight>) -> Self {
        Self {
            lanes,
            rr_cursor: 0,
        }
    }

    pub fn recommended_extra_shards(&self, k: usize) -> usize {
        let alive: Vec<&LaneWeight> = self.lanes.iter().filter(|l| l.alive).collect();
        if alive.is_empty() {
            return k.max(1);
        }
        let avg_deliv = alive.iter().map(|l| l.delivery_ratio).sum::<f64>() / alive.len() as f64;
        let loss = (1.0 - avg_deliv).clamp(0.0, 0.85);
        let extra = ((k as f64) * (loss / (1.0 - loss).max(0.15)) * 1.25).ceil() as usize;
        extra.clamp(1, (k * 2).max(1))
    }

    pub fn pick_lane(&mut self, is_repair: bool) -> Option<LaneFamily> {
        let alive: Vec<&LaneWeight> = self.lanes.iter().filter(|l| l.alive).collect();
        if alive.is_empty() {
            return None;
        }
        if is_repair && alive.len() >= 2 {
            self.rr_cursor = (self.rr_cursor + 1) % alive.len();
            return Some(alive[self.rr_cursor].family);
        }
        alive
            .into_iter()
            .max_by(|a, b| a.score().total_cmp(&b.score()))
            .map(|l| l.family)
    }

    pub fn update_lane(&mut self, family: LaneFamily, ok: bool, rtt_ms: f64) {
        if let Some(l) = self.lanes.iter_mut().find(|l| l.family == family) {
            if rtt_ms.is_finite() && rtt_ms > 0.0 {
                l.ewma_rtt_ms = l.ewma_rtt_ms * 0.8 + rtt_ms * 0.2;
            }
            let sample = if ok { 1.0 } else { 0.0 };
            l.delivery_ratio = (l.delivery_ratio * 0.85 + sample * 0.15).clamp(0.0, 1.0);
            l.alive = l.delivery_ratio >= 0.05;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZalzalHeader {
    pub session_id: u16,
    pub gen_id: u32,
    pub data_k: u8,
    pub shard_idx: u8,
    pub flags: u8,
    pub coeff_seed: u16,
    pub payload_len: u16,
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn dir_key(secret: &[u8], label: &[u8]) -> [u8; 32] {
    hmac_sha256(secret, &[b"peyvand/zalzal/dir/v1", label])
}

fn xor_keystream(key: &[u8], salt: &[u8; ZALZAL_SALT_LEN], buf: &mut [u8]) {
    let mut off = 0usize;
    let mut ctr = 0u32;
    while off < buf.len() {
        let blk = hmac_sha256(key, &[b"peyvand/zalzal/ks/v1", salt, &ctr.to_be_bytes()]);
        let take = (buf.len() - off).min(32);
        for i in 0..take {
            buf[off + i] ^= blk[i];
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
}

pub fn cloak_enabled() -> bool {
    !matches!(
        std::env::var("PEYVAND_ZALZAL_CLOAK")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "0" | "off" | "false" | "no"
    )
}

pub fn seal_frame(key: &[u8], hdr: &ZalzalHeader, payload: &[u8], pad_max: usize) -> Vec<u8> {
    let salt = rand_bytes::<ZALZAL_SALT_LEN>();
    let pad_len = if pad_max > 0 {
        (rand_bytes::<1>()[0] as usize) % (pad_max.min(64) + 1)
    } else {
        0
    };
    let flags = if pad_len > 0 {
        hdr.flags | ZFLAG_HAS_PAD
    } else {
        hdr.flags
    };

    let mut plain = Vec::with_capacity(ZALZAL_HDR_LEN + payload.len() + pad_len);
    plain.extend_from_slice(&hdr.session_id.to_be_bytes());
    plain.extend_from_slice(&hdr.gen_id.to_be_bytes());
    plain.push(hdr.data_k);
    plain.push(hdr.shard_idx);
    plain.push(flags);
    plain.extend_from_slice(&hdr.coeff_seed.to_be_bytes());
    plain.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    plain.extend_from_slice(payload);
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        crate::util::fill_random(&mut pad);
        plain.extend_from_slice(&pad);
    }

    xor_keystream(key, &salt, &mut plain);
    let tag = hmac_sha256(key, &[b"peyvand/zalzal/mac/v1", &salt, &plain]);

    let mut wire = Vec::with_capacity(ZALZAL_SALT_LEN + plain.len() + ZALZAL_TAG_LEN);
    wire.extend_from_slice(&salt);
    wire.extend_from_slice(&plain);
    wire.extend_from_slice(&tag[..ZALZAL_TAG_LEN]);
    wire
}

pub fn open_frame(key: &[u8], wire: &[u8]) -> Option<(ZalzalHeader, Vec<u8>)> {
    if wire.len() < ZALZAL_SALT_LEN + ZALZAL_HDR_LEN + ZALZAL_TAG_LEN {
        return None;
    }
    let mut salt = [0u8; ZALZAL_SALT_LEN];
    salt.copy_from_slice(&wire[..ZALZAL_SALT_LEN]);
    let ct = &wire[ZALZAL_SALT_LEN..wire.len() - ZALZAL_TAG_LEN];
    let tag = &wire[wire.len() - ZALZAL_TAG_LEN..];

    let expected = hmac_sha256(key, &[b"peyvand/zalzal/mac/v1", &salt, ct]);
    if !ct_eq(tag, &expected[..ZALZAL_TAG_LEN]) {
        return None;
    }

    let mut plain = ct.to_vec();
    xor_keystream(key, &salt, &mut plain);
    if plain.len() < ZALZAL_HDR_LEN {
        return None;
    }
    let session_id = u16::from_be_bytes([plain[0], plain[1]]);
    let gen_id = u32::from_be_bytes([plain[2], plain[3], plain[4], plain[5]]);
    let data_k = plain[6];
    let shard_idx = plain[7];
    let flags = plain[8];
    let coeff_seed = u16::from_be_bytes([plain[9], plain[10]]);
    let payload_len = u16::from_be_bytes([plain[11], plain[12]]);
    let plen = payload_len as usize;
    if ZALZAL_HDR_LEN + plen > plain.len() {
        return None;
    }
    let hdr = ZalzalHeader {
        session_id,
        gen_id,
        data_k,
        shard_idx,
        flags,
        coeff_seed,
        payload_len,
    };
    Some((hdr, plain[ZALZAL_HDR_LEN..ZALZAL_HDR_LEN + plen].to_vec()))
}

pub fn seal_wire(
    key: &[u8],
    hdr: &ZalzalHeader,
    payload: &[u8],
    pad_max: usize,
    use_cloak: bool,
) -> Vec<u8> {
    let raw = seal_frame(key, hdr, payload, pad_max);
    if !use_cloak {
        return raw;
    }
    let salt_u64 = ((hdr.session_id as u64) << 32) ^ (hdr.gen_id as u64) ^ (hdr.shard_idx as u64);
    entropy_guard::with_cover_prefix(key, salt_u64, ZALZAL_CLOAK_PREFIX_LEN, &raw)
}

pub fn open_wire(key: &[u8], wire: &[u8]) -> Option<(ZalzalHeader, Vec<u8>)> {
    if wire.len() > ZALZAL_CLOAK_PREFIX_LEN
        && wire[..ZALZAL_CLOAK_PREFIX_LEN]
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b))
    {
        if let Some(res) = open_frame(key, &wire[ZALZAL_CLOAK_PREFIX_LEN..]) {
            return Some(res);
        }
    }
    open_frame(key, wire)
}

pub fn parse_lanes(addr: &str) -> Vec<String> {
    let clean = addr.strip_prefix("zalzal://").unwrap_or(addr);
    clean
        .split('+')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

struct InboundShard {
    hdr: ZalzalHeader,
    payload: Vec<u8>,
    src: SocketAddr,
}

fn pack_generation(chunk: &[u8]) -> (usize, Vec<Vec<u8>>) {
    let total = 2 + chunk.len();
    let k = total.div_ceil(ZALZAL_SYM_LEN).clamp(1, ZALZAL_MAX_K);
    let mut flat = Vec::with_capacity(k * ZALZAL_SYM_LEN);
    flat.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
    flat.extend_from_slice(chunk);
    flat.resize(k * ZALZAL_SYM_LEN, 0);
    let shards = flat.chunks(ZALZAL_SYM_LEN).map(|c| c.to_vec()).collect();
    (k, shards)
}

fn unpack_generation(shards: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut flat = Vec::with_capacity(shards.len() * ZALZAL_SYM_LEN);
    for s in shards {
        flat.extend_from_slice(s);
    }
    if flat.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([flat[0], flat[1]]) as usize;
    if 2 + len > flat.len() {
        return None;
    }
    Some(flat[2..2 + len].to_vec())
}

struct PendingGen {
    encoder: ZalzalGenEncoder,
    last_sent: Instant,
    retries: u8,
}

fn spawn_zalzal_session(
    sid: u16,
    tx_key: [u8; 32],
    sock: Arc<UdpSocket>,
    peers: Vec<SocketAddr>,
    mut rx_net: mpsc::Receiver<InboundShard>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
) -> BoxRw {
    let (user, internal) = duplex(256 * 1024);
    let (mut app_r, mut app_w) = split(internal);
    let use_cloak = cloak_enabled();

    tokio::spawn(async move {
        let mut active_peers = peers;
        let mut next_tx_gen: u32 = 1;
        let mut next_rx_gen: u32 = 1;
        let mut pending_tx: BTreeMap<u32, PendingGen> = BTreeMap::new();
        let mut decoders: HashMap<u32, ZalzalGenDecoder> = HashMap::new();
        let mut solved_rx: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut app_buf = vec![0u8; ZALZAL_SYM_LEN * 4 - 2];
        let mut last_rx = Instant::now();
        let mut last_ka = Instant::now();
        let mut tick = interval(Duration::from_millis(35));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut peer_cursor: usize = 0;
        // RFC 6298 estimator instead of a fixed 160ms repair timer (see `sarab.rs`): scales the repair
        // cadence to the real path RTT and backs off during blackouts, so a multi-second outage no
        // longer exhausts all 24 retries in ~4 s and kills a session that would have recovered.
        let mut rtt = crate::rtt_est::RttEstimator::new(80, 1_500);
        // Seed with a plausible 120 ms sample: an unseeded estimator starts at a 1 s RTO, slower than
        // the old fixed timer for the very first loss; the first real ACK replaces the seed.
        rtt.on_sample(120.0);

        loop {
            let can_read_app = pending_tx.len() < 16;
            tokio::select! {
                n_res = app_r.read(&mut app_buf), if can_read_app => {
                    match n_res {
                        Ok(0) | Err(_) => {
                            let fin_hdr = ZalzalHeader {
                                session_id: sid,
                                gen_id: next_tx_gen,
                                data_k: 1,
                                shard_idx: 0,
                                flags: ZFLAG_CTRL,
                                coeff_seed: 0,
                                payload_len: 1,
                            };
                            let wire = seal_wire(&tx_key, &fin_hdr, &[CTRL_FIN], 8, use_cloak);
                            for &p in &active_peers {
                                let _ = sock.send_to(&wire, p).await;
                            }
                            break;
                        }
                        Ok(n) => {
                            let gen_id = next_tx_gen;
                            next_tx_gen = next_tx_gen.wrapping_add(1).max(1);
                            let (k, shards) = pack_generation(&app_buf[..n]);
                            let mut enc = ZalzalGenEncoder::new(gen_id, shards, ZALZAL_SYM_LEN);
                            for idx in 0..k {
                                if let Some(s) = enc.systematic_shard(idx) {
                                    let hdr = ZalzalHeader {
                                        session_id: sid,
                                        gen_id,
                                        data_k: k as u8,
                                        shard_idx: idx as u8,
                                        flags: ZFLAG_SYSTEMATIC,
                                        coeff_seed: 0,
                                        payload_len: s.len() as u16,
                                    };
                                    let wire = seal_wire(&tx_key, &hdr, s, 16, use_cloak);
                                    let target = active_peers[peer_cursor % active_peers.len()];
                                    peer_cursor = peer_cursor.wrapping_add(1);
                                    let _ = sock.send_to(&wire, target).await;
                                }
                            }
                            let (seed, coded) = enc.emit_coded();
                            let rhdr = ZalzalHeader {
                                session_id: sid,
                                gen_id,
                                data_k: k as u8,
                                shard_idx: k as u8,
                                flags: ZFLAG_CODED,
                                coeff_seed: seed,
                                payload_len: coded.len() as u16,
                            };
                            let rwire = seal_wire(&tx_key, &rhdr, &coded, 16, use_cloak);
                            let sec_target = active_peers[(peer_cursor + active_peers.len().saturating_sub(1)) % active_peers.len()];
                            let _ = sock.send_to(&rwire, sec_target).await;
                            pending_tx.insert(gen_id, PendingGen {
                                encoder: enc,
                                last_sent: Instant::now(),
                                retries: 0,
                            });
                        }
                    }
                }
                maybe_in = rx_net.recv() => {
                    let Some(pkt) = maybe_in else { break };
                    last_rx = Instant::now();
                    if !active_peers.contains(&pkt.src) && active_peers.len() < 4 {
                        active_peers.push(pkt.src);
                    }
                    if (pkt.hdr.flags & ZFLAG_CTRL) != 0 {
                        match pkt.payload.first().copied() {
                            Some(CTRL_ACK_GEN) if pkt.payload.len() >= 5 => {
                                let ack_gen = u32::from_be_bytes([
                                    pkt.payload[1], pkt.payload[2], pkt.payload[3], pkt.payload[4],
                                ]);
                                let ack_now = Instant::now();
                                for (&g, pg) in pending_tx.iter() {
                                    // Karn's rule: only never-repaired generations give clean samples.
                                    if g <= ack_gen && pg.retries == 0 {
                                        rtt.on_sample(ack_now.saturating_duration_since(pg.last_sent).as_secs_f64() * 1000.0);
                                    }
                                }
                                pending_tx.retain(|&g, _| g > ack_gen);
                            }
                            Some(CTRL_FIN) => break,
                            _ => {}
                        }
                        continue;
                    }
                    let g = pkt.hdr.gen_id;
                    if g < next_rx_gen || solved_rx.contains_key(&g) {
                        let mut ack_p = Vec::with_capacity(5);
                        ack_p.push(CTRL_ACK_GEN);
                        ack_p.extend_from_slice(&next_rx_gen.saturating_sub(1).to_be_bytes());
                        let ahdr = ZalzalHeader {
                            session_id: sid,
                            gen_id: 0,
                            data_k: 1,
                            shard_idx: 0,
                            flags: ZFLAG_CTRL,
                            coeff_seed: 0,
                            payload_len: 5,
                        };
                        let awire = seal_wire(&tx_key, &ahdr, &ack_p, 8, use_cloak);
                        let _ = sock.send_to(&awire, pkt.src).await;
                        continue;
                    }
                    let k = (pkt.hdr.data_k as usize).clamp(1, ZALZAL_MAX_K);
                    let dec = decoders.entry(g).or_insert_with(|| ZalzalGenDecoder::new(k, ZALZAL_SYM_LEN));
                    let solved_now = if (pkt.hdr.flags & ZFLAG_CODED) != 0 {
                        dec.push_coded(g, pkt.hdr.coeff_seed, pkt.payload)
                    } else {
                        dec.push_systematic(pkt.hdr.shard_idx as usize, pkt.payload)
                    };
                    if solved_now {
                        if let Some(shards) = dec.solve() {
                            if let Some(bytes) = unpack_generation(&shards) {
                                solved_rx.insert(g, bytes);
                            }
                        }
                        decoders.remove(&g);
                        while let Some(data) = solved_rx.remove(&next_rx_gen) {
                            if app_w.write_all(&data).await.is_err() {
                                break;
                            }
                            next_rx_gen = next_rx_gen.wrapping_add(1).max(1);
                        }
                        let mut ack_p = Vec::with_capacity(5);
                        ack_p.push(CTRL_ACK_GEN);
                        ack_p.extend_from_slice(&next_rx_gen.saturating_sub(1).to_be_bytes());
                        let ahdr = ZalzalHeader {
                            session_id: sid,
                            gen_id: 0,
                            data_k: 1,
                            shard_idx: 0,
                            flags: ZFLAG_CTRL,
                            coeff_seed: 0,
                            payload_len: 5,
                        };
                        let awire = seal_wire(&tx_key, &ahdr, &ack_p, 8, use_cloak);
                        let _ = sock.send_to(&awire, pkt.src).await;
                    }
                }
                _ = tick.tick() => {
                    if last_rx.elapsed() >= IDLE_TIMEOUT {
                        break;
                    }
                    let now = Instant::now();
                    let mut dead = false;
                    let mut any_timeout = false;
                    let rto = Duration::from_millis(rtt.rto_ms());
                    for (&gen_id, pg) in pending_tx.iter_mut() {
                        if now.duration_since(pg.last_sent) >= rto {
                            if pg.retries >= 24 {
                                dead = true;
                                break;
                            }
                            let (seed, coded) = pg.encoder.emit_coded();
                            let rhdr = ZalzalHeader {
                                session_id: sid,
                                gen_id,
                                data_k: pg.encoder.k() as u8,
                                shard_idx: (pg.encoder.k() as u8).saturating_add(pg.retries),
                                flags: ZFLAG_CODED,
                                coeff_seed: seed,
                                payload_len: coded.len() as u16,
                            };
                            let rwire = seal_wire(&tx_key, &rhdr, &coded, 16, use_cloak);
                            let target = active_peers[peer_cursor % active_peers.len()];
                            peer_cursor = peer_cursor.wrapping_add(1);
                            let _ = sock.send_to(&rwire, target).await;
                            pg.last_sent = now;
                            pg.retries += 1;
                            any_timeout = true;
                        }
                    }
                    if dead {
                        break;
                    }
                    if any_timeout {
                        rtt.on_timeout();
                    }
                    decoders.retain(|_, d| d.age() < Duration::from_secs(20));
                    if last_ka.elapsed() >= KEEPALIVE {
                        last_ka = Instant::now();
                        let mut ack_p = Vec::with_capacity(5);
                        ack_p.push(CTRL_ACK_GEN);
                        ack_p.extend_from_slice(&next_rx_gen.saturating_sub(1).to_be_bytes());
                        let ahdr = ZalzalHeader {
                            session_id: sid,
                            gen_id: 0,
                            data_k: 1,
                            shard_idx: 0,
                            flags: ZFLAG_CTRL,
                            coeff_seed: 0,
                            payload_len: 5,
                        };
                        let awire = seal_wire(&tx_key, &ahdr, &ack_p, 8, use_cloak);
                        let _ = sock.send_to(&awire, active_peers[0]).await;
                    }
                }
            }
        }
        let _ = app_w.shutdown().await;
        if let Some(cb) = on_close {
            cb();
        }
    });

    Box::new(user)
}

pub async fn connect(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    if secret.is_empty() {
        bail!("zalzal:// requires a shared carrier secret (--camo-secret)");
    }
    let lanes = parse_lanes(addr);
    if lanes.is_empty() {
        bail!("zalzal:// empty endpoint address");
    }
    let mut resolved = Vec::with_capacity(lanes.len());
    for l in &lanes {
        if let Ok(mut it) = tokio::net::lookup_host(l).await {
            if let Some(sa) = it.next() {
                resolved.push(sa);
            }
        }
    }
    if resolved.is_empty() {
        bail!("zalzal:// failed to resolve any lane from '{addr}'");
    }

    let bind_addr = if resolved[0].is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    let tx_key = dir_key(secret, b"c2s");
    let rx_key = dir_key(secret, b"s2c");
    let sid = u16::from_be_bytes(rand_bytes::<2>()).max(1);
    let use_cloak = cloak_enabled();

    let syn_hdr = ZalzalHeader {
        session_id: sid,
        gen_id: 0,
        data_k: 1,
        shard_idx: 0,
        flags: ZFLAG_CTRL,
        coeff_seed: 0,
        payload_len: 1,
    };
    let syn_wire = seal_wire(&tx_key, &syn_hdr, &[CTRL_SYN], 16, use_cloak);

    let mut recv_buf = vec![0u8; 2048];
    let established = timeout(connect_timeout, async {
        let mut retry = interval(Duration::from_millis(220));
        retry.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = retry.tick() => {
                    for &p in &resolved {
                        let _ = sock.send_to(&syn_wire, p).await;
                    }
                }
                r = sock.recv_from(&mut recv_buf) => {
                    let (n, src) = r?;
                    if let Some((hdr, pl)) = open_wire(&rx_key, &recv_buf[..n]) {
                        if hdr.session_id == sid
                            && (hdr.flags & ZFLAG_CTRL) != 0
                            && pl.first() == Some(&CTRL_SYN_ACK)
                        {
                            return Ok::<SocketAddr, anyhow::Error>(src);
                        }
                    }
                }
            }
        }
    })
    .await
    .context("zalzal handshake timeout")??;

    if !resolved.contains(&established) {
        resolved.insert(0, established);
    }

    let (tx_in, rx_in) = mpsc::channel::<InboundShard>(512);
    let sock_rd = sock.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, src)) = sock_rd.recv_from(&mut buf).await {
            if let Some((hdr, payload)) = open_wire(&rx_key, &buf[..n]) {
                if hdr.session_id == sid {
                    if tx_in
                        .send(InboundShard { hdr, payload, src })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    Ok(spawn_zalzal_session(
        sid, tx_key, sock, resolved, rx_in, None,
    ))
}

pub struct ZalzalCarrierListener {
    rx_accept: mpsc::Receiver<(BoxRw, SocketAddr)>,
}

impl ZalzalCarrierListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>) -> Result<Self> {
        let sock = Arc::new(UdpSocket::bind(listen_addr).await?);
        let rx_key = dir_key(&secret, b"c2s");
        let tx_key = dir_key(&secret, b"s2c");
        let use_cloak = cloak_enabled();
        let (tx_accept, rx_accept) = mpsc::channel::<(BoxRw, SocketAddr)>(64);
        let sessions: Arc<StdMutex<HashMap<u16, (IpAddr, mpsc::Sender<InboundShard>)>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        let sock_loop = sock.clone();
        let sess_loop = sessions.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, src)) = sock_loop.recv_from(&mut buf).await {
                let Some((hdr, payload)) = open_wire(&rx_key, &buf[..n]) else {
                    continue;
                };
                let sid = hdr.session_id;
                let existing = {
                    let g = sess_loop.lock().unwrap_or_else(|e| e.into_inner());
                    g.get(&sid).map(|(_, tx)| tx.clone())
                };
                if let Some(tx) = existing {
                    if (hdr.flags & ZFLAG_CTRL) != 0 && payload.first() == Some(&CTRL_SYN) {
                        let ack_hdr = ZalzalHeader {
                            session_id: sid,
                            gen_id: 0,
                            data_k: 1,
                            shard_idx: 0,
                            flags: ZFLAG_CTRL,
                            coeff_seed: 0,
                            payload_len: 1,
                        };
                        let w = seal_wire(&tx_key, &ack_hdr, &[CTRL_SYN_ACK], 16, use_cloak);
                        let _ = sock_loop.send_to(&w, src).await;
                    } else {
                        let _ = tx.try_send(InboundShard { hdr, payload, src });
                    }
                    continue;
                }
                if (hdr.flags & ZFLAG_CTRL) == 0 || payload.first() != Some(&CTRL_SYN) {
                    continue;
                }
                {
                    let g = sess_loop.lock().unwrap_or_else(|e| e.into_inner());
                    if g.len() >= MAX_SESSIONS {
                        continue;
                    }
                    if g.values().filter(|(ip, _)| *ip == src.ip()).count() >= MAX_SESSIONS_PER_IP {
                        continue;
                    }
                }
                let ack_hdr = ZalzalHeader {
                    session_id: sid,
                    gen_id: 0,
                    data_k: 1,
                    shard_idx: 0,
                    flags: ZFLAG_CTRL,
                    coeff_seed: 0,
                    payload_len: 1,
                };
                let w = seal_wire(&tx_key, &ack_hdr, &[CTRL_SYN_ACK], 16, use_cloak);
                let _ = sock_loop.send_to(&w, src).await;

                let (tx_in, rx_in) = mpsc::channel::<InboundShard>(512);
                {
                    let mut g = sess_loop.lock().unwrap_or_else(|e| e.into_inner());
                    g.insert(sid, (src.ip(), tx_in));
                }
                let cleanup_map = sess_loop.clone();
                let stream = spawn_zalzal_session(
                    sid,
                    tx_key,
                    sock_loop.clone(),
                    vec![src],
                    rx_in,
                    Some(Box::new(move || {
                        let mut g = cleanup_map.lock().unwrap_or_else(|e| e.into_inner());
                        g.remove(&sid);
                    })),
                );
                if tx_accept.send((stream, src)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self { rx_accept })
    }

    pub async fn accept(&mut self) -> Option<(BoxRw, SocketAddr)> {
        self.rx_accept.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_mul_and_inv_identities_hold_for_all_nonzero() {
        for a in 1u8..=255 {
            let inv = gf_inv(a);
            assert_eq!(gf_mul(a, inv), 1, "a={a} inv={inv}");
        }
        assert_eq!(gf_inv(0), 0);
    }

    #[test]
    fn rlnc_recovers_generation_from_pure_coded_shards_under_heavy_loss() {
        let k = 6usize;
        let sym_len = 64usize;
        let orig: Vec<Vec<u8>> = (0..k)
            .map(|i| {
                (0..sym_len)
                    .map(|j| ((i * 37 + j * 13 + 7) & 0xFF) as u8)
                    .collect()
            })
            .collect();
        let mut enc = ZalzalGenEncoder::new(42, orig.clone(), sym_len);
        let mut dec = ZalzalGenDecoder::new(k, sym_len);
        let mut emitted = 0usize;
        while !dec.is_complete() && emitted < 24 {
            let (seed, coded) = enc.emit_coded();
            emitted += 1;
            if emitted % 2 == 0 {
                dec.push_coded(42, seed, coded);
            }
        }
        assert!(dec.is_complete());
        assert_eq!(dec.solve().expect("solve"), orig);
    }

    #[test]
    fn wire_cloaked_frame_passes_entropy_guard_and_rejects_tampering() {
        let key = b"zalzal-v40-master-secret";
        let hdr = ZalzalHeader {
            session_id: 9,
            gen_id: 1001,
            data_k: 4,
            shard_idx: 2,
            flags: ZFLAG_CODED,
            coeff_seed: 17,
            payload_len: 512,
        };
        let payload: Vec<u8> = (0..512).map(|i| (i * 73) as u8).collect();
        let cloaked = seal_wire(key, &hdr, &payload, 16, true);
        let report = entropy_guard::analyze(&cloaked);
        assert_eq!(
            report.verdict,
            entropy_guard::Verdict::Exempt,
            "{}",
            report.explain()
        );
        let (got_hdr, got_pl) = open_wire(key, &cloaked).expect("open cloaked");
        assert_eq!(got_hdr.session_id, hdr.session_id);
        assert_eq!(got_hdr.gen_id, hdr.gen_id);
        assert_eq!(got_pl, payload);
        let mut bad = cloaked.clone();
        bad[ZALZAL_CLOAK_PREFIX_LEN + 10] ^= 0x01;
        assert!(open_wire(key, &bad).is_none());
    }

    #[test]
    fn scheduler_sprays_repair_across_orthogonal_lanes() {
        let mut sched = EntangledScheduler::new(vec![
            LaneWeight::new(LaneFamily::UdpQuicCloak, 45.0, 0.70),
            LaneWeight::new(LaneFamily::TcpCamo, 65.0, 0.98),
        ]);
        assert_eq!(sched.pick_lane(false), Some(LaneFamily::TcpCamo));
        let r1 = sched.pick_lane(true);
        let r2 = sched.pick_lane(true);
        assert_ne!(r1, r2);
        assert!(sched.recommended_extra_shards(4) >= 1);
    }
}
