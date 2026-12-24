//! SBS-X (Slotted Burst Side-by-Side eXtreme) Radio & Hostile-Network Carrier (`sbsx://`).
//!
//! Combines six proven mechanisms into one zero-extra-dependency transport:
//!   1. Hardware-independent framing: standard 14B zero-fingerprint wire header + compact 8B RF
//!      header + KISS framing (`encode_kiss` / `decode_kiss`) for SSB/LoRa/SDR serial modems.
//!   2. Systematic Cauchy Reed-Solomon FEC over GF(2^8): recovers ANY up to `M` lost shards
//!      within a `(K, M)` burst in 0-RTT (plus fast XOR path when `M == 1`).
//!   3. Side-by-Side multi-carrier dispatch (`sbsx://PRIMARY:PORT+SECONDARY:PORT`): supports
//!      `CrossPathParity` (data on primary, FEC parity on secondary), `DuplicateCritical`,
//!      and automatic dual-path retransmission failover when primary drops a burst.
//!   4. Zero fixed bytes on wire: 4B random `wire_salt`, O(1) `session_id` unmask via
//!      HMAC-SHA256(psk, salt), SHA256-CTR payload encryption, random length padding,
//!      preflight junk bursts, 256-burst sliding anti-replay window, and Encrypt-then-MAC.
//!   5. Noise-tolerant pacing (`RadioPaceController`) + online `(K, M, MTU)` EWMA learning +
//!      real-time Intelligence Hints bridge from `recovery.rs` / `intelligence.rs` / `live_ops.rs`
//!      + 4 MiB kernel UDP buffer tuning via `socket2`.
//!   6. Half-duplex `TURN_GRANT` store-and-forward queue (`HalfDuplexTurnQueue`) for RF links
//!      plus Zero-RTT session roaming across NAT/port/carrier changes and NAT keepalive pings.

use crate::stats;
use crate::transport_engine::{BenchmarkSample, CarrierKind, TransportRegistry};
use crate::util::{ct_eq, now_unix, rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering::Relaxed};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, sleep, timeout};

pub const SBSX_STD_HDR_LEN: usize = 14;
pub const SBSX_RF_HDR_LEN: usize = 8;
pub const SBSX_TAG_LEN: usize = 16;
pub const SBSX_RF_TAG_LEN: usize = 8;
pub const MAX_SBSX_PAYLOAD: usize = 1120;
// Per-IP session cap: 256, matching the UDP carrier. 32 was below one
// Entry pool's legitimate carrier count behind a single NAT IP, so a
// preferred SBS-X member silently dropped SYNs once the pool grew.
const MAX_SBSX_SESSIONS_PER_IP: usize = 256;
const MAX_REASM_BURSTS: usize = 256;
const MAX_REORDER_BURSTS: usize = 256;
const IDLE_TIMEOUT: Duration = Duration::from_secs(75);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const RETX_TICK: Duration = Duration::from_millis(40);
const BURST_FLUSH_MAX_WAIT: Duration = Duration::from_millis(10);
const BURST_MASK: u32 = 0x00FF_FFFF;
const UDP_SOCK_BUF_BYTES: usize = 4 * 1024 * 1024;

pub mod flags {
    pub const IS_PARITY: u8 = 1 << 0;
    pub const IS_CTRL: u8 = 1 << 1;
    pub const TURN_GRANT: u8 = 1 << 2;
    pub const ROAM_MIGRATE: u8 = 1 << 3;
    pub const SPLIT_UPLINK: u8 = 1 << 4;
    pub const HAS_PAD: u8 = 1 << 5;
    pub const SYN: u8 = 1 << 6;
    pub const FIN_OR_ACK: u8 = 1 << 7;
}

/// Control frame opcodes carried inside `flags::IS_CTRL` payloads.
const CTRL_SYN: u8 = 0x01;
const CTRL_SYN_ACK: u8 = 0x02;
const CTRL_ACK_BMP: u8 = 0x03;
const CTRL_FIN: u8 = 0x04;
const CTRL_PING: u8 = 0x05;

/// 24-bit modular burst ordering helpers (wraparound-safe past 16.7M bursts).
#[inline]
fn next_burst_id(id: u32) -> u32 {
    let n = id.wrapping_add(1) & BURST_MASK;
    if n == 0 {
        1
    } else {
        n
    }
}

/// Signed distance `(a - b)` in 24-bit modular arithmetic, range `[-2^23, 2^23 - 1]`.
#[inline]
fn burst_diff(a: u32, b: u32) -> i32 {
    let d = (a.wrapping_sub(b)) & BURST_MASK;
    if d >= 0x0080_0000 {
        (d as i32) - 0x0100_0000
    } else {
        d as i32
    }
}

/// Tune UDP socket send/receive kernel buffers to avoid drops during high-rate FEC bursts.
fn tune_udp_socket(sock: &UdpSocket) {
    let sref = socket2::SockRef::from(sock);
    let _ = sref.set_recv_buffer_size(UDP_SOCK_BUF_BYTES);
    let _ = sref.set_send_buffer_size(UDP_SOCK_BUF_BYTES);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbsxProfile {
    WispBrutal,
    HostileStealth,
    RfHalfDuplex,
    BlackoutHybrid,
}

impl SbsxProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WispBrutal => "wisp",
            Self::HostileStealth => "stealth",
            Self::RfHalfDuplex => "rf",
            Self::BlackoutHybrid => "blackout",
        }
    }

    pub fn to_code(self) -> u8 {
        match self {
            Self::WispBrutal => 0,
            Self::HostileStealth => 1,
            Self::RfHalfDuplex => 2,
            Self::BlackoutHybrid => 3,
        }
    }

    pub fn from_code(c: u8) -> Self {
        match c {
            1 => Self::HostileStealth,
            2 => Self::RfHalfDuplex,
            3 => Self::BlackoutHybrid,
            _ => Self::WispBrutal,
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "stealth" | "hostile" => Self::HostileStealth,
            "rf" | "ssb" | "lora" => Self::RfHalfDuplex,
            "blackout" | "hybrid" => Self::BlackoutHybrid,
            _ => Self::WispBrutal,
        }
    }

    pub fn from_env() -> Self {
        let raw = std::env::var("PEYVAND_SBSX_PROFILE").unwrap_or_default();
        if raw.trim().is_empty() {
            let hinted = INTEL_HINT_PROFILE.load(Relaxed);
            if hinted <= 3 {
                return Self::from_code(hinted);
            }
            return Self::WispBrutal;
        }
        Self::parse(&raw)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchPolicy {
    SinglePrimary,
    DuplicateCritical,
    CrossPathParity,
}

impl DispatchPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SinglePrimary => "single",
            Self::DuplicateCritical => "duplicate",
            Self::CrossPathParity => "parity",
        }
    }

    pub fn from_env(default_policy: Self) -> Self {
        match std::env::var("PEYVAND_SBSX_POLICY")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "single" => Self::SinglePrimary,
            "duplicate" | "dup" => Self::DuplicateCritical,
            "parity" | "cross" | "striped" => Self::CrossPathParity,
            _ => default_policy,
        }
    }
}

// =============================================================================================
// 0. Live Intelligence & Learning Bridge (lock-free atomic hints to all active SBS-X sessions)
// =============================================================================================

static INTEL_HINT_LOSS_PM: AtomicU64 = AtomicU64::new(0);
static INTEL_HINT_RTT_MS: AtomicU64 = AtomicU64::new(0);
static INTEL_HINT_PRESSURE_MILLI: AtomicU64 = AtomicU64::new(0);
/// 0..=3 => SbsxProfile code, 255 => unset
static INTEL_HINT_PROFILE: AtomicU8 = AtomicU8::new(255);
/// How many calmer profile recommendations in a row were seen (see `profile_hysteresis`).
static INTEL_RELAX_STREAK: AtomicU8 = AtomicU8::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbsxIntelligenceHints {
    pub loss_per_mille: u16,
    pub rtt_ms: u32,
    pub censor_pressure_milli: u16,
    pub recommended_profile: SbsxProfile,
}

/// Pushes live network intelligence into all running SBS-X sessions without restarting them.
pub fn update_intelligence_hints(loss_pm: u16, rtt_ms: f64, censor_pressure: f64) {
    let p_milli = (censor_pressure.clamp(0.0, 1.0) * 1000.0).round() as u64;
    let rtt_u = rtt_ms.clamp(0.0, 60_000.0).round() as u64;
    INTEL_HINT_LOSS_PM.store(loss_pm as u64, Relaxed);
    INTEL_HINT_RTT_MS.store(rtt_u, Relaxed);
    INTEL_HINT_PRESSURE_MILLI.store(p_milli, Relaxed);

    let prof = if p_milli >= 750 && loss_pm >= 60 {
        SbsxProfile::BlackoutHybrid
    } else if p_milli >= 600 {
        SbsxProfile::HostileStealth
    } else if rtt_u >= 450 && loss_pm >= 80 {
        SbsxProfile::RfHalfDuplex
    } else {
        SbsxProfile::WispBrutal
    };
    // Anti-flap: getting more hostile is applied at once, relaxing needs several calm updates.
    let (code, streak) = profile_hysteresis(
        INTEL_HINT_PROFILE.load(Relaxed),
        prof.to_code(),
        INTEL_RELAX_STREAK.load(Relaxed),
    );
    INTEL_RELAX_STREAK.store(streak, Relaxed);
    INTEL_HINT_PROFILE.store(code, Relaxed);
    stats::SBSX_PROFILE_ACTIVE.store(code as i64, Relaxed);
}

/// Consecutive calmer recommendations needed before the published profile relaxes.
pub const RELAX_AFTER_UPDATES: u8 = 4;

/// 0 = calm (wisp) < 1 = poor link (rf) < 2 = censor pressure (stealth) < 3 = blackout.
fn profile_severity(code: u8) -> u8 {
    match code {
        2 => 1,
        1 => 2,
        3 => 3,
        _ => 0,
    }
}

/// Decides which profile code to publish. `current` is the published code (anything above 3 =
/// nothing published yet), `candidate` the fresh recommendation, `relax_streak` how many calmer
/// recommendations in a row were already seen. Returns `(code to publish, new streak)`.
/// Escalating (or switching sideways) is immediate: during a censorship event every second
/// counts. Relaxing waits for `RELAX_AFTER_UPDATES` in a row, so one lucky sample does not drop
/// the stealth/blackout settings in the middle of an attack (the old code flapped on every update).
pub fn profile_hysteresis(current: u8, candidate: u8, relax_streak: u8) -> (u8, u8) {
    if current > 3 || candidate == current {
        return (candidate, 0);
    }
    if profile_severity(candidate) >= profile_severity(current) {
        return (candidate, 0);
    }
    let streak = relax_streak.saturating_add(1);
    if streak >= RELAX_AFTER_UPDATES {
        (candidate, 0)
    } else {
        (current, streak)
    }
}

pub fn current_intelligence_hints() -> SbsxIntelligenceHints {
    let loss_pm = INTEL_HINT_LOSS_PM.load(Relaxed).min(1000) as u16;
    let rtt_ms = INTEL_HINT_RTT_MS.load(Relaxed).min(60_000) as u32;
    let p_milli = INTEL_HINT_PRESSURE_MILLI.load(Relaxed).min(1000) as u16;
    let code = INTEL_HINT_PROFILE.load(Relaxed);
    let recommended_profile = if code <= 3 {
        SbsxProfile::from_code(code)
    } else {
        SbsxProfile::WispBrutal
    };
    SbsxIntelligenceHints {
        loss_per_mille: loss_pm,
        rtt_ms,
        censor_pressure_milli: p_milli,
        recommended_profile,
    }
}

/// Online per-peer learned parameters so new SBS-X sessions start tuned for this radio/path.
#[derive(Debug, Clone, Copy)]
pub struct LearnedLinkProfile {
    pub data_k: u8,
    pub parity_m: u8,
    pub mtu: usize,
    pub ewma_rtt_ms: f32,
    pub ewma_reward: f32,
    pub samples: u32,
}

fn learned_store() -> &'static StdMutex<HashMap<String, LearnedLinkProfile>> {
    static STORE: std::sync::OnceLock<StdMutex<HashMap<String, LearnedLinkProfile>>> =
        std::sync::OnceLock::new();
    STORE.get_or_init(|| StdMutex::new(HashMap::new()))
}

pub fn load_learned_profile(peer_key: &str) -> Option<LearnedLinkProfile> {
    learned_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(peer_key)
        .copied()
}

pub fn update_learned_profile(
    peer_key: &str,
    data_k: u8,
    parity_m: u8,
    mtu: usize,
    rtt_ms: f32,
    retx_rate: f32,
) {
    let efficiency = (data_k as f32 / (data_k as f32 + parity_m as f32).max(1.0)).clamp(0.2, 1.0);
    let reliability = (1.0 - retx_rate.clamp(0.0, 1.0)).max(0.0);
    let reward = efficiency * reliability;

    let mut g = learned_store().lock().unwrap_or_else(|e| e.into_inner());
    if g.len() >= 128 && !g.contains_key(peer_key) {
        g.clear();
    }
    let e = g.entry(peer_key.to_string()).or_insert(LearnedLinkProfile {
        data_k,
        parity_m,
        mtu,
        ewma_rtt_ms: rtt_ms.max(1.0),
        ewma_reward: reward,
        samples: 0,
    });
    e.samples = e.samples.saturating_add(1);
    e.ewma_rtt_ms += 0.2 * (rtt_ms.max(1.0) - e.ewma_rtt_ms);
    if reward >= e.ewma_reward * 0.92 || e.samples <= 3 {
        e.data_k = data_k;
        e.parity_m = parity_m;
        e.mtu = mtu;
    }
    e.ewma_reward += 0.2 * (reward - e.ewma_reward);
}

// =============================================================================================
// 1. GF(2^8) Systematic Cauchy Reed-Solomon Erasure Codec (poly 0x11D)
// =============================================================================================

#[derive(Clone)]
struct Gf256 {
    exp: [u8; 512],
    log: [u8; 256],
    /// Precomputed 64 KiB multiplication table for branchless single-lookup RS-FEC inner loops.
    mul_table: Box<[[u8; 256]; 256]>,
}

impl Gf256 {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        let mut mul_table = Box::new([[0u8; 256]; 256]);
        for a in 1..256 {
            let la = log[a] as usize;
            for b in 1..256 {
                mul_table[a][b] = exp[la + log[b] as usize];
            }
        }
        Self {
            exp,
            log,
            mul_table,
        }
    }

    #[inline]
    fn mul(&self, a: u8, b: u8) -> u8 {
        self.mul_table[a as usize][b as usize]
    }

    #[inline]
    fn inv(&self, a: u8) -> u8 {
        debug_assert!(a != 0);
        self.exp[255 - self.log[a as usize] as usize]
    }

    /// Branchless single-lookup fused multiply-accumulate: `dst[i] ^= mul(coeff, src[i])`.
    #[inline]
    fn mul_add_slice(&self, dst: &mut [u8], src: &[u8], coeff: u8) {
        if coeff == 0 {
            return;
        }
        if coeff == 1 {
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d ^= s;
            }
            return;
        }
        let row = &self.mul_table[coeff as usize];
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= row[s as usize];
        }
    }
}

fn gf() -> &'static Gf256 {
    static GF: std::sync::OnceLock<Gf256> = std::sync::OnceLock::new();
    GF.get_or_init(Gf256::new)
}

/// Pure-Rust systematic Cauchy Reed-Solomon codec supporting up to K<=15, M<=15.
pub struct CauchyRsCodec;

impl CauchyRsCodec {
    #[inline]
    fn cauchy_entry(r: usize, c: usize, m: usize) -> u8 {
        // Distinct points x_r = r (0..m), y_c = m + c (m..m+k) -> x_r ^ y_c != 0 always.
        let denom = (r as u8) ^ ((m + c) as u8);
        gf().inv(denom)
    }

    /// Generates `parity_m` parity shards for `data_shards` (all padded to max shard length).
    pub fn encode_parity(data_shards: &[Vec<u8>], parity_m: usize) -> Vec<Vec<u8>> {
        let k = data_shards.len();
        if k == 0 || parity_m == 0 {
            return Vec::new();
        }
        let max_len = data_shards.iter().map(|s| s.len()).max().unwrap_or(0);
        if max_len == 0 {
            return vec![Vec::new(); parity_m];
        }

        // Fast XOR path for M == 1
        if parity_m == 1 {
            let mut p = vec![0u8; max_len];
            for s in data_shards {
                for (d, &b) in p.iter_mut().zip(s.iter()) {
                    *d ^= b;
                }
            }
            return vec![p];
        }

        let field = gf();
        let mut out = vec![vec![0u8; max_len]; parity_m];
        for (r, parity_row) in out.iter_mut().enumerate() {
            for (c, data_row) in data_shards.iter().enumerate() {
                let coeff = Self::cauchy_entry(r, c, parity_m);
                field.mul_add_slice(parity_row, data_row, coeff);
            }
        }
        out
    }

    /// Recovers all `data_k` data shards in-place given at least `data_k` present shards
    /// out of `data_k + parity_m`.
    pub fn recover(shards: &mut [Option<Vec<u8>>], data_k: usize, parity_m: usize) -> Result<()> {
        if data_k == 0 || shards.len() < data_k + parity_m {
            bail!("sbsx fec: invalid shard array dimensions");
        }
        if (0..data_k).all(|i| shards[i].is_some()) {
            return Ok(());
        }

        let present: Vec<usize> = shards
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|_| i))
            .take(data_k)
            .collect();
        if present.len() < data_k {
            bail!(
                "sbsx fec: insufficient shards ({}/{})",
                present.len(),
                data_k
            );
        }

        let shard_len = present
            .iter()
            .filter_map(|&i| shards[i].as_ref().map(|v| v.len()))
            .max()
            .unwrap_or(0);

        // Fast XOR path when M == 1 and exactly one data shard is missing
        if parity_m == 1 && shards[data_k].is_some() {
            let missing: Vec<usize> = (0..data_k).filter(|&i| shards[i].is_none()).collect();
            if missing.len() == 1 {
                let mut rec = shards[data_k].as_ref().unwrap().clone();
                rec.resize(shard_len, 0);
                for i in 0..data_k {
                    if let Some(s) = shards[i].as_ref() {
                        for (d, &b) in rec.iter_mut().zip(s.iter()) {
                            *d ^= b;
                        }
                    }
                }
                shards[missing[0]] = Some(rec);
                return Ok(());
            }
        }

        let field = gf();
        let mut mat = vec![vec![0u8; 2 * data_k]; data_k];
        for (row_idx, &shard_idx) in present.iter().enumerate() {
            if shard_idx < data_k {
                mat[row_idx][shard_idx] = 1;
            } else {
                let p_row = shard_idx - data_k;
                for c in 0..data_k {
                    mat[row_idx][c] = Self::cauchy_entry(p_row, c, parity_m);
                }
            }
            mat[row_idx][data_k + row_idx] = 1;
        }

        // Gauss-Jordan inversion over GF(2^8)
        for col in 0..data_k {
            let mut pivot = col;
            while pivot < data_k && mat[pivot][col] == 0 {
                pivot += 1;
            }
            if pivot == data_k {
                bail!("sbsx fec: singular decoding matrix");
            }
            if pivot != col {
                mat.swap(col, pivot);
            }
            let inv_p = field.inv(mat[col][col]);
            for j in col..(2 * data_k) {
                mat[col][j] = field.mul(mat[col][j], inv_p);
            }
            for r in 0..data_k {
                if r != col && mat[r][col] != 0 {
                    let factor = mat[r][col];
                    for j in col..(2 * data_k) {
                        let v = field.mul(factor, mat[col][j]);
                        mat[r][j] ^= v;
                    }
                }
            }
        }

        let present_slices: Vec<Vec<u8>> = present
            .iter()
            .map(|&idx| {
                let mut v = shards[idx].as_ref().unwrap().clone();
                v.resize(shard_len, 0);
                v
            })
            .collect();

        for data_idx in 0..data_k {
            if shards[data_idx].is_some() {
                continue;
            }
            let mut rec = vec![0u8; shard_len];
            for (r, src) in present_slices.iter().enumerate() {
                let coeff = mat[data_idx][data_k + r];
                field.mul_add_slice(&mut rec, src, coeff);
            }
            shards[data_idx] = Some(rec);
        }
        Ok(())
    }
}

// =============================================================================================
// 2. Zero-Fingerprint Wire Framing + Stream Cipher + Encrypt-then-MAC + Anti-Replay
// =============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbsxHeader {
    pub wire_salt: [u8; 4],
    pub session_id: u16,
    pub burst_id: u32, // 24-bit effective
    pub shard_idx: u8,
    pub data_k: u8,   // 1..=15
    pub parity_m: u8, // 0..=15
    pub flags: u8,
    pub payload_len: u16,
}

/// Anti-replay window size in bursts. It was 64, only 16 above the sender's in-flight cap (48); a
/// larger in-flight cap or a long reorder on a high-RTT radio link would have made a legitimate
/// late burst look like a replay. 256 leaves a wide safety margin for 32 bytes of state.
pub const REPLAY_WINDOW_BURSTS: u32 = 256;

/// 256-burst wraparound-safe sliding anti-replay window per session.
/// Bit `i` of the bitmap means "burst `highest_burst - i` was delivered".
#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    highest_burst: u32,
    bitmap: [u64; 4],
}

fn bm_shl(bm: &mut [u64; 4], shift: u32) {
    if shift >= REPLAY_WINDOW_BURSTS {
        *bm = [0; 4];
        return;
    }
    let (w, b) = ((shift / 64) as usize, shift % 64);
    let old = *bm;
    *bm = [0; 4];
    for i in w..4 {
        let src = i - w;
        let mut v = old[src] << b;
        if b > 0 && src > 0 {
            v |= old[src - 1] >> (64 - b);
        }
        bm[i] = v;
    }
}

#[inline]
fn bm_get(bm: &[u64; 4], i: u32) -> bool {
    (bm[(i / 64) as usize] >> (i % 64)) & 1 == 1
}

#[inline]
fn bm_set(bm: &mut [u64; 4], i: u32) {
    bm[(i / 64) as usize] |= 1u64 << (i % 64);
}

impl ReplayWindow {
    /// Marks a completed burst as delivered; returns `false` if already delivered (replay).
    pub fn mark_delivered(&mut self, burst_id: u32) -> bool {
        if burst_id == 0 {
            return true;
        }
        if self.highest_burst == 0 {
            self.highest_burst = burst_id;
            self.bitmap = [1, 0, 0, 0];
            return true;
        }
        let d = burst_diff(burst_id, self.highest_burst);
        if d > 0 {
            bm_shl(&mut self.bitmap, d as u32);
            bm_set(&mut self.bitmap, 0);
            self.highest_burst = burst_id;
            true
        } else {
            let back = (-d) as u32;
            if back >= REPLAY_WINDOW_BURSTS || bm_get(&self.bitmap, back) {
                return false;
            }
            bm_set(&mut self.bitmap, back);
            true
        }
    }

    pub fn is_already_delivered(&self, burst_id: u32) -> bool {
        if self.highest_burst == 0 || burst_id == 0 {
            return false;
        }
        let d = burst_diff(burst_id, self.highest_burst);
        if d > 0 {
            return false;
        }
        let back = (-d) as u32;
        back >= REPLAY_WINDOW_BURSTS || bm_get(&self.bitmap, back)
    }
}

fn hmac_block(key: &[u8], domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(domain);
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn derive_sid_mask(key: &[u8], salt: &[u8; 4]) -> [u8; 2] {
    let d = hmac_block(key, b"peyvand/sbsx/sid/v1", &[salt]);
    [d[0], d[1]]
}

fn derive_meta_mask(key: &[u8], salt: &[u8; 4], sid: u16) -> [u8; 8] {
    let d = hmac_block(key, b"peyvand/sbsx/meta/v1", &[salt, &sid.to_be_bytes()]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

/// SHA256-CTR keystream XOR (Encrypt-then-MAC provides IND-CPA + INT-CTXT with zero new crates).
fn xor_keystream(
    key: &[u8],
    salt: &[u8; 4],
    sid: u16,
    burst_id: u32,
    shard_idx: u8,
    buf: &mut [u8],
) {
    let seed = hmac_block(
        key,
        b"peyvand/sbsx/enc/v1",
        &[
            salt,
            &sid.to_be_bytes(),
            &burst_id.to_be_bytes(),
            &[shard_idx],
        ],
    );
    let mut ctr: u32 = 0;
    for chunk in buf.chunks_mut(32) {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(ctr.to_be_bytes());
        let block = h.finalize();
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= *k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// Encodes an SBS-X standard frame with zero static bytes on wire and optional random padding.
pub fn seal_frame(key: &[u8], hdr: &SbsxHeader, plaintext: &[u8], pad_max: usize) -> Vec<u8> {
    let mut pad_len = 0usize;
    if pad_max > 0 && (hdr.flags & flags::HAS_PAD != 0) {
        let r = rand_bytes::<1>()[0] as usize;
        pad_len = r % (pad_max + 1);
    }

    let sid_mask = derive_sid_mask(key, &hdr.wire_salt);
    let meta_mask = derive_meta_mask(key, &hdr.wire_salt, hdr.session_id);

    let mut out = Vec::with_capacity(SBSX_STD_HDR_LEN + plaintext.len() + pad_len + SBSX_TAG_LEN);
    out.extend_from_slice(&hdr.wire_salt);
    let sid_b = hdr.session_id.to_be_bytes();
    out.push(sid_b[0] ^ sid_mask[0]);
    out.push(sid_b[1] ^ sid_mask[1]);

    let plen = plaintext.len() as u16;
    let mut meta = [0u8; 8];
    meta[0] = ((hdr.burst_id >> 16) & 0xFF) as u8;
    meta[1] = ((hdr.burst_id >> 8) & 0xFF) as u8;
    meta[2] = (hdr.burst_id & 0xFF) as u8;
    meta[3] = hdr.shard_idx;
    meta[4] = ((hdr.data_k & 0x0F) << 4) | (hdr.parity_m & 0x0F);
    meta[5] = hdr.flags;
    meta[6..8].copy_from_slice(&plen.to_be_bytes());
    for i in 0..8 {
        out.push(meta[i] ^ meta_mask[i]);
    }

    let body_start = out.len();
    out.extend_from_slice(plaintext);
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        let _ = getrandom::getrandom(&mut pad);
        out.extend_from_slice(&pad);
    }
    xor_keystream(
        key,
        &hdr.wire_salt,
        hdr.session_id,
        hdr.burst_id,
        hdr.shard_idx,
        &mut out[body_start..],
    );

    let full_tag = hmac_block(key, b"peyvand/sbsx/mac/v1", &[&out]);
    out.extend_from_slice(&full_tag[..SBSX_TAG_LEN]);
    out
}

/// Verifies MAC in constant time, unmasks header in O(1), and decrypts payload (stripping padding).
pub fn open_frame(key: &[u8], raw: &[u8]) -> Option<(SbsxHeader, Vec<u8>)> {
    if raw.len() < SBSX_STD_HDR_LEN + SBSX_TAG_LEN {
        return None;
    }
    let body_end = raw.len() - SBSX_TAG_LEN;
    let wire_body = &raw[..body_end];
    let wire_tag = &raw[body_end..];
    let expected = hmac_block(key, b"peyvand/sbsx/mac/v1", &[wire_body]);
    if !ct_eq(wire_tag, &expected[..SBSX_TAG_LEN]) {
        return None;
    }

    let wire_salt: [u8; 4] = wire_body[0..4].try_into().ok()?;
    let sid_mask = derive_sid_mask(key, &wire_salt);
    let session_id = u16::from_be_bytes([wire_body[4] ^ sid_mask[0], wire_body[5] ^ sid_mask[1]]);
    let meta_mask = derive_meta_mask(key, &wire_salt, session_id);

    let mut meta = [0u8; 8];
    for i in 0..8 {
        meta[i] = wire_body[6 + i] ^ meta_mask[i];
    }
    let burst_id = ((meta[0] as u32) << 16) | ((meta[1] as u32) << 8) | (meta[2] as u32);
    let shard_idx = meta[3];
    let data_k = (meta[4] >> 4) & 0x0F;
    let parity_m = meta[4] & 0x0F;
    let fl = meta[5];
    let payload_len = u16::from_be_bytes([meta[6], meta[7]]) as usize;

    let enc = &wire_body[SBSX_STD_HDR_LEN..];
    if payload_len > enc.len() || payload_len > MAX_SBSX_PAYLOAD + 32 {
        return None;
    }
    let mut plain = enc.to_vec();
    xor_keystream(key, &wire_salt, session_id, burst_id, shard_idx, &mut plain);
    plain.truncate(payload_len);

    Some((
        SbsxHeader {
            wire_salt,
            session_id,
            burst_id,
            shard_idx,
            data_k,
            parity_m,
            flags: fl,
            payload_len: payload_len as u16,
        },
        plain,
    ))
}

const SBSX_CLOAK_PREFIX_LEN: usize = 12;

fn sbsx_cloak_enabled() -> bool {
    matches!(
        std::env::var("PEYVAND_SBSX_CLOAK")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "on" | "true" | "yes"
    )
}

/// `seal_frame` followed by MORPH size shaping and optional `entropy_guard` printable cover
/// prefix (`PEYVAND_SBSX_CLOAK=on`) to exempt first-flight datagrams from entropy firewalls.
pub fn seal_wire(key: &[u8], hdr: &SbsxHeader, plaintext: &[u8], pad_max: usize) -> Vec<u8> {
    let morphed = crate::morph::wrap_frame(key, seal_frame(key, hdr, plaintext, pad_max));
    if sbsx_cloak_enabled() {
        let salt_u64 =
            ((hdr.session_id as u64) << 32) ^ (hdr.burst_id as u64) ^ (hdr.shard_idx as u64);
        crate::entropy_guard::with_cover_prefix(key, salt_u64, SBSX_CLOAK_PREFIX_LEN, &morphed)
    } else {
        morphed
    }
}

/// Which form the last successfully opened datagram had. A peer that morphs keeps morphing, so
/// the common case needs one MAC check instead of a failed plain attempt followed by the real one.
static LAST_OPEN_WAS_MORPH: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// `open_frame` that also understands MORPH datagrams. Both forms are always accepted, whatever
/// this side's own `PEYVAND_MORPH` is, so either side can be upgraded or switched on first; only
/// the order of the two attempts follows what worked last (a heuristic, never a correctness issue).
/// Per-session `open_wire` variant avoiding global hint contention on multi-client Exits
/// where some peers enable MORPH and others send plain SBS-X frames.
pub fn open_wire_with_hint(
    key: &[u8],
    raw: &[u8],
    morph_hint: &mut bool,
) -> Option<(SbsxHeader, Vec<u8>)> {
    // Transparently unwrap optional 12-byte printable entropy-guard cover prefix if present
    if raw.len() > SBSX_CLOAK_PREFIX_LEN
        && raw[..SBSX_CLOAK_PREFIX_LEN]
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b))
    {
        let stripped = &raw[SBSX_CLOAK_PREFIX_LEN..];
        if let Some(r) = open_frame(key, stripped).or_else(|| {
            crate::morph::unwrap(key, stripped).and_then(|inner| open_frame(key, inner))
        }) {
            return Some(r);
        }
    }
    if *morph_hint {
        if let Some(r) = crate::morph::unwrap(key, raw).and_then(|inner| open_frame(key, inner)) {
            return Some(r);
        }
        let r = open_frame(key, raw)?;
        *morph_hint = false;
        return Some(r);
    }
    if let Some(r) = open_frame(key, raw) {
        return Some(r);
    }
    let r = crate::morph::unwrap(key, raw).and_then(|inner| open_frame(key, inner))?;
    *morph_hint = true;
    Some(r)
}

pub fn open_wire(key: &[u8], raw: &[u8]) -> Option<(SbsxHeader, Vec<u8>)> {
    let mut hint = LAST_OPEN_WAS_MORPH.load(Relaxed);
    let r = open_wire_with_hint(key, raw, &mut hint)?;
    LAST_OPEN_WAS_MORPH.store(hint, Relaxed);
    Some(r)
}

// =============================================================================================
// 3. Compact 8-byte RF Frame + KISS Serial Framer (SSB / LoRa RNode / SDR Modems)
// =============================================================================================

const KISS_FEND: u8 = 0xC0;
const KISS_FESC: u8 = 0xDB;
const KISS_TFEND: u8 = 0xDC;
const KISS_TFESC: u8 = 0xDD;

/// Encodes a compact 8B-header + 8B-tag RF frame suitable for 64..220B radio links.
pub fn seal_rf_frame(
    key: &[u8],
    session_id_low: u8,
    burst_id_low: u16,
    shard_idx: u8,
    data_k: u8,
    parity_m: u8,
    rf_flags_3b: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if plaintext.len() > 255 {
        bail!("sbsx rf frame payload exceeds 255 bytes");
    }
    let salt2 = rand_bytes::<2>();
    let salt4 = [salt2[0], salt2[1], 0xA5, 0x5A];
    let mask = hmac_block(key, b"peyvand/sbsx/rf/v1", &[&salt2]);

    let mut out = Vec::with_capacity(SBSX_RF_HDR_LEN + plaintext.len() + SBSX_RF_TAG_LEN);
    out.extend_from_slice(&salt2);
    let b = burst_id_low.to_be_bytes();
    let hdr_plain = [
        session_id_low,
        b[0],
        b[1],
        ((shard_idx & 0x1F) << 3) | (rf_flags_3b & 0x07),
        ((data_k & 0x0F) << 4) | (parity_m & 0x0F),
        plaintext.len() as u8,
    ];
    for i in 0..6 {
        out.push(hdr_plain[i] ^ mask[i]);
    }
    let body_start = out.len();
    out.extend_from_slice(plaintext);
    xor_keystream(
        key,
        &salt4,
        session_id_low as u16,
        burst_id_low as u32,
        shard_idx,
        &mut out[body_start..],
    );
    let tag = hmac_block(key, b"peyvand/sbsx/rfmac/v1", &[&out]);
    out.extend_from_slice(&tag[..SBSX_RF_TAG_LEN]);
    Ok(out)
}

pub fn open_rf_frame(key: &[u8], raw: &[u8]) -> Option<(u8, u16, u8, u8, u8, u8, Vec<u8>)> {
    if raw.len() < SBSX_RF_HDR_LEN + SBSX_RF_TAG_LEN {
        return None;
    }
    let body_end = raw.len() - SBSX_RF_TAG_LEN;
    let expected = hmac_block(key, b"peyvand/sbsx/rfmac/v1", &[&raw[..body_end]]);
    if !ct_eq(&raw[body_end..], &expected[..SBSX_RF_TAG_LEN]) {
        return None;
    }
    let salt2: [u8; 2] = raw[0..2].try_into().ok()?;
    let salt4 = [salt2[0], salt2[1], 0xA5, 0x5A];
    let mask = hmac_block(key, b"peyvand/sbsx/rf/v1", &[&salt2]);
    let mut h = [0u8; 6];
    for i in 0..6 {
        h[i] = raw[2 + i] ^ mask[i];
    }
    let sid = h[0];
    let bid = u16::from_be_bytes([h[1], h[2]]);
    let shard_idx = (h[3] >> 3) & 0x1F;
    let rf_flags = h[3] & 0x07;
    let data_k = (h[4] >> 4) & 0x0F;
    let parity_m = h[4] & 0x0F;
    let plen = h[5] as usize;
    let enc = &raw[SBSX_RF_HDR_LEN..body_end];
    if plen != enc.len() {
        return None;
    }
    let mut plain = enc.to_vec();
    xor_keystream(key, &salt4, sid as u16, bid as u32, shard_idx, &mut plain);
    Some((sid, bid, shard_idx, data_k, parity_m, rf_flags, plain))
}

/// Wraps an SBS-X RF frame in KISS framing (data frame cmd=0x00) for serial/TNC/RNode modems.
pub fn encode_kiss(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.push(KISS_FEND);
    out.push(0x00);
    for &b in payload {
        match b {
            KISS_FEND => {
                out.push(KISS_FESC);
                out.push(KISS_TFEND);
            }
            KISS_FESC => {
                out.push(KISS_FESC);
                out.push(KISS_TFESC);
            }
            _ => out.push(b),
        }
    }
    out.push(KISS_FEND);
    out
}

/// Extracts complete KISS frames from an arbitrary byte stream.
pub fn decode_kiss(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let mut cur = Vec::new();
    let mut in_frame = false;
    let mut esc = false;
    for &b in stream {
        if b == KISS_FEND {
            if in_frame && cur.len() > 1 {
                frames.push(cur[1..].to_vec());
            }
            cur.clear();
            in_frame = true;
            esc = false;
            continue;
        }
        if !in_frame {
            continue;
        }
        if esc {
            match b {
                KISS_TFEND => cur.push(KISS_FEND),
                KISS_TFESC => cur.push(KISS_FESC),
                _ => cur.push(b),
            }
            esc = false;
        } else if b == KISS_FESC {
            esc = true;
        } else {
            cur.push(b);
        }
    }
    frames
}

// =============================================================================================
// 4. Noise-Tolerant Pacing Controller & Half-Duplex Store-and-Forward Queue
// =============================================================================================

#[derive(Debug, Clone)]
pub struct RadioPaceController {
    pub profile: SbsxProfile,
    pub policy: DispatchPolicy,
    pub mtu: usize,
    pub data_k: u8,
    pub parity_m: u8,
    /// Inter-burst pacing gap: 0 on clean WISP links for maximum throughput, grows only under
    /// queueing congestion or in RF/Stealth profiles.
    pub pacing_gap: Duration,
    pub min_rtt_ms: f32,
    pub ewma_rtt_ms: f32,
    pub ewma_jitter_ms: f32,
    pub junk_preflight: u8,
    pub pad_max: usize,
}

impl RadioPaceController {
    pub fn for_profile(profile: SbsxProfile) -> Self {
        let mut s = match profile {
            SbsxProfile::WispBrutal => Self {
                profile,
                policy: DispatchPolicy::CrossPathParity,
                mtu: 1024,
                data_k: 6,
                parity_m: 2,
                pacing_gap: Duration::ZERO,
                min_rtt_ms: 45.0,
                ewma_rtt_ms: 45.0,
                ewma_jitter_ms: 5.0,
                junk_preflight: 2,
                pad_max: 24,
            },
            SbsxProfile::HostileStealth => Self {
                profile,
                policy: DispatchPolicy::DuplicateCritical,
                mtu: 720,
                data_k: 5,
                parity_m: 2,
                pacing_gap: Duration::from_millis(6),
                min_rtt_ms: 60.0,
                ewma_rtt_ms: 60.0,
                ewma_jitter_ms: 8.0,
                junk_preflight: 4,
                pad_max: 64,
            },
            SbsxProfile::RfHalfDuplex => Self {
                profile,
                policy: DispatchPolicy::SinglePrimary,
                mtu: 160,
                data_k: 4,
                parity_m: 2,
                pacing_gap: Duration::from_millis(90),
                min_rtt_ms: 300.0,
                ewma_rtt_ms: 300.0,
                ewma_jitter_ms: 25.0,
                junk_preflight: 0,
                pad_max: 0,
            },
            SbsxProfile::BlackoutHybrid => Self {
                profile,
                policy: DispatchPolicy::CrossPathParity,
                mtu: 600,
                data_k: 4,
                parity_m: 3,
                pacing_gap: Duration::from_millis(10),
                min_rtt_ms: 80.0,
                ewma_rtt_ms: 80.0,
                ewma_jitter_ms: 15.0,
                junk_preflight: 3,
                pad_max: 48,
            },
        };
        s.policy = DispatchPolicy::from_env(s.policy);
        if let Ok(v) = std::env::var("PEYVAND_SBSX_JUNK") {
            if let Ok(n) = v.trim().parse::<u8>() {
                s.junk_preflight = n.min(12);
            }
        }
        stats::SBSX_PROFILE_ACTIVE.store(s.profile.to_code() as i64, Relaxed);
        s
    }

    pub fn seed_from_learned(&mut self, learned: LearnedLinkProfile) {
        if learned.samples >= 2 {
            self.data_k = learned.data_k.clamp(2, 12);
            self.parity_m = learned.parity_m.clamp(1, self.data_k);
            self.mtu = learned.mtu.clamp(140, MAX_SBSX_PAYLOAD);
            self.ewma_rtt_ms = learned.ewma_rtt_ms;
            self.min_rtt_ms = self.min_rtt_ms.min(learned.ewma_rtt_ms);
        }
    }

    pub fn observe_rtt(&mut self, sample_ms: f32) {
        if !sample_ms.is_finite() || sample_ms <= 0.0 {
            return;
        }
        let diff = (sample_ms - self.ewma_rtt_ms).abs();
        self.ewma_jitter_ms += 0.15 * (diff - self.ewma_jitter_ms);
        self.ewma_rtt_ms += 0.20 * (sample_ms - self.ewma_rtt_ms);
        if sample_ms < self.min_rtt_ms {
            self.min_rtt_ms = sample_ms;
        }
    }

    /// Incorporates live tunnel-wide intelligence hints (censor pressure & loss).
    pub fn apply_intelligence_hints(&mut self, hints: SbsxIntelligenceHints) {
        if hints.censor_pressure_milli >= 700 {
            self.pad_max = self.pad_max.max(56);
            if self.profile != SbsxProfile::RfHalfDuplex {
                self.policy = DispatchPolicy::from_env(DispatchPolicy::DuplicateCritical);
            }
        } else if hints.censor_pressure_milli >= 450 {
            self.pad_max = self.pad_max.max(32);
        }
        if hints.loss_per_mille >= 70 {
            let target_m = ((self.data_k as usize + 1) / 2).max(2) as u8;
            self.parity_m = self.parity_m.max(target_m).min(self.data_k);
            if self.profile != SbsxProfile::RfHalfDuplex {
                self.mtu = self.mtu.min(680);
            }
        }
    }

    /// Distinguishes radio/DPI loss from real bufferbloat queueing congestion.
    pub fn on_telemetry(&mut self, rtt_ms: f32, fec_recovery_rate: f32, burst_drop_rate: f32) {
        if rtt_ms > 0.0 && rtt_ms < self.min_rtt_ms {
            self.min_rtt_ms = rtt_ms;
        }
        let queue_delay = (rtt_ms - self.min_rtt_ms).max(0.0);

        if burst_drop_rate > 0.02 || fec_recovery_rate > 0.15 {
            self.parity_m = (self.parity_m + 1).min(self.data_k);
            if self.profile != SbsxProfile::RfHalfDuplex && burst_drop_rate > 0.08 {
                self.mtu = self.mtu.saturating_sub(96).max(380);
            }
        } else if burst_drop_rate < 0.005 && fec_recovery_rate < 0.03 && self.parity_m > 1 {
            self.parity_m -= 1;
        }

        if queue_delay > self.min_rtt_ms * 0.55 {
            self.pacing_gap =
                (self.pacing_gap + Duration::from_millis(4)).min(Duration::from_millis(200));
        } else if queue_delay < self.min_rtt_ms * 0.20 {
            let floor = match self.profile {
                SbsxProfile::RfHalfDuplex => Duration::from_millis(70),
                SbsxProfile::HostileStealth => Duration::from_millis(3),
                _ => Duration::ZERO,
            };
            self.pacing_gap = self
                .pacing_gap
                .saturating_sub(Duration::from_millis(2))
                .max(floor);
        }
    }
}

/// Half-duplex turn-taking store-and-forward queue for RF links (SSB/LoRa).
pub struct HalfDuplexTurnQueue {
    pub has_turn: bool,
    pub max_tx_window: Duration,
    pub turn_acquired_at: Instant,
    pub pending: VecDeque<Vec<u8>>,
    pub max_frames: usize,
}

impl HalfDuplexTurnQueue {
    pub fn new(initiator: bool, max_tx_window: Duration) -> Self {
        Self {
            has_turn: initiator,
            max_tx_window,
            turn_acquired_at: Instant::now(),
            pending: VecDeque::new(),
            max_frames: 256,
        }
    }

    pub fn enqueue(&mut self, frame: Vec<u8>) {
        if self.pending.len() >= self.max_frames {
            self.pending.pop_front();
        }
        self.pending.push_back(frame);
    }

    pub fn should_yield(&self) -> bool {
        self.has_turn
            && (self.pending.is_empty() || self.turn_acquired_at.elapsed() >= self.max_tx_window)
    }

    pub fn on_peer_turn_grant(&mut self) {
        self.has_turn = true;
        self.turn_acquired_at = Instant::now();
    }
}

// =============================================================================================
// 5. Burst Reassembler (collects shards across all Side-by-Side carriers, bounded memory)
// =============================================================================================

struct BurstSlot {
    data_k: usize,
    parity_m: usize,
    shards: Vec<Option<Vec<u8>>>,
    created: Instant,
}

pub struct BurstReassembler {
    active: HashMap<u32, BurstSlot>,
    ttl: Duration,
}

impl BurstReassembler {
    pub fn new(ttl: Duration) -> Self {
        Self {
            active: HashMap::new(),
            ttl,
        }
    }

    /// Inserts one shard (`[orig_len: u16 BE][data]` for data shards, RS parity for parity shards).
    /// Returns `(recovered_data_payloads, used_fec)` once at least `K` shards arrive.
    pub fn push_shard(
        &mut self,
        burst_id: u32,
        shard_idx: usize,
        data_k: usize,
        parity_m: usize,
        payload: Vec<u8>,
    ) -> Option<(Vec<Vec<u8>>, bool)> {
        let total = data_k + parity_m;
        if data_k == 0 || shard_idx >= total {
            return None;
        }
        if !self.active.contains_key(&burst_id) && self.active.len() >= MAX_REASM_BURSTS {
            self.gc();
            if self.active.len() >= MAX_REASM_BURSTS {
                if let Some((&oldest_id, _)) = self.active.iter().min_by_key(|(_, s)| s.created) {
                    self.active.remove(&oldest_id);
                }
            }
        }
        let slot = self.active.entry(burst_id).or_insert_with(|| BurstSlot {
            data_k,
            parity_m,
            shards: vec![None; total],
            created: Instant::now(),
        });
        if slot.data_k != data_k || slot.parity_m != parity_m {
            return None;
        }
        if slot.shards[shard_idx].is_none() {
            slot.shards[shard_idx] = Some(payload);
        }
        let received = slot.shards.iter().filter(|s| s.is_some()).count();
        if received >= data_k {
            let mut done = self.active.remove(&burst_id)?;
            let missing_data = (0..done.data_k).any(|i| done.shards[i].is_none());
            if CauchyRsCodec::recover(&mut done.shards, done.data_k, done.parity_m).is_ok() {
                let mut out = Vec::with_capacity(done.data_k);
                for i in 0..done.data_k {
                    if let Some(raw) = done.shards[i].take() {
                        if raw.len() >= 2 {
                            let orig_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
                            if 2 + orig_len <= raw.len() {
                                out.push(raw[2..2 + orig_len].to_vec());
                            }
                        }
                    }
                }
                return Some((out, missing_data));
            }
        }
        None
    }

    pub fn gc(&mut self) {
        let ttl = self.ttl;
        self.active.retain(|_, s| s.created.elapsed() < ttl);
    }
}

/// Packs a data shard with its 2-byte original length prefix so RS zero-padding is exact.
fn pack_data_shard(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + data.len());
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v
}

// =============================================================================================
// 6. Async Side-by-Side Carrier Engine (`connect` + `SbsxCarrierListener`)
// =============================================================================================

struct InFlightBurst {
    burst_id: u32,
    data_k: u8,
    parity_m: u8,
    data_shards: Vec<Vec<u8>>,
    parity_shards: Vec<Vec<u8>>,
    first_sent: Instant,
    last_sent: Instant,
    retries: u8,
}

fn encode_ack_bitmap(base_burst: u32, received_ahead: &BTreeMap<u32, Vec<Vec<u8>>>) -> Vec<u8> {
    let mut bmp: u32 = 0;
    for &bid in received_ahead.keys() {
        let d = burst_diff(bid, base_burst);
        if d > 0 && d <= 32 {
            bmp |= 1u32 << ((d - 1) as u32);
        }
    }
    let mut out = Vec::with_capacity(9);
    out.push(CTRL_ACK_BMP);
    out.extend_from_slice(&base_burst.to_be_bytes());
    out.extend_from_slice(&bmp.to_be_bytes());
    out
}

fn decode_ack_bitmap(p: &[u8]) -> Option<(u32, u32)> {
    if p.len() < 9 || p[0] != CTRL_ACK_BMP {
        return None;
    }
    let base = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    let bmp = u32::from_be_bytes([p[5], p[6], p[7], p[8]]);
    Some((base, bmp))
}

/// Chaff datagrams sent with each keepalive for a censor-pressure reading (0..=1000 permille):
/// none below 0.5, then 1, 2 and 3 as pressure rises. The receiver drops them (they fail the
/// MAC) and an authenticated client is trusted by the probe guard, so they cost it nothing.
pub fn chaff_count(pressure_milli: u16) -> u8 {
    match pressure_milli {
        0..=499 => 0,
        500..=699 => 1,
        700..=849 => 2,
        _ => 3,
    }
}

async fn send_preflight_junk(sock: &UdpSocket, peer: SocketAddr, count: u8) {
    for _ in 0..count {
        // With MORPH on, junk uses the same size grid as real traffic instead of its own distribution.
        let len =
            crate::morph::random_grid_size().unwrap_or(28 + (rand_bytes::<1>()[0] as usize % 96));
        let mut junk = vec![0u8; len];
        let _ = getrandom::getrandom(&mut junk);
        let _ = sock.send_to(&junk, peer).await;
        sleep(Duration::from_millis(3 + (rand_bytes::<1>()[0] as u64 % 7))).await;
    }
}

async fn dispatch_burst(
    key: &[u8],
    session_id: u16,
    burst: &InFlightBurst,
    primary_sock: &UdpSocket,
    primary_peer: SocketAddr,
    secondary: Option<(&UdpSocket, SocketAddr)>,
    pace: &RadioPaceController,
    force_duplicate: bool,
) {
    let base_flags = if pace.pad_max > 0 { flags::HAS_PAD } else { 0 };
    let dup_data = force_duplicate || pace.policy == DispatchPolicy::DuplicateCritical;

    for (idx, shard) in burst.data_shards.iter().enumerate() {
        let hdr = SbsxHeader {
            wire_salt: rand_bytes::<4>(),
            session_id,
            burst_id: burst.burst_id,
            shard_idx: idx as u8,
            data_k: burst.data_k,
            parity_m: burst.parity_m,
            flags: base_flags,
            payload_len: shard.len() as u16,
        };
        let wire = seal_wire(key, &hdr, shard, pace.pad_max);
        let _ = primary_sock.send_to(&wire, primary_peer).await;
        if dup_data {
            if let Some((s2, p2)) = secondary {
                let _ = s2.send_to(&wire, p2).await;
                stats::SBSX_CROSS_PATH_SHARDS.fetch_add(1, Relaxed);
            }
        }
    }

    for (p_idx, shard) in burst.parity_shards.iter().enumerate() {
        let hdr = SbsxHeader {
            wire_salt: rand_bytes::<4>(),
            session_id,
            burst_id: burst.burst_id,
            shard_idx: burst.data_k + p_idx as u8,
            data_k: burst.data_k,
            parity_m: burst.parity_m,
            flags: base_flags | flags::IS_PARITY,
            payload_len: shard.len() as u16,
        };
        let wire = seal_wire(key, &hdr, shard, pace.pad_max);
        match (pace.policy, secondary) {
            (_, Some((s2, p2))) if force_duplicate => {
                let _ = primary_sock.send_to(&wire, primary_peer).await;
                let _ = s2.send_to(&wire, p2).await;
                stats::SBSX_CROSS_PATH_SHARDS.fetch_add(1, Relaxed);
            }
            (DispatchPolicy::CrossPathParity, Some((s2, p2))) => {
                let _ = s2.send_to(&wire, p2).await;
                stats::SBSX_CROSS_PATH_SHARDS.fetch_add(1, Relaxed);
            }
            (DispatchPolicy::DuplicateCritical, Some((s2, p2))) => {
                let _ = primary_sock.send_to(&wire, primary_peer).await;
                let _ = s2.send_to(&wire, p2).await;
                stats::SBSX_CROSS_PATH_SHARDS.fetch_add(1, Relaxed);
            }
            _ => {
                let _ = primary_sock.send_to(&wire, primary_peer).await;
            }
        }
    }
}

fn spawn_sbsx_session(
    session_id: u16,
    key: Vec<u8>,
    primary_sock: Arc<UdpSocket>,
    mut primary_peer: SocketAddr,
    secondary: Option<(Arc<UdpSocket>, SocketAddr)>,
    mut rx_net: mpsc::Receiver<(SbsxHeader, Vec<u8>, SocketAddr)>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
) -> BoxRw {
    let (user, internal) = duplex(192 * 1024);
    let (mut app_r, mut app_w) = split(internal);

    stats::SBSX_SESSIONS_ACTIVE.fetch_add(1, Relaxed);

    tokio::spawn(async move {
        let peer_key = primary_peer.ip().to_string();
        let mut pace = RadioPaceController::for_profile(SbsxProfile::from_env());
        if let Some(learned) = load_learned_profile(&peer_key) {
            pace.seed_from_learned(learned);
        }
        pace.apply_intelligence_hints(current_intelligence_hints());

        let mut reasm = BurstReassembler::new(Duration::from_secs(12));
        let mut replay_win = ReplayWindow::default();
        let mut reorder: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
        let mut inflight: BTreeMap<u32, InFlightBurst> = BTreeMap::new();
        let mut pending_chunks: Vec<Vec<u8>> = Vec::new();
        let mut pending_since: Option<Instant> = None;

        let mut next_tx_burst: u32 = 1;
        let mut expected_rx_burst: u32 = 1;
        let mut app_eof = false;
        let mut peer_fin = false;
        let mut last_activity = Instant::now();
        let mut last_keepalive = Instant::now();
        let mut next_keepalive = KEEPALIVE_INTERVAL;
        let mut last_tx_burst_at = Instant::now();
        let mut tick = interval(RETX_TICK);
        let mut read_buf = vec![0u8; MAX_SBSX_PAYLOAD];

        let mut bursts_ok: u32 = 0;
        let mut bursts_fec: u32 = 0;
        let mut bursts_retx: u32 = 0;
        let mut window_bytes: u64 = 0;
        let mut last_adapt = Instant::now();

        loop {
            if last_activity.elapsed() >= IDLE_TIMEOUT {
                break;
            }
            if app_eof && peer_fin && inflight.is_empty() && pending_chunks.is_empty() {
                break;
            }

            let can_read = !app_eof && inflight.len() < 48;
            let max_chunk = pace.mtu.min(MAX_SBSX_PAYLOAD);

            tokio::select! {
                _ = tick.tick() => {
                    reasm.gc();

                    // NAT pinhole keepalive & continuous RTT probing during idle periods
                    if last_keepalive.elapsed() >= next_keepalive && inflight.is_empty() && !app_eof {
                        last_keepalive = Instant::now();
                        next_keepalive = crate::morph::jitter_keepalive(KEEPALIVE_INTERVAL);
                        let ph = SbsxHeader {
                            wire_salt: rand_bytes::<4>(),
                            session_id,
                            burst_id: 0,
                            shard_idx: 0,
                            data_k: 1,
                            parity_m: 0,
                            flags: flags::IS_CTRL,
                            payload_len: 1,
                        };
                        let wire = seal_wire(&key, &ph, &[CTRL_PING], 0);
                        let _ = primary_sock.send_to(&wire, primary_peer).await;
                        if let Some((s2, p2)) = secondary.as_ref() {
                            let _ = s2.send_to(&wire, *p2).await;
                        }
                        // Under censor pressure, blur the idle/active pattern with a little chaff.
                        let chaff = chaff_count(current_intelligence_hints().censor_pressure_milli);
                        if chaff > 0 {
                            send_preflight_junk(&primary_sock, primary_peer, chaff).await;
                        }
                    }

                    // Flush partial burst if waiting longer than BURST_FLUSH_MAX_WAIT
                    if !pending_chunks.is_empty()
                        && pending_since.map_or(false, |t| t.elapsed() >= BURST_FLUSH_MAX_WAIT)
                    {
                        if !pace.pacing_gap.is_zero() {
                            let wait = crate::morph::jitter_gap(pace.pacing_gap).saturating_sub(last_tx_burst_at.elapsed());
                            if !wait.is_zero() {
                                sleep(wait).await;
                            }
                        }
                        let data_shards: Vec<Vec<u8>> = pending_chunks.drain(..).collect();
                        pending_since = None;
                        let k = data_shards.len() as u8;
                        let m = pace.parity_m.min(k.max(1));
                        let parity_shards = CauchyRsCodec::encode_parity(&data_shards, m as usize);
                        let bid = next_tx_burst;
                        next_tx_burst = next_burst_id(next_tx_burst);
                        let now = Instant::now();
                        last_tx_burst_at = now;
                        let burst = InFlightBurst {
                            burst_id: bid,
                            data_k: k,
                            parity_m: m,
                            data_shards,
                            parity_shards,
                            first_sent: now,
                            last_sent: now,
                            retries: 0,
                        };
                        let sec_ref = secondary.as_ref().map(|(s, p)| (s.as_ref(), *p));
                        dispatch_burst(&key, session_id, &burst, &primary_sock, primary_peer, sec_ref, &pace, false).await;
                        inflight.insert(bid, burst);
                    }

                    // Selective-repeat retransmission with adaptive RTO + dual-path failover on retry
                    let now = Instant::now();
                    let mut dead = false;
                    let base_rto_ms = ((pace.ewma_rtt_ms * 1.8) + (pace.ewma_jitter_ms * 3.0))
                        .clamp(150.0, 900.0) as u64;
                    let sec_ref = secondary.as_ref().map(|(s, p)| (s.as_ref(), *p));
                    for b in inflight.values_mut() {
                        let rto = Duration::from_millis(base_rto_ms) * (1u32 << b.retries.min(3));
                        if now.saturating_duration_since(b.last_sent) >= rto {
                            if b.retries >= 10 {
                                dead = true;
                                break;
                            }
                            b.retries += 1;
                            b.last_sent = now;
                            bursts_retx += 1;
                            // On any retransmission, duplicate across both paths if secondary exists
                            dispatch_burst(&key, session_id, b, &primary_sock, primary_peer, sec_ref, &pace, true).await;
                        }
                    }
                    if dead {
                        break;
                    }

                    if last_adapt.elapsed() >= Duration::from_secs(1) {
                        let dt = last_adapt.elapsed();
                        last_adapt = Instant::now();
                        let total = (bursts_ok + bursts_retx).max(1) as f32;
                        let fec_rate = bursts_fec as f32 / total;
                        let drop_rate = bursts_retx as f32 / total;
                        pace.apply_intelligence_hints(current_intelligence_hints());
                        pace.on_telemetry(pace.ewma_rtt_ms, fec_rate, drop_rate);

                        if bursts_ok + bursts_retx > 0 {
                            update_learned_profile(
                                &peer_key,
                                pace.data_k,
                                pace.parity_m,
                                pace.mtu,
                                pace.ewma_rtt_ms,
                                drop_rate,
                            );
                            let loss_pm = (drop_rate * 1000.0).round().clamp(0.0, 1000.0) as u16;
                            let goodput_kbps =
                                (window_bytes as f64 * 8.0) / (dt.as_secs_f64().max(0.1) * 1000.0);
                            TransportRegistry::global().record_benchmark(
                                CarrierKind::Sbsx,
                                BenchmarkSample {
                                    rtt_ms: pace.ewma_rtt_ms as f64,
                                    jitter_ms: pace.ewma_jitter_ms as f64,
                                    loss_per_mille: loss_pm,
                                    goodput_kbps,
                                    timestamp_secs: now_unix(),
                                },
                            );
                            TransportRegistry::global().record_outcome(
                                CarrierKind::Sbsx,
                                drop_rate < 0.25,
                                pace.ewma_rtt_ms as f64,
                                loss_pm,
                            );
                            crate::intelligence::record_global_carrier_outcome(
                                "sbsx",
                                drop_rate < 0.25,
                                pace.ewma_rtt_ms as f64,
                                (drop_rate * 100.0) as f64,
                            );
                            // The same measurement rewards (or punishes) the active MORPH family.
                            if let Some(name) = crate::morph::active_carrier_name() {
                                crate::intelligence::record_global_carrier_outcome(
                                    name,
                                    drop_rate < 0.25,
                                    pace.ewma_rtt_ms as f64,
                                    (drop_rate * 100.0) as f64,
                                );
                            }
                        }
                        bursts_ok = 0;
                        bursts_fec = 0;
                        bursts_retx = 0;
                        window_bytes = 0;
                    }
                }
                res = app_r.read(&mut read_buf[..max_chunk]), if can_read => {
                    match res {
                        Ok(0) => {
                            app_eof = true;
                            if !pending_chunks.is_empty() {
                                let data_shards: Vec<Vec<u8>> = pending_chunks.drain(..).collect();
                                pending_since = None;
                                let k = data_shards.len() as u8;
                                let m = pace.parity_m.min(k.max(1));
                                let parity_shards = CauchyRsCodec::encode_parity(&data_shards, m as usize);
                                let bid = next_tx_burst;
                                next_tx_burst = next_burst_id(next_tx_burst);
                                let now = Instant::now();
                                let burst = InFlightBurst {
                                    burst_id: bid,
                                    data_k: k,
                                    parity_m: m,
                                    data_shards,
                                    parity_shards,
                                    first_sent: now,
                                    last_sent: now,
                                    retries: 0,
                                };
                                let sec_ref = secondary.as_ref().map(|(s, p)| (s.as_ref(), *p));
                                dispatch_burst(&key, session_id, &burst, &primary_sock, primary_peer, sec_ref, &pace, false).await;
                                inflight.insert(bid, burst);
                            }
                            let fin_hdr = SbsxHeader {
                                wire_salt: rand_bytes::<4>(),
                                session_id,
                                burst_id: 0,
                                shard_idx: 0,
                                data_k: 1,
                                parity_m: 0,
                                flags: flags::IS_CTRL | flags::FIN_OR_ACK,
                                payload_len: 1,
                            };
                            let wire = seal_wire(&key, &fin_hdr, &[CTRL_FIN], pace.pad_max);
                            let _ = primary_sock.send_to(&wire, primary_peer).await;
                            if let Some((s2, p2)) = secondary.as_ref() {
                                let _ = s2.send_to(&wire, *p2).await;
                            }
                            last_activity = Instant::now();
                        }
                        Ok(n) => {
                            window_bytes = window_bytes.saturating_add(n as u64);
                            if pending_chunks.is_empty() {
                                pending_since = Some(Instant::now());
                            }
                            pending_chunks.push(pack_data_shard(&read_buf[..n]));
                            if pending_chunks.len() >= pace.data_k as usize {
                                if !pace.pacing_gap.is_zero() {
                                    let wait = crate::morph::jitter_gap(pace.pacing_gap).saturating_sub(last_tx_burst_at.elapsed());
                                    if !wait.is_zero() {
                                        sleep(wait).await;
                                    }
                                }
                                let data_shards: Vec<Vec<u8>> = pending_chunks.drain(..).collect();
                                pending_since = None;
                                let k = data_shards.len() as u8;
                                let m = pace.parity_m.min(k);
                                let parity_shards = CauchyRsCodec::encode_parity(&data_shards, m as usize);
                                let bid = next_tx_burst;
                                next_tx_burst = next_burst_id(next_tx_burst);
                                let now = Instant::now();
                                last_tx_burst_at = now;
                                let burst = InFlightBurst {
                                    burst_id: bid,
                                    data_k: k,
                                    parity_m: m,
                                    data_shards,
                                    parity_shards,
                                    first_sent: now,
                                    last_sent: now,
                                    retries: 0,
                                };
                                let sec_ref = secondary.as_ref().map(|(s, p)| (s.as_ref(), *p));
                                dispatch_burst(&key, session_id, &burst, &primary_sock, primary_peer, sec_ref, &pace, false).await;
                                inflight.insert(bid, burst);
                            }
                            last_activity = Instant::now();
                        }
                        Err(_) => break,
                    }
                }
                maybe = rx_net.recv() => {
                    let Some((hdr, payload, src)) = maybe else { break };
                    if src != primary_peer && secondary.as_ref().map_or(true, |(_, p2)| *p2 != src) {
                        primary_peer = src;
                        stats::SBSX_ROAM_EVENTS.fetch_add(1, Relaxed);
                    }
                    last_activity = Instant::now();

                    if hdr.flags & flags::IS_CTRL != 0 {
                        if let Some(&op) = payload.first() {
                            match op {
                                CTRL_ACK_BMP => {
                                    if let Some((base, bmp)) = decode_ack_bitmap(&payload) {
                                        let now = Instant::now();
                                        let mut acked_rtts = Vec::new();
                                        inflight.retain(|&bid, b| {
                                            let d = burst_diff(bid, base);
                                            let is_acked = if d < 0 {
                                                true
                                            } else {
                                                d > 0 && d <= 32 && (bmp & (1u32 << ((d - 1) as u32))) != 0
                                            };
                                            if is_acked {
                                                bursts_ok += 1;
                                                if b.retries == 0 {
                                                    acked_rtts.push(
                                                        now.saturating_duration_since(b.first_sent)
                                                            .as_secs_f32()
                                                            * 1000.0,
                                                    );
                                                }
                                                false
                                            } else {
                                                true
                                            }
                                        });
                                        for rtt in acked_rtts {
                                            pace.observe_rtt(rtt);
                                        }
                                    }
                                }
                                CTRL_FIN => {
                                    peer_fin = true;
                                    let _ = app_w.shutdown().await;
                                }
                                CTRL_PING => {
                                    let ack_p = encode_ack_bitmap(expected_rx_burst, &reorder);
                                    let ah = SbsxHeader {
                                        wire_salt: rand_bytes::<4>(),
                                        session_id,
                                        burst_id: 0,
                                        shard_idx: 0,
                                        data_k: 1,
                                        parity_m: 0,
                                        flags: flags::IS_CTRL | flags::FIN_OR_ACK,
                                        payload_len: ack_p.len() as u16,
                                    };
                                    let _ = primary_sock.send_to(&seal_wire(&key, &ah, &ack_p, 0), primary_peer).await;
                                }
                                _ => {}
                            }
                        }
                        continue;
                    }

                    // Anti-replay / duplicate check for already-delivered bursts
                    if burst_diff(hdr.burst_id, expected_rx_burst) < 0
                        || reorder.contains_key(&hdr.burst_id)
                        || replay_win.is_already_delivered(hdr.burst_id)
                    {
                        stats::SBSX_REPLAY_DROPPED.fetch_add(1, Relaxed);
                        let ack_p = encode_ack_bitmap(expected_rx_burst, &reorder);
                        let ah = SbsxHeader {
                            wire_salt: rand_bytes::<4>(),
                            session_id,
                            burst_id: 0,
                            shard_idx: 0,
                            data_k: 1,
                            parity_m: 0,
                            flags: flags::IS_CTRL | flags::FIN_OR_ACK,
                            payload_len: ack_p.len() as u16,
                        };
                        let _ = primary_sock.send_to(&seal_wire(&key, &ah, &ack_p, 0), primary_peer).await;
                        continue;
                    }

                    if let Some((chunks, used_fec)) = reasm.push_shard(
                        hdr.burst_id,
                        hdr.shard_idx as usize,
                        hdr.data_k as usize,
                        hdr.parity_m as usize,
                        payload,
                    ) {
                        if !replay_win.mark_delivered(hdr.burst_id) {
                            stats::SBSX_REPLAY_DROPPED.fetch_add(1, Relaxed);
                            continue;
                        }
                        if used_fec {
                            bursts_fec += 1;
                            stats::SBSX_FEC_RECOVERED.fetch_add(1, Relaxed);
                        }
                        if reorder.len() < MAX_REORDER_BURSTS {
                            reorder.insert(hdr.burst_id, chunks);
                        }
                        while let Some(deliver) = reorder.remove(&expected_rx_burst) {
                            for chunk in deliver {
                                window_bytes = window_bytes.saturating_add(chunk.len() as u64);
                                if app_w.write_all(&chunk).await.is_err() {
                                    peer_fin = true;
                                    break;
                                }
                            }
                            expected_rx_burst = next_burst_id(expected_rx_burst);
                        }
                        let ack_p = encode_ack_bitmap(expected_rx_burst, &reorder);
                        let ah = SbsxHeader {
                            wire_salt: rand_bytes::<4>(),
                            session_id,
                            burst_id: 0,
                            shard_idx: 0,
                            data_k: 1,
                            parity_m: 0,
                            flags: flags::IS_CTRL | flags::FIN_OR_ACK,
                            payload_len: ack_p.len() as u16,
                        };
                        let wire = seal_wire(&key, &ah, &ack_p, 0);
                        let _ = primary_sock.send_to(&wire, primary_peer).await;
                        if let Some((s2, p2)) = secondary.as_ref() {
                            let _ = s2.send_to(&wire, *p2).await;
                        }
                    }
                }
            }
        }

        stats::SBSX_SESSIONS_ACTIVE.fetch_sub(1, Relaxed);
        if let Some(cb) = on_close {
            cb();
        }
    });

    Box::new(user)
}

/// Dials an SBS-X carrier. Supports single (`HOST:PORT`) or Side-by-Side dual-path
/// (`PRIMARY_HOST:PORT+SECONDARY_HOST:PORT` or comma-separated).
pub async fn connect(addr: &str, key: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    let clean = addr.strip_prefix("sbsx://").unwrap_or(addr);
    let mut parts = clean
        .split(|c| c == '+' || c == ',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let primary_str = parts.next().context("sbsx: missing primary address")?;
    let secondary_str = parts.next();

    let primary_target: SocketAddr = tokio::net::lookup_host(primary_str)
        .await?
        .next()
        .context("sbsx: DNS lookup failed for primary")?;
    let bind1 = if primary_target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let primary_sock = Arc::new(UdpSocket::bind(bind1).await?);
    tune_udp_socket(&primary_sock);

    let secondary: Option<(Arc<UdpSocket>, SocketAddr)> = if let Some(sec_s) = secondary_str {
        if let Some(sec_target) = tokio::net::lookup_host(sec_s).await?.next() {
            let bind2 = if sec_target.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let s2 = Arc::new(UdpSocket::bind(bind2).await?);
            tune_udp_socket(&s2);
            Some((s2, sec_target))
        } else {
            None
        }
    } else {
        None
    };

    let session_id = {
        let mut id = u16::from_be_bytes(rand_bytes::<2>());
        if id == 0 {
            id = 1;
        }
        id
    };
    let key_vec = key.to_vec();
    let pace = RadioPaceController::for_profile(SbsxProfile::from_env());

    if pace.junk_preflight > 0 {
        send_preflight_junk(&primary_sock, primary_target, pace.junk_preflight).await;
    }

    let syn_hdr = SbsxHeader {
        wire_salt: rand_bytes::<4>(),
        session_id,
        burst_id: 0,
        shard_idx: 0,
        data_k: 1,
        parity_m: 0,
        flags: flags::IS_CTRL | flags::SYN | if pace.pad_max > 0 { flags::HAS_PAD } else { 0 },
        payload_len: 1,
    };

    // Dual-path handshake race: listen on BOTH primary and secondary sockets so if DPI or radio
    // interference blocks the primary path during SYN, the secondary path rescues the handshake.
    let mut primary_sock = primary_sock;
    let mut secondary = secondary;
    let mut buf1 = vec![0u8; 2048];
    let mut buf2 = vec![0u8; 2048];
    let (peer, answered_on_secondary) = timeout(connect_timeout, async {
        for _ in 0..8 {
            let wire = seal_wire(&key_vec, &syn_hdr, &[CTRL_SYN], pace.pad_max);
            let _ = primary_sock.send_to(&wire, primary_target).await;
            if let Some((s2, p2)) = secondary.as_ref() {
                let _ = s2.send_to(&wire, *p2).await;
            }
            let wait_res = timeout(Duration::from_millis(380), async {
                if let Some((s2, _)) = secondary.as_ref() {
                    tokio::select! {
                        r1 = primary_sock.recv_from(&mut buf1) => r1.map(|(n, src)| (n, src, false)),
                        r2 = s2.recv_from(&mut buf2) => r2.map(|(n, src)| (n, src, true)),
                    }
                } else {
                    primary_sock
                        .recv_from(&mut buf1)
                        .await
                        .map(|(n, src)| (n, src, false))
                }
            })
            .await;

            if let Ok(Ok((n, src, from_sec))) = wait_res {
                let slice = if from_sec { &buf2[..n] } else { &buf1[..n] };
                if let Some((h, p)) = open_wire(&key_vec, slice) {
                    if h.session_id == session_id
                        && (h.flags & flags::IS_CTRL != 0)
                        && p.first() == Some(&CTRL_SYN_ACK)
                    {
                        return Ok::<(SocketAddr, bool), anyhow::Error>((src, from_sec));
                    }
                }
            }
        }
        bail!("sbsx handshake timeout")
    })
    .await??;

    // If the secondary path won the handshake race, promote it to primary for this session.
    if answered_on_secondary {
        if let Some((sec_sock, _)) = secondary.take() {
            let old_primary = primary_sock;
            primary_sock = sec_sock;
            secondary = Some((old_primary, primary_target));
            stats::SBSX_ROAM_EVENTS.fetch_add(1, Relaxed);
        }
    }

    let (tx_net, rx_net) = mpsc::channel::<(SbsxHeader, Vec<u8>, SocketAddr)>(256);
    let (closed_tx, mut closed_rx) = watch::channel(false);

    {
        let sock_rx = primary_sock.clone();
        let key_rx = key_vec.clone();
        let tx_c = tx_net.clone();
        let mut crx = closed_rx.clone();
        tokio::spawn(async move {
            let mut rbuf = vec![0u8; 2048];
            loop {
                tokio::select! {
                    _ = async {
                        while !*crx.borrow() {
                            if crx.changed().await.is_err() { return; }
                        }
                    } => break,
                    res = sock_rx.recv_from(&mut rbuf) => {
                        let Ok((n, src)) = res else { break };
                        if let Some((h, p)) = open_wire(&key_rx, &rbuf[..n]) {
                            if h.session_id == session_id && tx_c.send((h, p, src)).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    if let Some((sec_sock, _)) = secondary.as_ref() {
        let sock_rx = sec_sock.clone();
        let key_rx = key_vec.clone();
        let tx_c = tx_net;
        tokio::spawn(async move {
            let mut rbuf = vec![0u8; 2048];
            loop {
                tokio::select! {
                    _ = async {
                        while !*closed_rx.borrow() {
                            if closed_rx.changed().await.is_err() { return; }
                        }
                    } => break,
                    res = sock_rx.recv_from(&mut rbuf) => {
                        let Ok((n, src)) = res else { break };
                        if let Some((h, p)) = open_wire(&key_rx, &rbuf[..n]) {
                            if h.session_id == session_id && tx_c.send((h, p, src)).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    Ok(spawn_sbsx_session(
        session_id,
        key_vec,
        primary_sock,
        peer,
        secondary,
        rx_net,
        Some(Box::new(move || {
            let _ = closed_tx.send(true);
        })),
    ))
}

/// Server-side SBS-X listener: demultiplexes zero-fingerprint sessions in O(1) by unmasked
/// `session_id` and yields `(BoxRw, SocketAddr)`.
pub struct SbsxCarrierListener {
    rx_accepted: mpsc::Receiver<(BoxRw, SocketAddr)>,
}

impl SbsxCarrierListener {
    pub async fn bind(listen_addr: &str, key: Vec<u8>) -> Result<Self> {
        let sock = Arc::new(UdpSocket::bind(listen_addr).await?);
        tune_udp_socket(&sock);
        let (tx_acc, rx_acc) = mpsc::channel::<(BoxRw, SocketAddr)>(64);
        let sessions: Arc<
            StdMutex<HashMap<u16, (IpAddr, mpsc::Sender<(SbsxHeader, Vec<u8>, SocketAddr)>)>>,
        > = Arc::new(StdMutex::new(HashMap::new()));

        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            // drop scanners/flooders before any HMAC is computed (see probe_guard.rs)
            let mut guard = crate::probe_guard::ProbeGuard::from_env();
            let guard_t0 = Instant::now();
            while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                let now_ms = guard_t0.elapsed().as_millis() as u64;
                if !guard.admit(src.ip(), now_ms) {
                    continue;
                }
                let Some((hdr, payload)) = open_wire(&key, &buf[..n]) else {
                    guard.bad(src.ip(), now_ms);
                    continue;
                };
                guard.good(src.ip(), now_ms);

                let existing = sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&hdr.session_id)
                    .map(|(_, s)| s.clone());

                if let Some(s_tx) = existing {
                    if (hdr.flags & flags::IS_CTRL != 0) && payload.first() == Some(&CTRL_SYN) {
                        let sa_hdr = SbsxHeader {
                            wire_salt: rand_bytes::<4>(),
                            session_id: hdr.session_id,
                            burst_id: 0,
                            shard_idx: 0,
                            data_k: 1,
                            parity_m: 0,
                            flags: flags::IS_CTRL | flags::SYN | flags::FIN_OR_ACK,
                            payload_len: 1,
                        };
                        let _ = sock
                            .send_to(&seal_wire(&key, &sa_hdr, &[CTRL_SYN_ACK], 16), src)
                            .await;
                    } else {
                        let _ = s_tx.try_send((hdr, payload, src));
                    }
                    continue;
                }

                if (hdr.flags & flags::IS_CTRL == 0) || payload.first() != Some(&CTRL_SYN) {
                    continue;
                }

                {
                    let g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if g.len() >= 4096 {
                        continue;
                    }
                    let per_ip = g.values().filter(|(ip, _)| *ip == src.ip()).count();
                    if per_ip >= MAX_SBSX_SESSIONS_PER_IP {
                        continue;
                    }
                }

                let sa_hdr = SbsxHeader {
                    wire_salt: rand_bytes::<4>(),
                    session_id: hdr.session_id,
                    burst_id: 0,
                    shard_idx: 0,
                    data_k: 1,
                    parity_m: 0,
                    flags: flags::IS_CTRL | flags::SYN | flags::FIN_OR_ACK,
                    payload_len: 1,
                };
                let _ = sock
                    .send_to(&seal_wire(&key, &sa_hdr, &[CTRL_SYN_ACK], 16), src)
                    .await;

                let (s_tx, s_rx) = mpsc::channel::<(SbsxHeader, Vec<u8>, SocketAddr)>(256);
                sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(hdr.session_id, (src.ip(), s_tx));

                let sessions_rm = sessions.clone();
                let sid = hdr.session_id;
                let stream = spawn_sbsx_session(
                    sid,
                    key.clone(),
                    sock.clone(),
                    src,
                    None,
                    s_rx,
                    Some(Box::new(move || {
                        sessions_rm
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&sid);
                    })),
                );
                if tx_acc.send((stream, src)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            rx_accepted: rx_acc,
        })
    }

    pub async fn accept(&mut self) -> Option<(BoxRw, SocketAddr)> {
        self.rx_accepted.recv().await
    }
}

/// Burst-aware dynamic parity planner `(M)` for SBS-X combining steady loss and Gilbert-Elliott
/// mean burst length so bursts survive fades without fixed-M guesswork.
pub fn adaptive_sbsx_parity(k: usize, loss: f64, mean_burst_len: f64, max_m: usize) -> usize {
    let k = k.max(1);
    let loss = if loss.is_finite() {
        loss.clamp(0.0, 0.75)
    } else {
        0.30
    };
    let burst = if mean_burst_len.is_finite() {
        mean_burst_len.clamp(1.0, 12.0)
    } else {
        1.0
    };
    let expected_lost = (k as f64) * loss / (1.0 - loss).max(0.25);
    let sigma_margin = ((k as f64) * loss * (1.0 - loss)).sqrt() * 2.0;
    let burst_margin = if loss > 0.02 { burst * 0.65 } else { 0.0 };
    let m = (expected_lost + sigma_margin + burst_margin).ceil() as usize;
    m.clamp(1, max_m.max(1))
}

/// Signals when SBS-X block FEC should escalate to a rateless carrier (`BARAN` / `FNT`).
pub fn should_escalate_to_rateless(loss: f64, consecutive_burst_fails: u32) -> bool {
    (loss.is_finite() && loss >= 0.38) || consecutive_burst_fails >= 3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cauchy_rs_recovers_arbitrary_multi_shard_loss() {
        let data: Vec<Vec<u8>> = (0..6).map(|i| vec![(i * 37 + 11) as u8; 128]).collect();
        let parity = CauchyRsCodec::encode_parity(&data, 3);
        assert_eq!(parity.len(), 3);

        // Drop 3 data shards simultaneously (50% of data lost) -> must recover 100%
        let mut shards: Vec<Option<Vec<u8>>> = data.iter().cloned().map(Some).collect();
        shards.extend(parity.into_iter().map(Some));
        shards[0] = None;
        shards[2] = None;
        shards[5] = None;

        CauchyRsCodec::recover(&mut shards, 6, 3).unwrap();
        for i in 0..6 {
            assert_eq!(shards[i].as_ref().unwrap(), &data[i]);
        }
    }

    #[test]
    fn zero_fingerprint_frame_roundtrip_and_tamper_reject() {
        let key = b"super-secret-sbsx-key-32-bytes!!";
        let hdr = SbsxHeader {
            wire_salt: rand_bytes::<4>(),
            session_id: 0x42A1,
            burst_id: 0x0012_3456,
            shard_idx: 2,
            data_k: 6,
            parity_m: 3,
            flags: flags::HAS_PAD,
            payload_len: 11,
        };
        let mut wire = seal_frame(key, &hdr, b"hello-radio", 32);
        let (dec_h, dec_p) = open_frame(key, &wire).unwrap();
        assert_eq!(dec_h.session_id, hdr.session_id);
        assert_eq!(dec_h.burst_id, hdr.burst_id);
        assert_eq!(dec_h.shard_idx, hdr.shard_idx);
        assert_eq!(dec_p, b"hello-radio");

        wire[10] ^= 0x01;
        assert!(open_frame(key, &wire).is_none());
    }

    #[test]
    fn replay_window_blocks_duplicates_and_wraps_24bit() {
        let mut w = ReplayWindow::default();
        assert!(w.mark_delivered(1));
        assert!(!w.mark_delivered(1));
        assert!(w.mark_delivered(5));
        assert!(w.mark_delivered(3));
        assert!(!w.mark_delivered(3));
        assert!(w.mark_delivered(80));
        assert!(w.is_already_delivered(1));
        assert!(!w.mark_delivered(1));

        // the window is 256 wide: a late hole 200 bursts back is still accepted exactly once
        let mut w3 = ReplayWindow::default();
        assert!(w3.mark_delivered(1));
        assert!(w3.mark_delivered(300));
        assert!(!w3.mark_delivered(10)); // 290 back: outside the window
        assert!(w3.mark_delivered(150)); // 150 back: inside, never delivered
        assert!(!w3.mark_delivered(150));
        assert!(w3.mark_delivered(900));
        assert!(w3.is_already_delivered(300)); // 600 back
        assert!(!w3.is_already_delivered(901));

        // 24-bit wraparound safety
        let mut w2 = ReplayWindow::default();
        assert!(w2.mark_delivered(BURST_MASK - 1));
        assert!(w2.mark_delivered(BURST_MASK));
        assert!(w2.mark_delivered(1));
        assert!(!w2.mark_delivered(BURST_MASK));
    }

    #[test]
    fn rf_compact_and_kiss_roundtrip() {
        let key = b"rf-modem-key";
        let rf = seal_rf_frame(key, 7, 1024, 3, 4, 2, 0b101, b"SSB-HF-DATA").unwrap();
        let kiss = encode_kiss(&rf);
        let decoded = decode_kiss(&kiss);
        assert_eq!(decoded.len(), 1);
        let (sid, bid, idx, k, m, fl, plain) = open_rf_frame(key, &decoded[0]).unwrap();
        assert_eq!((sid, bid, idx, k, m, fl), (7, 1024, 3, 4, 2, 0b101));
        assert_eq!(plain, b"SSB-HF-DATA");
    }

    #[test]
    fn radio_pace_and_intelligence_hints_adapt_without_over_throttling() {
        let mut ctrl = RadioPaceController::for_profile(SbsxProfile::WispBrutal);
        let orig_gap = ctrl.pacing_gap;
        let orig_m = ctrl.parity_m;
        ctrl.on_telemetry(46.0, 0.25, 0.05);
        assert!(ctrl.parity_m > orig_m);
        assert!(ctrl.pacing_gap <= orig_gap);

        update_intelligence_hints(90, 75.0, 0.85);
        let hints = current_intelligence_hints();
        assert_eq!(hints.recommended_profile, SbsxProfile::BlackoutHybrid);
        ctrl.apply_intelligence_hints(hints);
        assert!(ctrl.pad_max >= 56);
    }

    #[tokio::test]
    async fn sbsx_loopback_stream_roundtrip() {
        let key = b"sbsx-e2e-test-key-0123456789abcd".to_vec();
        let tmp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = tmp.local_addr().unwrap();
        drop(tmp);

        let mut listener = SbsxCarrierListener::bind(&addr.to_string(), key.clone())
            .await
            .unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut cli = connect(&addr.to_string(), &key, Duration::from_secs(4))
            .await
            .unwrap();
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        cli.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; 4096];
        cli.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        srv.await.unwrap();
    }
}

#[cfg(test)]
mod morph_wire_tests {
    use super::*;

    #[test]
    fn morphed_frames_open_and_plain_frames_still_open() {
        let key = b"a-test-psk-for-morph-wire-0123456";
        let hdr = SbsxHeader {
            wire_salt: [1, 2, 3, 4],
            session_id: 0x1234,
            burst_id: 77,
            shard_idx: 2,
            data_k: 4,
            parity_m: 2,
            flags: flags::HAS_PAD,
            payload_len: 0,
        };
        let plain_frame = seal_frame(key, &hdr, b"hello-morph", 32);
        // a plain datagram opens through the new receive path
        let (h, p) = open_wire(key, &plain_frame).expect("plain frame");
        assert_eq!(
            (h.session_id, h.burst_id, p.as_slice()),
            (0x1234, 77, &b"hello-morph"[..])
        );
        // a morphed datagram (explicit grid, MORPH may be off in this process) opens too
        for fam in crate::morph::Family::ALL {
            let prof = crate::morph::derive_profile(key, 3, fam);
            for r in 0..4u32 {
                let wire = crate::morph::wrap(key, &plain_frame, &prof, r);
                let (h, p) = open_wire(key, &wire).expect("morphed frame");
                assert_eq!(
                    (h.session_id, h.burst_id, p.as_slice()),
                    (0x1234, 77, &b"hello-morph"[..])
                );
            }
        }
        // junk of any length is rejected
        for len in [0usize, 1, 31, 32, 100, 1400] {
            let mut junk = vec![0u8; len];
            crate::util::fill_random(&mut junk);
            assert!(open_wire(key, &junk).is_none());
        }
    }

    #[test]
    fn profile_flaps_are_damped_but_escalation_is_instant() {
        // nothing published yet: take the candidate
        assert_eq!(profile_hysteresis(255, 0, 0), (0, 0));
        // calm -> blackout / stealth at once
        assert_eq!(profile_hysteresis(0, 3, 0), (3, 0));
        assert_eq!(profile_hysteresis(0, 1, 0), (1, 0));
        // blackout -> calm needs RELAX_AFTER_UPDATES calm updates in a row
        let (mut cur, mut streak) = (3u8, 0u8);
        for i in 1..RELAX_AFTER_UPDATES {
            let r = profile_hysteresis(cur, 0, streak);
            assert_eq!(r, (3, i), "still blackout after {i} calm update(s)");
            cur = r.0;
            streak = r.1;
        }
        assert_eq!(profile_hysteresis(cur, 0, streak), (0, 0));
        // an escalation in the middle resets the countdown
        assert_eq!(profile_hysteresis(3, 3, 2), (3, 0));
        // rf (poor link) -> stealth (censor pressure) is more severe, so it is immediate too
        assert_eq!(profile_hysteresis(2, 1, 0), (1, 0));
    }

    #[test]
    fn chaff_scales_with_pressure() {
        assert_eq!(chaff_count(0), 0);
        assert_eq!(chaff_count(499), 0);
        assert_eq!(chaff_count(500), 1);
        assert_eq!(chaff_count(699), 1);
        assert_eq!(chaff_count(700), 2);
        assert_eq!(chaff_count(849), 2);
        assert_eq!(chaff_count(850), 3);
        assert_eq!(chaff_count(1000), 3);
        assert_eq!(chaff_count(u16::MAX), 3);
    }

    #[test]
    fn open_wire_survives_alternating_plain_and_morphed_frames() {
        let key = b"alternating-forms-psk-0123456789";
        let hdr = SbsxHeader {
            wire_salt: [9, 8, 7, 6],
            session_id: 7,
            burst_id: 1,
            shard_idx: 0,
            data_k: 1,
            parity_m: 0,
            flags: 0,
            payload_len: 0,
        };
        let plain = seal_frame(key, &hdr, b"x-alternate", 0);
        let prof = crate::morph::derive_profile(key, 11, crate::morph::Family::Web);
        for i in 0..12u32 {
            let wire = if i % 3 == 0 {
                plain.clone()
            } else {
                crate::morph::wrap(key, &plain, &prof, i)
            };
            let (h, p) = open_wire(key, &wire).expect("either form must open, in any order");
            assert_eq!((h.session_id, p.as_slice()), (7, &b"x-alternate"[..]));
        }
    }

    #[test]
    fn adaptive_sbsx_parity_and_per_session_hint_work() {
        let low = adaptive_sbsx_parity(8, 0.01, 1.0, 8);
        let mid = adaptive_sbsx_parity(8, 0.20, 3.0, 8);
        let high = adaptive_sbsx_parity(8, 0.45, 5.0, 8);
        assert!(low <= mid && mid <= high && high <= 8);
        assert!(!should_escalate_to_rateless(0.10, 0));
        assert!(should_escalate_to_rateless(0.42, 0));
        assert!(should_escalate_to_rateless(0.05, 3));

        let key = b"session-hint-test-key-0123456789";
        let hdr = SbsxHeader {
            wire_salt: [1, 2, 3, 4],
            session_id: 9,
            burst_id: 2,
            shard_idx: 0,
            data_k: 1,
            parity_m: 0,
            flags: 0,
            payload_len: 0,
        };
        let plain = seal_frame(key, &hdr, b"dual-peer", 0);
        let morphed = crate::morph::wrap(
            key,
            &plain,
            &crate::morph::derive_profile(key, 1, crate::morph::Family::Quic),
            0,
        );
        let (mut h_plain, mut h_morph) = (false, false);
        assert!(open_wire_with_hint(key, &plain, &mut h_plain).is_some());
        assert!(!h_plain);
        assert!(open_wire_with_hint(key, &morphed, &mut h_morph).is_some());
        assert!(h_morph);
    }
}
