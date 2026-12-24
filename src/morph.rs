//! MORPH: unilateral, key-derived, learned packet-size morphing for SBS-X (`sbsx://`).
//!
//! SBS-X frames are already random-looking bytes, but their *sizes* are not: bulk shards are
//! ~1150 bytes, control frames are ~30-90 bytes, and the only length obfuscation is a uniform
//! 0..=64 byte pad. A censor that cannot read the content can still classify that bimodal size
//! pattern. MORPH reshapes the size distribution of every datagram:
//!
//! * **Size grid.** Each datagram is padded up to a size from a small per-epoch grid. The grid is
//!   derived from the shared key, the epoch and the chosen *family* (`quic`, `video`, `web`):
//!   every family starts from the anchor sizes typical for that kind of traffic and adds a
//!   secret-derived jitter, so two deployments never share the same grid and the grid drifts
//!   every epoch (default 10 minutes, `PEYVAND_MORPH_EPOCH_SECS`).
//! * **Unilateral.** Padding is appended and a 2-byte masked length trailer says where the real
//!   frame ends. The receiver needs no knowledge of the grid, family or epoch, so there is no
//!   negotiation and no clock-sync requirement. The receiver of the new code accepts both plain
//!   and morphed frames, so deployments can be upgraded in any order and MORPH enabled per side.
//! * **Learned.** In `auto` mode the family for the next epoch is chosen by the tunnel's carrier
//!   bandit (`intelligence`): each family is an arm (`morph-quic`, ...) that is rewarded by the
//!   real link quality measured while it was active, so the tunnel learns which disguise
//!   survives on this particular path and forgets it as the bandit's staleness decay kicks in.
//!
//! Limits (be honest about them): this shapes *sizes* only, not timing. Families are limited to
//! ones whose largest sizes fit an SBS-X shard (1120 bytes of payload), so a "voip" or "dns"
//! family is deliberately not offered. Padding costs bandwidth (small control frames grow to the
//! first grid size above them). Prior art exists for the ideas (secret-derived length
//! distributions in ScrambleSuit/obfs4, protocol mimicry in Marionette); nothing here is a
//! guarantee against a censor.
//!
//! `PEYVAND_MORPH=off|quic|video|web|auto` (default `off`; `on` = `auto`).

use crate::util::{fill_random, now_unix, rand_bytes};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

/// Length trailer appended to every morphed datagram.
pub const TRAILER_LEN: usize = 2;
/// Smallest inner frame (SBS-X standard header 14 + tag 16).
pub const MIN_INNER: usize = 30;
/// Largest datagram MORPH ever produces (stays below a typical 1400-byte path MTU).
pub const MAX_WIRE: usize = 1350;
/// Bytes in front of the trailer that seed the length mask.
const MASK_CTX: usize = 8;
const DEFAULT_EPOCH_SECS: u64 = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Quic,
    Video,
    Web,
}

impl Family {
    pub const ALL: [Family; 3] = [Family::Quic, Family::Video, Family::Web];

    pub fn as_str(self) -> &'static str {
        match self {
            Family::Quic => "quic",
            Family::Video => "video",
            Family::Web => "web",
        }
    }

    /// Name of the bandit arm that tracks this family (<= 32 bytes).
    pub fn carrier_name(self) -> &'static str {
        match self {
            Family::Quic => "morph-quic",
            Family::Video => "morph-video",
            Family::Web => "morph-web",
        }
    }

    pub fn parse(s: &str) -> Option<Family> {
        match s.trim().to_ascii_lowercase().as_str() {
            "quic" => Some(Family::Quic),
            "video" => Some(Family::Video),
            "web" | "tls" | "https" => Some(Family::Web),
            _ => None,
        }
    }

    fn from_carrier_name(s: &str) -> Option<Family> {
        Family::ALL.iter().copied().find(|f| f.carrier_name() == s)
    }

    fn code(self) -> u8 {
        match self {
            Family::Quic => 1,
            Family::Video => 2,
            Family::Web => 3,
        }
    }

    /// Anchor sizes typical for the traffic type. The largest anchor is always above the largest
    /// SBS-X frame (14 + 1120 + 64 pad + 16 + 2 = 1216) so bulk frames fit the grid too.
    fn anchors(self) -> &'static [u16] {
        match self {
            Family::Quic => &[73, 128, 260, 540, 1200, 1290],
            Family::Video => &[180, 420, 880, 1240, 1340],
            Family::Web => &[66, 120, 330, 700, 1250, 1330],
        }
    }
}

/// The size grid of one family in one epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub family: Family,
    /// Ascending, de-duplicated datagram sizes.
    pub sizes: Vec<u16>,
}

fn prf(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(b"peyvand/morph/v1");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Deterministic grid for `(key, epoch, family)`: anchors plus 0..=10 bytes of secret jitter each.
pub fn derive_profile(key: &[u8], epoch: u64, family: Family) -> Profile {
    derive_profile_salted(key, epoch, family, 0)
}

/// Like `derive_profile` with a per-instance salt. The receiver never needs the grid, so the
/// salt is free: every client process gets its own grid even when many share one PSK.
pub fn derive_profile_salted(key: &[u8], epoch: u64, family: Family, salt: u64) -> Profile {
    let d = prf(
        key,
        &[
            b"grid",
            &epoch.to_be_bytes(),
            &[family.code()],
            &salt.to_be_bytes(),
        ],
    );
    let mut sizes: Vec<u16> = family
        .anchors()
        .iter()
        .enumerate()
        .map(|(i, &a)| (a + (d[i % 32] % 11) as u16).min(MAX_WIRE as u16))
        .collect();
    sizes.sort_unstable();
    sizes.dedup();
    Profile { family, sizes }
}

fn len_mask(key: &[u8], ctx: &[u8]) -> u16 {
    let d = prf(key, &[b"len", ctx]);
    u16::from_be_bytes([d[0], d[1]])
}

/// Pads `frame` up to a grid size and appends the masked length trailer. `r` is a random number
/// (one in four datagrams uses the second-smallest fitting size instead of the smallest, so a
/// given frame length does not always map to the same wire size). A frame that does not fit any
/// grid size gets only the trailer. Frames shorter than `MIN_INNER` are returned unchanged
/// (the receiver then falls back to plain handling).
pub fn wrap(key: &[u8], frame: &[u8], p: &Profile, r: u32) -> Vec<u8> {
    if frame.len() < MIN_INNER || frame.len() > u16::MAX as usize {
        return frame.to_vec();
    }
    let need = frame.len() + TRAILER_LEN;
    let mut fit = p.sizes.iter().map(|&s| s as usize).filter(|&s| s >= need);
    let target = match (fit.next(), fit.next()) {
        (Some(a), Some(b)) => {
            if r % 4 == 0 {
                b
            } else {
                a
            }
        }
        (Some(a), None) => a,
        (None, _) => need,
    };
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(frame);
    let pad = target - need;
    if pad > 0 {
        let mut z = vec![0u8; pad];
        fill_random(&mut z);
        out.extend_from_slice(&z);
    }
    out.extend_from_slice(&[0u8; TRAILER_LEN]);
    let n = out.len();
    let mask = len_mask(key, &out[n - TRAILER_LEN - MASK_CTX..n - TRAILER_LEN]);
    let masked = (frame.len() as u16) ^ mask;
    out[n - TRAILER_LEN..].copy_from_slice(&masked.to_be_bytes());
    out
}

/// Returns the inner frame of a morphed datagram. `None` for anything too short or whose length
/// trailer points outside the datagram. A plain (never morphed) datagram can still decode to
/// some slice by chance; the caller authenticates it, which rejects it.
pub fn unwrap<'a>(key: &[u8], raw: &'a [u8]) -> Option<&'a [u8]> {
    if raw.len() < MIN_INNER + TRAILER_LEN {
        return None;
    }
    let n = raw.len();
    let mask = len_mask(key, &raw[n - TRAILER_LEN - MASK_CTX..n - TRAILER_LEN]);
    let masked = u16::from_be_bytes([raw[n - 2], raw[n - 1]]);
    let len = (masked ^ mask) as usize;
    if len < MIN_INNER || len > n - TRAILER_LEN {
        return None;
    }
    Some(&raw[..len])
}

// ---------------------------------------------------------------------------------------------
// Runtime: mode, epoch, cached profile, learned family choice
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Off,
    Fixed(Family),
    Auto,
}

pub fn parse_mode(v: &str) -> Mode {
    let v = v.trim().to_ascii_lowercase();
    match v.as_str() {
        "" | "off" | "0" | "no" | "false" => Mode::Off,
        "on" | "auto" | "1" | "yes" | "true" => Mode::Auto,
        other => match Family::parse(other) {
            Some(f) => Mode::Fixed(f),
            None => Mode::Off,
        },
    }
}

pub fn mode() -> Mode {
    static M: OnceLock<Mode> = OnceLock::new();
    *M.get_or_init(|| parse_mode(&std::env::var("PEYVAND_MORPH").unwrap_or_default()))
}

pub fn enabled() -> bool {
    mode() != Mode::Off
}

/// Random per process: de-correlates clients that share a PSK (grid and epoch boundaries).
fn instance_salt() -> u64 {
    static S: OnceLock<u64> = OnceLock::new();
    *S.get_or_init(|| u64::from_be_bytes(rand_bytes::<8>()))
}

fn epoch_secs() -> u64 {
    static E: OnceLock<u64> = OnceLock::new();
    *E.get_or_init(|| {
        std::env::var("PEYVAND_MORPH_EPOCH_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_EPOCH_SECS)
            .clamp(60, 86_400)
    })
}

struct Active {
    epoch: u64,
    /// The key the profile was derived for. Compared as bytes: the old per-frame key fingerprint
    /// cost one HMAC for every datagram sent.
    key: Vec<u8>,
    profile: Arc<Profile>,
}

static CACHE: RwLock<Option<Active>> = RwLock::new(None);
/// Set when the startup self-check of a derived profile fails: MORPH then stays off (fail-open).
static BROKEN: AtomicBool = AtomicBool::new(false);
static WRAPPED_FRAMES: AtomicU64 = AtomicU64::new(0);
static INNER_BYTES: AtomicU64 = AtomicU64::new(0);
static WIRE_BYTES: AtomicU64 = AtomicU64::new(0);

/// Wrap/unwrap round trip of synthetic frames (smallest, mid, largest) through `p`. Run once per
/// derived profile, so a bug in the shaping can never silently break the tunnel: if it fails,
/// MORPH switches itself off and the carrier keeps working with plain frames.
pub fn self_check(key: &[u8], p: &Profile) -> bool {
    for len in [MIN_INNER, 200usize, 1216] {
        let frame: Vec<u8> = (0..len)
            .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
            .collect();
        for r in [0u32, 1] {
            let w = wrap(key, &frame, p, r);
            if w.len() > MAX_WIRE || unwrap(key, &w) != Some(&frame[..]) {
                return false;
            }
        }
    }
    true
}

/// Candidate arms in an order that rotates with the epoch (secret-derived), so before the bandit
/// has any data it explores the families in a pseudo-random but key-private order.
pub fn rotated_candidates(key: &[u8], epoch: u64) -> [&'static str; 3] {
    let d = prf(key, &[b"rot", &epoch.to_be_bytes()]);
    let off = (d[0] % 3) as usize;
    let all = Family::ALL;
    [
        all[off % 3].carrier_name(),
        all[(off + 1) % 3].carrier_name(),
        all[(off + 2) % 3].carrier_name(),
    ]
}

fn choose_family(key: &[u8], epoch: u64) -> Family {
    let cands = rotated_candidates(key, epoch);
    crate::intelligence::recommended_global_carrier(&cands)
        .and_then(|name| Family::from_carrier_name(&name))
        .unwrap_or(Family::Quic)
}

/// The profile to use right now for `key` (`None` when MORPH is off). Cached per epoch. The hot
/// path (every datagram) only takes a read lock; the write lock is taken once per epoch.
pub fn profile_for_key(key: &[u8], now: u64) -> Option<Arc<Profile>> {
    let m = mode();
    if m == Mode::Off || BROKEN.load(Relaxed) {
        return None;
    }
    let len = epoch_secs();
    // Per-instance phase: clients sharing a PSK do not all change grid at the same second.
    let epoch = now.saturating_add(instance_salt() % len) / len;
    {
        let g = CACHE.read().unwrap_or_else(|e| e.into_inner());
        if let Some(a) = g.as_ref() {
            if a.epoch == epoch && a.key.as_slice() == key {
                return Some(a.profile.clone());
            }
        }
    }
    let mut g = CACHE.write().unwrap_or_else(|e| e.into_inner());
    if let Some(a) = g.as_ref() {
        if a.epoch == epoch && a.key.as_slice() == key {
            return Some(a.profile.clone());
        }
    }
    let family = match m {
        Mode::Fixed(f) => f,
        Mode::Auto => choose_family(key, epoch),
        Mode::Off => return None,
    };
    let profile = Arc::new(derive_profile_salted(key, epoch, family, instance_salt()));
    if !self_check(key, &profile) {
        BROKEN.store(true, Relaxed);
        eprintln!(
            "[morph] self-check failed for family {}: MORPH disabled, plain frames are used",
            family.as_str()
        );
        return None;
    }
    *g = Some(Active {
        epoch,
        key: key.to_vec(),
        profile: profile.clone(),
    });
    Some(profile)
}

/// Zero-copy in-place MORPH wrapper: pads `frame` directly inside its existing `Vec<u8>` buffer
/// and appends the 2-byte keyed-masked length trailer, eliminating two heap allocations per packet.
pub fn wrap_in_place(key: &[u8], mut frame: Vec<u8>, p: &Profile, r: u32) -> Vec<u8> {
    let orig_len = frame.len();
    if orig_len < MIN_INNER || orig_len > u16::MAX as usize {
        return frame;
    }
    let need = orig_len + TRAILER_LEN;
    let mut fit = p.sizes.iter().map(|&s| s as usize).filter(|&s| s >= need);
    let target = match (fit.next(), fit.next()) {
        (Some(a), Some(b)) => {
            if r % 4 == 0 {
                b
            } else {
                a
            }
        }
        (Some(a), None) => a,
        (None, _) => need,
    };
    let pad = target - need;
    frame.reserve(target - orig_len);
    frame.resize(target, 0);
    if pad > 0 {
        fill_random(&mut frame[orig_len..orig_len + pad]);
    }
    let n = frame.len();
    let mask = len_mask(key, &frame[n - TRAILER_LEN - MASK_CTX..n - TRAILER_LEN]);
    let masked = (orig_len as u16) ^ mask;
    frame[n - TRAILER_LEN..].copy_from_slice(&masked.to_be_bytes());
    frame
}

/// Applies the active profile to an already sealed SBS-X frame (no-op when MORPH is off).
pub fn wrap_frame(key: &[u8], frame: Vec<u8>) -> Vec<u8> {
    match profile_for_key(key, now_unix()) {
        Some(p) => {
            let inner_len = frame.len() as u64;
            let r = u32::from_be_bytes(rand_bytes::<4>());
            let w = wrap_in_place(key, frame, &p, r);
            WRAPPED_FRAMES.fetch_add(1, Relaxed);
            INNER_BYTES.fetch_add(inner_len, Relaxed);
            WIRE_BYTES.fetch_add(w.len() as u64, Relaxed);
            w
        }
        None => frame,
    }
}

/// Bandit arm name of the family in use, for feeding link quality back into the learner.
pub fn active_carrier_name() -> Option<&'static str> {
    if !enabled() {
        return None;
    }
    let g = CACHE.read().unwrap_or_else(|e| e.into_inner());
    g.as_ref().map(|a| a.profile.family.carrier_name())
}

/// `(frames, inner bytes, wire bytes)` since start. Wire minus inner is the padding overhead.
pub fn overhead() -> (u64, u64, u64) {
    (
        WRAPPED_FRAMES.load(Relaxed),
        INNER_BYTES.load(Relaxed),
        WIRE_BYTES.load(Relaxed),
    )
}

/// One-line status for the live report.
pub fn status_line() -> String {
    let (frames, inner, wire) = overhead();
    let pct = if inner > 0 {
        (wire.saturating_sub(inner)) as f64 * 100.0 / inner as f64
    } else {
        0.0
    };
    let (fam, sizes) = {
        let g = CACHE.read().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some(a) => (a.profile.family.as_str(), format!("{:?}", a.profile.sizes)),
            None => ("-", "[]".to_string()),
        }
    };
    let broken = if BROKEN.load(Relaxed) {
        " (DISABLED by self-check)"
    } else {
        ""
    };
    format!(
        "family {fam}, grid {sizes}, {frames} frames shaped, padding overhead {pct:.1}%{broken}\n"
    )
}

/// Random factor in permille, 600..=1600, applied to the inter-burst pacing gap.
pub fn jitter_permille(r: u16) -> u64 {
    600 + (r as u64 % 1001)
}

/// With MORPH on, the pacing gap between bursts is multiplied by a random 0.6x..1.6x so the
/// packet *timing* is not a fixed metronome either. Zero gaps and MORPH-off stay unchanged.
pub fn jitter_gap(gap: Duration) -> Duration {
    if gap.is_zero() || !enabled() {
        return gap;
    }
    let f = jitter_permille(u16::from_be_bytes(rand_bytes::<2>()));
    gap.mul_f64(f as f64 / 1000.0)
}

/// Keepalive factor in permille, 500..=1200: never above 1.2x the base, so a 20 s keepalive stays
/// under the ~30 s UDP NAT timeout that matters most (the datagram jitter may stretch to 1.6x).
pub fn keepalive_permille(r: u16) -> u64 {
    500 + (r as u64 % 701)
}

/// Next keepalive interval. A ping every exactly 20 s is a beacon; with MORPH on it varies between
/// 0.5x and 1.2x. MORPH off keeps the exact interval.
pub fn jitter_keepalive(base: Duration) -> Duration {
    if base.is_zero() || !enabled() {
        return base;
    }
    base.mul_f64(keepalive_permille(u16::from_be_bytes(rand_bytes::<2>())) as f64 / 1000.0)
}

/// A datagram size drawn from the active grid (used to shape the preflight junk), if any.
pub fn random_grid_size() -> Option<usize> {
    let g = CACHE.read().unwrap_or_else(|e| e.into_inner());
    let a = g.as_ref()?;
    if a.profile.sizes.is_empty() {
        return None;
    }
    let i = (rand_bytes::<1>()[0] as usize) % a.profile.sizes.len();
    Some(a.profile.sizes[i] as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const KEY: &[u8] = b"morph-test-key-0123456789abcdef!";

    fn fake_frame(len: usize) -> Vec<u8> {
        let mut f = vec![0u8; len];
        fill_random(&mut f);
        f
    }

    #[test]
    fn roundtrip_for_every_frame_length_family_and_choice() {
        for fam in Family::ALL {
            for epoch in [0u64, 1, 12345] {
                let p = derive_profile(KEY, epoch, fam);
                for len in MIN_INNER..=1216 {
                    for r in [0u32, 1] {
                        let f = fake_frame(len);
                        let w = wrap(KEY, &f, &p, r);
                        assert!(w.len() >= len + TRAILER_LEN);
                        assert!(w.len() <= MAX_WIRE);
                        assert_eq!(unwrap(KEY, &w), Some(&f[..]), "len {len} fam {fam:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn wire_sizes_come_from_the_grid() {
        for fam in Family::ALL {
            let p = derive_profile(KEY, 7, fam);
            for len in MIN_INNER..=1216 {
                for r in [0u32, 1, 2, 3, 4] {
                    let w = wrap(KEY, &fake_frame(len), &p, r);
                    assert!(
                        p.sizes.contains(&(w.len() as u16)),
                        "len {len} -> {} not in grid",
                        w.len()
                    );
                }
            }
        }
    }

    #[test]
    fn grid_is_key_and_epoch_dependent_but_deterministic() {
        assert_eq!(
            derive_profile(KEY, 5, Family::Quic),
            derive_profile(KEY, 5, Family::Quic)
        );
        let by_key: HashSet<Vec<u16>> = (0u8..8)
            .map(|i| derive_profile(&[i; 16], 5, Family::Web).sizes)
            .collect();
        assert!(by_key.len() > 1, "different keys must give different grids");
        let by_epoch: HashSet<Vec<u16>> = (0u64..8)
            .map(|e| derive_profile(KEY, e, Family::Video).sizes)
            .collect();
        assert!(by_epoch.len() > 1, "the grid must drift between epochs");
    }

    #[test]
    fn grids_are_sorted_bounded_and_cover_the_largest_frame() {
        for fam in Family::ALL {
            for epoch in 0u64..20 {
                let p = derive_profile(KEY, epoch, fam);
                assert!(p.sizes.windows(2).all(|w| w[0] < w[1]));
                assert!(p.sizes.iter().all(|&s| (s as usize) <= MAX_WIRE));
                assert!(
                    *p.sizes.last().unwrap() as usize >= 1216,
                    "bulk frames must fit the grid"
                );
            }
        }
    }

    #[test]
    fn garbage_and_tampering_are_rejected_or_differ() {
        assert!(unwrap(KEY, &[]).is_none());
        assert!(unwrap(KEY, &[0u8; 20]).is_none());
        assert!(unwrap(KEY, &[0u8; MIN_INNER + TRAILER_LEN - 1]).is_none());
        let p = derive_profile(KEY, 1, Family::Quic);
        let f = fake_frame(200);
        let mut w = wrap(KEY, &f, &p, 0);
        let n = w.len();
        w[n - 1] ^= 0x01;
        assert_ne!(
            unwrap(KEY, &w),
            Some(&f[..]),
            "a flipped trailer must not decode to the frame"
        );
    }

    #[test]
    fn short_frames_pass_through_and_oversize_frames_get_only_the_trailer() {
        let p = derive_profile(KEY, 1, Family::Quic);
        let short = fake_frame(MIN_INNER - 1);
        assert_eq!(wrap(KEY, &short, &p, 0), short);
        let big = fake_frame(1400);
        let w = wrap(KEY, &big, &p, 0);
        assert_eq!(w.len(), 1400 + TRAILER_LEN);
        assert_eq!(unwrap(KEY, &w), Some(&big[..]));
    }

    #[test]
    fn mode_parsing() {
        assert_eq!(parse_mode(""), Mode::Off);
        assert_eq!(parse_mode("off"), Mode::Off);
        assert_eq!(parse_mode("garbage"), Mode::Off);
        assert_eq!(parse_mode("ON"), Mode::Auto);
        assert_eq!(parse_mode("auto"), Mode::Auto);
        assert_eq!(parse_mode("Video"), Mode::Fixed(Family::Video));
        assert_eq!(parse_mode("tls"), Mode::Fixed(Family::Web));
    }

    #[test]
    fn candidate_rotation_is_a_permutation() {
        for epoch in 0u64..30 {
            let c = rotated_candidates(KEY, epoch);
            let set: HashSet<&str> = c.iter().copied().collect();
            assert_eq!(set.len(), 3);
            for name in c {
                assert!(Family::from_carrier_name(name).is_some());
                assert!(name.len() <= 32);
            }
        }
    }

    #[test]
    fn timing_jitter_stays_in_bounds() {
        for r in 0..=u16::MAX {
            let f = jitter_permille(r);
            assert!((600..=1600).contains(&f), "{r} -> {f}");
        }
        assert_eq!(jitter_gap(Duration::ZERO), Duration::ZERO);
        if !enabled() {
            assert_eq!(
                jitter_gap(Duration::from_millis(10)),
                Duration::from_millis(10)
            );
        } else {
            let g = jitter_gap(Duration::from_millis(100));
            assert!(g >= Duration::from_millis(60) && g <= Duration::from_millis(160));
        }
    }

    #[test]
    fn self_check_accepts_real_profiles_and_rejects_a_broken_one() {
        for fam in Family::ALL {
            for epoch in 0u64..10 {
                assert!(self_check(KEY, &derive_profile(KEY, epoch, fam)));
            }
        }
        let too_big = Profile {
            family: Family::Quic,
            sizes: vec![2000],
        };
        assert!(
            !self_check(KEY, &too_big),
            "a grid above MAX_WIRE must be caught"
        );
    }

    #[test]
    fn status_line_is_well_formed() {
        let l = status_line();
        assert!(l.contains("family") && l.contains("padding overhead") && l.ends_with('\n'));
    }

    #[test]
    fn salted_grids_differ_per_instance_but_stay_valid() {
        let grids: HashSet<Vec<u16>> = (0u64..12)
            .map(|salt| derive_profile_salted(KEY, 5, Family::Web, salt).sizes)
            .collect();
        assert!(
            grids.len() > 1,
            "instances sharing a PSK must not share one grid"
        );
        assert_eq!(
            derive_profile(KEY, 5, Family::Web),
            derive_profile_salted(KEY, 5, Family::Web, 0)
        );
        for salt in 0u64..40 {
            assert!(self_check(
                KEY,
                &derive_profile_salted(KEY, 9, Family::Quic, salt)
            ));
        }
    }

    #[test]
    fn keepalive_jitter_never_exceeds_the_nat_safe_bound() {
        for r in 0..=u16::MAX {
            let f = keepalive_permille(r);
            assert!((500..=1200).contains(&f), "{r} -> {f}");
        }
        assert_eq!(jitter_keepalive(Duration::ZERO), Duration::ZERO);
        if !enabled() {
            assert_eq!(
                jitter_keepalive(Duration::from_secs(20)),
                Duration::from_secs(20)
            );
        } else {
            let d = jitter_keepalive(Duration::from_secs(20));
            assert!(d >= Duration::from_secs(10) && d <= Duration::from_secs(24));
        }
    }

    #[test]
    fn wrap_in_place_matches_wrap_contract() {
        for fam in Family::ALL {
            let p = derive_profile(KEY, 42, fam);
            for len in [MIN_INNER, 120usize, 500, 1216] {
                let f = fake_frame(len);
                let w = wrap_in_place(KEY, f.clone(), &p, 0);
                assert!(w.len() <= MAX_WIRE);
                assert!(p.sizes.contains(&(w.len() as u16)));
                assert_eq!(unwrap(KEY, &w), Some(f.as_slice()));
            }
        }
    }
}
