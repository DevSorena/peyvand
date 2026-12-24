//! Chameleon (آفتاب‌پرست): authenticated clients also see the *real* site's TLS flight.
//!
//! `camo.rs` already hides the tunnel behind a TLS 1.3 look: the ClientHello carries an HMAC
//! proof in its `random`/`session_id`, and anyone who fails it is mirrored to a real decoy
//! site. What it still does for *authenticated* clients is send a synthetic server flight whose
//! record sizes are derived from the SNI. A sharp classifier can tell a synthetic flight from the
//! site's real one (extension order, certificate chain length, record coalescing).
//!
//! Flight transplant removes that tell. For an authenticated client that announced support, the
//! Exit connects to the real site named in `--camo-fallback`, forwards the client's ClientHello,
//! collects the *real* ServerHello + CCS + encrypted handshake records, relays them verbatim, then
//! closes the site connection and appends a *marker record* (an application-data-looking record
//! of 180..260 bytes whose first 16 bytes are an HMAC under the shared secret). The client reads
//! records until it sees the marker, then sends its usual CCS + Finished and the tunnel starts
//! exactly as before. Nobody on the path can tell the marker from a NewSessionTicket.
//!
//! Compatibility is by negotiation, not by flag day:
//!   * a client with `PEYVAND_CAMO_TRANSPLANT=on` stamps a 2-byte capability into the
//!     (otherwise random) tail of its `session_id`, masked with the same HMAC mask as the
//!     timestamp, so it is invisible without the secret;
//!   * a server transplants only for stamped clients, only when enabled, only when a fallback
//!     site is configured, and only inside a per-minute budget (it never hammers the real site);
//!   * any failure on the server falls back to the old synthetic flight;
//!   * a new client talking to an old server sees the legacy flight and finishes after a short
//!     silence (`LEGACY_GRACE_MS`), at the price of that delay.
//!
//! Off by default. The pure parts (flight collector, marker, capability stamp, budget) are
//! unit-tested; the two async functions follow the patterns already used in `camo.rs`.

use crate::util::{ct_eq, fill_random, rand_range};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const CAP_MAGIC: [u8; 2] = [0xA7, 0xC3];
pub const MAX_FLIGHT_BYTES: usize = 24 * 1024;
pub const QUIET_MS: u64 = 250;
pub const HARD_MS: u64 = 2500;
pub const LEGACY_GRACE_MS: u64 = 1200;
pub const TRANSPLANTS_PER_MIN: usize = 120;
const MAX_REC_BODY: usize = 16640;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        matches!(
            std::env::var("PEYVAND_CAMO_TRANSPLANT")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "on" | "true" | "yes"
        )
    })
}

fn prf(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// The camo timestamp mask for a ClientHello nonce (same value `camo.rs` derives).
pub fn mask_of(secret: &[u8], nonce16: &[u8]) -> [u8; 32] {
    prf(secret, &[b"ts", nonce16])
}

/// Stamp the capability into `sid[8..10]` (camo only uses `sid[..8]`). Pure form.
pub fn stamp_capability_if(on: bool, sid: &mut [u8; 32], mask: &[u8; 32]) {
    if on {
        sid[8] = CAP_MAGIC[0] ^ mask[8];
        sid[9] = CAP_MAGIC[1] ^ mask[9];
    }
}

pub fn stamp_capability(sid: &mut [u8; 32], mask: &[u8; 32]) {
    stamp_capability_if(enabled(), sid, mask);
}

/// Did the client announce transplant support? (False positive for a legacy client: 2^-16.)
pub fn is_capable(sid: &[u8; 32], mask: &[u8; 32]) -> bool {
    (sid[8] ^ mask[8]) == CAP_MAGIC[0] && (sid[9] ^ mask[9]) == CAP_MAGIC[1]
}

/// The server's decision input: capability bit of an already authenticated hello.
pub fn client_wants_transplant(secret: &[u8], random: &[u8; 32], sid: &[u8; 32]) -> bool {
    let mask = mask_of(secret, &random[..16]);
    is_capable(sid, &mask)
}

fn marker(secret: &[u8], sid: &[u8; 32]) -> [u8; 16] {
    let t = prf(secret, &[b"chm-end", sid]);
    let mut m = [0u8; 16];
    m.copy_from_slice(&t[..16]);
    m
}

/// A TLS application-data record whose body starts with the 16-byte end-of-flight marker.
pub fn marker_record(secret: &[u8], sid: &[u8; 32], body_len: usize) -> Vec<u8> {
    let n = body_len.clamp(32, 400);
    let mut body = vec![0u8; n];
    fill_random(&mut body);
    body[..16].copy_from_slice(&marker(secret, sid));
    let mut rec = Vec::with_capacity(5 + n);
    rec.extend_from_slice(&[0x17, 3, 3, (n >> 8) as u8, (n & 0xFF) as u8]);
    rec.extend_from_slice(&body);
    rec
}

pub fn is_marker_body(secret: &[u8], sid: &[u8; 32], body: &[u8]) -> bool {
    body.len() >= 32 && ct_eq(&body[..16], &marker(secret, sid))
}

// ---------------------------------------------------------------------------------------------
// collecting the real flight
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlightStatus {
    Collecting,
    Done,
    Failed,
}

/// Incremental parser for the site's response. Keeps only whole records. Times are milliseconds
/// since the ClientHello was sent.
#[derive(Debug, Default)]
pub struct FlightCollector {
    buf: Vec<u8>,
    complete: usize,
    records: usize,
    failed: bool,
    last_rx_ms: u64,
}

impl FlightCollector {
    pub fn new() -> FlightCollector {
        FlightCollector::default()
    }

    pub fn records(&self) -> usize {
        self.records
    }

    pub fn push(&mut self, data: &[u8], now_ms: u64) {
        if self.failed {
            return;
        }
        self.buf.extend_from_slice(data);
        self.last_rx_ms = now_ms;
        self.scan();
        if self.buf.len() > MAX_FLIGHT_BYTES + MAX_REC_BODY + 5 {
            // far more than a handshake flight: do not keep buffering
            self.buf.truncate(self.complete);
        }
    }

    fn scan(&mut self) {
        loop {
            let off = self.complete;
            if self.buf.len() < off + 5 {
                return;
            }
            let t = self.buf[off];
            let v = self.buf[off + 1];
            let len = u16::from_be_bytes([self.buf[off + 3], self.buf[off + 4]]) as usize;
            if !matches!(t, 0x14 | 0x15 | 0x16 | 0x17) || v != 3 || len == 0 || len > MAX_REC_BODY {
                self.failed = true;
                return;
            }
            if self.buf.len() < off + 5 + len {
                return;
            }
            if self.records == 0 && (t != 0x16 || self.buf[off + 5] != 2) {
                // the first thing back must be a ServerHello
                self.failed = true;
                return;
            }
            if t == 0x15 {
                self.failed = true;
                return;
            }
            self.complete = off + 5 + len;
            self.records += 1;
        }
    }

    pub fn status(&self, now_ms: u64) -> FlightStatus {
        if self.failed {
            return FlightStatus::Failed;
        }
        if self.complete >= MAX_FLIGHT_BYTES {
            return FlightStatus::Done;
        }
        if self.records >= 2 && now_ms.saturating_sub(self.last_rx_ms) >= QUIET_MS {
            return FlightStatus::Done;
        }
        if now_ms >= HARD_MS {
            return if self.records >= 2 {
                FlightStatus::Done
            } else {
                FlightStatus::Failed
            };
        }
        FlightStatus::Collecting
    }

    /// The complete records collected so far (a trailing partial record is dropped).
    pub fn take(&self) -> Vec<u8> {
        self.buf[..self.complete].to_vec()
    }
}

/// Sliding one-minute budget so the Exit never hammers the real site.
#[derive(Debug, Default)]
pub struct Budget {
    stamps: VecDeque<u64>,
}

impl Budget {
    pub fn new() -> Budget {
        Budget::default()
    }

    pub fn allow(&mut self, now_s: u64, per_min: usize) -> bool {
        while self
            .stamps
            .front()
            .map_or(false, |t| now_s.saturating_sub(*t) >= 60)
        {
            self.stamps.pop_front();
        }
        if self.stamps.len() >= per_min {
            return false;
        }
        self.stamps.push_back(now_s);
        true
    }
}

fn budget_allow() -> bool {
    static B: OnceLock<Mutex<Budget>> = OnceLock::new();
    let m = B.get_or_init(|| Mutex::new(Budget::new()));
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    g.allow(crate::util::now_unix(), TRANSPLANTS_PER_MIN)
}

// ---------------------------------------------------------------------------------------------
// async glue (called from camo.rs when enabled)
// ---------------------------------------------------------------------------------------------

/// Server side. Returns the bytes to send as the server flight (real records + marker), or
/// `None` to let `camo.rs` send its synthetic flight instead.
pub async fn server_flight(
    real_site: Option<&str>,
    client_hello_record: &[u8],
    secret: &[u8],
    random: &[u8; 32],
    sid: &[u8; 32],
) -> Option<Vec<u8>> {
    if !enabled() || !client_wants_transplant(secret, random, sid) {
        return None;
    }
    let site = real_site?;
    if !budget_allow() {
        return None;
    }
    let mut s = timeout(CONNECT_TIMEOUT, TcpStream::connect(site))
        .await
        .ok()?
        .ok()?;
    s.write_all(client_hello_record).await.ok()?;
    let start = Instant::now();
    let mut col = FlightCollector::new();
    let mut buf = vec![0u8; 8192];
    loop {
        let now_ms = start.elapsed().as_millis() as u64;
        match col.status(now_ms) {
            FlightStatus::Done => break,
            FlightStatus::Failed => return None,
            FlightStatus::Collecting => {}
        }
        match timeout(Duration::from_millis(QUIET_MS), s.read(&mut buf)).await {
            Ok(Ok(0)) => {
                // the site closed: whatever whole records arrived are the flight
                let end_ms = start.elapsed().as_millis() as u64;
                return if col.records() >= 2
                    && col.status(end_ms.max(HARD_MS)) == FlightStatus::Done
                {
                    let mut f = col.take();
                    f.extend_from_slice(&marker_record(secret, sid, rand_range(180, 260)));
                    Some(f)
                } else {
                    None
                };
            }
            Ok(Ok(n)) => {
                let t = start.elapsed().as_millis() as u64;
                col.push(&buf[..n], t);
            }
            Ok(Err(_)) => return None,
            Err(_) => {}
        }
    }
    let mut flight = col.take();
    flight.extend_from_slice(&marker_record(secret, sid, rand_range(180, 260)));
    Some(flight)
}

async fn read_record<S: AsyncRead + Unpin>(tcp: &mut S) -> anyhow::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 5];
    tcp.read_exact(&mut h).await?;
    let len = u16::from_be_bytes([h[3], h[4]]) as usize;
    if len > MAX_REC_BODY {
        anyhow::bail!("chameleon: oversized record");
    }
    let mut b = vec![0u8; len];
    tcp.read_exact(&mut b).await?;
    Ok((h[0], b))
}

/// Client side, called after the ServerHello record was read. Consumes the rest of the flight:
/// either a transplanted one (ends at the marker record) or the legacy synthetic one
/// (`legacy_appdata` application records, the last of `finished_len` bytes, then silence).
pub async fn client_finish_flight<S: AsyncRead + Unpin>(
    tcp: &mut S,
    secret: &[u8],
    sid: &[u8; 32],
    legacy_appdata: usize,
    finished_len: usize,
) -> anyhow::Result<()> {
    let mut appdata_seen = 0usize;
    let mut last_len = 0usize;
    loop {
        let legacy_complete = appdata_seen >= legacy_appdata && last_len == finished_len;
        let rec = if legacy_complete {
            match timeout(Duration::from_millis(LEGACY_GRACE_MS), read_record(tcp)).await {
                Ok(r) => r?,
                Err(_) => return Ok(()),
            }
        } else {
            read_record(tcp).await?
        };
        match rec.0 {
            0x14 | 0x16 => {}
            0x17 => {
                if is_marker_body(secret, sid, &rec.1) {
                    return Ok(());
                }
                appdata_seen += 1;
                last_len = rec.1.len();
            }
            other => anyhow::bail!("chameleon: unexpected record type {other:#x} in server flight"),
        }
    }
}

/// Traffic profile for first-N-records AnyTLS-style padding (v0.36).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AnyTlsProfile {
    HttpBrowse,
    VideoStream,
    VoiceCall,
    Gaming,
    Off,
}

/// First-N-records padding plan (AnyTLS-style anti-first-flight fingerprinting, v0.36).
///
/// The first 4–6 TLS application records after handshake carry the highest ML/DPI
/// fingerprint signal; this schedule specifies target sizes and micro-burst splits
/// without bloating steady-state bulk transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnyTlsPaddingPlan {
    pub record_targets: Vec<usize>,
    pub split_first_record_at: usize,
    pub jitter_ms_cap: u16,
}

impl AnyTlsPaddingPlan {
    pub fn for_profile(profile: AnyTlsProfile, seed: u64) -> Self {
        let mut s = seed.wrapping_add(0x517c_c1b7_2722_0a95);
        let mut next = || -> usize {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 33) as usize
        };
        let (base, count, jitter): (&[usize], usize, u16) = match profile {
            AnyTlsProfile::HttpBrowse => (&[320, 680, 1240, 900, 1380], 5, 18),
            AnyTlsProfile::VideoStream => (&[420, 1180, 1380, 1380, 1380, 1380], 6, 8),
            AnyTlsProfile::VoiceCall => (&[140, 180, 160, 210, 175], 5, 5),
            AnyTlsProfile::Gaming => (&[96, 128, 160, 144, 192], 5, 4),
            AnyTlsProfile::Off => (&[], 0, 0),
        };
        let mut targets = Vec::with_capacity(count);
        for &b in base.iter().take(count) {
            let delta = (next() % 97) as isize - 48;
            let val = (b as isize + delta).clamp(80, 1420) as usize;
            targets.push(val);
        }
        let split_at = if count > 0 { 24 + (next() % 40) } else { 0 };
        Self {
            record_targets: targets,
            split_first_record_at: split_at,
            jitter_ms_cap: jitter,
        }
    }

    pub fn padded_len_for_record(&self, record_index: usize, payload_len: usize) -> usize {
        match self.record_targets.get(record_index) {
            Some(&target) if target > payload_len => target,
            _ => payload_len,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"chameleon-test-secret-0123456789";

    fn rec(t: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![t, 3, 3, (body.len() >> 8) as u8, (body.len() & 0xFF) as u8];
        r.extend_from_slice(body);
        r
    }

    fn server_hello() -> Vec<u8> {
        let mut b = vec![2u8, 0, 0, 40];
        b.extend_from_slice(&[7u8; 40]);
        rec(0x16, &b)
    }

    fn real_flight() -> Vec<u8> {
        let mut f = server_hello();
        f.extend_from_slice(&rec(0x14, &[1]));
        f.extend_from_slice(&rec(0x17, &vec![9u8; 80]));
        f.extend_from_slice(&rec(0x17, &vec![8u8; 2400]));
        f.extend_from_slice(&rec(0x17, &vec![7u8; 53]));
        f
    }

    #[test]
    fn collector_waits_for_quiet_then_finishes() {
        let f = real_flight();
        let mut c = FlightCollector::new();
        c.push(&f[..30], 10);
        assert_eq!(c.status(20), FlightStatus::Collecting);
        c.push(&f[30..], 40);
        assert_eq!(c.records(), 5);
        assert_eq!(c.status(100), FlightStatus::Collecting);
        assert_eq!(c.status(40 + QUIET_MS), FlightStatus::Done);
        assert_eq!(c.take(), f);
    }

    #[test]
    fn collector_drops_a_trailing_partial_record() {
        let f = real_flight();
        let mut c = FlightCollector::new();
        c.push(&f[..f.len() - 10], 5);
        let got = c.take();
        assert!(got.len() < f.len());
        assert_eq!(c.status(5 + QUIET_MS), FlightStatus::Done);
        // everything kept is whole records of the original
        assert_eq!(&f[..got.len()], &got[..]);
    }

    #[test]
    fn collector_rejects_non_tls_and_alerts() {
        let mut c = FlightCollector::new();
        c.push(b"HTTP/1.1 400 Bad Request\r\n\r\n", 1);
        assert_eq!(c.status(2), FlightStatus::Failed);
        let mut c = FlightCollector::new();
        c.push(&rec(0x15, &[2, 40]), 1);
        assert_eq!(c.status(2), FlightStatus::Failed);
        // a first record that is not a ServerHello
        let mut c = FlightCollector::new();
        c.push(&rec(0x16, &[1, 0, 0, 1, 0]), 1);
        assert_eq!(c.status(2), FlightStatus::Failed);
        // oversized length
        let mut c = FlightCollector::new();
        c.push(&[0x16, 3, 3, 0xFF, 0xFF, 2], 1);
        assert_eq!(c.status(2), FlightStatus::Failed);
    }

    #[test]
    fn collector_hard_timeout_needs_at_least_two_records() {
        let mut c = FlightCollector::new();
        assert_eq!(c.status(HARD_MS), FlightStatus::Failed);
        c.push(&server_hello(), 10);
        assert_eq!(c.status(HARD_MS), FlightStatus::Failed);
        c.push(&rec(0x14, &[1]), 20);
        assert_eq!(c.status(HARD_MS), FlightStatus::Done);
    }

    #[test]
    fn collector_stops_at_the_byte_cap() {
        let mut c = FlightCollector::new();
        c.push(&server_hello(), 1);
        for _ in 0..3 {
            c.push(&rec(0x17, &vec![0u8; 10_000]), 2);
        }
        assert_eq!(c.status(3), FlightStatus::Done);
    }

    #[test]
    fn marker_is_bound_to_secret_and_session() {
        let sid = [5u8; 32];
        let r = marker_record(SECRET, &sid, 200);
        assert_eq!(r[0], 0x17);
        assert_eq!(u16::from_be_bytes([r[3], r[4]]) as usize, r.len() - 5);
        assert_eq!(r.len(), 205);
        assert!(is_marker_body(SECRET, &sid, &r[5..]));
        assert!(!is_marker_body(
            b"another-secret-another-secret-00",
            &sid,
            &r[5..]
        ));
        assert!(!is_marker_body(SECRET, &[6u8; 32], &r[5..]));
        assert!(!is_marker_body(SECRET, &sid, &r[5..20]));
        // two markers differ in their filler
        assert_ne!(
            marker_record(SECRET, &sid, 200),
            marker_record(SECRET, &sid, 200)
        );
        // length is clamped
        assert_eq!(marker_record(SECRET, &sid, 5).len(), 5 + 32);
        assert_eq!(marker_record(SECRET, &sid, 99_999).len(), 5 + 400);
    }

    #[test]
    fn capability_roundtrips_only_with_the_secret() {
        let nonce = [3u8; 16];
        let mask = mask_of(SECRET, &nonce);
        let mut sid = [0x55u8; 32];
        stamp_capability_if(false, &mut sid, &mask);
        assert_eq!(sid, [0x55u8; 32]);
        stamp_capability_if(true, &mut sid, &mask);
        assert!(is_capable(&sid, &mask));
        // the stamped bytes look random without the mask and do not equal the magic
        assert!(sid[8] != CAP_MAGIC[0] || sid[9] != CAP_MAGIC[1]);
        // a different secret does not see the capability
        let other = mask_of(b"another-secret-another-secret-00", &nonce);
        assert!(!is_capable(&sid, &other));
        // the timestamp bytes are untouched
        assert_eq!(&sid[..8], &[0x55u8; 8]);
        let mut random = [0u8; 32];
        random[..16].copy_from_slice(&nonce);
        assert!(client_wants_transplant(SECRET, &random, &sid));
        assert!(!client_wants_transplant(
            b"another-secret-another-secret-00",
            &random,
            &sid
        ));
    }

    #[test]
    fn budget_limits_per_minute_and_recovers() {
        let mut b = Budget::new();
        for i in 0..5 {
            assert!(b.allow(100 + i, 5));
        }
        assert!(!b.allow(110, 5));
        assert!(b.allow(100 + 60, 5));
    }
}
