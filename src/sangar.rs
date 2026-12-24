//! SANGAR (سنگر): Anti-Guillotine, ML-Resistant TCP-443 Baton-Relay Carrier (`sangar://`).
//!
//! Engineered for UDP-blocked / TCP-443-only censorship regimes:
//!   1. **Anti-Flow-Guillotine (`BatonRotationGuard`)**: tracks ephemeral flow age & randomized
//!      4–9 MiB byte caps (seeded from Burn-Clock), triggering prewarm at 75% and cutover at 100%.
//!   2. **Web-Browsing Markov Shaper (`SangarShaper`)**: shapes TLS record sizes and micro-gaps
//!      across `HtmlBurst`, `AssetStream`, and `UserThink` states to defeat ML classifiers.
//!   3. **Zero-Magic Encrypted `BatonToken`**: 68-byte masked handoff token (`nonce || ct || tag`).

use crate::camo::{self, CamoCfg, Replay};
use crate::fallback::FallbackLimiter;
use crate::link;
use crate::util::{ct_eq, rand_bytes, BoxRw};
use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

pub const BATON_NONCE_LEN: usize = 8;
pub const BATON_BODY_LEN: usize = 44;
pub const BATON_TAG_LEN: usize = 16;
pub const BATON_WIRE_LEN: usize = BATON_NONCE_LEN + BATON_BODY_LEN + BATON_TAG_LEN;

const BATON_INNER_MAGIC: &[u8; 4] = b"SGR1";
const SANGAR_FRAME_DATA: u8 = 0x10;
const SANGAR_FRAME_CHAFF: u8 = 0x11;
const SANGAR_FRAME_BATON: u8 = 0x12;
const SANGAR_MAX_CHUNK: usize = 12 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebMarkovState {
    HtmlBurst,
    AssetStream,
    UserThink,
}

#[derive(Clone, Debug)]
pub struct SangarShaper {
    state: WebMarkovState,
    burst_rem: usize,
    rng_state: u64,
}

impl SangarShaper {
    pub fn new(seed: u64) -> Self {
        Self {
            state: WebMarkovState::HtmlBurst,
            burst_rem: 4,
            rng_state: (seed ^ 0xA5A5_5A5A_1337_BEEF).max(1),
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x.max(1);
        x
    }

    pub fn state(&self) -> WebMarkovState {
        self.state
    }

    pub fn next_record_plan(&mut self, pending_bytes: usize) -> (usize, u64) {
        if self.burst_rem == 0 {
            let r = self.next_u64() % 100;
            self.state = match self.state {
                WebMarkovState::HtmlBurst => {
                    if r < 65 {
                        WebMarkovState::AssetStream
                    } else {
                        WebMarkovState::UserThink
                    }
                }
                WebMarkovState::AssetStream => {
                    if r < 25 {
                        WebMarkovState::HtmlBurst
                    } else if r < 85 {
                        WebMarkovState::AssetStream
                    } else {
                        WebMarkovState::UserThink
                    }
                }
                WebMarkovState::UserThink => {
                    if r < 70 {
                        WebMarkovState::HtmlBurst
                    } else {
                        WebMarkovState::AssetStream
                    }
                }
            };
            self.burst_rem = 2 + (self.next_u64() as usize % 6);
        }
        self.burst_rem -= 1;

        let r = self.next_u64();
        let (min_sz, max_sz, delay_us) = match self.state {
            WebMarkovState::HtmlBurst => (320, 1850, 150 + (r % 850)),
            WebMarkovState::AssetStream => (2400, 11_800, 40 + (r % 300)),
            WebMarkovState::UserThink => (
                600,
                3200,
                if pending_bytes > 16_384 {
                    350
                } else {
                    3_500 + (r % 14_000)
                },
            ),
        };
        let target = min_sz + ((r >> 16) as usize % (max_sz - min_sz + 1));
        (
            target.min(pending_bytes.max(1)).min(SANGAR_MAX_CHUNK),
            delay_us,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatonAction {
    Keep,
    PrewarmNext,
    CutoverNow,
}

#[derive(Clone, Debug)]
pub struct BatonRotationGuard {
    started_at: Instant,
    bytes_sent: u64,
    byte_cap: u64,
    age_cap: Duration,
    prewarm_triggered: bool,
}

impl BatonRotationGuard {
    pub fn new(now: Instant, burn_clock_safe_secs: Option<u64>) -> Self {
        let r = u64::from_be_bytes(rand_bytes::<8>());
        let byte_cap = (4 * 1024 * 1024) + (r % (5 * 1024 * 1024));
        let default_age = 55 + ((r >> 24) % 55);
        let age_secs = match burn_clock_safe_secs {
            Some(safe) if safe >= 25 => ((safe as f64) * 0.78) as u64,
            _ => default_age,
        };
        Self {
            started_at: now,
            bytes_sent: 0,
            byte_cap,
            age_cap: Duration::from_secs(age_secs.clamp(25, 1800)),
            prewarm_triggered: false,
        }
    }

    pub fn with_caps(now: Instant, byte_cap: u64, age_cap: Duration) -> Self {
        Self {
            started_at: now,
            bytes_sent: 0,
            byte_cap: byte_cap.max(64 * 1024),
            age_cap: age_cap.max(Duration::from_secs(10)),
            prewarm_triggered: false,
        }
    }

    pub fn record(&mut self, n: usize) {
        self.bytes_sent = self.bytes_sent.saturating_add(n as u64);
    }

    pub fn check(&mut self, now: Instant) -> BatonAction {
        let age = now.duration_since(self.started_at);
        if self.bytes_sent >= self.byte_cap || age >= self.age_cap {
            return BatonAction::CutoverNow;
        }
        let age_frac = age.as_secs_f64() / self.age_cap.as_secs_f64().max(1.0);
        let byte_frac = self.bytes_sent as f64 / self.byte_cap as f64;
        if !self.prewarm_triggered && (age_frac >= 0.75 || byte_frac >= 0.75) {
            self.prewarm_triggered = true;
            return BatonAction::PrewarmNext;
        }
        BatonAction::Keep
    }

    pub fn reset(&mut self, now: Instant, burn_clock_safe_secs: Option<u64>) {
        *self = Self::new(now, burn_clock_safe_secs);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatonToken {
    pub session_id: [u8; 16],
    pub baton_gen: u32,
    pub tx_seq: u64,
    pub rx_ack: u64,
    pub flags: u32,
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn baton_keystream(key: &[u8], nonce: &[u8; BATON_NONCE_LEN]) -> [u8; BATON_BODY_LEN] {
    let b0 = hmac_sha256(key, &[b"peyvand/sangar/baton-ks/0", nonce]);
    let b1 = hmac_sha256(key, &[b"peyvand/sangar/baton-ks/1", nonce]);
    let mut out = [0u8; BATON_BODY_LEN];
    out[..32].copy_from_slice(&b0);
    out[32..].copy_from_slice(&b1[..BATON_BODY_LEN - 32]);
    out
}

impl BatonToken {
    pub fn seal(&self, key: &[u8]) -> [u8; BATON_WIRE_LEN] {
        let nonce = rand_bytes::<BATON_NONCE_LEN>();
        let mut body = [0u8; BATON_BODY_LEN];
        body[0..4].copy_from_slice(BATON_INNER_MAGIC);
        body[4..20].copy_from_slice(&self.session_id);
        body[20..24].copy_from_slice(&self.baton_gen.to_be_bytes());
        body[24..32].copy_from_slice(&self.tx_seq.to_be_bytes());
        body[32..40].copy_from_slice(&self.rx_ack.to_be_bytes());
        body[40..44].copy_from_slice(&self.flags.to_be_bytes());

        let ks = baton_keystream(key, &nonce);
        for i in 0..BATON_BODY_LEN {
            body[i] ^= ks[i];
        }
        let tag = hmac_sha256(key, &[b"peyvand/sangar/baton-mac/v1", &nonce, &body]);
        let mut wire = [0u8; BATON_WIRE_LEN];
        wire[..BATON_NONCE_LEN].copy_from_slice(&nonce);
        wire[BATON_NONCE_LEN..BATON_NONCE_LEN + BATON_BODY_LEN].copy_from_slice(&body);
        wire[BATON_NONCE_LEN + BATON_BODY_LEN..].copy_from_slice(&tag[..BATON_TAG_LEN]);
        wire
    }

    pub fn open(key: &[u8], wire: &[u8]) -> Option<Self> {
        if wire.len() != BATON_WIRE_LEN {
            return None;
        }
        let mut nonce = [0u8; BATON_NONCE_LEN];
        nonce.copy_from_slice(&wire[..BATON_NONCE_LEN]);
        let ct = &wire[BATON_NONCE_LEN..BATON_NONCE_LEN + BATON_BODY_LEN];
        let tag = &wire[BATON_NONCE_LEN + BATON_BODY_LEN..];
        let expected = hmac_sha256(key, &[b"peyvand/sangar/baton-mac/v1", &nonce, ct]);
        if !ct_eq(tag, &expected[..BATON_TAG_LEN]) {
            return None;
        }
        let ks = baton_keystream(key, &nonce);
        let mut pt = [0u8; BATON_BODY_LEN];
        for i in 0..BATON_BODY_LEN {
            pt[i] = ct[i] ^ ks[i];
        }
        if &pt[0..4] != BATON_INNER_MAGIC {
            return None;
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&pt[4..20]);
        Some(Self {
            session_id,
            baton_gen: u32::from_be_bytes(pt[20..24].try_into().ok()?),
            tx_seq: u64::from_be_bytes(pt[24..32].try_into().ok()?),
            rx_ack: u64::from_be_bytes(pt[32..40].try_into().ok()?),
            flags: u32::from_be_bytes(pt[40..44].try_into().ok()?),
        })
    }
}

pub fn wrap_sangar_stream(inner: BoxRw, secret: Vec<u8>) -> BoxRw {
    let (user, app_internal) = duplex(256 * 1024);
    let (mut app_r, mut app_w) = split(app_internal);
    let (mut net_r, mut net_w) = split(inner);

    let secret_tx = secret.clone();
    tokio::spawn(async move {
        let seed = u64::from_be_bytes(rand_bytes::<8>());
        let mut shaper = SangarShaper::new(seed);
        let mut guard = BatonRotationGuard::new(Instant::now(), None);
        let session_id = rand_bytes::<16>();
        let mut baton_gen: u32 = 1;
        let mut tx_seq: u64 = 0;
        let mut buf = vec![0u8; SANGAR_MAX_CHUNK];
        while let Ok(n) = app_r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let mut off = 0usize;
            while off < n {
                let rem = n - off;
                let (take, delay_us) = shaper.next_record_plan(rem);
                let chunk = &buf[off..off + take];
                let mut hdr = [0u8; 3];
                hdr[0] = SANGAR_FRAME_DATA;
                let lb = (chunk.len() as u16).to_be_bytes();
                hdr[1] = lb[0];
                hdr[2] = lb[1];
                if net_w.write_all(&hdr).await.is_err() || net_w.write_all(chunk).await.is_err() {
                    return;
                }
                tx_seq = tx_seq.wrapping_add(chunk.len() as u64);
                guard.record(chunk.len());
                off += take;
                if delay_us >= 1_000 {
                    tokio::time::sleep(Duration::from_micros(delay_us.min(12_000))).await;
                }
            }
            let _ = net_w.flush().await;
            if guard.check(Instant::now()) == BatonAction::CutoverNow {
                baton_gen = baton_gen.wrapping_add(1);
                let tok = BatonToken {
                    session_id,
                    baton_gen,
                    tx_seq,
                    rx_ack: 0,
                    flags: 0,
                }
                .seal(&secret_tx);
                let mut bhdr = [0u8; 3];
                bhdr[0] = SANGAR_FRAME_BATON;
                let lb = (BATON_WIRE_LEN as u16).to_be_bytes();
                bhdr[1] = lb[0];
                bhdr[2] = lb[1];
                if net_w.write_all(&bhdr).await.is_err() || net_w.write_all(&tok).await.is_err() {
                    break;
                }
                let _ = net_w.flush().await;
                guard.reset(Instant::now(), None);
            }
        }
        let _ = net_w.shutdown().await;
    });

    tokio::spawn(async move {
        let mut hdr = [0u8; 3];
        let mut body = vec![0u8; SANGAR_MAX_CHUNK + 128];
        while net_r.read_exact(&mut hdr).await.is_ok() {
            let ftype = hdr[0];
            let len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
            if len > body.len() {
                break;
            }
            if net_r.read_exact(&mut body[..len]).await.is_err() {
                break;
            }
            match ftype {
                SANGAR_FRAME_DATA => {
                    if app_w.write_all(&body[..len]).await.is_err() {
                        break;
                    }
                }
                SANGAR_FRAME_CHAFF => {}
                SANGAR_FRAME_BATON => {
                    if BatonToken::open(&secret, &body[..len]).is_none() {
                        break;
                    }
                }
                _ => break,
            }
        }
        let _ = app_w.shutdown().await;
    });

    Box::new(user)
}

pub async fn connect(addr: &str, camo_cfg: &CamoCfg, connect_timeout: Duration) -> Result<BoxRw> {
    let clean = addr.strip_prefix("sangar://").unwrap_or(addr);
    let tcp = timeout(
        connect_timeout,
        crate::util::connect_race(clean, Duration::from_millis(250)),
    )
    .await??;
    link::tune(&tcp);
    let tls_stream = timeout(connect_timeout, camo::client(tcp, camo_cfg)).await??;
    Ok(wrap_sangar_stream(tls_stream, camo_cfg.secret.clone()))
}

pub struct SangarCarrierListener {
    listener: TcpListener,
    camo: CamoCfg,
    replay: Arc<Replay>,
    fb_limiter: Arc<FallbackLimiter>,
}

impl SangarCarrierListener {
    pub async fn bind(listen_addr: &str, camo: CamoCfg) -> Result<Self> {
        if camo.secret.is_empty() {
            bail!("--sangar-listen requires --camo-secret");
        }
        let listener = TcpListener::bind(listen_addr).await?;
        Ok(Self {
            listener,
            camo,
            replay: Arc::new(Replay::new()),
            fb_limiter: FallbackLimiter::default_limiter(),
        })
    }

    pub async fn accept(&self) -> Result<(TcpStream, SocketAddr)> {
        Ok(self.listener.accept().await?)
    }

    pub async fn handshake(&self, tcp: TcpStream, peer_ip: IpAddr) -> Result<Option<BoxRw>> {
        link::tune(&tcp);
        let Some(tls) =
            camo::server(tcp, peer_ip, &self.camo, &self.replay, &self.fb_limiter).await?
        else {
            return Ok(None);
        };
        Ok(Some(wrap_sangar_stream(tls, self.camo.secret.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baton_token_hides_magic_and_rejects_tamper() {
        let key = b"sangar-baton-secret-v40";
        let tok = BatonToken {
            session_id: [0x5A; 16],
            baton_gen: 3,
            tx_seq: 987_654,
            rx_ack: 123_456,
            flags: 1,
        };
        let wire = tok.seal(key);
        assert_eq!(wire.len(), BATON_WIRE_LEN);
        assert!(!wire.windows(4).any(|w| w == BATON_INNER_MAGIC));
        let opened = BatonToken::open(key, &wire).expect("valid baton");
        assert_eq!(opened, tok);
        let mut bad = wire;
        bad[15] ^= 0x80;
        assert!(BatonToken::open(key, &bad).is_none());
        assert!(BatonToken::open(b"wrong-key", &wire).is_none());
    }

    #[test]
    fn baton_guard_prewarms_at_75_pct_and_cuts_over_at_cap() {
        let t0 = Instant::now();
        let mut g = BatonRotationGuard::with_caps(t0, 100_000, Duration::from_secs(100));
        assert_eq!(g.check(t0), BatonAction::Keep);
        g.record(76_000);
        assert_eq!(
            g.check(t0 + Duration::from_secs(5)),
            BatonAction::PrewarmNext
        );
        assert_eq!(g.check(t0 + Duration::from_secs(10)), BatonAction::Keep);
        g.record(30_000);
        assert_eq!(
            g.check(t0 + Duration::from_secs(12)),
            BatonAction::CutoverNow
        );
    }

    #[test]
    fn sangar_shaper_stays_within_record_bounds() {
        let mut sh = SangarShaper::new(1337);
        for _ in 0..40 {
            let (sz, _delay) = sh.next_record_plan(20_000);
            assert!((1..=SANGAR_MAX_CHUNK).contains(&sz));
        }
    }

    #[tokio::test]
    async fn sangar_stream_duplex_roundtrip() {
        let (a, b) = duplex(64 * 1024);
        let key = b"sangar-duplex-key".to_vec();
        let mut s_cli = wrap_sangar_stream(Box::new(a), key.clone());
        let mut s_srv = wrap_sangar_stream(Box::new(b), key);
        let srv_task = tokio::spawn(async move {
            let mut got = vec![0u8; 4096];
            s_srv.read_exact(&mut got).await.unwrap();
            s_srv.write_all(&got[..16]).await.unwrap();
            s_srv.flush().await.unwrap();
            got
        });
        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        s_cli.write_all(&payload).await.unwrap();
        s_cli.flush().await.unwrap();
        let mut echo = [0u8; 16];
        s_cli.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, &payload[..16]);
        drop(s_cli);
        assert_eq!(srv_task.await.unwrap(), payload);
    }
}
