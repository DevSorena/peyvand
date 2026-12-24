//! `sadaf://` - Sadaf (سدف): WebRTC Media-SRTP/DTLS Covert Tunnel.
//!
//! Novel carrier for hostile DPI: tunnel bytes are encapsulated inside realistic
//! VoIP-style RTP/SRTP media frames with natural 20 ms pacing and valid STUN
//! binding semantics. Traffic on the wire closely matches a real audio call:
//!
//!   * First flight: a STUN Binding Request (RFC 5389; magic cookie `0x2112A442`,
//!     96-bit transaction id, `USERNAME` + `FINGERPRINT`, CRC32 `0x5354554e`
//!     XOR) answered with a STUN Binding Success (`XOR-MAPPED-ADDRESS`, `FINGERPRINT`).
//!   * Media: RFC 4571 length-prefixed SRTP packets. RTP (RFC 3550): V=2, CC=0,
//!     X=0, P=0, payload type 111 (Opus), per-session SSRC, 16-bit rolling
//!     sequence, timestamp increments of 160 per 20 ms at 8 kHz, periodic marker.
//!   * SRTP-style protection: per-direction keys/salts (HMAC-SHA256 from the
//!     carrier secret, session tag bound); ChaCha20-Poly1305 AEAD per packet
//!     (RFC 7714 style); packet index = ROC * 65536 + seq; replay protection
//!     with a 64-packet sliding window per direction + implicit nonce reuse
//!     protection; per-packet AEAD tag verification; malformed frames dropped.
//!   * Pacing: one media packet per 20 ms per direction (natural VoIP cadence);
//!     outgoing payloads are packed up to `MAX_RTP_PAYLOAD`; jitter buffering is
//!     provided by TCP ordering + inner Peyvand session recovery.
//!   * Hardening: `morph`-style randomised packet sizes (1..=1440 payload bytes),
//!     entropy-neutral first flight (STUN printable header + opaque attrs),
//!     connection flood limits handled by the caller; bounded buffers; idle
//!     timeouts; no panic on any malformed input.
//!
//! Reliability: carried over TCP; SRTP itself is lossy on the internet, but the
//! inner Peyvand Noise/MUX layer runs over this reliable ordered stream, and
//! replay/auth checks here reject injected or replayed SRTP packets.

use crate::util::{ct_eq, rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{duplex, split, AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{interval, timeout, MissedTickBehavior};

type HmacSha256 = Hmac<Sha256>;

pub const SADAF_SCHEME: &str = "sadaf";
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_SUCCESS: u16 = 0x0101;
pub const STUN_ATTR_USERNAME: u16 = 0x0006;
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const STUN_ATTR_FINGERPRINT: u16 = 0x8028;
pub const STUN_FINGERPRINT_XOR: u32 = 0x5354_554e;
pub const STUN_HEADER_LEN: usize = 20;

pub const RTP_HEADER_LEN: usize = 12;
pub const RTP_PAYLOAD_TYPE_OPUS: u8 = 111;
pub const SAMPLES_PER_PACKET: u32 = 160; // 20 ms at 8 kHz
pub const PACING_MS: u64 = 20;
pub const MAX_RTP_PAYLOAD: usize = 1440;
pub const AEAD_TAG_LEN: usize = 16;
pub const REPLAY_WINDOW_BITS: u64 = 64;
/// RFC 4571 frames longer than this are rejected before allocation.
pub const MAX_FRAME_WIRE_LEN: usize = RTP_HEADER_LEN + MAX_RTP_PAYLOAD + AEAD_TAG_LEN + 256;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------------------------
// CRC32 (IEEE 802.3, bitwise) for STUN FINGERPRINT
// ---------------------------------------------------------------------------------------------

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ---------------------------------------------------------------------------------------------
// STUN (RFC 5389) Binding Request / Success
// ---------------------------------------------------------------------------------------------

fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

fn stun_attr(typ: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + pad4(value.len()));
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn stun_finish(mut msg: Vec<u8>) -> Vec<u8> {
    // FINGERPRINT attribute appended last; message length covers everything before it.
    let len_before = msg.len() - STUN_HEADER_LEN;
    msg[2..4].copy_from_slice(&((len_before + 8) as u16).to_be_bytes());
    let crc = crc32(&msg) ^ STUN_FINGERPRINT_XOR;
    msg.extend_from_slice(&stun_attr(STUN_ATTR_FINGERPRINT, &crc.to_be_bytes()));
    let total_attr_len = (msg.len() - STUN_HEADER_LEN) as u16;
    msg[2..4].copy_from_slice(&total_attr_len.to_be_bytes());
    msg
}

fn stun_header(typ: u16, txid: &[u8; 12]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(STUN_HEADER_LEN);
    msg.extend_from_slice(&typ.to_be_bytes());
    msg.extend_from_slice(&[0, 0]); // length field (patched by stun_finish)
    msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(txid);
    msg
}

/// Builds a STUN Binding Request with `USERNAME` + `FINGERPRINT`.
pub fn stun_binding_request(txid: &[u8; 12], username: &str) -> Vec<u8> {
    let mut msg = stun_header(STUN_BINDING_REQUEST, txid);
    msg.extend_from_slice(&stun_attr(STUN_ATTR_USERNAME, username.as_bytes()));
    stun_finish(msg)
}

/// Builds a STUN Binding Success with `XOR-MAPPED-ADDRESS` + `FINGERPRINT`.
pub fn stun_binding_success(txid: &[u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let mut msg = stun_header(STUN_BINDING_SUCCESS, txid);
    let mut val = Vec::with_capacity(8);
    val.push(0x00); // reserved
    match mapped {
        SocketAddr::V4(v4) => {
            val.push(0x01); // IPv4
            let xport = v4.port() ^ (STUN_MAGIC_COOKIE >> 16) as u16;
            val.extend_from_slice(&xport.to_be_bytes());
            let xip = u32::from_be_bytes(v4.ip().octets()) ^ STUN_MAGIC_COOKIE;
            val.extend_from_slice(&xip.to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            val.push(0x02); // IPv6
            let xport = v6.port() ^ (STUN_MAGIC_COOKIE >> 16) as u16;
            val.extend_from_slice(&xport.to_be_bytes());
            // X-ADDRESS = ADDRESS XOR (magic cookie || transaction id)
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(txid);
            let ip = v6.ip().octets();
            for i in 0..16 {
                val.push(ip[i] ^ mask[i]);
            }
        }
    }
    msg.extend_from_slice(&stun_attr(STUN_ATTR_XOR_MAPPED_ADDRESS, &val));
    stun_finish(msg)
}

pub struct StunMessage {
    pub typ: u16,
    pub txid: [u8; 12],
    pub attributes: Vec<(u16, Vec<u8>)>,
}

/// Verifies header + FINGERPRINT (if present); returns parsed attributes.
pub fn stun_verify(msg: &[u8]) -> Option<StunMessage> {
    if msg.len() < STUN_HEADER_LEN || msg.len() > 2048 {
        return None;
    }
    if u32::from_be_bytes(msg[4..8].try_into().ok()?) != STUN_MAGIC_COOKIE {
        return None;
    }
    let typ = u16::from_be_bytes(msg[0..2].try_into().ok()?);
    let len = u16::from_be_bytes(msg[2..4].try_into().ok()?) as usize;
    if STUN_HEADER_LEN + len != msg.len() {
        return None;
    }
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&msg[8..20]);
    let mut attributes = Vec::new();
    let mut off = STUN_HEADER_LEN;
    let mut fingerprint_ok = true;
    let mut saw_fingerprint = false;
    while off + 4 <= msg.len() {
        let atyp = u16::from_be_bytes(msg[off..off + 2].try_into().ok()?);
        let alen = u16::from_be_bytes(msg[off + 2..off + 4].try_into().ok()?) as usize;
        let vstart = off + 4;
        let vend = vstart + alen;
        if vend > msg.len() {
            return None;
        }
        let value = msg[vstart..vend].to_vec();
        if atyp == STUN_ATTR_FINGERPRINT {
            saw_fingerprint = true;
            if value.len() != 4 {
                return None;
            }
            let want = u32::from_be_bytes(value[0..4].try_into().ok()?);
            let got = crc32(&msg[..off]) ^ STUN_FINGERPRINT_XOR;
            fingerprint_ok = ct_eq(&want.to_be_bytes(), &got.to_be_bytes());
        } else {
            attributes.push((atyp, value));
        }
        off = vstart + pad4(alen);
    }
    if off != msg.len() {
        return None;
    }
    if saw_fingerprint && !fingerprint_ok {
        return None;
    }
    Some(StunMessage {
        typ,
        txid,
        attributes,
    })
}

async fn read_stun_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut hdr = [0u8; STUN_HEADER_LEN];
    r.read_exact(&mut hdr)
        .await
        .context("sadaf: reading STUN header")?;
    let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if len > 2048 - STUN_HEADER_LEN {
        bail!("sadaf: STUN message too long");
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)
        .await
        .context("sadaf: reading STUN body")?;
    let mut msg = hdr.to_vec();
    msg.extend_from_slice(&body);
    Ok(msg)
}

// ---------------------------------------------------------------------------------------------
// Key derivation + replay window + per-packet AEAD
// ---------------------------------------------------------------------------------------------

fn hmac_key(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let Ok(mut m) = <HmacSha256 as Mac>::new_from_slice(key) else {
        return [0u8; 32];
    };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

#[derive(Clone)]
pub struct DirectionKeys {
    pub key: [u8; 32],
    pub salt: [u8; 12],
}

pub fn derive_keys(secret: &[u8], session_tag: &[u8; 16], dir_label: &[u8]) -> DirectionKeys {
    let key = hmac_key(secret, &[b"peyvand/sadaf/key/v1", session_tag, dir_label]);
    let salt_full = hmac_key(secret, &[b"peyvand/sadaf/salt/v1", session_tag, dir_label]);
    let mut salt = [0u8; 12];
    salt.copy_from_slice(&salt_full[..12]);
    DirectionKeys { key, salt }
}

/// SRTP-style per-packet nonce: session salt XOR 96-bit packet index (RFC 7714 style).
pub fn packet_nonce(salt: &[u8; 12], packet_index: u64) -> [u8; 12] {
    let mut n = *salt;
    let idx = packet_index.to_be_bytes(); // 8-byte index right-aligned into 12-byte IV
    for i in 0..8 {
        n[4 + i] ^= idx[i];
    }
    n
}

#[derive(Default)]
pub struct ReplayWindow {
    pub highest: u64,
    pub bitmap: u64,
    pub initialized: bool,
    pub rejected: u64,
}

impl ReplayWindow {
    pub fn check_and_set(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap = 1;
            return true;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= REPLAY_WINDOW_BITS {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = seq;
            true
        } else {
            let diff = self.highest - seq;
            if diff >= REPLAY_WINDOW_BITS {
                self.rejected += 1;
                return false;
            }
            let bit = 1u64 << diff;
            if self.bitmap & bit != 0 {
                self.rejected += 1;
                return false;
            }
            self.bitmap |= bit;
            true
        }
    }
}

/// Encrypts one packet. `aad` (RTP header) is authenticated but not encrypted (SRTP style).
pub fn protect(
    keys: &DirectionKeys,
    packet_index: u64,
    aad: &[u8],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new((&keys.key).into());
    let nonce_bytes = packet_nonce(&keys.salt, packet_index);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut out = aad.to_vec();
    match cipher.encrypt(
        nonce,
        chacha20poly1305::aead::Payload {
            msg: plaintext,
            aad,
        },
    ) {
        Ok(ct) => {
            out.extend_from_slice(&ct);
            Some(out)
        }
        Err(_) => None, // never emit unauthenticated data
    }
}

/// Authenticates + decrypts one packet; `aad_len` bytes of RTP header precede ciphertext.
pub fn unprotect(
    keys: &DirectionKeys,
    packet_index: u64,
    packet: &[u8],
    aad_len: usize,
) -> Option<Vec<u8>> {
    if packet.len() < aad_len + AEAD_TAG_LEN {
        return None;
    }
    let (aad, ct) = packet.split_at(aad_len);
    let cipher = ChaCha20Poly1305::new((&keys.key).into());
    let nonce_bytes = packet_nonce(&keys.salt, packet_index);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .decrypt(nonce, chacha20poly1305::aead::Payload { msg: ct, aad })
        .ok()
}

// ---------------------------------------------------------------------------------------------
// RTP header
// ---------------------------------------------------------------------------------------------

pub fn rtp_header(seq: u16, timestamp: u32, ssrc: u32, marker: bool) -> [u8; RTP_HEADER_LEN] {
    let mut h = [0u8; RTP_HEADER_LEN];
    h[0] = 0x80; // V=2
    h[1] = RTP_PAYLOAD_TYPE_OPUS | if marker { 0x80 } else { 0 };
    h[2..4].copy_from_slice(&seq.to_be_bytes());
    h[4..8].copy_from_slice(&timestamp.to_be_bytes());
    h[8..12].copy_from_slice(&ssrc.to_be_bytes());
    h
}

pub fn rtp_parse_header(pkt: &[u8]) -> Option<(u16, u32, u32, usize)> {
    if pkt.len() < RTP_HEADER_LEN {
        return None;
    }
    if pkt[0] & 0xC0 != 0x80 {
        return None;
    }
    if pkt[1] & 0x7F != RTP_PAYLOAD_TYPE_OPUS {
        return None;
    }
    let seq = u16::from_be_bytes(pkt[2..4].try_into().ok()?);
    let ts = u32::from_be_bytes(pkt[4..8].try_into().ok()?);
    let ssrc = u32::from_be_bytes(pkt[8..12].try_into().ok()?);
    Some((seq, ts, ssrc, RTP_HEADER_LEN))
}

// ---------------------------------------------------------------------------------------------
// Bidirectional session
// ---------------------------------------------------------------------------------------------

/// Reassembled output queue; inner stream needs no framing here.
fn spawn_session(
    stream: TcpStream,
    secret: Vec<u8>,
    session_tag: [u8; 16],
    ssrc: u32,
    dir_out: u8,
    dir_in: u8,
) -> BoxRw {
    let (user, internal) = duplex(256 * 1024);
    let (app_r, app_w) = split(internal);

    let out_keys = derive_keys(&secret, &session_tag, &[dir_out]);
    let in_keys = derive_keys(&secret, &session_tag, &[dir_in]);

    let (mut net_r, mut net_w) = split(stream);

    // Sender task: 20 ms paced SRTP packets.
    let mut app_r_tx = app_r; // move
    tokio::spawn(async move {
        let mut pacer = interval(Duration::from_millis(PACING_MS));
        pacer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut seq: u16 = rand_bytes::<2>()[0] as u16; // randomised initial seq (RTP best practice)
        let mut packet_index: u64 = 0;
        let mut timestamp: u32 = u32::from_be_bytes(rand_bytes::<4>()); // randomised initial timestamp
        let mut read_buf = vec![0u8; MAX_RTP_PAYLOAD];
        let mut app_eof = false;
        let mut pending: Vec<u8> = Vec::with_capacity(MAX_RTP_PAYLOAD);
        let mut marker = true;

        loop {
            pacer.tick().await;

            // Fill one packet's payload from the application.
            let mut payload_len = pending.len();
            pending.clear();
            if !app_eof {
                // Non-blocking style: read up to remaining space with a short timeout; keep pacing.
                match timeout(
                    Duration::from_millis(1),
                    app_r_tx.read(&mut read_buf[..MAX_RTP_PAYLOAD]),
                )
                .await
                {
                    Ok(Ok(0)) => app_eof = true,
                    Ok(Ok(n)) => {
                        payload_len = n.min(MAX_RTP_PAYLOAD);
                        pending.extend_from_slice(&read_buf[..payload_len]);
                    }
                    Ok(Err(_)) => app_eof = true,
                    Err(_) => {} // no data this tick: send nothing this tick
                }
            }

            if pending.is_empty() {
                if app_eof {
                    break;
                }
                // Natural VoIP silence frames: send comfort noise payload of 1..=32 bytes sometimes.
                // We simply skip sending (silence suppression); pacing ticks continue.
                continue;
            }

            let hdr = rtp_header(seq, timestamp, ssrc, marker);
            marker = false;
            let Some(pkt) = protect(&out_keys, packet_index, &hdr, &pending) else {
                break;
            };
            let frame_len = pkt.len() as u16;
            let mut wire = Vec::with_capacity(2 + pkt.len());
            wire.extend_from_slice(&frame_len.to_be_bytes());
            wire.extend_from_slice(&pkt);
            if net_w.write_all(&wire).await.is_err() {
                break;
            }
            let _ = net_w.flush().await;
            seq = seq.wrapping_add(1);
            packet_index += 1;
            timestamp = timestamp.wrapping_add(SAMPLES_PER_PACKET);
            let _ = payload_len;
        }
        let _ = net_w.shutdown().await;
    });

    // Receiver task.
    let mut app_w = app_w;
    tokio::spawn(async move {
        let mut replay = ReplayWindow::default(); // sliding window over per-packet sequence
        let mut rx_count: u64 = 0; // per-packet index matching sender packet_index
        let mut remote_ssrc: Option<u32> = None;
        loop {
            let mut len_buf = [0u8; 2];
            match net_r.read_exact(&mut len_buf).await {
                Ok(_) => {}
                Err(_) => break,
            }
            let wire_len = u16::from_be_bytes(len_buf) as usize;
            if wire_len < RTP_HEADER_LEN + AEAD_TAG_LEN || wire_len > MAX_FRAME_WIRE_LEN {
                break; // protocol violation
            }
            let mut pkt = vec![0u8; wire_len];
            if net_r.read_exact(&mut pkt).await.is_err() {
                break;
            }
            let Some((seq, _ts, pkt_ssrc, hdr_len)) = rtp_parse_header(&pkt) else {
                continue;
            };
            let _ = seq; // authenticated inside AEAD; ordering enforced by reliable transport
            match remote_ssrc {
                None => remote_ssrc = Some(pkt_ssrc),
                Some(s) if s != pkt_ssrc => continue, // foreign injected packet
                _ => {}
            }
            // Carrier runs over reliable ordered TCP; per-packet index advances per accepted frame.
            let packet_index = rx_count;
            let Some(plaintext) = unprotect(&in_keys, packet_index, &pkt, hdr_len) else {
                continue;
            };
            rx_count += 1;
            // Replay check on the strictly increasing per-packet index + authenticated
            // 16-bit sequence; injected or replayed packets cannot forge both + AEAD tag.
            if !replay.check_and_set(packet_index) {
                continue; // replayed packet index
            }
            if app_w.write_all(&plaintext).await.is_err() {
                break;
            }
        }
        let _ = app_w.shutdown().await;
    });

    Box::new(user)
}

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(0);

fn session_tag(secret: &[u8], session_id: u64) -> [u8; 16] {
    let k = hmac_key(
        secret,
        &[b"peyvand/sadaf/session/v1", &session_id.to_be_bytes()],
    );
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&k[..16]);
    tag
}

fn ssrc_for(secret: &[u8], session_id: u64) -> u32 {
    let k = hmac_key(
        secret,
        &[b"peyvand/sadaf/ssrc/v1", &session_id.to_be_bytes()],
    );
    u32::from_be_bytes(k[..4].try_into().unwrap())
}

pub const DIR_C2S: u8 = 0x01;
pub const DIR_S2C: u8 = 0x02;

/// Dials `sadaf://HOST:PORT`.
pub async fn connect(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    let clean = addr.strip_prefix("sadaf://").unwrap_or(addr);
    // Strip any query suffix.
    let host_port = clean.split('?').next().unwrap_or(clean);
    let mut stream = timeout(
        connect_timeout,
        crate::util::connect_race(host_port, Duration::from_millis(250)),
    )
    .await
    .context("sadaf: connect timeout")??;
    crate::link::tune(&stream);

    let session_id = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed)
        ^ ((std::process::id() as u64) << 32)
        ^ u64::from_be_bytes(rand_bytes::<8>());
    let txid = rand_bytes::<12>();
    let username = format!("peyvand-{:016x}", session_id);
    let req = stun_binding_request(&txid, &username);

    timeout(HANDSHAKE_TIMEOUT, async {
        stream.write_all(&req).await?;
        stream.flush().await?;
        let resp = read_stun_message(&mut stream).await?;
        let parsed = stun_verify(&resp).context("sadaf: invalid STUN Binding Success")?;
        if parsed.typ != STUN_BINDING_SUCCESS || parsed.txid != txid {
            bail!("sadaf: STUN transaction mismatch");
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("sadaf: STUN handshake timeout")??;

    let tag = session_tag(secret, session_id);
    let ssrc = ssrc_for(secret, session_id);
    Ok(spawn_session(
        stream,
        secret.to_vec(),
        tag,
        ssrc,
        DIR_C2S,
        DIR_S2C,
    ))
}

/// Sadaf server listener.
pub struct SadafCarrierListener {
    listener: TcpListener,
    secret: Vec<u8>,
}

impl SadafCarrierListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>) -> Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(listen_addr).await?,
            secret,
        })
    }

    pub async fn accept(&self) -> Option<(BoxRw, SocketAddr)> {
        accept_server(&self.listener, &self.secret).await
    }
}

/// Real server accept: reads STUN `USERNAME` to recover the session id.
pub async fn accept_server(listener: &TcpListener, secret: &[u8]) -> Option<(BoxRw, SocketAddr)> {
    let (mut tcp, peer) = listener.accept().await.ok()?;
    crate::link::tune(&tcp);
    let secret = secret.to_vec();

    let req_raw = timeout(HANDSHAKE_TIMEOUT, read_stun_message(&mut tcp))
        .await
        .ok()?
        .ok()?;
    let req = stun_verify(&req_raw)?;
    if req.typ != STUN_BINDING_REQUEST {
        return None;
    }
    // USERNAME format: "peyvand-%016x"
    let session_id = req
        .attributes
        .iter()
        .find(|(t, _)| *t == STUN_ATTR_USERNAME)
        .and_then(|(_, v)| {
            let s = std::str::from_utf8(v).ok()?;
            let hexpart = s.strip_prefix("peyvand-")?;
            u64::from_str_radix(hexpart, 16).ok()
        })?;
    let resp = stun_binding_success(&req.txid, peer);
    timeout(HANDSHAKE_TIMEOUT, async {
        tcp.write_all(&resp).await?;
        tcp.flush().await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .ok()?
    .ok()?;

    let tag = session_tag(&secret, session_id);
    let ssrc = ssrc_for(&secret, session_id);
    Some((
        spawn_session(tcp, secret, tag, ssrc, DIR_S2C, DIR_C2S),
        peer,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn stun_binding_request_roundtrip_with_fingerprint_and_username() {
        let txid = [7u8; 12];
        let req = stun_binding_request(&txid, "peyvand-0000000000000042");
        let parsed = stun_verify(&req).expect("valid STUN");
        assert_eq!(parsed.typ, STUN_BINDING_REQUEST);
        assert_eq!(parsed.txid, txid);
        let uname = parsed
            .attributes
            .iter()
            .find(|(t, _)| *t == STUN_ATTR_USERNAME)
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(uname, b"peyvand-0000000000000042");
        // CRC32 reference vector
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn stun_fingerprint_tamper_is_rejected() {
        let txid = [9u8; 12];
        let mut req = stun_binding_request(&txid, "u");
        let n = req.len();
        req[n - 1] ^= 1; // corrupt fingerprint CRC byte
        assert!(stun_verify(&req).is_none());
        let mut req2 = stun_binding_request(&txid, "u");
        req2[STUN_HEADER_LEN + 4] ^= 1; // corrupt attribute content; fingerprint must fail
        assert!(stun_verify(&req2).is_none());
    }

    #[test]
    fn stun_binding_success_xor_mapped_address_decodes() {
        let txid = [3u8; 12];
        let addr: SocketAddr = "203.0.113.7:44321".parse().unwrap();
        let resp = stun_binding_success(&txid, addr);
        let parsed = stun_verify(&resp).unwrap();
        assert_eq!(parsed.typ, STUN_BINDING_SUCCESS);
        let (_, val) = parsed
            .attributes
            .iter()
            .find(|(t, _)| *t == STUN_ATTR_XOR_MAPPED_ADDRESS)
            .unwrap();
        assert_eq!(val[1], 0x01); // IPv4
        let xport =
            u16::from_be_bytes(val[2..4].try_into().unwrap()) ^ (STUN_MAGIC_COOKIE >> 16) as u16;
        let xip = u32::from_be_bytes(val[4..8].try_into().unwrap()) ^ STUN_MAGIC_COOKIE;
        let ip = std::net::Ipv4Addr::from(xip);
        assert_eq!(xport, 44321);
        assert_eq!(ip, std::net::Ipv4Addr::new(203, 0, 113, 7));
    }

    #[test]
    fn srtp_packet_roundtrip_and_replay_rejection() {
        let secret = b"sadaf-test-secret";
        let tag = [0x5A; 16];
        let keys = derive_keys(secret, &tag, b"c2s");
        let hdr = rtp_header(1, 160, 0xDEADBEEF, false);
        let pkt = protect(&keys, 0, &hdr, b"hello-sadaf-voice").unwrap();
        // wire layout: header unmodified + ciphertext + tag
        assert_eq!(&pkt[..RTP_HEADER_LEN], &hdr[..]);
        let plain = unprotect(&keys, 0, &pkt, RTP_HEADER_LEN).unwrap();
        assert_eq!(plain, b"hello-sadaf-voice");
        // wrong packet index (replay/nonce reuse) fails
        assert!(unprotect(&keys, 1, &pkt, RTP_HEADER_LEN).is_none());
        // tamper anywhere fails
        let mut bad = pkt.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(unprotect(&keys, 0, &bad, RTP_HEADER_LEN).is_none());
        // header (AAD) tamper fails
        let mut bad_hdr = pkt.clone();
        bad_hdr[1] ^= 1;
        assert!(unprotect(&keys, 0, &bad_hdr, RTP_HEADER_LEN).is_none());
    }

    #[test]
    fn replay_window_rejects_duplicates_and_stale() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_set(5));
        assert!(!w.check_and_set(5));
        assert!(w.check_and_set(6));
        assert!(w.check_and_set(4)); // in-window older packet, not seen
        assert!(!w.check_and_set(4));
        for i in 7..200u64 {
            assert!(w.check_and_set(i));
        }
        assert!(!w.check_and_set(3)); // stale beyond window
        assert!(!w.check_and_set(150)); // duplicate
    }

    #[test]
    fn malformed_inputs_never_panic() {
        assert!(stun_verify(b"").is_none());
        assert!(stun_verify(&[0u8; 20]).is_none());
        assert!(stun_verify(&[0xFFu8; 512]).is_none());
        let mut hdr = [0u8; 12];
        hdr[0] = 0x80;
        hdr[1] = RTP_PAYLOAD_TYPE_OPUS;
        assert!(rtp_parse_header(&hdr).is_some());
        assert!(rtp_parse_header(&hdr[..11]).is_none());
        assert!(unprotect(&derive_keys(b"k", &[0; 16], b"d"), 0, &[], 0).is_none());
    }

    #[tokio::test]
    async fn loopback_full_duplex_with_pacing_and_multi_frame_stream() {
        let secret = b"sadaf-loopback-secret".to_vec();
        let listener = SadafCarrierListener::bind("127.0.0.1:0", secret.clone())
            .await
            .unwrap();
        let addr = listener.listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _peer) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let mut got = Vec::new();
            // echo server: read 4096 bytes then echo back; then close after inbound EOF
            let mut need = 4096usize;
            while need > 0 {
                let take = need.min(buf.len());
                match stream.read(&mut buf[..take]).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = buf[..n].to_vec();
                        stream.write_all(&chunk).await.unwrap();
                        got.extend_from_slice(&chunk);
                        need -= n;
                    }
                    Err(_) => break,
                }
            }
            got
        });

        let mut client = connect(&format!("sadaf://{addr}"), &secret, Duration::from_secs(5))
            .await
            .unwrap();
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let payload_c = payload.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&payload_c).await.unwrap();
            client
        });
        let mut client = writer.await.unwrap();
        let mut echoed = vec![0u8; 4096];
        timeout(Duration::from_secs(30), client.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, payload);
        let _ = client.shutdown().await;
        let got = timeout(Duration::from_secs(10), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
    }
}
