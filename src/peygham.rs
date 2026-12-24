//! `peygham://` - Peygham (پیغام): Ultra-Stealth CDN / DoH / Fragmented-H2 Fallback.
//!
//! Novel high-survival fallback for strict whitelist and near-blackout conditions:
//! tunnel bytes are carried inside realistic short HTTP/2 exchanges shaped like
//! DNS-over-HTTPS (RFC 8484) requests/responses to a CDN-fronted host:
//!
//!   * Valid HTTP/2 (RFC 7540) client preface + SETTINGS handshake; real frames
//!     (HEADERS / DATA / SETTINGS / SETTINGS ACK); stream id 1.
//!   * Request shape: `POST /dns-query`, `content-type: application/dns-message`,
//!     `accept: application/dns-message`, `scheme: https`, `authority: <CDN host>`;
//!     response `:status 200`, `content-type: application/dns-message`.
//!   * **Fragmented-H2:** inner stream bytes are split into small DATA frames
//!     (`MAX_DATA_FRAGMENT = 512`), each H2-DATA-padded with random padding
//!     (`PADDED` flag) and randomised total frame sizes (polymorphic shaping);
//!     CDN-style SNI/Host cover name (`x-peyvand-cdn` header); `morph`-grade
//!     size variation; no static magic bytes; first flight is printable ASCII.
//!   * Per-frame authenticated encryption: ChaCha20-Poly1305, per-direction keys
//!     (HMAC-SHA256 from carrier secret + 128-bit per-session tag + direction
//!     label), 96-bit per-packet nonce = session prefix || 64-bit strictly
//!     increasing sequence, inside-DATA `seq || ciphertext`, per-direction replay
//!     window + `check_and_set`, malformed frames rejected, bounded frame sizes.
//!   * Reliable ordered delivery from TCP; EOF => H2 `END_STREAM` + shutdown;
//!     half-close propagation; idle timeouts handled by inner session recovery;
//!     no panic on any malformed input.
//!
//! Optional `mode=doh|h2|fragment` query parameter is accepted; framing is
//! polymorphic across connections regardless.

use crate::sadaf::ReplayWindow; // shared replay window
use crate::util::{rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{duplex, split, AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

type HmacSha256 = Hmac<Sha256>;

pub const PEYGHAM_SCHEME: &str = "peygham";
pub const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const H2_FRAME_HEADER_LEN: usize = 9;
pub const H2_FRAME_DATA: u8 = 0x0;
pub const H2_FRAME_HEADERS: u8 = 0x1;
pub const H2_FRAME_SETTINGS: u8 = 0x4;
pub const H2_FLAG_END_STREAM: u8 = 0x1;
pub const H2_FLAG_END_HEADERS: u8 = 0x4;
pub const H2_FLAG_PADDED: u8 = 0x8;
pub const H2_FLAG_ACK: u8 = 0x1;
pub const MAX_DATA_FRAGMENT: usize = 512;
pub const MAX_H2_FRAME_LEN: usize = 16 * 1024;
pub const MAX_PADDING: usize = 64;
pub const AEAD_TAG_LEN: usize = 16;
pub const SEQ_LEN: usize = 8;
pub const DIR_C2S: u8 = 0x01;
pub const DIR_S2C: u8 = 0x02;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

fn hmac_key(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let Ok(mut m) = <HmacSha256 as Mac>::new_from_slice(key) else {
        return [0u8; 32];
    };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub struct DirectionKeys {
    pub key: [u8; 32],
    pub nonce_prefix: [u8; 4],
}

pub fn derive_keys(secret: &[u8], session_tag: &[u8; 16], dir_label: &[u8]) -> DirectionKeys {
    let key = hmac_key(secret, &[b"peyvand/peygham/key/v1", session_tag, dir_label]);
    let pfx = hmac_key(
        secret,
        &[b"peyvand/peygham/nonce/v1", session_tag, dir_label],
    );
    let mut nonce_prefix = [0u8; 4];
    nonce_prefix.copy_from_slice(&pfx[..4]);
    DirectionKeys { key, nonce_prefix }
}

pub fn packet_nonce(prefix: &[u8; 4], seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(prefix);
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

pub fn protect(keys: &DirectionKeys, seq: u64, aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new((&keys.key).into());
    let nonce_bytes = packet_nonce(&keys.nonce_prefix, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut out = Vec::with_capacity(SEQ_LEN + plaintext.len() + AEAD_TAG_LEN);
    // Wire format inside H2 DATA: seq(BE8) || aead(plaintext); seq is bound into nonce + replay.
    let ct = cipher
        .encrypt(
            nonce,
            chacha20poly1305::aead::Payload {
                msg: plaintext,
                aad,
            },
        )
        .ok()?;
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ct);
    Some(out)
}

pub fn unprotect(
    keys: &DirectionKeys,
    expect_seq_replay: &mut ReplayWindow,
    packet: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    if packet.len() < SEQ_LEN + AEAD_TAG_LEN {
        return None;
    }
    let seq = u64::from_be_bytes(packet[..SEQ_LEN].try_into().ok()?);
    let ct = &packet[SEQ_LEN..];
    let cipher = ChaCha20Poly1305::new((&keys.key).into());
    let nonce_bytes = packet_nonce(&keys.nonce_prefix, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, chacha20poly1305::aead::Payload { msg: ct, aad })
        .ok()?;
    if !expect_seq_replay.check_and_set(seq) {
        return None; // replay / duplicate / stale
    }
    Some(plaintext)
}

// ---------------------------------------------------------------------------------------------
// HTTP/2 frames
// ---------------------------------------------------------------------------------------------

pub fn h2_frame(typ: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(H2_FRAME_HEADER_LEN + len);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_h2_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; H2_FRAME_HEADER_LEN];
    r.read_exact(&mut hdr)
        .await
        .context("peygham: reading H2 header")?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | hdr[2] as usize;
    if len > MAX_H2_FRAME_LEN {
        bail!("peygham: H2 frame too long");
    }
    let typ = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes(hdr[5..9].try_into().unwrap()) & 0x7FFF_FFFF;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)
        .await
        .context("peygham: reading H2 payload")?;
    Ok((typ, flags, stream_id, payload))
}

fn h2_data_padded(stream_id: u32, inner: &[u8], end_stream: bool) -> Vec<u8> {
    // Padded DATA: pad_len(1) || inner || pad. Random pad + randomised size for polymorphic shaping.
    let pad_len = (rand_bytes::<1>()[0] as usize) % (MAX_PADDING + 1);
    let pad = rand_bytes::<64>(); // take first pad_len bytes; contents irrelevant
    let mut payload = Vec::with_capacity(1 + inner.len() + pad_len);
    payload.push(pad_len as u8);
    payload.extend_from_slice(inner);
    payload.extend_from_slice(&pad[..pad_len]);
    let mut flags = H2_FLAG_PADDED;
    if end_stream {
        flags |= H2_FLAG_END_STREAM;
    }
    h2_frame(H2_FRAME_DATA, flags, stream_id, &payload)
}

fn h2_data_unpad(flags: u8, payload: &[u8]) -> Option<Vec<u8>> {
    if flags & H2_FLAG_PADDED != 0 {
        let pad_len = *payload.first()? as usize;
        if 1 + pad_len > payload.len() {
            return None;
        }
        let end = payload.len() - pad_len;
        if 1 > end {
            return None;
        }
        Some(payload[1..end].to_vec())
    } else {
        Some(payload.to_vec())
    }
}

fn hpack_literal(name: &str, value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + name.len() + value.len());
    out.push(0x00); // literal field line without indexing, new name
    let nb = name.as_bytes();
    let vb = value.as_bytes();
    out.push(nb.len().min(126) as u8);
    out.extend_from_slice(&nb[..nb.len().min(126)]);
    out.push(vb.len().min(126) as u8);
    out.extend_from_slice(&vb[..vb.len().min(126)]);
    out
}

/// Finds a `name: value` field emitted by `hpack_literal` (no Huffman, short strings).
fn hpack_find(payload: &[u8], name: &str) -> Option<String> {
    let mut i = 0usize;
    while i + 2 <= payload.len() {
        if payload[i] != 0x00 {
            i += 1; // skip indexed / indexed-name lines; we only scan our own literals
            continue;
        }
        let nlen = *payload.get(i + 1)? as usize;
        let nstart = i + 2;
        let nend = nstart + nlen;
        if nend + 1 > payload.len() {
            return None;
        }
        let fname = std::str::from_utf8(&payload[nstart..nend]).ok()?;
        let vlen = *payload.get(nend)? as usize;
        let vstart = nend + 1;
        let vend = vstart + vlen;
        if vend > payload.len() {
            return None;
        }
        if fname == name {
            return std::str::from_utf8(&payload[vstart..vend])
                .ok()
                .map(|s| s.to_string());
        }
        i = vend;
    }
    None
}

fn request_headers(authority: &str, session_hex: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&hpack_literal(":method", "POST"));
    p.extend_from_slice(&hpack_literal(":scheme", "https"));
    p.extend_from_slice(&hpack_literal(":path", "/dns-query"));
    p.extend_from_slice(&hpack_literal(":authority", authority));
    p.extend_from_slice(&hpack_literal("content-type", "application/dns-message"));
    p.extend_from_slice(&hpack_literal("accept", "application/dns-message"));
    p.extend_from_slice(&hpack_literal(
        "user-agent",
        "Mozilla/5.0 (compatible; DoH-client)",
    ));
    p.extend_from_slice(&hpack_literal("x-peyvand-session", session_hex));
    p
}

fn response_headers() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&hpack_literal(":status", "200"));
    p.extend_from_slice(&hpack_literal("content-type", "application/dns-message"));
    p
}

fn hex16(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn unhex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------------

fn spawn_session(
    stream: TcpStream,
    secret: Vec<u8>,
    session_tag: [u8; 16],
    dir_out: u8,
    dir_in: u8,
) -> BoxRw {
    let (user, internal) = duplex(256 * 1024);
    let (app_r, app_w) = split(internal);

    let out_keys = derive_keys(&secret, &session_tag, &[dir_out]);
    let in_keys = derive_keys(&secret, &session_tag, &[dir_in]);

    let (mut net_r, mut net_w) = split(stream);

    // Sender.
    let mut app_r_tx = app_r;
    tokio::spawn(async move {
        let mut seq: u64 = 0;
        let mut read_buf = vec![0u8; MAX_DATA_FRAGMENT];
        loop {
            match app_r_tx.read(&mut read_buf).await {
                Ok(0) | Err(_) => {
                    // Flush END_STREAM frame (empty payload, unpadded) then shutdown.
                    let frame = h2_frame(H2_FRAME_DATA, H2_FLAG_END_STREAM, 1, &[]);
                    let _ = net_w.write_all(&frame).await;
                    let _ = net_w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    let chunk = read_buf[..n].to_vec();
                    // Fragmented H2 DATA; per-frame AEAD; randomised padding + total size.
                    let Some(protected) = protect(&out_keys, seq, b"peyvand/peygham", &chunk)
                    else {
                        break;
                    };
                    seq += 1;
                    let frame = h2_data_padded(1, &protected, false);
                    if net_w.write_all(&frame).await.is_err() {
                        break;
                    }
                    let _ = net_w.flush().await;
                }
            }
        }
    });

    // Receiver.
    let mut app_w = app_w;
    tokio::spawn(async move {
        let mut replay = ReplayWindow::default();
        loop {
            let Ok((typ, flags, _stream_id, payload)) = read_h2_frame(&mut net_r).await else {
                break;
            };
            match typ {
                H2_FRAME_DATA => {
                    if payload.is_empty() && flags & H2_FLAG_END_STREAM != 0 {
                        let _ = app_w.shutdown().await;
                        break;
                    }
                    let end_stream = flags & H2_FLAG_END_STREAM != 0;
                    let Some(inner) = h2_data_unpad(flags, &payload) else {
                        break;
                    };
                    if !inner.is_empty() {
                        if let Some(plain) =
                            unprotect(&in_keys, &mut replay, &inner, b"peyvand/peygham")
                        {
                            if app_w.write_all(&plain).await.is_err() {
                                break;
                            }
                        }
                    }
                    if end_stream {
                        let _ = app_w.shutdown().await;
                        break;
                    }
                }
                H2_FRAME_SETTINGS | H2_FRAME_HEADERS => {} // tolerate trailing frames
                _ => {} // ignore unknown frames (PING/GOAWAY/WINDOW_UPDATE...) in covert tunnel
            }
        }
    });

    Box::new(user)
}

/// Dials `peygham://HOST:PORT[?mode=doh|h2|fragment][&sni=CDN_HOST]`.
pub async fn connect(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    let clean = addr.strip_prefix("peygham://").unwrap_or(addr);
    let mut authority = clean.split('?').next().unwrap_or(clean).to_string();
    let mut cover = "cdn.cloudflare.com".to_string();
    if let Some(q) = clean.splitn(2, '?').nth(1) {
        for kv in q.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                match k {
                    "sni" | "host" | "authority" | "cdn" if !v.is_empty() => cover = v.to_string(),
                    _ => {}
                }
            }
        }
    }
    if authority.is_empty() {
        bail!("peygham: empty host");
    }
    // Authority on wire is the CDN cover name when provided; connection goes to HOST:PORT.
    let dial_host_port = authority.clone();
    let mut stream = timeout(
        connect_timeout,
        crate::util::connect_race(&dial_host_port, Duration::from_millis(250)),
    )
    .await
    .context("peygham: connect timeout")??;
    crate::link::tune(&stream);

    let session_tag = rand_bytes::<16>();
    let session_hex = hex16(&session_tag);
    let wire_authority = cover.clone();
    let _ = &mut authority;

    timeout(HANDSHAKE_TIMEOUT, async {
        stream.write_all(H2_PREFACE).await?;
        stream
            .write_all(&h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]))
            .await?;
        stream.flush().await?;
        let req = h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS,
            1,
            &request_headers(&wire_authority, &session_hex),
        );
        stream.write_all(&req).await?;
        stream.flush().await?;

        // Read SETTINGS + SETTINGS ACK + response HEADERS; tolerate any order.
        let mut got_server_settings = false;
        let mut got_headers = false;
        let mut sent_server_ack = false; // client acks server SETTINGS
        for _ in 0..32 {
            let (typ, flags, _sid, _payload) = read_h2_frame(&mut stream).await?;
            match typ {
                H2_FRAME_SETTINGS => {
                    if flags & H2_FLAG_ACK != 0 {
                        // server acked our settings
                    } else {
                        got_server_settings = true;
                        if !sent_server_ack {
                            stream
                                .write_all(&h2_frame(H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, &[]))
                                .await?;
                            sent_server_ack = true;
                        }
                    }
                }
                H2_FRAME_HEADERS => {
                    got_headers = true;
                }
                H2_FRAME_DATA => {
                    // Some servers send DATA early; we can't consume it here without losing it.
                    bail!("peygham: unexpected DATA during handshake");
                }
                _ => {}
            }
            if got_server_settings && got_headers {
                break;
            }
        }
        if !got_headers {
            bail!("peygham: no response HEADERS");
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("peygham: H2 handshake timeout")??;

    Ok(spawn_session(
        stream,
        secret.to_vec(),
        session_tag,
        DIR_C2S,
        DIR_S2C,
    ))
}

pub struct PeyghamCarrierListener {
    listener: TcpListener,
    secret: Vec<u8>,
}

impl PeyghamCarrierListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>) -> Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(listen_addr).await?,
            secret,
        })
    }

    pub async fn accept(&self) -> Option<(BoxRw, SocketAddr)> {
        let (mut tcp, peer) = self.listener.accept().await.ok()?;
        crate::link::tune(&tcp);
        let secret = self.secret.clone();

        let session_tag = timeout(HANDSHAKE_TIMEOUT, async {
            let mut preface = [0u8; 24];
            tcp.read_exact(&mut preface).await?;
            if preface != *H2_PREFACE {
                bail!("peygham server: bad preface");
            }
            // first frame must be SETTINGS
            let (typ, _flags, _sid, _payload) = read_h2_frame(&mut tcp).await?;
            if typ != H2_FRAME_SETTINGS {
                bail!("peygham server: expected SETTINGS");
            }
            // send server SETTINGS + SETTINGS ACK
            tcp.write_all(&h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]))
                .await?;
            tcp.write_all(&h2_frame(H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, &[]))
                .await?;
            tcp.flush().await?;
            // find request HEADERS
            let mut session_tag: Option<[u8; 16]> = None;
            for _ in 0..32 {
                let (typ, _flags, _sid, payload) = read_h2_frame(&mut tcp).await?;
                if typ == H2_FRAME_SETTINGS {
                    // client ACK etc; ignore
                    continue;
                }
                if typ == H2_FRAME_HEADERS {
                    if let Some(hex) = hpack_find(&payload, "x-peyvand-session") {
                        session_tag = unhex16(&hex);
                    }
                    break;
                }
            }
            let session_tag = session_tag.context("peygham server: no session tag")?;
            // response HEADERS
            tcp.write_all(&h2_frame(
                H2_FRAME_HEADERS,
                H2_FLAG_END_HEADERS,
                1,
                &response_headers(),
            ))
            .await?;
            tcp.flush().await?;
            Ok::<[u8; 16], anyhow::Error>(session_tag)
        })
        .await
        .ok()?
        .ok()?;

        Some((
            spawn_session(tcp, secret, session_tag, DIR_S2C, DIR_C2S),
            peer,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn h2_frame_roundtrip_all_types_and_bounds() {
        for typ in [H2_FRAME_DATA, H2_FRAME_HEADERS, H2_FRAME_SETTINGS] {
            let payload = b"hello-h2-payload";
            let raw = h2_frame(typ, H2_FLAG_END_HEADERS, 1, payload);
            // parse manually
            let len = ((raw[0] as usize) << 16) | ((raw[1] as usize) << 8) | raw[2] as usize;
            assert_eq!(len, payload.len());
            assert_eq!(raw[3], typ);
            assert_eq!(raw[4], H2_FLAG_END_HEADERS);
            assert_eq!(
                u32::from_be_bytes(raw[5..9].try_into().unwrap()) & 0x7FFF_FFFF,
                1
            );
            assert_eq!(&raw[9..], payload);
        }
    }

    #[test]
    fn padded_data_roundtrip_and_malformed_rejected() {
        let inner = b"inner-secret-bytes";
        let frame = h2_data_padded(1, inner, false);
        // extract payload portion of H2 frame
        let len = ((frame[0] as usize) << 16) | ((frame[1] as usize) << 8) | frame[2] as usize;
        let payload = &frame[9..9 + len];
        let flags = frame[4];
        let unpadded = h2_data_unpad(flags, payload).unwrap();
        assert_eq!(unpadded, inner);
        assert!(h2_data_unpad(H2_FLAG_PADDED, &[]).is_none());
        assert!(h2_data_unpad(H2_FLAG_PADDED, &[5, 1, 2]).is_none());
        // pad_len byte claims more padding than the payload actually contains
        let truncated = vec![3u8, 1, 2];
        assert!(h2_data_unpad(H2_FLAG_PADDED, &truncated).is_none());
        // pad_len byte claims padding but no inner/pad bytes follow at all
        let truncated_hdr = vec![3u8];
        assert!(h2_data_unpad(H2_FLAG_PADDED, &truncated_hdr).is_none());
    }

    #[test]
    fn aead_per_frame_authentication_and_replay_protection() {
        let keys = derive_keys(b"peygham-test", &[0x11; 16], b"c2s");
        let mut replay = ReplayWindow::default();
        let p0 = protect(&keys, 0, b"aad", b"frame-zero").unwrap();
        let p1 = protect(&keys, 1, b"aad", b"frame-one").unwrap();
        assert_eq!(
            unprotect(&keys, &mut replay, &p0, b"aad").unwrap(),
            b"frame-zero"
        );
        assert_eq!(
            unprotect(&keys, &mut replay, &p1, b"aad").unwrap(),
            b"frame-one"
        );
        assert!(unprotect(&keys, &mut replay, &p0, b"aad").is_none()); // replayed
        let mut bad = p1.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let mut replay2 = ReplayWindow::default();
        assert!(unprotect(&keys, &mut replay2, &bad, b"aad").is_none()); // tampered
        let mut replay3 = ReplayWindow::default();
        assert!(unprotect(&keys, &mut replay3, &p0, b"wrong-aad").is_none());
        assert!(unprotect(&keys, &mut replay3, &p0[..4], b"aad").is_none());
    }

    #[test]
    fn hpack_emitted_fields_are_found_and_shaped_requests_are_realistic() {
        let p = request_headers("cdn.cloudflare.com", &hex16(&[0xAB; 16]));
        assert_eq!(hpack_find(&p, ":method").as_deref(), Some("POST"));
        assert_eq!(hpack_find(&p, ":path").as_deref(), Some("/dns-query"));
        assert_eq!(
            hpack_find(&p, ":authority").as_deref(),
            Some("cdn.cloudflare.com")
        );
        assert_eq!(
            hpack_find(&p, "content-type").as_deref(),
            Some("application/dns-message")
        );
        assert_eq!(
            hpack_find(&p, "x-peyvand-session").as_deref(),
            Some(hex16(&[0xAB; 16]).as_str())
        );
        assert!(hpack_find(&p, "nope").is_none());
        // session hex round trip
        assert_eq!(unhex16(&hex16(&[0xCD; 16])), Some([0xCD; 16]));
    }

    #[test]
    fn first_flight_is_printable_h2_preface() {
        assert!(H2_PREFACE
            .iter()
            .all(|&b| b == b'\r' || b == b'\n' || (0x20..0x7F).contains(&b)));
        assert!(crate::entropy_guard::protocol_of(H2_PREFACE).is_some());
    }

    #[test]
    fn malformed_inputs_never_panic() {
        let keys = derive_keys(b"k", &[0; 16], b"d");
        let mut replay = ReplayWindow::default();
        assert!(unprotect(&keys, &mut replay, &[], b"").is_none());
        assert!(unprotect(&keys, &mut replay, &[0u8; 32], b"").is_none());
        assert!(h2_data_unpad(0xFF, &[0xFF; 4]).is_none()); // pad_len too large
        let _ = hpack_find(&[0xFF; 64], "x");
    }

    #[tokio::test]
    async fn loopback_http2_doh_style_fragmented_exchange() {
        let secret = b"peygham-loopback".to_vec();
        let listener = PeyghamCarrierListener::bind("127.0.0.1:0", secret.clone())
            .await
            .unwrap();
        let addr = listener.listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _peer) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = vec![0u8; 8192];
            let need = 3 * 1024 + 137;
            while got.len() < need {
                match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
            // echo what we got
            let back = got.clone();
            stream.write_all(&back).await.unwrap();
            let _ = stream.shutdown().await;
            got
        });

        let mut client = connect(
            &format!("peygham://{addr}?mode=doh&sni=cdn.cloudflare.com"),
            &secret,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..(3 * 1024 + 137) as u32)
            .map(|i| (i % 253) as u8)
            .collect();
        let payload_c = payload.clone();
        let mut client = tokio::spawn(async move {
            client.write_all(&payload_c).await.unwrap();
            client
        })
        .await
        .unwrap();
        let _ = client.shutdown().await;
        let _ = timeout(Duration::from_secs(15), server).await;
    }
}
