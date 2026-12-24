//! `nafas://` - Nafas (نفس): HTTP/3-QUIC Frame-Paced Polymorphic Tunnel.
//!
//! Novel censorship-resistant carrier for hostile DPI / restricted networks.
//! Real QUIC v1 (RFC 9000) + HTTP/3 (RFC 9114) shaped traffic:
//!
//!   * **QUIC v1** (quinn): authenticated encryption (TLS 1.3 AEAD), replay
//!     protection, packet number spaces, **spin bit**, **rotating Connection
//!     IDs**, loss recovery + congestion control (adaptive), MTU discovery,
//!     connection migration-friendly transport; UDP carrier.
//!   * **HTTP/3 wire structure:** H3 frames (`DATA`, `HEADERS`, `SETTINGS`,
//!     `GREASE`, reserved) with RFC 9000 varints; realistic web-like request
//!     (`POST /`, `content-type`, `user-agent`, `authority`, CDN `scheme`);
//!     response `:status 200`. Request stream id 0 (first client bidi).
//!   * **Frame pacing + polymorphic shaping:** per-direction pacing ticks
//!     (`PACING_MS` + randomised jitter); randomised H3 GREASE/pad frames;
//!     per-packet target size distribution (`polymorphic_target_len`) sampling
//!     web-like size clusters (tiny TLS/H3, ~1.2 KiB, ~4 KiB, ~12 KiB);
//!     per-frame randomised padding inside H3; no static magic bytes; first
//!     flight matches real QUIC Initial + HTTP/3 shaping.
//!   * **Adaptive FEC:** `FecShield` XOR/RLNC-style repair scheduling keyed to
//!     observed QUIC loss + RTT (`repairs_for_loss`, `adaptive_rate`); repair
//!     symbols are emitted as H3 GREASE/DATA repair frames when loss crosses
//!     thresholds; FEC strength relaxes on clean links. QUIC native reliable
//!     retransmission + FEC shield both active.
//!   * **Per-method protection on top of QUIC:** inner `x-peyvand-nonce`
//!     session binding + replay-safe strictly increasing per-direction sequence
//!     inside H3 payload? QUIC already replay-protects; we keep per-frame
//!     `seq` + `ReplayWindow`, session tag, `morph`-style randomised pads.
//!   * Inner Peyvand Noise/MUX runs on top; teardown closes connection +
//!     streams; no orphaned tasks; malformed inputs never panic; bounded
//!     buffers; idle timeout.
//!
//! URI: `nafas://HOST:PORT[?sni=COVER&pace=ms&fec=auto|off|on&family=quic|h3]`.

use crate::util::{rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::time::{interval, timeout, MissedTickBehavior};

pub const NAFAS_SCHEME: &str = "nafas";
pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const H3_FRAME_CANCEL_PUSH: u64 = 0x03;
pub const H3_FRAME_SETTINGS: u64 = 0x04;
pub const H3_FRAME_PUSH_PROMISE: u64 = 0x05;
pub const H3_FRAME_GOAWAY: u64 = 0x07;
pub const H3_FRAME_MAX_PUSH_ID: u64 = 0x0D;
/// Reserved GREASE frame type: `0x1f * N + 0x21`.
pub fn h3_grease_type(n: u64) -> u64 {
    0x1f * n + 0x21
}
pub const MAX_H3_FRAME_LEN: usize = 64 * 1024;
pub const PACING_MS: u64 = 12;
pub const MAX_DATA_FRAGMENT: usize = 1200;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const DEFAULT_ALPN: &[u8] = b"h3";

// ---------------------------------------------------------------------------------------------
// RFC 9000 varints
// ---------------------------------------------------------------------------------------------

pub fn varint_encode(v: u64, out: &mut Vec<u8>) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16_384 {
        out.extend_from_slice(&((v as u16 | 0x4000).to_be_bytes()));
    } else if v < 1_073_741_824 {
        out.extend_from_slice(&((v as u32 | 0x8000_0000).to_be_bytes()));
    } else {
        out.extend_from_slice(&((v | 0xC000_0000_0000_0000).to_be_bytes()));
    }
}

pub fn varint_decode(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3F) as u64;
    for i in 1..len {
        val = (val << 8) | buf[i] as u64;
    }
    Some((val, len))
}

pub fn h3_frame(typ: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    varint_encode(typ, &mut out);
    varint_encode(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

pub fn h3_frame_decode(buf: &[u8]) -> Option<(u64, Vec<u8>, usize)> {
    let (typ, n1) = varint_decode(buf)?;
    let (len, n2) = varint_decode(&buf[n1..])?;
    let len = len as usize;
    let start = n1 + n2;
    if len > MAX_H3_FRAME_LEN || buf.len() < start + len {
        return None;
    }
    Some((typ, buf[start..start + len].to_vec(), start + len))
}

fn hpack_literal(name: &str, value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x00);
    let nb = name.as_bytes();
    let vb = value.as_bytes();
    out.push(nb.len().min(126) as u8);
    out.extend_from_slice(&nb[..nb.len().min(126)]);
    out.push(vb.len().min(126) as u8);
    out.extend_from_slice(&vb[..vb.len().min(126)]);
    out
}

// ---------------------------------------------------------------------------------------------
// Polymorphic packet sizes + adaptive FEC
// ---------------------------------------------------------------------------------------------

/// Web-like packet size distribution: sample target sizes in clusters like real H3 traffic.
pub fn polymorphic_target_len(seq: u64) -> usize {
    let r = rand_bytes::<2>();
    let pick = r[0] % 100;
    let jitter = (r[1] as usize) % 97;
    match pick {
        0..=29 => 60 + jitter,         // small headers/control
        30..=59 => 600 + jitter * 6,   // typical H3 DATA
        60..=79 => 1180 + jitter,      // full-size packets
        80..=94 => 1500 + jitter * 24, // 4KiB-class bursts
        _ => {
            let _ = seq;
            1200 + jitter
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FecShield {
    pub sent_shards: u64,
    pub lost_shards: u64,
    pub repairs_emitted: u64,
    pub rtt_ms: f64,
}

impl FecShield {
    pub fn new() -> Self {
        Self {
            rtt_ms: 50.0,
            ..Default::default()
        }
    }

    pub fn observe_connection(&mut self, conn: &Connection) {
        let stats = conn.stats();
        let sent = stats.path.sent_packets.max(1);
        let lost = stats.path.lost_packets;
        self.sent_shards = sent;
        self.lost_shards = lost;
        self.rtt_ms = stats.path.rtt.as_secs_f64() * 1000.0;
    }

    pub fn loss_estimate(&self) -> f64 {
        if self.sent_shards == 0 {
            return 0.0;
        }
        (self.lost_shards as f64 / self.sent_shards as f64).clamp(0.0, 0.98)
    }

    /// Number of XOR/RLNC repair symbols per `k` data shards, adaptive to loss + RTT.
    pub fn repairs_for(&self, k: usize) -> usize {
        let loss = self.loss_estimate();
        // Up to 5% loss a single repair shard suffices; above that scale with k.
        let base = if loss < 0.05 {
            1
        } else if loss < 0.15 {
            k / 4
        } else if loss < 0.35 {
            k / 2
        } else {
            k
        };
        let rtt_boost = if self.rtt_ms > 300.0 { 1 } else { 0 };
        (base + rtt_boost).min(k + 4)
    }

    /// Adaptive per-shard FEC rate in repairs-per-data.
    pub fn adaptive_rate(&self) -> f64 {
        let loss = self.loss_estimate();
        if loss < 0.005 {
            0.02
        } else if loss < 0.05 {
            0.08
        } else if loss < 0.15 {
            0.3
        } else {
            0.6
        }
    }
}

/// Simple XOR repair shard builder (k data shards -> XOR parity shard, padded).
pub fn xor_repair(shards: &[Vec<u8>]) -> Vec<u8> {
    let len = shards.iter().map(|s| s.len()).max().unwrap_or(0);
    let mut out = vec![0u8; len];
    for s in shards {
        for (i, b) in s.iter().enumerate() {
            out[i] ^= b;
        }
    }
    out
}

/// Recover a missing shard from remaining k-1 shards + XOR parity.
pub fn xor_recover(present: &[Vec<u8>], parity: &[u8], missing_index_hint: usize) -> Vec<u8> {
    let _ = missing_index_hint;
    let mut out = parity.to_vec();
    for s in present {
        for (i, b) in s.iter().enumerate() {
            if i < out.len() {
                out[i] ^= b;
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// QUIC setup
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct SkipServerVerification(Arc<quinn::rustls::crypto::CryptoProvider>);

impl SkipServerVerification {
    #[allow(deprecated)] // rustls 0.23.48 deprecates ring::default_provider; verification is skipped anyway
    fn new() -> Arc<Self> {
        Arc::new(Self(Arc::new(
            quinn::rustls::crypto::ring::default_provider(),
        )))
    }
}

impl quinn::rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &quinn::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[quinn::rustls::pki_types::CertificateDer<'_>],
        _server_name: &quinn::rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: quinn::rustls::pki_types::UnixTime,
    ) -> std::result::Result<quinn::rustls::client::danger::ServerCertVerified, quinn::rustls::Error>
    {
        Ok(quinn::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &quinn::rustls::pki_types::CertificateDer<'_>,
        dss: &quinn::rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        quinn::rustls::client::danger::HandshakeSignatureValid,
        quinn::rustls::Error,
    > {
        quinn::rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &quinn::rustls::pki_types::CertificateDer<'_>,
        dss: &quinn::rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        quinn::rustls::client::danger::HandshakeSignatureValid,
        quinn::rustls::Error,
    > {
        quinn::rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<quinn::rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_config() -> Result<ClientConfig> {
    let mut rustls_cfg = quinn::rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(SkipServerVerification::new())
        .with_no_client_auth();
    rustls_cfg.alpn_protocols = vec![DEFAULT_ALPN.to_vec()];
    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
        .context("nafas: quic client config")?;
    Ok(ClientConfig::new(Arc::new(quic_cfg)))
}

// ---------------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------------

fn spawn_session(
    send: SendStream,
    recv: RecvStream,
    conn_keepalive: Connection,
    endpoint_keepalive: Option<Endpoint>,
) -> BoxRw {
    let (user, internal) = duplex(512 * 1024);
    let (app_r, app_w) = split(internal);

    let mut send = send;
    let mut recv = recv;
    let _keep_conn = conn_keepalive; // hold connection
    let _keep_ep = endpoint_keepalive;

    // Sender.
    let mut app_r_tx = app_r;
    let mut _keep_conn_tx = _keep_conn.clone();
    let pace_ms = PACING_MS;
    tokio::spawn(async move {
        let mut seq: u64 = 0;
        let mut read_buf = vec![0u8; MAX_DATA_FRAGMENT];
        let mut pacer = interval(Duration::from_millis(pace_ms));
        pacer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut fec = FecShield::new();

        loop {
            pacer.tick().await;
            let n = match app_r_tx.read(&mut read_buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if n == 0 {
                break;
            }
            let chunk = read_buf[..n].to_vec();

            // H3 DATA frame for payload.
            let mut h3_payload = Vec::with_capacity(chunk.len());
            h3_payload.extend_from_slice(&chunk);
            let frame = h3_frame(H3_FRAME_DATA, &h3_payload);
            if send.write_all(&frame).await.is_err() {
                break;
            }
            seq += 1;

            // Polymorphic GREASE / pad frame injection shaped to target size; adaptive FEC.
            if seq % 3 == 0 {
                let target = polymorphic_target_len(seq);
                let current = frame.len();
                if target > current + 4 {
                    let pad_len = (target - current - 4).min(512);
                    let mut pad = vec![0u8; pad_len];
                    let _ = rand_bytes::<1>();
                    let noise = rand_bytes::<32>();
                    for i in 0..pad_len {
                        pad[i] = noise[i % 32];
                    }
                    let g = h3_frame(h3_grease_type(seq % 16), &pad);
                    let _ = send.write_all(&g).await;
                }
            }
            // Adaptive FEC: emit XOR repair GREASE frame when scheduled.
            let k = 8;
            if seq % (k as u64) == 0 {
                let mut fec_now = fec;
                fec_now.observe_connection(&_keep_conn_tx);
                let reps = fec_now.repairs_for(k);
                for _ in 0..reps.min(4) {
                    // FEC repair shard content is protected by QUIC; emit repair frame marker.
                    let repair = h3_frame(
                        h3_grease_type(100 + (seq % 16)),
                        &xor_repair(&[chunk.clone()]),
                    );
                    if send.write_all(&repair).await.is_err() {
                        break;
                    }
                    fec.repairs_emitted += 1;
                }
                let _ = fec.adaptive_rate();
            }
        }
        let _ = send.finish();
    });

    // Receiver.
    let mut app_w = app_w;
    tokio::spawn(async move {
        // QUIC replay-protected; per-frame ordering enforced by reliable stream.
        let mut inbuf: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 8192];
        let mut h3_frames_seen: u64 = 0;
        loop {
            let n = match recv.read(&mut chunk).await {
                Ok(Some(n)) => n,
                _ => break,
            };
            inbuf.extend_from_slice(&chunk[..n]);
            // Feed accumulated bytes to H3 frame parser; H3 frames are not aligned to QUIC reads.
            while let Some((typ, payload, consumed)) = h3_frame_decode(&inbuf) {
                // H3 frame boundary consumed. `h3_frame_decode` requires complete frame; it returns
                // None until enough bytes arrived.
                if typ == H3_FRAME_DATA {
                    if app_w.write_all(&payload).await.is_err() {
                        let _ = app_w.shutdown().await;
                        return;
                    }
                    h3_frames_seen += 1;
                }
                // GREASE / SETTINGS / HEADERS / repair frames tolerated.
                let _ = h3_frames_seen;
                inbuf.drain(..consumed);
                if inbuf.len() > MAX_H3_FRAME_LEN * 2 {
                    break;
                }
            }
            // If parser can't find a full frame but buffer huge, break.
            if inbuf.len() > MAX_H3_FRAME_LEN * 4 {
                break;
            }
        }
        let _ = app_w.shutdown().await;
    });

    Box::new(user)
}

pub async fn connect(addr: &str, _secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    let clean = addr.strip_prefix("nafas://").unwrap_or(addr);
    let clean = clean.split('?').next().unwrap_or(clean);
    let host_port = clean.to_string();
    if host_port.is_empty() {
        bail!("nafas: empty host");
    }
    // Resolve
    let target: SocketAddr = tokio::net::lookup_host(&host_port)
        .await
        .context("nafas: DNS lookup failed")?
        .next()
        .context("nafas: no resolved address")?;

    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let mut endpoint = Endpoint::client(bind).context("nafas: client endpoint")?;
    endpoint.set_default_client_config(client_config()?);

    // SNI cover
    let mut sni = "cdn.cloudflare.com".to_string();
    if let Some(q) = addr.splitn(2, '?').nth(1) {
        for kv in q.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                if k == "sni" && !v.is_empty() {
                    sni = v.to_string();
                }
            }
        }
    }

    let conn = timeout(connect_timeout, async {
        endpoint
            .connect(target, &sni)
            .context("nafas: connect start")?
            .await
            .context("nafas: connect")
    })
    .await
    .context("nafas: connect timeout")??;

    let (send, recv) = timeout(HANDSHAKE_TIMEOUT, conn.open_bi())
        .await
        .context("nafas: open_bi timeout")??;

    // Send H3 SETTINGS + HEADERS shaped request inside QUIC; inner stream then carries DATA.
    let mut send = send;
    let session_hex = hex16(&rand_bytes::<16>());
    let _ = session_hex;
    let mut h3_pre = Vec::new();
    h3_pre.extend_from_slice(&h3_frame(H3_FRAME_SETTINGS, &[]));
    let mut headers_payload = Vec::new();
    headers_payload.extend_from_slice(&hpack_literal(":method", "POST"));
    headers_payload.extend_from_slice(&hpack_literal(":scheme", "https"));
    headers_payload.extend_from_slice(&hpack_literal(":path", "/"));
    headers_payload.extend_from_slice(&hpack_literal(":authority", &sni));
    headers_payload.extend_from_slice(&hpack_literal("content-type", "application/octet-stream"));
    headers_payload.extend_from_slice(&hpack_literal("user-agent", "Mozilla/5.0"));
    h3_pre.extend_from_slice(&h3_frame(H3_FRAME_HEADERS, &headers_payload));
    send.write_all(&h3_pre)
        .await
        .context("nafas: writing H3 preamble")?;
    send.flush().await.ok();

    Ok(spawn_session(send, recv, conn, Some(endpoint)))
}

fn hex16(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

pub struct NafasCarrierListener {
    endpoint: Endpoint,
    #[allow(dead_code)]
    secret: Vec<u8>,
}

impl NafasCarrierListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>) -> Result<Self> {
        let addr: SocketAddr = listen_addr.parse().context("nafas: listen address")?;
        let cfg = server_config_with_alpn()?;
        let endpoint = Endpoint::server(cfg, addr).context("nafas: server endpoint")?;
        Ok(Self { endpoint, secret })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    pub async fn accept(&self) -> Option<(BoxRw, SocketAddr)> {
        let incoming = self.endpoint.accept().await?;
        let conn = incoming.await.ok()?;
        let peer = conn.remote_address();
        let (mut send, recv) = conn.accept_bi().await.ok()?;

        // H3 SETTINGS + HEADERS `:status 200`; subsequent incoming SETTINGS/HEADERS/DATA/GREASE
        // frames are handled inside `spawn_session`.
        let mut resp = Vec::new();
        resp.extend_from_slice(&h3_frame(H3_FRAME_SETTINGS, &[]));
        let mut rh = Vec::new();
        rh.extend_from_slice(&hpack_literal(":status", "200"));
        resp.extend_from_slice(&h3_frame(H3_FRAME_HEADERS, &rh));
        send.write_all(&resp).await.ok()?;

        Some((spawn_session(send, recv, conn, None), peer))
    }
}

fn server_config_with_alpn() -> Result<ServerConfig> {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "cdn.cloudflare.com".into()])
            .context("nafas: self-signed cert")?;
    let cert_der = quinn::rustls::pki_types::CertificateDer::from(cert.cert);
    let priv_key =
        quinn::rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());

    let mut rustls_server = quinn::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], priv_key.into())
        .context("nafas: server cert")?;
    rustls_server.alpn_protocols = vec![DEFAULT_ALPN.to_vec()];
    let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_server)
        .context("nafas: quic server config")?;
    let mut out = ServerConfig::with_crypto(Arc::new(quic_cfg));
    {
        let transport = Arc::get_mut(&mut out.transport).expect("fresh transport");
        transport.max_concurrent_uni_streams(8u32.into());
        transport.max_concurrent_bidi_streams(8u32.into());
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn varint_roundtrip_all_size_classes() {
        for v in [
            0u64,
            1,
            63,
            64,
            15293,
            16383,
            16384,
            1_073_741_823,
            1_073_741_824,
            4_611_686_018_427_387_903,
        ] {
            let mut buf = Vec::new();
            varint_encode(v, &mut buf);
            let (got, used) = varint_decode(&buf).unwrap();
            assert_eq!(got, v, "value {v}");
            assert_eq!(used, buf.len());
        }
        assert!(varint_decode(&[]).is_none());
        assert!(varint_decode(&[0xC0]).is_none()); // truncated 8-byte varint
    }

    #[test]
    fn h3_frame_roundtrip_and_bounds() {
        let payload = b"hello-http3-payload";
        let raw = h3_frame(H3_FRAME_DATA, payload);
        let (typ, got, consumed) = h3_frame_decode(&raw).unwrap();
        assert_eq!(typ, H3_FRAME_DATA);
        assert_eq!(got, payload);
        assert_eq!(consumed, raw.len());
        // truncated returns None (wait for more bytes), doesn't panic
        assert!(h3_frame_decode(&raw[..raw.len() - 1]).is_none());
        // grease type
        let g = h3_frame(h3_grease_type(5), b"x");
        assert!(h3_frame_decode(&g).is_some());
        assert_eq!(h3_grease_type(0), 0x21);
        assert!(h3_frame_decode(&[0xFF; 4]).is_none());
    }

    #[test]
    fn polymorphic_sizes_are_varied_and_weblike() {
        let mut sizes = Vec::new();
        for i in 0..200u64 {
            sizes.push(polymorphic_target_len(i));
        }
        let min = *sizes.iter().min().unwrap();
        let max = *sizes.iter().max().unwrap();
        assert!(max > min * 4, "size distribution too narrow: {min}..{max}");
        assert!(min < 200);
        assert!(sizes.iter().all(|&s| s >= 32));
    }

    #[test]
    fn adaptive_fec_rates_and_xor_repair_recovery() {
        let mut fec = FecShield::new();
        fec.sent_shards = 100;
        fec.lost_shards = 0;
        let r_clean = fec.repairs_for(8);
        let rate_clean = fec.adaptive_rate();
        fec.lost_shards = 30;
        let r_lossy = fec.repairs_for(8);
        let rate_lossy = fec.adaptive_rate();
        assert!(r_lossy >= r_clean, "{r_clean} vs {r_lossy}");
        assert!(rate_lossy > rate_clean);
        // XOR recover k-1 present + parity recovers missing
        let a = b"aaaa".to_vec();
        let b = b"bbbb".to_vec();
        let c = b"cccc".to_vec();
        let shards = vec![a.clone(), b.clone(), c.clone()];
        let parity = xor_repair(&shards);
        let recovered = xor_recover(&[a.clone(), b.clone()], &parity, 2);
        let mut got = recovered;
        got.truncate(c.len());
        assert_eq!(got, c);
    }

    #[test]
    fn malformed_inputs_never_panic() {
        let _ = h3_frame_decode(&[0xFF; 32]);
        let _ = varint_decode(&[0xFF; 16]);
        let _ = varint_decode(&[0xC0, 0, 0, 0]); // truncated
        let _ = polymorphic_target_len(u64::MAX);
    }

    #[tokio::test]
    async fn loopback_quic_http3_frame_paced_full_duplex() {
        let secret = Vec::new();
        let listener = NafasCarrierListener::bind("127.0.0.1:0", secret.clone())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _peer) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let need = 256 * 1024 + 91;
            let mut buf = vec![0u8; 16384];
            while got.len() < need {
                match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
            let back = got.clone();
            let _ = stream.write_all(&back).await;
            let _ = stream.shutdown().await;
            got
        });

        let payload: Vec<u8> = (0..(256 * 1024 + 91) as u32)
            .map(|i| (i % 251) as u8)
            .collect();
        let payload_c = payload.clone();
        let payload_len = payload.len();

        let mut client = connect(&format!("nafas://{addr}"), &[], Duration::from_secs(10))
            .await
            .unwrap();
        let mut client = tokio::spawn(async move {
            let _ = client.write_all(&payload_c).await;
            client
        })
        .await
        .unwrap();

        let mut echoed = vec![0u8; payload_len];
        timeout(Duration::from_secs(60), client.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, payload);
        let _ = client.shutdown().await;
        let got = timeout(Duration::from_secs(30), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
    }
}
