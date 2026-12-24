//! SHABNAM (شبنم): Zero-Handshake Stateless Ephemeral & True Asymmetric Carrier (`shabnam://`).
//!
//! Built to survive stateful active-probing firewalls, connection-tracking DPI, and bidirectional
//! traffic correlation:
//!   1. **Zero-Handshake 0-RTT**: packet #1 carries authenticated payload immediately using a
//!      30-second sliding `EpochRing` (`±1 epoch` clock-skew tolerance) and 16-byte truncated
//!      HMAC-SHA256. No static `SYN`/`HELLO` signature ever hits the wire.
//!   2. **Three Native DPI-Resistant Wire Cloaks**: `Quic1Rtt` (randomized short-header flags),
//!      `RtpVoice` (RFC 3550 Opus PT=111), and `DnsEdns` (RFC 1035 low-entropy QNAME).
//!   3. **True Asymmetric Blind-Drop (`ReturnTicket`)**: client can embed an encrypted return
//!      endpoint `(IPv4, port, cloak)` so the Exit transmits downlink traffic to an orthogonal
//!      path, breaking bidirectional ML flow correlation.
//!   4. **Silent-Drop Anti-Probing**: forged, replayed, or stale packets receive zero response.

use crate::replay_guard::EpochReplayGuard;
use crate::util::{ct_eq, now_unix, rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, timeout, MissedTickBehavior};

pub const SHABNAM_EPOCH_SECS: u64 = 30;
pub const SHABNAM_TAG_LEN: usize = 16;
pub const SHABNAM_MAX_PAYLOAD: usize = 1040;
pub const DIR_C2S: u8 = 0x01;
pub const DIR_S2C: u8 = 0x02;

const SFLAG_DATA: u8 = 1 << 0;
const SFLAG_ACK: u8 = 1 << 1;
const SFLAG_FIN: u8 = 1 << 2;
const SFLAG_HAS_TICKET: u8 = 1 << 3;

const IDLE_TIMEOUT: Duration = Duration::from_secs(75);
const KEEPALIVE: Duration = Duration::from_secs(18);
const MAX_SESSIONS: usize = 1024;
const MAX_SESSIONS_PER_IP: usize = 32;

const DNS_COVER_QNAME: &[u8] = b"\x03cdn\x04edge\x03net\x00\x00\x10\x00\x01";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShabnamCloak {
    Quic1Rtt,
    RtpVoice,
    DnsEdns,
}

impl ShabnamCloak {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "rtp" | "voice" | "opus" => Self::RtpVoice,
            "dns" | "edns" => Self::DnsEdns,
            _ => Self::Quic1Rtt,
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::Quic1Rtt => 1,
            Self::RtpVoice => 2,
            Self::DnsEdns => 3,
        }
    }

    pub fn from_code(c: u8) -> Self {
        match c {
            2 => Self::RtpVoice,
            3 => Self::DnsEdns,
            _ => Self::Quic1Rtt,
        }
    }

    pub fn header_len(self) -> usize {
        match self {
            Self::Quic1Rtt => 9,
            Self::RtpVoice => 12,
            Self::DnsEdns => 12 + DNS_COVER_QNAME.len(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReturnTicket {
    pub return_ip_v4: [u8; 4],
    pub return_port: u16,
    pub cloak: ShabnamCloak,
}

impl ReturnTicket {
    pub const WIRE_LEN: usize = 7;

    pub fn encode(self) -> [u8; Self::WIRE_LEN] {
        let p = self.return_port.to_be_bytes();
        [
            self.return_ip_v4[0],
            self.return_ip_v4[1],
            self.return_ip_v4[2],
            self.return_ip_v4[3],
            p[0],
            p[1],
            self.cloak.code(),
        ]
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            return_ip_v4: [b[0], b[1], b[2], b[3]],
            return_port: u16::from_be_bytes([b[4], b[5]]),
            cloak: ShabnamCloak::from_code(b[6]),
        })
    }

    pub fn socket_addr(self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(self.return_ip_v4),
            self.return_port,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShabnamFrame {
    pub session_id: u64,
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub sack_bits: u32,
    pub ticket: Option<ReturnTicket>,
    pub payload: Vec<u8>,
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub struct ShabnamCodec {
    master: [u8; 32],
    seen: EpochReplayGuard,
}

impl ShabnamCodec {
    pub fn from_secret(secret: &[u8]) -> Self {
        let master = hmac_sha256(b"peyvand/shabnam/master/v1", &[secret]);
        Self {
            master,
            seen: EpochReplayGuard::new(524_288),
        }
    }

    pub fn epoch_of(unix_secs: u64) -> u64 {
        unix_secs / SHABNAM_EPOCH_SECS
    }

    fn epoch_key(&self, epoch: u64, dir: u8) -> [u8; 32] {
        hmac_sha256(
            &self.master,
            &[b"shabnam/epoch/v1", &epoch.to_be_bytes(), &[dir]],
        )
    }

    pub fn epoch_cid(&self, session_id: u64, epoch: u64) -> [u8; 8] {
        let k = self.epoch_key(epoch, 0xCC);
        let out = hmac_sha256(&k, &[&session_id.to_be_bytes()]);
        let mut cid = [0u8; 8];
        cid.copy_from_slice(&out[..8]);
        cid
    }

    fn xor_stream(key: &[u8; 32], nonce: &[u8; 8], buf: &mut [u8]) {
        let mut off = 0usize;
        let mut ctr = 0u32;
        while off < buf.len() {
            let blk = hmac_sha256(key, &[b"shabnam/ks/v1", nonce, &ctr.to_be_bytes()]);
            let take = (buf.len() - off).min(32);
            for i in 0..take {
                buf[off + i] ^= blk[i];
            }
            off += take;
            ctr = ctr.wrapping_add(1);
        }
    }

    pub fn seal(
        &self,
        cloak: ShabnamCloak,
        dir: u8,
        unix_secs: u64,
        frame: &ShabnamFrame,
    ) -> Vec<u8> {
        let epoch = Self::epoch_of(unix_secs);
        let k = self.epoch_key(epoch, dir);
        let cid = self.epoch_cid(frame.session_id, epoch);
        let nonce = rand_bytes::<8>();

        let mut flags = frame.flags;
        if frame.ticket.is_some() {
            flags |= SFLAG_HAS_TICKET;
        }

        let extra_ticket = if frame.ticket.is_some() {
            ReturnTicket::WIRE_LEN
        } else {
            0
        };
        let mut body = Vec::with_capacity(23 + extra_ticket + frame.payload.len());
        body.extend_from_slice(&frame.session_id.to_be_bytes());
        body.push(flags);
        body.extend_from_slice(&frame.seq.to_be_bytes());
        body.extend_from_slice(&frame.ack.to_be_bytes());
        body.extend_from_slice(&frame.sack_bits.to_be_bytes());
        body.extend_from_slice(&(frame.payload.len() as u16).to_be_bytes());
        if let Some(t) = frame.ticket {
            body.extend_from_slice(&t.encode());
        }
        body.extend_from_slice(&frame.payload);

        Self::xor_stream(&k, &nonce, &mut body);

        let mut hdr = Vec::with_capacity(cloak.header_len());
        match cloak {
            ShabnamCloak::Quic1Rtt => {
                let r = rand_bytes::<1>()[0];
                hdr.push(0x40 | (r & 0x3F));
                hdr.extend_from_slice(&cid);
            }
            ShabnamCloak::RtpVoice => {
                hdr.push(0x80);
                hdr.push(0x6F);
                hdr.extend_from_slice(&(frame.seq as u16).to_be_bytes());
                hdr.extend_from_slice(&((unix_secs as u32).wrapping_mul(48_000)).to_be_bytes());
                // RFC 3550: SSRC identifies the source stream and stays constant for the
                // session. It must NOT rotate with the key epoch: a periodic SSRC change is a
                // stable DPI fingerprint. Derive it from the session id with a fixed epoch tag.
                let ssrc = self.epoch_cid(frame.session_id, 0);
                hdr.extend_from_slice(&ssrc[..4]);
            }
            ShabnamCloak::DnsEdns => {
                hdr.extend_from_slice(&cid[..2]);
                let qflags = if dir == DIR_C2S {
                    [0x01, 0x00]
                } else {
                    [0x81, 0x80]
                };
                hdr.extend_from_slice(&qflags);
                hdr.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
                hdr.extend_from_slice(DNS_COVER_QNAME);
            }
        }

        let tag = hmac_sha256(&k, &[b"shabnam/mac/v1", &hdr, &nonce, &body]);
        let mut wire = Vec::with_capacity(hdr.len() + 8 + body.len() + SHABNAM_TAG_LEN);
        wire.extend_from_slice(&hdr);
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&body);
        wire.extend_from_slice(&tag[..SHABNAM_TAG_LEN]);
        wire
    }

    pub fn open_any(
        &mut self,
        dir: u8,
        unix_secs: u64,
        wire: &[u8],
    ) -> Option<(ShabnamCloak, ShabnamFrame)> {
        let candidates = if wire.len() >= 12 + DNS_COVER_QNAME.len()
            && &wire[12..12 + DNS_COVER_QNAME.len()] == DNS_COVER_QNAME
        {
            [
                ShabnamCloak::DnsEdns,
                ShabnamCloak::Quic1Rtt,
                ShabnamCloak::RtpVoice,
            ]
        } else if wire.len() >= 2 && wire[0] == 0x80 && wire[1] == 0x6F {
            [
                ShabnamCloak::RtpVoice,
                ShabnamCloak::Quic1Rtt,
                ShabnamCloak::DnsEdns,
            ]
        } else {
            [
                ShabnamCloak::Quic1Rtt,
                ShabnamCloak::RtpVoice,
                ShabnamCloak::DnsEdns,
            ]
        };
        for c in candidates {
            if let Some(f) = self.open_with_cloak(c, dir, unix_secs, wire) {
                return Some((c, f));
            }
        }
        None
    }

    pub fn open_with_cloak(
        &mut self,
        cloak: ShabnamCloak,
        dir: u8,
        unix_secs: u64,
        wire: &[u8],
    ) -> Option<ShabnamFrame> {
        let hdr_len = cloak.header_len();
        if wire.len() < hdr_len + 8 + 23 + SHABNAM_TAG_LEN {
            return None;
        }
        let hdr = &wire[..hdr_len];
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&wire[hdr_len..hdr_len + 8]);
        if self.seen.contains(&nonce) {
            return None;
        }
        let body_ct = &wire[hdr_len + 8..wire.len() - SHABNAM_TAG_LEN];
        let tag = &wire[wire.len() - SHABNAM_TAG_LEN..];

        let cur = Self::epoch_of(unix_secs);
        for ep in [cur, cur.saturating_sub(1), cur.saturating_add(1)] {
            let k = self.epoch_key(ep, dir);
            let expected = hmac_sha256(&k, &[b"shabnam/mac/v1", hdr, &nonce, body_ct]);
            if ct_eq(tag, &expected[..SHABNAM_TAG_LEN]) {
                self.seen.insert(cur, ep, nonce);
                let mut pt = body_ct.to_vec();
                Self::xor_stream(&k, &nonce, &mut pt);
                if pt.len() < 23 {
                    return None;
                }
                let session_id = u64::from_be_bytes(pt[0..8].try_into().ok()?);
                let flags = pt[8];
                let seq = u32::from_be_bytes(pt[9..13].try_into().ok()?);
                let ack = u32::from_be_bytes(pt[13..17].try_into().ok()?);
                let sack_bits = u32::from_be_bytes(pt[17..21].try_into().ok()?);
                let plen = u16::from_be_bytes([pt[21], pt[22]]) as usize;
                let mut off = 23usize;
                let ticket = if (flags & SFLAG_HAS_TICKET) != 0 {
                    let t = ReturnTicket::decode(&pt[off..])?;
                    off += ReturnTicket::WIRE_LEN;
                    Some(t)
                } else {
                    None
                };
                if off + plen != pt.len() || plen > SHABNAM_MAX_PAYLOAD {
                    return None;
                }
                return Some(ShabnamFrame {
                    session_id,
                    flags,
                    seq,
                    ack,
                    sack_bits,
                    ticket,
                    payload: pt[off..].to_vec(),
                });
            }
        }
        None
    }
}

pub fn parse_shabnam_uri(addr: &str) -> (String, ShabnamCloak, Option<SocketAddr>) {
    let clean = addr.strip_prefix("shabnam://").unwrap_or(addr);
    let mut parts = clean.splitn(2, '?');
    let hostport = parts.next().unwrap_or("").trim().to_string();
    let mut cloak = ShabnamCloak::Quic1Rtt;
    let mut ret_addr: Option<SocketAddr> = None;
    if let Some(q) = parts.next() {
        for kv in q.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                match k.trim() {
                    "cloak" | "mode" => cloak = ShabnamCloak::parse(v),
                    "ret" | "return" => {
                        if let Ok(sa) = v.trim().parse::<SocketAddr>() {
                            ret_addr = Some(sa);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    (hostport, cloak, ret_addr)
}

struct InboundShabnam {
    frame: ShabnamFrame,
    src: SocketAddr,
    cloak: ShabnamCloak,
}

struct SentEntry {
    frame: ShabnamFrame,
    last_sent: Instant,
    retries: u8,
}

fn build_sack(next_rx: u32, ooo: &BTreeMap<u32, Vec<u8>>) -> u32 {
    let mut bits = 0u32;
    for bit in 0..32u32 {
        if ooo.contains_key(&next_rx.wrapping_add(1 + bit)) {
            bits |= 1u32 << bit;
        }
    }
    bits
}

fn spawn_shabnam_session(
    session_id: u64,
    tx_dir: u8,
    secret: Vec<u8>,
    mut active_cloak: ShabnamCloak,
    sock: Arc<UdpSocket>,
    mut peer: SocketAddr,
    local_ticket: Option<ReturnTicket>,
    mut rx_net: mpsc::Receiver<InboundShabnam>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
) -> BoxRw {
    let (user, internal) = duplex(256 * 1024);
    let (mut app_r, mut app_w) = split(internal);

    tokio::spawn(async move {
        let codec = ShabnamCodec::from_secret(&secret);
        let mut next_tx_seq: u32 = 1;
        let mut next_rx_seq: u32 = 1;
        let mut unacked: BTreeMap<u32, SentEntry> = BTreeMap::new();
        let mut rx_ooo: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut app_buf = vec![0u8; SHABNAM_MAX_PAYLOAD];
        let mut last_rx = Instant::now();
        let mut last_ka = Instant::now();
        let mut tick = interval(Duration::from_millis(40));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        // RFC 6298 estimator (`rtt_est.rs` existed but had no caller anywhere in the tree): a fixed
        // 220ms retransmit timer is needlessly slow on a clean low-RTT link and a retransmit storm
        // on a jittery/high-RTT one. See `sarab.rs` for the same retrofit with more context.
        let mut rtt = crate::rtt_est::RttEstimator::new(80, 1_500);
        // Seed with a plausible 120 ms sample: an unseeded estimator starts at a 1 s RTO, slower than
        // the old fixed timer for the very first loss; the first real ACK replaces the seed.
        rtt.on_sample(120.0);

        loop {
            let can_tx = unacked.len() < 96;
            tokio::select! {
                n_res = app_r.read(&mut app_buf), if can_tx => {
                    match n_res {
                        Ok(0) | Err(_) => {
                            let fin = ShabnamFrame {
                                session_id,
                                flags: SFLAG_FIN,
                                seq: next_tx_seq,
                                ack: next_rx_seq.saturating_sub(1),
                                sack_bits: build_sack(next_rx_seq, &rx_ooo),
                                ticket: None,
                                payload: Vec::new(),
                            };
                            let wire = codec.seal(active_cloak, tx_dir, now_unix(), &fin);
                            let _ = sock.send_to(&wire, peer).await;
                            break;
                        }
                        Ok(n) => {
                            let seq = next_tx_seq;
                            next_tx_seq = next_tx_seq.wrapping_add(1).max(1);
                            let f = ShabnamFrame {
                                session_id,
                                flags: SFLAG_DATA | SFLAG_ACK,
                                seq,
                                ack: next_rx_seq.saturating_sub(1),
                                sack_bits: build_sack(next_rx_seq, &rx_ooo),
                                ticket: local_ticket,
                                payload: app_buf[..n].to_vec(),
                            };
                            let wire = codec.seal(active_cloak, tx_dir, now_unix(), &f);
                            let _ = sock.send_to(&wire, peer).await;
                            unacked.insert(seq, SentEntry {
                                frame: f,
                                last_sent: Instant::now(),
                                retries: 0,
                            });
                        }
                    }
                }
                maybe_in = rx_net.recv() => {
                    let Some(inc) = maybe_in else { break };
                    last_rx = Instant::now();
                    active_cloak = inc.cloak;
                    if let Some(t) = inc.frame.ticket {
                        peer = t.socket_addr();
                        active_cloak = t.cloak;
                    } else {
                        peer = inc.src;
                    }
                    let ack_frontier = inc.frame.ack;
                    let sack = inc.frame.sack_bits;
                    let ack_now = Instant::now();
                    let is_acked = |s: u32| -> bool {
                        if s <= ack_frontier {
                            return true;
                        }
                        let diff = s.wrapping_sub(ack_frontier);
                        (1..=32).contains(&diff) && (sack & (1u32 << (diff - 1))) != 0
                    };
                    // Karn's rule: skip RTT samples from anything already retransmitted.
                    for (&s, ent) in unacked.iter() {
                        if ent.retries == 0 && is_acked(s) {
                            rtt.on_sample(ack_now.saturating_duration_since(ent.last_sent).as_secs_f64() * 1000.0);
                        }
                    }
                    unacked.retain(|&s, _| !is_acked(s));
                    if (inc.frame.flags & SFLAG_FIN) != 0 {
                        break;
                    }
                    if (inc.frame.flags & SFLAG_DATA) != 0 && inc.frame.seq > 0 {
                        let s = inc.frame.seq;
                        if s >= next_rx_seq && rx_ooo.len() < 256 {
                            rx_ooo.entry(s).or_insert(inc.frame.payload);
                        }
                        let mut delivered = false;
                        while let Some(pl) = rx_ooo.remove(&next_rx_seq) {
                            if app_w.write_all(&pl).await.is_err() {
                                break;
                            }
                            next_rx_seq = next_rx_seq.wrapping_add(1).max(1);
                            delivered = true;
                        }
                        // Always ACK a DATA frame — including a duplicate of something already
                        // delivered (`s < next_rx_seq`). The old `delivered || s >= next_rx_seq` guard
                        // stayed silent on duplicates, so when only the ACK was lost and the sender's
                        // window was full, the sender retransmitted into silence until its retry
                        // budget ran out and killed a perfectly healthy session.
                        let _ = delivered;
                        {
                            let ack_f = ShabnamFrame {
                                session_id,
                                flags: SFLAG_ACK,
                                seq: 0,
                                ack: next_rx_seq.saturating_sub(1),
                                sack_bits: build_sack(next_rx_seq, &rx_ooo),
                                ticket: local_ticket,
                                payload: Vec::new(),
                            };
                            let wire = codec.seal(active_cloak, tx_dir, now_unix(), &ack_f);
                            let _ = sock.send_to(&wire, peer).await;
                        }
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
                    for entry in unacked.values_mut() {
                        if now.duration_since(entry.last_sent) >= rto {
                            if entry.retries >= 20 {
                                dead = true;
                                break;
                            }
                            let wire = codec.seal(active_cloak, tx_dir, now_unix(), &entry.frame);
                            let _ = sock.send_to(&wire, peer).await;
                            entry.last_sent = now;
                            entry.retries += 1;
                            any_timeout = true;
                        }
                    }
                    if dead {
                        break;
                    }
                    if any_timeout {
                        rtt.on_timeout();
                    }
                    if last_ka.elapsed() >= KEEPALIVE {
                        last_ka = Instant::now();
                        let ka = ShabnamFrame {
                            session_id,
                            flags: SFLAG_ACK,
                            seq: 0,
                            ack: next_rx_seq.saturating_sub(1),
                            sack_bits: build_sack(next_rx_seq, &rx_ooo),
                            ticket: local_ticket,
                            payload: Vec::new(),
                        };
                        let wire = codec.seal(active_cloak, tx_dir, now_unix(), &ka);
                        let _ = sock.send_to(&wire, peer).await;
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
        bail!("shabnam:// requires a shared carrier secret (--camo-secret)");
    }
    let (hostport, cloak, ret_override) = parse_shabnam_uri(addr);
    let peer = tokio::net::lookup_host(&hostport)
        .await
        .with_context(|| format!("shabnam resolve {hostport}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("shabnam no address for {hostport}"))?;

    let bind_addr = if peer.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    let ticket = ret_override.and_then(|sa| match sa {
        SocketAddr::V4(v4) => Some(ReturnTicket {
            return_ip_v4: v4.ip().octets(),
            return_port: v4.port(),
            cloak,
        }),
        SocketAddr::V6(_) => None,
    });

    let session_id = u64::from_be_bytes(rand_bytes::<8>()).max(1);
    let tx_codec = ShabnamCodec::from_secret(secret);
    let mut rx_codec = ShabnamCodec::from_secret(secret);

    let pulse = ShabnamFrame {
        session_id,
        flags: SFLAG_ACK,
        seq: 0,
        ack: 0,
        sack_bits: 0,
        ticket,
        payload: Vec::new(),
    };
    let mut buf = vec![0u8; 2048];
    let verified_peer = timeout(connect_timeout, async {
        let mut retry = interval(Duration::from_millis(240));
        retry.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = retry.tick() => {
                    let wire = tx_codec.seal(cloak, DIR_C2S, now_unix(), &pulse);
                    let _ = sock.send_to(&wire, peer).await;
                }
                r = sock.recv_from(&mut buf) => {
                    let (n, src) = r?;
                    if let Some((_c, f)) = rx_codec.open_any(DIR_S2C, now_unix(), &buf[..n]) {
                        if f.session_id == session_id {
                            return Ok::<SocketAddr, anyhow::Error>(src);
                        }
                    }
                }
            }
        }
    })
    .await
    .context("shabnam 0-RTT reachability timeout")??;

    let (tx_in, rx_in) = mpsc::channel::<InboundShabnam>(512);
    let sock_rd = sock.clone();
    tokio::spawn(async move {
        let mut b = vec![0u8; 2048];
        while let Ok((n, src)) = sock_rd.recv_from(&mut b).await {
            if let Some((c, frame)) = rx_codec.open_any(DIR_S2C, now_unix(), &b[..n]) {
                if frame.session_id == session_id {
                    if tx_in
                        .send(InboundShabnam {
                            frame,
                            src,
                            cloak: c,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    Ok(spawn_shabnam_session(
        session_id,
        DIR_C2S,
        secret.to_vec(),
        cloak,
        sock,
        verified_peer,
        ticket,
        rx_in,
        None,
    ))
}

pub struct ShabnamCarrierListener {
    rx_accept: mpsc::Receiver<(BoxRw, SocketAddr)>,
}

impl ShabnamCarrierListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>) -> Result<Self> {
        let sock = Arc::new(UdpSocket::bind(listen_addr).await?);
        let (tx_accept, rx_accept) = mpsc::channel::<(BoxRw, SocketAddr)>(64);
        let sessions: Arc<StdMutex<HashMap<u64, (IpAddr, mpsc::Sender<InboundShabnam>)>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        let sock_loop = sock.clone();
        let sess_loop = sessions.clone();
        tokio::spawn(async move {
            let mut rx_codec = ShabnamCodec::from_secret(&secret);
            let tx_codec = ShabnamCodec::from_secret(&secret);
            let mut buf = vec![0u8; 2048];
            while let Ok((n, src)) = sock_loop.recv_from(&mut buf).await {
                let Some((cloak, frame)) = rx_codec.open_any(DIR_C2S, now_unix(), &buf[..n]) else {
                    continue;
                };
                let sid = frame.session_id;
                let existing = {
                    let g = sess_loop.lock().unwrap_or_else(|e| e.into_inner());
                    g.get(&sid).map(|(_, tx)| tx.clone())
                };
                if let Some(tx) = existing {
                    let _ = tx.try_send(InboundShabnam { frame, src, cloak });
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

                let reply_dst = frame.ticket.map(|t| t.socket_addr()).unwrap_or(src);
                let reply_cloak = frame.ticket.map(|t| t.cloak).unwrap_or(cloak);
                let ack = ShabnamFrame {
                    session_id: sid,
                    flags: SFLAG_ACK,
                    seq: 0,
                    ack: 0,
                    sack_bits: 0,
                    ticket: None,
                    payload: Vec::new(),
                };
                let ack_wire = tx_codec.seal(reply_cloak, DIR_S2C, now_unix(), &ack);
                let _ = sock_loop.send_to(&ack_wire, reply_dst).await;

                let (tx_in, rx_in) = mpsc::channel::<InboundShabnam>(512);
                let _ = tx_in.try_send(InboundShabnam { frame, src, cloak });
                {
                    let mut g = sess_loop.lock().unwrap_or_else(|e| e.into_inner());
                    g.insert(sid, (src.ip(), tx_in));
                }
                let cleanup = sess_loop.clone();
                let stream = spawn_shabnam_session(
                    sid,
                    DIR_S2C,
                    secret.clone(),
                    reply_cloak,
                    sock_loop.clone(),
                    reply_dst,
                    None,
                    rx_in,
                    Some(Box::new(move || {
                        let mut g = cleanup.lock().unwrap_or_else(|e| e.into_inner());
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
    fn shabnam_0rtt_cloaks_roundtrip_replay_and_epoch_skew() {
        let secret = b"shabnam-zero-handshake-key";
        let tx = ShabnamCodec::from_secret(secret);
        let mut rx = ShabnamCodec::from_secret(secret);
        let base_ts = 1_750_000_000u64;

        let ticket = ReturnTicket {
            return_ip_v4: [203, 0, 113, 9],
            return_port: 44321,
            cloak: ShabnamCloak::RtpVoice,
        };
        let frame = ShabnamFrame {
            session_id: 0x1122_3344_5566_7788,
            flags: SFLAG_DATA,
            seq: 1,
            ack: 0,
            sack_bits: 0,
            ticket: Some(ticket),
            payload: b"zero-handshake-0rtt-payload".to_vec(),
        };

        for cloak in [
            ShabnamCloak::Quic1Rtt,
            ShabnamCloak::RtpVoice,
            ShabnamCloak::DnsEdns,
        ] {
            let wire = tx.seal(cloak, DIR_C2S, base_ts, &frame);
            let (got_cloak, got_frame) = rx
                .open_any(DIR_C2S, base_ts + SHABNAM_EPOCH_SECS, &wire)
                .expect("valid within +1 epoch");
            assert_eq!(got_cloak, cloak);
            assert_eq!(got_frame.payload, frame.payload);
            assert_eq!(got_frame.ticket, Some(ticket));
            assert!(rx.open_any(DIR_C2S, base_ts, &wire).is_none());
            let wire2 = tx.seal(cloak, DIR_C2S, base_ts, &frame);
            assert!(rx
                .open_any(DIR_C2S, base_ts + 2 * SHABNAM_EPOCH_SECS, &wire2)
                .is_none());
        }
    }

    #[test]
    fn rtp_voice_ssrc_is_stable_per_session_across_epochs() {
        let secret = b"shabnam-ssrc-stability";
        let tx = ShabnamCodec::from_secret(secret);
        let base_ts = 1_750_000_000u64;
        let frame = ShabnamFrame {
            session_id: 0x42,
            flags: SFLAG_DATA,
            seq: 1,
            ack: 0,
            sack_bits: 0,
            ticket: None,
            payload: vec![0xAA; 32],
        };
        let ssrc_of = |wire: &[u8]| -> [u8; 4] { wire[8..12].try_into().unwrap() };
        let w1 = tx.seal(ShabnamCloak::RtpVoice, DIR_C2S, base_ts, &frame);
        let w2 = tx.seal(
            ShabnamCloak::RtpVoice,
            DIR_C2S,
            base_ts + 4 * SHABNAM_EPOCH_SECS,
            &frame,
        );
        assert_eq!(
            ssrc_of(&w1),
            ssrc_of(&w2),
            "SSRC must not rotate with key epoch"
        );
        let other = ShabnamFrame {
            session_id: 0x43,
            ..frame.clone()
        };
        let w3 = tx.seal(ShabnamCloak::RtpVoice, DIR_C2S, base_ts, &other);
        assert_ne!(ssrc_of(&w1), ssrc_of(&w3), "SSRC must differ per session");
    }

    #[test]
    fn shabnam_uri_parser_extracts_cloak_and_return_ticket() {
        let (hp, c, ret) = parse_shabnam_uri("shabnam://1.2.3.4:443?cloak=rtp&ret=5.6.7.8:9000");
        assert_eq!(hp, "1.2.3.4:443");
        assert_eq!(c, ShabnamCloak::RtpVoice);
        assert_eq!(ret, Some("5.6.7.8:9000".parse().unwrap()));
    }
}
