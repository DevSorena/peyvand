//! BADSABA (باد صبا — "morning breeze", the classical messenger): a last-resort carrier that
//! looks like ordinary DNS TXT lookups.
//!
//! Threat model: the "national internet"/whitelist phase where direct foreign UDP/TCP is dropped
//! or throttled to nothing but name resolution still works (it has to). BADSABA hides an
//! authenticated, encrypted byte stream inside DNS queries and TXT answers. Two deployments share
//! one wire format:
//!   * **direct**: `badsaba://EXIT_IP:53/t.example.com` — queries go straight to the Exit
//!     (works whenever UDP/53 to a foreign IP passes);
//!   * **recursive**: `badsaba://RESOLVER_IP:53/t.example.com` — queries go to any recursive
//!     resolver; the operator delegates `t.example.com` (NS) to the Exit, so the resolver itself
//!     carries the traffic and the censor only ever sees a lookup to a resolver it allows.
//!
//! Honest limits: throughput is low (tens of KB/s direct, less via resolvers) and the downlink is
//! poll-driven. It exists to keep *something* alive (messaging, config pulls, re-keying the other
//! carriers) when nothing else passes — which is why the autopilot ranks it last and only
//! escalates to it in the blackout regimes.
//!
//! Wire design (all invented for this suite):
//!   query  = DNS(TXT, name = base32(P_up) split in ≤48-char labels + zone, EDNS0 OPT)
//!   answer = DNS(TXT, one RR whose strings carry base64url(P_down))
//!   P_up   = nonce(8) | XOR-keystream(sid(4) flags(1) useq(2) dack(2) payload) | tag(8)
//!   P_down = nonce(8) | XOR-keystream(flags(1) uack(2) dseq(2) payload) | tag(8)
//! Keys are per-(direction, epoch) from the carrier secret alone (session id is only read after
//! authentication), the same model SHABNAM/SARAB use. Base32 is case-insensitive on purpose:
//! resolvers using 0x20 case randomisation must not break the channel. Every query carries a fresh
//! nonce, so resolver caches can never answer for us. Unauthenticated or out-of-zone queries get
//! NXDOMAIN, i.e. the Exit looks like an authoritative server with an empty zone.
//! Reliability: cumulative 16-bit sequence numbers (widened against the receiver's expectation),
//! client-driven windowed queries with AIMD, duplicate-tolerant server (resolvers duplicate),
//! parked "long-poll" queries so downlink latency stays low while idle.

use crate::replay_guard::EpochReplayGuard;
use crate::util::{ct_eq, now_unix, rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, timeout, MissedTickBehavior};

pub const BADSABA_EPOCH_SECS: u64 = 60;
const DIR_UP: u8 = 0x11;
const DIR_DOWN: u8 = 0x12;
const TAG_LEN: usize = 8;
const NONCE_LEN: usize = 8;
const UP_HDR: usize = 9; // sid(4) flags(1) useq(2) dack(2)
const DOWN_HDR: usize = 5; // flags(1) uack(2) dseq(2)
const MAX_LABEL: usize = 48;
const MAX_QNAME: usize = 253;
/// Largest raw downstream chunk. base64 => ≤ 4/3 of this; keeps the whole answer < 1 KB.
pub const BADSABA_MAX_DOWN: usize = 540;

const F_DATA: u8 = 1 << 0;
const F_FIN: u8 = 1 << 1;
const F_POLL: u8 = 1 << 2;
const F_HAS_ACK_ONLY: u8 = 1 << 3;

const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const QUERY_TIMEOUT: Duration = Duration::from_millis(2_500);
const PARK_MAX: Duration = Duration::from_millis(600);
const MAX_SESSIONS: usize = 256;
const MAX_SESSIONS_PER_IP: usize = 16;

// ───────────────────────── base32 / base64url ─────────────────────────

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn b32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Case-insensitive; `None` on any character outside the alphabet.
pub fn b32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c.to_ascii_lowercase() {
            c @ b'a'..=b'z' => c - b'a',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    Some(out)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    for ch in data.chunks(3) {
        let n = (ch[0] as u32) << 16
            | (*ch.get(1).unwrap_or(&0) as u32) << 8
            | *ch.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if ch.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        }
        if ch.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        }
    }
    out
}

pub fn b64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    Some(out)
}

// ───────────────────────── DNS wire ─────────────────────────

/// How many raw packet bytes fit in a query name under `zone` (labels ≤ MAX_LABEL, name ≤ 253).
pub fn up_capacity(zone: &str) -> usize {
    let z = zone.trim_matches('.').len();
    // name = labels joined by '.', then '.', then zone. Budget the data characters.
    let avail = MAX_QNAME.saturating_sub(z + 1);
    // every MAX_LABEL chars cost one extra '.'
    let chars = avail * MAX_LABEL / (MAX_LABEL + 1);
    chars * 5 / 8
}

pub fn dns_encode_name(name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.trim_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len() > 255 {
        return None;
    }
    Some(out)
}

pub fn dns_build_query(id: u16, qname: &str) -> Option<Vec<u8>> {
    let mut m = Vec::with_capacity(qname.len() + 32);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    m.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]); // qd=1 an=0 ns=0 ar=1
    m.extend_from_slice(&dns_encode_name(qname)?);
    m.extend_from_slice(&16u16.to_be_bytes()); // TXT
    m.extend_from_slice(&1u16.to_be_bytes()); // IN
                                              // EDNS0 OPT: root name, type 41, udp size 1232, ext-rcode/version/flags 0, rdlen 0
    m.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    Some(m)
}

/// Parsed question section of an incoming query.
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    /// Raw question bytes (name+type+class) for echoing in the answer.
    pub raw_question: Vec<u8>,
}

pub fn dns_parse_query(buf: &[u8]) -> Option<DnsQuestion> {
    if buf.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 != 0 {
        return None; // a response, not a query
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    if qd != 1 {
        return None;
    }
    let mut pos = 12usize;
    let start = pos;
    let mut name = String::new();
    loop {
        let l = *buf.get(pos)? as usize;
        pos += 1;
        if l == 0 {
            break;
        }
        if l > 63 || (l & 0xC0) != 0 {
            return None; // no compression in a question we generate; reject pointers
        }
        let lab = buf.get(pos..pos + l)?;
        pos += l;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(lab).ok()?);
        if name.len() > MAX_QNAME {
            return None;
        }
    }
    let qtype = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]);
    pos += 4;
    if pos > buf.len() {
        return None;
    }
    Some(DnsQuestion {
        id,
        flags,
        qname: name,
        qtype,
        raw_question: buf[start..pos].to_vec(),
    })
}

fn dns_header(id: u16, rd: bool, rcode: u8, an: u16) -> Vec<u8> {
    let mut h = Vec::with_capacity(12);
    h.extend_from_slice(&id.to_be_bytes());
    let mut f: u16 = 0x8400 | rcode as u16; // QR + AA
    if rd {
        f |= 0x0180; // RD + RA
    }
    h.extend_from_slice(&f.to_be_bytes());
    h.extend_from_slice(&[0, 1]);
    h.extend_from_slice(&an.to_be_bytes());
    h.extend_from_slice(&[0, 0, 0, 0]);
    h
}

pub fn dns_build_nxdomain(q: &DnsQuestion) -> Vec<u8> {
    let mut m = dns_header(q.id, q.flags & 0x0100 != 0, 3, 0);
    m.extend_from_slice(&q.raw_question);
    m
}

/// One TXT answer carrying `text` (split into ≤255-byte strings).
pub fn dns_build_txt_answer(q: &DnsQuestion, text: &[u8]) -> Vec<u8> {
    let mut rdata = Vec::with_capacity(text.len() + text.len() / 255 + 2);
    if text.is_empty() {
        rdata.push(0);
    }
    for part in text.chunks(255) {
        rdata.push(part.len() as u8);
        rdata.extend_from_slice(part);
    }
    let mut m = dns_header(q.id, q.flags & 0x0100 != 0, 0, 1);
    m.extend_from_slice(&q.raw_question);
    m.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question name
    m.extend_from_slice(&16u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&0u32.to_be_bytes()); // TTL 0
    m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    m.extend_from_slice(&rdata);
    m
}

/// Returns (id, concatenated TXT bytes) of the first TXT answer; `None` for NXDOMAIN/malformed.
pub fn dns_parse_txt_response(buf: &[u8]) -> Option<(u16, Vec<u8>)> {
    if buf.len() < 12 || buf[2] & 0x80 == 0 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if buf[3] & 0x0F != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if an == 0 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_name(buf, pos)?;
        pos += 4;
    }
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        let t = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]);
        let rdlen = u16::from_be_bytes([*buf.get(pos + 8)?, *buf.get(pos + 9)?]) as usize;
        pos += 10;
        let rdata = buf.get(pos..pos + rdlen)?;
        pos += rdlen;
        if t != 16 {
            continue;
        }
        let mut out = Vec::with_capacity(rdlen);
        let mut p = 0usize;
        while p < rdata.len() {
            let l = rdata[p] as usize;
            p += 1;
            out.extend_from_slice(rdata.get(p..p + l)?);
            p += l;
        }
        return Some((id, out));
    }
    None
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let l = *buf.get(pos)? as usize;
        if l & 0xC0 == 0xC0 {
            buf.get(pos + 1)?;
            return Some(pos + 2);
        }
        pos += 1;
        if l == 0 {
            return Some(pos);
        }
        pos += l;
    }
}

/// Splits a base32 string into ≤MAX_LABEL labels and appends the zone.
pub fn build_qname(b32: &str, zone: &str) -> String {
    let mut name = String::with_capacity(b32.len() + b32.len() / MAX_LABEL + zone.len() + 2);
    for ch in b32.as_bytes().chunks(MAX_LABEL) {
        // alphabet is pure ASCII, so every chunk is valid UTF-8
        name.push_str(std::str::from_utf8(ch).unwrap_or(""));
        name.push('.');
    }
    name.push_str(zone.trim_matches('.'));
    name
}

/// Extracts the data characters of `qname` if it is under `zone` (case-insensitive).
pub fn strip_zone(qname: &str, zone: &str) -> Option<String> {
    let q = qname.trim_end_matches('.').to_ascii_lowercase();
    let z = zone.trim_matches('.').to_ascii_lowercase();
    let head = q.strip_suffix(&z)?;
    let head = head.strip_suffix('.')?;
    if head.is_empty() {
        return None;
    }
    Some(head.replace('.', ""))
}

// ───────────────────────── sequence widening ─────────────────────────

/// Reconstructs a full u32 sequence number from its low 16 bits, picking the candidate closest to
/// `expected` (valid while the in-flight window stays below 32 768).
pub fn widen_seq(expected: u32, wire: u16) -> u32 {
    let diff = wire.wrapping_sub(expected as u16) as i16 as i64;
    (expected as i64 + diff).clamp(0, u32::MAX as i64) as u32
}

// ───────────────────────── crypto ─────────────────────────

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub struct BadsabaCodec {
    master: [u8; 32],
    seen: EpochReplayGuard,
}

impl BadsabaCodec {
    pub fn from_secret(secret: &[u8]) -> Self {
        Self {
            master: hmac(b"peyvand/badsaba/master/v1", &[secret]),
            seen: EpochReplayGuard::new(262_144),
        }
    }

    pub fn epoch_of(unix_secs: u64) -> u64 {
        unix_secs / BADSABA_EPOCH_SECS
    }

    fn key(&self, dir: u8, epoch: u64) -> [u8; 32] {
        hmac(
            &self.master,
            &[b"peyvand/badsaba/key/v1", &[dir], &epoch.to_be_bytes()],
        )
    }

    fn xor(key: &[u8; 32], nonce: &[u8], buf: &mut [u8]) {
        let mut ctr = 0u32;
        for chunk in buf.chunks_mut(32) {
            let blk = hmac(key, &[b"peyvand/badsaba/ks/v1", nonce, &ctr.to_be_bytes()]);
            for (b, k) in chunk.iter_mut().zip(blk.iter()) {
                *b ^= *k;
            }
            ctr = ctr.wrapping_add(1);
        }
    }

    pub fn seal(&self, dir: u8, unix_secs: u64, plain: &[u8]) -> Vec<u8> {
        let epoch = Self::epoch_of(unix_secs);
        let key = self.key(dir, epoch);
        let nonce = rand_bytes::<NONCE_LEN>();
        let mut body = plain.to_vec();
        Self::xor(&key, &nonce, &mut body);
        let tag = hmac(&key, &[b"peyvand/badsaba/mac/v1", &nonce, &body]);
        let mut out = Vec::with_capacity(NONCE_LEN + body.len() + TAG_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        out.extend_from_slice(&tag[..TAG_LEN]);
        out
    }

    /// `check_replay` is true for the server's view of queries (resolvers may duplicate a query;
    /// the nonce cache drops the copy). The client's view of answers is matched by DNS id instead.
    pub fn open(
        &mut self,
        dir: u8,
        unix_secs: u64,
        wire: &[u8],
        check_replay: bool,
    ) -> Option<Vec<u8>> {
        if wire.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let nonce = &wire[..NONCE_LEN];
        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(nonce);
        if check_replay && self.seen.contains(&nonce_arr) {
            return None;
        }
        let body = &wire[NONCE_LEN..wire.len() - TAG_LEN];
        let tag = &wire[wire.len() - TAG_LEN..];
        let cur = Self::epoch_of(unix_secs);
        for ep in [cur, cur.saturating_sub(1), cur.saturating_add(1)] {
            let key = self.key(dir, ep);
            let exp = hmac(&key, &[b"peyvand/badsaba/mac/v1", nonce, body]);
            if ct_eq(tag, &exp[..TAG_LEN]) {
                if check_replay {
                    self.seen.insert(cur, ep, nonce_arr);
                }
                let mut pt = body.to_vec();
                Self::xor(&key, nonce, &mut pt);
                return Some(pt);
            }
        }
        None
    }
}

// ───────────────────────── packet layouts ─────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpPacket {
    pub sid: u32,
    pub flags: u8,
    pub useq: u16,
    pub dack: u16,
    pub payload: Vec<u8>,
}

impl UpPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(UP_HDR + self.payload.len());
        v.extend_from_slice(&self.sid.to_be_bytes());
        v.push(self.flags);
        v.extend_from_slice(&self.useq.to_be_bytes());
        v.extend_from_slice(&self.dack.to_be_bytes());
        v.extend_from_slice(&self.payload);
        v
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < UP_HDR {
            return None;
        }
        Some(Self {
            sid: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            flags: b[4],
            useq: u16::from_be_bytes([b[5], b[6]]),
            dack: u16::from_be_bytes([b[7], b[8]]),
            payload: b[UP_HDR..].to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownPacket {
    pub flags: u8,
    pub uack: u16,
    pub dseq: u16,
    pub payload: Vec<u8>,
}

impl DownPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(DOWN_HDR + self.payload.len());
        v.push(self.flags);
        v.extend_from_slice(&self.uack.to_be_bytes());
        v.extend_from_slice(&self.dseq.to_be_bytes());
        v.extend_from_slice(&self.payload);
        v
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < DOWN_HDR {
            return None;
        }
        Some(Self {
            flags: b[0],
            uack: u16::from_be_bytes([b[1], b[2]]),
            dseq: u16::from_be_bytes([b[3], b[4]]),
            payload: b[DOWN_HDR..].to_vec(),
        })
    }
}

/// `badsaba://TARGET_HOST:PORT/ZONE` → (target, zone).
pub fn parse_badsaba_uri(addr: &str) -> Option<(String, String)> {
    let clean = addr.strip_prefix("badsaba://").unwrap_or(addr);
    let (target, zone) = clean.split_once('/')?;
    let zone = zone.trim().trim_matches('.').to_string();
    if target.trim().is_empty() || zone.is_empty() || !zone.contains('.') {
        return None;
    }
    Some((target.trim().to_string(), zone))
}

// ───────────────────────── client ─────────────────────────

struct Outstanding {
    sent: Instant,
    /// True for a first transmission (eligible for an RTT sample).
    fresh: bool,
}

/// Dials `badsaba://TARGET:PORT/ZONE`.
pub async fn connect(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    if secret.is_empty() {
        bail!("badsaba:// requires a shared carrier secret (--camo-secret)");
    }
    let (target, zone) = parse_badsaba_uri(addr)
        .ok_or_else(|| anyhow::anyhow!("badsaba URI must be badsaba://HOST:PORT/zone.name"))?;
    let peer = tokio::net::lookup_host(&target)
        .await
        .with_context(|| format!("badsaba resolve {target}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("badsaba no address for {target}"))?;
    let up_cap = up_capacity(&zone).saturating_sub(NONCE_LEN + TAG_LEN + UP_HDR);
    if up_cap < 16 {
        bail!("badsaba zone `{zone}` is too long to carry data");
    }
    let sock = Arc::new(
        UdpSocket::bind(if peer.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .await?,
    );
    let sid = u32::from_be_bytes(rand_bytes::<4>()).max(1);
    let (user, internal) = duplex(256 * 1024);
    let (mut app_r, mut app_w) = split(internal);
    let (ready_tx, mut ready_rx) = mpsc::channel::<()>(1);
    let secret = secret.to_vec();

    tokio::spawn(async move {
        let mut codec = BadsabaCodec::from_secret(&secret);
        let mut next_useq: u32 = 1; // next new upstream chunk
        let mut up_unacked: BTreeMap<u32, (Vec<u8>, Instant, u8)> = BTreeMap::new();
        let mut srv_uack: u32 = 1; // server's next expected useq (widened)
        let mut next_dseq: u32 = 1; // next downstream chunk we want
        let mut down_ooo: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut inflight: HashMap<u16, Outstanding> = HashMap::new();
        let mut cwnd: f64 = 4.0;
        let max_cwnd: f64 = 24.0;
        let mut poll_gap = Duration::from_millis(60);
        let mut last_query = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let mut last_rx = Instant::now();
        let mut app_buf = vec![0u8; up_cap];
        let mut app_eof = false;
        let mut rtt = crate::rtt_est::RttEstimator::new(150, 4_000);
        let mut ready_notified = false;
        let mut rbuf = vec![0u8; 2048];
        let mut tick = interval(Duration::from_millis(25));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            let can_read = !app_eof && up_unacked.len() < 48;
            tokio::select! {
                n_res = app_r.read(&mut app_buf), if can_read => {
                    match n_res {
                        Ok(0) | Err(_) => { app_eof = true; }
                        Ok(n) => {
                            let seq = next_useq;
                            next_useq = next_useq.wrapping_add(1);
                            up_unacked.insert(seq, (app_buf[..n].to_vec(), Instant::now(), 0));
                            poll_gap = Duration::from_millis(40);
                        }
                    }
                }
                r = sock.recv_from(&mut rbuf) => {
                    let Ok((n, src)) = r else { continue };
                    // Answers come from whoever we queried (the Exit, or the recursive resolver).
                    if src.ip() != peer.ip() { continue; }
                    let Some((id, txt)) = dns_parse_txt_response(&rbuf[..n]) else { continue };
                    let Some(out) = inflight.remove(&id) else { continue };
                    let Some(raw) = b64_decode(&txt) else { continue };
                    let Some(plain) = codec.open(DIR_DOWN, now_unix(), &raw, false) else { continue };
                    let Some(dp) = DownPacket::decode(&plain) else { continue };
                    last_rx = Instant::now();
                    // Karn's rule: a retransmitted query's answer can't be attributed to one copy.
                    if out.fresh {
                        rtt.on_sample(out.sent.elapsed().as_secs_f64() * 1000.0);
                    }
                    cwnd = (cwnd + 1.0 / cwnd).min(max_cwnd);
                    if !ready_notified { ready_notified = true; let _ = ready_tx.try_send(()); }
                    // upstream cumulative ack
                    let uack = widen_seq(srv_uack, dp.uack);
                    if uack > srv_uack { srv_uack = uack; }
                    up_unacked.retain(|&s, _| s >= srv_uack);
                    if (dp.flags & F_FIN) != 0 { break; }
                    if (dp.flags & F_DATA) != 0 {
                        let ds = widen_seq(next_dseq, dp.dseq);
                        if ds >= next_dseq && down_ooo.len() < 128 {
                            down_ooo.entry(ds).or_insert(dp.payload);
                        }
                        let mut got = false;
                        while let Some(pl) = down_ooo.remove(&next_dseq) {
                            if app_w.write_all(&pl).await.is_err() { app_eof = true; break; }
                            next_dseq = next_dseq.wrapping_add(1);
                            got = true;
                        }
                        poll_gap = if got { Duration::from_millis(20) } else { poll_gap };
                    } else {
                        poll_gap = (poll_gap * 2).min(Duration::from_millis(1_500));
                    }
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    if last_rx.elapsed() >= IDLE_TIMEOUT { break; }
                    // expire queries that never got an answer → shrink the window, retransmit data
                    let qt = Duration::from_millis(rtt.rto_ms()).max(QUERY_TIMEOUT);
                    let before = inflight.len();
                    inflight.retain(|_, o| now.duration_since(o.sent) < qt);
                    if inflight.len() < before {
                        cwnd = (cwnd / 2.0).max(2.0);
                        rtt.on_timeout();
                    }
                    if app_eof && up_unacked.is_empty() {
                        let p = UpPacket { sid, flags: F_FIN, useq: (srv_uack & 0xFFFF) as u16, dack: (next_dseq & 0xFFFF) as u16, payload: Vec::new() };
                        if let Some(q) = make_query(&codec, &zone, &p) {
                            let _ = sock.send_to(&q.1, peer).await;
                        }
                        break;
                    }
                    // fill the window: data first (never-sent or timed-out chunks), then one poll
                    let mut budget = (cwnd as usize).saturating_sub(inflight.len());
                    let resend_after = Duration::from_millis(rtt.rto_ms()).max(Duration::from_millis(600));
                    let due: Vec<u32> = up_unacked.iter()
                        .filter(|(_, (_, sent, tries))| *tries == 0 || now.duration_since(*sent) >= resend_after)
                        .map(|(&s, _)| s).take(budget).collect();
                    for s in due {
                        if budget == 0 { break; }
                        let Some(entry) = up_unacked.get_mut(&s) else { continue };
                        if entry.2 >= 40 { return_dead(&mut app_w).await; return; }
                        let p = UpPacket { sid, flags: F_DATA, useq: (s & 0xFFFF) as u16, dack: (next_dseq & 0xFFFF) as u16, payload: entry.0.clone() };
                        if let Some((id, wire)) = make_query(&codec, &zone, &p) {
                            let _ = sock.send_to(&wire, peer).await;
                            inflight.insert(id, Outstanding { sent: now, fresh: entry.2 == 0 });
                            entry.1 = now;
                            entry.2 += 1;
                            budget -= 1;
                            last_query = now;
                        }
                    }
                    let want_poll = budget > 0 && inflight.len() < (cwnd as usize).max(1)
                        && now.duration_since(last_query) >= poll_gap;
                    if want_poll || (!ready_notified && now.duration_since(last_query) >= Duration::from_millis(400)) {
                        let p = UpPacket { sid, flags: F_POLL, useq: (srv_uack & 0xFFFF) as u16, dack: (next_dseq & 0xFFFF) as u16, payload: Vec::new() };
                        if let Some((id, wire)) = make_query(&codec, &zone, &p) {
                            let _ = sock.send_to(&wire, peer).await;
                            inflight.insert(id, Outstanding { sent: now, fresh: true });
                            last_query = now;
                        }
                    }
                }
            }
        }
        let _ = app_w.shutdown().await;
    });

    timeout(connect_timeout, ready_rx.recv())
        .await
        .context("badsaba reachability timeout (no authenticated DNS answer)")?
        .ok_or_else(|| anyhow::anyhow!("badsaba client task ended before the first answer"))?;
    Ok(Box::new(user))
}

async fn return_dead<W: AsyncWriteExt + Unpin>(w: &mut W) {
    let _ = w.shutdown().await;
}

/// Seals `p` as an upstream query; returns (dns id, wire).
fn make_query(codec: &BadsabaCodec, zone: &str, p: &UpPacket) -> Option<(u16, Vec<u8>)> {
    let sealed = codec.seal(DIR_UP, now_unix(), &p.encode());
    let qname = build_qname(&b32_encode(&sealed), zone);
    if qname.len() > MAX_QNAME {
        return None;
    }
    let id = u16::from_be_bytes(rand_bytes::<2>());
    Some((id, dns_build_query(id, &qname)?))
}

// ───────────────────────── server ─────────────────────────

struct InboundQuery {
    pkt: UpPacket,
    q: DnsQuestion,
    src: SocketAddr,
}

struct Parked {
    q: DnsQuestion,
    src: SocketAddr,
    until: Instant,
}

pub struct BadsabaCarrierListener {
    rx_accept: mpsc::Receiver<(BoxRw, SocketAddr)>,
}

impl BadsabaCarrierListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>, zone: String) -> Result<Self> {
        let zone = zone.trim_matches('.').to_ascii_lowercase();
        if zone.is_empty() || !zone.contains('.') {
            bail!("--badsaba-zone must be a dotted domain name (e.g. t.example.com)");
        }
        let sock = Arc::new(UdpSocket::bind(listen_addr).await?);
        let (tx_accept, rx_accept) = mpsc::channel::<(BoxRw, SocketAddr)>(32);
        let sessions: Arc<StdMutex<HashMap<u32, (std::net::IpAddr, mpsc::Sender<InboundQuery>)>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        let sock_loop = sock.clone();
        tokio::spawn(async move {
            let mut codec = BadsabaCodec::from_secret(&secret);
            let mut buf = vec![0u8; 2048];
            while let Ok((n, src)) = sock_loop.recv_from(&mut buf).await {
                let Some(q) = dns_parse_query(&buf[..n]) else {
                    continue;
                };
                // Anything we can't authenticate looks like a normal authoritative NXDOMAIN.
                let nx = |q: &DnsQuestion| dns_build_nxdomain(q);
                let Some(data) = strip_zone(&q.qname, &zone) else {
                    let _ = sock_loop.send_to(&nx(&q), src).await;
                    continue;
                };
                let Some(raw) = b32_decode(&data) else {
                    let _ = sock_loop.send_to(&nx(&q), src).await;
                    continue;
                };
                let Some(plain) = codec.open(DIR_UP, now_unix(), &raw, true) else {
                    let _ = sock_loop.send_to(&nx(&q), src).await;
                    continue;
                };
                let Some(pkt) = UpPacket::decode(&plain) else {
                    continue;
                };
                let sid = pkt.sid;
                let existing = {
                    let g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    g.get(&sid).map(|(_, tx)| tx.clone())
                };
                if let Some(tx) = existing {
                    let _ = tx.try_send(InboundQuery { pkt, q, src });
                    continue;
                }
                {
                    let g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if g.len() >= MAX_SESSIONS
                        || g.values().filter(|(ip, _)| *ip == src.ip()).count()
                            >= MAX_SESSIONS_PER_IP
                    {
                        continue;
                    }
                }
                if (pkt.flags & F_FIN) != 0 {
                    continue;
                }
                let (tx_in, rx_in) = mpsc::channel::<InboundQuery>(256);
                let _ = tx_in.try_send(InboundQuery { pkt, q, src });
                {
                    let mut g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    g.insert(sid, (src.ip(), tx_in));
                }
                let cleanup = sessions.clone();
                let stream = spawn_server_session(
                    secret.clone(),
                    sock_loop.clone(),
                    rx_in,
                    Box::new(move || {
                        let mut g = cleanup.lock().unwrap_or_else(|e| e.into_inner());
                        g.remove(&sid);
                    }),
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

fn spawn_server_session(
    secret: Vec<u8>,
    sock: Arc<UdpSocket>,
    mut rx: mpsc::Receiver<InboundQuery>,
    on_close: Box<dyn FnOnce() + Send>,
) -> BoxRw {
    let (user, internal) = duplex(256 * 1024);
    let (mut app_r, mut app_w) = split(internal);
    tokio::spawn(async move {
        let codec = BadsabaCodec::from_secret(&secret);
        let mut rx_next_useq: u32 = 1;
        let mut up_ooo: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut tx_chunks: BTreeMap<u32, Vec<u8>> = BTreeMap::new(); // unacked downstream
        let mut next_dseq: u32 = 1;
        let mut dack: u32 = 1; // client's next expected dseq (widened)
        let mut cursor: u32 = 1;
        let mut parked: VecDeque<Parked> = VecDeque::new();
        let mut app_buf = vec![0u8; BADSABA_MAX_DOWN];
        let mut last_rx = Instant::now();
        let mut app_eof = false;
        let mut tick = interval(Duration::from_millis(40));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let reply = |sock: Arc<UdpSocket>,
                     q: DnsQuestion,
                     src: SocketAddr,
                     dp: DownPacket,
                     codec: &BadsabaCodec| {
            let sealed = codec.seal(DIR_DOWN, now_unix(), &dp.encode());
            let msg = dns_build_txt_answer(&q, b64_encode(&sealed).as_bytes());
            async move {
                let _ = sock.send_to(&msg, src).await;
            }
        };

        loop {
            let can_read = !app_eof && tx_chunks.len() < 64;
            tokio::select! {
                n_res = app_r.read(&mut app_buf), if can_read => {
                    match n_res {
                        Ok(0) | Err(_) => { app_eof = true; }
                        Ok(n) => {
                            tx_chunks.insert(next_dseq, app_buf[..n].to_vec());
                            next_dseq = next_dseq.wrapping_add(1);
                        }
                    }
                }
                maybe = rx.recv() => {
                    let Some(iq) = maybe else { break };
                    last_rx = Instant::now();
                    let p = iq.pkt;
                    let d = widen_seq(dack, p.dack);
                    if d > dack { dack = d; }
                    tx_chunks.retain(|&s, _| s >= dack);
                    if cursor < dack { cursor = dack; }
                    if (p.flags & F_FIN) != 0 { break; }
                    let mut had_data = false;
                    if (p.flags & F_DATA) != 0 {
                        had_data = true;
                        let u = widen_seq(rx_next_useq, p.useq);
                        if u >= rx_next_useq && up_ooo.len() < 128 {
                            up_ooo.entry(u).or_insert(p.payload);
                        }
                        while let Some(pl) = up_ooo.remove(&rx_next_useq) {
                            if app_w.write_all(&pl).await.is_err() { app_eof = true; break; }
                            rx_next_useq = rx_next_useq.wrapping_add(1);
                        }
                    }
                    // pick a downstream chunk: the cursor walks the unacked window so concurrent
                    // queries each carry a different chunk; wrapping back retransmits losses.
                    let pick = tx_chunks.range(cursor..).next().map(|(&s, c)| (s, c.clone()))
                        .or_else(|| tx_chunks.iter().next().map(|(&s, c)| (s, c.clone())));
                    if let Some((s, chunk)) = pick {
                        cursor = s.wrapping_add(1);
                        let dp = DownPacket { flags: F_DATA, uack: (rx_next_useq & 0xFFFF) as u16, dseq: (s & 0xFFFF) as u16, payload: chunk };
                        reply(sock.clone(), iq.q, iq.src, dp, &codec).await;
                    } else if had_data || parked.len() >= 4 {
                        let dp = DownPacket { flags: F_HAS_ACK_ONLY, uack: (rx_next_useq & 0xFFFF) as u16, dseq: 0, payload: Vec::new() };
                        reply(sock.clone(), iq.q, iq.src, dp, &codec).await;
                    } else {
                        parked.push_back(Parked { q: iq.q, src: iq.src, until: Instant::now() + PARK_MAX });
                    }
                }
                _ = tick.tick() => {
                    if last_rx.elapsed() >= IDLE_TIMEOUT { break; }
                    let now = Instant::now();
                    // release parked queries: with data if we have it, else when their hold expires
                    while let Some(front) = parked.front() {
                        let have = tx_chunks.range(cursor..).next().is_some();
                        if !(have || front.until <= now) { break; }
                        let Some(pk) = parked.pop_front() else { break };
                        let pick = tx_chunks.range(cursor..).next().map(|(&s, c)| (s, c.clone()));
                        let dp = match pick {
                            Some((s, chunk)) => {
                                cursor = s.wrapping_add(1);
                                DownPacket { flags: F_DATA, uack: (rx_next_useq & 0xFFFF) as u16, dseq: (s & 0xFFFF) as u16, payload: chunk }
                            }
                            None => DownPacket { flags: F_HAS_ACK_ONLY, uack: (rx_next_useq & 0xFFFF) as u16, dseq: 0, payload: Vec::new() },
                        };
                        reply(sock.clone(), pk.q, pk.src, dp, &codec).await;
                    }
                    if app_eof && tx_chunks.is_empty() && parked.is_empty() {
                        break;
                    }
                }
            }
        }
        // tell the client we are done with whatever query is parked
        while let Some(pk) = parked.pop_front() {
            let dp = DownPacket {
                flags: F_FIN,
                uack: (rx_next_useq & 0xFFFF) as u16,
                dseq: 0,
                payload: Vec::new(),
            };
            reply(sock.clone(), pk.q, pk.src, dp, &codec).await;
        }
        let _ = app_w.shutdown().await;
        on_close();
    });
    Box::new(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_roundtrip_is_case_insensitive_and_rejects_garbage() {
        for len in 0..40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let enc = b32_encode(&data);
            assert_eq!(b32_decode(&enc).unwrap(), data, "len {len}");
            assert_eq!(
                b32_decode(&enc.to_ascii_uppercase()).unwrap(),
                data,
                "0x20 randomisation"
            );
        }
        assert_eq!(b32_encode(b"foobar"), "mzxw6ytboi");
        assert!(b32_decode("ab-c").is_none());
        assert!(b32_decode("ab1c").is_none());
    }

    #[test]
    fn base64url_roundtrip() {
        for len in 0..50usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 91 + 3) as u8).collect();
            let enc = b64_encode(&data);
            assert!(!enc.contains('='));
            assert_eq!(b64_decode(enc.as_bytes()).unwrap(), data, "len {len}");
        }
        assert_eq!(b64_encode(&[0xFB, 0xFF, 0xBF]), "-_-_");
        assert!(b64_decode(b"ab=c").is_none());
    }

    #[test]
    fn widen_seq_handles_wraparound_both_ways() {
        assert_eq!(widen_seq(10, 12), 12);
        assert_eq!(widen_seq(10, 8), 8);
        assert_eq!(widen_seq(65_534, 1), 65_537);
        assert_eq!(widen_seq(65_537, 65_535), 65_535);
        assert_eq!(widen_seq(0, 65_535), 0, "never wraps below zero");
        assert_eq!(widen_seq(200_000, (200_005u32 & 0xFFFF) as u16), 200_005);
    }

    #[test]
    fn qname_building_respects_label_and_total_limits() {
        let zone = "t.example.com";
        let cap = up_capacity(zone);
        assert!(cap > 100, "expected >100 raw bytes per query, got {cap}");
        let data = vec![0xABu8; cap];
        let name = build_qname(&b32_encode(&data), zone);
        assert!(name.len() <= MAX_QNAME, "{} > {}", name.len(), MAX_QNAME);
        assert!(name.split('.').all(|l| !l.is_empty() && l.len() <= 63));
        let back = strip_zone(&name.to_ascii_uppercase(), "T.Example.COM.").unwrap();
        assert_eq!(b32_decode(&back).unwrap(), data);
        assert!(strip_zone("other.example.org", zone).is_none());
        assert!(
            strip_zone("t.example.com", zone).is_none(),
            "zone apex carries no data"
        );
        assert!(
            strip_zone("xt.example.com", zone).is_none(),
            "must match on a label boundary"
        );
    }

    #[test]
    fn dns_query_and_txt_answer_roundtrip() {
        let q = dns_build_query(0xBEEF, "abc.def.t.example.com").unwrap();
        let parsed = dns_parse_query(&q).unwrap();
        assert_eq!(parsed.id, 0xBEEF);
        assert_eq!(parsed.qname, "abc.def.t.example.com");
        assert_eq!(parsed.qtype, 16);
        let text = vec![b'x'; 700];
        let ans = dns_build_txt_answer(&parsed, &text);
        let (id, got) = dns_parse_txt_response(&ans).unwrap();
        assert_eq!(id, 0xBEEF);
        assert_eq!(got, text);
        let empty = dns_build_txt_answer(&parsed, b"");
        assert_eq!(dns_parse_txt_response(&empty).unwrap().1, Vec::<u8>::new());
        let nx = dns_build_nxdomain(&parsed);
        assert!(dns_parse_txt_response(&nx).is_none());
        assert_eq!(nx[3] & 0x0F, 3);
        // a response is not a query; truncated input never panics
        assert!(dns_parse_query(&ans).is_none());
        for cut in 0..q.len() {
            let _ = dns_parse_query(&q[..cut]);
            let _ = dns_parse_txt_response(&ans[..cut.min(ans.len())]);
        }
    }

    #[test]
    fn codec_authenticates_separates_directions_and_drops_replays() {
        let tx = BadsabaCodec::from_secret(b"s3cret");
        let mut rx = BadsabaCodec::from_secret(b"s3cret");
        let ts = 1_760_000_000u64;
        let p = UpPacket {
            sid: 7,
            flags: F_DATA,
            useq: 3,
            dack: 1,
            payload: b"hello dns".to_vec(),
        };
        let sealed = tx.seal(DIR_UP, ts, &p.encode());
        assert!(rx.open(DIR_DOWN, ts, &sealed, true).is_none());
        let plain = rx.open(DIR_UP, ts, &sealed, true).unwrap();
        assert_eq!(UpPacket::decode(&plain).unwrap(), p);
        assert!(
            rx.open(DIR_UP, ts, &sealed, true).is_none(),
            "duplicated query must be dropped"
        );
        assert!(
            rx.open(DIR_UP, ts, &sealed, false).is_some(),
            "client side does not use the nonce cache"
        );
        let mut bad = sealed.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        assert!(rx.open(DIR_UP, ts, &bad, false).is_none());
        let mut other = BadsabaCodec::from_secret(b"different");
        assert!(other.open(DIR_UP, ts, &sealed, false).is_none());
        let late = tx.seal(DIR_UP, ts, &p.encode());
        assert!(rx
            .open(DIR_UP, ts + 3 * BADSABA_EPOCH_SECS, &late, false)
            .is_none());
        let d = DownPacket {
            flags: F_DATA,
            uack: 9,
            dseq: 4,
            payload: vec![1, 2, 3],
        };
        assert_eq!(DownPacket::decode(&d.encode()).unwrap(), d);
    }

    #[test]
    fn full_query_fits_dns_limits_for_a_realistic_zone() {
        let tx = BadsabaCodec::from_secret(b"k");
        let zone = "t.example.com";
        let room = up_capacity(zone) - NONCE_LEN - TAG_LEN - UP_HDR;
        let p = UpPacket {
            sid: 1,
            flags: F_DATA,
            useq: 1,
            dack: 1,
            payload: vec![0x5A; room],
        };
        let (id, wire) = make_query(&tx, zone, &p).expect("must fit");
        let q = dns_parse_query(&wire).unwrap();
        assert_eq!(q.id, id);
        assert!(q.qname.len() <= MAX_QNAME);
        let mut rx = BadsabaCodec::from_secret(b"k");
        let raw = b32_decode(&strip_zone(&q.qname, zone).unwrap()).unwrap();
        let plain = rx.open(DIR_UP, now_unix(), &raw, true).unwrap();
        assert_eq!(UpPacket::decode(&plain).unwrap().payload.len(), room);
        let down = DownPacket {
            flags: F_DATA,
            uack: 1,
            dseq: 1,
            payload: vec![0xC3; BADSABA_MAX_DOWN],
        };
        let sealed = tx.seal(DIR_DOWN, now_unix(), &down.encode());
        let ans = dns_build_txt_answer(&q, b64_encode(&sealed).as_bytes());
        assert!(
            ans.len() < 1232,
            "answer {} must fit a 1232-byte EDNS payload",
            ans.len()
        );
    }

    #[test]
    fn uri_parsing() {
        assert_eq!(
            parse_badsaba_uri("badsaba://1.2.3.4:53/t.example.com"),
            Some(("1.2.3.4:53".to_string(), "t.example.com".to_string()))
        );
        assert_eq!(
            parse_badsaba_uri("badsaba://1.2.3.4:53/t.example.com."),
            Some(("1.2.3.4:53".into(), "t.example.com".into()))
        );
        assert!(parse_badsaba_uri("badsaba://1.2.3.4:53").is_none());
        assert!(parse_badsaba_uri("badsaba://1.2.3.4:53/nodots").is_none());
        assert!(parse_badsaba_uri("badsaba:///t.example.com").is_none());
    }
}
