//! Mirage-Edge (v0.36): IP-Allowlist-resistant edge carriers (`masque://` & `media://`).
//!
//!   1. `masque://` (RFC 9298 — HTTP/3 CONNECT-UDP / HTTP/2 Extended CONNECT): encapsulates
//!      datagrams in MASQUE capsules (`CapsuleType::Datagram = 0x00`) with RFC 9000 varints.
//!   2. `media://` (DTLS-SRTP over TURN/WebRTC): wraps tunnel frames into RFC 3550 RTP headers
//!      with Opus/VP8 20 ms cadence + controlled jitter + 80-bit HMAC-SHA256 tag.

use crate::util::ct_eq;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const CAPSULE_DATAGRAM: u64 = 0x00;
pub const MAX_CAPSULE_LEN: usize = 65_535;
pub const SRTP_TAG_LEN: usize = 10;
pub const RTP_HDR_LEN: usize = 12;
pub const PT_OPUS: u8 = 111;
pub const PT_VP8: u8 = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EdgeCarrierKind {
    Masque,
    Media,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeEndpoint {
    pub kind: EdgeCarrierKind,
    pub host: String,
    pub port: u16,
    pub path_or_codec: String,
}

pub fn parse_edge_uri(uri: &str) -> Option<EdgeEndpoint> {
    let (kind, rest, default_port, default_tail) = if let Some(r) = uri.strip_prefix("masque://") {
        (
            EdgeCarrierKind::Masque,
            r,
            443u16,
            "/.well-known/masque/udp/",
        )
    } else if let Some(r) = uri.strip_prefix("media://") {
        (EdgeCarrierKind::Media, r, 3478u16, "opus")
    } else {
        return None;
    };
    let (authority, tail) = match rest.split_once('/') {
        Some((a, t)) => (a, format!("/{t}")),
        None => (rest, default_tail.to_string()),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(n) if n > 0 => (h.to_string(), n),
            _ => (authority.to_string(), default_port),
        },
        None => (authority.to_string(), default_port),
    };
    Some(EdgeEndpoint {
        kind,
        host: host.trim_matches(|c| c == '[' || c == ']').to_string(),
        port,
        path_or_codec: tail,
    })
}

pub fn encode_varint(v: u64, out: &mut Vec<u8>) -> bool {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        let x = (v as u16) | 0x4000;
        out.extend_from_slice(&x.to_be_bytes());
    } else if v < (1 << 30) {
        let x = (v as u32) | 0x8000_0000;
        out.extend_from_slice(&x.to_be_bytes());
    } else if v < (1 << 62) {
        let x = v | 0xC000_0000_0000_0000;
        out.extend_from_slice(&x.to_be_bytes());
    } else {
        return false;
    }
    true
}

pub fn decode_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if b.len() < len {
        return None;
    }
    let mut val = (first & 0x3F) as u64;
    for &byte in &b[1..len] {
        val = (val << 8) | (byte as u64);
    }
    Some((val, len))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasqueCapsule {
    pub capsule_type: u64,
    pub context_id: u64,
    pub payload: Vec<u8>,
}

impl MasqueCapsule {
    pub fn datagram(payload: Vec<u8>) -> Self {
        Self {
            capsule_type: CAPSULE_DATAGRAM,
            context_id: 0,
            payload,
        }
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.payload.len() > MAX_CAPSULE_LEN {
            return None;
        }
        let mut inner = Vec::with_capacity(8 + self.payload.len());
        if !encode_varint(self.context_id, &mut inner) {
            return None;
        }
        inner.extend_from_slice(&self.payload);
        let mut out = Vec::with_capacity(16 + inner.len());
        if !encode_varint(self.capsule_type, &mut out) {
            return None;
        }
        if !encode_varint(inner.len() as u64, &mut out) {
            return None;
        }
        out.extend_from_slice(&inner);
        Some(out)
    }

    pub fn decode(raw: &[u8]) -> Option<(Self, usize)> {
        let (ctype, c_len) = decode_varint(raw)?;
        let (vlen, l_len) = decode_varint(&raw[c_len..])?;
        let hdr_len = c_len + l_len;
        let vlen = vlen as usize;
        if vlen > MAX_CAPSULE_LEN + 8 || raw.len() < hdr_len + vlen {
            return None;
        }
        let body = &raw[hdr_len..hdr_len + vlen];
        let (ctx_id, ctx_len) = decode_varint(body)?;
        Some((
            Self {
                capsule_type: ctype,
                context_id: ctx_id,
                payload: body[ctx_len..].to_vec(),
            },
            hdr_len + vlen,
        ))
    }

    pub fn connect_udp_request(authority: &str, target_host: &str, target_port: u16) -> String {
        format!(
            "CONNECT /.well-known/masque/udp/{target_host}/{target_port}/ HTTP/2\r\nHost: {authority}\r\n:protocol: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n"
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaSrtpFrame {
    pub payload_type: u8,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub payload: Vec<u8>,
}

impl MediaSrtpFrame {
    pub fn seal(&self, auth_key: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(RTP_HDR_LEN + self.payload.len() + SRTP_TAG_LEN);
        out.push(0x80);
        out.push(self.payload_type & 0x7F);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ssrc.to_be_bytes());
        out.extend_from_slice(&self.payload);
        let tag = srtp_tag80(auth_key, &out);
        out.extend_from_slice(&tag);
        out
    }

    pub fn open(auth_key: &[u8], raw: &[u8]) -> Option<Self> {
        if raw.len() < RTP_HDR_LEN + SRTP_TAG_LEN || (raw[0] >> 6) != 2 {
            return None;
        }
        let body_end = raw.len() - SRTP_TAG_LEN;
        let expected = srtp_tag80(auth_key, &raw[..body_end]);
        if !ct_eq(&expected, &raw[body_end..]) {
            return None;
        }
        Some(Self {
            payload_type: raw[1] & 0x7F,
            seq: u16::from_be_bytes([raw[2], raw[3]]),
            timestamp: u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ssrc: u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]),
            payload: raw[RTP_HDR_LEN..body_end].to_vec(),
        })
    }
}

fn srtp_tag80(key: &[u8], data: &[u8]) -> [u8; SRTP_TAG_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(b"peyvand-media-srtp-v1");
    mac.update(data);
    let digest = mac.finalize().into_bytes();
    let mut tag = [0u8; SRTP_TAG_LEN];
    tag.copy_from_slice(&digest[..SRTP_TAG_LEN]);
    tag
}

#[derive(Clone, Debug)]
pub struct MediaPacer {
    pub ssrc: u32,
    pub payload_type: u8,
    pub seq: u16,
    pub timestamp: u32,
    pub frame_ms: u64,
    pub jitter_ms: u64,
}

impl MediaPacer {
    pub fn opus(ssrc: u32) -> Self {
        Self {
            ssrc,
            payload_type: PT_OPUS,
            seq: 1,
            timestamp: 960,
            frame_ms: 20,
            jitter_ms: 3,
        }
    }

    pub fn vp8(ssrc: u32) -> Self {
        Self {
            ssrc,
            payload_type: PT_VP8,
            seq: 1,
            timestamp: 1800,
            frame_ms: 20,
            jitter_ms: 5,
        }
    }

    pub fn next_interval_ms(&self, r: u8) -> u64 {
        let span = self.jitter_ms.saturating_mul(2).saturating_add(1);
        let offset = (r as u64) % span;
        self.frame_ms
            .saturating_sub(self.jitter_ms)
            .saturating_add(offset)
            .max(5)
    }

    pub fn next_frame(&mut self, payload: Vec<u8>) -> MediaSrtpFrame {
        let f = MediaSrtpFrame {
            payload_type: self.payload_type,
            seq: self.seq,
            timestamp: self.timestamp,
            ssrc: self.ssrc,
            payload,
        };
        self.seq = self.seq.wrapping_add(1);
        let ts_step = if self.payload_type == PT_OPUS {
            960
        } else {
            1800
        };
        self.timestamp = self.timestamp.wrapping_add(ts_step);
        f
    }
}

/// Persistent registry of Allowlist-resistant Mirage-Edge endpoints (`masque://` and `media://`).
#[derive(Clone, Debug, Default)]
pub struct MirageRegistry {
    endpoints: Vec<EdgeEndpoint>,
    pub hits: u64,
}

impl MirageRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_uri(&mut self, uri: &str) -> bool {
        let Some(ep) = parse_edge_uri(uri) else {
            return false;
        };
        if self.endpoints.iter().any(|e| e == &ep) || self.endpoints.len() >= 32 {
            return false;
        }
        self.endpoints.push(ep);
        true
    }

    pub fn endpoints(&self) -> &[EdgeEndpoint] {
        &self.endpoints
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    pub fn pick_preferred(&mut self, prefer_kind: EdgeCarrierKind) -> Option<EdgeEndpoint> {
        let found = self
            .endpoints
            .iter()
            .find(|e| e.kind == prefer_kind)
            .or_else(|| self.endpoints.first())
            .cloned();
        if found.is_some() {
            self.hits = self.hits.saturating_add(1);
        }
        found
    }

    pub fn status(&self) -> String {
        let masque_n = self
            .endpoints
            .iter()
            .filter(|e| e.kind == EdgeCarrierKind::Masque)
            .count();
        let media_n = self
            .endpoints
            .iter()
            .filter(|e| e.kind == EdgeCarrierKind::Media)
            .count();
        format!(
            "mirage_edge: total={} (masque={} media={}) picks={}",
            self.endpoints.len(),
            masque_n,
            media_n,
            self.hits
        )
    }

    pub fn to_text(&self) -> String {
        let mut out = format!("mirage_meta|v1|{}\n", self.hits);
        for ep in &self.endpoints {
            let scheme = match ep.kind {
                EdgeCarrierKind::Masque => "masque",
                EdgeCarrierKind::Media => "media",
            };
            let tail = ep.path_or_codec.trim_start_matches('/');
            out.push_str(&format!(
                "ep|{}://{}:{}/{}\n",
                scheme, ep.host, ep.port, tail
            ));
        }
        out
    }

    pub fn from_text(s: &str) -> Self {
        let mut reg = Self::new();
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("mirage_meta|v1|") {
                reg.hits = rest.trim().parse().unwrap_or(0);
            } else if let Some(uri) = line.strip_prefix("ep|") {
                let _ = reg.add_uri(uri.trim());
            }
        }
        reg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_varint_roundtrips_all_widths() {
        for &v in &[
            0u64,
            1,
            63,
            64,
            16383,
            16384,
            1_073_741_823,
            1_073_741_824,
            (1 << 60) + 7,
        ] {
            let mut b = Vec::new();
            assert!(encode_varint(v, &mut b));
            let (dec, used) = decode_varint(&b).unwrap();
            assert_eq!(dec, v);
            assert_eq!(used, b.len());
        }
    }

    #[test]
    fn masque_capsule_and_uri_roundtrip() {
        let ep = parse_edge_uri("masque://worker.edge.example:443/udp/1.2.3.4/443").unwrap();
        assert_eq!(ep.kind, EdgeCarrierKind::Masque);
        assert_eq!(ep.host, "worker.edge.example");
        assert_eq!(ep.port, 443);

        let cap = MasqueCapsule::datagram(b"tunnel-dgram-payload".to_vec());
        let wire = cap.encode().unwrap();
        let (dec, used) = MasqueCapsule::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(dec, cap);
    }

    #[test]
    fn media_srtp_authenticates_and_paces_20ms() {
        let key = b"srtp-media-auth-key-32-bytes!!!!";
        let mut pacer = MediaPacer::opus(0x1122_3344);
        let f1 = pacer.next_frame(b"voice-chunk-1".to_vec());
        let f2 = pacer.next_frame(b"voice-chunk-2".to_vec());
        assert_eq!(f2.seq, f1.seq + 1);
        assert_eq!(f2.timestamp - f1.timestamp, 960);

        let mut wire = f1.seal(key);
        let opened = MediaSrtpFrame::open(key, &wire).unwrap();
        assert_eq!(opened, f1);
        wire[RTP_HDR_LEN] ^= 0xFF;
        assert!(MediaSrtpFrame::open(key, &wire).is_none());

        for r in [0u8, 64, 128, 255] {
            let dt = pacer.next_interval_ms(r);
            assert!((17..=23).contains(&dt));
        }
    }

    #[test]
    fn mirage_registry_roundtrip() {
        let mut reg = MirageRegistry::new();
        assert!(reg.add_uri("masque://edge.example.com:443/udp/1.2.3.4/443"));
        assert!(reg.add_uri("media://turn.example.com:3478/opus"));
        assert!(!reg.add_uri("masque://edge.example.com:443/udp/1.2.3.4/443"));
        assert_eq!(reg.len(), 2);
        let picked = reg.pick_preferred(EdgeCarrierKind::Media).unwrap();
        assert_eq!(picked.kind, EdgeCarrierKind::Media);
        let reg2 = MirageRegistry::from_text(&reg.to_text());
        assert_eq!(reg2.len(), 2);
        assert_eq!(reg2.hits, 1);
    }
}
