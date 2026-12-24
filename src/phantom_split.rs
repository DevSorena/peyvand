//! Phantom-Split (جداسازی کامل مسیر رفت و برگشت — Asymmetric Transport, v0.36).
//!
//! Decouples Uplink and Downlink below `mux.rs` / `hydra.rs` so ML traffic classifiers and
//! stateful DPI boxes cannot correlate interactive ping-pong streams on a single 5-tuple:
//!   * Uplink sends small disjoint bursts (HTTP/2 POST / CDN WS / Short QUIC) to Exit A.
//!   * Downlink streams response traffic from Exit B (or CDN/streaming headers) to Entry.
//!   * Both exits correlate sessions via a 16-byte HMAC-SHA256 `SplitToken` derived from the
//!     Noise_IK session secret.

use crate::util::ct_eq;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const SPLIT_MAGIC: [u8; 2] = [0x50, 0x53];
pub const TOKEN_LEN: usize = 16;
pub const SPLIT_HDR_LEN: usize = 2 + 1 + TOKEN_LEN + 4 + 2;
pub const MAX_SPLIT_PAYLOAD: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SplitDir {
    Uplink = 1,
    Downlink = 2,
}

impl SplitDir {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Uplink),
            2 => Some(Self::Downlink),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UplinkProfile {
    Http2Post,
    WsCdn,
    ShortQuic,
}

impl UplinkProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http2Post => "h2_post",
            Self::WsCdn => "ws_cdn",
            Self::ShortQuic => "short_quic",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "ws_cdn" => Self::WsCdn,
            "short_quic" => Self::ShortQuic,
            _ => Self::Http2Post,
        }
    }

    pub fn max_burst_bytes(self) -> usize {
        match self {
            Self::Http2Post => 4096,
            Self::WsCdn => 2048,
            Self::ShortQuic => 1200,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DownlinkProfile {
    CdnMediaStream,
    ChunkedDownload,
    SseFeed,
}

impl DownlinkProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CdnMediaStream => "cdn_media",
            Self::ChunkedDownload => "chunked_dl",
            Self::SseFeed => "sse_feed",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "chunked_dl" => Self::ChunkedDownload,
            "sse_feed" => Self::SseFeed,
            _ => Self::CdnMediaStream,
        }
    }
}

pub fn derive_split_token(noise_secret: &[u8], session_id: u64, epoch: u32) -> [u8; TOKEN_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(noise_secret).expect("HMAC key");
    mac.update(b"peyvand-phantom-split-v1");
    mac.update(&session_id.to_be_bytes());
    mac.update(&epoch.to_be_bytes());
    let out = mac.finalize().into_bytes();
    let mut tok = [0u8; TOKEN_LEN];
    tok.copy_from_slice(&out[..TOKEN_LEN]);
    tok
}

pub fn verify_split_token(
    noise_secret: &[u8],
    session_id: u64,
    epoch: u32,
    candidate: &[u8; TOKEN_LEN],
) -> bool {
    let expected = derive_split_token(noise_secret, session_id, epoch);
    ct_eq(&expected, candidate)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitFrame {
    pub dir: SplitDir,
    pub token: [u8; TOKEN_LEN],
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl SplitFrame {
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.payload.len() > MAX_SPLIT_PAYLOAD {
            return None;
        }
        let mut out = Vec::with_capacity(SPLIT_HDR_LEN + self.payload.len());
        out.extend_from_slice(&SPLIT_MAGIC);
        out.push(self.dir as u8);
        out.extend_from_slice(&self.token);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Some(out)
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SPLIT_HDR_LEN || raw[0..2] != SPLIT_MAGIC {
            return None;
        }
        let dir = SplitDir::from_u8(raw[2])?;
        let mut token = [0u8; TOKEN_LEN];
        token.copy_from_slice(&raw[3..19]);
        let seq = u32::from_be_bytes([raw[19], raw[20], raw[21], raw[22]]);
        let len = u16::from_be_bytes([raw[23], raw[24]]) as usize;
        if len > MAX_SPLIT_PAYLOAD || raw.len() < SPLIT_HDR_LEN + len {
            return None;
        }
        Some(Self {
            dir,
            token,
            seq,
            payload: raw[SPLIT_HDR_LEN..SPLIT_HDR_LEN + len].to_vec(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct SplitRoute {
    pub id: String,
    pub uplink_exit: String,
    pub downlink_exit: String,
    pub uplink_profile: UplinkProfile,
    pub downlink_profile: DownlinkProfile,
    pub active: bool,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub rotations: u32,
}

impl SplitRoute {
    pub fn new(
        id: &str,
        uplink_exit: &str,
        downlink_exit: &str,
        uplink_profile: UplinkProfile,
        downlink_profile: DownlinkProfile,
    ) -> Self {
        Self {
            id: id.to_string(),
            uplink_exit: uplink_exit.to_string(),
            downlink_exit: downlink_exit.to_string(),
            uplink_profile,
            downlink_profile,
            active: true,
            up_bytes: 0,
            down_bytes: 0,
            rotations: 0,
        }
    }

    pub fn is_truly_asymmetric(&self) -> bool {
        self.uplink_exit != self.downlink_exit
    }
}

#[derive(Clone, Debug)]
pub struct PhantomSplit {
    routes: Vec<SplitRoute>,
    up_cursor: usize,
    down_cursor: usize,
    up_seq: u32,
    down_seq: u32,
    rotate_every_bytes: u64,
}

impl Default for PhantomSplit {
    fn default() -> Self {
        Self::new()
    }
}

impl PhantomSplit {
    pub fn new() -> Self {
        Self {
            routes: Vec::new(),
            up_cursor: 0,
            down_cursor: 0,
            up_seq: 0,
            down_seq: 0,
            rotate_every_bytes: 8 * 1024 * 1024,
        }
    }

    pub fn set_rotate_bytes(&mut self, bytes: u64) {
        self.rotate_every_bytes = bytes.max(256 * 1024);
    }

    pub fn add_route(&mut self, route: SplitRoute) {
        if self.routes.len() < 32 {
            self.routes.push(route);
        }
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    pub fn emit_uplink(
        &mut self,
        token: [u8; TOKEN_LEN],
        payload: &[u8],
    ) -> Option<(String, Vec<u8>)> {
        let idx = self.next_active_index(self.up_cursor)?;
        let cap = self.routes[idx]
            .uplink_profile
            .max_burst_bytes()
            .min(MAX_SPLIT_PAYLOAD);
        let slice = &payload[..payload.len().min(cap)];
        let seq = self.up_seq;
        self.up_seq = self.up_seq.wrapping_add(1);
        let frame = SplitFrame {
            dir: SplitDir::Uplink,
            token,
            seq,
            payload: slice.to_vec(),
        };
        let encoded = frame.encode()?;
        let endpoint = self.routes[idx].uplink_exit.clone();
        self.routes[idx].up_bytes = self.routes[idx]
            .up_bytes
            .saturating_add(encoded.len() as u64);
        if self.routes[idx].up_bytes >= self.rotate_every_bytes && self.routes.len() > 1 {
            self.routes[idx].up_bytes = 0;
            self.routes[idx].rotations = self.routes[idx].rotations.saturating_add(1);
            self.up_cursor = (idx + 1) % self.routes.len();
        }
        Some((endpoint, encoded))
    }

    pub fn emit_downlink(
        &mut self,
        token: [u8; TOKEN_LEN],
        payload: &[u8],
    ) -> Option<(String, Vec<u8>)> {
        let idx = self.next_active_index(self.down_cursor)?;
        let slice = &payload[..payload.len().min(MAX_SPLIT_PAYLOAD)];
        let seq = self.down_seq;
        self.down_seq = self.down_seq.wrapping_add(1);
        let frame = SplitFrame {
            dir: SplitDir::Downlink,
            token,
            seq,
            payload: slice.to_vec(),
        };
        let encoded = frame.encode()?;
        let endpoint = self.routes[idx].downlink_exit.clone();
        self.routes[idx].down_bytes = self.routes[idx]
            .down_bytes
            .saturating_add(encoded.len() as u64);
        if self.routes[idx].down_bytes >= self.rotate_every_bytes && self.routes.len() > 1 {
            self.routes[idx].down_bytes = 0;
            self.routes[idx].rotations = self.routes[idx].rotations.saturating_add(1);
            self.down_cursor = (idx + 1) % self.routes.len();
        }
        Some((endpoint, encoded))
    }

    pub fn format_uplink_http_headers(host: &str, path: &str, body_len: usize) -> String {
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/octet-stream\r\nContent-Length: {body_len}\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n"
        )
    }

    pub fn format_downlink_media_headers(content_len: usize) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nAccept-Ranges: bytes\r\nCache-Control: public, max-age=31536000\r\nContent-Length: {content_len}\r\nConnection: keep-alive\r\n\r\n"
        )
    }

    fn next_active_index(&self, start: usize) -> Option<usize> {
        let n = self.routes.len();
        if n == 0 {
            return None;
        }
        for step in 0..n {
            let i = (start + step) % n;
            if self.routes[i].active {
                return Some(i);
            }
        }
        None
    }

    pub fn status(&self) -> String {
        let asym = self
            .routes
            .iter()
            .filter(|r| r.active && r.is_truly_asymmetric())
            .count();
        format!(
            "phantom-split: {} route(s) ({} asymmetric), rotate={} KiB",
            self.routes.len(),
            asym,
            self.rotate_every_bytes / 1024
        )
    }

    pub fn to_text(&self) -> String {
        let mut out = format!("psplit|v1|{}\n", self.rotate_every_bytes);
        for r in &self.routes {
            out.push_str(&format!(
                "route|{}|{}|{}|{}|{}|{}\n",
                r.id,
                r.uplink_exit,
                r.downlink_exit,
                r.uplink_profile.as_str(),
                r.downlink_profile.as_str(),
                if r.active { 1 } else { 0 }
            ));
        }
        out
    }

    pub fn from_text(s: &str) -> Self {
        let mut ps = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() == 3 && p[0] == "psplit" {
                if let Ok(rb) = p[2].parse::<u64>() {
                    ps.set_rotate_bytes(rb);
                }
            } else if p.len() == 7 && p[0] == "route" {
                let mut r = SplitRoute::new(
                    p[1],
                    p[2],
                    p[3],
                    UplinkProfile::parse(p[4]),
                    DownlinkProfile::parse(p[5]),
                );
                r.active = p[6] != "0";
                ps.add_route(r);
            }
        }
        ps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_token_binds_session_and_rejects_forgery() {
        let sec = b"noise-session-master-secret-32b!";
        let tok = derive_split_token(sec, 42, 7);
        assert!(verify_split_token(sec, 42, 7, &tok));
        assert!(!verify_split_token(sec, 42, 8, &tok));
        let mut bad = tok;
        bad[0] ^= 1;
        assert!(!verify_split_token(sec, 42, 7, &bad));
    }

    #[test]
    fn frame_roundtrip_and_independent_rotation() {
        let mut ps = PhantomSplit::new();
        ps.set_rotate_bytes(256 * 1024);
        ps.add_route(SplitRoute::new(
            "r1",
            "wss://up-a.example:443/log",
            "masque://down-b.example:443/cdn",
            UplinkProfile::Http2Post,
            DownlinkProfile::CdnMediaStream,
        ));
        ps.add_route(SplitRoute::new(
            "r2",
            "wss://up-c.example:443/log",
            "masque://down-d.example:443/cdn",
            UplinkProfile::WsCdn,
            DownlinkProfile::ChunkedDownload,
        ));
        let tok = derive_split_token(b"k", 1, 1);
        let (up_ep, raw_up) = ps.emit_uplink(tok, b"hello-up").unwrap();
        let (dn_ep, raw_dn) = ps.emit_downlink(tok, b"hello-down").unwrap();
        assert_ne!(up_ep, dn_ep);
        let dec_up = SplitFrame::decode(&raw_up).unwrap();
        let dec_dn = SplitFrame::decode(&raw_dn).unwrap();
        assert_eq!(dec_up.dir, SplitDir::Uplink);
        assert_eq!(dec_dn.dir, SplitDir::Downlink);
        assert_eq!(dec_up.payload, b"hello-up");
        assert_eq!(dec_dn.payload, b"hello-down");

        let back = PhantomSplit::from_text(&ps.to_text());
        assert_eq!(back.route_count(), 2);
    }
}
