//! Covert-Pulse (v0.38): Ultra-Compact (<96-Byte) Authenticated Control Plane.
//!
//! Survives extreme throttling (<10 kbps), tiny DNS AAAA/TXT records, or short HTTP headers.
//! Wire layout (total <= 92 bytes):
//!   [2B magic "KP"][1B ver=1][1B op][4B epoch][2B seq][1B len][0..=69B payload][12B HMAC-SHA256]

use crate::util::ct_eq;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const PULSE_MAGIC: [u8; 2] = [0x4B, 0x50];
pub const PULSE_VERSION: u8 = 1;
pub const PULSE_HDR_LEN: usize = 11;
pub const PULSE_TAG_LEN: usize = 12;
pub const PULSE_MAX_PAYLOAD: usize = 69;
pub const PULSE_MAX_FRAME: usize = PULSE_HDR_LEN + PULSE_MAX_PAYLOAD + PULSE_TAG_LEN; // 92 bytes

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PulseOp {
    SwitchExit = 1,
    ChronoSync = 2,
    BlackoutAlert = 3,
    RendezvousHint = 4,
    Heartbeat = 5,
}

impl PulseOp {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::SwitchExit),
            2 => Some(Self::ChronoSync),
            3 => Some(Self::BlackoutAlert),
            4 => Some(Self::RendezvousHint),
            5 => Some(Self::Heartbeat),
            _ => None,
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "switch" | "switch_exit" => Self::SwitchExit,
            "sync" | "chrono" | "chrono_sync" => Self::ChronoSync,
            "blackout" | "blackout_alert" => Self::BlackoutAlert,
            "hint" | "rendezvous" | "rendezvous_hint" => Self::RendezvousHint,
            _ => Self::Heartbeat,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SwitchExit => "switch_exit",
            Self::ChronoSync => "chrono_sync",
            Self::BlackoutAlert => "blackout_alert",
            Self::RendezvousHint => "rendezvous_hint",
            Self::Heartbeat => "heartbeat",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CovertPulse {
    pub op: PulseOp,
    pub epoch: u32,
    pub seq: u16,
    pub payload: Vec<u8>,
}

impl CovertPulse {
    pub fn new(op: PulseOp, epoch: u32, seq: u16, payload: Vec<u8>) -> Option<Self> {
        if payload.len() > PULSE_MAX_PAYLOAD {
            return None;
        }
        Some(Self {
            op,
            epoch,
            seq,
            payload,
        })
    }

    pub fn seal(&self, key: &[u8]) -> Option<Vec<u8>> {
        if self.payload.len() > PULSE_MAX_PAYLOAD {
            return None;
        }
        let mut out = Vec::with_capacity(PULSE_HDR_LEN + self.payload.len() + PULSE_TAG_LEN);
        out.extend_from_slice(&PULSE_MAGIC);
        out.push(PULSE_VERSION);
        out.push(self.op as u8);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.push(self.payload.len() as u8);
        out.extend_from_slice(&self.payload);
        let tag = pulse_mac(key, &out);
        out.extend_from_slice(&tag);
        Some(out)
    }

    pub fn open(key: &[u8], raw: &[u8]) -> Option<Self> {
        if raw.len() < PULSE_HDR_LEN + PULSE_TAG_LEN || raw.len() > PULSE_MAX_FRAME {
            return None;
        }
        if raw[0..2] != PULSE_MAGIC || raw[2] != PULSE_VERSION {
            return None;
        }
        let op = PulseOp::from_u8(raw[3])?;
        let epoch = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let seq = u16::from_be_bytes([raw[8], raw[9]]);
        let plen = raw[10] as usize;
        if plen > PULSE_MAX_PAYLOAD || raw.len() != PULSE_HDR_LEN + plen + PULSE_TAG_LEN {
            return None;
        }
        let body_end = PULSE_HDR_LEN + plen;
        let expected = pulse_mac(key, &raw[..body_end]);
        if !ct_eq(&expected, &raw[body_end..]) {
            return None;
        }
        Some(Self {
            op,
            epoch,
            seq,
            payload: raw[PULSE_HDR_LEN..body_end].to_vec(),
        })
    }
}

fn pulse_mac(key: &[u8], data: &[u8]) -> [u8; PULSE_TAG_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(b"peyvand-covert-pulse-v1");
    mac.update(data);
    let digest = mac.finalize().into_bytes();
    let mut tag = [0u8; PULSE_TAG_LEN];
    tag.copy_from_slice(&digest[..PULSE_TAG_LEN]);
    tag
}

#[derive(Clone, Debug)]
pub struct PulseEngine {
    pub key: [u8; 32],
    pub next_seq: u16,
    pub last_rx_epoch: u32,
    pub last_rx_seq: u16,
    pub tx_count: u64,
    pub rx_ok: u64,
    pub rx_rejected: u64,
}

impl Default for PulseEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PulseEngine {
    pub fn new() -> Self {
        Self {
            key: *b"peyvand-v038-covert-pulse-key!!!",
            next_seq: 1,
            last_rx_epoch: 0,
            last_rx_seq: 0,
            tx_count: 0,
            rx_ok: 0,
            rx_rejected: 0,
        }
    }

    pub fn emit(&mut self, op: PulseOp, epoch: u32, payload: &[u8]) -> Option<Vec<u8>> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let frame = CovertPulse::new(op, epoch, seq, payload.to_vec())?.seal(&self.key)?;
        self.tx_count = self.tx_count.saturating_add(1);
        Some(frame)
    }

    pub fn ingest(&mut self, raw: &[u8]) -> Option<CovertPulse> {
        let Some(p) = CovertPulse::open(&self.key, raw) else {
            self.rx_rejected = self.rx_rejected.saturating_add(1);
            return None;
        };
        if p.epoch < self.last_rx_epoch
            || (p.epoch == self.last_rx_epoch && p.seq <= self.last_rx_seq)
        {
            self.rx_rejected = self.rx_rejected.saturating_add(1);
            return None;
        }
        self.last_rx_epoch = p.epoch;
        self.last_rx_seq = p.seq;
        self.rx_ok = self.rx_ok.saturating_add(1);
        Some(p)
    }

    pub fn status(&self) -> String {
        format!(
            "covert_pulse: max={}B tx={} rx_ok={} rx_rej={}",
            PULSE_MAX_FRAME, self.tx_count, self.rx_ok, self.rx_rejected
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_under_96_bytes_and_rejects_replay_and_tamper() {
        let mut tx = PulseEngine::new();
        let mut rx = PulseEngine::new();
        let wire = tx
            .emit(PulseOp::BlackoutAlert, 42, b"siphon:ready")
            .unwrap();
        assert!(wire.len() <= 96);

        let decoded = rx.ingest(&wire).unwrap();
        assert_eq!(decoded.op, PulseOp::BlackoutAlert);
        assert_eq!(decoded.payload, b"siphon:ready");

        assert!(rx.ingest(&wire).is_none());

        let mut wire2 = tx
            .emit(PulseOp::SwitchExit, 42, b"masque://edge:443")
            .unwrap();
        wire2[PULSE_HDR_LEN] ^= 0x01;
        assert!(rx.ingest(&wire2).is_none());
    }
}
