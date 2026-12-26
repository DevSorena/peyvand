//! RAKHSH/1 inside mutually authenticated QUIC DATAGRAMs.
//! Sequence space is per peer process, shared by every warm path.
//! Small frames are delivered immediately. Parity never delays a frame.
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::HashMap;
use std::time::{Duration, Instant};

const DATA: u8 = 2;
const REPAIR: u8 = 3;
const PART: u8 = 4;
const PROTECTED: u8 = 5;
const STRIDE: usize = 1080;
const GROUP: u64 = 4;
const MAX: usize = 65507;
const WINDOW: usize = 4096;
const TTL: Duration = Duration::from_millis(500);

fn header(kind: u8, seq: u64, len: usize) -> BytesMut {
    let mut out = BytesMut::with_capacity(9 + len);
    out.put_u8(kind);
    out.put_u64(seq);
    out
}

fn number(b: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(..8)?.try_into().ok()?))
}

#[derive(Default)]
struct Parity {
    bits: u8,
    size: u16,
    body: Vec<u8>,
}

impl Parity {
    fn mix(&mut self, bit: u8, size: u16, bytes: &[u8]) {
        if self.bits & bit != 0 {
            return;
        }
        self.bits |= bit;
        self.size ^= size;
        if bytes.len() > self.body.len() {
            self.body.resize(bytes.len(), 0);
        }
        for (dst, src) in self.body.iter_mut().zip(bytes) {
            *dst ^= *src;
        }
    }
}

#[derive(Default)]
pub(super) struct Encoder {
    next: u64,
    parity: Parity,
}

impl Encoder {
    pub fn send(
        &mut self,
        flow: u64,
        packet: &[u8],
        mtu: usize,
        protect: bool,
        mut emit: impl FnMut(Bytes) -> bool,
    ) -> bool {
        if packet.len() > MAX || mtu < STRIDE + 21 {
            return false;
        }
        let seq = self.next;
        self.next = self.next.wrapping_add(1);
        let offset = seq % GROUP;
        if offset == 0 {
            self.parity = Parity::default();
        }
        if packet.len() + 17 > mtu {
            for (idx, part) in packet.chunks(STRIDE).enumerate() {
                let mut frame = header(PART, seq, part.len() + 12);
                frame.put_u64(flow);
                frame.put_u16(packet.len() as u16);
                frame.put_u16(idx as u16);
                frame.extend_from_slice(part);
                if !emit(frame.freeze()) {
                    return false;
                }
            }
            return true;
        }
        let fec = protect && packet.len() <= STRIDE;
        let mut frame = header(if fec { PROTECTED } else { DATA }, seq, packet.len() + 8);
        frame.put_u64(flow);
        frame.extend_from_slice(packet);
        if fec {
            self.parity
                .mix(1 << offset, (packet.len() + 8) as u16, &frame[9..]);
        }
        let ok = emit(frame.freeze());
        if self.parity.bits == 15 {
            let mut repair = header(REPAIR, seq - offset, self.parity.body.len() + 2);
            repair.put_u16(self.parity.size);
            repair.extend_from_slice(&self.parity.body);
            emit(repair.freeze());
        }
        ok
    }
}

struct Assembly {
    start: Instant,
    flow: u64,
    mask: u64,
    buf: Vec<u8>,
}

pub(super) struct Packet {
    pub flow: u64,
    pub bytes: Bytes,
    pub recovered: bool,
}

pub(super) struct Decoder {
    high: u64,
    seen: Vec<Option<u64>>,
    repairs: HashMap<u64, (Instant, Parity)>,
    parts: HashMap<u64, Assembly>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            high: 0,
            seen: vec![None; WINDOW],
            repairs: HashMap::new(),
            parts: HashMap::new(),
        }
    }
}

impl Decoder {
    pub fn expire(&mut self, now: Instant) {
        self.parts.retain(|_, a| now.duration_since(a.start) < TTL);
        self.repairs
            .retain(|_, (t, _)| now.duration_since(*t) < TTL);
    }

    fn duplicate(&self, seq: u64) -> bool {
        self.high.saturating_sub(seq) >= WINDOW as u64
            || self.seen[seq as usize % WINDOW] == Some(seq)
    }

    fn deliver(&mut self, seq: u64, flow: u64, bytes: Bytes, recovered: bool) -> Option<Packet> {
        if self.duplicate(seq) {
            return None;
        }
        self.high = self.high.max(seq);
        self.seen[seq as usize % WINDOW] = Some(seq);
        Some(Packet {
            flow,
            bytes,
            recovered,
        })
    }

    fn collect_part(&mut self, seq: u64, body: &[u8], now: Instant) -> Option<Packet> {
        let flow = number(body)?;
        let total = u16::from_be_bytes(body.get(8..10)?.try_into().ok()?) as usize;
        let idx = u16::from_be_bytes(body.get(10..12)?.try_into().ok()?) as usize;
        let part = &body[12..];
        let start = idx * STRIDE;
        if total > MAX || start >= total || part.len() != STRIDE.min(total - start) {
            return None;
        }
        if self.parts.len() >= 64 && !self.parts.contains_key(&seq) {
            return None;
        }
        let a = self.parts.entry(seq).or_insert_with(|| Assembly {
            start: now,
            flow,
            mask: 0,
            buf: vec![0; total],
        });
        if a.flow != flow || a.buf.len() != total || now.duration_since(a.start) >= TTL {
            return None;
        }
        let bit = 1u64 << idx;
        if a.mask & bit != 0 {
            return None;
        }
        a.mask |= bit;
        a.buf[start..start + part.len()].copy_from_slice(part);
        if a.mask.count_ones() as usize != total.div_ceil(STRIDE) {
            return None;
        }
        let a = self.parts.remove(&seq)?;
        self.deliver(seq, flow, a.buf.into(), false)
    }

    fn repair(&mut self, seq: u64, parity: bool, body: &[u8], now: Instant) -> Option<Packet> {
        let base = seq - seq % GROUP;
        let (bit, size, data) = if parity {
            if base != seq || body.len() < 10 || (0..GROUP).all(|i| self.duplicate(base + i)) {
                return None;
            }
            (16, u16::from_be_bytes([body[0], body[1]]), &body[2..])
        } else {
            (1u8 << (seq % GROUP), body.len() as u16, body)
        };
        if !(8..=STRIDE + 8).contains(&data.len())
            || (self.repairs.len() >= 256 && !self.repairs.contains_key(&base))
        {
            return None;
        }
        let (start, p) = self
            .repairs
            .entry(base)
            .or_insert_with(|| (now, Parity::default()));
        if now.duration_since(*start) >= TTL {
            return None;
        }
        p.mix(bit, size, data);
        let missing = !p.bits & 15;
        if missing == 0 {
            self.repairs.remove(&base);
            return None;
        }
        if p.bits & 16 == 0 || !missing.is_power_of_two() {
            return None;
        }
        let (_, mut p) = self.repairs.remove(&base)?;
        if !(8..=p.body.len()).contains(&(p.size as usize)) {
            return None;
        }
        p.body.truncate(p.size as usize);
        let flow = number(&p.body)?;
        self.deliver(
            base + missing.trailing_zeros() as u64,
            flow,
            Bytes::from(p.body).slice(8..),
            true,
        )
    }

    pub fn receive(&mut self, frame: Bytes, now: Instant) -> [Option<Packet>; 2] {
        let empty = [None, None];
        let Some(seq) = frame.get(1..).and_then(number) else {
            return empty;
        };
        let body = frame.slice(9..);
        if frame[0] == REPAIR {
            return [self.repair(seq, true, &body, now), None];
        }
        if self.duplicate(seq) {
            return empty;
        }
        if frame[0] == PART {
            return [self.collect_part(seq, &body, now), None];
        }
        if !matches!(frame[0], DATA | PROTECTED) || body.len() > MAX + 8 {
            return empty;
        }
        let Some(flow) = number(&body) else {
            return empty;
        };
        let pkt = self.deliver(seq, flow, body.slice(8..), false);
        let repair = if frame[0] == PROTECTED {
            self.repair(seq, false, &body, now)
        } else {
            None
        };
        [pkt, repair]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_loss_in_any_position_reorders_and_recovers_exactly_once() {
        let mut tx = Encoder::default();
        let mut frames = Vec::new();
        for n in 0..4u64 {
            assert!(
                tx.send(30 + n, &vec![n as u8; n as usize * 320], 1150, true, |f| {
                    frames.push(f);
                    true
                })
            );
        }
        assert_eq!(frames.len(), 5);
        for lost in 0..4 {
            let mut rx = Decoder::default();
            let mut got = Vec::new();
            for i in [4, 2, 2, 0, 1, 3, 4, 3, 1, 0] {
                if i == lost {
                    continue;
                }
                got.extend(
                    rx.receive(frames[i].clone(), Instant::now())
                        .into_iter()
                        .flatten(),
                );
            }
            assert_eq!(got.len(), 4);
            got.sort_by_key(|p| p.flow);
            for (i, p) in got.iter().enumerate() {
                assert_eq!(p.flow, 30 + i as u64);
                assert_eq!(&p.bytes[..], &vec![i as u8; i * 320][..]);
                assert_eq!(p.recovered, i == lost);
            }
            assert!(rx.receive(frames[lost].clone(), Instant::now())[0].is_none());
        }
    }

    #[test]
    fn dynamic_mtu_reorders_fragments_and_expires_incomplete_packets() {
        let mut tx = Encoder::default();
        let packet: Vec<_> = (0..MAX).map(|i| (i % 251) as u8).collect();
        let mut frames = Vec::new();
        assert!(tx.send(12, &packet, 1120, false, |f| {
            assert!(f.len() <= 1120);
            frames.push(f);
            true
        }));
        let mut rx = Decoder::default();
        let now = Instant::now();
        let mut got = Vec::new();
        for f in frames.iter().rev() {
            got.extend(rx.receive(f.clone(), now).into_iter().flatten());
        }
        assert_eq!(got.len(), 1);
        assert_eq!(&got[0].bytes[..], &packet);
        let mut rx = Decoder::default();
        rx.receive(frames[0].clone(), now);
        rx.expire(now + TTL);
        assert!(rx.parts.is_empty());
        for n in 0..frames[0].len() {
            assert!(rx.receive(frames[0].slice(..n), now)[0].is_none());
        }
        assert!(rx.parts.is_empty());
    }

    #[test]
    fn two_missing_packets_are_not_fabricated() {
        let mut tx = Encoder::default();
        let mut rx = Decoder::default();
        let mut got = Vec::new();
        for i in 0..4 {
            tx.send(1, &[i; 64], 1200, true, |f| {
                if i > 1 {
                    got.extend(rx.receive(f, Instant::now()).into_iter().flatten());
                }
                true
            });
        }
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|p| !p.recovered));
    }
}
