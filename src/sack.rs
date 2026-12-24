//! Range-based selective ack for 24-bit burst ids (std only).
//!
//! The SBS-X ack (`CTRL_ACK_BMP`) is a 32-bit bitmap: it can only describe bursts 1..=32 ahead of
//! the first hole, while the sender may keep 48 in flight. Bursts 33..48 are therefore never
//! acknowledged selectively and get retransmitted for nothing, exactly when the link is already
//! struggling. This codec describes ANY set of received-ahead bursts as `(gap, len)` ranges with
//! LEB128 varints: a fully received 200-burst window is 6 bytes, a sparse one stays small, and the
//! frame is bounded (`MAX_RANGES`).
//!
//! Wire: `OP_SACK(1) base(3, BE) n(1) { gap varint, len varint } * n`, all ids modulo 2^24.
//! `gap` counts from the end of the previous range (initially from `base`).
//! A new opcode is ignored by old peers (`_ => {}` in the SBS-X control match), so the sender can
//! emit both the legacy bitmap and this frame during a rollout.

pub const OP_SACK: u8 = 0x06;
pub const MAX_RANGES: usize = 32;
const MASK: u32 = 0x00FF_FFFF;
/// Ranges may not describe more than half the id space ahead of `base` (modular-order safety).
const MAX_SPAN: u32 = 0x0080_0000;

#[inline]
fn fwd(from: u32, to: u32) -> u32 {
    to.wrapping_sub(from) & MASK
}

fn put_varint(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn get_varint(p: &[u8], pos: &mut usize) -> Option<u32> {
    let mut v: u32 = 0;
    for shift in [0u32, 7, 14, 21] {
        let b = *p.get(*pos)?;
        *pos += 1;
        v |= ((b & 0x7F) as u32) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None // more than 4 bytes: not a valid 24-bit quantity
}

/// Collapses ids (any order, duplicates ok) that are ahead of `base` into `(start, len)` runs,
/// nearest first. Ids at or behind `base` (modular) are ignored.
pub fn ranges_from_ids(base: u32, ids: &[u32]) -> Vec<(u32, u32)> {
    let mut offs: Vec<u32> = ids
        .iter()
        .map(|&id| fwd(base, id & MASK))
        .filter(|&o| o > 0 && o < MAX_SPAN)
        .collect();
    offs.sort_unstable();
    offs.dedup();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for o in offs {
        match out.last_mut() {
            Some((s, l)) if *s + *l == o => *l += 1,
            _ => out.push((o, 1)),
        }
    }
    out.into_iter()
        .map(|(o, l)| ((base + o) & MASK, l))
        .collect()
}

/// Encodes the ack. Only the `max_ranges` nearest ranges are sent (they unblock the window first).
pub fn encode(base: u32, ids_ahead: &[u32], max_ranges: usize) -> Vec<u8> {
    let base = base & MASK;
    let ranges = ranges_from_ids(base, ids_ahead);
    let n = ranges.len().min(max_ranges.min(MAX_RANGES));
    let mut out = Vec::with_capacity(5 + n * 3);
    out.push(OP_SACK);
    out.extend_from_slice(&[(base >> 16) as u8, (base >> 8) as u8, base as u8]);
    out.push(n as u8);
    let mut cursor = base;
    for &(start, len) in ranges.iter().take(n) {
        put_varint(&mut out, fwd(cursor, start));
        put_varint(&mut out, len);
        cursor = (start + len) & MASK;
    }
    out
}

/// Decoded ack: everything below `base` is delivered; `ranges` are `(first_id, len)` ahead of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sack {
    pub base: u32,
    pub ranges: Vec<(u32, u32)>,
}

impl Sack {
    pub fn covers(&self, id: u32) -> bool {
        let id = id & MASK;
        if fwd(id, self.base) != 0 && fwd(id, self.base) < MAX_SPAN {
            return true; // behind base
        }
        self.ranges.iter().any(|&(s, l)| fwd(s, id) < l)
    }

    pub fn acked_count_ahead(&self) -> u32 {
        self.ranges.iter().map(|r| r.1).sum()
    }
}

pub fn decode(p: &[u8]) -> Option<Sack> {
    if p.len() < 5 || p[0] != OP_SACK {
        return None;
    }
    let base = ((p[1] as u32) << 16) | ((p[2] as u32) << 8) | p[3] as u32;
    let n = p[4] as usize;
    if n > MAX_RANGES {
        return None;
    }
    let mut pos = 5;
    let mut cursor = base;
    let mut covered: u32 = 0; // distance already described, from base
    let mut ranges = Vec::with_capacity(n);
    for _ in 0..n {
        let gap = get_varint(p, &mut pos)?;
        let len = get_varint(p, &mut pos)?;
        if len == 0 {
            return None;
        }
        // a hole of at least one burst must separate ranges (and the first range from `base`),
        // otherwise the encoding is not canonical and could be used to confuse the window
        if gap == 0 {
            return None;
        }
        covered = covered.checked_add(gap)?.checked_add(len)?;
        if covered >= MAX_SPAN {
            return None;
        }
        let start = (cursor + gap) & MASK;
        ranges.push((start, len));
        cursor = (start + len) & MASK;
    }
    if pos != p.len() {
        return None;
    }
    Some(Sack { base, ranges })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn roundtrip_random_sets_including_wraparound() {
        let mut r = Rng(5);
        for trial in 0..500 {
            let base = if trial % 3 == 0 {
                MASK - (r.next() % 50) as u32
            } else {
                (r.next() as u32) & MASK
            };
            let mut ids = Vec::new();
            for _ in 0..(r.next() % 60) {
                ids.push((base + 1 + (r.next() % 120) as u32) & MASK);
            }
            let wire = encode(base, &ids, MAX_RANGES);
            let s = decode(&wire).expect("decodes");
            assert_eq!(s.base, base);
            let all = ranges_from_ids(base, &ids);
            let kept = all.len().min(MAX_RANGES);
            assert_eq!(s.ranges, all[..kept].to_vec());
            for &id in &ids {
                if all[..kept].iter().any(|&(st, l)| fwd(st, id) < l) {
                    assert!(s.covers(id), "trial {trial} id {id}");
                }
            }
            assert!(!s.covers((base + 500) & MASK));
        }
    }

    #[test]
    fn describes_a_window_the_32_bit_bitmap_cannot() {
        // holes at 1 and 50, everything else up to 120 received
        let ids: Vec<u32> = (2..=120).filter(|&i| i != 50).map(|i| 1000 + i).collect();
        let wire = encode(1000, &ids, MAX_RANGES);
        assert!(wire.len() <= 12, "{} bytes", wire.len());
        let s = decode(&wire).unwrap();
        assert!(s.covers(1049) && !s.covers(1050) && s.covers(1051) && s.covers(1120));
        assert!(!s.covers(1001));
        assert!(s.covers(999)); // behind base
        assert_eq!(s.acked_count_ahead(), 118);
    }

    #[test]
    fn empty_and_truncated() {
        let w = encode(7, &[], MAX_RANGES);
        assert_eq!(
            decode(&w).unwrap(),
            Sack {
                base: 7,
                ranges: vec![]
            }
        );
        // 100 isolated ids: only the nearest `max_ranges` are sent
        let ids: Vec<u32> = (0..100).map(|i| 10 + 2 * i).collect();
        let w = encode(5, &ids, 10);
        let s = decode(&w).unwrap();
        assert_eq!(s.ranges.len(), 10);
        assert_eq!(s.ranges[0], (10, 1));
        assert_eq!(s.ranges[9], (28, 1));
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(decode(&[]).is_none());
        assert!(decode(&[OP_SACK, 0, 0]).is_none());
        assert!(decode(&[0x03, 0, 0, 1, 0]).is_none(), "wrong opcode");
        assert!(decode(&[OP_SACK, 0, 0, 1, 33]).is_none(), "too many ranges");
        assert!(decode(&[OP_SACK, 0, 0, 1, 1]).is_none(), "truncated");
        assert!(
            decode(&[OP_SACK, 0, 0, 1, 1, 0, 1]).is_none(),
            "gap 0 touches base"
        );
        assert!(
            decode(&[OP_SACK, 0, 0, 1, 1, 2, 0]).is_none(),
            "empty range"
        );
        assert!(
            decode(&[OP_SACK, 0, 0, 1, 0, 9]).is_none(),
            "trailing bytes"
        );
        assert!(
            decode(&[OP_SACK, 0, 0, 1, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 1]).is_none(),
            "varint too long"
        );
        // two ranges whose total span exceeds half the id space
        let mut p = vec![OP_SACK, 0, 0, 1, 2];
        put_varint(&mut p, 5);
        put_varint(&mut p, 1);
        put_varint(&mut p, 0x007F_FFFF);
        put_varint(&mut p, 1);
        assert!(decode(&p).is_none());
    }

    #[test]
    fn ids_behind_base_and_duplicates_are_ignored() {
        let r = ranges_from_ids(100, &[50, 100, 101, 101, 103, 102, 99]);
        assert_eq!(r, vec![(101, 3)]);
    }

    #[test]
    fn varint_roundtrip() {
        for v in [0u32, 1, 127, 128, 16383, 16384, 0x007F_FFFF, MASK] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            let mut pos = 0;
            assert_eq!(get_varint(&b, &mut pos), Some(v));
            assert_eq!(pos, b.len());
        }
    }
}
