//! KAVIR (کویر): Sliding-Window Systematic RLNC with Diagonal Interleaving.
//!
//! 0-RTT interactive FEC carrier designed for SSH, DNS, TLS ClientHello, VoIP, and gaming under
//! burst-loss (Gilbert-Elliott) fades: every source packet is transmitted immediately while dense
//! GF(2) repair pulses over a sliding window (`W <= 48`) are interleaved across time.

use crate::baran::{SplitMix, MAX_SYMBOL, MIN_SYMBOL};
use crate::util::{ct_eq, rand_bytes};
use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};

pub const KAVIR_MAX_WINDOW: usize = 48;
const SALT_LEN: usize = 8;
const HDR_LEN: usize = 17;
const TAG_LEN: usize = 16;
pub const KAVIR_WIRE_OVERHEAD: usize = SALT_LEN + HDR_LEN + TAG_LEN;

#[inline]
fn xor_fast(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    let (dst, src) = (&mut dst[..len], &src[..len]);
    let mut dc = dst.chunks_exact_mut(8);
    let mut sc = src.chunks_exact(8);
    for (d, s) in (&mut dc).zip(&mut sc) {
        let a = u64::from_ne_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        let b = u64::from_ne_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        d.copy_from_slice(&(a ^ b).to_ne_bytes());
    }
    for (d, s) in dc.into_remainder().iter_mut().zip(sc.remainder()) {
        *d ^= *s;
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

#[derive(Clone)]
pub struct KavirKeys {
    enc: [u8; 32],
    mac: [u8; 32],
    hdr: [u8; 32],
}

impl KavirKeys {
    pub fn derive(master: &[u8], is_server_tx: bool) -> Self {
        let dir: &[u8] = if is_server_tx { b"s2c" } else { b"c2s" };
        Self {
            enc: hmac_sha256(master, &[b"peyvand/kavir/enc/v1/", dir]),
            mac: hmac_sha256(master, &[b"peyvand/kavir/mac/v1/", dir]),
            hdr: hmac_sha256(master, &[b"peyvand/kavir/hdr/v1/", dir]),
        }
    }
}

fn xor_keystream(keys: &KavirKeys, salt: &[u8; SALT_LEN], seq: u64, pulse_id: u32, buf: &mut [u8]) {
    let seed = hmac_sha256(
        &keys.enc,
        &[salt, &seq.to_be_bytes(), &pulse_id.to_be_bytes()],
    );
    for (ctr, chunk) in buf.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(seed);
        h.update((ctr as u32).to_be_bytes());
        let blk = h.finalize();
        for (b, k) in chunk.iter_mut().zip(blk.iter()) {
            *b ^= *k;
        }
    }
}

pub fn kavir_mask(base_seq: u64, pulse_id: u32, w: usize) -> u64 {
    let w = w.clamp(1, KAVIR_MAX_WINDOW);
    let full = (1u64 << w) - 1;
    let seed = base_seq.rotate_left(17)
        ^ (pulse_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ 0x517C_C1B7_2722_0A95;
    let m = SplitMix(seed).next_u64() & full;
    if m == 0 {
        1
    } else {
        m
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KavirFrame {
    pub is_repair: bool,
    pub seq: u64,
    pub window_len: u8,
    pub pulse_id: u32,
    pub orig_len: u16,
    pub payload: Vec<u8>,
}

pub fn seal_frame(keys: &KavirKeys, f: &KavirFrame) -> Vec<u8> {
    let salt = rand_bytes::<SALT_LEN>();
    let mut h = [0u8; HDR_LEN];
    h[0] = if f.is_repair { 1 } else { 0 };
    h[1..9].copy_from_slice(&f.seq.to_be_bytes());
    h[9] = f.window_len;
    h[10..14].copy_from_slice(&f.pulse_id.to_be_bytes());
    h[14..16].copy_from_slice(&f.orig_len.to_be_bytes());
    h[16] = 0;

    let mask = hmac_sha256(&keys.hdr, &[&salt]);
    let mut out = Vec::with_capacity(KAVIR_WIRE_OVERHEAD + f.payload.len());
    out.extend_from_slice(&salt);
    for i in 0..HDR_LEN {
        out.push(h[i] ^ mask[i]);
    }
    let body = out.len();
    out.extend_from_slice(&f.payload);
    xor_keystream(keys, &salt, f.seq, f.pulse_id, &mut out[body..]);
    let tag = hmac_sha256(&keys.mac, &[&out]);
    out.extend_from_slice(&tag[..TAG_LEN]);
    out
}

pub fn open_frame(keys: &KavirKeys, raw: &[u8]) -> Option<KavirFrame> {
    if raw.len() < KAVIR_WIRE_OVERHEAD + MIN_SYMBOL {
        return None;
    }
    let (body, tag) = raw.split_at(raw.len() - TAG_LEN);
    let expected = hmac_sha256(&keys.mac, &[body]);
    if !ct_eq(tag, &expected[..TAG_LEN]) {
        return None;
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&body[..SALT_LEN]);
    let mask = hmac_sha256(&keys.hdr, &[&salt]);
    let mut h = [0u8; HDR_LEN];
    for i in 0..HDR_LEN {
        h[i] = body[SALT_LEN + i] ^ mask[i];
    }
    let is_repair = match h[0] {
        0 => false,
        1 => true,
        _ => return None,
    };
    let seq = u64::from_be_bytes([h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8]]);
    let window_len = h[9];
    let pulse_id = u32::from_be_bytes([h[10], h[11], h[12], h[13]]);
    let orig_len = u16::from_be_bytes([h[14], h[15]]);
    let enc = &body[SALT_LEN + HDR_LEN..];
    if enc.len() < MIN_SYMBOL
        || enc.len() > MAX_SYMBOL
        || window_len == 0
        || (window_len as usize) > KAVIR_MAX_WINDOW
    {
        return None;
    }
    if !is_repair && (orig_len as usize) > enc.len().saturating_sub(2) {
        return None;
    }
    let mut payload = enc.to_vec();
    xor_keystream(keys, &salt, seq, pulse_id, &mut payload);
    Some(KavirFrame {
        is_repair,
        seq,
        window_len,
        pulse_id,
        orig_len,
        payload,
    })
}

pub struct KavirEncoder {
    sym_len: usize,
    window_cap: usize,
    stride: usize,
    next_seq: u64,
    pulse_id: u32,
    window: VecDeque<(u64, Vec<u8>)>,
}

impl KavirEncoder {
    pub fn new(sym_len: usize, window_cap: usize, stride: usize) -> Result<Self> {
        if !(MIN_SYMBOL..=MAX_SYMBOL).contains(&sym_len) {
            bail!("kavir sym_len {sym_len} outside {MIN_SYMBOL}..={MAX_SYMBOL}");
        }
        Ok(Self {
            sym_len,
            window_cap: window_cap.clamp(4, KAVIR_MAX_WINDOW),
            stride: stride.max(1),
            next_seq: 0,
            pulse_id: 0,
            window: VecDeque::with_capacity(KAVIR_MAX_WINDOW),
        })
    }

    pub fn sym_len(&self) -> usize {
        self.sym_len
    }

    pub fn set_stride(&mut self, stride: usize) {
        self.stride = stride.max(1);
    }

    pub fn push_data(&mut self, data: &[u8]) -> Result<Vec<KavirFrame>> {
        if data.len() > self.sym_len.saturating_sub(2) {
            bail!(
                "kavir payload {} exceeds max {}",
                data.len(),
                self.sym_len.saturating_sub(2)
            );
        }
        let mut sym = vec![0u8; self.sym_len];
        sym[0..2].copy_from_slice(&(data.len() as u16).to_be_bytes());
        sym[2..2 + data.len()].copy_from_slice(data);

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.window.len() == self.window_cap {
            self.window.pop_front();
        }
        self.window.push_back((seq, sym.clone()));

        let mut out = Vec::with_capacity(2);
        out.push(KavirFrame {
            is_repair: false,
            seq,
            window_len: 1,
            pulse_id: 0,
            orig_len: data.len() as u16,
            payload: sym,
        });
        if (seq as usize + 1) % self.stride == 0 {
            out.push(self.emit_repair());
        }
        Ok(out)
    }

    pub fn emit_repair(&mut self) -> KavirFrame {
        let base_seq = self.window.front().map(|(s, _)| *s).unwrap_or(0);
        let w = self.window.len().max(1);
        let pid = self.pulse_id;
        self.pulse_id = self.pulse_id.wrapping_add(1);

        let mut mask = kavir_mask(base_seq, pid, w);
        let mut repair = vec![0u8; self.sym_len];
        while mask != 0 {
            let j = mask.trailing_zeros() as usize;
            if let Some((_, sym)) = self.window.get(j) {
                xor_fast(&mut repair, sym);
            }
            mask &= mask - 1;
        }
        KavirFrame {
            is_repair: true,
            seq: base_seq,
            window_len: w as u8,
            pulse_id: pid,
            orig_len: 0,
            payload: repair,
        }
    }
}

#[derive(Clone)]
struct PendingEq {
    unknowns: Vec<u64>,
    data: Vec<u8>,
}

pub struct KavirDecoder {
    sym_len: usize,
    solved: BTreeMap<u64, Vec<u8>>,
    pending: Vec<PendingEq>,
    max_history: usize,
    recovered_via_fec: u64,
}

impl KavirDecoder {
    pub fn new(sym_len: usize) -> Self {
        Self {
            sym_len,
            solved: BTreeMap::new(),
            pending: Vec::new(),
            max_history: KAVIR_MAX_WINDOW * 4,
            recovered_via_fec: 0,
        }
    }

    pub fn recovered_via_fec(&self) -> u64 {
        self.recovered_via_fec
    }

    fn unpack_symbol(sym: &[u8]) -> Option<Vec<u8>> {
        if sym.len() < 2 {
            return None;
        }
        let n = u16::from_be_bytes([sym[0], sym[1]]) as usize;
        if 2 + n > sym.len() {
            return None;
        }
        Some(sym[2..2 + n].to_vec())
    }

    pub fn push_frame(&mut self, frame: &KavirFrame) -> Result<Vec<(u64, Vec<u8>)>> {
        if frame.payload.len() != self.sym_len {
            bail!(
                "kavir symbol length {} != {}",
                frame.payload.len(),
                self.sym_len
            );
        }
        let mut newly_solved: Vec<(u64, Vec<u8>)> = Vec::new();
        if !frame.is_repair {
            if !self.solved.contains_key(&frame.seq) {
                self.solved.insert(frame.seq, frame.payload.clone());
                if let Some(u) = Self::unpack_symbol(&frame.payload) {
                    newly_solved.push((frame.seq, u));
                }
            }
        } else {
            let w = (frame.window_len as usize).clamp(1, KAVIR_MAX_WINDOW);
            let mut m = kavir_mask(frame.seq, frame.pulse_id, w);
            let mut unknowns = Vec::new();
            let mut data = frame.payload.clone();
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                let s = frame.seq.wrapping_add(bit as u64);
                if let Some(known) = self.solved.get(&s) {
                    xor_fast(&mut data, known);
                } else {
                    unknowns.push(s);
                }
                m &= m - 1;
            }
            if unknowns.len() == 1 {
                let s = unknowns[0];
                if !self.solved.contains_key(&s) {
                    self.solved.insert(s, data.clone());
                    self.recovered_via_fec = self.recovered_via_fec.saturating_add(1);
                    if let Some(u) = Self::unpack_symbol(&data) {
                        newly_solved.push((s, u));
                    }
                }
            } else if !unknowns.is_empty() {
                self.pending.push(PendingEq { unknowns, data });
            }
        }

        self.peel_pending(&mut newly_solved);
        if self.pending.len() >= 2 {
            self.gaussian_solve_pending(&mut newly_solved);
            if !newly_solved.is_empty() {
                self.peel_pending(&mut newly_solved);
            }
        }

        while self.solved.len() > self.max_history {
            if let Some(&oldest) = self.solved.keys().next() {
                self.solved.remove(&oldest);
                self.pending
                    .retain(|eq| eq.unknowns.iter().all(|&u| u > oldest));
            }
        }
        if self.pending.len() > KAVIR_MAX_WINDOW * 2 {
            let drop_n = self.pending.len() - KAVIR_MAX_WINDOW * 2;
            self.pending.drain(0..drop_n);
        }
        Ok(newly_solved)
    }

    fn peel_pending(&mut self, out: &mut Vec<(u64, Vec<u8>)>) {
        loop {
            let mut progress = false;
            let mut next = Vec::with_capacity(self.pending.len());
            for mut eq in self.pending.drain(..) {
                let mut rem = Vec::with_capacity(eq.unknowns.len());
                for s in eq.unknowns {
                    if let Some(known) = self.solved.get(&s) {
                        xor_fast(&mut eq.data, known);
                    } else {
                        rem.push(s);
                    }
                }
                if rem.is_empty() {
                    continue;
                }
                if rem.len() == 1 {
                    let s = rem[0];
                    if !self.solved.contains_key(&s) {
                        self.solved.insert(s, eq.data.clone());
                        self.recovered_via_fec = self.recovered_via_fec.saturating_add(1);
                        if let Some(u) = Self::unpack_symbol(&eq.data) {
                            out.push((s, u));
                        }
                        progress = true;
                    }
                } else {
                    eq.unknowns = rem;
                    next.push(eq);
                }
            }
            self.pending = next;
            if !progress {
                break;
            }
        }
    }

    fn gaussian_solve_pending(&mut self, out: &mut Vec<(u64, Vec<u8>)>) {
        let mut vars: Vec<u64> = Vec::new();
        for eq in &self.pending {
            for &u in &eq.unknowns {
                if !vars.contains(&u) {
                    vars.push(u);
                    if vars.len() > 64 {
                        return;
                    }
                }
            }
        }
        let nvars = vars.len();
        if nvars == 0 || self.pending.len() < nvars {
            return;
        }
        vars.sort_unstable();

        let mut pivots: Vec<Option<(u64, Vec<u8>)>> = vec![None; nvars];
        let mut rank = 0usize;
        for eq in &self.pending {
            let mut mask = 0u64;
            for &u in &eq.unknowns {
                if let Ok(idx) = vars.binary_search(&u) {
                    mask |= 1u64 << idx;
                }
            }
            let mut data = eq.data.clone();
            while mask != 0 {
                let p = mask.trailing_zeros() as usize;
                if let Some((pm, pd)) = &pivots[p] {
                    mask ^= *pm;
                    xor_fast(&mut data, pd);
                } else {
                    pivots[p] = Some((mask, data));
                    rank += 1;
                    break;
                }
            }
        }
        if rank < nvars {
            return;
        }

        let mut solved_local: Vec<Vec<u8>> = vec![Vec::new(); nvars];
        for p in (0..nvars).rev() {
            let Some((m, mut d)) = pivots[p].take() else {
                return;
            };
            let mut rest = m & !(1u64 << p);
            while rest != 0 {
                let j = rest.trailing_zeros() as usize;
                xor_fast(&mut d, &solved_local[j]);
                rest &= rest - 1;
            }
            solved_local[p] = d;
        }

        for (i, &seq) in vars.iter().enumerate() {
            if !self.solved.contains_key(&seq) {
                self.solved.insert(seq, solved_local[i].clone());
                self.recovered_via_fec = self.recovered_via_fec.saturating_add(1);
                if let Some(u) = Self::unpack_symbol(&solved_local[i]) {
                    out.push((seq, u));
                }
            }
        }
        self.pending.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kavir_wire_roundtrip_and_direction_separation() {
        let c2s = KavirKeys::derive(b"master-kavir-key", false);
        let s2c = KavirKeys::derive(b"master-kavir-key", true);
        let mut enc = KavirEncoder::new(128, 16, 2).unwrap();
        let frames = enc.push_data(b"hello-kavir-interactive").unwrap();
        let raw = seal_frame(&c2s, &frames[0]);
        assert!(open_frame(&s2c, &raw).is_none());
        let opened = open_frame(&c2s, &raw).expect("valid frame");
        assert_eq!(opened, frames[0]);
        let mut tampered = raw.clone();
        tampered[10] ^= 0x80;
        assert!(open_frame(&c2s, &tampered).is_none());
    }

    #[test]
    fn kavir_recovers_consecutive_burst_loss_zero_block_delay() {
        let mut enc = KavirEncoder::new(128, 24, 2).unwrap();
        let mut dec = KavirDecoder::new(128);
        let mut expected: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut got: BTreeMap<u64, Vec<u8>> = BTreeMap::new();

        for i in 0..20u64 {
            let msg = format!("interactive-ssh-pkt-{i:03}").into_bytes();
            expected.insert(i, msg.clone());
            let frames = enc.push_data(&msg).unwrap();
            for f in frames {
                if !f.is_repair && (5..=8).contains(&f.seq) {
                    continue;
                }
                for (s, data) in dec.push_frame(&f).unwrap() {
                    got.insert(s, data);
                }
            }
        }
        for _ in 0..3 {
            let r = enc.emit_repair();
            for (s, data) in dec.push_frame(&r).unwrap() {
                got.insert(s, data);
            }
        }
        assert_eq!(got, expected);
        assert!(dec.recovered_via_fec() >= 4);
    }
}
