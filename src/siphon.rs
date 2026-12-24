//! Siphon (شکارچی نشتی زیرساختی + DNS Resolver Striping با Fountain, v0.36).
//!
//! Stripes rateless `crate::fountain` symbols across 20–50 domestic recursive DNS resolvers
//! (EDNS0 + TXT/AAAA/HTTPS Type 65) at 1–2 qps per resolver with automatic quarantine of dead
//! resolvers, surviving blackouts even when half the resolvers die mid-transfer.

use crate::fountain::{Ack, Receiver, Sender};

pub const MAX_RESOLVERS: usize = 64;
pub const DEFAULT_MAX_QPS: u32 = 2;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_HTTPS: u16 = 65;
pub const DNS_TYPE_OPT: u16 = 41;
const QUARANTINE_BASE_MS: u64 = 15_000;
const QUARANTINE_MAX_MS: u64 = 300_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum DnsRecordKind {
    Txt = DNS_TYPE_TXT,
    Aaaa = DNS_TYPE_AAAA,
    Https = DNS_TYPE_HTTPS,
}

impl DnsRecordKind {
    pub fn qtype(self) -> u16 {
        self as u16
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Txt => "TXT",
            Self::Aaaa => "AAAA",
            Self::Https => "HTTPS",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "AAAA" => Self::Aaaa,
            "HTTPS" => Self::Https,
            _ => Self::Txt,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResolverNode {
    pub addr: String,
    pub max_qps: u32,
    pub rkind: DnsRecordKind,
    pub leak_verified: bool,
    pub ok_count: u64,
    pub fail_count: u64,
    pub loss_ewma: f64,
    pub window_start_ms: u64,
    pub window_sent: u32,
    pub strikes: u32,
    pub quarantined_until_ms: u64,
}

impl ResolverNode {
    pub fn new(addr: &str, max_qps: u32, rkind: DnsRecordKind) -> Self {
        Self {
            addr: addr.to_string(),
            max_qps: max_qps.clamp(1, 10),
            rkind,
            leak_verified: false,
            ok_count: 0,
            fail_count: 0,
            loss_ewma: 0.0,
            window_start_ms: 0,
            window_sent: 0,
            strikes: 0,
            quarantined_until_ms: 0,
        }
    }

    pub fn is_quarantined(&self, now_ms: u64) -> bool {
        now_ms < self.quarantined_until_ms
    }

    pub fn can_send(&mut self, now_ms: u64) -> bool {
        if self.is_quarantined(now_ms) {
            return false;
        }
        if now_ms.saturating_sub(self.window_start_ms) >= 1000 {
            self.window_start_ms = now_ms;
            self.window_sent = 0;
        }
        self.window_sent < self.max_qps
    }

    pub fn mark_sent(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.window_start_ms) >= 1000 {
            self.window_start_ms = now_ms;
            self.window_sent = 0;
        }
        self.window_sent = self.window_sent.saturating_add(1);
    }

    pub fn observe(&mut self, ok: bool, now_ms: u64) {
        let sample = if ok { 0.0 } else { 1.0 };
        self.loss_ewma = self.loss_ewma * 0.75 + sample * 0.25;
        if ok {
            self.ok_count = self.ok_count.saturating_add(1);
            self.leak_verified = true;
            self.strikes = 0;
            self.quarantined_until_ms = 0;
        } else {
            self.fail_count = self.fail_count.saturating_add(1);
            self.strikes = self.strikes.saturating_add(1);
            if self.strikes >= 3 {
                let shift = (self.strikes - 3).min(5);
                let dur = (QUARANTINE_BASE_MS << shift).min(QUARANTINE_MAX_MS);
                self.quarantined_until_ms = now_ms.saturating_add(dur);
            }
        }
    }
}

const B32_ALPHA: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8 + 4) / 5);
    let mut bits: u32 = 0;
    let mut bit_count: u8 = 0;
    for &b in data {
        bits = (bits << 8) | (b as u32);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            let idx = ((bits >> bit_count) & 0x1F) as usize;
            out.push(B32_ALPHA[idx] as char);
        }
    }
    if bit_count > 0 {
        let idx = ((bits << (5 - bit_count)) & 0x1F) as usize;
        out.push(B32_ALPHA[idx] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((s.len() * 5) / 8);
    let mut bits: u32 = 0;
    let mut bit_count: u8 = 0;
    for ch in s.bytes() {
        let c = ch.to_ascii_lowercase();
        let val = match c {
            b'a'..=b'z' => (c - b'a') as u32,
            b'2'..=b'7' => (c - b'2' + 26) as u32,
            b'.' | b'-' => continue,
            _ => return None,
        };
        bits = (bits << 5) | val;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xFF) as u8);
        }
    }
    Some(out)
}

pub fn build_siphon_dns_query(
    tx_id: u16,
    zone: &str,
    rkind: DnsRecordKind,
    symbol_pkt: &[u8],
) -> Option<Vec<u8>> {
    let b32 = base32_encode(symbol_pkt);
    let mut qname_bytes = Vec::with_capacity(b32.len() + zone.len() + 16);
    for chunk in b32.as_bytes().chunks(58) {
        qname_bytes.push(chunk.len() as u8);
        qname_bytes.extend_from_slice(chunk);
    }
    for label in zone.trim_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        qname_bytes.push(label.len() as u8);
        qname_bytes.extend_from_slice(label.as_bytes());
    }
    qname_bytes.push(0);
    if qname_bytes.len() > 255 {
        return None;
    }

    let mut pkt = Vec::with_capacity(12 + qname_bytes.len() + 4 + 11);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&qname_bytes);
    pkt.extend_from_slice(&rkind.qtype().to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.push(0);
    pkt.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    pkt.extend_from_slice(&1232u16.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    Some(pkt)
}

pub fn parse_siphon_dns_query(pkt: &[u8], zone: &str) -> Option<(u16, DnsRecordKind, Vec<u8>)> {
    if pkt.len() < 17 {
        return None;
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let mut off = 12usize;
    let mut labels: Vec<String> = Vec::new();
    while off < pkt.len() {
        let l = pkt[off] as usize;
        off += 1;
        if l == 0 {
            break;
        }
        if l > 63 || off + l > pkt.len() {
            return None;
        }
        let s = std::str::from_utf8(&pkt[off..off + l]).ok()?;
        labels.push(s.to_string());
        off += l;
    }
    if off + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let rkind = match qtype {
        DNS_TYPE_TXT => DnsRecordKind::Txt,
        DNS_TYPE_AAAA => DnsRecordKind::Aaaa,
        DNS_TYPE_HTTPS => DnsRecordKind::Https,
        _ => return None,
    };
    let zone_labels: Vec<&str> = zone
        .trim_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .collect();
    if labels.len() <= zone_labels.len() {
        return None;
    }
    let payload_labels = &labels[..labels.len() - zone_labels.len()];
    let joined = payload_labels.concat();
    let raw = base32_decode(&joined)?;
    Some((tx_id, rkind, raw))
}

#[derive(Clone, Debug)]
pub struct SiphonStriper {
    pub zone: String,
    resolvers: Vec<ResolverNode>,
    cursor: usize,
    next_tx_id: u16,
    pub total_dispatched: u64,
}

impl SiphonStriper {
    pub fn new(zone: &str) -> Self {
        Self {
            zone: zone.to_string(),
            resolvers: Vec::new(),
            cursor: 0,
            next_tx_id: 1,
            total_dispatched: 0,
        }
    }

    pub fn add_resolver(&mut self, addr: &str, max_qps: u32, rkind: DnsRecordKind) -> bool {
        if self.resolvers.len() >= MAX_RESOLVERS || self.resolvers.iter().any(|r| r.addr == addr) {
            return false;
        }
        self.resolvers.push(ResolverNode::new(addr, max_qps, rkind));
        true
    }

    pub fn resolver_count(&self) -> usize {
        self.resolvers.len()
    }

    pub fn live_resolver_count(&self, now_ms: u64) -> usize {
        self.resolvers
            .iter()
            .filter(|r| !r.is_quarantined(now_ms))
            .count()
    }

    pub fn verified_leak_count(&self) -> usize {
        self.resolvers.iter().filter(|r| r.leak_verified).count()
    }

    pub fn observe_resolver(&mut self, idx: usize, ok: bool, now_ms: u64) {
        if let Some(r) = self.resolvers.get_mut(idx) {
            r.observe(ok, now_ms);
        }
    }

    pub fn pick_resolver(&mut self, now_ms: u64) -> Option<usize> {
        let n = self.resolvers.len();
        if n == 0 {
            return None;
        }
        let mut best: Option<(usize, f64)> = None;
        for step in 0..n {
            let idx = (self.cursor + step) % n;
            if self.resolvers[idx].can_send(now_ms) {
                let score = self.resolvers[idx].loss_ewma;
                if best.map_or(true, |(_, bs)| score < bs) {
                    best = Some((idx, score));
                }
                if score <= 0.1 {
                    break;
                }
            }
        }
        if let Some((idx, _)) = best {
            self.cursor = (idx + 1) % n;
            self.resolvers[idx].mark_sent(now_ms);
            return Some(idx);
        }
        None
    }

    pub fn stripe_fountain(
        &mut self,
        sender: &mut Sender,
        now_ms: u64,
    ) -> Vec<(usize, String, Vec<u8>)> {
        let mut out = Vec::new();
        let symbols = sender.poll(now_ms);
        for sym in symbols {
            let Some(idx) = self.pick_resolver(now_ms) else {
                break;
            };
            let tx_id = self.next_tx_id;
            self.next_tx_id = self.next_tx_id.wrapping_add(1).max(1);
            let rkind = self.resolvers[idx].rkind;
            let addr = self.resolvers[idx].addr.clone();
            if let Some(dns_pkt) = build_siphon_dns_query(tx_id, &self.zone, rkind, &sym) {
                self.total_dispatched = self.total_dispatched.saturating_add(1);
                out.push((idx, addr, dns_pkt));
            }
        }
        out
    }

    pub fn receive_dns_query(
        zone: &str,
        dns_pkt: &[u8],
        receiver: &mut Receiver,
    ) -> Option<(u16, Vec<u8>, Option<Ack>)> {
        let (tx_id, _kind, sym) = parse_siphon_dns_query(dns_pkt, zone)?;
        let decoded = receiver.on_packet(&sym);
        let ack = if receiver.ack_pending() {
            Some(receiver.make_ack())
        } else {
            None
        };
        Some((tx_id, decoded, ack))
    }

    pub fn status(&self, now_ms: u64) -> String {
        format!(
            "siphon: zone={} resolvers={}/{} live ({} leak-verified), dispatched={}",
            self.zone,
            self.live_resolver_count(now_ms),
            self.resolvers.len(),
            self.verified_leak_count(),
            self.total_dispatched
        )
    }

    pub fn to_text(&self) -> String {
        let mut o = format!("siphon|v1|{}\n", self.zone);
        for r in &self.resolvers {
            o.push_str(&format!(
                "res|{}|{}|{}|{}|{}\n",
                r.addr,
                r.max_qps,
                r.rkind.as_str(),
                if r.leak_verified { 1 } else { 0 },
                (r.loss_ewma * 1000.0).round() as u32
            ));
        }
        o
    }

    pub fn from_text(s: &str) -> Self {
        let mut st = Self::new("s.peyvand.invalid");
        for line in s.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() == 3 && p[0] == "siphon" && !p[2].is_empty() {
                st.zone = p[2].to_string();
            } else if p.len() == 6 && p[0] == "res" {
                let qps = p[2].parse::<u32>().unwrap_or(DEFAULT_MAX_QPS);
                let kind = DnsRecordKind::parse(p[3]);
                if st.add_resolver(p[1], qps, kind) {
                    if let Some(last) = st.resolvers.last_mut() {
                        last.leak_verified = p[4] == "1";
                        last.loss_ewma =
                            (p[5].parse::<u32>().unwrap_or(0).min(1000) as f64) / 1000.0;
                    }
                }
            }
        }
        st
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_and_dns_edns0_roundtrip() {
        let sym = b"fountain-symbol-bytes-0123456789abcdef";
        let q = build_siphon_dns_query(0x1234, "d.ex.io", DnsRecordKind::Https, sym).unwrap();
        let (id, kind, back) = parse_siphon_dns_query(&q, "d.ex.io").unwrap();
        assert_eq!(id, 0x1234);
        assert_eq!(kind, DnsRecordKind::Https);
        assert_eq!(back, sym);
    }

    #[test]
    fn resolver_striping_completes_fountain_transfer_when_half_resolvers_die() {
        let mut striper = SiphonStriper::new("s.ex.io");
        for i in 0..24 {
            let kind = match i % 3 {
                0 => DnsRecordKind::Txt,
                1 => DnsRecordKind::Aaaa,
                _ => DnsRecordKind::Https,
            };
            striper.add_resolver(&format!("10.20.0.{}:53", i + 1), 2, kind);
        }
        let mut sender = Sender::new(64, 8, 8, 120);
        let mut receiver = Receiver::new();
        let payload: Vec<u8> = (0..4096u32).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
        sender.push_data(&payload);

        let mut received = Vec::new();
        let mut now_ms = 1_000u64;
        for _round in 0..160 {
            let batch = striper.stripe_fountain(&mut sender, now_ms);
            for (idx, _addr, dns_pkt) in batch {
                if idx % 2 == 0 {
                    striper.observe_resolver(idx, false, now_ms);
                    continue;
                }
                striper.observe_resolver(idx, true, now_ms);
                if let Some((_id, chunk, maybe_ack)) =
                    SiphonStriper::receive_dns_query("s.ex.io", &dns_pkt, &mut receiver)
                {
                    received.extend_from_slice(&chunk);
                    if let Some(ack) = maybe_ack {
                        sender.on_ack(&ack);
                    }
                }
            }
            if received.len() >= payload.len() {
                break;
            }
            now_ms += 250;
        }
        assert_eq!(received, payload);
        assert!(striper.live_resolver_count(now_ms) < 24);
        assert!(striper.verified_leak_count() >= 10);

        let back = SiphonStriper::from_text(&striper.to_text());
        assert_eq!(back.resolver_count(), 24);
    }
}
