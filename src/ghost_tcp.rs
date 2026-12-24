//! Ghost-TCP (v0.36): Post-handshake calibrated TCP desync without dying on strict conntrack.
//!
//!   1. Establish a 100% legitimate 3-way OS TCP handshake (`ESTABLISHED` in firewall conntrack).
//!   2. Calibrate hop distance to the DPI box (`H_DPI`) per destination range via ascending-TTL probes.
//!   3. ONLY after `handshake_established == true`, emit calibrated decoy segments (`TTL = H_DPI`
//!      or intentionally corrupted TCP checksum ignored by fast DPI but dropped by Exit OS).
//!   4. Safe userspace fallback when `CAP_NET_RAW` is unavailable.

use std::collections::HashMap;
use std::net::Ipv4Addr;

pub const DEFAULT_HOP_ESTIMATE: u8 = 5;
pub const MIN_HOP_DISTANCE: u8 = 1;
pub const MAX_HOP_DISTANCE: u8 = 24;
const MAX_RANGES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DesyncMode {
    Off,
    LowTtlDecoy,
    BadChecksumDecoy,
    SplitWindowDecoy,
}

impl DesyncMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::LowTtlDecoy => "low_ttl",
            Self::BadChecksumDecoy => "bad_cksum",
            Self::SplitWindowDecoy => "split_win",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "low_ttl" => Self::LowTtlDecoy,
            "bad_cksum" => Self::BadChecksumDecoy,
            "split_win" => Self::SplitWindowDecoy,
            _ => Self::Off,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HopSample {
    pub h_dpi: u8,
    pub confidence: u8,
    pub mode: DesyncMode,
    pub last_updated: u64,
}

#[derive(Clone, Debug, Default)]
pub struct DpiHopCalibrator {
    ranges: HashMap<String, HopSample>,
}

impl DpiHopCalibrator {
    pub fn new() -> Self {
        Self {
            ranges: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn record_probe(
        &mut self,
        range: &str,
        first_rst_ttl: u8,
        exit_hops: u8,
        now: u64,
    ) -> Option<u8> {
        let h = first_rst_ttl.clamp(MIN_HOP_DISTANCE, MAX_HOP_DISTANCE);
        if exit_hops > 0 && h >= exit_hops {
            self.upsert(range, h, DesyncMode::BadChecksumDecoy, now);
            return Some(h);
        }
        self.upsert(range, h, DesyncMode::LowTtlDecoy, now);
        Some(h)
    }

    fn upsert(&mut self, range: &str, h: u8, mode: DesyncMode, now: u64) {
        if self.ranges.len() >= MAX_RANGES && !self.ranges.contains_key(range) {
            if let Some(oldest) = self
                .ranges
                .iter()
                .min_by_key(|(_, v)| v.last_updated)
                .map(|(k, _)| k.clone())
            {
                self.ranges.remove(&oldest);
            }
        }
        let e = self.ranges.entry(range.to_string()).or_insert(HopSample {
            h_dpi: h,
            confidence: 0,
            mode,
            last_updated: now,
        });
        if e.confidence == 0 {
            e.h_dpi = h;
        } else {
            e.h_dpi =
                (((e.h_dpi as u16) * 2 + (h as u16)) / 3).clamp(1, MAX_HOP_DISTANCE as u16) as u8;
        }
        e.confidence = e.confidence.saturating_add(1).min(100);
        e.mode = mode;
        e.last_updated = now;
    }

    pub fn get(&self, range: &str) -> Option<&HopSample> {
        self.ranges.get(range)
    }

    pub fn plan_for(
        &self,
        range: &str,
        handshake_established: bool,
        has_cap_net_raw: bool,
    ) -> Option<GhostPlan> {
        if !handshake_established {
            return None;
        }
        let (h_dpi, mode) = match self.ranges.get(range) {
            Some(s) => (s.h_dpi, s.mode),
            None => (DEFAULT_HOP_ESTIMATE, DesyncMode::LowTtlDecoy),
        };
        let effective_mode = if !has_cap_net_raw && mode == DesyncMode::BadChecksumDecoy {
            DesyncMode::LowTtlDecoy
        } else {
            mode
        };
        Some(GhostPlan {
            decoy_ttl: h_dpi,
            real_ttl: 64,
            mode: effective_mode,
            corrupt_checksum: effective_mode == DesyncMode::BadChecksumDecoy && has_cap_net_raw,
            first_n_records: 3,
        })
    }

    pub fn status(&self) -> String {
        if self.ranges.is_empty() {
            return "ghost-tcp: uncalibrated (0 ranges; default H_DPI=5)".to_string();
        }
        let mut keys: Vec<&String> = self.ranges.keys().collect();
        keys.sort();
        let mut o = format!("ghost-tcp: {} calibrated range(s)\n", self.ranges.len());
        for k in keys.into_iter().take(6) {
            let s = &self.ranges[k];
            o.push_str(&format!(
                "  {:<18} H_DPI={:<2} mode={:<10} conf={}\n",
                k,
                s.h_dpi,
                s.mode.as_str(),
                s.confidence
            ));
        }
        o
    }

    pub fn to_text(&self) -> String {
        let mut keys: Vec<&String> = self.ranges.keys().collect();
        keys.sort();
        let mut o = String::from("ghost|v1\n");
        for k in keys {
            let s = &self.ranges[k];
            o.push_str(&format!(
                "hop|{}|{}|{}|{}|{}\n",
                k,
                s.h_dpi,
                s.confidence,
                s.mode.as_str(),
                s.last_updated
            ));
        }
        o
    }

    pub fn from_text(text: &str) -> Self {
        let mut c = Self::new();
        for line in text.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() == 6 && p[0] == "hop" {
                if let (Ok(h), Ok(conf), Ok(ts)) =
                    (p[2].parse::<u8>(), p[3].parse::<u8>(), p[5].parse::<u64>())
                {
                    c.ranges.insert(
                        p[1].to_string(),
                        HopSample {
                            h_dpi: h.clamp(MIN_HOP_DISTANCE, MAX_HOP_DISTANCE),
                            confidence: conf.min(100),
                            mode: DesyncMode::parse(p[4]),
                            last_updated: ts,
                        },
                    );
                }
            }
        }
        c
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GhostPlan {
    pub decoy_ttl: u8,
    pub real_ttl: u8,
    pub mode: DesyncMode,
    pub corrupt_checksum: bool,
    pub first_n_records: u8,
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn tcp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + tcp_segment.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.push(0);
    buf.push(6);
    buf.extend_from_slice(&(tcp_segment.len() as u16).to_be_bytes());
    buf.extend_from_slice(tcp_segment);
    internet_checksum(&buf)
}

pub fn craft_ipv4_tcp_decoy(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    plan: &GhostPlan,
    decoy_payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20 + decoy_payload.len();
    let total_len = (20 + tcp_len) as u16;

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&(seq as u16).to_be_bytes());
    ip[6] = 0x40;
    ip[8] = plan.decoy_ttl.max(1);
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let ip_cksum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    let mut tcp = Vec::with_capacity(tcp_len);
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50);
    tcp.push(0x18);
    tcp.extend_from_slice(&65535u16.to_be_bytes());
    tcp.extend_from_slice(&[0u8, 0u8]);
    tcp.extend_from_slice(&[0u8, 0u8]);
    tcp.extend_from_slice(decoy_payload);

    let mut tcp_cksum = tcp_ipv4_checksum(src_ip, dst_ip, &tcp);
    if plan.corrupt_checksum {
        tcp_cksum ^= 0xDEAD;
    }
    tcp[16..18].copy_from_slice(&tcp_cksum.to_be_bytes());

    let mut pkt = Vec::with_capacity(20 + tcp.len());
    pkt.extend_from_slice(&ip);
    pkt.extend_from_slice(&tcp);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_desync_before_handshake_established() {
        let mut cal = DpiHopCalibrator::new();
        cal.record_probe("203.0.0.0/16", 4, 14, 1000);
        assert!(cal.plan_for("203.0.0.0/16", false, true).is_none());
        let p = cal.plan_for("203.0.0.0/16", true, true).unwrap();
        assert_eq!(p.decoy_ttl, 4);
        assert_eq!(p.mode, DesyncMode::LowTtlDecoy);
        assert!(!p.corrupt_checksum);
    }

    #[test]
    fn switches_to_bad_checksum_when_dpi_at_exit_hop() {
        let mut cal = DpiHopCalibrator::new();
        cal.record_probe("198.51.0.0/16", 12, 12, 1000);
        let p = cal.plan_for("198.51.0.0/16", true, true).unwrap();
        assert_eq!(p.mode, DesyncMode::BadChecksumDecoy);
        assert!(p.corrupt_checksum);
        let p_noroot = cal.plan_for("198.51.0.0/16", true, false).unwrap();
        assert!(!p_noroot.corrupt_checksum);
    }

    #[test]
    fn crafted_decoy_checksum_valid_vs_corrupt() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let dst = Ipv4Addr::new(198, 51, 100, 9);
        let good_plan = GhostPlan {
            decoy_ttl: 4,
            real_ttl: 64,
            mode: DesyncMode::LowTtlDecoy,
            corrupt_checksum: false,
            first_n_records: 3,
        };
        let pkt_ok =
            craft_ipv4_tcp_decoy(src, 44321, dst, 443, 100, 200, &good_plan, b"decoy-hello");
        assert_eq!(pkt_ok[8], 4);
        assert_eq!(internet_checksum(&pkt_ok[..20]), 0);
        assert_eq!(tcp_ipv4_checksum(src, dst, &pkt_ok[20..]), 0);

        let bad_plan = GhostPlan {
            corrupt_checksum: true,
            mode: DesyncMode::BadChecksumDecoy,
            ..good_plan
        };
        let pkt_bad =
            craft_ipv4_tcp_decoy(src, 44321, dst, 443, 100, 200, &bad_plan, b"decoy-hello");
        assert_ne!(tcp_ipv4_checksum(src, dst, &pkt_bad[20..]), 0);
    }

    #[test]
    fn calibrator_text_roundtrip() {
        let mut cal = DpiHopCalibrator::new();
        cal.record_probe("192.0.2.0/24", 6, 15, 5000);
        let back = DpiHopCalibrator::from_text(&cal.to_text());
        assert_eq!(back.get("192.0.2.0/24").unwrap().h_dpi, 6);
    }
}
