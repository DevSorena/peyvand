//! Entropy-Guard / Cloak-Check (v0.39): lints the first flight of a carrier against the
//! "fully encrypted traffic" heuristic.
//!
//! A tunnel whose very first payload is uniformly random bytes with no recognisable protocol
//! header is itself a signature: DPI boxes can flag "high-entropy first packet, no known
//! protocol" without understanding anything. Published measurements of the Great Firewall
//! (Wu et al., USENIX Security 2023) describe the heuristic: a connection is *not* flagged
//! when its first data packet satisfies any of these exemptions:
//!   1. the average popcount (set bits per byte) is <= 3.4 or >= 4.6 (random data sits near 4.0),
//!   2. its first 6 bytes are printable ASCII,
//!   3. more than 50 % of its bytes are printable ASCII,
//!   4. it contains a run of more than 20 contiguous printable ASCII bytes,
//!   5. it matches a known protocol fingerprint (TLS ClientHello, HTTP request, SSH banner).
//! Other censors (including the ones this project is built for) use different, unpublished
//! rules, so this is a *lint*, not a guarantee: `Exempt` means "this particular, publicly
//! documented heuristic would let it pass", nothing more.
//!
//! To leave a margin around the thresholds an exemption only counts as *strong* when it holds
//! with room to spare (popcount <= 3.2 or >= 4.8, prefix >= 8 bytes, printable >= 55 %, a run of
//! >= 24 bytes, or a protocol match). Holding only at the exact threshold gives `Marginal`.
//!
//! `cover_prefix` derives a printable-ASCII prefix from a shared secret. Carrier authors can
//! use it to see how much prefix a design needs; it is not wired into any carrier (adding a
//! prefix changes the wire format and needs both ends).

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const MAX_COVER_PREFIX: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// At least one strong exemption holds.
    Exempt,
    /// Exemptions hold only at the threshold itself.
    Marginal,
    /// No exemption holds: looks like fully encrypted traffic.
    Suspicious,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Exempt => "exempt",
            Verdict::Marginal => "marginal",
            Verdict::Suspicious => "suspicious",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Report {
    pub len: usize,
    pub avg_popcount: f64,
    pub printable_ratio: f64,
    pub prefix_printable: usize,
    pub longest_run: usize,
    pub shannon_bits: f64,
    pub protocol: Option<&'static str>,
    /// Names of the exemptions that hold (strong or not).
    pub exemptions: Vec<&'static str>,
    pub verdict: Verdict,
}

impl Report {
    pub fn explain(&self) -> String {
        let ex = if self.exemptions.is_empty() {
            "none".to_string()
        } else {
            self.exemptions.join(",")
        };
        format!(
            "entropy-guard: verdict={} len={} popcount={:.2} printable={:.0}% prefix={} run={} shannon={:.2}b/B protocol={} exemptions={}",
            self.verdict.as_str(),
            self.len,
            self.avg_popcount,
            self.printable_ratio * 100.0,
            self.prefix_printable,
            self.longest_run,
            self.shannon_bits,
            self.protocol.unwrap_or("-"),
            ex
        )
    }
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

/// Recognises the protocol fingerprints the heuristic treats as known.
pub fn protocol_of(p: &[u8]) -> Option<&'static str> {
    if p.len() >= 6 && p[0] == 0x16 && p[1] == 0x03 && p[2] <= 0x04 && p[5] == 0x01 {
        return Some("tls-client-hello");
    }
    // HTTP/2 client connection preface (RFC 7540 §3.5): `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`.
    if p.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        return Some("http2");
    }
    const HTTP: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"CONNECT ",
        b"OPTIONS ",
        b"DELETE ",
        b"PATCH ",
    ];
    for m in HTTP.iter() {
        if p.starts_with(m) {
            return Some("http");
        }
    }
    if p.starts_with(b"SSH-") {
        return Some("ssh");
    }
    None
}

fn shannon_bits_per_byte(p: &[u8]) -> f64 {
    if p.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in p {
        counts[b as usize] += 1;
    }
    let n = p.len() as f64;
    let mut h = 0.0f64;
    for &c in counts.iter() {
        if c > 0 {
            let q = c as f64 / n;
            h -= q * q.log2();
        }
    }
    h
}

/// Judge the first data packet of a connection.
pub fn analyze(p: &[u8]) -> Report {
    if p.is_empty() {
        return Report {
            len: 0,
            avg_popcount: 0.0,
            printable_ratio: 0.0,
            prefix_printable: 0,
            longest_run: 0,
            shannon_bits: 0.0,
            protocol: None,
            exemptions: Vec::new(),
            verdict: Verdict::Exempt,
        };
    }
    let n = p.len();
    let ones: u64 = p.iter().map(|b| b.count_ones() as u64).sum();
    let avg_popcount = ones as f64 / n as f64;
    let printable_count = p.iter().filter(|&&b| printable(b)).count();
    let printable_ratio = printable_count as f64 / n as f64;
    let prefix_printable = p.iter().take_while(|&&b| printable(b)).count();
    let mut longest_run = 0usize;
    let mut run = 0usize;
    for &b in p {
        if printable(b) {
            run += 1;
            longest_run = longest_run.max(run);
        } else {
            run = 0;
        }
    }
    let protocol = protocol_of(p);

    let mut exemptions: Vec<&'static str> = Vec::new();
    let mut strong = false;
    if avg_popcount <= 3.4 {
        exemptions.push("popcount-low");
        strong |= avg_popcount <= 3.2;
    }
    if avg_popcount >= 4.6 {
        exemptions.push("popcount-high");
        strong |= avg_popcount >= 4.8;
    }
    if prefix_printable >= 6 {
        exemptions.push("printable-prefix");
        strong |= prefix_printable >= 8;
    }
    if printable_ratio > 0.5 {
        exemptions.push("printable-majority");
        strong |= printable_ratio >= 0.55;
    }
    if longest_run > 20 {
        exemptions.push("printable-run");
        strong |= longest_run >= 24;
    }
    if protocol.is_some() {
        exemptions.push("known-protocol");
        strong = true;
    }
    let verdict = if strong {
        Verdict::Exempt
    } else if !exemptions.is_empty() {
        Verdict::Marginal
    } else {
        Verdict::Suspicious
    };
    Report {
        len: n,
        avg_popcount,
        printable_ratio,
        prefix_printable,
        longest_run,
        shannon_bits: shannon_bits_per_byte(p),
        protocol,
        exemptions,
        verdict,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Audit {
    pub total: usize,
    pub exempt: usize,
    pub marginal: usize,
    pub suspicious: usize,
}

impl Audit {
    /// Share (0..1) of the audited flights that would be flagged.
    pub fn suspicious_share(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.suspicious as f64 / self.total as f64
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "entropy-audit: flights={} exempt={} marginal={} suspicious={} ({:.0}% would be flagged)",
            self.total,
            self.exempt,
            self.marginal,
            self.suspicious,
            self.suspicious_share() * 100.0
        )
    }
}

/// Audit many first flights (for example one per carrier, or many handshakes of one carrier).
pub fn audit(flights: &[Vec<u8>]) -> Audit {
    let mut a = Audit::default();
    for f in flights {
        a.total += 1;
        match analyze(f).verdict {
            Verdict::Exempt => a.exempt += 1,
            Verdict::Marginal => a.marginal += 1,
            Verdict::Suspicious => a.suspicious += 1,
        }
    }
    a
}

/// `n` printable ASCII bytes (0x20..=0x7e) derived from `secret`; the same secret and `salt`
/// always give the same prefix, so both ends of a tunnel could agree on it without signalling.
/// `n` is capped at `MAX_COVER_PREFIX`.
pub fn cover_prefix(secret: &[u8], salt: u64, n: usize) -> Vec<u8> {
    let want = n.min(MAX_COVER_PREFIX);
    let mut out: Vec<u8> = Vec::with_capacity(want);
    let mut block = 0u32;
    while out.len() < want {
        let mut mac = match <HmacSha256 as Mac>::new_from_slice(secret) {
            Ok(m) => m,
            Err(_) => return out,
        };
        mac.update(b"peyvand-cover-prefix-v1");
        mac.update(&salt.to_be_bytes());
        mac.update(&block.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        for &b in digest.iter() {
            if out.len() < want {
                out.push(0x20 + b % 95);
            }
        }
        block += 1;
    }
    out
}

/// `cover_prefix` followed by `payload`.
pub fn with_cover_prefix(secret: &[u8], salt: u64, prefix_len: usize, payload: &[u8]) -> Vec<u8> {
    let mut v = cover_prefix(secret, salt, prefix_len);
    v.extend_from_slice(payload);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic pseudo-random bytes (xorshift64*), good enough to look uniformly random.
    fn noise(len: usize, mut seed: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(len);
        for _ in 0..len {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            v.push((seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8);
        }
        v
    }

    #[test]
    fn random_first_flight_is_suspicious() {
        for seed in [1u64, 7, 99, 12345] {
            let r = analyze(&noise(900, seed));
            assert_eq!(
                r.verdict,
                Verdict::Suspicious,
                "seed {seed}: {}",
                r.explain()
            );
            assert!(r.shannon_bits > 7.0);
            assert!((r.avg_popcount - 4.0).abs() < 0.3);
        }
    }

    #[test]
    fn known_protocols_are_exempt() {
        let tls = [
            0x16u8, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
        ];
        let r = analyze(&tls);
        assert_eq!(r.protocol, Some("tls-client-hello"));
        assert_eq!(r.verdict, Verdict::Exempt);
        assert_eq!(
            analyze(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n").protocol,
            Some("http")
        );
        assert_eq!(analyze(b"SSH-2.0-OpenSSH_9.6\r\n").protocol, Some("ssh"));
    }

    #[test]
    fn printable_prefix_makes_a_random_flight_exempt() {
        let payload = noise(900, 42);
        let secret = [7u8; 32];
        let flight = with_cover_prefix(&secret, 1, 8, &payload);
        let r = analyze(&flight);
        assert!(r.prefix_printable >= 8);
        assert_eq!(r.verdict, Verdict::Exempt, "{}", r.explain());
        // only 6 bytes: the rule holds at its threshold, not with margin
        let weak = with_cover_prefix(&secret, 1, 6, &noise(900, 43));
        let w = analyze(&weak);
        assert!(w.exemptions.contains(&"printable-prefix"));
        assert!(w.verdict == Verdict::Marginal || w.verdict == Verdict::Exempt);
    }

    #[test]
    fn low_and_high_popcount_are_exempt() {
        assert_eq!(analyze(&vec![0x00u8; 64]).verdict, Verdict::Exempt);
        assert_eq!(analyze(&vec![0xffu8; 64]).verdict, Verdict::Exempt);
        assert!(analyze(&vec![0xffu8; 64])
            .exemptions
            .contains(&"popcount-high"));
    }

    #[test]
    fn long_printable_run_is_detected() {
        let mut v = noise(200, 5);
        for i in 100..130 {
            v[i] = b'a' + (i % 26) as u8;
        }
        let r = analyze(&v);
        assert!(r.longest_run >= 30);
        assert!(r.exemptions.contains(&"printable-run"));
        assert_eq!(r.verdict, Verdict::Exempt);
    }

    #[test]
    fn empty_input_is_not_flagged() {
        let r = analyze(&[]);
        assert_eq!(r.len, 0);
        assert_eq!(r.verdict, Verdict::Exempt);
        assert_eq!(audit(&[]).suspicious_share(), 0.0);
    }

    #[test]
    fn cover_prefix_is_deterministic_printable_and_capped() {
        let a = cover_prefix(b"k", 9, 40);
        let b = cover_prefix(b"k", 9, 40);
        let c = cover_prefix(b"k", 10, 40);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 40);
        assert!(a.iter().all(|&x| (0x20..=0x7e).contains(&x)));
        assert_eq!(cover_prefix(b"k", 1, 100_000).len(), MAX_COVER_PREFIX);
        assert!(cover_prefix(b"k", 1, 0).is_empty());
    }

    #[test]
    fn audit_counts_each_verdict() {
        let flights = vec![
            noise(500, 1),
            noise(500, 2),
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            with_cover_prefix(&[1u8; 16], 0, 12, &noise(500, 3)),
        ];
        let a = audit(&flights);
        assert_eq!(a.total, 4);
        assert_eq!(a.suspicious, 2);
        assert_eq!(a.exempt, 2);
        assert!((a.suspicious_share() - 0.5).abs() < 1e-9);
        assert!(a.summary().contains("flights=4"));
    }
}
