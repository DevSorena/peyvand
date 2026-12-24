//! Path diagnostics that did not exist before v0.49:
//!
//! * `ech-check` — does a domain publish an ECH (Encrypted Client Hello)
//!   config in its HTTPS DNS record? ECH hides the SNI from DPI.
//! * `frag-test` — send a TLS ClientHello fragmented at the TCP layer
//!   (split inside the SNI) and see whether the server still answers;
//!   tells you if SNI-based filtering can be bypassed by fragmentation
//!   on this path.
//! * `hop-plan` — deterministic UDP port-hopping schedule derived from a
//!   shared secret (Hysteria-style), so both sides agree on the current
//!   and next ports without extra signalling.

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::Duration;

// ---------- ECH check (DNS HTTPS record, RFC 9460) ----------

/// Build a DNS query for the HTTPS record (type 65) of `domain`.
pub fn build_https_query(domain: &str, id: u16) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&65u16.to_be_bytes()); // HTTPS
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    q
}

/// Scan a DNS response for an HTTPS record carrying an `ech` SvcParam
/// (key 5). Returns Some(true/false) when an HTTPS record was found.
pub fn response_has_ech(resp: &[u8]) -> Option<bool> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    let skip_name = |mut p: usize| -> Option<usize> {
        loop {
            let len = *resp.get(p)? as usize;
            if len == 0 {
                return Some(p + 1);
            }
            if len & 0xC0 == 0xC0 {
                return Some(p + 2);
            }
            p += 1 + len;
        }
    };
    for _ in 0..qd {
        pos = skip_name(pos)? + 4;
    }
    let mut found_https = false;
    for _ in 0..an {
        pos = skip_name(pos)?;
        if pos + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        let rdata = pos + 10;
        if rtype == 65 {
            found_https = true;
            // SvcParams start after priority (2 bytes) + target name.
            let mut p = skip_name(rdata + 2)?;
            let end = (rdata + rdlen).min(resp.len());
            while p + 4 <= end {
                let key = u16::from_be_bytes([resp[p], resp[p + 1]]);
                let vlen = u16::from_be_bytes([resp[p + 2], resp[p + 3]]) as usize;
                if key == 5 {
                    return Some(true);
                }
                p += 4 + vlen;
            }
        }
        pos = rdata + rdlen;
    }
    if found_https {
        Some(false)
    } else {
        None
    }
}

pub fn ech_check(domain: &str, resolver: &str) -> Result<Option<bool>> {
    let sock = UdpSocket::bind("0.0.0.0:0").context("bind UDP")?;
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let query = build_https_query(domain, 0x5045);
    sock.send_to(&query, resolver)
        .with_context(|| format!("query {resolver}"))?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).context("DNS response timeout")?;
    Ok(response_has_ech(&buf[..n]))
}

// ---------- TLS ClientHello fragmentation test ----------

/// Minimal TLS 1.2 ClientHello carrying `sni`, as a single record.
pub fn client_hello(sni: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x42u8; 32]); // random
    body.push(0); // session id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites: TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
                                           // extensions
    let mut ext = Vec::new();
    let sni_bytes = sni.as_bytes();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&((sni_bytes.len() + 3) as u16).to_be_bytes());
    sni_ext.push(0); // host_name
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);
    ext.extend_from_slice(&[0x00, 0x00]);
    ext.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni_ext);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = vec![0x01]; // ClientHello
    let blen = body.len();
    hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
    hs.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[derive(Debug)]
pub struct FragReport {
    pub plain_ok: bool,
    pub fragmented_ok: bool,
    pub split_at: usize,
}

fn try_hello(addr: &str, hello: &[u8], split_at: Option<usize>) -> bool {
    let Ok(mut s) = TcpStream::connect(addr) else {
        return false;
    };
    s.set_read_timeout(Some(Duration::from_secs(6))).ok();
    s.set_write_timeout(Some(Duration::from_secs(6))).ok();
    s.set_nodelay(true).ok();
    match split_at {
        Some(n) if n > 0 && n < hello.len() => {
            if s.write_all(&hello[..n]).is_err() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(120));
            if s.write_all(&hello[n..]).is_err() {
                return false;
            }
        }
        _ => {
            if s.write_all(hello).is_err() {
                return false;
            }
        }
    }
    let mut buf = [0u8; 64];
    match s.read(&mut buf) {
        // ServerHello (0x16) or TLS alert (0x15) both prove the hello arrived.
        Ok(n) if n >= 1 && (buf[0] == 0x16 || buf[0] == 0x15) => true,
        _ => false,
    }
}

/// Compare a plain ClientHello against one split inside the SNI.
pub fn frag_test(addr: &str, sni: &str) -> FragReport {
    let hello = client_hello(sni);
    // Split in the middle of the SNI string so no single segment holds it.
    let sni_pos = hello
        .windows(sni.len())
        .position(|w| w == sni.as_bytes())
        .unwrap_or(hello.len() / 2);
    let split_at = sni_pos + sni.len() / 2;
    let plain_ok = try_hello(addr, &hello, None);
    let fragmented_ok = try_hello(addr, &hello, Some(split_at));
    FragReport {
        plain_ok,
        fragmented_ok,
        split_at,
    }
}

// ---------- Deterministic UDP port hopping ----------

fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Port for a given time window. Both sides with the same secret, base,
/// count and window length derive the same schedule.
pub fn hop_port(secret: &[u8], base: u16, count: u16, window_index: u64) -> u16 {
    if count <= 1 {
        return base;
    }
    let mut seed = Vec::with_capacity(secret.len() + 8);
    seed.extend_from_slice(secret);
    seed.extend_from_slice(&window_index.to_be_bytes());
    let mut x = fnv1a(&seed);
    // xorshift64* finalizer for better spread
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    let r = x.wrapping_mul(0x2545F4914F6CDD1D);
    base + (r % count as u64) as u16
}

pub fn hop_schedule(
    secret: &[u8],
    base: u16,
    count: u16,
    window_secs: u64,
    now_unix: u64,
) -> Vec<(u64, u16)> {
    if window_secs == 0 {
        bail_zero_window();
    }
    let cur = now_unix / window_secs;
    (0..4)
        .map(|i| (cur + i, hop_port(secret, base, count, cur + i)))
        .collect()
}

fn bail_zero_window() -> ! {
    panic!("window_secs must be > 0");
}

pub fn parse_secret_hex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 || s.is_empty() {
        bail!("secret must be non-empty even-length hex");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .context("secret is not hex")?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .context("secret is not hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_query_shape() {
        let q = build_https_query("example.com", 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert!(q.windows(7).any(|w| w == b"example"));
        assert_eq!(&q[q.len() - 4..q.len() - 2], &65u16.to_be_bytes());
    }

    #[test]
    fn ech_param_detected_and_absent() {
        // Hand-built response: 1 question, 1 HTTPS answer with ech param.
        let mut resp = vec![0x50, 0x45, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        resp.extend_from_slice(&[7]);
        resp.extend_from_slice(b"example");
        resp.extend_from_slice(&[3]);
        resp.extend_from_slice(b"com");
        resp.push(0);
        resp.extend_from_slice(&65u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        // answer: pointer to question name
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&65u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0, 0, 0, 60]); // TTL
        let mut rdata = vec![0, 1, 0]; // priority 1, target root
        rdata.extend_from_slice(&5u16.to_be_bytes()); // ech key
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(&[1, 2, 3, 4]);
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
        assert_eq!(response_has_ech(&resp), Some(true));

        // Same but alpn key (1) instead of ech (5)
        let mut resp2 = resp.clone();
        let pos = resp2.len() - 8;
        resp2[pos] = 0;
        resp2[pos + 1] = 1;
        assert_eq!(response_has_ech(&resp2), Some(false));
        assert_eq!(response_has_ech(&[0u8; 4]), None);
    }

    #[test]
    fn client_hello_contains_sni_and_record_header() {
        let h = client_hello("www.example.com");
        assert_eq!(h[0], 0x16);
        assert!(h.windows(15).any(|w| w == b"www.example.com"));
        let rec_len = u16::from_be_bytes([h[3], h[4]]) as usize;
        assert_eq!(rec_len, h.len() - 5);
    }

    #[test]
    fn hop_schedule_deterministic_and_in_range() {
        let secret = parse_secret_hex("00112233445566778899aabbccddeeff").unwrap();
        let a = hop_schedule(&secret, 20000, 1000, 30, 1_700_000_000);
        let b = hop_schedule(&secret, 20000, 1000, 30, 1_700_000_000);
        assert_eq!(a, b);
        for (_, p) in &a {
            assert!((20000..21000).contains(p));
        }
        let other = parse_secret_hex("ffeeddccbbaa99887766554433221100").unwrap();
        let c = hop_schedule(&other, 20000, 1000, 30, 1_700_000_000);
        assert_ne!(a, c);
    }
}
