//! Day-zero bootstrap discovery (design idea #3).
//!
//! When no exit works at all, the entry has nothing to dial and nothing to ask. This module fetches a
//! small *authenticated* exit list through independent, low-cost channels, so the operator can
//! publish fresh addresses where a censor cannot cheaply block them all:
//!
//! * `dns:NAME[@RESOLVER[:PORT]]` - a TXT record fetched over plain UDP DNS (works on many
//!   networks that block everything else; poisoning is harmless because every answer is
//!   authenticated). Default resolvers: 8.8.8.8, 1.1.1.1, 9.9.9.9.
//! * `http://HOST[:PORT]/PATH`    - a plain-HTTP text file (any static host / CDN / pastebin that
//!   serves http). The body is authenticated, so the transport need not be.
//! * `file:/PATH`                 - sneakernet: a file copied by USB / Bluetooth / chat.
//!
//! Wire format of one bundle (one line, also fits a TXT record):
//! `kb1|<unix-ts>|<exit>,<exit>,...|<hex HMAC-SHA256(key, "kb1|ts|exits")>`.
//!
//! Security model, stated plainly: the HMAC key is shared by everyone who may use the bundle, so
//! this stops injection by anyone who does NOT hold the key (DNS poisoning, a tampered mirror), but
//! a censor who obtains a client copy of the key could forge bundles. Public-key signatures would
//! fix that; they need an extra crypto dependency and are intentionally not added here. Bundles
//! older than 30 days, or older than the newest one accepted, are rejected (replay protection).
//!
//! DNS-over-HTTPS is not implemented: it needs a TLS client, which this crate does not carry.
//!
//! Env: `PEYVAND_BOOTSTRAP_KEY` (hex, >= 16 bytes), `PEYVAND_BOOTSTRAP_CHANNELS` (comma list),
//! `PEYVAND_BOOTSTRAP_OUT` (file the entry writes discovered exits to).

use crate::ed25519;
use crate::util::{connect_race, hex, now_unix, rand_bytes, unhex, write_atomic};
use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// Legacy HMAC-SHA256 shared-key bundle format (`kb1|ts|exits|hmac_hex`).
pub const MAGIC: &str = "kb1";
/// Asymmetric Ed25519 public-key bundle format (`kb2|ts|exits|ed25519_sig_hex`).
/// Clients only embed the 32-byte public key, so extracting a client binary cannot forge bundles.
pub const MAGIC_ED25519: &str = "kb2";
pub const MAX_AGE_SECS: u64 = 30 * 24 * 3600;
const CHANNEL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_BYTES: usize = 16 * 1024;
const DEFAULT_RESOLVERS: [&str; 3] = ["8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub ts: u64,
    pub exits: Vec<String>,
}

fn mac_hex(key: &[u8], body: &str) -> Result<String> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow!("bad bootstrap key"))?;
    m.update(body.as_bytes());
    Ok(hex(&m.finalize().into_bytes()))
}

fn validate_exits(exits: &[String]) -> Result<()> {
    if exits.is_empty() {
        bail!("no exits to publish");
    }
    for e in exits {
        if e.is_empty() || e.contains(['|', ',', '\n', '\r']) {
            bail!("invalid exit entry: {e:?}");
        }
    }
    Ok(())
}

/// Generates an Ed25519 `(seed, public_key)` pair for `kb2` asymmetric bootstrap bundles.
pub fn keygen_ed25519() -> ([u8; 32], [u8; 32]) {
    ed25519::keygen()
}

/// Creates a legacy `kb1` HMAC-SHA256 bundle line.
pub fn sign(key: &[u8], ts: u64, exits: &[String]) -> Result<String> {
    if key.len() < 16 {
        bail!("bootstrap key must be at least 16 bytes");
    }
    validate_exits(exits)?;
    let body = format!("{MAGIC}|{ts}|{}", exits.join(","));
    let sig = mac_hex(key, &body)?;
    Ok(format!("{body}|{sig}"))
}

/// Creates an asymmetric `kb2` Ed25519-signed bundle line (operator holds private `seed`,
/// clients only hold the 32-byte public key).
pub fn sign_ed25519(seed: &[u8; 32], ts: u64, exits: &[String]) -> Result<String> {
    validate_exits(exits)?;
    let body = format!("{MAGIC_ED25519}|{ts}|{}", exits.join(","));
    let sig = ed25519::sign(seed, body.as_bytes());
    Ok(format!("{body}|{}", hex(&sig)))
}

fn finalize_bundle(ts: u64, exits_csv: &str, now: u64, min_ts: u64) -> Result<Bundle> {
    if now.abs_diff(ts) > MAX_AGE_SECS {
        bail!("bootstrap bundle too old or from the future");
    }
    if ts < min_ts {
        bail!("bootstrap bundle older than one already accepted");
    }
    let exits: Vec<String> = exits_csv
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if exits.is_empty() {
        bail!("bundle has no exits");
    }
    Ok(Bundle { ts, exits })
}

/// Verifies one `kb2` Ed25519-signed bundle against the operator's 32-byte public key.
pub fn verify_ed25519(pubkey: &[u8; 32], line: &str, now: u64, min_ts: u64) -> Result<Bundle> {
    let line = line.trim();
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 4 || parts[0] != MAGIC_ED25519 {
        bail!("not a kb2 ed25519 bootstrap bundle");
    }
    let ts: u64 = parts[1].parse().context("bad timestamp")?;
    let body = format!("{}|{}|{}", parts[0], parts[1], parts[2]);
    let sig_vec = unhex(parts[3]).context("bad ed25519 signature hex")?;
    let sig: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| anyhow!("ed25519 signature must be 64 bytes"))?;
    if !ed25519::verify(pubkey, body.as_bytes(), &sig) {
        bail!("bad ed25519 bootstrap signature");
    }
    finalize_bundle(ts, parts[2], now, min_ts)
}

/// Verifies one bundle line (`kb1` HMAC-SHA256 or `kb2` Ed25519 when `key` is a 32-byte pubkey).
/// `min_ts` is the newest bundle timestamp already accepted.
pub fn verify(key: &[u8], line: &str, now: u64, min_ts: u64) -> Result<Bundle> {
    let line = line.trim();
    if line.starts_with("kb2|") {
        let pk: [u8; 32] = key
            .try_into()
            .map_err(|_| anyhow!("kb2 bundle requires a 32-byte Ed25519 public key"))?;
        return verify_ed25519(&pk, line, now, min_ts);
    }
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 4 || parts[0] != MAGIC {
        bail!("not a peyvand bootstrap bundle");
    }
    let ts: u64 = parts[1].parse().context("bad timestamp")?;
    let body = format!("{}|{}|{}", parts[0], parts[1], parts[2]);
    let want = mac_hex(key, &body)?;
    let got = parts[3].to_ascii_lowercase();
    if !crate::util::ct_eq(want.as_bytes(), got.as_bytes()) {
        bail!("bad bootstrap signature");
    }
    finalize_bundle(ts, parts[2], now, min_ts)
}

/// Normalizes a DNS resolver spec to `host:port` (fixes bare IPv6 like `::1` -> `[::1]:53`
/// and bracketed IPv6 without port like `[::1]` -> `[::1]:53`).
pub fn format_dns_resolver(resolver: &str) -> String {
    let r = resolver.trim();
    if r.parse::<SocketAddr>().is_ok() {
        return r.to_string();
    }
    if let Ok(ip) = r.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => format!("{v4}:53"),
            IpAddr::V6(v6) => format!("[{v6}]:53"),
        };
    }
    if r.starts_with('[') {
        if r.ends_with(']') {
            return format!("{r}:53");
        }
        return r.to_string();
    }
    if r.contains(':') {
        r.to_string()
    } else {
        format!("{r}:53")
    }
}

// ---------------------------------------------------------------------------------------------
// DNS TXT (RFC 1035) - just enough to ask one question and read TXT answers
// ---------------------------------------------------------------------------------------------

pub fn build_dns_query(name: &str, id: u16) -> Result<Vec<u8>> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("bad DNS name: {name}");
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 16, 0, 1]); // TXT, IN
    if q.len() > 512 {
        bail!("DNS name too long");
    }
    Ok(q)
}

/// Skips a (possibly compressed) name starting at `p`; returns the offset after it.
fn skip_name(m: &[u8], mut p: usize) -> Option<usize> {
    for _ in 0..128 {
        let l = *m.get(p)? as usize;
        if l == 0 {
            return Some(p + 1);
        }
        if l & 0xC0 == 0xC0 {
            m.get(p + 1)?;
            return Some(p + 2);
        }
        if l & 0xC0 != 0 {
            return None;
        }
        p += 1 + l;
    }
    None
}

/// Returns every TXT record of the answer (its strings concatenated), or `None` for a response that
/// does not match `id`, is not a successful answer, or is malformed.
pub fn parse_dns_txt(m: &[u8], id: u16) -> Option<Vec<String>> {
    if m.len() < 12 || u16::from_be_bytes([m[0], m[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([m[2], m[3]]);
    if flags & 0x8000 == 0 || flags & 0x000F != 0 {
        return None; // not a response, or rcode != NOERROR
    }
    let qd = u16::from_be_bytes([m[4], m[5]]) as usize;
    let an = u16::from_be_bytes([m[6], m[7]]) as usize;
    let mut p = 12usize;
    for _ in 0..qd {
        p = skip_name(m, p)?;
        p = p.checked_add(4)?;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        p = skip_name(m, p)?;
        let typ = u16::from_be_bytes([*m.get(p)?, *m.get(p + 1)?]);
        let rdlen = u16::from_be_bytes([*m.get(p + 8)?, *m.get(p + 9)?]) as usize;
        p = p.checked_add(10)?;
        let end = p.checked_add(rdlen)?;
        let rd = m.get(p..end)?;
        if typ == 16 {
            let mut txt = Vec::new();
            let mut i = 0usize;
            while i < rd.len() {
                let l = rd[i] as usize;
                let s = rd.get(i + 1..i + 1 + l)?;
                txt.extend_from_slice(s);
                i += 1 + l;
            }
            out.push(String::from_utf8_lossy(&txt).into_owned());
        }
        p = end;
    }
    Some(out)
}

async fn fetch_dns(name: &str, resolver: &str) -> Result<Vec<String>> {
    let id = u16::from_be_bytes(rand_bytes::<2>());
    let q = build_dns_query(name, id)?;
    let target = tokio::net::lookup_host(resolver)
        .await?
        .next()
        .context("resolver did not resolve")?;
    let sock = UdpSocket::bind(if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    sock.connect(target).await?; // only datagrams from the resolver are delivered
    sock.send(&q).await?;
    let mut buf = vec![0u8; 4096];
    let n = timeout(CHANNEL_TIMEOUT, sock.recv(&mut buf))
        .await
        .context("dns timeout")??;
    parse_dns_txt(&buf[..n], id).ok_or_else(|| anyhow!("dns: unusable response from {resolver}"))
}

// ---------------------------------------------------------------------------------------------
// plain HTTP GET (the content is authenticated, the transport need not be)
// ---------------------------------------------------------------------------------------------

pub fn split_http_url(url: &str) -> Result<(String, String, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("only http:// URLs are supported"))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hostport.is_empty()
        || hostport.contains(['@', ' ', '\r', '\n'])
        || path.contains([' ', '\r', '\n'])
    {
        bail!("bad URL: {url}");
    }
    let host = hostport
        .rsplit_once(':')
        .filter(|(_, p)| p.parse::<u16>().is_ok())
        .map(|(h, _)| h)
        .unwrap_or(hostport);
    let addr = if hostport.len() > host.len() {
        hostport.to_string()
    } else {
        format!("{hostport}:80")
    };
    Ok((addr, host.to_string(), path.to_string()))
}

async fn fetch_http(url: &str) -> Result<Vec<String>> {
    let (addr, host, path) = split_http_url(url)?;
    let mut s = timeout(
        CHANNEL_TIMEOUT,
        connect_race(&addr, Duration::from_millis(250)),
    )
    .await
    .context("http connect timeout")??;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/plain,*/*\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await?;
    let mut data = Vec::new();
    let mut buf = [0u8; 2048];
    timeout(CHANNEL_TIMEOUT, async {
        loop {
            let n = s.read(&mut buf).await?;
            if n == 0 || data.len() + n > MAX_HTTP_BYTES {
                if n > 0 {
                    data.extend_from_slice(&buf[..(MAX_HTTP_BYTES - data.len()).min(n)]);
                }
                break;
            }
            data.extend_from_slice(&buf[..n]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("http read timeout")??;
    let text = String::from_utf8_lossy(&data);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow!("http: malformed response"))?;
    if !head.lines().next().unwrap_or("").contains(" 200") {
        bail!("http: non-200 response");
    }
    Ok(body
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Fetches candidate bundle lines from one channel spec.
pub async fn fetch_channel(spec: &str) -> Result<Vec<String>> {
    let spec = spec.trim();
    if let Some(rest) = spec.strip_prefix("dns:") {
        let (name, resolvers): (&str, Vec<String>) = match rest.split_once('@') {
            Some((n, r)) => (n, vec![format_dns_resolver(r)]),
            None => (
                rest,
                DEFAULT_RESOLVERS.iter().map(|s| s.to_string()).collect(),
            ),
        };
        let mut last = anyhow!("no resolver");
        for r in resolvers {
            match fetch_dns(name, &r).await {
                Ok(v) if !v.is_empty() => return Ok(v),
                Ok(_) => last = anyhow!("dns: empty answer from {r}"),
                Err(e) => last = e,
            }
        }
        return Err(last);
    }
    if spec.starts_with("http://") {
        return fetch_http(spec).await;
    }
    if let Some(p) = spec.strip_prefix("file:") {
        let t = std::fs::read_to_string(p).with_context(|| format!("read {p}"))?;
        return Ok(t
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect());
    }
    if spec.starts_with("doh") || spec.starts_with("https://") {
        bail!("channel {spec:?} needs a TLS client, which is not built in; use dns:, http:// or file:");
    }
    bail!("unknown bootstrap channel: {spec}")
}

/// Tries every channel and returns the newest valid bundle. Errors from individual channels are
/// reported in the log, never fatal.
pub async fn discover(key: &[u8], channels: &[String], min_ts: u64) -> Result<Bundle> {
    let now = now_unix();
    let mut best: Option<Bundle> = None;
    let mut errs: Vec<String> = Vec::new();
    for ch in channels {
        match fetch_channel(ch).await {
            Ok(lines) => {
                let mut any = false;
                for l in lines {
                    if let Ok(b) = verify(key, &l, now, min_ts) {
                        any = true;
                        if best.as_ref().map_or(true, |x| b.ts > x.ts) {
                            best = Some(b);
                        }
                    }
                }
                if !any {
                    errs.push(format!("{ch}: no valid bundle"));
                }
            }
            Err(e) => errs.push(format!("{ch}: {e}")),
        }
    }
    best.ok_or_else(|| anyhow!("bootstrap failed ({})", errs.join("; ")))
}

pub fn pubkey_from_env() -> Option<[u8; 32]> {
    let k = unhex(std::env::var("PEYVAND_BOOTSTRAP_PUBKEY").ok()?.trim()).ok()?;
    k.try_into().ok()
}

pub fn key_from_env() -> Option<Vec<u8>> {
    if let Some(pk) = pubkey_from_env() {
        return Some(pk.to_vec());
    }
    let k = unhex(std::env::var("PEYVAND_BOOTSTRAP_KEY").ok()?.trim()).ok()?;
    (k.len() >= 16).then_some(k)
}

pub fn channels_from_env() -> Vec<String> {
    std::env::var("PEYVAND_BOOTSTRAP_CHANNELS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Entry-side watcher: while the tunnel stays down for 90 s, discover exits (retrying every
/// 5-10 minutes) and write the newest verified list to `PEYVAND_BOOTSTRAP_OUT`
/// (default `/var/lib/peyvand/bootstrap-exits.txt`, one exit per line) and to the log, so the
/// operator or manager script can apply it. No-op unless key and channels are configured.
pub fn spawn_auto() {
    let (Some(key), channels) = (key_from_env(), channels_from_env()) else {
        return;
    };
    if channels.is_empty() {
        return;
    }
    let out = std::env::var("PEYVAND_BOOTSTRAP_OUT")
        .unwrap_or_else(|_| "/var/lib/peyvand/bootstrap-exits.txt".to_string());
    tokio::spawn(async move {
        let mut accepted_ts = 0u64;
        let mut down_for = 0u64;
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            if crate::netwatch::tunnel_healthy() {
                down_for = 0;
                continue;
            }
            down_for += 10;
            if down_for < 90 {
                continue;
            }
            match discover(&key, &channels, accepted_ts).await {
                Ok(b) => {
                    accepted_ts = b.ts;
                    eprintln!(
                        "[bootstrap] discovered {} exit(s): {}",
                        b.exits.len(),
                        b.exits.join(", ")
                    );
                    let _ =
                        write_atomic(&out, format!("{}\n", b.exits.join("\n")).as_bytes(), 0o600);
                }
                Err(e) => eprintln!("[bootstrap] {e}"),
            }
            let wait = crate::util::rand_range(300, 600) as u64;
            tokio::time::sleep(Duration::from_secs(wait)).await;
            down_for = 90;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn exits() -> Vec<String> {
        vec![
            "203.0.113.5:443".into(),
            "wss://cdn.example:443/x;w=2".into(),
        ]
    }

    #[test]
    fn sign_verify_roundtrip() {
        let now = 1_800_000_000;
        let line = sign(KEY, now, &exits()).unwrap();
        let b = verify(KEY, &line, now + 60, 0).unwrap();
        assert_eq!(b.ts, now);
        assert_eq!(b.exits, exits());
    }

    #[test]
    fn tampering_wrong_key_age_and_replay_are_rejected() {
        let now = 1_800_000_000;
        let line = sign(KEY, now, &exits()).unwrap();
        // changed exit list
        let forged = line.replace("203.0.113.5", "203.0.113.6");
        assert!(verify(KEY, &forged, now, 0).is_err());
        // wrong key
        assert!(verify(b"ffffffffffffffffffffffffffffffff", &line, now, 0).is_err());
        // too old / from the future
        assert!(verify(KEY, &line, now + MAX_AGE_SECS + 1, 0).is_err());
        assert!(verify(KEY, &line, now.saturating_sub(MAX_AGE_SECS + 1), 0).is_err());
        // older than an already accepted bundle
        assert!(verify(KEY, &line, now, now + 1).is_err());
        // garbage
        assert!(verify(KEY, "hello", now, 0).is_err());
        assert!(verify(KEY, "kb1|x|a|b", now, 0).is_err());
    }

    #[test]
    fn sign_rejects_bad_input() {
        assert!(sign(b"short", 1, &exits()).is_err());
        assert!(sign(KEY, 1, &[]).is_err());
        assert!(sign(KEY, 1, &["a|b".to_string()]).is_err());
        assert!(sign(KEY, 1, &["a,b".to_string()]).is_err());
    }

    #[test]
    fn dns_query_and_txt_answer_roundtrip() {
        let q = build_dns_query("boot.example.com", 0xBEEF).unwrap();
        assert_eq!(&q[..2], &[0xBE, 0xEF]);
        // hand-built response: question copied, one TXT answer using a compression pointer
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80; // QR, RD, RA, rcode 0
        r[7] = 1; // ANCOUNT = 1
        r.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60]);
        let txt1 = b"kb1|1|a:1|";
        let txt2 = b"deadbeef";
        let rdlen = 1 + txt1.len() + 1 + txt2.len();
        r.extend_from_slice(&(rdlen as u16).to_be_bytes());
        r.push(txt1.len() as u8);
        r.extend_from_slice(txt1);
        r.push(txt2.len() as u8);
        r.extend_from_slice(txt2);
        assert_eq!(
            parse_dns_txt(&r, 0xBEEF).unwrap(),
            vec!["kb1|1|a:1|deadbeef".to_string()]
        );
        // wrong id, truncated, and error rcode are all rejected without panicking
        assert!(parse_dns_txt(&r, 1).is_none());
        for cut in 0..r.len() {
            let _ = parse_dns_txt(&r[..cut], 0xBEEF);
        }
        let mut bad = r.clone();
        bad[3] = 0x83; // NXDOMAIN
        assert!(parse_dns_txt(&bad, 0xBEEF).is_none());
        assert!(build_dns_query("a..b", 1).is_err());
    }

    #[test]
    fn http_urls_are_split_safely() {
        assert_eq!(
            split_http_url("http://h.example/p/q").unwrap(),
            ("h.example:80".into(), "h.example".into(), "/p/q".into())
        );
        assert_eq!(
            split_http_url("http://h.example:8080").unwrap(),
            ("h.example:8080".into(), "h.example".into(), "/".into())
        );
        assert!(split_http_url("https://h.example/").is_err());
        assert!(split_http_url("http://u@h.example/").is_err());
    }

    #[tokio::test]
    async fn file_channel_discovers_newest_valid_bundle() {
        let now = now_unix();
        let old = sign(KEY, now - 1000, &["1.1.1.1:1".to_string()]).unwrap();
        let new = sign(KEY, now - 10, &["2.2.2.2:2".to_string()]).unwrap();
        let path =
            std::env::temp_dir().join(format!("peyvand-boot-{}-{now}.txt", std::process::id()));
        std::fs::write(&path, format!("garbage\n{old}\n{new}\nkb1|1|x|y\n")).unwrap();
        let ch = vec![format!("file:{}", path.display())];
        let b = discover(KEY, &ch, 0).await.unwrap();
        assert_eq!(b.exits, vec!["2.2.2.2:2".to_string()]);
        // wrong key finds nothing
        assert!(discover(b"ffffffffffffffffffffffffffffffff", &ch, 0)
            .await
            .is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn dns_resolver_ipv6_edge_cases() {
        assert_eq!(format_dns_resolver("::1"), "[::1]:53");
        assert_eq!(
            format_dns_resolver("2606:4700:4700::1111"),
            "[2606:4700:4700::1111]:53"
        );
        assert_eq!(format_dns_resolver("[::1]"), "[::1]:53");
        assert_eq!(format_dns_resolver("[::1]:5353"), "[::1]:5353");
        assert_eq!(format_dns_resolver("1.1.1.1"), "1.1.1.1:53");
        assert_eq!(format_dns_resolver("1.1.1.1:5353"), "1.1.1.1:5353");
        assert_eq!(format_dns_resolver("dns.example.com"), "dns.example.com:53");
        assert_eq!(
            format_dns_resolver("dns.example.com:5353"),
            "dns.example.com:5353"
        );
    }

    #[test]
    fn ed25519_kb2_sign_verify_and_client_key_cannot_forge() {
        let (seed, pk) = keygen_ed25519();
        let now = 1_700_000_000;
        let exits = vec![
            "sbsx://1.2.3.4:4443".to_string(),
            "wss://5.6.7.8:443".to_string(),
        ];
        let line = sign_ed25519(&seed, now, &exits).unwrap();
        assert!(line.starts_with("kb2|"));

        // Verify via both direct verify_ed25519 and unified verify()
        let b1 = verify_ed25519(&pk, &line, now + 30, 0).unwrap();
        let b2 = verify(&pk, &line, now + 30, 0).unwrap();
        assert_eq!(b1, b2);
        assert_eq!(b1.exits, exits);

        // Wrong public key or tampered exit list must fail
        let (_, other_pk) = keygen_ed25519();
        assert!(verify(&other_pk, &line, now + 30, 0).is_err());
        let tampered = line.replace("1.2.3.4", "9.9.9.9");
        assert!(verify(&pk, &tampered, now + 30, 0).is_err());

        // Extracting only the public key cannot produce a valid signature
        let forged_with_pk = sign_ed25519(&pk, now, &exits).unwrap();
        assert!(verify(&pk, &forged_with_pk, now + 30, 0).is_err());
    }
}
