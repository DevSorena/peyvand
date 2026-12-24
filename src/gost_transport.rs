//! Peyvand `peyvand-gost-relay-*` transports backed by `peyvand-gost`.
//!
//! Each dial spawns a short-lived `peyvand-gost` client (rendered config) that
//! opens a local TCP forwarder; the local TCP connection is wrapped in a stream
//! that tears down the child process + temp config on close/drop. Peyvand Noise
//! runs *inside* the relayed stream; Gost relays opaque bytes. No orphaned
//! processes; no locks across `.await`; bounded readiness checks.

use crate::gost_engine::{
    render_relay_client, GostClientRender, GostHop, GostProto, PEYVAND_GOST_RELAY_TRANSPORTS,
};
use crate::util::{rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::future::Future;
use std::io::Read as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

type HmacSha256 = Hmac<Sha256>;

pub fn scheme_of(addr: &str) -> Option<&'static str> {
    let scheme = addr.split("://").next()?;
    PEYVAND_GOST_RELAY_TRANSPORTS
        .iter()
        .copied()
        .find(|t| *t == scheme)
}

/// Test/CI helper: same binary lookup as `find_binary`, but non-fatal.
pub fn find_binary_for_test() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("PEYVAND_GOST_BIN_PATH") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(crate::gost_engine::PEYVAND_GOST_BIN);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let cand = PathBuf::from(format!(
        "/usr/local/bin/{}",
        crate::gost_engine::PEYVAND_GOST_BIN
    ));
    cand.is_file().then_some(cand)
}

fn find_binary() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("PEYVAND_GOST_BIN_PATH") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Ok(p);
        }
    }
    // PATH search
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(crate::gost_engine::PEYVAND_GOST_BIN);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    let cand = PathBuf::from(format!(
        "/usr/local/bin/{}",
        crate::gost_engine::PEYVAND_GOST_BIN
    ));
    if cand.is_file() {
        return Ok(cand);
    }
    bail!(
        "peyvand-gost binary not found on this server (gost:// and peyvand-gost-relay-* need it on BOTH sides); \
         re-run install.sh or scripts/peyvand-gost-install.sh install, or set PEYVAND_GOST_BIN_PATH"
    )
}

fn derive_token(secret: &[u8]) -> String {
    if let Ok(t) = std::env::var("PEYVAND_GOST_TOKEN") {
        if !t.is_empty() {
            return t;
        }
    }
    let mut m = <HmacSha256 as Mac>::new_from_slice(secret).expect("hmac any key");
    m.update(b"peyvand/peyvand-gost-relay/token/v1");
    let bytes = m.finalize().into_bytes();
    let mut s = String::with_capacity(32);
    for b in &bytes[..16] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn query_values<'a>(query: &'a str, key: &str) -> Vec<&'a str> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| *k == key)
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
        .collect()
}

fn parse_hops(query: &str, default_user: &str, default_password: &str) -> Vec<GostHop> {
    query_values(query, "hop")
        .into_iter()
        .enumerate()
        .filter_map(|(idx, spec)| {
            let mut parts = spec.split(',');
            let addr = parts.next()?.trim();
            if addr.is_empty() {
                return None;
            }
            let user = parts
                .next()
                .filter(|v| !v.is_empty())
                .unwrap_or(default_user);
            let password = parts
                .next()
                .filter(|v| !v.is_empty())
                .unwrap_or(default_password);
            let transport = parts
                .next()
                .filter(|v| !v.is_empty())
                .unwrap_or("peyvand-gost-relay-tls");
            Some(GostHop {
                name: format!("hop-{idx}"),
                addr: addr.to_string(),
                username: user.to_string(),
                password: password.to_string(),
                transport: transport.to_string(),
            })
        })
        .collect()
}

fn cleanup_temp(tmp_dir: &std::path::Path) {
    let _ = std::fs::remove_dir_all(tmp_dir);
}

/// `gost://RELAY[?target=HOST:PORT...]`: first-class `gost` shorthand.
/// `gost` uses Peyvand-Gost `relay+tls` (`peyvand-gost-relay-tls`) to open a
/// local scratch forwarder. `target` is required so we never accidentally relay back
/// to the relay itself; `sni`/`host` set the TLS cover name and repeating `hop=HOST:PORT[,USER,PASS,TRANSPORT]`
/// builds multi-hop chains. `target` defaults are deliberately rejected rather than silently producing a self-loop.
pub async fn connect_gost(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    let rewritten = rewrite_gost_addr(addr)?;
    connect(&rewritten, secret, connect_timeout).await
}

fn rewrite_gost_addr(addr: &str) -> Result<String> {
    let raw = addr.strip_prefix("gost://").unwrap_or(addr);
    let (remote_relay_addr, query) = match raw.split_once('?') {
        Some((h, q)) => (h, q),
        None => (raw, ""),
    };
    if remote_relay_addr.is_empty() {
        bail!("gost:// empty relay address; expected gost://RELAY?target=HOST:PORT");
    }
    let mut has_target = false;
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == "target" && !v.trim().is_empty() {
                has_target = true;
            }
        } else if kv == "target" {
            // explicit empty target is rejected below by renderer requirement
        }
    }
    if !has_target {
        bail!("gost:// requires ?target=HOST:PORT (relay address alone cannot infer the final destination)");
    }
    Ok(format!(
        "peyvand-gost-relay-tls://{remote_relay_addr}?{query}"
    ))
}

struct GostChildGuard {
    child: Option<Child>,
    tmp_dir: Option<PathBuf>,
}

impl GostChildGuard {
    fn take(mut self) -> (Child, PathBuf) {
        let child = self.child.take().expect("guard child");
        let tmp_dir = self.tmp_dir.take().expect("guard tmp_dir");
        (child, tmp_dir)
    }
}

impl Drop for GostChildGuard {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(d) = self.tmp_dir.take() {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

fn child_stderr_tail(child: &mut Child) -> String {
    let mut out = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let mut buf = String::new();
        if stderr.read_to_string(&mut buf).is_ok() {
            let trimmed = buf.trim();
            let from = trimmed.len().saturating_sub(800);
            out = trimmed[from..].to_string();
        }
    }
    out
}

pub async fn connect(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    let scheme =
        scheme_of(addr).ok_or_else(|| anyhow::anyhow!("unknown peyvand-gost-relay scheme"))?;
    let clean = addr.split_once("://").map(|(_, r)| r).unwrap_or(addr);
    let (remote_relay_addr, query) = match clean.split_once('?') {
        Some((h, q)) => (h.to_string(), q),
        None => (clean.to_string(), ""),
    };
    if remote_relay_addr.is_empty() {
        bail!("peyvand-gost-relay: empty relay address");
    }
    let target_addr = match query_param(query, "target").filter(|v| !v.is_empty()) {
        Some(v) => v.to_string(),
        None => std::env::var("PEYVAND_GOST_TARGET")
            .ok().filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow::anyhow!("peyvand-gost-relay: target is required (?target=HOST:PORT or PEYVAND_GOST_TARGET) to avoid relaying back to the relay itself"))?,
    };
    let cover_host = query_param(query, "sni")
        .or_else(|| query_param(query, "host"))
        .map(|s| s.to_string());
    let relay_username = query_param(query, "username")
        .unwrap_or("peyvand")
        .to_string();
    let relay_password = query_param(query, "token")
        .filter(|v| !v.is_empty())
        .map(|v| v.to_string())
        .unwrap_or_else(|| derive_token(secret));
    let extra_hops = parse_hops(query, &relay_username, &relay_password);

    let mut last_error = String::from("no local forwarder attempt completed");
    for _attempt in 0..3u8 {
        let tmp_dir = std::env::temp_dir().join(format!(
            "peyvand-gost-{:016x}",
            u64::from_be_bytes(rand_bytes::<8>())
        ));
        if let Err(e) = std::fs::create_dir_all(&tmp_dir) {
            return Err(e).context("peyvand-gost: create temp dir");
        }
        let config_path = tmp_dir.join("client.yaml");
        // Bind :0 to choose a scratch port, then release it for the child (retry below on child exit).
        let local_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")
                .context("peyvand-gost-relay: bind local scratch")?;
            l.local_addr()?.port()
        };
        let local_addr = format!("127.0.0.1:{local_port}");
        let rendered = match render_relay_client(&GostClientRender {
            transport: scheme.to_string(),
            local_addr: local_addr.clone(),
            remote_relay_addr: remote_relay_addr.clone(),
            relay_username: relay_username.clone(),
            relay_password: relay_password.clone(),
            target_addr: target_addr.clone(),
            proto: GostProto::Tcp,
            extra_hops: extra_hops.clone(),
            cover_host: cover_host.clone(),
            kcp_turbo: true,
        }) {
            Ok(r) => r,
            Err(e) => {
                cleanup_temp(&tmp_dir);
                return Err(e);
            }
        };
        if let Err(e) = std::fs::write(&config_path, rendered) {
            cleanup_temp(&tmp_dir);
            return Err(e).context("peyvand-gost: write rendered config");
        }
        let bin = match find_binary() {
            Ok(b) => b,
            Err(e) => {
                cleanup_temp(&tmp_dir);
                return Err(e);
            }
        };
        let child = match Command::new(bin)
            .arg("-C")
            .arg(&config_path)
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                cleanup_temp(&tmp_dir);
                return Err(e).context("peyvand-gost: spawn");
            }
        };
        let mut guard = GostChildGuard {
            child: Some(child),
            tmp_dir: Some(tmp_dir.clone()),
        };

        let ready_deadline = std::time::Instant::now() + connect_timeout;
        let mut ready = false;
        let mut child_died = false;
        while std::time::Instant::now() < ready_deadline {
            if let Some(c) = guard.child.as_mut() {
                if let Ok(Some(status)) = c.try_wait() {
                    last_error = format!(
                        "child exited before readiness (status {status}): {}",
                        child_stderr_tail(c)
                    );
                    child_died = true;
                    break;
                }
            }
            match tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(&local_addr))
                .await
            {
                Ok(Ok(mut test)) => {
                    let _ = test.shutdown().await;
                    ready = true;
                    break;
                }
                _ => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        if child_died {
            drop(guard);
            continue;
        }
        if !ready {
            last_error = format!(
                "local forwarder not ready on {local_addr}: {}",
                guard
                    .child
                    .as_mut()
                    .map(child_stderr_tail)
                    .unwrap_or_default()
            );
            drop(guard);
            continue;
        }
        let inner = match tokio::time::timeout(
            connect_timeout,
            crate::util::connect_race(&local_addr, Duration::from_millis(250)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                last_error = format!("connect local forwarder: {e}");
                drop(guard);
                continue;
            }
            Err(e) => {
                last_error = format!("connect local forwarder timeout: {e}");
                drop(guard);
                continue;
            }
        };
        crate::link::tune(&inner);
        let (child, tmp_dir) = guard.take();
        return Ok(Box::new(GostRelayStream {
            inner,
            child: Some(child),
            tmp_dir,
        }));
    }
    bail!("peyvand-gost: {last_error}")
}

/// Stream wrapper tearing down the `peyvand-gost` child + temp config on drop.
pub struct GostRelayStream {
    inner: TcpStream,
    child: Option<Child>,
    tmp_dir: PathBuf,
}

impl AsyncRead for GostRelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GostRelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl Drop for GostRelayStream {
    fn drop(&mut self) {
        // Reaping a child and deleting its scratch dir can block; offload so an async
        // task never stalls the reactor when a tunnel stream is dropped.
        let child = self.child.take();
        let tmp_dir = self.tmp_dir.clone();
        std::thread::spawn(move || {
            if let Some(mut c) = child {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = std::fs::remove_dir_all(tmp_dir);
        });
    }
}

/// `Transport` impl wiring for `peyvand-gost-relay-*://`.
pub struct GostRelayTransport {
    pub scheme: &'static str,
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl crate::transport::Transport for GostRelayTransport {
    fn name(&self) -> &'static str {
        self.scheme
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(async move {
            if addr.starts_with("gost://") {
                connect_gost(addr, &self.auth_key, self.connect_timeout).await
            } else {
                connect(addr, &self.auth_key, self.connect_timeout).await
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gost_shorthand_rewrites_to_relay_tls_and_requires_target() {
        let good =
            rewrite_gost_addr("gost://relay.example:443?target=exit.example:8443&sni=cdn.example")
                .unwrap();
        assert_eq!(
            good,
            "peyvand-gost-relay-tls://relay.example:443?target=exit.example:8443&sni=cdn.example"
        );
        assert!(rewrite_gost_addr("gost://relay.example:443").is_err());
        assert!(rewrite_gost_addr("gost://relay.example:443?target=").is_err());
        assert!(rewrite_gost_addr("gost://?target=x").is_err());
    }

    #[test]
    fn gost_multi_hop_query_renders_ordered_hops() {
        let hops = parse_hops(
            "target=exit:443&hop=bridge1:443&hop=bridge2:443,u2,p2,peyvand-gost-relay-quic",
            "peyvand",
            "tok",
        );
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].name, "hop-0");
        assert_eq!(hops[0].addr, "bridge1:443");
        assert_eq!(hops[0].username, "peyvand");
        assert_eq!(hops[1].addr, "bridge2:443");
        assert_eq!(hops[1].username, "u2");
        assert_eq!(hops[1].password, "p2");
        assert_eq!(hops[1].transport, "peyvand-gost-relay-quic");
    }

    #[test]
    fn scheme_detection_and_token_derivation() {
        assert_eq!(
            scheme_of("peyvand-gost-relay-tls://1.2.3.4:443"),
            Some("peyvand-gost-relay-tls")
        );
        assert_eq!(
            scheme_of("peyvand-gost-relay-kcp://1.2.3.4:443"),
            Some("peyvand-gost-relay-kcp")
        );
        assert!(scheme_of("tcp://1.2.3.4").is_none());
        assert!(scheme_of("sadaf://1.2.3.4").is_none());
        let a = derive_token(b"secret-a");
        let b = derive_token(b"secret-b");
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        // query parsing
        assert_eq!(query_param("target=x&sni=y", "target"), Some("x"));
        assert_eq!(query_param("target=x&sni=y", "sni"), Some("y"));
        assert!(query_param("target=x", "nope").is_none());
    }
}
