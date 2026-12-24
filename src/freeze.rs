//! Post-handshake freeze probe (`peyvand freeze-probe` / `freeze-serve`).
//!
//! Some filters pass the handshake, then silently stop or throttle the
//! connection after a few kilobytes. This probe moves a real payload
//! (default 64 KiB) in each direction over a plain TCP connection and
//! reports exactly where the data stopped, so a frozen path is told apart
//! from a slow or dead one before Autopilot trusts it.

use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

pub const DEFAULT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Healthy,
    /// Data stopped before the full payload moved.
    Frozen {
        moved: usize,
    },
    /// Full payload moved but far below a usable rate.
    Throttled {
        bytes_per_sec: u64,
    },
    Unreachable,
}

pub fn classify(moved: usize, total: usize, elapsed: Duration) -> Verdict {
    if total == 0 || moved == 0 {
        return Verdict::Unreachable;
    }
    if moved < total {
        return Verdict::Frozen { moved };
    }
    let secs = elapsed.as_secs_f64().max(0.001);
    let bps = (total as f64 / secs) as u64;
    if bps < 8 * 1024 {
        Verdict::Throttled { bytes_per_sec: bps }
    } else {
        Verdict::Healthy
    }
}

#[derive(Debug)]
pub struct ProbeReport {
    pub sent: usize,
    pub received: usize,
    pub total: usize,
    pub elapsed: Duration,
    pub verdict: Verdict,
}

/// Echo server: reflects whatever it receives. Runs until killed.
pub fn serve(addr: &str) -> Result<()> {
    let listener = TcpListener::bind(addr).with_context(|| format!("bind {addr}"))?;
    eprintln!("[freeze-serve] echo on {addr} (Ctrl-C to stop)");
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 16384];
                    loop {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            Err(e) => eprintln!("[freeze-serve] accept error: {e}"),
        }
    }
    Ok(())
}

/// Send `total` bytes and read the echo back, tracking progress so a
/// mid-stream freeze is reported with the exact byte count.
pub fn probe(addr: &str, total: usize, timeout: Duration) -> Result<ProbeReport> {
    let start = Instant::now();
    // connect_timeout: plain connect() to a blackholed address hangs for the
    // OS TCP timeout (minutes), far beyond the probe timeout.
    let sock_addr = match addr.parse::<std::net::SocketAddr>() {
        Ok(a) => Some(a),
        Err(_) => std::net::ToSocketAddrs::to_socket_addrs(&addr)
            .ok()
            .and_then(|mut i| i.next()),
    };
    let connect_res = match sock_addr {
        Some(a) => TcpStream::connect_timeout(&a, timeout),
        None => TcpStream::connect(addr),
    };
    let mut stream = match connect_res {
        Ok(s) => s,
        Err(_) => {
            return Ok(ProbeReport {
                sent: 0,
                received: 0,
                total,
                elapsed: start.elapsed(),
                verdict: Verdict::Unreachable,
            })
        }
    };
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    stream.set_nodelay(true).ok();

    // Writer thread so a frozen return path cannot block sending.
    let mut writer = stream.try_clone().context("clone stream")?;
    let payload = vec![0xA5u8; total];
    let handle = std::thread::spawn(move || {
        let mut sent = 0usize;
        for chunk in payload.chunks(4096) {
            match writer.write_all(chunk) {
                Ok(()) => sent += chunk.len(),
                Err(_) => break,
            }
        }
        sent
    });

    let mut received = 0usize;
    let mut buf = [0u8; 16384];
    while received < total {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => received += n,
            Err(_) => break, // timeout or reset: freeze point is `received`
        }
    }
    let sent = handle.join().unwrap_or(0);
    let elapsed = start.elapsed();
    let verdict = classify(received, total, elapsed);
    Ok(ProbeReport {
        sent,
        received,
        total,
        elapsed,
        verdict,
    })
}

pub fn report_json(addr: &str, r: &ProbeReport) -> String {
    let (verdict, detail) = match &r.verdict {
        Verdict::Healthy => ("healthy", String::new()),
        Verdict::Frozen { moved } => ("frozen", format!(",\"freeze_at_bytes\":{moved}")),
        Verdict::Throttled { bytes_per_sec } => {
            ("throttled", format!(",\"bytes_per_sec\":{bytes_per_sec}"))
        }
        Verdict::Unreachable => ("unreachable", String::new()),
    };
    let addr = addr.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "{{\"addr\":\"{addr}\",\"sent\":{},\"received\":{},\"total\":{},\"elapsed_ms\":{},\"verdict\":\"{verdict}\"{detail}}}",
        r.sent,
        r.received,
        r.total,
        r.elapsed.as_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_healthy_frozen_throttled_dead() {
        assert_eq!(
            classify(65536, 65536, Duration::from_millis(200)),
            Verdict::Healthy
        );
        assert_eq!(
            classify(16384, 65536, Duration::from_secs(5)),
            Verdict::Frozen { moved: 16384 }
        );
        assert!(matches!(
            classify(65536, 65536, Duration::from_secs(60)),
            Verdict::Throttled { .. }
        ));
        assert_eq!(
            classify(0, 65536, Duration::from_secs(5)),
            Verdict::Unreachable
        );
    }

    #[test]
    fn probe_loopback_echo_healthy() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 16384];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
        let r = probe(&addr, DEFAULT_BYTES, Duration::from_secs(5)).unwrap();
        assert_eq!(r.received, DEFAULT_BYTES);
        assert_eq!(r.verdict, Verdict::Healthy);
    }

    #[test]
    fn probe_freezing_peer_reports_byte_count() {
        // Peer echoes only the first 16 KiB, then goes silent: the classic
        // post-handshake freeze shape.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = vec![0u8; 16384];
                let mut got = 0;
                while got < 16384 {
                    match s.read(&mut buf[got..]) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got += n,
                    }
                }
                let _ = s.write_all(&buf);
                std::thread::sleep(Duration::from_secs(10));
            }
        });
        let r = probe(&addr, DEFAULT_BYTES, Duration::from_millis(800)).unwrap();
        assert_eq!(r.verdict, Verdict::Frozen { moved: 16384 });
    }
    #[test]
    fn classify_zero_total_is_unreachable() {
        assert_eq!(classify(0, 0, Duration::from_secs(1)), Verdict::Unreachable);
        assert_eq!(
            classify(10, 0, Duration::from_secs(1)),
            Verdict::Unreachable
        );
    }
}
