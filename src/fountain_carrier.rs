//! FNT: rateless "fountain" UDP carrier (`fnt://HOST:PORT`), built on `crate::fountain`.
//!
//! Compiled only with `--features fountain-carrier` (off by default, see CHANGELOG: this file was
//! written without a toolchain that had the crate dependencies, `crate::fountain` itself is tested).
//!
//! Wire: every datagram is an SBS-X zero-fingerprint frame (`sbsx::seal_frame`: random salt, masked
//! header, SHA256-CTR + truncated HMAC, optional padding), carrying either a fountain data packet,
//! a fountain ack, or a control byte (SYN / SYN-ACK / FIN). Unlike SBS-X the two directions use
//! different keys (`c2s` / `s2c`, both derived from the carrier secret), so a keystream can never be
//! reused across directions.
//!
//! Use it where SBS-X's fixed `(K, M)` code is the wrong tool: 40-70 % random loss, deep fades, a
//! return path that loses most acks, or no useful RTT estimate.
//!
//! Environment: `PEYVAND_FNT_PPS` (send rate, packets/s, default 3000), `PEYVAND_FNT_RTO_MS`
//! (ack wait before a repair round, default 600), `PEYVAND_FNT_K` (source symbols per generation,
//! 1..=64, default 32), `PEYVAND_FNT_PAD` (max random padding bytes, default 32).

use crate::fountain::{Ack, Receiver, Sender, KIND_ACK, KIND_DATA};
use crate::sbsx::{flags, open_frame, seal_frame, SbsxHeader};
use crate::util::{rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, timeout, MissedTickBehavior};

const CTRL_SYN: u8 = 0x01;
const CTRL_SYN_ACK: u8 = 0x02;
const CTRL_FIN: u8 = 0x04;
/// Payload bytes per fountain symbol. 12 (fountain header) + 1000 + frame overhead stays well under
/// a 1280-byte IPv6 minimum MTU and under `sbsx::MAX_SBSX_PAYLOAD + 32`.
const SYM_LEN: usize = 1000;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const KEEPALIVE: Duration = Duration::from_secs(20);
const BACKLOG_CAP: usize = 512 * 1024;
const MAX_SESSIONS: usize = 1024;
const MAX_SESSIONS_PER_IP: usize = 32;
const MAX_STALLED_ROUNDS: u32 = 60;

fn env_u64(name: &str, default: u64, lo: u64, hi: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(lo, hi))
        .unwrap_or(default)
}

/// Direction key: `HMAC(secret, "peyvand/fnt/dir/v1" || label)`.
fn dir_key(key: &[u8], label: &[u8]) -> Vec<u8> {
    match <Hmac<Sha256> as Mac>::new_from_slice(key) {
        Ok(mut m) => {
            m.update(b"peyvand/fnt/dir/v1");
            m.update(label);
            m.finalize().into_bytes().to_vec()
        }
        Err(_) => key.to_vec(),
    }
}

fn keys(secret: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (dir_key(secret, b"c2s"), dir_key(secret, b"s2c"))
}

/// Seals one datagram. `ctr` makes the (burst_id) keystream input unique per frame.
fn seal(key: &[u8], sid: u16, ctr: &mut u32, fl: u8, payload: &[u8], pad_max: usize) -> Vec<u8> {
    *ctr = ctr.wrapping_add(1) & 0x00FF_FFFF;
    let hdr = SbsxHeader {
        wire_salt: rand_bytes::<4>(),
        session_id: sid,
        burst_id: *ctr,
        shard_idx: 0,
        data_k: 1,
        parity_m: 0,
        flags: if pad_max > 0 { fl | flags::HAS_PAD } else { fl },
        payload_len: payload.len() as u16,
    };
    seal_frame(key, &hdr, payload, pad_max)
}

struct Inbound {
    fl: u8,
    payload: Vec<u8>,
    src: SocketAddr,
}

fn spawn_session(
    sid: u16,
    tx_key: Vec<u8>,
    sock: Arc<UdpSocket>,
    mut peer: SocketAddr,
    mut rx_net: mpsc::Receiver<Inbound>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
) -> BoxRw {
    let (user, internal) = duplex(256 * 1024);
    let (mut app_r, mut app_w) = split(internal);

    tokio::spawn(async move {
        let pps = env_u64("PEYVAND_FNT_PPS", 3000, 50, 30_000) as f64;
        let rto = env_u64("PEYVAND_FNT_RTO_MS", 600, 40, 10_000);
        let gen_syms = env_u64("PEYVAND_FNT_K", 32, 1, 64) as usize;
        let pad = env_u64("PEYVAND_FNT_PAD", 32, 0, 128) as usize;

        let mut tx = Sender::new(SYM_LEN, gen_syms, 12, rto);
        let mut rx = Receiver::new();
        let mut outq: VecDeque<Vec<u8>> = VecDeque::new();
        let t0 = Instant::now();
        let mut ctr: u32 = 0;
        let mut tick = interval(Duration::from_millis(5));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut read_buf = vec![0u8; 16 * 1024];

        let mut app_eof = false;
        let mut peer_fin = false;
        let mut app_w_closed = false;
        let mut fin_sent: u8 = 0;
        let mut last_fin_at = Instant::now();
        let mut last_rx = Instant::now();
        let mut last_tx_any = Instant::now();
        let mut last_ack_at = Instant::now();
        let mut last_drain = Instant::now();
        let mut tokens: f64 = 32.0;
        let mut linger_until: Option<Instant> = None;

        'main: loop {
            if last_rx.elapsed() >= IDLE_TIMEOUT {
                break;
            }
            if tx.is_stalled(MAX_STALLED_ROUNDS) {
                break;
            }
            let can_read = !app_eof && tx.backlog_bytes() < BACKLOG_CAP;
            tokio::select! {
                r = app_r.read(&mut read_buf), if can_read => {
                    match r {
                        Ok(0) | Err(_) => app_eof = true,
                        Ok(n) => tx.push_data(&read_buf[..n]),
                    }
                }
                m = rx_net.recv() => {
                    let Some(inb) = m else { break 'main };
                    last_rx = Instant::now();
                    peer = inb.src; // authenticated frame: follow the peer across NAT rebinding
                    if inb.fl & flags::IS_CTRL != 0 {
                        if inb.payload.first() == Some(&CTRL_FIN) {
                            peer_fin = true;
                        }
                    } else {
                        match inb.payload.first() {
                            Some(&KIND_DATA) => {
                                let bytes = rx.on_packet(&inb.payload);
                                if !bytes.is_empty() && app_w.write_all(&bytes).await.is_err() {
                                    break 'main;
                                }
                            }
                            Some(&KIND_ACK) => {
                                if let Some(a) = Ack::decode(&inb.payload) {
                                    tx.on_ack(&a);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ = tick.tick() => {}
            }

            // 1. new packets from the encoder (bounded queue: never outrun the pacing)
            let now_ms = t0.elapsed().as_millis() as u64;
            if outq.len() < 512 {
                for p in tx.poll(now_ms) {
                    outq.push_back(p);
                }
            }
            // 2. acks are tiny and urgent: go first
            if rx.ack_pending() && last_ack_at.elapsed() >= Duration::from_millis(15) {
                last_ack_at = Instant::now();
                outq.push_front(rx.make_ack().encode());
            }
            // 3. paced send (token bucket)
            let dt = last_drain.elapsed().as_secs_f64();
            last_drain = Instant::now();
            tokens = (tokens + dt * pps).min((pps / 10.0).max(16.0));
            while tokens >= 1.0 {
                let Some(p) = outq.pop_front() else { break };
                let wire = seal(&tx_key, sid, &mut ctr, 0, &p, pad);
                let _ = sock.send_to(&wire, peer).await;
                tokens -= 1.0;
                last_tx_any = Instant::now();
            }
            // 4. NAT keepalive: an empty ack
            if last_tx_any.elapsed() >= KEEPALIVE {
                let ka = Ack::default().encode();
                let wire = seal(&tx_key, sid, &mut ctr, 0, &ka, pad);
                let _ = sock.send_to(&wire, peer).await;
                last_tx_any = Instant::now();
            }
            // 5. orderly close: FIN only once everything we sent has been acknowledged
            if app_eof
                && tx.is_idle()
                && outq.is_empty()
                && fin_sent < 3
                && last_fin_at.elapsed() >= Duration::from_millis(60)
            {
                let wire = seal(&tx_key, sid, &mut ctr, flags::IS_CTRL, &[CTRL_FIN], 0);
                let _ = sock.send_to(&wire, peer).await;
                fin_sent += 1;
                last_fin_at = Instant::now();
            }
            if peer_fin && !app_w_closed {
                let _ = app_w.shutdown().await;
                app_w_closed = true;
                linger_until = Some(Instant::now() + Duration::from_secs(3));
            }
            if let Some(t) = linger_until {
                if (app_eof && fin_sent >= 3) || Instant::now() >= t {
                    break;
                }
            }
        }

        if let Some(cb) = on_close {
            cb();
        }
    });

    Box::new(user)
}

/// Dials `fnt://HOST:PORT` (the `fnt://` prefix is optional).
pub async fn connect(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    let clean = addr.strip_prefix("fnt://").unwrap_or(addr);
    let target: SocketAddr = tokio::net::lookup_host(clean)
        .await?
        .next()
        .context("fnt: DNS lookup failed")?;
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = Arc::new(UdpSocket::bind(bind).await?);
    let (k_c2s, k_s2c) = keys(secret);

    let sid = {
        let id = u16::from_be_bytes(rand_bytes::<2>());
        if id == 0 {
            1
        } else {
            id
        }
    };

    let deadline = Instant::now() + connect_timeout;
    let mut ctr: u32 = 0;
    let mut buf = vec![0u8; 2048];
    let mut connected = false;
    while !connected {
        if Instant::now() >= deadline {
            bail!("fnt: handshake timed out");
        }
        let syn = seal(&k_c2s, sid, &mut ctr, flags::IS_CTRL, &[CTRL_SYN], 32);
        let _ = sock.send_to(&syn, target).await;
        let wait_until = Instant::now() + Duration::from_millis(400);
        while Instant::now() < wait_until {
            let left = wait_until.saturating_duration_since(Instant::now());
            match timeout(left, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, _src))) => {
                    if let Some((h, p)) = open_frame(&k_s2c, &buf[..n]) {
                        if h.session_id == sid
                            && h.flags & flags::IS_CTRL != 0
                            && p.first() == Some(&CTRL_SYN_ACK)
                        {
                            connected = true;
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    let (tx_in, rx_in) = mpsc::channel::<Inbound>(512);
    let sock_r = sock.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                _ = tx_in.closed() => break,
                r = sock_r.recv_from(&mut buf) => {
                    let Ok((n, src)) = r else { break };
                    if let Some((h, p)) = open_frame(&k_s2c, &buf[..n]) {
                        if h.session_id == sid && tx_in.try_send(Inbound { fl: h.flags, payload: p, src }).is_err() && tx_in.is_closed() {
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(spawn_session(sid, k_c2s, sock, target, rx_in, None))
}

/// Server side: one UDP socket, sessions demultiplexed by the unmasked session id.
pub struct FountainListener {
    rx_accepted: mpsc::Receiver<(BoxRw, SocketAddr)>,
}

impl FountainListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>) -> Result<Self> {
        let sock = Arc::new(UdpSocket::bind(listen_addr).await?);
        let (k_c2s, k_s2c) = keys(&secret);
        let (tx_acc, rx_acc) = mpsc::channel::<(BoxRw, SocketAddr)>(64);
        let sessions: Arc<StdMutex<HashMap<u16, (IpAddr, mpsc::Sender<Inbound>)>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let mut ctr: u32 = 0;
            let mut guard = crate::probe_guard::ProbeGuard::from_env();
            let guard_t0 = Instant::now();
            while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                let now_ms = guard_t0.elapsed().as_millis() as u64;
                if !guard.admit(src.ip(), now_ms) {
                    continue;
                }
                let Some((hdr, payload)) = open_frame(&k_c2s, &buf[..n]) else {
                    guard.bad(src.ip(), now_ms);
                    continue; // silence: nothing is ever answered to unauthenticated datagrams
                };
                guard.good(src.ip(), now_ms);
                let is_syn = hdr.flags & flags::IS_CTRL != 0 && payload.first() == Some(&CTRL_SYN);

                let existing = sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&hdr.session_id)
                    .map(|(_, s)| s.clone());

                if let Some(s_tx) = existing {
                    if is_syn {
                        // our SYN-ACK was lost: repeat it
                        let sa = seal(
                            &k_s2c,
                            hdr.session_id,
                            &mut ctr,
                            flags::IS_CTRL,
                            &[CTRL_SYN_ACK],
                            16,
                        );
                        let _ = sock.send_to(&sa, src).await;
                    } else {
                        let _ = s_tx.try_send(Inbound {
                            fl: hdr.flags,
                            payload,
                            src,
                        });
                    }
                    continue;
                }
                if !is_syn {
                    continue;
                }
                {
                    let g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if g.len() >= MAX_SESSIONS {
                        continue;
                    }
                    if g.values().filter(|(ip, _)| *ip == src.ip()).count() >= MAX_SESSIONS_PER_IP {
                        continue;
                    }
                }
                let sa = seal(
                    &k_s2c,
                    hdr.session_id,
                    &mut ctr,
                    flags::IS_CTRL,
                    &[CTRL_SYN_ACK],
                    16,
                );
                let _ = sock.send_to(&sa, src).await;

                let (s_tx, s_rx) = mpsc::channel::<Inbound>(512);
                sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(hdr.session_id, (src.ip(), s_tx));
                let sessions_rm = sessions.clone();
                let sid = hdr.session_id;
                let stream = spawn_session(
                    sid,
                    k_s2c.clone(),
                    sock.clone(),
                    src,
                    s_rx,
                    Some(Box::new(move || {
                        sessions_rm
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&sid);
                    })),
                );
                if tx_acc.send((stream, src)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            rx_accepted: rx_acc,
        })
    }

    pub async fn accept(&mut self) -> Option<(BoxRw, SocketAddr)> {
        self.rx_accepted.recv().await
    }
}
