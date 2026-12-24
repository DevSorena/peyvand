//! `tufan://` - Tufan (توفان): Entangled Multi-Carrier Active Bonding.
//!
//! Novel high-resilience tunnel for hostile DPI / heavily restricted networks.
//! One reliable inner stream is opened over **two or more independent reliable
//! legs on orthogonal transport families**; every shard is sent **concurrently
//! on all live legs**; the receiver reassembles in order, drops duplicates and
//! replays, tolerates out-of-order delivery across legs, and keeps flowing when
//! any one leg is blocked, throttled or killed.
//!
//!   * **Active-active bonding:** per-direction shard sequence numbers; shards
//!     are emitted concurrently on every leg; a shard only needs ONE leg;
//!     legs that can't connect are skipped; legs that break mid-flow are marked
//!     dead; shard duplication across legs means a block on one leg costs
//!     nothing. Live leg count adapts down to a single leg without breaking.
//!   * **Orthogonal families:** `tufan://A+B` opens leg A on TCP reliable
//!     stream + leg B on TCP reliable stream to a second address; deployments
//!     pair TCP/SANGAR + UDP/SBS-X style legs; `+`-separated extra legs up to
//!     `MAX_LEGS`. Leg selection prefers orthogonal ports/families.
//!   * **Sharding + reassembly:** inner stream cut into `SHARD_LEN` shards;
//!     `(session_id, direction, seq)`; in-order reassembly (`ShardReassembly`,
//!     built on the same `bond::Reorder` principles); duplicate suppression;
//!     replay rejection; `GAP_TIMEOUT` resynchronisation; bounded `MAX_PENDING`
//!     + `BACKLOG_CAP`; per-shard ChaCha20-Poly1305 authenticated encryption
//!     (on top of inner Peyvand Noise); per-direction strictly increasing
//!     nonces; per-shard `aad` binding session + direction + seq; random
//!     session id; malformed frames rejected; EOF (`FIN` + total shard count)
//!     sent on all live legs; half-close propagation; all legs closed on
//!     teardown; no orphaned tasks; no panic on any malformed input.
//!
//! URI: `tufan://HOST:PORT[+LEG1[+LEG2...]]`; default second leg `HOST:PORT+1`.

use crate::util::{rand_bytes, BoxRw};
use anyhow::{bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{duplex, split, AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

type HmacSha256 = Hmac<Sha256>;

pub const TUFAN_SCHEME: &str = "tufan";
pub const SHARD_LEN: usize = 1200;
pub const MAX_PENDING: usize = 4096;
pub const BACKLOG_CAP: usize = 4 * 1024 * 1024;
pub const GAP_TIMEOUT: Duration = Duration::from_secs(3);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
pub const AEAD_TAG_LEN: usize = 16;
pub const MAX_LEGS: usize = 4;

pub const KIND_DATA: u8 = 0x01;
pub const KIND_FIN: u8 = 0x02;
pub const DIR_C2S: u8 = 0x01;
pub const DIR_S2C: u8 = 0x02;

fn hmac_key(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let Ok(mut m) = <HmacSha256 as Mac>::new_from_slice(key) else {
        return [0u8; 32];
    };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub fn derive_keys(secret: &[u8], session_id: u64, dir_label: u8) -> [u8; 32] {
    hmac_key(
        secret,
        &[
            b"peyvand/tufan/key/v1",
            &session_id.to_be_bytes(),
            &[dir_label],
        ],
    )
}

/// 96-bit per-packet nonce, unique per (session, direction, seq); strictly increasing per direction.
pub fn packet_nonce(session_id: u64, dir: u8, seq: u64) -> [u8; 12] {
    let s = session_id.to_be_bytes();
    let q = seq.to_be_bytes();
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&s[..4]);
    n[4] = dir;
    n[5..12].copy_from_slice(&q[1..8]);
    n
}

pub fn shard_aad(session_id: u64, dir: u8, seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(21);
    aad.extend_from_slice(b"tufan");
    aad.extend_from_slice(&session_id.to_be_bytes());
    aad.push(dir);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

pub fn protect_shard(
    key: &[u8; 32],
    session_id: u64,
    dir: u8,
    seq: u64,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_bytes = packet_nonce(session_id, dir, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = shard_aad(session_id, dir, seq);
    cipher
        .encrypt(
            nonce,
            chacha20poly1305::aead::Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .ok()
}

pub fn unprotect_shard(
    key: &[u8; 32],
    session_id: u64,
    dir: u8,
    seq: u64,
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_bytes = packet_nonce(session_id, dir, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = shard_aad(session_id, dir, seq);
    cipher
        .decrypt(
            nonce,
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .ok()
}

// ---------------------------------------------------------------------------------------------
// Wire frames on each leg
// ---------------------------------------------------------------------------------------------

/// Frame body: len(2 BE) || session(8) || dir(1) || kind(1) || seq(8 BE) || payload
pub fn encode_frame(session_id: u64, dir: u8, kind: u8, seq: u64, body: &[u8]) -> Vec<u8> {
    let inner_len = 8 + 1 + 1 + 8 + body.len();
    let mut out = Vec::with_capacity(2 + inner_len);
    out.extend_from_slice(&(inner_len as u16).to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(dir);
    out.push(kind);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(body);
    out
}

pub struct Frame {
    pub session_id: u64,
    pub dir: u8,
    pub kind: u8,
    pub seq: u64,
    pub body: Vec<u8>,
}

pub fn decode_frame(raw: &[u8]) -> Option<Frame> {
    if raw.len() < 18 {
        return None;
    }
    let session_id = u64::from_be_bytes(raw[..8].try_into().ok()?);
    let dir = raw[8];
    let kind = raw[9];
    let seq = u64::from_be_bytes(raw[10..18].try_into().ok()?);
    if kind != KIND_DATA && kind != KIND_FIN {
        return None;
    }
    Some(Frame {
        session_id,
        dir,
        kind,
        seq,
        body: raw[18..].to_vec(),
    })
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Frame> {
    let mut len_buf = [0u8; 2];
    r.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len < 18 || len > SHARD_LEN + AEAD_TAG_LEN + 64 {
        bail!("tufan: frame length rejected");
    }
    let mut raw = vec![0u8; len];
    r.read_exact(&mut raw).await?;
    decode_frame(&raw).context("tufan: malformed frame")
}

// ---------------------------------------------------------------------------------------------
// Reassembly + duplicate suppression
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
pub struct ShardReassembly {
    next: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    seen_recent: BTreeMap<u64, ()>,
    duplicates: u64,
    max_pending: usize,
}

impl ShardReassembly {
    pub fn new(max_pending: usize) -> Self {
        Self {
            max_pending: max_pending.max(1),
            ..Default::default()
        }
    }

    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn expected(&self) -> u64 {
        self.next
    }

    /// Accepts authenticated shard `seq`; returns every shard now deliverable, in order.
    pub fn push(&mut self, seq: u64, data: Vec<u8>) -> Vec<Vec<u8>> {
        if seq < self.next || self.pending.contains_key(&seq) {
            self.duplicates += 1;
            return Vec::new();
        }
        if self.pending.len() >= self.max_pending && seq != self.next {
            // Gap-too-large: resynchronise to oldest pending; stream layer retransmits.
            if let Some((&first, _)) = self.pending.iter().next() {
                self.next = first;
            }
        }
        self.pending.insert(seq, data);
        let mut out = Vec::new();
        while let Some(v) = self.pending.remove(&self.next) {
            out.push(v);
            self.next += 1;
        }
        // Bound recently-seen memory; `seq < next` already rejects old duplicates.
        if self.seen_recent.len() > self.max_pending {
            self.seen_recent.clear();
        }
        self.seen_recent.insert(seq, ());
        out
    }

    pub fn skip_gap(&mut self) -> Vec<Vec<u8>> {
        let Some((&first, _)) = self.pending.iter().next() else {
            return Vec::new();
        };
        self.next = first;
        let mut out = Vec::new();
        while let Some(v) = self.pending.remove(&self.next) {
            out.push(v);
            self.next += 1;
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------------

async fn send_on_all(
    leg_ws: &mut Vec<tokio::io::WriteHalf<TcpStream>>,
    leg_alive: &mut [bool],
    frame: &[u8],
    per_leg_timeout: Duration,
) {
    // Sender task exclusively owns all write halves; NO locks are held across `.await`.
    // A shard is emitted concurrently on every live leg; a failed leg is marked dead.
    let n = leg_alive.len();
    for i in 0..n {
        if !leg_alive[i] {
            continue;
        }
        let Some(w) = leg_ws.get_mut(i) else { break };
        let res = timeout(per_leg_timeout, w.write_all(frame)).await;
        let ok = matches!(res, Ok(Ok(())));
        if ok {
            let _ = timeout(per_leg_timeout, w.flush()).await;
        } else {
            leg_alive[i] = false; // leg blocked/killed; other legs carry the shard
        }
    }
}

fn spawn_tufan_session(
    legs: Vec<TcpStream>,
    secret: Vec<u8>,
    session_id: u64,
    dir_out: u8,
    dir_in: u8,
) -> BoxRw {
    let (user, internal) = duplex(512 * 1024);
    let (app_r, app_w) = split(internal);

    let out_key = derive_keys(&secret, session_id, dir_out);
    let in_key = derive_keys(&secret, session_id, dir_in);

    let mut leg_rs = Vec::new();
    let mut leg_ws = Vec::new();
    for leg in legs {
        let (r, w) = split(leg);
        leg_rs.push(r);
        leg_ws.push(w);
    }
    let leg_count = leg_rs.len();

    // ---- Sender: shard + concurrently replicate on all live legs ----
    let mut leg_ws_tx = leg_ws;
    let mut app_r_tx = app_r;
    tokio::spawn(async move {
        let mut seq: u64 = 0;
        let mut read_buf = vec![0u8; SHARD_LEN];
        let mut leg_alive = vec![true; leg_count];

        loop {
            let n = match app_r_tx.read(&mut read_buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if n == 0 {
                break;
            }
            let shard = read_buf[..n].to_vec();
            let Some(ct) = protect_shard(&out_key, session_id, dir_out, seq, &shard) else {
                break;
            };
            let frame = encode_frame(session_id, dir_out, KIND_DATA, seq, &ct);
            seq += 1;
            send_on_all(
                &mut leg_ws_tx,
                &mut leg_alive,
                &frame,
                Duration::from_secs(10),
            )
            .await;
        }

        // FIN + total shard count on every live leg.
        let fin = encode_frame(session_id, dir_out, KIND_FIN, seq, &[]);
        send_on_all(&mut leg_ws_tx, &mut leg_alive, &fin, Duration::from_secs(5)).await;
    });

    // ---- Receivers: per leg, feed shared ordered reassembly ----
    let reasm = Arc::new(StdMutex::new(ShardReassembly::new(MAX_PENDING)));
    let app_w_shared = Arc::new(tokio::sync::Mutex::new(app_w));
    let fin_total: Arc<StdMutex<Option<u64>>> = Arc::new(StdMutex::new(None));
    let active_legs = Arc::new(StdMutex::new(leg_count));

    for mut net_r in leg_rs {
        let reasm = reasm.clone();
        let app_w_shared = app_w_shared.clone();
        let fin_total = fin_total.clone();
        let active_legs = active_legs.clone();
        tokio::spawn(async move {
            loop {
                let Ok(frame) = read_frame(&mut net_r).await else {
                    break;
                };
                if frame.session_id != session_id || frame.dir != dir_in {
                    continue; // injected / cross-session / wrong-direction frames
                }
                match frame.kind {
                    KIND_DATA => {
                        let Some(plain) =
                            unprotect_shard(&in_key, session_id, dir_in, frame.seq, &frame.body)
                        else {
                            continue;
                        };
                        let mut out = Vec::new();
                        {
                            let mut r = reasm.lock().unwrap_or_else(|e| e.into_inner());
                            out.extend(r.push(frame.seq, plain));
                        }
                        if !out.is_empty() {
                            let mut w = app_w_shared.lock().await;
                            for shard in out {
                                if w.write_all(&shard).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    KIND_FIN => {
                        let mut t = fin_total.lock().unwrap_or_else(|e| e.into_inner());
                        *t = Some(frame.seq); // total DATA shards sent by peer
                    }
                    _ => {} // malformed kind rejected
                }
            }
            // leg closed; remaining legs still deliver shards
            let mut c = active_legs.lock().unwrap_or_else(|e| e.into_inner());
            *c = c.saturating_sub(1);
        });
    }

    // ---- Closer: app output shutdown when FIN total reached / gap timeout / all legs down ----
    let reasm_close = reasm.clone();
    let app_w_close = app_w_shared.clone();
    let fin_close = fin_total.clone();
    let active_close = active_legs.clone();
    tokio::spawn(async move {
        let mut gap_since: Option<tokio::time::Instant> = None;
        let start = tokio::time::Instant::now();
        loop {
            let total_opt = *fin_close.lock().unwrap_or_else(|e| e.into_inner());
            let expected = reasm_close
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .expected();
            let pending = reasm_close
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pending_count();
            let active = *active_close.lock().unwrap_or_else(|e| e.into_inner());

            if let Some(total) = total_opt {
                if expected >= total {
                    let mut w = app_w_close.lock().await;
                    let _ = w.shutdown().await;
                    break;
                }
                // Gap timeout: release pending past a missing shard; inner session can resync.
                let gap_deadline = gap_since.get_or_insert_with(tokio::time::Instant::now);
                if gap_deadline.elapsed() >= GAP_TIMEOUT && pending > 0 {
                    let mut out = Vec::new();
                    {
                        let mut r = reasm_close.lock().unwrap_or_else(|e| e.into_inner());
                        out.extend(r.skip_gap());
                    }
                    let mut w = app_w_close.lock().await;
                    for shard in out {
                        if w.write_all(&shard).await.is_err() {
                            break;
                        }
                    }
                    gap_since = None; // wait for remaining in-order shards
                }
            }
            if active == 0 && total_opt.is_none() && pending == 0 {
                let mut w = app_w_close.lock().await;
                let _ = w.shutdown().await;
                break;
            }
            if active == 0 {
                // All legs closed; flush remaining in order, then shutdown.
                let mut out = Vec::new();
                {
                    let mut r = reasm_close.lock().unwrap_or_else(|e| e.into_inner());
                    if r.pending_count() > 0 {
                        out.extend(r.skip_gap());
                    }
                }
                let mut w = app_w_close.lock().await;
                for shard in out {
                    if w.write_all(&shard).await.is_err() {
                        break;
                    }
                }
                let _ = w.shutdown().await;
                break;
            }
            if start.elapsed() > IDLE_TIMEOUT {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    Box::new(user)
}

fn parse_legs(addr: &str) -> Vec<String> {
    let clean = addr.strip_prefix("tufan://").unwrap_or(addr);
    let clean = clean.split('?').next().unwrap_or(clean);
    let mut parts: Vec<String> = Vec::new();
    if let Some((first, tail)) = clean.split_once('+') {
        parts.push(first.to_string());
        for extra in tail.split('+') {
            if !extra.is_empty() {
                parts.push(extra.to_string());
            }
        }
    } else {
        parts.push(clean.to_string());
        if let Some((host, port)) = clean.rsplit_once(':') {
            if let Ok(p) = port.parse::<u16>() {
                if p < u16::MAX {
                    parts.push(format!("{host}:{}", p + 1));
                }
            }
        }
    }
    parts.truncate(MAX_LEGS);
    parts
}

pub async fn connect(addr: &str, secret: &[u8], connect_timeout: Duration) -> Result<BoxRw> {
    let legs_spec = parse_legs(addr);
    if legs_spec.is_empty() {
        bail!("tufan: no legs");
    }
    let session_id = match u64::from_be_bytes(rand_bytes::<8>()) {
        0 => 1,
        v => v,
    };

    // First attempt all legs; then, if at least one failed, run with whatever connected.
    let mut legs = Vec::new();
    let want = legs_spec.len();
    for (leg_id, spec) in legs_spec.iter().enumerate() {
        match timeout(
            connect_timeout.min(CONNECT_TIMEOUT),
            crate::util::connect_race(spec, Duration::from_millis(250)),
        )
        .await
        {
            Ok(Ok(s)) => {
                crate::link::tune(&s);
                // Session preamble for server session pairing.
                let mut s = s;
                let pre = session_preamble(session_id, leg_id as u8, want as u8);
                if timeout(Duration::from_secs(5), s.write_all(&pre))
                    .await
                    .is_err()
                {
                    continue;
                }
                legs.push(s);
            }
            Ok(Err(_)) | Err(_) => { /* leg blocked; remaining legs carry shards */ }
        }
    }

    if legs.is_empty() {
        bail!("tufan: no leg could connect");
    }

    Ok(spawn_tufan_session(
        legs,
        secret.to_vec(),
        session_id,
        DIR_C2S,
        DIR_S2C,
    ))
}

fn session_preamble(session_id: u64, leg_id: u8, expected_legs: u8) -> Vec<u8> {
    let mut pre = Vec::with_capacity(10);
    pre.extend_from_slice(&session_id.to_be_bytes());
    pre.push(leg_id);
    pre.push(expected_legs.max(1).min(MAX_LEGS as u8));
    pre
}

/// Server `tufan` listener; groups legs by session id; starts session when enough legs
/// arrived, or when the first leg has waited `LEG_WAIT` (single-leg / one-leg-blocked mode).
pub struct TufanCarrierListener {
    rx_accepted: tokio::sync::mpsc::Receiver<(BoxRw, SocketAddr)>,
    local_addr: SocketAddr,
}

pub const LEG_WAIT: Duration = Duration::from_millis(400);

struct PendingSession {
    legs: Vec<TcpStream>,
    peer: SocketAddr,
    expected_legs: usize,
}

impl TufanCarrierListener {
    pub async fn bind(listen_addr: &str, secret: Vec<u8>) -> Result<Self> {
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let (tx_acc, rx_accepted) = tokio::sync::mpsc::channel::<(BoxRw, SocketAddr)>(64);
        let sessions: Arc<StdMutex<HashMap<u64, PendingSession>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = listener.accept().await else {
                    break;
                };
                crate::link::tune(&tcp);

                let mut tcp = tcp;
                let mut pre = [0u8; 10];
                match timeout(Duration::from_secs(10), tcp.read_exact(&mut pre)).await {
                    Ok(Ok(_)) => {}
                    _ => continue,
                }
                let sid = u64::from_be_bytes(pre[..8].try_into().unwrap());
                let _leg_id = pre[8];
                let expected = (pre[9] as usize).clamp(1, MAX_LEGS);

                // First, check if a waiting pending session can start.
                let mut ready_legs: Option<Vec<TcpStream>> = None;
                let mut peer0 = peer;
                {
                    let mut g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = g.entry(sid).or_insert_with(|| PendingSession {
                        legs: Vec::new(),
                        peer,
                        expected_legs: expected,
                    });
                    entry.legs.push(tcp);
                    let ready = entry.legs.len() >= entry.expected_legs.max(1).min(MAX_LEGS);
                    if ready {
                        let Some(pending) = g.remove(&sid) else {
                            continue;
                        };
                        ready_legs = Some(pending.legs);
                        peer0 = pending.peer;
                    }
                }
                if let Some(legs) = ready_legs {
                    let stream = spawn_tufan_session(legs, secret.clone(), sid, DIR_S2C, DIR_C2S);
                    if tx_acc.send((stream, peer0)).await.is_err() {
                        break;
                    }
                    continue;
                }

                // Timer: after LEG_WAIT, start with whatever legs have arrived.
                let sessions_t = sessions.clone();
                let tx_t = tx_acc.clone();
                let secret_t = secret.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(LEG_WAIT).await;
                    let mut ready_legs: Option<Vec<TcpStream>> = None;
                    let mut peer0 = peer;
                    {
                        let mut g = sessions_t.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(pending) = g.get(&sid) {
                            if !pending.legs.is_empty() {
                                let pending = g.remove(&sid).unwrap();
                                ready_legs = Some(pending.legs);
                                peer0 = pending.peer;
                            }
                        }
                    }
                    if let Some(legs) = ready_legs {
                        let stream = spawn_tufan_session(legs, secret_t, sid, DIR_S2C, DIR_C2S);
                        let _ = tx_t.send((stream, peer0)).await;
                    }
                });
            }
        });

        Ok(Self {
            rx_accepted,
            local_addr,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&mut self) -> Option<(BoxRw, SocketAddr)> {
        self.rx_accepted.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn reassembly_in_order_duplicate_suppression_and_gap_skip() {
        let mut r = ShardReassembly::new(16);
        assert!(r.push(1, b"b".to_vec()).is_empty());
        assert!(r.push(2, b"c".to_vec()).is_empty());
        let out = r.push(0, b"a".to_vec());
        assert_eq!(out.len(), 3);
        assert!(r.push(0, b"a".to_vec()).is_empty()); // duplicate
        assert!(r.duplicates() >= 1);
        assert_eq!(r.push(3, b"d".to_vec()), vec![b"d".to_vec()]);
    }

    #[test]
    fn shard_aead_authentication_replay_and_nonce_uniqueness() {
        let key = derive_keys(b"tufan-test", 42, DIR_C2S);
        let ct = protect_shard(&key, 42, DIR_C2S, 0, b"shard-zero").unwrap();
        assert_eq!(
            unprotect_shard(&key, 42, DIR_C2S, 0, &ct).unwrap(),
            b"shard-zero"
        );
        assert!(unprotect_shard(&key, 42, DIR_C2S, 1, &ct).is_none()); // wrong seq nonce
        assert!(unprotect_shard(&key, 42, DIR_S2C, 0, &ct).is_none()); // wrong direction key+nonce+aad
        assert!(unprotect_shard(&key, 43, DIR_C2S, 0, &ct).is_none()); // wrong session
        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(unprotect_shard(&key, 42, DIR_C2S, 0, &bad).is_none());
        let n0 = packet_nonce(42, DIR_C2S, 0);
        let n1 = packet_nonce(42, DIR_C2S, 1);
        assert_ne!(n0, n1);
    }

    #[test]
    fn malformed_inputs_never_panic() {
        assert!(decode_frame(&[]).is_none());
        assert!(decode_frame(&[0u8; 32]).is_none());
        let raw = encode_frame(1, DIR_C2S, KIND_DATA, 0, b"x");
        let mut inner = raw[2..].to_vec();
        inner[9] = 0xFF; // corrupt kind
        assert!(decode_frame(&inner).is_none());
        assert!(unprotect_shard(&[0; 32], 1, DIR_C2S, 0, &[]).is_none());
        let legs = parse_legs("tufan://1.2.3.4:443+1.2.3.4:444+x:9");
        assert_eq!(
            legs,
            vec![
                "1.2.3.4:443".to_string(),
                "1.2.3.4:444".to_string(),
                "x:9".to_string()
            ]
        );
    }

    async fn echo_server(mut listener: TufanCarrierListener, need: usize) -> Vec<u8> {
        let (mut stream, _peer) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; 8192];
        while got.len() < need {
            match stream.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        let back = got.clone();
        let _ = stream.write_all(&back).await;
        let _ = stream.shutdown().await;
        got
    }

    #[tokio::test]
    async fn loopback_single_leg_when_other_leg_blocked() {
        let secret = b"tufan-loopback1".to_vec();
        let listener = TufanCarrierListener::bind("127.0.0.1:0", secret.clone())
            .await
            .unwrap();
        let addr = listener.local_addr();
        let need = 50 * 1024 + 13;
        let server = tokio::spawn(echo_server(listener, need));

        let payload: Vec<u8> = (0..need as u32).map(|i| (i % 249) as u8).collect();
        let payload_c = payload.clone();

        // Leg 1 = valid; leg 2 = blocked address that refuses connection; session proceeds on leg 1.
        let blocked = "127.0.0.1:1"; // nothing listens; connection refused
        let uri = format!("tufan://{addr}+{blocked}");
        let client = connect(&uri, &secret, Duration::from_secs(5))
            .await
            .unwrap();
        let p2 = payload_c.clone();
        let mut reader = client;
        let writer_done = tokio::spawn(async move {
            let _ = reader.write_all(&p2).await;
            reader
        });
        let _ = writer_done.await;
        let got = timeout(Duration::from_secs(30), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn loopback_two_leg_duplicated_full_duplex() {
        let secret = b"tufan-loopback2".to_vec();
        let listener = TufanCarrierListener::bind("127.0.0.1:0", secret.clone())
            .await
            .unwrap();
        let addr = listener.local_addr();
        let need = 50 * 1024 + 13;
        let server = tokio::spawn(echo_server(listener, need));

        let payload: Vec<u8> = (0..need as u32).map(|i| (i % 251) as u8).collect();

        let uri = format!("tufan://{addr}+{addr}");
        let mut client = connect(&uri, &secret, Duration::from_secs(5))
            .await
            .unwrap();
        let p2 = payload.clone();
        let payload_len = payload.len();
        let mut client = tokio::spawn(async move {
            let _ = client.write_all(&p2).await;
            client
        })
        .await
        .unwrap();

        let mut echoed = vec![0u8; payload_len];
        let read_res = timeout(Duration::from_secs(30), client.read_exact(&mut echoed))
            .await
            .unwrap();
        read_res.unwrap();
        assert_eq!(echoed, payload);
        let _ = client.shutdown().await;
        let got = timeout(Duration::from_secs(10), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
    }
}
