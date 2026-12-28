//! Lightweight Stream Multiplexer over Noise `Link` with carrier-level keepalive,
//! automatic coordinated Noise session rotation (Rekeying), and Turbo-Tunnel Live Session
//! Resumption (`CMD_RESUME = 10`) decoupling TCP socket ownership from carrier lifetime.
//!
//! Wire framing inside each encrypted Noise message (5-byte header):
//!   `[cmd: u8][stream_id: u32 BE][payload...]`
//!   - `1` (SYN):      Entry -> Exit, payload = SOCKS5-style target address (`[atyp, addr, port]`)
//!   - `2` (SYN_OK):   Exit -> Entry, target connected
//!   - `3` (SYN_ERR):  Exit -> Entry, target refused/unreachable
//!   - `4` (DATA):     Bidirectional stream data (up to `MUX_MAX_PAYLOAD` bytes)
//!   - `5` (FIN):      Bidirectional graceful half-close (EOF)
//!   - `6` (RST):      Bidirectional immediate stream abort
//!   - `7` (PING):     Carrier keepalive request
//!   - `8` (PONG):     Carrier keepalive response
//!   - `9` (REKEY):    Graceful carrier drain & rotation request (fresh Noise_IK DH handshake)
//!   - `10` (RESUME):  Turbo-Tunnel SessionOwner framing (`AttachReq`, `AttachAck`, `SeqData`, `SeqAck`, `SeqFin`)

use crate::link::{self, Link, CHUNK};
use crate::recovery::{AdaptiveRuntime, TransportEvent};
use crate::session_resume::{
    authorize_attach, compute_resume_proof, ResumeFrame, SessionId, SessionOwner, SessionRegistry,
    DEFAULT_SESSION_DETACH_TTL,
};
use crate::stats;
use crate::tizpar::{Flow, Scheduler, TunnelMethod, MAX_BATCH};
use crate::util::{parse_addr, resolve_validated};
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::{sleep, timeout};

pub const MUX_HDR_LEN: usize = 5;
pub const MUX_MAX_PAYLOAD: usize = CHUNK - MUX_HDR_LEN;
pub const MUX_MAX_STREAMS_PER_CARRIER: usize = 128;
/// Rotate carrier to a fresh Noise_IK DH session after 512 MiB or 15 minutes (Forward Secrecy).
pub const REKEY_MAX_BYTES: u64 = 512 * 1024 * 1024;
pub const REKEY_MAX_AGE: Duration = Duration::from_secs(15 * 60);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_CHAN_CAP: usize = 128;
const CARRIER_TX_CAP: usize = 512;
const EXIT_CARRIER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const CARRIER_WRITE_TIMEOUT: Duration = Duration::from_secs(20);

const CMD_SYN: u8 = 1;
const CMD_SYN_OK: u8 = 2;
const CMD_SYN_ERR: u8 = 3;
const CMD_DATA: u8 = 4;
const CMD_FIN: u8 = 5;
const CMD_RST: u8 = 6;
const CMD_PING: u8 = 7;
const CMD_PONG: u8 = 8;
const CMD_REKEY: u8 = 9;
pub const CMD_RESUME: u8 = 10;

#[inline]
fn encode_frame(cmd: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(MUX_HDR_LEN + payload.len());
    v.push(cmd);
    v.extend_from_slice(&stream_id.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

#[inline]
fn decode_header(buf: &[u8]) -> Option<(u8, u32, &[u8])> {
    if buf.len() < MUX_HDR_LEN {
        return None;
    }
    let cmd = buf[0];
    let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    Some((cmd, sid, &buf[MUX_HDR_LEN..]))
}

// All resume frames have outer stream id zero. Match the complete inner
// session id across attach/data/ACK/FIN and epochs, without decoding payloads.
fn frame_flow(frame: &[u8]) -> Flow {
    match decode_header(frame) {
        Some((CMD_RESUME, _, body)) => body
            .get(1..=crate::session_resume::SESSION_ID_LEN)
            .and_then(|id| id.try_into().ok())
            .map(Flow::Resume)
            .unwrap_or(Flow::Stream(0)),
        Some((_, sid, _)) => Flow::Stream(sid),
        None => Flow::Stream(0),
    }
}

// Split the original 512-frame budget between admission and scheduling.
// The writer never waits for a second frame, even on an idle carrier.
const LOOKAHEAD: usize = CARRIER_TX_CAP / 2;
struct Outbox {
    input: mpsc::Receiver<Vec<u8>>,
    scheduler: Option<Box<Scheduler>>,
    batch: Vec<Vec<u8>>,
}

impl Outbox {
    fn channel(method: TunnelMethod) -> (mpsc::Sender<Vec<u8>>, Self) {
        let enabled = method != TunnelMethod::Classic;
        let capacity = if enabled {
            CARRIER_TX_CAP - LOOKAHEAD
        } else {
            CARRIER_TX_CAP
        };
        let (tx, input) = mpsc::channel(capacity);
        (
            tx,
            Self {
                input,
                scheduler: enabled.then(Box::default),
                batch: Vec::new(),
            },
        )
    }

    // Cancellation-safe in select!/timeout: the sole await happens before
    // removing or reordering any ready item.
    async fn recv(&mut self) -> Option<Vec<u8>> {
        let Some(q) = &mut self.scheduler else {
            return self.input.recv().await;
        };
        if q.len() == 0 {
            let frame = self.input.recv().await?;
            if self.input.is_empty() {
                return Some(frame);
            }
            q.push(frame_flow(&frame), frame);
        }
        while q.len() < LOOKAHEAD {
            let Ok(frame) = self.input.try_recv() else {
                break;
            };
            q.push(frame_flow(&frame), frame);
        }
        q.pop_fitting(usize::MAX)
    }

    async fn write(&mut self, writer: &mut link::LinkWriter, first: Vec<u8>) -> Result<u64> {
        let mut bytes = first.len();
        let Some(q) = &mut self.scheduler else {
            writer.send(&first).await?;
            return Ok(bytes as u64);
        };
        if q.len() == 0 || bytes + 2 * link::FRAME_OVERHEAD >= CHUNK {
            writer.send(&first).await?;
        } else {
            self.batch.push(first);
            while self.batch.len() < MAX_BATCH {
                let wire = bytes + (self.batch.len() + 1) * link::FRAME_OVERHEAD;
                let Some(next) = q.pop_fitting(CHUNK.saturating_sub(wire)) else {
                    break;
                };
                bytes += next.len();
                self.batch.push(next);
            }
            writer.send_batch(&self.batch).await?;
            stats::TIZPAR_COALESCED.fetch_add((self.batch.len() - 1) as u64, Relaxed);
            self.batch.clear();
        }
        stats::TIZPAR_WRITES.fetch_add(1, Relaxed);
        Ok(bytes as u64)
    }
}

/// After one direction of a resumable stream has finished (EOF), the other direction gets this
/// long to finish before the session is torn down.
const HALF_CLOSE_GRACE: Duration = Duration::from_secs(60);

/// Run both directions of a stream. Finishes when both are done, when either fails, or when one
/// direction has been done for `HALF_CLOSE_GRACE` and the other still has not finished.
async fn join_half_closed<A, B>(up: A, down: B) -> Result<()>
where
    A: std::future::Future<Output = Result<()>>,
    B: std::future::Future<Output = Result<()>>,
{
    tokio::pin!(up);
    tokio::pin!(down);
    let (mut up_done, mut down_done) = (false, false);
    loop {
        tokio::select! {
            r = &mut up, if !up_done => { r?; up_done = true; }
            r = &mut down, if !down_done => { r?; down_done = true; }
            _ = sleep(HALF_CLOSE_GRACE), if up_done != down_done => return Ok(()),
        }
        if up_done && down_done {
            return Ok(());
        }
    }
}

enum StreamRx {
    Data(Vec<u8>),
    Fin,
    Rst,
}

pub enum MuxOpenResult {
    Opened(MuxStream),
    Refused,
    CarrierDead,
}

pub enum ResumableOpenResult {
    Opened(ResumableMuxStream),
    Refused,
    CarrierDead,
}

/// Resumable Entry-side TCP stream backed by a carrier-independent `SessionOwner`.
/// Survives carrier death/rekeying without resetting the local client TCP socket.
pub struct ResumableMuxStream {
    pub owner: Arc<SessionOwner>,
    to_socket_rx: mpsc::Receiver<Vec<u8>>,
    registry: Arc<SessionRegistry>,
}

impl Drop for ResumableMuxStream {
    fn drop(&mut self) {
        self.owner.close();
        self.registry.remove(&self.owner.session_id);
    }
}

impl ResumableMuxStream {
    pub async fn send_data(&self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(MUX_MAX_PAYLOAD.saturating_sub(64)) {
            self.owner
                .send_from_socket(chunk.to_vec(), DEFAULT_SESSION_DETACH_TTL)
                .await?;
        }
        Ok(())
    }

    pub async fn recv_chunk(&mut self) -> Option<Vec<u8>> {
        self.to_socket_rx.recv().await
    }

    pub async fn pipe_tcp(
        mut self,
        tcp: TcpStream,
        adaptive: Option<Arc<AdaptiveRuntime>>,
    ) -> Result<()> {
        stats::STREAMS_TOTAL.fetch_add(1, Relaxed);
        stats::STREAMS_ACTIVE.fetch_add(1, Relaxed);
        let r = self.pipe_tcp_inner(tcp, adaptive.as_deref()).await;
        stats::STREAMS_ACTIVE.fetch_sub(1, Relaxed);
        r
    }

    async fn pipe_tcp_inner(
        &mut self,
        tcp: TcpStream,
        adaptive: Option<&AdaptiveRuntime>,
    ) -> Result<()> {
        let (mut tr, mut tw) = tcp.into_split();
        let owner_up = self.owner.clone();
        let transferred = AtomicU64::new(0);
        let max_chunk = MUX_MAX_PAYLOAD.saturating_sub(64);

        let up = async {
            let mut buf = vec![0u8; max_chunk];
            let mut pacer = crate::util::Pacer::new();
            loop {
                let lim = adaptive
                    .map(|a| a.current_chunk_size().min(max_chunk))
                    .unwrap_or(max_chunk);
                let n = tr.read(&mut buf[..lim]).await?;
                if n == 0 {
                    // client finished sending: tell the exit (in order, after the data) and keep
                    // the session open so the response can still arrive
                    let _ = owner_up.send_fin(DEFAULT_SESSION_DETACH_TTL).await;
                    return Ok::<(), anyhow::Error>(());
                }
                stats::BYTES_UP.fetch_add(n as u64, Relaxed);
                transferred.fetch_add(n as u64, Relaxed);
                owner_up
                    .send_from_socket(buf[..n].to_vec(), DEFAULT_SESSION_DETACH_TTL)
                    .await?;
                if let Some(a) = adaptive {
                    pacer.pace(a.current_pacing_us()).await;
                }
            }
        };

        let down = async {
            let mut got_eof = false;
            while let Some(chunk) = self.to_socket_rx.recv().await {
                if chunk.is_empty() {
                    got_eof = true;
                    break; // in-band EOF from the exit: the target closed
                }
                stats::BYTES_DOWN.fetch_add(chunk.len() as u64, Relaxed);
                transferred.fetch_add(chunk.len() as u64, Relaxed);
                tw.write_all(&chunk).await?;
            }
            let _ = tw.shutdown().await;
            if !got_eof {
                bail!("resumable session closed before EOF");
            }
            Ok::<(), anyhow::Error>(())
        };

        let res = join_half_closed(up, down).await;
        if res.is_ok() {
            if let Some(a) = adaptive {
                a.record(
                    TransportEvent::StreamOk {
                        bytes: transferred.load(Relaxed),
                    },
                    0,
                );
            }
        }
        res?;
        Ok(())
    }
}

/// Client-side (Entry) multiplexed stream handle over a shared `MuxCarrier`.
pub struct MuxStream {
    id: u32,
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<StreamRx>,
    carrier: Arc<MuxCarrier>,
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        self.carrier.remove_stream(self.id);
    }
}

/// Independent sender for the forwarder. The receive half keeps the stream's
/// registration alive until both local socket directions have finished.
pub(crate) enum ForwardWriter {
    Plain(u32, mpsc::Sender<Vec<u8>>),
    Resume(Arc<SessionOwner>),
}

impl ForwardWriter {
    pub(crate) async fn send(&self, data: &[u8]) -> Result<()> {
        match self {
            Self::Plain(sid, tx) => {
                let cmd = if data.is_empty() { CMD_FIN } else { CMD_DATA };
                tx.send(encode_frame(cmd, *sid, data))
                    .await
                    .map_err(|_| anyhow::anyhow!("mux carrier closed"))
            }
            Self::Resume(owner) if data.is_empty() => {
                owner.send_fin(DEFAULT_SESSION_DETACH_TTL).await
            }
            Self::Resume(owner) => {
                owner
                    .send_from_socket(data.to_vec(), DEFAULT_SESSION_DETACH_TTL)
                    .await
            }
        }
    }
}

impl MuxStream {
    pub(crate) fn forward_writer(&self) -> ForwardWriter {
        ForwardWriter::Plain(self.id, self.tx.clone())
    }

    pub(crate) fn abort_forward(&self) {
        let _ = self.tx.try_send(encode_frame(CMD_RST, self.id, &[]));
    }

    pub async fn send_data(&self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(MUX_MAX_PAYLOAD) {
            self.tx
                .send(encode_frame(CMD_DATA, self.id, chunk))
                .await
                .map_err(|_| anyhow::anyhow!("mux carrier closed"))?;
        }
        Ok(())
    }

    pub async fn send_fin(&self) -> Result<()> {
        let _ = self.tx.send(encode_frame(CMD_FIN, self.id, &[])).await;
        Ok(())
    }

    pub async fn recv_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        match self.rx.recv().await {
            Some(StreamRx::Data(b)) => Ok(Some(b)),
            Some(StreamRx::Fin) | None => Ok(None),
            Some(StreamRx::Rst) => bail!("mux stream reset by peer"),
        }
    }

    /// Pipe a local TCP stream through this multiplexed stream with adaptive chunking & pacing.
    pub async fn pipe_tcp(
        mut self,
        tcp: TcpStream,
        adaptive: Option<Arc<AdaptiveRuntime>>,
    ) -> Result<()> {
        stats::STREAMS_TOTAL.fetch_add(1, Relaxed);
        stats::STREAMS_ACTIVE.fetch_add(1, Relaxed);
        let r = self.pipe_tcp_inner(tcp, adaptive.as_deref()).await;
        stats::STREAMS_ACTIVE.fetch_sub(1, Relaxed);
        r
    }

    async fn pipe_tcp_inner(
        &mut self,
        tcp: TcpStream,
        adaptive: Option<&AdaptiveRuntime>,
    ) -> Result<()> {
        let (mut tr, mut tw) = tcp.into_split();
        let tx = self.tx.clone();
        let sid = self.id;
        let transferred = AtomicU64::new(0);

        let up = async {
            let mut buf = vec![0u8; MUX_MAX_PAYLOAD];
            let mut pacer = crate::util::Pacer::new();
            loop {
                let lim = adaptive
                    .map(|a| a.current_chunk_size().min(MUX_MAX_PAYLOAD))
                    .unwrap_or(MUX_MAX_PAYLOAD);
                let n = tr.read(&mut buf[..lim]).await?;
                if n == 0 {
                    let _ = tx.send(encode_frame(CMD_FIN, sid, &[])).await;
                    return Ok::<(), anyhow::Error>(());
                }
                stats::BYTES_UP.fetch_add(n as u64, Relaxed);
                transferred.fetch_add(n as u64, Relaxed);
                tx.send(encode_frame(CMD_DATA, sid, &buf[..n]))
                    .await
                    .map_err(|_| anyhow::anyhow!("mux carrier closed"))?;
                if let Some(a) = adaptive {
                    pacer.pace(a.current_pacing_us()).await;
                }
            }
        };

        let down = async {
            loop {
                match self.rx.recv().await {
                    Some(StreamRx::Data(b)) => {
                        stats::BYTES_DOWN.fetch_add(b.len() as u64, Relaxed);
                        transferred.fetch_add(b.len() as u64, Relaxed);
                        tw.write_all(&b).await?;
                    }
                    Some(StreamRx::Fin) | None => {
                        let _ = tw.shutdown().await;
                        return Ok::<(), anyhow::Error>(());
                    }
                    Some(StreamRx::Rst) => {
                        let _ = tw.shutdown().await;
                        if let Some(a) = adaptive {
                            a.record(
                                TransportEvent::EarlyReset {
                                    bytes_transferred: transferred.load(Relaxed),
                                },
                                0,
                            );
                        }
                        bail!("mux stream reset");
                    }
                }
            }
        };

        let res = tokio::try_join!(up, down);
        if res.is_err() {
            let _ = self.tx.try_send(encode_frame(CMD_RST, sid, &[]));
        } else if let Some(a) = adaptive {
            a.record(
                TransportEvent::StreamOk {
                    bytes: transferred.load(Relaxed),
                },
                0,
            );
        }
        res?;
        Ok(())
    }
}

/// One forwarder per attachment on both ends. Holding a strong sender to
/// our own receiver (or its owner) would keep every completed session alive.
fn resume_forwarder(
    owner: &Arc<SessionOwner>,
    carrier: &mpsc::Sender<Vec<u8>>,
) -> mpsc::Sender<ResumeFrame> {
    let (tx, mut rx) = mpsc::channel::<ResumeFrame>(STREAM_CHAN_CAP);
    let id = tx.downgrade();
    let owner = Arc::downgrade(owner);
    let carrier = carrier.clone();
    tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                frame = rx.recv() => match frame {
                    Some(frame) => frame,
                    None => return,
                },
                _ = carrier.closed() => break,
            };
            if carrier
                .send(encode_frame(CMD_RESUME, 0, &frame.encode()))
                .await
                .is_err()
            {
                break;
            }
        }
        // A late failure of an old forwarder must leave its replacement intact.
        if let (Some(owner), Some(tx)) = (owner.upgrade(), id.upgrade()) {
            owner.detach_if_same_sender(&tx);
        }
    });
    tx
}

struct CarrierState {
    pending_syn: HashMap<u32, oneshot::Sender<bool>>,
    /// session -> (epoch of the request, waiter). An ack only completes the request of the same epoch.
    pending_attach: HashMap<SessionId, (u32, oneshot::Sender<(bool, u64)>)>,
    streams: HashMap<u32, mpsc::Sender<StreamRx>>,
    resumable_owners: HashMap<SessionId, Arc<SessionOwner>>,
}

/// Entry-side multiplexed carrier running over a single authenticated Noise `Link`.
/// A carrier with work in flight that has not received a single frame for this long is treated as
/// frozen (silent black hole, middlebox stall) and replaced; resumable sessions move to another
/// carrier. Before this, a frozen carrier stayed "alive" forever and swallowed every stream on it.
const CARRIER_STALL: Duration = Duration::from_secs(25);
/// With work in flight, probe a quiet carrier after this long (any reply, even a PONG, proves life).
const CARRIER_PING_AFTER: Duration = Duration::from_secs(4);
/// Resumable sessions can move after repeated unanswered probes. Ordinary
/// streams cannot migrate, so retain their full stall allowance.
const RESUME_STALL: Duration = Duration::from_secs(12);

fn busy_stall_limit(resumable_only: bool, unanswered: usize) -> Duration {
    if resumable_only && unanswered >= 2 {
        RESUME_STALL
    } else {
        CARRIER_STALL
    }
}

/// An idle carrier is pinged by its writer (15 s active; 30/45 s in
/// adaptive idle modes, see pool::IdleMode); no frame at all for the
/// matching idle-dead threshold means dead.
pub struct MuxCarrier {
    tx: mpsc::Sender<Vec<u8>>,
    next_id: AtomicU32,
    active_streams: AtomicUsize,
    bytes_total: AtomicU64,
    alive: AtomicBool,
    draining: AtomicBool,
    created: Instant,
    /// Milliseconds since `created` at which the last frame arrived (stall detection).
    last_rx_ms: AtomicU64,
    /// Milliseconds since `created` at which the carrier became busy (0 = idle).
    busy_since_ms: AtomicU64,
    /// Wake a writer even if it is waiting on an empty data queue.
    probe: Notify,
    unanswered_probes: AtomicUsize,
    max_age: Duration,
    peer_pub: Vec<u8>,
    /// Exit address the underlying link was dialed to (steering/quarantine).
    addr: Option<String>,
    close_tx: watch::Sender<bool>,
    state: StdMutex<CarrierState>,
}

impl MuxCarrier {
    pub fn spawn(link: Link, max_age: Duration) -> Arc<Self> {
        Self::spawn_with_method(link, max_age, TunnelMethod::Classic)
    }

    pub(crate) fn spawn_with_method(
        link: Link,
        max_age: Duration,
        method: TunnelMethod,
    ) -> Arc<Self> {
        let peer_pub = link.peer_pub().unwrap_or_default().to_vec();
        let addr = link.addr().map(|a| a.to_string());
        let (mut lr, mut lw) = link.split();
        let (tx, mut rx) = Outbox::channel(method);
        let effective_max_age = max_age
            .min(crate::mayfly::rotate_age(REKEY_MAX_AGE))
            .max(Duration::from_secs(5));
        let (closed_tx, mut closed_rx) = watch::channel(false);
        let mut closed_wr_rx = closed_rx.clone();
        let carrier = Arc::new(Self {
            tx,
            next_id: AtomicU32::new(1),
            active_streams: AtomicUsize::new(0),
            bytes_total: AtomicU64::new(0),
            alive: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            created: Instant::now(),
            last_rx_ms: AtomicU64::new(0),
            busy_since_ms: AtomicU64::new(0),
            probe: Notify::new(),
            unanswered_probes: AtomicUsize::new(0),
            max_age: effective_max_age,
            peer_pub,
            addr,
            close_tx: closed_tx.clone(),
            state: StdMutex::new(CarrierState {
                pending_syn: HashMap::new(),
                pending_attach: HashMap::new(),
                streams: HashMap::new(),
                resumable_owners: HashMap::new(),
            }),
        });
        stats::MUX_CARRIERS_ACTIVE.fetch_add(1, Relaxed);

        // Writer task + idle CMD_PING keepalive (wakes immediately on stealth-idle close)
        let c_wr = carrier.clone();
        let closed_wr = closed_tx.clone();
        let closed_mon = closed_tx.clone();
        tokio::spawn(async move {
            let mut sent_rekey = false;
            loop {
                if !c_wr.alive.load(Relaxed) {
                    break;
                }
                let frame = tokio::select! {
                    biased;
                    _ = closed_rd_wait(&mut closed_wr_rx) => break,
                    _ = c_wr.probe.notified() => None,
                    res = timeout(Duration::from_secs(crate::pool::idle_mode().carrier_ping_secs()), rx.recv()) => match res {
                        Ok(Some(f)) => Some(f),
                        Ok(None) => break,
                        Err(_) => None,
                    }
                };
                let Some(frame) = frame else {
                    if !matches!(
                        timeout(
                            CARRIER_WRITE_TIMEOUT,
                            lw.send(&encode_frame(CMD_PING, 0, &[]))
                        )
                        .await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                    c_wr.unanswered_probes.fetch_add(1, Relaxed);
                    continue;
                };
                let Ok(Ok(flen)) = timeout(CARRIER_WRITE_TIMEOUT, rx.write(&mut lw, frame)).await
                else {
                    break;
                };
                let tot = c_wr.bytes_total.fetch_add(flen, Relaxed) + flen;
                if !sent_rekey
                    && (tot >= crate::mayfly::rotate_bytes()
                        || c_wr.created.elapsed() >= c_wr.max_age)
                {
                    sent_rekey = true;
                    c_wr.draining.store(true, Relaxed);
                    stats::REKEY_ROTATIONS.fetch_add(1, Relaxed);
                    let _ = timeout(
                        CARRIER_WRITE_TIMEOUT,
                        lw.send(&encode_frame(CMD_REKEY, 0, &[])),
                    )
                    .await;
                }
            }
            c_wr.mark_dead();
            let _ = closed_wr.send(true);
        });

        // Reader demux task (non-blocking per-stream dispatch so 1 slow stream never stalls carrier)
        let c_rd = carrier.clone();
        let closed_rd = closed_tx;
        tokio::spawn(async move {
            let mut plain = vec![0u8; CHUNK + 64];
            loop {
                let n = tokio::select! {
                    _ = closed_rd_wait(&mut closed_rx) => break,
                    r = lr.recv_into(&mut plain) => match r {
                        Ok(n) if n >= MUX_HDR_LEN => n,
                        _ => break,
                    }
                };
                c_rd.bytes_total.fetch_add(n as u64, Relaxed);
                c_rd.last_rx_ms
                    .store(c_rd.created.elapsed().as_millis() as u64, Relaxed);
                c_rd.unanswered_probes.store(0, Relaxed);
                let Some((cmd, sid, payload)) = decode_header(&plain[..n]) else {
                    continue;
                };
                match cmd {
                    CMD_SYN_OK | CMD_SYN_ERR => {
                        let waiter = c_rd
                            .state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .pending_syn
                            .remove(&sid);
                        if let Some(w) = waiter {
                            let _ = w.send(cmd == CMD_SYN_OK);
                        }
                    }
                    CMD_DATA => {
                        let tx_s = c_rd
                            .state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .streams
                            .get(&sid)
                            .cloned();
                        if let Some(tx_s) = tx_s {
                            match tx_s.try_send(StreamRx::Data(payload.to_vec())) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(item)) => {
                                    if !matches!(
                                        tokio::time::timeout(
                                            Duration::from_secs(2),
                                            tx_s.send(item)
                                        )
                                        .await,
                                        Ok(Ok(()))
                                    ) {
                                        c_rd.remove_stream(sid);
                                        let _ = c_rd.tx.try_send(encode_frame(CMD_RST, sid, &[]));
                                    }
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    c_rd.remove_stream(sid);
                                }
                            }
                        }
                    }
                    CMD_FIN | CMD_RST => {
                        let tx_s = {
                            let mut st = c_rd.state.lock().unwrap_or_else(|e| e.into_inner());
                            let tx_s = st.streams.remove(&sid);
                            c_rd.active_streams.store(st.streams.len(), Relaxed);
                            tx_s
                        };
                        if let Some(tx_s) = tx_s {
                            let _ = tx_s.try_send(if cmd == CMD_FIN {
                                StreamRx::Fin
                            } else {
                                StreamRx::Rst
                            });
                        }
                    }
                    CMD_PING => {
                        let _ = c_rd.tx.try_send(encode_frame(CMD_PONG, 0, &[]));
                    }
                    CMD_PONG => {}
                    CMD_REKEY => {
                        c_rd.draining.store(true, Relaxed);
                        stats::REKEY_ROTATIONS.fetch_add(1, Relaxed);
                    }
                    CMD_RESUME => {
                        if let Ok(rframe) = ResumeFrame::decode(payload) {
                            match rframe {
                                ResumeFrame::AttachAck {
                                    session_id,
                                    epoch: ack_epoch,
                                    peer_ack_seq,
                                    accepted,
                                } => {
                                    // A late ack of an older attempt (e.g. a "stale epoch" rejection)
                                    // must not complete or fail the attempt that is waiting now.
                                    let waiter = {
                                        let mut st =
                                            c_rd.state.lock().unwrap_or_else(|e| e.into_inner());
                                        match st.pending_attach.get(&session_id) {
                                            Some((e, _)) if *e == ack_epoch => {
                                                st.pending_attach.remove(&session_id)
                                            }
                                            _ => None,
                                        }
                                    };
                                    if let Some((_, w)) = waiter {
                                        let _ = w.send((accepted, peer_ack_seq));
                                    }
                                }
                                ResumeFrame::SeqData {
                                    session_id,
                                    epoch,
                                    seq,
                                    ack,
                                    payload,
                                } => {
                                    let owner = c_rd
                                        .state
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .resumable_owners
                                        .get(&session_id)
                                        .cloned();
                                    if let Some(ow) = owner {
                                        if let Ok(Some(ack_f)) =
                                            ow.enqueue_from_carrier(epoch, seq, ack, payload)
                                        {
                                            let _ = c_rd.tx.try_send(encode_frame(
                                                CMD_RESUME,
                                                0,
                                                &ack_f.encode(),
                                            ));
                                        }
                                    }
                                }
                                ResumeFrame::SeqAck {
                                    session_id, ack, ..
                                } => {
                                    if let Some(ow) = c_rd
                                        .state
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .resumable_owners
                                        .get(&session_id)
                                    {
                                        ow.apply_ack(ack);
                                    }
                                }
                                ResumeFrame::SeqSack {
                                    session_id,
                                    ack,
                                    ranges,
                                    ..
                                } => {
                                    if let Some(ow) = c_rd
                                        .state
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .resumable_owners
                                        .get(&session_id)
                                    {
                                        ow.apply_sack(ack, &ranges);
                                    }
                                }
                                ResumeFrame::SeqFin { session_id, .. } => {
                                    if let Some(ow) = c_rd
                                        .state
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .resumable_owners
                                        .remove(&session_id)
                                    {
                                        ow.close();
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            c_rd.mark_dead();
            let _ = closed_rd.send(true);
            stats::MUX_CARRIERS_ACTIVE.fetch_sub(1, Relaxed);
        });

        // Stall monitor: a frozen carrier never errors, so only silence can reveal it.
        let c_mon = carrier.clone();
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(2)).await;
                if !c_mon.alive.load(Relaxed) {
                    break;
                }
                let (busy, resumable_only) = {
                    let mut st = c_mon.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.resumable_owners.retain(|_, o| !o.closed.load(Relaxed));
                    let plain = !st.streams.is_empty() || !st.pending_syn.is_empty();
                    let resume = !st.pending_attach.is_empty() || !st.resumable_owners.is_empty();
                    (plain || resume, resume && !plain)
                };
                let now_ms = c_mon.created.elapsed().as_millis() as u64;
                let last_rx = c_mon.last_rx_ms.load(Relaxed);
                let quiet = if busy {
                    let bs = match c_mon.busy_since_ms.compare_exchange(
                        0,
                        now_ms.max(1),
                        Relaxed,
                        Relaxed,
                    ) {
                        Ok(_) => now_ms.max(1),
                        Err(prev) => prev,
                    };
                    Duration::from_millis(now_ms.saturating_sub(last_rx.max(bs)))
                } else {
                    c_mon.busy_since_ms.store(0, Relaxed);
                    c_mon.unanswered_probes.store(0, Relaxed);
                    Duration::from_millis(now_ms.saturating_sub(last_rx))
                };
                let limit = if busy {
                    busy_stall_limit(resumable_only, c_mon.unanswered_probes.load(Relaxed))
                } else {
                    Duration::from_secs(crate::pool::idle_mode().carrier_idle_dead_secs())
                };
                if quiet >= limit {
                    stats::log_err_rl(&format!(
                        "[mux] carrier silent for {}s with {} work in flight: replacing it",
                        quiet.as_secs(),
                        if busy { "streams" } else { "no" }
                    ));
                    c_mon.mark_dead();
                    let _ = closed_mon.send(true);
                    break;
                }
                if busy && quiet >= CARRIER_PING_AFTER {
                    c_mon.probe.notify_one();
                }
            }
        });

        carrier
    }

    fn mark_dead(&self) {
        // Mayfly: a carrier that was alive and not being drained by our own rotation just died on
        // its own. That is a data point about how long / how heavy a flow this path tolerates; a
        // graceful rotation is evidence that the current limit is safe.
        let was_alive = self.alive.swap(false, Relaxed);
        let was_draining = self.draining.swap(true, Relaxed);
        if was_alive {
            if was_draining {
                crate::mayfly::note_graceful();
            } else if self.busy_since_ms.load(Relaxed) != 0 {
                // died while work was in flight (RST, blackhole, stall); an idle close is not a
                // flow kill and must not tighten the limits
                crate::mayfly::note_death(
                    self.created.elapsed().as_secs(),
                    self.bytes_total.load(Relaxed),
                );
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pending_syn.clear();
        st.pending_attach.clear();
        for (_, owner) in st.resumable_owners.drain() {
            owner.detach_carrier();
        }
        st.streams.clear();
        self.active_streams.store(0, Relaxed);
    }

    pub fn attach_resumable_owner(&self, owner: Arc<SessionOwner>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.resumable_owners.retain(|_, o| !o.closed.load(Relaxed));
        st.resumable_owners.insert(owner.session_id, owner);
    }

    fn remove_stream(&self, sid: u32) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.streams.remove(&sid).is_some() {
            self.active_streams.store(st.streams.len(), Relaxed);
        }
        if st.pending_syn.remove(&sid).is_some() {
            // Timed out or cancelled while the peer was connecting.
            let _ = self.tx.try_send(encode_frame(CMD_RST, sid, &[]));
        }
    }

    pub fn is_usable(&self) -> bool {
        self.alive.load(Relaxed)
            && !self.draining.load(Relaxed)
            && self.created.elapsed() < self.max_age
            && self.bytes_total.load(Relaxed) < crate::mayfly::rotate_bytes()
            && self.active_streams.load(Relaxed) < MUX_MAX_STREAMS_PER_CARRIER
    }

    /// Streams currently riding this carrier. Resumable sessions (the default) are not in
    /// `streams`, so they are counted from `resumable_owners`; before, they counted as zero and
    /// every new stream picked the same "least loaded" carrier, so one carrier (and one throttled
    /// TCP connection) carried everything while the others sat idle.
    /// Exit address this carrier's link was dialed to, when known.
    pub fn addr(&self) -> Option<&str> {
        self.addr.as_deref()
    }

    pub fn load(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.streams.len()
            + st.resumable_owners
                .values()
                .filter(|o| !o.closed.load(Relaxed))
                .count()
    }

    /// Safely closes this carrier ONLY if it currently holds zero active, pending, or resumable
    /// streams (used by `PEYVAND_STEALTH_IDLE=on` in `--mux` mode). Returns `true` if closed.
    pub fn close_if_idle(&self) -> bool {
        let can_close = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.resumable_owners.retain(|_, o| !o.closed.load(Relaxed));
            let idle = crate::stealth::should_drain_mux(
                true,
                self.active_streams.load(Relaxed) + st.streams.len(),
                st.pending_syn.len() + st.pending_attach.len(),
                st.resumable_owners.len(),
            );
            if idle {
                self.draining.store(true, Relaxed);
                self.alive.store(false, Relaxed);
            }
            idle
        };
        if can_close {
            let _ = self.close_tx.send(true);
            true
        } else {
            false
        }
    }

    /// Attach or reattach a `SessionOwner` onto this live `MuxCarrier` using `CMD_RESUME`.
    pub async fn attach_session(
        self: &Arc<Self>,
        owner: &Arc<SessionOwner>,
        epoch: u32,
        include_target: bool,
    ) -> Result<bool> {
        if !self.is_usable() {
            bail!("mux carrier not usable");
        }
        // An outer SOCKS timeout can drop this future at any await, including
        // after its ACK was consumed but before replay finished.
        struct AttachingGuard<'a> {
            carrier: &'a MuxCarrier,
            owner: &'a SessionOwner,
            epoch: u32,
            attached: bool,
        }
        impl Drop for AttachingGuard<'_> {
            fn drop(&mut self) {
                if !self.attached {
                    let mut st = self.carrier.state.lock().unwrap_or_else(|e| e.into_inner());
                    let id = &self.owner.session_id;
                    if st
                        .pending_attach
                        .get(id)
                        .is_some_and(|(e, _)| *e == self.epoch)
                    {
                        st.pending_attach.remove(id);
                    }
                    if self.owner.current_epoch() == self.epoch {
                        st.resumable_owners.remove(id);
                    }
                }
                self.owner.set_attaching(false);
            }
        }
        owner.set_attaching(true);
        let mut guard = AttachingGuard {
            carrier: self,
            owner,
            epoch,
            attached: false,
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !self.alive.load(Relaxed) {
                bail!("mux carrier closed");
            }
            st.pending_attach.insert(owner.session_id, (epoch, ack_tx));
            st.resumable_owners.retain(|_, o| !o.closed.load(Relaxed));
            st.resumable_owners.insert(owner.session_id, owner.clone());
        }

        let last_ack_seq = owner
            .dataplane
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current_ack();
        let proof = compute_resume_proof(
            &owner.resume_token,
            &owner.peer_noise_pub,
            &owner.session_id,
            epoch,
        );
        let req = ResumeFrame::AttachReq {
            session_id: owner.session_id,
            epoch,
            last_ack_seq,
            target_addr: if include_target {
                owner.target_addr.clone()
            } else {
                Vec::new()
            },
            proof,
            token: owner.resume_token,
        };
        if self
            .tx
            .send(encode_frame(CMD_RESUME, 0, &req.encode()))
            .await
            .is_err()
        {
            self.mark_dead();
            bail!("failed to send AttachReq");
        }

        match timeout(Duration::from_secs(20), ack_rx).await {
            Ok(Ok((true, peer_ack_seq))) => {
                let r_tx = resume_forwarder(owner, &self.tx);
                owner.reattach_carrier(epoch, peer_ack_seq, r_tx).await?;
                guard.attached = true;
                Ok(true)
            }
            Ok(Ok((false, _))) => Ok(false),
            _ => bail!("AttachReq timeout or carrier closed"),
        }
    }

    /// Open a new Turbo-Tunnel resumable TCP stream backed by `SessionOwner` and `SessionRegistry`.
    pub async fn open_resumable_stream(
        self: &Arc<Self>,
        target_addr: &[u8],
        registry: &Arc<SessionRegistry>,
    ) -> ResumableOpenResult {
        if !self.is_usable() {
            return ResumableOpenResult::CarrierDead;
        }
        let (to_sock_tx, to_sock_rx) = mpsc::channel::<Vec<u8>>(STREAM_CHAN_CAP);
        let owner = SessionOwner::new(self.peer_pub.clone(), target_addr.to_vec(), to_sock_tx);
        owner.set_attaching(true); // visible to the supervisor only once the first attach is in flight
        if registry.insert(owner.clone()).is_err() {
            return ResumableOpenResult::CarrierDead;
        }
        // Acquire the registry cleanup guard before the first cancellable await.
        let stream = ResumableMuxStream {
            owner,
            to_socket_rx: to_sock_rx,
            registry: registry.clone(),
        };
        match self.attach_session(&stream.owner, 1, true).await {
            Ok(true) => {
                stats::MUX_STREAMS_OPENED.fetch_add(1, Relaxed);
                ResumableOpenResult::Opened(stream)
            }
            Ok(false) => ResumableOpenResult::Refused,
            Err(_) => ResumableOpenResult::CarrierDead,
        }
    }

    pub async fn open_stream(self: &Arc<Self>, target_addr: &[u8]) -> MuxOpenResult {
        if !self.is_usable() {
            return MuxOpenResult::CarrierDead;
        }
        let sid = self.next_id.fetch_add(1, Relaxed);
        let (syn_tx, syn_rx) = oneshot::channel();
        let (rx_tx, rx_rx) = mpsc::channel(STREAM_CHAN_CAP);
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !self.alive.load(Relaxed) {
                return MuxOpenResult::CarrierDead;
            }
            st.pending_syn.insert(sid, syn_tx);
            st.streams.insert(sid, rx_tx);
            self.active_streams.store(st.streams.len(), Relaxed);
        }
        let stream = MuxStream {
            id: sid,
            tx: self.tx.clone(),
            rx: rx_rx,
            carrier: self.clone(),
        };
        if self
            .tx
            .send(encode_frame(CMD_SYN, sid, target_addr))
            .await
            .is_err()
        {
            self.mark_dead();
            return MuxOpenResult::CarrierDead;
        }
        match timeout(Duration::from_secs(10), syn_rx).await {
            Ok(Ok(true)) => {
                stats::MUX_STREAMS_OPENED.fetch_add(1, Relaxed);
                MuxOpenResult::Opened(stream)
            }
            Ok(Ok(false)) => MuxOpenResult::Refused,
            // Dropping the provisional stream resets only this pending open.
            _ => MuxOpenResult::CarrierDead,
        }
    }
}

async fn closed_rd_wait(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Exit-side multiplexed carrier server: accepts `CMD_SYN` streams and `CMD_RESUME`
/// Turbo-Tunnel `SessionOwner` streams, enforcing anti-SSRF destination validation.
pub async fn serve_exit(link: Link, allow_private: bool) -> Result<()> {
    let reg = Arc::new(SessionRegistry::new());
    // No local static public available: resume AttachReq will be rejected (proof_binding empty).
    serve_exit_with_registry(link, allow_private, reg, Vec::new()).await
}

pub async fn serve_exit_with_registry(
    link: Link,
    allow_private: bool,
    session_reg: Arc<SessionRegistry>,
    local_static_pub: Vec<u8>,
) -> Result<()> {
    serve_exit_method(
        link,
        allow_private,
        session_reg,
        local_static_pub,
        TunnelMethod::Classic,
    )
    .await
}

pub(crate) async fn serve_exit_method(
    link: Link,
    allow_private: bool,
    session_reg: Arc<SessionRegistry>,
    local_static_pub: Vec<u8>,
    method: TunnelMethod,
) -> Result<()> {
    let peer_pub = link.peer_pub().unwrap_or_default().to_vec();
    let (mut lr, mut lw) = link.split();
    let (tx, mut rx) = Outbox::channel(method);
    let streams: Arc<StdMutex<HashMap<u32, mpsc::Sender<StreamRx>>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let bytes_total = Arc::new(AtomicU64::new(0));
    let started = Instant::now();

    let b_wr = bytes_total.clone();
    // learned + jittered once per carrier, not per frame
    let exit_max_age = crate::mayfly::rotate_age(REKEY_MAX_AGE);
    let writer = tokio::spawn(async move {
        let mut sent_rekey = false;
        while let Some(frame) = rx.recv().await {
            let Ok(Ok(flen)) = timeout(CARRIER_WRITE_TIMEOUT, rx.write(&mut lw, frame)).await
            else {
                break;
            };
            let tot = b_wr.fetch_add(flen, Relaxed) + flen;
            if !sent_rekey
                && (tot >= crate::mayfly::rotate_bytes() || started.elapsed() >= exit_max_age)
            {
                sent_rekey = true;
                stats::REKEY_ROTATIONS.fetch_add(1, Relaxed);
                let _ = timeout(
                    CARRIER_WRITE_TIMEOUT,
                    lw.send(&encode_frame(CMD_REKEY, 0, &[])),
                )
                .await;
            }
        }
    });

    let mut plain = vec![0u8; CHUNK + 64];
    loop {
        let n = match timeout(EXIT_CARRIER_IDLE_TIMEOUT, lr.recv_into(&mut plain)).await {
            Ok(Ok(n)) if n >= MUX_HDR_LEN => n,
            _ => break,
        };
        bytes_total.fetch_add(n as u64, Relaxed);
        let Some((cmd, sid, payload)) = decode_header(&plain[..n]) else {
            continue;
        };
        match cmd {
            CMD_SYN => {
                if streams.lock().unwrap_or_else(|e| e.into_inner()).len()
                    >= MUX_MAX_STREAMS_PER_CARRIER
                {
                    let _ = tx.try_send(encode_frame(CMD_SYN_ERR, sid, &[]));
                    continue;
                }
                let (s_tx, s_rx) = mpsc::channel::<StreamRx>(STREAM_CHAN_CAP);
                streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(sid, s_tx);
                let addr_bytes = payload.to_vec();
                let tx_c = tx.clone();
                let streams_c = streams.clone();
                tokio::spawn(async move {
                    run_exit_stream(sid, addr_bytes, allow_private, tx_c, s_rx).await;
                    streams_c
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid);
                });
            }
            CMD_DATA => {
                let s_tx = streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&sid)
                    .cloned();
                if let Some(s_tx) = s_tx {
                    match s_tx.try_send(StreamRx::Data(payload.to_vec())) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(item)) => {
                            if !matches!(
                                tokio::time::timeout(Duration::from_secs(2), s_tx.send(item)).await,
                                Ok(Ok(()))
                            ) {
                                streams
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&sid);
                                let _ = tx.try_send(encode_frame(CMD_RST, sid, &[]));
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            streams
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&sid);
                        }
                    }
                }
            }
            CMD_FIN => {
                let s_tx = streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&sid);
                if let Some(s_tx) = s_tx {
                    let _ = s_tx.try_send(StreamRx::Fin);
                }
            }
            CMD_RST => {
                let s_tx = streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&sid);
                if let Some(s_tx) = s_tx {
                    let _ = s_tx.try_send(StreamRx::Rst);
                }
            }
            CMD_PING => {
                let _ = tx.try_send(encode_frame(CMD_PONG, 0, &[]));
            }
            CMD_PONG | CMD_REKEY => {}
            CMD_RESUME => {
                if let Ok(rframe) = ResumeFrame::decode(payload) {
                    match rframe {
                        ResumeFrame::AttachReq {
                            session_id,
                            epoch,
                            last_ack_seq,
                            target_addr,
                            proof,
                            token,
                        } => {
                            let existing = session_reg.get(&session_id);
                            let binding = existing.as_ref().map(|e| {
                                (
                                    e.resume_token,
                                    e.peer_noise_pub.clone(),
                                    e.closed.load(Relaxed),
                                )
                            });
                            // proof_binding = Exit static public (same key Entry mixed into HMAC).
                            // noise_peer = authenticated Entry static public on this carrier.
                            let authorized = authorize_attach(
                                &local_static_pub,
                                &peer_pub,
                                &token,
                                &session_id,
                                epoch,
                                &proof,
                                binding
                                    .as_ref()
                                    .map(|(t, p, c)| (t.as_slice(), p.as_slice(), *c)),
                            );
                            if let Err(e) = &authorized {
                                stats::log_err_rl(&format!(
                                    "[exit] resume attach rejected: authorization failed: {e}"
                                ));
                                let rej = ResumeFrame::AttachAck {
                                    session_id,
                                    epoch,
                                    peer_ack_seq: 0,
                                    accepted: false,
                                };
                                let _ = tx.try_send(encode_frame(CMD_RESUME, 0, &rej.encode()));
                                continue;
                            }
                            let ledger_res = session_reg.ledger().validate_and_record(
                                &session_id,
                                epoch,
                                &proof,
                            );
                            if let Err(e) = &ledger_res {
                                stats::log_err_rl(&format!(
                                    "[exit] resume attach rejected: replay ledger: {e}"
                                ));
                            }
                            let ledger_ok = ledger_res.is_ok();
                            if !ledger_ok {
                                let rej = ResumeFrame::AttachAck {
                                    session_id,
                                    epoch,
                                    peer_ack_seq: 0,
                                    accepted: false,
                                };
                                let _ = tx.try_send(encode_frame(CMD_RESUME, 0, &rej.encode()));
                                continue;
                            }
                            if matches!(authorized, Ok(true)) {
                                let Some(existing) = existing else {
                                    continue;
                                };
                                let tx_re = tx.clone();
                                tokio::spawn(async move {
                                    let r_tx = resume_forwarder(&existing, &tx_re);
                                    let peer_ack = existing
                                        .dataplane
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .current_ack();
                                    let ack_msg = ResumeFrame::AttachAck {
                                        session_id,
                                        epoch,
                                        peer_ack_seq: peer_ack,
                                        accepted: true,
                                    };
                                    if matches!(
                                        timeout(
                                            Duration::from_secs(5),
                                            tx_re.send(encode_frame(
                                                CMD_RESUME,
                                                0,
                                                &ack_msg.encode(),
                                            )),
                                        )
                                        .await,
                                        Ok(Ok(()))
                                    ) {
                                        let _ = existing
                                            .reattach_carrier(epoch, last_ack_seq, r_tx)
                                            .await;
                                    }
                                });
                            } else {
                                let tx_init = tx.clone();
                                let reg_c = session_reg.clone();
                                let peer_pub_c = peer_pub.clone();
                                let token_c = token;
                                tokio::spawn(async move {
                                    let target = match timeout(Duration::from_secs(12), async {
                                        let (host, port, _) = parse_addr(&target_addr)?;
                                        let addrs = resolve_validated(
                                            &host,
                                            port,
                                            allow_private,
                                            DNS_TIMEOUT,
                                        )
                                        .await?;
                                        for sa in addrs {
                                            if let Ok(s) = TcpStream::connect(sa).await {
                                                return Ok::<TcpStream, anyhow::Error>(s);
                                            }
                                        }
                                        anyhow::bail!("unreachable")
                                    })
                                    .await
                                    {
                                        Ok(Ok(t)) => t,
                                        other => {
                                            let why = match &other {
                                                Ok(Err(e)) => e.to_string(),
                                                _ => "timeout".to_string(),
                                            };
                                            stats::log_err_rl(&format!("[exit] resume attach rejected: target connect failed: {why}"));
                                            let rej = ResumeFrame::AttachAck {
                                                session_id,
                                                epoch,
                                                peer_ack_seq: 0,
                                                accepted: false,
                                            };
                                            let _ = tx_init
                                                .send(encode_frame(CMD_RESUME, 0, &rej.encode()))
                                                .await;
                                            return;
                                        }
                                    };
                                    link::tune(&target);
                                    let (to_sock_tx, mut to_sock_rx) =
                                        mpsc::channel::<Vec<u8>>(STREAM_CHAN_CAP);
                                    let owner = SessionOwner::with_id_and_token(
                                        session_id,
                                        token_c,
                                        peer_pub_c,
                                        target_addr,
                                        to_sock_tx,
                                    );
                                    if reg_c.insert(owner.clone()).is_err() {
                                        return;
                                    }
                                    let r_tx = resume_forwarder(&owner, &tx_init);
                                    let _ = owner.reattach_carrier(epoch, last_ack_seq, r_tx).await;
                                    let ack_msg = ResumeFrame::AttachAck {
                                        session_id,
                                        epoch,
                                        peer_ack_seq: 0,
                                        accepted: true,
                                    };
                                    let _ = tx_init
                                        .send(encode_frame(CMD_RESUME, 0, &ack_msg.encode()))
                                        .await;
                                    let owner_sock = owner.clone();
                                    let (mut tr, mut tw) = target.into_split();
                                    let up = async {
                                        while let Some(chunk) = to_sock_rx.recv().await {
                                            if chunk.is_empty() {
                                                // in-band EOF: the client finished sending
                                                let _ = tw.shutdown().await;
                                                break;
                                            }
                                            if tw.write_all(&chunk).await.is_err() {
                                                break;
                                            }
                                        }
                                        Ok::<(), anyhow::Error>(())
                                    };
                                    let down = async {
                                        let mut buf = vec![0u8; MUX_MAX_PAYLOAD.saturating_sub(64)];
                                        loop {
                                            match tr.read(&mut buf).await {
                                                Ok(0) | Err(_) => break,
                                                Ok(n) => {
                                                    if owner_sock
                                                        .send_from_socket(
                                                            buf[..n].to_vec(),
                                                            DEFAULT_SESSION_DETACH_TTL,
                                                        )
                                                        .await
                                                        .is_err()
                                                    {
                                                        return Ok::<(), anyhow::Error>(());
                                                    }
                                                }
                                            }
                                        }
                                        // target closed: pass EOF on to the entry's client
                                        let _ =
                                            owner_sock.send_fin(DEFAULT_SESSION_DETACH_TTL).await;
                                        Ok::<(), anyhow::Error>(())
                                    };
                                    let _ = join_half_closed(up, down).await;
                                    // Keep session alive until final data + in-band FIN are ACKed
                                    // (bounded by DEFAULT_SESSION_DETACH_TTL) so carrier loss at
                                    // tail of a response can still resume and deliver EOF cleanly.
                                    owner.wait_drained(DEFAULT_SESSION_DETACH_TTL).await;
                                    owner.close();
                                    reg_c.remove(&session_id);
                                });
                            }
                        }
                        ResumeFrame::SeqData {
                            session_id,
                            epoch,
                            seq,
                            ack,
                            payload,
                        } => {
                            if let Some(ow) = session_reg.get(&session_id) {
                                if let Ok(Some(ack_f)) =
                                    ow.enqueue_from_carrier(epoch, seq, ack, payload)
                                {
                                    let _ =
                                        tx.try_send(encode_frame(CMD_RESUME, 0, &ack_f.encode()));
                                }
                            }
                        }
                        ResumeFrame::SeqAck {
                            session_id, ack, ..
                        } => {
                            if let Some(ow) = session_reg.get(&session_id) {
                                ow.apply_ack(ack);
                            }
                        }
                        ResumeFrame::SeqSack {
                            session_id,
                            ack,
                            ranges,
                            ..
                        } => {
                            if let Some(ow) = session_reg.get(&session_id) {
                                ow.apply_sack(ack, &ranges);
                            }
                        }
                        ResumeFrame::SeqFin { session_id, .. } => {
                            if let Some(ow) = session_reg.remove(&session_id) {
                                ow.close();
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    streams.lock().unwrap_or_else(|e| e.into_inner()).clear();
    drop(tx);
    writer.abort();
    let _ = writer.await;
    Ok(())
}

async fn run_exit_stream(
    sid: u32,
    addr: Vec<u8>,
    allow_private: bool,
    tx: mpsc::Sender<Vec<u8>>,
    mut rx: mpsc::Receiver<StreamRx>,
) {
    let target = match timeout(Duration::from_secs(10), async {
        let (host, port, _) = parse_addr(&addr)?;
        let addrs = resolve_validated(&host, port, allow_private, DNS_TIMEOUT).await?;
        let mut last = None;
        for sa in addrs {
            match TcpStream::connect(sa).await {
                Ok(s) => return Ok::<TcpStream, anyhow::Error>(s),
                Err(e) => last = Some(e.into()),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no addresses reachable")))
    })
    .await
    {
        Ok(Ok(t)) => t,
        _ => {
            let _ = tx.send(encode_frame(CMD_SYN_ERR, sid, &[])).await;
            return;
        }
    };

    link::tune(&target);
    if tx.send(encode_frame(CMD_SYN_OK, sid, &[])).await.is_err() {
        return;
    }

    stats::STREAMS_TOTAL.fetch_add(1, Relaxed);
    stats::STREAMS_ACTIVE.fetch_add(1, Relaxed);

    let (mut tr, mut tw) = target.into_split();
    let tx_dn = tx.clone();
    let down = async {
        let mut buf = vec![0u8; MUX_MAX_PAYLOAD];
        loop {
            let lim = stats::ADAPTIVE_CHUNK_BYTES
                .load(Relaxed)
                .clamp(1200, MUX_MAX_PAYLOAD);
            match tr.read(&mut buf[..lim]).await {
                Ok(0) => {
                    let _ = tx_dn.send(encode_frame(CMD_FIN, sid, &[])).await;
                    break;
                }
                Ok(n) => {
                    stats::BYTES_DOWN.fetch_add(n as u64, Relaxed);
                    if tx_dn
                        .send(encode_frame(CMD_DATA, sid, &buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = tx_dn.send(encode_frame(CMD_RST, sid, &[])).await;
                    break;
                }
            }
        }
    };

    let up = async {
        loop {
            match rx.recv().await {
                Some(StreamRx::Data(b)) => {
                    stats::BYTES_UP.fetch_add(b.len() as u64, Relaxed);
                    if tw.write_all(&b).await.is_err() {
                        let _ = tx.send(encode_frame(CMD_RST, sid, &[])).await;
                        break;
                    }
                }
                Some(StreamRx::Fin) | None => {
                    let _ = tw.shutdown().await;
                    break;
                }
                Some(StreamRx::Rst) => {
                    let _ = tw.shutdown().await;
                    break;
                }
            }
        }
    };

    tokio::join!(up, down);
    stats::STREAMS_ACTIVE.fetch_sub(1, Relaxed);
}

/// Two-tier starvation-free outbound priority queue for mux frames.
/// Uses `crate::pacer::classify_payload_uep` so DNS, TLS ClientHello, SSH, and small control
/// frames leapfrog bulk downloads while guaranteeing 1 bulk frame per 4 interactive frames.
#[derive(Debug)]
pub struct PriorityTxQueue<T> {
    interactive: std::collections::VecDeque<T>,
    bulk: std::collections::VecDeque<T>,
    interactive_streak: u8,
    max_cap: usize,
}

impl<T> PriorityTxQueue<T> {
    pub fn new(max_cap: usize) -> Self {
        let cap = max_cap.max(16);
        Self {
            interactive: std::collections::VecDeque::with_capacity(cap / 2),
            bulk: std::collections::VecDeque::with_capacity(cap / 2),
            interactive_streak: 0,
            max_cap: cap,
        }
    }

    pub fn len(&self) -> usize {
        self.interactive.len() + self.bulk.len()
    }

    pub fn is_empty(&self) -> bool {
        self.interactive.is_empty() && self.bulk.is_empty()
    }

    /// Enqueues `item` classified by `payload` bytes. Returns `false` if the queue is at hard cap.
    pub fn push_classified(&mut self, payload: &[u8], item: T) -> bool {
        if self.len() >= self.max_cap {
            return false;
        }
        match crate::pacer::classify_payload_uep(payload) {
            crate::pacer::FramePriority::CriticalInteractive => self.interactive.push_back(item),
            crate::pacer::FramePriority::Bulk => self.bulk.push_back(item),
        }
        true
    }

    /// Pops the next frame: prefers interactive frames up to a 4:1 ratio before yielding one bulk
    /// frame so bulk streams never starve.
    pub fn pop_next(&mut self) -> Option<T> {
        if !self.interactive.is_empty() && (self.bulk.is_empty() || self.interactive_streak < 4) {
            self.interactive_streak = self.interactive_streak.saturating_add(1);
            return self.interactive.pop_front();
        }
        if let Some(b) = self.bulk.pop_front() {
            self.interactive_streak = 0;
            return Some(b);
        }
        self.interactive_streak = 0;
        self.interactive.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::encode_sockaddr;
    use tokio::io::duplex;
    use tokio::net::TcpListener;

    async fn test_carrier() -> (Arc<MuxCarrier>, Link) {
        let (sk, pk) = link::keygen().unwrap();
        let (xsk, xpk) = link::keygen().unwrap();
        let (a, b) = duplex(1 << 16);
        let allowed = [pk];
        let (client, server) = tokio::join!(
            link::initiate(Box::new(a), &sk, &xpk),
            link::respond(Box::new(b), &xsk, &allowed),
        );
        (
            MuxCarrier::spawn(client.unwrap(), Duration::from_secs(60)),
            server.unwrap(),
        )
    }

    #[tokio::test]
    async fn busy_probe_wakes_a_waiting_writer_and_any_reply_resets_it() {
        let (carrier, mut exit) = test_carrier().await;
        tokio::task::yield_now().await;
        for expected in 1..=2 {
            carrier.probe.notify_one();
            let frame = timeout(Duration::from_secs(2), exit.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame[0], CMD_PING);
            assert_eq!(carrier.unanswered_probes.load(Relaxed), expected);
        }
        // The reply to this peer PING shows the reader has processed the frame.
        exit.send(&encode_frame(CMD_PING, 0, &[])).await.unwrap();
        let reply = timeout(Duration::from_secs(2), exit.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply[0], CMD_PONG);
        assert_eq!(carrier.unanswered_probes.load(Relaxed), 0);
    }

    #[test]
    fn only_resumable_traffic_gets_early_failover_after_multiple_probes() {
        assert_eq!(busy_stall_limit(false, 10), CARRIER_STALL);
        assert_eq!(busy_stall_limit(true, 0), CARRIER_STALL);
        assert_eq!(busy_stall_limit(true, 1), CARRIER_STALL);
        assert_eq!(busy_stall_limit(true, 2), RESUME_STALL);
    }

    #[tokio::test]
    async fn cancelled_opens_release_streams_and_pending_replies() {
        for resume in [false, true] {
            let (carrier, mut exit) = test_carrier().await;
            let registry = Arc::new(SessionRegistry::new());
            let open = async {
                if resume {
                    let _ = carrier.open_resumable_stream(&[], &registry).await;
                } else {
                    let _ = carrier.open_stream(&[]).await;
                }
            };
            // Cancel after the request hit the wire but before a peer response,
            // as happens when the outer SOCKS deadline beats the mux deadline.
            tokio::select! {
                _ = open => panic!("unexpected reply"),
                msg = timeout(Duration::from_secs(2), exit.recv()) => {
                    assert_eq!(msg.unwrap().unwrap()[0], if resume { CMD_RESUME } else { CMD_SYN });
                }
            }
            assert_eq!(carrier.load(), 0, "resume={resume}");
            assert_eq!(registry.active_count(), 0);
            assert!(carrier.close_if_idle());
        }
    }

    #[tokio::test]
    async fn replacing_a_resume_sender_retires_only_the_old_forwarder() {
        let (socket, _rx) = mpsc::channel(1);
        let owner = SessionOwner::new(vec![], vec![], socket);
        let (old, mut old_frames) = mpsc::channel(1);
        let (new, mut new_frames) = mpsc::channel(1);
        owner
            .reattach_carrier(1, 0, resume_forwarder(&owner, &old))
            .await
            .unwrap();
        drop(old);
        owner
            .reattach_carrier(2, 0, resume_forwarder(&owner, &new))
            .await
            .unwrap();
        drop(new);
        let deadline = Duration::from_secs(1);
        assert!(timeout(deadline, old_frames.recv())
            .await
            .unwrap()
            .is_none());
        assert!(!owner.is_detached());
        owner
            .send_from_socket(b"after recovery".to_vec(), deadline)
            .await
            .unwrap();
        let msg = timeout(deadline, new_frames.recv()).await.unwrap().unwrap();
        let (_, _, payload) = decode_header(&msg).unwrap();
        assert!(matches!(ResumeFrame::decode(payload).unwrap(),
            ResumeFrame::SeqData { epoch: 2, payload, .. } if payload == b"after recovery"));
        owner.close();
        assert!(timeout(deadline, new_frames.recv())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn closed_resume_stream_releases_its_forwarder() {
        let (carrier, mut exit) = test_carrier().await;
        let registry = Arc::new(SessionRegistry::new());
        let accept = async {
            let msg = exit.recv().await.unwrap();
            let (_, _, payload) = decode_header(&msg).unwrap();
            let ResumeFrame::AttachReq {
                session_id, epoch, ..
            } = ResumeFrame::decode(payload).unwrap()
            else {
                panic!("expected attach")
            };
            let ack = ResumeFrame::AttachAck {
                session_id,
                epoch,
                peer_ack_seq: 0,
                accepted: true,
            };
            exit.send(&encode_frame(CMD_RESUME, 0, &ack.encode()))
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(carrier.open_resumable_stream(&[], &registry), accept);
        let ResumableOpenResult::Opened(stream) = result else {
            panic!("expected open")
        };
        let weak = Arc::downgrade(&stream.owner);
        drop(stream);
        assert!(carrier.close_if_idle());
        timeout(Duration::from_secs(1), async {
            while weak.upgrade().is_some() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a forwarder retained its closed session");
    }

    #[test]
    fn tizpar_recognizes_the_whole_resume_id_in_data_and_fin() {
        let id = [42; 16];
        let data = ResumeFrame::SeqData {
            session_id: id,
            epoch: 1,
            seq: 1,
            ack: 0,
            payload: vec![0; 4000],
        };
        let fin = ResumeFrame::SeqFin {
            session_id: id,
            epoch: 2,
            seq: 2,
        };
        for frame in [data, fin] {
            assert_eq!(
                frame_flow(&encode_frame(CMD_RESUME, 0, &frame.encode())),
                Flow::Resume(id)
            );
        }
        assert_eq!(
            frame_flow(&encode_frame(CMD_RESUME, 0, &[1; 16])),
            Flow::Stream(0)
        );
    }

    // Same 80 frames through both real writers and a stock LinkReader.
    // Count calls into write_all, not guessed syscalls or Internet RTT.
    async fn burst(method: TunnelMethod) -> (usize, usize) {
        let (sk, pk) = link::keygen().unwrap();
        let (xsk, xpk) = link::keygen().unwrap();
        let (a, b) = duplex(1 << 20);
        let allowed = [pk];
        let (client, server) = tokio::join!(
            link::initiate(Box::new(a), &sk, &xpk),
            link::respond(Box::new(b), &xsk, &allowed)
        );
        let (_rd, mut wr) = client.unwrap().split();
        let mut reader = server.unwrap();
        let (tx, mut out) = Outbox::channel(method);
        for i in 0..64 {
            tx.try_send(encode_frame(CMD_DATA, 1, &[i; 4096])).unwrap();
        }
        for i in 0..16 {
            tx.try_send(encode_frame(CMD_DATA, 2, &[i; 80])).unwrap();
        }
        drop(tx);
        let (mut calls, mut sent) = (0, 0);
        while let Some(first) = out.recv().await {
            sent += out.write(&mut wr, first).await.unwrap();
            calls += 1;
        }
        drop(wr);
        let (mut large, mut short, mut ahead) = (0, 0, None);
        for i in 0..80 {
            let frame = reader.recv().await.unwrap();
            let (cmd, sid, payload) = decode_header(&frame).unwrap();
            assert_eq!(cmd, CMD_DATA);
            match sid {
                1 => {
                    assert_eq!(payload, &[large; 4096]);
                    large += 1;
                }
                2 => {
                    ahead.get_or_insert(i);
                    assert_eq!(payload, &[short; 80]);
                    short += 1;
                }
                _ => panic!("unexpected stream"),
            }
        }
        assert_eq!((large, short), (64, 16));
        assert_eq!(sent, 64 * 4101 + 16 * 85);
        (calls, ahead.unwrap())
    }

    #[tokio::test]
    async fn tizpar_writes_fewer_batches_and_serves_the_short_flow_first() {
        let classic = burst(TunnelMethod::Classic).await;
        let fast = burst(TunnelMethod::Tizpar).await;
        eprintln!("(writes, frames before first short) classic={classic:?} tizpar={fast:?}");
        assert_eq!(classic, (80, 64));
        assert_eq!(fast, (23, 0));
    }

    #[tokio::test]
    async fn mux_multiple_concurrent_streams_over_single_noise_link() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let (esk, epk) = link::keygen().unwrap();
        let (xsk, xpk) = link::keygen().unwrap();
        let (a, b) = duplex(1 << 18);
        let allowed = vec![epk];

        let exit_task = tokio::spawn(async move {
            let lk = link::respond(Box::new(b), &xsk, &allowed).await.unwrap();
            let _ = serve_exit(lk, true).await;
        });

        let entry_lk = link::initiate(Box::new(a), &esk, &xpk).await.unwrap();
        let carrier = MuxCarrier::spawn(entry_lk, Duration::from_secs(60));
        let target_bytes = encode_sockaddr(echo_addr);

        let mut handles = Vec::new();
        for i in 0..16u32 {
            let c = carrier.clone();
            let tb = target_bytes.clone();
            handles.push(tokio::spawn(async move {
                let MuxOpenResult::Opened(mut st) = c.open_stream(&tb).await else {
                    panic!("expected stream open");
                };
                let msg = format!("hello-mux-stream-{i}");
                st.send_data(msg.as_bytes()).await.unwrap();
                st.send_fin().await.unwrap();
                let mut got = Vec::new();
                while let Some(chunk) = st.recv_chunk().await.unwrap() {
                    got.extend_from_slice(&chunk);
                }
                assert_eq!(got, msg.as_bytes());
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        drop(carrier);
        let _ = timeout(Duration::from_secs(2), exit_task).await;
    }

    #[test]
    fn priority_tx_queue_prioritizes_interactive_without_starving_bulk() {
        let mut q = PriorityTxQueue::new(32);
        let bulk_pkt = vec![0xAAu8; 1200];
        let small_pkt = vec![0x11u8; 64];
        assert!(q.push_classified(&bulk_pkt, "bulk-1"));
        assert!(q.push_classified(&bulk_pkt, "bulk-2"));
        for i in 1..=5 {
            assert!(q.push_classified(
                &small_pkt,
                match i {
                    1 => "int-1",
                    2 => "int-2",
                    3 => "int-3",
                    4 => "int-4",
                    _ => "int-5",
                }
            ));
        }
        let mut drained = Vec::new();
        while let Some(x) = q.pop_next() {
            drained.push(x);
        }
        // First 4 interactive frames leapfrog bulk, then 1 bulk frame is guaranteed (no starvation)
        assert_eq!(
            &drained[0..5],
            &["int-1", "int-2", "int-3", "int-4", "bulk-1"]
        );
        assert_eq!(drained[5], "int-5");
        assert_eq!(drained[6], "bulk-2");
    }
}
