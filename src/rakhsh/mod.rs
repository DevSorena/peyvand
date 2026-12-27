//! RAKHSH/1, an opt-in fixed-target transport. All paths for one pair
//! share a UDP mapping table, sequence space and repair window. TCP
//! connections use independent bidirectional streams on their initial path.
mod network;
mod paths;
mod tls;
mod wire;

use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use quinn::Connection;
use std::{
    collections::HashMap,
    future::pending,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};
pub use tls::keygen;
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot, Semaphore},
    task::JoinHandle,
    time::{interval, MissedTickBehavior},
};

pub const HELP: &str = "peyvand rakhsh keygen --identity NEW_DIR
peyvand rakhsh entry --identity DIR --peer-cert FILE --bind IP:PORT
peyvand rakhsh exit  --identity DIR --peer-cert FILE --target IP:PORT [--allow-private]
  Set --connect IP:PORT or --listen IP:PORT or both on each role.
  Match each --connect to the other side's --listen. Exchange only cert.der.
  UDP is always on. Add --tcp on both sides for TCP on the same service port.
  --profile gaming|adaptive|throughput (default adaptive)  --fec auto|on|off
  --report prints per-path measurements and counters to stderr every 5s.";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Gaming,
    Adaptive,
    Throughput,
}

impl Profile {
    fn interval_ms(self) -> u64 {
        match self {
            Self::Gaming => 100,
            Self::Adaptive => 200,
            Self::Throughput => 250,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Fec {
    Off,
    Auto,
    On,
}

pub struct Config {
    pub entry: bool,
    pub identity: PathBuf,
    pub peer_cert: PathBuf,
    pub listen: Option<SocketAddr>,
    pub connect: Option<SocketAddr>,
    pub service: SocketAddr,
    pub allow_private: bool,
    pub tcp: bool,
    pub profile: Profile,
    pub fec: Fec,
    pub report: bool,
}

impl Config {
    fn check(&self) -> Result<()> {
        ensure!(
            self.listen.is_some() || self.connect.is_some(),
            "set --listen or --connect"
        );
        if let (Some(a), Some(b)) = (self.listen, self.connect) {
            ensure!(
                a != b && a.is_ipv4() == b.is_ipv4(),
                "use distinct paths of one address family"
            );
        }
        for addr in [self.listen, self.connect, Some(self.service)]
            .into_iter()
            .flatten()
        {
            ensure!(
                addr.port() != 0 && !addr.ip().is_multicast(),
                "invalid endpoint"
            );
        }
        if let Some(peer) = self.connect {
            ensure!(!peer.ip().is_unspecified(), "missing peer IP");
        }
        if !self.entry {
            ensure!(!self.service.ip().is_unspecified(), "missing target IP");
            crate::util::validate_resolved_addrs(vec![self.service], self.allow_private)?;
        }
        Ok(())
    }
}

fn wildcard(peer: SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        SocketAddr::from(([0; 4], 0))
    } else {
        SocketAddr::from(([0; 8], 0))
    }
}

enum Event {
    Ready {
        id: usize,
        reverse: bool,
        epoch: u64,
        conn: Connection,
        permit: oneshot::Sender<()>,
    },
    Frame(usize, Bytes),
    Reply(u64, u64, Bytes),
}

const MAX_FLOWS: usize = 512;
const IDLE: Duration = Duration::from_secs(120);

struct Target {
    socket: Arc<UdpSocket>,
    reader: JoinHandle<()>,
    touched: Instant,
}

impl Drop for Target {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct Router {
    net: Arc<network::Network>,
    local: Option<UdpSocket>,
    paths: paths::Paths,
    peer: Option<u64>,
    by_addr: HashMap<SocketAddr, u64>,
    clients: HashMap<u64, (SocketAddr, Instant)>,
    targets: HashMap<u64, Target>,
    tx: wire::Encoder,
    rx: wire::Decoder,
    next_flow: u64,
    sent: u64,
    received: u64,
    repairs: u64,
}

impl Router {
    fn ready(&mut self, id: usize, reverse: bool, epoch: u64, conn: Connection) -> bool {
        if self.peer != Some(epoch) {
            if !self.paths.empty() {
                conn.close(1u32.into(), b"different peer process");
                return false;
            }
            self.peer = Some(epoch);
            self.clients.clear();
            self.by_addr.clear();
            self.targets.clear();
            self.tx = wire::Encoder::default();
            self.rx = wire::Decoder::default();
        }
        let first = self.paths.empty();
        self.paths.add(id, reverse, conn);
        if first {
            self.paths.tick(self.net.cfg.profile, false);
        }
        true
    }

    fn send(&mut self, flow: u64, bytes: &[u8]) {
        let cfg = &self.net.cfg;
        let Some(path) = self.paths.get(flow, cfg.profile) else {
            self.net.drops.fetch_add(1, Relaxed);
            return;
        };
        let mtu = path.conn.max_datagram_size().unwrap_or(0);
        let ok = self.tx.send(flow, bytes, mtu, path.fec(cfg.fec), |frame| {
            if path.conn.datagram_send_buffer_space() < frame.len() {
                // Quinn discards older queued datagrams under pressure.
                self.net.drops.fetch_add(1, Relaxed);
            }
            path.conn.send_datagram(frame).is_ok()
        });
        if ok {
            self.sent += 1;
        } else {
            self.net.drops.fetch_add(1, Relaxed);
        }
    }

    fn from_client(&mut self, addr: SocketAddr, data: &[u8]) {
        if self.paths.empty() {
            self.net.drops.fetch_add(1, Relaxed);
            return;
        }
        let flow = if let Some(&id) = self.by_addr.get(&addr) {
            id
        } else {
            if self.clients.len() >= MAX_FLOWS {
                self.net.drops.fetch_add(1, Relaxed);
                return;
            }
            self.next_flow = self.next_flow.wrapping_add(1);
            self.by_addr.insert(addr, self.next_flow);
            self.next_flow
        };
        self.clients.insert(flow, (addr, Instant::now()));
        self.send(flow, data);
    }

    async fn deliver(&mut self, packet: wire::Packet) -> Result<()> {
        let flow = packet.flow;
        if let Some(sock) = &self.local {
            let (addr, last) = self.clients.get_mut(&flow).context("expired mapping")?;
            sock.send_to(&packet.bytes, *addr).await?;
            *last = Instant::now();
        } else {
            if !self.targets.contains_key(&flow) {
                ensure!(self.targets.len() < MAX_FLOWS, "flow cap");
                let addr = self.net.cfg.service;
                let socket = Arc::new(UdpSocket::bind(wildcard(addr)).await?);
                socket.connect(addr).await?;
                let s = socket.clone();
                let net = self.net.clone();
                let epoch = self.peer.context("missing peer")?;
                let reader = tokio::spawn(async move {
                    let mut buf = vec![0; 65536];
                    loop {
                        match s.recv(&mut buf).await {
                            Ok(n) => {
                                if let Ok(slot) = net.events.try_reserve() {
                                    slot.send(Event::Reply(
                                        epoch,
                                        flow,
                                        Bytes::copy_from_slice(&buf[..n]),
                                    ));
                                } else {
                                    net.drops.fetch_add(1, Relaxed);
                                }
                            }
                            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                        }
                    }
                });
                self.targets.insert(
                    flow,
                    Target {
                        socket,
                        reader,
                        touched: Instant::now(),
                    },
                );
            }
            let target = self.targets.get_mut(&flow).context("expired target")?;
            target.socket.send(&packet.bytes).await?;
            target.touched = Instant::now();
        }
        self.received += 1;
        self.repairs += u64::from(packet.recovered);
        Ok(())
    }

    async fn event(&mut self, event: Event) {
        match event {
            Event::Ready {
                id,
                reverse,
                epoch,
                conn,
                permit,
            } => {
                if self.ready(id, reverse, epoch, conn) {
                    let _ = permit.send(());
                }
            }
            Event::Frame(id, frame) => {
                if self.paths.data(id, &frame) {
                    for p in self.rx.receive(frame, Instant::now()).into_iter().flatten() {
                        if self.deliver(p).await.is_err() {
                            self.net.drops.fetch_add(1, Relaxed);
                        }
                    }
                }
            }
            Event::Reply(epoch, flow, bytes) => {
                if Some(epoch) == self.peer {
                    if let Some(t) = self.targets.get_mut(&flow) {
                        t.touched = Instant::now();
                        self.send(flow, &bytes);
                    }
                }
            }
        }
    }

    fn tick(&mut self, report: bool) {
        let now = Instant::now();
        self.paths.tick(self.net.cfg.profile, report);
        self.rx.expire(now);
        self.clients.retain(|_, (addr, last)| {
            let keep = now.duration_since(*last) < IDLE;
            if !keep {
                self.by_addr.remove(addr);
            }
            keep
        });
        self.targets
            .retain(|_, t| now.duration_since(t.touched) < IDLE);
        if report {
            eprintln!(
                "[rakhsh] udp_sent={} udp_delivered={} recovered={} drops={} flows={} switches={}",
                self.sent,
                self.received,
                self.repairs,
                self.net.drops.load(Relaxed),
                self.clients.len() + self.targets.len(),
                self.paths.switches
            );
        }
    }

    fn tcp(&self, stream: TcpStream, n: u64) {
        let Some(p) = self.paths.tcp(n, self.net.cfg.profile) else {
            return;
        };
        let Ok(permit) = self.net.streams.clone().try_acquire_owned() else {
            return;
        };
        let conn = p.conn.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = network::client(conn, stream).await;
        });
    }
}

async fn datagram(
    sock: &Option<UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => pending().await,
    }
}

async fn accept(tcp: &Option<TcpListener>) -> std::io::Result<(TcpStream, SocketAddr)> {
    match tcp {
        Some(s) => s.accept().await,
        None => pending().await,
    }
}

pub async fn run(cfg: Config) -> Result<()> {
    cfg.check()?;
    let (ep, peer) = tls::endpoint(&cfg)?;
    let local = if cfg.entry {
        Some(UdpSocket::bind(cfg.service).await?)
    } else {
        None
    };
    let tcp = if cfg.entry && cfg.tcp {
        Some(TcpListener::bind(cfg.service).await?)
    } else {
        None
    };
    let batch = match cfg.profile {
        Profile::Gaming => 4,
        Profile::Adaptive => 12,
        Profile::Throughput => 32,
    };
    let (events, mut rx) = mpsc::channel(512);
    let net = Arc::new(network::Network {
        cfg,
        ep,
        peer,
        events,
        epoch: u64::from_be_bytes(crate::util::rand_bytes()),
        streams: Arc::new(Semaphore::new(256)),
        drops: AtomicU64::new(0),
    });
    let mut router = Router {
        net: net.clone(),
        local,
        paths: Default::default(),
        peer: None,
        by_addr: HashMap::new(),
        clients: HashMap::new(),
        targets: HashMap::new(),
        tx: Default::default(),
        rx: Default::default(),
        next_flow: u64::from_be_bytes(crate::util::rand_bytes()),
        sent: 0,
        received: 0,
        repairs: 0,
    };
    net.clone().start();
    let cadence = net.cfg.profile.interval_ms();
    let mut clock = interval(Duration::from_millis(cadence));
    clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut buf = vec![0; 65536];
    let mut ticks = 0u64;
    let mut streams = 0u64;
    loop {
        tokio::select! {
            _ = clock.tick() => {
                ticks += 1;
                router.tick(net.cfg.report && ticks % (5000 / cadence) == 0);
            }
            Some(event) = rx.recv() => {
                router.event(event).await;
                for _ in 1..batch {
                    let Ok(event) = rx.try_recv() else { break; };
                    router.event(event).await;
                }
            }
            result = datagram(&router.local, &mut buf) => {
                let (n, addr) = result?;
                router.from_client(addr, &buf[..n]);
                for _ in 1..batch {
                    let Some(s) = &router.local else { break; };
                    let Ok((n, addr)) = s.try_recv_from(&mut buf) else { break; };
                    router.from_client(addr, &buf[..n]);
                }
            }
            result = accept(&tcp) => match result {
                Ok((stream, _)) => {
                    streams += 1;
                    router.tcp(stream, streams);
                }
                Err(e) => crate::util::accept_error_pause(&e).await,
            }
        }
    }
}
