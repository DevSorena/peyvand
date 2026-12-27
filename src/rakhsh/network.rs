use super::{tls, Config, Event};
use anyhow::{ensure, Result};
use quinn::rustls::pki_types::CertificateDer;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::io::{copy_bidirectional, join};
use tokio::net::TcpStream;
use tokio::sync::{mpsc::Sender, Semaphore};
use tokio::time::{sleep, timeout};

const OPEN: Duration = Duration::from_secs(6);

async fn pipe(socket: &mut TcpStream, send: SendStream, recv: RecvStream) -> Result<()> {
    socket.set_nodelay(true)?;
    let mut tunnel = join(recv, send);
    copy_bidirectional(socket, &mut tunnel).await?;
    Ok(())
}

pub(super) async fn client(c: Connection, mut socket: TcpStream) -> Result<()> {
    let (send, recv) = timeout(OPEN, async {
        let (mut send, mut recv) = c.open_bi().await?;
        send.write_all(&[1]).await?;
        let mut ready = [0];
        recv.read_exact(&mut ready).await?;
        ensure!(ready == [1], "target unavailable");
        Ok::<_, anyhow::Error>((send, recv))
    })
    .await??;
    pipe(&mut socket, send, recv).await
}

async fn server(target: SocketAddr, mut send: SendStream, mut recv: RecvStream) -> Result<()> {
    let mut socket = timeout(OPEN, async {
        let mut op = [0];
        recv.read_exact(&mut op).await?;
        ensure!(op == [1], "unknown stream type");
        let socket = TcpStream::connect(target).await?;
        send.write_all(&[1]).await?;
        Ok::<_, anyhow::Error>(socket)
    })
    .await??;
    pipe(&mut socket, send, recv).await
}

pub(super) struct Network {
    pub ep: Endpoint,
    pub cfg: Config,
    pub peer: CertificateDer<'static>,
    pub epoch: u64,
    pub events: Sender<Event>,
    pub streams: Arc<Semaphore>,
    pub drops: AtomicU64,
}

impl Network {
    async fn serve(&self, conn: Connection, dial: bool) -> Result<()> {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let epoch = timeout(
            OPEN,
            tls::hello(&conn, &self.peer, dial, self.cfg.entry, self.epoch),
        )
        .await??;
        let reverse = self.cfg.entry != dial;
        let (permit, ready) = tokio::sync::oneshot::channel();
        self.events
            .send(Event::Ready {
                id,
                reverse,
                epoch,
                conn: conn.clone(),
                permit,
            })
            .await?;
        ready.await?;
        loop {
            tokio::select! {
                result = conn.read_datagram() => {
                    let frame = result?;
                    if self.events.try_send(Event::Frame(id, frame)).is_err() {
                        self.drops.fetch_add(1, Ordering::Relaxed);
                    }
                }
                result = conn.accept_bi() => {
                    let (send, recv) = result?;
                    if self.cfg.entry || !self.cfg.tcp {
                        continue;
                    }
                    let Ok(permit) = self.streams.clone().try_acquire_owned() else { continue; };
                    let target = self.cfg.service;
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = server(target, send, recv).await;
                    });
                }
            }
        }
    }

    pub fn start(self: Arc<Self>) {
        if let Some(addr) = self.cfg.connect {
            let net = self.clone();
            tokio::spawn(async move {
                let mut backoff_ms = 250u64;
                loop {
                    let result: Result<()> = async {
                        let conn = timeout(OPEN, net.ep.connect(addr, tls::NAME)?).await??;
                        backoff_ms = 250;
                        net.serve(conn, true).await
                    }
                    .await;
                    if let Err(e) = result {
                        eprintln!("[rakhsh] dial: {e}");
                    }
                    sleep(Duration::from_millis(
                        backoff_ms + crate::util::rand_range(0, 120) as u64,
                    ))
                    .await;
                    backoff_ms = (backoff_ms * 2).min(8000);
                }
            });
        }
        if self.cfg.listen.is_some() {
            tokio::spawn(async move {
                let permits = Arc::new(Semaphore::new(16));
                while let Some(incoming) = self.ep.accept().await {
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let net = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Ok(Ok(conn)) = timeout(OPEN, incoming).await {
                            let _ = net.serve(conn, false).await;
                        }
                    });
                }
            });
        }
    }
}
