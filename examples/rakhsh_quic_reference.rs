//! Single-client DATAGRAM relay for the isolated test network only.
//! Same mTLS, Quinn configuration and target as RAKHSH. No repair or routing.
use anyhow::{ensure, Result};
use bytes::Bytes;
use peyvand::rakhsh::{Config, Fec, Profile};
use peyvand::util;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

#[path = "../src/rakhsh/tls.rs"]
mod tls;

fn wildcard(_: SocketAddr) -> SocketAddr {
    SocketAddr::from(([0; 4], 0))
}

#[tokio::main]
async fn main() -> Result<()> {
    let op = std::env::args().nth(1).unwrap_or_default();
    if op == "keygen" {
        return tls::keygen(std::path::Path::new("identity"));
    }
    ensure!(
        matches!(op.as_str(), "entry" | "exit"),
        "run tests/rakhsh_lab.sh"
    );
    let entry = op == "entry";
    let peer: SocketAddr = "10.77.0.2:29110".parse()?;
    let cfg = Config {
        entry,
        identity: "identity".into(),
        peer_cert: "peer.der".into(),
        listen: (!entry).then_some(peer),
        connect: entry.then_some(peer),
        service: "127.0.0.1:29111".parse()?,
        allow_private: true,
        tcp: false,
        profile: Profile::Gaming,
        fec: Fec::Off,
        report: false,
    };
    let (ep, pin) = tls::endpoint(&cfg)?;
    let conn = if entry {
        ep.connect(peer, tls::NAME)?.await?
    } else {
        ep.accept()
            .await
            .ok_or_else(|| anyhow::anyhow!("closed"))?
            .await?
    };
    tls::hello(&conn, &pin, entry, entry, u64::from(entry)).await?;
    let socket = if entry {
        UdpSocket::bind(cfg.service).await?
    } else {
        UdpSocket::bind("127.0.0.1:0").await?
    };
    // Fixed test addresses, even on the client side.
    socket
        .connect(if entry {
            "127.0.0.1:29112"
        } else {
            "127.0.0.1:29100"
        })
        .await?;
    let mut buf = [0u8; 2048];
    loop {
        tokio::select! {
            n = socket.recv(&mut buf) => {
                conn.send_datagram(Bytes::copy_from_slice(&buf[..n?]))?;
            }
            data = conn.read_datagram() => {
                socket.send(&data?).await?;
            }
        }
    }
}
