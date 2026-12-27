use super::{Config, Profile};
use anyhow::{bail, ensure, Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::{
    self,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use quinn::{ClientConfig, Connection, Endpoint, ServerConfig, TransportConfig};
use std::{fs, io::Write, path::Path, sync::Arc, time::Duration};

pub(super) const NAME: &str = "rakhsh.local";
const ALPN: &[u8] = b"peyvand-rakhsh/1";

pub fn keygen(dir: &Path) -> Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec![NAME.to_owned()])?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .context("choose a new identity directory, existing keys are never overwritten")?;
    for (name, bytes) in [
        ("key.der", cert.signing_key.serialize_der()),
        ("cert.der", cert.cert.der().to_vec()),
    ] {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(dir.join(name))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    println!(
        "Share only cert.der with the other endpoint. SHA-256 {}",
        crate::util::sha256_hex(cert.cert.der().as_ref())
    );
    Ok(())
}

pub(super) fn endpoint(cfg: &Config) -> Result<(Endpoint, CertificateDer<'static>)> {
    let cert = CertificateDer::from(fs::read(cfg.identity.join("cert.der"))?);
    let key = PrivatePkcs8KeyDer::from(fs::read(cfg.identity.join("key.der"))?);
    let peer =
        CertificateDer::from(fs::read(&cfg.peer_cert).context("cannot load peer certificate")?);
    ensure!(
        cert != peer,
        "generate different identities on the two endpoints"
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(peer.clone())?;
    let mut transport = TransportConfig::default();
    transport.max_concurrent_uni_streams(0u32.into());
    transport.max_concurrent_bidi_streams(256u32.into());
    transport.max_idle_timeout(Some(Duration::from_secs(10).try_into()?));
    transport.keep_alive_interval(Some(Duration::from_secs(3)));
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(match cfg.profile {
        Profile::Gaming => 32 * 1024,
        Profile::Adaptive => 128 * 1024,
        Profile::Throughput => 512 * 1024,
    });
    let transport = Arc::new(transport);
    // The locked Quinn build uses its rustls-ring provider on both sides.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (bind, server) = if let Some(addr) = cfg.listen {
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            provider.clone(),
        )
        .build()?;
        let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert.clone()], key.clone_key().into())?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut server = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        server.transport_config(transport.clone());
        (addr, Some(server))
    } else {
        let remote = cfg.connect.context("missing --connect")?;
        (super::wildcard(remote), None)
    };
    // Bound burst absorption to this socket. Kernel limits still apply.
    let socket = std::net::UdpSocket::bind(bind)?;
    socket.set_nonblocking(true)?;
    let sock = socket2::SockRef::from(&socket);
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(1024 * 1024);
    let runtime = Arc::new(quinn::TokioRuntime);
    let mut ep = Endpoint::new(Default::default(), server, socket, runtime)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert], key.into())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    client.transport_config(transport);
    ep.set_default_client_config(client);
    Ok((ep, peer))
}

/// The QUIC initiator is independent of which end owns the game listener.
/// This reliable exchange also scopes the replay window to a process epoch.
pub(super) async fn hello(
    c: &Connection,
    pinned: &CertificateDer<'static>,
    dial: bool,
    entry: bool,
    epoch: u64,
) -> Result<u64> {
    let chain = c
        .peer_identity()
        .and_then(|p| p.downcast::<Vec<CertificateDer<'static>>>().ok())
        .context("missing TLS peer identity")?;
    ensure!(chain.first() == Some(pinned), "unexpected peer certificate");
    ensure!(
        c.max_datagram_size().is_some_and(|n| n >= 1101),
        "peer lacks DATAGRAM support"
    );
    let (mut tx, mut rx) = if dial {
        c.open_bi().await?
    } else {
        c.accept_bi().await?
    };
    let mut ours = [0; 9];
    ours[0] = u8::from(entry);
    ours[1..].copy_from_slice(&epoch.to_be_bytes());
    tx.write_all(&ours).await?;
    tx.finish()?;
    let theirs = rx.read_to_end(9).await?;
    if theirs.len() != 9 || theirs[0] != u8::from(!entry) {
        bail!("expected opposite RAKHSH role");
    }
    Ok(u64::from_be_bytes(theirs[1..].try_into()?))
}
