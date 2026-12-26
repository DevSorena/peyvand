//! Exit node: terminates Noise links (TCP, TCP+Camo, and reliable UDP carriers), serves
//! multiplexed carriers (`[3]`), legacy TCP (`[1]`), dual-stack IPv4/IPv6 UDP (`[2]`), and
//! Layer-3 TUN/GRE/IPIP packet tunnels (`[4]`), enforcing anti-SSRF / anti-DNS-rebinding and
//! per-peer quotas (SPEC §3.2, §4.1, §4.2).

use crate::badsaba::BadsabaCarrierListener;
use crate::camo::{self, CamoCfg, Replay};
use crate::control::{self, ControlState};
use crate::fallback::{FallbackLimiter, FALLBACK_MAX_TOTAL};
use crate::ktunnel::KtunnelListener;
use crate::l3::{self, L3Mode, TunConfig, DEFAULT_TUN_MTU};
use crate::link::{self, Link};
use crate::mux;
use crate::sangar::SangarCarrierListener;
use crate::sarab::SarabCarrierListener;
use crate::sarab_asym::{AsymCarrierListener, AsymExitConfig};
use crate::sbsx::SbsxCarrierListener;
use crate::session_resume::{SessionRegistry, DEFAULT_SESSION_DETACH_TTL};
use crate::shabnam::ShabnamCarrierListener;
use crate::stats;
use crate::transport::{AutoTransport, CamoTransport, TcpTransport, Transport};
use crate::udp;
use crate::udp_transport::UdpCarrierListener;
use crate::util::*;
use crate::watchdog;
use crate::ws_transport::WsCarrierListener;
use crate::zalzal::ZalzalCarrierListener;
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

pub const MAX_EXIT_CONNS: usize = 4096;

/// Effective Exit connection cap for the FD soft limit this process actually
/// has. `MAX_EXIT_CONNS` (4096) assumed a generous LimitNOFILE; live
/// 2026-12-18 the Exit units had none (soft 1024), so the cap itself
/// guaranteed EMFILE long before it ever bound. Startup raises the soft
/// limit first (`util::raise_fd_soft_limit`); this cap then follows whatever
/// limit resulted, keeping 256 FDs in reserve.
pub fn effective_max_exit_conns(fd_soft: Option<u64>) -> usize {
    crate::util::conn_cap_for_fd_limit(fd_soft, MAX_EXIT_CONNS)
}
pub const MAX_CONNS_PER_PEER: usize = 1024;
const DRAIN_WINDOW: Duration = Duration::from_secs(15);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

pub struct ExitCfg {
    pub listen: String,
    /// Optional explicit second (IPv6) listener, e.g. `[::]:443`. When unset, a
    /// wildcard IPv4 `--listen 0.0.0.0:PORT` is upgraded to dual-stack `[::]:PORT`
    /// automatically (falling back to IPv4-only when IPv6 is unavailable).
    pub listen6: Option<String>,
    pub udp_listen: Option<String>,
    pub sbsx_listen: Option<String>,
    pub zalzal_listen: Option<String>,
    pub shabnam_listen: Option<String>,
    pub sarab_listen: Option<String>,
    /// SARAB-ASYM asymmetric spoofed-downlink listener (opt-in; bulk download leaves this
    /// Exit directly with the Iran source forged, needs CAP_NET_RAW for the spoof path).
    pub sarab_asym_listen: Option<String>,
    /// Pin the forged source IP the Exit will emit for SARAB-ASYM (recommended).
    pub sarab_asym_spoof_src: Option<String>,
    pub badsaba_listen: Option<String>,
    pub badsaba_zone: Option<String>,
    pub sangar_listen: Option<String>,
    pub sadaf_listen: Option<String>,
    pub nafas_listen: Option<String>,
    pub tufan_listen: Option<String>,
    pub peygham_listen: Option<String>,
    pub ktunnel_listen: Option<String>,
    pub ws_listen: Option<String>,
    pub wss_listen: Option<String>,
    pub key: Vec<u8>,
    pub allowed: Vec<Vec<u8>>,
    pub allow_private: bool,
    pub camo: Option<CamoCfg>,
    pub control: Option<String>,
    pub tun: Option<String>,
    pub tun_cidr: Option<String>,
    pub reverse_entry: Option<String>,
    pub reverse_pool: usize,
}

struct PeerQuota {
    max_per_peer: usize,
    counts: Mutex<HashMap<Vec<u8>, usize>>,
}

struct PeerGuard {
    key: Vec<u8>,
    quota: Arc<PeerQuota>,
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        let mut m = self.quota.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = m.get_mut(&self.key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                m.remove(&self.key);
            }
        }
    }
}

impl PeerQuota {
    fn new(max_per_peer: usize) -> Arc<Self> {
        Arc::new(Self {
            max_per_peer,
            counts: Mutex::new(HashMap::new()),
        })
    }

    fn acquire(self: &Arc<Self>, peer_pub: &[u8]) -> Option<PeerGuard> {
        let mut m = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = m.entry(peer_pub.to_vec()).or_insert(0);
        if *entry >= self.max_per_peer {
            return None;
        }
        *entry += 1;
        Some(PeerGuard {
            key: peer_pub.to_vec(),
            quota: self.clone(),
        })
    }
}

/// Dual-stack upgrade for a wildcard listen address: `0.0.0.0:PORT` -> `[::]:PORT`
/// (one socket accepting IPv6 and IPv4-mapped peers). Anything else (specific IP,
/// hostname, already-IPv6) is returned unchanged. Live-test bug: the Exit bound
/// 0.0.0.0 only by default, so every IPv6 carrier was refused until a second
/// hand-configured service was added.
pub fn dual_stack_addr(listen: &str) -> String {
    match listen.strip_prefix("0.0.0.0:") {
        Some(port) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            format!("[::]:{port}")
        }
        _ => listen.to_string(),
    }
}

/// Bind the main Exit listener, preferring dual-stack for wildcard IPv4 addresses.
/// IPv4 keeps working either way: `[::]` accepts v4-mapped peers on Linux, and if
/// the IPv6 bind fails (no IPv6 on the host) we fall back to the requested address.
async fn bind_main_listener(listen: &str) -> Result<TcpListener> {
    let dual = dual_stack_addr(listen);
    if dual != listen {
        match TcpListener::bind(&dual).await {
            Ok(l) => {
                eprintln!("[exit] dual-stack listen {dual} (IPv6 + IPv4; requested {listen})");
                return Ok(l);
            }
            Err(e) => {
                eprintln!("[exit] dual-stack bind {dual} failed ({e}); falling back to {listen}");
            }
        }
    }
    Ok(TcpListener::bind(listen).await?)
}

pub async fn run(mut cfg: ExitCfg) -> Result<()> {
    // Raise RLIMIT_NOFILE soft toward hard before binding anything, then
    // size every connection semaphore from the limit we actually got.
    let fd_soft = crate::util::raise_fd_soft_limit();
    let max_conns = effective_max_exit_conns(fd_soft);
    // Upgrade every wildcard carrier listen to dual-stack too (udp/sbsx/ws/... were
    // IPv4-only by default, refusing IPv6 carriers), but only when this host can
    // actually bind IPv6 — otherwise keep the requested IPv4 addresses untouched.
    if TcpListener::bind("[::]:0").await.is_ok() {
        for addr in [
            &mut cfg.udp_listen,
            &mut cfg.sbsx_listen,
            &mut cfg.zalzal_listen,
            &mut cfg.shabnam_listen,
            &mut cfg.sarab_listen,
            &mut cfg.sarab_asym_listen,
            &mut cfg.badsaba_listen,
            &mut cfg.sangar_listen,
            &mut cfg.sadaf_listen,
            &mut cfg.nafas_listen,
            &mut cfg.tufan_listen,
            &mut cfg.peygham_listen,
            &mut cfg.ktunnel_listen,
            &mut cfg.ws_listen,
            &mut cfg.wss_listen,
        ] {
            if let Some(a) = addr.as_mut() {
                *a = dual_stack_addr(a);
            }
        }
    }
    let l = bind_main_listener(&cfg.listen).await?;
    // Explicit --listen6: second listener feeding the same accept handling. A bind
    // failure here is fatal (the operator asked for it by name), unlike the
    // best-effort dual-stack upgrade above.
    let l6 = match &cfg.listen6 {
        // Manager may set --listen6 [::]:PORT next to --listen 0.0.0.0:PORT, which
        // the dual-stack upgrade already bound: that is the same socket, not an error.
        Some(addr) if *addr == dual_stack_addr(&cfg.listen) || *addr == cfg.listen => {
            eprintln!("[exit] --listen6 {addr} already covered by the main listener; skipping");
            None
        }
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|e| anyhow::anyhow!("--listen6 {addr}: {e}"))?,
        ),
        None => None,
    };
    if let Some(addr) = &cfg.listen6 {
        eprintln!("[exit] also listening on {addr} (--listen6)");
    }
    let transport_name = match (cfg.camo.is_some(), cfg.udp_listen.is_some()) {
        (true, true) => "tcp+camo/udp",
        (true, false) => "tcp+camo",
        (false, true) => "tcp/udp",
        (false, false) => "tcp",
    };
    eprintln!(
        "[exit] listening on {} ({} allowed entry key(s), max_conns={}, camouflage {}, udp={}, sbsx={}, ws={}, wss={}, tun={})",
        cfg.listen,
        cfg.allowed.len(),
        max_conns,
        if cfg.camo.is_some() { "ON" } else { "off" },
        cfg.udp_listen.as_deref().unwrap_or("off"),
        cfg.sbsx_listen.as_deref().unwrap_or("off"),
        cfg.ws_listen.as_deref().unwrap_or("off"),
        cfg.wss_listen.as_deref().unwrap_or("off"),
        cfg.tun.as_deref().unwrap_or("off"),
    );

    if let Some(fb) = cfg.camo.as_ref().and_then(|c| c.fallback.clone()) {
        watchdog::spawn_decoy_watchdog(fb, Duration::from_secs(3600));
    }

    let ctl = ControlState::with_runtime(
        "exit",
        transport_name,
        None,
        None,
        None,
        cfg.allowed.clone(),
    );
    if let Some(sock) = cfg.control.clone() {
        tokio::spawn(control::serve(sock, ctl.clone()));
    }
    control::spawn_signal_handler(ctl.clone());

    let cfg = Arc::new(cfg);
    let replay = Arc::new(Replay::new());
    let fb_limiter = FallbackLimiter::default_limiter();
    // Pre-auth sockets also consume FDs: bound them by the same FD-derived
    // budget (plus the fallback allowance) instead of a fixed 4608 that a
    // 1024-FD process could never honour.
    let preauth_cap =
        crate::util::conn_cap_for_fd_limit(fd_soft, MAX_EXIT_CONNS + FALLBACK_MAX_TOTAL * 2)
            .max(max_conns);
    let preauth_sem = Arc::new(Semaphore::new(preauth_cap));
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let peer_quota = PeerQuota::new(MAX_CONNS_PER_PEER);
    let session_reg = Arc::new(SessionRegistry::new());
    {
        let sr_sweep = session_reg.clone();
        let ctl_sweep = ctl.clone();
        tokio::spawn(async move {
            while !ctl_sweep.is_draining() {
                sleep(Duration::from_secs(10)).await;
                sr_sweep.sweep_expired(DEFAULT_SESSION_DETACH_TTL);
            }
        });
    }

    if let Some(mut rev_entry) = cfg.reverse_entry.clone() {
        let workers = cfg.reverse_pool.clamp(1, 32);
        // Entry's --listen-exit accepts the authenticated Noise handshake
        // directly, even when the public Exit listener has a Camo wrapper.
        // Only this explicit scheme selects it. Preserve all prior defaults.
        let noise = rev_entry.starts_with("noise://");
        if noise {
            rev_entry = rev_entry["noise://".len()..].to_string();
            if rev_entry.is_empty() || rev_entry.contains("://") {
                anyhow::bail!("--reverse-entry noise:// requires a host and port");
            }
        }
        let has_special = crate::transport::needs_multi_transport(std::slice::from_ref(&rev_entry));
        let tx_impl: Arc<dyn Transport> = if noise {
            Arc::new(TcpTransport {
                connect_timeout: Duration::from_secs(10),
            })
        } else if has_special {
            let auth_key = cfg
                .camo
                .as_ref()
                .map(|c| c.secret.clone())
                .unwrap_or_default();
            Arc::new(AutoTransport {
                camo: cfg.camo.clone(),
                udp_auth_key: auth_key,
                connect_timeout: Duration::from_secs(20),
            })
        } else if let Some(c) = cfg.camo.clone() {
            Arc::new(CamoTransport {
                cfg: c,
                connect_timeout: Duration::from_secs(20),
            })
        } else {
            Arc::new(TcpTransport {
                connect_timeout: Duration::from_secs(10),
            })
        };
        eprintln!(
            "[exit] reverse-dial mode -> {rev_entry} (workers={workers}, transport={})",
            tx_impl.name()
        );
        for _ in 0..workers {
            let (cfg_r, pq_r, sr_r, ctl_r, tx_r, target_r) = (
                cfg.clone(),
                peer_quota.clone(),
                session_reg.clone(),
                ctl.clone(),
                tx_impl.clone(),
                rev_entry.clone(),
            );
            tokio::spawn(async move {
                let mut backoff = Duration::from_millis(300);
                while !ctl_r.is_draining() {
                    match timeout(Duration::from_secs(20), tx_r.dial(&target_r)).await {
                        Ok(Ok(stream)) => {
                            backoff = Duration::from_millis(300);
                            stats::REVERSE_EXITS_CONNECTED.fetch_add(1, Relaxed);
                            let res = handle_stream(stream, &cfg_r, &pq_r, &sr_r).await;
                            stats::REVERSE_EXITS_CONNECTED.fetch_sub(1, Relaxed);
                            if let Err(e) = res {
                                stats::log_err_rl(&format!("[exit] reverse-entry {target_r}: {e}"));
                            }
                        }
                        Ok(Err(e)) => {
                            stats::log_err_rl(&format!("[exit] reverse-dial {target_r}: {e}"));
                        }
                        Err(_) => {
                            stats::log_err_rl(&format!("[exit] reverse-dial {target_r}: timeout"));
                        }
                    }
                    tokio::select! {
                        _ = sleep(backoff) => {}
                        _ = ctl_r.drain_notify.notified() => break,
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(15));
                }
            });
        }
    }

    if let Some(sadaf_addr) = cfg.sadaf_listen.clone() {
        let key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--sadaf-listen requires --camo-secret"))?;
        let sl = Arc::new(crate::sadaf::SadafCarrierListener::bind(&sadaf_addr, key).await?);
        eprintln!("[exit] SADAF WebRTC SRTP/DTLS covert carrier listening on {sadaf_addr}");
        let (cfg_s, conn_sem_s, peer_quota_s, ctl_s, sreg_s) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_s.drain_notify.notified() => break,
                    res = sl.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_s.clone().try_acquire_owned() else { continue };
                        let (cfg_c, pq_c, sr_c) = (cfg_s.clone(), peer_quota_s.clone(), sreg_s.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] sadaf {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(nafas_addr) = cfg.nafas_listen.clone() {
        let key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .unwrap_or_default();
        let sl = Arc::new(crate::nafas::NafasCarrierListener::bind(&nafas_addr, key).await?);
        eprintln!("[exit] NAFAS HTTP/3-QUIC polymorphic carrier listening on {nafas_addr}");
        let (cfg_s, conn_sem_s, peer_quota_s, ctl_s, sreg_s) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_s.drain_notify.notified() => break,
                    res = sl.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_s.clone().try_acquire_owned() else { continue };
                        let (cfg_c, pq_c, sr_c) = (cfg_s.clone(), peer_quota_s.clone(), sreg_s.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] nafas {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(tufan_addr) = cfg.tufan_listen.clone() {
        let key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--tufan-listen requires --camo-secret"))?;
        let mut sl = crate::tufan::TufanCarrierListener::bind(&tufan_addr, key).await?;
        eprintln!("[exit] TUFAN multi-carrier active bonding carrier listening on {tufan_addr}");
        let (cfg_s, conn_sem_s, peer_quota_s, ctl_s, sreg_s) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_s.drain_notify.notified() => break,
                    res = sl.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_s.clone().try_acquire_owned() else { continue };
                        let (cfg_c, pq_c, sr_c) = (cfg_s.clone(), peer_quota_s.clone(), sreg_s.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] tufan {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(peygham_addr) = cfg.peygham_listen.clone() {
        let key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--peygham-listen requires --camo-secret"))?;
        let sl = Arc::new(crate::peygham::PeyghamCarrierListener::bind(&peygham_addr, key).await?);
        eprintln!("[exit] PEYGHAM ultra-stealth CDN/DoH fragmented-H2 carrier listening on {peygham_addr}");
        let (cfg_s, conn_sem_s, peer_quota_s, ctl_s, sreg_s) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_s.drain_notify.notified() => break,
                    res = sl.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_s.clone().try_acquire_owned() else { continue };
                        let (cfg_c, pq_c, sr_c) = (cfg_s.clone(), peer_quota_s.clone(), sreg_s.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] peygham {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(ktun_addr) = cfg.ktunnel_listen.clone() {
        let ktun_key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--ktunnel-listen requires --camo-secret"))?;
        let mut kl = KtunnelListener::bind(&ktun_addr, ktun_key).await?;
        eprintln!("[exit] Multi-Flow FakeTLS-Mux (ktunnel) listening on {ktun_addr}");
        let (cfg_k, conn_sem_k, peer_quota_k, ctl_k, sreg_k) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_k.drain_notify.notified() => break,
                    res = kl.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_k.clone().try_acquire_owned() else {
                            continue;
                        };
                        let (cfg_c, pq_c, sr_c) = (cfg_k.clone(), peer_quota_k.clone(), sreg_k.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] ktunnel {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(ws_addr) = cfg.ws_listen.clone() {
        let ws_key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .unwrap_or_default();
        let wl = Arc::new(WsCarrierListener::bind(&ws_addr, ws_key, None).await?);
        eprintln!("[exit] WS (RFC 6455) carrier listening on {ws_addr}");
        let (cfg_w, conn_sem_w, peer_quota_w, ctl_w, sreg_w) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_w.drain_notify.notified() => break,
                    res = wl.accept() => {
                        let Ok((tcp, peer)) = res else {
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        let Ok(permit) = conn_sem_w.clone().try_acquire_owned() else { drop(tcp); continue; };
                        let (wl_c, cfg_c, pq_c, sr_c) = (wl.clone(), cfg_w.clone(), peer_quota_w.clone(), sreg_w.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            match wl_c.handshake(tcp, peer.ip()).await {
                                Ok(Some(stream)) => {
                                    if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                        stats::log_err_rl(&format!("[exit] ws {peer}: {e}"));
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => stats::log_err_rl(&format!("[exit] ws handshake {peer}: {e}")),
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(wss_addr) = cfg.wss_listen.clone() {
        let camo_wss = cfg
            .camo
            .clone()
            .ok_or_else(|| anyhow::anyhow!("--wss-listen requires --camo-secret"))?;
        let wss_key = camo_wss.secret.clone();
        let wl = Arc::new(WsCarrierListener::bind(&wss_addr, wss_key, Some(camo_wss)).await?);
        eprintln!("[exit] WSS (Camo TLS + RFC 6455) carrier listening on {wss_addr}");
        let (cfg_w, conn_sem_w, peer_quota_w, ctl_w, sreg_w) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_w.drain_notify.notified() => break,
                    res = wl.accept() => {
                        let Ok((tcp, peer)) = res else {
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        let Ok(permit) = conn_sem_w.clone().try_acquire_owned() else { drop(tcp); continue; };
                        let (wl_c, cfg_c, pq_c, sr_c) = (wl.clone(), cfg_w.clone(), peer_quota_w.clone(), sreg_w.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            match wl_c.handshake(tcp, peer.ip()).await {
                                Ok(Some(stream)) => {
                                    if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                        stats::log_err_rl(&format!("[exit] wss {peer}: {e}"));
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => stats::log_err_rl(&format!("[exit] wss handshake {peer}: {e}")),
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(udp_addr) = cfg.udp_listen.clone() {
        let udp_key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--udp-listen requires --camo-secret"))?;
        let mut ul = UdpCarrierListener::bind(&udp_addr, udp_key).await?;
        eprintln!("[exit] UDP carrier listening on {udp_addr}");
        let (cfg_u, conn_sem_u, peer_quota_u, ctl_u, sreg_u) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_u.drain_notify.notified() => break,
                    res = ul.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_u.clone().try_acquire_owned() else {
                            continue;
                        };
                        let (cfg_c, pq_c, sr_c) = (cfg_u.clone(), peer_quota_u.clone(), sreg_u.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] udp {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(sbsx_addr) = cfg.sbsx_listen.clone() {
        let sbsx_key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--sbsx-listen requires --camo-secret"))?;
        let mut sl = SbsxCarrierListener::bind(&sbsx_addr, sbsx_key).await?;
        eprintln!("[exit] SBS-X radio/side-by-side carrier listening on {sbsx_addr}");
        let (cfg_s, conn_sem_s, peer_quota_s, ctl_s, sreg_s) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_s.drain_notify.notified() => break,
                    res = sl.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_s.clone().try_acquire_owned() else {
                            continue;
                        };
                        let (cfg_c, pq_c, sr_c) = (cfg_s.clone(), peer_quota_s.clone(), sreg_s.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] sbsx {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(zalzal_addr) = cfg.zalzal_listen.clone() {
        let z_key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--zalzal-listen requires --camo-secret"))?;
        let mut zl = ZalzalCarrierListener::bind(&zalzal_addr, z_key).await?;
        eprintln!("[exit] ZALZAL multi-lane GF(256) RLNC carrier listening on {zalzal_addr}");
        let (cfg_z, conn_sem_z, peer_quota_z, ctl_z, sreg_z) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_z.drain_notify.notified() => break,
                    res = zl.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_z.clone().try_acquire_owned() else { continue };
                        let (cfg_c, pq_c, sr_c) = (cfg_z.clone(), peer_quota_z.clone(), sreg_z.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] zalzal {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(shabnam_addr) = cfg.shabnam_listen.clone() {
        let sh_key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--shabnam-listen requires --camo-secret"))?;
        let mut shl = ShabnamCarrierListener::bind(&shabnam_addr, sh_key).await?;
        eprintln!("[exit] SHABNAM 0-RTT stateless asymmetric carrier listening on {shabnam_addr}");
        let (cfg_sh, conn_sem_sh, peer_quota_sh, ctl_sh, sreg_sh) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_sh.drain_notify.notified() => break,
                    res = shl.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_sh.clone().try_acquire_owned() else { continue };
                        let (cfg_c, pq_c, sr_c) = (cfg_sh.clone(), peer_quota_sh.clone(), sreg_sh.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] shabnam {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(sarab_addr) = cfg.sarab_listen.clone() {
        let sa_key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--sarab-listen requires --camo-secret"))?;
        let mut sal = SarabCarrierListener::bind(&sarab_addr, sa_key).await?;
        eprintln!("[exit] SARAB asymmetric mirage (rotating PolyFrame + dual-path + chaff) carrier listening on {sarab_addr}");
        let (cfg_sa, conn_sem_sa, peer_quota_sa, ctl_sa, sreg_sa) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_sa.drain_notify.notified() => break,
                    res = sal.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_sa.clone().try_acquire_owned() else { continue };
                        let (cfg_c, pq_c, sr_c) = (cfg_sa.clone(), peer_quota_sa.clone(), sreg_sa.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] sarab {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(asym_addr) = cfg.sarab_asym_listen.clone() {
        let asym_key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--sarab-asym-listen requires --camo-secret"))?;
        let pinned_spoof_ip = match cfg.sarab_asym_spoof_src.as_deref() {
            Some(s) => Some(s.trim().parse::<std::net::Ipv4Addr>().map_err(|_| {
                anyhow::anyhow!("--sarab-asym-spoof-src {s} is not an IPv4 address")
            })?),
            None => {
                eprintln!("[exit] WARNING: SARAB-ASYM without --sarab-asym-spoof-src: any holder of the carrier secret can request forged-source bulk traffic; pin the Iran IP");
                None
            }
        };
        let mut asyml =
            AsymCarrierListener::bind(&asym_addr, asym_key, AsymExitConfig { pinned_spoof_ip })
                .await?;
        eprintln!("[exit] SARAB-ASYM asymmetric spoofed-downlink carrier listening on {asym_addr} (spoof path needs CAP_NET_RAW; probe decides, fallback keeps sessions alive)");
        let (cfg_as, conn_sem_as, peer_quota_as, ctl_as, sreg_as) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_as.drain_notify.notified() => break,
                    res = asyml.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_as.clone().try_acquire_owned() else { continue };
                        let (cfg_c, pq_c, sr_c) = (cfg_as.clone(), peer_quota_as.clone(), sreg_as.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] sarab-asym {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(bs_addr) = cfg.badsaba_listen.clone() {
        let bs_key = cfg
            .camo
            .as_ref()
            .map(|c| c.secret.clone())
            .ok_or_else(|| anyhow::anyhow!("--badsaba-listen requires --camo-secret"))?;
        let bs_zone = cfg.badsaba_zone.clone().ok_or_else(|| {
            anyhow::anyhow!("--badsaba-listen requires --badsaba-zone (e.g. t.example.com)")
        })?;
        let mut bsl = BadsabaCarrierListener::bind(&bs_addr, bs_key, bs_zone.clone()).await?;
        eprintln!(
            "[exit] BADSABA DNS last-resort carrier listening on {bs_addr} for zone {bs_zone}"
        );
        let (cfg_bs, conn_sem_bs, peer_quota_bs, ctl_bs, sreg_bs) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_bs.drain_notify.notified() => break,
                    res = bsl.accept() => {
                        let Some((stream, peer)) = res else { break };
                        let Ok(permit) = conn_sem_bs.clone().try_acquire_owned() else { continue };
                        let (cfg_c, pq_c, sr_c) = (cfg_bs.clone(), peer_quota_bs.clone(), sreg_bs.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                stats::log_err_rl(&format!("[exit] badsaba {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(sangar_addr) = cfg.sangar_listen.clone() {
        let camo_sg = cfg
            .camo
            .clone()
            .ok_or_else(|| anyhow::anyhow!("--sangar-listen requires --camo-secret"))?;
        let sgl = Arc::new(SangarCarrierListener::bind(&sangar_addr, camo_sg).await?);
        eprintln!("[exit] SANGAR anti-guillotine TCP-443 baton carrier listening on {sangar_addr}");
        let (cfg_sg, conn_sem_sg, peer_quota_sg, ctl_sg, sreg_sg) = (
            cfg.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_sg.drain_notify.notified() => break,
                    res = sgl.accept() => {
                        let Ok((tcp, peer)) = res else {
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        let Ok(permit) = conn_sem_sg.clone().try_acquire_owned() else { drop(tcp); continue; };
                        let (sgl_c, cfg_c, pq_c, sr_c) = (sgl.clone(), cfg_sg.clone(), peer_quota_sg.clone(), sreg_sg.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            match sgl_c.handshake(tcp, peer.ip()).await {
                                Ok(Some(stream)) => {
                                    if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                        stats::log_err_rl(&format!("[exit] sangar {peer}: {e}"));
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => stats::log_err_rl(&format!("[exit] sangar handshake {peer}: {e}")),
                            }
                        });
                    }
                }
            }
        });
    }

    // FNT rateless fountain carrier: enabled with PEYVAND_FNT_LISTEN=ADDR (feature `fountain-carrier`).
    #[cfg(feature = "fountain-carrier")]
    {
        if let Ok(fnt_addr) = std::env::var("PEYVAND_FNT_LISTEN") {
            let fnt_key = cfg
                .camo
                .as_ref()
                .map(|c| c.secret.clone())
                .ok_or_else(|| anyhow::anyhow!("PEYVAND_FNT_LISTEN requires --camo-secret"))?;
            let mut fl =
                crate::fountain_carrier::FountainListener::bind(&fnt_addr, fnt_key).await?;
            eprintln!("[exit] FNT fountain carrier listening on {fnt_addr}");
            let (cfg_f, conn_sem_f, peer_quota_f, ctl_f, sreg_f) = (
                cfg.clone(),
                conn_sem.clone(),
                peer_quota.clone(),
                ctl.clone(),
                session_reg.clone(),
            );
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = ctl_f.drain_notify.notified() => break,
                        res = fl.accept() => {
                            let Some((stream, peer)) = res else { break };
                            let Ok(permit) = conn_sem_f.clone().try_acquire_owned() else {
                                continue;
                            };
                            let (cfg_c, pq_c, sr_c) = (cfg_f.clone(), peer_quota_f.clone(), sreg_f.clone());
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(e) = handle_stream(stream, &cfg_c, &pq_c, &sr_c).await {
                                    stats::log_err_rl(&format!("[exit] fnt {peer}: {e}"));
                                }
                            });
                        }
                    }
                }
            });
        }
    }

    if let Some(l6) = l6 {
        let (cfg6, replay6, fb6, conn6, pq6, sr6, ctl6, pre6) = (
            cfg.clone(),
            replay.clone(),
            fb_limiter.clone(),
            conn_sem.clone(),
            peer_quota.clone(),
            session_reg.clone(),
            ctl.clone(),
            preauth_sem.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl6.drain_notify.notified() => break,
                    res = l6.accept() => {
                        let (s, peer) = match res {
                            Ok(v) => v,
                            Err(e) => {
                                crate::util::accept_error_pause(&e).await;
                                continue;
                            }
                        };
                        let Ok(pre_permit) = pre6.clone().try_acquire_owned() else {
                            drop(s);
                            continue;
                        };
                        let (cfg, replay, fb_limiter, conn_sem, peer_quota, sreg) = (
                            cfg6.clone(),
                            replay6.clone(),
                            fb6.clone(),
                            conn6.clone(),
                            pq6.clone(),
                            sr6.clone(),
                        );
                        tokio::spawn(async move {
                            let _pre_permit = pre_permit;
                            if let Err(e) = handle(s, peer.ip(), &cfg, &replay, &fb_limiter, &conn_sem, &peer_quota, &sreg).await {
                                stats::log_err_rl(&format!("[exit] {peer}: {e}"));
                            }
                        });
                    }
                }
            }
        });
    }

    loop {
        tokio::select! {
            _ = ctl.drain_notify.notified() => {
                eprintln!("[exit] draining active streams (up to {}s)...", DRAIN_WINDOW.as_secs());
                let deadline = Instant::now() + DRAIN_WINDOW;
                while stats::STREAMS_ACTIVE.load(Relaxed) > 0 && Instant::now() < deadline {
                    sleep(Duration::from_millis(100)).await;
                }
                return Ok(());
            }
            res = l.accept() => {
                let (s, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        crate::util::accept_error_pause(&e).await;
                        continue;
                    }
                };
                let Ok(pre_permit) = preauth_sem.clone().try_acquire_owned() else {
                    drop(s);
                    continue;
                };
                let (cfg, replay, fb_limiter, conn_sem, peer_quota, sreg) = (
                    cfg.clone(),
                    replay.clone(),
                    fb_limiter.clone(),
                    conn_sem.clone(),
                    peer_quota.clone(),
                    session_reg.clone(),
                );
                tokio::spawn(async move {
                    let _pre_permit = pre_permit;
                    if let Err(e) = handle(s, peer.ip(), &cfg, &replay, &fb_limiter, &conn_sem, &peer_quota, &sreg).await {
                        stats::log_err_rl(&format!("[exit] {peer}: {e}"));
                    }
                });
            }
        }
    }
}

async fn handle(
    s: TcpStream,
    peer_ip: IpAddr,
    cfg: &ExitCfg,
    replay: &Replay,
    fb_limiter: &Arc<FallbackLimiter>,
    conn_sem: &Arc<Semaphore>,
    peer_quota: &Arc<PeerQuota>,
    session_reg: &Arc<SessionRegistry>,
) -> Result<()> {
    link::tune(&s);
    let stream: BoxRw = match &cfg.camo {
        Some(c) => match camo::server(s, peer_ip, c, replay, fb_limiter).await? {
            Some(st) => st,
            None => return Ok(()),
        },
        None => Box::new(s),
    };

    let Ok(_conn_permit) = conn_sem.clone().try_acquire_owned() else {
        bail!("exit connection capacity reached");
    };

    handle_stream(stream, cfg, peer_quota, session_reg).await
}

async fn handle_stream(
    stream: BoxRw,
    cfg: &ExitCfg,
    peer_quota: &Arc<PeerQuota>,
    session_reg: &Arc<SessionRegistry>,
) -> Result<()> {
    let mut lk: Link = timeout(
        Duration::from_secs(20),
        link::respond(stream, &cfg.key, &cfg.allowed),
    )
    .await??;

    let _peer_guard = match lk.peer_pub() {
        Some(pk) => match peer_quota.acquire(pk) {
            Some(g) => Some(g),
            None => bail!("per-peer connection limit reached"),
        },
        None => None,
    };

    loop {
        let req = timeout(Duration::from_secs(30 * 60), lk.recv()).await??;
        match req.first() {
            Some(0) => {
                lk.send(&[0]).await?;
                continue;
            }
            Some(1) => return handle_tcp(lk, &req[1..], cfg.allow_private).await,
            Some(2) => {
                let sock_v4 = match UdpSocket::bind("0.0.0.0:0").await {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = lk.send(&[1]).await;
                        bail!("udp v4 bind failed: {e}");
                    }
                };
                let sock_v6 = udp::bind_udp_v6_only().ok();
                lk.send(&[0]).await?;
                return udp::exit_relay_dual(lk, sock_v4, sock_v6, cfg.allow_private).await;
            }
            Some(3) => {
                lk.send(&[0]).await?;
                let exit_pub = if cfg.key.len() == 32 {
                    let mut sk = [0u8; 32];
                    sk.copy_from_slice(&cfg.key);
                    crate::spoof_carrier::x25519_public_from_private(&sk).to_vec()
                } else {
                    Vec::new()
                };
                return mux::serve_exit_method(
                    lk,
                    cfg.allow_private,
                    session_reg.clone(),
                    exit_pub,
                    crate::tizpar::TunnelMethod::from_request(&req),
                )
                .await;
            }
            Some(4) => {
                // Layer-3 IP TUN bridge (`[4, mode_byte]`)
                let mode = match req.get(1).copied().unwrap_or(0) {
                    1 => L3Mode::Gre,
                    2 => L3Mode::Ipip,
                    _ => L3Mode::Tun,
                };
                return handle_l3_tun(lk, cfg, mode).await;
            }
            _ => bail!("bad request type"),
        }
    }
}

#[cfg(target_os = "linux")]
async fn handle_l3_tun(mut lk: Link, cfg: &ExitCfg, mode: L3Mode) -> Result<()> {
    let Some(if_name) = cfg.tun.clone() else {
        let _ = lk.send(&[1]).await;
        bail!("L3 TUN tunnel requested by peer, but Exit was not started with --tun <IFNAME>");
    };
    let tun_cfg = TunConfig {
        if_name,
        mode,
        local_cidr: cfg
            .tun_cidr
            .clone()
            .unwrap_or_else(|| "10.200.0.1/30".to_string()),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2)),
        mtu: DEFAULT_TUN_MTU,
        allow_private_routes: cfg.allow_private,
        routes: Vec::new(),
        gre_key: None,
    };
    let tun_dev = match l3::LinuxTunDevice::open(&tun_cfg) {
        Ok(d) => d,
        Err(e) => {
            let _ = lk.send(&[1]).await;
            return Err(e);
        }
    };
    lk.send(&[0]).await?;
    l3::bridge_tun_over_link(tun_dev, lk, tun_cfg).await
}

#[cfg(not(target_os = "linux"))]
async fn handle_l3_tun(mut lk: Link, _cfg: &ExitCfg, _mode: L3Mode) -> Result<()> {
    let _ = lk.send(&[1]).await;
    l3::run_tun_not_supported().await
}

async fn handle_tcp(mut lk: Link, addr: &[u8], allow_private: bool) -> Result<()> {
    let target = match timeout(Duration::from_secs(15), connect(addr, allow_private)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            let _ = lk.send(&[1]).await;
            bail!("connect failed: {e}");
        }
        Err(_) => {
            let _ = lk.send(&[1]).await;
            bail!("connect timeout");
        }
    };
    link::tune(&target);
    lk.send(&[0]).await?;
    lk.pipe(target).await
}

async fn connect(addr: &[u8], allow_private: bool) -> Result<TcpStream> {
    let (host, port, _) = parse_addr(addr)?;
    let addrs = resolve_validated(&host, port, allow_private, DNS_TIMEOUT).await?;
    let mut last = None;
    for sa in addrs {
        match TcpStream::connect(sa).await {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e.into()),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no addresses reachable")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_conn_cap_follows_fd_soft_limit() {
        // Plentiful FDs: the configured cap stands.
        assert_eq!(effective_max_exit_conns(Some(1_048_576)), MAX_EXIT_CONNS);
        assert_eq!(effective_max_exit_conns(None), MAX_EXIT_CONNS);
        // The live 2026-12-18 shape (soft 1024): cap drops below the limit
        // instead of guaranteeing EMFILE at 4096 admitted connections.
        assert_eq!(effective_max_exit_conns(Some(1024)), 768);
        assert!(effective_max_exit_conns(Some(1024)) < 1024);
        // Tiny limit: sane floor, never zero.
        assert_eq!(effective_max_exit_conns(Some(128)), 64);
    }

    #[test]
    fn dual_stack_upgrade_only_for_wildcard_ipv4() {
        assert_eq!(dual_stack_addr("0.0.0.0:443"), "[::]:443");
        assert_eq!(dual_stack_addr("0.0.0.0:8443"), "[::]:8443");
        // Specific addresses and already-IPv6 listens are operator intent: untouched.
        assert_eq!(dual_stack_addr("203.0.113.5:443"), "203.0.113.5:443");
        assert_eq!(dual_stack_addr("[::]:443"), "[::]:443");
        assert_eq!(dual_stack_addr("[2001:db8::1]:443"), "[2001:db8::1]:443");
        assert_eq!(dual_stack_addr("127.0.0.1:443"), "127.0.0.1:443");
        assert_eq!(dual_stack_addr("0.0.0.0:"), "0.0.0.0:");
        assert_eq!(dual_stack_addr("0.0.0.0:https"), "0.0.0.0:https");
    }

    #[tokio::test]
    async fn dual_stack_listener_accepts_ipv4_peers() {
        // Bind via the upgrade path on an ephemeral port; an IPv4 connect must land
        // (v4-mapped) so existing IPv4 Entries keep working after the upgrade.
        let l = bind_main_listener("0.0.0.0:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let client =
            tokio::spawn(async move { tokio::net::TcpStream::connect(("127.0.0.1", port)).await });
        let accepted = tokio::time::timeout(Duration::from_secs(5), l.accept()).await;
        assert!(
            accepted.is_ok(),
            "IPv4 peer must be accepted on the dual-stack socket"
        );
        let _ = client.await;
    }
}
