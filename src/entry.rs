//! Entry node: local SOCKS5 server (CONNECT + IPv4/IPv6 UDP ASSOCIATE), L4 TCP & UDP Port
//! Forwards (with optional PROXY Protocol v2), lock-free-wakeup `LinkPool` with idle PING/PONG
//! zombie sweeper, on-demand burst dialing, Turbo-Tunnel Live Session Resume (`SessionRegistry`),
//! and live `AdaptiveRuntime` recovery integration (SPEC §2.1, §4.2).

use crate::adapt::{self, Adapt, AdaptCfg, Condition, Event, Sig, Stage, Tuning};
use crate::camo::CamoCfg;
use crate::control::{self, ControlState};
use crate::forward::{self, ForwardMode, ForwardProto, ForwardRegistry, ForwardSpec};
use crate::health::{self, Exits, FailureKind};
use crate::l3::{KernelForwardRule, KernelTransparentForwarder};
use crate::link::{self, BridgeReplayCache, Link};
use crate::mux::{MuxCarrier, MuxOpenResult, ResumableOpenResult};
use crate::recovery::{AdaptiveRuntime, TransportEvent};
use crate::session_resume::{SessionRegistry, DEFAULT_SESSION_DETACH_TTL};
use crate::stats;
use crate::tizpar::TunnelMethod;
use crate::transport::{self, AutoTransport, CamoTransport, TcpTransport, Transport};
use crate::udp;
use crate::util::{ip_prefix_key, PrefixKey};
use anyhow::{bail, Result};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::time::{sleep, timeout};

pub const MAX_BRIDGE_HANDSHAKES: usize = 32;
pub const MAX_BRIDGE_HS_PER_PREFIX: usize = 4;
pub const MAX_ACTIVE_BRIDGES: usize = 256;
pub const MAX_SOCKS_CONNS: usize = 1024;
pub const BRIDGE_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
pub const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_WINDOW: Duration = Duration::from_secs(15);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(6);

/// Concurrent-dial caps (live 2026-12-18 FD-exhaustion collapse). The pool
/// *target* may be 128 links, but 128 simultaneous dials meant 128 sockets,
/// 128 handshakes and — against a 1024-FD Exit — an EMFILE storm that
/// tripped every circuit and left 0 selectable exits. Dial *concurrency*
/// is therefore capped far below the pool target: the pool still refills to
/// full size, in waves, without ever stampeding an Exit or the local FD
/// table. Per-member caps are tighter for datagram carriers (udp/sbsx and
/// the auto cascade that starts with them), whose Exit-side session tables
/// are the scarce resource.
pub const MAX_CONCURRENT_DIALS: usize = 24;
pub const MAX_CONCURRENT_DIALS_DATAGRAM: usize = 4;
pub const MAX_CONCURRENT_DIALS_OTHER: usize = 8;

/// Per-member concurrent-dial cap for an `--exit` address.
pub fn member_dial_cap(addr: &str) -> usize {
    const DATAGRAM_SCHEMES: &[&str] = &[
        "udp://",
        "sbsx://",
        "auto://",
        "zalzal://",
        "shabnam://",
        "sarab://",
        "sarab-asym://",
        "badsaba://",
        "ktunnel://",
        "fnt://",
    ];
    if DATAGRAM_SCHEMES.iter().any(|p| addr.starts_with(p)) {
        MAX_CONCURRENT_DIALS_DATAGRAM
    } else {
        MAX_CONCURRENT_DIALS_OTHER
    }
}

fn global_dial_sem() -> Arc<Semaphore> {
    static SEM: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS)))
        .clone()
}

fn member_dial_sem(addr: &str) -> Arc<Semaphore> {
    static SEMS: std::sync::OnceLock<StdMutex<HashMap<String, Arc<Semaphore>>>> =
        std::sync::OnceLock::new();
    let map = SEMS.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
    g.entry(addr.to_string())
        .or_insert_with(|| Arc::new(Semaphore::new(member_dial_cap(addr))))
        .clone()
}

/// Acquire the per-member permit first, then the global one: waiters beyond
/// a member's cap park without holding global slots other members could
/// use, and global holders never wait on a member permit, so no deadlock.
/// Parked dialers hold no socket/FD while waiting.
async fn acquire_dial_permits(
    addr: &str,
) -> (
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
) {
    let member = member_dial_sem(addr)
        .acquire_owned()
        .await
        .expect("member dial semaphore never closes");
    let global = global_dial_sem()
        .acquire_owned()
        .await
        .expect("global dial semaphore never closes");
    (member, global)
}

/// RAII release of a `pick()` pending slot. The old code released the slot
/// at the end of `dial_once`, so a hedged loser dropped mid-dial (or a
/// burst dial cancelled by its timeout) leaked the pending count forever,
/// permanently inflating that member's apparent load. The guard lives in
/// `dial()` across both hedged attempts and releases on every exit path,
/// including future cancellation.
struct PickGuard<'a> {
    exits: &'a Exits,
    addr: String,
}

impl Drop for PickGuard<'_> {
    fn drop(&mut self) {
        self.exits.release_pick(&self.addr);
    }
}

/// Dual-cap Bridge handshake limiter: global cap + per-prefix (/64, /24) cap (SPEC §1.2, §8 Test #2).
pub struct BridgeHandshakeLimiter {
    max_total: usize,
    max_per_prefix: usize,
    state: StdMutex<(usize, HashMap<PrefixKey, usize>)>,
}

pub struct BridgeHsGuard {
    prefix: PrefixKey,
    limiter: Arc<BridgeHandshakeLimiter>,
}

impl Drop for BridgeHsGuard {
    fn drop(&mut self) {
        let mut g = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = g.0.saturating_sub(1);
        if let Some(c) = g.1.get_mut(&self.prefix) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                g.1.remove(&self.prefix);
            }
        }
    }
}

impl BridgeHandshakeLimiter {
    pub fn new(max_total: usize, max_per_prefix: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total: max_total.max(1),
            max_per_prefix: max_per_prefix.max(1).min(max_total.max(1)),
            state: StdMutex::new((0, HashMap::new())),
        })
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<BridgeHsGuard> {
        let prefix = ip_prefix_key(ip);
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 >= self.max_total {
            stats::BRIDGE_HS_REJECTED.fetch_add(1, Relaxed);
            return None;
        }
        let entry = g.1.entry(prefix).or_insert(0);
        if *entry >= self.max_per_prefix {
            stats::BRIDGE_HS_REJECTED.fetch_add(1, Relaxed);
            return None;
        }
        *entry += 1;
        g.0 += 1;
        Some(BridgeHsGuard {
            prefix,
            limiter: self.clone(),
        })
    }
}

/// Bounded Link Pool with race-free `LINKS_READY` accounting, zero async-mutex contention
/// across `.await`, and idle keepalive inspection support.
struct LinkPool {
    hybrid: bool,
    cap: usize,
    q: StdMutex<VecDeque<Link>>,
    has_item: Notify,
    has_space: Notify,
    /// Dialers currently holding a reservation (dialing or waiting to push).
    dialing: std::sync::atomic::AtomicUsize,
}

// Tied to the LinkReader even after split. A disconnect, cancelled open or
// losing UDP race must also decrement the live reverse-connection gauge.
struct ReverseGuard;
impl Drop for ReverseGuard {
    fn drop(&mut self) {
        stats::REVERSE_EXITS_CONNECTED.fetch_sub(1, Relaxed);
    }
}

/// RAII dial reservation: released when the dialer finishes (link pushed,
/// dial failed, or future cancelled).
struct DialReservation {
    pool: Arc<LinkPool>,
}
impl Drop for DialReservation {
    fn drop(&mut self) {
        self.pool
            .dialing
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl LinkPool {
    #[cfg(test)]
    fn new(cap: usize) -> Arc<Self> {
        Self::with_hybrid(cap, false)
    }

    fn with_hybrid(cap: usize, hybrid: bool) -> Arc<Self> {
        stats::LINKS_READY.store(0, Relaxed);
        Arc::new(Self {
            hybrid,
            cap: cap.max(1),
            q: StdMutex::new(VecDeque::with_capacity(cap.max(1))),
            has_item: Notify::new(),
            has_space: Notify::new(),
            dialing: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn ready_len(&self) -> usize {
        self.q.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Reserve one dial slot toward `target` pooled links, or None when
    /// ready + already-dialing links already meet the target. Without
    /// this every one of the (up to 128) dialer tasks dialed a link and
    /// then parked in push_wait holding it live: total live links ran
    /// ~220 against a 128 pool (live 2026-12-18: 108 udp sessions on one
    /// Exit, and when the forced member was ktunnel, >1100 FDs). Parked
    /// dialers now hold no socket at all.
    fn try_reserve_dial(self: &Arc<Self>, target: usize) -> Option<DialReservation> {
        use std::sync::atomic::Ordering::Relaxed;
        loop {
            let dialing = self.dialing.load(Relaxed);
            // In YOOZ one reverse slot is independent of the direct target.
            let ready = if self.hybrid {
                let q = self.q.lock().unwrap_or_else(|e| e.into_inner());
                let used = q.len() - usize::from(q.iter().any(|l| l.addr().is_none()));
                if q.iter().any(|l| l.addr().is_some()) {
                    used
                } else {
                    // Reverse workers may fill the target before the first
                    // outbound handshake. Always leave one direct reservation.
                    used.min(target.saturating_sub(1))
                }
            } else {
                self.ready_len()
            };
            if ready + dialing >= target.max(1) {
                return None;
            }
            if self
                .dialing
                .compare_exchange(dialing, dialing + 1, Relaxed, Relaxed)
                .is_ok()
            {
                return Some(DialReservation { pool: self.clone() });
            }
        }
    }

    fn try_push(&self, lk: Link) -> Result<(), Link> {
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        // Preserve room for both directions even when one side filled first.
        // Hybrid mode has exactly one extra slot. A bridge is not allowed in it,
        // so an unlabelled link is always a reverse connection.
        if q.len() >= self.cap
            && (!self.hybrid
                || q.len() > self.cap
                || q.iter().all(|l| l.addr().is_some() == lk.addr().is_some()))
        {
            return Err(lk);
        }
        q.push_back(lk);
        stats::LINKS_READY.store(q.len() as i64, Relaxed);
        drop(q);
        self.has_item.notify_one();
        Ok(())
    }

    async fn push_wait(&self, mut lk: Link, ctl: &ControlState) -> bool {
        loop {
            let space = self.has_space.notified();
            tokio::pin!(space);
            space.as_mut().enable();
            match self.try_push(lk) {
                Ok(()) => return true,
                Err(back) => lk = back,
            }
            if ctl.is_draining() {
                return false;
            }
            tokio::select! {
                _ = space => {}
                _ = ctl.drain_notify.notified() => return false,
            }
        }
    }

    fn try_game_link(&self, reverse: Option<bool>, max_age: Duration) -> Option<Link> {
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        let index = q
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                l.age() <= max_age
                    && reverse.is_none_or(|rev| rev == l.addr().is_none())
                    && !l.addr().is_some_and(crate::health::addr_is_degraded)
            })
            .min_by_key(|(_, l)| l.timing.map(|t| t.score()).unwrap_or(u64::MAX))
            .map(|(i, _)| i)?;
        let link = q.remove(index);
        stats::LINKS_READY.store(q.len() as i64, Relaxed);
        drop(q);
        self.has_space.notify_one();
        link
    }

    fn try_pop(&self) -> Option<Link> {
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        // Steering: never hand a new stream a pooled link on a quarantined
        // (degraded) Exit while a healthy pooled link exists. Degraded
        // links stay queued (age-out / last resort), they are not dropped.
        // Prefer a healthy direct link for bulk TCP, preserving reverse
        // capacity for new games. If direct is down, reverse still serves TCP.
        let healthy = |l: &Link| !l.addr().is_some_and(crate::health::addr_is_degraded);
        let pos = if self.hybrid {
            q.iter()
                .position(|l| l.addr().is_some() && healthy(l))
                .or_else(|| q.iter().position(healthy))
        } else {
            q.iter().position(healthy)
        };
        let l = match pos {
            Some(p) => q.remove(p),
            None => q.pop_front(),
        };
        stats::LINKS_READY.store(q.len() as i64, Relaxed);
        drop(q);
        if l.is_some() {
            self.has_space.notify_one();
        }
        l
    }

    async fn pop(&self) -> Link {
        loop {
            let item = self.has_item.notified();
            tokio::pin!(item);
            item.as_mut().enable();
            if let Some(l) = self.try_pop() {
                return l;
            }
            item.await;
        }
    }

    /// Closes every pooled link (stealth idle). Returns how many were dropped.
    fn drain_all(&self) -> usize {
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        let n = q.len();
        q.clear();
        stats::LINKS_READY.store(0, Relaxed);
        drop(q);
        if n > 0 {
            self.has_space.notify_waiters();
        }
        n
    }

    /// Drop pooled links beyond `keep` (adaptive idle: excess warm links
    /// are pure rotation/keepalive cost when nobody is using the tunnel).
    fn drain_excess(&self, keep: usize) -> usize {
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        let before = q.len();
        if self.hybrid {
            // Keep one of each direction through adaptive idle when available.
            let mut seen = [false; 2];
            let sides = usize::from(q.iter().any(|l| l.addr().is_some()))
                + usize::from(q.iter().any(|l| l.addr().is_none()));
            let mut extra = keep.saturating_sub(sides);
            q.retain(|l| {
                let side = usize::from(l.addr().is_some());
                if !seen[side] {
                    seen[side] = true;
                    true
                } else if extra > 0 {
                    extra -= 1;
                    true
                } else {
                    false
                }
            });
        } else {
            while q.len() > keep {
                q.pop_back();
            }
        }
        let n = before - q.len();
        if n > 0 {
            stats::LINKS_READY.store(q.len() as i64, Relaxed);
            drop(q);
            self.has_space.notify_waiters();
        }
        n
    }

    fn evict_expired_and_pop_for_check(
        &self,
        max_age: Duration,
        check_after: Duration,
    ) -> Option<Link> {
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        let before = q.len();
        q.retain(|l| l.age() <= max_age);
        let mut candidate = None;
        if let Some(pos) = q.iter().position(|l| l.idle_since_check() >= check_after) {
            candidate = q.remove(pos);
        }
        let after = q.len();
        stats::LINKS_READY.store(after as i64, Relaxed);
        drop(q);
        if after < before {
            self.has_space.notify_waiters();
        }
        candidate
    }
}

struct DirectDialer {
    exits: Arc<Exits>,
    tx_impl: Arc<dyn Transport>,
    burst_sem: Arc<Semaphore>,
}

pub struct EntryCfg {
    pub socks: String,
    pub key: Vec<u8>,
    /// Default/shared Exit public key (single-Exit setups, reverse/bridge links).
    pub exit_pub: Vec<u8>,
    /// Per-Exit public keys for multi-Exit pools with different keypairs, keyed by the
    /// exact `--exit` address string (see `pool::map_exit_pubs`). Empty = shared key.
    pub exit_pubs: Vec<(String, Vec<u8>)>,
    pub bridge_listen: Option<String>,
    pub allowed_bridges: Vec<Vec<u8>>,
    pub listen_exit: Option<String>,
    pub tun_if: Option<String>,
    pub exits: Vec<String>,
    pub pool: usize,
    pub max_age: Duration,
    pub camo: Option<CamoCfg>,
    pub metrics: Option<String>,
    pub control: Option<String>,
    pub require_channel_binding: bool,
    pub mux: bool,
    pub method: TunnelMethod,
    pub mux_carriers: usize,
    pub session_resume: bool,
    pub forwards: Vec<ForwardSpec>,
    /// Adaptive decision / pattern-recovery / bottleneck system (`--no-adapt` turns it off).
    pub adapt: bool,
    /// Upper bound for the adaptive dialer pool.
    pub pool_max: usize,
    /// File that persists learned patterns across restarts.
    pub adapt_state: Option<String>,
    /// Multi-Exit pool policy (`--pool-mode`, per-exit `;w= ;p= ;max= ;standby ;drain`).
    pub pool_policy: crate::pool::PoolPolicy,
    /// Autopilot limits (`--autopilot`); `monitor_only` when only alerts were asked for.
    pub autopilot: Option<crate::autopilot::Limits>,
    pub autopilot_state: Option<String>,
    pub alerts: crate::alerts::AlertCfg,
    pub egress_bridge: Option<String>,
    pub dial_router: Option<Arc<crate::dial_route::DialRouter>>,
}

/// Target average load across the carriers eligible for new streams.
const GROW_AT_STREAMS_PER_CARRIER: usize = 8;
const MAX_MUX_CARRIERS: usize = 32;

/// One new, empty carrier must not stop warm-up while the original carriers
/// are saturated. Grow gradually, one background open per sweep. Idle modes
/// keep their smaller target, even when existing work is still draining.
fn mux_needs_more(
    total: usize,
    target: usize,
    active: bool,
    healthy_loads: impl Iterator<Item = usize>,
) -> bool {
    if total >= MAX_MUX_CARRIERS {
        return false;
    }
    if total < target {
        return true;
    }
    let (healthy, streams) = healthy_loads.fold((0, 0), |(n, sum), load| (n + 1, sum + load));
    // If every Exit is quarantined, still look for a usable replacement.
    healthy == 0 || (active && streams >= healthy * GROW_AT_STREAMS_PER_CARRIER)
}

/// Pool of live multiplexed Noise carriers (each carrying up to 128 concurrent TCP streams
/// with automatic rekey rotation and Turbo-Tunnel live `SessionOwner` reattachment).
struct MuxPool {
    target_carriers: usize,
    carriers: StdMutex<Vec<Arc<MuxCarrier>>>,
    open_gate: Semaphore,
    session_reg: Arc<SessionRegistry>,
}

impl MuxPool {
    fn new(target_carriers: usize, session_reg: Arc<SessionRegistry>) -> Arc<Self> {
        Arc::new(Self {
            target_carriers: target_carriers.clamp(1, 16),
            carriers: StdMutex::new(Vec::new()),
            open_gate: Semaphore::new(4),
            session_reg,
        })
    }

    fn pick_least_loaded(&self) -> Option<Arc<MuxCarrier>> {
        let mut list = self.carriers.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|c| c.is_usable());
        // Steering: new streams avoid carriers on a quarantined (degraded)
        // Exit while a healthy carrier exists; existing streams finish on
        // their carrier. All-degraded falls back to least-loaded overall.
        let healthy = list
            .iter()
            .filter(|c| !c.addr().is_some_and(crate::health::addr_is_degraded))
            .min_by_key(|c| c.load())
            .cloned();
        healthy.or_else(|| list.iter().min_by_key(|c| c.load()).cloned())
    }

    fn insert(&self, c: Arc<MuxCarrier>) {
        let mut list = self.carriers.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|x| x.is_usable());
        if list.len() < MAX_MUX_CARRIERS.max(self.target_carriers) {
            list.push(c);
        }
    }

    /// Configured carrier target, shrunk to one warm carrier in idle
    /// mode (adaptive idle probing; demand snaps back to full).
    fn effective_target(&self) -> usize {
        crate::pool::idle_targets(crate::pool::idle_mode(), 1, 1, self.target_carriers).1
    }

    fn drain_excess_idle_carriers(&self, keep: usize) -> usize {
        let mut list = self.carriers.lock().unwrap_or_else(|e| e.into_inner());
        let mut closed = 0usize;
        let mut kept = 0usize;
        list.retain(|c| {
            if !c.is_usable() {
                return false;
            }
            if kept < keep {
                kept += 1;
                return true;
            }
            if c.close_if_idle() {
                closed += 1;
                false
            } else {
                kept += 1;
                true
            }
        });
        closed
    }

    fn needs_more(&self) -> bool {
        let mut list = self.carriers.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|c| c.is_usable());
        let healthy = list
            .iter()
            .filter(|c| !c.addr().is_some_and(crate::health::addr_is_degraded));
        mux_needs_more(
            list.len(),
            self.effective_target(),
            crate::pool::idle_mode() == crate::pool::IdleMode::Active,
            healthy.map(|c| c.load()),
        )
    }

    async fn ensure_carrier(
        self: &Arc<Self>,
        pool: &LinkPool,
        cfg: &EntryCfg,
        direct: Option<&DirectDialer>,
        adaptive: &AdaptiveRuntime,
    ) -> Option<Arc<MuxCarrier>> {
        if let Some(carrier) = self.pick_least_loaded() {
            // Growth because of load is done in the background by `warm`: a request must never wait
            // for a brand-new carrier's handshake when a working one is already there (that made the
            // first burst of short requests several seconds slower on every carrier type).
            let below_target = self
                .carriers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len()
                < self.effective_target();
            let carrier_degraded = carrier.addr().is_some_and(crate::health::addr_is_degraded);
            if !carrier_degraded && (!below_target || carrier.load() < 2) {
                return Some(carrier);
            }
        }
        if let Ok(_gate) = self.open_gate.try_acquire() {
            if let Acquired::Link(lk) =
                acquire(pool, cfg, direct, adaptive, cfg.method.request()).await
            {
                let c = MuxCarrier::spawn_with_method(lk, cfg.max_age, cfg.method);
                self.insert(c.clone());
                return Some(c);
            }
        }
        self.pick_least_loaded()
    }

    /// Keep the configured number of carriers alive even when idle, so the first burst of streams
    /// is spread over all of them instead of piling onto the first carrier that comes up.
    /// Safely closes every completely idle mux carrier (used by `PEYVAND_STEALTH_IDLE=on`).
    fn drain_idle_carriers(&self) -> usize {
        let mut list = self.carriers.lock().unwrap_or_else(|e| e.into_inner());
        let mut closed = 0usize;
        list.retain(|c| {
            if !c.is_usable() {
                return false;
            }
            if c.close_if_idle() {
                closed += 1;
                false
            } else {
                true
            }
        });
        if closed > 0 {
            stats::STEALTH_IDLE_MUX_CLOSED.fetch_add(closed as u64, Relaxed);
        }
        closed
    }

    async fn warm(
        self: &Arc<Self>,
        pool: &LinkPool,
        cfg: &EntryCfg,
        direct: Option<&DirectDialer>,
        adaptive: &AdaptiveRuntime,
    ) {
        if crate::stealth::is_idle() {
            let _ = self.drain_idle_carriers();
            return;
        }
        if !self.needs_more() {
            return; // at target and not overloaded
        }
        if let Ok(_gate) = self.open_gate.try_acquire() {
            if let Acquired::Link(lk) =
                acquire(pool, cfg, direct, adaptive, cfg.method.request()).await
            {
                let c = MuxCarrier::spawn_with_method(lk, cfg.max_age, cfg.method);
                self.insert(c);
            }
        }
    }

    /// Reuse a warm carrier for a TCP forward. A peer refusal is terminal.
    /// Only carrier failure permits the existing dedicated-link fallback.
    async fn open_forward(
        self: &Arc<Self>,
        pool: &LinkPool,
        cfg: &EntryCfg,
        direct: Option<&DirectDialer>,
        adaptive: &AdaptiveRuntime,
        target: &[u8],
    ) -> Result<Option<forward::TcpPath>> {
        if cfg.session_resume {
            match self
                .open_resumable_tcp(pool, cfg, direct, adaptive, target)
                .await
            {
                ResumableOpenResult::Opened(st) => Ok(Some(forward::TcpPath::Resume(st))),
                ResumableOpenResult::Refused => bail!("forward refused by exit"),
                ResumableOpenResult::CarrierDead => Ok(None),
            }
        } else {
            match self.open_tcp(pool, cfg, direct, adaptive, target).await {
                MuxOpenResult::Opened(st) => Ok(Some(forward::TcpPath::Plain(st))),
                MuxOpenResult::Refused => bail!("forward refused by exit"),
                MuxOpenResult::CarrierDead => Ok(None),
            }
        }
    }

    async fn open_resumable_tcp(
        self: &Arc<Self>,
        pool: &LinkPool,
        cfg: &EntryCfg,
        direct: Option<&DirectDialer>,
        adaptive: &AdaptiveRuntime,
        target_addr: &[u8],
    ) -> ResumableOpenResult {
        crate::pool::note_demand();
        for _ in 0..4 {
            if let Some(carrier) = self.ensure_carrier(pool, cfg, direct, adaptive).await {
                match carrier
                    .open_resumable_stream(target_addr, &self.session_reg)
                    .await
                {
                    ResumableOpenResult::Opened(st) => return ResumableOpenResult::Opened(st),
                    ResumableOpenResult::Refused => return ResumableOpenResult::Refused,
                    ResumableOpenResult::CarrierDead => continue,
                }
            }
            break;
        }
        ResumableOpenResult::CarrierDead
    }

    async fn open_tcp(
        self: &Arc<Self>,
        pool: &LinkPool,
        cfg: &EntryCfg,
        direct: Option<&DirectDialer>,
        adaptive: &AdaptiveRuntime,
        target_addr: &[u8],
    ) -> MuxOpenResult {
        crate::pool::note_demand();
        for _ in 0..4 {
            if let Some(carrier) = self.ensure_carrier(pool, cfg, direct, adaptive).await {
                match carrier.open_stream(target_addr).await {
                    MuxOpenResult::Opened(st) => return MuxOpenResult::Opened(st),
                    MuxOpenResult::Refused => return MuxOpenResult::Refused,
                    MuxOpenResult::CarrierDead => continue,
                }
            }
            break;
        }
        MuxOpenResult::CarrierDead
    }
}

impl EntryCfg {
    /// The public key of the Exit at `addr` — its own key in a multi-key pool, else
    /// the shared/default `--exit-pub`.
    pub fn exit_pub_for(&self, addr: &str) -> &[u8] {
        self.exit_pubs
            .iter()
            .find(|(a, _)| a == addr)
            .map(|(_, k)| k.as_slice())
            .unwrap_or(&self.exit_pub)
    }
}

pub async fn run(cfg: EntryCfg) -> Result<()> {
    // FD-exhaustion defence: raise RLIMIT_NOFILE soft toward hard before
    // any dialer/listener starts (idempotent; main() already did this).
    crate::util::raise_fd_soft_limit();
    if cfg.bridge_listen.is_none() && cfg.exits.is_empty() && cfg.listen_exit.is_none() {
        bail!("entry needs --bridge-listen, --listen-exit, and/or at least one --exit");
    }
    if cfg.bridge_listen.is_some() && cfg.allowed_bridges.is_empty() {
        bail!("--bridge-listen requires at least one --allow-bridge <bridge public key>");
    }
    if cfg.method != TunnelMethod::Classic && !cfg.mux {
        bail!("--method tizpar/yooz conflicts with --no-mux");
    }
    if cfg.method == TunnelMethod::Yooz {
        if cfg.listen_exit.is_none()
            || cfg.exits.len() != 1
            || cfg.bridge_listen.is_some()
            || cfg.exit_pub_for(&cfg.exits[0]) != cfg.exit_pub.as_slice()
        {
            bail!("--method yooz requires one --exit, --listen-exit and the same Exit key, without --bridge-listen");
        }
        eprintln!("[entry] YOOZ hybrid UDP + TIZPAR TCP enabled");
    } else if cfg.method == TunnelMethod::Tizpar {
        eprintln!("[entry] TIZPAR enabled for multiplexed SOCKS CONNECT and TCP forwards");
    }
    let cfg = Arc::new(cfg);
    // Startup counts as demand: warm the full pool first; adaptive idle
    // only engages after 120 s of healthy quiet.
    crate::pool::note_demand();
    let base_pool = cfg.pool.max(1);
    let direct_mode = !cfg.exits.is_empty();
    let adapt = Adapt::new(AdaptCfg {
        enabled: cfg.adapt,
        base_pool,
        pool_max: cfg.pool_max.max(base_pool),
        base_max_age: cfg.max_age,
        state_path: cfg.adapt_state.clone(),
    });
    adapt::install(adapt.clone());
    adapt::spawn_ticker(adapt.clone(), MAX_SOCKS_CONNS);
    let dialers = if cfg.adapt && direct_mode {
        cfg.pool_max.max(base_pool)
    } else {
        base_pool
    };
    let pool = LinkPool::with_hybrid(dialers, cfg.method == TunnelMethod::Yooz);
    let exits = Exits::new(cfg.exits.clone());
    exits.set_policy(cfg.pool_policy.clone());
    let fwd_reg = ForwardRegistry::new();
    let adaptive = AdaptiveRuntime::new(MAX_SOCKS_CONNS);
    let session_reg = Arc::new(SessionRegistry::new());

    let has_multi_exit = transport::needs_multi_transport(&cfg.exits);
    let transport_name = if !cfg.exits.is_empty() {
        match (has_multi_exit, cfg.camo.is_some(), cfg.mux) {
            (true, _, true) => "multi+mux",
            (true, _, false) => "multi",
            (false, true, true) => "camo+mux",
            (false, true, false) => "tcp+camo",
            (false, false, true) => "tcp+mux",
            (false, false, false) => "tcp",
        }
    } else if cfg.require_channel_binding {
        if cfg.mux {
            "bridge+cb+mux"
        } else {
            "bridge+cb"
        }
    } else if cfg.mux {
        "bridge+mux"
    } else {
        "bridge"
    };
    let mux_pool: Option<Arc<MuxPool>> = if cfg.mux {
        let target_c = if cfg.bridge_listen.is_some() && cfg.exits.is_empty() {
            // Pure bridge mode: leave half the bridge workers as hot-standby in LinkPool
            // for instant carrier failover and UDP ASSOCIATE instead of starving LinkPool.
            cfg.mux_carriers.min((cfg.pool / 2).max(1)).max(1)
        } else {
            cfg.mux_carriers.max(1)
        };
        Some(MuxPool::new(target_c, session_reg.clone()))
    } else {
        None
    };

    let ctl = ControlState::with_peyvand_extensions(
        "entry",
        transport_name,
        Some(exits.clone()),
        Some(fwd_reg.clone()),
        Some(adaptive.clone()),
        cfg.dial_router.clone(),
        Some(cfg.socks.clone()),
        cfg.allowed_bridges.clone(),
    );

    if let Some(m) = cfg.metrics.clone() {
        tokio::spawn(stats::serve(m, Some(exits.clone())));
    }
    control::spawn_signal_handler(ctl.clone());
    crate::stealth::init();
    crate::predict::spawn();
    crate::intelligence::spawn_bandit_persistence();
    crate::bootstrap::spawn_auto();
    crate::netwatch::spawn(
        cfg.exits
            .iter()
            .filter_map(|raw| crate::pool::parse_exit_spec(raw).ok().map(|(a, _)| a))
            .collect(),
    );
    if let Some(sock) = cfg.control.clone() {
        tokio::spawn(control::serve(sock, ctl.clone()));
    }

    // Background idle pool keepalive sweeper: detects silently dropped NAT/DPI links
    // before any client stalls on acquire().
    {
        let (pool_sw, mux_sw, cfg_sw, adaptive_sw, ctl_sw, exits_sw) = (
            pool.clone(),
            mux_pool.clone(),
            cfg.clone(),
            adaptive.clone(),
            ctl.clone(),
            exits.clone(),
        );
        tokio::spawn(async move {
            while !ctl_sw.is_draining() {
                // Adaptive idle probing: cadence follows the current mode
                // (Active keeps the jittered 5.5-10.5 s sweep; a perfectly
                // periodic probe is a beacon fingerprint either way).
                let (lo, hi, per_sweep) = crate::pool::idle_mode().sweep();
                tokio::select! {
                    _ = sleep(Duration::from_millis(crate::util::rand_range(lo as usize, hi as usize) as u64)) => {}
                    _ = ctl_sw.drain_notify.notified() => break,
                }
                // Decide the mode for the next stretch. Demand (live
                // streams) and any member trouble snap back to Active;
                // healthy + quiet shrinks links/carriers/probes. Weak
                // measured path (loss/RTT) goes quieter still.
                if stats::STREAMS_ACTIVE.load(Relaxed) > 0 {
                    crate::pool::note_demand();
                }
                let healthy = !exits_sw.any_unhealthy();
                if !healthy {
                    crate::pool::note_suspicion();
                }
                // Manager toggles (v0.51): PEYVAND_ADAPTIVE_IDLE=off
                // keeps full probing always; PEYVAND_WEAK_LINK=on forces
                // weak-link gentleness, =off disables it, unset/auto =
                // measured loss/RTT decides.
                let adaptive_idle = !matches!(
                    std::env::var("PEYVAND_ADAPTIVE_IDLE").ok().as_deref(),
                    Some("off") | Some("0") | Some("false")
                );
                let weak = match std::env::var("PEYVAND_WEAK_LINK").ok().as_deref() {
                    Some("on") | Some("1") | Some("true") => true,
                    Some("off") | Some("0") | Some("false") => false,
                    _ => {
                        stats::NLP_LINK_LOSS_PER_MILLE.load(Relaxed) >= 50
                            || stats::NLP_LINK_RTT_MS.load(Relaxed) >= 400
                    }
                };
                let mode = if adaptive_idle {
                    crate::pool::idle_mode_decide(
                        healthy,
                        crate::pool::secs_since_demand(crate::util::now_unix()),
                        crate::pool::secs_since_suspicion(crate::util::now_unix()),
                        weak,
                    )
                } else {
                    crate::pool::IdleMode::Active
                };
                if mode != crate::pool::idle_mode() {
                    eprintln!("[entry] idle mode -> {}", mode.as_str());
                    crate::pool::set_idle_mode(mode);
                }
                let eff_max_age = cfg_sw.max_age * mode.link_age_factor();
                let check_after = (eff_max_age / 2)
                    .min(Duration::from_secs(20 * mode.link_age_factor() as u64))
                    .max(Duration::from_secs(5));
                if mode != crate::pool::IdleMode::Active {
                    let (keep_links, keep_carriers) = crate::pool::idle_targets(
                        mode,
                        exits_sw.member_count(),
                        cfg_sw.pool,
                        cfg_sw.mux_carriers,
                    );
                    let n = pool_sw.drain_excess(keep_links);
                    let m = mux_sw
                        .as_ref()
                        .map(|mp| mp.drain_excess_idle_carriers(keep_carriers))
                        .unwrap_or(0);
                    if n > 0 || m > 0 {
                        eprintln!(
                            "[entry] {}: closed {n} excess pooled link(s), {m} idle carrier(s); one warm path per member kept",
                            mode.as_str()
                        );
                    }
                }
                if crate::stealth::is_idle() {
                    let n = pool_sw.drain_all();
                    let m = mux_sw
                        .as_ref()
                        .map(|mp| mp.drain_idle_carriers())
                        .unwrap_or(0);
                    if n > 0 || m > 0 {
                        eprintln!("[stealth] idle: closed {n} pooled link(s) and {m} idle mux carrier(s); rebuilt lazily on next request");
                    }
                    continue;
                }
                for _ in 0..per_sweep {
                    let Some(mut lk) =
                        pool_sw.evict_expired_and_pop_for_check(eff_max_age, check_after)
                    else {
                        break;
                    };
                    if lk.ping(KEEPALIVE_TIMEOUT).await {
                        adaptive_sw.record(TransportEvent::KeepaliveOk, 0);
                        let _ = pool_sw.try_push(lk);
                    } else {
                        stats::POOL_KEEPALIVE_DROPPED.fetch_add(1, Relaxed);
                        adaptive_sw.record(TransportEvent::KeepaliveFail, 0);
                    }
                }
            }
        });
    }

    if let Some(exit_bind) = cfg.listen_exit.clone() {
        let el = TcpListener::bind(&exit_bind).await?;
        eprintln!("[entry] accepting reverse-dialed exits on {exit_bind}");
        let (cfg_le, pool_le, ctl_le) = (cfg.clone(), pool.clone(), ctl.clone());
        let active_exit_sem = Arc::new(Semaphore::new(MAX_ACTIVE_BRIDGES));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl_le.drain_notify.notified() => break,
                    res = el.accept() => {
                        let (s, peer) = match res {
                            Ok(v) => v,
                            Err(e) => {
                                crate::util::accept_error_pause(&e).await;
                                continue;
                            }
                        };
                        let Ok(permit) = active_exit_sem.clone().try_acquire_owned() else {
                            drop(s);
                            continue;
                        };
                        let (cfg_c, pool_c, ctl_c) = (cfg_le.clone(), pool_le.clone(), ctl_le.clone());
                        tokio::spawn(async move {
                            link::tune(&s);
                            let started = Instant::now();
                            match timeout(Duration::from_secs(10), link::initiate(Box::new(s), &cfg_c.key, &cfg_c.exit_pub)).await {
                                Ok(Ok(lk)) => {
                                    let mut lk = lk.with_permit(permit);
                                    if pool_c.hybrid {
                                        lk.timing = Some(crate::yooz::Timing::new(started.elapsed()));
                                    }
                                    stats::REVERSE_EXITS_CONNECTED.fetch_add(1, Relaxed);
                                    pool_c.push_wait(lk.with_guard(ReverseGuard), &ctl_c).await;
                                }
                                _ => {
                                    stats::LINK_FAIL.fetch_add(1, Relaxed);
                                    stats::log_err_rl(&format!("[entry] reverse-exit {peer}: handshake failed"));
                                }
                            }
                        });
                    }
                }
            }
        });
    }

    if let Some(addr) = cfg.bridge_listen.clone() {
        let l = TcpListener::bind(&addr).await?;
        eprintln!(
            "[entry] accepting authenticated bridges on {addr} (hs_cap={MAX_BRIDGE_HANDSHAKES}, per_prefix={MAX_BRIDGE_HS_PER_PREFIX}, active_cap={MAX_ACTIVE_BRIDGES})"
        );
        let (cfg, pool, ctl) = (cfg.clone(), pool.clone(), ctl.clone());
        let hs_limiter =
            BridgeHandshakeLimiter::new(MAX_BRIDGE_HANDSHAKES, MAX_BRIDGE_HS_PER_PREFIX);
        let active_sem = Arc::new(Semaphore::new(MAX_ACTIVE_BRIDGES));
        let replay = Arc::new(BridgeReplayCache::new());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctl.drain_notify.notified() => break,
                    res = l.accept() => {
                        match res {
                            Ok((s, peer)) => {
                                let Some(hs_guard) = hs_limiter.try_acquire(peer.ip()) else {
                                    drop(s);
                                    continue;
                                };
                                let (cfg, pool, active_sem, replay, ctl) =
                                    (cfg.clone(), pool.clone(), active_sem.clone(), replay.clone(), ctl.clone());
                                tokio::spawn(async move {
                                    if let Err(e) = accept_bridge(s, &cfg, &pool, &ctl, hs_guard, active_sem, &replay).await {
                                        stats::LINK_FAIL.fetch_add(1, Relaxed);
                                        stats::log_err_rl(&format!("[entry] bridge {peer}: {e}"));
                                    }
                                });
                            }
                            Err(e) => {
                                eprintln!("[entry] accept error: {e}");
                                sleep(Duration::from_millis(200)).await;
                            }
                        }
                    }
                }
            }
        });
    }

    if let Some(egress_bind) = cfg.egress_bridge.clone() {
        let up_socks = cfg.socks.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::rescue::serve_egress_bridge(egress_bind, up_socks, vec![]).await
            {
                eprintln!("[egress-bridge] stopped: {e}");
            }
        });
    }

    let direct_dialer: Option<Arc<DirectDialer>> = if !cfg.exits.is_empty() {
        let tx_impl: Arc<dyn Transport> = if has_multi_exit {
            if transport::requires_carrier_secret(&cfg.exits) && cfg.camo.is_none() {
                bail!("sbsx://, udp://, ktunnel://, wss://, fnt://, gost:// and peyvand-gost-relay-* exits require --camo-secret");
            }
            let udp_auth_key = cfg
                .camo
                .as_ref()
                .map(|c| c.secret.clone())
                .unwrap_or_default();
            Arc::new(AutoTransport {
                camo: cfg.camo.clone(),
                udp_auth_key,
                connect_timeout: Duration::from_secs(20),
            })
        } else {
            match &cfg.camo {
                Some(c) => Arc::new(CamoTransport {
                    cfg: c.clone(),
                    connect_timeout: Duration::from_secs(20),
                }),
                None => Arc::new(TcpTransport {
                    connect_timeout: Duration::from_secs(10),
                }),
            }
        };
        eprintln!(
            "[entry] direct mode -> {:?} (pool {}, transport={}, session_resume={})",
            cfg.exits,
            cfg.pool,
            tx_impl.name(),
            cfg.mux && cfg.session_resume
        );
        tokio::spawn(health::probe_loop(exits.clone(), Duration::from_secs(20)));
        tokio::spawn(crate::watchdog::run_link_watchdog(
            exits.clone(),
            Duration::from_secs(60),
            crate::alerts::Alerts::new(cfg.alerts.clone()),
        ));
        if let Some(lim) = cfg.autopilot.clone() {
            let (txp, kcfg) = (tx_impl.clone(), cfg.clone());
            let probe = move |addr: String| {
                let (txp, kcfg) = (txp.clone(), kcfg.clone());
                async move {
                    let t0 = Instant::now();
                    // auto:// cascades through several carriers before tcp; an 8 s cap
                    // killed it before the working stage (same bug as the pool dial).
                    let dial_budget = if addr.starts_with("auto://") {
                        Duration::from_secs(25)
                    } else {
                        Duration::from_secs(8)
                    };
                    let s = timeout(dial_budget, txp.dial(&addr)).await??;
                    let l = timeout(
                        Duration::from_secs(8),
                        link::initiate(s, &kcfg.key, kcfg.exit_pub_for(&addr)),
                    )
                    .await??;
                    drop(l);
                    Ok::<Duration, anyhow::Error>(t0.elapsed())
                }
            };
            tokio::spawn(crate::autopilot::run(
                exits.clone(),
                lim,
                cfg.autopilot_state.clone(),
                crate::alerts::Alerts::new(cfg.alerts.clone()),
                probe,
            ));
        }
        // Soft optimizer + foreign-path guardian + 2h Telegram digest (never cuts live streams).
        {
            let (ex, ad) = (exits.clone(), adaptive.clone());
            let alerts = crate::alerts::Alerts::new(cfg.alerts.clone());
            tokio::spawn(crate::live_ops::run_soft_optimizer_with_alerts(
                ex,
                ad,
                crate::live_ops::SOFT_OPT_INTERVAL,
                alerts,
            ));
        }
        // Startup brief so the operator sees what is running after setup.
        eprintln!(
            "{}",
            crate::live_ops::render_brief(
                "entry",
                Some(&exits),
                Some(&adaptive),
                cfg.autopilot_state.as_deref(),
            )
        );
        for idx in 0..dialers {
            let (cfg, pool, exits, tx_impl, adaptive, ctl, adapt) = (
                cfg.clone(),
                pool.clone(),
                exits.clone(),
                tx_impl.clone(),
                adaptive.clone(),
                ctl.clone(),
                adapt.clone(),
            );
            tokio::spawn(async move {
                let mut backoff = adapt.tuning().backoff_min;
                while !ctl.is_draining() {
                    // Predictive reconnect: before a historically outage-prone hour use every dialer.
                    if stats::STREAMS_ACTIVE.load(Relaxed) > 0 {
                        crate::pool::note_demand();
                    }
                    let target = if crate::predict::prewarm_active() {
                        adapt.tuning().pool_target.max(dialers)
                    } else if crate::pool::idle_mode() == crate::pool::IdleMode::Active {
                        // Active floor: at least ~4 warm links per member.
                        // The adapt target alone is the configured base pool
                        // (16 by default), which with 15 members + an
                        // autopilot-forced carrier left every other member
                        // (udp included) at 0 links once dial reservations
                        // made the target real (live 2026-12-18). Idle mode
                        // still shrinks to one warm link per member below.
                        adapt
                            .tuning()
                            .pool_target
                            .max(exits.member_count() * 4)
                            .min(dialers.max(1))
                    } else {
                        // Adaptive idle: healthy + no demand keeps one warm
                        // link per member instead of the full pool; demand
                        // or suspicion flips the mode and this refills.
                        crate::pool::idle_targets(
                            crate::pool::idle_mode(),
                            exits.member_count(),
                            adapt.tuning().pool_target,
                            cfg.mux_carriers,
                        )
                        .0
                    };
                    if idx >= target || crate::stealth::is_idle() {
                        tokio::select! {
                            _ = crate::stealth::wait_active(Duration::from_millis(500)) => {}
                            _ = ctl.drain_notify.notified() => return,
                        }
                        continue;
                    }
                    // Only dial toward the target: ready + in-flight dials
                    // already meeting it means this dialer parks socketless
                    // instead of holding an extra live link in push_wait.
                    let Some(_reservation) = pool.try_reserve_dial(target) else {
                        tokio::select! {
                            _ = sleep(Duration::from_millis(500)) => {}
                            _ = ctl.drain_notify.notified() => return,
                        }
                        continue;
                    };
                    match dial(&exits, &cfg, tx_impl.as_ref(), &adaptive).await {
                        Ok(l) => {
                            backoff = adapt.tuning().backoff_min;
                            if !pool.push_wait(l, &ctl).await {
                                return;
                            }
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            // All circuits open: every dialer would fail
                            // the same pick() instantly and log/spin in a
                            // storm that helps nobody and buries the real
                            // signal. Back off quietly with jitter instead;
                            // half-open probing resumes when a cooldown
                            // expires, at most a few seconds later.
                            let wait = if msg.contains("no selectable exits") {
                                Duration::from_millis(crate::util::rand_range(1_500, 3_500) as u64)
                            } else {
                                stats::LINK_FAIL.fetch_add(1, Relaxed);
                                stats::log_err_rl(&format!("[entry] dial: {e}"));
                                // EMFILE: local fd exhaustion, not an Exit
                                // failure. Back every dialer off hard instead
                                // of storming (the storm is what exhausts fds).
                                if msg.contains("Too many open files") {
                                    Duration::from_secs(5)
                                } else {
                                    adapt.next_backoff(backoff, Instant::now())
                                }
                            };
                            tokio::select! {
                                _ = crate::netwatch::sleep_or_wake(wait) => {}
                                _ = ctl.drain_notify.notified() => return,
                            }
                            backoff = wait;
                        }
                    }
                }
            });
        }
        Some(Arc::new(DirectDialer {
            exits: exits.clone(),
            tx_impl,
            burst_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS)),
        }))
    } else {
        None
    };

    // Turbo-Tunnel Live Session Resume supervisor: watches for detached SessionOwners when
    // a MuxCarrier dies or rotates and seamlessly reattaches them to healthy carriers.
    if let Some(mp) = mux_pool.clone() {
        let (mp_w, pool_w, cfg_w, dir_w, adp_w, ctl_w) = (
            mp.clone(),
            pool.clone(),
            cfg.clone(),
            direct_dialer.clone(),
            adaptive.clone(),
            ctl.clone(),
        );
        tokio::spawn(async move {
            while !ctl_w.is_draining() {
                tokio::select! {
                    _ = sleep(Duration::from_millis(250)) => {}
                    _ = ctl_w.drain_notify.notified() => break,
                }
                mp_w.warm(&pool_w, &cfg_w, dir_w.as_deref(), &adp_w).await;
            }
        });
        let (pool_re, cfg_re, dir_re, adp_re, ctl_re, sreg_re) = (
            pool.clone(),
            cfg.clone(),
            direct_dialer.clone(),
            adaptive.clone(),
            ctl.clone(),
            session_reg.clone(),
        );
        tokio::spawn(async move {
            while !ctl_re.is_draining() {
                tokio::select! {
                    _ = sleep(Duration::from_millis(120)) => {}
                    _ = ctl_re.drain_notify.notified() => break,
                }
                sreg_re.sweep_expired(DEFAULT_SESSION_DETACH_TTL);
                let detached = sreg_re.detached_sessions();
                if detached.is_empty() {
                    continue;
                }
                if let Some(carrier) = mp
                    .ensure_carrier(&pool_re, &cfg_re, dir_re.as_deref(), &adp_re)
                    .await
                {
                    // Reattach detached sessions concurrently in a bounded batch so slow
                    // handshakes do not serialize and blow the 45s detach TTL.
                    let mut handles = Vec::with_capacity(detached.len().min(32));
                    for owner in detached.into_iter().take(32) {
                        let c_task = carrier.clone();
                        let sreg_task = sreg_re.clone();
                        handles.push(tokio::spawn(async move {
                            let next_epoch = owner.bump_epoch();
                            match c_task.attach_session(&owner, next_epoch, false).await {
                                Ok(true) => {}
                                Ok(false) => {
                                    // Exit explicitly rejected reattach; close after 3 rejects.
                                    if owner.note_reattach_reject() >= 3 {
                                        owner.close();
                                        sreg_task.remove(&owner.session_id);
                                    } else {
                                        owner.detach_carrier();
                                    }
                                }
                                Err(_) => {
                                    owner.detach_carrier();
                                }
                            }
                        }));
                    }
                    for h in handles {
                        let _ = h.await;
                    }
                }
            }
        });
    }

    let socks_sem = Arc::new(Semaphore::new(MAX_SOCKS_CONNS));

    // Optional L4 Port Forwards (`--forward SPEC`) supporting Userspace TCP/UDP & Kernel Transparent Source-IP Mode
    let mut kernel_rules: Vec<KernelForwardRule> = Vec::new();
    for spec in &cfg.forwards {
        let fstate = fwd_reg.register(spec.clone());
        if spec.mode == ForwardMode::KernelTransparent {
            for lport in spec.listen_start..=spec.listen_end {
                let (th, tp) = spec.target_for_listen_port(lport);
                let tip: std::net::Ipv4Addr = th.parse().map_err(|_| {
                    anyhow::anyhow!("kernel transparent forward requires IPv4 target (got '{th}')")
                })?;
                kernel_rules.push(KernelForwardRule {
                    proto: spec.proto.as_str(),
                    listen_port: lport,
                    target_ip: tip,
                    target_port: tp,
                });
            }
            continue;
        }
        for lport in spec.listen_start..=spec.listen_end {
            let bind_addr = format!("{}:{lport}", spec.bind_ip);
            let (target_host, target_port) = spec.target_for_listen_port(lport);
            if spec.proto == ForwardProto::Tcp {
                let fl = TcpListener::bind(&bind_addr).await?;
                eprintln!(
                    "[entry] forward tcp {bind_addr} -> {target_host}:{target_port} (name={}, proxy_v2={})",
                    spec.name,
                    spec.proxy_v2
                );
                let shared = mux_pool
                    .clone()
                    .filter(|_| cfg.method != TunnelMethod::Classic && !spec.bulk);
                let (pool, cfg, direct, adaptive, ctl, fstate, sem) = (
                    pool.clone(),
                    cfg.clone(),
                    direct_dialer.clone(),
                    adaptive.clone(),
                    ctl.clone(),
                    fstate.clone(),
                    socks_sem.clone(),
                );
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = ctl.drain_notify.notified() => break,
                            res = fl.accept() => {
                                let Ok((c, peer)) = res else { continue };
                                if fstate.quota_reached() || !fstate.enabled.load(Relaxed) {
                                    drop(c);
                                    continue;
                                }
                                let Ok(permit) = sem.clone().try_acquire_owned() else {
                                    drop(c);
                                    continue;
                                };
                                let was_idle_fwd = crate::stealth::note_activity();
                                let shared = shared.clone();
                                let (pool, cfg, direct, adaptive, fstate, th) = (
                                    pool.clone(),
                                    cfg.clone(),
                                    direct.clone(),
                                    adaptive.clone(),
                                    fstate.clone(),
                                    target_host.clone(),
                                );
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if was_idle_fwd {
                                        crate::stealth::reconnect_delay().await;
                                    }
                                    link::tune(&c);
                                    let Ok(req) = forward::encode_target_req(&th, target_port) else { return };
                                    crate::pool::note_demand();
                                    let path = if let Some(mp) = shared {
                                        // req[0] is the dedicated-link command, not part of the target.
                                        match mp.open_forward(&pool, &cfg, direct.as_deref(), &adaptive, &req[1..]).await {
                                            Ok(path) => path,
                                            Err(_) => return,
                                        }
                                    } else {
                                        None
                                    };
                                    let path = match path {
                                        Some(path) => {
                                            stats::TIZPAR_FORWARDS.fetch_add(1, Relaxed);
                                            path
                                        }
                                        None => match acquire(&pool, &cfg, direct.as_deref(), &adaptive, &req).await {
                                            Acquired::Link(lk) => {
                                                if fstate.spec.bulk {
                                                    stats::BULK_FORWARDS.fetch_add(1, Relaxed);
                                                }
                                                forward::TcpPath::Direct(lk)
                                            }
                                            _ => return,
                                        }
                                    };
                                    let user = fstate.register_user(peer);
                                    if let Err(e) = forward::pipe_forwarded_path(path, c, fstate, user, Some(adaptive)).await {
                                        stats::log_err_rl(&format!("[entry] forward tcp {peer}: {e}"));
                                    }
                                });
                            }
                        }
                    }
                });
            } else {
                // Real L4 UDP Port Forward implementation
                let usock = Arc::new(UdpSocket::bind(&bind_addr).await?);
                let target_prefix = forward::encode_target_addr(&target_host, target_port)?;
                eprintln!(
                    "[entry] forward udp {bind_addr} -> {target_host}:{target_port} (name={}, proxy_v2={})",
                    spec.name,
                    spec.proxy_v2
                );
                let (pool, cfg, direct, adaptive, ctl, fstate, sem) = (
                    pool.clone(),
                    cfg.clone(),
                    direct_dialer.clone(),
                    adaptive.clone(),
                    ctl.clone(),
                    fstate.clone(),
                    socks_sem.clone(),
                );
                tokio::spawn(async move {
                    let sessions: Arc<StdMutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
                        Arc::new(StdMutex::new(HashMap::new()));
                    let mut buf = vec![0u8; 65536];
                    loop {
                        tokio::select! {
                            _ = ctl.drain_notify.notified() => break,
                            res = usock.recv_from(&mut buf) => {
                                let Ok((n, peer)) = res else { continue };
                                if fstate.quota_reached() || !fstate.enabled.load(Relaxed) || n == 0 {
                                    continue;
                                }
                                let existing = sessions.lock().unwrap_or_else(|e| e.into_inner()).get(&peer).cloned();
                                if let Some(tx) = existing {
                                    // Reserve before copying a packet that may be dropped under load.
                                    match tx.try_reserve() {
                                        Ok(slot) => slot.send(buf[..n].to_vec()),
                                        Err(_) => {
                                            stats::UDP_CHANNEL_DROPS.fetch_add(1, Relaxed);
                                        }
                                    }
                                    continue;
                                }
                                let Ok(permit) = sem.clone().try_acquire_owned() else {
                                    continue;
                                };
                                let (tx_pkt, rx_pkt) = mpsc::channel::<Vec<u8>>(64);
                                let _ = tx_pkt.try_send(buf[..n].to_vec());
                                sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(peer, tx_pkt);
                                let (pool, cfg, direct, adaptive, fstate, usock_c, sessions_c, prefix_c) = (
                                    pool.clone(),
                                    cfg.clone(),
                                    direct.clone(),
                                    adaptive.clone(),
                                    fstate.clone(),
                                    usock.clone(),
                                    sessions.clone(),
                                    target_prefix.clone(),
                                );
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    crate::pool::note_demand();
                                    if let Acquired::Link(lk) = acquire_udp(&pool, &cfg, direct.as_deref(), &adaptive).await {
                                        let user = fstate.register_user(peer);
                                        if let Err(e) = forward::relay_forwarded_udp(
                                            lk,
                                            usock_c,
                                            peer,
                                            prefix_c,
                                            rx_pkt,
                                            fstate,
                                            user,
                                        ).await {
                                            stats::log_err_rl(&format!("[entry] forward udp {peer}: {e}"));
                                        }
                                    }
                                    sessions_c.lock().unwrap_or_else(|e| e.into_inner()).remove(&peer);
                                });
                            }
                        }
                    }
                });
            }
        }
    }

    #[cfg(target_os = "linux")]
    let _kernel_fwd_guard = if !kernel_rules.is_empty() {
        let tun_name = cfg.tun_if.as_deref().unwrap_or("peyvand0");
        let kfwd = KernelTransparentForwarder::new(tun_name, kernel_rules)?;
        kfwd.apply()?;
        eprintln!("[entry] kernel transparent forwarding active via {tun_name} (real client IP preserved)");
        Some(kfwd)
    } else {
        None
    };

    let l = TcpListener::bind(&cfg.socks).await?;
    eprintln!(
        "[entry] SOCKS5 (CONNECT + IPv4/IPv6 UDP ASSOCIATE) on {} (max_conns={MAX_SOCKS_CONNS})",
        cfg.socks
    );
    loop {
        tokio::select! {
            _ = ctl.drain_notify.notified() => {
                eprintln!("[entry] draining active streams (up to {}s)...", DRAIN_WINDOW.as_secs());
                let deadline = Instant::now() + DRAIN_WINDOW;
                while stats::STREAMS_ACTIVE.load(Relaxed) > 0 && Instant::now() < deadline {
                    sleep(Duration::from_millis(100)).await;
                }
                return Ok(());
            }
            res = l.accept() => {
                let (c, _) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        crate::util::accept_error_pause(&e).await;
                        continue;
                    }
                };
                let active_now = stats::STREAMS_ACTIVE.load(Relaxed).max(0) as usize;
                let dynamic_cap = adaptive.current_concurrency_cap().min(MAX_SOCKS_CONNS);
                if active_now >= dynamic_cap {
                    drop(c);
                    continue;
                }
                let Ok(permit) = socks_sem.clone().try_acquire_owned() else {
                    drop(c);
                    continue;
                };
                let was_idle = crate::stealth::note_activity();
                let (pool, mux_p, cfg, direct, adaptive) = (
                    pool.clone(),
                    mux_pool.clone(),
                    cfg.clone(),
                    direct_dialer.clone(),
                    adaptive.clone(),
                );
                tokio::spawn(async move {
                    let _permit = permit;
                    if was_idle {
                        crate::stealth::reconnect_delay().await;
                    }
                    if let Err(e) = handle_socks(c, &pool, mux_p.as_ref(), &cfg, direct.as_deref(), adaptive).await {
                        stats::log_err_rl(&format!("[entry] socks: {e}"));
                    }
                });
            }
        }
    }
}

async fn dial_once(
    exits: &Exits,
    cfg: &EntryCfg,
    tx_impl: &dyn Transport,
    adaptive: &AdaptiveRuntime,
    addr: String,
    t: Tuning,
) -> Result<Link> {
    // Bounded dial concurrency (global + per-member). Held for the whole
    // carrier dial + Noise handshake; released on drop, including when a
    // hedged loser future is dropped or a burst timeout cancels us.
    let _dial_permits = acquire_dial_permits(&addr).await;
    let t0 = Instant::now();
    let ct = if addr.starts_with("auto://") {
        // The auto cascade tries sbsx/udp/ktunnel/wss before tcp; with the plain
        // connect timeout it was cancelled before ever reaching the tcp stage that
        // pair-test proved works, so auto:// members never came up in the pool.
        t.connect_timeout.max(Duration::from_secs(25))
    } else if cfg.camo.is_some() {
        t.connect_timeout.max(Duration::from_secs(15))
    } else {
        t.connect_timeout
    };
    let ht = if cfg.camo.is_some() {
        t.handshake_timeout.max(Duration::from_secs(12))
    } else {
        t.handshake_timeout
    };
    let res: std::result::Result<Link, (anyhow::Error, Stage)> = async {
        let stream = match timeout(ct, tx_impl.dial(&addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err((e, Stage::Connect)),
            Err(el) => return Err((anyhow::Error::from(el), Stage::Connect)),
        };
        // Compare only the authenticated exchange, excluding TCP connect
        // time (reverse connections have already finished TCP accept).
        let started = Instant::now();
        match timeout(
            ht,
            link::initiate(stream, &cfg.key, cfg.exit_pub_for(&addr)),
        )
        .await
        {
            Ok(Ok(mut l)) => {
                if cfg.method == TunnelMethod::Yooz {
                    l.timing = Some(crate::yooz::Timing::new(started.elapsed()));
                }
                Ok(l)
            }
            Ok(Err(e)) => Err((e, Stage::Handshake)),
            Err(el) => Err((anyhow::Error::from(el), Stage::Handshake)),
        }
    }
    .await;
    // The pick's pending slot is released by the caller's PickGuard (so a
    // cancelled/hedged-loser dial cannot leak it); a live link counts via slot().
    match res {
        Ok(l) => {
            let rtt = t0.elapsed();
            exits.ok(&addr, rtt);
            adaptive.record_with_path(
                TransportEvent::ConnectOk {
                    rtt_ms: rtt.as_millis() as u32,
                },
                stats::STREAMS_ACTIVE.load(Relaxed).max(0) as u32,
                &addr,
            );
            if let Some((score, obs)) = adaptive.path_score(&addr) {
                exits.update_path_intel(&addr, score, obs);
            }
            adapt::record_global(Event::DialOk { rtt });
            Ok(l.with_addr(addr.clone()).with_guard(exits.slot(&addr)))
        }
        Err((e, stage)) => {
            let kind = Exits::classify_error(&e);
            if !Exits::is_local_resource_error(&e) {
                exits.fail_kind(&addr, kind);
            }
            let ev = match kind {
                FailureKind::Timeout => TransportEvent::HandshakeTimeout,
                FailureKind::Reset => TransportEvent::EarlyReset {
                    bytes_transferred: 0,
                },
                FailureKind::Other => TransportEvent::ConnectFail,
            };
            let stage_tag = match stage {
                Stage::Connect => "stage_dial",
                Stage::Handshake => "stage_handshake",
            };
            let diag_line = format!("dial {addr}: {e} {stage_tag}");
            adaptive.record_with_path_and_log(
                ev,
                stats::STREAMS_ACTIVE.load(Relaxed).max(0) as u32,
                &addr,
                Some(&diag_line),
            );
            if let Some((score, obs)) = adaptive.path_score(&addr) {
                exits.update_path_intel(&addr, score, obs);
            }
            adapt::record_global(Event::DialFail {
                sig: Sig::from_error(&e, stage),
            });
            Err(anyhow::anyhow!("exit {addr}: {e}"))
        }
    }
}

fn dial_tuning(cfg: &EntryCfg) -> Tuning {
    match adapt::global() {
        Some(a) => a.tuning(),
        None => Tuning {
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            pool_target: cfg.pool.max(1),
            max_age: cfg.max_age,
            backoff_min: Duration::from_millis(500),
            backoff_max: Duration::from_secs(30),
            hedge: 1,
            acquire_deadline: Duration::from_secs(20),
        },
    }
}

async fn dial(
    exits: &Exits,
    cfg: &EntryCfg,
    tx_impl: &dyn Transport,
    adaptive: &AdaptiveRuntime,
) -> Result<Link> {
    let t = dial_tuning(cfg);
    let Some(a1) = exits.pick() else {
        adapt::record_global(Event::DialFail {
            sig: Sig::CircuitOpen,
        });
        bail!("no selectable exits")
    };
    let _pick1 = PickGuard {
        exits,
        addr: a1.clone(),
    };
    if t.hedge < 2 {
        return dial_once(exits, cfg, tx_impl, adaptive, a1, t).await;
    }
    let a2 = exits.pick_other(&a1).unwrap_or_else(|| a1.clone());
    // pick_other() registered a pending slot only when it returned Some;
    // the a1-clone fallback registered nothing, so guard only a real pick.
    let _pick2 = if a2 != a1 {
        Some(PickGuard {
            exits,
            addr: a2.clone(),
        })
    } else {
        None
    };
    adapt::HEDGED_DIALS.fetch_add(1, Relaxed);
    // Hedged race: the first success wins and the loser future is dropped
    // at its current await point (socket closed, dial permits and pick
    // slot released) instead of running to completion and holding an
    // Exit session + FDs nobody will use. Only when the first finisher
    // *fails* do we await the other attempt.
    let fa = dial_once(exits, cfg, tx_impl, adaptive, a1, t);
    let fb = dial_once(exits, cfg, tx_impl, adaptive, a2, t);
    tokio::pin!(fa);
    tokio::pin!(fb);
    tokio::select! {
        ra = &mut fa => match ra {
            Ok(l) => Ok(l),
            Err(ea) => match fb.await { Ok(l) => Ok(l), Err(_) => Err(ea) },
        },
        rb = &mut fb => match rb {
            Ok(l) => Ok(l),
            Err(eb) => match fa.await { Ok(l) => Ok(l), Err(_) => Err(eb) },
        },
    }
}

async fn accept_bridge(
    mut s: TcpStream,
    cfg: &EntryCfg,
    pool: &LinkPool,
    ctl: &ControlState,
    hs_guard: BridgeHsGuard,
    active_sem: Arc<Semaphore>,
    replay: &BridgeReplayCache,
) -> Result<()> {
    link::tune(&s);
    let auth_res = timeout(
        BRIDGE_AUTH_TIMEOUT,
        link::auth_respond(
            &mut s,
            &cfg.key,
            &cfg.allowed_bridges,
            replay,
            cfg.require_channel_binding,
        ),
    )
    .await;
    drop(hs_guard);
    let (_bridge_pub, hs_hash, maybe_cb_secret) = auth_res??;

    let Ok(active_permit) = active_sem.try_acquire_owned() else {
        bail!("active bridge capacity reached");
    };

    let stream = match maybe_cb_secret {
        Some(cb_secret) => {
            let keys = transport::derive_channel_binding_keys(&hs_hash, &cb_secret);
            transport::wrap_bound_stream(Box::new(s), keys.e2b, keys.b2e)
        }
        None => Box::new(s),
    };

    // Bridge starts Exit TCP+Camo dial only after auth_respond finishes; allow enough
    // budget for Bridge->Exit connect + Camo TLS 1.3 flight + Noise IK under lossy paths.
    let lk = timeout(
        Duration::from_secs(25),
        link::initiate(stream, &cfg.key, &cfg.exit_pub),
    )
    .await??
    .with_permit(active_permit);
    if !pool.push_wait(lk, ctl).await {
        bail!("pool closed or draining");
    }
    Ok(())
}

enum Acquired {
    Link(Link),
    Refused,
    Unavailable,
}

// UDP open allocates a socket on the Exit but carries no destination or
// application bytes. Only the winning authenticated link receives data.
async fn start_udp(mut link: Link) -> Acquired {
    if link.send(&[2]).await.is_err() {
        return Acquired::Unavailable;
    }
    match link.recv().await {
        Ok(r) if r == [0] => Acquired::Link(link),
        Ok(r) if r == [1] => Acquired::Refused,
        _ => Acquired::Unavailable,
    }
}

async fn game_open(pool: &LinkPool, first: Link, max_age: Duration) -> Acquired {
    let second_is_reverse = first.addr().is_some();
    let delay = first
        .timing
        .map(|t| t.head_start())
        .unwrap_or(Duration::from_millis(60));
    let attempt = start_udp(first);
    tokio::pin!(attempt);
    tokio::select! {
        biased;
        result = &mut attempt => return match result {
            Acquired::Unavailable => match pool.try_game_link(Some(second_is_reverse), max_age) {
                Some(other) => start_udp(other).await,
                None => Acquired::Unavailable,
            },
            other => other,
        },
        _ = sleep(delay) => {}
    }
    let Some(other) = pool.try_game_link(Some(second_is_reverse), max_age) else {
        return attempt.await;
    };
    stats::YOOZ_HEDGES.fetch_add(1, Relaxed);
    let backup = start_udp(other);
    tokio::pin!(backup);
    tokio::select! {
        result = &mut attempt => match result {
            Acquired::Unavailable => backup.await,
            ready => ready,
        },
        result = &mut backup => match result {
            Acquired::Unavailable => attempt.await,
            ready => ready,
        },
    }
}

async fn acquire_udp(
    pool: &LinkPool,
    cfg: &EntryCfg,
    direct: Option<&DirectDialer>,
    adaptive: &AdaptiveRuntime,
) -> Acquired {
    if !pool.hybrid {
        return acquire(pool, cfg, direct, adaptive, &[2]).await;
    }
    let tuning = dial_tuning(cfg);
    let begin = Instant::now();
    let max_age = tuning.max_age * 10;
    let mut result = Acquired::Unavailable;
    if let Some(first) = pool.try_game_link(None, max_age) {
        let wait = tuning.acquire_deadline.min(Duration::from_secs(2));
        if let Ok(opened) = timeout(wait, game_open(pool, first, max_age)).await {
            result = opened;
        }
    }
    if matches!(result, Acquired::Unavailable) {
        stats::YOOZ_FALLBACKS.fetch_add(1, Relaxed);
        let left = tuning.acquire_deadline.saturating_sub(begin.elapsed());
        result = acquire_within(pool, cfg, direct, adaptive, &[2], Some(left)).await;
    }
    if let Acquired::Link(ref link) = result {
        if link.addr().is_some() {
            stats::YOOZ_DIRECT.fetch_add(1, Relaxed);
        } else {
            stats::YOOZ_REVERSE.fetch_add(1, Relaxed);
        }
    }
    result
}

async fn acquire(
    pool: &LinkPool,
    cfg: &EntryCfg,
    direct: Option<&DirectDialer>,
    adaptive: &AdaptiveRuntime,
    req: &[u8],
) -> Acquired {
    acquire_within(pool, cfg, direct, adaptive, req, None).await
}

async fn acquire_within(
    pool: &LinkPool,
    cfg: &EntryCfg,
    direct: Option<&DirectDialer>,
    adaptive: &AdaptiveRuntime,
    req: &[u8],
    budget: Option<Duration>,
) -> Acquired {
    let mut t = dial_tuning(cfg);
    if let Some(b) = budget {
        t.acquire_deadline = t.acquire_deadline.min(b);
    }
    let mut waited = Duration::ZERO;
    let r = acquire_inner(pool, cfg, direct, adaptive, req, &t, &mut waited).await;
    adapt::record_global(Event::Acquire {
        wait: waited,
        ok: matches!(r, Acquired::Link(_) | Acquired::Refused),
    });
    r
}

async fn acquire_inner(
    pool: &LinkPool,
    cfg: &EntryCfg,
    direct: Option<&DirectDialer>,
    adaptive: &AdaptiveRuntime,
    req: &[u8],
    t: &Tuning,
    waited: &mut Duration,
) -> Acquired {
    let deadline = Instant::now() + t.acquire_deadline;
    let mut dead = 0;
    while dead < 6 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Acquired::Unavailable;
        }
        let t_get = Instant::now();
        let allow_burst = adapt::condition_global() != Condition::Blackout;
        let got: Option<Link> = if let Some(l) = pool.try_pop() {
            Some(l)
        } else if let (true, Some(d)) = (allow_burst, direct) {
            if let Ok(bp) = d.burst_sem.clone().try_acquire_owned() {
                let dialed = timeout(
                    left.min(t.connect_timeout + t.handshake_timeout),
                    dial(&d.exits, cfg, d.tx_impl.as_ref(), adaptive),
                )
                .await;
                drop(bp);
                match dialed {
                    Ok(Ok(l)) => Some(l),
                    _ => match timeout(left.min(Duration::from_millis(50)), pool.pop()).await {
                        Ok(l) => Some(l),
                        Err(_) => {
                            *waited += t_get.elapsed();
                            dead += 1;
                            continue;
                        }
                    },
                }
            } else {
                timeout(left, pool.pop()).await.ok()
            }
        } else {
            timeout(left, pool.pop()).await.ok()
        };
        *waited += t_get.elapsed();
        let Some(mut lk) = got else {
            return Acquired::Unavailable;
        };

        let age = lk.age();
        // Idle mode deliberately keeps warm links up to 10x max_age
        // (rotation handshakes dominate idle cost); the req/resp check
        // below proves the link live before it carries user traffic.
        if age > t.max_age * 10 {
            continue;
        }
        if lk.send(req).await.is_err() {
            dead += 1;
            adapt::record_global(Event::AcquireDead { age });
            adaptive.record(
                TransportEvent::EarlyReset {
                    bytes_transferred: 0,
                },
                0,
            );
            continue;
        }
        let resp_wait = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(15));
        match timeout(resp_wait, lk.recv()).await {
            Ok(Ok(r)) if r == [0] => return Acquired::Link(lk),
            Ok(Ok(r)) if r == [1] => return Acquired::Refused,
            other => {
                dead += 1;
                if matches!(other, Ok(Err(_))) {
                    adapt::record_global(Event::AcquireDead { age });
                }
                adaptive.record(
                    TransportEvent::MidStreamStall {
                        bytes_transferred: 0,
                        frame_size: adaptive.current_chunk_size(),
                    },
                    0,
                );
            }
        }
    }
    Acquired::Unavailable
}

async fn handle_socks(
    mut c: TcpStream,
    pool: &LinkPool,
    mux_pool: Option<&Arc<MuxPool>>,
    cfg: &EntryCfg,
    direct: Option<&DirectDialer>,
    adaptive: Arc<AdaptiveRuntime>,
) -> Result<()> {
    link::tune(&c);
    let (cmd, addr) = timeout(SOCKS_HANDSHAKE_TIMEOUT, socks_handshake(&mut c)).await??;
    // Real user demand: full probing/pool targets resume immediately.
    crate::pool::note_demand();
    match cmd {
        1 => {
            let t_open = Instant::now();
            let overall = dial_tuning(cfg).acquire_deadline;
            // 1. Turbo-Tunnel Live Resumable Mux path (survives carrier deaths without TCP RST)
            if let Some(mp) = mux_pool {
                if cfg.session_resume {
                    let opened = match timeout(
                        overall,
                        mp.open_resumable_tcp(pool, cfg, direct, &adaptive, &addr),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => ResumableOpenResult::CarrierDead,
                    };
                    match opened {
                        ResumableOpenResult::Opened(st) => {
                            reply(&mut c, 0, None).await;
                            let r = st.pipe_tcp(c, Some(adaptive)).await;
                            if r.is_ok() {
                                adapt::record_global(Event::LinkClean);
                            }
                            return r;
                        }
                        ResumableOpenResult::Refused => {
                            reply(&mut c, 5, None).await;
                            return Ok(());
                        }
                        ResumableOpenResult::CarrierDead => {}
                    }
                } else {
                    let opened =
                        match timeout(overall, mp.open_tcp(pool, cfg, direct, &adaptive, &addr))
                            .await
                        {
                            Ok(r) => r,
                            Err(_) => MuxOpenResult::CarrierDead,
                        };
                    match opened {
                        MuxOpenResult::Opened(st) => {
                            reply(&mut c, 0, None).await;
                            let r = st.pipe_tcp(c, Some(adaptive)).await;
                            if r.is_ok() {
                                adapt::record_global(Event::LinkClean);
                            }
                            return r;
                        }
                        MuxOpenResult::Refused => {
                            reply(&mut c, 5, None).await;
                            return Ok(());
                        }
                        MuxOpenResult::CarrierDead => {}
                    }
                }
            }
            // 2. Fallback to dedicated single-stream Link
            let mut req = vec![1u8];
            req.extend_from_slice(&addr);
            let left = overall
                .saturating_sub(t_open.elapsed())
                .max(Duration::from_secs(4));
            match acquire_within(pool, cfg, direct, &adaptive, &req, Some(left)).await {
                Acquired::Link(lk) => {
                    reply(&mut c, 0, None).await;
                    let age0 = lk.age();
                    let t_pipe = Instant::now();
                    let r = lk.pipe_adaptive(c, Some(adaptive)).await;
                    match &r {
                        Ok(()) => adapt::record_global(Event::LinkClean),
                        Err(e) if adapt::is_hard_tunnel_death(e) => {
                            adapt::record_global(Event::LinkDied {
                                age: age0 + t_pipe.elapsed(),
                            })
                        }
                        Err(_) => {}
                    }
                    r
                }
                Acquired::Refused => {
                    stats::log_err_rl(
                        "[entry] SOCKS CONNECT refused by the exit (target unreachable or refused)",
                    );
                    reply(&mut c, 5, None).await;
                    Ok(())
                }
                Acquired::Unavailable => {
                    stats::log_err_rl(&format!(
                        "[entry] SOCKS CONNECT failed: no usable link after {} ms (pool ready={})",
                        t_open.elapsed().as_millis(),
                        pool.ready_len()
                    ));
                    reply(&mut c, 1, None).await;
                    bail!("no link available")
                }
            }
        }
        3 => {
            let local = c.local_addr()?;
            let sock = UdpSocket::bind((local.ip(), 0)).await?;
            let bnd = sock.local_addr()?;
            let client_ip = c.peer_addr()?.ip();
            match acquire_udp(pool, cfg, direct, &adaptive).await {
                Acquired::Link(lk) => {
                    reply(&mut c, 0, Some(bnd)).await;
                    udp::entry_relay(sock, lk, c, client_ip).await
                }
                _ => {
                    reply(&mut c, 1, None).await;
                    bail!("no link available for UDP")
                }
            }
        }
        _ => {
            reply(&mut c, 7, None).await;
            bail!("unsupported SOCKS command {cmd}")
        }
    }
}

async fn reply(c: &mut TcpStream, code: u8, bnd: Option<SocketAddr>) {
    let mut m = Vec::with_capacity(22);
    match bnd {
        Some(SocketAddr::V6(v6)) => {
            m.extend_from_slice(&[5, code, 0, 4]);
            m.extend_from_slice(&v6.ip().octets());
            m.extend_from_slice(&v6.port().to_be_bytes());
        }
        Some(SocketAddr::V4(v4)) => {
            m.extend_from_slice(&[5, code, 0, 1]);
            m.extend_from_slice(&v4.ip().octets());
            m.extend_from_slice(&v4.port().to_be_bytes());
        }
        None => {
            m.extend_from_slice(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
    }
    let _ = c.write_all(&m).await;
}

pub async fn socks_handshake(c: &mut TcpStream) -> Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await?;
    if h[0] != 5 || h[1] == 0 {
        bail!("not SOCKS5");
    }
    let mut methods = vec![0u8; h[1] as usize];
    c.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        let _ = c.write_all(&[5, 0xff]).await;
        bail!("SOCKS5 client did not offer no-auth method");
    }
    c.write_all(&[5, 0]).await?;

    let mut r = [0u8; 4];
    c.read_exact(&mut r).await?;
    if r[0] != 5 {
        bail!("bad SOCKS5 request version");
    }
    let mut addr = vec![r[3]];
    match r[3] {
        1 => {
            let mut b = [0u8; 4];
            c.read_exact(&mut b).await?;
            addr.extend_from_slice(&b);
        }
        3 => {
            let mut n = [0u8; 1];
            c.read_exact(&mut n).await?;
            if n[0] == 0 {
                reply(c, 8, None).await;
                bail!("empty domain");
            }
            let mut b = vec![0u8; n[0] as usize];
            c.read_exact(&mut b).await?;
            addr.push(n[0]);
            addr.extend_from_slice(&b);
        }
        4 => {
            let mut b = [0u8; 16];
            c.read_exact(&mut b).await?;
            addr.extend_from_slice(&b);
        }
        _ => {
            reply(c, 8, None).await;
            bail!("bad address type");
        }
    }
    let mut p = [0u8; 2];
    c.read_exact(&mut p).await?;
    addr.extend_from_slice(&p);
    Ok((r[1], addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn game_pair(direct: bool, ms: u64) -> (Link, Link) {
        let (sk, pk) = link::keygen().unwrap();
        let (xsk, xpk) = link::keygen().unwrap();
        let (a, b) = tokio::io::duplex(8192);
        let allowed = [pk];
        let (near, far) = tokio::join!(
            link::initiate(Box::new(a), &sk, &xpk),
            link::respond(Box::new(b), &xsk, &allowed),
        );
        let mut near = near.unwrap();
        near.timing = Some(crate::yooz::Timing::new(Duration::from_millis(ms)));
        if direct {
            near = near.with_addr("127.0.0.1:4141".to_string());
        }
        (near, far.unwrap())
    }

    #[tokio::test]
    async fn yooz_reserves_both_directions_and_picks_the_faster_link() {
        let pool = LinkPool::with_hybrid(1, true);
        let (reverse, _r) = game_pair(false, 20).await;
        let (direct, _d) = game_pair(true, 60).await;
        assert!(pool.try_push(reverse).is_ok());
        assert!(pool.try_reserve_dial(1).is_some());
        assert!(pool.try_push(direct).is_ok());
        assert_eq!(pool.drain_excess(1), 0);
        let first = pool.try_game_link(None, Duration::from_secs(30)).unwrap();
        assert!(first.addr().is_none());
        assert!(pool.try_push(first).is_ok());
        assert!(pool.try_pop().unwrap().addr().is_some());
        assert_eq!(pool.ready_len(), 1);
    }

    #[tokio::test]
    async fn yooz_reverse_workers_cannot_crowd_out_direct_recovery() {
        let pool = LinkPool::with_hybrid(4, true);
        for _ in 0..4 {
            let (lk, _far) = game_pair(false, 10).await;
            assert!(pool.try_push(lk).is_ok());
        }
        let reservation = pool.try_reserve_dial(2);
        assert!(reservation.is_some());
        assert!(pool.try_reserve_dial(2).is_none());
        let (direct, _far) = game_pair(true, 4).await;
        assert!(pool.try_push(direct).is_ok());
        drop(reservation);
        assert_eq!(pool.drain_excess(1), 3);
        assert!(pool
            .try_game_link(None, Duration::from_secs(30))
            .unwrap()
            .addr()
            .is_some());
    }

    #[tokio::test]
    async fn yooz_stalled_direct_opens_reverse_and_sends_payload_once() {
        let pool = LinkPool::with_hybrid(2, true);
        let (first, mut stalled) = game_pair(true, 1).await;
        let (other, mut responder) = game_pair(false, 80).await;
        assert!(pool.try_push(other).is_ok());
        let reply = tokio::spawn(async move {
            assert_eq!(responder.recv().await.unwrap(), [2]);
            responder.send(&[0]).await.unwrap();
            responder.recv().await.unwrap()
        });
        let result = timeout(
            Duration::from_secs(2),
            game_open(&pool, first, Duration::from_secs(30)),
        )
        .await
        .unwrap();
        let Acquired::Link(mut winner) = result else {
            panic!("no winner")
        };
        assert!(winner.addr().is_none());
        winner.send(b"game packet").await.unwrap();
        assert_eq!(reply.await.unwrap(), b"game packet");
        assert_eq!(stalled.recv().await.unwrap(), [2]);
        assert!(stalled.recv().await.is_err());
    }

    #[tokio::test]
    async fn yooz_refusal_keeps_backup_unused() {
        let pool = LinkPool::with_hybrid(2, true);
        let (first, mut responder) = game_pair(false, 150).await;
        let (other, _guard) = game_pair(true, 180).await;
        assert!(pool.try_push(other).is_ok());
        tokio::spawn(async move {
            assert_eq!(responder.recv().await.unwrap(), [2]);
            responder.send(&[1]).await.unwrap();
        });
        assert!(matches!(
            game_open(&pool, first, Duration::from_secs(30)).await,
            Acquired::Refused
        ));
        assert_eq!(pool.ready_len(), 1);
    }

    #[test]
    fn mux_warmup_handles_bursts_without_overshooting_the_cap() {
        let burst = [50, 50, 50, 50, 0];
        assert!(mux_needs_more(5, 4, true, burst.into_iter()));
        assert!(!mux_needs_more(5, 1, false, burst.into_iter()));
        assert!(!mux_needs_more(5, 4, true, [10, 10, 10, 9, 0].into_iter()));
        assert!(mux_needs_more(4, 4, true, [16, 0].into_iter()));
        assert!(mux_needs_more(4, 4, true, std::iter::empty()));
        assert!(mux_needs_more(3, 4, true, [0; 3].into_iter()));
        for load in [Some(100), None] {
            assert!(!mux_needs_more(MAX_MUX_CARRIERS, 4, true, load.into_iter()));
        }
    }

    #[test]
    fn dial_reservations_bound_live_links_to_target() {
        // Live shape: 128 dialers each held a live link in push_wait on top
        // of the 128-link pool (~220 live links, 108 udp sessions).
        let pool = LinkPool::new(128);
        let r1 = pool.try_reserve_dial(2).expect("first reservation");
        let r2 = pool.try_reserve_dial(2).expect("second reservation");
        assert!(
            pool.try_reserve_dial(2).is_none(),
            "target met: park socketless"
        );
        drop(r1);
        let _r3 = pool.try_reserve_dial(2).expect("released slot reusable");
        drop(r2);
    }

    #[test]
    fn dial_concurrency_caps_are_far_below_pool_target() {
        assert_eq!(MAX_CONCURRENT_DIALS, 24);
        assert_eq!(member_dial_cap("udp://203.0.113.5:4447"), 4);
        assert_eq!(member_dial_cap("sbsx://203.0.113.5:4447"), 4);
        assert_eq!(member_dial_cap("auto://203.0.113.5:443"), 4);
        assert_eq!(member_dial_cap("203.0.113.5:443"), 8);
        assert_eq!(member_dial_cap("ws://203.0.113.5:2052"), 8);
        // Even if every member is a datagram carrier, per-member caps keep
        // one Exit from absorbing the whole global dial budget.
        assert!(member_dial_cap("udp://x:1") < MAX_CONCURRENT_DIALS);
    }

    #[tokio::test]
    async fn neg_bridge_handshake_prefix_flood_bounded() {
        let lim = BridgeHandshakeLimiter::new(8, 2);
        let g1 = lim
            .try_acquire("2001:4860:4860:1::1".parse().unwrap())
            .unwrap();
        let g2 = lim
            .try_acquire("2001:4860:4860:1::2".parse().unwrap())
            .unwrap();
        assert!(lim
            .try_acquire("2001:4860:4860:1::3".parse().unwrap())
            .is_none());
        let g_clean = lim.try_acquire("198.51.100.5".parse().unwrap());
        assert!(g_clean.is_some());
        drop(g1);
        assert!(lim
            .try_acquire("2001:4860:4860:1::4".parse().unwrap())
            .is_some());
        drop(g2);
    }

    #[tokio::test]
    async fn neg_socks5_slowloris_and_malformed() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            assert!(timeout(Duration::from_millis(250), socks_handshake(&mut s))
                .await
                .is_err());

            let (mut s2, _) = l.accept().await.unwrap();
            assert!(socks_handshake(&mut s2).await.is_err());

            let (mut s3, _) = l.accept().await.unwrap();
            assert!(socks_handshake(&mut s3).await.is_err());
        });

        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(&[5]).await.unwrap();
        sleep(Duration::from_millis(400)).await;
        drop(c1);

        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(&[5, 1, 2]).await.unwrap();
        let mut rep = [0u8; 2];
        c2.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [5, 0xff]);

        let mut c3 = TcpStream::connect(addr).await.unwrap();
        c3.write_all(
            b"GET / HTTP/1.1
",
        )
        .await
        .unwrap();
        drop(c3);

        srv.await.unwrap();
    }
}
