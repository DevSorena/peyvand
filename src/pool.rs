//! Multi-Exit pool policy (`src/pool.rs`).
//!
//! One Entry can serve several Exits. This module decides *which* Exit gets the next link.
//! It is a pure function of (policy, candidate snapshot, client key, random number), so every
//! mode is unit-testable without sockets.
//!
//! Modes (`--pool-mode`):
//!   * `failover`  – lowest `priority` wins; the rest wait (default when options are used)
//!   * `balance`   – random split by `weight`
//!   * `sticky`    – the same client key keeps the same Exit (weighted rendezvous hashing),
//!                   and only moves when that Exit leaves the pool
//!   * `latency`   – lowest smoothed RTT wins
//!   * `least`     – fewest live links per unit of `weight`
//!
//! Per-Exit options are written after the address, separated by `;`:
//!   `--exit 203.0.113.5:443;w=2;p=0;max=300`  `--exit 198.51.100.9:443;standby;drain`
//!   w=<weight 1..1000>  p=<priority, 0 is best>  max=<live-link cap, 0 = unlimited>
//!   pk=<64-hex exit public key for THIS exit> (multi-Exit pools whose Exits have
//!      different keypairs; see `map_exit_pubs`)
//!   standby = used only while no normal member can take a link   drain = take no new links
//!
//! `--failback manual` keeps traffic on a backup after a failover until the operator runs
//! `pool.failback` (so a flapping primary cannot bounce users back and forth).

use anyhow::{bail, Context, Result};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolMode {
    Failover,
    Balance,
    Sticky,
    Latency,
    Least,
}

impl PoolMode {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "failover" | "fail" => PoolMode::Failover,
            "balance" | "weighted" | "wrr" => PoolMode::Balance,
            "sticky" | "hash" => PoolMode::Sticky,
            "latency" | "lowest-latency" | "rtt" => PoolMode::Latency,
            "least" | "least-conn" | "leastconn" => PoolMode::Least,
            other => bail!("unknown --pool-mode '{other}' (failover|balance|sticky|latency|least)"),
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            PoolMode::Failover => "failover",
            PoolMode::Balance => "balance",
            PoolMode::Sticky => "sticky",
            PoolMode::Latency => "latency",
            PoolMode::Least => "least",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberOpts {
    pub weight: u32,
    pub priority: u32,
    pub standby: bool,
    pub max_conn: u32,
    pub drain: bool,
    /// Per-Exit public key from `;pk=<hex>`; overrides the positional `--exit-pub` mapping.
    pub pubkey: Option<Vec<u8>>,
}

impl Default for MemberOpts {
    fn default() -> Self {
        MemberOpts {
            weight: 1,
            priority: 0,
            standby: false,
            max_conn: 0,
            drain: false,
            pubkey: None,
        }
    }
}

/// Split `addr;w=2;p=1;max=100;standby;drain` into the clean address and its options.
pub fn parse_exit_spec(raw: &str) -> Result<(String, MemberOpts)> {
    let mut parts = raw.split(';');
    let addr = parts.next().unwrap_or("").trim().to_string();
    if addr.is_empty() {
        bail!("empty --exit address");
    }
    let mut o = MemberOpts::default();
    for p in parts {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let (k, v) = match p.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (p, None),
        };
        match (k, v) {
            ("w" | "weight", Some(v)) => {
                o.weight = v
                    .parse()
                    .with_context(|| format!("bad weight '{v}' on {addr}"))?;
                if !(1..=1000).contains(&o.weight) {
                    bail!("weight must be 1..1000 on {addr}");
                }
            }
            ("p" | "priority", Some(v)) => {
                o.priority = v
                    .parse()
                    .with_context(|| format!("bad priority '{v}' on {addr}"))?;
            }
            ("max" | "max-conn", Some(v)) => {
                o.max_conn = v
                    .parse()
                    .with_context(|| format!("bad max '{v}' on {addr}"))?;
            }
            ("pk" | "pubkey" | "exit-pub", Some(v)) => {
                let b = crate::util::unhex(v)
                    .with_context(|| format!("bad pk= public key on {addr} (want 64 hex chars)"))?;
                if b.len() != 32 {
                    bail!("pk= public key must be 32 bytes (64 hex chars) on {addr}");
                }
                o.pubkey = Some(b);
            }
            ("standby" | "backup", None) => o.standby = true,
            ("drain", None) => o.drain = true,
            _ => bail!("unknown exit option '{p}' on {addr} (w= p= max= pk= standby drain)"),
        }
    }
    Ok((addr, o))
}

/// Map every `--exit` to the public key of *its* Exit (live-test bug: only the first
/// `--exit-pub` was used, so a pool spanning two Exits with different keypairs could
/// never handshake with the second one).
///
/// Rules, in order:
///   * `;pk=<hex>` on an exit spec always wins for that exit.
///   * One `--exit-pub` for N exits: shared key for all (legacy single-Exit setups and
///     pools whose Exits deliberately share a keypair keep working unchanged).
///   * N `--exit-pub` for N exits: positional mapping — the i-th `--exit-pub` belongs
///     to the i-th `--exit`, in command-line order.
///   * Any other count is a hard error instead of silently using the wrong key.
pub fn map_exit_pubs(
    exits: &[String],
    opts: &HashMap<String, MemberOpts>,
    pubs: &[Vec<u8>],
) -> Result<Vec<(String, Vec<u8>)>> {
    if pubs.is_empty() {
        bail!("missing --exit-pub");
    }
    if pubs.len() != 1 && pubs.len() != exits.len() {
        bail!(
            "got {} --exit-pub value(s) for {} --exit value(s): pass one shared --exit-pub,              one --exit-pub per --exit (same order), or pin each key with ;pk=<hex> on its --exit",
            pubs.len(),
            exits.len()
        );
    }
    Ok(exits
        .iter()
        .enumerate()
        .map(|(i, addr)| {
            let pk = opts
                .get(addr)
                .and_then(|o| o.pubkey.clone())
                .unwrap_or_else(|| {
                    if pubs.len() == 1 {
                        pubs[0].clone()
                    } else {
                        pubs[i].clone()
                    }
                });
            (addr.clone(), pk)
        })
        .collect())
}

#[derive(Clone, Debug)]
pub struct PoolPolicy {
    pub mode: PoolMode,
    pub manual_failback: bool,
    pub opts: HashMap<String, MemberOpts>,
    /// False = untouched legacy behaviour of `Exits::pick` (no options, no `--pool-mode`).
    pub enabled: bool,
}

impl Default for PoolPolicy {
    fn default() -> Self {
        PoolPolicy {
            mode: PoolMode::Failover,
            manual_failback: false,
            opts: HashMap::new(),
            enabled: false,
        }
    }
}

/// What `Exits` shows the policy about one currently selectable Exit.
#[derive(Clone, Debug)]
pub struct Cand<'a> {
    pub addr: &'a str,
    pub ewma_ms: f64,
    /// Live links currently attributed to this Exit.
    pub inflight: u32,
}

fn fnv(mut h: u64, bytes: &[u8]) -> u64 {
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ceb9fe1a85ec53);
    x ^ (x >> 33)
}

impl PoolPolicy {
    pub fn new(mode: PoolMode, manual_failback: bool, opts: HashMap<String, MemberOpts>) -> Self {
        PoolPolicy {
            mode,
            manual_failback,
            opts,
            enabled: true,
        }
    }

    pub fn opts_for(&self, addr: &str) -> MemberOpts {
        self.opts.get(addr).cloned().unwrap_or_default()
    }

    pub fn set_drain(&mut self, addr: &str, drain: bool) -> bool {
        match self.opts.get_mut(addr) {
            Some(o) => {
                o.drain = drain;
                true
            }
            None => false,
        }
    }

    /// Choose one candidate. `key` identifies the client (sticky mode); `rnd` is a random u64;
    /// `current` is the member that served last (used by manual failback).
    /// Returns an index into `cands`, or `None` when nobody can take a link.
    pub fn choose(
        &self,
        cands: &[Cand<'_>],
        key: u64,
        rnd: u64,
        current: Option<&str>,
    ) -> Option<usize> {
        let usable = |c: &Cand<'_>| {
            let o = self.opts_for(c.addr);
            !o.drain && (o.max_conn == 0 || c.inflight < o.max_conn)
        };
        let mut primary: Vec<usize> = Vec::new();
        let mut standby: Vec<usize> = Vec::new();
        for (i, c) in cands.iter().enumerate() {
            if !usable(c) {
                continue;
            }
            if self.opts_for(c.addr).standby {
                standby.push(i);
            } else {
                primary.push(i);
            }
        }
        let pool = if primary.is_empty() { standby } else { primary };
        if pool.is_empty() {
            return None;
        }
        // Minimum-share fairness (live-test bug: one Exit took ~all 128 pooled links and
        // the second Exit starved, so its paths were never warm when failover needed
        // them). When the pool is meaningfully loaded, a member holding less than half
        // its fair share (total / members / 2) wins the next link regardless of mode.
        // Distinct failover priorities are exempt: an explicit p=0/p=1 setup means the
        // backup is *supposed* to idle. Standby/drain/max are already filtered above.
        {
            let same_priority = pool.iter().all(|&i| {
                self.opts_for(cands[i].addr).priority == self.opts_for(cands[pool[0]].addr).priority
            });
            if same_priority && pool.len() > 1 {
                let total: u64 = pool.iter().map(|&i| cands[i].inflight as u64).sum();
                if total >= (pool.len() as u64) * 2 {
                    let floor = total as f64 / pool.len() as f64 / 2.0;
                    let starved = pool
                        .iter()
                        .copied()
                        .filter(|&i| (cands[i].inflight as f64) < floor)
                        .min_by(|&a, &b| {
                            cands[a]
                                .inflight
                                .cmp(&cands[b].inflight)
                                .then(cands[a].ewma_ms.total_cmp(&cands[b].ewma_ms))
                                .then(cands[a].addr.cmp(cands[b].addr))
                        });
                    if let Some(i) = starved {
                        return Some(i);
                    }
                }
            }
        }
        let w = |i: usize| self.opts_for(cands[i].addr).weight.max(1) as f64;
        let pr = |i: usize| self.opts_for(cands[i].addr).priority;
        let by_lat = |a: &usize, b: &usize| {
            cands[*a]
                .ewma_ms
                .total_cmp(&cands[*b].ewma_ms)
                .then(cands[*a].addr.cmp(cands[*b].addr))
        };
        match self.mode {
            PoolMode::Failover => {
                // pool is non-empty here; unwrap_or keeps a future refactor from
                // turning an empty pool into a panic=abort process kill.
                let best = pool.iter().map(|&i| pr(i)).min().unwrap_or(0);
                if self.manual_failback {
                    if let Some(cur) = current {
                        if let Some(&ci) = pool.iter().find(|&&i| cands[i].addr == cur) {
                            // stay on the backup until the operator fails back
                            return Some(ci);
                        }
                    }
                }
                pool.iter()
                    .copied()
                    .filter(|&i| pr(i) == best)
                    .min_by(by_lat)
            }
            PoolMode::Balance => {
                let total: f64 = pool.iter().map(|&i| w(i)).sum();
                let mut x = (mix(rnd) >> 11) as f64 / (1u64 << 53) as f64 * total;
                for &i in &pool {
                    x -= w(i);
                    if x < 0.0 {
                        return Some(i);
                    }
                }
                pool.last().copied()
            }
            PoolMode::Sticky => pool
                .iter()
                .copied()
                .map(|i| {
                    let h = mix(fnv(
                        fnv(0xcbf29ce484222325, cands[i].addr.as_bytes()),
                        &key.to_be_bytes(),
                    ));
                    let u = (((h >> 11) as f64) + 1.0) / ((1u64 << 53) as f64 + 1.0);
                    (i, -u.ln() / w(i))
                })
                .min_by(|a, b| a.1.total_cmp(&b.1))
                .map(|(i, _)| i),
            PoolMode::Latency => pool
                .iter()
                .copied()
                .min_by(|a, b| pr(*a).cmp(&pr(*b)).then(by_lat(a, b)))
                .and_then(|_| {
                    // priority only breaks exact RTT ties; latency decides
                    pool.iter()
                        .copied()
                        .min_by(|a, b| by_lat(a, b).then(pr(*a).cmp(&pr(*b))))
                }),
            PoolMode::Least => pool.iter().copied().min_by(|a, b| {
                let la = cands[*a].inflight as f64 / w(*a);
                let lb = cands[*b].inflight as f64 / w(*b);
                la.total_cmp(&lb).then(by_lat(a, b))
            }),
        }
    }
}

// ---- Adaptive idle probing (v0.51) -------------------------------------
// Live v0.50 idle cost was ~758 KB/min: ~179 pooled links rotating every
// max_age (120 s default) plus keepalive/mux pings. That is fine while the
// user is active or anything is suspect (quality first, resources do not
// matter), and wasteful only when the tunnel is healthy AND nobody has
// asked for traffic recently. Idle mode therefore keeps exactly one warm
// link per member (failover paths stay warm, min-share still applies),
// one mux carrier, slow jittered keepalive sweeps and a longer effective
// link age; any demand, member down/dampened/degraded, or quality
// suspicion snaps straight back to Active. The autopilot fast quality
// lane and the 15-minute intel cycle are untouched.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleMode {
    Active,
    Idle,
    WeakIdle,
}

impl IdleMode {
    pub fn as_str(self) -> &'static str {
        match self {
            IdleMode::Active => "active",
            IdleMode::Idle => "idle",
            IdleMode::WeakIdle => "weak-idle",
        }
    }
    /// Keepalive sweep cadence (seconds, before jitter) and links checked
    /// per sweep. Active keeps the v0.50 behaviour (5.5-10.5 s, 4 links).
    pub fn sweep(self) -> (u64, u64, usize) {
        match self {
            IdleMode::Active => (5_500, 10_500, 4),
            IdleMode::Idle => (30_000, 45_000, 1),
            IdleMode::WeakIdle => (60_000, 90_000, 1),
        }
    }
    /// Mux carrier idle PING cadence (seconds) and idle-dead threshold.
    /// The dead threshold scales with the ping cadence so a quiet-but-alive
    /// carrier is never declared dead merely for being probed rarely;
    /// busy carriers keep the fast stall path regardless of mode.
    ///
    /// Cadence invariant (live 2026-12-18): the ping interval must stay
    /// strictly below the idle timeout of EVERY carrier a mux can ride, in
    /// every mode. The old Idle=60 s / WeakIdle=90 s met or exceeded the UDP
    /// carrier's 60 s idle death (and SBS-X's 75 s), so a quiet mux carrier
    /// was killed by its own transport before the next ping. UDP now idles
    /// out at 180 s with its own 10-15 s keepalive, and these cadences stay
    /// below even the tightest carrier idle (SBS-X 75 s) with margin.
    pub fn carrier_ping_secs(self) -> u64 {
        match self {
            IdleMode::Active => 15,
            IdleMode::Idle => 30,
            IdleMode::WeakIdle => 45,
        }
    }
    pub fn carrier_idle_dead_secs(self) -> u64 {
        match self {
            IdleMode::Active => 75,
            IdleMode::Idle => 200,
            IdleMode::WeakIdle => 300,
        }
    }
    /// Effective pooled-link age multiplier: rotation handshakes are the
    /// dominant idle cost, so idle links live longer before re-dial.
    pub fn link_age_factor(self) -> u32 {
        match self {
            IdleMode::Active => 1,
            IdleMode::Idle => 5,
            IdleMode::WeakIdle => 10,
        }
    }
}

/// Pure mode decision. `healthy` = every member up, none degraded/
/// dampened; suspicion and demand are seconds since each last happened
/// (u64::MAX = never). Weak link = measured loss/RTT says the path is
/// very constrained, so idle chatter must be quieter still.
pub fn idle_mode_decide(
    healthy: bool,
    secs_since_demand: u64,
    secs_since_suspicion: u64,
    weak_link: bool,
) -> IdleMode {
    if !healthy || secs_since_demand < 120 || secs_since_suspicion < 300 {
        return IdleMode::Active;
    }
    if weak_link && secs_since_demand >= 300 {
        return IdleMode::WeakIdle;
    }
    IdleMode::Idle
}

/// (pooled-link target, mux-carrier target) for a mode. Idle keeps one
/// warm link per member (clamped so a huge pool still shrinks a lot and
/// a single-member pool keeps a spare), Active is the configured target.
pub fn idle_targets(
    mode: IdleMode,
    members: usize,
    base_pool: usize,
    mux_target: usize,
) -> (usize, usize) {
    match mode {
        IdleMode::Active => (base_pool.max(1), mux_target.max(1)),
        IdleMode::Idle => (members.clamp(2, 16), 1),
        IdleMode::WeakIdle => (members.clamp(1, 8), 1),
    }
}

/// Rough idle wire cost (KB/min, both directions) for reporting/tests:
/// link rotation handshakes (~6 KB camo+Noise each) dominate, then
/// keepalive pings (~0.2 KB round trip) and mux pings (~0.15 KB).
pub fn idle_kb_per_min(mode: IdleMode, links: usize, carriers: usize, max_age_secs: u64) -> f64 {
    let age = (max_age_secs.max(30) * mode.link_age_factor() as u64) as f64;
    let rotation = links as f64 * 6.0 * 60.0 / age;
    let (lo, hi, per_sweep) = mode.sweep();
    let sweep_secs = (lo + hi) as f64 / 2000.0;
    let pings = per_sweep as f64 * 0.2 * 60.0 / sweep_secs;
    let mux = carriers as f64 * 0.15 * 60.0 / mode.carrier_ping_secs() as f64;
    rotation + pings + mux
}

static IDLE_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static LAST_DEMAND_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LAST_SUSPICION_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn idle_mode() -> IdleMode {
    match IDLE_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => IdleMode::Idle,
        2 => IdleMode::WeakIdle,
        _ => IdleMode::Active,
    }
}

pub fn set_idle_mode(m: IdleMode) {
    IDLE_MODE.store(
        match m {
            IdleMode::Active => 0,
            IdleMode::Idle => 1,
            IdleMode::WeakIdle => 2,
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// User traffic arrived: snap to Active immediately (dialers refill to
/// the full target on their next 500 ms pass; mux warm follows).
pub fn note_demand() {
    LAST_DEMAND_SECS.store(
        crate::util::now_unix(),
        std::sync::atomic::Ordering::Relaxed,
    );
    set_idle_mode(IdleMode::Active);
}

/// Quality suspicion / member trouble: same instant ramp, and the
/// suspicion timestamp keeps idle mode off for 5 minutes afterwards.
pub fn note_suspicion() {
    LAST_SUSPICION_SECS.store(
        crate::util::now_unix(),
        std::sync::atomic::Ordering::Relaxed,
    );
    set_idle_mode(IdleMode::Active);
}

pub fn secs_since_demand(now: u64) -> u64 {
    let t = LAST_DEMAND_SECS.load(std::sync::atomic::Ordering::Relaxed);
    if t == 0 {
        u64::MAX
    } else {
        now.saturating_sub(t)
    }
}

pub fn secs_since_suspicion(now: u64) -> u64 {
    let t = LAST_SUSPICION_SECS.load(std::sync::atomic::Ordering::Relaxed);
    if t == 0 {
        u64::MAX
    } else {
        now.saturating_sub(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol(mode: PoolMode, specs: &[&str]) -> PoolPolicy {
        let mut m = HashMap::new();
        for s in specs {
            let (a, o) = parse_exit_spec(s).unwrap();
            m.insert(a, o);
        }
        PoolPolicy::new(mode, false, m)
    }
    fn c(addr: &str, ms: f64, n: u32) -> Cand<'_> {
        Cand {
            addr,
            ewma_ms: ms,
            inflight: n,
        }
    }

    #[test]
    fn spec_parsing() {
        let (a, o) = parse_exit_spec("udp://1.2.3.4:443;w=3;p=2;max=50;standby;drain").unwrap();
        assert_eq!(a, "udp://1.2.3.4:443");
        assert_eq!(
            o,
            MemberOpts {
                weight: 3,
                priority: 2,
                standby: true,
                max_conn: 50,
                drain: true,
                pubkey: None
            }
        );
        assert_eq!(
            parse_exit_spec("1.2.3.4:443").unwrap().1,
            MemberOpts::default()
        );
        assert!(parse_exit_spec("1.2.3.4:443;w=0").is_err());
        assert!(parse_exit_spec("1.2.3.4:443;bogus").is_err());
        assert!(parse_exit_spec(";w=1").is_err());
    }

    #[test]
    fn failover_prefers_priority_then_backup() {
        let p = pol(PoolMode::Failover, &["a:1;p=0", "b:1;p=1"]);
        assert_eq!(
            p.choose(&[c("a:1", 90.0, 0), c("b:1", 10.0, 0)], 0, 0, None),
            Some(0)
        );
        // a is gone (not a candidate): b takes over
        assert_eq!(p.choose(&[c("b:1", 10.0, 0)], 0, 0, None), Some(0));
    }

    #[test]
    fn manual_failback_stays_on_backup() {
        let mut p = pol(PoolMode::Failover, &["a:1;p=0", "b:1;p=1"]);
        p.manual_failback = true;
        let both = [c("a:1", 20.0, 0), c("b:1", 20.0, 0)];
        // traffic is on b, primary a returned: stays on b
        assert_eq!(p.choose(&both, 0, 0, Some("b:1")), Some(1));
        // operator failed back (current cleared): goes to a
        assert_eq!(p.choose(&both, 0, 0, None), Some(0));
        // b dies while current: falls to a
        assert_eq!(p.choose(&[c("a:1", 20.0, 0)], 0, 0, Some("b:1")), Some(0));
    }

    #[test]
    fn balance_follows_weights() {
        let p = pol(PoolMode::Balance, &["a:1;w=3", "b:1;w=1"]);
        let cs = [c("a:1", 1.0, 0), c("b:1", 1.0, 0)];
        let mut hits = [0u32; 2];
        for r in 0..20000u64 {
            hits[p
                .choose(&cs, 0, r.wrapping_mul(0x9e3779b97f4a7c15), None)
                .unwrap()] += 1;
        }
        let share = hits[0] as f64 / 20000.0;
        assert!((share - 0.75).abs() < 0.03, "share {share}");
    }

    #[test]
    fn sticky_is_stable_and_moves_minimally() {
        let p = pol(PoolMode::Sticky, &["a:1", "b:1", "c:1"]);
        let all = [c("a:1", 1.0, 0), c("b:1", 1.0, 0), c("c:1", 1.0, 0)];
        let mut moved = 0;
        for k in 0..600u64 {
            let first = p.choose(&all, k, 0, None).unwrap();
            assert_eq!(
                first,
                p.choose(&all, k, 12345, None).unwrap(),
                "same key, same exit"
            );
            let without_b = [c("a:1", 1.0, 0), c("c:1", 1.0, 0)];
            let name = all[first].addr;
            let after = without_b[p.choose(&without_b, k, 0, None).unwrap()].addr;
            if name != "b:1" && name != after {
                moved += 1;
            }
        }
        assert_eq!(moved, 0, "keys not on the removed exit must not move");
    }

    #[test]
    fn latency_and_least() {
        let p = pol(PoolMode::Latency, &["a:1", "b:1"]);
        assert_eq!(
            p.choose(&[c("a:1", 80.0, 0), c("b:1", 30.0, 0)], 0, 0, None),
            Some(1)
        );
        let p = pol(PoolMode::Least, &["a:1;w=2", "b:1"]);
        // a has 6 links over weight 2 = 3.0, b has 4 over weight 1 = 4.0
        assert_eq!(
            p.choose(&[c("a:1", 1.0, 6), c("b:1", 1.0, 4)], 0, 0, None),
            Some(0)
        );
    }

    #[test]
    fn standby_drain_and_limits() {
        let p = pol(
            PoolMode::Balance,
            &["a:1;max=2", "s:1;standby", "d:1;drain"],
        );
        let cs = [c("a:1", 1.0, 1), c("s:1", 1.0, 0), c("d:1", 1.0, 0)];
        for r in 0..200u64 {
            assert_eq!(
                p.choose(&cs, 0, r, None),
                Some(0),
                "standby unused while a has room, drain never"
            );
        }
        // a is full: overflow goes to standby
        let full = [c("a:1", 1.0, 2), c("s:1", 1.0, 0), c("d:1", 1.0, 0)];
        assert_eq!(p.choose(&full, 0, 7, None), Some(1));
        // everyone full or drained: nothing
        let none = [c("a:1", 1.0, 2), c("d:1", 1.0, 0)];
        assert_eq!(p.choose(&none, 0, 7, None), None);
    }

    #[test]
    fn exit_pub_mapping_single_shared_and_positional() {
        let exits = vec!["a:443".to_string(), "b:443".to_string()];
        let no_opts = HashMap::new();
        let k1 = vec![1u8; 32];
        let k2 = vec![2u8; 32];
        // Legacy: one shared key for every exit.
        let m = map_exit_pubs(&exits, &no_opts, std::slice::from_ref(&k1)).unwrap();
        assert_eq!(
            m,
            vec![("a:443".into(), k1.clone()), ("b:443".into(), k1.clone())]
        );
        // Two Exits, two different keypairs: positional mapping, second exit gets ITS key.
        let m = map_exit_pubs(&exits, &no_opts, &[k1.clone(), k2.clone()]).unwrap();
        assert_eq!(m[0].1, k1);
        assert_eq!(m[1].1, k2);
        // Mismatched counts are an error, never a silent wrong-key handshake.
        assert!(map_exit_pubs(&exits, &no_opts, &[k1.clone(), k2.clone(), vec![3u8; 32]]).is_err());
        assert!(map_exit_pubs(&exits, &no_opts, &[]).is_err());
    }

    #[test]
    fn exit_pub_pk_option_overrides_positional() {
        let hex = "ab".repeat(32);
        let (addr, o) = parse_exit_spec(&format!("b:443;pk={hex}")).unwrap();
        assert_eq!(o.pubkey, Some(vec![0xabu8; 32]));
        let mut opts = HashMap::new();
        opts.insert(addr, o);
        let exits = vec!["a:443".to_string(), "b:443".to_string()];
        let m = map_exit_pubs(&exits, &opts, &[vec![1u8; 32]]).unwrap();
        assert_eq!(
            m[0].1,
            vec![1u8; 32],
            "shared key still applies where no pk= is pinned"
        );
        assert_eq!(m[1].1, vec![0xabu8; 32], "pk= pins this exit's own key");
        assert!(
            parse_exit_spec("b:443;pk=abcd").is_err(),
            "short pk= rejected"
        );
        assert!(
            parse_exit_spec("b:443;pk=zz").is_err(),
            "non-hex pk= rejected"
        );
    }

    #[test]
    fn min_share_starved_member_wins_next_link() {
        // Live pool shape: 128 links, second exit nearly empty -> it must get links.
        for mode in [
            PoolMode::Balance,
            PoolMode::Latency,
            PoolMode::Least,
            PoolMode::Failover,
        ] {
            let p = pol(mode, &["a:1", "b:1"]);
            let cs = [c("a:1", 10.0, 127), c("b:1", 90.0, 1)];
            assert_eq!(
                p.choose(&cs, 0, 42, None),
                Some(1),
                "{mode:?}: starved member first"
            );
        }
        // Explicit failover priorities stay exempt: backup idles on purpose.
        let p = pol(PoolMode::Failover, &["a:1;p=0", "b:1;p=1"]);
        assert_eq!(
            p.choose(&[c("a:1", 10.0, 127), c("b:1", 90.0, 1)], 0, 42, None),
            Some(0)
        );
        // A balanced pool is left to the mode's own logic.
        let p = pol(PoolMode::Latency, &["a:1", "b:1"]);
        assert_eq!(
            p.choose(&[c("a:1", 10.0, 64), c("b:1", 90.0, 64)], 0, 42, None),
            Some(0)
        );
        // Standby members do not collect a minimum share while a primary is usable.
        let p = pol(PoolMode::Balance, &["a:1", "s:1;standby"]);
        assert_eq!(
            p.choose(&[c("a:1", 10.0, 127), c("s:1", 10.0, 0)], 0, 42, None),
            Some(0)
        );
    }

    #[test]
    fn idle_mode_transitions_are_adaptive_not_thrifty() {
        // Demand or suspicion or any unhealthiness: full probing, instantly.
        assert_eq!(idle_mode_decide(true, 0, u64::MAX, false), IdleMode::Active);
        assert_eq!(
            idle_mode_decide(true, 119, u64::MAX, false),
            IdleMode::Active
        );
        assert_eq!(idle_mode_decide(true, 3600, 299, false), IdleMode::Active);
        assert_eq!(
            idle_mode_decide(false, 3600, u64::MAX, false),
            IdleMode::Active
        );
        // Healthy and quiet: idle; weak link + longer quiet: weak-idle.
        assert_eq!(idle_mode_decide(true, 120, 300, false), IdleMode::Idle);
        assert_eq!(idle_mode_decide(true, 299, u64::MAX, true), IdleMode::Idle);
        assert_eq!(
            idle_mode_decide(true, 300, u64::MAX, true),
            IdleMode::WeakIdle
        );
        // Targets: one warm link per member idle, full pool active.
        assert_eq!(idle_targets(IdleMode::Active, 15, 179, 4), (179, 4));
        assert_eq!(idle_targets(IdleMode::Idle, 15, 179, 4), (15, 1));
        assert_eq!(idle_targets(IdleMode::WeakIdle, 15, 179, 4), (8, 1));
        assert_eq!(idle_targets(IdleMode::Idle, 1, 32, 4), (2, 1));
        // Expected idle cost: big cut from the live ~758 KB/min.
        let active = idle_kb_per_min(IdleMode::Active, 179, 4, 120);
        let idle = idle_kb_per_min(IdleMode::Idle, 15, 1, 120);
        let weak = idle_kb_per_min(IdleMode::WeakIdle, 8, 1, 120);
        assert!(
            active > 500.0,
            "model should reproduce live scale: {active}"
        );
        assert!(
            idle < 200.0 && weak < idle,
            "idle {idle} weak {weak} KB/min"
        );
    }

    #[test]
    fn carrier_ping_cadence_stays_below_every_carrier_idle_timeout() {
        // UDP carrier idle death and SBS-X idle death (the tightest carriers
        // a mux can ride). A ping cadence at/above either kills quiet
        // carriers by transport timeout before the next probe.
        let udp_idle = crate::udp_transport::IDLE_TIMEOUT_SECS;
        for mode in [IdleMode::Active, IdleMode::Idle, IdleMode::WeakIdle] {
            assert!(
                mode.carrier_ping_secs() * 2 < udp_idle,
                "{mode:?} ping {}s must keep 2x margin under UDP idle {udp_idle}s",
                mode.carrier_ping_secs()
            );
            assert!(
                mode.carrier_ping_secs() < 75,
                "{mode:?} ping {}s must stay under SBS-X idle 75s",
                mode.carrier_ping_secs()
            );
            assert!(mode.carrier_ping_secs() < mode.carrier_idle_dead_secs());
        }
    }
}
