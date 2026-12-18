//! Exit health tracking (SPEC §5):
//!   * EWMA RTT & Jitter + CUSUM positive RTT drift detector.
//!   * 3-state Circuit Breaker separating `Timeout` vs `Reset` via typed `io::ErrorKind` downcast.
//!   * Explicit state parity: `Snap.up` (`circuit == Closed`) and `Snap.selectable` (exact match
//!     with `pick()` eligibility, including `HalfOpen` probe-in-flight state).
//!   * Strict time-tick Hysteresis: first observation only records baseline timestamp (does NOT
//!     advance counter); every subsequent advance requires `>= hysteresis_interval` elapsed AND
//!     `>= 15%` improvement across 3 ticks with `samples >= 2`.
//!   * `diagnose()` is strictly advisory/read-only (never mutates routing, keys, or policy).

use crate::stats;
use crate::util::now_unix;
use std::sync::atomic::Ordering::Relaxed;
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time::sleep;

const HISTORY_CAP: usize = 60;
const CB_TIMEOUT_THRESHOLD: u32 = 3;
const CB_RESET_THRESHOLD: u32 = 2;
const HYSTERESIS_RATIO: f64 = 0.85;
const HYSTERESIS_WINS_NEEDED: u8 = 3;
const HYSTERESIS_TICK_INTERVAL: Duration = Duration::from_secs(10);
const MIN_SAMPLES_TO_PROMOTE: u32 = 2;
const CUSUM_SLACK_MS: f64 = 15.0;
const CUSUM_ALERT_THRESHOLD: f64 = 120.0;

/// Process-wide mirror of the degraded quarantine. The Entry link pool and
/// mux carriers hold already-dialed links and have no `Exits` handle at
/// stream-assignment time; without this they kept handing new streams to
/// pooled links on a quarantined Exit (live netem finding: preferred moved
/// in ~35 s but new connections still egressed the degraded Exit).
static GLOBAL_DEGRADED: Mutex<Option<std::collections::HashMap<String, Instant>>> =
    Mutex::new(None);

/// Is `addr` currently quarantined as degraded (any `Exits` instance)?
pub fn addr_is_degraded(addr: &str) -> bool {
    let mut g = GLOBAL_DEGRADED.lock().unwrap_or_else(|e| e.into_inner());
    match g.as_mut() {
        Some(m) => {
            let now = Instant::now();
            m.retain(|_, until| *until > now);
            m.contains_key(addr)
        }
        None => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    Timeout,
    Reset,
    Other,
}

/// Strictly advisory hints returned by `Exits::diagnose()`. Never executed automatically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdvisoryHint {
    HealthyPreferred(String),
    InvestigateResetOrDrift(String),
    AllCircuitsOpen { suggested_pool: usize },
    NoExitsConfigured,
}

struct St {
    addr: String,
    ewma_ms: f64,
    min_rtt_ms: f64,
    jitter_ms: f64,
    cusum: f64,
    samples: u32,
    fails: u32,
    timeout_fails: u32,
    reset_fails: u32,
    stalls: u32,
    circuit: CircuitState,
    down_until: Option<Instant>,
    half_open_probe_sent: bool,
    intel_score: Option<(f64, u64)>,
    /// Last real successful link on this exit (monotonic time).
    last_ok: Option<Instant>,
}

fn path_intel_active() -> bool {
    static ACTIVE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ACTIVE.get_or_init(|| {
        // Default ON for best path selection; set PEYVAND_PATH_INTEL=off to disable.
        std::env::var("PEYVAND_PATH_INTEL")
            .map(|v| {
                let v = v.to_ascii_lowercase();
                !(v == "off" || v == "0" || v == "false" || v == "shadow")
            })
            .unwrap_or(true)
    })
}

#[derive(Clone, Debug)]
pub struct Snap {
    pub addr: String,
    pub ewma_ms: f64,
    pub jitter_ms: f64,
    pub cusum: f64,
    pub fails: u32,
    pub timeout_fails: u32,
    pub reset_fails: u32,
    pub stalls: u32,
    pub circuit: CircuitState,
    /// True strictly when `circuit == CircuitState::Closed`.
    pub up: bool,
    /// Exact match with whether `pick()` can currently select this exit (false during Open cooldown
    /// AND false when a `HalfOpen` probe is already in flight).
    pub selectable: bool,
    pub half_open_probe_in_flight: bool,
    /// Path-intelligence score (0–100, higher is better) when available.
    pub intel_score: Option<f64>,
    /// Number of intelligence observations backing `intel_score`.
    pub intel_observations: u64,
    /// Composite health score used by `pick()` (lower is better).
    pub composite_score: f64,
}

#[derive(Clone, Debug)]
pub struct HealthRecord {
    pub ts: u64,
    pub addr: String,
    pub ewma_ms: f64,
    pub jitter_ms: f64,
    pub timeout_fails: u32,
    pub reset_fails: u32,
    pub up: bool,
    pub selectable: bool,
}

struct Inner {
    exits: Vec<St>,
    preferred: Option<String>,
    challenger: Option<String>,
    challenger_wins: u8,
    last_hysteresis_tick: Option<Instant>,
    hysteresis_interval: Duration,
    history: VecDeque<HealthRecord>,
}

pub struct Exits {
    inner: Mutex<Inner>,
    policy: Mutex<crate::pool::PoolPolicy>,
    inflight: Arc<Mutex<std::collections::HashMap<String, u32>>>,
    /// Dials picked but not yet established/released. Counted as load by `pick()` so a
    /// burst of dialers spreads across members instead of all choosing the same
    /// currently-emptiest Exit before any link lands in `inflight`.
    pending: Mutex<std::collections::HashMap<String, u32>>,
    last_served: Mutex<Option<String>>,
    forced: Mutex<Option<String>>,
    forced_at: Mutex<Option<Instant>>,
    /// Quality quarantine: addr -> quarantine expiry. A member whose Exit is
    /// confirmed degraded (still reachable, so its circuit stays Closed) is
    /// skipped for *new* dials while any non-quarantined member is
    /// selectable. Existing links are untouched, and when every selectable
    /// member is quarantined the quarantine is ignored entirely, so it can
    /// never strand the tunnel. Leaf lock: never held while taking `inner`
    /// in the opposite order (only `inner -> degraded` in `pick`).
    degraded: Mutex<std::collections::HashMap<String, Instant>>,
}

/// Counts one live link against an Exit; dropping it (link closed) releases the count.
pub struct ExitSlot {
    map: Arc<Mutex<std::collections::HashMap<String, u32>>>,
    addr: String,
}

impl Drop for ExitSlot {
    fn drop(&mut self) {
        if let Ok(mut m) = self.map.lock() {
            if let Some(n) = m.get_mut(&self.addr) {
                *n = n.saturating_sub(1);
            }
        }
    }
}

impl Exits {
    pub fn new(addrs: Vec<String>) -> Arc<Exits> {
        Self::with_hysteresis_interval(addrs, HYSTERESIS_TICK_INTERVAL)
    }

    pub fn with_hysteresis_interval(addrs: Vec<String>, interval: Duration) -> Arc<Exits> {
        let preferred = addrs.first().cloned();
        let exits = addrs
            .into_iter()
            .map(|addr| St {
                addr,
                ewma_ms: 50.0,
                min_rtt_ms: 50.0,
                jitter_ms: 0.0,
                cusum: 0.0,
                samples: 0,
                fails: 0,
                timeout_fails: 0,
                reset_fails: 0,
                stalls: 0,
                circuit: CircuitState::Closed,
                down_until: None,
                half_open_probe_sent: false,
                intel_score: None,
                last_ok: None,
            })
            .collect();
        Arc::new(Exits {
            inner: Mutex::new(Inner {
                exits,
                preferred,
                challenger: None,
                challenger_wins: 0,
                last_hysteresis_tick: None,
                hysteresis_interval: interval,
                history: VecDeque::with_capacity(HISTORY_CAP),
            }),
            policy: Mutex::new(crate::pool::PoolPolicy::default()),
            inflight: Arc::new(Mutex::new(std::collections::HashMap::new())),
            pending: Mutex::new(std::collections::HashMap::new()),
            last_served: Mutex::new(None),
            forced: Mutex::new(None),
            forced_at: Mutex::new(None),
            degraded: Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Autopilot override: send every new link to `addr` (when selectable) until cleared.
    pub fn force(&self, addr: Option<String>) {
        *self.forced_at.lock().unwrap_or_else(|e| e.into_inner()) = if addr.is_some() { Some(Instant::now()) } else { None };
        *self.forced.lock().unwrap_or_else(|e| e.into_inner()) = addr;
    }

    /// Fresh-link check used by Autopilot verify windows: a stale circuit-Closed state
    /// must not count as a successful switch until a real link succeeds after the force.
    pub fn fresh_up(&self, addr: &str) -> bool {
        let forced_at = *self.forced_at.lock().unwrap_or_else(|e| e.into_inner());
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.exits.iter().any(|s| {
            s.addr == addr
                && s.circuit == CircuitState::Closed
                && forced_at.map_or(true, |t| s.last_ok.is_some_and(|ok| ok >= t))
        })
    }

    pub fn forced(&self) -> Option<String> {
        self.forced.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Quarantine `addr` for new dials for `dur` (quality collapse on its
    /// Exit while a healthy member exists). Re-marking extends the expiry.
    pub fn mark_degraded(&self, addr: &str, dur: Duration) {
        let until = Instant::now() + dur;
        {
            let mut m = self.degraded.lock().unwrap_or_else(|e| e.into_inner());
            let e = m.entry(addr.to_string()).or_insert(until);
            if until > *e {
                *e = until;
            }
        }
        let mut g = GLOBAL_DEGRADED.lock().unwrap_or_else(|e| e.into_inner());
        let m = g.get_or_insert_with(std::collections::HashMap::new);
        let e = m.entry(addr.to_string()).or_insert(until);
        if until > *e {
            *e = until;
        }
    }

    pub fn clear_degraded(&self, addr: &str) {
        self.degraded.lock().unwrap_or_else(|e| e.into_inner()).remove(addr);
        if let Some(m) = GLOBAL_DEGRADED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            m.remove(addr);
        }
    }

    pub fn is_degraded(&self, addr: &str) -> bool {
        self.degraded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(addr)
            .is_some_and(|until| *until > Instant::now())
    }

    /// Snapshot of currently quarantined addresses (expired entries pruned).
    fn degraded_set(&self, now: Instant) -> std::collections::HashSet<String> {
        let mut m = self.degraded.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, until| *until > now);
        m.keys().cloned().collect()
    }

    pub fn set_policy(&self, p: crate::pool::PoolPolicy) {
        *self.policy.lock().unwrap_or_else(|e| e.into_inner()) = p;
    }

    /// Count one live link on `addr` until the returned guard is dropped.
    pub fn slot(&self, addr: &str) -> ExitSlot {
        *self.inflight.lock().unwrap_or_else(|e| e.into_inner()).entry(addr.to_string()).or_insert(0) += 1;
        ExitSlot { map: self.inflight.clone(), addr: addr.to_string() }
    }

    /// Mark one picked dial as finished (established or failed). Every `pick()` /
    /// `pick_other()` caller must call this exactly once for the returned address;
    /// established links then count through `slot()` instead.
    pub fn release_pick(&self, addr: &str) {
        let mut m = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(addr) {
            *n = n.saturating_sub(1);
        }
    }

    fn note_pick(&self, addr: &str) {
        *self.pending.lock().unwrap_or_else(|e| e.into_inner()).entry(addr.to_string()).or_insert(0) += 1;
        *self.last_served.lock().unwrap_or_else(|e| e.into_inner()) = Some(addr.to_string());
    }

    /// Live + in-flight-dial load per member, for fair-share decisions.
    fn loads(&self) -> std::collections::HashMap<String, u32> {
        let mut m = self.inflight.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for (a, n) in self.pending.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            *m.entry(a.clone()).or_insert(0) += *n;
        }
        m
    }

    pub fn set_drain(&self, addr: &str, drain: bool) -> bool {
        self.policy.lock().unwrap_or_else(|e| e.into_inner()).set_drain(addr, drain)
    }

    /// Operator "fail back now": forget the backup that kept serving under `--failback manual`.
    pub fn fail_back_now(&self) {
        *self.last_served.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// One line of JSON per member for `pool.status`.
    pub fn pool_status_json(&self) -> String {
        let pol = self.policy.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let cur = self.last_served.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let degraded = self.degraded_set(Instant::now());
        let snaps = self.snapshot();
        let members: Vec<String> = snaps
            .iter()
            .map(|s| {
                let o = pol.opts_for(&s.addr);
                format!(
                    "{{\"addr\":\"{}\",\"up\":{},\"selectable\":{},\"rtt_ms\":{:.1},\"links\":{},\"pending\":{},\"weight\":{},\"priority\":{},\"standby\":{},\"max\":{},\"drain\":{},\"serving\":{},\"degraded\":{}}}",
                    s.addr.replace('"', ""), s.up, s.selectable, s.ewma_ms,
                    inflight.get(&s.addr).copied().unwrap_or(0),
                    pending.get(&s.addr).copied().unwrap_or(0),
                    o.weight, o.priority, o.standby, o.max_conn, o.drain,
                    // serving = actually carrying (or most recently picked for) traffic.
                    // It used to compare only against last_served, which the legacy pick
                    // path never set, so every member reported serving=false forever.
                    s.up && (inflight.get(&s.addr).copied().unwrap_or(0) > 0
                        || cur.as_deref() == Some(s.addr.as_str())),
                    degraded.contains(&s.addr)
                )
            })
            .collect();
        format!(
            "{{\"ok\":true,\"mode\":\"{}\",\"manual_failback\":{},\"policy\":{},\"members\":[{}]}}\n",
            pol.mode.as_str(), pol.manual_failback, pol.enabled, members.join(",")
        )
    }

    fn score(s: &St) -> f64 {
        let base = s.ewma_ms
            + s.jitter_ms * 1.5
            + s.cusum * 0.5
            + s.timeout_fails as f64 * 350.0
            + s.reset_fails as f64 * 500.0
            + s.stalls as f64 * 250.0;
        Self::apply_intel_tiebreaker(base, s, path_intel_active())
    }

    fn apply_intel_tiebreaker(base: f64, s: &St, active: bool) -> f64 {
        if !active || s.circuit != CircuitState::Closed {
            return base;
        }
        let Some((intel_score, obs)) = s.intel_score else { return base; };
        // Need more than 3 samples; a single harsh burst is not a path ranking.
        if obs <= 3 || !intel_score.is_finite() {
            return base;
        }
        // Tie-break only (±20%). Larger swings let noisy intel beat a faster path.
        let norm = ((50.0 - intel_score.clamp(0.0, 100.0)) / 50.0) * 0.20;
        stats::PATH_INTEL_ADJUSTMENTS.fetch_add(1, Relaxed);
        (base * (1.0 + norm)).max(1.0)
    }

    pub fn update_path_intel(&self, addr: &str, score: f64, observations: u64) {
        if !score.is_finite() { return; }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = g.exits.iter_mut().find(|s| s.addr == addr) {
            s.intel_score = Some((score.clamp(0.0, 100.0), observations));
        }
    }

    /// Single source of truth for selectability shared by `pick()` and `snapshot().selectable`.
    fn is_selectable_now(s: &St, now: Instant) -> bool {
        match s.circuit {
            CircuitState::Closed => true,
            CircuitState::Open => s.down_until.map_or(true, |t| t <= now),
            CircuitState::HalfOpen => !s.half_open_probe_sent,
        }
    }

    fn try_select(s: &mut St, now: Instant) -> bool {
        if !Self::is_selectable_now(s, now) {
            return false;
        }
        if s.circuit == CircuitState::Open {
            s.circuit = CircuitState::HalfOpen;
            s.half_open_probe_sent = false;
        }
        true
    }

    /// Periodic time-tick hysteresis evaluation. Respects `hysteresis_interval` strictly —
    /// rapid calls within one interval are ignored.
    pub fn evaluate_tick(&self) {
        self.evaluate_tick_at(Instant::now());
    }

    /// Time-injected tick evaluation (allows deterministic tests without bypassing interval checks).
    pub fn evaluate_tick_at(&self, now: Instant) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::evaluate_tick_locked(&mut g, now);
    }

    fn evaluate_tick_locked(g: &mut Inner, now: Instant) {
        // First observation only establishes baseline time; never counts as tick #1.
        let Some(last) = g.last_hysteresis_tick else {
            g.last_hysteresis_tick = Some(now);
            return;
        };
        if now.saturating_duration_since(last) < g.hysteresis_interval {
            return;
        }
        g.last_hysteresis_tick = Some(now);

        let closed: Vec<usize> = g
            .exits
            .iter()
            .enumerate()
            .filter(|(_, s)| s.circuit == CircuitState::Closed)
            .map(|(i, _)| i)
            .collect();
        if closed.is_empty() {
            return;
        }

        let tested: Vec<usize> = closed
            .iter()
            .copied()
            .filter(|&i| g.exits[i].samples >= MIN_SAMPLES_TO_PROMOTE)
            .collect();
        let pool = if tested.is_empty() { &closed } else { &tested };

        let best_idx = *pool
            .iter()
            .min_by(|&&a, &&b| {
                Self::score(&g.exits[a])
                    .total_cmp(&Self::score(&g.exits[b]))
            })
            .unwrap();
        let best_addr = g.exits[best_idx].addr.clone();
        let best_score = Self::score(&g.exits[best_idx]);

        if let Some(pref_addr) = g.preferred.clone() {
            if let Some(&pref_idx) = closed.iter().find(|&&i| g.exits[i].addr == pref_addr) {
                if pref_idx == best_idx {
                    g.challenger = None;
                    g.challenger_wins = 0;
                } else {
                    let pref_score = Self::score(&g.exits[pref_idx]);
                    if best_score <= pref_score * HYSTERESIS_RATIO
                        && g.exits[best_idx].samples >= MIN_SAMPLES_TO_PROMOTE
                    {
                        if g.challenger.as_deref() == Some(best_addr.as_str()) {
                            g.challenger_wins = g.challenger_wins.saturating_add(1);
                        } else {
                            g.challenger = Some(best_addr.clone());
                            g.challenger_wins = 1;
                        }
                        if g.challenger_wins >= HYSTERESIS_WINS_NEEDED {
                            g.preferred = Some(best_addr);
                            g.challenger = None;
                            g.challenger_wins = 0;
                        }
                    } else {
                        g.challenger = None;
                        g.challenger_wins = 0;
                    }
                }
            } else {
                // Preferred exit is no longer Closed: fail over immediately
                g.preferred = Some(best_addr);
                g.challenger = None;
                g.challenger_wins = 0;
            }
        } else {
            g.preferred = Some(best_addr);
        }
    }

    pub fn pick(&self) -> Option<String> {
        self.pick_at(Instant::now())
    }

    pub fn pick_at(&self, now: Instant) -> Option<String> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::evaluate_tick_locked(&mut g, now);

        let mut selectable: Vec<usize> = Vec::new();
        for (i, s) in g.exits.iter_mut().enumerate() {
            if Self::try_select(s, now) {
                selectable.push(i);
            }
        }
        // Never stampede an Open circuit when all exits are unhealthy. Half-open
        // eligibility is granted by try_select() and remains single-flight per exit.
        if selectable.is_empty() {
            return None;
        }
        // Quality quarantine: new dials avoid a confirmed-degraded member
        // (including a previously forced one) while a healthy member can
        // take them. If every selectable member is quarantined, keep them
        // all: a degraded path beats no path.
        {
            let degraded = self.degraded_set(now);
            if !degraded.is_empty() {
                let healthy: Vec<usize> = selectable
                    .iter()
                    .copied()
                    .filter(|&i| !degraded.contains(&g.exits[i].addr))
                    .collect();
                if !healthy.is_empty() {
                    selectable = healthy;
                }
            }
        }

        if let Some(f) = self.forced.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            if let Some(&i) = selectable.iter().find(|&&i| g.exits[i].addr == f) {
                if g.exits[i].circuit == CircuitState::HalfOpen {
                    g.exits[i].half_open_probe_sent = true;
                }
                drop(g);
                self.note_pick(&f);
                return Some(f);
            }
        }

        {
            let pol = self.policy.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if pol.enabled {
                let infl = self.loads();
                let cur = self.last_served.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let cands: Vec<crate::pool::Cand<'_>> = selectable
                    .iter()
                    .map(|&i| crate::pool::Cand {
                        addr: g.exits[i].addr.as_str(),
                        ewma_ms: g.exits[i].ewma_ms,
                        inflight: infl.get(&g.exits[i].addr).copied().unwrap_or(0),
                    })
                    .collect();
                let rnd = u64::from_be_bytes(crate::util::rand_bytes::<8>());
                let key = rnd; // dial-level picks have no client identity
                let chosen = pol.choose(&cands, key, rnd, cur.as_deref()).map(|ci| selectable[ci]);
                return match chosen {
                    Some(idx) => {
                        if g.exits[idx].circuit == CircuitState::HalfOpen {
                            g.exits[idx].half_open_probe_sent = true;
                        }
                        let a = g.exits[idx].addr.clone();
                        drop(g);
                        self.note_pick(&a);
                        Some(a)
                    }
                    None => None,
                };
            }
        }

        // Minimum-share fairness, same rule as pool::choose: a member under half its
        // fair share of the live+pending load gets the next dial. The old legacy pick
        // (preferred + 15% random exploration, load-blind) filled the whole 128-link
        // pool from one Exit and starved the second (1 link), so failover paths were
        // cold and `serving` never reflected reality. Preferred still wins the rest.
        let loads = self.loads();
        let load_of = |i: usize| loads.get(&g.exits[i].addr).copied().unwrap_or(0);
        let closed: Vec<usize> = selectable
            .iter()
            .copied()
            .filter(|&i| g.exits[i].circuit == CircuitState::Closed)
            .collect();
        let fair_pool = if closed.is_empty() { &selectable } else { &closed };
        let total: u64 = fair_pool.iter().map(|&i| load_of(i) as u64).sum();
        if fair_pool.len() > 1 && total >= (fair_pool.len() as u64) * 2 {
            let floor = total as f64 / fair_pool.len() as f64 / 2.0;
            if let Some(&idx) = fair_pool
                .iter()
                .filter(|&&i| (load_of(i) as f64) < floor)
                .min_by(|&&a, &&b| {
                    load_of(a)
                        .cmp(&load_of(b))
                        .then(Self::score(&g.exits[a]).total_cmp(&Self::score(&g.exits[b])))
                        .then(g.exits[a].addr.cmp(&g.exits[b].addr))
                })
            {
                if g.exits[idx].circuit == CircuitState::HalfOpen {
                    g.exits[idx].half_open_probe_sent = true;
                }
                let a = g.exits[idx].addr.clone();
                drop(g);
                self.note_pick(&a);
                return Some(a);
            }
        }

        let chosen_idx = if let Some(pref_addr) = g.preferred.as_deref() {
            selectable
                .iter()
                .copied()
                .find(|&i| g.exits[i].addr == pref_addr)
                .unwrap_or_else(|| {
                    *selectable
                        .iter()
                        .min_by(|&&a, &&b| {
                            Self::score(&g.exits[a])
                                .total_cmp(&Self::score(&g.exits[b]))
                        })
                        .unwrap()
                })
        } else {
            selectable[0]
        };

        if g.exits[chosen_idx].circuit == CircuitState::HalfOpen {
            g.exits[chosen_idx].half_open_probe_sent = true;
        }
        let a = g.exits[chosen_idx].addr.clone();
        drop(g);
        self.note_pick(&a);
        Some(a)
    }

    /// Best *other* selectable exit (for hedged dials). `None` if there is no alternative.
    pub fn pick_other(&self, not: &str) -> Option<String> {
        let now = Instant::now();
        let degraded = self.degraded_set(now);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Prefer a non-quarantined alternative; fall back to a quarantined
        // one only when nothing else is selectable.
        let any_healthy = g.exits.iter().any(|s| {
            s.addr != not && Self::is_selectable_now(s, now) && !degraded.contains(&s.addr)
        });
        let mut best: Option<usize> = None;
        for i in 0..g.exits.len() {
            if g.exits[i].addr == not || !Self::is_selectable_now(&g.exits[i], now) {
                continue;
            }
            if any_healthy && degraded.contains(&g.exits[i].addr) {
                continue;
            }
            best = match best {
                Some(b) if Self::score(&g.exits[b]) <= Self::score(&g.exits[i]) => Some(b),
                _ => Some(i),
            };
        }
        let i = best?;
        if !Self::try_select(&mut g.exits[i], now) {
            return None;
        }
        if g.exits[i].circuit == CircuitState::HalfOpen {
            g.exits[i].half_open_probe_sent = true;
        }
        let a = g.exits[i].addr.clone();
        drop(g);
        self.note_pick(&a);
        Some(a)
    }

    pub fn ok(&self, addr: &str, rtt: Duration) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sample = rtt.as_secs_f64() * 1000.0;
        let mut rec = None;
        if let Some(s) = g.exits.iter_mut().find(|s| s.addr == addr) {
            if s.samples == 0 {
                s.ewma_ms = sample;
                s.min_rtt_ms = sample;
            } else {
                let diff = (sample - s.ewma_ms).abs();
                s.jitter_ms = s.jitter_ms * 0.75 + diff * 0.25;
                s.ewma_ms = s.ewma_ms * 0.7 + sample * 0.3;
                if sample < s.min_rtt_ms {
                    s.min_rtt_ms = sample;
                } else {
                    s.min_rtt_ms = s.min_rtt_ms * 0.995 + sample * 0.005;
                }
            }
            s.samples = s.samples.saturating_add(1);
            s.last_ok = Some(Instant::now());
            let drift = sample - s.min_rtt_ms - CUSUM_SLACK_MS;
            s.cusum = (s.cusum + drift).clamp(0.0, 500.0);
            s.fails = 0;
            s.timeout_fails = 0;
            s.reset_fails = 0;
            s.stalls = s.stalls.saturating_sub(1);
            s.circuit = CircuitState::Closed;
            s.down_until = None;
            s.half_open_probe_sent = false;
            rec = Some(HealthRecord {
                ts: now_unix(),
                addr: s.addr.clone(),
                ewma_ms: s.ewma_ms,
                jitter_ms: s.jitter_ms,
                timeout_fails: 0,
                reset_fails: 0,
                up: true,
                selectable: true,
            });
        }
        if let Some(r) = rec {
            if g.history.len() >= HISTORY_CAP {
                g.history.pop_front();
            }
            g.history.push_back(r);
        }
    }

    pub fn fail_kind(&self, addr: &str, kind: FailureKind) {
        self.fail_kind_at(addr, kind, Instant::now());
    }

    pub fn fail_kind_at(&self, addr: &str, kind: FailureKind, now: Instant) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut rec = None;
        if let Some(s) = g.exits.iter_mut().find(|s| s.addr == addr) {
            if s.circuit == CircuitState::Open
                && s.down_until.is_some_and(|t| t > now)
            {
                // Already in Open cooldown: do not escalate fails/down_until from concurrent workers.
            } else {
                s.fails = s.fails.saturating_add(1);
                match kind {
                    FailureKind::Timeout => s.timeout_fails = s.timeout_fails.saturating_add(1),
                    FailureKind::Reset => s.reset_fails = s.reset_fails.saturating_add(1),
                    FailureKind::Other => {}
                }
                let trip = match kind {
                    FailureKind::Reset => s.reset_fails >= CB_RESET_THRESHOLD || s.fails >= CB_TIMEOUT_THRESHOLD,
                    _ => s.fails >= CB_TIMEOUT_THRESHOLD,
                };
                if s.circuit == CircuitState::HalfOpen || trip {
                    s.circuit = CircuitState::Open;
                    let secs = (1u64 << s.fails.saturating_sub(1).min(4))
                        .min(crate::adapt::exit_cooldown_cap_secs());
                    s.down_until = Some(now + Duration::from_secs(secs));
                }
            }
            s.half_open_probe_sent = false;
            rec = Some(HealthRecord {
                ts: now_unix(),
                addr: s.addr.clone(),
                ewma_ms: s.ewma_ms,
                jitter_ms: s.jitter_ms,
                timeout_fails: s.timeout_fails,
                reset_fails: s.reset_fails,
                up: s.circuit == CircuitState::Closed,
                selectable: Self::is_selectable_now(s, now),
            });
        }
        if let Some(r) = rec {
            if g.history.len() >= HISTORY_CAP {
                g.history.pop_front();
            }
            g.history.push_back(r);
        }
    }

    /// Typed error classification walking `anyhow::Error::chain()` (zero fragile string matching).
    pub fn classify_error(err: &anyhow::Error) -> FailureKind {
        for cause in err.chain() {
            if cause.downcast_ref::<tokio::time::error::Elapsed>().is_some() {
                return FailureKind::Timeout;
            }
            if let Some(ioe) = cause.downcast_ref::<std::io::Error>() {
                return match ioe.kind() {
                    ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe => FailureKind::Reset,
                    ErrorKind::TimedOut => FailureKind::Timeout,
                    _ => FailureKind::Other,
                };
            }
        }
        FailureKind::Other
    }

    /// Strictly advisory diagnostic snapshot for Control Plane / CLI (never executes changes).
    pub fn diagnose(&self, current_pool: usize) -> Vec<AdvisoryHint> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.exits.is_empty() {
            return vec![AdvisoryHint::NoExitsConfigured];
        }
        let mut hints = Vec::new();
        let open_count = g.exits.iter().filter(|s| s.circuit == CircuitState::Open).count();
        if open_count == g.exits.len() {
            hints.push(AdvisoryHint::AllCircuitsOpen {
                suggested_pool: (current_pool / 2).max(2),
            });
            return hints;
        }
        for s in &g.exits {
            if s.cusum >= CUSUM_ALERT_THRESHOLD || s.reset_fails >= CB_RESET_THRESHOLD {
                hints.push(AdvisoryHint::InvestigateResetOrDrift(s.addr.clone()));
            }
        }
        if let Some(pref) = &g.preferred {
            hints.push(AdvisoryHint::HealthyPreferred(pref.clone()));
        }
        hints
    }

    pub fn snapshot(&self) -> Vec<Snap> {
        self.snapshot_at(Instant::now())
    }

    pub fn snapshot_at(&self, now: Instant) -> Vec<Snap> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .exits
            .iter()
            .map(|s| {
                let (intel_score, intel_observations) = match s.intel_score {
                    Some((sc, obs)) => (Some(sc), obs),
                    None => (None, 0),
                };
                Snap {
                    addr: s.addr.clone(),
                    ewma_ms: s.ewma_ms,
                    jitter_ms: s.jitter_ms,
                    cusum: s.cusum,
                    fails: s.fails,
                    timeout_fails: s.timeout_fails,
                    reset_fails: s.reset_fails,
                    stalls: s.stalls,
                    circuit: s.circuit,
                    up: s.circuit == CircuitState::Closed,
                    selectable: Self::is_selectable_now(s, now),
                    half_open_probe_in_flight: s.circuit == CircuitState::HalfOpen && s.half_open_probe_sent,
                    intel_score,
                    intel_observations,
                    composite_score: Self::score(s),
                }
            })
            .collect()
    }

    pub fn history(&self) -> Vec<HealthRecord> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).history.iter().cloned().collect()
    }

    pub fn preferred(&self) -> Option<String> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).preferred.clone()
    }

    /// Soft preference for **new dials only**. Does not kill existing links (zero disruption).
    pub fn set_preferred(&self, addr: Option<String>) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).preferred = addr;
    }

    /// Record a mid-stream stall on an exit to penalize its score without immediately
    /// tripping a hard failure unless resets/timeouts follow.
    pub fn record_stall(&self, addr: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = g.exits.iter_mut().find(|s| s.addr == addr) {
            s.stalls = s.stalls.saturating_add(1).min(16);
        }
    }
}

/// Passive health loop: never sends bare TCP SYN/close probes (which give DPI scanner
/// fingerprints and falsely close circuits behind L7 filtering). Advances periodic
/// hysteresis ticks driven strictly by real transport outcomes.
pub async fn probe_loop(exits: Arc<Exits>, period: Duration) {
    loop {
        sleep(period).await;
        exits.evaluate_tick();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_intel_tiebreaker_is_bounded_and_respects_circuit_state() {
        let mut s = St {
            addr: "1.1.1.1:4440".into(),
            ewma_ms: 100.0,
            min_rtt_ms: 100.0,
            jitter_ms: 0.0,
            cusum: 0.0,
            samples: 5,
            fails: 0,
            timeout_fails: 0,
            reset_fails: 0,
            stalls: 0,
            circuit: CircuitState::Closed,
            down_until: None,
            half_open_probe_sent: false,
            intel_score: Some((100.0, 10)),
            last_ok: None,
        };
        assert!((Exits::apply_intel_tiebreaker(100.0, &s, false) - 100.0).abs() < 1e-6);
        assert!((Exits::apply_intel_tiebreaker(100.0, &s, true) - 80.0).abs() < 1e-6);
        s.intel_score = Some((0.0, 10));
        assert!((Exits::apply_intel_tiebreaker(100.0, &s, true) - 120.0).abs() < 1e-6);
        s.intel_score = Some((100.0, 3));
        assert!((Exits::apply_intel_tiebreaker(100.0, &s, true) - 100.0).abs() < 1e-6);
        s.intel_score = Some((100.0, 10));
        s.circuit = CircuitState::Open;
        assert!((Exits::apply_intel_tiebreaker(100.0, &s, true) - 100.0).abs() < 1e-6);
    }

    #[test]
    fn legacy_pick_gives_every_member_a_minimum_share() {
        // 12 members like the live pool (6 carriers x 2 Exits), 128 picks with no
        // releases (all dials in flight): nobody may starve at ~1 link.
        let addrs: Vec<String> = (0..12).map(|i| format!("exit{}:443", i / 6)).collect::<Vec<_>>()
            .iter().enumerate().map(|(i, a)| format!("c{i}://{a}")).collect();
        let exits = Exits::new(addrs.clone());
        let mut counts = std::collections::HashMap::new();
        for _ in 0..128 {
            let a = exits.pick().unwrap();
            *counts.entry(a).or_insert(0u32) += 1;
        }
        for a in &addrs {
            let n = counts.get(a).copied().unwrap_or(0);
            assert!(n >= 4, "member {a} starved with {n}/128 picks: {counts:?}");
        }
        // Preferred member still gets the largest share, just not everything.
        let pref = counts.get(&addrs[0]).copied().unwrap_or(0);
        assert!(pref >= 16 && pref < 128, "preferred share {pref}/128");
    }

    #[test]
    fn degraded_quarantine_steers_new_dials_off_forced_member() {
        let exits = Exits::new(vec!["wss://bad:443".into(), "wss://good:443".into()]);
        exits.force(Some("wss://bad:443".into()));
        assert_eq!(exits.pick().as_deref(), Some("wss://bad:443"));
        exits.release_pick("wss://bad:443");
        // Confirmed degradation: forced choice no longer captures new
        // dials while a healthy member is selectable.
        exits.mark_degraded("wss://bad:443", Duration::from_secs(180));
        assert!(exits.is_degraded("wss://bad:443"));
        assert_eq!(exits.pick().as_deref(), Some("wss://good:443"));
        exits.release_pick("wss://good:443");
        // Every member quarantined: quarantine is ignored, never strands.
        exits.mark_degraded("wss://good:443", Duration::from_secs(180));
        assert_eq!(exits.pick().as_deref(), Some("wss://bad:443"));
        exits.release_pick("wss://bad:443");
        // Clearing (recovery) restores normal forced picking.
        exits.clear_degraded("wss://bad:443");
        exits.clear_degraded("wss://good:443");
        assert!(!exits.is_degraded("wss://bad:443"));
        assert_eq!(exits.pick().as_deref(), Some("wss://bad:443"));
        exits.release_pick("wss://bad:443");
        // Zero-duration quarantine is already expired.
        exits.mark_degraded("wss://bad:443", Duration::ZERO);
        assert!(!exits.is_degraded("wss://bad:443"));
        // pool.status exposes the flag.
        exits.mark_degraded("wss://bad:443", Duration::from_secs(180));
        assert!(exits.pool_status_json().contains("\"degraded\":true"));
    }

    #[test]
    fn degraded_quarantine_pick_other_prefers_healthy() {
        let exits = Exits::new(vec!["a:443".into(), "b:443".into(), "c:443".into()]);
        exits.mark_degraded("b:443", Duration::from_secs(180));
        assert_eq!(exits.pick_other("a:443").as_deref(), Some("c:443"));
        exits.release_pick("c:443");
        exits.mark_degraded("c:443", Duration::from_secs(180));
        // Only quarantined alternatives left: hedged dial still possible.
        assert!(exits.pick_other("a:443").is_some());
    }

    #[test]
    fn serving_reflects_links_and_last_pick() {
        let exits = Exits::new(vec!["a:443".into(), "b:443".into()]);
        let a = exits.pick().unwrap();
        exits.release_pick(&a);
        let _slot = exits.slot("b:443");
        let json = exits.pool_status_json();
        assert!(json.contains("\"serving\":true"), "someone must be serving: {json}");
        assert!(!json.contains("\"pending\":1"), "released pick must not stay pending: {json}");
        // Both members serving here: a = last picked, b = holds a live link.
        assert_eq!(json.matches("\"serving\":true").count(), 2, "{json}");
    }
}
