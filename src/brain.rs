//! Brain (مغز): one place that owns what all adaptive learners know and where it is saved.
//!
//! v0.39.0 (Adaptive Omega + Sentinel Wave) integrates:
//!   * v0.35 Adaptive Core: Mayfly, Cartographer, Prism (`fragpolicy`), Ladder, Caravan.
//!   * v0.36 Adaptive Apex: Phantom-Split, Ghost-TCP, Mirage-Edge, Siphon, Drop-Box, CUSUM +
//!     ShadowCanary, Two-World Oracle, Contextual Bandit, Swarm-IQ, 8D Causality, Arbitrator.
//!   * v0.38 Adaptive Omega: Chrono-Hop, Spectral-Shape, Deadman-Mesh, Active-Probe Decoy Guard,
//!     Covert-Pulse (<96B control plane), and Autopilot Flight-Recorder + Zombie Watchdog.
//!   * v0.39 Sentinel Wave: Burn-Clock (time-to-burn survival curves per destination range),
//!     Thrash-Guard (per-carrier circuit breaker + switch ledger) and Brownout Sentinel
//!     (detects an up-but-strangled tunnel). All three respect the blackout memory lock.
//!
//! Everything persists atomically into `<state>.brain` (mode 0600, `## section` format).
//! Without `init` nothing is persisted and every bonus is zero, preserving backward compatibility.

use crate::caravan::Directory;
use crate::cartographer;
use crate::censor::CensorRegime;
use crate::fragpolicy;
use crate::ladder::{self, Input, Ladder, Tier};
use crate::mayfly;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};

const SAVE_EVERY_SECS: u64 = 300;

struct Brain {
    path: Option<String>,
    last_save: u64,
    ladder: Ladder,
    dir: Directory,
    // v0.36 Adaptive Apex subsystems
    phantom: crate::phantom_split::PhantomSplit,
    ghost: crate::ghost_tcp::DpiHopCalibrator,
    mirage: crate::mirage_edge::MirageRegistry,
    siphon: crate::siphon::SiphonStriper,
    dropbox: crate::dropbox::DropBoxRegistry,
    cusum: crate::cusum::CusumDetector,
    canary: crate::cusum::ShadowCanary,
    world: crate::world_oracle::WorldOracle,
    bandit: crate::bandit::ContextualBandit,
    swarm: crate::swarm_iq::SwarmLedger,
    causality: crate::causality::CausalityProfiler,
    arbitrator: crate::arbitrator::Arbitrator,
    // v0.38 Adaptive Omega subsystems
    chrono: crate::chrono_hop::ChronoHopper,
    spectral: crate::spectral_shape::SpectralShaper,
    deadman: crate::deadman_mesh::DeadmanSwitch,
    decoy: crate::decoy_replay::ActiveProbeGuard,
    pulse: crate::covert_pulse::PulseEngine,
    flight: crate::blackbox_flight::FlightRecorder,
    // v0.39 Sentinel Wave subsystems
    burn: crate::burn_clock::BurnClock,
    thrash: crate::thrash_guard::ThrashGuard,
    brownout: crate::brownout::BrownoutSentinel,
    // v0.40 Vanguard Wave intelligence core
    vanguard: crate::regime_fsm::VanguardCore,
}

static BRAIN: OnceLock<Mutex<Brain>> = OnceLock::new();

fn brain() -> &'static Mutex<Brain> {
    BRAIN.get_or_init(|| {
        Mutex::new(Brain {
            path: None,
            last_save: 0,
            ladder: Ladder::new(),
            dir: Directory::new(),
            phantom: crate::phantom_split::PhantomSplit::new(),
            ghost: crate::ghost_tcp::DpiHopCalibrator::new(),
            mirage: crate::mirage_edge::MirageRegistry::new(),
            siphon: crate::siphon::SiphonStriper::new("s.peyvand.invalid"),
            dropbox: crate::dropbox::DropBoxRegistry::new(),
            cusum: crate::cusum::CusumDetector::new(),
            canary: crate::cusum::ShadowCanary::new(),
            world: crate::world_oracle::WorldOracle::new(),
            bandit: crate::bandit::ContextualBandit::new(),
            swarm: crate::swarm_iq::SwarmLedger::new(2),
            causality: crate::causality::CausalityProfiler::new(),
            arbitrator: crate::arbitrator::Arbitrator::new(),
            chrono: crate::chrono_hop::ChronoHopper::new(),
            spectral: crate::spectral_shape::SpectralShaper::new(),
            deadman: crate::deadman_mesh::DeadmanSwitch::new(),
            decoy: crate::decoy_replay::ActiveProbeGuard::new(),
            pulse: crate::covert_pulse::PulseEngine::new(),
            flight: crate::blackbox_flight::FlightRecorder::new(),
            burn: crate::burn_clock::BurnClock::new(),
            thrash: crate::thrash_guard::ThrashGuard::new(),
            brownout: crate::brownout::BrownoutSentinel::new(),
            vanguard: crate::regime_fsm::VanguardCore::new(),
        })
    })
}

fn with_brain<R>(f: impl FnOnce(&mut Brain) -> R) -> R {
    let mut g = brain().lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g)
}

pub fn compose(sections: &[(&str, String)]) -> String {
    let mut o = String::new();
    for (name, body) in sections {
        o.push_str("## ");
        o.push_str(name);
        o.push('\n');
        o.push_str(body);
        if !body.is_empty() && !body.ends_with('\n') {
            o.push('\n');
        }
    }
    o
}

pub fn split_sections(s: &str) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    let mut cur: Option<String> = None;
    for line in s.lines() {
        if let Some(name) = line.strip_prefix("## ") {
            let n = name.trim().to_string();
            out.entry(n.clone()).or_default();
            cur = Some(n);
        } else if let Some(c) = &cur {
            if let Some(body) = out.get_mut(c) {
                body.push_str(line);
                body.push('\n');
            }
        }
    }
    out
}

fn snapshot_text() -> String {
    let (lad, dir, ph, gh, mi, si, wo, ba, ar, ch, sp, dm, dc, fl) = with_brain(|b| {
        (
            b.ladder.to_text(),
            b.dir.to_text(),
            b.phantom.to_text(),
            b.ghost.to_text(),
            b.mirage.to_text(),
            b.siphon.to_text(),
            b.world.to_text(),
            b.bandit.to_text(),
            b.arbitrator.to_text(),
            b.chrono.to_text(),
            b.spectral.to_text(),
            b.deadman.to_text(),
            b.decoy.to_text(),
            b.flight.to_text(),
        )
    });
    let (bu, th, bo, vg, cu) = with_brain(|b| {
        (
            b.burn.to_text(),
            b.thrash.to_text(),
            b.brownout.to_text(),
            b.vanguard.to_text(),
            b.cusum.to_text(),
        )
    });
    compose(&[
        ("mayfly", mayfly::export_text()),
        ("cartographer", cartographer::export_text()),
        ("prism", fragpolicy::export_text()),
        ("ladder", lad),
        ("caravan", dir),
        ("phantom", ph),
        ("ghost", gh),
        ("mirage", mi),
        ("siphon", si),
        ("world", wo),
        ("bandit", ba),
        ("arbitrator", ar),
        ("chrono", ch),
        ("spectral", sp),
        ("deadman", dm),
        ("decoy", dc),
        ("flight", fl),
        ("burn", bu),
        ("thrash", th),
        ("brownout", bo),
        ("vanguard", vg),
        ("cusum", cu),
    ])
}

fn apply_text(text: &str) {
    let sec = split_sections(text);
    if let Some(t) = sec.get("mayfly") {
        mayfly::import_text(t);
    }
    if let Some(t) = sec.get("cartographer") {
        cartographer::import_text(t);
    }
    if let Some(t) = sec.get("prism") {
        fragpolicy::import_text(t);
    }
    with_brain(|b| {
        if let Some(t) = sec.get("ladder") {
            b.ladder = Ladder::from_text(t);
        }
        if let Some(t) = sec.get("caravan") {
            b.dir = Directory::from_text(t);
        }
        if let Some(t) = sec.get("phantom") {
            b.phantom = crate::phantom_split::PhantomSplit::from_text(t);
        }
        if let Some(t) = sec.get("ghost") {
            b.ghost = crate::ghost_tcp::DpiHopCalibrator::from_text(t);
        }
        if let Some(t) = sec.get("mirage") {
            b.mirage = crate::mirage_edge::MirageRegistry::from_text(t);
        }
        if let Some(t) = sec.get("siphon") {
            b.siphon = crate::siphon::SiphonStriper::from_text(t);
        }
        if let Some(t) = sec.get("world") {
            b.world = crate::world_oracle::WorldOracle::from_text(t);
        }
        if let Some(t) = sec.get("bandit") {
            b.bandit = crate::bandit::ContextualBandit::from_text(t);
        }
        if let Some(t) = sec.get("arbitrator") {
            b.arbitrator = crate::arbitrator::Arbitrator::from_text(t);
        }
        if let Some(t) = sec.get("chrono") {
            b.chrono = crate::chrono_hop::ChronoHopper::from_text(t);
        }
        if let Some(t) = sec.get("spectral") {
            b.spectral = crate::spectral_shape::SpectralShaper::from_text(t);
        }
        if let Some(t) = sec.get("deadman") {
            b.deadman = crate::deadman_mesh::DeadmanSwitch::from_text(t);
        }
        if let Some(t) = sec.get("decoy") {
            b.decoy = crate::decoy_replay::ActiveProbeGuard::from_text(t);
        }
        if let Some(t) = sec.get("flight") {
            b.flight = crate::blackbox_flight::FlightRecorder::from_text(t);
        }
        if let Some(t) = sec.get("burn") {
            b.burn = crate::burn_clock::BurnClock::from_text(t);
        }
        if let Some(t) = sec.get("thrash") {
            b.thrash = crate::thrash_guard::ThrashGuard::from_text(t);
        }
        if let Some(t) = sec.get("brownout") {
            b.brownout = crate::brownout::BrownoutSentinel::from_text(t);
        }
        if let Some(t) = sec.get("vanguard") {
            b.vanguard = crate::regime_fsm::VanguardCore::from_text(t);
        }
        if let Some(t) = sec.get("cusum") {
            b.cusum = crate::cusum::CusumDetector::from_text(t);
        }
    });
}

pub fn brain_path(state_path: &str) -> String {
    format!("{state_path}.brain")
}

pub fn init(state_path: Option<&str>) {
    let Some(sp) = state_path else { return };
    let p = brain_path(sp);
    with_brain(|b| b.path = Some(p.clone()));
    if let Ok(text) = std::fs::read_to_string(&p) {
        apply_text(&text);
    }
}

pub fn save_now() {
    let path = with_brain(|b| b.path.clone());
    if let Some(p) = path {
        let text = snapshot_text();
        let _ = crate::util::write_atomic(&p, text.as_bytes(), 0o600);
    }
}

fn current_regime() -> CensorRegime {
    match crate::censor::CensorMonitor::global().lock() {
        Ok(g) => g.confirmed_regime(),
        Err(e) => e.into_inner().confirmed_regime(),
    }
}

pub fn step_ladder(
    l: &mut Ladder,
    regime: CensorRegime,
    link_up: bool,
    now: u64,
) -> Option<String> {
    let inp = Input {
        regime,
        link_up,
        goodput_kbps: None,
        loss: 0.0,
    };
    l.observe(inp, now).map(|t| {
        format!(
            "service tier {} -> {} ({})",
            t.from.as_str(),
            t.to.as_str(),
            t.to.title_fa()
        )
    })
}

pub fn tick(now: u64, link_up: bool) -> Vec<String> {
    let regime = current_regime();
    let mut msgs = Vec::new();
    with_brain(|b| {
        if let Some(m) = step_ladder(&mut b.ladder, regime, link_up, now) {
            b.flight.record(now, "ladder", "tier_change", &m);
            msgs.push(m);
        }
        if let Some(slot) = b.chrono.tick(now) {
            b.flight.record(
                now,
                "chrono_hop",
                "epoch_rotate",
                &format!("ep={} port={} sni={}", slot.epoch, slot.port, slot.sni),
            );
        }
    });
    let due = with_brain(|b| {
        if b.path.is_some() && now.saturating_sub(b.last_save) >= SAVE_EVERY_SECS {
            b.last_save = now;
            true
        } else {
            false
        }
    });
    if due || !msgs.is_empty() {
        save_now();
    }
    msgs
}

pub fn tier() -> Tier {
    with_brain(|b| b.ladder.tier())
}

pub fn probe_tuple(addr: &str) -> (String, u16, String) {
    let proto = crate::autopilot::carrier_of(addr).to_string();
    let rest = addr.split("://").last().unwrap_or(addr);
    let auth = rest.split('/').next().unwrap_or(rest);
    let auth = auth.rsplit('@').next().unwrap_or(auth);
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(n) if n > 0 => (h, n),
            _ => (auth, 443),
        },
        None => (auth, 443),
    };
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let range = match host.parse::<IpAddr>() {
        Ok(ip) => cartographer::range_label(ip),
        Err(_) => host.to_ascii_lowercase(),
    };
    (proto, port, range)
}

pub fn observe_probe(addr: &str, ok: bool) {
    let (proto, port, range) = probe_tuple(addr);
    cartographer::observe_global(&proto, port, "-", &range, ok);
}

/// Local hour for time-of-day learning. Filtering schedules follow local
/// time, not UTC: with UTC blocks the "evening" arm in Tehran (UTC+3:30)
/// actually learned late afternoon. Offset from PEYVAND_TZ_OFFSET_MIN / system.
pub fn local_hour(now: u64) -> u8 {
    crate::autopilot::local_hour(now, crate::util::detect_tz_offset_min())
}

pub fn record_switch_outcome(
    carrier: &str,
    handshake_ok: bool,
    survival_ratio: f64,
    goodput_norm: f64,
    rst_killed: bool,
    now: u64,
) {
    let regime = current_regime();
    let hour_local = local_hour(now);
    with_brain(|b| {
        if b.world.intl_memory_frozen() || b.deadman.intl_memory_locked {
            b.flight.record(
                now,
                "bandit",
                "frozen_skip",
                &format!("carrier={carrier} intl memory locked during blackout"),
            );
            return;
        }
        let tier_code = match b.ladder.tier() {
            Tier::Full => 0,
            Tier::Slow => 1,
            Tier::Mailbag => 2,
        };
        let ctx = crate::bandit::ContextKey::new(regime, hour_local, tier_code);
        let out = crate::bandit::SurvivalOutcome {
            handshake_ok,
            survival_ratio,
            goodput_norm,
            rst_killed,
        };
        b.bandit.observe(ctx, carrier, out, now);
        b.flight.record(
            now,
            "bandit",
            if handshake_ok {
                "observe_ok"
            } else {
                "observe_fail"
            },
            &format!(
                "carrier={carrier} surv={survival_ratio:.2} gp={goodput_norm:.2} rst={rst_killed}"
            ),
        );
    });
}

pub fn emission_allow(now: u64) -> bool {
    with_brain(|b| {
        let mode = b.world.mode();
        b.arbitrator.emission.allow(mode, now)
    })
}

pub fn carrier_bonus(carrier: &str) -> i64 {
    let belief = cartographer::avg_score_for_proto(carrier)
        .filter(|s| s.is_finite())
        .map(|s| ((s.clamp(0.0, 1.0) - 0.5) * 600.0) as i64)
        .unwrap_or(0);
    // One lock acquisition and one clock read for all three adjustments:
    // candidate_quality() calls this once per candidate on every ranking.
    let now = crate::util::now_unix();
    let regime = current_regime();
    let hour = local_hour(now);
    let (bandit_adj, posture_adj, breaker_adj) = with_brain(|b| {
        let tier_code = match b.ladder.tier() {
            Tier::Full => 0,
            Tier::Slow => 1,
            Tier::Mailbag => 2,
        };
        let ctx = crate::bandit::ContextKey::new(regime, hour, tier_code);
        let ba = b.bandit.bonus_for_ctx_at(ctx, carrier, now);
        let mut pa = 0i64;
        if b.deadman.should_prefer_siphon() && carrier == "siphon" {
            pa += 240;
        } else if b.deadman.should_prefer_mirage() && (carrier == "masque" || carrier == "media") {
            pa += 200;
        }
        let active_carrier = b.arbitrator.active().carrier.as_str();
        if active_carrier != "auto" && active_carrier == carrier {
            pa += 120;
        }
        let breaker = b.thrash.rank_penalty(carrier, now);
        (ba, pa, breaker)
    });
    belief + ladder::carrier_bonus(tier(), carrier) + bandit_adj + posture_adj + breaker_adj
}

pub fn observe_zones(
    domestic: crate::world_oracle::ZoneState,
    allowlist_edge: crate::world_oracle::ZoneState,
    international: crate::world_oracle::ZoneState,
    now: u64,
) -> Option<(
    crate::world_oracle::WorldMode,
    crate::world_oracle::WorldMode,
)> {
    with_brain(|b| {
        let res = b
            .world
            .observe_zones(domestic, allowlist_edge, international, now);
        if let Some((prev, next)) = res {
            b.flight.record(
                now,
                "world",
                "mode_transition",
                &format!("{} -> {}", prev.as_str(), next.as_str()),
            );
        }
        res
    })
}

pub fn apex_tick(
    sample: crate::cusum::CusumSample,
    regime: CensorRegime,
    loss_pct: f64,
    now: u64,
) -> Option<String> {
    let msgs = omega_tick(sample, regime, loss_pct, true, now);
    msgs.into_iter().last()
}

/// Unified v0.38 Adaptive Omega tick wired directly into `autopilot::run`.
pub fn omega_tick(
    sample: crate::cusum::CusumSample,
    regime: CensorRegime,
    loss_pct: f64,
    link_up: bool,
    now: u64,
) -> Vec<String> {
    let mut alerts = Vec::new();
    let changed = with_brain(|b| {
        let mut shock_hit = false;
        if let Some(shock) = b.cusum.observe(sample, now) {
            shock_hit = true;
            let detail = format!(
                "metric={} sev={:.2} forget={:.2}",
                shock.metric.as_str(),
                shock.severity,
                shock.fast_forget_factor
            );
            b.flight.record(now, "cusum", "regime_shock", &detail);
            alerts.push(format!("cusum shock: {detail}"));
            if !b.world.intl_memory_frozen() && !b.deadman.intl_memory_locked {
                b.bandit.fast_forget_all(shock.fast_forget_factor);
            }
        }

        let swarm_blackout =
            b.swarm.consensus_regime(now) == Some(CensorRegime::InternationalBlackout);
        let reentry_pct = b.world.sentinel.reentry_concurrency_pct(now);
        if let Some(dm_msg) =
            b.deadman
                .evaluate(b.world.mode(), link_up, swarm_blackout, reentry_pct, now)
        {
            b.flight.record(now, "deadman", "posture_change", &dm_msg);
            alerts.push(dm_msg);
        }

        let reaped = b.flight.watchdog.reap_zombies(now, 300);
        if !reaped.is_empty() {
            b.flight.record(
                now,
                "watchdog",
                "reap_zombies",
                &format!("cleaned {} stale half-open session(s)", reaped.len()),
            );
        }

        if let Some(verdict) =
            b.arbitrator
                .verify_or_rollback(sample.goodput_kbps, sample.rst_per_min, now)
        {
            b.flight
                .record(now, "arbitrator", "trial_verdict", &verdict);
            alerts.push(format!("arbitrator: {verdict}"));
            return true;
        }

        let (cause, fix) = b.causality.diagnose(now);
        let ev = crate::arbitrator::EvidenceBundle {
            regime,
            world: b.world.mode(),
            cause,
            fix,
            cusum_shock: shock_hit,
            goodput_kbps: sample.goodput_kbps,
            loss_pct,
            rst_per_min: sample.rst_per_min,
        };
        if let Some(pb) = b.arbitrator.arbitrate(&ev, now) {
            let msg = format!("omega->{pb}");
            b.flight.record(
                now,
                "arbitrator",
                "switch_playbook",
                &format!("pb={pb} cause={} fix={}", cause.as_str(), fix.as_str()),
            );
            alerts.push(msg);
            return true;
        }
        !alerts.is_empty()
    });
    if changed {
        save_now();
    }
    alerts
}

// ---------------------------------------------------------------------------------------------
// v0.39 Sentinel Wave: Burn-Clock, Thrash-Guard and Brownout Sentinel entry points for the autopilot.
// Learning (never the read-only ranking nudges) is skipped while the blackout memory lock is on:
// a session that ends because the whole network went dark says nothing about the endpoint.
// ---------------------------------------------------------------------------------------------

fn learning_frozen(b: &Brain) -> bool {
    b.world.intl_memory_frozen() || b.deadman.intl_memory_locked
}

/// A session on `addr` started working: start its Burn-Clock.
pub fn burn_start(addr: &str, now: u64) {
    let (_, _, range) = probe_tuple(addr);
    with_brain(|b| {
        if learning_frozen(b) {
            return;
        }
        b.burn.session_started(&range, now);
    });
}

/// The session on `addr` ended at `at`. `burned` = the path was cut by the network (not by us);
/// during a blackout it is recorded as a plain (censored) end. Returns the lifetime in seconds.
pub fn burn_end(addr: &str, at: u64, burned: bool) -> Option<u64> {
    let (_, _, range) = probe_tuple(addr);
    with_brain(|b| {
        let burned = burned && !learning_frozen(b);
        let cause = if burned {
            crate::burn_clock::EndCause::Burned
        } else {
            crate::burn_clock::EndCause::Graceful
        };
        let life = b.burn.session_ended(&range, at, cause);
        if let Some(l) = life {
            b.flight.record(
                at,
                "burn_clock",
                if burned { "burned" } else { "ended" },
                &format!("range={range} lived={l}s"),
            );
        }
        life
    })
}

/// Autopilot ranking nudge (`<= 0`) for an endpoint whose range tends to get burned.
pub fn burn_bonus(addr: &str, now: u64) -> i64 {
    let (_, _, range) = probe_tuple(addr);
    with_brain(|b| b.burn.rank_bonus(&range, now))
}

/// True when the running session on `addr` is old enough that moving on early is wiser.
pub fn burn_should_rotate(addr: &str, now: u64) -> bool {
    let (_, _, range) = probe_tuple(addr);
    with_brain(|b| b.burn.should_rotate(&range, now))
}

/// A use of `carrier` failed (Thrash-Guard). Returns a message when its breaker opens.
pub fn thrash_failure(carrier: &str, now: u64) -> Option<String> {
    with_brain(|b| {
        if learning_frozen(b) {
            return None;
        }
        let r = u32::from_be_bytes(crate::util::rand_bytes::<4>());
        let msg = b.thrash.record_failure(carrier, now, r);
        if let Some(m) = &msg {
            b.flight.record(now, "thrash_guard", "breaker_open", m);
        }
        msg
    })
}

/// A use of `carrier` worked (Thrash-Guard). Returns a message when its breaker closes.
pub fn thrash_success(carrier: &str, now: u64) -> Option<String> {
    with_brain(|b| {
        let msg = b.thrash.record_success(carrier);
        if let Some(m) = &msg {
            b.flight.record(now, "thrash_guard", "breaker_closed", m);
        }
        msg
    })
}

/// Remember that the autopilot switched carrier at `now`.
pub fn thrash_note_switch(now: u64) {
    with_brain(|b| b.thrash.note_switch(now));
}

/// May the autopilot make a *voluntary* switch now (hourly budget and dwell time)?
pub fn thrash_switch_ok(now: u64, min_dwell_secs: u64) -> bool {
    with_brain(|b| b.thrash.switch_budget_ok(now) && b.thrash.dwell_ok(now, min_dwell_secs))
}

/// Hourly switch budget only (no dwell). A confirmed catastrophic quality
/// drop uses this plus its own short cooldown instead of the 10-minute
/// voluntary dwell: staying on a collapsed path for the dwell is exactly
/// the failure the fast switch exists to avoid, while the hourly budget
/// still caps flapping.
pub fn thrash_budget_ok(now: u64) -> bool {
    with_brain(|b| b.thrash.switch_budget_ok(now))
}

/// Feed one tick of link telemetry to the Brownout Sentinel; returns a message on a state change.
pub fn brownout_observe(t: crate::brownout::Tick, now: u64) -> Option<String> {
    with_brain(|b| {
        let msg = b.brownout.observe(&t, now);
        if let Some(m) = &msg {
            b.flight.record(now, "brownout", "transition", m);
        }
        msg
    })
}

/// Seconds the tunnel has been `Strangled` (0 when it is not).
pub fn brownout_strangled_secs(now: u64) -> u64 {
    with_brain(|b| b.brownout.strangled_secs(now))
}

pub fn with_burn<R>(f: impl FnOnce(&mut crate::burn_clock::BurnClock) -> R) -> R {
    with_brain(|b| f(&mut b.burn))
}

pub fn with_thrash<R>(f: impl FnOnce(&mut crate::thrash_guard::ThrashGuard) -> R) -> R {
    with_brain(|b| f(&mut b.thrash))
}

pub fn with_brownout<R>(f: impl FnOnce(&mut crate::brownout::BrownoutSentinel) -> R) -> R {
    with_brain(|b| f(&mut b.brownout))
}

// ---------- v0.40 Vanguard Wave (Regime FSM + 6D Contextual Learner) ----------

pub fn vanguard_tick(snap: &crate::regime_fsm::TelemetrySnapshot, now: u64) -> Option<String> {
    let msg = with_brain(|b| {
        let m = b.vanguard.observe_tick(snap, now);
        if let Some(ref s) = m {
            b.flight.record(now, "vanguard", "regime_shift", s);
        }
        m
    });
    if msg.is_some() {
        save_now();
    }
    msg
}

pub fn vanguard_outcome(
    carrier: &str,
    snap: &crate::regime_fsm::TelemetrySnapshot,
    reward: f64,
    now: u64,
) {
    with_brain(|b| {
        if !learning_frozen(b) {
            b.vanguard.observe_outcome(carrier, snap, reward, now);
        }
    });
    // Outcomes can arrive in bursts; rewriting the whole brain file on every
    // one is wasteful flash wear. The periodic tick save covers the rest.
    let due = with_brain(|b| {
        if b.path.is_some() && now.saturating_sub(b.last_save) >= 60 {
            b.last_save = now;
            true
        } else {
            false
        }
    });
    if due {
        save_now();
    }
}

pub fn vanguard_bonus(carrier: &str) -> i64 {
    with_brain(|b| b.vanguard.carrier_bonus(carrier))
}

pub fn with_vanguard<R>(f: impl FnOnce(&mut crate::regime_fsm::VanguardCore) -> R) -> R {
    with_brain(|b| f(&mut b.vanguard))
}

pub fn with_siphon<R>(f: impl FnOnce(&mut crate::siphon::SiphonStriper) -> R) -> R {
    with_brain(|b| f(&mut b.siphon))
}

pub fn with_ghost<R>(f: impl FnOnce(&mut crate::ghost_tcp::DpiHopCalibrator) -> R) -> R {
    with_brain(|b| f(&mut b.ghost))
}

pub fn with_mirage<R>(f: impl FnOnce(&mut crate::mirage_edge::MirageRegistry) -> R) -> R {
    with_brain(|b| f(&mut b.mirage))
}

pub fn with_phantom<R>(f: impl FnOnce(&mut crate::phantom_split::PhantomSplit) -> R) -> R {
    with_brain(|b| f(&mut b.phantom))
}

pub fn with_swarm<R>(f: impl FnOnce(&mut crate::swarm_iq::SwarmLedger) -> R) -> R {
    with_brain(|b| f(&mut b.swarm))
}

pub fn with_causality<R>(f: impl FnOnce(&mut crate::causality::CausalityProfiler) -> R) -> R {
    with_brain(|b| f(&mut b.causality))
}

pub fn with_dropbox<R>(f: impl FnOnce(&mut crate::dropbox::DropBoxRegistry) -> R) -> R {
    with_brain(|b| f(&mut b.dropbox))
}

pub fn with_arbitrator<R>(f: impl FnOnce(&mut crate::arbitrator::Arbitrator) -> R) -> R {
    with_brain(|b| f(&mut b.arbitrator))
}

pub fn with_world<R>(f: impl FnOnce(&mut crate::world_oracle::WorldOracle) -> R) -> R {
    with_brain(|b| f(&mut b.world))
}

pub fn with_chrono<R>(f: impl FnOnce(&mut crate::chrono_hop::ChronoHopper) -> R) -> R {
    with_brain(|b| f(&mut b.chrono))
}

pub fn with_spectral<R>(f: impl FnOnce(&mut crate::spectral_shape::SpectralShaper) -> R) -> R {
    with_brain(|b| f(&mut b.spectral))
}

pub fn with_deadman<R>(f: impl FnOnce(&mut crate::deadman_mesh::DeadmanSwitch) -> R) -> R {
    with_brain(|b| f(&mut b.deadman))
}

pub fn with_decoy<R>(f: impl FnOnce(&mut crate::decoy_replay::ActiveProbeGuard) -> R) -> R {
    with_brain(|b| f(&mut b.decoy))
}

pub fn with_pulse<R>(f: impl FnOnce(&mut crate::covert_pulse::PulseEngine) -> R) -> R {
    with_brain(|b| f(&mut b.pulse))
}

pub fn with_flight<R>(f: impl FnOnce(&mut crate::blackbox_flight::FlightRecorder) -> R) -> R {
    with_brain(|b| f(&mut b.flight))
}

pub fn with_canary<R>(f: impl FnOnce(&mut crate::cusum::ShadowCanary) -> R) -> R {
    with_brain(|b| f(&mut b.canary))
}

pub fn with_directory<R>(f: impl FnOnce(&mut Directory) -> R) -> R {
    with_brain(|b| f(&mut b.dir))
}

fn render(sec: &HashMap<String, String>, now: u64) -> String {
    let mut o = String::from("adaptive core (brain):\n");
    if let Some(t) = sec.get("mayfly") {
        let m = mayfly::Mayfly::from_text(t);
        let (a, b) = m.limits();
        o.push_str(&format!(
            "  mayfly: rotate carriers after {}s / {} MiB ({} flow deaths learned)\n",
            a,
            b / (1024 * 1024),
            m.death_count()
        ));
    }
    if let Some(t) = sec.get("ladder") {
        let l = Ladder::from_text(t);
        o.push_str(&format!(
            "  ladder: tier {} since {} ({})\n",
            l.tier().as_str(),
            l.since(),
            l.tier().title_fa()
        ));
    }
    if let Some(t) = sec.get("prism") {
        let s = fragpolicy::FragPolicy::from_text(t).summary();
        for line in s.lines() {
            o.push_str("  ");
            o.push_str(line);
            o.push('\n');
        }
    }
    if let Some(t) = sec.get("cartographer") {
        let s = cartographer::Cartographer::from_text(t).report(now);
        for line in s.lines() {
            o.push_str("  ");
            o.push_str(line);
            o.push('\n');
        }
    }
    if let Some(t) = sec.get("caravan") {
        let d = Directory::from_text(t);
        if !d.is_empty() {
            for line in d.status(now).lines() {
                o.push_str("  ");
                o.push_str(line);
                o.push('\n');
            }
        }
    }
    if let Some(t) = sec.get("world") {
        let w = crate::world_oracle::WorldOracle::from_text(t);
        o.push_str(&format!("  {}\n", w.status(now)));
    }
    if let Some(t) = sec.get("deadman") {
        let dm = crate::deadman_mesh::DeadmanSwitch::from_text(t);
        o.push_str(&format!("  {}\n", dm.status()));
    }
    if let Some(t) = sec.get("arbitrator") {
        let ar = crate::arbitrator::Arbitrator::from_text(t);
        o.push_str(&format!(
            "  {}\n",
            ar.status(crate::world_oracle::WorldMode::InternationalDirect, now)
        ));
    }
    if let Some(t) = sec.get("chrono") {
        let ch = crate::chrono_hop::ChronoHopper::from_text(t);
        o.push_str(&format!("  {}\n", ch.status(now)));
    }
    if let Some(t) = sec.get("spectral") {
        let sp = crate::spectral_shape::SpectralShaper::from_text(t);
        o.push_str(&format!("  {}\n", sp.status()));
    }
    if let Some(t) = sec.get("mirage") {
        let mi = crate::mirage_edge::MirageRegistry::from_text(t);
        o.push_str(&format!("  {}\n", mi.status()));
    }
    if let Some(t) = sec.get("flight") {
        let fl = crate::blackbox_flight::FlightRecorder::from_text(t);
        o.push_str(&format!("  {}\n", fl.status()));
    }
    if let Some(t) = sec.get("burn") {
        let bc = crate::burn_clock::BurnClock::from_text(t);
        if !bc.is_empty() {
            o.push_str(&format!("  {}\n", bc.status()));
            o.push_str(&bc.report(now));
        }
    }
    if let Some(t) = sec.get("thrash") {
        let tg = crate::thrash_guard::ThrashGuard::from_text(t);
        o.push_str(&format!("  {}\n", tg.status(now)));
    }
    if let Some(t) = sec.get("brownout") {
        let bo = crate::brownout::BrownoutSentinel::from_text(t);
        o.push_str(&format!("  {}\n", bo.status(now)));
    }
    if let Some(t) = sec.get("vanguard") {
        let vg = crate::regime_fsm::VanguardCore::from_text(t);
        o.push_str(&format!("  {}\n", vg.status()));
    }
    o
}

pub fn status_text() -> String {
    render(&split_sections(&snapshot_text()), crate::util::now_unix())
}

pub fn status_from_file(state_path: &str) -> String {
    match std::fs::read_to_string(brain_path(state_path)) {
        Ok(text) => render(&split_sections(&text), crate::util::now_unix()),
        Err(_) => String::new(),
    }
}

pub fn omega_status_text(state_path: Option<&str>) -> String {
    apex_status_text(state_path)
}

pub fn apex_status_text(state_path: Option<&str>) -> String {
    if let Some(sp) = state_path {
        init(Some(sp));
    }
    let now = crate::util::now_unix();
    let mut o = String::from(
        "=== Peyvand v0.41.0 Mirage Wave + Vanguard + Sentinel + Adaptive Omega ===\n",
    );
    if let Some(sp) = state_path {
        let saved = status_from_file(sp);
        if !saved.is_empty() {
            o.push_str(&saved);
        }
    }
    with_brain(|b| {
        o.push_str(&format!("  {}\n", b.world.status(now)));
        o.push_str(&format!("  {}\n", b.deadman.status()));
        o.push_str(&format!("  {}\n", b.arbitrator.status(b.world.mode(), now)));
        o.push_str(&format!("  {}\n", b.cusum.status()));
        o.push_str(&format!("  {}\n", b.causality.status(now)));
        o.push_str(&format!("  {}\n", b.bandit.status()));
        o.push_str(&format!("  {}\n", b.swarm.status(now)));
        o.push_str(&format!("  {}\n", b.chrono.status(now)));
        o.push_str(&format!("  {}\n", b.spectral.status()));
        o.push_str(&format!("  {}\n", b.phantom.status()));
        o.push_str(&format!("  {}\n", b.ghost.status().trim_end()));
        o.push_str(&format!("  {}\n", b.mirage.status()));
        o.push_str(&format!(
            "  {}\n",
            b.siphon.status(now.saturating_mul(1000))
        ));
        o.push_str(&format!("  {}\n", b.decoy.status(now)));
        o.push_str(&format!("  {}\n", b.pulse.status()));
        o.push_str(&format!("  {}\n", b.dropbox.status()));
        o.push_str(&format!("  {}\n", b.burn.status()));
        o.push_str(&format!("  {}\n", b.thrash.status(now)));
        o.push_str(&format!("  {}\n", b.brownout.status(now)));
        o.push_str(&format!("  {}\n", b.vanguard.status()));
        o.push_str(&format!("  {}\n", b.flight.status()));
    });
    o
}

pub fn flight_report_text(state_path: Option<&str>, limit: usize) -> String {
    if let Some(sp) = state_path {
        init(Some(sp));
    }
    with_brain(|b| b.flight.report(limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_roundtrip_including_empty_and_unterminated_bodies() {
        let text = compose(&[
            ("a", "x|1\ny|2\n".to_string()),
            ("b", String::new()),
            ("c", "z".to_string()),
        ]);
        let s = split_sections(&text);
        assert_eq!(s.get("a").map(|v| v.as_str()), Some("x|1\ny|2\n"));
        assert_eq!(s.get("b").map(|v| v.as_str()), Some(""));
        assert_eq!(s.get("c").map(|v| v.as_str()), Some("z\n"));
        let junk = split_sections("stray\n## k\nv\n");
        assert_eq!(junk.len(), 1);
    }

    #[test]
    fn probe_tuple_understands_common_exit_forms() {
        assert_eq!(
            probe_tuple("sbsx://203.0.113.9:443"),
            ("sbsx".to_string(), 443, "203.0.0.0/16".to_string())
        );
        assert_eq!(
            probe_tuple("wss://Edge.Example.com:8443/path?x=1"),
            ("wss".to_string(), 8443, "edge.example.com".to_string())
        );
        assert_eq!(
            probe_tuple("198.51.100.7:4433"),
            ("tcp".to_string(), 4433, "198.51.0.0/16".to_string())
        );
        assert_eq!(
            probe_tuple("udp://user@host.example"),
            ("udp".to_string(), 443, "host.example".to_string())
        );
        let (p, port, range) = probe_tuple("tcp://[2001:db8::1]:443");
        assert_eq!((p.as_str(), port), ("tcp", 443));
        assert_eq!(range, "2001_db8_/32");
    }

    #[test]
    fn ladder_step_reports_only_changes() {
        let mut l = Ladder::new();
        assert!(step_ladder(&mut l, CensorRegime::Clean, true, 0).is_none());
        assert!(step_ladder(&mut l, CensorRegime::InternationalBlackout, true, 10).is_none());
        let msg = step_ladder(
            &mut l,
            CensorRegime::InternationalBlackout,
            true,
            10 + ladder::DEMOTE_TO_SLOW_SECS,
        );
        assert!(msg.expect("tier change").contains("full -> slow"));
        assert!(step_ladder(&mut l, CensorRegime::InternationalBlackout, true, 200).is_none());
    }

    #[test]
    fn bonus_is_zero_when_nothing_is_learned() {
        assert_eq!(cartographer::avg_score_for_proto("never-seen-proto"), None);
        assert_eq!(ladder::carrier_bonus(Tier::Full, "never-seen-proto"), 0);
    }

    #[test]
    fn render_mentions_each_learner_present_in_the_file() {
        let text = compose(&[
            ("mayfly", mayfly::Mayfly::new().to_text()),
            ("ladder", Ladder::new().to_text()),
            ("prism", fragpolicy::FragPolicy::new().to_text()),
            ("cartographer", cartographer::Cartographer::new().to_text()),
        ]);
        let r = render(&split_sections(&text), 1000);
        assert!(r.contains("mayfly"));
        assert!(r.contains("ladder: tier full"));
        assert!(r.contains("prism"));
        assert!(r.contains("cartographer"));
        assert!(!r.contains("caravan"));
    }

    #[test]
    fn omega_status_and_flight_report_include_v38_subsystems() {
        let st = omega_status_text(None);
        assert!(st.contains("v0.41.0 Mirage Wave"));
        assert!(st.contains("vanguard:"));
        assert!(st.contains("chrono_hop:"));
        assert!(st.contains("spectral:"));
        assert!(st.contains("deadman:"));
        assert!(st.contains("mirage_edge:"));
        assert!(st.contains("decoy_guard:"));
        assert!(st.contains("covert_pulse:"));
        assert!(st.contains("flight:"));
        assert!(st.contains("burn_clock:"));
        assert!(st.contains("thrash_guard:"));
        assert!(st.contains("brownout:"));
    }
}
