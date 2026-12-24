//! Stealth idle (design idea #6).
//!
//! A tunnel that keeps pooled links and keepalives open all day has the shape of "a permanent
//! connection", which is itself a classifier feature. With `PEYVAND_STEALTH_IDLE=on` the entry
//! closes its idle pooled links once no user traffic has been seen for
//! `PEYVAND_STEALTH_IDLE_TIMEOUT_SECS` (default 180, min 30), stops refilling the pool, and
//! reconnects on the next SOCKS request after a short random delay (0-300 ms, like a freshly
//! opened browser tab) while the pool refills.
//!
//! Trade-off: the first request after an idle period pays one handshake.
//! Scope: applies to both the link pool AND multiplexed carriers (`--mux`). Idle mux carriers
//! are closed safely only once they have zero active, pending, or resumable streams, and are
//! lazily rebuilt on the next request.

use crate::stats;
use crate::util::rand_range;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

fn epoch() -> Instant {
    static E: OnceLock<Instant> = OnceLock::new();
    *E.get_or_init(Instant::now)
}

fn now_ms() -> u64 {
    epoch().elapsed().as_millis().min(u64::MAX as u128) as u64
}

static LAST_ACTIVITY_MS: AtomicU64 = AtomicU64::new(0);

fn notifier() -> &'static Notify {
    static N: OnceLock<Notify> = OnceLock::new();
    N.get_or_init(Notify::new)
}

pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        matches!(
            std::env::var("PEYVAND_STEALTH_IDLE")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "on" | "true" | "yes"
        )
    })
}

pub fn idle_timeout() -> Duration {
    static T: OnceLock<u64> = OnceLock::new();
    Duration::from_secs(*T.get_or_init(|| {
        std::env::var("PEYVAND_STEALTH_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(180)
            .clamp(30, 3600)
    }))
}

/// Pure rule: idle when nothing happened for at least `timeout_ms`.
pub fn idle_rule(now_ms: u64, last_ms: u64, timeout_ms: u64) -> bool {
    now_ms.saturating_sub(last_ms) >= timeout_ms
}

/// Pure rule for `--mux` stealth idle: a carrier may be closed only when stealth idle is active
/// and zero active, pending, or resumable streams are riding on it.
pub fn should_drain_mux(
    stealth_idle: bool,
    active_streams: usize,
    pending_handshakes: usize,
    resumable_owners: usize,
) -> bool {
    stealth_idle && active_streams == 0 && pending_handshakes == 0 && resumable_owners == 0
}

/// Marks "now" as the last activity (call once at start-up).
pub fn init() {
    LAST_ACTIVITY_MS.store(now_ms(), Relaxed);
}

/// True when stealth idle is on, no stream is open and no request arrived for the idle timeout.
pub fn is_idle() -> bool {
    enabled()
        && stats::STREAMS_ACTIVE.load(Relaxed) <= 0
        && idle_rule(
            now_ms(),
            LAST_ACTIVITY_MS.load(Relaxed),
            idle_timeout().as_millis() as u64,
        )
}

/// Records user activity. Returns `true` when the tunnel had been idle (the caller should then
/// add [`reconnect_delay`] before using the pool) and wakes the sleeping dialers.
pub fn note_activity() -> bool {
    let was_idle = is_idle();
    LAST_ACTIVITY_MS.store(now_ms(), Relaxed);
    if was_idle {
        notifier().notify_waiters();
    }
    was_idle
}

/// Short random pause that makes the first connection after idle look like a fresh tab.
pub async fn reconnect_delay() {
    tokio::time::sleep(Duration::from_millis(rand_range(0, 300) as u64)).await;
}

/// Sleeps up to `max`, returning early when activity resumes after an idle period.
pub async fn wait_active(max: Duration) {
    tokio::select! {
        _ = tokio::time::sleep(max) => {}
        _ = notifier().notified() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_rule_boundaries() {
        assert!(!idle_rule(1_000, 0, 180_000));
        assert!(idle_rule(180_000, 0, 180_000));
        assert!(idle_rule(500_000, 100_000, 180_000));
        // clock never goes backwards, but a stale `last` newer than `now` must not underflow
        assert!(!idle_rule(10, 20, 30_000));
    }

    #[test]
    fn disabled_by_default_means_never_idle() {
        // the test environment does not set PEYVAND_STEALTH_IDLE
        if !enabled() {
            assert!(!is_idle());
            assert!(!note_activity());
        }
    }

    #[test]
    fn mux_stealth_drain_requires_completely_empty_carrier() {
        assert!(should_drain_mux(true, 0, 0, 0));
        assert!(!should_drain_mux(false, 0, 0, 0));
        assert!(!should_drain_mux(true, 1, 0, 0));
        assert!(!should_drain_mux(true, 0, 1, 0));
        assert!(!should_drain_mux(true, 0, 0, 1));
    }
}
