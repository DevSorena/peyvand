//! Epoch-aware replay cache for the keyed UDP carriers (SHABNAM, SARAB).
//!
//! The previous per-carrier cache was a flat `HashSet` that was `clear()`ed when it reached 16 384
//! entries. Entries are only inserted after the MAC verifies, so an attacker cannot fill it with
//! forgeries — but a *busy legitimate flow* fills it by itself (16 k packets ≈ 16 MB), and the
//! moment it was cleared every previously-seen packet of the still-valid ±1-epoch window became
//! replayable. For SHABNAM that mattered: the receiver adopts the source address of the last
//! authenticated frame as the reply target, so a censor that captured traffic and replayed it
//! (with a spoofed source) right after a clear could steer the downlink at a victim address.
//!
//! This guard instead keys nonces by the epoch whose key authenticated them and prunes whole
//! epochs only once they fall outside the ±1 acceptance window — i.e. exactly when a replay of
//! them would fail the MAC anyway. The per-epoch cap is a memory bound: past it new nonces are not
//! recorded (fail-open for that epoch only), which at 0.5 M packets per epoch is far above what a
//! UDP covert carrier is expected to move, and unlike the old `clear()` never forgets the nonces
//! it already holds.

use std::collections::{BTreeMap, HashSet};

pub struct EpochReplayGuard {
    gens: BTreeMap<u64, HashSet<[u8; 8]>>,
    cap_per_epoch: usize,
}

impl EpochReplayGuard {
    pub fn new(cap_per_epoch: usize) -> Self {
        Self {
            gens: BTreeMap::new(),
            cap_per_epoch: cap_per_epoch.max(16),
        }
    }

    /// True if this nonce was already accepted under any retained epoch.
    pub fn contains(&self, nonce: &[u8; 8]) -> bool {
        self.gens.values().any(|s| s.contains(nonce))
    }

    /// Records `nonce` as authenticated under `key_epoch`. `cur_epoch` is the receiver's current
    /// epoch (drives pruning). Returns `false` only when the per-epoch memory cap was hit and the
    /// nonce could not be recorded.
    pub fn insert(&mut self, cur_epoch: u64, key_epoch: u64, nonce: [u8; 8]) -> bool {
        // A packet authenticated under epoch E is only acceptable while |cur - E| <= 1, so
        // anything older than cur-2 can never verify again and is safe to drop.
        let floor = cur_epoch.saturating_sub(2);
        let stale: Vec<u64> = self.gens.range(..floor).map(|(&e, _)| e).collect();
        for e in stale {
            self.gens.remove(&e);
        }
        let set = self.gens.entry(key_epoch).or_default();
        if set.len() >= self.cap_per_epoch {
            return false;
        }
        set.insert(nonce);
        true
    }

    pub fn len(&self) -> usize {
        self.gens.values().map(|s| s.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.gens.values().all(|s| s.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_nonces_across_what_used_to_be_a_clear() {
        let mut g = EpochReplayGuard::new(64);
        for i in 0..64u64 {
            assert!(g.insert(100, 100, i.to_be_bytes()));
        }
        // Cap hit: the old implementation would `clear()` here and forget all 64. This one keeps
        // them, so every earlier nonce is still rejected as a replay.
        assert!(!g.insert(100, 100, 999u64.to_be_bytes()));
        for i in 0..64u64 {
            assert!(
                g.contains(&i.to_be_bytes()),
                "nonce {i} must still be remembered"
            );
        }
    }

    #[test]
    fn prunes_only_epochs_outside_the_acceptance_window() {
        let mut g = EpochReplayGuard::new(64);
        g.insert(100, 100, [1; 8]);
        g.insert(101, 101, [2; 8]);
        g.insert(102, 102, [3; 8]);
        assert!(g.contains(&[1; 8]), "epoch cur-2 is still inside retention");
        g.insert(103, 103, [4; 8]);
        assert!(
            !g.contains(&[1; 8]),
            "epoch cur-3 can no longer verify, so it is dropped"
        );
        assert!(g.contains(&[2; 8]) && g.contains(&[3; 8]) && g.contains(&[4; 8]));
        assert_eq!(g.len(), 3);
    }

    #[test]
    fn duplicate_insert_is_idempotent_and_clock_going_backwards_is_safe() {
        let mut g = EpochReplayGuard::new(64);
        assert!(g.insert(5, 5, [9; 8]));
        assert!(g.insert(5, 5, [9; 8]));
        assert_eq!(g.len(), 1);
        // cur_epoch < key_epoch (peer clock ahead) and tiny epochs must not underflow.
        assert!(g.insert(0, 1, [7; 8]));
        assert!(g.contains(&[7; 8]));
        assert!(!g.is_empty());
    }
}
