//! Ladder (نردبان): when streams are the wrong service, change the service, not just the carrier.
//!
//! `censor.rs` already recognises `InternationalBlackout`, but the only reaction is a different
//! SBS-X profile: the product is still "a TCP-like stream tunnel". In a real blackout, or behind a
//! jammed satellite hop, that model is what fails; what still works is small, patient exchange.
//! The Ladder walks the user's service down and up in three tiers:
//!
//!   * `Full`    - the normal multiplexed stream tunnel;
//!   * `Slow`    - request/response only (chat, small fetches, bootstrap, bots): no long-lived
//!                 streams, small requests, bulk traffic refused;
//!   * `Mailbag` - store-and-forward bundles (see `mailbag`): messages only, carried by whatever
//!                 medium is available (the same tunnel later, a USB stick, QR codes, Bluetooth).
//!
//! Hysteresis keeps it from flapping: demotion needs the bad condition to *persist* (60 s for
//! Slow, 300 s for Mailbag), promotion needs the good condition to persist (30 s, 120 s) and moves
//! one step at a time, except that an outright blackout may drop straight to Mailbag.
//!
//! Pure logic: callers pass the censor regime and a few link numbers plus the unix time.

use crate::censor::CensorRegime;

pub const DEMOTE_TO_SLOW_SECS: u64 = 60;
pub const DEMOTE_TO_MAILBAG_SECS: u64 = 300;
pub const PROMOTE_TO_SLOW_SECS: u64 = 30;
pub const PROMOTE_TO_FULL_SECS: u64 = 120;
/// Below this goodput a stream tunnel is not useful.
pub const SLOW_BELOW_KBPS: u32 = 8;
/// Goodput needed before going back up to the full tunnel.
pub const FULL_ABOVE_KBPS: u32 = 64;
pub const SLOW_ABOVE_LOSS: f64 = 0.6;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    Full = 0,
    Slow = 1,
    Mailbag = 2,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Full => "full",
            Tier::Slow => "slow",
            Tier::Mailbag => "mailbag",
        }
    }

    pub fn title_fa(self) -> &'static str {
        match self {
            Tier::Full => "تونل کامل",
            Tier::Slow => "خط کند (درخواست/پاسخ)",
            Tier::Mailbag => "کیف‌پست (ذخیره و ارسال)",
        }
    }

    pub fn parse(s: &str) -> Option<Tier> {
        match s.trim() {
            "full" => Some(Tier::Full),
            "slow" => Some(Tier::Slow),
            "mailbag" => Some(Tier::Mailbag),
            _ => None,
        }
    }

    fn level(self) -> u8 {
        self as u8
    }
}

/// What the service may do in a tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Long-lived multiplexed streams allowed.
    pub streams: bool,
    /// Largest single request/bundle the tier should carry, in bytes (0 = unlimited).
    pub max_request_bytes: usize,
    pub interactive: bool,
    pub normal: bool,
    pub bulk: bool,
}

pub fn policy(t: Tier) -> Policy {
    match t {
        Tier::Full => Policy {
            streams: true,
            max_request_bytes: 0,
            interactive: true,
            normal: true,
            bulk: true,
        },
        Tier::Slow => Policy {
            streams: false,
            max_request_bytes: 16 * 1024,
            interactive: true,
            normal: true,
            bulk: false,
        },
        Tier::Mailbag => Policy {
            streams: false,
            max_request_bytes: 256 * 1024,
            interactive: true,
            normal: false,
            bulk: false,
        },
    }
}

/// Carriers that tolerate loss and low rate best, in order; empty = no preference (Full).
pub fn preferred_carriers(t: Tier) -> &'static [&'static str] {
    match t {
        Tier::Full => &[],
        Tier::Slow | Tier::Mailbag => &["fnt", "sbsx", "udp"],
    }
}

/// Autopilot score bonus for `carrier` while in tier `t` (0 in Full).
pub fn carrier_bonus(t: Tier, carrier: &str) -> i64 {
    match preferred_carriers(t).iter().position(|c| *c == carrier) {
        Some(0) => 900,
        Some(1) => 600,
        Some(_) => 300,
        None => 0,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Input {
    pub regime: CensorRegime,
    /// Some carrier is connected.
    pub link_up: bool,
    pub goodput_kbps: Option<u32>,
    pub loss: f64,
}

/// 0 = healthy, 1 = degraded (streams not worth it), 2 = nothing connects.
fn pressure(i: &Input) -> u8 {
    if !i.link_up {
        return 2;
    }
    let low_goodput = i.goodput_kbps.map_or(false, |g| g < SLOW_BELOW_KBPS);
    if i.regime == CensorRegime::InternationalBlackout || i.loss >= SLOW_ABOVE_LOSS || low_goodput {
        return 1;
    }
    0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    pub from: Tier,
    pub to: Tier,
}

#[derive(Clone, Debug)]
pub struct Ladder {
    tier: Tier,
    since: u64,
    cand: Option<(Tier, u64)>,
}

impl Default for Ladder {
    fn default() -> Self {
        Ladder::new()
    }
}

impl Ladder {
    pub fn new() -> Ladder {
        Ladder {
            tier: Tier::Full,
            since: 0,
            cand: None,
        }
    }

    pub fn tier(&self) -> Tier {
        self.tier
    }

    pub fn since(&self) -> u64 {
        self.since
    }

    fn target(&self, inp: &Input) -> Tier {
        match pressure(inp) {
            2 => Tier::Mailbag,
            1 => Tier::Slow,
            _ => {
                // going back to Full needs real goodput when we can measure it
                let fast_enough = inp.goodput_kbps.map_or(true, |g| g >= FULL_ABOVE_KBPS);
                if self.tier == Tier::Full || fast_enough {
                    Tier::Full
                } else {
                    Tier::Slow
                }
            }
        }
    }

    fn dwell(from: Tier, to: Tier) -> u64 {
        if to.level() > from.level() {
            if to == Tier::Mailbag {
                DEMOTE_TO_MAILBAG_SECS
            } else {
                DEMOTE_TO_SLOW_SECS
            }
        } else if to == Tier::Full {
            PROMOTE_TO_FULL_SECS
        } else {
            PROMOTE_TO_SLOW_SECS
        }
    }

    /// Feed one observation; returns a transition when the tier changed.
    pub fn observe(&mut self, inp: Input, now: u64) -> Option<Transition> {
        let mut target = self.target(&inp);
        // promotion moves one step at a time
        if target.level() + 1 < self.tier.level() {
            target = if self.tier == Tier::Mailbag {
                Tier::Slow
            } else {
                Tier::Full
            };
        }
        if target == self.tier {
            self.cand = None;
            return None;
        }
        let since = match self.cand {
            Some((t, s)) if t == target => s,
            _ => {
                self.cand = Some((target, now));
                now
            }
        };
        if now.saturating_sub(since) >= Self::dwell(self.tier, target) {
            let from = self.tier;
            self.tier = target;
            self.since = now;
            self.cand = None;
            return Some(Transition { from, to: target });
        }
        None
    }

    pub fn to_text(&self) -> String {
        format!("ladder|{}|{}\n", self.tier.as_str(), self.since)
    }

    pub fn from_text(s: &str) -> Ladder {
        let mut l = Ladder::new();
        for line in s.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() == 3 && p[0] == "ladder" {
                if let (Some(t), Ok(since)) = (Tier::parse(p[1]), p[2].parse::<u64>()) {
                    l.tier = t;
                    l.since = since;
                }
            }
        }
        l
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inp(up: bool, kbps: Option<u32>, loss: f64, regime: CensorRegime) -> Input {
        Input {
            regime,
            link_up: up,
            goodput_kbps: kbps,
            loss,
        }
    }

    fn healthy() -> Input {
        inp(true, Some(500), 0.02, CensorRegime::Clean)
    }

    #[test]
    fn healthy_link_stays_full() {
        let mut l = Ladder::new();
        for t in 0..1000u64 {
            assert!(l.observe(healthy(), t).is_none());
        }
        assert_eq!(l.tier(), Tier::Full);
    }

    #[test]
    fn short_glitches_do_not_demote() {
        let mut l = Ladder::new();
        let bad = inp(true, Some(2), 0.9, CensorRegime::Clean);
        for t in 0..30u64 {
            assert!(l.observe(bad, t).is_none());
        }
        // recovers before the 60 s dwell: the timer restarts next time
        assert!(l.observe(healthy(), 30).is_none());
        assert!(l.observe(bad, 31).is_none());
        assert!(l.observe(bad, 31 + 59).is_none());
        assert_eq!(l.tier(), Tier::Full);
    }

    #[test]
    fn sustained_degradation_demotes_to_slow_after_a_minute() {
        let mut l = Ladder::new();
        let bad = inp(true, Some(2), 0.1, CensorRegime::Clean);
        assert!(l.observe(bad, 0).is_none());
        assert!(l.observe(bad, 59).is_none());
        assert_eq!(
            l.observe(bad, 60),
            Some(Transition {
                from: Tier::Full,
                to: Tier::Slow
            })
        );
        assert_eq!(l.tier(), Tier::Slow);
        assert_eq!(l.since(), 60);
    }

    #[test]
    fn blackout_regime_alone_is_enough_for_slow() {
        let mut l = Ladder::new();
        let b = inp(true, None, 0.0, CensorRegime::InternationalBlackout);
        l.observe(b, 0);
        assert!(l.observe(b, 60).is_some());
        assert_eq!(l.tier(), Tier::Slow);
    }

    #[test]
    fn total_outage_drops_straight_to_mailbag_after_five_minutes() {
        let mut l = Ladder::new();
        let down = inp(false, None, 1.0, CensorRegime::InternationalBlackout);
        l.observe(down, 0);
        assert!(l.observe(down, 299).is_none());
        assert_eq!(
            l.observe(down, 300),
            Some(Transition {
                from: Tier::Full,
                to: Tier::Mailbag
            })
        );
    }

    #[test]
    fn promotion_is_one_step_at_a_time_and_needs_real_goodput() {
        let mut l = Ladder::new();
        let down = inp(false, None, 1.0, CensorRegime::Clean);
        l.observe(down, 0);
        l.observe(down, 300);
        assert_eq!(l.tier(), Tier::Mailbag);
        // link comes back fast: Mailbag -> Slow after 30 s (not straight to Full)
        let good = healthy();
        l.observe(good, 400);
        assert!(l.observe(good, 429).is_none());
        assert_eq!(
            l.observe(good, 430),
            Some(Transition {
                from: Tier::Mailbag,
                to: Tier::Slow
            })
        );
        // then Slow -> Full after 120 more seconds
        l.observe(good, 431);
        assert!(l.observe(good, 550).is_none());
        assert_eq!(
            l.observe(good, 551),
            Some(Transition {
                from: Tier::Slow,
                to: Tier::Full
            })
        );
    }

    #[test]
    fn a_slow_but_up_link_does_not_climb_back_to_full() {
        let mut l = Ladder::new();
        let bad = inp(true, Some(2), 0.1, CensorRegime::Clean);
        l.observe(bad, 0);
        l.observe(bad, 60);
        assert_eq!(l.tier(), Tier::Slow);
        // 20 kbps is above the demotion line (8) but below the promotion line (64)
        let meh = inp(true, Some(20), 0.1, CensorRegime::Clean);
        for t in 100..1000u64 {
            assert!(l.observe(meh, t).is_none());
        }
        assert_eq!(l.tier(), Tier::Slow);
    }

    #[test]
    fn policies_tighten_down_the_ladder() {
        assert!(policy(Tier::Full).streams && policy(Tier::Full).bulk);
        assert!(
            !policy(Tier::Slow).streams && !policy(Tier::Slow).bulk && policy(Tier::Slow).normal
        );
        assert!(!policy(Tier::Mailbag).normal && policy(Tier::Mailbag).interactive);
        assert!(policy(Tier::Slow).max_request_bytes < policy(Tier::Mailbag).max_request_bytes);
    }

    #[test]
    fn carrier_bonus_only_applies_below_full() {
        assert_eq!(carrier_bonus(Tier::Full, "fnt"), 0);
        assert!(carrier_bonus(Tier::Slow, "fnt") > carrier_bonus(Tier::Slow, "sbsx"));
        assert!(carrier_bonus(Tier::Slow, "sbsx") > carrier_bonus(Tier::Slow, "udp"));
        assert_eq!(carrier_bonus(Tier::Slow, "wss"), 0);
    }

    #[test]
    fn text_roundtrip() {
        let mut l = Ladder::new();
        let down = inp(false, None, 1.0, CensorRegime::Clean);
        l.observe(down, 0);
        l.observe(down, 300);
        let back = Ladder::from_text(&l.to_text());
        assert_eq!(back.tier(), Tier::Mailbag);
        assert_eq!(back.since(), 300);
        assert_eq!(Ladder::from_text("junk").tier(), Tier::Full);
    }
}
