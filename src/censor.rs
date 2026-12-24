//! Network Filtering & Censorship Forensics Engine (`src/censor.rs`).
//!
//! Continuously fuses live telemetry from `recovery.rs`, `health.rs`, `stats.rs`,
//! `transport_rank.rs`, `sbsx.rs`, and `predict.rs` to diagnose *what is actually happening*
//! on the network right now (DPI RST injection, SNI/TLS blocking, UDP throttling/drop,
//! PMTU blackhole, radio burst fading, bandwidth throttling, route flap, or full
//! international blackout).
//!
//! Designed for zero alert spam:
//!   * Confirmation hysteresis (2 consecutive ticks, or immediate escalation for high-confidence
//!     international blackout / severe RST spikes).
//!   * Per-regime cooldown (`PEYVAND_CENSOR_ALERT_COOLDOWN_SECS`, default 300s) with immediate
//!     delivery on genuine regime changes and recovery back to `Clean`.
//!   * Closed-loop countermeasures: pushes live hints into `sbsx` and `TransportRegistry`
//!     automatically while reporting the diagnosis + action taken to Telegram.

use crate::health::Snap;
use crate::recovery::AdaptiveRuntime;
use crate::sbsx::{self, SbsxProfile};
use crate::stats;
use crate::transport_engine::{CarrierKind, TransportRegistry};
use crate::util::now_unix;
use std::collections::VecDeque;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const HISTORY_CAP: usize = 20;
const DEFAULT_ALERT_COOLDOWN_SECS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CensorRegime {
    Clean = 0,
    InternationalBlackout = 1,
    TcpRstInjection = 2,
    SniTlsBlocking = 3,
    UdpThrottlingOrDrop = 4,
    PmtuFragmentBlackhole = 5,
    RadioBurstFading = 6,
    BandwidthThrottle = 7,
    RouteFlapOrHijack = 8,
}

impl CensorRegime {
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(c: u8) -> Self {
        match c {
            1 => Self::InternationalBlackout,
            2 => Self::TcpRstInjection,
            3 => Self::SniTlsBlocking,
            4 => Self::UdpThrottlingOrDrop,
            5 => Self::PmtuFragmentBlackhole,
            6 => Self::RadioBurstFading,
            7 => Self::BandwidthThrottle,
            8 => Self::RouteFlapOrHijack,
            _ => Self::Clean,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::InternationalBlackout => "international_blackout",
            Self::TcpRstInjection => "tcp_rst_injection",
            Self::SniTlsBlocking => "sni_tls_blocking",
            Self::UdpThrottlingOrDrop => "udp_throttling_or_drop",
            Self::PmtuFragmentBlackhole => "pmtu_blackhole",
            Self::RadioBurstFading => "radio_burst_fading",
            Self::BandwidthThrottle => "bandwidth_throttle",
            Self::RouteFlapOrHijack => "route_flap",
        }
    }

    pub fn title_fa(self) -> &'static str {
        match self {
            Self::Clean => "شبکه سالم و پایدار",
            Self::InternationalBlackout => "قطع سراسری بین‌الملل / اینترانت ملی",
            Self::TcpRstInjection => "تزریق پکت RST توسط DPI",
            Self::SniTlsBlocking => "اختلال یا مسدودسازی SNI / TLS",
            Self::UdpThrottlingOrDrop => "محدودسازی شدید یا مسدودسازی UDP",
            Self::PmtuFragmentBlackhole => "سیاه‌چاله PMTU (دراپ بسته‌های بزرگ)",
            Self::RadioBurstFading => "نویز و فیدینگ رادیویی (پکت‌لاس رگباری)",
            Self::BandwidthThrottle => "محدودسازی سرعت (Bandwidth Throttling)",
            Self::RouteFlapOrHijack => "ناپایداری مسیر / پرش ناگهانی RTT",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::Clean => "✅",
            Self::InternationalBlackout => "🚨",
            Self::TcpRstInjection | Self::SniTlsBlocking | Self::UdpThrottlingOrDrop => "🛡️",
            Self::PmtuFragmentBlackhole | Self::RadioBurstFading => "📡",
            Self::BandwidthThrottle | Self::RouteFlapOrHijack => "⚠️",
        }
    }

    pub fn is_severe(self) -> bool {
        matches!(
            self,
            Self::InternationalBlackout
                | Self::TcpRstInjection
                | Self::SniTlsBlocking
                | Self::UdpThrottlingOrDrop
        )
    }
}

/// Fused network & filtering evidence snapshot consumed by `classify_filtering`.
#[derive(Clone, Debug, Default)]
pub struct CensorEvidence {
    pub rtt_ms: f64,
    pub baseline_rtt_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub udp_loss_pct: f64,
    pub goodput_kbps: f64,
    pub resets_last_min: u32,
    pub connect_fail_pct: f64,
    pub big_frames_lost: bool,
    pub small_frames_ok: bool,
    pub exits_total: usize,
    pub exits_up: usize,
    pub exits_reset_fails: u32,
    pub exits_timeout_fails: u32,
    /// Optional per-carrier success ratios in `[0.0, 1.0]` from `transport_rank` metrics.
    pub udp_ok_ratio: Option<f64>,
    pub sbsx_ok_ratio: Option<f64>,
    pub tcp_or_wss_ok_ratio: Option<f64>,
    pub camo_fallback_recent: u64,
    pub sbsx_fec_recovered_recent: u64,
    pub sbsx_replay_dropped_recent: u64,
    pub predict_prewarm: bool,
}

#[derive(Clone, Debug)]
pub struct CensorAssessment {
    pub regime: CensorRegime,
    pub confidence: u8,
    pub severity: u8,
    pub summary_fa: String,
    pub recommended_carrier: &'static str,
    pub recommended_sbsx_profile: SbsxProfile,
    pub auto_action_fa: String,
    pub operator_hint_fa: String,
    pub evidence: CensorEvidence,
    pub ts_unix: u64,
}

#[derive(Clone, Debug)]
pub struct CensorTransition {
    pub ts_unix: u64,
    pub from: CensorRegime,
    pub to: CensorRegime,
    pub confidence: u8,
    pub detail: String,
}

/// Pure, deterministic classifier that scores all 9 network/censorship regimes from fused evidence.
pub fn classify_filtering(ev_in: &CensorEvidence) -> CensorAssessment {
    // Non-finite telemetry must not classify as Clean with high confidence
    // (every NaN comparison is false, so a broken sensor looked healthy).
    let fin = |v: f64, d: f64| if v.is_finite() && v >= 0.0 { v } else { d };
    let ratio = |v: Option<f64>| v.filter(|x| x.is_finite()).map(|x| x.clamp(0.0, 1.0));
    let ev_owned = CensorEvidence {
        rtt_ms: fin(ev_in.rtt_ms, 0.0),
        baseline_rtt_ms: fin(ev_in.baseline_rtt_ms, 0.0),
        jitter_ms: fin(ev_in.jitter_ms, 0.0),
        loss_pct: fin(ev_in.loss_pct, 100.0).min(100.0),
        udp_loss_pct: fin(ev_in.udp_loss_pct, 100.0).min(100.0),
        goodput_kbps: fin(ev_in.goodput_kbps, 0.0),
        connect_fail_pct: fin(ev_in.connect_fail_pct, 100.0).min(100.0),
        udp_ok_ratio: ratio(ev_in.udp_ok_ratio),
        sbsx_ok_ratio: ratio(ev_in.sbsx_ok_ratio),
        tcp_or_wss_ok_ratio: ratio(ev_in.tcp_or_wss_ok_ratio),
        ..ev_in.clone()
    };
    let ev = &ev_owned;
    let ts_unix = now_unix();
    let rtt_ratio = if ev.baseline_rtt_ms > 1.0 {
        ev.rtt_ms / ev.baseline_rtt_ms
    } else {
        1.0
    };
    let all_exits_down = ev.exits_total > 0 && ev.exits_up == 0;
    let udp_broken = ev.udp_loss_pct >= 35.0
        || ev.udp_ok_ratio.map_or(false, |r| r < 0.35)
        || ev.sbsx_ok_ratio.map_or(false, |r| r < 0.30);
    let tcp_or_wss_healthy = ev.tcp_or_wss_ok_ratio.map_or(false, |r| r >= 0.70);
    let udp_or_sbsx_healthy = ev.sbsx_ok_ratio.map_or(false, |r| r >= 0.65)
        || ev.udp_ok_ratio.map_or(false, |r| r >= 0.65);

    // Score each fault regime (0..=100) so multi-symptom overlaps pick the true root cause.
    let mut scores: [(CensorRegime, u8); 8] = [
        (CensorRegime::InternationalBlackout, 0),
        (CensorRegime::TcpRstInjection, 0),
        (CensorRegime::SniTlsBlocking, 0),
        (CensorRegime::UdpThrottlingOrDrop, 0),
        (CensorRegime::PmtuFragmentBlackhole, 0),
        (CensorRegime::RadioBurstFading, 0),
        (CensorRegime::BandwidthThrottle, 0),
        (CensorRegime::RouteFlapOrHijack, 0),
    ];

    // 1. International Blackout
    if all_exits_down && (ev.connect_fail_pct >= 75.0 || ev.exits_timeout_fails >= 2) {
        let mut sc = 82u8;
        if ev.exits_total >= 2 {
            sc = sc.saturating_add(12);
        }
        if ev.connect_fail_pct >= 90.0 {
            sc = sc.saturating_add(5);
        }
        scores[0].1 = sc.min(99);
    }

    // 2. DPI TCP RST Injection
    if ev.resets_last_min >= 3 || ev.exits_reset_fails >= 2 {
        let mut sc = 55u8;
        sc = sc.saturating_add((ev.resets_last_min.min(10) * 4) as u8);
        sc = sc.saturating_add((ev.exits_reset_fails.min(5) * 6) as u8);
        if ev.sbsx_replay_dropped_recent >= 5 {
            sc = sc.saturating_add(6);
        }
        scores[1].1 = sc.min(98);
    }

    // 3. SNI / TLS Blocking
    if (ev.camo_fallback_recent >= 3 || ev.exits_timeout_fails >= 2)
        && (udp_or_sbsx_healthy || ev.tcp_or_wss_ok_ratio.map_or(false, |r| r < 0.40))
    {
        let mut sc = 64u8;
        if ev.camo_fallback_recent >= 5 {
            sc = sc.saturating_add(15);
        }
        if udp_or_sbsx_healthy {
            sc = sc.saturating_add(14);
        }
        scores[2].1 = sc.min(96);
    }

    // 4. UDP Throttling or Complete UDP Drop
    if udp_broken && !all_exits_down {
        let mut sc = 62u8;
        if ev.udp_loss_pct >= 55.0 {
            sc = sc.saturating_add(16);
        }
        if tcp_or_wss_healthy {
            sc = sc.saturating_add(18);
        }
        scores[3].1 = sc.min(97);
    }

    // 5. PMTU / Large-Frame Blackhole
    if ev.big_frames_lost && ev.small_frames_ok {
        let mut sc = 84u8;
        if ev.loss_pct >= 5.0 {
            sc = sc.saturating_add(8);
        }
        scores[4].1 = sc.min(95);
    }

    // 6. Radio Burst Fading (high jitter + burst loss + active RS-FEC recovery, not pure UDP kill)
    if (ev.loss_pct >= 5.0 && ev.jitter_ms >= 22.0)
        || (ev.sbsx_fec_recovered_recent >= 8 && ev.jitter_ms >= 15.0)
    {
        let mut sc = 58u8;
        if ev.loss_pct >= 12.0 {
            sc = sc.saturating_add(14);
        }
        if ev.jitter_ms >= 45.0 {
            sc = sc.saturating_add(12);
        }
        if ev.sbsx_fec_recovered_recent >= 8 {
            sc = sc.saturating_add(12);
        }
        scores[5].1 = sc.min(95);
    }

    // 7. Bandwidth Throttling (high RTT + depressed goodput while links stay up)
    if !all_exits_down
        && ev.goodput_kbps > 0.0
        && ev.goodput_kbps < 450.0
        && (rtt_ratio >= 1.8 || ev.loss_pct >= 3.0)
    {
        let mut sc = 62u8;
        if ev.goodput_kbps < 180.0 {
            sc = sc.saturating_add(16);
        }
        if rtt_ratio >= 2.5 {
            sc = sc.saturating_add(12);
        }
        scores[6].1 = sc.min(92);
    }

    // 8. Route Flap / Sudden Latency Jump
    if rtt_ratio >= 2.4 && ev.rtt_ms >= 140.0 && ev.loss_pct < 25.0 {
        let mut sc = 60u8;
        if rtt_ratio >= 3.5 {
            sc = sc.saturating_add(18);
        }
        if ev.jitter_ms >= 40.0 {
            sc = sc.saturating_add(10);
        }
        scores[7].1 = sc.min(90);
    }

    // Earliest regime wins ties (scores are ordered most-severe first);
    // max_by_key would return the *last* maximum, e.g. route-flap over blackout.
    let (best_regime, best_score) =
        scores
            .iter()
            .copied()
            .fold((CensorRegime::Clean, 0u8), |best, cur| {
                if cur.1 > best.1 {
                    cur
                } else {
                    best
                }
            });

    let (regime, confidence) = if best_score >= 58 {
        (best_regime, best_score)
    } else {
        let clean_conf = (95u8).saturating_sub(best_score);
        (CensorRegime::Clean, clean_conf.max(60))
    };

    let severity = match regime {
        CensorRegime::Clean => ((ev.loss_pct * 2.0) as u8).min(25),
        CensorRegime::InternationalBlackout => 98,
        CensorRegime::TcpRstInjection => (72 + (ev.resets_last_min.min(8) * 3) as u8).min(95),
        CensorRegime::SniTlsBlocking => 84,
        CensorRegime::UdpThrottlingOrDrop => 80,
        CensorRegime::PmtuFragmentBlackhole => 74,
        CensorRegime::RadioBurstFading => (65 + (ev.loss_pct.min(30.0) as u8)).min(92),
        CensorRegime::BandwidthThrottle => 68,
        CensorRegime::RouteFlapOrHijack => 62,
    };

    let (summary_fa, recommended_carrier, recommended_sbsx_profile, auto_action_fa, operator_hint_fa) = match regime {
        CensorRegime::Clean => (
            format!(
                "مسیرهای خروجی پایدارند ({}/{} فعال، پکت‌لاس {:.1}%، RTT {:.0}ms).",
                ev.exits_up, ev.exits_total, ev.loss_pct, ev.rtt_ms
            ),
            "auto",
            SbsxProfile::WispBrutal,
            "حفظ تنظیمات بهینه فعلی و ادامه پایش تطبیقی",
            "نیازی به اقدام دستی نیست.",
        ),
        CensorRegime::InternationalBlackout => (
            format!(
                "تمام خروجی‌های بین‌الملل ({}/{}) همزمان از دسترس خارج شدند (خطای اتصال {:.0}%). احتمال قطع اینترنت بین‌الملل یا فعال شدن محدودیت سراسری بالاست.",
                ev.exits_up, ev.exits_total, ev.connect_fail_pct
            ),
            "badsaba",
            SbsxProfile::BlackoutHybrid,
            "فعال‌سازی اولویت بقا روی تانل DNS (BADSABA)، تغییر SBS-X به BlackoutHybrid و آماده‌سازی سوییچ اتوپایلت",
            "در قطع سراسری، تانل DNS (badsaba://) یا حالت Bridge را فعال کنید؛ پس از برگشت نت، اتوپایلت خودکار به پروتکل سریع برمی‌گردد.",
        ),
        CensorRegime::TcpRstInjection => (
            format!(
                "تزریق پکت RST و قطع فعال اتصالات توسط DPI شناسایی شد ({} ریست در دقیقه، {} خطای Reset روی Exit).",
                ev.resets_last_min, ev.exits_reset_fails
            ),
            "sbsx",
            SbsxProfile::HostileStealth,
            "فعال‌سازی SBS-X HostileStealth (پدینگ سنگین + Junk)، کاهش وزن TCP خام و تقویت WSS/SBS-X",
            "از حامل sbsx:// یا wss:// با SNI معتبر استفاده کنید و در صورت تداوم PEYVAND_PADDING=heavy را فعال کنید.",
        ),
        CensorRegime::SniTlsBlocking => (
            format!(
                "اختلال یا مسدودسازی روی هندشیک TLS/SNI مشاهده شد (fallback کامو={}، timeout={} در حالی که مسیر غیر-TLS در دسترس‌تر است).",
                ev.camo_fallback_recent, ev.exits_timeout_fails
            ),
            "sbsx",
            SbsxProfile::HostileStealth,
            "اولویت‌دهی به SBS-X بدون فینگرپرینت و سوییچ نرم از مسیر Camo مسدودشده",
            "دامنه --camo-sni و --camo-fallback را تعویض کنید یا روی sbsx:// قرار دهید.",
        ),
        CensorRegime::UdpThrottlingOrDrop => (
            format!(
                "محدودسازی شدید یا مسدودسازی UDP روی شبکه شناسایی شد (افت UDP {:.1}% در حالی که مسیرهای TCP/WSS پاسخ‌گو هستند).",
                ev.udp_loss_pct
            ),
            "wss",
            SbsxProfile::HostileStealth,
            "کاهش امتیاز حامل‌های UDP در هسته انتخاب و هدایت خودکار ترافیک جدید به WSS / Ktunnel",
            "روی این اپراتور UDP محدود شده است؛ WSS یا Ktunnel بهترین پایداری را دارند.",
        ),
        CensorRegime::PmtuFragmentBlackhole => (
            "بسته‌های کوچک عبور می‌کنند ولی بسته‌های بزرگ در مسیر حذف می‌شوند (سیاه‌چاله PMTU یا فیلتر اندازه فریم).".to_string(),
            "sbsx",
            SbsxProfile::HostileStealth,
            "کوچک‌سازی خودکار MTU و اندازه چانک به محدوده امن بدون نیاز به قطع استریم‌ها",
            "در صورت استفاده از GRE/TUN مقدار MTU را روی 1200 یا کمتر قرار دهید.",
        ),
        CensorRegime::RadioBurstFading => (
            format!(
                "نویز و فیدینگ رادیویی با پکت‌لاس رگباری شناسایی شد (افت {:.1}%، جیتر {:.0}ms، بازیابی RS-FEC={}).",
                ev.loss_pct, ev.jitter_ms, ev.sbsx_fec_recovered_recent
            ),
            "sbsx",
            SbsxProfile::WispBrutal,
            "افزایش خودکار پاریتی Cauchy RS-FEC و فعال نگه داشتن پیسینگ مقاوم به نویز بدون ترمز سرعت",
            "برای حداکثر پایداری روی لینک رادیویی، مسیر دوم Side-by-Side (sbsx://P1+P2) با سیاست parity پیشنهاد می‌شود.",
        ),
        CensorRegime::BandwidthThrottle => (
            format!(
                "محدودسازی سرعت (Throttling) فعال شده است (Goodput ≈ {:.0} kbps، RTT {:.0}ms در برابر پایه {:.0}ms).",
                ev.goodput_kbps, ev.rtt_ms, ev.baseline_rtt_ms
            ),
            "ktunnel",
            SbsxProfile::WispBrutal,
            "توزیع جریان روی چند کریر موازی (Multi-Carrier / Ktunnel / SBS-X) و تنظیم پیسینگ",
            "افزایش --mux-carriers یا استفاده از ktunnel:// و sbsx:// سقف سرعت تک‌اتصالی را دور می‌زند.",
        ),
        CensorRegime::RouteFlapOrHijack => (
            format!(
                "پرش ناگهانی تاخیر و ناپایداری مسیر دیده می‌شود (RTT {:.0}ms ≈ {:.1} برابر پایه {:.0}ms، جیتر {:.0}ms).",
                ev.rtt_ms, rtt_ratio, ev.baseline_rtt_ms, ev.jitter_ms
            ),
            "auto",
            SbsxProfile::WispBrutal,
            "پایش مسیر جایگزین و آماده‌سازی سوییچ نرم بدون قطع نشست‌های باز",
            "در صورت تداوم پرش RTT، با /pool یا peyvand pathtest مسیر جایگزین را بررسی کنید.",
        ),
    };

    CensorAssessment {
        regime,
        confidence,
        severity,
        summary_fa,
        recommended_carrier,
        recommended_sbsx_profile,
        auto_action_fa: auto_action_fa.to_string(),
        operator_hint_fa: operator_hint_fa.to_string(),
        evidence: ev.clone(),
        ts_unix,
    }
}

/// Applies closed-loop countermeasures to the tunnel core (`TransportRegistry` + `sbsx`).
pub fn apply_countermeasures(a: &CensorAssessment) {
    let reg = TransportRegistry::global();
    let loss_pm = (a.evidence.loss_pct * 10.0).round().clamp(0.0, 1000.0) as u16;
    let pressure = (a.severity as f64 / 100.0).clamp(0.0, 1.0);
    sbsx::update_intelligence_hints(loss_pm, a.evidence.rtt_ms, pressure);

    match a.regime {
        CensorRegime::UdpThrottlingOrDrop => {
            reg.record_outcome(CarrierKind::UdpArq, false, a.evidence.rtt_ms, 800);
            reg.record_outcome(CarrierKind::WssCamo, true, a.evidence.rtt_ms.min(140.0), 10);
            reg.record_outcome(CarrierKind::Ktunnel, true, a.evidence.rtt_ms.min(140.0), 15);
            reg.record_outcome(CarrierKind::Sarab, true, a.evidence.rtt_ms.min(140.0), 12);
            reg.record_outcome(CarrierKind::Sangar, true, a.evidence.rtt_ms.min(130.0), 8);
        }
        CensorRegime::TcpRstInjection | CensorRegime::SniTlsBlocking => {
            reg.record_outcome(CarrierKind::Tcp, false, a.evidence.rtt_ms, 700);
            reg.record_outcome(CarrierKind::Zalzal, true, a.evidence.rtt_ms.min(115.0), 12);
            reg.record_outcome(CarrierKind::Shabnam, true, a.evidence.rtt_ms.min(120.0), 10);
            reg.record_outcome(CarrierKind::Sangar, true, a.evidence.rtt_ms.min(125.0), 10);
            reg.record_outcome(CarrierKind::Sbsx, true, a.evidence.rtt_ms.min(120.0), 20);
            reg.record_outcome(CarrierKind::Baran, true, a.evidence.rtt_ms.min(120.0), 15);
            reg.record_outcome(
                CarrierKind::Fountain,
                true,
                a.evidence.rtt_ms.min(120.0),
                18,
            );
            reg.record_outcome(CarrierKind::Sarab, true, a.evidence.rtt_ms.min(130.0), 15);
            reg.record_outcome(CarrierKind::Simorgh, true, a.evidence.rtt_ms.min(125.0), 12);
            reg.record_outcome(CarrierKind::Fhss, true, a.evidence.rtt_ms.min(130.0), 15);
        }
        CensorRegime::RadioBurstFading => {
            reg.record_outcome(CarrierKind::Zalzal, true, a.evidence.rtt_ms.min(115.0), 15);
            reg.record_outcome(CarrierKind::Sbsx, true, a.evidence.rtt_ms.min(120.0), 30);
            reg.record_outcome(CarrierKind::Kavir, true, a.evidence.rtt_ms.min(115.0), 25);
            reg.record_outcome(CarrierKind::Baran, true, a.evidence.rtt_ms.min(120.0), 25);
            reg.record_outcome(CarrierKind::Fhss, true, a.evidence.rtt_ms.min(125.0), 20);
            reg.record_outcome(CarrierKind::Chirp, true, a.evidence.rtt_ms.min(130.0), 15);
            reg.record_outcome(CarrierKind::KcpFec, true, a.evidence.rtt_ms.min(140.0), 40);
        }
        // The harshest regime had no countermeasure at all. Name resolution is the one service a
        // national blackout/whitelist usually has to leave alive, so the DNS-shaped carrier is the
        // only one worth nudging here. It is a *prior*, not proof: `transport_rank` (live dial
        // outcomes) still decides, and BADSABA only joins `auto://` when a zone is configured.
        CensorRegime::InternationalBlackout => {
            reg.ingest_intelligence_context(950, a.evidence.rtt_ms.clamp(150.0, 800.0), 0.99);
            reg.record_outcome(
                CarrierKind::Badsaba,
                true,
                a.evidence.rtt_ms.clamp(150.0, 600.0),
                80,
            );
            reg.record_outcome(
                CarrierKind::Shabnam,
                true,
                a.evidence.rtt_ms.clamp(120.0, 500.0),
                120,
            );
            reg.record_outcome(
                CarrierKind::Sangar,
                true,
                a.evidence.rtt_ms.clamp(120.0, 500.0),
                120,
            );
            reg.record_outcome(
                CarrierKind::Peygham,
                true,
                a.evidence.rtt_ms.clamp(150.0, 600.0),
                90,
            );
        }
        CensorRegime::BandwidthThrottle => {
            reg.record_outcome(CarrierKind::Ktunnel, true, a.evidence.rtt_ms.min(150.0), 15);
            reg.record_outcome(CarrierKind::Sbsx, true, a.evidence.rtt_ms.min(150.0), 20);
            reg.record_outcome(CarrierKind::Baran, true, a.evidence.rtt_ms.min(145.0), 18);
            reg.record_outcome(CarrierKind::Simorgh, true, a.evidence.rtt_ms.min(135.0), 12);
        }
        _ => {}
    }
}

fn alert_cooldown() -> Duration {
    let secs = std::env::var("PEYVAND_CENSOR_ALERT_COOLDOWN_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_ALERT_COOLDOWN_SECS)
        .clamp(30, 3600);
    Duration::from_secs(secs)
}

/// Stateful monitor with hysteresis, cooldown, transition log, and Telegram alert generation.
pub struct CensorMonitor {
    confirmed: CensorRegime,
    candidate: CensorRegime,
    candidate_streak: u8,
    last_alert_at: Option<Instant>,
    last_alert_regime: Option<CensorRegime>,
    last_assessment: Option<CensorAssessment>,
    history: VecDeque<CensorTransition>,
    prev_camo_fb: u64,
    prev_sbsx_fec: u64,
    prev_sbsx_replay: u64,
    last_countermeasure_at: Option<Instant>,
}

impl Default for CensorMonitor {
    fn default() -> Self {
        Self {
            confirmed: CensorRegime::Clean,
            candidate: CensorRegime::Clean,
            candidate_streak: 0,
            last_alert_at: None,
            last_alert_regime: None,
            last_assessment: None,
            history: VecDeque::with_capacity(HISTORY_CAP),
            prev_camo_fb: 0,
            prev_sbsx_fec: 0,
            prev_sbsx_replay: 0,
            last_countermeasure_at: None,
        }
    }
}

impl CensorMonitor {
    pub fn global() -> &'static Mutex<CensorMonitor> {
        static M: OnceLock<Mutex<CensorMonitor>> = OnceLock::new();
        M.get_or_init(|| Mutex::new(CensorMonitor::default()))
    }

    /// Collects live fused evidence from `AdaptiveRuntime`, `Exits` snapshots, and `stats`.
    pub fn collect_evidence(
        &mut self,
        snaps: &[Snap],
        adaptive: &AdaptiveRuntime,
    ) -> CensorEvidence {
        let s = adaptive.snapshot();
        let (ctx_loss_pm, ctx_rtt, _) = adaptive.network_context();
        let cur_camo_fb = stats::CAMO_FALLBACK.load(Relaxed);
        let cur_sbsx_fec = stats::SBSX_FEC_RECOVERED.load(Relaxed);
        let cur_sbsx_replay = stats::SBSX_REPLAY_DROPPED.load(Relaxed);

        let camo_delta = cur_camo_fb.saturating_sub(self.prev_camo_fb);
        let fec_delta = cur_sbsx_fec.saturating_sub(self.prev_sbsx_fec);
        let replay_delta = cur_sbsx_replay.saturating_sub(self.prev_sbsx_replay);
        self.prev_camo_fb = cur_camo_fb;
        self.prev_sbsx_fec = cur_sbsx_fec;
        self.prev_sbsx_replay = cur_sbsx_replay;

        let exits_total = snaps.len();
        let exits_up = snaps.iter().filter(|x| x.up).count();
        let exits_reset_fails: u32 = snaps.iter().map(|x| x.reset_fails).sum();
        let exits_timeout_fails: u32 = snaps.iter().map(|x| x.timeout_fails).sum();

        let ratio_opt = |pm: i64| -> Option<f64> {
            if pm < 0 {
                None
            } else {
                Some((pm as f64) / 1000.0)
            }
        };
        let wss_r = ratio_opt(stats::RANK_OK_PM_WSS.load(Relaxed));
        let tcp_r = ratio_opt(stats::RANK_OK_PM_TCP.load(Relaxed));
        let tcp_or_wss_ok_ratio = match (wss_r, tcp_r) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let rtt_live = stats::NLP_LINK_RTT_MS.load(Relaxed) as f64;
        let base_live = stats::NLP_LINK_BASE_RTT_MS.load(Relaxed) as f64;
        let rtt_ms = if rtt_live > 0.0 { rtt_live } else { ctx_rtt };
        let baseline_rtt_ms = if base_live > 0.0 {
            base_live
        } else {
            rtt_ms.max(20.0)
        };

        CensorEvidence {
            rtt_ms,
            baseline_rtt_ms,
            jitter_ms: s.measured_jitter_ms,
            loss_pct: ((s.loss_per_mille.max(ctx_loss_pm)) as f64) / 10.0,
            udp_loss_pct: (stats::UDP_LOSS_PER_MILLE.load(Relaxed) as f64) / 10.0,
            goodput_kbps: s.measured_goodput_kbps,
            resets_last_min: stats::NLP_LINK_RESETS_LAST_MIN.load(Relaxed) as u32,
            connect_fail_pct: (stats::NLP_LINK_CONNECT_FAIL_PER_MILLE.load(Relaxed) as f64) / 10.0,
            big_frames_lost: stats::NLP_LINK_BIG_FRAMES_LOST.load(Relaxed) != 0,
            small_frames_ok: stats::NLP_LINK_SMALL_FRAMES_OK.load(Relaxed) != 0,
            exits_total,
            exits_up,
            exits_reset_fails,
            exits_timeout_fails,
            udp_ok_ratio: ratio_opt(stats::RANK_OK_PM_UDP.load(Relaxed)),
            sbsx_ok_ratio: ratio_opt(stats::RANK_OK_PM_SBSX.load(Relaxed)),
            tcp_or_wss_ok_ratio,
            camo_fallback_recent: camo_delta,
            sbsx_fec_recovered_recent: fec_delta,
            sbsx_replay_dropped_recent: replay_delta,
            predict_prewarm: crate::predict::prewarm_active(),
        }
    }

    /// Evaluates evidence with hysteresis & cooldown. Returns `(assessment, optional_telegram_alert)`.
    pub fn observe_at(
        &mut self,
        ev: CensorEvidence,
        now: Instant,
        cooldown: Duration,
    ) -> (CensorAssessment, Option<String>) {
        let assessment = classify_filtering(&ev);

        if assessment.regime == self.candidate {
            self.candidate_streak = self.candidate_streak.saturating_add(1);
        } else {
            self.candidate = assessment.regime;
            self.candidate_streak = 1;
        }

        // Immediate escalation for clear international blackout or high-confidence severe DPI RST
        let immediate = (assessment.regime == CensorRegime::InternationalBlackout
            && assessment.confidence >= 85)
            || (assessment.regime == CensorRegime::TcpRstInjection && assessment.confidence >= 88);
        let needed_streak = if immediate { 1 } else { 2 };

        let mut alert_msg = None;
        if self.candidate != self.confirmed && self.candidate_streak >= needed_streak {
            let prev = self.confirmed;
            self.confirmed = self.candidate;
            stats::CENSOR_REGIME.store(self.confirmed.code() as i64, Relaxed);
            stats::CENSOR_CONFIDENCE.store(assessment.confidence as i64, Relaxed);
            stats::CENSOR_TRANSITIONS.fetch_add(1, Relaxed);

            if self.history.len() >= HISTORY_CAP {
                self.history.pop_front();
            }
            self.history.push_back(CensorTransition {
                ts_unix: assessment.ts_unix,
                from: prev,
                to: self.confirmed,
                confidence: assessment.confidence,
                detail: assessment.summary_fa.clone(),
            });

            apply_countermeasures(&assessment);
            self.last_countermeasure_at = Some(now);

            let same_regime_cooling = self.last_alert_regime == Some(self.confirmed)
                && self
                    .last_alert_at
                    .map_or(false, |t| now.saturating_duration_since(t) < cooldown);
            let is_recovery = prev != CensorRegime::Clean && self.confirmed == CensorRegime::Clean;
            let should_alert =
                !same_regime_cooling && (self.confirmed != CensorRegime::Clean || is_recovery);

            if should_alert {
                self.last_alert_at = Some(now);
                self.last_alert_regime = Some(self.confirmed);
                stats::CENSOR_ALERTS_SENT.fetch_add(1, Relaxed);
                alert_msg = Some(format_telegram_alert(prev, &assessment));
            }
        } else {
            stats::CENSOR_REGIME.store(self.confirmed.code() as i64, Relaxed);
            stats::CENSOR_CONFIDENCE.store(assessment.confidence as i64, Relaxed);
            // Countermeasures record synthetic carrier outcomes; applying them
            // every 30 s tick (and with a not-yet-confirmed assessment) poisoned
            // the ranker with fabricated wins. Refresh at most every 10 min and
            // only when the assessment matches the confirmed regime.
            let due = self.last_countermeasure_at.map_or(true, |t| {
                now.saturating_duration_since(t) >= Duration::from_secs(600)
            });
            if self.confirmed != CensorRegime::Clean && assessment.regime == self.confirmed && due {
                apply_countermeasures(&assessment);
                self.last_countermeasure_at = Some(now);
            }
        }

        self.last_assessment = Some(assessment.clone());
        (assessment, alert_msg)
    }

    pub fn confirmed_regime(&self) -> CensorRegime {
        self.confirmed
    }

    pub fn history(&self) -> &VecDeque<CensorTransition> {
        &self.history
    }

    pub fn last_assessment(&self) -> Option<&CensorAssessment> {
        self.last_assessment.as_ref()
    }

    pub fn status_json(&self) -> String {
        let esc = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        };
        let (conf, sev, sum, carrier, sbsx_prof, action, hint, loss, rtt, jit, resets) =
            if let Some(a) = &self.last_assessment {
                (
                    a.confidence,
                    a.severity,
                    a.summary_fa.as_str(),
                    a.recommended_carrier,
                    a.recommended_sbsx_profile.as_str(),
                    a.auto_action_fa.as_str(),
                    a.operator_hint_fa.as_str(),
                    a.evidence.loss_pct,
                    a.evidence.rtt_ms,
                    a.evidence.jitter_ms,
                    a.evidence.resets_last_min,
                )
            } else {
                (
                    70,
                    0,
                    "در حال جمع‌آوری داده پالایش شبکه...",
                    "auto",
                    "wisp",
                    "پایش فعال",
                    "همه چیز در حال رصد است.",
                    0.0,
                    0.0,
                    0.0,
                    0,
                )
            };
        let hist_items: Vec<String> = self
            .history
            .iter()
            .rev()
            .take(5)
            .map(|h| {
                format!(
                    "{{\"ts\":{},\"from\":\"{}\",\"to\":\"{}\",\"confidence\":{}}}",
                    h.ts_unix,
                    h.from.as_str(),
                    h.to.as_str(),
                    h.confidence
                )
            })
            .collect();
        format!(
            "{{\"ok\":true,\"regime\":\"{}\",\"title_fa\":\"{}\",\"confidence\":{},\"severity\":{},\"summary_fa\":\"{}\",\"recommended_carrier\":\"{}\",\"recommended_sbsx_profile\":\"{}\",\"auto_action_fa\":\"{}\",\"operator_hint_fa\":\"{}\",\"loss_pct\":{:.1},\"rtt_ms\":{:.1},\"jitter_ms\":{:.1},\"resets_last_min\":{},\"transitions_total\":{},\"alerts_sent\":{},\"history\":[{}]}}\n",
            self.confirmed.as_str(),
            esc(self.confirmed.title_fa()),
            conf,
            sev,
            esc(sum),
            carrier,
            sbsx_prof,
            esc(action),
            esc(hint),
            loss,
            rtt,
            jit,
            resets,
            stats::CENSOR_TRANSITIONS.load(Relaxed),
            stats::CENSOR_ALERTS_SENT.load(Relaxed),
            hist_items.join(","),
        )
    }
}

/// Evaluates live network & filtering state on the global monitor and returns an alert text if a
/// confirmed regime shift / recovery occurred.
pub fn evaluate_live(
    snaps: &[Snap],
    adaptive: &AdaptiveRuntime,
) -> (CensorAssessment, Option<String>) {
    let mut g = CensorMonitor::global()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let ev = g.collect_evidence(snaps, adaptive);
    g.observe_at(ev, Instant::now(), alert_cooldown())
}

/// Formats a rich, scannable Persian + English Telegram alert when filtering status shifts.
pub fn format_telegram_alert(prev: CensorRegime, a: &CensorAssessment) -> String {
    let header = if a.regime == CensorRegime::Clean {
        format!(
            "{} بازیابی شبکه / Network Recovered\nاز «{}» ← به «{}»",
            a.regime.icon(),
            prev.title_fa(),
            a.regime.title_fa()
        )
    } else {
        format!(
            "{} هشدار پالایش شبکه و فیلترینگ (اطمینان {}٪)\nوضعیت جدید: {} ({})",
            a.regime.icon(),
            a.confidence,
            a.regime.title_fa(),
            a.regime.as_str()
        )
    };
    let ev = &a.evidence;
    format!(
        "{header}\n\n\
         🔎 تحلیل وضعیت:\n{}\n\n\
         📊 شواهد زنده:\n\
         • Exits: {}/{} up | Loss: {:.1}% (UDP {:.1}%)\n\
         • RTT: {:.0}ms (base {:.0}ms) | Jitter: {:.0}ms | Goodput: {:.0} kbps\n\
         • Resets/min: {} | ConnectFail: {:.0}% | RS-FEC rec: +{}\n\n\
         🤖 اقدام خودکار هسته:\n\
         • {}\n\
         • حامل پیشنهادی: {} | پروفایل SBS-X: {}\n\n\
         💡 توصیه اپراتور:\n{}",
        a.summary_fa,
        ev.exits_up,
        ev.exits_total,
        ev.loss_pct,
        ev.udp_loss_pct,
        ev.rtt_ms,
        ev.baseline_rtt_ms,
        ev.jitter_ms,
        ev.goodput_kbps,
        ev.resets_last_min,
        ev.connect_fail_pct,
        ev.sbsx_fec_recovered_recent,
        a.auto_action_fa,
        a.recommended_carrier,
        a.recommended_sbsx_profile.as_str(),
        a.operator_hint_fa,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_major_censorship_and_radio_regimes() {
        // 1. Clean
        let clean = CensorEvidence {
            rtt_ms: 42.0,
            baseline_rtt_ms: 40.0,
            jitter_ms: 4.0,
            loss_pct: 0.5,
            goodput_kbps: 8000.0,
            exits_total: 2,
            exits_up: 2,
            ..Default::default()
        };
        assert_eq!(classify_filtering(&clean).regime, CensorRegime::Clean);

        // 2. International Blackout
        let blackout = CensorEvidence {
            exits_total: 3,
            exits_up: 0,
            connect_fail_pct: 95.0,
            exits_timeout_fails: 4,
            ..Default::default()
        };
        let a_blk = classify_filtering(&blackout);
        assert_eq!(a_blk.regime, CensorRegime::InternationalBlackout);
        assert!(a_blk.confidence >= 90);

        // 3. DPI TCP RST Injection
        let rst = CensorEvidence {
            exits_total: 2,
            exits_up: 1,
            resets_last_min: 7,
            exits_reset_fails: 3,
            ..Default::default()
        };
        assert_eq!(
            classify_filtering(&rst).regime,
            CensorRegime::TcpRstInjection
        );

        // 4. UDP Throttling/Drop while TCP/WSS healthy
        let udp_drop = CensorEvidence {
            exits_total: 2,
            exits_up: 2,
            udp_loss_pct: 70.0,
            udp_ok_ratio: Some(0.15),
            tcp_or_wss_ok_ratio: Some(0.95),
            ..Default::default()
        };
        let a_udp = classify_filtering(&udp_drop);
        assert_eq!(a_udp.regime, CensorRegime::UdpThrottlingOrDrop);
        assert_eq!(a_udp.recommended_carrier, "wss");

        // 5. PMTU Blackhole
        let pmtu = CensorEvidence {
            exits_total: 2,
            exits_up: 2,
            big_frames_lost: true,
            small_frames_ok: true,
            loss_pct: 8.0,
            ..Default::default()
        };
        assert_eq!(
            classify_filtering(&pmtu).regime,
            CensorRegime::PmtuFragmentBlackhole
        );

        // 6. Radio Burst Fading
        let radio = CensorEvidence {
            exits_total: 2,
            exits_up: 2,
            loss_pct: 16.0,
            jitter_ms: 55.0,
            sbsx_fec_recovered_recent: 14,
            ..Default::default()
        };
        let a_rad = classify_filtering(&radio);
        assert_eq!(a_rad.regime, CensorRegime::RadioBurstFading);
        assert_eq!(a_rad.recommended_carrier, "sbsx");
    }

    #[test]
    fn monitor_hysteresis_cooldown_and_recovery_alert() {
        let mut mon = CensorMonitor::default();
        let t0 = Instant::now();
        let cd = Duration::from_secs(300);

        let udp_drop = CensorEvidence {
            exits_total: 2,
            exits_up: 2,
            udp_loss_pct: 65.0,
            udp_ok_ratio: Some(0.10),
            tcp_or_wss_ok_ratio: Some(0.92),
            ..Default::default()
        };
        // Tick 1: pending hysteresis -> no alert yet
        let (_, a1) = mon.observe_at(udp_drop.clone(), t0, cd);
        assert!(a1.is_none());
        assert_eq!(mon.confirmed_regime(), CensorRegime::Clean);

        // Tick 2: confirmed -> emits Telegram alert
        let (_, a2) = mon.observe_at(udp_drop.clone(), t0 + Duration::from_secs(30), cd);
        assert!(a2.is_some());
        assert!(a2.unwrap().contains("UDP"));
        assert_eq!(mon.confirmed_regime(), CensorRegime::UdpThrottlingOrDrop);

        // Tick 3: same regime -> no duplicate spam
        let (_, a3) = mon.observe_at(udp_drop, t0 + Duration::from_secs(60), cd);
        assert!(a3.is_none());

        // Recovery back to Clean after 2 clean ticks -> emits recovery alert!
        let clean = CensorEvidence {
            exits_total: 2,
            exits_up: 2,
            rtt_ms: 40.0,
            baseline_rtt_ms: 38.0,
            goodput_kbps: 5000.0,
            ..Default::default()
        };
        let (_, r1) = mon.observe_at(clean.clone(), t0 + Duration::from_secs(90), cd);
        assert!(r1.is_none());
        let (_, r2) = mon.observe_at(clean, t0 + Duration::from_secs(120), cd);
        assert!(r2.is_some());
        assert!(r2.unwrap().contains("بازیابی"));
        assert_eq!(mon.confirmed_regime(), CensorRegime::Clean);
        assert_eq!(mon.history().len(), 2);
    }
    #[test]
    fn nan_evidence_does_not_classify_as_clean() {
        let ev = CensorEvidence {
            rtt_ms: f64::NAN,
            baseline_rtt_ms: f64::NAN,
            jitter_ms: f64::INFINITY,
            loss_pct: f64::NAN,
            udp_loss_pct: f64::NAN,
            goodput_kbps: f64::NAN,
            connect_fail_pct: f64::NAN,
            exits_total: 2,
            exits_up: 2,
            ..Default::default()
        };
        let a = classify_filtering(&ev);
        // Sanitized loss=100% must surface as some fault regime, not Clean.
        assert_ne!(a.regime, CensorRegime::Clean, "{}", a.summary_fa);
        assert!(a.evidence.loss_pct.is_finite() && a.evidence.rtt_ms.is_finite());
    }
}
