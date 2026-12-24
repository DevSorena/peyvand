//! Alerts (`src/alerts.rs`): tell the operator when a tunnel goes down, comes back, or when
//! Autopilot moves it. Two channels, both optional:
//!   * `--alert-webhook URL`            POST `{"source","host","text"}` as JSON
//!   * `--alert-telegram TOKEN:CHAT_ID` Telegram Bot API `sendMessage`
//! Environment fallbacks: `PEYVAND_ALERT_WEBHOOK`, `PEYVAND_ALERT_TELEGRAM`.
//!
//! Delivery uses the system `curl` (already a Peyvand prerequisite) so the binary needs no TLS
//! stack of its own. Secrets are handed to curl through a config on stdin, never on the command
//! line, so they do not show up in `ps`. Sending is best effort and never blocks the tunnel.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Default)]
pub struct AlertCfg {
    pub webhook: Option<String>,
    /// `(bot token, chat id)`
    pub telegram: Option<(String, String)>,
    /// Optional proxy URL (e.g. `socks5h://127.0.0.1:1088` via Tunnel Egress Bridge).
    pub proxy: Option<String>,
}

impl AlertCfg {
    pub fn parse_telegram(s: &str) -> Option<(String, String)> {
        let (tok, chat) = s.trim().rsplit_once(':')?;
        // Bot tokens are `<numeric bot id>:<secret>`; chat ids are numeric
        // (negative for groups/channels). Rejecting anything else here turns a
        // typo in the manager into a clear error instead of silent 400s.
        let (bot_id, secret) = tok.split_once(':')?;
        if bot_id.is_empty()
            || !bot_id.chars().all(|c| c.is_ascii_digit())
            || secret.is_empty()
            || !secret
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            || chat.parse::<i64>().is_err()
        {
            return None;
        }
        Some((tok.to_string(), chat.to_string()))
    }
    pub fn is_empty(&self) -> bool {
        self.webhook.is_none() && self.telegram.is_none()
    }

    /// Config from the environment (`PEYVAND_ALERT_TELEGRAM` = `BOT_TOKEN:CHAT_ID`,
    /// `PEYVAND_ALERT_WEBHOOK`, `PEYVAND_ALERT_PROXY`). Used by `peyvand alert-test`
    /// and by pair-test result reporting; the token is never printed.
    pub fn from_env() -> AlertCfg {
        AlertCfg {
            webhook: std::env::var("PEYVAND_ALERT_WEBHOOK")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            telegram: std::env::var("PEYVAND_ALERT_TELEGRAM")
                .ok()
                .and_then(|v| AlertCfg::parse_telegram(v.trim())),
            proxy: std::env::var("PEYVAND_ALERT_PROXY")
                .ok()
                .filter(|v| !v.trim().is_empty()),
        }
    }
}

/// Secrets must never reach a log line through `{:?}`.
impl std::fmt::Debug for AlertCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertCfg")
            .field("webhook", &self.webhook.as_ref().map(|_| "<redacted>"))
            .field(
                "telegram",
                &self
                    .telegram
                    .as_ref()
                    .map(|(_, chat)| format!("<redacted>:{chat}")),
            )
            .field("proxy", &self.proxy.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

pub struct Alerts {
    cfg: AlertCfg,
    host: String,
}

fn cfg_quote(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    )
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => o.push(' '),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// curl `-K -` config for the webhook channel.
pub fn webhook_config(url: &str, host: &str, text: &str) -> String {
    let body = format!(
        "{{\"source\":\"peyvand\",\"host\":{},\"text\":{}}}",
        json_str(host),
        json_str(text)
    );
    format!(
        "url = {}\nrequest = \"POST\"\nheader = \"Content-Type: application/json\"\ndata = {}\n",
        cfg_quote(url),
        cfg_quote(&body)
    )
}

/// Safely clips Telegram messages below the 4096-character Bot API limit so alerts never 400.
pub fn clip_telegram(s: &str) -> String {
    const MAX_CHARS: usize = 3800;
    if s.chars().count() <= MAX_CHARS {
        s.to_string()
    } else {
        let mut o: String = s.chars().take(MAX_CHARS).collect();
        o.push_str("\n…");
        o
    }
}

/// curl `-K -` config for Telegram.
pub fn telegram_config(token: &str, chat: &str, host: &str, text: &str) -> String {
    let clipped = clip_telegram(text);
    format!(
        "url = {}\ndata-urlencode = {}\ndata-urlencode = {}\n",
        cfg_quote(&format!("https://api.telegram.org/bot{token}/sendMessage")),
        cfg_quote(&format!("chat_id={chat}")),
        cfg_quote(&format!("text=[{host}] {clipped}")),
    )
}

fn curl(config: String) {
    let mut c = match Command::new("curl")
        .args(["-sS", "-m", "10", "-K", "-", "-o", "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return,
    };
    if let Some(mut si) = c.stdin.take() {
        let _ = si.write_all(config.as_bytes());
    }
    let _ = c.wait();
}

fn curl_capture(config: String) -> Option<String> {
    let mut c = Command::new("curl")
        .args(["-sS", "-m", "15", "-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut si) = c.stdin.take() {
        si.write_all(config.as_bytes()).ok()?;
    }
    let out = c.wait_with_output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Synchronous test message (`peyvand alert-test`, manager "test send").
/// Returns a human result; the token never appears in it or on any argv.
pub fn send_test(cfg: &AlertCfg) -> Result<String, String> {
    let host = std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let host = if host.is_empty() {
        "peyvand".to_string()
    } else {
        host
    };
    let text = format_event(
        &TunnelEvent::test(),
        crate::util::now_unix(),
        tz_offset_min(),
        0,
    );
    let proxy_line = cfg
        .proxy
        .as_ref()
        .map(|p| format!("proxy = {}\n", cfg_quote(p)))
        .unwrap_or_default();
    let mut sent = Vec::new();
    if let Some((tok, chat)) = &cfg.telegram {
        let body = curl_capture(format!(
            "{}{}",
            telegram_config(tok, chat, &host, &text),
            proxy_line.clone()
        ))
        .ok_or_else(|| "curl failed to run".to_string())?;
        if body.contains("\"ok\":true") {
            sent.push(format!("telegram chat {chat}"));
        } else {
            // Telegram error bodies carry a description, never the token.
            let desc = body.chars().take(200).collect::<String>();
            return Err(format!("telegram rejected the test message: {desc}"));
        }
    }
    if let Some(u) = &cfg.webhook {
        let _ = curl_capture(format!("{}{}", webhook_config(u, &host, &text), proxy_line));
        sent.push("webhook".to_string());
    }
    if sent.is_empty() {
        return Err(
            "no alert channel configured (set PEYVAND_ALERT_TELEGRAM=BOT_TOKEN:CHAT_ID)"
                .to_string(),
        );
    }
    Ok(format!("test event sent to {}", sent.join(", ")))
}

impl Alerts {
    pub fn new(cfg: AlertCfg) -> Option<std::sync::Arc<Alerts>> {
        if cfg.is_empty() {
            return None;
        }
        let host = std::fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        Some(std::sync::Arc::new(Alerts {
            cfg,
            host: if host.is_empty() {
                "peyvand".into()
            } else {
                host
            },
        }))
    }

    fn dispatch(&self, text: &str) {
        let mut jobs = Vec::new();
        let proxy_line = self
            .cfg
            .proxy
            .as_ref()
            .map(|p| format!("proxy = {}\n", cfg_quote(p)))
            .unwrap_or_default();
        if let Some(u) = &self.cfg.webhook {
            jobs.push(format!(
                "{}{}",
                webhook_config(u, &self.host, text),
                proxy_line.clone()
            ));
        }
        if let Some((t, c)) = &self.cfg.telegram {
            jobs.push(format!(
                "{}{}",
                telegram_config(t, c, &self.host, text),
                proxy_line
            ));
        }
        for j in jobs {
            match tokio::runtime::Handle::try_current() {
                Ok(h) => {
                    h.spawn_blocking(move || curl(j));
                }
                Err(_) => {
                    std::thread::spawn(move || curl(j));
                }
            }
        }
    }

    /// Structured tunnel event: Persian formatting + the shared anti-spam gate
    /// (per-kind cooldown with aggregation, hourly cap, daily summary counts).
    /// Returns true when the message was actually dispatched.
    pub fn send_event(&self, ev: &TunnelEvent) -> bool {
        let now = crate::util::now_unix();
        let aggregated = {
            let mut g = gate().lock().unwrap_or_else(|e| e.into_inner());
            g.admit(ev.kind.as_str(), ev.kind, now, AlertPolicy::from_env())
        };
        match aggregated {
            Some(agg) => {
                self.dispatch(&format_event(ev, now, tz_offset_min(), agg));
                true
            }
            None => false,
        }
    }

    /// Send the periodic (default daily) event summary when it is due.
    /// Cheap to call every monitor tick; a no-op until the window elapses.
    pub fn maybe_summary(&self) -> bool {
        let now = crate::util::now_unix();
        let text = {
            let mut g = gate().lock().unwrap_or_else(|e| e.into_inner());
            g.summary_if_due(now, AlertPolicy::from_env(), tz_offset_min())
        };
        match text {
            Some(t) => {
                self.dispatch(&t);
                true
            }
            None => false,
        }
    }

    /// Fire and forget free text. Identical repeats aggregate under one gate key
    /// (the Warning cooldown applies per distinct message, so repeats of the same
    /// text fold into one "+N similar" note while distinct messages still flow,
    /// bounded by the hourly cap).
    pub fn send(&self, text: &str) {
        let now = crate::util::now_unix();
        let key = format!("legacy:{}", text.chars().take(48).collect::<String>());
        let aggregated = {
            let mut g = gate().lock().unwrap_or_else(|e| e.into_inner());
            // Digest-like long reports must not be eaten by the cap.
            let kind = if text.chars().count() > 600 {
                EventKind::Digest
            } else {
                EventKind::Warning
            };
            g.admit(&key, kind, now, AlertPolicy::from_env())
        };
        if let Some(agg) = aggregated {
            if agg > 0 {
                self.dispatch(&format!("{text}\n(+{agg} پیام مشابه تجمیع شد)"));
            } else {
                self.dispatch(text);
            }
        }
    }

    /// High-priority censorship/outage alert: urgent kind, so it bypasses the
    /// hourly cap, but repeats inside the regime cooldown aggregate instead of
    /// flooding (a flapping regime used to send on every transition).
    pub fn send_urgent(&self, text: &str) {
        let now = crate::util::now_unix();
        let aggregated = {
            let mut g = gate().lock().unwrap_or_else(|e| e.into_inner());
            g.admit(
                EventKind::RegimeChange.as_str(),
                EventKind::RegimeChange,
                now,
                AlertPolicy::from_env(),
            )
        };
        if let Some(agg) = aggregated {
            if agg > 0 {
                self.dispatch(&format!(
                    "{text}\n(+{agg} تغییر رژیم مشابه در این فاصله تجمیع شد)"
                ));
            } else {
                self.dispatch(text);
            }
        }
    }
}
// ---------------------------------------------------------------------------------------------
// Tunnel events (v0.50): structured, readable Persian reports + anti-spam.
//
// Every producer (Autopilot, live_ops/censor, watchdog, pair-test) funnels through
// `Alerts::send_event` / `send` / `send_urgent`, and all of them share ONE process-wide
// anti-spam gate. That sharing matters: entry.rs builds a separate `Alerts` for the
// watchdog, the autopilot and live_ops, so per-instance throttles used to multiply.
// The gate enforces, per event kind: a cooldown (repeats inside it are aggregated and
// reported as "+N similar" on the next delivered message), an hourly cap for
// non-urgent kinds, and a periodic summary (default daily) instead of a flood.
// Env: PEYVAND_ALERT_MAX_PER_HOUR (default 20, 0 = no cap),
//      PEYVAND_ALERT_SUMMARY_SECS (default 86400, 0 = off).
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventKind {
    Switch,
    Down,
    Recovered,
    Failed,
    PathTest,
    RegimeChange,
    Warning,
    IntelCycle,
    Digest,
    Summary,
    Test,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Switch => "switch",
            Self::Down => "down",
            Self::Recovered => "recovered",
            Self::Failed => "failed",
            Self::PathTest => "path_test",
            Self::RegimeChange => "regime",
            Self::Warning => "warning",
            Self::IntelCycle => "intel_cycle",
            Self::Digest => "digest",
            Self::Summary => "summary",
            Self::Test => "test",
        }
    }
    pub fn icon(self) -> &'static str {
        match self {
            Self::Switch => "🔄",
            Self::Down => "🚨",
            Self::Recovered => "✅",
            Self::Failed => "❌",
            Self::PathTest => "🧪",
            Self::RegimeChange => "🛡️",
            Self::Warning => "⚠️",
            Self::IntelCycle => "🧠",
            Self::Digest => "📋",
            Self::Summary => "🗓️",
            Self::Test => "🔔",
        }
    }
    pub fn title_fa(self) -> &'static str {
        match self {
            Self::Switch => "سوییچ کریر/مسیر تانل",
            Self::Down => "قطعی تانل",
            Self::Recovered => "برگشت تانل",
            Self::Failed => "تلاش ناموفق برای جابجایی تانل",
            Self::PathTest => "نتیجه تست اتصال",
            Self::RegimeChange => "تغییر رژیم فیلترینگ",
            Self::Warning => "هشدار تانل",
            Self::IntelCycle => "چرخه هوش تانل (سنجش/یادگیری/تصمیم)",
            Self::Digest => "گزارش دوره‌ای تانل",
            Self::Summary => "خلاصه رویدادهای تانل",
            Self::Test => "پیام تست ربات رویدادهای پیوند",
        }
    }
    /// Minimum seconds between two delivered messages of this kind. Repeats inside
    /// the window are counted and aggregated, never silently lost.
    pub fn cooldown_secs(self) -> u64 {
        match self {
            Self::Down | Self::Recovered => 180,
            Self::Switch | Self::Failed => 120,
            Self::RegimeChange => 300,
            Self::PathTest => 60,
            Self::Warning => 300,
            // At most one cycle summary per hour even though the cycle itself
            // runs every 15 min; important decisions are separate events.
            Self::IntelCycle => 3600,
            Self::Digest | Self::Summary | Self::Test => 0,
        }
    }
    /// Urgent kinds bypass the hourly cap (their cooldown still applies, so a
    /// flapping tunnel cannot flood either).
    pub fn urgent(self) -> bool {
        matches!(self, Self::Down | Self::Recovered | Self::RegimeChange)
    }
    fn bypass_gate(self) -> bool {
        matches!(self, Self::Digest | Self::Summary | Self::Test)
    }
}

/// One quality reading attached to an event (before/after a switch, …).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct QualitySnap {
    pub rtt_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub goodput_kbps: Option<f64>,
}

impl QualitySnap {
    pub fn new(rtt_ms: f64, loss_pct: f64, jitter_ms: f64, goodput_kbps: f64) -> Self {
        let pos = |v: f64| {
            if v.is_finite() && v > 0.0 {
                Some(v)
            } else {
                None
            }
        };
        let nn = |v: f64| {
            if v.is_finite() && v >= 0.0 {
                Some(v)
            } else {
                None
            }
        };
        Self {
            rtt_ms: pos(rtt_ms),
            loss_pct: nn(loss_pct).map(|v| v.min(100.0)),
            jitter_ms: pos(jitter_ms),
            goodput_kbps: nn(goodput_kbps),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.rtt_ms.is_none()
            && self.loss_pct.is_none()
            && self.jitter_ms.is_none()
            && self.goodput_kbps.is_none()
    }
    pub fn format_fa(&self, label: &str) -> String {
        let f = |v: Option<f64>, unit: &str| match v {
            Some(x) => format!("{x:.0}{unit}"),
            None => "—".to_string(),
        };
        let loss = match self.loss_pct {
            Some(x) => format!("{x:.1}%"),
            None => "—".to_string(),
        };
        format!(
            "{label}: RTT {} | افت {} | جیتر {} | توان {}",
            f(self.rtt_ms, "ms"),
            loss,
            f(self.jitter_ms, "ms"),
            f(self.goodput_kbps, "kbps")
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct TunnelEvent {
    pub kind: EventKind,
    pub detail: String,
    pub from: String,
    pub to: String,
    pub reason: String,
    pub before: Option<QualitySnap>,
    pub after: Option<QualitySnap>,
    pub down_secs: Option<u64>,
    pub confidence: Option<u8>,
}

impl Default for EventKind {
    fn default() -> Self {
        Self::Warning
    }
}

impl TunnelEvent {
    fn base(kind: EventKind) -> Self {
        Self {
            kind,
            ..Default::default()
        }
    }
    pub fn switch(
        from: &str,
        to: &str,
        reason: &str,
        before: Option<QualitySnap>,
        after: Option<QualitySnap>,
    ) -> Self {
        Self {
            from: from.to_string(),
            to: to.to_string(),
            reason: reason.to_string(),
            before,
            after,
            ..Self::base(EventKind::Switch)
        }
    }
    pub fn down(detail: &str) -> Self {
        Self {
            detail: detail.to_string(),
            ..Self::base(EventKind::Down)
        }
    }
    pub fn recovered(down_secs: Option<u64>, detail: &str) -> Self {
        Self {
            down_secs,
            detail: detail.to_string(),
            ..Self::base(EventKind::Recovered)
        }
    }
    pub fn failed(detail: &str) -> Self {
        Self {
            detail: detail.to_string(),
            ..Self::base(EventKind::Failed)
        }
    }
    pub fn path_test(winner: &str, failover: &str, detail: &str) -> Self {
        Self {
            from: failover.to_string(),
            to: winner.to_string(),
            detail: detail.to_string(),
            ..Self::base(EventKind::PathTest)
        }
    }
    pub fn regime(from: &str, to: &str, confidence: Option<u8>, detail: &str) -> Self {
        Self {
            from: from.to_string(),
            to: to.to_string(),
            confidence,
            detail: detail.to_string(),
            ..Self::base(EventKind::RegimeChange)
        }
    }
    pub fn warning(detail: &str) -> Self {
        Self {
            detail: detail.to_string(),
            ..Self::base(EventKind::Warning)
        }
    }
    pub fn intel_cycle(detail: &str) -> Self {
        Self {
            detail: detail.to_string(),
            ..Self::base(EventKind::IntelCycle)
        }
    }
    pub fn digest(detail: &str) -> Self {
        Self {
            detail: detail.to_string(),
            ..Self::base(EventKind::Digest)
        }
    }
    pub fn test() -> Self {
        Self {
            detail: "اگر این پیام را می‌بینید، گزارش رویدادهای تانل (سوییچ، قطعی و برگشت، تغییر رژیم فیلترینگ، نتیجه تست اتصال) به این چت ارسال می‌شود.".to_string(),
            ..Self::base(EventKind::Test)
        }
    }
}

pub fn fa_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs} ثانیه")
    } else if secs < 3600 {
        let (m, s) = (secs / 60, secs % 60);
        if s == 0 {
            format!("{m} دقیقه")
        } else {
            format!("{m} دقیقه و {s} ثانیه")
        }
    } else {
        let (h, m) = (secs / 3600, (secs % 3600) / 60);
        if m == 0 {
            format!("{h} ساعت")
        } else {
            format!("{h} ساعت و {m} دقیقه")
        }
    }
}

/// `HH:MM` wall clock at `tz_offset_min` minutes east of UTC.
pub fn clock_str(now: u64, tz_offset_min: i64) -> String {
    let local = (now as i64 + tz_offset_min * 60).rem_euclid(86_400);
    format!("{:02}:{:02}", local / 3600, (local % 3600) / 60)
}

/// Readable Persian rendering of one event. `aggregated` = similar events that were
/// suppressed by the anti-spam gate since the last delivered message of this kind.
pub fn format_event(ev: &TunnelEvent, now: u64, tz_offset_min: i64, aggregated: u32) -> String {
    let mut s = format!(
        "{} پیوند | {} — ساعت {}\n",
        ev.kind.icon(),
        ev.kind.title_fa(),
        clock_str(now, tz_offset_min)
    );
    match ev.kind {
        EventKind::Switch => {
            s.push_str(&format!("از «{}» به «{}»\n", ev.from, ev.to));
            if !ev.reason.is_empty() {
                s.push_str(&format!("دلیل: {}\n", ev.reason));
            }
        }
        EventKind::PathTest => {
            s.push_str(&format!("برنده: {}\n", ev.to));
            if !ev.from.is_empty() {
                s.push_str(&format!("فیل‌اوور: {}\n", ev.from));
            }
        }
        EventKind::RegimeChange => {
            if !ev.from.is_empty() || !ev.to.is_empty() {
                s.push_str(&format!("از «{}» به «{}»", ev.from, ev.to));
                if let Some(c) = ev.confidence {
                    s.push_str(&format!(" (اطمینان {c}٪)"));
                }
                s.push('\n');
            }
        }
        EventKind::Recovered => {
            if let Some(d) = ev.down_secs {
                s.push_str(&format!("مدت قطعی: {}\n", fa_duration(d)));
            }
        }
        _ => {}
    }
    if let Some(q) = &ev.before {
        if !q.is_empty() {
            s.push_str(&q.format_fa("کیفیت قبل"));
            s.push('\n');
        }
    }
    if let Some(q) = &ev.after {
        if !q.is_empty() {
            s.push_str(&q.format_fa("کیفیت بعد"));
            s.push('\n');
        }
    }
    if !ev.detail.is_empty() {
        s.push_str(ev.detail.trim());
        s.push('\n');
    }
    if aggregated > 0 {
        s.push_str(&format!(
            "(+{aggregated} رویداد مشابه در این فاصله تجمیع شد)\n"
        ));
    }
    s.trim_end().to_string()
}

#[derive(Clone, Copy, Debug)]
pub struct AlertPolicy {
    pub max_per_hour: u32,
    pub summary_secs: u64,
}

impl Default for AlertPolicy {
    fn default() -> Self {
        Self {
            max_per_hour: 20,
            summary_secs: 86_400,
        }
    }
}

impl AlertPolicy {
    pub fn from_env() -> AlertPolicy {
        static P: OnceLock<AlertPolicy> = OnceLock::new();
        *P.get_or_init(|| AlertPolicy {
            max_per_hour: std::env::var("PEYVAND_ALERT_MAX_PER_HOUR")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(20)
                .min(1000),
            summary_secs: std::env::var("PEYVAND_ALERT_SUMMARY_SECS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(86_400)
                .min(7 * 86_400),
        })
    }
}

/// Pure anti-spam state machine (explicit clock, unit-tested). Keys are event-kind
/// names, or `legacy:<prefix>` for free-text sends so identical repeats aggregate.
#[derive(Debug, Default)]
pub struct AntiSpam {
    sent_at: VecDeque<u64>,
    last_by_key: HashMap<String, u64>,
    suppressed: HashMap<String, u32>,
    counts: HashMap<String, u32>,
    suppressed_total: HashMap<String, u32>,
    window_start: u64,
}

impl AntiSpam {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decide whether a message may go out now. `Some(aggregated)` = send it and
    /// mention that many suppressed repeats; `None` = suppress (and count) it.
    pub fn admit(
        &mut self,
        key: &str,
        kind: EventKind,
        now: u64,
        policy: AlertPolicy,
    ) -> Option<u32> {
        if self.window_start == 0 {
            self.window_start = now;
        }
        *self.counts.entry(key.to_string()).or_insert(0) += 1;
        if kind.bypass_gate() {
            return Some(0);
        }
        let cooling = self
            .last_by_key
            .get(key)
            .is_some_and(|t| now.saturating_sub(*t) < kind.cooldown_secs());
        while self
            .sent_at
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= 3600)
        {
            self.sent_at.pop_front();
        }
        let capped = policy.max_per_hour > 0
            && !kind.urgent()
            && self.sent_at.len() as u32 >= policy.max_per_hour;
        if cooling || capped {
            *self.suppressed.entry(key.to_string()).or_insert(0) += 1;
            *self.suppressed_total.entry(key.to_string()).or_insert(0) += 1;
            return None;
        }
        self.last_by_key.insert(key.to_string(), now);
        // Urgent kinds are exempt from the hourly cap, so they must not
        // consume cap slots either (else a down alert starves later
        // non-urgent events for the rest of the window).
        if !kind.urgent() {
            self.sent_at.push_back(now);
        }
        Some(self.suppressed.remove(key).unwrap_or(0))
    }

    /// Periodic summary text when the window elapsed and anything happened.
    /// Resets the counters either way so the next window starts clean.
    pub fn summary_if_due(
        &mut self,
        now: u64,
        policy: AlertPolicy,
        tz_offset_min: i64,
    ) -> Option<String> {
        if policy.summary_secs == 0 || self.window_start == 0 {
            return None;
        }
        if now.saturating_sub(self.window_start) < policy.summary_secs {
            return None;
        }
        let span = now.saturating_sub(self.window_start);
        self.window_start = now;
        if self.counts.is_empty() {
            return None;
        }
        let mut rows: Vec<(String, u32)> = self.counts.drain().collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut s = format!(
            "{} پیوند | {} — ساعت {}\nدر {} گذشته:\n",
            EventKind::Summary.icon(),
            EventKind::Summary.title_fa(),
            clock_str(now, tz_offset_min),
            fa_duration(span)
        );
        for (key, n) in &rows {
            let label = kind_label_fa(key);
            let sup = self.suppressed_total.get(key).copied().unwrap_or(0);
            if sup > 0 {
                s.push_str(&format!(
                    "• {label}: {n} رویداد ({sup} مورد تجمیع/سرکوب ضداسپم)\n"
                ));
            } else {
                s.push_str(&format!("• {label}: {n} رویداد\n"));
            }
        }
        self.suppressed.clear();
        self.suppressed_total.clear();
        Some(s.trim_end().to_string())
    }
}

fn kind_label_fa(key: &str) -> String {
    match key {
        "switch" => EventKind::Switch.title_fa().to_string(),
        "down" => EventKind::Down.title_fa().to_string(),
        "recovered" => EventKind::Recovered.title_fa().to_string(),
        "failed" => EventKind::Failed.title_fa().to_string(),
        "path_test" => EventKind::PathTest.title_fa().to_string(),
        "regime" => EventKind::RegimeChange.title_fa().to_string(),
        "warning" => EventKind::Warning.title_fa().to_string(),
        "intel_cycle" => EventKind::IntelCycle.title_fa().to_string(),
        other => other.strip_prefix("legacy:").unwrap_or(other).to_string(),
    }
}

fn gate() -> &'static Mutex<AntiSpam> {
    static G: OnceLock<Mutex<AntiSpam>> = OnceLock::new();
    G.get_or_init(|| Mutex::new(AntiSpam::new()))
}

fn tz_offset_min() -> i64 {
    crate::util::detect_tz_offset_min()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telegram_spec_parses() {
        assert_eq!(
            AlertCfg::parse_telegram("123456:AAH-x_y:-100200"),
            Some(("123456:AAH-x_y".into(), "-100200".into()))
        );
        assert_eq!(AlertCfg::parse_telegram("nochat"), None);
        assert_eq!(AlertCfg::parse_telegram("tok:"), None);
    }

    #[test]
    fn configs_escape_and_keep_secrets_off_argv() {
        let w = webhook_config("https://h.example/x?k=1", "ir-1", "down \"now\"\nline2");
        assert!(w.contains("url = \"https://h.example/x?k=1\""));
        assert!(
            w.contains("\\\"text\\\":\\\"down \\\\\\\"now\\\\\\\"\\\\nline2\\\""),
            "{w}"
        );
        let t = telegram_config("1:ABC", "-5", "ir-1", "x & y");
        assert!(t.contains("bot1:ABC/sendMessage") && t.contains("text=[ir-1] x & y"));
    }
    #[test]
    fn telegram_spec_rejects_garbage_chat_and_token() {
        assert_eq!(AlertCfg::parse_telegram("123456:AAH-x_y:notanumber"), None);
        assert_eq!(AlertCfg::parse_telegram("abc:AAH-x_y:-100"), None);
        assert_eq!(AlertCfg::parse_telegram("123456:bad secret:-100"), None);
        assert!(AlertCfg::parse_telegram(" 123456:AAH-x_y:42 ").is_some());
        let dbg = format!(
            "{:?}",
            AlertCfg {
                telegram: Some(("123456:SECRETVALUE".into(), "42".into())),
                webhook: Some("https://h.example/?k=SECRETVALUE".into()),
                proxy: None,
            }
        );
        assert!(!dbg.contains("SECRETVALUE"), "{dbg}");
    }

    #[test]
    fn switch_event_is_readable_persian_with_quality_numbers() {
        let ev = TunnelEvent::switch(
            "udp",
            "wss",
            "افت کیفیت (loss 30%)",
            Some(QualitySnap::new(320.0, 30.0, 90.0, 120.0)),
            Some(QualitySnap::new(85.0, 1.0, 6.0, 2400.0)),
        );
        // 2026-01-01 00:00 UTC + 3:30 = 03:30 Tehran wall clock.
        let t = format_event(&ev, 1_767_225_600, 210, 2);
        assert!(t.contains("سوییچ کریر/مسیر تانل"), "{t}");
        assert!(
            t.contains("از «udp» به «wss»") && t.contains("دلیل: افت کیفیت"),
            "{t}"
        );
        assert!(
            t.contains("کیفیت قبل: RTT 320ms | افت 30.0% | جیتر 90ms | توان 120kbps"),
            "{t}"
        );
        assert!(t.contains("کیفیت بعد: RTT 85ms"), "{t}");
        assert!(t.contains("(+2 رویداد مشابه"), "{t}");
        assert!(t.contains("ساعت 03:30"), "{t}");
    }

    #[test]
    fn down_recovered_pathtest_and_regime_events_format() {
        let down = format_event(&TunnelEvent::down("هیچ کریری پاسخ نمی‌دهد"), 0, 0, 0);
        assert!(
            down.contains("قطعی تانل") && down.contains("هیچ کریری"),
            "{down}"
        );
        let rec = format_event(&TunnelEvent::recovered(Some(754), ""), 0, 0, 0);
        assert!(
            rec.contains("برگشت تانل") && rec.contains("مدت قطعی: 12 دقیقه و 34 ثانیه"),
            "{rec}"
        );
        let pt = format_event(
            &TunnelEvent::path_test("sbsx (score 91)", "wss (score 80)", "12/14 متد تست شد"),
            0,
            0,
            0,
        );
        assert!(
            pt.contains("برنده: sbsx") && pt.contains("فیل‌اوور: wss"),
            "{pt}"
        );
        let rg = format_event(
            &TunnelEvent::regime("clean", "udp_throttling_or_drop", Some(88), "UDP بسته است"),
            0,
            0,
            0,
        );
        assert!(
            rg.contains("تغییر رژیم فیلترینگ") && rg.contains("اطمینان 88٪"),
            "{rg}"
        );
        assert_eq!(fa_duration(45), "45 ثانیه");
        assert_eq!(fa_duration(3600), "1 ساعت");
        assert_eq!(fa_duration(7260), "2 ساعت و 1 دقیقه");
    }

    #[test]
    fn antispam_cooldown_aggregates_repeats() {
        let pol = AlertPolicy {
            max_per_hour: 20,
            summary_secs: 86_400,
        };
        let mut g = AntiSpam::new();
        assert_eq!(g.admit("switch", EventKind::Switch, 1000, pol), Some(0));
        // Inside the 120 s switch cooldown: suppressed and counted.
        assert_eq!(g.admit("switch", EventKind::Switch, 1030, pol), None);
        assert_eq!(g.admit("switch", EventKind::Switch, 1060, pol), None);
        // A different kind is unaffected.
        assert_eq!(g.admit("down", EventKind::Down, 1060, pol), Some(0));
        // After cooldown the next switch carries the aggregated count.
        assert_eq!(g.admit("switch", EventKind::Switch, 1121, pol), Some(2));
    }

    #[test]
    fn antispam_hourly_cap_spares_urgent_kinds() {
        let pol = AlertPolicy {
            max_per_hour: 2,
            summary_secs: 0,
        };
        let mut g = AntiSpam::new();
        assert!(g.admit("warning", EventKind::Warning, 0, pol).is_some());
        assert!(g.admit("switch", EventKind::Switch, 400, pol).is_some());
        // Cap reached: non-urgent suppressed...
        assert_eq!(g.admit("failed", EventKind::Failed, 800, pol), None);
        // ...urgent down still goes out...
        assert!(g.admit("down", EventKind::Down, 800, pol).is_some());
        // ...and after an hour the window slides open again.
        assert!(g.admit("failed", EventKind::Failed, 3601, pol).is_some());
    }

    #[test]
    fn antispam_daily_summary_counts_and_resets() {
        let pol = AlertPolicy {
            max_per_hour: 20,
            summary_secs: 86_400,
        };
        let mut g = AntiSpam::new();
        let t0 = 1_000_000u64;
        g.admit("switch", EventKind::Switch, t0, pol);
        g.admit("switch", EventKind::Switch, t0 + 10, pol); // suppressed
        g.admit("down", EventKind::Down, t0 + 20, pol);
        assert!(
            g.summary_if_due(t0 + 3600, pol, 210).is_none(),
            "not due yet"
        );
        let s = g
            .summary_if_due(t0 + 86_400, pol, 210)
            .expect("daily summary");
        assert!(s.contains("خلاصه رویدادهای تانل"), "{s}");
        assert!(
            s.contains("سوییچ کریر/مسیر تانل: 2 رویداد (1 مورد تجمیع"),
            "{s}"
        );
        assert!(s.contains("قطعی تانل: 1 رویداد"), "{s}");
        // Counters reset: next window with no events sends nothing.
        assert!(g.summary_if_due(t0 + 2 * 86_400, pol, 210).is_none());
    }
}
