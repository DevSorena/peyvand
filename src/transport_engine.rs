//! Modular Transport Engine, Reproducible Benchmark & Carrier Extensions (`src/transport_engine.rs`).
//!
//! Optimized core (v0.22.9+):
//!   * `TransportRegistry`: full registration of every tunnel method with rich capability profiles.
//!   * Adaptive multi-metric scoring that weights carriers differently under loss / latency / censor pressure.
//!   * `HysteresisSelector` with adaptive margin + cooldown to prevent flapping while staying responsive.
//!   * Wire framers for QuicStream, KcpFec and WsH2.
//!
//! All carriers (TCP, Camo, UDP+ARQ, QUIC, KCP+FEC, WS/H2, WSS, Ktunnel, SSH-Bagher,
//! Spoof-WG, GRE-6to4, GRE-4in6) are first-class citizens of the optimization core.

use anyhow::{bail, Result};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CarrierKind {
    Tcp,
    TcpCamo,
    UdpArq,
    QuicStream,
    KcpFec,
    WsH2,
    WssCamo,
    Ktunnel,
    SshBagher,
    SpoofWg,
    Gre6to4,
    Gre4in6,
    Sbsx,
    Fountain,
    Baran,
    Kavir,
    Sarab,
    /// `sarab-asym://` asymmetric spoofed-downlink mode (opt-in only, never auto-generated).
    SarabAsym,
    Simorgh,
    Fhss,
    Chirp,
    Ark,
    Beacon,
    Wave,
    Zalzal,
    Shabnam,
    Sangar,
    Badsaba,
    /// `sadaf://` WebRTC Media-SRTP/DTLS covert tunnel.
    Sadaf,
    /// `nafas://` HTTP/3-QUIC frame-paced polymorphic tunnel.
    Nafas,
    /// `tufan://` entangled multi-carrier active bonding.
    Tufan,
    /// `peygham://` ultra-stealth CDN / DoH / fragmented-H2 fallback.
    Peygham,
    /// `gost://` first-class shorthand for Peyvand-Gost `relay+tls`.
    Gost,
    /// `peyvand-gost-relay-tls://` Peyvand-Gost relay over TLS.
    PeyvandGostRelayTls,
    /// `peyvand-gost-relay-wss://` Peyvand-Gost relay over WebSocket/TLS + multiplexed MWS.
    PeyvandGostRelayWss,
    /// `peyvand-gost-relay-quic://` Peyvand-Gost relay over QUIC.
    PeyvandGostRelayQuic,
    /// `peyvand-gost-relay-grpc://` Peyvand-Gost relay over gRPC.
    PeyvandGostRelayGrpc,
    /// `peyvand-gost-relay-h2://` Peyvand-Gost relay over HTTP/2.
    PeyvandGostRelayH2,
    /// `peyvand-gost-relay-kcp://` Peyvand-Gost relay over KCP for high packet loss.
    PeyvandGostRelayKcp,
    /// `peyvand-gost-relay-obfs://` Peyvand-Gost Obfs4-style / TLS obfuscation.
    PeyvandGostRelayObfs,
    /// `frp-quic` FRP over QUIC.
    FrpQuic,
    /// `frp-wss-cdn` FRP over WebSocket Secure + CDN fronting + TLS camouflage.
    FrpWssCdn,
    /// `frp-kcp-turbo` FRP over KCP anti-loss + mux + adaptive keepalives.
    FrpKcpTurbo,
    /// `frp-tcpmux-sni` FRP `tcpmux` HTTP CONNECT / TLS SNI multiplexing over port 443.
    FrpTcpmuxSni,
    /// `frp-xtcp` FRP P2P NAT traversal.
    FrpXtcp,
    /// `frp-sudp` FRP encrypted UDP tunneling.
    FrpSudp,
    /// `frp-stealth-tls` FRP TLS 1.3 + `disableCustomTLSFirstByte=true` + Proxy Protocol v2.
    FrpStealthTls,
}

impl CarrierKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CarrierKind::Tcp => "tcp",
            CarrierKind::TcpCamo => "tcp+camo",
            CarrierKind::UdpArq => "udp+arq",
            CarrierKind::QuicStream => "quic-stream",
            CarrierKind::KcpFec => "kcp-fec",
            CarrierKind::WsH2 => "ws-h2",
            CarrierKind::WssCamo => "wss",
            CarrierKind::Ktunnel => "ktunnel",
            CarrierKind::SshBagher => "ssh-bagher",
            CarrierKind::SpoofWg => "spoof-wg",
            CarrierKind::Gre6to4 => "gre-6to4",
            CarrierKind::Gre4in6 => "gre-4in6",
            CarrierKind::Sbsx => "sbsx",
            CarrierKind::Fountain => "fnt",
            CarrierKind::Baran => "baran",
            CarrierKind::Kavir => "kavir",
            CarrierKind::Sarab => "sarab",
            CarrierKind::SarabAsym => "sarab-asym",
            CarrierKind::Badsaba => "badsaba",
            CarrierKind::Simorgh => "simorgh",
            CarrierKind::Fhss => "fhss",
            CarrierKind::Chirp => "chirp",
            CarrierKind::Ark => "ark",
            CarrierKind::Beacon => "beacon",
            CarrierKind::Wave => "wave",
            CarrierKind::Zalzal => "zalzal",
            CarrierKind::Shabnam => "shabnam",
            CarrierKind::Sangar => "sangar",
            CarrierKind::Sadaf => "sadaf",
            CarrierKind::Nafas => "nafas",
            CarrierKind::Tufan => "tufan",
            CarrierKind::Peygham => "peygham",
            CarrierKind::Gost => "gost",
            CarrierKind::PeyvandGostRelayTls => "peyvand-gost-relay-tls",
            CarrierKind::PeyvandGostRelayWss => "peyvand-gost-relay-wss",
            CarrierKind::PeyvandGostRelayQuic => "peyvand-gost-relay-quic",
            CarrierKind::PeyvandGostRelayGrpc => "peyvand-gost-relay-grpc",
            CarrierKind::PeyvandGostRelayH2 => "peyvand-gost-relay-h2",
            CarrierKind::PeyvandGostRelayKcp => "peyvand-gost-relay-kcp",
            CarrierKind::PeyvandGostRelayObfs => "peyvand-gost-relay-obfs",
            CarrierKind::FrpQuic => "frp-quic",
            CarrierKind::FrpWssCdn => "frp-wss-cdn",
            CarrierKind::FrpKcpTurbo => "frp-kcp-turbo",
            CarrierKind::FrpTcpmuxSni => "frp-tcpmux-sni",
            CarrierKind::FrpXtcp => "frp-xtcp",
            CarrierKind::FrpSudp => "frp-sudp",
            CarrierKind::FrpStealthTls => "frp-stealth-tls",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(CarrierKind::Tcp),
            "tcp+camo" | "camo" => Some(CarrierKind::TcpCamo),
            "udp+arq" | "udp" => Some(CarrierKind::UdpArq),
            "quic-stream" | "quic" => Some(CarrierKind::QuicStream),
            "kcp-fec" | "kcp" => Some(CarrierKind::KcpFec),
            "ws-h2" | "ws" | "h2" => Some(CarrierKind::WsH2),
            "wss" | "wss+camo" => Some(CarrierKind::WssCamo),
            "ktunnel" | "k_tcpmux" => Some(CarrierKind::Ktunnel),
            "ssh" | "ssh-bagher" | "bagher" => Some(CarrierKind::SshBagher),
            "spoof" | "spoof-wg" => Some(CarrierKind::SpoofWg),
            "6to4" | "gre-6to4" => Some(CarrierKind::Gre6to4),
            "4in6" | "gre-4in6" => Some(CarrierKind::Gre4in6),
            "sbsx" | "sbs" | "radio" => Some(CarrierKind::Sbsx),
            "fnt" | "fountain" => Some(CarrierKind::Fountain),
            "baran" | "rain" => Some(CarrierKind::Baran),
            "kavir" | "conv-fec" => Some(CarrierKind::Kavir),
            "sarab" | "split" => Some(CarrierKind::Sarab),
            "sarab-asym" | "asym" => Some(CarrierKind::SarabAsym),
            "simorgh" | "swarm" => Some(CarrierKind::Simorgh),
            "fhss" | "pulse-fhss" => Some(CarrierKind::Fhss),
            "chirp" | "dsss" => Some(CarrierKind::Chirp),
            "ark" | "dtn" => Some(CarrierKind::Ark),
            "beacon" | "dns-beacon" => Some(CarrierKind::Beacon),
            "wave" | "wave-mesh" => Some(CarrierKind::Wave),
            "zalzal" | "rlnc" | "entangled" => Some(CarrierKind::Zalzal),
            "shabnam" | "0rtt" | "stateless" => Some(CarrierKind::Shabnam),
            "sangar" | "baton" | "markov" => Some(CarrierKind::Sangar),
            "sadaf" => Some(CarrierKind::Sadaf),
            "nafas" => Some(CarrierKind::Nafas),
            "tufan" | "entangled-multi" => Some(CarrierKind::Tufan),
            "peygham" | "cdn-h2" | "doh-fallback" => Some(CarrierKind::Peygham),
            "gost" | "go-gost" | "gost-relay" | "gost-tls" => Some(CarrierKind::Gost),
            "peyvand-gost-relay-tls" => Some(CarrierKind::PeyvandGostRelayTls),
            "peyvand-gost-relay-wss" => Some(CarrierKind::PeyvandGostRelayWss),
            "peyvand-gost-relay-quic" => Some(CarrierKind::PeyvandGostRelayQuic),
            "peyvand-gost-relay-grpc" => Some(CarrierKind::PeyvandGostRelayGrpc),
            "peyvand-gost-relay-h2" => Some(CarrierKind::PeyvandGostRelayH2),
            "peyvand-gost-relay-kcp" => Some(CarrierKind::PeyvandGostRelayKcp),
            "peyvand-gost-relay-obfs" => Some(CarrierKind::PeyvandGostRelayObfs),
            "frp-quic" => Some(CarrierKind::FrpQuic),
            "frp-wss-cdn" => Some(CarrierKind::FrpWssCdn),
            "frp-kcp-turbo" => Some(CarrierKind::FrpKcpTurbo),
            "frp-tcpmux-sni" => Some(CarrierKind::FrpTcpmuxSni),
            "frp-xtcp" => Some(CarrierKind::FrpXtcp),
            "frp-sudp" => Some(CarrierKind::FrpSudp),
            "frp-stealth-tls" => Some(CarrierKind::FrpStealthTls),
            "badsaba" | "dns" | "dns-lastresort" => Some(CarrierKind::Badsaba),
            _ => None,
        }
    }

    /// Whether `transport.rs` can really dial this carrier today. The scoring registry also
    /// profiles carriers that exist only as primitives / design notes (BARAN, KAVIR, SIMORGH,
    /// the radio-wave family, QUIC/KCP framers, the L3 GRE wraps); recommending one of those to an
    /// operator ("top=…") would hand them something `dial()` cannot connect. SARAB used to be in
    /// that list too until v0.41 gave it a real carrier. Keep this in step with
    /// `transport::needs_multi_transport`.
    pub fn is_dialable(self) -> bool {
        matches!(
            self,
            CarrierKind::Tcp
                | CarrierKind::TcpCamo
                | CarrierKind::UdpArq
                | CarrierKind::WsH2
                | CarrierKind::WssCamo
                | CarrierKind::Ktunnel
                | CarrierKind::SshBagher
                | CarrierKind::SpoofWg
                | CarrierKind::Sbsx
                | CarrierKind::Fountain
                | CarrierKind::Zalzal
                | CarrierKind::Shabnam
                | CarrierKind::Sarab
                | CarrierKind::SarabAsym
                | CarrierKind::Sangar
                | CarrierKind::Badsaba
                | CarrierKind::Sadaf
                | CarrierKind::Nafas
                | CarrierKind::Tufan
                | CarrierKind::Peygham
                | CarrierKind::Gost
                | CarrierKind::PeyvandGostRelayTls
                | CarrierKind::PeyvandGostRelayWss
                | CarrierKind::PeyvandGostRelayQuic
                | CarrierKind::PeyvandGostRelayGrpc
                | CarrierKind::PeyvandGostRelayH2
                | CarrierKind::PeyvandGostRelayKcp
                | CarrierKind::PeyvandGostRelayObfs
                | CarrierKind::FrpQuic
                | CarrierKind::FrpWssCdn
                | CarrierKind::FrpKcpTurbo
                | CarrierKind::FrpTcpmuxSni
                | CarrierKind::FrpXtcp
                | CarrierKind::FrpSudp
                | CarrierKind::FrpStealthTls
        )
    }
}

/// Rich capability profile used by the optimization core.
#[derive(Clone, Debug)]
pub struct CarrierDescriptor {
    pub kind: CarrierKind,
    pub supports_multiplex: bool,
    pub supports_migration: bool,
    pub supports_fec: bool,
    pub max_payload_bytes: usize,
    pub enabled: bool,
    /// Base preference when no live benchmark exists (higher = preferred under clean conditions).
    pub preference_base: f64,
    /// 0.0–1.0 how well the carrier tolerates packet loss (FEC carriers score high).
    pub loss_resilience: f64,
    /// 0.0–1.0 how sensitive the carrier is to high RTT (lower = better for long-haul).
    pub rtt_sensitivity: f64,
    /// Bonus applied under active probing / DPI pressure (Camo, WSS, Spoof score high).
    pub censor_resistance: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct BenchmarkSample {
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub loss_per_mille: u16,
    pub goodput_kbps: f64,
    pub timestamp_secs: u64,
}

impl BenchmarkSample {
    /// Classic composite score (kept for compatibility).
    pub fn quality_score(&self) -> f64 {
        self.quality_score_for(None)
    }

    /// Adaptive score that takes carrier capabilities into account.
    /// When `desc` is provided the scorer boosts FEC carriers under loss,
    /// Camo/WSS under high censor pressure, and penalises RTT-sensitive carriers.
    pub fn quality_score_for(&self, desc: Option<&CarrierDescriptor>) -> f64 {
        let gp_term = (self.goodput_kbps / 1000.0).min(250.0) * 1.6;
        let rtt_penalty = self.rtt_ms * 0.42;
        let jitter_penalty = self.jitter_ms * 0.75;
        let loss_raw = self.loss_per_mille as f64;

        let (loss_penalty, fec_bonus, censor_bonus, rtt_mod) = if let Some(d) = desc {
            let resilience = d.loss_resilience.clamp(0.0, 1.0);
            // High-resilience carriers suffer far less from loss
            let loss_pen = loss_raw * (2.8 - resilience * 2.2);
            let fec_b = if d.supports_fec && loss_raw > 15.0 {
                (loss_raw - 15.0) * 0.9 * resilience
            } else {
                0.0
            };
            let cens_b = d.censor_resistance * 8.0;
            let rtt_m = 1.0 + (d.rtt_sensitivity * 0.35);
            (loss_pen, fec_b, cens_b, rtt_m)
        } else {
            (loss_raw * 2.5, 0.0, 0.0, 1.0)
        };

        let score = 100.0 + gp_term - (rtt_penalty * rtt_mod) - jitter_penalty - loss_penalty
            + fec_bonus
            + censor_bonus;

        score.max(0.0)
    }
}

/// Active-probe evaluator computing RTT, Jitter (RFC 3550), Loss per-mille, and Goodput.
pub struct TransportBenchmark;

impl TransportBenchmark {
    pub fn evaluate_rtts_and_bytes(
        rtts: &[Duration],
        sent_probes: u32,
        bytes_transferred: u64,
        elapsed: Duration,
        now_secs: u64,
    ) -> BenchmarkSample {
        let recv_probes = rtts.len() as u32;
        let loss_per_mille = if sent_probes == 0 {
            0
        } else {
            let lost = sent_probes.saturating_sub(recv_probes);
            ((lost as u64 * 1000) / sent_probes as u64).min(1000) as u16
        };
        let mut rtt_ms = 0.0;
        let mut jitter_ms = 0.0;
        let mut prev_ms: Option<f64> = None;
        for d in rtts {
            let ms = d.as_secs_f64() * 1000.0;
            rtt_ms += ms;
            if let Some(p) = prev_ms {
                jitter_ms += (ms - p).abs();
            }
            prev_ms = Some(ms);
        }
        if !rtts.is_empty() {
            rtt_ms /= rtts.len() as f64;
        }
        if rtts.len() > 1 {
            jitter_ms /= (rtts.len() - 1) as f64;
        }
        let secs = elapsed.as_secs_f64().max(0.001);
        let goodput_kbps = (bytes_transferred as f64 * 8.0) / (secs * 1000.0);
        BenchmarkSample {
            rtt_ms,
            jitter_ms,
            loss_per_mille,
            goodput_kbps,
            timestamp_secs: now_secs,
        }
    }
}

/// Registry storing every tunnel method, live benchmarks, and the adaptive path selector.
/// Live benchmark samples older than this are treated as a cold start rather than truth.
pub const SAMPLE_TTL_SECS: u64 = 180;
/// Learned bias half-life; old rewards fade so a recovered carrier can climb back.
pub const BIAS_HALF_LIFE_SECS: u64 = 3600;

pub struct TransportRegistry {
    descriptors: Mutex<HashMap<CarrierKind, CarrierDescriptor>>,
    results: Mutex<HashMap<CarrierKind, BenchmarkSample>>,
    /// Online EWMA reward bias learned from live dial/session outcomes (-15.0..=+15.0).
    learned_bias: Mutex<HashMap<CarrierKind, f64>>,
    learned_bias_ts: Mutex<HashMap<CarrierKind, u64>>,
    selected: Mutex<Option<(CarrierKind, Instant)>>,
    /// Observed network context used to bias selection (loss / rtt pressure).
    context: Mutex<NetworkContext>,
    hysteresis_margin: f64,
    cooldown: Duration,
}

/// Lightweight view of current path conditions fed by health / intelligence modules.
#[derive(Clone, Copy, Debug, Default)]
pub struct NetworkContext {
    pub observed_loss_per_mille: u16,
    pub observed_rtt_ms: f64,
    pub censor_pressure: f64, // 0.0–1.0
}

impl Default for TransportRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TransportRegistry {
    /// Process-wide registry so live_ops / recovery can feed path intelligence into carrier selection.
    pub fn global() -> &'static TransportRegistry {
        static G: OnceLock<TransportRegistry> = OnceLock::new();
        G.get_or_init(TransportRegistry::new)
    }

    pub fn new() -> Self {
        let mut map = HashMap::new();

        // Full profiles for every tunnel method.
        // Columns: kind, mux, migration, fec, mtu, preference_base, loss_resilience, rtt_sensitivity, censor_resistance
        let profiles: &[(CarrierKind, bool, bool, bool, usize, f64, f64, f64, f64)] = &[
            (
                CarrierKind::Tcp,
                true,
                false,
                false,
                14336,
                88.0,
                0.15,
                0.55,
                0.10,
            ),
            (
                CarrierKind::TcpCamo,
                true,
                false,
                false,
                14336,
                96.0,
                0.20,
                0.50,
                0.95,
            ),
            (
                CarrierKind::UdpArq,
                true,
                true,
                false,
                1180,
                92.0,
                0.55,
                0.35,
                0.25,
            ),
            (
                CarrierKind::QuicStream,
                true,
                true,
                false,
                1200,
                94.0,
                0.60,
                0.30,
                0.40,
            ),
            (
                CarrierKind::KcpFec,
                true,
                true,
                true,
                1200,
                93.0,
                0.95,
                0.40,
                0.30,
            ),
            (
                CarrierKind::WsH2,
                true,
                false,
                false,
                14000,
                90.0,
                0.25,
                0.45,
                0.55,
            ),
            (
                CarrierKind::WssCamo,
                true,
                false,
                false,
                1360,
                97.0,
                0.30,
                0.40,
                0.98,
            ),
            (
                CarrierKind::Ktunnel,
                true,
                true,
                false,
                14336,
                95.0,
                0.50,
                0.35,
                0.45,
            ),
            (
                CarrierKind::SshBagher,
                true,
                false,
                false,
                14336,
                85.0,
                0.20,
                0.60,
                0.70,
            ),
            (
                CarrierKind::SpoofWg,
                false,
                false,
                false,
                1280,
                91.0,
                0.45,
                0.30,
                0.90,
            ),
            (
                CarrierKind::Gre6to4,
                false,
                false,
                false,
                1380,
                82.0,
                0.25,
                0.50,
                0.15,
            ),
            (
                CarrierKind::Gre4in6,
                false,
                false,
                false,
                1380,
                82.0,
                0.25,
                0.50,
                0.15,
            ),
            (
                CarrierKind::Sbsx,
                true,
                true,
                true,
                960,
                93.5,
                0.98,
                0.25,
                0.96,
            ),
            (
                CarrierKind::Fountain,
                true,
                true,
                true,
                1024,
                91.5,
                0.99,
                0.25,
                0.92,
            ),
            (
                CarrierKind::Baran,
                true,
                true,
                true,
                1100,
                92.0,
                0.99,
                0.20,
                0.94,
            ),
            (
                CarrierKind::Kavir,
                true,
                true,
                true,
                1024,
                91.0,
                0.96,
                0.15,
                0.91,
            ),
            (
                CarrierKind::Sarab,
                true,
                true,
                false,
                1180,
                90.5,
                0.70,
                0.25,
                0.95,
            ),
            // SARAB-ASYM: dialable when explicitly configured, but preference_base is kept
            // deliberately low and the auto cascade never generates it: the spoofed path
            // only exists where the Exit DC + receiver ISP allow forged sources, which the
            // built-in probe must confirm per-deployment before it earns real traffic.
            (
                CarrierKind::SarabAsym,
                true,
                true,
                false,
                1024,
                40.0,
                0.70,
                0.25,
                0.95,
            ),
            (
                CarrierKind::Simorgh,
                true,
                true,
                true,
                1120,
                92.2,
                0.97,
                0.12,
                0.96,
            ),
            (
                CarrierKind::Fhss,
                true,
                true,
                true,
                1080,
                91.2,
                0.92,
                0.20,
                0.95,
            ),
            (
                CarrierKind::Chirp,
                false,
                true,
                true,
                960,
                89.5,
                0.99,
                0.10,
                0.94,
            ),
            (
                CarrierKind::Ark,
                false,
                true,
                true,
                1024,
                86.0,
                0.99,
                0.05,
                0.92,
            ),
            (
                CarrierKind::Beacon,
                false,
                true,
                false,
                96,
                84.0,
                0.90,
                0.05,
                0.95,
            ),
            (
                CarrierKind::Wave,
                true,
                true,
                true,
                1080,
                90.0,
                0.94,
                0.18,
                0.93,
            ),
            (
                CarrierKind::Zalzal,
                true,
                true,
                true,
                960,
                96.5,
                0.99,
                0.18,
                0.98,
            ),
            (
                CarrierKind::Shabnam,
                true,
                true,
                false,
                1040,
                95.5,
                0.80,
                0.20,
                0.99,
            ),
            (
                CarrierKind::Sangar,
                true,
                true,
                false,
                12288,
                97.5,
                0.35,
                0.35,
                0.99,
            ),
            (
                CarrierKind::Badsaba,
                true,
                true,
                false,
                480,
                38.0,
                0.60,
                0.85,
                0.995,
            ),
            (
                CarrierKind::Sadaf,
                true,
                true,
                false,
                960,
                96.0,
                0.35,
                0.30,
                0.97,
            ),
            (
                CarrierKind::Nafas,
                true,
                true,
                true,
                1200,
                96.5,
                0.45,
                0.25,
                0.96,
            ),
            (
                CarrierKind::Tufan,
                true,
                true,
                false,
                1200,
                95.0,
                0.30,
                0.30,
                0.985,
            ),
            (
                CarrierKind::Peygham,
                true,
                false,
                false,
                1200,
                95.0,
                0.25,
                0.40,
                0.995,
            ),
            (
                CarrierKind::Gost,
                true,
                true,
                false,
                14336,
                93.5,
                0.20,
                0.35,
                0.97,
            ),
            (
                CarrierKind::PeyvandGostRelayTls,
                true,
                true,
                false,
                14336,
                93.0,
                0.20,
                0.35,
                0.97,
            ),
            (
                CarrierKind::PeyvandGostRelayWss,
                true,
                true,
                false,
                14336,
                94.0,
                0.25,
                0.40,
                0.98,
            ),
            (
                CarrierKind::PeyvandGostRelayQuic,
                true,
                true,
                false,
                1200,
                93.5,
                0.40,
                0.30,
                0.96,
            ),
            (
                CarrierKind::PeyvandGostRelayGrpc,
                true,
                true,
                false,
                14336,
                92.0,
                0.25,
                0.35,
                0.95,
            ),
            (
                CarrierKind::PeyvandGostRelayH2,
                true,
                true,
                false,
                14336,
                92.0,
                0.25,
                0.35,
                0.95,
            ),
            (
                CarrierKind::PeyvandGostRelayKcp,
                true,
                true,
                true,
                1200,
                91.0,
                0.95,
                0.35,
                0.90,
            ),
            (
                CarrierKind::PeyvandGostRelayObfs,
                true,
                true,
                false,
                14336,
                92.0,
                0.30,
                0.40,
                0.97,
            ),
            (
                CarrierKind::FrpQuic,
                true,
                true,
                false,
                1200,
                92.5,
                0.45,
                0.30,
                0.95,
            ),
            (
                CarrierKind::FrpWssCdn,
                true,
                true,
                false,
                14336,
                93.0,
                0.30,
                0.35,
                0.97,
            ),
            (
                CarrierKind::FrpKcpTurbo,
                true,
                true,
                true,
                1200,
                90.5,
                0.95,
                0.35,
                0.90,
            ),
            (
                CarrierKind::FrpTcpmuxSni,
                true,
                true,
                false,
                14336,
                93.0,
                0.25,
                0.35,
                0.97,
            ),
            (
                CarrierKind::FrpXtcp,
                true,
                true,
                false,
                14336,
                91.0,
                0.30,
                0.30,
                0.90,
            ),
            (
                CarrierKind::FrpSudp,
                true,
                true,
                false,
                1200,
                90.0,
                0.40,
                0.30,
                0.85,
            ),
            (
                CarrierKind::FrpStealthTls,
                true,
                true,
                false,
                14336,
                94.0,
                0.25,
                0.35,
                0.98,
            ),
        ];

        for &(kind, mux, mig, fec, mtu, pref, loss_r, rtt_s, cens) in profiles {
            map.insert(
                kind,
                CarrierDescriptor {
                    kind,
                    supports_multiplex: mux,
                    supports_migration: mig,
                    supports_fec: fec,
                    max_payload_bytes: mtu,
                    enabled: true,
                    preference_base: pref,
                    loss_resilience: loss_r,
                    rtt_sensitivity: rtt_s,
                    censor_resistance: cens,
                },
            );
        }

        Self {
            descriptors: Mutex::new(map),
            results: Mutex::new(HashMap::new()),
            learned_bias: Mutex::new(HashMap::new()),
            learned_bias_ts: Mutex::new(HashMap::new()),
            selected: Mutex::new(None),
            context: Mutex::new(NetworkContext::default()),
            hysteresis_margin: 0.12, // slightly tighter than before for faster reaction
            cooldown: Duration::from_secs(12),
        }
    }

    pub fn list_descriptors(&self) -> Vec<CarrierDescriptor> {
        let mut v: Vec<_> = self
            .descriptors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        v.sort_by_key(|d| d.kind.as_str());
        v
    }

    pub fn set_enabled(&self, kind: CarrierKind, enabled: bool) {
        if let Some(d) = self
            .descriptors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&kind)
        {
            d.enabled = enabled;
        }
    }

    pub fn update_context(&self, ctx: NetworkContext) {
        *self.context.lock().unwrap_or_else(|e| e.into_inner()) = ctx;
    }

    pub fn record_benchmark(&self, kind: CarrierKind, sample: BenchmarkSample) {
        self.results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(kind, sample);
    }

    pub fn get_benchmark(&self, kind: CarrierKind) -> Option<BenchmarkSample> {
        self.results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&kind)
            .copied()
    }

    /// Online carrier learning: updates a bounded EWMA reward bias from real dial/session outcomes.
    pub fn record_outcome(&self, kind: CarrierKind, ok: bool, rtt_ms: f64, loss_per_mille: u16) {
        let safe_rtt = if rtt_ms.is_finite() { rtt_ms } else { 250.0 };
        let target = if ok {
            let rtt_bonus = ((250.0 - safe_rtt.clamp(0.0, 250.0)) / 250.0) * 6.0;
            let loss_pen = (loss_per_mille as f64 / 100.0).min(8.0);
            (8.0 + rtt_bonus - loss_pen).clamp(-10.0, 15.0)
        } else {
            -12.0
        };
        let mut g = self.learned_bias.lock().unwrap_or_else(|e| e.into_inner());
        let e = g.entry(kind).or_insert(0.0);
        *e = (*e + 0.25 * (target - *e)).clamp(-15.0, 15.0);
        drop(g);
        self.learned_bias_ts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(kind, crate::util::now_unix());
    }

    pub fn learned_bias_for(&self, kind: CarrierKind) -> f64 {
        let bias = self
            .learned_bias
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&kind)
            .copied()
            .unwrap_or(0.0);
        let ts = self
            .learned_bias_ts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&kind)
            .copied()
            .unwrap_or(0);
        let age = crate::util::now_unix().saturating_sub(ts);
        if age == 0 || bias == 0.0 {
            return bias;
        }
        // Exponential decay toward zero; old rewards never pin a carrier forever.
        let kept = 0.5_f64.powf(age as f64 / BIAS_HALF_LIFE_SECS as f64);
        bias * kept
    }

    /// Core optimization entry-point.
    /// Selects the best carrier using adaptive scoring + hysteresis.
    pub fn select_best(&self, now: Instant) -> CarrierKind {
        let scored = self.score_all();
        let (cand_kind, cand_score) = scored
            .first()
            .copied()
            .unwrap_or((CarrierKind::TcpCamo, 50.0));

        let mut sel = self.selected.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cur_kind, since)) = *sel {
            if cur_kind == cand_kind {
                return cur_kind;
            }
            if cur_kind.is_dialable() {
                let cur_score = self.score_of(cur_kind);
                let elapsed = now.saturating_duration_since(since);
                // Adaptive hysteresis: a dramatic improvement shortens the guard; like-for-like
                // scoring keeps the incumbent and the challenger comparable.
                let margin = if cand_score > cur_score * 1.35 {
                    self.hysteresis_margin * 0.55
                } else {
                    self.hysteresis_margin
                };
                if elapsed < self.cooldown || cand_score <= cur_score * (1.0 + margin) {
                    return cur_kind;
                }
            }
        }
        *sel = Some((cand_kind, now));
        cand_kind
    }

    /// Force a re-evaluation ignoring cooldown (used after major path events).
    pub fn force_reselect(&self, now: Instant) -> CarrierKind {
        *self.selected.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.select_best(now)
    }

    /// Score every enabled carrier (used by multi-path and diagnostics).
    fn context_score(
        kind: CarrierKind,
        d: &CarrierDescriptor,
        sample: Option<&BenchmarkSample>,
        ctx: NetworkContext,
    ) -> f64 {
        let mut score = if let Some(s) = sample {
            s.quality_score_for(Some(d))
        } else {
            d.preference_base
        };
        if ctx.observed_loss_per_mille > 40 && d.supports_fec {
            score += if sample.is_some() { 12.0 } else { 9.0 } * d.loss_resilience;
        }
        if ctx.censor_pressure > 0.6 {
            score += if sample.is_some() { 10.0 } else { 7.0 } * d.censor_resistance;
        }
        if ctx.observed_rtt_ms > 180.0 {
            score -= 8.0 * d.rtt_sensitivity;
        }
        if ctx.censor_pressure >= 0.92 && ctx.observed_loss_per_mille >= 800 {
            if kind == CarrierKind::Badsaba {
                score += 68.0;
            } else if kind == CarrierKind::Beacon {
                score += 55.0;
            } else if matches!(
                kind,
                CarrierKind::Shabnam | CarrierKind::Sangar | CarrierKind::Sarab | CarrierKind::Gost
            ) {
                score += 14.0;
            }
        } else if kind == CarrierKind::Badsaba && ctx.censor_pressure < 0.75 {
            score -= 15.0;
        }
        score
    }

    fn fresh_sample<'a>(
        results: &'a HashMap<CarrierKind, BenchmarkSample>,
        kind: CarrierKind,
    ) -> Option<&'a BenchmarkSample> {
        results
            .get(&kind)
            .filter(|s| crate::util::now_unix().saturating_sub(s.timestamp_secs) <= SAMPLE_TTL_SECS)
    }

    fn score_all(&self) -> Vec<(CarrierKind, f64)> {
        let descs = self.descriptors.lock().unwrap_or_else(|e| e.into_inner());
        let results = self.results.lock().unwrap_or_else(|e| e.into_inner());
        let ctx = *self.context.lock().unwrap_or_else(|e| e.into_inner());
        let mut scored = Vec::with_capacity(descs.len());
        for (k, d) in descs.iter() {
            if !d.enabled {
                continue;
            }
            let sample = Self::fresh_sample(&results, *k);
            let bias = self.learned_bias_for(*k);
            let score = (Self::context_score(*k, d, sample, ctx) + bias).max(0.0);
            scored.push((*k, score));
        }
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored
    }

    /// Score one carrier using exactly the same scoring path as `score_all`.
    pub fn score_of(&self, kind: CarrierKind) -> f64 {
        self.score_all()
            .into_iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, s)| s)
            .unwrap_or(0.0)
    }

    /// Multi-path: return the top-N carriers ordered by adaptive score.
    /// Callers can open parallel tunnels or build a failover ordered list.
    /// Like `select_top_n` but never returns a carrier `transport::dial` cannot connect.
    pub fn select_top_n_dialable(&self, n: usize) -> Vec<CarrierKind> {
        self.score_all()
            .into_iter()
            .map(|(k, _)| k)
            .filter(|k| k.is_dialable())
            .take(n.max(1))
            .collect()
    }

    /// Ordered dialable carriers specifically ranked for wartime/blackout survival.
    pub fn select_wartime_survivors(&self, n: usize) -> Vec<CarrierKind> {
        let preferred = [
            CarrierKind::Badsaba,
            CarrierKind::Shabnam,
            CarrierKind::Sangar,
            CarrierKind::Sarab,
            CarrierKind::Zalzal,
            CarrierKind::WssCamo,
            CarrierKind::Sbsx,
        ];
        let descs = self.descriptors.lock().unwrap_or_else(|e| e.into_inner());
        preferred
            .into_iter()
            .filter(|k| descs.get(k).is_some_and(|d| d.enabled) && k.is_dialable())
            .take(n.max(1))
            .collect()
    }

    pub fn select_top_n(&self, n: usize) -> Vec<CarrierKind> {
        self.score_all()
            .into_iter()
            .take(n.max(1))
            .map(|(k, _)| k)
            .collect()
    }

    /// Multi-path failover group: primary + ordered backups that are sufficiently
    /// different in capability (prefers diversity: FEC + Camo + high-throughput).
    pub fn select_failover_group(&self, max_size: usize) -> Vec<CarrierKind> {
        let scored = self.score_all();
        if scored.is_empty() {
            return vec![CarrierKind::TcpCamo];
        }
        let descs = self.descriptors.lock().unwrap_or_else(|e| e.into_inner());
        let mut group = Vec::new();
        let mut has_fec = false;
        let mut has_camo = false;
        let mut has_mux = false;

        for (kind, _score) in scored {
            if group.len() >= max_size.max(1) {
                break;
            }
            let Some(d) = descs.get(&kind) else { continue };
            // Prefer diversity: once we have a strong FEC, a camo, and a mux carrier,
            // only add if score is still very high.
            let is_fec = d.supports_fec;
            let is_camo = d.censor_resistance >= 0.85;
            let is_mux = d.supports_multiplex;

            let already_covered = (is_fec && has_fec)
                || (is_camo && has_camo && !is_fec)
                || (is_mux && has_mux && !is_fec && !is_camo);
            if already_covered && group.len() >= 2 {
                continue;
            }
            group.push(kind);
            has_fec |= is_fec;
            has_camo |= is_camo;
            has_mux |= is_mux;
        }
        if group.is_empty() {
            group.push(CarrierKind::TcpCamo);
        }
        group
    }

    /// Convenience: push intelligence context into the optimization core AND active SBS-X sessions.
    pub fn ingest_intelligence_context(&self, loss_pm: u16, rtt_ms: f64, censor_pressure: f64) {
        let clamped_p = censor_pressure.clamp(0.0, 1.0);
        self.update_context(NetworkContext {
            observed_loss_per_mille: loss_pm,
            observed_rtt_ms: rtt_ms,
            censor_pressure: clamped_p,
        });
        crate::sbsx::update_intelligence_hints(loss_pm, rtt_ms, clamped_p);
    }
}

/// QUIC-style Stream Framer with 64-bit Connection ID & RFC 9000 STREAM frame header.
pub struct QuicStreamFramer;

impl QuicStreamFramer {
    pub fn encode_stream_frame(
        conn_id: u64,
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(27 + data.len());
        let frame_type = 0x0e | u8::from(fin); // STREAM + OFF + LEN + optional FIN
        out.push(frame_type);
        out.extend_from_slice(&conn_id.to_be_bytes());
        out.extend_from_slice(&stream_id.to_be_bytes());
        out.extend_from_slice(&offset.to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    pub fn decode_stream_frame(buf: &[u8]) -> Result<(u64, u64, u64, bool, &[u8])> {
        if buf.len() < 25 {
            bail!("QUIC stream frame too short");
        }
        let fin = (buf[0] & 0x01) != 0;
        let conn_id = u64::from_be_bytes(buf[1..9].try_into().unwrap());
        let stream_id = u64::from_be_bytes(buf[9..17].try_into().unwrap());
        let offset = u64::from_be_bytes(buf[17..25].try_into().unwrap());
        if buf.len() < 29 {
            bail!("QUIC stream frame missing length");
        }
        let len = u32::from_be_bytes(buf[25..29].try_into().unwrap()) as usize;
        if buf.len() < 29 + len {
            bail!("QUIC stream frame truncated");
        }
        Ok((conn_id, stream_id, offset, fin, &buf[29..29 + len]))
    }
}

/// Simple XOR-parity FEC used by KCP-style carriers.
pub struct KcpFecCarrier;

impl KcpFecCarrier {
    pub fn build_parity_shard(shards: &[&[u8]]) -> Vec<u8> {
        if shards.is_empty() {
            return Vec::new();
        }
        let max_len = shards.iter().map(|s| s.len()).max().unwrap_or(0);
        let mut parity = vec![0u8; max_len];
        for s in shards {
            for (i, &b) in s.iter().enumerate() {
                parity[i] ^= b;
            }
        }
        parity
    }

    pub fn recover_missing_shard(
        present: &[&[u8]],
        parity: &[u8],
        missing_len: usize,
    ) -> Result<Vec<u8>> {
        let mut recovered = parity.to_vec();
        if recovered.len() < missing_len {
            recovered.resize(missing_len, 0);
        }
        for s in present {
            for (i, &b) in s.iter().enumerate() {
                if i < recovered.len() {
                    recovered[i] ^= b;
                }
            }
        }
        recovered.truncate(missing_len);
        Ok(recovered)
    }
}

/// Minimal WebSocket / HTTP2 binary frame helpers.
pub struct WsH2Framer;

impl WsH2Framer {
    pub fn encode_ws_binary(payload: &[u8], mask_key: Option<[u8; 4]>) -> Result<Vec<u8>> {
        if payload.len() > 65535 {
            bail!("WS frame exceeds 65535 bytes");
        }
        let mask_bit = if mask_key.is_some() { 0x80 } else { 0x00 };
        let mut out = Vec::with_capacity(8 + payload.len());
        out.push(0x82); // FIN + Binary opcode
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        if let Some(m) = mask_key {
            out.extend_from_slice(&m);
            for (i, &b) in payload.iter().enumerate() {
                out.push(b ^ m[i % 4]);
            }
        } else {
            out.extend_from_slice(payload);
        }
        Ok(out)
    }

    pub fn decode_ws_binary(buf: &[u8]) -> Result<Vec<u8>> {
        if buf.len() < 4 || buf[0] != 0x82 || (buf[1] & 0x7f) != 126 {
            bail!("unsupported WS frame format");
        }
        let masked = (buf[1] & 0x80) != 0;
        let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        let hdr_len = if masked { 8 } else { 4 };
        if buf.len() != hdr_len + len {
            bail!("WS frame length mismatch");
        }
        if masked {
            let m = [buf[4], buf[5], buf[6], buf[7]];
            Ok(buf[8..]
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ m[i % 4])
                .collect())
        } else {
            Ok(buf[4..].to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_and_hysteresis_selector_prevent_flapping() {
        let reg = TransportRegistry::new();
        let t0 = Instant::now();
        let ts = crate::util::now_unix();

        let s_camo = TransportBenchmark::evaluate_rtts_and_bytes(
            &[Duration::from_millis(40), Duration::from_millis(42)],
            2,
            2_000_000,
            Duration::from_secs(1),
            ts,
        );
        reg.record_benchmark(CarrierKind::TcpCamo, s_camo);
        assert_eq!(reg.select_best(t0), CarrierKind::TcpCamo);

        // Slightly better score within cooldown/hysteresis must NOT flap
        let s_udp_marginal = TransportBenchmark::evaluate_rtts_and_bytes(
            &[Duration::from_millis(38), Duration::from_millis(38)],
            2,
            2_050_000,
            Duration::from_secs(1),
            ts + 1,
        );
        reg.record_benchmark(CarrierKind::UdpArq, s_udp_marginal);
        assert_eq!(
            reg.select_best(t0 + Duration::from_secs(5)),
            CarrierKind::TcpCamo
        );

        // Much better score after cooldown switches cleanly
        let s_udp_strong = TransportBenchmark::evaluate_rtts_and_bytes(
            &[Duration::from_millis(20), Duration::from_millis(20)],
            2,
            25_000_000,
            Duration::from_secs(1),
            ts + 2,
        );
        reg.record_benchmark(CarrierKind::UdpArq, s_udp_strong);
        assert_eq!(
            reg.select_best(t0 + Duration::from_secs(20)),
            CarrierKind::UdpArq
        );
    }

    #[test]
    fn adaptive_scoring_prefers_fec_under_loss() {
        let reg = TransportRegistry::new();
        let ts = crate::util::now_unix();
        reg.update_context(NetworkContext {
            observed_loss_per_mille: 80,
            observed_rtt_ms: 60.0,
            censor_pressure: 0.1,
        });

        let lossy = TransportBenchmark::evaluate_rtts_and_bytes(
            &[Duration::from_millis(55)],
            10,
            800_000,
            Duration::from_secs(1),
            ts,
        );
        // Simulate same raw sample for both carriers
        reg.record_benchmark(CarrierKind::Tcp, lossy);
        reg.record_benchmark(CarrierKind::Zalzal, lossy);

        let chosen = reg.select_best(Instant::now());
        assert_eq!(
            chosen,
            CarrierKind::Zalzal,
            "dialable FEC carrier must win under high loss"
        );
    }

    #[test]
    fn adaptive_scoring_prefers_camo_under_censor_pressure() {
        let reg = TransportRegistry::new();
        let ts = crate::util::now_unix();
        reg.update_context(NetworkContext {
            observed_loss_per_mille: 5,
            observed_rtt_ms: 45.0,
            censor_pressure: 0.85,
        });

        let clean = TransportBenchmark::evaluate_rtts_and_bytes(
            &[Duration::from_millis(40)],
            5,
            3_000_000,
            Duration::from_secs(1),
            ts,
        );
        reg.record_benchmark(CarrierKind::Tcp, clean);
        reg.record_benchmark(CarrierKind::WssCamo, clean);

        let chosen = reg.select_best(Instant::now());
        assert!(
            matches!(
                chosen,
                CarrierKind::WssCamo | CarrierKind::TcpCamo | CarrierKind::Sangar
            ),
            "Camouflage carriers must be preferred under high censor pressure"
        );
    }

    #[test]
    fn quic_kcp_fec_and_ws_framers_roundtrip() {
        let qf = QuicStreamFramer::encode_stream_frame(0x11223344, 4, 1024, true, b"quic-data");
        let (cid, sid, off, fin, data) = QuicStreamFramer::decode_stream_frame(&qf).unwrap();
        assert_eq!(
            (cid, sid, off, fin, data),
            (0x11223344, 4, 1024, true, &b"quic-data"[..])
        );

        let s1 = b"shard-one-1234";
        let s2 = b"shard-two-5678";
        let s3 = b"shard-tre-9012";
        let parity = KcpFecCarrier::build_parity_shard(&[s1, s2, s3]);
        let rec = KcpFecCarrier::recover_missing_shard(&[s1, s3], &parity, s2.len()).unwrap();
        assert_eq!(rec, s2);

        let ws =
            WsH2Framer::encode_ws_binary(b"hello-ws-h2", Some([0xaa, 0xbb, 0xcc, 0xdd])).unwrap();
        assert_eq!(WsH2Framer::decode_ws_binary(&ws).unwrap(), b"hello-ws-h2");
    }

    #[test]
    fn sbsx_registered_and_online_outcome_learning_adapts_selection() {
        let reg = TransportRegistry::new();
        assert_eq!(CarrierKind::from_str("sbsx"), Some(CarrierKind::Sbsx));
        assert_eq!(CarrierKind::from_str("gost"), Some(CarrierKind::Gost));
        assert_eq!(CarrierKind::Gost.as_str(), "gost");
        assert!(CarrierKind::Gost.is_dialable());
        reg.update_context(NetworkContext {
            observed_loss_per_mille: 120,
            observed_rtt_ms: 90.0,
            censor_pressure: 0.90,
        });
        for _ in 0..4 {
            reg.record_outcome(CarrierKind::Sbsx, true, 55.0, 10);
            reg.record_outcome(CarrierKind::Tcp, false, 0.0, 1000);
        }
        assert!(reg.learned_bias_for(CarrierKind::Sbsx) > 5.0);
        assert!(reg.learned_bias_for(CarrierKind::Tcp) < -5.0);
        let top = reg.select_top_n(3);
        assert!(top.contains(&CarrierKind::Sbsx));
    }

    #[test]
    fn ultra_carriers_registered_and_safe_against_nan() {
        let reg = TransportRegistry::new();
        assert_eq!(CarrierKind::from_str("baran"), Some(CarrierKind::Baran));
        assert_eq!(CarrierKind::from_str("fnt"), Some(CarrierKind::Fountain));
        assert_eq!(CarrierKind::from_str("kavir"), Some(CarrierKind::Kavir));
        assert_eq!(CarrierKind::from_str("sarab"), Some(CarrierKind::Sarab));
        assert_eq!(CarrierKind::from_str("simorgh"), Some(CarrierKind::Simorgh));
        assert_eq!(CarrierKind::from_str("fhss"), Some(CarrierKind::Fhss));
        assert_eq!(CarrierKind::from_str("chirp"), Some(CarrierKind::Chirp));
        assert_eq!(CarrierKind::from_str("ark"), Some(CarrierKind::Ark));
        assert_eq!(CarrierKind::from_str("beacon"), Some(CarrierKind::Beacon));
        assert_eq!(CarrierKind::from_str("wave"), Some(CarrierKind::Wave));
        reg.record_outcome(CarrierKind::Baran, true, f64::NAN, 10);
        assert!(reg.learned_bias_for(CarrierKind::Baran).is_finite());
        for _ in 0..5 {
            reg.record_outcome(CarrierKind::Baran, true, 40.0, 5);
        }
        assert!(reg.select_top_n(4).contains(&CarrierKind::Baran));
    }
}
