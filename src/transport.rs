//! Transport abstraction, encrypted capability negotiation, and secret-bound directional
//! Channel Binding for Entry <-> Bridge (SPEC §2.2, §3.1).
//!
//! Security model:
//!   * Keys derive via `HKDF-SHA256(salt = h, ikm = cb_secret)` where `cb_secret` is 32 CSPRNG
//!     bytes transmitted inside the encrypted Noise `READY v2` message.
//!   * Cryptographic anti-injection & anti-replay come from the 128-bit directional HMAC-SHA256
//!     bound to strict monotonic `seq` (`checked_add(1)`).
//!   * Honest caveat on length masking: XOR-masking the 2-byte length header is cosmetic parser
//!     hardening only; on-path observers still see TCP segment/frame sizes.

use crate::badsaba;
use crate::camo::{self, CamoCfg};
use crate::ktunnel;
use crate::link;
use crate::sangar;
use crate::sarab;
use crate::sarab_asym;
use crate::sbsx;
use crate::shabnam;
use crate::spoof_carrier;
use crate::ssh_carrier;
use crate::transport_engine::{CarrierKind, TransportRegistry};
use crate::transport_rank::{self, Kind as TKind};
use crate::udp_transport;
use crate::util::{ct_eq, BoxRw};
use crate::ws_transport;
use crate::zalzal;
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

pub const PROTO_VERSION: u8 = 1;
pub const FEAT_CHANNEL_BINDING: u16 = 1 << 0;
pub const FEAT_CAP_NEGOTIATION: u16 = 1 << 1;
pub const FEAT_GRACEFUL_DRAIN: u16 = 1 << 2;
pub const KNOWN_FEATURES_MASK: u16 =
    FEAT_CHANNEL_BINDING | FEAT_CAP_NEGOTIATION | FEAT_GRACEFUL_DRAIN;

pub const MAX_BOUND_FRAME: usize = 16 * 1024;
const BOUND_TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityHeader {
    pub version: u8,
    pub features: u16,
    pub reserved: u8,
}

impl CapabilityHeader {
    pub const fn current(features: u16) -> Self {
        Self {
            version: PROTO_VERSION,
            features: features & KNOWN_FEATURES_MASK,
            reserved: 0,
        }
    }

    pub fn encode(self) -> [u8; 4] {
        let fb = self.features.to_be_bytes();
        [self.version, fb[0], fb[1], 0]
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 4 {
            bail!("capability header too short");
        }
        if b[0] != PROTO_VERSION {
            bail!("unsupported protocol version {}", b[0]);
        }
        let raw_feats = u16::from_be_bytes([b[1], b[2]]);
        Ok(Self {
            version: b[0],
            features: raw_feats & KNOWN_FEATURES_MASK,
            reserved: 0,
        })
    }

    pub fn negotiate(local: u16, remote: u16) -> u16 {
        (local & remote) & KNOWN_FEATURES_MASK
    }
}

pub trait Transport: Send + Sync {
    fn name(&self) -> &'static str;
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>>;
}

/// Delay before the next resolved address is raced (see `util::connect_race`).
const RACE_STAGGER: Duration = Duration::from_millis(250);

pub struct TcpTransport {
    pub connect_timeout: Duration,
}

impl Transport for TcpTransport {
    fn name(&self) -> &'static str {
        "tcp"
    }

    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(async move {
            let tcp = timeout(
                self.connect_timeout,
                crate::util::connect_race(addr, RACE_STAGGER),
            )
            .await??;
            link::tune(&tcp);
            Ok(Box::new(tcp) as BoxRw)
        })
    }
}

pub struct CamoTransport {
    pub cfg: CamoCfg,
    pub connect_timeout: Duration,
}

impl Transport for CamoTransport {
    fn name(&self) -> &'static str {
        "tcp+camo"
    }

    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(async move {
            let tcp = timeout(
                self.connect_timeout,
                crate::util::connect_race(addr, RACE_STAGGER),
            )
            .await??;
            link::tune(&tcp);
            camo::client(tcp, &self.cfg).await
        })
    }
}

/// Reliable HMAC-authenticated UDP Carrier Transport (`udp://HOST:PORT`).
pub struct UdpTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for UdpTransport {
    fn name(&self) -> &'static str {
        "udp+arq"
    }

    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        let clean = addr.strip_prefix("udp://").unwrap_or(addr).to_string();
        Box::pin(async move {
            udp_transport::connect(&clean, &self.auth_key, self.connect_timeout).await
        })
    }
}

/// Scheme-aware transport router: dials `udp://HOST:PORT` via `UdpTransport` and
/// plain/camouflaged TCP addresses via `CamoTransport` or `TcpTransport`.
/// Multi-Flow FakeTLS-Mux Carrier Transport (`ktunnel://HOST:PORT`).
pub struct KtunnelTransport {
    pub auth_key: Vec<u8>,
    pub flow_count: usize,
    pub connect_timeout: Duration,
}

impl Transport for KtunnelTransport {
    fn name(&self) -> &'static str {
        "ktunnel+mux"
    }

    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        let clean = addr.strip_prefix("ktunnel://").unwrap_or(addr).to_string();
        let flows = self.flow_count;
        Box::pin(async move {
            ktunnel::connect(&clean, &self.auth_key, flows, self.connect_timeout).await
        })
    }
}

/// SBS-X Radio & Side-by-Side Hostile-Network Transport (`sbsx://HOST:PORT[+SEC:PORT]`).
pub struct SbsxTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for SbsxTransport {
    fn name(&self) -> &'static str {
        "sbsx+rs-fec"
    }

    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        let clean = addr.strip_prefix("sbsx://").unwrap_or(addr).to_string();
        Box::pin(async move { sbsx::connect(&clean, &self.auth_key, self.connect_timeout).await })
    }
}

/// ZALZAL Multi-Lane GF(256) RLNC Transport (`zalzal://HOST:PORT[+SEC:PORT]`).
pub struct ZalzalTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for ZalzalTransport {
    fn name(&self) -> &'static str {
        "zalzal+rlnc"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        let clean = addr.to_string();
        Box::pin(async move { zalzal::connect(&clean, &self.auth_key, self.connect_timeout).await })
    }
}

/// SHABNAM Zero-Handshake Stateless Asymmetric Transport (`shabnam://HOST:PORT[?cloak=quic|rtp|dns]`).
pub struct ShabnamTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for ShabnamTransport {
    fn name(&self) -> &'static str {
        "shabnam+0rtt"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        let clean = addr.to_string();
        Box::pin(
            async move { shabnam::connect(&clean, &self.auth_key, self.connect_timeout).await },
        )
    }
}

/// `badsaba://` URI for the `auto://` cascade, built from `PEYVAND_BADSABA_ZONE` and (optionally)
/// `PEYVAND_BADSABA_TARGET`; the target defaults to the auto address' host on UDP/53.
fn badsaba_auto_uri(auto_addr: &str) -> Option<String> {
    let zone = std::env::var("PEYVAND_BADSABA_ZONE").ok()?;
    let zone = zone.trim().trim_matches('.');
    if zone.is_empty() {
        return None;
    }
    let target = match std::env::var("PEYVAND_BADSABA_TARGET") {
        Ok(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => {
            let host = auto_addr
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(auto_addr);
            format!("{host}:53")
        }
    };
    Some(format!("badsaba://{target}/{zone}"))
}

/// SARAB Asymmetric Uplink/Downlink + Rotating PolyFrame Cover Transport
/// (`sarab://UP_HOST:UP_PORT[+DOWN_HOST:DOWN_PORT]`).
pub struct SarabTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for SarabTransport {
    fn name(&self) -> &'static str {
        "sarab+mirage"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        let clean = addr.to_string();
        Box::pin(async move { sarab::connect(&clean, &self.auth_key, self.connect_timeout).await })
    }
}

/// SARAB-ASYM asymmetric spoofed-downlink mode
/// (`sarab-asym://EXIT:PORT?spoof=IRAN_IP[:PORT][&down=IP:PORT]`). Separate opt-in mode:
/// requests/ACK/control via the Iran Entry, bulk download Exit -> receiver directly with
/// the Iran source forged. Never generated by the auto cascade; operator-selected only.
pub struct SarabAsymTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for SarabAsymTransport {
    fn name(&self) -> &'static str {
        "sarab-asym+spoof-down"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        let clean = addr.to_string();
        Box::pin(
            async move { sarab_asym::connect(&clean, &self.auth_key, self.connect_timeout).await },
        )
    }
}

/// SANGAR Anti-Guillotine TCP-443 Baton-Relay Transport (`sangar://HOST:PORT`).
pub struct SangarTransport {
    pub cfg: CamoCfg,
    pub connect_timeout: Duration,
}

impl Transport for SangarTransport {
    fn name(&self) -> &'static str {
        "sangar+markov"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        let clean = addr.to_string();
        Box::pin(async move { sangar::connect(&clean, &self.cfg, self.connect_timeout).await })
    }
}

/// `sadaf://` - WebRTC Media-SRTP/DTLS Covert Tunnel (20ms paced SRTP + STUN).
pub struct SadafTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for SadafTransport {
    fn name(&self) -> &'static str {
        "sadaf+srtp"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(
            async move { crate::sadaf::connect(addr, &self.auth_key, self.connect_timeout).await },
        )
    }
}

/// `nafas://` - HTTP/3-QUIC Frame-Paced Polymorphic Tunnel + adaptive FEC.
pub struct NafasTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for NafasTransport {
    fn name(&self) -> &'static str {
        "nafas+quic-h3"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(
            async move { crate::nafas::connect(addr, &self.auth_key, self.connect_timeout).await },
        )
    }
}

/// `tufan://` - Entangled Multi-Carrier Active Bonding.
pub struct TufanTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for TufanTransport {
    fn name(&self) -> &'static str {
        "tufan+bond"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(
            async move { crate::tufan::connect(addr, &self.auth_key, self.connect_timeout).await },
        )
    }
}

/// `peygham://` - Ultra-Stealth CDN / DoH / Fragmented-H2 Fallback.
pub struct PeyghamTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for PeyghamTransport {
    fn name(&self) -> &'static str {
        "peygham+h2-doh"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(async move {
            crate::peygham::connect(addr, &self.auth_key, self.connect_timeout).await
        })
    }
}

pub fn needs_multi_transport(exits: &[String]) -> bool {
    exits.iter().any(|e| {
        e.starts_with("sbsx://")
            || e.starts_with("zalzal://")
            || e.starts_with("shabnam://")
            || e.starts_with("sarab://")
            || e.starts_with("sarab-asym://")
            || e.starts_with("badsaba://")
            || e.starts_with("sangar://")
            || e.starts_with("sadaf://")
            || e.starts_with("nafas://")
            || e.starts_with("tufan://")
            || e.starts_with("peygham://")
            || e.starts_with("gost://")
            || e.starts_with("peyvand-gost-relay-tls://")
            || e.starts_with("peyvand-gost-relay-wss://")
            || e.starts_with("peyvand-gost-relay-quic://")
            || e.starts_with("peyvand-gost-relay-grpc://")
            || e.starts_with("peyvand-gost-relay-h2://")
            || e.starts_with("peyvand-gost-relay-kcp://")
            || e.starts_with("peyvand-gost-relay-obfs://")
            || e.starts_with("frp-quic://")
            || e.starts_with("frp-wss-cdn://")
            || e.starts_with("frp-kcp-turbo://")
            || e.starts_with("frp-tcpmux-sni://")
            || e.starts_with("frp-xtcp://")
            || e.starts_with("frp-sudp://")
            || e.starts_with("frp-stealth-tls://")
            || e.starts_with("fnt://")
            || e.starts_with("udp://")
            || e.starts_with("ktunnel://")
            || e.starts_with("auto://")
            || e.starts_with("ws://")
            || e.starts_with("wss://")
            || e.starts_with("ssh://")
            || e.starts_with("spoof://")
    })
}

pub fn requires_carrier_secret(exits: &[String]) -> bool {
    exits.iter().any(|e| {
        e.starts_with("sbsx://")
            || e.starts_with("zalzal://")
            || e.starts_with("shabnam://")
            || e.starts_with("sarab://")
            || e.starts_with("sarab-asym://")
            || e.starts_with("badsaba://")
            || e.starts_with("sangar://")
            || e.starts_with("sadaf://")
            || e.starts_with("nafas://")
            || e.starts_with("tufan://")
            || e.starts_with("peygham://")
            || e.starts_with("gost://")
            || e.starts_with("peyvand-gost-relay-tls://")
            || e.starts_with("peyvand-gost-relay-wss://")
            || e.starts_with("peyvand-gost-relay-quic://")
            || e.starts_with("peyvand-gost-relay-grpc://")
            || e.starts_with("peyvand-gost-relay-h2://")
            || e.starts_with("peyvand-gost-relay-kcp://")
            || e.starts_with("peyvand-gost-relay-obfs://")
            || e.starts_with("fnt://")
            || e.starts_with("udp://")
            || e.starts_with("ktunnel://")
            || e.starts_with("wss://")
    })
}

pub struct WsTransport {
    pub auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

impl Transport for WsTransport {
    fn name(&self) -> &'static str {
        "ws"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(async move {
            ws_transport::connect_ws(addr, &self.auth_key, self.connect_timeout).await
        })
    }
}

pub struct WssTransport {
    pub cfg: CamoCfg,
    pub connect_timeout: Duration,
}

impl Transport for WssTransport {
    fn name(&self) -> &'static str {
        "wss"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(
            async move { ws_transport::connect_wss(addr, &self.cfg, self.connect_timeout).await },
        )
    }
}

pub struct SshTransport {
    pub connect_timeout: Duration,
}

impl Transport for SshTransport {
    fn name(&self) -> &'static str {
        "ssh+bagher"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(async move { ssh_carrier::connect_ssh(addr, self.connect_timeout).await })
    }
}

pub struct SpoofTransport {
    pub connect_timeout: Duration,
}

impl Transport for SpoofTransport {
    fn name(&self) -> &'static str {
        "spoof+wg"
    }
    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(async move { spoof_carrier::connect_spoof(addr, self.connect_timeout).await })
    }
}

pub struct AutoTransport {
    pub camo: Option<CamoCfg>,
    pub udp_auth_key: Vec<u8>,
    pub connect_timeout: Duration,
}

/// Per-stage time budgets for the `auto://` cascade, summing to at most `total`.
///
/// Live-test bug: every stage got `connect_timeout / 4` (5 s at the 20 s default) and
/// the stages ran sbsx -> udp -> ktunnel -> wss -> tcp, so four dead carriers burned
/// the whole budget (and the Entry's shorter outer dial timeout) before the tcp stage
/// that pair-test proved works was ever tried — `auto://` members never came up.
/// Now non-tcp stages share the budget with a hard 3 s cap each, and the tcp stage
/// keeps a reserved slice (total/4, clamped 2..5 s) plus whatever the caps left over,
/// wherever the ranker ordered it.
pub fn auto_stage_budgets(total: Duration, kinds: &[TKind]) -> Vec<Duration> {
    if kinds.is_empty() {
        return Vec::new();
    }
    let has_tcp = kinds.iter().any(|k| *k == TKind::Tcp);
    let non_tcp = kinds.iter().filter(|k| **k != TKind::Tcp).count();
    if !has_tcp || non_tcp == 0 {
        let each = total / kinds.len() as u32;
        return vec![each; kinds.len()];
    }
    let reserve = (total / 4)
        .clamp(Duration::from_secs(2), Duration::from_secs(5))
        .min(total);
    let share = (total - reserve) / non_tcp as u32;
    let each = share.clamp(Duration::from_millis(500), Duration::from_secs(3));
    // If the 500 ms floor would overshoot the total, shrink back to the exact share.
    let each = if each * non_tcp as u32 + reserve > total {
        share
    } else {
        each
    };
    let tcp_budget = total - each * non_tcp as u32;
    kinds
        .iter()
        .map(|k| if *k == TKind::Tcp { tcp_budget } else { each })
        .collect()
}

impl AutoTransport {
    /// Plain TCP (optionally camo-wrapped) stage of `auto://`.
    async fn tcp_stage(&self, addr: &str, stage_timeout: Duration) -> Result<BoxRw> {
        let tcp = timeout(stage_timeout, crate::util::connect_race(addr, RACE_STAGGER)).await??;
        link::tune(&tcp);
        match &self.camo {
            Some(cfg) => camo::client(tcp, cfg).await,
            None => Ok(Box::new(tcp) as BoxRw),
        }
    }
}

impl Transport for AutoTransport {
    fn name(&self) -> &'static str {
        if self.camo.is_some() {
            "auto(sbsx/udp+fec/ktunnel/wss/ws/camo/ssh/spoof/tcp)"
        } else {
            "auto(sbsx/udp+fec/ktunnel/ws/ssh/spoof/tcp)"
        }
    }

    fn dial<'a>(
        &'a self,
        addr: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<BoxRw>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(auto_addr) = addr.strip_prefix("auto://") {
                // Carriers available for this configuration, in the static default order; the
                // live ranking (`transport_rank`) only re-orders them, it never removes one.
                let vanguard_auto = matches!(
                    std::env::var("PEYVAND_AUTO_VANGUARD")
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase()
                        .as_str(),
                    "1" | "on" | "true" | "yes"
                );
                let mut default: Vec<TKind> = Vec::with_capacity(8);
                if !self.udp_auth_key.is_empty() {
                    if vanguard_auto {
                        default.push(TKind::Zalzal);
                        default.push(TKind::Shabnam);
                        default.push(TKind::Sarab);
                    }
                    default.push(TKind::Sbsx);
                    default.push(TKind::Udp);
                    default.push(TKind::Ktunnel);
                }
                if self.camo.is_some() {
                    if vanguard_auto {
                        default.push(TKind::Sangar);
                    }
                    default.push(TKind::Wss);
                }
                default.push(TKind::Tcp);
                // DNS-shaped last resort: only offered when the operator configured a zone
                // (`PEYVAND_BADSABA_ZONE`), because it needs NS delegation or a direct :53 Exit.
                if !self.udp_auth_key.is_empty() && badsaba_auto_uri(auto_addr).is_some() {
                    default.push(TKind::Badsaba);
                }
                let mut last_err: Option<anyhow::Error> = None;
                let ordered = transport_rank::order(auto_addr, &default);
                let budgets = auto_stage_budgets(self.connect_timeout, &ordered);
                for (kind, stage_timeout) in ordered.into_iter().zip(budgets) {
                    let t0 = std::time::Instant::now();
                    // Hard per-stage deadline: a carrier that ignores its timeout
                    // parameter must not eat the tcp stage's reserved slice.
                    let stage = async {
                        match kind {
                            TKind::Zalzal => {
                                zalzal::connect(auto_addr, &self.udp_auth_key, stage_timeout).await
                            }
                            TKind::Shabnam => {
                                shabnam::connect(auto_addr, &self.udp_auth_key, stage_timeout).await
                            }
                            TKind::Sarab => {
                                sarab::connect(auto_addr, &self.udp_auth_key, stage_timeout).await
                            }
                            TKind::Badsaba => match badsaba_auto_uri(auto_addr) {
                                // DNS round trips are slow: give the stage a floor of 6 s.
                                Some(uri) => {
                                    badsaba::connect(
                                        &uri,
                                        &self.udp_auth_key,
                                        stage_timeout.max(Duration::from_secs(6)),
                                    )
                                    .await
                                }
                                None => Err(anyhow::anyhow!("auto: badsaba zone not configured")),
                            },
                            TKind::Sangar => match &self.camo {
                                Some(cfg) => sangar::connect(auto_addr, cfg, stage_timeout).await,
                                None => Err(anyhow::anyhow!("auto: sangar needs camo config")),
                            },
                            TKind::Sbsx => {
                                sbsx::connect(auto_addr, &self.udp_auth_key, stage_timeout).await
                            }
                            TKind::Udp => {
                                udp_transport::connect(auto_addr, &self.udp_auth_key, stage_timeout)
                                    .await
                            }
                            TKind::Ktunnel => {
                                ktunnel::connect(
                                    auto_addr,
                                    &self.udp_auth_key,
                                    ktunnel::DEFAULT_KTUN_FLOWS,
                                    stage_timeout,
                                )
                                .await
                            }
                            TKind::Wss => match &self.camo {
                                Some(cfg) => {
                                    ws_transport::connect_wss(auto_addr, cfg, stage_timeout).await
                                }
                                None => Err(anyhow::anyhow!("auto: wss needs camo config")),
                            },
                            TKind::Tcp => self.tcp_stage(auto_addr, stage_timeout).await,
                            // Opt-in only: needs an explicit sarab-asym:// URI (Iran entry +
                            // Exit + pinned spoof source), so auto never stages it.
                            TKind::SarabAsym => Err(anyhow::anyhow!(
                                "auto: sarab-asym is opt-in only (explicit sarab-asym:// URI)"
                            )),
                        }
                    };
                    // Badsaba is DNS-shaped and slow by design; it is the last resort
                    // and only configured with a zone, so it may overrun its slice.
                    let deadline = if kind == TKind::Badsaba {
                        stage_timeout.max(Duration::from_secs(6))
                    } else {
                        stage_timeout
                    };
                    let res: Result<BoxRw> = match timeout(deadline, stage).await {
                        Ok(r) => r,
                        Err(_) => Err(anyhow::anyhow!(
                            "auto: {} stage timed out after {:?}",
                            kind.as_str(),
                            stage_timeout
                        )),
                    };
                    let engine_kind = match kind {
                        TKind::Zalzal => CarrierKind::Zalzal,
                        TKind::Shabnam => CarrierKind::Shabnam,
                        TKind::Sarab => CarrierKind::Sarab,
                        TKind::Badsaba => CarrierKind::Badsaba,
                        TKind::Sangar => CarrierKind::Sangar,
                        TKind::Sbsx => CarrierKind::Sbsx,
                        TKind::Udp => CarrierKind::UdpArq,
                        TKind::Ktunnel => CarrierKind::Ktunnel,
                        TKind::Wss => CarrierKind::WssCamo,
                        TKind::SarabAsym => CarrierKind::SarabAsym,
                        TKind::Tcp => {
                            if self.camo.is_some() {
                                CarrierKind::TcpCamo
                            } else {
                                CarrierKind::Tcp
                            }
                        }
                    };
                    let elapsed = t0.elapsed();
                    match res {
                        Ok(s) => {
                            transport_rank::record(auto_addr, kind, true, elapsed);
                            let rtt_ms = elapsed.as_secs_f64() * 1000.0;
                            TransportRegistry::global().record_outcome(
                                engine_kind,
                                true,
                                rtt_ms,
                                0,
                            );
                            crate::intelligence::record_global_carrier_outcome(
                                kind.as_str(),
                                true,
                                rtt_ms,
                                0.0,
                            );
                            return Ok(s);
                        }
                        Err(e) => {
                            transport_rank::record(auto_addr, kind, false, elapsed);
                            let rtt_ms = elapsed.as_secs_f64() * 1000.0;
                            TransportRegistry::global().record_outcome(
                                engine_kind,
                                false,
                                rtt_ms,
                                1000,
                            );
                            crate::intelligence::record_global_carrier_outcome(
                                kind.as_str(),
                                false,
                                rtt_ms,
                                100.0,
                            );
                            last_err = Some(e);
                        }
                    }
                }
                return Err(
                    last_err.unwrap_or_else(|| anyhow::anyhow!("auto: no carrier available"))
                );
            }
            if addr.starts_with("wss://") {
                let cfg = self.camo.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("wss:// requires --camo-secret and --camo-sni")
                })?;
                return ws_transport::connect_wss(addr, cfg, self.connect_timeout).await;
            }
            if addr.starts_with("ws://") {
                return ws_transport::connect_ws(addr, &self.udp_auth_key, self.connect_timeout)
                    .await;
            }
            if addr.starts_with("ssh://") {
                return ssh_carrier::connect_ssh(addr, self.connect_timeout).await;
            }
            if addr.starts_with("spoof://") {
                return spoof_carrier::connect_spoof(addr, self.connect_timeout).await;
            }
            if let Some(ktun_addr) = addr.strip_prefix("ktunnel://") {
                return ktunnel::connect(
                    ktun_addr,
                    &self.udp_auth_key,
                    ktunnel::DEFAULT_KTUN_FLOWS,
                    self.connect_timeout,
                )
                .await;
            }
            if addr.starts_with("zalzal://") {
                return zalzal::connect(addr, &self.udp_auth_key, self.connect_timeout).await;
            }
            if addr.starts_with("shabnam://") {
                return shabnam::connect(addr, &self.udp_auth_key, self.connect_timeout).await;
            }
            if addr.starts_with("sarab-asym://") {
                return sarab_asym::connect(addr, &self.udp_auth_key, self.connect_timeout).await;
            }
            if addr.starts_with("sarab://") {
                return sarab::connect(addr, &self.udp_auth_key, self.connect_timeout).await;
            }
            if addr.starts_with("badsaba://") {
                return badsaba::connect(addr, &self.udp_auth_key, self.connect_timeout).await;
            }
            if addr.starts_with("sangar://") {
                let cfg = self.camo.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("sangar:// requires --camo-secret and --camo-sni")
                })?;
                return sangar::connect(addr, cfg, self.connect_timeout).await;
            }
            if addr.starts_with("sadaf://") {
                return crate::sadaf::connect(addr, &self.udp_auth_key, self.connect_timeout).await;
            }
            if addr.starts_with("nafas://") {
                return crate::nafas::connect(addr, &self.udp_auth_key, self.connect_timeout).await;
            }
            if addr.starts_with("tufan://") {
                return crate::tufan::connect(addr, &self.udp_auth_key, self.connect_timeout).await;
            }
            if addr.starts_with("peygham://") {
                return crate::peygham::connect(addr, &self.udp_auth_key, self.connect_timeout)
                    .await;
            }
            // `gost://` first-class Peyvand-Gost relay shorthand + `peyvand-gost-relay-*://` relays.
            // The relay forwards raw TCP to `?target=`, which in every manager
            // setup is the Exit's camo main listener, so wrap the relay stream
            // in camo exactly like the tcp stage does (`&camo=0` opts out for a
            // plain, camo-less Exit target).
            if addr.starts_with("gost://") || crate::gost_transport::scheme_of(addr).is_some() {
                let stream = if addr.starts_with("gost://") {
                    crate::gost_transport::connect_gost(
                        addr,
                        &self.udp_auth_key,
                        self.connect_timeout,
                    )
                    .await?
                } else {
                    crate::gost_transport::connect(addr, &self.udp_auth_key, self.connect_timeout)
                        .await?
                };
                return match &self.camo {
                    Some(cfg) if !addr.contains("camo=0") => {
                        crate::camo::client_over(stream, cfg, None).await
                    }
                    _ => Ok(stream),
                };
            }
            // `frp-*://` advanced FRP relay methods: Peyvand Noise inside FRP-forwarded TCP.
            if let Some(scheme) = addr.split("://").next() {
                if crate::engines::FRP_ADVANCED.contains(&scheme) {
                    let remote = addr.split_once("://").map(|(_, r)| r).unwrap_or(addr);
                    let remote = remote.split('?').next().unwrap_or(remote);
                    let tcp = timeout(
                        self.connect_timeout,
                        crate::util::connect_race(remote, RACE_STAGGER),
                    )
                    .await
                    .context("frp-advanced: connect timeout")??;
                    link::tune(&tcp);
                    // Same as gost: the forwarded target is the camo main
                    // listener, so the stream needs the camo wrap.
                    return match &self.camo {
                        Some(cfg) if !addr.contains("camo=0") => {
                            crate::camo::client(tcp, cfg).await
                        }
                        _ => Ok(Box::new(tcp) as BoxRw),
                    };
                }
            }
            if let Some(sbsx_addr) = addr.strip_prefix("sbsx://") {
                return sbsx::connect(sbsx_addr, &self.udp_auth_key, self.connect_timeout).await;
            }
            if let Some(fnt_addr) = addr.strip_prefix("fnt://") {
                #[cfg(feature = "fountain-carrier")]
                {
                    return crate::fountain_carrier::connect(
                        fnt_addr,
                        &self.udp_auth_key,
                        self.connect_timeout,
                    )
                    .await;
                }
                #[cfg(not(feature = "fountain-carrier"))]
                {
                    let _ = fnt_addr;
                    anyhow::bail!("fnt:// carrier is not compiled in (build with --features fountain-carrier)");
                }
            }
            if let Some(udp_addr) = addr.strip_prefix("udp://") {
                return udp_transport::connect(udp_addr, &self.udp_auth_key, self.connect_timeout)
                    .await;
            }
            // Unknown `scheme://` must fail loudly, never silently downgrade to a
            // plain TCP dial of the literal "scheme://host" string. That hid typos
            // and non-dialable registry carriers (baran/kavir/simorgh/...) behind a
            // confusing DNS error -- and a scheme the operator believed was covert
            // would have gone out as bare TCP if it had resolved.
            if let Some((scheme, _)) = addr.split_once("://") {
                if scheme != "tcp" {
                    anyhow::bail!(
                        "unknown or non-dialable carrier scheme '{scheme}://' in '{addr}'; \
                         run `peyvand transports` for dialable carriers"
                    );
                }
            }
            let clean = addr.strip_prefix("tcp://").unwrap_or(addr);
            let tcp = timeout(
                self.connect_timeout,
                crate::util::connect_race(clean, RACE_STAGGER),
            )
            .await??;
            link::tune(&tcp);
            match &self.camo {
                Some(cfg) => camo::client(tcp, cfg).await,
                None => Ok(Box::new(tcp) as BoxRw),
            }
        })
    }
}

#[derive(Clone, Copy)]
pub struct DirectionKeys {
    pub mac_key: [u8; 32],
    pub len_key: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct ChannelBindingKeys {
    pub b2e: DirectionKeys,
    pub e2b: DirectionKeys,
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let actual_salt = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    hmac_sha256(actual_salt, &[ikm])
}

pub fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    hmac_sha256(prk, &[info, &[0x01]])
}

pub fn derive_channel_binding_keys(
    handshake_hash: &[u8; 32],
    cb_secret: &[u8; 32],
) -> ChannelBindingKeys {
    let prk = hkdf_extract(handshake_hash, cb_secret);
    ChannelBindingKeys {
        b2e: DirectionKeys {
            mac_key: hkdf_expand_32(&prk, b"peyvand/cb/v2/b2e/mac"),
            len_key: hkdf_expand_32(&prk, b"peyvand/cb/v2/b2e/len"),
        },
        e2b: DirectionKeys {
            mac_key: hkdf_expand_32(&prk, b"peyvand/cb/v2/e2b/mac"),
            len_key: hkdf_expand_32(&prk, b"peyvand/cb/v2/e2b/len"),
        },
    }
}

#[inline]
fn len_mask(len_key: &[u8; 32], seq: u64) -> [u8; 2] {
    let m = hmac_sha256(len_key, &[&seq.to_be_bytes()]);
    [m[0], m[1]]
}

pub fn seal_bound_frame_into(
    keys: &DirectionKeys,
    seq: u64,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if payload.len() > MAX_BOUND_FRAME {
        bail!(
            "bound frame payload exceeds MAX_BOUND_FRAME ({})",
            payload.len()
        );
    }
    let len_be = (payload.len() as u16).to_be_bytes();
    let mask = len_mask(&keys.len_key, seq);
    let masked_len = [len_be[0] ^ mask[0], len_be[1] ^ mask[1]];
    let full_mac = hmac_sha256(&keys.mac_key, &[&seq.to_be_bytes(), &len_be, payload]);

    out.clear();
    out.extend_from_slice(&masked_len);
    out.extend_from_slice(&full_mac[..BOUND_TAG_LEN]);
    out.extend_from_slice(payload);
    Ok(())
}

pub fn seal_bound_frame(keys: &DirectionKeys, seq: u64, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2 + BOUND_TAG_LEN + payload.len());
    seal_bound_frame_into(keys, seq, payload, &mut out)?;
    Ok(out)
}

pub fn unmask_bound_len(
    keys: &DirectionKeys,
    expected_seq: u64,
    masked_hdr: [u8; 2],
) -> Result<usize> {
    let mask = len_mask(&keys.len_key, expected_seq);
    let len = u16::from_be_bytes([masked_hdr[0] ^ mask[0], masked_hdr[1] ^ mask[1]]) as usize;
    if len > MAX_BOUND_FRAME {
        bail!("unmasked bound frame length {len} exceeds MAX_BOUND_FRAME");
    }
    Ok(len)
}

pub fn verify_bound_body<'a>(
    keys: &DirectionKeys,
    expected_seq: u64,
    payload_len: usize,
    tag_and_payload: &'a [u8],
) -> Result<&'a [u8]> {
    if payload_len > MAX_BOUND_FRAME || tag_and_payload.len() != BOUND_TAG_LEN + payload_len {
        bail!("invalid bound frame body length");
    }
    let tag = &tag_and_payload[..BOUND_TAG_LEN];
    let payload = &tag_and_payload[BOUND_TAG_LEN..];
    let len_be = (payload_len as u16).to_be_bytes();
    let expected = hmac_sha256(
        &keys.mac_key,
        &[&expected_seq.to_be_bytes(), &len_be, payload],
    );
    if !ct_eq(tag, &expected[..BOUND_TAG_LEN]) {
        bail!("channel binding MAC mismatch");
    }
    Ok(payload)
}

/// Wrap any `BoxRw` with secret-bound directional HMAC framing using fixed reusable buffers.
pub fn wrap_bound_stream(inner: BoxRw, tx_keys: DirectionKeys, rx_keys: DirectionKeys) -> BoxRw {
    let (user, internal) = duplex(128 * 1024);
    let (mut net_r, mut net_w) = split(inner);
    let (mut app_r, mut app_w) = split(internal);

    tokio::spawn(async move {
        let mut read_buf = vec![0u8; MAX_BOUND_FRAME];
        let mut frame_buf = Vec::with_capacity(2 + BOUND_TAG_LEN + MAX_BOUND_FRAME);
        let mut seq: u64 = 0;
        loop {
            let n = match app_r.read(&mut read_buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if seal_bound_frame_into(&tx_keys, seq, &read_buf[..n], &mut frame_buf).is_err() {
                break;
            }
            if net_w.write_all(&frame_buf).await.is_err() {
                break;
            }
            let Some(next_seq) = seq.checked_add(1) else {
                break;
            };
            seq = next_seq;
        }
        let _ = net_w.shutdown().await;
    });

    tokio::spawn(async move {
        let mut body_buf = vec![0u8; BOUND_TAG_LEN + MAX_BOUND_FRAME];
        let mut seq: u64 = 0;
        let mut masked_hdr = [0u8; 2];
        loop {
            if net_r.read_exact(&mut masked_hdr).await.is_err() {
                break;
            }
            let Ok(payload_len) = unmask_bound_len(&rx_keys, seq, masked_hdr) else {
                break;
            };
            let need = BOUND_TAG_LEN + payload_len;
            if net_r.read_exact(&mut body_buf[..need]).await.is_err() {
                break;
            }
            let Ok(plain) = verify_bound_body(&rx_keys, seq, payload_len, &body_buf[..need]) else {
                break;
            };
            if app_w.write_all(plain).await.is_err() {
                break;
            }
            let Some(next_seq) = seq.checked_add(1) else {
                break;
            };
            seq = next_seq;
        }
        let _ = app_w.shutdown().await;
    });

    Box::new(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unknown_carrier_scheme_fails_loudly_not_plain_tcp() {
        let t = AutoTransport {
            camo: None,
            udp_auth_key: vec![7u8; 32],
            connect_timeout: Duration::from_millis(200),
        };
        for addr in [
            "baran://127.0.0.1:443",
            "kavir://127.0.0.1:443",
            "zalzla://127.0.0.1:443",
            "quic-stream://127.0.0.1:443",
        ] {
            let err = t.dial(addr).await.err().expect("must error");
            assert!(
                err.to_string().contains("non-dialable carrier scheme"),
                "{addr}: {err}"
            );
        }
    }

    #[test]
    fn every_dialable_carrier_scheme_needs_multi_transport() {
        // Lock is_dialable() <-> needs_multi_transport() together: a carrier the
        // registry recommends must route through the multi-carrier dialer (plain
        // tcp/camo excepted), or entry would dial it as bare TCP.
        use crate::transport_engine::CarrierKind as K;
        let scheme = |k: K| match k {
            K::Tcp | K::TcpCamo => None,
            K::UdpArq => Some("udp"),
            K::WsH2 => Some("ws"),
            K::WssCamo => Some("wss"),
            K::SshBagher => Some("ssh"),
            K::SpoofWg => Some("spoof"),
            K::Fountain => Some("fnt"),
            other => Some(other.as_str()),
        };
        for k in [
            K::Tcp,
            K::TcpCamo,
            K::UdpArq,
            K::WsH2,
            K::WssCamo,
            K::Ktunnel,
            K::SshBagher,
            K::SpoofWg,
            K::Sbsx,
            K::Fountain,
            K::Zalzal,
            K::Shabnam,
            K::Sarab,
            K::Sangar,
            K::Badsaba,
            K::Sadaf,
            K::Nafas,
            K::Tufan,
            K::Peygham,
            K::Gost,
            K::PeyvandGostRelayTls,
            K::PeyvandGostRelayWss,
            K::PeyvandGostRelayQuic,
            K::PeyvandGostRelayGrpc,
            K::PeyvandGostRelayH2,
            K::PeyvandGostRelayKcp,
            K::PeyvandGostRelayObfs,
            K::FrpQuic,
            K::FrpWssCdn,
            K::FrpKcpTurbo,
            K::FrpTcpmuxSni,
            K::FrpXtcp,
            K::FrpSudp,
            K::FrpStealthTls,
        ] {
            assert!(k.is_dialable(), "{} must stay dialable", k.as_str());
            if let Some(sc) = scheme(k) {
                let uri = format!("{sc}://127.0.0.1:443");
                assert!(
                    needs_multi_transport(std::slice::from_ref(&uri)),
                    "{uri} not routed to multi transport"
                );
            }
        }
        for k in [
            K::QuicStream,
            K::KcpFec,
            K::Gre6to4,
            K::Gre4in6,
            K::Baran,
            K::Kavir,
            K::Simorgh,
            K::Fhss,
            K::Chirp,
            K::Ark,
            K::Beacon,
            K::Wave,
        ] {
            assert!(!k.is_dialable(), "{} is registry-only", k.as_str());
        }
    }

    #[test]
    fn capability_negotiation_ignores_reserved_bits() {
        let h = CapabilityHeader::current(FEAT_CHANNEL_BINDING | FEAT_CAP_NEGOTIATION);
        let raw = h.encode();
        let dec = CapabilityHeader::decode(&raw).unwrap();
        assert_eq!(dec, h);
        let with_unknown = [PROTO_VERSION, 0xff, 0xff, 0xaa];
        let dec2 = CapabilityHeader::decode(&with_unknown).unwrap();
        assert_eq!(dec2.features, KNOWN_FEATURES_MASK);
        assert!(CapabilityHeader::decode(&[99, 0, 0, 0]).is_err());
    }

    #[test]
    fn neg_channel_binding_secret_required() {
        let public_h = [0x42u8; 32];
        let real_secret = [0x99u8; 32];
        let attacker_guess = [0x00u8; 32];

        let real_keys = derive_channel_binding_keys(&public_h, &real_secret);
        let attacker_keys = derive_channel_binding_keys(&public_h, &attacker_guess);
        assert_ne!(real_keys.b2e.mac_key, real_keys.e2b.mac_key);
        assert_ne!(real_keys.b2e.mac_key, attacker_keys.b2e.mac_key);

        let payload = b"opaque-noise-ciphertext";
        let forged = seal_bound_frame(&attacker_keys.b2e, 0, payload).unwrap();
        let forged_ok = unmask_bound_len(&real_keys.b2e, 0, [forged[0], forged[1]])
            .and_then(|l| verify_bound_body(&real_keys.b2e, 0, l, &forged[2..]));
        assert!(forged_ok.is_err());
        assert!(seal_bound_frame(&real_keys.b2e, 0, &vec![0u8; MAX_BOUND_FRAME + 1]).is_err());
    }

    /// SPEC §8 Test #9 (Fix #4): Real async `wrap_bound_stream` over `tokio::io::duplex`:
    ///   (a) Bidirectional 64 KiB round-trip intact
    ///   (b) Live wire byte injection rejected with 0 corrupted bytes delivered
    ///   (c) Live wire frame replay rejected immediately
    #[test]
    fn auto_cascade_budgets_reserve_time_for_tcp_stage() {
        // Live shape: sbsx, udp, ktunnel, wss dead, tcp works, 20 s total.
        let kinds = [
            TKind::Sbsx,
            TKind::Udp,
            TKind::Ktunnel,
            TKind::Wss,
            TKind::Tcp,
        ];
        let b = auto_stage_budgets(Duration::from_secs(20), &kinds);
        assert_eq!(b.len(), kinds.len());
        assert!(
            b.iter().sum::<Duration>() <= Duration::from_secs(20),
            "budgets {b:?}"
        );
        for (k, d) in kinds.iter().zip(&b) {
            if *k == TKind::Tcp {
                assert!(*d >= Duration::from_secs(5), "tcp reserve too small: {d:?}");
            } else {
                assert!(*d <= Duration::from_secs(3), "{k:?} stage can burn {d:?}");
            }
        }
        // Vanguard shape (8 non-tcp stages): still fits, tcp still reserved.
        let kinds = [
            TKind::Zalzal,
            TKind::Shabnam,
            TKind::Sarab,
            TKind::Sbsx,
            TKind::Udp,
            TKind::Ktunnel,
            TKind::Sangar,
            TKind::Wss,
            TKind::Tcp,
        ];
        let b = auto_stage_budgets(Duration::from_secs(20), &kinds);
        assert!(
            b.iter().sum::<Duration>() <= Duration::from_secs(20),
            "budgets {b:?}"
        );
        assert!(*b.last().unwrap() >= Duration::from_secs(2));
        assert!(
            b[..8].iter().all(|d| *d >= Duration::from_secs(1)),
            "stages starved: {b:?}"
        );
        // Ranker may put tcp first: reserve follows the kind, not the position.
        let kinds = [TKind::Tcp, TKind::Udp, TKind::Sbsx];
        let b = auto_stage_budgets(Duration::from_secs(12), &kinds);
        assert!(
            b[0] >= Duration::from_secs(3) && b.iter().sum::<Duration>() <= Duration::from_secs(12)
        );
        // Degenerate inputs stay sane.
        assert!(auto_stage_budgets(Duration::from_secs(20), &[]).is_empty());
        assert_eq!(
            auto_stage_budgets(Duration::from_secs(9), &[TKind::Tcp]),
            vec![Duration::from_secs(9)]
        );
    }

    #[tokio::test]
    async fn wrap_bound_stream_duplex_roundtrip_injection_and_replay() {
        let keys = derive_channel_binding_keys(&[0x11u8; 32], &[0x22u8; 32]);

        // (a) Bidirectional 64 KiB round-trip across multiple bound frames
        let (wire_a, wire_b) = duplex(1 << 16);
        let mut bridge_end = wrap_bound_stream(Box::new(wire_a), keys.b2e, keys.e2b);
        let mut entry_end = wrap_bound_stream(Box::new(wire_b), keys.e2b, keys.b2e);

        let msg: Vec<u8> = (0..65_536u32).map(|i| (i % 251) as u8).collect();
        let msg_clone = msg.clone();
        let echo_task = tokio::spawn(async move {
            let mut got = vec![0u8; msg_clone.len()];
            entry_end.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg_clone);
            entry_end.write_all(b"ENTRY-ACK").await.unwrap();
            entry_end.shutdown().await.unwrap();
        });
        bridge_end.write_all(&msg).await.unwrap();
        let mut ack = [0u8; 9];
        bridge_end.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ENTRY-ACK");
        echo_task.await.unwrap();

        // (b) Live wire byte injection: middlebox flips 1 bit in payload -> receiver drops cleanly
        let (mut raw_tx, wire_rx) = duplex(4096);
        let mut bound_rx = wrap_bound_stream(Box::new(wire_rx), keys.e2b, keys.b2e);
        let mut frame0 = seal_bound_frame(&keys.b2e, 0, b"legit-packet").unwrap();
        let last = frame0.len() - 1;
        frame0[last] ^= 0x01; // inject 1-bit tamper on wire
        raw_tx.write_all(&frame0).await.unwrap();
        raw_tx.shutdown().await.unwrap();
        let mut out = Vec::new();
        let n = bound_rx.read_to_end(&mut out).await.unwrap();
        assert_eq!(
            n, 0,
            "tampered wire frame must deliver 0 bytes and close stream"
        );

        // (c) Live wire frame replay: send valid frame seq=0 twice -> 2nd copy rejected
        let (mut raw_tx2, wire_rx2) = duplex(4096);
        let mut bound_rx2 = wrap_bound_stream(Box::new(wire_rx2), keys.e2b, keys.b2e);
        let valid_f0 = seal_bound_frame(&keys.b2e, 0, b"first-only").unwrap();
        raw_tx2.write_all(&valid_f0).await.unwrap();
        raw_tx2.write_all(&valid_f0).await.unwrap(); // replay seq=0 at expected seq=1
        raw_tx2.shutdown().await.unwrap();
        let mut out2 = Vec::new();
        bound_rx2.read_to_end(&mut out2).await.unwrap();
        assert_eq!(
            out2, b"first-only",
            "replayed second frame must be rejected cleanly"
        );
    }
}
