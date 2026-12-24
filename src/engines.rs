//! Tunnel Engines (FRP & Backhaul), Setup Planner, and Auto Pool (`src/engines.rs`).
//!
//! Full Rust port of Peyvand's FRP/Backhaul engine management, `backhaulconf.go`,
//! `perf_frp.go`, `perf_backhaul.go`, `setup.go`, and `setup_autopool.go`:
//!   * **FRP Manager (`frps`/`frpc`)**: generates TOML for `tcp`, `kcp`, `quic`, and `websocket`
//!     transports, optional PROXY protocol (`v1`/`v2`), per-proxy bandwidth cap (MB/s), and TCP
//!     health checks, plus systemd units managed via `sysrun`.
//!   * **Backhaul Manager (`backhaul-server`/`backhaul-client`)**: generates TOML for
//!     `tcp`, `tcpmux`, `ws`, `wss`, `wsmux`, `wssmux`, and `udp` transports; includes a
//!     purpose-built TOML parser (`parse_backhaul_conf`) supporting both flat and sectioned
//!     dialects; live `connection_pool` (1..=64) tuning; and `backhaul-udp-*` companion units
//!     for forwarding UDP alongside TCP-only transports.
//!   * **Setup Planner (`SetupRequest` / `SetupPlan`)**: end-to-end Iran & Foreign setup
//!     supporting `frp`, `backhaul`, and `gre-backhaul` with bundle generation/import and
//!     atomic rollback via `UnitSwitchTx`.
//!   * **Auto Pool (`auto_pool_for_clash` / `undo_auto_pools`)**: detects port clashes when
//!     adding a second foreign server on an already-served port and synthesizes failover
//!     load-balancer pools automatically.

use crate::carrier_swap::{CarrierChoice, UnitSwitchTx, BACKHAUL_TRANSPORTS, FRP_PROTOCOLS};
use crate::hjson::{self, Json};
use crate::setup_bundle::{self, SetupBundle};
use crate::sysrun;
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fmt::Write as _;

pub const BH_POOL_DEFAULT: u32 = 8;
pub const BH_POOL_MIN: u32 = 1;
pub const BH_POOL_MAX: u32 = 64;
pub const PERF_BANDWIDTH_MAX_MB: u32 = 10_000;

#[derive(Clone, Debug)]
pub struct EnginePaths {
    pub frp_dir: String,
    pub backhaul_dir: String,
    pub unit_dir: String,
    pub bin_dir: String,
    pub config_dir: String,
}

impl Default for EnginePaths {
    fn default() -> Self {
        Self {
            frp_dir: "/etc/frp".into(),
            backhaul_dir: "/etc/backhaul".into(),
            unit_dir: "/etc/systemd/system".into(),
            bin_dir: "/usr/local/bin".into(),
            config_dir: "/etc/peyvand".into(),
        }
    }
}

// ============================================================================
// FRP Engine Manager (`frps` / `frpc` + `perf_frp.go`)
// ============================================================================

#[derive(Clone, Debug)]
pub struct FrpPerfOpts {
    pub proxy_protocol: String, // "off" | "v1" | "v2"
    pub bandwidth_mb: u32,      // 0 = unlimited, max 10000
    pub health_check: bool,
}

impl Default for FrpPerfOpts {
    fn default() -> Self {
        Self {
            proxy_protocol: "off".into(),
            bandwidth_mb: 0,
            health_check: false,
        }
    }
}

impl FrpPerfOpts {
    pub fn validate(&self) -> Result<()> {
        if !matches!(self.proxy_protocol.as_str(), "off" | "v1" | "v2") {
            bail!(
                "invalid proxy_protocol '{}' (expected off|v1|v2)",
                self.proxy_protocol
            );
        }
        if self.bandwidth_mb > PERF_BANDWIDTH_MAX_MB {
            bail!("bandwidth_mb exceeds maximum ({PERF_BANDWIDTH_MAX_MB} MB/s)");
        }
        Ok(())
    }

    pub fn render_proxy_extras(&self, is_tcp: bool) -> String {
        let mut s = String::new();
        if is_tcp && (self.proxy_protocol == "v1" || self.proxy_protocol == "v2") {
            s.push_str(&format!(
                "transport.proxyProtocolVersion = \"{}\"\n",
                self.proxy_protocol
            ));
        }
        if self.bandwidth_mb > 0 {
            s.push_str(&format!(
                "transport.bandwidthLimit = \"{}MB\"\ntransport.bandwidthLimitMode = \"client\"\n",
                self.bandwidth_mb
            ));
        }
        if is_tcp && self.health_check {
            s.push_str("healthCheck.type = \"tcp\"\nhealthCheck.timeoutSeconds = 3\nhealthCheck.maxFailed = 3\nhealthCheck.intervalSeconds = 10\n");
        }
        s
    }
}

#[derive(Clone, Debug)]
pub struct FrpConfig {
    pub unit_suffix: String, // "" for main ("frps"/"frpc"), "-2" for peer 2
    pub bind_addr: String,   // Iran side bind (e.g. "0.0.0.0" or "10.10.0.1")
    pub server_addr: String, // Foreign side dial address (Iran GRE or public IP)
    pub bind_port: u16,
    pub transport: String, // tcp | kcp | quic | websocket
    pub token: String,
    pub ports: Vec<u16>,
    pub perf: FrpPerfOpts,
}

impl FrpConfig {
    pub fn validate(&self) -> Result<()> {
        if !FRP_PROTOCOLS.contains(&self.transport.as_str()) {
            bail!(
                "unsupported FRP transport '{}' (expected {})",
                self.transport,
                FRP_PROTOCOLS.join(", ")
            );
        }
        if self.bind_port == 0 {
            bail!("FRP bind_port must be > 0");
        }
        if self.token.is_empty() {
            bail!("FRP auth token cannot be empty");
        }
        if self
            .token
            .chars()
            .any(|c| c == '"' || c.is_whitespace() || c.is_control())
        {
            bail!("FRP auth token must not contain quotes, whitespace or control characters");
        }
        if is_frp_advanced(&self.transport) {
            if self.ports.is_empty() {
                bail!(
                    "advanced FRP transport '{}' requires at least one forwarded port",
                    self.transport
                );
            }
            if self.ports.contains(&0) {
                bail!("FRP forwarded ports must be > 0");
            }
            if self.ports.contains(&self.bind_port) {
                bail!(
                    "FRP forwarded ports must not contain the control (bind) port {}",
                    self.bind_port
                );
            }
            if self.transport == "frp-tcpmux-sni" {
                let mux = self
                    .bind_port
                    .checked_add(1)
                    .filter(|p| *p > 0)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "frp-tcpmux-sni control port {} has no room for tcpmux port (bind+1)",
                            self.bind_port
                        )
                    })?;
                if self.ports.contains(&mux) {
                    bail!("FRP forwarded ports must not contain the tcpmux port {mux} (control+1)");
                }
            }
        }
        self.perf.validate()
    }

    pub fn render_frps_toml(&self) -> Result<String> {
        self.validate()?;
        if is_frp_advanced(&self.transport) {
            return render_frp_advanced_frps(self, &FrpStealthOpts::from_env());
        }
        let bind = if self.bind_addr.is_empty() {
            "0.0.0.0"
        } else {
            &self.bind_addr
        };
        let mut s = format!(
            "bindAddr = \"{bind}\"\nbindPort = {}\nauth.method = \"token\"\nauth.token = \"{}\"\n",
            self.bind_port, self.token
        );
        match self.transport.as_str() {
            "kcp" => s.push_str(&format!("kcpBindPort = {}\n", self.bind_port)),
            "quic" => s.push_str(&format!("quicBindPort = {}\n", self.bind_port)),
            _ => {}
        }
        s.push_str("transport.tcpMux = true\ntransport.tcpMuxKeepaliveInterval = 20\n");
        Ok(s)
    }

    pub fn render_frpc_toml(&self) -> Result<String> {
        self.validate()?;
        if is_frp_advanced(&self.transport) {
            let stealth = FrpStealthOpts::from_env();
            let mut fc = self.clone();
            // PROXY protocol v2 is OFF by default: it prepends a header the
            // Peyvand Exit camo listener cannot parse. Only an explicit
            // PEYVAND_FRP_PROXY_PROTOCOL_V2=1 opt-in (PP-aware backend) enables it.
            if stealth.proxy_protocol_v2
                && matches!(
                    self.transport.as_str(),
                    "frp-stealth-tls" | "frp-wss-cdn" | "frp-tcpmux-sni"
                )
            {
                fc.perf.proxy_protocol = "v2".into();
            }
            return render_frp_advanced_frpc(&fc, &stealth);
        }
        if self.server_addr.trim().is_empty() {
            bail!("frpc server_addr is required");
        }
        let mut s = format!(
            "serverAddr = \"{}\"\nserverPort = {}\nauth.method = \"token\"\nauth.token = \"{}\"\ntransport.protocol = \"{}\"\ntransport.tcpMux = true\n",
            self.server_addr, self.bind_port, self.token, self.transport
        );
        for &p in &self.ports {
            let tcp_extra = self.perf.render_proxy_extras(true);
            let udp_extra = self.perf.render_proxy_extras(false);
            s.push_str(&format!(
                "\n[[proxies]]\nname = \"tcp_{p}\"\ntype = \"tcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = {p}\nremotePort = {p}\n{tcp_extra}\n[[proxies]]\nname = \"udp_{p}\"\ntype = \"udp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = {p}\nremotePort = {p}\n{udp_extra}"
            ));
        }
        Ok(s)
    }

    pub fn render_unit(&self, is_server: bool, paths: &EnginePaths) -> (String, String, String) {
        let role = if is_server { "frps" } else { "frpc" };
        let unit_name = format!("{role}{}.service", self.unit_suffix);
        let conf_path = format!("{}/{role}{}.toml", paths.frp_dir, self.unit_suffix);
        let bin = format!("{}/{role}", paths.bin_dir);
        let body = format!(
            "[Unit]\nDescription=Peyvand {role}{}\nAfter=network-online.target\nWants=network-online.target\n\n\
[Service]\nType=simple\nExecStart={bin} -c {conf_path}\nRestart=always\nRestartSec=2\nLimitNOFILE=65535\n\n\
[Install]\nWantedBy=multi-user.target\n",
            self.unit_suffix
        );
        (unit_name, conf_path, body)
    }
}

// ---- Advanced & Next-Gen FRP methods ---------------------------------------

pub const FRP_ADVANCED: &[&str] = &[
    "frp-quic",
    "frp-wss-cdn",
    "frp-kcp-turbo",
    "frp-tcpmux-sni",
    "frp-xtcp",
    "frp-sudp",
    "frp-stealth-tls",
];

pub fn is_frp_advanced(t: &str) -> bool {
    FRP_ADVANCED.contains(&t)
}

/// Advanced variants whose frpc<->frps control connection is TLS with a
/// Peyvand-generated self-signed cert pinned via `trustedCaFile` (plain-TCP
/// frp control is DPI-hung on the Iran path, live-verified 2026-12-18).
pub fn frp_tls_variant(t: &str) -> bool {
    matches!(
        t,
        "frp-stealth-tls" | "frp-wss-cdn" | "frp-tcpmux-sni" | "frp-xtcp" | "frp-sudp"
    )
}

/// Variants that need a `[[visitors]]` frpc on the Iran side (the proxy
/// opens no port on frps; the visitor binds the local port Entry dials).
pub fn frp_visitor_variant(t: &str) -> bool {
    matches!(t, "frp-xtcp" | "frp-sudp")
}

pub const FRP_TLS_CERT_FILE: &str = "/etc/frp/peyvand-frp.crt";
pub const FRP_TLS_KEY_FILE: &str = "/etc/frp/peyvand-frp.key";
pub const FRP_TLS_CA_FILE: &str = "/etc/frp/peyvand-frp-ca.crt";

/// FRP `transport.protocol` for an advanced Peyvand FRP method.
fn frp_protocol(transport: &str) -> &'static str {
    match transport {
        "frp-quic" => "quic",
        "frp-wss-cdn" => "websocket", // frps cannot terminate outer TLS for direct wss; plain websocket + inner TLS (CDN front optional for true wss)
        "frp-kcp-turbo" => "kcp",
        "frp-tcpmux-sni" => "tcp",
        "frp-xtcp" => "tcp",
        "frp-sudp" => "tcp", // SUDP proxy type; control transport can stay tcp
        "frp-stealth-tls" => "tcp",
        _ => "tcp",
    }
}

/// CDN / TLS camouflage knobs for the advanced FRP variants.
#[derive(Clone, Debug)]
pub struct FrpStealthOpts {
    pub server_name: String,     // SNI for the TLS control connection / cert SAN
    pub host_header: String,     // customizable WebSocket Host header
    pub cdn_front: String,       // CDN-fronted authority (optional true-wss front)
    pub proxy_protocol_v2: bool, // OFF by default (breaks non-PP backends)
    pub compression: bool,
    pub encryption: bool,
    pub cert_file: String, // frps cert (Iran side, generated by apply_setup)
    pub key_file: String,  // frps key (Iran side, 0600)
    pub trusted_ca_file: String, // frpc/visitor pin of the frps cert; "" = omit (unverified)
}

impl Default for FrpStealthOpts {
    fn default() -> Self {
        Self {
            server_name: "www.cloudflare.com".into(),
            host_header: "www.cloudflare.com".into(),
            cdn_front: "cdn.cloudflare.com".into(),
            proxy_protocol_v2: false,
            compression: true,
            encryption: true,
            cert_file: FRP_TLS_CERT_FILE.into(),
            key_file: FRP_TLS_KEY_FILE.into(),
            trusted_ca_file: FRP_TLS_CA_FILE.into(),
        }
    }
}

impl FrpStealthOpts {
    /// Reads `PEYVAND_FRP_SERVER_NAME`, `PEYVAND_FRP_HOST_HEADER`, `PEYVAND_FRP_CDN`,
    /// `PEYVAND_FRP_PROXY_PROTOCOL_V2`, `PEYVAND_FRP_COMPRESSION`, `PEYVAND_FRP_ENCRYPTION`.
    pub fn from_env() -> Self {
        let mut s = Self::default();
        if let Ok(v) = std::env::var("PEYVAND_FRP_SERVER_NAME") {
            if !v.is_empty() {
                s.server_name = v;
            }
        }
        if let Ok(v) = std::env::var("PEYVAND_FRP_HOST_HEADER") {
            if !v.is_empty() {
                s.host_header = v;
            }
        }
        if let Ok(v) = std::env::var("PEYVAND_FRP_CDN") {
            if !v.is_empty() {
                s.cdn_front = v;
            }
        }
        if let Ok(v) = std::env::var("PEYVAND_FRP_PROXY_PROTOCOL_V2") {
            s.proxy_protocol_v2 =
                v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("on");
        }
        if let Ok(v) = std::env::var("PEYVAND_FRP_COMPRESSION") {
            s.compression =
                v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("on");
        }
        if let Ok(v) = std::env::var("PEYVAND_FRP_ENCRYPTION") {
            s.encryption =
                v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("on");
        }
        if let Ok(v) = std::env::var("PEYVAND_FRP_TRUSTED_CA_FILE") {
            s.trusted_ca_file = v;
        }
        s
    }
}

fn render_advanced_proxies(fc: &FrpConfig, stealth: &FrpStealthOpts) -> String {
    let mut s = String::new();
    let perf = &fc.perf;
    match fc.transport.as_str() {
        "frp-xtcp" => {
            // No remotePort (invalid for xtcp/sudp in frp 0.72 strict parsing):
            // the Iran-side visitor binds the local port Entry dials.
            for &p in &fc.ports {
                s.push_str(&format!(
                    "\n[[proxies]]\nname = \"xtcp_{p}\"\ntype = \"xtcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = {p}\nsecretKey = \"{}\"\nnatTraversal.disableAssistedAddrs = false\n",
                    fc.token
                ));
            }
        }
        "frp-sudp" => {
            for &p in &fc.ports {
                s.push_str(&format!(
                    "\n[[proxies]]\nname = \"sudp_{p}\"\ntype = \"sudp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = {p}\nsecretKey = \"{}\"\n",
                    fc.token
                ));
            }
        }
        "frp-tcpmux-sni" => {
            // tcpmux HTTP CONNECT: one route per forwarded port, named
            // p<port>.peyvand.invalid, dialed via CONNECT to the tcpmux port
            // (control+1 on frps). No https proxy (needs vhostHTTPSPort).
            for &port in &fc.ports {
                s.push_str(&format!(
                    "\n[[proxies]]\nname = \"tcpmux_{port}\"\ntype = \"tcpmux\"\nlocalIP = \"127.0.0.1\"\nlocalPort = {port}\nmultiplexer = \"httpconnect\"\ncustomDomains = [\"p{port}.peyvand.invalid\"]\n"
                ));
            }
        }
        _ => {
            // TCP+UDP port forwarding per port + perf extras.
            let mut proxy_extra_tcp = perf.render_proxy_extras(true);
            let mut proxy_extra_udp = perf.render_proxy_extras(false);
            if fc.transport == "frp-stealth-tls" {
                if stealth.compression {
                    proxy_extra_tcp.push_str("transport.useCompression = true\n");
                    proxy_extra_udp.push_str("transport.useCompression = true\n");
                }
                if stealth.encryption {
                    proxy_extra_tcp.push_str("transport.useEncryption = true\n");
                    proxy_extra_udp.push_str("transport.useEncryption = true\n");
                }
            }
            for &port in &fc.ports {
                s.push_str(&format!(
                    "\n[[proxies]]\nname = \"tcp_{port}\"\ntype = \"tcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = {port}\nremotePort = {port}\n{proxy_extra_tcp}\n[[proxies]]\nname = \"udp_{port}\"\ntype = \"udp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = {port}\nremotePort = {port}\n{proxy_extra_udp}"
                ));
            }
        }
    }
    s
}

/// TLS-control lines for frps (Iran side). Cert/key are generated by
/// `apply_setup` (self-signed, SAN = server_name) and the cert PEM travels
/// in the foreign bundle so frpc can pin it via `trustedCaFile`.
fn frps_tls_lines(stealth: &FrpStealthOpts) -> String {
    format!(
        "transport.tls.force = true\ntransport.tls.certFile = \"{}\"\ntransport.tls.keyFile = \"{}\"\n",
        stealth.cert_file.replace('"', ""),
        stealth.key_file.replace('"', "")
    )
}

/// TLS-control lines for frpc / visitor.
fn frpc_tls_lines(stealth: &FrpStealthOpts) -> String {
    let mut s = String::from(
        "transport.tls.enable = true\ntransport.tls.disableCustomTLSFirstByte = true\n",
    );
    s.push_str(&format!(
        "transport.tls.serverName = \"{}\"\n",
        stealth.server_name.replace('"', "")
    ));
    if !stealth.trusted_ca_file.is_empty() {
        s.push_str(&format!(
            "transport.tls.trustedCaFile = \"{}\"\n",
            stealth.trusted_ca_file.replace('"', "")
        ));
    }
    s
}

fn nat_hole_stun_server() -> String {
    std::env::var("PEYVAND_FRP_NAT_HOLE_STUN_SERVER")
        .unwrap_or_else(|_| "stun.easyvoip.com:3478".into())
        .replace('"', "")
}

/// Renders advanced FRP server (frps) config. Iran side in Peyvand setup.
pub fn render_frp_advanced_frps(fc: &FrpConfig, stealth: &FrpStealthOpts) -> Result<String> {
    fc.validate()?;
    let bind = if fc.bind_addr.is_empty() {
        "0.0.0.0"
    } else {
        &fc.bind_addr
    };
    let mut s = format!(
        "bindAddr = \"{bind}\"\nbindPort = {}\nauth.method = \"token\"\nauth.token = \"{}\"\n",
        fc.bind_port, fc.token
    );
    match fc.transport.as_str() {
        "frp-quic" => s.push_str(&format!("quicBindPort = {}\n", fc.bind_port)),
        "frp-kcp-turbo" => s.push_str(&format!("kcpBindPort = {}\n", fc.bind_port)),
        "frp-tcpmux-sni" => {
            // Separate listener: tcpmuxHTTPConnectPort must not equal bindPort.
            s.push_str(&format!("tcpmuxHTTPConnectPort = {}\n", fc.bind_port + 1));
            s.push_str("tcpmuxPassthrough = false\n");
            s.push_str(&frps_tls_lines(stealth));
        }
        t if frp_tls_variant(t) => {
            // frp-wss-cdn: frpc speaks plain websocket + inner TLS to frps.
            // True wss needs a TLS-terminating CDN/proxy front forwarding
            // plain websocket to this frps (frps does not terminate outer TLS).
            s.push_str(&frps_tls_lines(stealth));
        }
        _ => {}
    }
    let mux_interval = if fc.transport == "frp-kcp-turbo" {
        10
    } else {
        15
    };
    s.push_str(&format!(
        "transport.tcpMux = true\ntransport.tcpMuxKeepaliveInterval = {mux_interval}\n"
    ));
    if fc.transport == "frp-kcp-turbo" {
        s.push_str("transport.heartbeatTimeout = -1\n");
    }
    Ok(s)
}

/// Renders advanced FRP client (frpc provider) config. Foreign side: proxies
/// forward to this host's local ports.
pub fn render_frp_advanced_frpc(fc: &FrpConfig, stealth: &FrpStealthOpts) -> Result<String> {
    fc.validate()?;
    if fc.server_addr.trim().is_empty() {
        bail!("frpc server_addr is required");
    }
    let mut s = format!(
        "serverAddr = \"{}\"\nserverPort = {}\nauth.method = \"token\"\nauth.token = \"{}\"\ntransport.protocol = \"{}\"\ntransport.tcpMux = true\ntransport.tcpMuxKeepaliveInterval = {}\n",
        fc.server_addr.replace('"', ""),
        fc.bind_port,
        fc.token,
        frp_protocol(&fc.transport),
        if fc.transport == "frp-kcp-turbo" { 10 } else { 15 }
    );
    if frp_visitor_variant(&fc.transport) {
        // Top-level field in frp 0.72 (transport.natHoleStunServer is unknown).
        s.push_str(&format!(
            "natHoleStunServer = \"{}\"\n",
            nat_hole_stun_server()
        ));
    }
    match fc.transport.as_str() {
        "frp-kcp-turbo" => {
            s.push_str("transport.poolCount = 4\n");
            s.push_str("transport.heartbeatInterval = 10\ntransport.heartbeatTimeout = 30\n");
        }
        "frp-wss-cdn" => {
            // Plain websocket upgrade + inner TLS (SNI camouflage). For true
            // wss, put a TLS-terminating CDN/reverse-proxy front in front of
            // frps and point serverAddr at it; frps itself cannot terminate
            // the outer TLS of a direct wss connection.
            s.push_str(&frpc_tls_lines(stealth));
            s.push_str(&format!(
                "# websocket + inner TLS; optional CDN front authority: {}\n",
                stealth.cdn_front.replace('"', "")
            ));
            s.push_str(&format!(
                "# host_header: {}\n",
                stealth.host_header.replace('"', "")
            ));
        }
        t if frp_tls_variant(t) => {
            s.push_str(&frpc_tls_lines(stealth));
        }
        _ => {}
    }
    s.push_str(&render_advanced_proxies(fc, stealth));
    Ok(s)
}

/// Renders the Iran-side visitor frpc config for `frp-xtcp` / `frp-sudp`.
/// The visitor logs in to frps (TLS control, same token) and binds
/// 127.0.0.1:<port> per forwarded port for Entry to dial. For sudp the
/// bound port is UDP (it forwards a UDP service; it cannot carry the
/// TCP Peyvand carrier).
pub fn render_frp_advanced_visitor(fc: &FrpConfig, stealth: &FrpStealthOpts) -> Result<String> {
    fc.validate()?;
    if !frp_visitor_variant(&fc.transport) {
        bail!(
            "visitor config only applies to frp-xtcp/frp-sudp, not '{}'",
            fc.transport
        );
    }
    if fc.server_addr.trim().is_empty() {
        bail!("visitor server_addr (frps address) is required");
    }
    let kind = if fc.transport == "frp-xtcp" {
        "xtcp"
    } else {
        "sudp"
    };
    let mut s = format!(
        "serverAddr = \"{}\"\nserverPort = {}\nauth.method = \"token\"\nauth.token = \"{}\"\ntransport.protocol = \"tcp\"\ntransport.tcpMux = true\ntransport.tcpMuxKeepaliveInterval = 15\nnatHoleStunServer = \"{}\"\n",
        fc.server_addr.replace('"', ""),
        fc.bind_port,
        fc.token,
        nat_hole_stun_server()
    );
    s.push_str(&frpc_tls_lines(stealth));
    for &p in &fc.ports {
        s.push_str(&format!(
            "\n[[visitors]]\nname = \"{kind}_visitor_{p}\"\ntype = \"{kind}\"\nserverName = \"{kind}_{p}\"\nsecretKey = \"{}\"\nbindAddr = \"127.0.0.1\"\nbindPort = {p}\n",
            fc.token
        ));
        if kind == "xtcp" {
            s.push_str("keepTunnelOpen = true\n");
        }
    }
    Ok(s)
}

/// FRP service health check for advanced methods: honest checks only —
/// the specific unit must be active, rendered configs must pass
/// `frps/frpc verify -c` when binary+config are present, and (TCP
/// variants) the control port must accept a TCP connection. UDP variants
/// (quic/kcp/sudp visitor) cannot be proven by a connect; that is stated,
/// not faked. No TLS-version assertion (frp accepts TLS 1.2 and 1.3).
pub fn render_frp_health_check(transport: &str, host: &str, port: u16) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "#!/usr/bin/env bash");
    let _ = writeln!(s, "# Peyvand FRP health check: {transport}");
    let _ = writeln!(s, "set -uo pipefail");
    let _ = writeln!(s, "HOST={host:?}; PORT={port}; FAIL=0");
    let _ = writeln!(s, "# 1. a Peyvand FRP unit must be active on this host");
    let _ = writeln!(s, "if command -v systemctl >/dev/null 2>&1; then");
    let _ = writeln!(s, "  ACTIVE=0");
    let _ = writeln!(s, "  for u in frps frpc frpc-visitor; do");
    let _ = writeln!(s, "    if systemctl is-active --quiet \"$u\" 2>/dev/null; then echo \"unit $u active\"; ACTIVE=1; fi");
    let _ = writeln!(s, "  done");
    let _ = writeln!(
        s,
        "  [ \"$ACTIVE\" = 1 ] || {{ echo 'FAIL no frps/frpc/frpc-visitor unit active'; FAIL=1; }}"
    );
    let _ = writeln!(
        s,
        "else echo 'note: systemctl not found, unit check skipped'; fi"
    );
    let _ = writeln!(
        s,
        "# 2. rendered configs must verify with the real frp binary"
    );
    let _ = writeln!(s, "for pair in 'frps /etc/frp/frps.toml' 'frpc /etc/frp/frpc.toml' 'frpc /etc/frp/frpc-visitor.toml'; do");
    let _ = writeln!(s, "  set -- $pair");
    let _ = writeln!(
        s,
        "  if [ -f \"$2\" ] && command -v \"$1\" >/dev/null 2>&1; then"
    );
    let _ = writeln!(s, "    \"$1\" verify -c \"$2\" >/dev/null 2>&1 || {{ echo \"FAIL $1 verify -c $2\"; FAIL=1; }}");
    let _ = writeln!(
        s,
        "  elif [ -f \"$2\" ]; then echo \"note: $1 binary not found, verify of $2 skipped\"; fi"
    );
    let _ = writeln!(s, "done");
    match transport {
        "frp-quic" | "frp-kcp-turbo" | "frp-sudp" => {
            let _ = writeln!(
                s,
                "# 3. UDP control/visitor: a connect cannot prove reachability;"
            );
            let _ = writeln!(s, "#    unit + verify above are the honest local evidence.");
            let _ = writeln!(
                s,
                "echo 'note: UDP variant, no TCP connect check (would prove nothing)'"
            );
        }
        _ => {
            let _ = writeln!(s, "# 3. control port must accept TCP");
            let _ = writeln!(s, "if command -v timeout >/dev/null 2>&1; then");
            let _ = writeln!(s, "  timeout 3 bash -c 'exec 3<>\"/dev/tcp/$1/$2\"' _ \"$HOST\" \"$PORT\" 2>/dev/null || {{ echo \"FAIL tcp connect $HOST:$PORT\"; FAIL=1; }}");
            let _ = writeln!(s, "else");
            let _ = writeln!(s, "  (exec 3<>\"/dev/tcp/$HOST/$PORT\") 2>/dev/null || {{ echo \"FAIL tcp connect $HOST:$PORT\"; FAIL=1; }}");
            let _ = writeln!(s, "fi");
        }
    }
    let _ = writeln!(s, "[ \"$FAIL\" = 0 ] && echo 'OK frp health check passed'");
    let _ = writeln!(s, "exit \"$FAIL\"");
    s
}

// ============================================================================
// Backhaul Engine Manager (`backhaul-server` / `backhaul-client` + `backhaulconf.go`)
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedBackhaulConf {
    pub transport: String,
    pub remote_addr: String,
    pub bind_addr: String,
    pub token: String,
    pub ports: Vec<String>,
    pub connection_pool: u32,
}

fn strip_toml_comment(s: &str) -> &str {
    let mut quote: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == b'\\' && q == b'"' {
                    i += 1;
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if c == b'"' || c == b'\'' {
                    quote = Some(c);
                } else if c == b'#' {
                    return &s[..i];
                }
            }
        }
        i += 1;
    }
    s
}

fn toml_unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn split_toml_array(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut quote: Option<u8> = None;
    let mut start = 0;
    let bytes = inner.as_bytes();
    for i in 0..bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => {
                if c == b'"' || c == b'\'' {
                    quote = Some(c);
                } else if c == b',' {
                    let v = toml_unquote(&inner[start..i]);
                    if !v.is_empty() {
                        out.push(v);
                    }
                    start = i + 1;
                }
            }
        }
    }
    let tail = toml_unquote(&inner[start..]);
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Parses both flat (`[server]`/`[client]`) and sectioned (`[transport] type=`) Backhaul TOML configs.
pub fn parse_backhaul_conf(data: &str) -> ParsedBackhaulConf {
    let mut c = ParsedBackhaulConf::default();
    let mut section = String::new();
    let lines: Vec<&str> = data.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = strip_toml_comment(lines[i]).trim();
        if line.is_empty() {
            i += 1;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.contains('=') {
            section = line
                .trim_matches(|ch| ch == '[' || ch == ']' || ch == ' ' || ch == '\t')
                .to_ascii_lowercase();
            i += 1;
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            i += 1;
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let mut val = v_raw.trim().to_string();
        let is_arr = val.starts_with('[');
        let mut arr = Vec::new();
        if is_arr {
            while !val.contains(']') && i + 1 < lines.len() {
                i += 1;
                val.push(' ');
                val.push_str(strip_toml_comment(lines[i]).trim());
            }
            let end = val.rfind(']').unwrap_or(val.len());
            arr = split_toml_array(&val[1..end]);
        }
        match key.as_str() {
            "transport" if !is_arr && section != "transport" => c.transport = toml_unquote(&val),
            "type" if section == "transport" => c.transport = toml_unquote(&val),
            "remote_addr" => c.remote_addr = toml_unquote(&val),
            "bind_addr" => c.bind_addr = toml_unquote(&val),
            "token" => c.token = toml_unquote(&val),
            "connection_pool" => c.connection_pool = toml_unquote(&val).parse().unwrap_or(0),
            "ports" | "mapping" if is_arr => c.ports.extend(arr),
            _ => {}
        }
        i += 1;
    }
    c
}

#[derive(Clone, Debug)]
pub struct BackhaulConfig {
    pub unit_suffix: String, // "" for main, "-2" for peer 2
    pub bind_addr: String,   // e.g. "0.0.0.0:3080" or "10.10.0.1:3080"
    pub remote_addr: String, // e.g. "198.51.100.10:3080" or "[2001:db8::1]:3080"
    pub transport: String,   // tcp | tcpmux | ws | wss | wsmux | wssmux | udp
    pub token: String,
    pub raw_ports: Vec<String>,
    pub connection_pool: u32,
    pub nodelay: bool,
    pub keepalive_period: u32,
    pub accept_udp: bool,
    pub udp_companion_port: u16,
}

impl BackhaulConfig {
    pub fn validate(&self) -> Result<()> {
        if !BACKHAUL_TRANSPORTS.contains(&self.transport.as_str()) {
            bail!(
                "unsupported Backhaul transport '{}' (expected {})",
                self.transport,
                BACKHAUL_TRANSPORTS.join(", ")
            );
        }
        if self.token.is_empty() {
            bail!("Backhaul token cannot be empty");
        }
        Ok(())
    }

    pub fn effective_pool(&self) -> u32 {
        if (BH_POOL_MIN..=BH_POOL_MAX).contains(&self.connection_pool) {
            self.connection_pool
        } else {
            BH_POOL_DEFAULT
        }
    }

    pub fn render_server_toml(&self) -> Result<String> {
        self.validate()?;
        let ports_toml = self
            .raw_ports
            .iter()
            .map(|p| format!("  \"{}\"", p.replace('"', "")))
            .collect::<Vec<_>>()
            .join(",\n");
        let mut s = format!(
            "[server]\nbind_addr = \"{}\"\ntransport = \"{}\"\ntoken = \"{}\"\nkeepalive_period = {}\nnodelay = {}\n",
            self.bind_addr,
            self.transport,
            self.token,
            if self.keepalive_period == 0 { 75 } else { self.keepalive_period },
            self.nodelay
        );
        if self.transport == "tcpmux" || self.transport == "wsmux" || self.transport == "wssmux" {
            s.push_str("mux_con = 8\nmux_version = 2\n");
        }
        if self.transport == "tcp" || self.transport == "udp" {
            s.push_str("channel_size = 2048\n");
        }
        s.push_str("ports = [\n");
        if !ports_toml.is_empty() {
            s.push_str(&ports_toml);
            s.push('\n');
        }
        s.push_str("]\n");
        Ok(s)
    }

    pub fn render_client_toml(&self) -> Result<String> {
        self.validate()?;
        if self.remote_addr.trim().is_empty() {
            bail!("Backhaul client remote_addr is required");
        }
        let mut s = format!(
            "[client]\nremote_addr = \"{}\"\ntransport = \"{}\"\ntoken = \"{}\"\nconnection_pool = {}\nretry_interval = 3\nnodelay = {}\nkeepalive_period = {}\n",
            self.remote_addr,
            self.transport,
            self.token,
            self.effective_pool(),
            self.nodelay,
            if self.keepalive_period == 0 { 75 } else { self.keepalive_period }
        );
        if self.transport == "tcpmux" || self.transport == "wsmux" || self.transport == "wssmux" {
            s.push_str("mux_version = 2\n");
        }
        Ok(s)
    }

    /// Renders a companion UDP-transport Backhaul config for TCP-only transports (Peyvand `backhaul-udp-*`).
    pub fn render_udp_companion_toml(&self, is_server: bool) -> Result<Option<String>> {
        if !self.accept_udp || self.transport == "udp" || self.udp_companion_port == 0 {
            return Ok(None);
        }
        let mut c = self.clone();
        c.transport = "udp".into();
        c.accept_udp = false;
        if is_server {
            c.bind_addr = replace_host_port(&self.bind_addr, self.udp_companion_port);
            Ok(Some(c.render_server_toml()?))
        } else {
            c.remote_addr = replace_host_port(&self.remote_addr, self.udp_companion_port);
            Ok(Some(c.render_client_toml()?))
        }
    }

    pub fn render_unit(
        &self,
        is_server: bool,
        is_udp_companion: bool,
        paths: &EnginePaths,
    ) -> (String, String, String) {
        let base = match (is_server, is_udp_companion) {
            (true, false) => "backhaul-server",
            (false, false) => "backhaul-client",
            (true, true) => "backhaul-udp-server",
            (false, true) => "backhaul-udp-client",
        };
        let unit_name = format!("{base}{}.service", self.unit_suffix);
        let conf_path = format!("{}/{base}{}.toml", paths.backhaul_dir, self.unit_suffix);
        let bin = format!("{}/backhaul", paths.bin_dir);
        let body = format!(
            "[Unit]\nDescription=Peyvand {base}{}\nAfter=network-online.target\nWants=network-online.target\n\n\
[Service]\nType=simple\nExecStart={bin} -c {conf_path}\nRestart=always\nRestartSec=2\nLimitNOFILE=65535\n\n\
[Install]\nWantedBy=multi-user.target\n",
            self.unit_suffix
        );
        (unit_name, conf_path, body)
    }
}

/// Updates `connection_pool = N` inside a Backhaul client TOML file cleanly (Peyvand `applyBackhaulPool`).
pub fn rewrite_backhaul_pool_toml(src: &str, new_pool: u32) -> Result<String> {
    if !(BH_POOL_MIN..=BH_POOL_MAX).contains(&new_pool) {
        bail!("connection_pool must be within {BH_POOL_MIN}..={BH_POOL_MAX}");
    }
    let mut found = false;
    let mut out = Vec::new();
    for line in src.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("connection_pool") && trimmed.contains('=') {
            let indent_len = line.len() - trimmed.len();
            out.push(format!(
                "{}connection_pool = {new_pool}",
                &line[..indent_len]
            ));
            found = true;
        } else {
            out.push(line.to_string());
        }
    }
    if !found {
        bail!("Backhaul config has no connection_pool line");
    }
    let mut joined = out.join("\n");
    if src.ends_with('\n') {
        joined.push('\n');
    }
    Ok(joined)
}

fn replace_host_port(addr: &str, new_port: u16) -> String {
    if let Some(idx) = addr.rfind(':') {
        format!("{}:{new_port}", &addr[..idx])
    } else {
        format!("{addr}:{new_port}")
    }
}

fn format_host_port(ip: &str, port: u16) -> String {
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

// ============================================================================
// Setup Request & Transactional Setup Executor (Iran & Foreign)
// ============================================================================

#[derive(Clone, Debug)]
pub struct SetupRequest {
    pub role: String,   // "iran" | "foreign"
    pub engine: String, // "frp" | "backhaul" | "gre-backhaul"
    pub transport: String,
    pub local_pub: String,
    pub remote_pub: String,
    pub ctrl_port: u16,
    pub local_gre: String,
    pub peer_gre: String,
    pub token: String,
    pub raw_ports: Vec<String>,
    pub accept_udp: bool,
    pub udp_companion_port: u16,
    pub connection_pool: u32,
    pub peer_id: u32,
    pub frp_perf: FrpPerfOpts,
    pub fou_port1: u16,
    pub fou_port2: u16,
    /// frps cert PEM from the bundle (foreign side, advanced FRP TLS
    /// variants); written to /etc/frp/peyvand-frp-ca.crt before frpc starts.
    pub ca_pem: Option<String>,
}

impl SetupRequest {
    /// Creates a Foreign setup request directly from a parsed `hsh1_`/`bh1_`/`gh1_` bundle.
    pub fn from_bundle(b: &SetupBundle, extra_ports: Option<&str>) -> Self {
        let raw_ports = if !b.raw_ports.is_empty() {
            b.raw_ports.clone()
        } else if let Some(spec) = extra_ports {
            setup_bundle::parse_raw_ports(spec)
        } else {
            b.ports.iter().map(|p| p.to_string()).collect()
        };
        let (f1, f2) = if b.fou_ports.len() >= 2 {
            (b.fou_ports[0], b.fou_ports[1])
        } else {
            (443, 55555)
        };
        Self {
            role: "foreign".into(),
            engine: b.engine.clone(),
            transport: b.transport.clone(),
            local_pub: String::new(),
            remote_pub: b.iran_pub.clone(),
            ctrl_port: b.ctrl_port,
            // "0.0.0.0" in a bundle means no GRE (direct public-IP setup).
            local_gre: if b.foreign_gre == "0.0.0.0" {
                String::new()
            } else {
                b.foreign_gre.clone()
            },
            peer_gre: if b.iran_gre == "0.0.0.0" {
                String::new()
            } else {
                b.iran_gre.clone()
            },
            token: b.token.clone(),
            raw_ports,
            accept_udp: b.udp,
            udp_companion_port: b.udp_port,
            connection_pool: BH_POOL_DEFAULT,
            peer_id: 0,
            frp_perf: FrpPerfOpts::default(),
            fou_port1: f1,
            fou_port2: f2,
            ca_pem: b.ca_pem.clone(),
        }
    }

    pub fn numeric_ports(&self) -> Vec<u16> {
        setup_bundle::extract_numeric_ports(&self.raw_ports)
    }

    pub fn unit_suffix(&self) -> String {
        if self.peer_id == 0 {
            String::new()
        } else {
            format!("-{}", self.peer_id)
        }
    }

    /// Generates the setup bundle string to paste onto the foreign server.
    pub fn make_foreign_bundle(&self) -> Result<String> {
        self.make_foreign_bundle_with_ca(self.ca_pem.as_deref())
    }

    pub fn make_foreign_bundle_with_ca(&self, ca_pem: Option<&str>) -> Result<String> {
        let choice = CarrierChoice::parse(&format!("{}:{}", self.engine, self.transport))?;
        let ports = self.numeric_ports();
        let bh_tr = setup_bundle::backhaul_bundle_transport(
            &choice.transport,
            if self.accept_udp {
                self.udp_companion_port
            } else {
                0
            },
        );
        Ok(match choice.engine.as_str() {
            "backhaul" => setup_bundle::make_backhaul_bundle(
                &self.local_pub,
                self.ctrl_port,
                &bh_tr,
                &self.token,
                &self.raw_ports,
            ),
            "gre-backhaul" => setup_bundle::make_gre_backhaul_bundle(
                &self.local_pub,
                self.ctrl_port,
                &self.local_gre,
                &self.peer_gre,
                &bh_tr,
                &self.token,
                &self.raw_ports,
            ),
            _ => setup_bundle::make_frp_bundle_with_ca(
                &self.local_pub,
                self.ctrl_port,
                // No-GRE direct setup: 0.0.0.0 placeholder keeps the bundle
                // parseable; from_bundle maps it back to empty.
                if self.local_gre.is_empty() {
                    "0.0.0.0"
                } else {
                    &self.local_gre
                },
                if self.peer_gre.is_empty() {
                    "0.0.0.0"
                } else {
                    &self.peer_gre
                },
                &self.token,
                &ports,
                &choice.transport,
                self.fou_port1,
                self.fou_port2,
                ca_pem,
            ),
        })
    }
}

#[derive(Clone, Debug)]
pub struct SetupOutput {
    pub unit_names: Vec<String>,
    pub config_paths: Vec<String>,
    pub foreign_bundle: Option<String>,
}

/// Executes Iran or Foreign setup transactionally using `UnitSwitchTx` and `sysrun`.
pub fn apply_setup(req: &SetupRequest, paths: &EnginePaths) -> Result<SetupOutput> {
    let is_iran = match req.role.trim().to_ascii_lowercase().as_str() {
        "iran" | "local" | "server" => true,
        "foreign" | "remote" | "client" => false,
        other => bail!("invalid setup role '{other}' (expected iran|foreign)"),
    };
    let choice = CarrierChoice::parse(&format!("{}:{}", req.engine, req.transport))?;
    let suffix = req.unit_suffix();
    let ports = req.numeric_ports();
    let all_svcs = vec![
        format!("frps{suffix}"),
        format!("frpc{suffix}"),
        format!("frpc-visitor{suffix}"),
        format!("backhaul-server{suffix}"),
        format!("backhaul-client{suffix}"),
        format!("backhaul-udp-server{suffix}"),
        format!("backhaul-udp-client{suffix}"),
    ];
    let mut tx = UnitSwitchTx::begin(all_svcs, Some("gre-tunnel".into()));
    let mut started_units = Vec::new();
    let mut config_paths = Vec::new();
    // Cert PEM to embed in the foreign bundle (Iran TLS variants).
    let mut bundle_ca: Option<String> = req.ca_pem.clone();

    let result: Result<()> = (|| {
        match choice.engine.as_str() {
            "frp" => {
                let bind = if !req.local_gre.is_empty() {
                    req.local_gre.clone()
                } else {
                    "0.0.0.0".into()
                };
                let server_addr = if !req.peer_gre.is_empty() {
                    req.peer_gre.clone()
                } else {
                    req.remote_pub.clone()
                };
                let fc = FrpConfig {
                    unit_suffix: suffix.clone(),
                    bind_addr: bind.clone(),
                    server_addr: server_addr.clone(),
                    bind_port: req.ctrl_port,
                    transport: choice.transport.clone(),
                    token: req.token.clone(),
                    ports: ports.clone(),
                    perf: req.frp_perf.clone(),
                };
                fc.validate()?;
                let advanced = is_frp_advanced(&choice.transport);
                let tls_variant = frp_tls_variant(&choice.transport);
                let mut stealth = FrpStealthOpts::from_env();
                stealth.cert_file = format!("{}/peyvand-frp.crt", paths.frp_dir);
                stealth.key_file = format!("{}/peyvand-frp.key", paths.frp_dir);
                stealth.trusted_ca_file = format!("{}/peyvand-frp-ca.crt", paths.frp_dir);

                // Cert lifecycle: Iran generates (or reuses) the self-signed
                // frps cert; foreign writes the bundle CA before frpc starts.
                if tls_variant && is_iran {
                    let cert_path = stealth.cert_file.clone();
                    let key_path = stealth.key_file.clone();
                    let existing = std::fs::read_to_string(&cert_path)
                        .ok()
                        .filter(|pem| pem.contains("BEGIN CERTIFICATE"))
                        .filter(|_| std::path::Path::new(&key_path).exists());
                    let pem = match existing {
                        Some(pem) => pem,
                        None => {
                            let rcgen::CertifiedKey { cert, signing_key } =
                                rcgen::generate_simple_self_signed(vec![stealth
                                    .server_name
                                    .clone()])
                                .context("generate frps self-signed cert")?;
                            let pem = cert.pem();
                            tx.write_file(&cert_path, pem.as_bytes())?;
                            tx.write_file(&key_path, signing_key.serialize_pem().as_bytes())?;
                            pem
                        }
                    };
                    // Visitor (same host) pins the same cert.
                    tx.write_file(&stealth.trusted_ca_file, pem.as_bytes())?;
                    if !sysrun::is_dry_run() {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = std::fs::set_permissions(
                                &cert_path,
                                std::fs::Permissions::from_mode(0o644),
                            );
                            let _ = std::fs::set_permissions(
                                &stealth.trusted_ca_file,
                                std::fs::Permissions::from_mode(0o644),
                            );
                            let _ = std::fs::set_permissions(
                                &key_path,
                                std::fs::Permissions::from_mode(0o600),
                            );
                        }
                    }
                    bundle_ca = Some(pem);
                } else if tls_variant && !is_iran {
                    match &req.ca_pem {
                        Some(pem) => {
                            tx.write_file(&stealth.trusted_ca_file, pem.as_bytes())?;
                            if !sysrun::is_dry_run() {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt;
                                    let _ = std::fs::set_permissions(
                                        &stealth.trusted_ca_file,
                                        std::fs::Permissions::from_mode(0o644),
                                    );
                                }
                            }
                        }
                        None => {
                            // Old bundle without CA: keep an existing pin file if
                            // present, else render unverified rather than pointing
                            // frpc at a missing file (it would refuse to start).
                            if !std::path::Path::new(&stealth.trusted_ca_file).exists() {
                                stealth.trusted_ca_file = String::new();
                            }
                        }
                    }
                }

                let toml = if advanced {
                    if is_iran {
                        render_frp_advanced_frps(&fc, &stealth)?
                    } else {
                        render_frp_advanced_frpc(&fc, &stealth)?
                    }
                } else if is_iran {
                    fc.render_frps_toml()?
                } else {
                    fc.render_frpc_toml()?
                };
                let (unit_file, conf_path, unit_body) = fc.render_unit(is_iran, paths);
                tx.write_file(&conf_path, toml.as_bytes())?;
                tx.write_file(
                    &format!("{}/{unit_file}", paths.unit_dir),
                    unit_body.as_bytes(),
                )?;
                let svc = unit_file.trim_end_matches(".service").to_string();
                config_paths.push(conf_path.clone());
                let mut keep = vec![svc.clone()];
                // (binary, config) pairs for `verify -c` preflight.
                let mut verify_pairs = vec![(
                    format!(
                        "{}/{}",
                        paths.bin_dir,
                        if is_iran { "frps" } else { "frpc" }
                    ),
                    conf_path.clone(),
                )];

                // xtcp/sudp: Iran side also runs the visitor frpc binding
                // 127.0.0.1:<port> for Entry (UDP for sudp).
                let mut visitor_svc: Option<String> = None;
                if is_iran && frp_visitor_variant(&choice.transport) {
                    let mut vfc = fc.clone();
                    vfc.server_addr = if bind == "0.0.0.0" {
                        "127.0.0.1".into()
                    } else {
                        bind.clone()
                    };
                    let vtoml = render_frp_advanced_visitor(&vfc, &stealth)?;
                    let vconf = format!("{}/frpc-visitor{suffix}.toml", paths.frp_dir);
                    let vunit = format!("frpc-visitor{suffix}.service");
                    let vbody = format!(
                        "[Unit]\nDescription=Peyvand frpc-visitor{suffix} ({})\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={}/frpc -c {vconf}\nRestart=always\nRestartSec=2\nLimitNOFILE=65535\n\n[Install]\nWantedBy=multi-user.target\n",
                        choice.transport, paths.bin_dir
                    );
                    tx.write_file(&vconf, vtoml.as_bytes())?;
                    tx.write_file(&format!("{}/{vunit}", paths.unit_dir), vbody.as_bytes())?;
                    config_paths.push(vconf.clone());
                    verify_pairs.push((format!("{}/frpc", paths.bin_dir), vconf));
                    let vsvc = vunit.trim_end_matches(".service").to_string();
                    keep.push(vsvc.clone());
                    visitor_svc = Some(vsvc);
                }

                // Preflight: real frp binary must accept the rendered config.
                if !sysrun::is_dry_run() {
                    for (bin, conf) in &verify_pairs {
                        if std::path::Path::new(bin).exists() {
                            let out = sysrun::run(&crate::v![
                                bin.as_str(),
                                "verify",
                                "-c",
                                conf.as_str()
                            ]);
                            if !out.ok {
                                bail!(
                                    "{bin} verify -c {conf} failed: {} {}",
                                    out.stdout.trim(),
                                    out.stderr.trim()
                                );
                            }
                        }
                    }
                }

                let _ = sysrun::run(&crate::v!["systemctl", "daemon-reload"]);
                let keep_refs: Vec<&str> = keep.iter().map(|s| s.as_str()).collect();
                tx.stop_unused(&keep_refs);
                tx.start_and_verify(&svc)?;
                started_units.push(svc);
                if let Some(vsvc) = visitor_svc {
                    tx.start_and_verify(&vsvc)?;
                    started_units.push(vsvc);
                }
            }
            "backhaul" | "gre-backhaul" => {
                let bind_ip = if choice.needs_gre() && !req.local_gre.is_empty() {
                    req.local_gre.as_str()
                } else {
                    "0.0.0.0"
                };
                let dial_ip = if choice.needs_gre() && !req.peer_gre.is_empty() {
                    req.peer_gre.as_str()
                } else {
                    req.remote_pub.as_str()
                };
                let bh = BackhaulConfig {
                    unit_suffix: suffix.clone(),
                    bind_addr: format_host_port(bind_ip, req.ctrl_port),
                    remote_addr: format_host_port(dial_ip, req.ctrl_port),
                    transport: choice.transport.clone(),
                    token: req.token.clone(),
                    raw_ports: req.raw_ports.clone(),
                    connection_pool: req.connection_pool,
                    nodelay: true,
                    keepalive_period: 75,
                    accept_udp: req.accept_udp,
                    udp_companion_port: req.udp_companion_port,
                };
                let toml = if is_iran {
                    bh.render_server_toml()?
                } else {
                    bh.render_client_toml()?
                };
                let (unit_file, conf_path, unit_body) = bh.render_unit(is_iran, false, paths);
                tx.write_file(&conf_path, toml.as_bytes())?;
                tx.write_file(
                    &format!("{}/{unit_file}", paths.unit_dir),
                    unit_body.as_bytes(),
                )?;
                let main_svc = unit_file.trim_end_matches(".service").to_string();
                config_paths.push(conf_path);

                let mut keep = vec![main_svc.clone()];
                if let Some(udp_toml) = bh.render_udp_companion_toml(is_iran)? {
                    let (u_unit, u_conf, u_body) = bh.render_unit(is_iran, true, paths);
                    tx.write_file(&u_conf, udp_toml.as_bytes())?;
                    tx.write_file(&format!("{}/{u_unit}", paths.unit_dir), u_body.as_bytes())?;
                    keep.push(u_unit.trim_end_matches(".service").to_string());
                    config_paths.push(u_conf);
                }

                let _ = sysrun::run(&crate::v!["systemctl", "daemon-reload"]);
                let keep_refs: Vec<&str> = keep.iter().map(|s| s.as_str()).collect();
                tx.stop_unused(&keep_refs);
                for svc in &keep {
                    tx.start_and_verify(svc)?;
                    started_units.push(svc.clone());
                }
            }
            other => bail!("setup does not manage engine '{other}'"),
        }

        if is_iran {
            let mut open = ports.clone();
            if req.ctrl_port > 0 && !open.contains(&req.ctrl_port) {
                open.push(req.ctrl_port);
            }
            if req.accept_udp
                && req.udp_companion_port > 0
                && !open.contains(&req.udp_companion_port)
            {
                open.push(req.udp_companion_port);
            }
            if req.transport == "frp-tcpmux-sni" {
                if let Some(mux) = req.ctrl_port.checked_add(1) {
                    if !open.contains(&mux) {
                        open.push(mux);
                    }
                }
            }
            let _ = setup_bundle::allow_ufw_tunnel_ports(
                &open,
                &format!("{}/ufw.opened", paths.config_dir),
            );
        }
        Ok(())
    })();

    if let Err(e) = result {
        tx.rollback();
        return Err(e);
    }

    let foreign_bundle = if is_iran && !req.local_pub.is_empty() {
        Some(req.make_foreign_bundle_with_ca(bundle_ca.as_deref())?)
    } else {
        None
    };

    Ok(SetupOutput {
        unit_names: started_units,
        config_paths,
        foreign_bundle,
    })
}

// ============================================================================
// Auto Pool on Port Clash (Peyvand `setup_autopool.go`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoPoolLink {
    pub id: u32,
    pub name: String,
    pub remote: String,
    pub engine: String,
    pub ports: Vec<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LbMember {
    pub link_id: u32,
    pub remote: String,
    pub weight: u32,
    pub priority: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LbPool {
    pub port: u16,
    pub proto: String, // "tcp" | "udp" | "both"
    pub mode: String,  // "failover" | "weighted"
    pub members: Vec<LbMember>,
}

impl LbPool {
    pub fn to_json(&self) -> Json {
        let members: Vec<Json> = self
            .members
            .iter()
            .map(|m| {
                Json::obj()
                    .set("link", m.link_id)
                    .set("remote", m.remote.clone())
                    .set("weight", m.weight)
                    .set("priority", m.priority)
            })
            .collect();
        Json::obj()
            .set("port", self.port)
            .set("proto", self.proto.clone())
            .set("mode", self.mode.clone())
            .set("members", members)
    }
}

/// Synthesizes failover LB pools for every requested port already served by an existing
/// tunnel and not yet covered by a pool (mirroring Peyvand's `autoPoolForClash`).
pub fn auto_pool_for_clash(
    requested_ports: &[u16],
    existing_links: &[AutoPoolLink],
    existing_pools: &mut Vec<LbPool>,
) -> Vec<LbPool> {
    let pooled: BTreeSet<u16> = existing_pools.iter().map(|p| p.port).collect();
    let mut made = Vec::new();

    for &port in requested_ports {
        if pooled.contains(&port) || made.iter().any(|p: &LbPool| p.port == port) {
            continue;
        }
        let owners: Vec<&AutoPoolLink> = existing_links
            .iter()
            .filter(|l| l.ports.contains(&port))
            .collect();
        if owners.is_empty() {
            continue;
        }
        // FRP forwards UDP with every port; Backhaul defaults to TCP unless companion enabled.
        let proto = if owners.iter().all(|l| l.engine == "frp") {
            "both"
        } else {
            "tcp"
        };
        let members = owners
            .iter()
            .enumerate()
            .map(|(i, l)| LbMember {
                link_id: l.id,
                remote: l.remote.clone(),
                weight: 1,
                priority: i as u32,
            })
            .collect();
        made.push(LbPool {
            port,
            proto: proto.into(),
            mode: "failover".into(),
            members,
        });
    }
    if !made.is_empty() {
        existing_pools.extend(made.clone());
        existing_pools.sort_by_key(|p| p.port);
    }
    made
}

/// Removes pools synthesized by [`auto_pool_for_clash`] if subsequent setup fails.
pub fn undo_auto_pools(existing_pools: &mut Vec<LbPool>, made: &[LbPool]) {
    existing_pools.retain(|p| !made.iter().any(|m| m.port == p.port && m.proto == p.proto));
}

/// Helper to persist/load `setup.json` metadata.
pub fn save_setup_meta(path: &str, req: &SetupRequest, bundle: Option<&str>) -> Result<()> {
    let mut j = Json::obj()
        .set("role", req.role.clone())
        .set("engine", req.engine.clone())
        .set("transport", req.transport.clone())
        .set("local_pub", req.local_pub.clone())
        .set("remote_pub", req.remote_pub.clone())
        .set("ctrl_port", req.ctrl_port)
        .set("local_gre", req.local_gre.clone())
        .set("peer_gre", req.peer_gre.clone())
        .set("raw_ports", req.raw_ports.clone());
    if let Some(b) = bundle {
        j.insert("foreign_bundle", b);
    }
    hjson::write_atomic(path, j.to_string_pretty().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frp_and_backhaul_toml_render_and_parse() {
        let fc = FrpConfig {
            unit_suffix: String::new(),
            bind_addr: "10.10.0.1".into(),
            server_addr: "10.10.0.1".into(),
            bind_port: 7000,
            transport: "quic".into(),
            token: "secret-tok".into(),
            ports: vec![443],
            perf: FrpPerfOpts {
                proxy_protocol: "v2".into(),
                bandwidth_mb: 50,
                health_check: true,
            },
        };
        let frps = fc.render_frps_toml().unwrap();
        assert!(frps.contains("quicBindPort = 7000"));
        let frpc = fc.render_frpc_toml().unwrap();
        assert!(frpc.contains("transport.proxyProtocolVersion = \"v2\""));
        assert!(frpc.contains("transport.bandwidthLimit = \"50MB\""));
        assert!(frpc.contains("healthCheck.type = \"tcp\""));

        let bh = BackhaulConfig {
            unit_suffix: String::new(),
            bind_addr: "0.0.0.0:3080".into(),
            remote_addr: "198.51.100.10:3080".into(),
            transport: "tcpmux".into(),
            token: "bh-tok".into(),
            raw_ports: vec!["443".into(), "2083=8443".into()],
            connection_pool: 16,
            nodelay: true,
            keepalive_period: 75,
            accept_udp: true,
            udp_companion_port: 3081,
        };
        let srv = bh.render_server_toml().unwrap();
        let parsed = parse_backhaul_conf(&srv);
        assert_eq!(parsed.transport, "tcpmux");
        assert_eq!(parsed.token, "bh-tok");
        assert_eq!(parsed.ports, vec!["443", "2083=8443"]);

        let cli = bh.render_client_toml().unwrap();
        let updated = rewrite_backhaul_pool_toml(&cli, 32).unwrap();
        assert_eq!(parse_backhaul_conf(&updated).connection_pool, 32);

        let udp_srv = bh.render_udp_companion_toml(true).unwrap().unwrap();
        assert!(udp_srv.contains("bind_addr = \"0.0.0.0:3081\""));
        assert!(udp_srv.contains("transport = \"udp\""));
    }

    #[test]
    fn setup_dry_run_and_auto_pool_on_clash() {
        sysrun::set_dry_run(true);
        let _ = sysrun::take_log();
        let req = SetupRequest {
            role: "iran".into(),
            engine: "backhaul".into(),
            transport: "tcpmux".into(),
            local_pub: "198.51.100.10".into(),
            remote_pub: "203.0.113.20".into(),
            ctrl_port: 3080,
            local_gre: String::new(),
            peer_gre: String::new(),
            token: "toksetup123456".into(),
            raw_ports: vec!["443".into(), "8443".into()],
            accept_udp: true,
            udp_companion_port: 3081,
            connection_pool: 12,
            peer_id: 0,
            frp_perf: FrpPerfOpts::default(),
            fou_port1: 443,
            fou_port2: 55555,
            ca_pem: None,
        };
        let out = apply_setup(&req, &EnginePaths::default()).unwrap();
        assert_eq!(
            out.unit_names,
            vec!["backhaul-server", "backhaul-udp-server"]
        );
        let bundle = out.foreign_bundle.unwrap();
        assert!(bundle.starts_with("bh1_198.51.100.10_3080_tcpmux+udp3081_"));
        let parsed = setup_bundle::parse_bundle(&bundle).unwrap();
        let foreign_req = SetupRequest::from_bundle(&parsed, None);
        let f_out = apply_setup(&foreign_req, &EnginePaths::default()).unwrap();
        assert_eq!(
            f_out.unit_names,
            vec!["backhaul-client", "backhaul-udp-client"]
        );
        sysrun::set_dry_run(false);

        let existing = vec![AutoPoolLink {
            id: 0,
            name: "main".into(),
            remote: "203.0.113.20".into(),
            engine: "frp".into(),
            ports: vec![443, 8443],
        }];
        let mut pools = Vec::new();
        let made = auto_pool_for_clash(&[443, 9000], &existing, &mut pools);
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].port, 443);
        assert_eq!(made[0].proto, "both");
        assert_eq!(pools.len(), 1);
        undo_auto_pools(&mut pools, &made);
        assert!(pools.is_empty());
    }

    #[test]
    fn frp_advanced_methods_render_real_configs_health_and_validate() {
        let mk = |t: &str| FrpConfig {
            unit_suffix: String::new(),
            bind_addr: "0.0.0.0".into(),
            server_addr: "1.2.3.4".into(),
            bind_port: 7000,
            transport: t.into(),
            token: "frp-secret-token".into(),
            ports: vec![443, 8443],
            perf: FrpPerfOpts::default(), // proxy_protocol = "off"
        };
        let stealth = FrpStealthOpts::default();
        assert!(!stealth.proxy_protocol_v2, "PPv2 must be OFF by default");

        for t in FRP_ADVANCED {
            let fc = mk(t);
            let frps = render_frp_advanced_frps(&fc, &stealth).unwrap();
            let frpc = render_frp_advanced_frpc(&fc, &stealth).unwrap();
            let _ = fc.render_frps_toml().unwrap();
            let frpc2 = fc.render_frpc_toml().unwrap();
            // PPv2 absent by default everywhere (breaks non-PP backends).
            assert!(!frpc.contains("proxyProtocolVersion"), "{t}: {frpc}");
            assert!(!frpc2.contains("proxyProtocolVersion"), "{t}: {frpc2}");
            assert!(
                !frps.contains("transport.tls.serverName"),
                "{t}: dead server-side serverName: {frps}"
            );
            if frp_tls_variant(t) {
                assert!(frps.contains("transport.tls.force = true"), "{t}: {frps}");
                assert!(
                    frps.contains("transport.tls.certFile = \"/etc/frp/peyvand-frp.crt\""),
                    "{t}: {frps}"
                );
                assert!(
                    frps.contains("transport.tls.keyFile = \"/etc/frp/peyvand-frp.key\""),
                    "{t}: {frps}"
                );
                assert!(frpc.contains("transport.tls.enable = true"), "{t}: {frpc}");
                assert!(
                    frpc.contains("transport.tls.disableCustomTLSFirstByte = true"),
                    "{t}: {frpc}"
                );
                assert!(
                    frpc.contains("transport.tls.serverName = \"www.cloudflare.com\""),
                    "{t}: {frpc}"
                );
                assert!(
                    frpc.contains("transport.tls.trustedCaFile = \"/etc/frp/peyvand-frp-ca.crt\""),
                    "{t}: {frpc}"
                );
            }
            let health = render_frp_health_check(t, "127.0.0.1", 7000);
            assert!(health.contains("Peyvand FRP health check"), "{t}");
            assert!(health.contains("systemctl is-active"), "{t}");
            assert!(health.contains("verify -c"), "{t}: {health}");
            assert!(
                !health.contains("tls1_2"),
                "{t}: no false TLS1.2 assertion: {health}"
            );
            assert!(
                !health.contains("|| true"),
                "{t}: no always-pass check: {health}"
            );
            let choice = crate::carrier_swap::CarrierChoice::parse(&format!("frp:{t}")).unwrap();
            assert_eq!(choice.transport, *t);
        }

        let stealth_cfg = mk("frp-stealth-tls");
        let frpc = render_frp_advanced_frpc(&stealth_cfg, &stealth).unwrap();
        assert!(frpc.contains("transport.useCompression = true"), "{frpc}");
        assert!(frpc.contains("transport.useEncryption = true"), "{frpc}");

        let quic = render_frp_advanced_frps(&mk("frp-quic"), &stealth).unwrap();
        assert!(quic.contains("quicBindPort = 7000"), "{quic}");
        assert!(render_frp_advanced_frpc(&mk("frp-quic"), &stealth)
            .unwrap()
            .contains("transport.protocol = \"quic\""));
        let kcp = render_frp_advanced_frps(&mk("frp-kcp-turbo"), &stealth).unwrap();
        assert!(kcp.contains("kcpBindPort = 7000"), "{kcp}");
        let kcp_c = render_frp_advanced_frpc(&mk("frp-kcp-turbo"), &stealth).unwrap();
        assert!(kcp_c.contains("transport.protocol = \"kcp\""), "{kcp_c}");
        assert!(
            kcp_c.contains("transport.heartbeatInterval = 10"),
            "{kcp_c}"
        );

        // wss-cdn: plain websocket + inner TLS (frps cannot terminate outer TLS).
        let wss = render_frp_advanced_frpc(&mk("frp-wss-cdn"), &stealth).unwrap();
        assert!(wss.contains("transport.protocol = \"websocket\""), "{wss}");
        assert!(!wss.contains("transport.protocol = \"wss\""), "{wss}");
        assert!(wss.contains("CDN"), "{wss}");

        // tcpmux: separate CONNECT port (bind+1), per-port domains, no https proxy.
        let mux_s = render_frp_advanced_frps(&mk("frp-tcpmux-sni"), &stealth).unwrap();
        assert!(mux_s.contains("tcpmuxHTTPConnectPort = 7001"), "{mux_s}");
        let mux = render_frp_advanced_frpc(&mk("frp-tcpmux-sni"), &stealth).unwrap();
        assert!(mux.contains("type = \"tcpmux\""), "{mux}");
        assert!(mux.contains("multiplexer = \"httpconnect\""), "{mux}");
        assert!(
            mux.contains("customDomains = [\"p443.peyvand.invalid\"]"),
            "{mux}"
        );
        assert!(
            mux.contains("customDomains = [\"p8443.peyvand.invalid\"]"),
            "{mux}"
        );
        assert!(!mux.contains("type = \"https\""), "{mux}");

        // xtcp/sudp: no remotePort, top-level STUN, visitor renders.
        for (t, kind) in [("frp-xtcp", "xtcp"), ("frp-sudp", "sudp")] {
            let c = render_frp_advanced_frpc(&mk(t), &stealth).unwrap();
            assert!(c.contains(&format!("type = \"{kind}\"")), "{c}");
            assert!(!c.contains("remotePort"), "{t}: {c}");
            assert!(
                c.contains("\nnatHoleStunServer = \"stun.easyvoip.com:3478\""),
                "{t}: {c}"
            );
            assert!(!c.contains("transport.natHoleStunServer"), "{t}: {c}");
            let v = render_frp_advanced_visitor(&mk(t), &stealth).unwrap();
            assert!(v.contains("[[visitors]]"), "{v}");
            assert!(v.contains(&format!("type = \"{kind}\"")), "{v}");
            assert!(v.contains(&format!("serverName = \"{kind}_443\"")), "{v}");
            assert!(v.contains("secretKey = \"frp-secret-token\""), "{v}");
            assert!(v.contains("bindAddr = \"127.0.0.1\""), "{v}");
            assert!(v.contains("bindPort = 443"), "{v}");
            assert!(v.contains("\nnatHoleStunServer = "), "{v}");
            assert!(v.contains("transport.tls.trustedCaFile"), "{v}");
        }
        assert!(render_frp_advanced_visitor(&mk("frp-stealth-tls"), &stealth).is_err());

        // validate(): conflicts and token charset.
        let mut bad = mk("frp-stealth-tls");
        bad.ports = vec![7000];
        assert!(bad.validate().is_err(), "forwarded == control must fail");
        bad.ports = vec![];
        assert!(bad.validate().is_err(), "advanced requires ports");
        let mut bad_mux = mk("frp-tcpmux-sni");
        bad_mux.ports = vec![7001];
        assert!(
            bad_mux.validate().is_err(),
            "forwarded == tcpmux port must fail"
        );
        let mut bad_tok = mk("frp-kcp-turbo");
        bad_tok.token = "a b".into();
        assert!(bad_tok.validate().is_err());
        bad_tok.token = "a\"b".into();
        assert!(bad_tok.validate().is_err());
        bad_tok.token = "a\nb".into();
        assert!(bad_tok.validate().is_err());
    }

    #[test]
    fn frp_advanced_setup_dry_run_cert_bundle_and_visitor() {
        sysrun::set_dry_run(true);
        let _ = sysrun::take_log();
        let tmp = std::env::temp_dir().join(format!("peyvand-frp-adv-test-{}", std::process::id()));
        let paths = EnginePaths {
            frp_dir: tmp.join("frp").to_string_lossy().into(),
            backhaul_dir: tmp.join("backhaul").to_string_lossy().into(),
            unit_dir: tmp.join("units").to_string_lossy().into(),
            bin_dir: tmp.join("bin").to_string_lossy().into(),
            config_dir: tmp.join("etc").to_string_lossy().into(),
        };
        let req = SetupRequest {
            role: "iran".into(),
            engine: "frp".into(),
            transport: "frp-xtcp".into(),
            local_pub: "198.51.100.10".into(),
            remote_pub: String::new(),
            ctrl_port: 7000,
            local_gre: String::new(),
            peer_gre: String::new(),
            token: "tokxtcp123456".into(),
            raw_ports: vec!["443".into()],
            accept_udp: false,
            udp_companion_port: 0,
            connection_pool: BH_POOL_DEFAULT,
            peer_id: 0,
            frp_perf: FrpPerfOpts::default(),
            fou_port1: 443,
            fou_port2: 55555,
            ca_pem: None,
        };
        let out = apply_setup(&req, &paths).unwrap();
        assert_eq!(out.unit_names, vec!["frps", "frpc-visitor"], "{out:?}");
        let bundle = out.foreign_bundle.clone().unwrap();
        assert!(
            bundle.contains("_ca-"),
            "bundle must carry frps cert: {bundle}"
        );
        let parsed = setup_bundle::parse_bundle(&bundle).unwrap();
        assert_eq!(parsed.transport, "frp-xtcp");
        assert!(parsed
            .ca_pem
            .as_deref()
            .unwrap_or("")
            .contains("BEGIN CERTIFICATE"));
        // Foreign side from bundle (dry-run): frpc only, CA plumbing present.
        let foreign_req = SetupRequest::from_bundle(&parsed, None);
        assert_eq!(foreign_req.remote_pub, "198.51.100.10");
        assert_eq!(
            foreign_req.peer_gre, "",
            "0.0.0.0 GRE placeholder maps to empty"
        );
        assert!(foreign_req.ca_pem.is_some());
        let f_out = apply_setup(&foreign_req, &paths).unwrap();
        assert_eq!(f_out.unit_names, vec!["frpc"]);
        let _ = std::fs::remove_dir_all(&tmp);
        sysrun::set_dry_run(false);
    }

    #[test]
    fn peyvand_gost_relay_apply_renders_peyvand_named_units_and_configs() {
        sysrun::set_dry_run(true);
        let _ = sysrun::take_log();
        let tmp = std::env::temp_dir().join(format!("peyvand-gost-test-{}", std::process::id()));
        let paths = EnginePaths {
            frp_dir: tmp.join("frp").to_string_lossy().into(),
            backhaul_dir: tmp.join("backhaul").to_string_lossy().into(),
            unit_dir: tmp.join("units").to_string_lossy().into(),
            bin_dir: tmp.join("bin").to_string_lossy().into(),
            config_dir: tmp.join("etc").to_string_lossy().into(),
        };
        for t in PEYVAND_GOST_RELAY_TRANSPORTS {
            let out =
                apply_peyvand_gost_relay(t, "0.0.0.0:443", "peyvand", "tok", &paths, true).unwrap();
            let short = t.trim_start_matches("peyvand-gost-relay-");
            assert_eq!(out.service_name, format!("peyvand-relay-{short}"));
            assert_eq!(out.unit_name, format!("peyvand-relay-{short}.service"));
            assert!(
                out.config_path
                    .ends_with(&format!("peyvand-relay-{short}.yaml")),
                "{}",
                out.config_path
            );
            let unit_body = std::fs::read_to_string(format!(
                "{}/peyvand-relay-{short}.service",
                paths.unit_dir
            ))
            .unwrap();
            assert!(
                unit_body.contains(&format!(
                    "peyvand-gost -C {}/peyvand-relay-{short}.yaml",
                    paths.config_dir
                )) || unit_body.contains("peyvand-gost -C"),
                "{unit_body}"
            );
            let conf_body =
                std::fs::read_to_string(format!("{}/peyvand-relay-{short}.yaml", paths.config_dir))
                    .unwrap();
            assert!(conf_body.contains("peyvand"), "{conf_body}");
            assert!(!unit_body.to_lowercase().contains("gost.service"));
        }
        let _ = std::fs::remove_dir_all(&tmp);
        sysrun::set_dry_run(false);
    }
}

// ============================================================================
// Peyvand-Gost (rebranded go-gost/gost v3, MIT) - peyvand-gost-relay-* transports
// ============================================================================

pub use crate::gost_engine::{
    build_install_script as peyvand_gost_build_install_script,
    config_path as peyvand_gost_config_path, is_peyvand_gost_relay,
    render_relay_client as peyvand_gost_render_relay_client,
    render_relay_service as peyvand_gost_render_relay_service,
    render_systemd_unit as peyvand_gost_render_systemd_unit,
    service_name as peyvand_gost_service_name, GostClientRender, GostHop, GostProto,
    PEYVAND_GOST_RELAY_TRANSPORTS,
};

#[derive(Clone, Debug)]
pub struct PeyvandGostOutput {
    pub unit_name: String,
    pub config_path: String,
    pub service_name: String,
}

/// Renders + installs `peyvand-relay-<name>.service`, `/etc/peyvand/peyvand-relay-<name>.yaml`;
/// `systemctl daemon-reload` + restart; verifies `peyvand-gost -V` health. Real generated
/// artifacts, no placeholders. Binary `peyvand-gost`; logs `peyvand-relay-<name>`.
pub fn apply_peyvand_gost_relay(
    transport: &str,
    listen_addr: &str,
    username: &str,
    password: &str,
    paths: &EnginePaths,
    start: bool,
) -> Result<PeyvandGostOutput> {
    if !is_peyvand_gost_relay(transport) {
        bail!("unsupported peyvand-gost-relay transport '{transport}'");
    }
    let svc_short = peyvand_gost_service_name(transport); // peyvand-relay-<name>
    let unit_name = format!("{svc_short}.service");
    let conf_path = format!(
        "{}/{}.yaml",
        paths.config_dir.trim_end_matches('/'),
        svc_short
    );
    let unit_path = format!("{}/{}", paths.unit_dir.trim_end_matches('/'), unit_name);

    let conf_dir = paths.config_dir.trim_end_matches('/').to_string();
    let conf = peyvand_gost_render_relay_service(
        transport,
        listen_addr,
        username,
        password,
        Some(&svc_short),
    )?
    .replace(crate::gost_engine::CONFIG_DIR, &conf_dir);
    let bin = format!(
        "{}/{}",
        paths.bin_dir.trim_end_matches('/'),
        crate::gost_engine::PEYVAND_GOST_BIN
    );
    let mut unit = peyvand_gost_render_systemd_unit(transport)?;
    // Re-point generated unit at caller-provided dirs + binary + service name.
    unit = unit.replace(crate::gost_engine::CONFIG_DIR, &conf_dir);
    unit = unit.replace(
        &format!("ExecStart={} -C", crate::gost_engine::PEYVAND_GOST_BIN),
        &format!("ExecStart={bin} -C"),
    );
    debug_assert!(unit.contains(&format!("ExecStart={bin} -C {conf_path}")));

    std::fs::create_dir_all(&conf_dir)?;
    std::fs::create_dir_all(&paths.unit_dir)?;
    // Self-signed relay certs for TLS/WSS/H2/gRPC/QUIC/OTLS listeners (no manual openssl step).
    let cert_path = format!("{conf_dir}/peyvand-relay-cert.pem");
    let key_path = format!("{conf_dir}/peyvand-relay-key.pem");
    if !std::path::Path::new(&cert_path).exists() || !std::path::Path::new(&key_path).exists() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["www.cloudflare.com".to_string()])?;
        write_file_atomic_bytes(&cert_path, cert.pem().as_bytes())?;
        write_file_atomic_bytes(&key_path, signing_key.serialize_pem().as_bytes())?;
    }
    write_file_atomic_bytes(&conf_path, conf.as_bytes())?;
    write_file_atomic_bytes(&unit_path, unit.as_bytes())?;

    let _ = sysrun::run(&crate::v!["systemctl", "daemon-reload"]);
    sysrun::must(&crate::v![bin.as_str(), "-V"])
        .with_context(|| format!("{bin} health check failed"))?;
    if start {
        sysrun::must(&crate::v!["systemctl", "enable", unit_name.as_str()])?;
        sysrun::must(&crate::v!["systemctl", "restart", unit_name.as_str()])?;
        let active = sysrun::run(&crate::v!["systemctl", "is-active", unit_name.as_str()]);
        if !active.ok {
            bail!(
                "{} failed to become active: {}",
                unit_name,
                active.stderr.trim()
            );
        }
    }
    Ok(PeyvandGostOutput {
        unit_name,
        config_path: conf_path,
        service_name: svc_short,
    })
}

fn write_file_atomic_bytes(path: &str, data: &[u8]) -> Result<()> {
    hjson::write_atomic(path, data).map_err(|e| anyhow::anyhow!(e))
}
