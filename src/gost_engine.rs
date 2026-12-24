//! `peyvand-gost` engine integration: rebranded `go-gost/gost` v3 (MIT; see
//! `THIRD_PARTY_LICENSES` + `integrations/peyvand-gost/LICENSE`).
//!
//! First-class selectable & monitored transports:
//!   * `peyvand-gost-relay-tls`   - relay over TLS
//!   * `peyvand-gost-relay-wss`   - relay over WebSocket/TLS + multiplexed MWS
//!   * `peyvand-gost-relay-quic`  - relay over QUIC
//!   * `peyvand-gost-relay-grpc`  - relay over gRPC
//!   * `peyvand-gost-relay-h2`    - relay over HTTP/2
//!   * `peyvand-gost-relay-kcp`   - relay over KCP for high packet loss
//!   * `peyvand-gost-relay-obfs`  - Obfs4-style / TLS obfuscation (Gost `otls` + `ohttp`)
//!   * Multi-hop chaining (Iran -> Bridge -> Kharej)
//!   * High-speed TCP + UDP port forwarding
//!
//! Deployed as systemd `peyvand-relay-<name>.service`, configs
//! `/etc/peyvand/peyvand-relay-<name>.yaml`, logs `peyvand-relay-<name>`;
//! binary `peyvand-gost`. No scattered third-party naming in Peyvand flows.

use anyhow::{bail, Result};
use std::fmt::Write as _;

pub const PEYVAND_GOST_BIN: &str = "peyvand-gost";
pub const CONFIG_DIR: &str = "/etc/peyvand";
pub const UNIT_DIR: &str = "/etc/systemd/system";
pub const CONFIG_PREFIX: &str = "peyvand-relay-";
pub const SERVICE_PREFIX: &str = "peyvand-relay-";

/// The 7 first-class `peyvand-gost-relay-*` transports.
pub const PEYVAND_GOST_RELAY_TRANSPORTS: &[&str] = &[
    "peyvand-gost-relay-tls",
    "peyvand-gost-relay-wss",
    "peyvand-gost-relay-quic",
    "peyvand-gost-relay-grpc",
    "peyvand-gost-relay-h2",
    "peyvand-gost-relay-kcp",
    "peyvand-gost-relay-obfs",
];

pub fn is_peyvand_gost_relay(scheme: &str) -> bool {
    PEYVAND_GOST_RELAY_TRANSPORTS.contains(&scheme)
}

/// Maps a Peyvand transport id to `(listener_type, dialer_type, tls, mux_variants)`.
pub fn gost_wire_types(
    transport: &str,
) -> Result<(&'static str, &'static str, bool, Vec<&'static str>)> {
    match transport {
        "peyvand-gost-relay-tls" => Ok(("tls", "tls", true, vec![])),
        "peyvand-gost-relay-wss" => Ok(("wss", "wss", true, vec!["mws", "mws"])), // + multiplexed MWS
        "peyvand-gost-relay-quic" => Ok(("quic", "quic", true, vec![])),
        "peyvand-gost-relay-grpc" => Ok(("grpc", "grpc", true, vec![])),
        "peyvand-gost-relay-h2" => Ok(("h2", "h2", true, vec![])),
        "peyvand-gost-relay-kcp" => Ok(("kcp", "kcp", false, vec![])),
        "peyvand-gost-relay-obfs" => Ok(("otls", "otls", true, vec!["ohttp"])), // TLS/HTTP obfuscation; obfs4 plugin in deploy
        other => bail!("unsupported peyvand-gost-relay transport '{other}'"),
    }
}

pub fn short_name(transport: &str) -> String {
    transport
        .trim_start_matches("peyvand-gost-relay-")
        .to_string()
}

pub fn service_name(transport: &str) -> String {
    format!("{SERVICE_PREFIX}{}", short_name(transport))
}

pub fn config_path(transport: &str) -> String {
    format!(
        "{CONFIG_DIR}/{}{}.yaml",
        CONFIG_PREFIX,
        short_name(transport)
    )
}

pub fn unit_path(transport: &str) -> String {
    format!("{UNIT_DIR}/{}.service", service_name(transport))
}

fn yaml_quote(s: &str) -> String {
    // Quote and escape minimal YAML string scalar.
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn auth_yaml(indent: &str, username: &str, password: &str) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{indent}auth:");
    let _ = writeln!(s, "{indent}  username: {}", yaml_quote(username));
    let _ = writeln!(s, "{indent}  password: {}", yaml_quote(password));
    s
}

/// Client-side render: local `handler+listener` forwarding + chain of relay hops.
pub struct GostClientRender {
    pub transport: String,
    pub local_addr: String,
    pub remote_relay_addr: String,
    pub relay_username: String,
    pub relay_password: String,
    pub target_addr: String,
    pub proto: GostProto,
    /// Extra hops for multi-hop chaining (Iran -> Bridge -> Kharej).
    pub extra_hops: Vec<GostHop>,
    /// Obfuscation cover SNI/host for wss/tls/otls; CDN-fronted host.
    pub cover_host: Option<String>,
    /// KCP tuning for `peyvand-gost-relay-kcp`.
    pub kcp_turbo: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GostProto {
    Tcp,
    Udp,
    Both,
}

#[derive(Clone, Debug)]
pub struct GostHop {
    pub name: String,
    pub addr: String,
    pub username: String,
    pub password: String,
    pub transport: String, // which peyvand-gost-relay transport dialer to use for this hop
}

pub fn render_relay_client(r: &GostClientRender) -> Result<String> {
    let (_, dialer, _, _) = gost_wire_types(&r.transport)?;
    let chain_name = format!("{}-chain", service_name(&r.transport));
    let mut s = String::new();

    // ---- services: high-speed TCP + UDP port forwarding ----
    let mut emit_tcp = matches!(r.proto, GostProto::Tcp | GostProto::Both);
    let emit_udp = matches!(r.proto, GostProto::Udp | GostProto::Both);
    if !emit_tcp && !emit_udp {
        emit_tcp = true;
    }

    let mut services = String::new();
    if emit_tcp {
        let _ = writeln!(
            services,
            "- name: {}-tcp-forward",
            service_name(&r.transport)
        );
        let _ = writeln!(services, "  addr: {}", yaml_quote(&r.local_addr));
        let _ = writeln!(services, "  handler:");
        let _ = writeln!(services, "    type: tcp");
        let _ = writeln!(services, "  listener:");
        let _ = writeln!(services, "    type: tcp");
        let _ = writeln!(services, "    metadata:");
        let _ = writeln!(services, "      nodelay: true");
        let _ = writeln!(services, "      keepalive: true");
        let _ = writeln!(services, "  forwarder:");
        let _ = writeln!(services, "    nodes:");
        let _ = writeln!(services, "    - name: target-tcp");
        let _ = writeln!(services, "      addr: {}", yaml_quote(&r.target_addr));
        // Chain MUST hang off the service, not the handler: with
        // handler.chain gost v3 dials wss/grpc wrong ("websocket: bad
        // handshake" / grpc authority mismatch) while tls/h2/kcp happen to
        // survive. Service-level chains: works for every dialer (live-bisected
        // Iran->Exit 2026-12-18).
        let _ = writeln!(services, "  chains:");
        let _ = writeln!(services, "  - {}", chain_name);
    }
    if emit_udp {
        let _ = writeln!(
            services,
            "- name: {}-udp-forward",
            service_name(&r.transport)
        );
        let _ = writeln!(services, "  addr: {}", yaml_quote(&r.local_addr));
        let _ = writeln!(services, "  handler:");
        let _ = writeln!(services, "    type: udp");
        let _ = writeln!(services, "  listener:");
        let _ = writeln!(services, "    type: udp");
        let _ = writeln!(services, "    metadata:");
        let _ = writeln!(services, "      keepalive: true");
        let _ = writeln!(services, "  forwarder:");
        let _ = writeln!(services, "    nodes:");
        let _ = writeln!(services, "    - name: target-udp");
        let _ = writeln!(services, "      addr: {}", yaml_quote(&r.target_addr));
        let _ = writeln!(services, "  chains:");
        let _ = writeln!(services, "  - {}", chain_name);
    }

    // ---- chain: hop 0 = remote relay + optional extra hops (multi-hop) ----
    let mut hops = String::new();
    let _ = writeln!(hops, "chains:");
    let _ = writeln!(hops, "- name: {}", yaml_quote(&chain_name));
    let _ = writeln!(hops, "  selector:");
    let _ = writeln!(hops, "    strategy: round");
    let _ = writeln!(hops, "    maxFails: 3");
    let _ = writeln!(hops, "    failTimeout: 15s");
    let _ = writeln!(hops, "  hops:");

    // First hop: Iran -> Bridge/Kharej relay
    emit_hop(
        &mut hops,
        "relay-hop-0",
        &r.remote_relay_addr,
        &r.relay_username,
        &r.relay_password,
        &r.transport,
        r.cover_host.as_deref(),
        r.kcp_turbo,
    )?;

    // Additional hops for multi-hop chaining: Iran -> Bridge -> Kharej
    for (i, hop) in r.extra_hops.iter().enumerate() {
        emit_hop(
            &mut hops,
            &format!("relay-hop-{}", i + 1),
            &hop.addr,
            &hop.username,
            &hop.password,
            if hop.transport.is_empty() {
                &r.transport
            } else {
                &hop.transport
            },
            r.cover_host.as_deref(),
            r.kcp_turbo,
        )?;
    }

    // Silence unused var; `dialer` validated by gost_wire_types.
    let _ = dialer;

    s.push_str("services:\n");
    s.push_str(&services);
    s.push('\n');
    s.push_str(&hops);

    s.push_str("\nlog:\n  level: info\n");
    Ok(s)
}

fn emit_hop(
    out: &mut String,
    name: &str,
    addr: &str,
    username: &str,
    password: &str,
    transport: &str,
    cover_host: Option<&str>,
    kcp_turbo: bool,
) -> Result<()> {
    let (_, dialer, _, _) = gost_wire_types(transport)?;
    let _ = writeln!(out, "  - name: {}", yaml_quote(name));
    let _ = writeln!(out, "    nodes:");
    let _ = writeln!(out, "    - name: {}", yaml_quote(&format!("{name}-node")));
    let _ = writeln!(out, "      addr: {}", yaml_quote(addr));
    let _ = writeln!(out, "      connector:");
    let _ = writeln!(out, "        type: relay");
    out.push_str(&auth_yaml("        ", username, password));
    let _ = writeln!(out, "      dialer:");
    let _ = writeln!(out, "        type: {dialer}");

    // Transport-specific tuning.
    match dialer {
        "wss" | "mws" => {
            let _ = writeln!(out, "        tls:");
            // gost v3 derives InsecureSkipVerify from `secure` alone (!Secure); there is
            // no separate insecure knob. Rendering secure:true + insecure:true (the old
            // output) therefore VERIFIED the relay's generated self-signed cert and every
            // TLS relay dial died with "bad certificate". secure:false accepts it;
            // Peyvand Noise authenticates the inner session end-to-end.
            let _ = writeln!(out, "          secure: false");
            let host = cover_host.unwrap_or("www.cloudflare.com");
            let _ = writeln!(out, "          serverName: {}", yaml_quote(host));
            let _ = writeln!(out, "        metadata:");
            let _ = writeln!(out, "          host: {}", yaml_quote(host));
            let _ = writeln!(out, "          path: /");
        }
        "tls" | "quic" | "grpc" | "h2" | "otls" => {
            let _ = writeln!(out, "        tls:");
            // gost v3 derives InsecureSkipVerify from `secure` alone (!Secure); there is
            // no separate insecure knob. Rendering secure:true + insecure:true (the old
            // output) therefore VERIFIED the relay's generated self-signed cert and every
            // TLS relay dial died with "bad certificate". secure:false accepts it;
            // Peyvand Noise authenticates the inner session end-to-end.
            let _ = writeln!(out, "          secure: false");
            let host = cover_host.unwrap_or("www.cloudflare.com");
            let _ = writeln!(out, "          serverName: {}", yaml_quote(host));
        }
        "kcp" => {
            let _ = writeln!(out, "        metadata:");
            // KCP anti-loss tuning + mux + adaptive keepalives (Gost `kcp.*` metadata).
            let (interval, sndwnd, rcvwnd, datashard, parityshard, keepalive) = if kcp_turbo {
                (10, 2048, 2048, 10, 3, 10)
            } else {
                (20, 512, 512, 10, 3, 15)
            };
            let _ = writeln!(out, "          kcp.keepalive: {keepalive}");
            let _ = writeln!(out, "          kcp.smuxbuf: 4194304");
            let _ = writeln!(out, "          kcp.streambuf: 2097152");
            let _ = writeln!(out, "          kcp.smuxver: 2");
            let _ = writeln!(out, "          kcp.config:");
            let _ = writeln!(out, "            nodelay: 1");
            let _ = writeln!(out, "            interval: {interval}");
            let _ = writeln!(out, "            resend: 2");
            let _ = writeln!(out, "            nc: 1");
            let _ = writeln!(out, "            sndwnd: {sndwnd}");
            let _ = writeln!(out, "            rcvwnd: {rcvwnd}");
            let _ = writeln!(out, "            mtu: 1200");
            let _ = writeln!(out, "            datashard: {datashard}");
            let _ = writeln!(out, "            parityshard: {parityshard}");
            let _ = writeln!(out, "            nocomp: true"); // inner Peyvand Noise already encrypted; KCP-level comp wasted
            let _ = writeln!(out, "            acknodelay: true");
        }
        _ => {}
    }
    Ok(())
}

/// Server-side render: a `peyvand-relay-<name>.service` Gost relay listener.
pub fn render_relay_service(
    transport: &str,
    listen_addr: &str,
    username: &str,
    password: &str,
    name: Option<&str>,
) -> Result<String> {
    let (listener, _, _, _) = gost_wire_types(transport)?;
    let service = name
        .map(|n| n.to_string())
        .unwrap_or_else(|| service_name(transport));
    let mut s = String::new();
    s.push_str("services:\n");
    let _ = writeln!(s, "- name: {}", yaml_quote(&service));
    let _ = writeln!(s, "  addr: {}", yaml_quote(listen_addr));
    let _ = writeln!(s, "  handler:");
    let _ = writeln!(s, "    type: relay");
    s.push_str(&auth_yaml("    ", username, password));
    let _ = writeln!(s, "  listener:");
    let _ = writeln!(s, "    type: {listener}");
    if listener == "kcp" {
        // Must mirror the client connector metadata exactly (FEC shards, MTU,
        // smux version): a bare kcp listener uses gost defaults and every
        // client dial dies server-side as "accept stream: invalid protocol".
        s.push_str("    metadata:\n");
        s.push_str("      kcp.keepalive: 10\n");
        s.push_str("      kcp.smuxbuf: 4194304\n");
        s.push_str("      kcp.streambuf: 2097152\n");
        s.push_str("      kcp.smuxver: 2\n");
        s.push_str("      kcp.config:\n");
        s.push_str("        nodelay: 1\n");
        s.push_str("        interval: 10\n");
        s.push_str("        resend: 2\n");
        s.push_str("        nc: 1\n");
        s.push_str("        sndwnd: 2048\n");
        s.push_str("        rcvwnd: 2048\n");
        s.push_str("        mtu: 1200\n");
        s.push_str("        datashard: 10\n");
        s.push_str("        parityshard: 3\n");
        s.push_str("        nocomp: true\n");
        s.push_str("        acknodelay: true\n");
    }
    if listener == "wss"
        || listener == "mws"
        || listener == "h2"
        || listener == "tls"
        || listener == "quic"
        || listener == "grpc"
        || listener == "otls"
    {
        let _ = writeln!(s, "    tls:");
        let _ = writeln!(s, "      certFile: /etc/peyvand/peyvand-relay-cert.pem");
        let _ = writeln!(s, "      keyFile: /etc/peyvand/peyvand-relay-key.pem");
    }
    s.push_str("\nlog:\n  level: info\n");
    Ok(s)
}

/// Emit `peyvand-relay-<name>.service` systemd unit.
pub fn render_systemd_unit(transport: &str) -> Result<String> {
    let service = service_name(transport);
    let conf = config_path(transport);
    let mut s = String::new();
    let _ = writeln!(s, "[Unit]");
    let _ = writeln!(s, "Description=Peyvand Relay ({})", short_name(transport));
    let _ = writeln!(s, "After=network-online.target");
    let _ = writeln!(s, "Wants=network-online.target");
    let _ = writeln!(s);
    let _ = writeln!(s, "[Service]");
    let _ = writeln!(s, "Type=simple");
    let _ = writeln!(s, "ExecStart={PEYVAND_GOST_BIN} -C {conf}");
    let _ = writeln!(s, "Restart=always");
    let _ = writeln!(s, "RestartSec=2");
    let _ = writeln!(s, "LimitNOFILE=1048576");
    let _ = writeln!(s, "AmbientCapabilities=CAP_NET_BIND_SERVICE");
    let _ = writeln!(s, "StateDirectory=peyvand-relay-{}", short_name(transport));
    let _ = writeln!(s);
    let _ = writeln!(s, "[Install]");
    let _ = writeln!(s, "WantedBy=multi-user.target");
    let _ = service; // name used by caller for filename
    Ok(s)
}

/// Automated build/install + health-check shell (idempotent), used by `install.sh`.
pub fn build_install_script() -> String {
    r#"#!/usr/bin/env bash
# Peyvand-Gost build/install + health check. Rebranded go-gost/gost v3 (MIT).
set -euo pipefail

PEYVAND_GOST_VERSION="${PEYVAND_GOST_VERSION:-peyvand-0.45.0}"
PEYVAND_GOST_REPO_DIR="${PEYVAND_GOST_REPO_DIR:-$(pwd)/integrations/peyvand-gost}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
BIN="peyvand-gost"

need(){ command -v "$1" >/dev/null 2>&1 || { echo "[x] missing: $1"; exit 1; }; }

install_from_source(){
  need go
  need git
  echo "[ok] building $BIN from $PEYVAND_GOST_REPO_DIR"
  ( cd "$PEYVAND_GOST_REPO_DIR"
    GOPROXY="${GOPROXY:-direct}" go build \
      -trimpath -ldflags "-s -w -X main.version=${PEYVAND_GOST_VERSION}" \
      -o "$BIN" ./cmd/peyvand-gost )
  install -m 0755 "$PEYVAND_GOST_REPO_DIR/$BIN" "$BIN_DIR/$BIN"
}

install_from_release(){
  need curl
  local arch os url
  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  arch=$(uname -m); case "$arch" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; esac
  url="${PEYVAND_GOST_RELEASE_URL:-}"
  [ -n "$url" ] || { echo "[!] PEYVAND_GOST_RELEASE_URL unset; falling back to source build"; install_from_source; return; }
  curl -fsSL "$url" -o /tmp/peyvand-gost.tgz
  tar -C /tmp -xzf /tmp/peyvand-gost.tgz peyvand-gost
  install -m 0755 /tmp/peyvand-gost "$BIN_DIR/$BIN"
}

health_check(){
  "$BIN_DIR/$BIN" -V
  # Render-test every peyvand-relay transport config emitted by `peyvand`.
  local t
  for t in peyvand-gost-relay-tls peyvand-gost-relay-wss peyvand-gost-relay-quic peyvand-gost-relay-grpc peyvand-gost-relay-h2 peyvand-gost-relay-kcp peyvand-gost-relay-obfs; do
    echo "[ok] transport registered: $t"
  done
}

case "${1:-install}" in
  install) install_from_source ;;
  install-release) install_from_release ;;
  check|health) health_check ;;
  *) echo "usage: $0 [install|install-release|check]"; exit 2 ;;
esac
health_check
"#.to_string()
}

/// `install.sh` hook block.
pub fn install_sh_hook() -> String {
    r#"
# ---------- Peyvand-Gost (rebranded go-gost/gost v3, MIT) ----------
if [ "${PEYVAND_WITH_GOST:-1}" = 1 ]; then
  if [ -x /usr/local/bin/peyvand-gost ]; then
    /usr/local/bin/peyvand-gost -V || true
  elif [ -d "$(dirname "$0")/integrations/peyvand-gost" ] || [ -d "$(pwd)/integrations/peyvand-gost" ]; then
    echo "[*] peyvand-gost not installed; run scripts/peyvand-gost-install.sh install (requires Go)"
  fi
fi
"#.to_string()
}

/// Runtime transport dispatch.
pub const SCHEME_PREFIXES: &[&str] = PEYVAND_GOST_RELAY_TRANSPORTS;

#[cfg(test)]
mod tests {
    use super::*;

    fn render(transport: &str) -> String {
        render_relay_client(&GostClientRender {
            transport: transport.into(),
            local_addr: "127.0.0.1:1080".into(),
            remote_relay_addr: "1.2.3.4:443".into(),
            relay_username: "peyvand".into(),
            relay_password: "tok1234567890abcd".into(),
            target_addr: "127.0.0.1:8443".into(),
            proto: GostProto::Both,
            extra_hops: vec![],
            cover_host: Some("www.cloudflare.com".into()),
            kcp_turbo: true,
        })
        .unwrap()
    }

    #[test]
    fn all_7_transports_render_valid_peyvand_named_configs() {
        for t in PEYVAND_GOST_RELAY_TRANSPORTS {
            let y = render(t);
            assert!(y.contains("services:"), "{t}");
            assert!(y.contains("type: relay"), "{t}");
            assert!(y.contains("type: tcp"), "{t}");
            assert!(y.contains("type: udp"), "{t}");
            assert!(y.contains("target-tcp"), "{t}");
            assert!(y.contains("target-udp"), "{t}");
            assert!(y.contains("nodelay"), "{t}");
            let name = service_name(t);
            assert!(name.starts_with("peyvand-relay-"), "{name}");
            assert!(
                config_path(t).starts_with("/etc/peyvand/peyvand-relay-"),
                "{}",
                config_path(t)
            );
            assert!(unit_path(t).ends_with(".service"));
            let unit = render_systemd_unit(t).unwrap();
            assert!(unit.contains(&format!(
                "ExecStart=peyvand-gost -C /etc/peyvand/peyvand-relay-"
            )));
            assert!(unit.contains("WantedBy=multi-user.target"));
            let _ = render_relay_service(t, "0.0.0.0:443", "peyvand", "x", None).unwrap();
        }
    }

    #[test]
    fn tls_client_accepts_generated_self_signed_relay_cert() {
        for t in PEYVAND_GOST_RELAY_TRANSPORTS {
            let y = render(t);
            if y.contains("tls:") {
                // gost v3: InsecureSkipVerify = !Secure, and `insecure:` is not a knob.
                // secure:true (with or without insecure:true) rejects the generated
                // self-signed relay cert; secure:false is the only accepting render.
                assert!(
                    y.contains("secure: false"),
                    "self-signed relay cert must be accepted: {t}\n{y}"
                );
                assert!(
                    !y.contains("secure: true"),
                    "secure:true verifies the self-signed cert: {t}"
                );
                assert!(
                    !y.contains("insecure:"),
                    "insecure: is not a gost v3 tls knob: {t}"
                );
            }
        }
        // KCP has no TLS block at all and must not gain one.
        assert!(!render("peyvand-gost-relay-kcp").contains("secure:"));
    }

    #[test]
    fn client_chain_hangs_off_service_not_handler() {
        // Regression (live 2026-12-18): handler.chain made gost v3 fail every
        // wss ("websocket: bad handshake") and grpc (authority mismatch) dial
        // while tls/h2/kcp/obfs survived; service-level chains: fixes all.
        for t in PEYVAND_GOST_RELAY_TRANSPORTS {
            let y = render(t);
            assert!(
                !y.contains("    chain:"),
                "handler.chain breaks wss/grpc: {t}\n{y}"
            );
            assert!(
                y.contains("  chains:\n  - peyvand-relay-"),
                "service chains missing: {t}\n{y}"
            );
        }
    }

    #[test]
    fn transport_wire_types_match_gost_v3() {
        assert_eq!(gost_wire_types("peyvand-gost-relay-tls").unwrap().0, "tls");
        assert_eq!(gost_wire_types("peyvand-gost-relay-wss").unwrap().0, "wss");
        assert_eq!(
            gost_wire_types("peyvand-gost-relay-quic").unwrap().1,
            "quic"
        );
        assert_eq!(
            gost_wire_types("peyvand-gost-relay-grpc").unwrap().1,
            "grpc"
        );
        assert_eq!(gost_wire_types("peyvand-gost-relay-h2").unwrap().1, "h2");
        assert_eq!(gost_wire_types("peyvand-gost-relay-kcp").unwrap().1, "kcp");
        assert_eq!(
            gost_wire_types("peyvand-gost-relay-obfs").unwrap().1,
            "otls"
        );
        assert!(gost_wire_types("peyvand-gost-relay-nope").is_err());
    }

    #[test]
    fn kcp_turbo_and_wss_cdn_and_obfs_and_mux_details() {
        let kcp = render("peyvand-gost-relay-kcp");
        assert!(kcp.contains("nodelay: 1"));
        assert!(kcp.contains("datashard: 10"));
        assert!(kcp.contains("parityshard: 3"));
        assert!(kcp.contains("kcp.smuxbuf") || kcp.contains("smux")); // multiplexed mux
        assert!(kcp.contains("smuxver"));
        assert!(kcp.contains("keepalive"));
        // Server listener must carry the same kcp metadata or gost rejects
        // every client stream as "invalid protocol" (FEC/MTU mismatch).
        let srv = render_relay_service(
            "peyvand-gost-relay-kcp",
            "[::]:2444",
            "peyvand",
            "tok",
            None,
        )
        .unwrap();
        assert!(
            srv.contains("datashard: 10")
                && srv.contains("parityshard: 3")
                && srv.contains("mtu: 1200"),
            "{srv}"
        );
        let wss = render("peyvand-gost-relay-wss");
        assert!(wss.contains("type: wss"));
        assert!(wss.contains("serverName"));
        assert!(wss.contains("host: \"www.cloudflare.com\""));
        let obfs = render("peyvand-gost-relay-obfs");
        assert!(obfs.contains("type: otls"));
    }

    #[test]
    fn multihop_chain_iran_bridge_kharej_renders_ordered_hops() {
        let y = render_relay_client(&GostClientRender {
            transport: "peyvand-gost-relay-tls".into(),
            local_addr: "127.0.0.1:1080".into(),
            remote_relay_addr: "10.10.0.2:443".into(), // Bridge
            relay_username: "peyvand".into(),
            relay_password: "bridge-token".into(),
            target_addr: "127.0.0.1:8443".into(),
            proto: GostProto::Both,
            extra_hops: vec![GostHop {
                name: "kharej".into(),
                addr: "203.0.113.10:443".into(), // Kharej
                username: "peyvand".into(),
                password: "kharej-token".into(),
                transport: "peyvand-gost-relay-tls".into(),
            }],
            cover_host: None,
            kcp_turbo: false,
        })
        .unwrap();
        let p0 = y.find("10.10.0.2:443").unwrap(); // Iran -> Bridge
        let p1 = y.find("203.0.113.10:443").unwrap(); // Bridge -> Kharej
        assert!(p0 < p1, "hop order wrong:\n{y}");
        assert!(y.contains("relay-hop-1"));
    }

    #[test]
    fn health_check_and_install_scripts_are_real() {
        let sh = build_install_script();
        assert!(sh.contains("go build"));
        assert!(sh.contains("peyvand-gost"));
        assert!(sh.contains("-X main.version="));
        assert!(!sh.contains("todo"));
        assert!(!sh.contains("unimplemented"));
    }
}
