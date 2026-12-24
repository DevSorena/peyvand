//! Classic kernel tunnels via `ip` / `wg` (through sysrun).

use super::config::MODULES;
use crate::sysrun;
use anyhow::{anyhow, bail, Context, Result};

fn cmd(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

fn run(args: &[&str]) -> Result<()> {
    let out = sysrun::run(&cmd(args));
    if !out.ok {
        bail!("{}: {}", args.join(" "), out.stderr.trim());
    }
    Ok(())
}

fn run_ok(args: &[&str]) -> bool {
    sysrun::run(&cmd(args)).ok
}

fn stdout(args: &[&str]) -> Option<String> {
    let out = sysrun::run(&cmd(args));
    if out.ok {
        Some(out.stdout.trim().to_string())
    } else {
        None
    }
}

pub struct TunnelDriver;

/// Rejects typos before anything is torn down. Every `setup_*` starts with `ip link del dev <dev>`,
/// so a bad address used to destroy a working tunnel and then fail to create its replacement.
pub fn validate_args(
    proto: &str,
    local: &str,
    remote: &str,
    my_ip: &str,
    peer_ip: &str,
    mtu: u32,
) -> Result<()> {
    use std::net::{IpAddr, Ipv4Addr};
    if proto != "wireguard" {
        local
            .parse::<IpAddr>()
            .map_err(|_| anyhow!("local address '{local}' is not a valid IP"))?;
    }
    // WireGuard needs a real endpoint too: the old flow hardcoded 0.0.0.0 and
    // created a keyless, peerless interface that could never carry traffic.
    remote
        .parse::<IpAddr>()
        .map_err(|_| anyhow!("remote address '{remote}' is not a valid IP"))?;
    if proto == "sit" {
        // SIT encapsulates IPv6 (proto 41); an IPv4 inner address on a sit dev
        // never forwards. Inner addressing is IPv6 (ULA is fine).
        let a: std::net::Ipv6Addr = my_ip.parse().map_err(|_| {
            anyhow!("sit inner local IP '{my_ip}' must be IPv6 (e.g. fd00:9903::1)")
        })?;
        let b: std::net::Ipv6Addr = peer_ip.parse().map_err(|_| {
            anyhow!("sit inner peer IP '{peer_ip}' must be IPv6 (e.g. fd00:9903::2)")
        })?;
        if a == b {
            bail!("inner local and peer IP must differ (both are {a})");
        }
    } else {
        let a: Ipv4Addr = my_ip
            .parse()
            .map_err(|_| anyhow!("inner local IP '{my_ip}' is not a valid IPv4"))?;
        let b: Ipv4Addr = peer_ip
            .parse()
            .map_err(|_| anyhow!("inner peer IP '{peer_ip}' is not a valid IPv4"))?;
        if a == b {
            bail!("inner local and peer IP must differ (both are {a})");
        }
    }
    if !(576..=9000).contains(&mtu) {
        bail!("mtu {mtu} is out of range (576-9000)");
    }
    Ok(())
}

impl TunnelDriver {
    pub fn ensure_modules() {
        for m in MODULES {
            let _ = sysrun::run(&cmd(&["modprobe", m]));
        }
    }

    pub fn cleanup_interface(dev: &str) {
        let _ = sysrun::run(&cmd(&["ip", "link", "del", "dev", dev]));
    }

    pub fn setup(
        proto: &str,
        dev: &str,
        local_bind: &str,
        remote_ip: &str,
        my_ip: &str,
        peer_ip: &str,
        mtu: u32,
        port: Option<u16>,
        wg_peer_pubkey: Option<&str>,
    ) -> Result<()> {
        validate_args(proto, local_bind, remote_ip, my_ip, peer_ip, mtu)?;
        Self::ensure_modules();
        match proto {
            "ipip" => Self::setup_simple("ipip", dev, local_bind, remote_ip, my_ip, peer_ip, mtu),
            "gre" => Self::setup_simple("gre", dev, local_bind, remote_ip, my_ip, peer_ip, mtu),
            "gretap" => {
                Self::setup_simple("gretap", dev, local_bind, remote_ip, my_ip, peer_ip, mtu)
            }
            "sit" => Self::setup_simple("sit", dev, local_bind, remote_ip, my_ip, peer_ip, mtu),
            "vxlan" => Self::setup_vxlan(
                dev,
                local_bind,
                remote_ip,
                my_ip,
                peer_ip,
                mtu,
                port.unwrap_or(4789),
            ),
            "geneve" => Self::setup_geneve(
                dev,
                local_bind,
                remote_ip,
                my_ip,
                peer_ip,
                mtu,
                port.unwrap_or(6081),
            ),
            "wireguard" => Self::setup_wireguard(
                dev,
                remote_ip,
                my_ip,
                peer_ip,
                mtu,
                port.unwrap_or(51820),
                wg_peer_pubkey,
            ),
            "l2tp" => Self::setup_l2tp(
                dev,
                local_bind,
                remote_ip,
                my_ip,
                peer_ip,
                mtu,
                port.unwrap_or(5000),
            ),
            other => bail!("unsupported protocol: {other}"),
        }
    }

    fn setup_simple(
        kind: &str,
        dev: &str,
        local: &str,
        remote: &str,
        my_ip: &str,
        peer_ip: &str,
        mtu: u32,
    ) -> Result<()> {
        Self::cleanup_interface(dev);
        run(&[
            "ip", "link", "add", "name", dev, "type", kind, "local", local, "remote", remote,
        ])
        .with_context(|| format!("create {kind} {dev}"))?;
        if kind == "sit" {
            run(&[
                "ip",
                "-6",
                "addr",
                "add",
                &format!("{my_ip}/64"),
                "dev",
                dev,
            ])?;
        } else {
            // gretap included: without an inner address/route the peer is
            // unaddressable (the old code skipped both for gretap only).
            run(&["ip", "addr", "add", &format!("{my_ip}/30"), "dev", dev])?;
        }
        run(&[
            "ip",
            "link",
            "set",
            "dev",
            dev,
            "mtu",
            &mtu.to_string(),
            "up",
        ])?;
        if kind == "sit" {
            let _ = run_ok(&[
                "ip",
                "-6",
                "route",
                "replace",
                &format!("{peer_ip}/128"),
                "dev",
                dev,
            ]);
        } else {
            let _ = run_ok(&[
                "ip",
                "route",
                "replace",
                &format!("{peer_ip}/32"),
                "dev",
                dev,
            ]);
        }
        Ok(())
    }

    fn setup_vxlan(
        dev: &str,
        local: &str,
        remote: &str,
        my_ip: &str,
        peer_ip: &str,
        mtu: u32,
        port: u16,
    ) -> Result<()> {
        Self::cleanup_interface(dev);
        let iface = default_iface().unwrap_or_else(|| "eth0".into());
        run(&[
            "ip",
            "link",
            "add",
            dev,
            "type",
            "vxlan",
            "id",
            "42",
            "local",
            local,
            "remote",
            remote,
            "dstport",
            &port.to_string(),
            "dev",
            &iface,
        ])?;
        run(&["ip", "addr", "add", &format!("{my_ip}/30"), "dev", dev])?;
        run(&[
            "ip",
            "link",
            "set",
            "dev",
            dev,
            "mtu",
            &mtu.to_string(),
            "up",
        ])?;
        let _ = run_ok(&[
            "ip",
            "route",
            "replace",
            &format!("{peer_ip}/32"),
            "dev",
            dev,
        ]);
        Ok(())
    }

    fn setup_geneve(
        dev: &str,
        local: &str,
        remote: &str,
        my_ip: &str,
        peer_ip: &str,
        mtu: u32,
        port: u16,
    ) -> Result<()> {
        Self::cleanup_interface(dev);
        run(&[
            "ip",
            "link",
            "add",
            "name",
            dev,
            "type",
            "geneve",
            "id",
            "42",
            "remote",
            remote,
            "local",
            local,
            "dstport",
            &port.to_string(),
        ])?;
        run(&["ip", "addr", "add", &format!("{my_ip}/30"), "dev", dev])?;
        run(&[
            "ip",
            "link",
            "set",
            "dev",
            dev,
            "mtu",
            &mtu.to_string(),
            "up",
        ])?;
        let _ = run_ok(&[
            "ip",
            "route",
            "replace",
            &format!("{peer_ip}/32"),
            "dev",
            dev,
        ]);
        Ok(())
    }

    fn setup_wireguard(
        dev: &str,
        remote: &str,
        my_ip: &str,
        peer_ip: &str,
        mtu: u32,
        port: u16,
        wg_peer_pubkey: Option<&str>,
    ) -> Result<()> {
        let peer_pub = wg_peer_pubkey.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
            anyhow!("wireguard needs the peer public key (create the tunnel in the manager and paste the peer's key); a keyless interface carries nothing")
        })?;
        let _ = run_ok(&["modprobe", "wireguard"]);
        // Private key lives beside tunnels.json (0600), generated once and
        // reused across restores so the peer's configured pubkey stays valid.
        let key_path = super::config::state_dir().join(format!("{dev}.key"));
        if !key_path.exists() {
            super::config::ensure_state_dir().context("create state dir")?;
            let privkey = stdout(&["wg", "genkey"])
                .ok_or_else(|| anyhow!("wg genkey failed (wireguard-tools installed?)"))?;
            std::fs::write(&key_path, format!("{privkey}\n")).context("write wg private key")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            }
            if let Some(pubkey) = wg_pubkey_of(&key_path) {
                println!("[*] WireGuard public key for {dev}: {pubkey}");
                println!(
                    "    Give this key to the peer server when creating its wireguard tunnel."
                );
            }
        }
        Self::cleanup_interface(dev);
        run(&["ip", "link", "add", "dev", dev, "type", "wireguard"])?;
        run(&[
            "wg",
            "set",
            dev,
            "private-key",
            &key_path.to_string_lossy(),
            "listen-port",
            &port.to_string(),
            "peer",
            peer_pub.trim(),
            "endpoint",
            &format!("{remote}:{port}"),
            "allowed-ips",
            &format!("{peer_ip}/32"),
            "persistent-keepalive",
            "25",
        ])?;
        run(&["ip", "addr", "add", &format!("{my_ip}/30"), "dev", dev])?;
        run(&[
            "ip",
            "link",
            "set",
            "dev",
            dev,
            "mtu",
            &mtu.to_string(),
            "up",
        ])?;
        let _ = run_ok(&[
            "ip",
            "route",
            "replace",
            &format!("{peer_ip}/32"),
            "dev",
            dev,
        ]);
        Ok(())
    }

    fn setup_l2tp(
        dev: &str,
        local: &str,
        remote: &str,
        my_ip: &str,
        peer_ip: &str,
        mtu: u32,
        port: u16,
    ) -> Result<()> {
        Self::cleanup_interface(dev);
        let _ = run_ok(&["ip", "l2tp", "del", "tunnel", "tunnel_id", "1"]);
        run(&[
            "ip",
            "l2tp",
            "add",
            "tunnel",
            "tunnel_id",
            "1",
            "peer_tunnel_id",
            "1",
            "encap",
            "udp",
            "local",
            local,
            "remote",
            remote,
            "udp_sport",
            &port.to_string(),
            "udp_dport",
            &port.to_string(),
        ])?;
        run(&[
            "ip",
            "l2tp",
            "add",
            "session",
            "tunnel_id",
            "1",
            "session_id",
            "1",
            "peer_session_id",
            "1",
            "name",
            dev,
        ])?;
        run(&["ip", "addr", "add", &format!("{my_ip}/30"), "dev", dev])?;
        run(&[
            "ip",
            "link",
            "set",
            "dev",
            dev,
            "mtu",
            &mtu.to_string(),
            "up",
        ])?;
        let _ = run_ok(&[
            "ip",
            "route",
            "replace",
            &format!("{peer_ip}/32"),
            "dev",
            dev,
        ]);
        Ok(())
    }
}

fn wg_pubkey_of(key_path: &std::path::Path) -> Option<String> {
    let out = sysrun::run_stdin(
        &cmd(&["wg", "pubkey"]),
        &std::fs::read_to_string(key_path).ok()?,
    )
    .ok()?;
    let out = out.trim().to_string();
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn default_iface() -> Option<String> {
    stdout(&["ip", "route", "show", "default"]).and_then(|s| {
        s.split_whitespace()
            .skip_while(|t| *t != "dev")
            .nth(1)
            .map(|s| s.to_string())
    })
}

pub fn primary_ip() -> Option<String> {
    let iface = default_iface()?;
    stdout(&["ip", "-4", "-o", "addr", "show", "dev", &iface]).and_then(|s| {
        s.split_whitespace()
            .find(|t| t.contains('/'))
            .map(|t| t.split('/').next().unwrap_or(t).to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::validate_args;

    #[test]
    fn accepts_good_and_rejects_typos() {
        assert!(validate_args(
            "gre",
            "203.0.113.1",
            "198.51.100.2",
            "10.99.1.1",
            "10.99.1.2",
            1400
        )
        .is_ok());
        assert!(validate_args(
            "gre",
            "2001:db8::1",
            "2001:db8::2",
            "10.99.1.1",
            "10.99.1.2",
            1400
        )
        .is_ok());
        assert!(validate_args(
            "gre",
            "203.0.113.1",
            "198.51.100.x",
            "10.99.1.1",
            "10.99.1.2",
            1400
        )
        .is_err());
        assert!(validate_args("gre", "", "198.51.100.2", "10.99.1.1", "10.99.1.2", 1400).is_err());
        assert!(validate_args(
            "gre",
            "203.0.113.1",
            "198.51.100.2",
            "10.99.1.1",
            "10.99.1.1",
            1400
        )
        .is_err());
        assert!(validate_args(
            "gre",
            "203.0.113.1",
            "198.51.100.2",
            "10.99.1.300",
            "10.99.1.2",
            1400
        )
        .is_err());
        assert!(validate_args(
            "gre",
            "203.0.113.1",
            "198.51.100.2",
            "10.99.1.1",
            "10.99.1.2",
            100
        )
        .is_err());
        assert!(validate_args(
            "gre",
            "203.0.113.1",
            "198.51.100.2",
            "10.99.1.1",
            "10.99.1.2",
            65000
        )
        .is_err());
    }

    #[test]
    fn wireguard_needs_real_remote_endpoint() {
        // Local bind may be empty (kernel picks), but the peer endpoint is
        // required: the old keyless/peerless interface carried nothing.
        assert!(validate_args(
            "wireguard",
            "",
            "198.51.100.2",
            "10.99.8.1",
            "10.99.8.2",
            1380
        )
        .is_ok());
        assert!(validate_args("wireguard", "", "", "10.99.8.1", "10.99.8.2", 1380).is_err());
        assert!(validate_args("wireguard", "", "0.0.0.0", "10.99.8.1", "10.99.8.2", 1380).is_ok());
    }

    #[test]
    fn sit_inner_must_be_ipv6() {
        assert!(validate_args(
            "sit",
            "203.0.113.1",
            "198.51.100.2",
            "fd00:9903::1",
            "fd00:9903::2",
            1400
        )
        .is_ok());
        assert!(validate_args(
            "sit",
            "203.0.113.1",
            "198.51.100.2",
            "10.99.3.1",
            "10.99.3.2",
            1400
        )
        .is_err());
    }
}
