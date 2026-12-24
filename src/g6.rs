//! IPv6 GRE + FRP link management (`peyvand g6`).
//!
//! For paths where IPv4 between the two servers is filtered but IPv6 passes.
//! The Iran side creates a link and prints a `g62_...` join string; the
//! foreign side pastes it. A GRE6 tunnel carries an inner /30
//! (10.66.<id>.1 = Iran, 10.66.<id>.2 = foreign) and FRP optionally carries
//! user ports over the link with a shared token and tcpMux off, so every
//! user connection is independent.
//!
//! Bundle layout (underscore fields; the manager reads field 5 = id and
//! field 9 = ports):
//! `g62_<name>_<local6>_<remote6>_<id>_<mtu>_<frp_port>_<secret>_<ports>`
//! IPv6 addresses are encoded with `-` instead of `:`.

use anyhow::{bail, Context, Result};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_MTU: u32 = 1400;
pub const DEFAULT_FRP_PORT: u16 = 7600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G6Link {
    pub name: String,
    pub local6: Ipv6Addr,
    pub remote6: Ipv6Addr,
    pub id: u32,
    pub mtu: u32,
    pub frp_port: u16,
    pub secret: String,
    pub ports: Vec<u16>,
    /// "iran" or "foreign"
    pub role: String,
}

impl G6Link {
    pub fn iface(&self) -> String {
        format!("pg6{}", self.name)
    }
    pub fn inner_local(&self) -> String {
        if self.role == "foreign" {
            format!("10.66.{}.2", self.id)
        } else {
            format!("10.66.{}.1", self.id)
        }
    }
    pub fn inner_peer(&self) -> String {
        if self.role == "foreign" {
            format!("10.66.{}.1", self.id)
        } else {
            format!("10.66.{}.2", self.id)
        }
    }
    pub fn bundle(&self) -> String {
        let ports = if self.ports.is_empty() {
            "none".to_string()
        } else {
            self.ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "g62_{}_{}_{}_{}_{}_{}_{}_{}",
            self.name,
            self.local6.to_string().replace(':', "-"),
            self.remote6.to_string().replace(':', "-"),
            self.id,
            self.mtu,
            self.frp_port,
            self.secret,
            ports
        )
    }
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 8
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

pub fn parse_ports(s: &str) -> Result<Vec<u16>> {
    if s.is_empty() || s == "none" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        let p: u16 = part
            .trim()
            .parse()
            .with_context(|| format!("bad port '{part}'"))?;
        if p == 0 {
            bail!("port 0 is invalid");
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

pub fn parse_bundle(bundle: &str) -> Result<G6Link> {
    let f: Vec<&str> = bundle.trim().split('_').collect();
    if f.len() != 9 || f[0] != "g62" {
        bail!("invalid g62_ join string (expected 9 fields)");
    }
    if !valid_name(f[1]) {
        bail!("invalid link name in join string");
    }
    let local6: Ipv6Addr = f[2]
        .replace('-', ":")
        .parse()
        .context("bad local IPv6 in join string")?;
    let remote6: Ipv6Addr = f[3]
        .replace('-', ":")
        .parse()
        .context("bad remote IPv6 in join string")?;
    let id: u32 = f[4].parse().context("bad link id in join string")?;
    if id == 0 || id > 250 {
        bail!("link id must be 1..=250");
    }
    let mtu: u32 = f[5].parse().context("bad MTU in join string")?;
    if !(576..=9000).contains(&mtu) {
        bail!("MTU must be 576..=9000");
    }
    let frp_port: u16 = f[6].parse().context("bad FRP port in join string")?;
    if f[7].len() < 16 || !f[7].chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("bad secret in join string");
    }
    Ok(G6Link {
        name: f[1].to_string(),
        local6,
        remote6,
        id,
        mtu,
        frp_port,
        secret: f[7].to_string(),
        ports: parse_ports(f[8])?,
        role: "foreign".to_string(),
    })
}

pub fn g6_dir() -> PathBuf {
    std::env::var("PEYVAND_G6_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/peyvand/g6"))
}

pub fn conf_path(name: &str) -> PathBuf {
    g6_dir().join(format!("{name}.conf"))
}

pub fn save_link(link: &G6Link) -> Result<PathBuf> {
    let dir = g6_dir();
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let path = conf_path(&link.name);
    let body = format!(
        "bundle={}\nrole={}\nname={}\nlocal6={}\nremote6={}\nid={}\nmtu={}\nfrp_port={}\n",
        link.bundle(),
        link.role,
        link.name,
        link.local6,
        link.remote6,
        link.id,
        link.mtu,
        link.frp_port
    );
    std::fs::write(&path, body).with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

pub fn load_link(name: &str) -> Result<G6Link> {
    if !valid_name(name) {
        bail!("invalid link name '{name}'");
    }
    let path = conf_path(name);
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("no such link '{name}' ({})", path.display()))?;
    let mut bundle = None;
    let mut role = "iran".to_string();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("bundle=") {
            bundle = Some(v.trim().to_string());
        }
        if let Some(v) = line.strip_prefix("role=") {
            role = v.trim().to_string();
        }
    }
    let mut link = parse_bundle(&bundle.context("damaged link config: no bundle")?)?;
    link.role = role;
    // On the foreign side the bundle's local6 is the Iran address; swap so
    // local6 always means "this server".
    if link.role == "foreign" {
        std::mem::swap(&mut link.local6, &mut link.remote6);
    }
    Ok(link)
}

pub fn list_links() -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(rd) = std::fs::read_dir(g6_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == "conf").unwrap_or(false) {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    names.push(stem.to_string());
                }
            }
        }
    }
    names.sort();
    names
}

/// Commands that build the GRE6 link, in order. Pure function for testing.
pub fn apply_commands(link: &G6Link) -> Vec<Vec<String>> {
    let iface = link.iface();
    vec![
        vec!["ip".into(), "link".into(), "del".into(), iface.clone()],
        vec![
            "ip".into(),
            "-6".into(),
            "tunnel".into(),
            "add".into(),
            iface.clone(),
            "mode".into(),
            "ip6gre".into(),
            "local".into(),
            link.local6.to_string(),
            "remote".into(),
            link.remote6.to_string(),
            "ttl".into(),
            "255".into(),
        ],
        vec![
            "ip".into(),
            "addr".into(),
            "add".into(),
            format!("{}/30", link.inner_local()),
            "dev".into(),
            iface.clone(),
        ],
        vec![
            "ip".into(),
            "link".into(),
            "set".into(),
            iface.clone(),
            "mtu".into(),
            link.mtu.to_string(),
            "up".into(),
        ],
        // Inner /30 source addresses fail strict rp_filter on some hosts.
        vec![
            "sysctl".into(),
            "-w".into(),
            format!("net.ipv4.conf.{iface}.rp_filter=0"),
        ],
    ]
}

/// FRP config for this side. Iran runs frps (users connect there), foreign
/// runs frpc forwarding to the local target. tcpMux is off so each user
/// connection is independent; transport TLS is on with the shared token.
pub fn frp_config(link: &G6Link, target: &str) -> String {
    if link.role == "foreign" {
        let mut s = format!(
            "serverAddr = \"{}\"\nserverPort = {}\nauth.method = \"token\"\nauth.token = \"{}\"\ntransport.tls.enable = true\ntransport.tcpMux = false\n",
            link.inner_peer(),
            link.frp_port,
            link.secret
        );
        for p in &link.ports {
            s.push_str(&format!(
                "\n[[proxies]]\nname = \"g6-{}-{p}\"\ntype = \"tcp\"\nlocalIP = \"{target}\"\nlocalPort = {p}\nremotePort = {p}\n",
                link.name
            ));
        }
        s
    } else {
        format!(
            "bindAddr = \"{}\"\nbindPort = {}\nauth.method = \"token\"\nauth.token = \"{}\"\ntransport.tls.force = true\ntransport.tcpMux = false\n",
            link.inner_local(),
            link.frp_port,
            link.secret
        )
    }
}

fn run_cmd(cmd: &[String]) -> Result<()> {
    let out = Command::new(&cmd[0])
        .args(&cmd[1..])
        .output()
        .with_context(|| format!("run {}", cmd.join(" ")))?;
    if !out.status.success() {
        bail!(
            "command failed: {} -> {}",
            cmd.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub fn apply_link(link: &G6Link, target: &str) -> Result<()> {
    for (i, cmd) in apply_commands(link).iter().enumerate() {
        // First command deletes a previous iface; absence is fine.
        if i == 0 {
            let _ = run_cmd(cmd);
        } else {
            run_cmd(cmd)?;
        }
    }
    if !link.ports.is_empty() {
        let dir = g6_dir();
        std::fs::create_dir_all(&dir)?;
        let cfg = dir.join(format!("frp-{}.toml", link.name));
        std::fs::write(&cfg, frp_config(link, target))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600));
        }
        let bin = if link.role == "foreign" {
            "frpc"
        } else {
            "frps"
        };
        let unit = format!(
            "[Unit]\nDescription=Peyvand g6 FRP ({})\nAfter=network-online.target\n[Service]\nExecStart=/usr/local/bin/{bin} -c {}\nRestart=always\nRestartSec=3\n[Install]\nWantedBy=multi-user.target\n",
            link.name,
            cfg.display()
        );
        let unit_path = format!("/etc/systemd/system/peyvand-g6-frp-{}.service", link.name);
        std::fs::write(&unit_path, unit)
            .with_context(|| format!("write {unit_path} (root required)"))?;
        run_cmd(&["systemctl".into(), "daemon-reload".into()])?;
        run_cmd(&[
            "systemctl".into(),
            "enable".into(),
            "--now".into(),
            format!("peyvand-g6-frp-{}", link.name),
        ])?;
    }
    Ok(())
}

pub fn remove_link(name: &str) -> Result<()> {
    let link = load_link(name)?;
    let _ = run_cmd(&["ip".into(), "link".into(), "del".into(), link.iface()]);
    let _ = run_cmd(&[
        "systemctl".into(),
        "disable".into(),
        "--now".into(),
        format!("peyvand-g6-frp-{name}"),
    ]);
    let _ = std::fs::remove_file(format!("/etc/systemd/system/peyvand-g6-frp-{name}.service"));
    let _ = std::fs::remove_file(g6_dir().join(format!("frp-{name}.toml")));
    std::fs::remove_file(conf_path(name)).context("remove link config")?;
    Ok(())
}

pub fn iface_up(iface: &str) -> bool {
    Path::new(&format!("/sys/class/net/{iface}")).exists()
}

pub fn ping6(addr: &Ipv6Addr, count: u32) -> Option<f64> {
    let out = Command::new("ping")
        .args(["-6", "-c", &count.to_string(), "-W", "3", &addr.to_string()])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // rtt min/avg/max/mdev = 1.2/3.4/5.6/0.1 ms
    let line = text.lines().find(|l| l.contains("min/avg/max"))?;
    let vals = line.split('=').nth(1)?.trim();
    vals.split('/').nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> G6Link {
        G6Link {
            name: "main".into(),
            local6: "2001:db8::1".parse().unwrap(),
            remote6: "2001:db8::2".parse().unwrap(),
            id: 7,
            mtu: 1400,
            frp_port: 7600,
            secret: "0123456789abcdef0123".into(),
            ports: vec![443, 2083],
            role: "iran".into(),
        }
    }

    #[test]
    fn bundle_roundtrip_and_manager_fields() {
        let link = sample();
        let b = link.bundle();
        let fields: Vec<&str> = b.split('_').collect();
        assert_eq!(fields[4], "7", "manager reads id from field 5");
        assert_eq!(fields[8], "443,2083", "manager reads ports from field 9");
        let parsed = parse_bundle(&b).unwrap();
        assert_eq!(parsed.local6, link.local6);
        assert_eq!(parsed.remote6, link.remote6);
        assert_eq!(parsed.ports, vec![443, 2083]);
    }

    #[test]
    fn bundle_rejects_garbage() {
        assert!(parse_bundle("hello").is_err());
        assert!(parse_bundle("g62_main_x_y_7_1400_7600_0123456789abcdef_443").is_err());
        assert!(
            parse_bundle("g62_MAIN_2001-db8--1_2001-db8--2_7_1400_7600_0123456789abcdef_443")
                .is_err()
        );
    }

    #[test]
    fn inner_addresses_by_role() {
        let mut link = sample();
        assert_eq!(link.inner_local(), "10.66.7.1");
        assert_eq!(link.inner_peer(), "10.66.7.2");
        link.role = "foreign".into();
        assert_eq!(link.inner_local(), "10.66.7.2");
        assert_eq!(link.inner_peer(), "10.66.7.1");
    }

    #[test]
    fn apply_commands_build_gre6() {
        let cmds = apply_commands(&sample());
        assert_eq!(cmds.len(), 5);
        assert!(cmds[1].contains(&"ip6gre".to_string()));
        assert!(cmds[2].contains(&"10.66.7.1/30".to_string()));
    }

    #[test]
    fn frp_config_tcpmux_off_both_sides() {
        let mut link = sample();
        let iran = frp_config(&link, "127.0.0.1");
        assert!(iran.contains("transport.tcpMux = false"));
        assert!(iran.contains("bindPort = 7600"));
        link.role = "foreign".into();
        let foreign = frp_config(&link, "127.0.0.1");
        assert!(foreign.contains("transport.tcpMux = false"));
        assert!(foreign.contains("remotePort = 443"));
        assert!(foreign.contains("serverAddr = \"10.66.7.1\""));
    }

    #[test]
    fn ports_parse() {
        assert_eq!(parse_ports("none").unwrap(), Vec::<u16>::new());
        assert_eq!(parse_ports("443, 2083,443").unwrap(), vec![443, 2083]);
        assert!(parse_ports("99999").is_err());
    }
}
