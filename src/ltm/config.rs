//! Paths and constants for the integrated tunnel manager.

use std::path::{Path, PathBuf};

pub const SYNC_PORT: u16 = 9876;
pub const PEYVAND_LIGHT_BENCH_PORT: u16 = 2096;
pub const PEYVAND_LIGHT_DIR: &str = "/etc/peyvand-light";
pub const PEYVAND_LIGHT_CONFIG: &str = "/etc/peyvand-light/config.json";
pub const PEYVAND_LIGHT_SERVICE: &str = "peyvand-light";
pub const PEYVAND_LIGHT_UNIT: &str = "/etc/systemd/system/peyvand-light.service";
pub const RESTORE_SERVICE: &str = "peyvand-tunnels-restore";
pub const RESTORE_UNIT: &str = "/etc/systemd/system/peyvand-tunnels-restore.service";

pub const MODULES: &[&str] = &[
    "ip_gre",
    "ip_tunnel",
    "ipip",
    "vxlan",
    "geneve",
    "ip6_gre",
    "sit",
    "l2tp_core",
    "l2tp_netlink",
    "l2tp_ip",
    "l2tp_eth",
    "wireguard",
];

pub fn state_dir() -> PathBuf {
    if Path::new("/etc").is_dir() {
        PathBuf::from("/etc/peyvand/tunnels")
    } else {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".peyvand/tunnels"))
            .unwrap_or_else(|| PathBuf::from("/tmp/peyvand-tunnels"))
    }
}

pub fn tunnels_file() -> PathBuf {
    state_dir().join("tunnels.json")
}

pub fn ensure_state_dir() -> std::io::Result<()> {
    std::fs::create_dir_all(state_dir())
}
