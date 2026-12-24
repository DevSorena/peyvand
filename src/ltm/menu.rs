//! Interactive tunnel manager menu (integrated into `peyvand tunnels`).

use super::cleanup::auto_cleanup;
use super::config::ensure_state_dir;
use super::drivers::{primary_ip, TunnelDriver};
use super::persistence::{self, SavedTunnel};
use super::peyvand_light::{self, PeyvandLightConfig};
use super::registry::{by_id, PROTOCOLS};
use anyhow::Result;
use std::io::{self, Write};

fn read_line(prompt: &str) -> String {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
    s.trim().to_string()
}

fn need_root() -> Result<()> {
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        anyhow::bail!("Root privileges required. Run with sudo.");
    }
    Ok(())
}

const DEFAULT_AP_STATE: &str = "/var/lib/peyvand/autopilot.state";

fn banner() {
    println!("\n======================================================");
    println!(
        "  Peyvand Control Center v{} (Complete Feature Console + Full Connection Test)",
        env!("CARGO_PKG_VERSION")
    );
    println!("  Core + Autopilot + Harsh-Net Stealth + Blackout Ops");
    println!("======================================================");
    println!("  -- Kernel Tunnels & Light --");
    println!("   1) List kernel/light protocols");
    println!("   2) Create kernel tunnel (root)");
    println!("   3) Peyvand Light setup (root)");
    println!("   4) Light status / restart");
    println!("   5) Restore persisted tunnels (root)");
    println!("   6) Install boot restore service (root)");
    println!("   7) Optimize network (sysctl + BBR/fq) (root)");
    println!("   8) QoS on tunnel iface (tc) (root)");
    println!("   9) Benchmark peer (iperf3 / TCP)");
    println!("  -- Core Intelligence, Autopilot & Vanguard v0.40 --");
    println!("  10) Registered carriers (SBS-X / ZALZAL / SHABNAM / SANGAR)");
    println!("  11) Network Forensics & Censorship status");
    println!("  12) Generate Ed25519 Bootstrap keypair (kb2)");
    println!("  13) Vanguard + Omega Brain live status (v0.41.1)");
    println!("  14) Autopilot, Playbook Arbitrator & Tabu Sandbox");
    println!("  15) Blackout & Allowlist Panel (Siphon / Mirage / World)");
    println!("  16) Stealth & Anti-ML Panel (Chrono / Spectral / Ghost / Pulse)");
    println!("  17) Flight-Recorder Blackbox & 8D Causality Report");
    println!("  18) Tactical Advice (Vanguard + Omega Wave)");
    println!("  19) Sentinel Panel (Burn-Clock / Thrash-Guard / Brownout)");
    println!("  20) Vanguard & Mirage Panel (ZALZAL / SHABNAM / SARAB / SANGAR / BADSABA DNS)");
    println!("  21) Full Connection Test & Wartime Audit (All registered Tunnels)");
    println!("   c) Clean temporary interfaces (root)");
    println!("   0) Exit");
    println!("------------------------------------------------------");
}

pub fn run_menu() -> Result<()> {
    need_root()?;
    run_control_center()
}

/// Interactive built-in control center (`peyvand menu` fallback and `peyvand tunnels`).
pub fn run_control_center() -> Result<()> {
    ensure_state_dir().ok();
    crate::brain::init(Some(DEFAULT_AP_STATE));
    loop {
        banner();
        match read_line("Select: ").as_str() {
            "1" => list_protocols(),
            "2" => {
                if let Err(e) = need_root().and_then(|_| create_tunnel()) {
                    eprintln!("[!] {e}");
                }
            }
            "3" => {
                if let Err(e) = need_root().and_then(|_| light_setup()) {
                    eprintln!("[!] {e}");
                }
            }
            "4" => light_manage(),
            "5" => {
                if let Err(e) = need_root().and_then(|_| persistence::restore_all()) {
                    eprintln!("[!] {e}");
                }
            }
            "6" => {
                if let Err(e) = need_root().and_then(|_| persistence::install_restore_service()) {
                    eprintln!("[!] {e}");
                }
            }
            "7" => {
                if let Err(e) = need_root() {
                    eprintln!("[!] {e}");
                } else {
                    optimize_sysctl();
                }
            }
            "8" => {
                if let Err(e) = need_root().and_then(|_| run_qos_interactive()) {
                    eprintln!("[!] {e}");
                }
            }
            "9" => {
                if let Err(e) = run_bench_interactive() {
                    eprintln!("[!] {e}");
                }
            }
            "10" => show_registered_transports(),
            "11" => show_censor_status(),
            "12" => generate_bootstrap_ed25519(),
            "13" => show_adaptive_apex(),
            "14" => manage_autopilot_and_arbitrator(),
            "15" => manage_blackout_and_allowlist(),
            "16" => manage_stealth_and_antiml(),
            "17" => show_flight_recorder(),
            "18" => show_tactical_advice(),
            "19" => show_sentinel_panel(),
            "20" => show_vanguard_panel(),
            "21" => run_pair_matrix_interactive(),
            "c" | "C" => {
                if let Err(e) = need_root() {
                    eprintln!("[!] {e}");
                } else {
                    auto_cleanup(true);
                }
            }
            "0" | "q" | "Q" => {
                println!("Bye.");
                break;
            }
            _ => println!("Unknown option."),
        }
    }
    Ok(())
}

fn list_protocols() {
    println!("\nSupported protocols:");
    for (i, p) in PROTOCOLS.iter().enumerate() {
        let port = p.port.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
        println!(
            "  {:>2}. {:<16} layer={} port={}",
            i + 1,
            p.name,
            p.layer,
            port
        );
    }
}

fn create_tunnel() -> Result<()> {
    list_protocols();
    let id = read_line("Protocol id (gre, vxlan, wireguard, ...): ");
    let proto = match by_id(&id) {
        Some(p) => p,
        None => {
            println!("Unknown protocol.");
            return Ok(());
        }
    };
    if proto.id == "peyvand_light" {
        return light_setup();
    }
    let remote = read_line("Remote IP: ");
    let local = {
        let s = read_line(&format!(
            "Local bind IP [{}]: ",
            primary_ip().unwrap_or_default()
        ));
        if s.is_empty() {
            primary_ip().unwrap_or_else(|| "0.0.0.0".into())
        } else {
            s
        }
    };
    // Distinct inner subnet per protocol so several tunnels can be up at
    // once (the old single 10.99.1.x default made them collide); sit inner
    // addressing is IPv6 because SIT encapsulates IPv6.
    let (def_my, def_peer) = match proto.id {
        "ipip" => ("10.99.2.1", "10.99.2.2"),
        "sit" => ("fd00:9903::1", "fd00:9903::2"),
        "gretap" => ("10.99.4.1", "10.99.4.2"),
        "vxlan" => ("10.99.5.1", "10.99.5.2"),
        "geneve" => ("10.99.6.1", "10.99.6.2"),
        "l2tp" => ("10.99.7.1", "10.99.7.2"),
        "wireguard" => ("10.99.8.1", "10.99.8.2"),
        _ => ("10.99.1.1", "10.99.1.2"),
    };
    let my_ip = {
        let s = read_line(&format!("Inner local IP [{def_my}]: "));
        if s.is_empty() {
            def_my.into()
        } else {
            s
        }
    };
    let peer_ip = {
        let s = read_line(&format!("Inner peer IP [{def_peer}]: "));
        if s.is_empty() {
            def_peer.into()
        } else {
            s
        }
    };
    let wg_peer_pubkey = if proto.id == "wireguard" {
        let s = read_line("Peer WireGuard public key: ");
        if s.trim().is_empty() {
            println!("WireGuard needs the peer public key; create the tunnel on the peer first to get its key, or paste it now.");
            return Ok(());
        }
        Some(s.trim().to_string())
    } else {
        None
    };
    let mtu: u32 = read_line("MTU [1400]: ").parse().unwrap_or(1400);
    let dev = format!("{}_0", proto.id);
    println!("[*] Creating {} on {} ...", proto.name, dev);
    TunnelDriver::setup(
        proto.id,
        &dev,
        &local,
        &remote,
        &my_ip,
        &peer_ip,
        mtu,
        proto.port,
        wg_peer_pubkey.as_deref(),
    )?;
    persistence::add_tunnel(SavedTunnel {
        proto: proto.id.into(),
        dev: dev.clone(),
        local,
        remote: remote.clone(),
        my_ip,
        peer_ip,
        mtu,
        port: proto.port,
        wg_peer_pubkey,
    })?;
    println!("[+] Tunnel {dev} is up. Mirror settings on the remote (swap inner IPs).");
    Ok(())
}

fn light_setup() -> Result<()> {
    let role = read_line("Role [server/client]: ");
    let role = if role == "client" { "client" } else { "server" };
    let secret = {
        let s = read_line("Shared key (blank = auto): ");
        if s.is_empty() {
            peyvand_light::gen_secret()
        } else {
            s
        }
    };
    let tun_name = {
        let s = read_line("Interface [peyvand_light0]: ");
        if s.is_empty() {
            "peyvand_light0".into()
        } else {
            s
        }
    };
    let tun_ip = {
        let s = read_line("Inner IP [10.200.0.1]: ");
        if s.is_empty() {
            "10.200.0.1".into()
        } else {
            s
        }
    };
    let peer_ip = {
        let s = read_line("Peer inner IP [10.200.0.2]: ");
        if s.is_empty() {
            "10.200.0.2".into()
        } else {
            s
        }
    };
    let mtu: u32 = read_line("MTU [1400]: ").parse().unwrap_or(1400);
    let mut cfg = PeyvandLightConfig {
        role: role.into(),
        listen: String::new(),
        remote: String::new(),
        local: String::new(),
        secret: secret.clone(),
        tun_name,
        tun_ip,
        peer_ip,
        prefix: 30,
        mtu,
        keepalive: 3,
    };
    if role == "server" {
        let port = {
            let s = read_line("Listen port [2096]: ");
            if s.is_empty() {
                "2096".into()
            } else {
                s
            }
        };
        let bind = {
            let s = read_line("Listen address [0.0.0.0]: ");
            if s.is_empty() {
                "0.0.0.0".into()
            } else {
                s
            }
        };
        cfg.listen = format!("{bind}:{port}");
    } else {
        cfg.remote = read_line("Remote host:port: ");
        cfg.local = read_line("Local bind IP (optional): ");
    }
    peyvand_light::save_config(&cfg)?;
    peyvand_light::install_service()?;
    println!("[+] Peyvand Light configured. Secret: {secret}");
    Ok(())
}

fn light_manage() {
    println!("a) status  b) restart  c) stop");
    match read_line("Light> ").as_str() {
        "a" => peyvand_light::service_status(),
        "b" => peyvand_light::service_restart(),
        "c" => peyvand_light::service_stop(),
        _ => {}
    }
}

fn optimize_sysctl() {
    match super::qos::apply_host_perf() {
        Ok(_) => {}
        Err(e) => eprintln!("[!] perf apply: {e}"),
    }
}

fn run_qos_interactive() -> Result<()> {
    use super::qos::{self, QosProfile};
    let dev = read_line("Tunnel interface [peyvand_light0]: ");
    let dev = if dev.is_empty() {
        "peyvand_light0".into()
    } else {
        dev
    };
    println!("Profiles:");
    println!("  1) host only (BBR + fq sysctl)");
    println!("  2) low-latency (fq_codel on iface)");
    println!("  3) cake (best default)");
    println!("  4) cake + bandwidth limit");
    println!("  5) HTB rate limit + fq_codel");
    println!("  s) status");
    println!("  c) clear qdisc");
    match read_line("QoS> ").as_str() {
        "1" => qos::apply_profile(&dev, QosProfile::Host, None)?,
        "2" => qos::apply_profile(&dev, QosProfile::LowLatency, None)?,
        "3" => qos::apply_profile(&dev, QosProfile::Cake, None)?,
        "4" => {
            let r = read_line("Bandwidth [100mbit]: ");
            let r = if r.is_empty() { "100mbit".into() } else { r };
            qos::apply_profile(&dev, QosProfile::CakeLimited, Some(&r))?;
        }
        "5" => {
            let r = read_line("Rate [50mbit]: ");
            let r = if r.is_empty() { "50mbit".into() } else { r };
            qos::apply_profile(&dev, QosProfile::RateLimit, Some(&r))?;
        }
        "s" | "S" => qos::status(&dev),
        "c" | "C" => qos::clear(&dev)?,
        _ => println!("Unknown."),
    }
    Ok(())
}

fn run_bench_interactive() -> Result<()> {
    use super::benchmark::{self, DEFAULT_DURATION, STREAM_PORT};
    let role = read_line("Role [client/server]: ");
    if role == "server" {
        let port: u16 = read_line(&format!("Port [{STREAM_PORT}]: "))
            .parse()
            .unwrap_or(STREAM_PORT);
        let dur: u64 = read_line(&format!("Duration seconds [{DEFAULT_DURATION}]: "))
            .parse()
            .unwrap_or(DEFAULT_DURATION);
        return benchmark::run_server_bench(port, dur);
    }
    let target = read_line("Peer inner IP (e.g. 10.99.1.2): ");
    if target.is_empty() {
        println!("No target.");
        return Ok(());
    }
    let bind = {
        let s = read_line("Bind inner IP (optional): ");
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    let proto = {
        let s = read_line("Label/protocol name [manual]: ");
        if s.is_empty() {
            "manual".into()
        } else {
            s
        }
    };
    let dur: u64 = read_line(&format!(
        "Duration seconds [{}]: ",
        super::benchmark::DEFAULT_DURATION
    ))
    .parse()
    .unwrap_or(super::benchmark::DEFAULT_DURATION);
    let port: u16 = read_line(&format!("iperf port [{}]: ", super::benchmark::STREAM_PORT))
        .parse()
        .unwrap_or(super::benchmark::STREAM_PORT);
    let r = benchmark::run_client_bench(&proto, &target, bind.as_deref(), dur, port);
    let mut list = vec![r];
    benchmark::rank(&mut list);
    benchmark::print_table(&list);
    Ok(())
}

fn show_registered_transports() {
    let reg = crate::transport_engine::TransportRegistry::global();
    println!("\nRegistered Native Transports (incl. SBS-X):");
    for d in reg.list_descriptors() {
        println!(
            "  {:<12} mux={:<5} mig={:<5} fec={:<5} mtu={:<5} loss_res={:.2} censor_res={:.2} bias={:+.1}",
            d.kind.as_str(),
            d.supports_multiplex,
            d.supports_migration,
            d.supports_fec,
            d.max_payload_bytes,
            d.loss_resilience,
            d.censor_resistance,
            reg.learned_bias_for(d.kind),
        );
    }
}

fn show_adaptive_apex() {
    println!(
        "\n{}",
        crate::brain::omega_status_text(Some(DEFAULT_AP_STATE))
    );
}

fn manage_autopilot_and_arbitrator() {
    crate::brain::init(Some(DEFAULT_AP_STATE));
    let now = crate::util::now_unix();
    println!("\n--- Autopilot & Playbook Arbitrator (v0.38.0) ---");
    println!("{}", crate::autopilot::status_text(DEFAULT_AP_STATE));
    let arb_line = crate::brain::with_arbitrator(|a| {
        a.status(crate::world_oracle::WorldMode::InternationalDirect, now)
    });
    println!("  {arb_line}");
    println!("Actions:");
    println!(
        "  1) Force playbook (balanced | dpi_stealth | mirage | media | chrono | siphon | fnt)"
    );
    println!("  2) Clear Arbitrator Tabu cooldown list");
    println!("  3) Save Brain snapshot now");
    println!("  0) Back");
    match read_line("Autopilot> ").as_str() {
        "1" => {
            let pb = read_line("Playbook name: ");
            let applied = crate::brain::with_arbitrator(|a| a.force_playbook(&pb));
            match applied {
                Some(name) => {
                    crate::brain::with_flight(|f| {
                        f.record(now, "menu", "force_playbook", &name);
                    });
                    crate::brain::save_now();
                    println!("[+] Active playbook forced to {name}");
                }
                None => println!("[!] Unknown playbook '{pb}'."),
            }
        }
        "2" => {
            let n = crate::brain::with_arbitrator(|a| a.clear_tabu());
            crate::brain::with_flight(|f| {
                f.record(now, "menu", "clear_tabu", &format!("cleared {n} entries"));
            });
            crate::brain::save_now();
            println!("[+] Cleared {n} Tabu entries.");
        }
        "3" => {
            crate::brain::save_now();
            println!("[+] Brain snapshot persisted.");
        }
        _ => {}
    }
}

fn manage_blackout_and_allowlist() {
    crate::brain::init(Some(DEFAULT_AP_STATE));
    let now = crate::util::now_unix();
    println!("\n--- Blackout & Allowlist Survival Panel (v0.38.0) ---");
    println!("  {}", crate::brain::with_world(|w| w.status(now)));
    println!("  {}", crate::brain::with_deadman(|d| d.status()));
    println!(
        "  {}",
        crate::brain::with_siphon(|s| s.status(now.saturating_mul(1000)))
    );
    println!("  {}", crate::brain::with_mirage(|m| m.status()));
    println!("Actions:");
    println!("  1) Set Siphon DNS zone");
    println!("  2) Add Siphon domestic resolver (ip:53)");
    println!("  3) Add Mirage-Edge endpoint (masque://... or media://...)");
    println!("  4) Simulate / set Tri-Zone state (dom edge intl: up|degraded|down)");
    println!("  0) Back");
    match read_line("Survival> ").as_str() {
        "1" => {
            let z = read_line("Siphon zone domain (e.g. s.example.net): ");
            if !z.is_empty() {
                crate::brain::with_siphon(|s| s.zone = z.clone());
                crate::brain::save_now();
                println!("[+] Siphon zone set to {z}");
            }
        }
        "2" => {
            let addr = read_line("Resolver ip:53 (e.g. 178.22.122.100:53): ");
            let kind_s = read_line("Record type [TXT|AAAA|HTTPS]: ");
            let qps: u32 = read_line("Max QPS [2]: ")
                .parse()
                .unwrap_or(crate::siphon::DEFAULT_MAX_QPS);
            let kind = crate::siphon::DnsRecordKind::parse(if kind_s.is_empty() {
                "TXT"
            } else {
                &kind_s
            });
            let ok = crate::brain::with_siphon(|s| s.add_resolver(&addr, qps, kind));
            if ok {
                crate::brain::save_now();
                println!(
                    "[+] Added Siphon resolver {addr} ({}, {qps} qps)",
                    kind.as_str()
                );
            } else {
                println!("[!] Resolver already present or pool full.");
            }
        }
        "3" => {
            let uri = read_line("Mirage URI (masque://host:443/path or media://host:3478/opus): ");
            if crate::brain::with_mirage(|m| m.add_uri(&uri)) {
                crate::brain::save_now();
                println!("[+] Added Mirage-Edge endpoint: {uri}");
            } else {
                println!("[!] Invalid or duplicate Mirage URI.");
            }
        }
        "4" => {
            let dom =
                crate::world_oracle::ZoneState::parse(&read_line("Domestic [up|degraded|down]: "));
            let edge = crate::world_oracle::ZoneState::parse(&read_line(
                "Allowlist Edge [up|degraded|down]: ",
            ));
            let intl = crate::world_oracle::ZoneState::parse(&read_line(
                "International [up|degraded|down]: ",
            ));
            let tr = crate::brain::observe_zones(dom, edge, intl, now);
            crate::brain::save_now();
            println!("[+] World Oracle updated (transition={tr:?})");
        }
        _ => {}
    }
}

fn manage_stealth_and_antiml() {
    crate::brain::init(Some(DEFAULT_AP_STATE));
    let now = crate::util::now_unix();
    println!("\n--- Stealth & Anti-ML Panel (v0.38.0) ---");
    println!("  {}", crate::brain::with_chrono(|c| c.status(now)));
    println!("  {}", crate::brain::with_spectral(|s| s.status()));
    println!(
        "  {}",
        crate::brain::with_ghost(|g| g.status().trim_end().to_string())
    );
    println!("  {}", crate::brain::with_decoy(|d| d.status(now)));
    println!("  {}", crate::brain::with_pulse(|p| p.status()));
    println!("Actions:");
    println!("  1) Toggle Chrono-Hop on/off");
    println!("  2) Set Chrono-Hop epoch seconds (min 30)");
    println!("  3) Set Spectral-Shape profile (web_h2 | hls_video | webrtc_voice | api_telemetry)");
    println!("  4) Set Spectral-Shape max chaff overhead % (0..30)");
    println!("  5) Show Ghost-TCP desync plan for range");
    println!("  6) Run Covert-Pulse (<96B) seal/open self-test");
    println!("  0) Back");
    match read_line("Stealth> ").as_str() {
        "1" => {
            let on = crate::brain::with_chrono(|c| {
                c.enabled = !c.enabled;
                c.enabled
            });
            crate::brain::save_now();
            println!("[+] Chrono-Hop enabled={on}");
        }
        "2" => {
            let secs: u64 = read_line("Epoch seconds [300]: ")
                .parse()
                .unwrap_or(300)
                .max(30);
            crate::brain::with_chrono(|c| c.epoch_secs = secs);
            crate::brain::save_now();
            println!("[+] Chrono-Hop epoch set to {secs}s");
        }
        "3" => {
            let p_str = read_line("Profile [web_h2|hls_video|webrtc_voice|api_telemetry]: ");
            let p = crate::spectral_shape::TrafficMimicProfile::parse(&p_str);
            crate::brain::with_spectral(|s| s.set_profile(p));
            crate::brain::save_now();
            println!("[+] Spectral-Shape profile set to {}", p.as_str());
        }
        "4" => {
            let cap: u8 = read_line("Max chaff % [8]: ").parse().unwrap_or(8).min(30);
            crate::brain::with_spectral(|s| s.max_chaff_pct = cap);
            crate::brain::save_now();
            println!("[+] Spectral-Shape max chaff cap set to {cap}%");
        }
        "5" => {
            let range = read_line("Target range [default]: ");
            let key = if range.is_empty() {
                "default"
            } else {
                range.as_str()
            };
            if let Some(plan) = crate::brain::with_ghost(|g| g.plan_for(key, true, true)) {
                println!(
                    "  ghost-plan [{key}]: mode={} decoy_ttl={} real_ttl={} corrupt_cksum={} first_n={}",
                    plan.mode.as_str(),
                    plan.decoy_ttl,
                    plan.real_ttl,
                    plan.corrupt_checksum,
                    plan.first_n_records
                );
            }
        }
        "6" => {
            let ok = crate::brain::with_pulse(|p| {
                if let Some(wire) = p.emit(
                    crate::covert_pulse::PulseOp::Heartbeat,
                    (now & 0xFFFF_FFFF) as u32,
                    b"v0.38-ok",
                ) {
                    let len = wire.len();
                    let dec = p.ingest(&wire).is_some();
                    println!("[+] Covert-Pulse frame={len}B (<=96B) roundtrip_ok={dec}");
                    dec
                } else {
                    false
                }
            });
            if !ok {
                println!("[!] Covert-Pulse self-test failed.");
            }
        }
        _ => {}
    }
}

fn show_flight_recorder() {
    let now = crate::util::now_unix();
    println!(
        "\n{}",
        crate::brain::flight_report_text(Some(DEFAULT_AP_STATE), 30)
    );
    println!("  {}", crate::brain::with_causality(|c| c.status(now)));
}

fn show_sentinel_panel() {
    let now = crate::util::now_unix();
    println!("\n--- Sentinel Panel (v0.41.1) ---");
    println!("  {}", crate::brain::with_burn(|b| b.status()));
    print!("{}", crate::brain::with_burn(|b| b.report(now)));
    println!("  {}", crate::brain::with_thrash(|t| t.status(now)));
    println!("  {}", crate::brain::with_brownout(|s| s.status(now)));
    println!("  Opt-in env: PEYVAND_AUTOPILOT_BROWNOUT=act  (move a strangled tunnel)");
    println!("              PEYVAND_AUTOPILOT_ROTATE=on     (rotate before the learned burn age)");
    println!("  Reset breakers: peyvand sentinel reset-breakers");
}

fn show_vanguard_panel() {
    println!("\n--- Vanguard & Mirage Wave Panel (v0.41.1) ---");
    println!("  {}", crate::brain::with_vanguard(|v| v.status()));
    let order = crate::brain::with_vanguard(|v| v.regime().carrier_priority().join(" > "));
    println!("  Regime carrier priority: {order}");
    println!("  v0.40 / v0.41 Carriers:");
    println!("    * ZALZAL  (zalzal://P1:PORT+P2:PORT)       --zalzal-listen   (GF256 RLNC + entropy cloak)");
    println!("    * SHABNAM (shabnam://IP:PORT?cloak=rtp)    --shabnam-listen  (0-RTT stateless QUIC/RTP/DNS)");
    println!("    * SARAB   (sarab://UP:PORT+DOWN:PORT)      --sarab-listen    (rotating PolyFrame + split path)");
    println!("    * SANGAR  (sangar://IP:PORT)               --sangar-listen   (TCP-443 Web-Markov + Baton)");
    println!("    * BADSABA (badsaba://IP:53/t.example.com)  --badsaba-listen --badsaba-zone (DNS Wartime Survival)");
    println!("  Env toggles: PEYVAND_AUTO_VANGUARD=on | PEYVAND_BADSABA_ZONE=<zone> | PEYVAND_BADSABA_TARGET=<ip:53>");
    println!("  CLI: peyvand vanguard | peyvand omega | peyvand pair-test | peyvand entropy-check");
}

fn run_pair_matrix_interactive() {
    let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("peyvand"));
    println!("\n--- Full Connection Test & Wartime Audit (All registered Protocols) ---");
    println!("  1) Start Responder on this server (Kharej / Server A)");
    println!("  2) Full Registered-Protocol Matrix Test (paste peyvand-pair:// link)");
    println!("  3) Wartime / Blackout DNS Survival Sweep (paste peyvand-pair:// link)");
    println!("  4) Quick Matrix Test (paste peyvand-pair:// link)");
    println!("  5) View Last Saved Matrix Report");
    println!("  0) Back");
    let conn_choice = read_line("ConnTest> ");
    match conn_choice.as_str() {
        "1" => {
            let ip = read_line("Public IP of this server: ");
            let port = {
                let p = read_line("Base port [29440]: ");
                if p.is_empty() {
                    "29440".into()
                } else {
                    p
                }
            };
            let _ = std::process::Command::new(&exe)
                .args([
                    "pair-test",
                    "server",
                    "--ip",
                    &ip,
                    "--port",
                    &port,
                    "--wait",
                    "600",
                ])
                .status();
        }
        choice @ ("2" | "3" | "4") => {
            let mode = match choice {
                "3" => "wartime",
                "4" => "quick",
                _ => "full",
            };
            let uri = read_line("Paste peyvand-pair:// link: ");
            if !uri.is_empty() {
                let _ = std::process::Command::new(&exe)
                    .args(["pair-test", "client", &uri, "--mode", mode])
                    .status();
            }
        }
        "5" => match std::fs::read_to_string("/tmp/peyvand-pair-last.txt") {
            Ok(txt) => println!("{txt}"),
            Err(_) => println!("No saved matrix report at /tmp/peyvand-pair-last.txt"),
        },
        _ => {}
    }
}

fn show_censor_status() {
    let json = crate::censor::CensorMonitor::global()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .status_json();
    println!("\nNetwork Censorship Forensics: {json}");
}

fn generate_bootstrap_ed25519() {
    let (seed, pk) = crate::bootstrap::keygen_ed25519();
    println!("\nNew Ed25519 Bootstrap Keypair (kb2):");
    println!(
        "  seed (KEEP SECRET on operator): {}",
        crate::util::hex(&seed)
    );
    println!(
        "  pubkey (embed in clients):      {}",
        crate::util::hex(&pk)
    );
}

fn show_tactical_advice() {
    let mode = match crate::stats::INTELLIGENCE_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => crate::intelligence::NetworkMode::Watch,
        2 => crate::intelligence::NetworkMode::Degraded,
        3 => crate::intelligence::NetworkMode::Critical,
        _ => crate::intelligence::NetworkMode::Normal,
    };
    let loss_pct =
        crate::stats::UDP_LOSS_PER_MILLE.load(std::sync::atomic::Ordering::Relaxed) as f64 / 10.0;
    let advice = crate::intelligence::TacticalAdvice::compute(mode, loss_pct, 0, false);
    let surv = crate::pacer::MicroSurvivalProfile::evaluate(mode, loss_pct, 0.0);
    let top = crate::transport_engine::TransportRegistry::global().select_top_n_dialable(5);
    let top_s: Vec<&'static str> = top.into_iter().map(|c| c.as_str()).collect();
    println!("\nTactical Intelligence Recommendation:");
    println!(
        "  mode:               {} (loss={:.1}%)",
        mode.as_str(),
        loss_pct
    );
    println!("  top carriers:       {}", top_s.join(" > "));
    println!(
        "  FEC confidence:     {:.3}  (open_loop_rain={})",
        advice.fec_confidence, advice.force_open_loop_rain
    );
    println!(
        "  low-entropy cover:  {} (PolyFrame QUIC/STUN)",
        advice.enable_low_entropy_cover
    );
    println!(
        "  suggested wire MTU: {} B  |  KAVIR stride={}",
        advice.suggested_wire_mtu, advice.kavir_stride
    );
    println!(
        "  canary gate:        {}  |  micro-survival={} (chaff={})",
        advice.require_canary_probe, surv.active, surv.allow_chaff
    );
    println!(
        "  SIMORGH swarm:      microflow_rot={}  |  p90_hedge={}",
        advice.enable_microflow_rotation, advice.enable_speculative_hedge
    );
    println!(
        "  MORPH & RadioWave:  morph={}  |  chirp_sf={}  |  dtn_ark={}",
        advice.recommended_morph, advice.radio_spread_factor, advice.dtn_store_forward
    );
}
