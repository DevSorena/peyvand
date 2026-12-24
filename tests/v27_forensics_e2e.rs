//! End-to-End Tests for Peyvand v0.27:
//!   * Network Filtering & Censorship Forensics Engine (`src/censor.rs`)
//!   * Hysteresis, cooldown, recovery alerts & closed-loop core countermeasures
//!   * Telegram Bot `/censor`, `/filter`, `/intel`, `/sbsx` commands + SOCKS5 proxy config
//!   * Alerts 3800-char safe clipping & urgent alert delivery
//!   * SBS-X precomputed GF(2^8) RS-FEC + dual-path handshake failover when primary is dead

use peyvand::alerts::{clip_telegram, telegram_config};
use peyvand::censor::{
    apply_countermeasures, classify_filtering, format_telegram_alert, CensorEvidence,
    CensorMonitor, CensorRegime,
};
use peyvand::sbsx::{self, CauchyRsCodec, SbsxCarrierListener};
use peyvand::tgbot::{api_config_with_proxy, format_censor, format_sbsx, parse_command, Cmd};
use peyvand::transport_engine::{CarrierKind, TransportRegistry};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

#[test]
fn e2e_censor_forensics_detects_regimes_and_drives_core_countermeasures() {
    let mut mon = CensorMonitor::default();
    let t0 = Instant::now();
    let cd = Duration::from_secs(300);

    // 1. Sudden International Blackout escalates immediately (confidence >= 85)
    let blackout = CensorEvidence {
        exits_total: 3,
        exits_up: 0,
        connect_fail_pct: 96.0,
        exits_timeout_fails: 4,
        ..Default::default()
    };
    let (a_blk, alert_blk) = mon.observe_at(blackout, t0, cd);
    assert_eq!(a_blk.regime, CensorRegime::InternationalBlackout);
    assert!(
        alert_blk.is_some(),
        "blackout must alert Telegram immediately"
    );
    assert!(alert_blk.unwrap().contains("قطع سراسری"));

    // 2. UDP Throttling/Drop with healthy TCP/WSS -> confirms after 2 ticks & boosts WSS
    let udp_drop = CensorEvidence {
        exits_total: 2,
        exits_up: 2,
        udp_loss_pct: 72.0,
        udp_ok_ratio: Some(0.10),
        tcp_or_wss_ok_ratio: Some(0.95),
        ..Default::default()
    };
    let (_, pending) = mon.observe_at(udp_drop.clone(), t0 + Duration::from_secs(30), cd);
    assert!(pending.is_none());
    let (a_udp, alert_udp) = mon.observe_at(udp_drop, t0 + Duration::from_secs(60), cd);
    assert_eq!(a_udp.regime, CensorRegime::UdpThrottlingOrDrop);
    assert!(alert_udp.is_some());
    apply_countermeasures(&a_udp);
    assert!(
        TransportRegistry::global().learned_bias_for(CarrierKind::WssCamo)
            > TransportRegistry::global().learned_bias_for(CarrierKind::UdpArq)
    );

    // 3. Control-plane JSON -> Telegram bot formatter roundtrip
    let json = mon.status_json();
    let tg_text = format_censor(&json);
    assert!(tg_text.contains("udp_throttling_or_drop"));
    assert!(tg_text.contains("wss"));
    assert!(tg_text.contains("تغییرات اخیر فیلترینگ"));

    // 4. Recovery back to Clean generates explicit Persian recovery message
    let clean = CensorEvidence {
        exits_total: 2,
        exits_up: 2,
        rtt_ms: 38.0,
        baseline_rtt_ms: 36.0,
        goodput_kbps: 7500.0,
        ..Default::default()
    };
    let _ = mon.observe_at(clean.clone(), t0 + Duration::from_secs(90), cd);
    let (a_clean, alert_rec) = mon.observe_at(clean, t0 + Duration::from_secs(120), cd);
    assert_eq!(a_clean.regime, CensorRegime::Clean);
    let rec_msg = alert_rec.expect("recovery to Clean must notify Telegram");
    assert!(rec_msg.contains("بازیابی شبکه"));

    // 5. Direct format_telegram_alert smoke check on DPI RST
    let rst_ev = CensorEvidence {
        exits_total: 2,
        exits_up: 1,
        resets_last_min: 9,
        exits_reset_fails: 3,
        ..Default::default()
    };
    let rst_a = classify_filtering(&rst_ev);
    assert_eq!(rst_a.regime, CensorRegime::TcpRstInjection);
    let alert_rst = format_telegram_alert(CensorRegime::Clean, &rst_a);
    assert!(alert_rst.contains("RST"));
}

#[test]
fn e2e_tgbot_commands_proxy_and_alerts_clipping() {
    assert_eq!(parse_command("/censor"), Some(Cmd::Censor));
    assert_eq!(parse_command("/filter@mybot"), Some(Cmd::Censor));
    assert_eq!(parse_command("/intel"), Some(Cmd::Intel));
    assert_eq!(parse_command("/sbsx"), Some(Cmd::Sbsx));

    let cfg = api_config_with_proxy(
        "123:TOK",
        "getUpdates",
        &[("timeout", "25".into())],
        Some("socks5h://127.0.0.1:1080"),
    );
    assert!(cfg.contains("proxy = \"socks5h://127.0.0.1:1080\""));
    assert!(cfg.contains("bot123:TOK/getUpdates"));

    let sbsx_fmt = format_sbsx(
        r#"{"ok":true,"sessions_active":3,"active_profile":"stealth","recommended_profile":"blackout","fec_recovered_total":42,"cross_path_shards_total":120,"roam_events_total":2,"replay_dropped_total":1,"hint_loss_pm":85,"hint_rtt_ms":72,"hint_pressure":0.82}"#,
    );
    assert!(sbsx_fmt.contains("Active sessions: 3"));
    assert!(sbsx_fmt.contains("RS-FEC bursts recovered: 42"));

    let huge = "الف".repeat(5000);
    let clipped = clip_telegram(&huge);
    assert!(clipped.chars().count() <= 3805);
    let tcfg = telegram_config("1:ABC", "99", "entry-ir", &huge);
    assert!(tcfg.contains("bot1:ABC/sendMessage"));
}

#[tokio::test]
async fn e2e_sbsx_dual_path_handshake_failover_when_primary_is_dead() {
    let key = b"peyvand-v27-dual-failover-key!!".to_vec();

    // Allocate an unreachable/blackholed primary UDP port (nobody listening on it)
    let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    // Keep dead_sock bound without reading -> packets are silently dropped (simulates DPI blackhole!)

    // Allocate a live secondary SBS-X listener
    let live_tmp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let live_addr = live_tmp.local_addr().unwrap();
    drop(live_tmp);

    let mut listener = SbsxCarrierListener::bind(&live_addr.to_string(), key.clone())
        .await
        .unwrap();
    let srv = tokio::spawn(async move {
        let (mut st, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 2048];
        st.read_exact(&mut buf).await.unwrap();
        st.write_all(&buf).await.unwrap();
        st.shutdown().await.unwrap();
    });

    // Dial dead primary + live secondary -> secondary MUST rescue handshake & carry stream!
    let uri = format!("sbsx://{dead_addr}+{live_addr}");
    let mut cli = sbsx::connect(&uri, &key, Duration::from_secs(5))
        .await
        .unwrap();
    let payload: Vec<u8> = (0..2048u32).map(|i| (i % 241) as u8).collect();
    cli.write_all(&payload).await.unwrap();
    let mut echoed = vec![0u8; 2048];
    cli.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);

    drop(dead_sock);
    srv.await.unwrap();

    // Verify precomputed GF(2^8) table RS-FEC recovers 4 simultaneous losses out of (6, 4)
    let data: Vec<Vec<u8>> = (0..6).map(|i| vec![(i * 41 + 9) as u8; 256]).collect();
    let parity = CauchyRsCodec::encode_parity(&data, 4);
    let mut shards: Vec<Option<Vec<u8>>> = data.iter().cloned().map(Some).collect();
    shards.extend(parity.into_iter().map(Some));
    shards[0] = None;
    shards[1] = None;
    shards[4] = None;
    shards[5] = None;
    CauchyRsCodec::recover(&mut shards, 6, 4).unwrap();
    for i in 0..6 {
        assert_eq!(shards[i].as_ref().unwrap(), &data[i]);
    }
}
