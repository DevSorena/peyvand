//! End-to-End Integration Tests for Peyvand v0.26 (SBS-X, Variable Chaff, Ed25519 Bootstrap,
//! IPv6 DNS Resolver, LRU Transport Rank + Grafana Export, Predict Synergy, Stealth Idle Mux,
//! and Contextual Bandit Intelligence).

use peyvand::bootstrap;
use peyvand::camo::{chaff_gap_with_cap, chaff_idle_cap, Padding};
use peyvand::ed25519;
use peyvand::intelligence::{CarrierBandit, NetworkIntelligence, NetworkMode, NetworkSample};
use peyvand::predict;
use peyvand::sbsx::{self, CauchyRsCodec, RadioPaceController, SbsxCarrierListener, SbsxProfile};
use peyvand::stats;
use peyvand::stealth;
use peyvand::transport_engine::TransportRegistry;
use peyvand::transport_rank::{Kind as TKind, Ranker};
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

#[test]
fn e2e_variable_non_uniform_chaff_and_stealth_mux_rules() {
    let mut caps = std::collections::HashSet::new();
    for _ in 0..48 {
        let c = chaff_idle_cap(Padding::Light);
        assert!((3..=10).contains(&c));
        caps.insert(c);
    }
    assert!(caps.len() >= 3);
    assert!(chaff_gap_with_cap(Padding::Light, 0, 5).is_some());
    assert!(chaff_gap_with_cap(Padding::Light, 5, 5).is_none());

    // Stealth idle mux carrier safety invariants
    assert!(stealth::should_drain_mux(true, 0, 0, 0));
    assert!(!stealth::should_drain_mux(true, 1, 0, 0));
    assert!(!stealth::should_drain_mux(true, 0, 1, 0));
    assert!(!stealth::should_drain_mux(true, 0, 0, 1));
    assert!(!stealth::should_drain_mux(false, 0, 0, 0));
}

#[tokio::test]
async fn e2e_bootstrap_ed25519_kb2_file_channel_and_ipv6_resolver() {
    assert_eq!(bootstrap::format_dns_resolver("::1"), "[::1]:53");
    assert_eq!(bootstrap::format_dns_resolver("[::1]"), "[::1]:53");
    assert_eq!(bootstrap::format_dns_resolver("[::1]:5353"), "[::1]:5353");
    assert_eq!(
        bootstrap::format_dns_resolver("2001:4860:4860::8888"),
        "[2001:4860:4860::8888]:53"
    );

    let (seed, pk) = bootstrap::keygen_ed25519();
    assert_eq!(ed25519::public_key(&seed), pk);
    let now = peyvand::util::now_unix();
    let old_exits = vec!["tcp://198.51.100.1:443".to_string()];
    let new_exits = vec![
        "sbsx://203.0.113.10:4443+203.0.113.11:4443".to_string(),
        "wss://203.0.113.10:443".to_string(),
    ];
    let old_line = bootstrap::sign_ed25519(&seed, now - 600, &old_exits).unwrap();
    let new_line = bootstrap::sign_ed25519(&seed, now - 10, &new_exits).unwrap();
    let forged = bootstrap::sign_ed25519(&pk, now, &["tcp://6.6.6.6:443".into()]).unwrap();

    let tmp = std::env::temp_dir().join(format!("peyvand-v26-boot-{now}.txt"));
    std::fs::write(&tmp, format!("noise\n{old_line}\n{forged}\n{new_line}\n")).unwrap();
    let chan = format!("file:{}", tmp.display());
    let bundle = bootstrap::discover(&pk, &[chan], 0).await.unwrap();
    let _ = std::fs::remove_file(&tmp);

    assert_eq!(bundle.exits, new_exits);
    assert_eq!(bundle.ts, now - 10);
}

#[test]
fn e2e_predict_transport_rank_lru_and_grafana_metrics_synergy() {
    let mut hist = predict::History::default();
    for _ in 0..5 {
        hist.record_survivor("sbsx");
    }
    hist.record_survivor("tcp");

    let mut ranker = Ranker::new(20);
    let t0 = Instant::now();
    let all = [TKind::Udp, TKind::Sbsx, TKind::Wss, TKind::Tcp];
    ranker.record_at("exit1:443", TKind::Udp, true, Duration::from_millis(30), t0);
    ranker.record_at(
        "exit1:443",
        TKind::Sbsx,
        true,
        Duration::from_millis(45),
        t0,
    );

    // During prewarm window, predict survivor boost elevates sbsx over udp
    let ordered = ranker.order_at_with_boost("exit1:443", &all, t0, |k| {
        hist.survivor_boost(k.as_str(), true)
    });
    assert_eq!(ordered[0], TKind::Sbsx);

    // Metrics export populates Prometheus gauges for Grafana
    ranker.export_metrics_at(t0);
    assert!(stats::RANK_SCORE_SBSX.load(Relaxed) > 0);
    assert!(stats::RANK_OK_PM_SBSX.load(Relaxed) > 0);
}

#[test]
fn e2e_intelligence_bandit_cusum_and_sbsx_hints_closed_loop() {
    let mut intel = NetworkIntelligence::new();
    let mut now = Instant::now();

    // Feed deteriorating radio/DPI samples to trigger CUSUM + Degraded/Critical mode
    for i in 0..6 {
        now += Duration::from_secs(2);
        let sample = NetworkSample {
            rtt_ms: 60.0 + (i as f64) * 35.0,
            baseline_rtt_ms: 45.0,
            jitter_ms: 15.0 + (i as f64) * 12.0,
            loss_pct: 2.0 + (i as f64) * 3.5,
            retransmit_pct: 4.0 + (i as f64) * 3.0,
            goodput_kbps: 1500.0,
            connect_success_pct: 65.0,
        };
        let _ = intel.observe("radio-path", sample, now);
    }

    let (loss_pm, rtt, pressure) = intel.network_context();
    assert!(loss_pm >= 60);
    assert!(pressure >= 0.45);

    // Feed intelligence context into TransportRegistry -> cascades to SBS-X live hints
    let reg = TransportRegistry::global();
    reg.ingest_intelligence_context(loss_pm, rtt, pressure);
    let hints = sbsx::current_intelligence_hints();
    let mut pace = RadioPaceController::for_profile(SbsxProfile::WispBrutal);
    pace.apply_intelligence_hints(hints);
    assert!(pace.parity_m >= 2);
    assert!(pace.pad_max >= 32);

    // Bandit learns sbsx beats tcp under Critical mode
    let mut bandit = CarrierBandit::default();
    for _ in 0..6 {
        bandit.record(NetworkMode::Critical, "sbsx", true, 65.0, 4.0);
        bandit.record(NetworkMode::Critical, "tcp", false, 0.0, 100.0);
        bandit.record(NetworkMode::Critical, "wss", true, 220.0, 20.0);
    }
    let chosen = bandit
        .select(NetworkMode::Critical, &["tcp", "wss", "sbsx"])
        .unwrap();
    assert_eq!(chosen, "sbsx");

    // Verify Cauchy RS-FEC multi-shard loss recovery
    let data: Vec<Vec<u8>> = (0..5).map(|i| vec![(i * 53 + 7) as u8; 96]).collect();
    let parity = CauchyRsCodec::encode_parity(&data, 3);
    let mut shards: Vec<Option<Vec<u8>>> = data.iter().cloned().map(Some).collect();
    shards.extend(parity.into_iter().map(Some));
    shards[1] = None;
    shards[3] = None;
    shards[4] = None;
    CauchyRsCodec::recover(&mut shards, 5, 3).unwrap();
    for i in 0..5 {
        assert_eq!(shards[i].as_ref().unwrap(), &data[i]);
    }
}

#[tokio::test]
async fn e2e_sbsx_dual_carrier_loopback_transfer() {
    let key = b"peyvand-v26-e2e-sbsx-key-32byte".to_vec();
    let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a1 = s1.local_addr().unwrap();
    drop(s1);

    let mut listener = SbsxCarrierListener::bind(&a1.to_string(), key.clone())
        .await
        .unwrap();
    let srv = tokio::spawn(async move {
        let (mut st, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        st.read_exact(&mut buf).await.unwrap();
        st.write_all(&buf).await.unwrap();
        st.shutdown().await.unwrap();
    });

    // Side-by-Side URI format using '+' separator
    let dual_uri = format!("sbsx://{a1}+{a1}");
    let mut cli = sbsx::connect(&dual_uri, &key, Duration::from_secs(5))
        .await
        .unwrap();
    let msg: Vec<u8> = (0..8192u32).map(|i| (i % 253) as u8).collect();
    cli.write_all(&msg).await.unwrap();
    let mut got = vec![0u8; 8192];
    cli.read_exact(&mut got).await.unwrap();
    assert_eq!(got, msg);
    srv.await.unwrap();
}
