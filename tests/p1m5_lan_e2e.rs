use base64::Engine;
use bytes::{Bytes, BytesMut};
use conduitd::api::{self, AppState};
use conduitd::auth::registry::DeviceEntry;
use conduitd::auth::CompositeAuth;
use conduitd::config::{InfluxConfig, LimitsConfig, RegistryConfig};
use conduitd::influx::writer::InfluxWriter;
use conduitd::mqtt::protocol::{ConnAckCode, Connect, Packet, Publish};
use conduitd::mqtt::server::{serve_tcp_listener, ServerStats};
use conduitd::parser::ParsedReading;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::time::{timeout, Duration};

const TEST_SALT: &str = "test-openwatt-lan-salt";
const TEST_ADMIN_TOKEN: &str = "test-lan-admin-token";
const TEST_READ_TOKEN: &str = "test-lan-read-token";

fn sha256_hex(secret: &[u8]) -> String {
    let digest = Sha256::digest(secret);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn compute_salt_password(device_id: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(format!("{TEST_SALT}{device_id}"));
    let hash = hasher.finalize();
    base64::engine::general_purpose::STANDARD
        .encode(&hash[..10])
        .into_bytes()
}

struct LanHarness {
    mqtt_addr: SocketAddr,
    api_url: String,
    auth: Arc<CompositeAuth>,
    stats: ServerStats,
    influx_rx: mpsc::Receiver<ParsedReading>,
    http: reqwest::Client,
}

async fn start_lan_harness(admin_token: &str, read_token: &str) -> LanHarness {
    let auth = Arc::new(CompositeAuth::new(TEST_SALT.to_string()));
    let command_subs: Arc<RwLock<HashMap<String, mpsc::UnboundedSender<Packet>>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let stats = ServerStats::new();
    let limits = LimitsConfig {
        max_connections: 100,
        max_payload_bytes: 65536,
        max_topic_depth: 8,
        keep_alive_grace_secs: 30,
        connection_timeout_secs: 10,
    };

    let (influx_tx, influx_rx) = mpsc::channel(256);

    let mqtt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mqtt_addr = mqtt_listener.local_addr().unwrap();
    {
        let auth = auth.clone();
        let command_subs = command_subs.clone();
        let stats = stats.clone();
        let limits = limits.clone();
        tokio::spawn(async move {
            let _ = serve_tcp_listener(mqtt_listener, auth, influx_tx, command_subs, stats, limits)
                .await;
        });
    }

    let api_state = AppState {
        stats: stats.clone(),
        influx_flushed: Arc::new(AtomicUsize::new(0)),
        influx_failed: Arc::new(AtomicUsize::new(0)),
        auth: auth.clone(),
        command_subs,
        ocpp_sessions: conduitd::ocpp::commands::OcppSessionRegistry::empty(),
        registry_config: RegistryConfig {
            url: String::new(),
            api_key: String::new(),
            reload_interval_secs: None,
        },
        admin_token: admin_token.to_string(),
        read_token: read_token.to_string(),
        limits,
        uptime: std::time::Instant::now(),
        tls_enabled: false,
        plain_enabled: true,
    };

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let app = api::router(api_state);
    tokio::spawn(async move {
        let _ = axum::serve(api_listener, app).await;
    });

    LanHarness {
        mqtt_addr,
        api_url: format!("http://{api_addr}"),
        auth,
        stats,
        influx_rx,
        http: reqwest::Client::new(),
    }
}

async fn read_next_packet(stream: &mut TcpStream, buf: &mut BytesMut) -> Packet {
    timeout(Duration::from_secs(3), async {
        loop {
            if !buf.is_empty() {
                if let Some(pkt) = Packet::decode(buf).unwrap() {
                    return pkt;
                }
            }
            let n = stream.read_buf(buf).await.unwrap();
            assert!(n > 0, "unexpected EOF while waiting for MQTT packet");
        }
    })
    .await
    .expect("timed out waiting for MQTT packet")
}

async fn mqtt_connect(addr: SocketAddr, device_id: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let connect = Packet::Connect(Connect {
        client_id: device_id.to_string(),
        clean_session: true,
        keep_alive: 60,
        username: Some(device_id.to_string()),
        password: Some(compute_salt_password(device_id)),
        will: None,
    });
    let mut buf = BytesMut::new();
    connect.encode(&mut buf);
    stream.write_all(&buf).await.unwrap();

    let mut read_buf = BytesMut::with_capacity(256);
    match read_next_packet(&mut stream, &mut read_buf).await {
        Packet::ConnAck(ack) => assert_eq!(ack.return_code, ConnAckCode::Accepted),
        other => panic!("expected ConnAck, got {other:?}"),
    }
    stream
}

async fn mqtt_publish_qos1(stream: &mut TcpStream, packet_id: u16, topic: &str, payload: &[u8]) {
    let mut buf = BytesMut::new();
    Packet::Publish(Publish {
        dup: false,
        qos: 1,
        retain: false,
        topic: topic.to_string(),
        packet_id: Some(packet_id),
        payload: Bytes::copy_from_slice(payload),
    })
    .encode(&mut buf);
    stream.write_all(&buf).await.unwrap();

    let mut rbuf = BytesMut::with_capacity(256);
    match read_next_packet(stream, &mut rbuf).await {
        Packet::PubAck(id) => assert_eq!(id, packet_id),
        other => panic!("expected PubAck({packet_id}), got {other:?}"),
    }
}

async fn mqtt_publish_qos0(stream: &mut TcpStream, topic: &str, payload: &[u8]) {
    let mut buf = BytesMut::new();
    Packet::Publish(Publish {
        dup: false,
        qos: 0,
        retain: false,
        topic: topic.to_string(),
        packet_id: None,
        payload: Bytes::copy_from_slice(payload),
    })
    .encode(&mut buf);
    stream.write_all(&buf).await.unwrap();
}

async fn recv_reading(rx: &mut mpsc::Receiver<ParsedReading>) -> ParsedReading {
    timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("timed out waiting for ParsedReading")
        .expect("influx channel closed")
}

#[tokio::test]
async fn ac1_ac2_ac3_ac5_e2e_lan_telemetry_to_mock_influx_and_data_sub_id() {
    // Capture raw InfluxDB Line Protocol posted to /api/v2/write
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = captured.clone();

    let influx_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let influx_addr = influx_listener.local_addr().unwrap();
    let influx_app = axum::Router::new().route(
        "/api/v2/write",
        axum::routing::post(move |body: String| {
            let cap = cap_clone.clone();
            async move {
                cap.lock().await.push(body);
                axum::http::StatusCode::NO_CONTENT
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(influx_listener, influx_app).await;
    });

    let influx_writer = InfluxWriter::new(InfluxConfig {
        url: format!("http://{influx_addr}"),
        token: "test-influx-token".into(),
        org: "OpenWatt".into(),
        bucket: "openwatt_test".into(),
        ca_cert: None,
        batch_size: 10,
        flush_interval_ms: 40,
        max_queue_points: 1000,
    });

    let auth = Arc::new(CompositeAuth::new(TEST_SALT.to_string()));
    auth.update_registry(vec![
        DeviceEntry::salt("P1AABBCC"),
        DeviceEntry::salt("P1M5_112233aabbcc"),
    ]);

    let command_subs: Arc<RwLock<HashMap<String, mpsc::UnboundedSender<Packet>>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let stats = ServerStats::new();
    let limits = LimitsConfig {
        max_connections: 100,
        max_payload_bytes: 65536,
        max_topic_depth: 8,
        keep_alive_grace_secs: 30,
        connection_timeout_secs: 10,
    };

    let mqtt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mqtt_addr = mqtt_listener.local_addr().unwrap();
    {
        let auth = auth.clone();
        let influx_tx = influx_writer.sender();
        let command_subs = command_subs.clone();
        let stats = stats.clone();
        let limits = limits.clone();
        tokio::spawn(async move {
            let _ = serve_tcp_listener(mqtt_listener, auth, influx_tx, command_subs, stats, limits)
                .await;
        });
    }

    let api_state = AppState {
        stats: stats.clone(),
        influx_flushed: influx_writer.flushed_counter(),
        influx_failed: influx_writer.failed_counter(),
        auth: auth.clone(),
        command_subs,
        ocpp_sessions: conduitd::ocpp::commands::OcppSessionRegistry::empty(),
        registry_config: RegistryConfig {
            url: String::new(),
            api_key: String::new(),
            reload_interval_secs: None,
        },
        admin_token: TEST_ADMIN_TOKEN.into(),
        read_token: TEST_READ_TOKEN.into(),
        limits,
        uptime: std::time::Instant::now(),
        tls_enabled: false,
        plain_enabled: true,
    };
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(api_listener, api::router(api_state)).await;
    });

    let mut p1 = mqtt_connect(mqtt_addr, "P1AABBCC").await;

    // 1. Full SMA online telemetry (with integer grid_voltage_l1_v=236 -> Float, no 'i' suffix)
    mqtt_publish_qos1(
        &mut p1,
        1,
        "P1M5/P1AABBCC/lan/sma_3001234567/telemetry",
        br#"{"ts":123475,"sub_id":"sma_3001234567","adapter":"sma_modbus_tcp","ip":"192.168.1.42","online":true,"ac_power_w":3420,"grid_voltage_l1_v":236}"#,
    )
    .await;

    // 2. Decimal reading on same field (236.42) + sub_id == "data" (routing trap check!)
    mqtt_publish_qos1(
        &mut p1,
        2,
        "P1M5/P1AABBCC/lan/data/telemetry",
        br#"{"sub_id":"data","adapter":"custom_unknown","ip":"192.168.1.43","online":true,"grid_voltage_l1_v":236.42}"#,
    )
    .await;

    // 3. Nighttime standby (online: true, no registers)
    mqtt_publish_qos1(
        &mut p1,
        3,
        "P1M5/P1AABBCC/lan/sma_3001234567/telemetry",
        br#"{"ts":123500,"sub_id":"sma_3001234567","adapter":"sma_modbus_tcp","ip":"192.168.1.42","online":true}"#,
    )
    .await;

    // 4. Offline pulse (no synthesized 0 W)
    mqtt_publish_qos1(
        &mut p1,
        4,
        "P1M5/P1AABBCC/lan/sma_3001234567/telemetry",
        br#"{"ts":123520,"sub_id":"sma_3001234567","adapter":"sma_modbus_tcp","ip":"192.168.1.42","online":false,"err":"tcp_timeout"}"#,
    )
    .await;

    // 5. Unknown LAN subtopic -> ignored silently (zero parse_errors, zero InfluxDB writes)
    mqtt_publish_qos1(&mut p1, 5, "P1M5/P1AABBCC/lan/diag/info", b"ignored").await;

    // 6. Existing P1M5 /data/readings -> regression-free p1_dongles write
    mqtt_publish_qos1(
        &mut p1,
        6,
        "P1M5/P1AABBCC/data/readings",
        br#"{"1-0:1.7.0":{"value":0.5,"unit":"kW"}}"#,
    )
    .await;

    // 7. ACL-denied publishes (cross-gateway, prefix collision, traversal, wildcard, control char)
    for denied_topic in [
        "P1M5/P1FFFFFF/lan/sma_3001234567/telemetry",
        "P1M5/P1AABBCCX/lan/discovered",
        "P1M5/P1AABBCC/lan/../other/telemetry",
        "P1M5/P1AABBCC/lan/+/telemetry",
        "P1M5/P1AABBCC/lan/#",
        "P1M5/P1AABBCC/lan/discovered\n",
    ] {
        mqtt_publish_qos0(&mut p1, denied_topic, br#"{"online":true,"status":"ok"}"#).await;
    }

    // 8. Malformed LAN telemetry payloads -> each increments parse_errors and writes nothing
    let oversized = format!(r#"{{"online":true,"pad":"{}"}}"#, "x".repeat(2100));
    let invalid_cases: Vec<(&str, &[u8])> = vec![
        ("P1M5/P1AABBCC/lan/ab/telemetry", br#"{"online":true}"#),
        (
            "P1M5/P1AABBCC/lan/sma_0001/telemetry",
            br#"{"sub_id":"sma_9999","online":true}"#,
        ),
        (
            "P1M5/P1AABBCC/lan/sma_0001/telemetry",
            br#"{"ac_power_w":10}"#,
        ),
        (
            "P1M5/P1AABBCC/lan/sma_0001/telemetry",
            br#"{"online":true,"ip":"8.8.8.8"}"#,
        ),
        (
            "P1M5/P1AABBCC/lan/sma_0001/telemetry",
            br#"{"online":true,"BadKey":1}"#,
        ),
        ("P1M5/P1AABBCC/lan/sma_0001/telemetry", b"{not-json"),
        ("P1M5/P1AABBCC/lan/sma_0001/telemetry", oversized.as_bytes()),
    ];
    let expected_parse_errors = invalid_cases.len();
    for (idx, (topic, payload)) in invalid_cases.into_iter().enumerate() {
        mqtt_publish_qos1(&mut p1, 100 + idx as u16, topic, payload).await;
    }

    // Wait for InfluxWriter to flush the 5 valid points (4 LAN + 1 p1_dongles)
    timeout(Duration::from_secs(3), async {
        loop {
            if influx_writer.flushed_counter().load(Ordering::Relaxed) >= 5 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("InfluxWriter did not flush all 5 points in time");

    assert_eq!(
        stats.parse_errors.load(Ordering::Relaxed),
        expected_parse_errors
    );
    assert_eq!(stats.lan_telemetry_total.load(Ordering::Relaxed), 4);

    let all_lp = captured.lock().await.join("\n");
    let lines: Vec<&str> = all_lp.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 5, "unexpected lines: {all_lp}");

    // Verify full SMA point (no 'i' suffix on integer fields)
    assert!(
        lines.iter().any(|l| l.starts_with(
            "device_telemetry,ow_id=dev_sma_3001234567,gateway_id=ow_112233aabbcc,adapter=sma_modbus_tcp,channel=0 "
        ) && l.contains("ac_power_w=3420")
            && !l.contains("ac_power_w=3420i")
            && l.contains("grid_voltage_l1_v=236")
            && !l.contains("grid_voltage_l1_v=236i")),
        "missing expected SMA line in:\n{all_lp}"
    );

    // Verify sub_id == "data" routed to device_telemetry with fallback adapter p1m5_lan_modbus
    assert!(
        lines.iter().any(|l| l.starts_with(
            "device_telemetry,ow_id=dev_data,gateway_id=ow_112233aabbcc,adapter=p1m5_lan_modbus,channel=0 "
        ) && l.contains("grid_voltage_l1_v=236.42")),
        "missing expected sub_id=data line in:\n{all_lp}"
    );

    // Verify offline pulse has no synthesized 0 W
    assert!(
        lines.iter().any(|l| l.starts_with(
            "device_telemetry,ow_id=dev_sma_3001234567,gateway_id=ow_112233aabbcc,adapter=sma_modbus_tcp,channel=0 "
        ) && l.contains("online=false")
            && l.contains("err=\"tcp_timeout\"")
            && !l.contains("ac_power_w=")),
        "missing expected offline pulse line in:\n{all_lp}"
    );

    // Verify P1M5 p1_dongles regression-free
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("p1_dongles,ow_id=ow_112233aabbcc ")
                && l.contains("w_delivered=500")),
        "missing expected p1_dongles line in:\n{all_lp}"
    );

    // Verify Prometheus metric conduit_lan_telemetry_total
    let metrics = reqwest::Client::new()
        .get(format!("http://{api_addr}/metrics"))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("conduit_lan_telemetry_total 4\n"));
    assert!(metrics.contains("conduit_lan_discovered_cached 0\n"));
    assert!(metrics.contains("conduit_lan_config_cached 0\n"));
}

#[tokio::test]
async fn ac4_e2e_anti_spoofing_token_v1_collision_dual_gateway_and_cardinality_cap() {
    let mut h = start_lan_harness(TEST_ADMIN_TOKEN, TEST_READ_TOKEN).await;
    h.auth.update_registry(vec![
        DeviceEntry::salt("P1AAAAAA"),
        DeviceEntry::salt("P1M5_111111aaaaaa"),
        DeviceEntry::salt("P1BBBBBB"),
        DeviceEntry::salt("P1M5_222222bbbbbb"),
        DeviceEntry::token_v1(
            "dev_plug01",
            sha256_hex(b"plug01-secret"),
            Some("shelly_gen2_mqtt".into()),
        ),
    ]);

    let mut gw_a = mqtt_connect(h.mqtt_addr, "P1AAAAAA").await;
    let mut gw_b = mqtt_connect(h.mqtt_addr, "P1BBBBBB").await;

    // 1. Direct-MQTT token_v1 collision blocked (dev_plug01)
    mqtt_publish_qos1(
        &mut gw_a,
        1,
        "P1M5/P1AAAAAA/lan/plug01/telemetry",
        br#"{"online":true,"ac_power_w":9999}"#,
    )
    .await;
    assert_eq!(h.stats.parse_errors.load(Ordering::Relaxed), 1);
    assert!(h.influx_rx.try_recv().is_err());

    // 2. Two gateways publishing identical sub_id carry distinct authoritative gateway_id tags
    mqtt_publish_qos1(
        &mut gw_a,
        2,
        "P1M5/P1AAAAAA/lan/sma_3001234567/telemetry",
        br#"{"online":true,"ac_power_w":3000}"#,
    )
    .await;
    let r_a = recv_reading(&mut h.influx_rx).await;
    assert_eq!(r_a.ow_id, "dev_sma_3001234567");
    assert!(r_a
        .tags
        .contains(&("gateway_id".to_string(), "ow_111111aaaaaa".to_string())));

    mqtt_publish_qos1(
        &mut gw_b,
        3,
        "P1M5/P1BBBBBB/lan/sma_3001234567/telemetry",
        br#"{"online":true,"ac_power_w":9999}"#,
    )
    .await;
    let r_b = recv_reading(&mut h.influx_rx).await;
    assert_eq!(r_b.ow_id, "dev_sma_3001234567");
    assert!(r_b
        .tags
        .contains(&("gateway_id".to_string(), "ow_222222bbbbbb".to_string())));

    // 3. Per-gateway 16 sub_id cardinality cap (gw_a already used 1 slot: sma_3001234567)
    for i in 1..16 {
        let topic = format!("P1M5/P1AAAAAA/lan/sub_{i:04}/telemetry");
        mqtt_publish_qos1(&mut gw_a, 10 + i as u16, &topic, br#"{"online":true}"#).await;
        let _ = recv_reading(&mut h.influx_rx).await;
    }
    let errs_before = h.stats.parse_errors.load(Ordering::Relaxed);

    // 17th distinct sub_id on gw_a rejected
    mqtt_publish_qos1(
        &mut gw_a,
        50,
        "P1M5/P1AAAAAA/lan/sub_overflow/telemetry",
        br#"{"online":true}"#,
    )
    .await;
    assert_eq!(
        h.stats.parse_errors.load(Ordering::Relaxed),
        errs_before + 1
    );
    assert!(h.influx_rx.try_recv().is_err());

    // Existing sub_id on gw_a still accepted
    mqtt_publish_qos1(
        &mut gw_a,
        51,
        "P1M5/P1AAAAAA/lan/sma_3001234567/telemetry",
        br#"{"online":true,"ac_power_w":3100}"#,
    )
    .await;
    let r_again = recv_reading(&mut h.influx_rx).await;
    assert_eq!(r_again.ow_id, "dev_sma_3001234567");
}

#[tokio::test]
async fn ac6_ac7_ac8_e2e_lan_caches_auth_matrix_and_alias_resolution() {
    let h = start_lan_harness(TEST_ADMIN_TOKEN, TEST_READ_TOKEN).await;
    h.auth.update_registry(vec![
        DeviceEntry::salt("P1AABBCC"),
        DeviceEntry::salt("P1M5_112233aabbcc"),
    ]);

    // 1. Before any publish -> 404 Not Found
    let r_disc_404 = h
        .http
        .get(format!("{}/admin/lan-discovered/P1AABBCC", h.api_url))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(r_disc_404.status(), 404);
    assert_eq!(
        r_disc_404.json::<serde_json::Value>().await.unwrap()["error"],
        "no recent lan discovery for device"
    );

    let r_cfg_404 = h
        .http
        .get(format!("{}/admin/lan-config/P1AABBCC", h.api_url))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(r_cfg_404.status(), 404);
    assert_eq!(
        r_cfg_404.json::<serde_json::Value>().await.unwrap()["error"],
        "no recent lan config for device"
    );

    // 2. Connect gateway, publish lan/discovered (with bad entries + >32 valid entries -> truncated)
    let mut p1 = mqtt_connect(h.mqtt_addr, "P1AABBCC").await;

    let mut devices = vec![
        serde_json::json!({"ip": "8.8.8.8", "port": 502, "proto": "sma"}),
        serde_json::json!({"ip": "192.168.1.9", "port": 22, "proto": "sma"}),
    ];
    for i in 1..=35 {
        if i == 1 {
            devices.push(serde_json::json!({
                "ip": format!("192.168.1.{}", 10 + i),
                "port": 502,
                "proto": "sma",
                "unit_id": 3,
                "serial": format!("30012345{i:02}"),
                "extra_secret": "must_be_dropped"
            }));
        } else {
            devices.push(serde_json::json!({
                "ip": format!("192.168.1.{}", 10 + i),
                "port": 502,
                "proto": "sma"
            }));
        }
    }
    let disc_payload = serde_json::json!({
        "status": "ok",
        "req_id": "scan_42",
        "deep": false,
        "duration_ms": 1800,
        "subnet": "192.168.1.0/24",
        "ts": 1000,
        "devices": devices
    });
    let disc_bytes = serde_json::to_vec(&disc_payload).unwrap();
    assert!(
        disc_bytes.len() <= 4096,
        "test payload must fit within 4096 B limit, got {}",
        disc_bytes.len()
    );
    mqtt_publish_qos1(&mut p1, 1, "P1M5/P1AABBCC/lan/discovered", &disc_bytes).await;

    // Oversized lan/discovered (> 4096 B) is rejected and does NOT overwrite the valid cached snapshot
    let oversized_disc = format!(r#"{{"status":"ok","pad":"{}"}}"#, "x".repeat(4200));
    let errs_before_oversize = h.stats.parse_errors.load(Ordering::Relaxed);
    mqtt_publish_qos1(
        &mut p1,
        19,
        "P1M5/P1AABBCC/lan/discovered",
        oversized_disc.as_bytes(),
    )
    .await;
    assert_eq!(
        h.stats.parse_errors.load(Ordering::Relaxed),
        errs_before_oversize + 1
    );

    // 3. Publish lan/config error ack, verify sanitized detail, then overwrite with ip_healed snapshot
    let cfg_err = serde_json::json!({
        "status": "error",
        "event": "set",
        "error": "too_many_devices",
        "detail": "max 4\r\ndevices\x07 allowed"
    });
    mqtt_publish_qos1(
        &mut p1,
        2,
        "P1M5/P1AABBCC/lan/config",
        &serde_json::to_vec(&cfg_err).unwrap(),
    )
    .await;

    let cfg_err_resp: serde_json::Value = h
        .http
        .get(format!("{}/admin/lan-config/P1AABBCC", h.api_url))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg_err_resp["status"], "error");
    assert_eq!(cfg_err_resp["event"], "set");
    assert_eq!(cfg_err_resp["error"], "too_many_devices");
    assert_eq!(cfg_err_resp["detail"], "max 4devices allowed");

    let cfg_healed = serde_json::json!({
        "status": "ok",
        "event": "ip_healed",
        "count": 1,
        "devices": [
            {
                "sub_id": "sma_3001234567",
                "adapter": "sma_modbus_tcp",
                "ip": "192.168.1.55",
                "port": 502,
                "unit_id": 3,
                "interval_s": 5,
                "serial": "3001234567"
            }
        ]
    });
    mqtt_publish_qos1(
        &mut p1,
        3,
        "P1M5/P1AABBCC/lan/config",
        &serde_json::to_vec(&cfg_healed).unwrap(),
    )
    .await;

    // Disconnect gateway — cache MUST still serve 200 OK while within 5-min TTL
    drop(p1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 4. Test all aliases & both READ_TOKEN and ADMIN_TOKEN
    for alias in [
        "P1AABBCC",
        "p1aabbcc",
        "ow_112233aabbcc",
        "OW_112233AABBCC",
        "P1M5_112233aabbcc",
        "p1m5_112233aabbcc",
        "112233aabbcc",
    ] {
        for tok in [TEST_READ_TOKEN, TEST_ADMIN_TOKEN] {
            let r_disc = h
                .http
                .get(format!("{}/admin/lan-discovered/{alias}", h.api_url))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap();
            assert_eq!(r_disc.status(), 200, "lan-discovered alias={alias}");
            let body: serde_json::Value = r_disc.json().await.unwrap();
            assert_eq!(body["device_id"], alias);
            assert_eq!(body["gateway_id"], "ow_112233aabbcc");
            assert_eq!(body["client_id"], "P1AABBCC");
            assert_eq!(body["ttl_secs"], 300);
            assert_eq!(body["status"], "ok");
            assert_eq!(body["truncated"], true);
            assert_eq!(body["devices"].as_array().unwrap().len(), 32);
            assert!(body["devices"][0].get("extra_secret").is_none());

            let r_cfg = h
                .http
                .get(format!("{}/admin/lan-config/{alias}", h.api_url))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap();
            assert_eq!(r_cfg.status(), 200, "lan-config alias={alias}");
            let cbody: serde_json::Value = r_cfg.json().await.unwrap();
            assert_eq!(cbody["gateway_id"], "ow_112233aabbcc");
            assert_eq!(cbody["event"], "ip_healed");
            assert_eq!(cbody["devices"][0]["ip"], "192.168.1.55");
        }
    }

    // 5. Auth failures (401) & invalid device_id (400)
    for ep in ["lan-discovered", "lan-config"] {
        assert_eq!(
            h.http
                .get(format!("{}/admin/{ep}/P1AABBCC", h.api_url))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            h.http
                .get(format!("{}/admin/{ep}/P1AABBCC", h.api_url))
                .bearer_auth("wrong-token")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            h.http
                .get(format!("{}/admin/{ep}/bad%23id", h.api_url))
                .bearer_auth(TEST_READ_TOKEN)
                .send()
                .await
                .unwrap()
                .status(),
            400
        );
    }

    // Fail closed when both tokens are empty
    let h_empty = start_lan_harness("", "").await;
    assert_eq!(
        h_empty
            .http
            .get(format!("{}/admin/lan-discovered/P1AABBCC", h_empty.api_url))
            .header("Authorization", "Bearer ")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 6. Ambiguous P1<HEX6> suffix collision -> 409 Conflict
    h.auth.update_registry(vec![
        DeviceEntry::salt("P1M5_112233aabbcc"),
        DeviceEntry::salt("P1M5_998877aabbcc"),
    ]);
    for ep in ["lan-discovered", "lan-config"] {
        let resp = h
            .http
            .get(format!("{}/admin/{ep}/P1AABBCC", h.api_url))
            .bearer_auth(TEST_READ_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409);
        assert_eq!(
            resp.json::<serde_json::Value>().await.unwrap()["error"],
            "ambiguous device alias"
        );
    }
    // Canonical ow_<mac> remains unambiguous (200 OK)
    assert_eq!(
        h.http
            .get(format!(
                "{}/admin/lan-discovered/ow_112233aabbcc",
                h.api_url
            ))
            .bearer_auth(TEST_READ_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 7. Prometheus cache gauges report 1 cached entry each
    let metrics = h
        .http
        .get(format!("{}/metrics", h.api_url))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("conduit_lan_discovered_cached 1\n"));
    assert!(metrics.contains("conduit_lan_config_cached 1\n"));

    // 8. Empty scan result cached (200 OK, distinct from 404) + fallback key before registry reload
    let mut p_unreg = mqtt_connect(h.mqtt_addr, "P1CCDDEE").await;
    mqtt_publish_qos1(
        &mut p_unreg,
        10,
        "P1M5/P1CCDDEE/lan/discovered",
        br#"{"status":"ok","devices":[]}"#,
    )
    .await;
    // Now reload registry with P1M5_aabbccccddee; lookup via ow_aabbccccddee & P1CCDDEE still hits fallback cache
    h.auth.update_registry(vec![
        DeviceEntry::salt("P1M5_112233aabbcc"),
        DeviceEntry::salt("P1M5_aabbccccddee"),
    ]);
    for alias in ["P1CCDDEE", "ow_aabbccccddee"] {
        let resp = h
            .http
            .get(format!("{}/admin/lan-discovered/{alias}", h.api_url))
            .bearer_auth(TEST_READ_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "empty-scan fallback alias={alias}");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["devices"], serde_json::json!([]));
    }
}

#[tokio::test]
async fn ac9_e2e_downlink_3584b_set_lan_devices_and_split_tcp_varint_uplink() {
    let h = start_lan_harness(TEST_ADMIN_TOKEN, TEST_READ_TOKEN).await;
    h.auth.update_registry(vec![
        DeviceEntry::salt("P1AABBCC"),
        DeviceEntry::salt("P1M5_112233aabbcc"),
    ]);

    let mut p1 = mqtt_connect(h.mqtt_addr, "P1AABBCC").await;

    // 1. Downlink commands: lan_scan, get_lan_devices, clear_lan_devices, and ~3500 B set_lan_devices (4 devs x 16 regs)
    let mut devices = Vec::new();
    for d in 0..4 {
        let mut regs = Vec::new();
        for r in 0..16 {
            regs.push(serde_json::json!([
                3,
                30775 + r * 2,
                2,
                "s32",
                0.01,
                format!("reg_metric_{r:02}")
            ]));
        }
        devices.push(serde_json::json!({
            "sub_id": format!("sma_dev_{d:02}"),
            "adapter": "sma_modbus_tcp",
            "ip": format!("192.168.1.{}", 40 + d),
            "port": 502,
            "unit_id": 3,
            "interval_s": 5,
            "serial": format!("300123456{d}"),
            "regs": regs
        }));
    }
    let set_lan_cmd = serde_json::json!({
        "cmd": "set_lan_devices",
        "devices": devices
    });
    let serialized_len = serde_json::to_vec(&set_lan_cmd).unwrap().len();
    assert!(
        (2000..=3584).contains(&serialized_len),
        "expected realistic multi-KB set_lan_devices payload, got {serialized_len} B"
    );

    let mut rbuf = BytesMut::with_capacity(4096);
    for cmd_payload in [
        serde_json::json!({"cmd": "lan_scan", "req_id": "scan_1", "deep": false}),
        serde_json::json!({"cmd": "get_lan_devices"}),
        serde_json::json!({"cmd": "clear_lan_devices"}),
        set_lan_cmd.clone(),
    ] {
        let resp = h
            .http
            .post(format!("{}/command/P1AABBCC", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "qos": 1, "payload": cmd_payload }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);

        match read_next_packet(&mut p1, &mut rbuf).await {
            Packet::Publish(p) => {
                assert_eq!(p.topic, "P1M5/P1AABBCC/cmd");
                let decoded: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
                assert_eq!(decoded, cmd_payload);
            }
            other => panic!("expected Publish, got {other:?}"),
        }
    }

    // 2. Uplink multi-KB packet split across TCP writes right inside the 2-byte Remaining Length header!
    let mut disc_devs = Vec::new();
    for i in 1..=15 {
        disc_devs.push(serde_json::json!({
            "ip": format!("192.168.1.{}", 50 + i),
            "port": 502,
            "proto": "sma",
            "unit_id": 3,
            "modbus": true,
            "model_id": 9319,
            "serial": format!("30012345{i:02}"),
            "sunspec": true
        }));
    }
    let big_disc = serde_json::to_vec(&serde_json::json!({
        "status": "ok",
        "req_id": "split_tcp_test",
        "subnet": "192.168.1.0/24",
        "devices": disc_devs
    }))
    .unwrap();
    assert!(big_disc.len() > 1000);

    let mut raw_pkt = BytesMut::new();
    Packet::Publish(Publish {
        dup: false,
        qos: 1,
        retain: false,
        topic: "P1M5/P1AABBCC/lan/discovered".into(),
        packet_id: Some(77),
        payload: Bytes::from(big_disc),
    })
    .encode(&mut raw_pkt);
    assert_ne!(raw_pkt[1] & 0x80, 0, "must use 2-byte Remaining Length");

    // Write first 2 bytes (fixed header + 1st byte of 2-byte Remaining Length), pause, then send rest
    p1.write_all(&raw_pkt[..2]).await.unwrap();
    p1.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    p1.write_all(&raw_pkt[2..]).await.unwrap();
    p1.flush().await.unwrap();

    // Server MUST decode cleanly without disconnecting and send PUBACK(77)
    match read_next_packet(&mut p1, &mut rbuf).await {
        Packet::PubAck(id) => assert_eq!(id, 77),
        other => panic!("expected PubAck(77), got {other:?}"),
    }

    // Verify cached discovery snapshot is served intact
    let disc_resp: serde_json::Value = h
        .http
        .get(format!("{}/admin/lan-discovered/P1AABBCC", h.api_url))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(disc_resp["req_id"], "split_tcp_test");
    assert_eq!(disc_resp["devices"].as_array().unwrap().len(), 15);
}

#[tokio::test]
async fn phase2a_e2e_http_telemetry_discovery_8_devices_and_upsert_delete_downlinks() {
    let mut h = start_lan_harness(TEST_ADMIN_TOKEN, TEST_READ_TOKEN).await;
    h.auth.update_registry(vec![
        DeviceEntry::salt("P1850D1C"),
        DeviceEntry::salt("P1M5_d4d4da850d1c"),
    ]);

    let mut p1 = mqtt_connect(h.mqtt_addr, "P1850D1C").await;

    // 1. Tesla WC3 mixed bool/float/int telemetry + SolisEco boiler telemetry + HTTP offline pulses
    mqtt_publish_qos1(
        &mut p1,
        1,
        "P1M5/P1850D1C/lan/twc3_PGT12345678901/telemetry",
        br#"{"ts":1001,"sub_id":"twc3_PGT12345678901","adapter":"tesla_wc3_http","ip":"10.13.20.30","online":true,"contactor_closed":true,"vehicle_connected":true,"session_s":3600,"grid_v":234.5,"grid_hz":50.01,"vehicle_current_a":16.0,"session_wh":11040,"evse_state":11,"total_wh":1254300}"#,
    )
    .await;
    let r_twc = recv_reading(&mut h.influx_rx).await;
    assert_eq!(r_twc.ow_id, "dev_twc3_PGT12345678901");
    assert!(r_twc
        .tags
        .contains(&("adapter".to_string(), "tesla_wc3_http".to_string())));
    let lp_twc = r_twc.to_line_protocol("p1_dongles");
    assert!(lp_twc.contains("contactor_closed=true"));
    assert!(lp_twc.contains("grid_v=234.5"));
    assert!(lp_twc.contains("total_wh=1254300"));

    mqtt_publish_qos1(
        &mut p1,
        2,
        "P1M5/P1850D1C/lan/soliseco_6CC84019B7A8/telemetry",
        br#"{"ts":1002,"sub_id":"soliseco_6CC84019B7A8","adapter":"soliseco_boiler_http","ip":"10.13.20.109","online":true,"power_w":1450,"temp_c":54.2,"state":"HEATING","boost":"DISABLED"}"#,
    )
    .await;
    let r_sol = recv_reading(&mut h.influx_rx).await;
    assert_eq!(r_sol.ow_id, "dev_soliseco_6CC84019B7A8");
    assert!(r_sol
        .tags
        .contains(&("adapter".to_string(), "soliseco_boiler_http".to_string())));
    let lp_sol = r_sol.to_line_protocol("p1_dongles");
    assert!(lp_sol.contains("power_w=1450"));
    assert!(lp_sol.contains("state=\"HEATING\""));

    for (idx, err_code) in [(3u16, "http_redirect"), (4u16, "http_too_large")] {
        let p = format!(
            r#"{{"ts":1003,"sub_id":"twc3_PGT12345678901","adapter":"tesla_wc3_http","ip":"10.13.20.30","online":false,"err":"{err_code}"}}"#
        );
        mqtt_publish_qos1(
            &mut p1,
            idx,
            "P1M5/P1850D1C/lan/twc3_PGT12345678901/telemetry",
            p.as_bytes(),
        )
        .await;
        let r_err = recv_reading(&mut h.influx_rx).await;
        let lp_err = r_err.to_line_protocol("p1_dongles");
        assert!(lp_err.contains("online=false"));
        assert!(lp_err.contains(&format!("err=\"{err_code}\"")));
    }

    // 2. Tesla WC3 + SolisEco + Fronius discovery cached and served via GET /admin/lan-discovered
    let disc = serde_json::json!({
        "status": "ok",
        "req_id": "phase2a_disc",
        "deep": true,
        "duration_ms": 18500,
        "subnet": "10.13.20.0/24",
        "truncated": false,
        "ts": 1005,
        "devices": [
            {
                "ip": "10.13.20.30",
                "port": 80,
                "proto": "tesla_wc3",
                "http": true,
                "serial": "PGT12345678901",
                "part_number": "1529455-02-D",
                "fw_version": "24.36.0+g529f6d73377a"
            },
            {
                "ip": "10.13.20.109",
                "port": 80,
                "proto": "soliseco",
                "http": true,
                "model_name": "1P_Intraheat",
                "serial": "6CC84019B7A8",
                "fw_version": "v5.1.0-rc1-201"
            },
            {
                "ip": "10.13.20.40",
                "port": 80,
                "proto": "fronius",
                "http": true,
                "api_version": 1,
                "fw_version": "1.5-18"
            }
        ]
    });
    mqtt_publish_qos1(
        &mut p1,
        5,
        "P1M5/P1850D1C/lan/discovered",
        &serde_json::to_vec(&disc).unwrap(),
    )
    .await;

    let disc_resp: serde_json::Value = h
        .http
        .get(format!("{}/admin/lan-discovered/P1850D1C", h.api_url))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(disc_resp["devices"].as_array().unwrap().len(), 3);
    assert_eq!(disc_resp["devices"][0]["proto"], "tesla_wc3");
    assert_eq!(disc_resp["devices"][0]["part_number"], "1529455-02-D");
    assert_eq!(disc_resp["devices"][1]["proto"], "soliseco");
    assert_eq!(disc_resp["devices"][1]["model_name"], "1P_Intraheat");
    assert_eq!(disc_resp["devices"][1]["fw_version"], "v5.1.0-rc1-201");
    assert_eq!(disc_resp["devices"][2]["proto"], "fronius");
    assert_eq!(disc_resp["devices"][2]["api_version"], 1);

    // 3. 8-device upserted & deleted config snapshots served via GET /admin/lan-config
    let mut cfg_devs = Vec::new();
    for i in 0..8 {
        cfg_devs.push(serde_json::json!({
            "sub_id": format!("http_dev_{i:02}"),
            "proto": "http_json",
            "adapter": "tesla_wc3_http",
            "ip": format!("10.13.20.{}", 30 + i),
            "port": 80,
            "interval_s": 15,
            "endpoint_count": 1,
            "field_count": 1,
            "endpoints": ["/api/1/vitals"],
            "fields": [[0, "grid_v", "num", 1, "grid_v"]]
        }));
    }
    let cfg_upserted = serde_json::json!({
        "status": "ok",
        "event": "upserted",
        "count": 8,
        "devices": cfg_devs
    });
    mqtt_publish_qos1(
        &mut p1,
        6,
        "P1M5/P1850D1C/lan/config",
        &serde_json::to_vec(&cfg_upserted).unwrap(),
    )
    .await;

    let cfg_resp: serde_json::Value = h
        .http
        .get(format!("{}/admin/lan-config/P1850D1C", h.api_url))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg_resp["event"], "upserted");
    assert_eq!(cfg_resp["count"], 8);
    assert_eq!(cfg_resp["devices"].as_array().unwrap().len(), 8);
    assert_eq!(cfg_resp["devices"][0]["proto"], "http_json");
    assert_eq!(cfg_resp["devices"][0]["endpoints"][0], "/api/1/vitals");

    let cfg_deleted = serde_json::json!({
        "status": "ok",
        "event": "deleted",
        "count": 7,
        "devices": &cfg_devs[1..]
    });
    mqtt_publish_qos1(
        &mut p1,
        7,
        "P1M5/P1850D1C/lan/config",
        &serde_json::to_vec(&cfg_deleted).unwrap(),
    )
    .await;
    let cfg_del_resp: serde_json::Value = h
        .http
        .get(format!("{}/admin/lan-config/P1850D1C", h.api_url))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg_del_resp["event"], "deleted");
    assert_eq!(cfg_del_resp["count"], 7);

    // 4. upsert_lan_device & delete_lan_device downlinks via POST /command/:device_id
    let mut rbuf = BytesMut::with_capacity(4096);
    for cmd_payload in [
        serde_json::json!({
            "cmd": "upsert_lan_device",
            "device": {
                "sub_id": "twc3_PGT12345678901",
                "proto": "http_json",
                "adapter": "tesla_wc3_http",
                "ip": "10.13.20.30",
                "port": 80,
                "interval_s": 15,
                "endpoints": ["/api/1/vitals"],
                "fields": [[0, "grid_v", "num", 1, "grid_v"]]
            }
        }),
        serde_json::json!({
            "cmd": "delete_lan_device",
            "sub_id": "twc3_PGT12345678901"
        }),
    ] {
        let resp = h
            .http
            .post(format!("{}/command/P1850D1C", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "qos": 1, "payload": cmd_payload }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        match read_next_packet(&mut p1, &mut rbuf).await {
            Packet::Publish(p) => {
                assert_eq!(p.topic, "P1M5/P1850D1C/cmd");
                let decoded: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
                assert_eq!(decoded, cmd_payload);
            }
            other => panic!("expected Publish, got {other:?}"),
        }
    }
}
