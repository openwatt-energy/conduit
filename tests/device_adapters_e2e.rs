use base64::Engine;
use bytes::{Bytes, BytesMut};
use conduitd::api::{self, AppState};
use conduitd::auth::registry::DeviceEntry;
use conduitd::auth::CompositeAuth;
use conduitd::config::{InfluxConfig, LimitsConfig, RegistryConfig};
use conduitd::influx::writer::InfluxWriter;
use conduitd::mqtt::protocol::{ConnAckCode, Connect, Packet, Publish, Subscribe};
use conduitd::mqtt::server::{serve_tcp_listener, ServerStats};
use conduitd::parser::{FieldValue, ParsedReading};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::time::{timeout, Duration};

const TEST_SALT: &str = "test-openwatt-salt";
const TEST_ADMIN_TOKEN: &str = "test-admin-secret-token";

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

struct DeviceHarness {
    mqtt_addr: SocketAddr,
    api_url: String,
    auth: Arc<CompositeAuth>,
    stats: ServerStats,
    influx_rx: mpsc::Receiver<ParsedReading>,
    http: reqwest::Client,
}

async fn start_harness_with_registry(registry_url: String) -> DeviceHarness {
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

    let (influx_tx, influx_rx) = mpsc::channel(128);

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
            url: registry_url,
            api_key: "test-registry-key".into(),
            reload_interval_secs: None,
        },
        admin_token: TEST_ADMIN_TOKEN.to_string(),
        read_token: String::new(),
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

    DeviceHarness {
        mqtt_addr,
        api_url: format!("http://{api_addr}"),
        auth,
        stats,
        influx_rx,
        http: reqwest::Client::new(),
    }
}

async fn start_harness() -> DeviceHarness {
    start_harness_with_registry(String::new()).await
}

async fn mqtt_connect_expect(
    addr: SocketAddr,
    client_id: &str,
    username: &str,
    password: &[u8],
    expected_code: ConnAckCode,
) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let connect = Packet::Connect(Connect {
        client_id: client_id.to_string(),
        clean_session: true,
        keep_alive: 60,
        username: Some(username.to_string()),
        password: Some(password.to_vec()),
        will: None,
    });
    let mut buf = BytesMut::new();
    connect.encode(&mut buf);
    stream.write_all(&buf).await.unwrap();

    let mut read_buf = BytesMut::with_capacity(256);
    let pkt = read_next_packet(&mut stream, &mut read_buf).await;
    match pkt {
        Packet::ConnAck(ack) => assert_eq!(ack.return_code, expected_code),
        other => panic!("expected ConnAck, got {other:?}"),
    }
    stream
}

async fn mqtt_connect(
    addr: SocketAddr,
    client_id: &str,
    username: &str,
    password: &[u8],
) -> TcpStream {
    mqtt_connect_expect(addr, client_id, username, password, ConnAckCode::Accepted).await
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

async fn mqtt_subscribe(
    stream: &mut TcpStream,
    packet_id: u16,
    topics: Vec<(&str, u8)>,
) -> Vec<u8> {
    let mut buf = BytesMut::new();
    Packet::Subscribe(Subscribe {
        packet_id,
        topics: topics
            .into_iter()
            .map(|(t, q)| (t.to_string(), q))
            .collect(),
    })
    .encode(&mut buf);
    stream.write_all(&buf).await.unwrap();

    let mut rbuf = BytesMut::with_capacity(256);
    match read_next_packet(stream, &mut rbuf).await {
        Packet::SubAck(ack) => {
            assert_eq!(ack.packet_id, packet_id);
            ack.return_codes
        }
        other => panic!("expected SubAck, got {other:?}"),
    }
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
async fn e2e_shelly_smart_plug_full_pm_telemetry_and_rpc_downlink() {
    let mut h = start_harness().await;
    let token = b"plug-secret-token-01";
    h.auth.update_registry(vec![DeviceEntry::token_v1(
        "dev_plug01",
        sha256_hex(token),
        Some("shelly_gen2_mqtt".into()),
    )]);

    // Simulate real Shelly Plus Plug S using factory client_id + username `dev_plug01`
    let mut plug = mqtt_connect(
        h.mqtt_addr,
        "shellyplusplugs-aabbccddeeff",
        "dev_plug01",
        token,
    )
    .await;

    let codes = mqtt_subscribe(&mut plug, 1, vec![("DEV/plug01/rpc", 1)]).await;
    assert_eq!(codes, vec![0x01]);

    // Benign Shelly non-switch subtopics MUST be silently ignored (zero parse_errors)
    mqtt_publish_qos1(&mut plug, 10, "DEV/plug01/online", b"true").await;
    mqtt_publish_qos1(
        &mut plug,
        11,
        "DEV/plug01/status/sys",
        br#"{"uptime": 3600, "mac": "AABBCCDDEEFF"}"#,
    )
    .await;
    mqtt_publish_qos1(
        &mut plug,
        12,
        "DEV/plug01/events/rpc",
        br#"{"method":"NotifyStatus","params":{}}"#,
    )
    .await;
    mqtt_publish_qos1(
        &mut plug,
        13,
        "DEV/plug01/ow/rpc",
        br#"{"id":1,"result":{"was_on":false}}"#,
    )
    .await;

    // Publish full PM switch:0 telemetry
    let pm_payload = br#"{
        "id": 0,
        "source": "HTTP",
        "output": true,
        "apower": 1480.5,
        "voltage": 232.1,
        "current": 6.38,
        "aenergy": {"total": 9876.5},
        "temperature": {"tC": 39.4, "tF": 102.9}
    }"#;
    mqtt_publish_qos1(&mut plug, 14, "DEV/plug01/status/switch:0", pm_payload).await;

    let reading = recv_reading(&mut h.influx_rx).await;
    assert_eq!(reading.measurement.as_deref(), Some("device_telemetry"));
    assert_eq!(reading.ow_id, "dev_plug01");
    assert_eq!(
        reading.tags,
        vec![
            ("adapter".to_string(), "shelly_gen2_mqtt".to_string()),
            ("channel".to_string(), "0".to_string()),
        ]
    );

    let fields: HashMap<&str, &FieldValue> = reading
        .fields
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    assert_eq!(fields.get("state_on"), Some(&&FieldValue::Boolean(true)));
    assert_eq!(fields.get("power_w"), Some(&&FieldValue::Float(1480.5)));
    assert_eq!(fields.get("energy_wh"), Some(&&FieldValue::Float(9876.5)));
    assert_eq!(fields.get("voltage_v"), Some(&&FieldValue::Float(232.1)));
    assert_eq!(fields.get("current_a"), Some(&&FieldValue::Float(6.38)));
    assert_eq!(fields.get("temp_c"), Some(&&FieldValue::Float(39.4)));

    let lp = reading.to_line_protocol("p1_dongles");
    assert!(lp.starts_with("device_telemetry,ow_id=dev_plug01,adapter=shelly_gen2_mqtt,channel=0 "));
    assert_eq!(h.stats.parse_errors.load(Ordering::Relaxed), 0);

    // Adapter-aware downlink: default topic for shelly_gen2_mqtt is DEV/plug01/rpc
    let rpc = serde_json::json!({
        "id": 42,
        "src": "DEV/plug01/ow",
        "method": "Switch.Set",
        "params": { "id": 0, "on": false }
    });
    let resp = h
        .http
        .post(format!("{}/command/dev_plug01", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "qos": 1, "payload": rpc }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "delivered");
    assert_eq!(body["resolved_device_id"], "dev_plug01");
    assert_eq!(body["topic"], "DEV/plug01/rpc");
    assert_eq!(body["qos"], 1);

    let mut rbuf = BytesMut::with_capacity(512);
    match read_next_packet(&mut plug, &mut rbuf).await {
        Packet::Publish(p) => {
            assert_eq!(p.topic, "DEV/plug01/rpc");
            assert_eq!(p.qos, 1);
            assert!(p.packet_id.is_some());
            let decoded: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
            assert_eq!(decoded, rpc);
        }
        other => panic!("expected Publish on DEV/plug01/rpc, got {other:?}"),
    }
}

#[tokio::test]
async fn e2e_shelly_non_pm_simple_relay_zero_parse_errors() {
    let mut h = start_harness().await;
    let token = b"relay-secret-token-01";
    h.auth.update_registry(vec![DeviceEntry::token_v1(
        "dev_relay01",
        sha256_hex(token),
        Some("shelly_gen2_mqtt".into()),
    )]);

    let mut relay = mqtt_connect(h.mqtt_addr, "shelly1g3-112233445566", "dev_relay01", token).await;

    // 1. Minimal output-only payload (no apower/voltage/current/aenergy/temperature)
    mqtt_publish_qos1(
        &mut relay,
        1,
        "DEV/relay01/status/switch:0",
        br#"{"id":0,"source":"switch","output":false}"#,
    )
    .await;

    let r1 = recv_reading(&mut h.influx_rx).await;
    assert_eq!(r1.measurement.as_deref(), Some("device_telemetry"));
    assert_eq!(r1.ow_id, "dev_relay01");
    assert_eq!(
        r1.fields,
        vec![("state_on".to_string(), FieldValue::Boolean(false))]
    );

    // 2. Output + optional temperature.tC
    mqtt_publish_qos1(
        &mut relay,
        2,
        "DEV/relay01/status/switch:0",
        br#"{"id":0,"output":true,"temperature":{"tC":33.5,"tF":92.3}}"#,
    )
    .await;

    let r2 = recv_reading(&mut h.influx_rx).await;
    assert_eq!(
        r2.fields,
        vec![
            ("state_on".to_string(), FieldValue::Boolean(true)),
            ("temp_c".to_string(), FieldValue::Float(33.5)),
        ]
    );

    // 3. Output + null temperature.tC (sensor unavailable)
    mqtt_publish_qos1(
        &mut relay,
        3,
        "DEV/relay01/status/switch:0",
        br#"{"id":0,"output":true,"temperature":{"tC":null,"tF":null}}"#,
    )
    .await;

    let r3 = recv_reading(&mut h.influx_rx).await;
    assert_eq!(
        r3.fields,
        vec![("state_on".to_string(), FieldValue::Boolean(true))]
    );
    assert_eq!(h.stats.parse_errors.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn e2e_shelly_pro_4pm_multichannel_telemetry_and_independent_commands() {
    let mut h = start_harness().await;
    let token = b"pro4pm-secret-token-01";
    h.auth.update_registry(vec![DeviceEntry::token_v1(
        "dev_pro4pm01",
        sha256_hex(token),
        Some("shelly_gen2_mqtt".into()),
    )]);

    // Single MQTT connection serving all 4 channels (switch:0..3)
    let mut pro4pm = mqtt_connect(
        h.mqtt_addr,
        "shellypro4pm-deadbeef0001",
        "dev_pro4pm01",
        token,
    )
    .await;
    let codes = mqtt_subscribe(&mut pro4pm, 1, vec![("DEV/pro4pm01/rpc", 0)]).await;
    assert_eq!(codes, vec![0x00]);

    // Publish independent telemetry on switch:0..3
    for ch in 0u8..4 {
        let topic = format!("DEV/pro4pm01/status/switch:{ch}");
        let power = (ch as f64 + 1.0) * 500.0;
        let on = ch % 2 == 0;
        let payload = serde_json::json!({
            "id": ch,
            "output": on,
            "apower": power,
            "voltage": 230.0 + ch as f64,
            "current": power / 230.0,
            "aenergy": { "total": 1000.0 * (ch as f64 + 1.0) },
            "temperature": { "tC": 40.0 + ch as f64 }
        });
        mqtt_publish_qos1(
            &mut pro4pm,
            10 + ch as u16,
            &topic,
            &serde_json::to_vec(&payload).unwrap(),
        )
        .await;

        let reading = recv_reading(&mut h.influx_rx).await;
        assert_eq!(reading.measurement.as_deref(), Some("device_telemetry"));
        assert_eq!(reading.ow_id, "dev_pro4pm01");
        assert_eq!(
            reading.tags,
            vec![
                ("adapter".to_string(), "shelly_gen2_mqtt".to_string()),
                ("channel".to_string(), ch.to_string()),
            ]
        );
        let lp = reading.to_line_protocol("p1_dongles");
        assert!(
            lp.starts_with(&format!(
                "device_telemetry,ow_id=dev_pro4pm01,adapter=shelly_gen2_mqtt,channel={ch} "
            )),
            "unexpected LP: {lp}"
        );
        let fields: HashMap<&str, &FieldValue> = reading
            .fields
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        assert_eq!(fields.get("state_on"), Some(&&FieldValue::Boolean(on)));
        assert_eq!(fields.get("power_w"), Some(&&FieldValue::Float(power)));
    }
    assert_eq!(h.stats.parse_errors.load(Ordering::Relaxed), 0);

    // Out-of-range channel (switch:16) rejected without disconnecting the Pro 4PM
    mqtt_publish_qos1(
        &mut pro4pm,
        50,
        "DEV/pro4pm01/status/switch:16",
        br#"{"output":true}"#,
    )
    .await;
    assert_eq!(h.stats.parse_errors.load(Ordering::Relaxed), 1);
    assert!(h.influx_rx.try_recv().is_err());

    // Independent Switch.Set commands targeting channels 0..3 over the same connection
    let mut rbuf = BytesMut::with_capacity(512);
    for ch in 0u8..4 {
        let target_on = ch % 2 == 1;
        let rpc = serde_json::json!({
            "id": 100 + ch,
            "src": "DEV/pro4pm01/ow",
            "method": "Switch.Set",
            "params": { "id": ch, "on": target_on }
        });
        let resp = h
            .http
            .post(format!("{}/command/dev_pro4pm01", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": rpc }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["topic"], "DEV/pro4pm01/rpc");

        match read_next_packet(&mut pro4pm, &mut rbuf).await {
            Packet::Publish(p) => {
                assert_eq!(p.topic, "DEV/pro4pm01/rpc");
                let decoded: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
                assert_eq!(decoded["method"], "Switch.Set");
                assert_eq!(decoded["params"]["id"], ch);
                assert_eq!(decoded["params"]["on"], target_on);
            }
            other => panic!("expected Publish for channel {ch}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn e2e_cross_device_acl_denial_and_token_v1_auth_rejection() {
    let mut h = start_harness().await;
    let tok_a = b"secret-token-for-device-a";
    let tok_b = b"secret-token-for-device-b";
    let tok_ab = b"secret-token-for-device-ab";

    h.auth.update_registry(vec![
        DeviceEntry::token_v1("dev_a", sha256_hex(tok_a), Some("shelly_gen2_mqtt".into())),
        DeviceEntry::token_v1("dev_b", sha256_hex(tok_b), Some("shelly_gen2_mqtt".into())),
        DeviceEntry::token_v1(
            "dev_ab",
            sha256_hex(tok_ab),
            Some("shelly_gen2_mqtt".into()),
        ),
    ]);

    // 1. Invalid / empty / unknown token_v1 credentials rejected at CONNECT
    let _ = mqtt_connect_expect(
        h.mqtt_addr,
        "dev_a",
        "dev_a",
        b"wrong-secret-token",
        ConnAckCode::BadUsernameOrPassword,
    )
    .await;
    let _ = mqtt_connect_expect(
        h.mqtt_addr,
        "dev_a",
        "dev_a",
        b"",
        ConnAckCode::BadUsernameOrPassword,
    )
    .await;
    let _ = mqtt_connect_expect(
        h.mqtt_addr,
        "dev_unregistered",
        "dev_unregistered",
        tok_a,
        ConnAckCode::BadUsernameOrPassword,
    )
    .await;

    // 2. Connect dev_a and dev_b legitimately
    let mut client_a = mqtt_connect(h.mqtt_addr, "dev_a", "dev_a", tok_a).await;
    let _client_b = mqtt_connect(h.mqtt_addr, "dev_b", "dev_b", tok_b).await;

    // 3. Cross-device & prefix-boundary SUBSCRIBE attempts denied (SUBACK 0x80)
    let sub_codes = mqtt_subscribe(
        &mut client_a,
        7,
        vec![
            ("DEV/a/rpc", 0),
            ("DEV/b/rpc", 0),
            ("DEV/ab/rpc", 0),
            ("DEV/a/../b/rpc", 0),
            ("DEV/+/rpc", 0),
            ("DEV/#", 0),
            ("P1M5/P1855EA8/cmd", 0),
        ],
    )
    .await;
    assert_eq!(sub_codes, vec![0x00, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80]);

    // 4. Cross-device PUBLISH attempts dropped silently (never reach InfluxDB)
    mqtt_publish_qos0(
        &mut client_a,
        "DEV/b/status/switch:0",
        br#"{"output":true,"apower":999}"#,
    )
    .await;
    mqtt_publish_qos0(
        &mut client_a,
        "DEV/ab/status/switch:0",
        br#"{"output":true,"apower":999}"#,
    )
    .await;
    mqtt_publish_qos0(
        &mut client_a,
        "DEV/a/../b/status/switch:0",
        br#"{"output":true,"apower":999}"#,
    )
    .await;

    // Follow with a valid publish from dev_a to synchronize processing
    mqtt_publish_qos1(
        &mut client_a,
        8,
        "DEV/a/status/switch:0",
        br#"{"output":false}"#,
    )
    .await;
    let reading = recv_reading(&mut h.influx_rx).await;
    assert_eq!(reading.ow_id, "dev_a");
    assert!(
        h.influx_rx.try_recv().is_err(),
        "denied cross-device publishes must never reach InfluxDB"
    );

    // 5. Cross-device HTTP command override denied with 403 Forbidden
    for forbidden_topic in ["DEV/b/rpc", "DEV/ab/rpc", "P1M5/P1855EA8/cmd"] {
        let resp = h
            .http
            .post(format!("{}/command/dev_a", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "topic": forbidden_topic,
                "payload": { "method": "Switch.Set", "params": { "id": 0, "on": true } }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            403,
            "cross-device command to {forbidden_topic} must be 403"
        );
    }

    // 6. GET /admin/clients must NEVER expose token_hash
    let clients_resp = h
        .http
        .get(format!("{}/admin/clients", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(clients_resp.status(), 200);
    let text = clients_resp.text().await.unwrap();
    assert!(!text.contains(&sha256_hex(tok_a)));
    assert!(!text.contains("token_hash"));
    assert!(text.contains("shelly_gen2_mqtt"));
}

#[tokio::test]
async fn e2e_generic_device_default_cmd_explicit_override_and_registry_reload() {
    // Mock backend `/api/devices/authorized` endpoint returning mixed P1M5 + token_v1 devices
    let tok_gen = b"generic-device-secret-token";
    let tok_shelly = b"shelly-reloaded-secret-token";
    let registry_payload = serde_json::json!({
        "devices": [
            {
                "dongle": "P1855EA8",
                "auth": "openwatt_salt_v1"
            },
            {
                "dongle": "dev_gen01",
                "auth": "token_v1",
                "token_hash": sha256_hex(tok_gen)
            },
            {
                "dongle": "dev_offline01",
                "auth": "token_v1",
                "token_hash": sha256_hex(tok_shelly),
                "adapter": "shelly_gen2_mqtt"
            }
        ]
    });

    let mock_reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_reg_addr = mock_reg_listener.local_addr().unwrap();
    let payload_clone = registry_payload.clone();
    let reg_app = axum::Router::new().route(
        "/api/devices/authorized",
        axum::routing::get(move || {
            let p = payload_clone.clone();
            async move { axum::Json(p) }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(mock_reg_listener, reg_app).await;
    });

    let h =
        start_harness_with_registry(format!("http://{mock_reg_addr}/api/devices/authorized")).await;

    // Trigger POST /admin/reload to load token_v1 entries via HTTP registry sync
    let reload_resp = h
        .http
        .post(format!("{}/admin/reload", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(reload_resp.status(), 200);
    let reload_body: serde_json::Value = reload_resp.json().await.unwrap();
    assert_eq!(reload_body["entries_loaded"], 3);

    // Offline registered dev_offline01 -> 409 Conflict; unknown dev_ghost -> 404 Not Found
    let resp_offline = h
        .http
        .post(format!("{}/command/dev_offline01", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "ping" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_offline.status(), 409);

    let resp_unknown = h
        .http
        .post(format!("{}/command/dev_ghost", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "ping" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_unknown.status(), 404);

    // Connect generic device (no adapter -> default DEV/gen01/cmd)
    let mut gen = mqtt_connect(h.mqtt_addr, "dev_gen01", "dev_gen01", tok_gen).await;
    let mut rbuf = BytesMut::with_capacity(256);

    let resp_default = h
        .http
        .post(format!("{}/command/dev_gen01", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "action": "on" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_default.status(), 200);
    let body: serde_json::Value = resp_default.json().await.unwrap();
    assert_eq!(body["topic"], "DEV/gen01/cmd");
    match read_next_packet(&mut gen, &mut rbuf).await {
        Packet::Publish(p) => assert_eq!(p.topic, "DEV/gen01/cmd"),
        other => panic!("expected Publish on DEV/gen01/cmd, got {other:?}"),
    }

    // Explicit topic override within DEV/gen01/* namespace
    let resp_override = h
        .http
        .post(format!("{}/command/dev_gen01", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "topic": "DEV/gen01/custom/set",
            "payload": { "power": "on" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_override.status(), 200);
    let body: serde_json::Value = resp_override.json().await.unwrap();
    assert_eq!(body["topic"], "DEV/gen01/custom/set");
    match read_next_packet(&mut gen, &mut rbuf).await {
        Packet::Publish(p) => assert_eq!(p.topic, "DEV/gen01/custom/set"),
        other => panic!("expected Publish on DEV/gen01/custom/set, got {other:?}"),
    }
}

#[tokio::test]
async fn e2e_influx_writer_writes_device_telemetry_and_p1_dongles_without_regression() {
    // Capture raw InfluxDB line-protocol batches posted to /api/v2/write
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
        batch_size: 2,
        flush_interval_ms: 50,
        max_queue_points: 1000,
    });

    let auth = Arc::new(CompositeAuth::new(TEST_SALT.to_string()));
    let tok_plug = b"influx-plug-secret-01";
    auth.update_registry(vec![
        DeviceEntry::salt("P1855EA8"),
        DeviceEntry::salt("P1M5_d4d4da855ea8"),
        DeviceEntry::token_v1(
            "dev_plug99",
            sha256_hex(tok_plug),
            Some("shelly_gen2_mqtt".into()),
        ),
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
        tokio::spawn(async move {
            let _ = serve_tcp_listener(mqtt_listener, auth, influx_tx, command_subs, stats, limits)
                .await;
        });
    }

    // 1. P1M5 dongle publishes standard JSON telemetry
    let mut p1 = mqtt_connect(
        mqtt_addr,
        "P1855EA8",
        "P1855EA8",
        &compute_salt_password("P1855EA8"),
    )
    .await;
    mqtt_publish_qos1(
        &mut p1,
        1,
        "P1M5/P1855EA8/data/readings",
        br#"{"1-0:1.7.0":{"value":0.45,"unit":"kW"},"1-0:32.7.0":{"value":231.5,"unit":"V"}}"#,
    )
    .await;

    // 2. Shelly plug publishes switch:0 telemetry
    let mut plug = mqtt_connect(mqtt_addr, "dev_plug99", "dev_plug99", tok_plug).await;
    mqtt_publish_qos1(
        &mut plug,
        2,
        "DEV/plug99/status/switch:0",
        br#"{"output":true,"apower":750.0,"voltage":231.5}"#,
    )
    .await;

    // Wait for InfluxWriter batch flush
    timeout(Duration::from_secs(3), async {
        loop {
            if influx_writer.flushed_counter().load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("InfluxWriter did not flush both points in time");

    let all_lp = captured.lock().await.join("\n");
    let lines: Vec<&str> = all_lp.lines().filter(|l| !l.trim().is_empty()).collect();

    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("p1_dongles,ow_id=ow_d4d4da855ea8 ")
                && l.contains("w_delivered=450")),
        "expected p1_dongles line in: {all_lp}"
    );
    assert!(
        lines.iter().any(|l| l
            .starts_with("device_telemetry,ow_id=dev_plug99,adapter=shelly_gen2_mqtt,channel=0 ")
            && l.contains("state_on=true")
            && l.contains("power_w=750")
            && l.contains("voltage_v=231.5")),
        "expected device_telemetry line in: {all_lp}"
    );
}
