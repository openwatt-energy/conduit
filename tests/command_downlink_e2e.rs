use base64::Engine;
use bytes::{Bytes, BytesMut};
use conduitd::api::{self, AppState};
use conduitd::auth::registry::DeviceEntry;
use conduitd::auth::CompositeAuth;
use conduitd::config::{LimitsConfig, RegistryConfig};
use conduitd::mqtt::protocol::{ConnAckCode, Connect, Packet, Publish, Subscribe};
use conduitd::mqtt::server::{serve_tcp_listener, ServerStats};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tokio::time::{timeout, Duration};

const TEST_SALT: &str = "test-openwatt-salt";
const TEST_ADMIN_TOKEN: &str = "test-admin-secret-token";

fn compute_salt_password(device_id: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(format!("{TEST_SALT}{device_id}"));
    let hash = hasher.finalize();
    base64::engine::general_purpose::STANDARD
        .encode(&hash[..10])
        .into_bytes()
}

struct TestHarness {
    mqtt_addr: SocketAddr,
    api_url: String,
    auth: Arc<CompositeAuth>,
    command_subs: Arc<RwLock<HashMap<String, mpsc::UnboundedSender<Packet>>>>,
    http: reqwest::Client,
}

async fn start_harness_full(
    admin_token: &str,
    read_token: &str,
    registry_url: String,
    max_payload_bytes: usize,
) -> TestHarness {
    let auth = Arc::new(CompositeAuth::new(TEST_SALT.to_string()));
    let command_subs: Arc<RwLock<HashMap<String, mpsc::UnboundedSender<Packet>>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let stats = ServerStats::new();
    let limits = LimitsConfig {
        max_connections: 100,
        max_payload_bytes,
        max_topic_depth: 8,
        keep_alive_grace_secs: 30,
        connection_timeout_secs: 10,
    };

    let (influx_tx, mut influx_rx) = mpsc::channel(64);
    tokio::spawn(async move { while influx_rx.recv().await.is_some() {} });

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
        stats,
        influx_flushed: Arc::new(AtomicUsize::new(0)),
        influx_failed: Arc::new(AtomicUsize::new(0)),
        auth: auth.clone(),
        command_subs: command_subs.clone(),
        ocpp_sessions: conduitd::ocpp::commands::OcppSessionRegistry::empty(),
        registry_config: RegistryConfig {
            url: registry_url,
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

    TestHarness {
        mqtt_addr,
        api_url: format!("http://{api_addr}"),
        auth,
        command_subs,
        http: reqwest::Client::new(),
    }
}

async fn start_harness(admin_token: &str, max_payload_bytes: usize) -> TestHarness {
    start_harness_full(admin_token, "", String::new(), max_payload_bytes).await
}

async fn mqtt_connect(
    addr: SocketAddr,
    client_id: &str,
    username: &str,
    password: Vec<u8>,
) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let connect = Packet::Connect(Connect {
        client_id: client_id.to_string(),
        clean_session: true,
        keep_alive: 60,
        username: Some(username.to_string()),
        password: Some(password),
        will: None,
    });
    let mut buf = BytesMut::new();
    connect.encode(&mut buf);
    stream.write_all(&buf).await.unwrap();

    let mut read_buf = BytesMut::with_capacity(256);
    let pkt = read_next_packet(&mut stream, &mut read_buf).await;
    match pkt {
        Packet::ConnAck(ack) => assert_eq!(ack.return_code, ConnAckCode::Accepted),
        other => panic!("expected ConnAck, got {other:?}"),
    }
    stream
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

async fn read_raw_publish(stream: &mut TcpStream) -> Vec<u8> {
    timeout(Duration::from_secs(3), async {
        let mut buf = BytesMut::with_capacity(256);
        loop {
            let n = stream.read_buf(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF waiting for PUBLISH");
            let mut probe = buf.clone();
            if let Ok(Some(Packet::Publish(_))) = Packet::decode(&mut probe) {
                let consumed = buf.len() - probe.len();
                return buf[..consumed].to_vec();
            }
        }
    })
    .await
    .expect("timed out waiting for raw PUBLISH bytes")
}

#[tokio::test]
async fn ac1_ac5_ac12_e2e_p1_hex6_force_ota_qos0_wire_framing() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;
    h.auth.update_registry(vec![
        DeviceEntry::salt("P1855EA8"),
        DeviceEntry::salt("P1M5_d4d4da855ea8"),
    ]);

    let mut client = mqtt_connect(
        h.mqtt_addr,
        "P1855EA8",
        "P1855EA8",
        compute_salt_password("P1855EA8"),
    )
    .await;

    // Subscribe to P1M5/P1855EA8/cmd at QoS 0 (exact live firmware behavior)
    let mut sub_buf = BytesMut::new();
    Packet::Subscribe(Subscribe {
        packet_id: 1,
        topics: vec![("P1M5/P1855EA8/cmd".into(), 0)],
    })
    .encode(&mut sub_buf);
    client.write_all(&sub_buf).await.unwrap();

    let mut rbuf = BytesMut::with_capacity(256);
    match read_next_packet(&mut client, &mut rbuf).await {
        Packet::SubAck(ack) => {
            assert_eq!(ack.packet_id, 1);
            assert_eq!(ack.return_codes, vec![0x00]);
        }
        other => panic!("expected SubAck, got {other:?}"),
    }

    // Exact openwatt-backend/infra/conduit.py HTTP request
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "delivered");
    assert_eq!(body["device_id"], "P1855EA8");
    assert_eq!(body["resolved_device_id"], "P1855EA8");
    assert_eq!(body["topic"], "P1M5/P1855EA8/cmd");
    assert_eq!(body["qos"], 0);

    // Inspect exact wire bytes on the TCP socket (AC-5 + AC-12)
    let raw = read_raw_publish(&mut client).await;
    let topic = "P1M5/P1855EA8/cmd";
    let expected_payload = br#"{"cmd":"check_ota"}"#;
    assert_eq!(raw[0], 0x30, "PUBLISH fixed header must be QoS 0 (0x30)");
    assert_eq!(raw[1] as usize, 2 + topic.len() + expected_payload.len());
    assert_eq!(u16::from_be_bytes([raw[2], raw[3]]) as usize, topic.len());
    assert_eq!(&raw[4..4 + topic.len()], topic.as_bytes());
    assert_eq!(&raw[4 + topic.len()..], expected_payload);

    // Clean round-trip decode & JSON parse
    let mut decode_buf = BytesMut::from(&raw[..]);
    match Packet::decode(&mut decode_buf).unwrap().unwrap() {
        Packet::Publish(p) => {
            assert_eq!(p.qos, 0);
            assert_eq!(p.packet_id, None);
            assert_eq!(p.topic, topic);
            let parsed: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
            assert_eq!(parsed, serde_json::json!({"cmd": "check_ota"}));
        }
        other => panic!("expected Publish, got {other:?}"),
    }
}

#[tokio::test]
async fn ac2_legacy_p1m5_routing_and_p1_alias_resolution() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;
    h.auth
        .update_registry(vec![DeviceEntry::salt("P1M5_d4d4da855ea8")]);

    let mut client = mqtt_connect(
        h.mqtt_addr,
        "P1M5_d4d4da855ea8",
        "P1M5_d4d4da855ea8",
        compute_salt_password("P1M5_d4d4da855ea8"),
    )
    .await;

    // Direct call with P1M5_<MAC>
    let resp = h
        .http
        .post(format!("{}/command/P1M5_d4d4da855ea8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "reboot" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["resolved_device_id"], "P1M5_d4d4da855ea8");
    assert_eq!(body["topic"], "P1M5/d4d4da855ea8/cmd");

    let mut rbuf = BytesMut::with_capacity(256);
    match read_next_packet(&mut client, &mut rbuf).await {
        Packet::Publish(p) => assert_eq!(p.topic, "P1M5/d4d4da855ea8/cmd"),
        other => panic!("expected Publish, got {other:?}"),
    }

    // Calling with P1855EA8 resolves via registry suffix to connected legacy P1M5_d4d4da855ea8
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "nvs_dump" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["resolved_device_id"], "P1M5_d4d4da855ea8");
    assert_eq!(body["topic"], "P1M5/d4d4da855ea8/cmd");

    match read_next_packet(&mut client, &mut rbuf).await {
        Packet::Publish(p) => assert_eq!(p.topic, "P1M5/d4d4da855ea8/cmd"),
        other => panic!("expected Publish, got {other:?}"),
    }
}

#[tokio::test]
async fn edge_case_ambiguous_p1_suffix_collision_returns_409() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;
    h.auth.update_registry(vec![
        DeviceEntry::salt("P1M5_111111855ea8"),
        DeviceEntry::salt("P1M5_222222855ea8"),
    ]);

    let (tx1, _rx1) = mpsc::unbounded_channel();
    let (tx2, _rx2) = mpsc::unbounded_channel();
    {
        let mut subs = h.command_subs.write().await;
        subs.insert("P1M5_111111855ea8".into(), tx1);
        subs.insert("P1M5_222222855ea8".into(), tx2);
    }

    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "reboot" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "ambiguous device alias");
}

#[tokio::test]
async fn ac3_ow_mac_and_static_bepr_routing() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;
    h.auth
        .update_registry(vec![DeviceEntry::salt("ow_3030f9fd9234")]);

    // 1. PasswordAuth ow_<mac> client
    let (tx_ow, mut rx_ow) = mpsc::unbounded_channel();
    {
        let mut subs = h.command_subs.write().await;
        subs.insert("ow_3030f9fd9234".into(), tx_ow);
    }

    let resp = h
        .http
        .post(format!("{}/command/ow_3030f9fd9234", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "ping" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["topic"], "BEPR/3030f9fd9234/cmd");

    match rx_ow.recv().await.unwrap() {
        Packet::Publish(p) => assert_eq!(p.topic, "BEPR/3030f9fd9234/cmd"),
        other => panic!("expected Publish, got {other:?}"),
    }

    // 2. Static 1st-gen BEPR client (3030F9FD9234 in configs/be-devices.json)
    {
        let mut subs = h.command_subs.write().await;
        subs.remove("ow_3030f9fd9234");
    }
    let (tx_static, mut rx_static) = mpsc::unbounded_channel();
    {
        let mut subs = h.command_subs.write().await;
        subs.insert("3030F9FD9234".into(), tx_static);
    }

    // Direct static ID
    let resp = h
        .http
        .post(format!("{}/command/3030F9FD9234", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "reboot" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    match rx_static.recv().await.unwrap() {
        Packet::Publish(p) => assert_eq!(p.topic, "BEPR/3030f9fd9234/cmd"),
        other => panic!("expected Publish, got {other:?}"),
    }

    // Alias ow_3030f9fd9234 -> static 3030F9FD9234
    let resp = h
        .http
        .post(format!("{}/command/ow_3030f9fd9234", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "reboot" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["device_id"], "ow_3030f9fd9234");
    assert_eq!(body["resolved_device_id"], "3030F9FD9234");
    assert_eq!(body["topic"], "BEPR/3030f9fd9234/cmd");
    match rx_static.recv().await.unwrap() {
        Packet::Publish(p) => assert_eq!(p.topic, "BEPR/3030f9fd9234/cmd"),
        other => panic!("expected Publish, got {other:?}"),
    }
}

#[tokio::test]
async fn ac4_explicit_topic_override_and_acl_enforcement() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    {
        let mut subs = h.command_subs.write().await;
        subs.insert("P1855EA8".into(), tx);
    }

    // Allowed explicit topic
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "topic": "P1M5/P1855EA8/cmd",
            "payload": { "cmd": "reboot" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    match rx.recv().await.unwrap() {
        Packet::Publish(p) => assert_eq!(p.topic, "P1M5/P1855EA8/cmd"),
        other => panic!("expected Publish, got {other:?}"),
    }

    // Unowned explicit topic -> 403 Forbidden, nothing enqueued
    for forbidden_topic in ["P1M5/P1FFFFFF/cmd", "P1M5/P1855EA8X/cmd"] {
        let resp = h
            .http
            .post(format!("{}/command/P1855EA8", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "topic": forbidden_topic,
                "payload": { "cmd": "reboot" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "expected 403 for {forbidden_topic}");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "topic not allowed for device");
    }
    assert!(
        rx.try_recv().is_err(),
        "no packet should be enqueued on 403"
    );
}

#[tokio::test]
async fn ac6_qos1_wire_framing_and_qos2_rejection() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;
    h.auth.update_registry(vec![DeviceEntry::salt("P1855EA8")]);

    let mut client = mqtt_connect(
        h.mqtt_addr,
        "P1855EA8",
        "P1855EA8",
        compute_salt_password("P1855EA8"),
    )
    .await;

    // QoS 1 command
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "qos": 1,
            "payload": { "cmd": "reboot" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["qos"], 1);

    let raw = read_raw_publish(&mut client).await;
    let topic = "P1M5/P1855EA8/cmd";
    let expected_payload = br#"{"cmd":"reboot"}"#;
    assert_eq!(raw[0], 0x32, "PUBLISH fixed header must be QoS 1 (0x32)");
    let topic_end = 4 + topic.len();
    assert_eq!(&raw[4..topic_end], topic.as_bytes());
    let pkt_id = u16::from_be_bytes([raw[topic_end], raw[topic_end + 1]]);
    assert_ne!(pkt_id, 0, "QoS 1 packet_id must be non-zero");
    assert_eq!(&raw[topic_end + 2..], expected_payload);

    // Send PUBACK back to verify server handles Packet::PubAck cleanly
    let mut ack_buf = BytesMut::new();
    Packet::PubAck(pkt_id).encode(&mut ack_buf);
    client.write_all(&ack_buf).await.unwrap();

    // QoS 2 rejected with 400 Bad Request
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "qos": 2,
            "payload": { "cmd": "reboot" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "invalid qos: must be 0 or 1");
}

#[tokio::test]
async fn ac7_alias_lookup_and_topic_from_resolved_id() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    {
        let mut subs = h.command_subs.write().await;
        subs.insert("P1855EA8".into(), tx);
    }

    for alias in ["ow_d4d4da855ea8", "P1M5_d4d4da855ea8", "p1855ea8"] {
        let resp = h
            .http
            .post(format!("{}/command/{alias}", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "alias {alias} should resolve");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["device_id"], alias);
        assert_eq!(body["resolved_device_id"], "P1855EA8");
        assert_eq!(body["topic"], "P1M5/P1855EA8/cmd");

        match rx.recv().await.unwrap() {
            Packet::Publish(p) => assert_eq!(p.topic, "P1M5/P1855EA8/cmd"),
            other => panic!("expected Publish, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn ac8_reconnect_race_does_not_evict_new_session() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;
    h.auth.update_registry(vec![DeviceEntry::salt("P1855EA8")]);

    // Connection A connects
    let mut conn_a = mqtt_connect(
        h.mqtt_addr,
        "P1855EA8",
        "P1855EA8",
        compute_salt_password("P1855EA8"),
    )
    .await;

    // Connection B reconnects before A exits
    let mut conn_b = mqtt_connect(
        h.mqtt_addr,
        "P1855EA8",
        "P1855EA8",
        compute_salt_password("P1855EA8"),
    )
    .await;

    // Connection A now exits
    let mut disc = BytesMut::new();
    Packet::Disconnect.encode(&mut disc);
    let _ = conn_a.write_all(&disc).await;
    drop(conn_a);

    // Give server task for A time to run its cleanup block
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Command MUST still reach Connection B
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let mut rbuf = BytesMut::with_capacity(256);
    match read_next_packet(&mut conn_b, &mut rbuf).await {
        Packet::Publish(p) => {
            assert_eq!(p.topic, "P1M5/P1855EA8/cmd");
            assert_eq!(p.payload.as_ref(), br#"{"cmd":"check_ota"}"#);
        }
        other => panic!("expected Publish on conn B, got {other:?}"),
    }
}

#[tokio::test]
async fn ac9_offline_vs_unknown_status_codes() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;
    h.auth.update_registry(vec![
        DeviceEntry::salt("P1855EA8"),
        DeviceEntry::salt("P1M5_d4d4da855ea8"),
    ]);

    // Known registry device offline -> 409
    for id in ["P1855EA8", "ow_d4d4da855ea8", "P1M5_d4d4da855ea8"] {
        let resp = h
            .http
            .post(format!("{}/command/{id}", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409, "known offline {id} should be 409");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "device not connected");
    }

    // Known static device offline -> 409
    for id in ["3030F9FD9234", "ow_3030f9fd9234"] {
        let resp = h
            .http
            .post(format!("{}/command/{id}", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": { "cmd": "reboot" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409, "static offline {id} should be 409");
    }

    // Dropped receiver channel in command_subscribers -> 409
    let (tx, rx) = mpsc::unbounded_channel();
    drop(rx);
    {
        let mut subs = h.command_subs.write().await;
        subs.insert("P1AABBCC".into(), tx);
    }
    let resp = h
        .http
        .post(format!("{}/command/P1AABBCC", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);

    // Unknown device -> 404
    for id in ["P1000000", "unknown_dev", "ow_000000000000"] {
        let resp = h
            .http
            .post(format!("{}/command/{id}", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "unknown {id} should be 404");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "device not found");
    }
}

#[tokio::test]
async fn ac11_auth_and_input_injection_hardening() {
    // 1. Empty configured admin_token fails closed (401)
    let h_empty = start_harness("", 65536).await;
    let resp = h_empty
        .http
        .post(format!("{}/command/P1855EA8", h_empty.api_url))
        .header("Authorization", "Bearer ")
        .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // 2. Missing / wrong token -> 401
    let h = start_harness(TEST_ADMIN_TOKEN, 128).await;
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth("wrong-token")
        .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    let (tx, _rx) = mpsc::unbounded_channel();
    {
        let mut subs = h.command_subs.write().await;
        subs.insert("P1855EA8".into(), tx);
    }

    // 3. Invalid device_id (wildcards / slashes / control chars) -> 400
    for bad_id in ["P1855EA8%23", "P1855EA8%2B", "..%2Ffoo", "P1855EA8%0A"] {
        let resp = h
            .http
            .post(format!("{}/command/{bad_id}", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "bad device_id {bad_id} must return 400");
    }

    // 4. Invalid explicit topic -> 400
    for bad_topic in [
        "P1M5/+/cmd",
        "P1M5/#",
        "P1M5/P1855EA8\0/cmd",
        "P1M5/P1855EA8\n/cmd",
        "P1M5/../cmd",
        "/P1M5/P1855EA8/cmd",
        "a/b/c/d/e/f/g/h/i",
    ] {
        let resp = h
            .http
            .post(format!("{}/command/P1855EA8", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "topic": bad_topic,
                "payload": { "cmd": "check_ota" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "bad explicit topic {bad_topic:?} must return 400"
        );
    }

    // 5. Invalid JSON -> 400
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .header("Content-Type", "application/json")
        .body("{not-valid-json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // 6. Payload exceeding limits.max_payload_bytes (128 in this harness) -> 413
    let big_value = "x".repeat(200);
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "data": big_value } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "payload too large");
}

#[tokio::test]
async fn edge_case_multibyte_utf8_device_id_and_default_body_limit_413() {
    let h = start_harness(TEST_ADMIN_TOKEN, 65536).await;

    // 1. Multi-byte UTF-8 8-byte device_ids must never panic (return 404 cleanly)
    for utf8_id in ["€12345", "🔥1234", "aé12345"] {
        assert_eq!(utf8_id.len(), 8);
        let resp = h
            .http
            .post(format!("{}/command/{utf8_id}", h.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            404,
            "multi-byte UTF-8 device_id {utf8_id:?} must return 404 without panicking"
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "device not found");
    }

    // 2. HTTP body exceeding Axum's 2 MiB DefaultBodyLimit -> 413 (not 400)
    let huge_body = format!(r#"{{"payload":"{}"}}"#, "x".repeat(2 * 1024 * 1024 + 64));
    let resp = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .header("Content-Type", "application/json")
        .body(huge_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "payload too large");
}

async fn spawn_counting_mock_registry() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route(
        "/api/devices/authorized",
        axum::routing::get(move || {
            let hits = hits_clone.clone();
            async move {
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                axum::Json(serde_json::json!({
                    "devices": [{ "dongle": "P1855EA8", "auth": "openwatt_salt_v1" }]
                }))
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/api/devices/authorized"), hits)
}

#[tokio::test]
async fn issue197_e2e_split_read_vs_admin_token_enforcement() {
    const READ_TOKEN: &str = "test-read-only-secret-token";
    const OLD_ROTATED_TOKEN: &str = "old-revoked-leaked-token";

    let (reg_url, reload_hits) = spawn_counting_mock_registry().await;
    let h = start_harness_full(TEST_ADMIN_TOKEN, READ_TOKEN, reg_url, 65536).await;
    h.auth.update_registry(vec![DeviceEntry::salt("P1855EA8")]);

    let mut client = mqtt_connect(
        h.mqtt_addr,
        "P1855EA8",
        "P1855EA8",
        compute_salt_password("P1855EA8"),
    )
    .await;

    // AC-1: GET /health is public 200 {"status":"ok"}
    let health = h
        .http
        .get(format!("{}/health", h.api_url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    assert_eq!(
        health.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({"status": "ok"})
    );

    // AC-2 & AC-3: Read routes accept both READ_TOKEN and ADMIN_TOKEN
    for path in ["/status", "/metrics", "/admin/clients"] {
        for tok in [READ_TOKEN, TEST_ADMIN_TOKEN] {
            let resp = h
                .http
                .get(format!("{}{path}", h.api_url))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                200,
                "GET {path} with valid token must be 200"
            );
        }
    }

    // AC-4: READ_TOKEN rejected with 403 Forbidden on write/control routes and triggers zero side effects
    let reload_with_read = h
        .http
        .post(format!("{}/admin/reload", h.api_url))
        .bearer_auth(READ_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(reload_with_read.status(), 403);
    assert_eq!(
        reload_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "READ_TOKEN must never trigger registry reload"
    );

    // Connected device + malformed device_id both return 403 before business logic
    for target in ["P1855EA8", "invalid..id"] {
        let cmd_with_read = h
            .http
            .post(format!("{}/command/{target}", h.api_url))
            .bearer_auth(READ_TOKEN)
            .json(&serde_json::json!({ "payload": { "cmd": "reboot" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            cmd_with_read.status(),
            403,
            "POST /command/{target} with READ_TOKEN must return 403"
        );
    }

    // Confirm zero MQTT packet reached the connected device
    let mut probe = [0u8; 16];
    let read_res = timeout(Duration::from_millis(120), client.read(&mut probe)).await;
    assert!(
        read_res.is_err(),
        "no MQTT packet may be delivered when command is rejected with 403"
    );

    // AC-5: Missing, wrong/old rotated, empty Bearer, lowercase bearer, and Basic auth -> 401
    let bad_headers: Vec<Option<&str>> = vec![
        None,
        Some("Bearer "),
        Some("Bearer"),
        Some("bearer test-read-only-secret-token"),
        Some("Basic dXNlcjpwYXNz"),
        Some("Bearer old-revoked-leaked-token"),
    ];
    for auth_header in &bad_headers {
        for path in ["/status", "/metrics", "/admin/clients"] {
            let mut req = h.http.get(format!("{}{path}", h.api_url));
            if let Some(hdr) = auth_header {
                req = req.header("Authorization", *hdr);
            }
            assert_eq!(
                req.send().await.unwrap().status(),
                401,
                "GET {path} with {auth_header:?} must be 401"
            );
        }
        let mut reload_req = h.http.post(format!("{}/admin/reload", h.api_url));
        if let Some(hdr) = auth_header {
            reload_req = reload_req.header("Authorization", *hdr);
        }
        assert_eq!(
            reload_req.send().await.unwrap().status(),
            401,
            "POST /admin/reload with {auth_header:?} must be 401"
        );

        let mut cmd_req = h
            .http
            .post(format!("{}/command/P1855EA8", h.api_url))
            .json(&serde_json::json!({ "payload": { "cmd": "reboot" } }));
        if let Some(hdr) = auth_header {
            cmd_req = cmd_req.header("Authorization", *hdr);
        }
        assert_eq!(
            cmd_req.send().await.unwrap().status(),
            401,
            "POST /command/P1855EA8 with {auth_header:?} must be 401"
        );
    }
    let old_tok_resp = h
        .http
        .get(format!("{}/status", h.api_url))
        .bearer_auth(OLD_ROTATED_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(old_tok_resp.status(), 401);

    // AC-3: ADMIN_TOKEN succeeds (200) on POST /admin/reload and POST /command/P1855EA8
    let reload_ok = h
        .http
        .post(format!("{}/admin/reload", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(reload_ok.status(), 200);
    assert_eq!(reload_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    let cmd_ok = h
        .http
        .post(format!("{}/command/P1855EA8", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "cmd": "check_ota" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(cmd_ok.status(), 200);

    let mut rbuf = BytesMut::with_capacity(256);
    match read_next_packet(&mut client, &mut rbuf).await {
        Packet::Publish(p) => assert_eq!(p.topic, "P1M5/P1855EA8/cmd"),
        other => panic!("expected Publish for ADMIN_TOKEN command, got {other:?}"),
    }
}

#[tokio::test]
async fn issue197_e2e_fail_closed_empty_whitespace_and_equal_tokens() {
    let (reg_url, reload_hits) = spawn_counting_mock_registry().await;

    // AC-6a: Both tokens whitespace-only -> /health 200, all other routes 401
    let h_ws = start_harness_full("   \n", "\t\r\n", reg_url.clone(), 65536).await;
    assert_eq!(
        h_ws.http
            .get(format!("{}/health", h_ws.api_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h_ws.http
            .get(format!("{}/status", h_ws.api_url))
            .header("Authorization", "Bearer    ")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        h_ws.http
            .post(format!("{}/admin/reload", h_ws.api_url))
            .bearer_auth("any")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // AC-6b: ADMIN_TOKEN empty/ws, READ_TOKEN set -> READ_TOKEN gets 200 on read routes, 401 on write routes
    let h_read_only = start_harness_full("  \r\n", "only-read-tok", reg_url.clone(), 65536).await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    h_read_only
        .command_subs
        .write()
        .await
        .insert("P1855EA8".into(), tx);

    assert_eq!(
        h_read_only
            .http
            .get(format!("{}/health", h_read_only.api_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for path in ["/status", "/metrics", "/admin/clients"] {
        assert_eq!(
            h_read_only
                .http
                .get(format!("{}{path}", h_read_only.api_url))
                .bearer_auth("only-read-tok")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    assert_eq!(
        h_read_only
            .http
            .post(format!("{}/admin/reload", h_read_only.api_url))
            .bearer_auth("only-read-tok")
            .send()
            .await
            .unwrap()
            .status(),
        401,
        "empty ADMIN_TOKEN must fail closed with 401 (not 403)"
    );
    assert_eq!(
        h_read_only
            .http
            .post(format!("{}/command/P1855EA8", h_read_only.api_url))
            .bearer_auth("only-read-tok")
            .json(&serde_json::json!({ "payload": { "cmd": "reboot" } }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert!(rx.try_recv().is_err());
    assert_eq!(reload_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // AC-7: Backwards-compat (ADMIN_TOKEN set, READ_TOKEN unset)
    let h_compat = start_harness_full(TEST_ADMIN_TOKEN, "", reg_url.clone(), 65536).await;
    for path in ["/status", "/metrics", "/admin/clients"] {
        assert_eq!(
            h_compat
                .http
                .get(format!("{}{path}", h_compat.api_url))
                .bearer_auth(TEST_ADMIN_TOKEN)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            h_compat
                .http
                .get(format!("{}{path}", h_compat.api_url))
                .bearer_auth("wrong")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }
    assert_eq!(
        h_compat
            .http
            .post(format!("{}/admin/reload", h_compat.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // AC-8: READ_TOKEN == ADMIN_TOKEN & trailing newlines trimmed in config but NOT in Bearer header
    let h_same = start_harness_full("  shared-secret\r\n", "shared-secret\n", reg_url, 65536).await;
    assert_eq!(
        h_same
            .http
            .post(format!("{}/admin/reload", h_same.api_url))
            .bearer_auth("shared-secret")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h_same
            .http
            .post(format!("{}/admin/reload", h_same.api_url))
            .header("Authorization", "Bearer  shared-secret")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
}

async fn mqtt_publish(stream: &mut TcpStream, topic: &str, payload: &[u8]) {
    let pkt = Packet::Publish(Publish {
        dup: false,
        qos: 0,
        retain: false,
        topic: topic.to_string(),
        packet_id: None,
        payload: Bytes::copy_from_slice(payload),
    });
    let mut buf = BytesMut::new();
    pkt.encode(&mut buf);
    stream.write_all(&buf).await.unwrap();
}

#[tokio::test]
async fn issue198_e2e_admin_firmware_auth_matrix() {
    let (reg_url, _hits) = spawn_counting_mock_registry().await;
    const READ_TOKEN: &str = "test-read-firmware-token";

    // 1. Distinct ADMIN_TOKEN + READ_TOKEN
    let h = start_harness_full(TEST_ADMIN_TOKEN, READ_TOKEN, reg_url.clone(), 65536).await;

    // Empty initial state -> 200 with empty arrays for both READ_TOKEN and ADMIN_TOKEN
    for tok in [READ_TOKEN, TEST_ADMIN_TOKEN] {
        let resp = h
            .http
            .get(format!("{}/admin/firmware", h.api_url))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body, serde_json::json!({ "firmwares": [], "vendors": [] }));
    }

    // Missing / wrong / old / extra-space / wrong-scheme -> 401
    assert_eq!(
        h.http
            .get(format!("{}/admin/firmware", h.api_url))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    for bad_header in [
        "Bearer wrong-token",
        "Bearer old-revoked-token",
        "Bearer ",
        "Bearer  test-read-firmware-token",
        "bearer test-read-firmware-token",
        "Basic dXNlcjpwYXNz",
    ] {
        assert_eq!(
            h.http
                .get(format!("{}/admin/firmware", h.api_url))
                .header("Authorization", bad_header)
                .send()
                .await
                .unwrap()
                .status(),
            401,
            "expected 401 for Authorization={bad_header:?}"
        );
    }

    // 2. Both tokens empty / whitespace -> 401
    let h_empty = start_harness_full("   \n", "\t ", reg_url.clone(), 65536).await;
    assert_eq!(
        h_empty
            .http
            .get(format!("{}/admin/firmware", h_empty.api_url))
            .header("Authorization", "Bearer anything")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 3. ADMIN_TOKEN empty + READ_TOKEN set -> READ_TOKEN 200, wrong 401
    let h_read_only = start_harness_full("", READ_TOKEN, reg_url.clone(), 65536).await;
    assert_eq!(
        h_read_only
            .http
            .get(format!("{}/admin/firmware", h_read_only.api_url))
            .bearer_auth(READ_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h_read_only
            .http
            .get(format!("{}/admin/firmware", h_read_only.api_url))
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 4. ADMIN_TOKEN set + READ_TOKEN empty -> ADMIN_TOKEN 200, wrong 401
    let h_admin_only = start_harness_full(TEST_ADMIN_TOKEN, "", reg_url, 65536).await;
    assert_eq!(
        h_admin_only
            .http
            .get(format!("{}/admin/firmware", h_admin_only.api_url))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h_admin_only
            .http
            .get(format!("{}/admin/firmware", h_admin_only.api_url))
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
}

#[tokio::test]
async fn issue198_e2e_mqtt_sys_config_updates_firmware_and_forwards_to_influx() {
    const READ_TOKEN: &str = "test-read-mqtt-fw-token";

    let auth = Arc::new(CompositeAuth::new(TEST_SALT.to_string()));
    auth.update_registry(vec![
        DeviceEntry::salt("P1855EA8"),
        DeviceEntry::salt("P1855EA9"),
        DeviceEntry::salt("P1855EAA"),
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

    let (influx_tx, mut influx_rx) = mpsc::channel(64);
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
        stats,
        influx_flushed: Arc::new(AtomicUsize::new(0)),
        influx_failed: Arc::new(AtomicUsize::new(0)),
        auth,
        command_subs,
        ocpp_sessions: conduitd::ocpp::commands::OcppSessionRegistry::empty(),
        registry_config: RegistryConfig {
            url: String::new(),
            api_key: String::new(),
            reload_interval_secs: None,
        },
        admin_token: TEST_ADMIN_TOKEN.to_string(),
        read_token: READ_TOKEN.to_string(),
        limits,
        uptime: std::time::Instant::now(),
        tls_enabled: false,
        plain_enabled: true,
    };
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_url = format!("http://{api_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(api_listener, api::router(api_state)).await;
    });

    let http = reqwest::Client::new();

    // Connect 3 authenticated P1M5 clients
    let mut c1 = mqtt_connect(
        mqtt_addr,
        "P1855EA8",
        "P1855EA8",
        compute_salt_password("P1855EA8"),
    )
    .await;
    let mut c2 = mqtt_connect(
        mqtt_addr,
        "P1855EA9",
        "P1855EA9",
        compute_salt_password("P1855EA9"),
    )
    .await;
    let mut c3 = mqtt_connect(
        mqtt_addr,
        "P1855EAA",
        "P1855EAA",
        compute_salt_password("P1855EAA"),
    )
    .await;

    // Publish sys/config from all 3 devices (including empty customer -> "unknown")
    mqtt_publish(
        &mut c1,
        "P1M5/P1855EA8/sys/config",
        br#"{"fw_ver":"v1.0.49-ow","customer":"openwatt"}"#,
    )
    .await;
    mqtt_publish(
        &mut c2,
        "P1M5/P1855EA9/sys/config",
        br#"{"fw_ver":"v1.0.47-ow","customer":""}"#,
    )
    .await;
    mqtt_publish(
        &mut c3,
        "P1M5/P1855EAA/sys/config",
        br#"{"fw_ver":"v1.0.49-ow","customer":"soliseco"}"#,
    )
    .await;

    // Verify all 3 sys/config readings were forwarded to InfluxDB channel (AC-3)
    for _ in 0..3 {
        let reading = timeout(Duration::from_secs(2), influx_rx.recv())
            .await
            .expect("timed out waiting for sys/config reading")
            .expect("influx channel closed");
        assert!(reading.ow_id.starts_with("p1m5_p1855ea"));
    }

    // Non-/sys/ data telemetry forwards to InfluxDB and does NOT touch firmware counts
    mqtt_publish(
        &mut c1,
        "P1M5/P1855EA8/data/readings",
        br#"{"1-0:1.7.0":1.234}"#,
    )
    .await;
    let data_reading = timeout(Duration::from_secs(2), influx_rx.recv())
        .await
        .expect("timed out waiting for data reading")
        .expect("influx channel closed");
    assert_eq!(data_reading.ow_id, "p1m5_p1855ea8");

    // Empty fw_ver in sys/config must NOT create an empty version entry
    mqtt_publish(
        &mut c1,
        "P1M5/P1855EA8/sys/config",
        br#"{"fw_ver":"   ","customer":"openwatt"}"#,
    )
    .await;
    let _ = timeout(Duration::from_secs(2), influx_rx.recv())
        .await
        .expect("timed out waiting for empty-fw sys/config reading")
        .expect("influx channel closed");

    // Query GET /admin/firmware with READ_TOKEN
    let body: serde_json::Value = http
        .get(format!("{api_url}/admin/firmware"))
        .bearer_auth(READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "firmwares": [
                { "version": "v1.0.49-ow", "count": 2 },
                { "version": "v1.0.47-ow", "count": 1 }
            ],
            "vendors": [
                { "vendor": "openwatt", "count": 1 },
                { "vendor": "soliseco", "count": 1 },
                { "vendor": "unknown", "count": 1 }
            ]
        })
    );

    // OTA upgrade on c2 overwrites existing client_id without double-counting
    mqtt_publish(
        &mut c2,
        "P1M5/P1855EA9/sys/config",
        br#"{"fw_ver":"v1.0.49-ow","customer":"openwatt"}"#,
    )
    .await;
    let _ = timeout(Duration::from_secs(2), influx_rx.recv())
        .await
        .expect("timed out waiting for ota sys/config reading")
        .expect("influx channel closed");

    let body_after_ota: serde_json::Value = http
        .get(format!("{api_url}/admin/firmware"))
        .bearer_auth(READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        body_after_ota,
        serde_json::json!({
            "firmwares": [
                { "version": "v1.0.49-ow", "count": 3 }
            ],
            "vendors": [
                { "vendor": "openwatt", "count": 2 },
                { "vendor": "soliseco", "count": 1 }
            ]
        })
    );
}
