use base64::Engine;
use bytes::{Bytes, BytesMut};
use conduitd::api::{self, AppState};
use conduitd::auth::registry::DeviceEntry;
use conduitd::auth::CompositeAuth;
use conduitd::config::{LimitsConfig, RegistryConfig};
use conduitd::mqtt::protocol::{ConnAckCode, Connect, Packet, Publish};
use conduitd::mqtt::server::{serve_tcp_listener, ServerStats};
use conduitd::parser::{FieldValue, ParsedReading};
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
const TEST_READ_TOKEN: &str = "test-read-secret-token";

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

async fn mqtt_connect(
    addr: SocketAddr,
    client_id: &str,
    username: &str,
    password: &[u8],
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

#[tokio::test]
async fn e2e_p1m5_sanitization_and_recent_parse_errors_in_status() {
    let auth = Arc::new(CompositeAuth::new(TEST_SALT.to_string()));
    let plug_token = b"plug-secret-token-220";
    auth.update_registry(vec![
        DeviceEntry::salt("P1851D28"),
        DeviceEntry::token_v1(
            "dev_plug01",
            sha256_hex(plug_token),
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

    let (influx_tx, mut influx_rx) = mpsc::channel::<ParsedReading>(64);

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
        admin_token: TEST_ADMIN_TOKEN.to_string(),
        read_token: TEST_READ_TOKEN.to_string(),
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

    let http = reqwest::Client::new();
    let status_url = format!("http://{api_addr}/status");

    // 1. P1M5 publishes payload with raw non-UTF-8 (0xFF, 0xE9) + control bytes (0x00, 0x0A)
    let p1_pw = compute_salt_password("P1851D28");
    let mut p1 = mqtt_connect(mqtt_addr, "P1851D28", "P1851D28", &p1_pw).await;

    let mut dirty_p1_payload = Vec::new();
    dirty_p1_payload.extend_from_slice(br#"{"0-0:96.1.1":"EQ"#);
    dirty_p1_payload.extend_from_slice(&[0xFF, 0xE9, 0x00, 0x0A]);
    dirty_p1_payload.extend_from_slice(
        br#"123","1-0:1.7.0":{"value":0.850,"unit":"kW"},"1-0:32.7.0":{"value":232.5,"unit":"V"}}"#,
    );
    mqtt_publish_qos1(&mut p1, 1, "P1M5/P1851D28/data/readings", &dirty_p1_payload).await;

    // Reading is recovered and flushed to Influx channel; zero parse errors recorded
    let reading = timeout(Duration::from_secs(3), influx_rx.recv())
        .await
        .expect("timed out waiting for recovered P1M5 reading")
        .expect("influx channel closed");
    let fields: HashMap<&str, &FieldValue> = reading
        .fields
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    assert_eq!(
        fields.get("w_delivered").copied(),
        Some(&FieldValue::Float(850.0))
    );
    assert_eq!(fields.get("v_l1").copied(), Some(&FieldValue::Float(232.5)));

    // 1b. P1M5 /sys/config with Latin-1 0xE9 + control byte 0x0A recovers without parse error
    let mut dirty_sys_payload = Vec::new();
    dirty_sys_payload.extend_from_slice(br#"{"fw_ver":"v1.0.49-ow","wifi_ssid":"Caf"#);
    dirty_sys_payload.extend_from_slice(&[0xE9, 0x0A]);
    dirty_sys_payload.extend_from_slice(br#"Net","uptime":123}"#);
    mqtt_publish_qos1(&mut p1, 11, "P1M5/P1851D28/sys/config", &dirty_sys_payload).await;

    let sys_reading = timeout(Duration::from_secs(3), influx_rx.recv())
        .await
        .expect("timed out waiting for recovered P1M5 sys/config reading")
        .expect("influx channel closed");
    let sys_lp = sys_reading.to_line_protocol("readings");
    assert!(!sys_lp.contains('\n') && !sys_lp.contains('\r') && !sys_lp.contains('\0'));

    let status_clean: serde_json::Value = http
        .get(&status_url)
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_clean["parse_errors"], 0);
    assert_eq!(status_clean["recent_parse_errors"], serde_json::json!([]));

    // 2. P1M5 publishes genuinely corrupt JSON -> recorded in recent_parse_errors
    mqtt_publish_qos1(
        &mut p1,
        2,
        "P1M5/P1851D28/data/readings",
        br#"{"1-0:1.7.0":{"value":SECRET_RAW_PAYLOAD_MARKER"#,
    )
    .await;

    // 3. DEV/* adapter publishes invalid JSON with sensitive marker -> recorded in recent_parse_errors (newest-first)
    let mut plug = mqtt_connect(
        mqtt_addr,
        "shellyplusplugs-112233445566",
        "dev_plug01",
        plug_token,
    )
    .await;
    mqtt_publish_qos1(
        &mut plug,
        3,
        "DEV/plug01/status/switch:0",
        b"{not-json-DEV_SECRET_MARKER",
    )
    .await;

    // Verify /status authz (401 without token and 401 with invalid Bearer token)
    assert_eq!(http.get(&status_url).send().await.unwrap().status(), 401);
    assert_eq!(
        http.get(&status_url)
            .bearer_auth("wrong-bearer-token")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Verify /status exposes both parse errors newest-first with read token
    let status_after: serde_json::Value = http
        .get(&status_url)
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_after["parse_errors"], 2);

    let recent = status_after["recent_parse_errors"].as_array().unwrap();
    assert_eq!(recent.len(), 2);

    // Index 0: newest (DEV/* adapter path), no raw payload or credentials leaked
    assert_eq!(recent[0]["device_id"], "dev_plug01");
    assert_eq!(recent[0]["topic"], "DEV/plug01/status/switch:0");
    let dev_err = recent[0]["error"].as_str().unwrap();
    assert!(!dev_err.is_empty());
    assert!(!dev_err.contains("DEV_SECRET_MARKER"));
    assert!(!dev_err.contains("plug-secret-token-220"));
    assert!(chrono::DateTime::parse_from_rfc3339(recent[0]["timestamp"].as_str().unwrap()).is_ok());

    // Index 1: older (P1M5 parser path), and raw payload marker is not echoed
    assert_eq!(recent[1]["device_id"], "P1851D28");
    assert_eq!(recent[1]["topic"], "P1M5/P1851D28/data/readings");
    let p1_err = recent[1]["error"].as_str().unwrap();
    assert!(p1_err.starts_with("JSON: "), "unexpected error: {p1_err}");
    assert!(!p1_err.contains("SECRET_RAW_PAYLOAD_MARKER"));

    // Verify admin token also gets 200 and full response never leaks credentials/raw payloads
    let admin_resp = http
        .get(&status_url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_resp.status(), 200);
    let admin_body_text = admin_resp.text().await.unwrap();
    assert!(!admin_body_text.contains("SECRET_RAW_PAYLOAD_MARKER"));
    assert!(!admin_body_text.contains("DEV_SECRET_MARKER"));
    assert!(!admin_body_text.contains("plug-secret-token-220"));

    // 4. P1M5 LAN sub-device telemetry with corrupt JSON -> also recorded in recent_parse_errors
    mqtt_publish_qos1(
        &mut p1,
        4,
        "P1M5/P1851D28/lan/sma_01/telemetry",
        b"{not-json-LAN_SECRET_MARKER",
    )
    .await;

    let status_lan: serde_json::Value = http
        .get(&status_url)
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_lan["parse_errors"], 3);
    let recent_lan = status_lan["recent_parse_errors"].as_array().unwrap();
    assert_eq!(recent_lan.len(), 3);
    assert_eq!(recent_lan[0]["device_id"], "P1851D28");
    assert_eq!(recent_lan[0]["topic"], "P1M5/P1851D28/lan/sma_01/telemetry");
    let lan_err = recent_lan[0]["error"].as_str().unwrap();
    assert!(!lan_err.is_empty());
    assert!(!lan_err.contains("LAN_SECRET_MARKER"));

    // Poison recent_parse_errors mutex and verify GET /status still returns HTTP 200
    let err_arc = stats.recent_parse_errors.clone();
    let _ = std::thread::spawn(move || {
        let _guard = err_arc.lock().unwrap();
        panic!("intentional poison for /status resilience test");
    })
    .join();
    let poisoned_status = http
        .get(&status_url)
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(poisoned_status.status(), 200);
    let poisoned_json: serde_json::Value = poisoned_status.json().await.unwrap();
    assert_eq!(
        poisoned_json["recent_parse_errors"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}
