//! End-to-end integration tests for GitLab #262:
//! unified MQTT + OCPP session counting, deterministic zero-PII classification,
//! `GET /status` `connected_by_type` tree invariants, reconnect race guards,
//! registry hot-reload, and clean teardown to 0.

use base64::Engine;
use bytes::BytesMut;
use conduitd::api::{self, AppState};
use conduitd::auth::registry::DeviceEntry;
use conduitd::auth::CompositeAuth;
use conduitd::config::{LimitsConfig, RegistryConfig};
use conduitd::mqtt::protocol::{ConnAckCode, Connect, Packet};
use conduitd::mqtt::server::{serve_tcp_listener, ServerStats};
use conduitd::ocpp::commands::OcppSessionRegistry;
use conduitd::ocpp::listener::{run_with_sessions, OcppListenerOptions};
use conduitd::ocpp::{IdentityRegistry, StaticOcppIdentity, ADAPTER_ID};
use conduitd::parser::ParsedReading;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tokio::time::{timeout, Duration};

const TEST_SALT: &str = "test-openwatt-salt-262";
const TEST_READ_TOKEN: &str = "test-read-token-262";
const TEST_ADMIN_TOKEN: &str = "test-admin-token-262";
const OCPP_KEY_HEX40: &str = "0123456789abcdef0123456789abcdef01234567";
const WS_MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

fn sha256_hex(secret: &[u8]) -> String {
    let digest = Sha256::digest(secret);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn salt_password(device_id: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(format!("{TEST_SALT}{device_id}"));
    let hash = hasher.finalize();
    base64::engine::general_purpose::STANDARD
        .encode(&hash[..10])
        .into_bytes()
}

struct MixedHarness {
    mqtt_addr: SocketAddr,
    ocpp_addr: SocketAddr,
    api_url: String,
    auth: Arc<CompositeAuth>,
    stats: ServerStats,
    http: reqwest::Client,
    _influx_rx: mpsc::Receiver<ParsedReading>,
}

async fn start_mixed_harness() -> MixedHarness {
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

    // Spawn MQTT listener
    let mqtt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mqtt_addr = mqtt_listener.local_addr().unwrap();
    {
        let auth = auth.clone();
        let command_subs = command_subs.clone();
        let stats = stats.clone();
        let limits = limits.clone();
        let influx_tx = influx_tx.clone();
        tokio::spawn(async move {
            let _ = serve_tcp_listener(mqtt_listener, auth, influx_tx, command_subs, stats, limits)
                .await;
        });
    }

    // Spawn OCPP listener
    let ocpp_identities = Arc::new(IdentityRegistry::with_static_entries(
        Some(auth.clone()),
        vec![StaticOcppIdentity::keyless("ALFEN01")],
    ));
    let ocpp_sessions =
        OcppSessionRegistry::new(Duration::from_secs(5), Some(ocpp_identities.clone()));
    let ocpp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ocpp_addr = ocpp_listener.local_addr().unwrap();
    {
        let registry = (*ocpp_identities).clone();
        let sessions = ocpp_sessions.clone();
        let influx_tx = influx_tx.clone();
        tokio::spawn(async move {
            let _ = run_with_sessions(
                ocpp_listener,
                registry,
                sessions,
                influx_tx,
                OcppListenerOptions::default(),
            )
            .await;
        });
    }

    // Spawn HTTP API
    let api_state = AppState {
        stats: stats.clone(),
        influx_flushed: Arc::new(AtomicUsize::new(0)),
        influx_failed: Arc::new(AtomicUsize::new(0)),
        auth: auth.clone(),
        command_subs,
        ocpp_sessions,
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

    MixedHarness {
        mqtt_addr,
        ocpp_addr,
        api_url: format!("http://{api_addr}"),
        auth,
        stats,
        http: reqwest::Client::new(),
        _influx_rx: influx_rx,
    }
}

async fn mqtt_connect(
    addr: SocketAddr,
    client_id: &str,
    username: &str,
    password: &[u8],
    expected: ConnAckCode,
) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let pkt = Packet::Connect(Connect {
        clean_session: true,
        keep_alive: 60,
        client_id: client_id.to_string(),
        username: Some(username.to_string()),
        password: Some(password.to_vec()),
        will: None,
    });
    let mut out = BytesMut::new();
    pkt.encode(&mut out);
    stream.write_all(&out).await.unwrap();

    let mut buf = BytesMut::with_capacity(64);
    loop {
        let n = timeout(Duration::from_secs(2), stream.read_buf(&mut buf))
            .await
            .expect("CONNACK timeout")
            .unwrap();
        assert!(n > 0, "EOF before CONNACK for {username}");
        if let Some(Packet::ConnAck(ack)) = Packet::decode(&mut buf).unwrap() {
            assert_eq!(
                ack.return_code, expected,
                "unexpected CONNACK for {username}"
            );
            return stream;
        }
    }
}

async fn ocpp_handshake(
    addr: SocketAddr,
    path: &str,
    subprotocol: Option<&str>,
    basic_auth: Option<(&str, &str)>,
) -> (TcpStream, u16) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n"
    );
    if let Some(sp) = subprotocol {
        req.push_str(&format!("Sec-WebSocket-Protocol: {sp}\r\n"));
    }
    if let Some((user, pass)) = basic_auth {
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        timeout(Duration::from_secs(2), stream.read_exact(&mut byte))
            .await
            .expect("WS handshake timeout")
            .unwrap();
        buf.push(byte[0]);
        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
    }
    let resp = String::from_utf8(buf).unwrap();
    let status_line = resp.split("\r\n").next().unwrap();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (stream, code)
}

async fn ws_send_text(stream: &mut TcpStream, text: &str) {
    let payload = text.as_bytes();
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x81);
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    }
    frame.extend_from_slice(&WS_MASK);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ WS_MASK[i % 4]);
    }
    stream.write_all(&frame).await.unwrap();
}

async fn ws_recv_text(stream: &mut TcpStream) -> String {
    let mut hdr = [0u8; 2];
    timeout(Duration::from_secs(2), stream.read_exact(&mut hdr))
        .await
        .expect("WS reply timeout")
        .unwrap();
    let mut len = (hdr[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.unwrap();
        len = u16::from_be_bytes(ext) as usize;
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    String::from_utf8(payload).unwrap()
}

async fn fetch_status(h: &MixedHarness) -> Value {
    let resp = h
        .http
        .get(format!("{}/status", h.api_url))
        .bearer_auth(TEST_READ_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.json::<Value>().await.unwrap()
}

fn assert_status_invariants(status: &Value) {
    let connected = status["connected_devices"].as_u64().unwrap();
    let cats = status["connected_by_type"].as_array().unwrap();
    let mut cat_sum = 0u64;
    for cat in cats {
        let c_count = cat["count"].as_u64().unwrap();
        cat_sum += c_count;
        let children = cat["children"].as_array().unwrap();
        let child_sum: u64 = children
            .iter()
            .map(|ch| ch["count"].as_u64().unwrap())
            .sum();
        assert_eq!(
            child_sum, c_count,
            "children sum mismatch for category {}",
            cat["id"]
        );
    }
    assert_eq!(
        cat_sum, connected,
        "category sum mismatch against connected_devices"
    );
}

fn category_map(status: &Value) -> HashMap<String, Value> {
    status["connected_by_type"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["id"].as_str().unwrap().to_string(), c.clone()))
        .collect()
}

async fn wait_for_connected(h: &MixedHarness, expected: u64) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let st = fetch_status(h).await;
        if st["connected_devices"].as_u64() == Some(expected) {
            return st;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for connected_devices == {expected}, last status: {st}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn e2e_mixed_mqtt_and_ocpp_connected_devices_tree_lifecycle() {
    let h = start_mixed_harness().await;

    let dev_tok = b"ow_tok_mixed_e2e_secret_1234";
    let dev_tok_hash = sha256_hex(dev_tok);
    let ocpp_key_hash = sha256_hex(OCPP_KEY_HEX40.as_bytes());

    h.auth.update_registry(vec![
        DeviceEntry::salt("P1M5_d4d4da855ea8"),
        DeviceEntry::salt("ow_aabbccddeeff"),
        DeviceEntry::token_v1(
            "dev_relay01",
            dev_tok_hash.clone(),
            Some("shelly_gen2_mqtt".into()),
        ),
        DeviceEntry::token_v1(
            "dev_plug_g3",
            dev_tok_hash.clone(),
            Some("shelly_gen2_mqtt".into()),
        ),
        DeviceEntry::token_v1(
            "dev_plug_plus",
            dev_tok_hash.clone(),
            Some("shelly_gen2_mqtt".into()),
        ),
        DeviceEntry::token_v1(
            "dev_cloudfree",
            dev_tok_hash.clone(),
            Some("tasmota_mqtt".into()),
        ),
        DeviceEntry::token_v1(
            "dev_generic01",
            dev_tok_hash.clone(),
            Some("generic_mqtt".into()),
        ),
        DeviceEntry::ocpp_auth_key_v1(
            "dev_AUTEL01",
            ocpp_key_hash.clone(),
            Some(ADAPTER_ID.to_string()),
        ),
    ]);

    // 1. Initial empty state: 4 primary categories at 0, `other` omitted.
    let initial = fetch_status(&h).await;
    assert_eq!(initial["connected_devices"], 0);
    assert_status_invariants(&initial);
    let initial_ids: Vec<&str> = initial["connected_by_type"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(initial_ids, vec!["p1", "relay", "smart_plug", "ev_charger"]);

    // 2. Pre-auth TCP probe, failed MQTT auth, and non-OCPP WS upgrade are NEVER counted.
    let _pre_auth_tcp = TcpStream::connect(h.mqtt_addr).await.unwrap();
    // Wait briefly so raw TCP accept increments stats.connections.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        h.stats
            .connections
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    let _bad_mqtt = mqtt_connect(
        h.mqtt_addr,
        "bad-client",
        "dev_relay01",
        b"wrong-password",
        ConnAckCode::BadUsernameOrPassword,
    )
    .await;
    let (_no_proto_ws, ws_code) = ocpp_handshake(h.ocpp_addr, "/ocpp1.6/ALFEN01", None, None).await;
    assert_eq!(ws_code, 101);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let still_zero = fetch_status(&h).await;
    assert_eq!(still_zero["connected_devices"], 0);
    assert_status_invariants(&still_zero);
    drop(_pre_auth_tcp);
    drop(_bad_mqtt);

    // 3. Connect full mixed MQTT + OCPP fleet simultaneously (11 devices).
    let mut mqtt_sockets = Vec::new();
    mqtt_sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "P1855EA8",
            "P1855EA8",
            &salt_password("P1855EA8"),
            ConnAckCode::Accepted,
        )
        .await,
    );
    mqtt_sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "P1M5_d4d4da855ea8",
            "P1M5_d4d4da855ea8",
            &salt_password("P1M5_d4d4da855ea8"),
            ConnAckCode::Accepted,
        )
        .await,
    );
    mqtt_sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "3030F9FD9234",
            "3030F9FD9234",
            b"0p3nW404tt",
            ConnAckCode::Accepted,
        )
        .await,
    );
    mqtt_sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "ow_aabbccddeeff",
            "ow_aabbccddeeff",
            &salt_password("ow_aabbccddeeff"),
            ConnAckCode::Accepted,
        )
        .await,
    );
    let relay_old = mqtt_connect(
        h.mqtt_addr,
        "shellyplus1pm-112233445566",
        "dev_relay01",
        dev_tok,
        ConnAckCode::Accepted,
    )
    .await;
    mqtt_sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "shellyplugsg3-112233445566",
            "dev_plug_g3",
            dev_tok,
            ConnAckCode::Accepted,
        )
        .await,
    );
    mqtt_sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "shellyplusplugs-112233445566",
            "dev_plug_plus",
            dev_tok,
            ConnAckCode::Accepted,
        )
        .await,
    );
    mqtt_sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "cloudfree_plug_01",
            "dev_cloudfree",
            dev_tok,
            ConnAckCode::Accepted,
        )
        .await,
    );
    mqtt_sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "dev_generic01",
            "dev_generic01",
            dev_tok,
            ConnAckCode::Accepted,
        )
        .await,
    );

    // Connect OCPP Autel charger (with Basic-Auth 40-hex key + BootNotification)
    let (mut ocpp_autel_old, code_a) = ocpp_handshake(
        h.ocpp_addr,
        "/ocpp1.6/AUTEL01",
        Some("ocpp1.6"),
        Some(("AUTEL01", OCPP_KEY_HEX40)),
    )
    .await;
    assert_eq!(code_a, 101);
    ws_send_text(
        &mut ocpp_autel_old,
        r#"[2,"boot-1","BootNotification",{"chargePointVendor":"Autel","chargePointModel":"MaxiChargerAC"}]"#,
    )
    .await;
    let boot_ack = ws_recv_text(&mut ocpp_autel_old).await;
    assert!(boot_ack.contains("Accepted"));

    // Connect static non-Autel OCPP charger: initially OCPP Charger, then upgrades on BootNotification
    let (mut ocpp_alfen, code_b) =
        ocpp_handshake(h.ocpp_addr, "/ocpp1.6/ALFEN01", Some("ocpp1.6"), None).await;
    assert_eq!(code_b, 101);

    // Before ALFEN BootNotification: should be ocpp_generic
    let pre_boot = wait_for_connected(&h, 11).await;
    assert_status_invariants(&pre_boot);
    let pre_ev = &category_map(&pre_boot)["ev_charger"];
    assert_eq!(pre_ev["count"], 2);
    assert_eq!(
        pre_ev["children"],
        serde_json::json!([
            { "id": "autel_maxicharger", "label": "Autel MaxiCharger", "count": 1 },
            { "id": "ocpp_generic", "label": "OCPP Charger", "count": 1 }
        ])
    );

    // Send BootNotification for Alfen -> upgrades automatically to Alfen Eve Single
    ws_send_text(
        &mut ocpp_alfen,
        r#"[2,"boot-2","BootNotification",{"chargePointVendor":"Alfen","chargePointModel":"Alfen Eve Single"}]"#,
    )
    .await;
    let alfen_ack = ws_recv_text(&mut ocpp_alfen).await;
    assert!(alfen_ack.contains("Accepted"));

    let mixed = fetch_status(&h).await;
    assert_eq!(mixed["connected_devices"], 11);
    assert_status_invariants(&mixed);
    let cats = category_map(&mixed);

    assert_eq!(cats["p1"]["count"], 4);
    assert_eq!(
        cats["p1"]["children"],
        serde_json::json!([
            { "id": "p1m5", "label": "P1M5", "count": 2 },
            { "id": "smartstuff", "label": "SmartStuff", "count": 2 }
        ])
    );

    assert_eq!(cats["relay"]["count"], 1);
    assert_eq!(
        cats["relay"]["children"],
        serde_json::json!([
            { "id": "shelly_gen2", "label": "Shelly Gen2", "count": 1 }
        ])
    );

    assert_eq!(cats["smart_plug"]["count"], 3);
    assert_eq!(
        cats["smart_plug"]["children"],
        serde_json::json!([
            { "id": "cloudfree_plug", "label": "CloudFree Plug", "count": 1 },
            { "id": "shelly_plug_gen3", "label": "Shelly Plug Gen3", "count": 1 },
            { "id": "shelly_plus_plug", "label": "Shelly Plus Plug", "count": 1 }
        ])
    );

    assert_eq!(cats["ev_charger"]["count"], 2);
    assert_eq!(
        cats["ev_charger"]["children"],
        serde_json::json!([
            { "id": "autel_maxicharger", "label": "Autel MaxiCharger", "count": 1 },
            { "id": "ocpp_alfen_eve_single", "label": "Alfen Eve Single", "count": 1 }
        ])
    );

    assert_eq!(cats["other"]["count"], 1);
    assert_eq!(
        cats["other"]["children"],
        serde_json::json!([
            { "id": "generic_mqtt", "label": "Generic MQTT", "count": 1 }
        ])
    );

    // Zero-PII check across connected_by_type JSON
    let tree_json = serde_json::to_string(&mixed["connected_by_type"]).unwrap();
    for forbidden in [
        "P1855EA8",
        "d4d4da855ea8",
        "3030F9FD9234",
        "aabbccddeeff",
        "112233445566",
        "dev_relay01",
        "dev_AUTEL01",
        "127.0.0.1",
    ] {
        assert!(
            !tree_json.contains(forbidden),
            "connected_by_type leaked {forbidden}: {tree_json}"
        );
    }

    // 4. Reconnect race guard (MQTT + OCPP): overlapping reconnect deduplicates,
    //    and closing the stale socket must NOT evict the newer session.
    let relay_new = mqtt_connect(
        h.mqtt_addr,
        "shellyplus1pm-112233445566",
        "dev_relay01",
        dev_tok,
        ConnAckCode::Accepted,
    )
    .await;
    let (mut ocpp_autel_new, code_a2) = ocpp_handshake(
        h.ocpp_addr,
        "/ocpp1.6/AUTEL01",
        Some("ocpp1.6"),
        Some(("AUTEL01", OCPP_KEY_HEX40)),
    )
    .await;
    assert_eq!(code_a2, 101);
    ws_send_text(
        &mut ocpp_autel_new,
        r#"[2,"boot-3","BootNotification",{"chargePointVendor":"Autel","chargePointModel":"MaxiChargerAC"}]"#,
    )
    .await;
    let _ = ws_recv_text(&mut ocpp_autel_new).await;

    // While both old & new are open, count stays deduplicated at 11
    let overlap = fetch_status(&h).await;
    assert_eq!(overlap["connected_devices"], 11);
    assert_status_invariants(&overlap);

    // Close stale sockets and verify newer sessions survive
    drop(relay_old);
    drop(ocpp_autel_old);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let post_race = fetch_status(&h).await;
    assert_eq!(post_race["connected_devices"], 11);
    assert_status_invariants(&post_race);
    let post_cats = category_map(&post_race);
    assert_eq!(post_cats["relay"]["count"], 1);
    assert_eq!(post_cats["ev_charger"]["count"], 2);

    // 5. Registry hot-reload updates classification immediately without reconnect.
    let mut updated_reg = h.auth.registry();
    for entry in &mut updated_reg {
        if entry.dongle == "dev_generic01" {
            entry.category = Some("relay".to_string());
            entry.model = Some("Custom Relay X".to_string());
        }
    }
    h.auth.update_registry(updated_reg);

    let reloaded = fetch_status(&h).await;
    assert_eq!(reloaded["connected_devices"], 11);
    assert_status_invariants(&reloaded);
    let reloaded_cats = category_map(&reloaded);
    assert!(
        !reloaded_cats.contains_key("other"),
        "other category must be omitted once count drops to 0"
    );
    assert_eq!(reloaded_cats["relay"]["count"], 2);
    assert_eq!(
        reloaded_cats["relay"]["children"],
        serde_json::json!([
            { "id": "custom_relay_x", "label": "Custom Relay X", "count": 1 },
            { "id": "shelly_gen2", "label": "Shelly Gen2", "count": 1 }
        ])
    );

    // 6. Clean teardown: close every live socket and assert clean return to 0.
    drop(mqtt_sockets);
    drop(relay_new);
    drop(ocpp_autel_new);
    drop(ocpp_alfen);

    let empty = wait_for_connected(&h, 0).await;
    assert_status_invariants(&empty);
    let empty_ids: Vec<&str> = empty["connected_by_type"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(empty_ids, vec!["p1", "relay", "smart_plug", "ev_charger"]);
    for cat in empty["connected_by_type"].as_array().unwrap() {
        assert_eq!(cat["count"], 0);
        assert_eq!(cat["children"], serde_json::json!([]));
    }
}

#[tokio::test]
async fn e2e_tasmota_esphome_ocpp_auth_rejections_and_status_auth_matrix() {
    let h = start_mixed_harness().await;

    let dev_tok = b"ow_tok_edge_262_secret";
    let dev_tok_hash = sha256_hex(dev_tok);
    let ocpp_key_hash = sha256_hex(OCPP_KEY_HEX40.as_bytes());

    h.auth.update_registry(vec![
        DeviceEntry::token_v1(
            "dev_tasmota_plug",
            dev_tok_hash.clone(),
            Some("tasmota_mqtt".into()),
        ),
        DeviceEntry::token_v1(
            "dev_tasmota_relay",
            dev_tok_hash.clone(),
            Some("tasmota_mqtt".into()),
        )
        .with_metadata(Some("relay".into()), None),
        DeviceEntry::token_v1(
            "dev_esphome_plug",
            dev_tok_hash.clone(),
            Some("esphome_mqtt".into()),
        ),
        DeviceEntry::token_v1(
            "dev_esphome_relay",
            dev_tok_hash.clone(),
            Some("esphome_mqtt".into()),
        )
        .with_metadata(Some("relay".into()), None),
        DeviceEntry::ocpp_auth_key_v1(
            "dev_AUTEL_AUTH",
            ocpp_key_hash,
            Some(ADAPTER_ID.to_string()),
        ),
    ]);

    // 1. Verify GET /status auth enforcement: missing/bad token -> 401; read & admin tokens -> 200
    let unauth = h
        .http
        .get(format!("{}/status", h.api_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    let wrong_tok = h
        .http
        .get(format!("{}/status", h.api_url))
        .bearer_auth("wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_tok.status(), 401);
    let admin_ok = h
        .http
        .get(format!("{}/status", h.api_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_ok.status(), 200);

    // 2. Verify rejected OCPP handshakes (bad Basic-Auth password -> 401, unknown identity -> 404)
    //    are NEVER counted in connected_devices or connected_by_type.
    let (_bad_pw_ws, code_401) = ocpp_handshake(
        h.ocpp_addr,
        "/ocpp1.6/AUTEL_AUTH",
        Some("ocpp1.6"),
        Some(("AUTEL_AUTH", "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")),
    )
    .await;
    assert_eq!(code_401, 401);
    let (_unknown_ws, code_404) = ocpp_handshake(
        h.ocpp_addr,
        "/ocpp1.6/UNKNOWN_CP_999",
        Some("ocpp1.6"),
        None,
    )
    .await;
    assert_eq!(code_404, 404);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let st_zero = fetch_status(&h).await;
    assert_eq!(st_zero["connected_devices"], 0);
    assert_status_invariants(&st_zero);

    // 3. Connect Tasmota & ESPHome plugs/relays simultaneously
    let mut sockets = Vec::new();
    sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "tasmota_plug_01",
            "dev_tasmota_plug",
            dev_tok,
            ConnAckCode::Accepted,
        )
        .await,
    );
    sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "tasmota_relay_01",
            "dev_tasmota_relay",
            dev_tok,
            ConnAckCode::Accepted,
        )
        .await,
    );
    sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "esphome_plug_01",
            "dev_esphome_plug",
            dev_tok,
            ConnAckCode::Accepted,
        )
        .await,
    );
    sockets.push(
        mqtt_connect(
            h.mqtt_addr,
            "esphome_relay_01",
            "dev_esphome_relay",
            dev_tok,
            ConnAckCode::Accepted,
        )
        .await,
    );

    let st = wait_for_connected(&h, 4).await;
    assert_status_invariants(&st);
    let cats = category_map(&st);
    assert_eq!(cats["relay"]["count"], 2);
    assert_eq!(
        cats["relay"]["children"],
        serde_json::json!([
            { "id": "esphome_relay", "label": "ESPHome Relay", "count": 1 },
            { "id": "tasmota_relay", "label": "Tasmota Relay", "count": 1 }
        ])
    );
    assert_eq!(cats["smart_plug"]["count"], 2);
    assert_eq!(
        cats["smart_plug"]["children"],
        serde_json::json!([
            { "id": "esphome_plug", "label": "ESPHome Plug", "count": 1 },
            { "id": "tasmota_plug", "label": "Tasmota Plug", "count": 1 }
        ])
    );
    assert_eq!(cats["ev_charger"]["count"], 0);
    assert!(!cats.contains_key("other"));

    drop(sockets);
    let st_end = wait_for_connected(&h, 0).await;
    assert_status_invariants(&st_end);
}

#[test]
fn dashboard_health_html_tree_view_and_csp_invariants() {
    let html = include_str!("../dashboard/health.html");
    assert!(html.contains("id=\"devices-tree-prod\""));
    assert!(html.contains("id=\"devices-tree-test\""));
    assert!(html.contains("Connected Devices by Type"));
    assert!(html.contains("connected_by_type"));
    assert!(html.contains("treeOpenState"));
    assert!(html.contains("document.createElement(\"details\")"));
    assert!(html.contains("document.createElement(\"summary\")"));
    assert!(html.contains("clearDevicesTreePanel(inst)"));
    for forbidden in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
    ] {
        assert!(
            !html.contains(forbidden),
            "dashboard/health.html must not contain {forbidden:?}"
        );
    }
    let markup_only = html
        .split("<script>")
        .next()
        .expect("dashboard/health.html must contain inline <script>");
    let markup_lower = markup_only.to_ascii_lowercase();
    for handler in [
        "onclick=",
        "onchange=",
        "onload=",
        "onerror=",
        "onsubmit=",
        "ontoggle=",
    ] {
        assert!(
            !markup_lower.contains(handler),
            "dashboard/health.html HTML markup must not contain inline handler {handler:?}"
        );
    }
}
