//! OCPP 1.6-J Central System end-to-end tests.
//!
//! A minimal OCPP charge point emulator speaks RFC 6455 directly over a raw TCP
//! socket: it completes the handshake (with optional subprotocol), sends masked
//! `CALL` text frames, and asserts the server's `CALLRESULT` acks and the
//! normalized `device_telemetry` points on the InfluxDB channel.

use conduitd::ocpp::listener;
use conduitd::ocpp::IdentityRegistry;
use conduitd::parser::{FieldValue, ParsedReading};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{timeout, Duration};

const MASK_KEY: [u8; 4] = [0x12, 0x34, 0x56, 0x78];

async fn connect(addr: std::net::SocketAddr) -> TcpStream {
    TcpStream::connect(addr).await.unwrap()
}

/// Perform a client WebSocket handshake. Returns `(status_code, subprotocol_header)`.
async fn handshake(stream: &mut TcpStream, path: &str, subprotocol: Option<&str>) -> (u16, String) {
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
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await.unwrap();
        buf.push(byte[0]);
        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
    }
    let resp = String::from_utf8(buf).unwrap();
    let mut lines = resp.split("\r\n");
    let status_line = lines.next().unwrap();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut proto = String::new();
    for line in lines {
        if let Some(v) = line
            .to_ascii_lowercase()
            .strip_prefix("sec-websocket-protocol:")
        {
            proto = v.trim().to_string();
        }
    }
    (code, proto)
}

async fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<()> {
    stream.read_exact(buf).await.map(|_| ())
}

/// Send a masked text frame (client -> server).
async fn send_text(stream: &mut TcpStream, text: &str) {
    let payload = text.as_bytes();
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x81); // FIN + text opcode
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else if len < 65_536 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&MASK_KEY);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ MASK_KEY[i % 4]);
    }
    stream.write_all(&frame).await.unwrap();
}

/// Read one WebSocket frame (server -> client). Returns `None` on clean EOF or
/// timeout. Handles extended lengths and optional masking.
async fn recv_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    match timeout(Duration::from_secs(2), read_exact(stream, &mut hdr)).await {
        Ok(Ok(())) => {}
        _ => return None,
    }
    let opcode = hdr[0] & 0x0F;
    let masked = hdr[1] & 0x80 != 0;
    let mut len = (hdr[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        read_exact(stream, &mut ext).await.ok()?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        read_exact(stream, &mut ext).await.ok()?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut mask = [0u8; 4];
    if masked {
        read_exact(stream, &mut mask).await.ok()?;
    }
    let mut payload = vec![0u8; len];
    read_exact(stream, &mut payload).await.ok()?;
    if masked {
        for i in 0..len {
            payload[i] ^= mask[i % 4];
        }
    }
    Some((opcode, payload))
}

async fn recv_text(stream: &mut TcpStream) -> String {
    let (opcode, payload) = recv_frame(stream).await.expect("expected a text frame");
    assert_eq!(opcode, 0x1, "expected text frame, got opcode {opcode}");
    String::from_utf8(payload).unwrap()
}

async fn call_result(stream: &mut TcpStream) -> (String, serde_json::Value) {
    let text = recv_text(stream).await;
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let arr = value.as_array().unwrap();
    assert_eq!(arr[0], 3, "expected CALLRESULT, got {text}");
    (arr[1].as_str().unwrap().to_string(), arr[2].clone())
}

#[tokio::test]
async fn test_boot_meter_telemetry_and_subprotocol_negotiation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let registry = IdentityRegistry::from_static(vec!["SN123".to_string()]);
    tokio::spawn(async move {
        let _ = listener::run(listener, registry, tx, 30).await;
    });

    let mut stream = connect(addr).await;
    let (code, proto) = handshake(&mut stream, "/ocpp1.6/SN123", Some("ocpp1.6")).await;
    assert_eq!(code, 101, "expected 101 handshake");
    assert_eq!(proto, "ocpp1.6", "subprotocol must be echoed");

    // BootNotification -> Accepted + firmware capture.
    let boot = serde_json::json!([2, "boot-1", "BootNotification", {
        "chargePointVendor": "Autel",
        "chargePointModel": "MaxiChargerAC",
        "chargePointSerialNumber": "SN123",
        "firmwareVersion": "V1.38.00"
    }]);
    send_text(&mut stream, &boot.to_string()).await;
    let (id, payload) = call_result(&mut stream).await;
    assert_eq!(id, "boot-1");
    assert_eq!(payload["status"], "Accepted");
    assert_eq!(payload["interval"], 60);
    assert!(payload["currentTime"].is_string());

    // MeterValues -> `{}` ack + normalized device_telemetry points.
    let meters = serde_json::json!([2, "meter-1", "MeterValues", {
        "connectorId": 1,
        "meterValue": [{
            "timestamp": "2026-12-22T13:33:14.000Z",
            "sampledValue": [
                {"measurand": "Power.Active.Import", "unit": "W", "value": "7400"},
                {"measurand": "Energy.Active.Import.Register", "unit": "Wh", "value": "12345"}
            ]
        }]
    }]);
    send_text(&mut stream, &meters.to_string()).await;
    let (id2, payload2) = call_result(&mut stream).await;
    assert_eq!(id2, "meter-1");
    assert_eq!(payload2, serde_json::json!({}));

    // Drain the InfluxDB channel and assert the normalized points.
    let mut points: Vec<ParsedReading> = Vec::new();
    while let Ok(Some(p)) = timeout(Duration::from_secs(1), rx.recv()).await {
        points.push(p);
    }
    assert!(!points.is_empty(), "expected device_telemetry points");

    let boot_points: Vec<&ParsedReading> = points
        .iter()
        .filter(|p| p.fields.iter().any(|(k, _)| k == "firmware_version"))
        .collect();
    assert_eq!(boot_points.len(), 1);
    let bp = boot_points[0];
    assert_eq!(bp.measurement.as_deref(), Some("device_telemetry"));
    assert_eq!(bp.ow_id, "dev_SN123");
    assert!(bp.tags.contains(&(
        "adapter".to_string(),
        "autel_maxicharger_ocpp16j".to_string()
    )));
    assert!(bp.tags.contains(&("channel".to_string(), "0".to_string())));
    assert!(bp.fields.contains(&(
        "firmware_version".to_string(),
        FieldValue::String("V1.38.00".into())
    )));

    let meter_points: Vec<&ParsedReading> = points
        .iter()
        .filter(|p| p.fields.iter().any(|(k, _)| k == "power_w"))
        .collect();
    assert_eq!(meter_points.len(), 1);
    let mp = meter_points[0];
    assert_eq!(mp.ow_id, "dev_SN123");
    assert!(mp
        .fields
        .contains(&("power_w".to_string(), FieldValue::Float(7400.0))));
    assert!(mp
        .fields
        .contains(&("energy_wh".to_string(), FieldValue::Float(12345.0))));
    // Sampled-value timestamp honored (not the receive-time fallback).
    assert_ne!(mp.timestamp_ns, 0);
}

#[tokio::test]
async fn test_unknown_identity_returns_404() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let registry = IdentityRegistry::from_static(vec!["SN123".to_string()]);
    tokio::spawn(async move {
        let _ = listener::run(listener, registry, tx, 30).await;
    });

    let mut stream = connect(addr).await;
    let (code, _) = handshake(&mut stream, "/ocpp1.6/UNKNOWN", Some("ocpp1.6")).await;
    assert_eq!(code, 404, "unknown identity must be rejected with 404");
}

#[tokio::test]
async fn test_missing_subprotocol_handshakes_then_closes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let registry = IdentityRegistry::from_static(vec!["SN123".to_string()]);
    tokio::spawn(async move {
        let _ = listener::run(listener, registry, tx, 30).await;
    });

    let mut stream = connect(addr).await;
    // No Sec-WebSocket-Protocol offered.
    let (code, proto) = handshake(&mut stream, "/ocpp1.6/SN123", None).await;
    assert_eq!(
        code, 101,
        "handshake completes without the subprotocol header"
    );
    assert!(proto.is_empty(), "no subprotocol header should be echoed");

    // Server immediately closes: expect EOF or a close frame, never a text frame.
    match recv_frame(&mut stream).await {
        None => {}           // clean EOF
        Some((0x8, _)) => {} // close frame
        Some((opcode, payload)) => {
            panic!(
                "expected close/EOF, got opcode {opcode}: {:?}",
                String::from_utf8_lossy(&payload)
            );
        }
    }
}

/// Send a masked binary frame (client -> server) to exercise the ignored
/// binary-frame path.
async fn send_binary(stream: &mut TcpStream, payload: &[u8]) {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x82); // FIN + binary opcode
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    }
    frame.extend_from_slice(&MASK_KEY);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ MASK_KEY[i % 4]);
    }
    stream.write_all(&frame).await.unwrap();
}

#[tokio::test]
async fn test_malformed_unknown_and_calls_error_frames_do_not_drop_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let registry = IdentityRegistry::from_static(vec!["SN123".to_string()]);
    tokio::spawn(async move {
        let _ = listener::run(listener, registry, tx, 30).await;
    });

    let mut stream = connect(addr).await;
    let (code, proto) = handshake(&mut stream, "/ocpp1.6/SN123", Some("ocpp1.6")).await;
    assert_eq!(code, 101);
    assert_eq!(proto, "ocpp1.6");

    // 1. Malformed JSON text frame -> ignored, socket stays open.
    send_text(&mut stream, "this is not json").await;
    // 2. JSON that isn't an array -> ignored.
    send_text(&mut stream, "{\"hello\":1}").await;
    // 3. Inbound CALLERROR (type 4) -> ignored, no response.
    send_text(
        &mut stream,
        "[4, \"err-1\", \"NotSupported\", \"nope\", {}]",
    )
    .await;
    // 4. Inbound CALLRESULT (type 3) -> ignored, no response.
    send_text(&mut stream, "[3, \"res-1\", {}]").await;
    // 5. Unknown message type id (type 9) -> ignored.
    send_text(&mut stream, "[9, \"id-9\", \"whatever\"]").await;
    // 6. Binary frame -> ignored.
    send_binary(&mut stream, b"\x01\x02\x03").await;

    // The socket must still be alive: a valid Heartbeat is answered.
    send_text(&mut stream, "[2, \"hb-after-garbage\", \"Heartbeat\", {}]").await;
    let (id, payload) = call_result(&mut stream).await;
    assert_eq!(id, "hb-after-garbage");
    assert!(payload["currentTime"].is_string());
}

#[tokio::test]
async fn test_concurrent_sessions_have_isolated_ow_ids_and_transactions() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let registry =
        IdentityRegistry::from_static(vec!["CHARGER_A".to_string(), "CHARGER_B".to_string()]);
    tokio::spawn(async move {
        let _ = listener::run(listener, registry, tx, 30).await;
    });

    let mut a = connect(addr).await;
    let mut b = connect(addr).await;
    for (stream, identity) in [(&mut a, "CHARGER_A"), (&mut b, "CHARGER_B")] {
        let (code, proto) =
            handshake(stream, &format!("/ocpp1.6/{identity}"), Some("ocpp1.6")).await;
        assert_eq!(code, 101, "identity={identity}");
        assert_eq!(proto, "ocpp1.6");
    }

    // Each connection allocates transaction ids independently: both start at 1.
    for (stream, tag) in [(&mut a, "TAG_A"), (&mut b, "TAG_B")] {
        let start = serde_json::json!([2, format!("st-{tag}"), "StartTransaction", {
            "connectorId": 1, "idTag": tag, "meterStart": 1000
        }]);
        send_text(stream, &start.to_string()).await;
        let (_, payload) = call_result(stream).await;
        assert_eq!(payload["transactionId"], 1, "tag={tag}");
        assert_eq!(payload["idTagInfo"]["status"], "Accepted");
    }

    // Drain and assert each charger's telemetry carries its own ow_id.
    let mut points: Vec<ParsedReading> = Vec::new();
    while let Ok(Some(p)) = timeout(Duration::from_secs(1), rx.recv()).await {
        points.push(p);
    }
    let ow_ids: std::collections::HashSet<&str> = points.iter().map(|p| p.ow_id.as_str()).collect();
    assert!(ow_ids.contains("dev_CHARGER_A"), "got {ow_ids:?}");
    assert!(ow_ids.contains("dev_CHARGER_B"), "got {ow_ids:?}");
    // No cross-contamination: every point belongs to exactly one of the two.
    for p in &points {
        assert!(
            p.ow_id == "dev_CHARGER_A" || p.ow_id == "dev_CHARGER_B",
            "unexpected ow_id {}",
            p.ow_id
        );
    }
}

#[tokio::test]
async fn test_duplicate_message_ids_are_acked_independently() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let registry = IdentityRegistry::from_static(vec!["SN123".to_string()]);
    tokio::spawn(async move {
        let _ = listener::run(listener, registry, tx, 30).await;
    });

    let mut stream = connect(addr).await;
    let (code, _) = handshake(&mut stream, "/ocpp1.6/SN123", Some("ocpp1.6")).await;
    assert_eq!(code, 101);

    // Two CALLs sharing the same message id must both receive a CALLRESULT.
    send_text(&mut stream, "[2, \"dup\", \"Heartbeat\", {}]").await;
    send_text(&mut stream, "[2, \"dup\", \"Heartbeat\", {}]").await;
    let (id1, p1) = call_result(&mut stream).await;
    let (id2, p2) = call_result(&mut stream).await;
    assert_eq!(id1, "dup");
    assert_eq!(id2, "dup");
    assert!(p1["currentTime"].is_string());
    assert!(p2["currentTime"].is_string());
}

// ---------------------------------------------------------------------------
// MR2 (#258): Downlink set_amps, Autel firmware floor, and Basic-Auth 40-hex
// ---------------------------------------------------------------------------

const TEST_ADMIN_TOKEN: &str = "test-ocpp-admin-token";
const TEST_READ_TOKEN: &str = "test-ocpp-read-token";

struct TestHarness {
    ocpp_addr: std::net::SocketAddr,
    api_base: String,
    sessions: conduitd::ocpp::commands::OcppSessionRegistry,
    influx_rx: mpsc::Receiver<ParsedReading>,
}

async fn spawn_harness(
    auth: std::sync::Arc<conduitd::auth::CompositeAuth>,
    registry: IdentityRegistry,
    command_timeout: Duration,
    options: listener::OcppListenerOptions,
) -> TestHarness {
    let ocpp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ocpp_addr = ocpp_listener.local_addr().unwrap();

    let (influx_tx, influx_rx) = mpsc::channel(64);
    let sessions = conduitd::ocpp::commands::OcppSessionRegistry::new(
        command_timeout,
        Some(std::sync::Arc::new(registry.clone())),
    );

    {
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let _ =
                listener::run_with_sessions(ocpp_listener, registry, sessions, influx_tx, options)
                    .await;
        });
    }

    let api_state = conduitd::api::AppState {
        stats: conduitd::mqtt::server::ServerStats::new(),
        influx_flushed: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        influx_failed: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        auth,
        command_subs: std::sync::Arc::new(tokio::sync::RwLock::new(
            std::collections::HashMap::new(),
        )),
        ocpp_sessions: sessions.clone(),
        registry_config: conduitd::config::RegistryConfig {
            url: String::new(),
            api_key: String::new(),
            reload_interval_secs: None,
        },
        admin_token: TEST_ADMIN_TOKEN.to_string(),
        read_token: TEST_READ_TOKEN.to_string(),
        limits: conduitd::config::LimitsConfig {
            max_connections: 64,
            max_payload_bytes: 65536,
            max_topic_depth: 8,
            keep_alive_grace_secs: 30,
            connection_timeout_secs: 10,
        },
        uptime: std::time::Instant::now(),
        tls_enabled: false,
        plain_enabled: false,
    };

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(api_listener, conduitd::api::router(api_state)).await;
    });

    TestHarness {
        ocpp_addr,
        api_base: format!("http://{api_addr}"),
        sessions,
        influx_rx,
    }
}

/// Perform a WebSocket handshake with optional Authorization header.
/// Returns `(status_code, subprotocol_header, www_authenticate_header)`.
async fn handshake_with_auth(
    stream: &mut TcpStream,
    path: &str,
    subprotocol: Option<&str>,
    auth_header: Option<&str>,
) -> (u16, String, Option<String>) {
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
    if let Some(auth) = auth_header {
        req.push_str(&format!("Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await.unwrap();
        buf.push(byte[0]);
        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
    }
    let resp = String::from_utf8(buf).unwrap();
    let mut lines = resp.split("\r\n");
    let status_line = lines.next().unwrap();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut proto = String::new();
    let mut www_auth = None;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("sec-websocket-protocol:") {
            proto = v.trim().to_string();
        } else if lower.starts_with("www-authenticate:") {
            if let Some((_, val)) = line.split_once(':') {
                www_auth = Some(val.trim().to_string());
            }
        }
    }
    (code, proto, www_auth)
}

fn basic_auth_header(user: &str, pass: &str) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}

fn sha256_hex_lower(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Read an inbound server->charger OCPP `CALL` frame `[2, id, action, payload]`.
async fn recv_call(stream: &mut TcpStream) -> (String, String, serde_json::Value) {
    let text = recv_text(stream).await;
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let arr = value.as_array().unwrap();
    assert_eq!(arr[0], 2, "expected CALL frame, got {text}");
    (
        arr[1].as_str().unwrap().to_string(),
        arr[2].as_str().unwrap().to_string(),
        arr[3].clone(),
    )
}

/// Assert no frame arrives on the charger socket within `window`.
async fn assert_no_frame(stream: &mut TcpStream, window: Duration) {
    let mut hdr = [0u8; 2];
    let res = timeout(window, stream.read_exact(&mut hdr)).await;
    assert!(
        res.is_err(),
        "expected zero WebSocket frames, but received bytes: {res:?}"
    );
}

async fn wait_until_connected(
    sessions: &conduitd::ocpp::commands::OcppSessionRegistry,
    ow_id: &str,
) {
    for _ in 0..50 {
        if sessions.is_connected(ow_id).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for OCPP session {ow_id} to register");
}

#[tokio::test]
async fn test_mr2_set_amps_absolute_profile_clamping_and_validation() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["AUTEL01".to_string()]);
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let mut stream = connect(harness.ocpp_addr).await;
    let (code, proto) = handshake(&mut stream, "/ocpp1.6/AUTEL01", Some("ocpp1.6")).await;
    assert_eq!(code, 101);
    assert_eq!(proto, "ocpp1.6");
    wait_until_connected(&harness.sessions, "dev_AUTEL01").await;

    let http = reqwest::Client::new();
    let url = format!("{}/command/dev_AUTEL01", harness.api_base);

    // 1. Happy path: set_amps(16) -> exact Absolute ChargePointMaxProfile -> Accepted -> 200.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "set_amps", "args": { "amps": 16 } }
        }))
        .send();

    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "SetChargingProfile");
        assert_eq!(payload["connectorId"], 0);
        let cp = &payload["csChargingProfiles"];
        assert_eq!(cp["chargingProfileId"], 1);
        assert_eq!(cp["stackLevel"], 0);
        assert_eq!(cp["chargingProfilePurpose"], "ChargePointMaxProfile");
        assert_eq!(cp["chargingProfileKind"], "Absolute");
        assert_ne!(cp["chargingProfileKind"], "Relative");
        assert_eq!(cp["validFrom"], "2020-01-01T00:00:00Z");
        let sched = &cp["chargingSchedule"];
        assert_eq!(sched["startSchedule"], "2020-01-01T00:00:00Z");
        assert_eq!(sched["chargingRateUnit"], "A");
        assert_eq!(
            sched["chargingSchedulePeriod"],
            serde_json::json!([{"startPeriod": 0, "limit": 16.0}])
        );

        let reply = serde_json::json!([3, msg_id, {"status": "Accepted"}]);
        send_text(&mut stream, &reply.to_string()).await;
    });

    let resp = resp.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "Accepted");
    assert_eq!(body["device_id"], "dev_AUTEL01");
    assert_eq!(body["resolved_device_id"], "dev_AUTEL01");
    assert_eq!(body["capability"], "set_amps");
    assert_eq!(body["action"], "SetChargingProfile");
    assert_eq!(body["requested_amps"], 16.0);
    assert_eq!(body["applied_amps"], 16.0);
    assert_eq!(body["clamped"], false);

    // 2. Clamping & precision cases: 0 -> 0.0, 3.5 -> 0.0 (clamped), 40 -> 32.0 (clamped), 16.36 -> 16.4.
    for (req_amps, exp_applied, exp_clamped) in [
        (0.0, 0.0, false),
        (3.5, 0.0, true),
        (40.0, 32.0, true),
        (16.36, 16.4, false),
    ] {
        let req_fut = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": req_amps } }
            }))
            .send();

        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, action, payload) = recv_call(&mut stream).await;
            assert_eq!(action, "SetChargingProfile");
            assert_eq!(
                payload["csChargingProfiles"]["chargingSchedule"]["chargingSchedulePeriod"][0]
                    ["limit"],
                exp_applied
            );
            let reply = serde_json::json!([3, msg_id, {"status": "Accepted"}]);
            send_text(&mut stream, &reply.to_string()).await;
        });

        let resp = resp.unwrap();
        assert_eq!(resp.status(), 200, "req_amps={req_amps}");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["applied_amps"], exp_applied, "req_amps={req_amps}");
        assert_eq!(body["clamped"], exp_clamped, "req_amps={req_amps}");
    }

    // 3. Invalid envelopes / negative / non-numeric / connector_id != 0 -> 400 with zero frames emitted.
    for bad_payload in [
        serde_json::json!({"capability": "set_amps", "args": {"amps": -1}}),
        serde_json::json!({"capability": "set_amps", "args": {"amps": "16"}}),
        serde_json::json!({"capability": "set_amps", "args": {"amps": 16, "connector_id": 1}}),
        serde_json::json!({"capability": "bogus", "args": {}}),
        serde_json::json!({"amps": 16}),
    ] {
        let resp = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": bad_payload }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "bad_payload={bad_payload}");
    }
    assert_no_frame(&mut stream, Duration::from_millis(120)).await;
}

#[tokio::test]
async fn test_mr2_offline_ocpp_503_unknown_404_and_mqtt_offline_409() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let key40 = "0123456789abcdef0123456789abcdef01234567";
    auth.update_registry(vec![
        conduitd::auth::registry::DeviceEntry::ocpp_auth_key_v1(
            "dev_REG_OCPP",
            sha256_hex_lower(key40),
            Some(conduitd::ocpp::ADAPTER_ID.to_string()),
        ),
        conduitd::auth::registry::DeviceEntry::token_v1(
            "dev_SHELLY_OFFLINE",
            sha256_hex_lower("shelly-secret"),
            Some("shelly_gen2_mqtt".to_string()),
        ),
    ]);

    let registry = IdentityRegistry::new(Some(auth.clone()), vec!["STATIC_OCPP".to_string()]);
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(2),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let http = reqwest::Client::new();
    let payload = serde_json::json!({
        "payload": { "capability": "set_amps", "args": { "amps": 16 } }
    });

    // Offline registry-backed OCPP charger -> 503 Service Unavailable.
    let r1 = http
        .post(format!("{}/command/dev_REG_OCPP", harness.api_base))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 503);
    let b1: serde_json::Value = r1.json().await.unwrap();
    assert_eq!(b1["error"], "charger offline");
    assert_eq!(b1["device_id"], "dev_REG_OCPP");

    // Offline static OCPP charger -> 503 Service Unavailable.
    let r2 = http
        .post(format!("{}/command/dev_STATIC_OCPP", harness.api_base))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 503);

    // Offline MQTT device continues returning 409 Conflict (backward compatibility).
    let r3 = http
        .post(format!("{}/command/dev_SHELLY_OFFLINE", harness.api_base))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "id": 1, "method": "Switch.Set" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 409);

    // Unknown device -> 404 Not Found.
    let r4 = http
        .post(format!(
            "{}/command/dev_COMPLETELY_UNKNOWN",
            harness.api_base
        ))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 404);
}

#[tokio::test]
async fn test_mr2_rejected_not_supported_and_callerror_return_502() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["AUTEL_ERR".to_string()]);
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let mut stream = connect(harness.ocpp_addr).await;
    let (code, _) = handshake(&mut stream, "/ocpp1.6/AUTEL_ERR", Some("ocpp1.6")).await;
    assert_eq!(code, 101);
    wait_until_connected(&harness.sessions, "dev_AUTEL_ERR").await;

    let http = reqwest::Client::new();
    let url = format!("{}/command/dev_AUTEL_ERR", harness.api_base);
    let body_req = serde_json::json!({
        "payload": { "capability": "set_amps", "args": { "amps": 16 } }
    });

    // Rejected & NotSupported -> 502 with status surfaced.
    for status in ["Rejected", "NotSupported"] {
        let req_fut = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&body_req)
            .send();
        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, _, _) = recv_call(&mut stream).await;
            let reply = serde_json::json!([3, msg_id, {"status": status}]);
            send_text(&mut stream, &reply.to_string()).await;
        });
        let resp = resp.unwrap();
        assert_eq!(resp.status(), 502, "status={status}");
        let json: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(json["status"], status);
        assert_eq!(json["action"], "SetChargingProfile");
    }

    // CALLERROR -> 502 with error code, description, details surfaced.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&body_req)
        .send();
    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, _, _) = recv_call(&mut stream).await;
        let reply = serde_json::json!([
            4,
            msg_id,
            "PropertyConstraintViolation",
            "limit out of range",
            {"field": "limit"}
        ]);
        send_text(&mut stream, &reply.to_string()).await;
    });
    let resp = resp.unwrap();
    assert_eq!(resp.status(), 502);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(json["ocpp_error_code"], "PropertyConstraintViolation");
    assert_eq!(json["ocpp_error_description"], "limit out of range");
    assert_eq!(json["ocpp_error_details"]["field"], "limit");
}

#[tokio::test]
async fn test_mr2_timeout_504_late_reply_interleaved_heartbeat_and_midflight_disconnect_503() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["AUTEL_FLOW".to_string()]);
    // Short 300ms timeout for the timeout test.
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_millis(300),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let mut stream = connect(harness.ocpp_addr).await;
    let (code, _) = handshake(&mut stream, "/ocpp1.6/AUTEL_FLOW", Some("ocpp1.6")).await;
    assert_eq!(code, 101);
    wait_until_connected(&harness.sessions, "dev_AUTEL_FLOW").await;

    let http = reqwest::Client::new();
    let url = format!("{}/command/dev_AUTEL_FLOW", harness.api_base);
    let body_req = serde_json::json!({
        "payload": { "capability": "set_amps", "args": { "amps": 16 } }
    });

    // 1. Timeout (504) when charger stays silent, followed by late CALLRESULT ignored cleanly.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&body_req)
        .send();
    let (resp, timed_out_msg_id) = tokio::join!(req_fut, async {
        let (msg_id, _, _) = recv_call(&mut stream).await;
        msg_id
    });
    let resp = resp.unwrap();
    assert_eq!(resp.status(), 504);
    let j: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(j["capability"], "set_amps");
    assert_eq!(j["action"], "SetChargingProfile");

    // Late CALLRESULT arrives after caller timed out -> ignored, socket stays alive.
    send_text(
        &mut stream,
        &serde_json::json!([3, timed_out_msg_id, {"status": "Accepted"}]).to_string(),
    )
    .await;

    // 2. Interleaved Heartbeat while SetChargingProfile is in-flight -> both succeed.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&body_req)
        .send();
    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, _) = recv_call(&mut stream).await;
        assert_eq!(action, "SetChargingProfile");
        // Interleave an inbound Heartbeat before replying to SetChargingProfile.
        send_text(&mut stream, r#"[2,"hb-interleaved","Heartbeat",{}]"#).await;
        let (hb_id, hb_payload) = call_result(&mut stream).await;
        assert_eq!(hb_id, "hb-interleaved");
        assert!(hb_payload["currentTime"].is_string());
        // Now reply to SetChargingProfile.
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    assert_eq!(resp.unwrap().status(), 200);

    // 3. Mid-flight disconnect -> immediate 503 (do not wait for 5s timeout).
    let auth2 = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let reg2 = IdentityRegistry::from_static(vec!["AUTEL_DROP".to_string()]);
    let harness2 = spawn_harness(
        auth2,
        reg2,
        Duration::from_secs(5),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let mut drop_stream = connect(harness2.ocpp_addr).await;
    let (code, _) = handshake(&mut drop_stream, "/ocpp1.6/AUTEL_DROP", Some("ocpp1.6")).await;
    assert_eq!(code, 101);
    wait_until_connected(&harness2.sessions, "dev_AUTEL_DROP").await;

    let started = std::time::Instant::now();
    let req_fut = http
        .post(format!("{}/command/dev_AUTEL_DROP", harness2.api_base))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&body_req)
        .send();
    let (resp, ()) = tokio::join!(req_fut, async {
        let (_msg_id, _, _) = recv_call(&mut drop_stream).await;
        drop(drop_stream);
    });
    let elapsed = started.elapsed();
    assert_eq!(resp.unwrap().status(), 503);
    assert!(
        elapsed < Duration::from_secs(2),
        "mid-flight disconnect should fail immediately, took {elapsed:?}"
    );
}

#[tokio::test]
async fn test_mr2_reconnect_race_and_missing_subprotocol_do_not_evict_active_session() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["AUTEL_RACE".to_string()]);
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions::default(),
    )
    .await;

    // Conn 1 connects.
    let mut conn1 = connect(harness.ocpp_addr).await;
    let (code1, _) = handshake(&mut conn1, "/ocpp1.6/AUTEL_RACE", Some("ocpp1.6")).await;
    assert_eq!(code1, 101);
    wait_until_connected(&harness.sessions, "dev_AUTEL_RACE").await;

    // A bogus connection missing the ocpp1.6 subprotocol closes and MUST NOT evict conn1.
    let mut bad_proto = connect(harness.ocpp_addr).await;
    let (code_bad, proto_bad) = handshake(&mut bad_proto, "/ocpp1.6/AUTEL_RACE", None).await;
    assert_eq!(code_bad, 101);
    assert!(proto_bad.is_empty());
    let _ = recv_frame(&mut bad_proto).await;
    drop(bad_proto);
    assert!(harness.sessions.is_connected("dev_AUTEL_RACE").await);

    // Conn 2 connects for the same identity while Conn 1 is still open.
    let mut conn2 = connect(harness.ocpp_addr).await;
    let (code2, _) = handshake(&mut conn2, "/ocpp1.6/AUTEL_RACE", Some("ocpp1.6")).await;
    assert_eq!(code2, 101);
    // Give conn2 a moment to register, then drop conn1.
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(conn1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Conn 2 MUST still be registered and handle commands.
    let http = reqwest::Client::new();
    let req_fut = http
        .post(format!("{}/command/dev_AUTEL_RACE", harness.api_base))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "set_amps", "args": { "amps": 12 } }
        }))
        .send();

    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, _) = recv_call(&mut conn2).await;
        assert_eq!(action, "SetChargingProfile");
        send_text(
            &mut conn2,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    assert_eq!(resp.unwrap().status(), 200);
}

#[tokio::test]
async fn test_mr2_firmware_floor_409_placeholder_strict_and_boot_probe() {
    let http = reqwest::Client::new();

    // 1. Confirmed below floor in BootNotification -> 409 Conflict with ZERO frames emitted.
    {
        let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
        let registry = IdentityRegistry::from_static(vec!["OLD_FW".to_string()]);
        let harness = spawn_harness(
            auth,
            registry,
            Duration::from_secs(2),
            listener::OcppListenerOptions::default(),
        )
        .await;

        let mut stream = connect(harness.ocpp_addr).await;
        let (code, _) = handshake(&mut stream, "/ocpp1.6/OLD_FW", Some("ocpp1.6")).await;
        assert_eq!(code, 101);
        wait_until_connected(&harness.sessions, "dev_OLD_FW").await;

        send_text(
            &mut stream,
            &serde_json::json!([2, "b1", "BootNotification", {
                "chargePointVendor": "Autel",
                "firmwareVersion": "ChargeControl=V1.50.00|PowerControl=V1.20.00"
            }])
            .to_string(),
        )
        .await;
        let (id, _) = call_result(&mut stream).await;
        assert_eq!(id, "b1");

        let resp = http
            .post(format!("{}/command/dev_OLD_FW", harness.api_base))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 16 } }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409);
        let j: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(j["error"], "set_amps unsupported on this firmware");
        assert_eq!(j["charge_control"], "V1.50.00");
        assert_eq!(j["power_control"], "V1.20.00");
        assert_no_frame(&mut stream, Duration::from_millis(120)).await;
    }

    // 2. Unlabeled V0.00.00 placeholder: allowed under default policy, rejected (409) under strict mode.
    for strict in [false, true] {
        let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
        let registry = IdentityRegistry::from_static(vec!["UNK_FW".to_string()]);
        let harness = spawn_harness(
            auth,
            registry,
            Duration::from_secs(2),
            listener::OcppListenerOptions {
                idle_timeout_secs: 30,
                firmware_probe: false,
                firmware_floor_policy: conduitd::ocpp::autel::FirmwareFloorPolicy {
                    strict,
                    ignore_floor: false,
                },
                ..Default::default()
            },
        )
        .await;

        let mut stream = connect(harness.ocpp_addr).await;
        let (code, _) = handshake(&mut stream, "/ocpp1.6/UNK_FW", Some("ocpp1.6")).await;
        assert_eq!(code, 101);
        wait_until_connected(&harness.sessions, "dev_UNK_FW").await;

        send_text(
            &mut stream,
            &serde_json::json!([2, "b1", "BootNotification", {
                "chargePointVendor": "Autel",
                "firmwareVersion": "PFA0102|V0.00.00|V1.38.00||2.4.3.0"
            }])
            .to_string(),
        )
        .await;
        let _ = call_result(&mut stream).await;

        if strict {
            let resp = http
                .post(format!("{}/command/dev_UNK_FW", harness.api_base))
                .bearer_auth(TEST_ADMIN_TOKEN)
                .json(&serde_json::json!({
                    "payload": { "capability": "set_amps", "args": { "amps": 16 } }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 409);
            assert_no_frame(&mut stream, Duration::from_millis(120)).await;
        } else {
            let req_fut = http
                .post(format!("{}/command/dev_UNK_FW", harness.api_base))
                .bearer_auth(TEST_ADMIN_TOKEN)
                .json(&serde_json::json!({
                    "payload": { "capability": "set_amps", "args": { "amps": 16 } }
                }))
                .send();
            let (resp, ()) = tokio::join!(req_fut, async {
                let (msg_id, action, _) = recv_call(&mut stream).await;
                assert_eq!(action, "SetChargingProfile");
                send_text(
                    &mut stream,
                    &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
                )
                .await;
            });
            assert_eq!(resp.unwrap().status(), 200);
        }
    }

    // 3. Optional post-boot GetConfiguration probe:
    //    (a) Probe returns low ChargeControlVersion -> subsequent set_amps rejected 409.
    //    (b) Probe returns CALLERROR -> socket stays healthy and set_amps still succeeds.
    {
        let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
        let registry =
            IdentityRegistry::from_static(vec!["PROBE_LOW".to_string(), "PROBE_ERR".to_string()]);
        let harness = spawn_harness(
            auth,
            registry,
            Duration::from_secs(2),
            listener::OcppListenerOptions {
                idle_timeout_secs: 30,
                firmware_probe: true,
                firmware_floor_policy: conduitd::ocpp::autel::FirmwareFloorPolicy::default(),
                ..Default::default()
            },
        )
        .await;

        // (a) Probe returns ChargeControlVersion = V1.50.00 -> 409.
        let mut s_low = connect(harness.ocpp_addr).await;
        assert_eq!(
            handshake(&mut s_low, "/ocpp1.6/PROBE_LOW", Some("ocpp1.6"))
                .await
                .0,
            101
        );
        wait_until_connected(&harness.sessions, "dev_PROBE_LOW").await;
        send_text(
            &mut s_low,
            &serde_json::json!([2, "b-low", "BootNotification", {
                "firmwareVersion": "PFA0102|V0.00.00|V1.38.00||2.4.3.0"
            }])
            .to_string(),
        )
        .await;
        let (bid, _) = call_result(&mut s_low).await;
        assert_eq!(bid, "b-low");

        let (probe_id, probe_action, probe_payload) = recv_call(&mut s_low).await;
        assert_eq!(probe_action, "GetConfiguration");
        assert_eq!(
            probe_payload["key"],
            serde_json::json!(["ChargeControlVersion", "PowerControlVersion"])
        );
        send_text(
            &mut s_low,
            &serde_json::json!([3, probe_id, {
                "configurationKey": [
                    {"key": "ChargeControlVersion", "readonly": true, "value": "V1.50.00"},
                    {"key": "PowerControlVersion", "readonly": true, "value": "V1.20.00"}
                ]
            }])
            .to_string(),
        )
        .await;
        // Send a Heartbeat to synchronize that the server processed the probe CALLRESULT.
        send_text(&mut s_low, r#"[2,"hb-sync","Heartbeat",{}]"#).await;
        let _ = call_result(&mut s_low).await;

        let resp = http
            .post(format!("{}/command/dev_PROBE_LOW", harness.api_base))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 16 } }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409);
        assert_no_frame(&mut s_low, Duration::from_millis(120)).await;

        // (b) Probe returns CALLERROR -> socket stays alive, set_amps still allowed.
        let mut s_err = connect(harness.ocpp_addr).await;
        assert_eq!(
            handshake(&mut s_err, "/ocpp1.6/PROBE_ERR", Some("ocpp1.6"))
                .await
                .0,
            101
        );
        wait_until_connected(&harness.sessions, "dev_PROBE_ERR").await;
        send_text(
            &mut s_err,
            &serde_json::json!([2, "b-err", "BootNotification", {"firmwareVersion": "V1.38.00"}])
                .to_string(),
        )
        .await;
        let _ = call_result(&mut s_err).await;
        let (probe_id2, probe_action2, _) = recv_call(&mut s_err).await;
        assert_eq!(probe_action2, "GetConfiguration");
        send_text(
            &mut s_err,
            &serde_json::json!([4, probe_id2, "NotSupported", "no vendor keys", {}]).to_string(),
        )
        .await;

        let req_fut = http
            .post(format!("{}/command/dev_PROBE_ERR", harness.api_base))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 16 } }
            }))
            .send();
        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, action, _) = recv_call(&mut s_err).await;
            assert_eq!(action, "SetChargingProfile");
            send_text(
                &mut s_err,
                &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
            )
            .await;
        });
        assert_eq!(resp.unwrap().status(), 200);
    }
}

#[tokio::test]
async fn test_mr2_basic_auth_40hex_registry_and_static_enforcement() {
    let key_lower = "0123456789abcdef0123456789abcdef01234567";
    let key_upper = "0123456789ABCDEF0123456789ABCDEF01234567";
    let key_wrong = "ffffffffffffffffffffffffffffffffffffffff";
    let key_hash = sha256_hex_lower(key_lower);

    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    auth.update_registry(vec![
        conduitd::auth::registry::DeviceEntry::ocpp_auth_key_v1(
            "dev_CHARGER_A",
            key_hash.clone(),
            Some(conduitd::ocpp::ADAPTER_ID.to_string()),
        ),
        // Missing token_hash -> must fail closed with 401.
        conduitd::auth::registry::DeviceEntry {
            dongle: "dev_NO_HASH".to_string(),
            auth: conduitd::ocpp::OCPP_AUTH_KEY_V1.to_string(),
            token_hash: None,
            adapter: Some(conduitd::ocpp::ADAPTER_ID.to_string()),
            category: None,
            model: None,
        },
    ]);

    // Also include CHARGER_A as a keyless static entry to prove registry precedence
    // prevents silent downgrade, plus a static keyed entry STATIC_KEYED.
    let registry = IdentityRegistry::with_static_entries(
        Some(auth.clone()),
        vec![
            conduitd::ocpp::StaticOcppIdentity::keyless("CHARGER_A"),
            conduitd::ocpp::StaticOcppIdentity::with_key("STATIC_KEYED", key_lower).unwrap(),
        ],
    );
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(2),
        listener::OcppListenerOptions::default(),
    )
    .await;

    // 1. Registry-backed: lowercase & uppercase 40-hex succeed (101), including root /ocpp1.6.
    for (path, user, pass) in [
        ("/ocpp1.6/CHARGER_A", "CHARGER_A", key_lower),
        ("/ocpp1.6/CHARGER_A", "CHARGER_A", key_upper),
        ("/ocpp1.6", "CHARGER_A", key_lower),
    ] {
        let mut s = connect(harness.ocpp_addr).await;
        let auth_hdr = basic_auth_header(user, pass);
        let (code, proto, _) =
            handshake_with_auth(&mut s, path, Some("ocpp1.6"), Some(&auth_hdr)).await;
        assert_eq!(code, 101, "path={path} user={user}");
        assert_eq!(proto, "ocpp1.6");
    }

    // 2. Registry-backed failures -> 401 Unauthorized + WWW-Authenticate: Basic realm="OCPP".
    let failure_cases: Vec<(&str, Option<String>)> = vec![
        // Missing Authorization header (proves keyless static entry cannot bypass registry!)
        ("/ocpp1.6/CHARGER_A", None),
        // Wrong 40-hex key
        (
            "/ocpp1.6/CHARGER_A",
            Some(basic_auth_header("CHARGER_A", key_wrong)),
        ),
        // Non-40-hex (39 chars)
        (
            "/ocpp1.6/CHARGER_A",
            Some(basic_auth_header(
                "CHARGER_A",
                "0123456789abcdef0123456789abcdef0123456",
            )),
        ),
        // Non-40-hex (41 chars)
        (
            "/ocpp1.6/CHARGER_A",
            Some(basic_auth_header(
                "CHARGER_A",
                "0123456789abcdef0123456789abcdef012345678",
            )),
        ),
        // Username / path mismatch (even with CHARGER_A's valid key!)
        (
            "/ocpp1.6/CHARGER_A",
            Some(basic_auth_header("CHARGER_B", key_lower)),
        ),
        // Missing token_hash in registry -> fail closed 401
        (
            "/ocpp1.6/NO_HASH",
            Some(basic_auth_header("NO_HASH", key_lower)),
        ),
    ];

    for (path, auth_hdr) in failure_cases {
        let mut s = connect(harness.ocpp_addr).await;
        let (code, _, www_auth) =
            handshake_with_auth(&mut s, path, Some("ocpp1.6"), auth_hdr.as_deref()).await;
        assert_eq!(code, 401, "expected 401 for path={path}");
        assert_eq!(
            www_auth.as_deref(),
            Some("Basic realm=\"OCPP\""),
            "missing WWW-Authenticate for path={path}"
        );
    }

    // 3. Static keyed entry: lower & upper pass (101); wrong & missing fail (401).
    for pass in [key_lower, key_upper] {
        let mut s = connect(harness.ocpp_addr).await;
        let auth_hdr = basic_auth_header("STATIC_KEYED", pass);
        let (code, proto, _) = handshake_with_auth(
            &mut s,
            "/ocpp1.6/STATIC_KEYED",
            Some("ocpp1.6"),
            Some(&auth_hdr),
        )
        .await;
        assert_eq!(code, 101);
        assert_eq!(proto, "ocpp1.6");
    }
    for auth_hdr in [
        None,
        Some(basic_auth_header("STATIC_KEYED", key_wrong)),
        Some(basic_auth_header("OTHER_USER", key_lower)),
    ] {
        let mut s = connect(harness.ocpp_addr).await;
        let (code, _, www_auth) = handshake_with_auth(
            &mut s,
            "/ocpp1.6/STATIC_KEYED",
            Some("ocpp1.6"),
            auth_hdr.as_deref(),
        )
        .await;
        assert_eq!(code, 401);
        assert_eq!(www_auth.as_deref(), Some("Basic realm=\"OCPP\""));
    }

    // 4. Verify /admin/clients never serializes token_hash for ocpp_auth_key_v1 entries.
    let http = reqwest::Client::new();
    let clients_text = http
        .get(format!("{}/admin/clients", harness.api_base))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!clients_text.contains(&key_hash));
    assert!(!clients_text.contains("token_hash"));
    assert!(clients_text.contains("dev_CHARGER_A"));
    assert!(clients_text.contains("ocpp_auth_key_v1"));

    // 5. Verify from_static_with_keys helper constructs a working keyed registry.
    let helper_reg =
        IdentityRegistry::from_static_with_keys(vec![("HELPER1".into(), key_upper.into())])
            .unwrap();
    assert!(matches!(
        helper_reg.resolve_auth("HELPER1"),
        Some(conduitd::ocpp::OcppAuthRequirement::RequiredRawHex40(_))
    ));
}

#[tokio::test]
async fn test_mr2_concurrent_set_amps_correlate_independently() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["CONC_01".to_string()]);
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let mut stream = connect(harness.ocpp_addr).await;
    assert_eq!(
        handshake(&mut stream, "/ocpp1.6/CONC_01", Some("ocpp1.6"))
            .await
            .0,
        101
    );
    wait_until_connected(&harness.sessions, "dev_CONC_01").await;

    let http = reqwest::Client::new();
    let url = format!("{}/command/dev_CONC_01", harness.api_base);

    let fut1 = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "set_amps", "args": { "amps": 10 } }
        }))
        .send();
    let fut2 = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "set_amps", "args": { "amps": 20 } }
        }))
        .send();

    // Receive both CALLs, then reply out-of-order (second first, first second)
    // to prove independent messageId correlation!
    let (r1, r2, ()) = tokio::join!(fut1, fut2, async {
        let (id1, a1, p1) = recv_call(&mut stream).await;
        let (id2, a2, p2) = recv_call(&mut stream).await;
        assert_eq!(a1, "SetChargingProfile");
        assert_eq!(a2, "SetChargingProfile");
        assert_ne!(id1, id2);
        let lim1 = p1["csChargingProfiles"]["chargingSchedule"]["chargingSchedulePeriod"][0]
            ["limit"]
            .as_f64()
            .unwrap();
        let lim2 = p2["csChargingProfiles"]["chargingSchedule"]["chargingSchedulePeriod"][0]
            ["limit"]
            .as_f64()
            .unwrap();
        assert!((lim1 == 10.0 && lim2 == 20.0) || (lim1 == 20.0 && lim2 == 10.0));

        // Reply to second call first with Rejected, first call second with Accepted.
        send_text(
            &mut stream,
            &serde_json::json!([3, id2, {"status": "Rejected"}]).to_string(),
        )
        .await;
        send_text(
            &mut stream,
            &serde_json::json!([3, id1, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });

    let s1 = r1.unwrap().status();
    let s2 = r2.unwrap().status();
    // Exactly one 200 and one 502 regardless of scheduling order.
    assert!(
        (s1 == 200 && s2 == 502) || (s1 == 502 && s2 == 200),
        "expected one 200 and one 502, got s1={s1}, s2={s2}"
    );
}

#[tokio::test]
async fn test_mr2_edge_cases_authz_boundaries_missing_status_and_interleaved_meter_values() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["AUTEL_EDGE".to_string()]);
    let mut harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let mut stream = connect(harness.ocpp_addr).await;
    assert_eq!(
        handshake(&mut stream, "/ocpp1.6/AUTEL_EDGE", Some("ocpp1.6"))
            .await
            .0,
        101
    );
    wait_until_connected(&harness.sessions, "dev_AUTEL_EDGE").await;

    let http = reqwest::Client::new();
    let url = format!("{}/command/dev_AUTEL_EDGE", harness.api_base);
    let valid_body = serde_json::json!({
        "payload": { "capability": "set_amps", "args": { "amps": 16 } }
    });

    // 1. Admin authz enforced on OCPP commands: missing -> 401, read-only token -> 403, qos > 1 -> 400.
    let r_unauth = http.post(&url).json(&valid_body).send().await.unwrap();
    assert_eq!(r_unauth.status(), 401);

    let r_read = http
        .post(&url)
        .bearer_auth(TEST_READ_TOKEN)
        .json(&valid_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_read.status(), 403);

    let r_qos2 = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "set_amps", "args": { "amps": 16 } },
            "qos": 2
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_qos2.status(), 400);
    assert_no_frame(&mut stream, Duration::from_millis(100)).await;

    // 2. Explicit topic (even non-MQTT-ACL) + qos=1 + connector_id=0/null + exact boundary amps.
    for (req_body, exp_applied, exp_clamped) in [
        (
            serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 5.99, "connector_id": 0 } },
                "topic": "SOME/UNRELATED/TOPIC",
                "qos": 1
            }),
            0.0,
            true,
        ),
        (
            serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 6.0, "connector_id": null } }
            }),
            6.0,
            false,
        ),
        (
            serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 32.0 } }
            }),
            32.0,
            false,
        ),
    ] {
        let req_fut = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&req_body)
            .send();
        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, action, payload) = recv_call(&mut stream).await;
            assert_eq!(action, "SetChargingProfile");
            assert_eq!(
                payload["csChargingProfiles"]["chargingProfileKind"],
                "Absolute"
            );
            assert_eq!(
                payload["csChargingProfiles"]["chargingSchedule"]["chargingSchedulePeriod"][0]
                    ["limit"],
                exp_applied
            );
            send_text(
                &mut stream,
                &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
            )
            .await;
        });
        let resp = resp.unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["applied_amps"], exp_applied);
        assert_eq!(body["clamped"], exp_clamped);
    }

    // 3. CALLRESULT with missing or unexpected status -> 502 Bad Gateway.
    for (reply_payload, expected_status) in [
        (serde_json::json!({}), "Unknown"),
        (serde_json::json!({"status": "Scheduled"}), "Scheduled"),
    ] {
        let req_fut = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&valid_body)
            .send();
        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, _, _) = recv_call(&mut stream).await;
            send_text(
                &mut stream,
                &serde_json::json!([3, msg_id, reply_payload]).to_string(),
            )
            .await;
        });
        let resp = resp.unwrap();
        assert_eq!(resp.status(), 502);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["status"], expected_status);
    }

    // 4. Interleaved MeterValues during in-flight SetChargingProfile -> telemetry + 200 OK.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&valid_body)
        .send();
    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, _) = recv_call(&mut stream).await;
        assert_eq!(action, "SetChargingProfile");

        let mv = serde_json::json!([2, "mv-interleaved", "MeterValues", {
            "connectorId": 1,
            "meterValue": [{
                "timestamp": "2026-12-23T10:00:00Z",
                "sampledValue": [
                    {"measurand": "Power.Active.Import", "unit": "kW", "value": "3.68"}
                ]
            }]
        }]);
        send_text(&mut stream, &mv.to_string()).await;
        let (mv_id, _) = call_result(&mut stream).await;
        assert_eq!(mv_id, "mv-interleaved");

        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    assert_eq!(resp.unwrap().status(), 200);

    let reading = timeout(Duration::from_secs(1), harness.influx_rx.recv())
        .await
        .expect("expected interleaved MeterValues reading")
        .expect("influx channel open");
    assert_eq!(reading.ow_id, "dev_AUTEL_EDGE");
    assert!(reading.fields.iter().any(|(k, v)| k == "power_w"
        && matches!(v, conduitd::parser::FieldValue::Float(w) if (*w - 3680.0).abs() < 0.01)));
}

#[tokio::test]
async fn test_mr2_power_control_floor_409_strict_exact_and_ignore_floor_override() {
    let http = reqwest::Client::new();

    // 1. Power Control below V1.19.00 (while Charge Control >= V1.51.00) -> 409 + 0 frames.
    {
        let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
        let registry = IdentityRegistry::from_static(vec!["LOW_PCM".to_string()]);
        let harness = spawn_harness(
            auth,
            registry,
            Duration::from_secs(2),
            listener::OcppListenerOptions::default(),
        )
        .await;

        let mut stream = connect(harness.ocpp_addr).await;
        assert_eq!(
            handshake(&mut stream, "/ocpp1.6/LOW_PCM", Some("ocpp1.6"))
                .await
                .0,
            101
        );
        wait_until_connected(&harness.sessions, "dev_LOW_PCM").await;

        send_text(
            &mut stream,
            &serde_json::json!([2, "b-pcm", "BootNotification", {
                "chargePointVendor": "Autel",
                "firmwareVersion": "ChargeControl=V1.51.00|PowerControl=V1.18.99"
            }])
            .to_string(),
        )
        .await;
        let _ = call_result(&mut stream).await;

        let resp = http
            .post(format!("{}/command/dev_LOW_PCM", harness.api_base))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 16 } }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409);
        let j: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(j["charge_control"], "V1.51.00");
        assert_eq!(j["power_control"], "V1.18.99");
        assert_no_frame(&mut stream, Duration::from_millis(100)).await;
    }

    // 2. Exact floor (V1.51.00 / V1.19.00) under strict=true -> 200 OK.
    {
        let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
        let registry = IdentityRegistry::from_static(vec!["EXACT_FW".to_string()]);
        let harness = spawn_harness(
            auth,
            registry,
            Duration::from_secs(2),
            listener::OcppListenerOptions {
                idle_timeout_secs: 30,
                firmware_probe: false,
                firmware_floor_policy: conduitd::ocpp::autel::FirmwareFloorPolicy {
                    strict: true,
                    ignore_floor: false,
                },
                ..Default::default()
            },
        )
        .await;

        let mut stream = connect(harness.ocpp_addr).await;
        assert_eq!(
            handshake(&mut stream, "/ocpp1.6/EXACT_FW", Some("ocpp1.6"))
                .await
                .0,
            101
        );
        wait_until_connected(&harness.sessions, "dev_EXACT_FW").await;

        send_text(
            &mut stream,
            &serde_json::json!([2, "b-exact", "BootNotification", {
                "firmwareVersion": "ChargeControl=V1.51.00|PowerControl=V1.19.00"
            }])
            .to_string(),
        )
        .await;
        let _ = call_result(&mut stream).await;

        let req_fut = http
            .post(format!("{}/command/dev_EXACT_FW", harness.api_base))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 16 } }
            }))
            .send();
        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, action, _) = recv_call(&mut stream).await;
            assert_eq!(action, "SetChargingProfile");
            send_text(
                &mut stream,
                &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
            )
            .await;
        });
        assert_eq!(resp.unwrap().status(), 200);
    }

    // 3. Confirmed below floor with ignore_floor=true operator override -> 200 OK.
    {
        let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
        let registry = IdentityRegistry::from_static(vec!["OVERRIDE_FW".to_string()]);
        let harness = spawn_harness(
            auth,
            registry,
            Duration::from_secs(2),
            listener::OcppListenerOptions {
                idle_timeout_secs: 30,
                firmware_probe: false,
                firmware_floor_policy: conduitd::ocpp::autel::FirmwareFloorPolicy {
                    strict: false,
                    ignore_floor: true,
                },
                ..Default::default()
            },
        )
        .await;

        let mut stream = connect(harness.ocpp_addr).await;
        assert_eq!(
            handshake(&mut stream, "/ocpp1.6/OVERRIDE_FW", Some("ocpp1.6"))
                .await
                .0,
            101
        );
        wait_until_connected(&harness.sessions, "dev_OVERRIDE_FW").await;

        send_text(
            &mut stream,
            &serde_json::json!([2, "b-ovr", "BootNotification", {
                "firmwareVersion": "ChargeControl=V1.50.00|PowerControl=V1.18.00"
            }])
            .to_string(),
        )
        .await;
        let _ = call_result(&mut stream).await;

        let req_fut = http
            .post(format!("{}/command/dev_OVERRIDE_FW", harness.api_base))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 10 } }
            }))
            .send();
        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, action, _) = recv_call(&mut stream).await;
            assert_eq!(action, "SetChargingProfile");
            send_text(
                &mut stream,
                &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
            )
            .await;
        });
        assert_eq!(resp.unwrap().status(), 200);
    }
}

#[tokio::test]
async fn test_mr2_basic_auth_malformed_hash_nonhex_and_registry_json_sync() {
    use base64::Engine;

    let key_lower = "abcdef0123456789abcdef0123456789abcdef01";
    let key_hash = sha256_hex_lower(key_lower);

    // Parse backend GET /api/devices/authorized JSON containing canonical ocpp_auth_key_v1.
    let reg_json = serde_json::json!({
        "devices": [
            {
                "device_id": "dev_SYNC_OK",
                "auth": "ocpp_auth_key_v1",
                "token_hash": key_hash,
                "adapter": "autel_maxicharger_ocpp16j"
            },
            {
                "device_id": "dev_BAD_HASH",
                "auth": "ocpp_auth_key_v1",
                "token_hash": "not-a-valid-64-char-sha256-hex",
                "adapter": "autel_maxicharger_ocpp16j"
            }
        ]
    });
    let entries = conduitd::auth::registry::parse_registry_json(&reg_json).unwrap();
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    auth.update_registry(entries);

    let registry = IdentityRegistry::new(Some(auth.clone()), Vec::<String>::new());
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(2),
        listener::OcppListenerOptions::default(),
    )
    .await;

    // Valid synced entry succeeds.
    {
        let mut s = connect(harness.ocpp_addr).await;
        let hdr = basic_auth_header("SYNC_OK", key_lower);
        let (code, proto, _) =
            handshake_with_auth(&mut s, "/ocpp1.6/SYNC_OK", Some("ocpp1.6"), Some(&hdr)).await;
        assert_eq!(code, 101);
        assert_eq!(proto, "ocpp1.6");
    }

    // Failure cases -> 401 + WWW-Authenticate: Basic realm="OCPP".
    let colonless = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("SYNC_OK")
    );
    let non_hex_40 = "z".repeat(40);
    for (path, auth_hdr) in [
        // Malformed stored token_hash fails closed (401).
        (
            "/ocpp1.6/BAD_HASH",
            Some(basic_auth_header("BAD_HASH", key_lower)),
        ),
        // 40-char non-hex password rejected.
        (
            "/ocpp1.6/SYNC_OK",
            Some(basic_auth_header("SYNC_OK", &non_hex_40)),
        ),
        // Empty password rejected.
        ("/ocpp1.6/SYNC_OK", Some(basic_auth_header("SYNC_OK", ""))),
        // Colon-less Basic header rejected.
        ("/ocpp1.6/SYNC_OK", Some(colonless)),
        // Non-Basic Authorization scheme rejected.
        ("/ocpp1.6/SYNC_OK", Some(format!("Bearer {key_lower}"))),
    ] {
        let mut s = connect(harness.ocpp_addr).await;
        let (code, _, www_auth) =
            handshake_with_auth(&mut s, path, Some("ocpp1.6"), auth_hdr.as_deref()).await;
        assert_eq!(code, 401, "expected 401 for path={path}");
        assert_eq!(www_auth.as_deref(), Some("Basic realm=\"OCPP\""));
    }

    // Unknown identity returns 404 even when a Basic-Auth header is provided.
    {
        let mut s = connect(harness.ocpp_addr).await;
        let hdr = basic_auth_header("UNKNOWN_CP", key_lower);
        let (code, _, _) =
            handshake_with_auth(&mut s, "/ocpp1.6/UNKNOWN_CP", Some("ocpp1.6"), Some(&hdr)).await;
        assert_eq!(code, 404);
    }
}

#[tokio::test]
async fn test_mr2_security_rework_case_insensitive_auth_and_ws_frame_cap() {
    let key_lower = "0123456789abcdef0123456789abcdef01234567";
    let key_wrong = "ffffffffffffffffffffffffffffffffffffffff";
    let key_hash = sha256_hex_lower(key_lower);

    let static_devices = conduitd::auth::static_devices::StaticDeviceAuth::from_json_str(&format!(
        r#"{{
            "extra_users": {{
                "dev_bad": "not-40-hex",
                "dev_bad_only": "still-not-40-hex",
                "dev_GOOD": "{key_lower}"
            }}
        }}"#
    ))
    .unwrap();

    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::with_static_devices(
        "test-salt".into(),
        static_devices,
    ));
    auth.update_registry(vec![
        conduitd::auth::registry::DeviceEntry::ocpp_auth_key_v1(
            "dev_registered_01",
            key_hash,
            Some(conduitd::ocpp::ADAPTER_ID.to_string()),
        ),
    ]);

    // Bare CONDUIT_OCPP_IDENTITIES entries coexisting with backend registry and StaticDeviceAuth.
    let registry = IdentityRegistry::new(
        Some(auth.clone()),
        vec![
            "registered_01".to_string(),
            "bad".to_string(),
            "GOOD".to_string(),
        ],
    );
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(2),
        listener::OcppListenerOptions::default(),
    )
    .await;

    // 1. Altered-case path /ocpp1.6/REGISTERED_01 against lowercase backend registry
    //    `dev_registered_01` + bare `CONDUIT_OCPP_IDENTITIES=registered_01` MUST NOT
    //    downgrade to keyless None: 401 without key / wrong key, 101 with valid key.
    for auth_hdr in [
        None,
        Some(basic_auth_header("REGISTERED_01", key_wrong)),
        Some(basic_auth_header("registered_01", key_wrong)),
        Some(basic_auth_header("OTHER_CHARGER", key_lower)),
    ] {
        let mut s = connect(harness.ocpp_addr).await;
        let (code, _, www_auth) = handshake_with_auth(
            &mut s,
            "/ocpp1.6/REGISTERED_01",
            Some("ocpp1.6"),
            auth_hdr.as_deref(),
        )
        .await;
        assert_eq!(code, 401, "altered-case registry path must reject unauth");
        assert_eq!(www_auth.as_deref(), Some("Basic realm=\"OCPP\""));
    }

    // Valid key on altered-case path succeeds (101) AND registers under canonical `dev_registered_01`
    // so POST /command/dev_registered_01 routes cleanly!
    {
        let mut s = connect(harness.ocpp_addr).await;
        let hdr = basic_auth_header("REGISTERED_01", key_lower);
        let (code, proto, _) = handshake_with_auth(
            &mut s,
            "/ocpp1.6/REGISTERED_01",
            Some("ocpp1.6"),
            Some(&hdr),
        )
        .await;
        assert_eq!(code, 101);
        assert_eq!(proto, "ocpp1.6");
        wait_until_connected(&harness.sessions, "dev_registered_01").await;

        let http = reqwest::Client::new();
        let req_fut = http
            .post(format!("{}/command/dev_registered_01", harness.api_base))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "set_amps", "args": { "amps": 16 } }
            }))
            .send();
        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, action, _) = recv_call(&mut s).await;
            assert_eq!(action, "SetChargingProfile");
            send_text(
                &mut s,
                &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
            )
            .await;
        });
        let resp = resp.unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["resolved_device_id"], "dev_registered_01");

        // Oversized WebSocket frame (> 64 KiB cap) closes the connection cleanly.
        let oversized = "x".repeat(70 * 1024);
        send_text(&mut s, &oversized).await;
        match recv_frame(&mut s).await {
            None => {}           // clean EOF after server drops oversized frame
            Some((0x8, _)) => {} // WebSocket Close frame (1009 Message Too Big)
            Some((opcode, _)) => {
                panic!("expected close/EOF on oversized >64 KiB frame, got opcode {opcode}");
            }
        }
    }

    // 2. Altered-case path against malformed StaticDeviceAuth entry fails closed (401).
    for (path, auth_hdr) in [
        ("/ocpp1.6/BAD", None),
        ("/ocpp1.6/BAD", Some(basic_auth_header("BAD", key_lower))),
        ("/ocpp1.6/bad", None),
        ("/ocpp1.6/BAD_ONLY", None),
        (
            "/ocpp1.6/BAD_ONLY",
            Some(basic_auth_header("BAD_ONLY", key_lower)),
        ),
    ] {
        let mut s = connect(harness.ocpp_addr).await;
        let (code, _, www_auth) =
            handshake_with_auth(&mut s, path, Some("ocpp1.6"), auth_hdr.as_deref()).await;
        assert_eq!(code, 401, "expected fail-closed 401 for {path}");
        assert_eq!(www_auth.as_deref(), Some("Basic realm=\"OCPP\""));
    }

    // 3. Altered-case path against valid StaticDeviceAuth entry enforces 40-hex key (never None).
    {
        let mut s_noauth = connect(harness.ocpp_addr).await;
        let (code, _, www_auth) =
            handshake_with_auth(&mut s_noauth, "/ocpp1.6/good", Some("ocpp1.6"), None).await;
        assert_eq!(code, 401);
        assert_eq!(www_auth.as_deref(), Some("Basic realm=\"OCPP\""));

        let mut s_ok = connect(harness.ocpp_addr).await;
        let hdr = basic_auth_header("good", key_lower);
        let (code, proto, _) =
            handshake_with_auth(&mut s_ok, "/ocpp1.6/good", Some("ocpp1.6"), Some(&hdr)).await;
        assert_eq!(code, 101);
        assert_eq!(proto, "ocpp1.6");
    }
}

// ---------------------------------------------------------------------------
// MR3 (#259): switch (start/stop), reset, Autel Finishing -> Reset, recovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_mr3_switch_start_default_custom_rejected_validation_and_rbac() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["SN123".to_string()]);
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let mut stream = connect(harness.ocpp_addr).await;
    assert_eq!(
        handshake(&mut stream, "/ocpp1.6/SN123", Some("ocpp1.6"))
            .await
            .0,
        101
    );
    wait_until_connected(&harness.sessions, "dev_SN123").await;

    // Charger reports Preparing on connector 1.
    send_text(
        &mut stream,
        &serde_json::json!([2, "st-1", "StatusNotification", {
            "connectorId": 1,
            "status": "Preparing",
            "errorCode": "NoError"
        }])
        .to_string(),
    )
    .await;
    let (ack_id, _) = call_result(&mut stream).await;
    assert_eq!(ack_id, "st-1");

    let http = reqwest::Client::new();
    let url = format!("{}/command/dev_SN123", harness.api_base);

    // 1. Read-only bearer token -> 403 Forbidden with zero frames emitted (E14).
    let read_resp = http
        .post(&url)
        .bearer_auth(TEST_READ_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": true } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(read_resp.status(), 403);
    assert_no_frame(&mut stream, Duration::from_millis(100)).await;

    // 2. Default switch(on: true) -> RemoteStartTransaction(connectorId: 1, idTag: "openwatt") -> Accepted -> 200 OK.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": true } }
        }))
        .send();

    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "RemoteStartTransaction");
        assert_eq!(payload["connectorId"], 1);
        assert_eq!(payload["idTag"], "openwatt");
        assert!(payload.get("chargingProfile").is_none());
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });

    let resp = resp.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "Accepted");
    assert_eq!(body["device_id"], "dev_SN123");
    assert_eq!(body["resolved_device_id"], "dev_SN123");
    assert_eq!(body["capability"], "switch");
    assert_eq!(body["action"], "RemoteStartTransaction");

    // 3. RemoteStartTransaction.conf {Accepted} must NOT prematurely allocate active_transaction_id.
    let stop_before_start_tx = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": false } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stop_before_start_tx.status(), 409);
    let stop_body: serde_json::Value = stop_before_start_tx.json().await.unwrap();
    assert_eq!(stop_body["code"], "no_active_transaction");
    assert_no_frame(&mut stream, Duration::from_millis(100)).await;

    // 4. Custom id_tag & connector_id + Rejected pass-through -> 200 OK with status: "Rejected".
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": {
                "capability": "switch",
                "args": { "on": true, "id_tag": "RFID-CUSTOM-01", "connector_id": 2 }
            }
        }))
        .send();

    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "RemoteStartTransaction");
        assert_eq!(payload["connectorId"], 2);
        assert_eq!(payload["idTag"], "RFID-CUSTOM-01");
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Rejected"}]).to_string(),
        )
        .await;
    });

    let resp = resp.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "Rejected");
    assert_eq!(body["capability"], "switch");
    assert_eq!(body["action"], "RemoteStartTransaction");

    // 5. Invalid switch args -> 400 Bad Request with zero frames emitted.
    for bad_payload in [
        serde_json::json!({"capability": "switch", "args": {}}),
        serde_json::json!({"capability": "switch", "args": {"on": "yes"}}),
        serde_json::json!({"capability": "switch", "args": {"on": true, "id_tag": ""}}),
        serde_json::json!({"capability": "switch", "args": {"on": true, "id_tag": "123456789012345678901"}}),
        serde_json::json!({"capability": "switch", "args": {"on": true, "id_tag": "bad\ntag"}}),
        serde_json::json!({"capability": "switch", "args": {"on": true, "connector_id": 0}}),
        serde_json::json!({"capability": "switch", "args": {"on": true, "auto_reset": "true"}}),
    ] {
        let r = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": bad_payload }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "bad_payload={bad_payload}");
    }
    assert_no_frame(&mut stream, Duration::from_millis(120)).await;
}

#[tokio::test]
async fn test_mr3_switch_stop_active_tx_no_tx_409_and_energy_delta() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["STOP_01".to_string()]);
    let mut harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions {
            default_id_tag: "OW-CUSTOM".to_string(),
            ..Default::default()
        },
    )
    .await;

    let mut stream = connect(harness.ocpp_addr).await;
    assert_eq!(
        handshake(&mut stream, "/ocpp1.6/STOP_01", Some("ocpp1.6"))
            .await
            .0,
        101
    );
    wait_until_connected(&harness.sessions, "dev_STOP_01").await;

    let http = reqwest::Client::new();
    let url = format!("{}/command/dev_STOP_01", harness.api_base);

    // 1. No active transaction -> 409 Conflict (no_active_transaction), zero frames emitted.
    let no_tx = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": false } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_tx.status(), 409);
    let no_tx_body: serde_json::Value = no_tx.json().await.unwrap();
    assert_eq!(no_tx_body["error"], "no active transaction");
    assert_eq!(no_tx_body["code"], "no_active_transaction");
    assert_eq!(no_tx_body["device_id"], "dev_STOP_01");
    assert_no_frame(&mut stream, Duration::from_millis(100)).await;

    // Verify custom default_id_tag from OcppListenerOptions is used on start.
    let start_req = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": true } }
        }))
        .send();
    let (start_resp, ()) = tokio::join!(start_req, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "RemoteStartTransaction");
        assert_eq!(payload["idTag"], "OW-CUSTOM");
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    assert_eq!(start_resp.unwrap().status(), 200);

    // 2. Charger sends StartTransaction(meterStart: 1000) -> allocates transactionId: 1.
    send_text(
        &mut stream,
        &serde_json::json!([2, "start-1", "StartTransaction", {
            "connectorId": 1,
            "idTag": "OW-CUSTOM",
            "meterStart": 1000
        }])
        .to_string(),
    )
    .await;
    let (ack_id, start_ack) = call_result(&mut stream).await;
    assert_eq!(ack_id, "start-1");
    assert_eq!(start_ack["transactionId"], 1);

    // 3. switch(on: false) -> RemoteStopTransaction(transactionId: 1) -> Accepted -> 200 OK.
    let stop_req = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": false } }
        }))
        .send();
    let (stop_resp, ()) = tokio::join!(stop_req, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "RemoteStopTransaction");
        assert_eq!(payload["transactionId"], 1);
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    let stop_resp = stop_resp.unwrap();
    assert_eq!(stop_resp.status(), 200);
    let stop_json: serde_json::Value = stop_resp.json().await.unwrap();
    assert_eq!(stop_json["status"], "Accepted");
    assert_eq!(stop_json["device_id"], "dev_STOP_01");
    assert_eq!(stop_json["resolved_device_id"], "dev_STOP_01");
    assert_eq!(stop_json["capability"], "switch");
    assert_eq!(stop_json["action"], "RemoteStopTransaction");
    assert_eq!(stop_json["transaction_id"], 1);

    // 4. RemoteStopTransaction.conf {Accepted} does NOT clear active_transaction_id prematurely;
    //    a retry before StopTransaction still targets tx 1 (and Rejected returns 200 OK).
    let stop_req2 = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": false } }
        }))
        .send();
    let (stop_resp2, ()) = tokio::join!(stop_req2, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "RemoteStopTransaction");
        assert_eq!(payload["transactionId"], 1);
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Rejected"}]).to_string(),
        )
        .await;
    });
    let stop_resp2 = stop_resp2.unwrap();
    assert_eq!(stop_resp2.status(), 200);
    let stop_json2: serde_json::Value = stop_resp2.json().await.unwrap();
    assert_eq!(stop_json2["status"], "Rejected");
    assert_eq!(stop_json2["transaction_id"], 1);

    // 5. Charger sends StopTransaction(transactionId: 1, meterStop: 1750) -> clears active tx
    //    and emits energy_session_wh = 750.
    send_text(
        &mut stream,
        &serde_json::json!([2, "stop-1", "StopTransaction", {
            "transactionId": 1,
            "meterStop": 1750
        }])
        .to_string(),
    )
    .await;
    let (stop_ack_id, stop_ack) = call_result(&mut stream).await;
    assert_eq!(stop_ack_id, "stop-1");
    assert_eq!(stop_ack["idTagInfo"]["status"], "Accepted");

    let mut points = Vec::new();
    while let Ok(Some(p)) = timeout(Duration::from_millis(150), harness.influx_rx.recv()).await {
        points.push(p);
    }
    assert!(
        points.iter().any(|p| p
            .fields
            .contains(&("energy_session_wh".to_string(), FieldValue::Integer(750)))),
        "expected energy_session_wh=750 in {points:?}"
    );

    // 6. After StopTransaction, switch(on: false) returns 409 no_active_transaction.
    let after_stop = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": false } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(after_stop.status(), 409);
    assert_no_frame(&mut stream, Duration::from_millis(100)).await;
}

#[tokio::test]
async fn test_mr3_reset_soft_hard_rejected_invalid_and_callerror() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["RST_01".to_string()]);
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let mut stream = connect(harness.ocpp_addr).await;
    assert_eq!(
        handshake(&mut stream, "/ocpp1.6/RST_01", Some("ocpp1.6"))
            .await
            .0,
        101
    );
    wait_until_connected(&harness.sessions, "dev_RST_01").await;

    let http = reqwest::Client::new();
    let url = format!("{}/command/dev_RST_01", harness.api_base);

    // 1. Omitted args -> Reset(Soft), Rejected -> 200 OK, does NOT set reset_pending.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "capability": "reset" } }))
        .send();
    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "Reset");
        assert_eq!(payload["type"], "Soft");
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Rejected"}]).to_string(),
        )
        .await;
    });
    let resp = resp.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "Rejected");
    assert_eq!(body["capability"], "reset");
    assert_eq!(body["action"], "Reset");
    assert_eq!(body["reset_type"], "Soft");

    // Because Reset was Rejected, reset_pending stayed false so switch(on: true) works.
    let sw_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": true } }
        }))
        .send();
    let (sw_resp, ()) = tokio::join!(sw_fut, async {
        let (msg_id, action, _) = recv_call(&mut stream).await;
        assert_eq!(action, "RemoteStartTransaction");
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    assert_eq!(sw_resp.unwrap().status(), 200);

    // 2. Empty args `{}` -> Reset(Soft), Accepted -> 200 OK and sets reset_pending = true.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({ "payload": { "capability": "reset", "args": {} } }))
        .send();
    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "Reset");
        assert_eq!(payload["type"], "Soft");
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    let resp = resp.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "Accepted");
    assert_eq!(body["reset_type"], "Soft");

    // Subsequent switch(on: true) while reset_pending == true -> 409 reset_in_progress.
    let blocked = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": true } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 409);
    let blocked_json: serde_json::Value = blocked.json().await.unwrap();
    assert_eq!(blocked_json["code"], "reset_in_progress");
    assert_no_frame(&mut stream, Duration::from_millis(100)).await;

    // 3. Explicit Hard reset -> Reset(Hard) -> 200 OK.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "reset", "args": { "type": "Hard" } }
        }))
        .send();
    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "Reset");
        assert_eq!(payload["type"], "Hard");
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    let resp = resp.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "Accepted");
    assert_eq!(body["reset_type"], "Hard");

    // 4. Invalid reset types -> 400 Bad Request, zero frames emitted.
    for bad in [
        serde_json::json!({"capability": "reset", "args": {"type": "soft"}}),
        serde_json::json!({"capability": "reset", "args": {"type": "Reboot"}}),
        serde_json::json!({"capability": "reset", "args": {"type": 123}}),
        serde_json::json!({"capability": "reset", "args": "Soft"}),
    ] {
        let r = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({ "payload": bad }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "bad={bad}");
    }
    assert_no_frame(&mut stream, Duration::from_millis(100)).await;

    // 5. CALLERROR on Reset -> 502 Bad Gateway.
    let req_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "reset", "args": { "type": "Soft" } }
        }))
        .send();
    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, _) = recv_call(&mut stream).await;
        assert_eq!(action, "Reset");
        send_text(
            &mut stream,
            &serde_json::json!([4, msg_id, "InternalError", "reset failed", {}]).to_string(),
        )
        .await;
    });
    let resp = resp.unwrap();
    assert_eq!(resp.status(), 502);
    let err_json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(err_json["ocpp_error_code"], "InternalError");
}

#[tokio::test]
async fn test_mr3_autel_finishing_full_recovery_cycle_and_opt_out_and_rejected() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec![
        "AUTEL_FIN".to_string(),
        "AUTEL_NOAUTO".to_string(),
        "AUTEL_REJ".to_string(),
    ]);
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let http = reqwest::Client::new();

    // --- Cycle A: StopTransaction -> Finishing -> switch(on: true) -> 202 Resetting
    //     -> duplicate switch(on: true) -> 409 reset_in_progress -> disconnect/reconnect
    //     -> BootNotification + Preparing -> switch(on: true) -> 200 RemoteStartTransaction ---
    {
        let mut s1 = connect(harness.ocpp_addr).await;
        assert_eq!(
            handshake(&mut s1, "/ocpp1.6/AUTEL_FIN", Some("ocpp1.6"))
                .await
                .0,
            101
        );
        wait_until_connected(&harness.sessions, "dev_AUTEL_FIN").await;

        // Start + Stop transaction -> connector 1 enters Finishing.
        send_text(
            &mut s1,
            &serde_json::json!([2, "st1", "StartTransaction", {"connectorId": 1, "idTag": "openwatt", "meterStart": 100}]).to_string(),
        )
        .await;
        let _ = call_result(&mut s1).await;

        send_text(
            &mut s1,
            &serde_json::json!([2, "sp1", "StopTransaction", {"transactionId": 1, "meterStop": 200}]).to_string(),
        )
        .await;
        let _ = call_result(&mut s1).await;

        send_text(
            &mut s1,
            &serde_json::json!([2, "sn1", "StatusNotification", {"connectorId": 1, "status": "Finishing"}]).to_string(),
        )
        .await;
        let _ = call_result(&mut s1).await;

        // E5: Routine connectorId: 0 Available MUST NOT clobber connector 1's Finishing state!
        send_text(
            &mut s1,
            &serde_json::json!([2, "sn0", "StatusNotification", {"connectorId": 0, "status": "Available"}]).to_string(),
        )
        .await;
        let _ = call_result(&mut s1).await;

        let url = format!("{}/command/dev_AUTEL_FIN", harness.api_base);

        // (a) switch(on: true) (default auto_reset: true) -> emits Reset(Soft) -> 202 Accepted.
        let req_fut = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "switch", "args": { "on": true } }
            }))
            .send();
        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, action, payload) = recv_call(&mut s1).await;
            assert_eq!(action, "Reset");
            assert_eq!(payload["type"], "Soft");
            send_text(
                &mut s1,
                &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
            )
            .await;
        });
        let resp = resp.unwrap();
        assert_eq!(resp.status(), 202);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["status"], "Resetting");
        assert_eq!(body["ocpp_status"], "Accepted");
        assert_eq!(body["device_id"], "dev_AUTEL_FIN");
        assert_eq!(body["resolved_device_id"], "dev_AUTEL_FIN");
        assert_eq!(body["capability"], "switch");
        assert_eq!(body["action"], "Reset");
        assert_eq!(body["reset_type"], "Soft");
        assert_eq!(body["reason"], "connector_finishing_autel_reset");
        assert_eq!(body["retry_after_secs"], 30);

        // (b) Duplicate switch(on: true) before charger disconnects -> 409 reset_in_progress, zero frames.
        let dup = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "switch", "args": { "on": true } }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup.status(), 409);
        let dup_body: serde_json::Value = dup.json().await.unwrap();
        assert_eq!(dup_body["code"], "reset_in_progress");
        assert_eq!(dup_body["device_id"], "dev_AUTEL_FIN");
        assert_no_frame(&mut s1, Duration::from_millis(120)).await;

        // (c) Charger drops socket, reconnects cleanly, sends BootNotification + Preparing.
        drop(s1);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut s2 = connect(harness.ocpp_addr).await;
        assert_eq!(
            handshake(&mut s2, "/ocpp1.6/AUTEL_FIN", Some("ocpp1.6"))
                .await
                .0,
            101
        );
        wait_until_connected(&harness.sessions, "dev_AUTEL_FIN").await;

        send_text(
            &mut s2,
            &serde_json::json!([2, "boot2", "BootNotification", {"chargePointVendor": "Autel"}])
                .to_string(),
        )
        .await;
        let _ = call_result(&mut s2).await;

        send_text(
            &mut s2,
            &serde_json::json!([2, "prep2", "StatusNotification", {"connectorId": 1, "status": "Preparing"}]).to_string(),
        )
        .await;
        let _ = call_result(&mut s2).await;

        // Retry switch(on: true) -> fresh session has reset_pending=false & Preparing -> RemoteStartTransaction -> 200 OK.
        let retry_fut = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "switch", "args": { "on": true } }
            }))
            .send();
        let (retry_resp, ()) = tokio::join!(retry_fut, async {
            let (msg_id, action, payload) = recv_call(&mut s2).await;
            assert_eq!(action, "RemoteStartTransaction");
            assert_eq!(payload["connectorId"], 1);
            assert_eq!(payload["idTag"], "openwatt");
            send_text(
                &mut s2,
                &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
            )
            .await;
        });
        let retry_resp = retry_resp.unwrap();
        assert_eq!(retry_resp.status(), 200);
        let retry_body: serde_json::Value = retry_resp.json().await.unwrap();
        assert_eq!(retry_body["status"], "Accepted");
        assert_eq!(retry_body["action"], "RemoteStartTransaction");
    }

    // --- Cycle B: Separate session with auto_reset: false in Finishing -> 409 with suggested_action, zero frames ---
    {
        let mut s = connect(harness.ocpp_addr).await;
        assert_eq!(
            handshake(&mut s, "/ocpp1.6/AUTEL_NOAUTO", Some("ocpp1.6"))
                .await
                .0,
            101
        );
        wait_until_connected(&harness.sessions, "dev_AUTEL_NOAUTO").await;

        send_text(
            &mut s,
            &serde_json::json!([2, "sn-fin", "StatusNotification", {"connectorId": 1, "status": "Finishing"}]).to_string(),
        )
        .await;
        let _ = call_result(&mut s).await;

        let resp = http
            .post(format!("{}/command/dev_AUTEL_NOAUTO", harness.api_base))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": {
                    "capability": "switch",
                    "args": { "on": true, "auto_reset": false }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "connector_finishing_reset_required");
        assert_eq!(body["connector_state"], "Finishing");
        assert_eq!(
            body["suggested_action"],
            serde_json::json!({"capability": "reset", "args": {"type": "Soft"}})
        );
        assert_eq!(body["device_id"], "dev_AUTEL_NOAUTO");
        assert_no_frame(&mut s, Duration::from_millis(120)).await;
    }

    // --- Cycle C: Auto-reset in Finishing rejected by charger -> 409 finishing_reset_rejected, reset_pending stays false ---
    {
        let mut s = connect(harness.ocpp_addr).await;
        assert_eq!(
            handshake(&mut s, "/ocpp1.6/AUTEL_REJ", Some("ocpp1.6"))
                .await
                .0,
            101
        );
        wait_until_connected(&harness.sessions, "dev_AUTEL_REJ").await;

        send_text(
            &mut s,
            &serde_json::json!([2, "sn-fin-rej", "StatusNotification", {"connectorId": 1, "status": "Finishing"}]).to_string(),
        )
        .await;
        let _ = call_result(&mut s).await;

        let url = format!("{}/command/dev_AUTEL_REJ", harness.api_base);
        let req_fut = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "switch", "args": { "on": true } }
            }))
            .send();
        let (resp, ()) = tokio::join!(req_fut, async {
            let (msg_id, action, payload) = recv_call(&mut s).await;
            assert_eq!(action, "Reset");
            assert_eq!(payload["type"], "Soft");
            send_text(
                &mut s,
                &serde_json::json!([3, msg_id, {"status": "Rejected"}]).to_string(),
            )
            .await;
        });
        let resp = resp.unwrap();
        assert_eq!(resp.status(), 409);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "finishing_reset_rejected");
        assert_eq!(body["ocpp_status"], "Rejected");
        assert_eq!(body["device_id"], "dev_AUTEL_REJ");

        // Because Reset was rejected, reset_pending stayed false so a subsequent retry still emits Reset(Soft).
        let retry_fut = http
            .post(&url)
            .bearer_auth(TEST_ADMIN_TOKEN)
            .json(&serde_json::json!({
                "payload": { "capability": "switch", "args": { "on": true } }
            }))
            .send();
        let (retry_resp, ()) = tokio::join!(retry_fut, async {
            let (msg_id, action, _) = recv_call(&mut s).await;
            assert_eq!(action, "Reset");
            send_text(
                &mut s,
                &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
            )
            .await;
        });
        assert_eq!(retry_resp.unwrap().status(), 202);
    }
}

#[tokio::test]
async fn test_mr3_overlapping_reconnect_and_meter_values_tx_recovery() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["RECOV_01".to_string()]);
    let harness = spawn_harness(
        auth,
        registry,
        Duration::from_secs(3),
        listener::OcppListenerOptions::default(),
    )
    .await;

    // Conn 1 connects, then Conn 2 reconnects overlapping while Conn 1 closes.
    let mut conn1 = connect(harness.ocpp_addr).await;
    assert_eq!(
        handshake(&mut conn1, "/ocpp1.6/RECOV_01", Some("ocpp1.6"))
            .await
            .0,
        101
    );
    wait_until_connected(&harness.sessions, "dev_RECOV_01").await;

    let mut conn2 = connect(harness.ocpp_addr).await;
    assert_eq!(
        handshake(&mut conn2, "/ocpp1.6/RECOV_01", Some("ocpp1.6"))
            .await
            .0,
        101
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(conn1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Conn 2 sends MeterValues carrying transactionId: 7 (mid-charge reconnect recovery).
    send_text(
        &mut conn2,
        &serde_json::json!([2, "mv-rec", "MeterValues", {
            "connectorId": 1,
            "transactionId": 7,
            "meterValue": [{
                "sampledValue": [
                    {"measurand": "Power.Active.Import", "unit": "W", "value": "7400"}
                ]
            }]
        }])
        .to_string(),
    )
    .await;
    let (mv_id, _) = call_result(&mut conn2).await;
    assert_eq!(mv_id, "mv-rec");

    // A stale StopTransaction(transactionId: 99) MUST NOT clear recovered tx 7.
    send_text(
        &mut conn2,
        &serde_json::json!([2, "stale-stop", "StopTransaction", {
            "transactionId": 99,
            "meterStop": 500
        }])
        .to_string(),
    )
    .await;
    let (stale_id, _) = call_result(&mut conn2).await;
    assert_eq!(stale_id, "stale-stop");

    // switch(on: false) targets conn2 with RemoteStopTransaction(transactionId: 7).
    let http = reqwest::Client::new();
    let req_fut = http
        .post(format!("{}/command/dev_RECOV_01", harness.api_base))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": false } }
        }))
        .send();

    let (resp, ()) = tokio::join!(req_fut, async {
        let (msg_id, action, payload) = recv_call(&mut conn2).await;
        assert_eq!(action, "RemoteStopTransaction");
        assert_eq!(payload["transactionId"], 7);
        send_text(
            &mut conn2,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    let resp = resp.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "Accepted");
    assert_eq!(body["transaction_id"], 7);
}

#[tokio::test]
async fn test_mr3_edge_cases_timeout_504_callerror_502_qos_and_post_recovery_stop() {
    let auth = std::sync::Arc::new(conduitd::auth::CompositeAuth::new("test-salt".into()));
    let registry = IdentityRegistry::from_static(vec!["EDGE_01".to_string()]);
    let mut harness = spawn_harness(
        auth,
        registry,
        Duration::from_millis(250),
        listener::OcppListenerOptions::default(),
    )
    .await;

    let mut stream = connect(harness.ocpp_addr).await;
    assert_eq!(
        handshake(&mut stream, "/ocpp1.6/EDGE_01", Some("ocpp1.6"))
            .await
            .0,
        101
    );
    wait_until_connected(&harness.sessions, "dev_EDGE_01").await;

    let http = reqwest::Client::new();
    let url = format!("{}/command/dev_EDGE_01", harness.api_base);

    // 1. qos > 1 rejected with 400 Bad Request even on OCPP targets, zero frames emitted.
    let bad_qos = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "qos": 2,
            "payload": { "capability": "switch", "args": { "on": true } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_qos.status(), 400);
    assert_no_frame(&mut stream, Duration::from_millis(80)).await;

    // 2. switch(on: true) CALLERROR -> 502 Bad Gateway with OCPP error code & description.
    let err_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": true } }
        }))
        .send();
    let (err_resp, ()) = tokio::join!(err_fut, async {
        let (msg_id, action, _) = recv_call(&mut stream).await;
        assert_eq!(action, "RemoteStartTransaction");
        send_text(
            &mut stream,
            &serde_json::json!([4, msg_id, "GenericError", "connector locked", {}]).to_string(),
        )
        .await;
    });
    let err_resp = err_resp.unwrap();
    assert_eq!(err_resp.status(), 502);
    let err_body: serde_json::Value = err_resp.json().await.unwrap();
    assert_eq!(err_body["ocpp_error_code"], "GenericError");
    assert_eq!(err_body["ocpp_error_description"], "connector locked");

    // 3. reset timeout -> 504 Gateway Timeout, and reset_pending stays false.
    let rst_timeout_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "reset", "args": { "type": "Soft" } }
        }))
        .send();
    let (rst_timeout_resp, ()) = tokio::join!(rst_timeout_fut, async {
        let (_msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "Reset");
        assert_eq!(payload["type"], "Soft");
        // Intentionally do not reply to trigger timeout.
    });
    assert_eq!(rst_timeout_resp.unwrap().status(), 504);

    // 4. Autel Finishing auto-reset timeout -> 504, reset_pending stays false so retry succeeds with 202.
    send_text(
        &mut stream,
        &serde_json::json!([2, "sn-fin-edge", "StatusNotification", {
            "connectorId": 1,
            "status": "Finishing"
        }])
        .to_string(),
    )
    .await;
    let _ = call_result(&mut stream).await;

    let fin_timeout_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": true } }
        }))
        .send();
    let (fin_timeout_resp, ()) = tokio::join!(fin_timeout_fut, async {
        let (_msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "Reset");
        assert_eq!(payload["type"], "Soft");
    });
    assert_eq!(fin_timeout_resp.unwrap().status(), 504);

    // Retry while still Finishing: reset_pending was NOT latched on timeout -> emits Reset(Soft) -> 202.
    let fin_retry_fut = http
        .post(&url)
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&serde_json::json!({
            "payload": { "capability": "switch", "args": { "on": true } }
        }))
        .send();
    let (fin_retry_resp, ()) = tokio::join!(fin_retry_fut, async {
        let (msg_id, action, payload) = recv_call(&mut stream).await;
        assert_eq!(action, "Reset");
        assert_eq!(payload["type"], "Soft");
        send_text(
            &mut stream,
            &serde_json::json!([3, msg_id, {"status": "Accepted"}]).to_string(),
        )
        .await;
    });
    assert_eq!(fin_retry_resp.unwrap().status(), 202);

    // 5. MeterValues tx recovery (tx 7) -> StopTransaction(7) emits meter_stop_wh without
    //    fabricating energy_session_wh, and next StartTransaction allocates transactionId: 8.
    send_text(
        &mut stream,
        &serde_json::json!([2, "mv-7", "MeterValues", {
            "connectorId": 1,
            "transactionId": 7,
            "meterValue": [{
                "sampledValue": [{"measurand": "Power.Active.Import", "unit": "W", "value": "3680"}]
            }]
        }])
        .to_string(),
    )
    .await;
    let _ = call_result(&mut stream).await;

    // Drain any prior telemetry points before StopTransaction.
    while timeout(Duration::from_millis(40), harness.influx_rx.recv())
        .await
        .is_ok()
    {}

    send_text(
        &mut stream,
        &serde_json::json!([2, "stop-7", "StopTransaction", {
            "transactionId": 7,
            "meterStop": 25000
        }])
        .to_string(),
    )
    .await;
    let (stop_id, stop_ack) = call_result(&mut stream).await;
    assert_eq!(stop_id, "stop-7");
    assert_eq!(stop_ack["idTagInfo"]["status"], "Accepted");

    let mut stop_points = Vec::new();
    while let Ok(Some(p)) = timeout(Duration::from_millis(100), harness.influx_rx.recv()).await {
        stop_points.push(p);
    }
    assert!(
        stop_points.iter().any(|p| p
            .fields
            .contains(&("meter_stop_wh".to_string(), FieldValue::Integer(25000)))),
        "expected meter_stop_wh=25000 in {stop_points:?}"
    );
    assert!(
        !stop_points
            .iter()
            .any(|p| p.fields.iter().any(|(k, _)| k == "energy_session_wh")),
        "must not fabricate energy_session_wh after MeterValues tx recovery: {stop_points:?}"
    );

    send_text(
        &mut stream,
        &serde_json::json!([2, "start-after-7", "StartTransaction", {
            "connectorId": 1,
            "idTag": "openwatt",
            "meterStart": 25000
        }])
        .to_string(),
    )
    .await;
    let (start_id, start_ack) = call_result(&mut stream).await;
    assert_eq!(start_id, "start-after-7");
    assert_eq!(start_ack["transactionId"], 8);
}
