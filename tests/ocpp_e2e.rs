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
