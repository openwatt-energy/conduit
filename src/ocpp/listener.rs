//! OCPP 1.6-J Central System WebSocket listener.
//!
//! A plain-TCP listener (TLS is terminated by Caddy/nginx in front, per CTO
//! decision OQ-1) that upgrades `GET /ocpp1.6/<identity>` to a WebSocket,
//! enforces OCPP 1.6-J Security Profile 2 HTTP Basic-Auth 40-hex key
//! validation when configured, negotiates the `ocpp1.6` subprotocol, registers
//! the active session in [`OcppSessionRegistry`], and runs a full-duplex
//! `tokio::select!` loop handling both inbound charger `CALL`s and outbound
//! Central System downlink `CALL`s with `messageId` correlation.

use crate::ocpp::autel::{self, FirmwareFloorPolicy};
use crate::ocpp::commands::{
    self, CommandDispatchError, CommandMetadata, DispatchedCommandResult, OcppOutboundRequest,
    OcppReply, OcppSessionRegistry, DEFAULT_ID_TAG, SESSION_COMMAND_QUEUE_CAPACITY,
};
use crate::ocpp::session::{PendingCall, Session};
use crate::ocpp::{
    framing, handlers, normalize_auth_key_hex40, IdentityRegistry, OcppAuthRequirement,
    OCPP_SUBPROTOCOL,
};
use crate::parser::ParsedReading;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;
use tokio::time::Duration;

/// Maximum inbound WebSocket message and frame size (64 KiB).
/// OCPP 1.6-J JSON frames are typically a few hundred bytes; capping explicitly
/// prevents oversized untrusted frames from allocating up to tungstenite's
/// 64 MiB default per connection.
const MAX_WS_MESSAGE_BYTES: usize = 64 * 1024;

/// Runtime options for the OCPP WebSocket listener.
#[derive(Clone, Debug)]
pub struct OcppListenerOptions {
    pub idle_timeout_secs: u64,
    pub firmware_probe: bool,
    pub firmware_floor_policy: FirmwareFloorPolicy,
    pub default_id_tag: String,
}

impl Default for OcppListenerOptions {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 300,
            firmware_probe: false,
            firmware_floor_policy: FirmwareFloorPolicy::default(),
            default_id_tag: DEFAULT_ID_TAG.to_string(),
        }
    }
}

#[derive(Clone)]
struct OcppAppState {
    registry: Arc<IdentityRegistry>,
    sessions: OcppSessionRegistry,
    influx_tx: mpsc::Sender<ParsedReading>,
    options: OcppListenerOptions,
}

/// Bind and serve the OCPP Central System WebSocket listener.
///
/// Runs until the listener fails. Callers typically `tokio::spawn` this and log
/// the returned error.
pub async fn run_ocpp_listener(
    addr: SocketAddr,
    registry: IdentityRegistry,
    sessions: OcppSessionRegistry,
    influx_tx: mpsc::Sender<ParsedReading>,
    options: OcppListenerOptions,
) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind OCPP listener {addr}: {e}"))?;
    run_with_sessions(listener, registry, sessions, influx_tx, options).await
}

/// Serve the OCPP listener on an already-bound TCP listener with a shared
/// [`OcppSessionRegistry`] and full [`OcppListenerOptions`].
pub async fn run_with_sessions(
    listener: tokio::net::TcpListener,
    registry: IdentityRegistry,
    sessions: OcppSessionRegistry,
    influx_tx: mpsc::Sender<ParsedReading>,
    options: OcppListenerOptions,
) -> Result<(), String> {
    let state = OcppAppState {
        registry: Arc::new(registry),
        sessions,
        influx_tx,
        options,
    };

    let app = Router::new()
        .route("/ocpp1.6", get(ocpp_ws_root))
        .route("/ocpp1.6/:identity", get(ocpp_ws_identity))
        .with_state(state);

    let local = listener
        .local_addr()
        .map_err(|e| format!("OCPP listener local_addr: {e}"))?;
    tracing::info!(addr = %local, "OCPP 1.6-J Central System listener started");
    axum::serve(listener, app)
        .await
        .map_err(|e| format!("OCPP listener error: {e}"))
}

/// Serve the OCPP listener on an already-bound TCP listener using default
/// options and a standalone empty session registry (MR1-compatible helper).
pub async fn run(
    listener: tokio::net::TcpListener,
    registry: IdentityRegistry,
    influx_tx: mpsc::Sender<ParsedReading>,
    idle_timeout_secs: u64,
) -> Result<(), String> {
    let options = OcppListenerOptions {
        idle_timeout_secs,
        ..Default::default()
    };
    run_with_sessions(
        listener,
        registry,
        OcppSessionRegistry::empty(),
        influx_tx,
        options,
    )
    .await
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(WWW_AUTHENTICATE, "Basic realm=\"OCPP\"")],
    )
        .into_response()
}

fn not_found_response() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

async fn ocpp_ws_root(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<OcppAppState>,
) -> Response {
    ocpp_ws_impl(ws, "", &headers, &state).await
}

async fn ocpp_ws_identity(
    ws: WebSocketUpgrade,
    Path(identity): Path<String>,
    headers: HeaderMap,
    State(state): State<OcppAppState>,
) -> Response {
    ocpp_ws_impl(ws, &identity, &headers, &state).await
}

async fn ocpp_ws_impl(
    ws: WebSocketUpgrade,
    path_identity: &str,
    headers: &HeaderMap,
    state: &OcppAppState,
) -> Response {
    let basic_creds = extract_basic_credentials(headers);

    // 1. Resolve identity: path segment if non-empty, else Basic-Auth username.
    let trimmed_path = path_identity.trim_matches('/');
    let (identity, from_path) = if !trimmed_path.is_empty() {
        if !crate::ocpp::is_valid_identity(trimmed_path) {
            return not_found_response();
        }
        (trimmed_path.to_string(), true)
    } else if let Some((ref user, _)) = basic_creds {
        if !crate::ocpp::is_valid_identity(user) {
            return not_found_response();
        }
        (user.clone(), false)
    } else {
        return not_found_response();
    };

    // 2. Authorize identity existence and resolve canonical ow_id.
    let Some((ow_id, auth_req)) = state.registry.resolve_identity(&identity) else {
        tracing::debug!(identity = %identity, "rejecting unknown OCPP charge point identity");
        return not_found_response();
    };

    // 3. Cross-identity username check: if both path identity and Basic-Auth
    //    username are present, they must match (case-insensitively, consistent
    //    with IdentityRegistry).
    if from_path {
        if let Some((ref basic_user, _)) = basic_creds {
            if !basic_user.eq_ignore_ascii_case(&identity) {
                tracing::warn!(
                    identity = %identity,
                    "OCPP Basic-Auth username does not match URL path identity"
                );
                return unauthorized_response();
            }
        }
    }

    // 4. Validate 40-hex Authorization Key when required for this identity.
    //    Never log the presented header, password, or expected key/hash.
    let presented_password = basic_creds.as_ref().and_then(|(_, pass)| pass.as_deref());
    if !verify_auth_requirement(&identity, &auth_req, presented_password) {
        return unauthorized_response();
    }

    // 5. Subprotocol negotiation (unchanged from MR1) with explicit 64 KiB WS cap.
    let negotiates_ocpp = offered_subprotocols(headers)
        .iter()
        .any(|p| p.eq_ignore_ascii_case(OCPP_SUBPROTOCOL));

    let ws = ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES);

    let state = state.clone();
    if negotiates_ocpp {
        ws.protocols([OCPP_SUBPROTOCOL])
            .on_upgrade(move |socket| handle_socket(socket, ow_id, state))
    } else {
        // Complete the handshake without the subprotocol header, then close.
        // Never registers in OcppSessionRegistry (nor evicts an active session).
        tracing::debug!(identity = %identity, "no acceptable OCPP subprotocol; closing");
        ws.on_upgrade(move |socket| async move {
            let _ = socket.close().await;
        })
    }
}

/// Constant-time verification of the OCPP 1.6-J 40-hex Basic-Auth key.
fn verify_auth_requirement(
    identity: &str,
    req: &OcppAuthRequirement,
    presented_password: Option<&str>,
) -> bool {
    match req {
        OcppAuthRequirement::None => true,
        OcppAuthRequirement::InvalidConfig => {
            tracing::warn!(
                identity = %identity,
                "OCPP identity has missing or invalid stored auth key/hash; failing closed"
            );
            false
        }
        OcppAuthRequirement::RequiredSha256(expected_digest) => {
            let Some(normalized) = presented_password.and_then(normalize_auth_key_hex40) else {
                tracing::warn!(
                    identity = %identity,
                    "OCPP Basic-Auth key missing or not 40-hex"
                );
                return false;
            };
            let actual = Sha256::digest(normalized);
            let ok = crate::auth::constant_time_eq(expected_digest, &actual);
            if !ok {
                tracing::warn!(identity = %identity, "OCPP Basic-Auth key mismatch");
            }
            ok
        }
        OcppAuthRequirement::RequiredRawHex40(expected_key) => {
            let Some(normalized) = presented_password.and_then(normalize_auth_key_hex40) else {
                tracing::warn!(
                    identity = %identity,
                    "OCPP Basic-Auth key missing or not 40-hex"
                );
                return false;
            };
            let ok = crate::auth::constant_time_eq(expected_key, &normalized);
            if !ok {
                tracing::warn!(identity = %identity, "OCPP Basic-Auth key mismatch");
            }
            ok
        }
    }
}

fn offered_subprotocols(headers: &HeaderMap) -> Vec<String> {
    headers
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default()
}

fn extract_basic_credentials(headers: &HeaderMap) -> Option<(String, Option<String>)> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    decode_basic_credentials(encoded.trim())
}

fn decode_basic_credentials(encoded: &str) -> Option<(String, Option<String>)> {
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let creds = String::from_utf8(decoded).ok()?;
    if let Some((user, pass)) = creds.split_once(':') {
        if user.is_empty() {
            None
        } else {
            Some((user.to_string(), Some(pass.to_string())))
        }
    } else if creds.is_empty() {
        None
    } else {
        Some((creds, None))
    }
}

/// Per-connection full-duplex loop: multiplex inbound charger frames, outbound
/// downlink commands from [`OcppSessionRegistry`], and idle timeout.
async fn handle_socket(mut socket: WebSocket, ow_id: String, state: OcppAppState) {
    let mut session = Session::new(ow_id.clone());
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<OcppOutboundRequest>(SESSION_COMMAND_QUEUE_CAPACITY);
    let conn_id = state.sessions.register(ow_id.clone(), cmd_tx).await;

    let idle = Duration::from_secs(state.options.idle_timeout_secs.max(1));
    let idle_sleep = tokio::time::sleep(idle);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            maybe_msg = socket.recv() => {
                let msg = match maybe_msg {
                    Some(Ok(msg)) => msg,
                    Some(Err(e)) => {
                        tracing::debug!(ow_id = %session.ow_id, error = %e, "OCPP WebSocket read error");
                        break;
                    }
                    None => break,
                };
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);

                match msg {
                    Message::Text(text) => {
                        if !handle_inbound_text(&mut socket, &mut session, conn_id, &text, &state)
                            .await
                        {
                            break;
                        }
                    }
                    Message::Binary(_) => {} // OCPP-J uses text frames; ignore binary
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Close(_) => break,
                }
            }
            maybe_req = cmd_rx.recv() => {
                let Some(req) = maybe_req else {
                    break;
                };
                if !handle_outbound_request(&mut socket, &mut session, req, &state).await {
                    break;
                }
            }
            () = &mut idle_sleep => {
                tracing::debug!(ow_id = %session.ow_id, "OCPP WebSocket idle timeout");
                break;
            }
        }
    }

    // Fail any in-flight pending CALLs and queued commands immediately so HTTP
    // callers get 503 without waiting for timeout.
    session.fail_all_pending();
    cmd_rx.close();
    while let Ok(req) = cmd_rx.try_recv() {
        let _ = req
            .reply_tx
            .send(Err(CommandDispatchError::ChargerDisconnected));
    }
    // Reconnect race guard: remove only if this task's connection_id is still active.
    state.sessions.unregister(&ow_id, conn_id).await;
}

/// Process one inbound text frame. Returns `false` if the socket write failed
/// and the connection loop should terminate.
async fn handle_inbound_text(
    socket: &mut WebSocket,
    session: &mut Session,
    conn_id: u64,
    text: &str,
    state: &OcppAppState,
) -> bool {
    let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    match framing::parse(text) {
        Ok(Some(framing::Frame::Call {
            message_id,
            action,
            payload,
        })) => {
            let handled = handlers::handle_call(session, &action, &payload, now);
            if action == "BootNotification" {
                state
                    .sessions
                    .update_boot_metadata(
                        &session.ow_id,
                        conn_id,
                        session.vendor.clone(),
                        session.model.clone(),
                    )
                    .await;
            }
            for reading in handled.readings {
                if state.influx_tx.send(reading).await.is_err() {
                    tracing::warn!("OCPP InfluxDB writer closed; dropping telemetry");
                }
            }
            let response = framing::call_result(&message_id, &handled.response);
            if socket.send(Message::Text(response)).await.is_err() {
                return false;
            }

            // Optional post-boot GetConfiguration probe for Autel module versions.
            if action == "BootNotification" && state.options.firmware_probe {
                let probe_id = session.next_message_id();
                if session
                    .insert_pending(
                        probe_id.clone(),
                        PendingCall::FirmwareProbe {
                            created_at: Instant::now(),
                        },
                    )
                    .is_ok()
                {
                    let probe_frame = framing::call(
                        &probe_id,
                        "GetConfiguration",
                        &autel::build_firmware_probe_payload(),
                    );
                    if socket.send(Message::Text(probe_frame)).await.is_err() {
                        session.take_pending(&probe_id);
                        return false;
                    }
                }
            }
        }
        Ok(Some(framing::Frame::CallResult {
            message_id,
            payload,
        })) => {
            session.touch();
            match session.take_pending(&message_id) {
                Some(PendingCall::Command {
                    capability,
                    action,
                    metadata,
                    reply_tx,
                }) => {
                    if matches!(
                        metadata,
                        CommandMetadata::Reset { .. } | CommandMetadata::SwitchAutoReset { .. }
                    ) && payload.get("status").and_then(|v| v.as_str()) == Some("Accepted")
                    {
                        session.reset_pending = true;
                    }
                    let _ = reply_tx.send(Ok(DispatchedCommandResult {
                        ow_id: session.ow_id.clone(),
                        capability,
                        action,
                        metadata,
                        reply: OcppReply::CallResult(payload),
                    }));
                }
                Some(PendingCall::FirmwareProbe { .. }) => {
                    let probed = autel::parse_get_configuration_modules(&payload);
                    session.module_versions.merge(probed);
                    tracing::debug!(
                        ow_id = %session.ow_id,
                        charge_control = ?session.module_versions.charge_control,
                        power_control = ?session.module_versions.power_control,
                        "OCPP GetConfiguration firmware probe completed"
                    );
                }
                None => {
                    // Orphaned/unknown message_id (e.g. late reply after timeout): ignore benignly.
                }
            }
        }
        Ok(Some(framing::Frame::CallError {
            message_id,
            error_code,
            error_description,
            error_details,
        })) => {
            session.touch();
            match session.take_pending(&message_id) {
                Some(PendingCall::Command {
                    capability,
                    action,
                    metadata,
                    reply_tx,
                }) => {
                    let _ = reply_tx.send(Ok(DispatchedCommandResult {
                        ow_id: session.ow_id.clone(),
                        capability,
                        action,
                        metadata,
                        reply: OcppReply::CallError {
                            error_code,
                            error_description,
                            error_details,
                        },
                    }));
                }
                Some(PendingCall::FirmwareProbe { .. }) => {
                    tracing::debug!(
                        ow_id = %session.ow_id,
                        error_code = %error_code,
                        "OCPP GetConfiguration firmware probe returned CALLERROR; leaving module versions unchanged"
                    );
                }
                None => {
                    // Unknown/late CALLERROR: ignore benignly.
                }
            }
        }
        Ok(None) => {} // unknown message type id: ignore
        Err(e) => {
            tracing::debug!(ow_id = %session.ow_id, error = %e, "malformed OCPP frame ignored");
        }
    }
    true
}

/// Build and send one outbound downlink `CALL`. Returns `false` if the socket
/// write failed and the connection loop should terminate.
async fn handle_outbound_request(
    socket: &mut WebSocket,
    session: &mut Session,
    req: OcppOutboundRequest,
    state: &OcppAppState,
) -> bool {
    let outbound = match commands::build_call(
        session,
        &req.command,
        &state.options.firmware_floor_policy,
        &state.options.default_id_tag,
    ) {
        Ok(call) => call,
        Err(dispatch_err) => {
            let _ = req.reply_tx.send(Err(dispatch_err));
            return true;
        }
    };

    let msg_id = session.next_message_id();
    let frame = framing::call(&msg_id, outbound.action, &outbound.payload);
    let pending = PendingCall::Command {
        capability: outbound.capability,
        action: outbound.action,
        metadata: outbound.metadata,
        reply_tx: req.reply_tx,
    };

    if let Err(PendingCall::Command { reply_tx, .. }) =
        session.insert_pending(msg_id.clone(), pending)
    {
        let _ = reply_tx.send(Err(CommandDispatchError::ChargerBusy));
        return true;
    }

    if socket.send(Message::Text(frame)).await.is_err() {
        if let Some(PendingCall::Command { reply_tx, .. }) = session.take_pending(&msg_id) {
            let _ = reply_tx.send(Err(CommandDispatchError::ChargerDisconnected));
        }
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_offered_subprotocols_parsing() {
        let mut headers = HeaderMap::new();
        headers.insert(SEC_WEBSOCKET_PROTOCOL, "ocpp1.6, chat".parse().unwrap());
        assert_eq!(offered_subprotocols(&headers), vec!["ocpp1.6", "chat"]);
        assert_eq!(
            offered_subprotocols(&HeaderMap::new()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn test_decode_and_extract_basic_credentials() {
        // "user:pass"
        assert_eq!(
            decode_basic_credentials("dXNlcjpwYXNz"),
            Some(("user".to_string(), Some("pass".to_string())))
        );
        // "nocolon"
        assert_eq!(
            decode_basic_credentials("bm9jb2xvbg=="),
            Some(("nocolon".to_string(), None))
        );
        // ":onlypass" -> empty username rejected
        assert_eq!(decode_basic_credentials("Om9ubHlwYXNz"), None);
        // invalid base64
        assert_eq!(decode_basic_credentials("!!!!"), None);

        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, "Basic dXNlcjpwYXNz".parse().unwrap());
        assert_eq!(
            extract_basic_credentials(&headers),
            Some(("user".to_string(), Some("pass".to_string())))
        );
        headers.insert(AUTHORIZATION, "Bearer something".parse().unwrap());
        assert_eq!(extract_basic_credentials(&headers), None);
    }

    #[test]
    fn test_verify_auth_requirement_matrix() {
        let key_lower = "0123456789abcdef0123456789abcdef01234567";
        let key_upper = "0123456789ABCDEF0123456789ABCDEF01234567";
        let key_wrong = "ffffffffffffffffffffffffffffffffffffffff";

        // Keyless static
        assert!(verify_auth_requirement(
            "SN1",
            &OcppAuthRequirement::None,
            None
        ));

        // InvalidConfig fails closed
        assert!(!verify_auth_requirement(
            "SN1",
            &OcppAuthRequirement::InvalidConfig,
            Some(key_lower)
        ));

        // RequiredRawHex40: accepts lower & upper, rejects wrong/missing/non-40-hex
        let raw_req =
            OcppAuthRequirement::RequiredRawHex40(normalize_auth_key_hex40(key_lower).unwrap());
        assert!(verify_auth_requirement("SN1", &raw_req, Some(key_lower)));
        assert!(verify_auth_requirement("SN1", &raw_req, Some(key_upper)));
        assert!(!verify_auth_requirement("SN1", &raw_req, Some(key_wrong)));
        assert!(!verify_auth_requirement("SN1", &raw_req, None));
        assert!(!verify_auth_requirement("SN1", &raw_req, Some("short")));

        // RequiredSha256: SHA-256 of lowercased 40-hex key
        let digest: [u8; 32] = Sha256::digest(key_lower.as_bytes()).into();
        let sha_req = OcppAuthRequirement::RequiredSha256(digest);
        assert!(verify_auth_requirement("SN1", &sha_req, Some(key_lower)));
        assert!(verify_auth_requirement("SN1", &sha_req, Some(key_upper)));
        assert!(!verify_auth_requirement("SN1", &sha_req, Some(key_wrong)));
        assert!(!verify_auth_requirement("SN1", &sha_req, None));
        assert!(!verify_auth_requirement(
            "SN1",
            &sha_req,
            Some("0123456789abcdef0123456789abcdef0123456") // 39 chars
        ));
    }
}
