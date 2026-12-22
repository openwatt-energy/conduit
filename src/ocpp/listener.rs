//! OCPP 1.6-J Central System WebSocket listener.
//!
//! A plain-TCP listener (TLS is terminated by Caddy/nginx in front, per CTO
//! decision OQ-1) that upgrades `GET /ocpp1.6/<identity>` to a WebSocket,
//! negotiates the `ocpp1.6` subprotocol, resolves the charge point identity to an
//! `ow_id`, and forwards inbound CALLs to [`crate::ocpp::handlers`].

use crate::ocpp::session::Session;
use crate::ocpp::{framing, handlers, IdentityRegistry, OCPP_SUBPROTOCOL};
use crate::parser::ParsedReading;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::time::{timeout, Duration};

#[derive(Clone)]
struct OcppAppState {
    registry: Arc<IdentityRegistry>,
    influx_tx: mpsc::Sender<ParsedReading>,
    idle_timeout_secs: u64,
}

/// Bind and serve the OCPP Central System WebSocket listener.
///
/// Runs until the listener fails. Callers typically `tokio::spawn` this and log
/// the returned error.
pub async fn run_ocpp_listener(
    addr: SocketAddr,
    registry: IdentityRegistry,
    influx_tx: mpsc::Sender<ParsedReading>,
    idle_timeout_secs: u64,
) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind OCPP listener {addr}: {e}"))?;
    run(listener, registry, influx_tx, idle_timeout_secs).await
}

/// Serve the OCPP listener on an already-bound TCP listener (used by tests and
/// embedders that manage their own socket).
pub async fn run(
    listener: tokio::net::TcpListener,
    registry: IdentityRegistry,
    influx_tx: mpsc::Sender<ParsedReading>,
    idle_timeout_secs: u64,
) -> Result<(), String> {
    let state = OcppAppState {
        registry: Arc::new(registry),
        influx_tx,
        idle_timeout_secs,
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

async fn ocpp_ws_root(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<OcppAppState>,
) -> Result<Response, StatusCode> {
    ocpp_ws_impl(ws, "", &headers, &state).await
}

async fn ocpp_ws_identity(
    ws: WebSocketUpgrade,
    Path(identity): Path<String>,
    headers: HeaderMap,
    State(state): State<OcppAppState>,
) -> Result<Response, StatusCode> {
    ocpp_ws_impl(ws, &identity, &headers, &state).await
}

async fn ocpp_ws_impl(
    ws: WebSocketUpgrade,
    path_identity: &str,
    headers: &HeaderMap,
    state: &OcppAppState,
) -> Result<Response, StatusCode> {
    let Some(identity) = resolve_identity(path_identity, headers) else {
        return Err(StatusCode::NOT_FOUND);
    };
    if !state.registry.is_authorized(&identity) {
        tracing::debug!(identity = %identity, "rejecting unknown OCPP charge point identity");
        return Err(StatusCode::NOT_FOUND);
    }

    let ow_id = crate::ocpp::ow_id_from_identity(&identity);
    let negotiates_ocpp = offered_subprotocols(headers)
        .iter()
        .any(|p| p.eq_ignore_ascii_case(OCPP_SUBPROTOCOL));

    let state = state.clone();
    if negotiates_ocpp {
        Ok(ws
            .protocols([OCPP_SUBPROTOCOL])
            .on_upgrade(move |socket| handle_socket(socket, ow_id, state)))
    } else {
        // Complete the handshake without the subprotocol header, then close.
        tracing::debug!(identity = %identity, "no acceptable OCPP subprotocol; closing");
        Ok(ws.on_upgrade(move |socket| async move {
            let _ = socket.close().await;
        }))
    }
}

/// Resolve the charge point identity from the URL last segment, falling back to
/// the HTTP Basic auth username. Returns `None` when neither is valid.
fn resolve_identity(path_identity: &str, headers: &HeaderMap) -> Option<String> {
    let trimmed = path_identity.trim_matches('/');
    if !trimmed.is_empty() {
        return crate::ocpp::is_valid_identity(trimmed).then(|| trimmed.to_string());
    }

    let basic = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(decode_basic_username)?;
    crate::ocpp::is_valid_identity(&basic).then_some(basic)
}

fn offered_subprotocols(headers: &HeaderMap) -> Vec<String> {
    headers
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default()
}

fn decode_basic_username(encoded: &str) -> Option<String> {
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let creds = String::from_utf8(decoded).ok()?;
    let user = creds.split_once(':').map(|(u, _)| u).unwrap_or(&creds);
    if user.is_empty() {
        None
    } else {
        Some(user.to_string())
    }
}

/// Per-connection read loop: parse inbound CALLs, run the handler, ACK with a
/// CALLRESULT, and forward telemetry to the InfluxDB writer.
async fn handle_socket(mut socket: WebSocket, ow_id: String, state: OcppAppState) {
    let mut session = Session::new(ow_id);
    let idle = Duration::from_secs(state.idle_timeout_secs.max(1));

    loop {
        let msg = match timeout(idle, socket.recv()).await {
            Ok(Some(Ok(msg))) => msg,
            Ok(Some(Err(e))) => {
                tracing::debug!(error = %e, "OCPP WebSocket read error");
                break;
            }
            Ok(None) => break,
            Err(_) => {
                tracing::debug!("OCPP WebSocket idle timeout");
                break;
            }
        };

        match msg {
            Message::Text(text) => {
                let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
                match framing::parse(&text) {
                    Ok(Some(framing::Frame::Call {
                        message_id,
                        action,
                        payload,
                    })) => {
                        let handled = handlers::handle_call(&mut session, &action, &payload, now);
                        for reading in handled.readings {
                            if state.influx_tx.send(reading).await.is_err() {
                                tracing::warn!("OCPP InfluxDB writer closed; dropping telemetry");
                            }
                        }
                        let response = framing::call_result(&message_id, &handled.response);
                        if socket.send(Message::Text(response)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(_)) => {} // inbound CALLRESULT/CALLERROR: ignore
                    Ok(None) => {}    // unknown message type id: ignore
                    Err(e) => {
                        tracing::debug!(error = %e, "malformed OCPP frame ignored");
                    }
                }
            }
            Message::Binary(_) => {} // OCPP-J uses text frames; ignore binary
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_identity_from_path_and_basic_auth() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            resolve_identity("SN123", &headers).as_deref(),
            Some("SN123")
        );
        assert_eq!(
            resolve_identity("/SN123/", &headers).as_deref(),
            Some("SN123")
        );
        // Invalid path identity falls through to Basic auth.
        assert_eq!(resolve_identity("a/b", &headers), None);

        headers.insert(
            AUTHORIZATION,
            "Basic dXNlcjpwYXNz".parse().unwrap(), // "user:pass"
        );
        assert_eq!(resolve_identity("", &headers).as_deref(), Some("user"));
        // Path segment wins over Basic auth.
        assert_eq!(
            resolve_identity("SN123", &headers).as_deref(),
            Some("SN123")
        );
    }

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
    fn test_decode_basic_username() {
        assert_eq!(
            decode_basic_username("dXNlcjpwYXNz").as_deref(),
            Some("user")
        );
        assert_eq!(
            decode_basic_username("bm9jb2xvbg==").as_deref(),
            Some("nocolon")
        );
        assert_eq!(decode_basic_username("!!!!"), None);
    }
}
