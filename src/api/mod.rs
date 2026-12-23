pub mod classification;

use crate::auth::{constant_time_eq, is_p1_hex6, AuthProvider, CompositeAuth};
use crate::config::{LimitsConfig, RegistryConfig};
use crate::mqtt::protocol::Packet;
use crate::mqtt::server::ServerStats;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Json, Response};
use axum::routing::{get, post};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

#[derive(Clone)]
pub struct AppState {
    pub stats: ServerStats,
    pub influx_flushed: Arc<std::sync::atomic::AtomicUsize>,
    pub influx_failed: Arc<std::sync::atomic::AtomicUsize>,
    pub auth: Arc<CompositeAuth>,
    pub command_subs: Arc<tokio::sync::RwLock<HashMap<String, mpsc::UnboundedSender<Packet>>>>,
    pub ocpp_sessions: crate::ocpp::commands::OcppSessionRegistry,
    pub registry_config: RegistryConfig,
    pub admin_token: String,
    pub read_token: String,
    pub limits: LimitsConfig,
    pub uptime: std::time::Instant,
    pub tls_enabled: bool,
    pub plain_enabled: bool,
}

#[derive(Clone)]
struct ApiTokens {
    admin: String,
    read: String,
}

pub fn router(state: AppState) -> axum::Router {
    let tokens = ApiTokens {
        admin: crate::config::normalize_token(&state.admin_token),
        read: crate::config::normalize_token(&state.read_token),
    };

    let read_routes = axum::Router::new()
        .route("/status", get(status))
        .route("/metrics", get(metrics))
        .route("/admin/clients", get(admin_clients))
        .route("/admin/firmware", get(admin_firmware))
        .route(
            "/admin/lan-discovered/:device_id",
            get(admin_lan_discovered),
        )
        .route("/admin/lan-config/:device_id", get(admin_lan_config))
        .layer(middleware::from_fn_with_state(
            tokens.clone(),
            require_read_or_admin_auth,
        ));

    let admin_routes = axum::Router::new()
        .route("/admin/reload", post(admin_reload))
        .route("/command/:device_id", post(command_send))
        .layer(middleware::from_fn_with_state(tokens, require_admin_auth));

    axum::Router::new()
        .route("/health", get(health))
        .merge(read_routes)
        .merge(admin_routes)
        .with_state(state)
}

fn extract_bearer_token(req: &Request<axum::body::Body>) -> Option<&[u8]> {
    req.headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty())
        .map(str::as_bytes)
}

async fn require_read_or_admin_auth(
    State(tokens): State<ApiTokens>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    if tokens.admin.is_empty() && tokens.read.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let Some(presented) = extract_bearer_token(&req) else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    let is_admin = !tokens.admin.is_empty() && constant_time_eq(presented, tokens.admin.as_bytes());
    let is_read = !tokens.read.is_empty() && constant_time_eq(presented, tokens.read.as_bytes());

    if is_admin | is_read {
        Ok(next.run(req).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn require_admin_auth(
    State(tokens): State<ApiTokens>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    if tokens.admin.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let Some(presented) = extract_bearer_token(&req) else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    let is_admin = !tokens.admin.is_empty() && constant_time_eq(presented, tokens.admin.as_bytes());
    let is_read = !tokens.read.is_empty() && constant_time_eq(presented, tokens.read.as_bytes());

    if is_admin {
        Ok(next.run(req).await)
    } else if is_read {
        Err(StatusCode::FORBIDDEN)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    uptime_secs: u64,
    tls_listener: bool,
    plain_listener: bool,
    connected_devices: usize,
    connected_by_type: Vec<classification::ConnectedCategory>,
    messages_processed: usize,
    auth_failures: usize,
    legacy_salt_auths: usize,
    legacy_salt_devices: usize,
    allow_unregistered_fallback: bool,
    unregistered_fallback_auths: usize,
    parse_errors: usize,
    influx_flushed: usize,
    influx_failed: usize,
    registry_entries: usize,
    recent_auth_failures: Vec<crate::mqtt::server::AuthFailure>,
    recent_parse_errors: Vec<crate::mqtt::server::ParseError>,
}

async fn status(State(state): State<AppState>) -> Json<StatusResponse> {
    let mqtt_sessions = state.stats.snapshot_active_mqtt_sessions();
    let ocpp_sessions = state.ocpp_sessions.snapshot_sessions().await;
    let registry = state.auth.registry();
    let registry_entries = registry.len();
    let (connected_devices, connected_by_type) = classification::build_connected_breakdown(
        &mqtt_sessions,
        &ocpp_sessions,
        &registry,
        |id| state.auth.has_static_device(id),
    );

    Json(StatusResponse {
        version: env!("CARGO_PKG_VERSION"),
        uptime_secs: state.uptime.elapsed().as_secs(),
        tls_listener: state.tls_enabled,
        plain_listener: state.plain_enabled,
        connected_devices,
        connected_by_type,
        messages_processed: state
            .stats
            .messages_processed
            .load(std::sync::atomic::Ordering::Relaxed),
        auth_failures: state
            .stats
            .auth_failures
            .load(std::sync::atomic::Ordering::Relaxed),
        legacy_salt_auths: state.auth.legacy_salt_auths(),
        legacy_salt_devices: state.auth.legacy_salt_devices_count(),
        allow_unregistered_fallback: state.auth.allow_unregistered_fallback(),
        unregistered_fallback_auths: state.auth.unregistered_fallback_auths(),
        parse_errors: state
            .stats
            .parse_errors
            .load(std::sync::atomic::Ordering::Relaxed),
        influx_flushed: state
            .influx_flushed
            .load(std::sync::atomic::Ordering::Relaxed),
        influx_failed: state
            .influx_failed
            .load(std::sync::atomic::Ordering::Relaxed),
        registry_entries,
        recent_auth_failures: state.stats.recent_auth_failures.lock().unwrap().clone(),
        recent_parse_errors: state
            .stats
            .recent_parse_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
    })
}

#[derive(Serialize)]
struct PromMetric {
    name: String,
    value: f64,
    labels: HashMap<String, String>,
    help: String,
    metric_type: String,
}

async fn metrics(State(state): State<AppState>) -> (StatusCode, String) {
    let uptime = state.uptime.elapsed().as_secs_f64();
    let msgs = state
        .stats
        .messages_processed
        .load(std::sync::atomic::Ordering::Relaxed) as f64;
    let rate = if uptime > 0.0 { msgs / uptime } else { 0.0 };

    let mut out = String::new();

    let metrics = vec![
        PromMetric {
            name: "owmqtt_connections".into(),
            value: state
                .stats
                .connections
                .load(std::sync::atomic::Ordering::Relaxed) as f64,
            labels: HashMap::new(),
            help: "Active MQTT connections".into(),
            metric_type: "gauge".into(),
        },
        PromMetric {
            name: "owmqtt_messages_total".into(),
            value: msgs,
            labels: HashMap::new(),
            help: "Total MQTT messages processed".into(),
            metric_type: "counter".into(),
        },
        PromMetric {
            name: "owmqtt_messages_rate".into(),
            value: rate,
            labels: HashMap::new(),
            help: "Messages per second".into(),
            metric_type: "gauge".into(),
        },
        PromMetric {
            name: "owmqtt_auth_failures_total".into(),
            value: state
                .stats
                .auth_failures
                .load(std::sync::atomic::Ordering::Relaxed) as f64,
            labels: HashMap::new(),
            help: "Total authentication failures".into(),
            metric_type: "counter".into(),
        },
        PromMetric {
            name: "owmqtt_parse_errors_total".into(),
            value: state
                .stats
                .parse_errors
                .load(std::sync::atomic::Ordering::Relaxed) as f64,
            labels: HashMap::new(),
            help: "Total telemetry parse errors".into(),
            metric_type: "counter".into(),
        },
        PromMetric {
            name: "owmqtt_influx_flushed_total".into(),
            value: state
                .influx_flushed
                .load(std::sync::atomic::Ordering::Relaxed) as f64,
            labels: HashMap::new(),
            help: "Total points written to InfluxDB".into(),
            metric_type: "counter".into(),
        },
        PromMetric {
            name: "owmqtt_influx_failed_total".into(),
            value: state
                .influx_failed
                .load(std::sync::atomic::Ordering::Relaxed) as f64,
            labels: HashMap::new(),
            help: "Total points failed to write to InfluxDB".into(),
            metric_type: "counter".into(),
        },
        PromMetric {
            name: "conduit_auth_legacy_salt_total".into(),
            value: state.auth.legacy_salt_auths() as f64,
            labels: HashMap::new(),
            help: "Total MQTT authentications verified against CONDUIT_AUTH_SALT_LEGACY".into(),
            metric_type: "counter".into(),
        },
        PromMetric {
            name: "conduit_auth_legacy_salt_devices".into(),
            value: state.auth.legacy_salt_devices_count() as f64,
            labels: HashMap::new(),
            help: "Distinct devices authenticated against CONDUIT_AUTH_SALT_LEGACY since startup"
                .into(),
            metric_type: "gauge".into(),
        },
        PromMetric {
            name: "conduit_auth_unregistered_fallback_total".into(),
            value: state.auth.unregistered_fallback_auths() as f64,
            labels: HashMap::new(),
            help: "Total unregistered P1XXXXXX devices accepted via fallback".into(),
            metric_type: "counter".into(),
        },
        PromMetric {
            name: "conduit_lan_telemetry_total".into(),
            value: state
                .stats
                .lan_telemetry_total
                .load(std::sync::atomic::Ordering::Relaxed) as f64,
            labels: HashMap::new(),
            help: "Total LAN sub-device telemetry points forwarded to InfluxDB".into(),
            metric_type: "counter".into(),
        },
        PromMetric {
            name: "conduit_lan_discovered_cached".into(),
            value: state.stats.lan_discovered_cached_count() as f64,
            labels: HashMap::new(),
            help: "Current non-expired LAN discovery snapshots cached".into(),
            metric_type: "gauge".into(),
        },
        PromMetric {
            name: "conduit_lan_config_cached".into(),
            value: state.stats.lan_config_cached_count() as f64,
            labels: HashMap::new(),
            help: "Current non-expired LAN config snapshots cached".into(),
            metric_type: "gauge".into(),
        },
    ];

    for m in &metrics {
        out.push_str(&format!("# HELP {} {}\n", m.name, m.help));
        out.push_str(&format!("# TYPE {} {}\n", m.name, m.metric_type));
        if m.labels.is_empty() {
            out.push_str(&format!("{} {}\n", m.name, m.value));
        } else {
            let labels: Vec<String> = m
                .labels
                .iter()
                .map(|(k, v)| format!("{k}=\"{v}\""))
                .collect();
            out.push_str(&format!("{}{{{}}} {}\n", m.name, labels.join(","), m.value));
        }
    }

    (StatusCode::OK, out)
}

async fn admin_reload(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let client = reqwest::Client::new();
    let resp = client
        .get(&state.registry_config.url)
        .header(
            "Authorization",
            format!("Bearer {}", state.registry_config.api_key),
        )
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    if !resp.status().is_success() {
        return Err(StatusCode::BAD_GATEWAY);
    }

    let json: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let entries =
        crate::auth::registry::parse_registry_json(&json).map_err(|_| StatusCode::BAD_GATEWAY)?;

    let count = entries.len();
    state.auth.update_registry(entries);

    Ok(Json(serde_json::json!({
        "status": "ok",
        "entries_loaded": count,
    })))
}

async fn admin_clients(State(state): State<AppState>) -> Json<serde_json::Value> {
    let entries = state.auth.registry();
    Json(serde_json::json!({
        "count": entries.len(),
        "clients": entries,
    }))
}

#[derive(Serialize)]
struct FirmwareCount {
    version: String,
    count: usize,
}

#[derive(Serialize)]
struct VendorCount {
    vendor: String,
    count: usize,
}

#[derive(Serialize)]
struct FirmwareSummaryResponse {
    firmwares: Vec<FirmwareCount>,
    vendors: Vec<VendorCount>,
}

async fn admin_firmware(State(state): State<AppState>) -> Json<FirmwareSummaryResponse> {
    let (fw, vendors) = state.stats.firmware_summary();
    Json(FirmwareSummaryResponse {
        firmwares: fw
            .into_iter()
            .map(|(version, count)| FirmwareCount { version, count })
            .collect(),
        vendors: vendors
            .into_iter()
            .map(|(vendor, count)| VendorCount { vendor, count })
            .collect(),
    })
}

#[derive(Serialize)]
struct LanDiscoveredResponse {
    device_id: String,
    gateway_id: String,
    client_id: String,
    received_at: String,
    age_secs: u64,
    ttl_secs: u64,
    #[serde(flatten)]
    payload: crate::devices::p1m5_lan::LanDiscoveredPayload,
}

#[derive(Serialize)]
struct LanConfigResponse {
    device_id: String,
    gateway_id: String,
    client_id: String,
    received_at: String,
    age_secs: u64,
    ttl_secs: u64,
    #[serde(flatten)]
    payload: crate::devices::p1m5_lan::LanConfigPayload,
}

enum GatewayCacheKeyLookup {
    Candidates(Vec<String>),
    Ambiguous,
}

fn push_unique(out: &mut Vec<String>, candidate: String) {
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}

fn resolve_gateway_cache_keys(requested_id: &str, auth: &CompositeAuth) -> GatewayCacheKeyLookup {
    let mut candidates = Vec::new();
    let registry = auth.registry();

    // 1. Case-insensitive P1<HEX6> resolution
    if is_p1_hex6_ci(requested_id) {
        let upper = requested_id.to_ascii_uppercase();
        let suffix = &upper[2..];
        let fallback_key = format!("p1m5_{}", requested_id.to_ascii_lowercase());

        let mut distinct_macs: Vec<String> = Vec::new();
        for entry in &registry {
            if let Some(mac) = entry.dongle.strip_prefix("P1M5_") {
                if is_hex12(mac)
                    && mac[6..12].eq_ignore_ascii_case(suffix)
                    && !distinct_macs.iter().any(|m| m.eq_ignore_ascii_case(mac))
                {
                    distinct_macs.push(mac.to_string());
                }
            }
        }

        match distinct_macs.len() {
            n if n > 1 => return GatewayCacheKeyLookup::Ambiguous,
            1 => {
                let mac = &distinct_macs[0];
                push_unique(&mut candidates, format!("ow_{mac}"));
                push_unique(&mut candidates, format!("ow_{}", mac.to_ascii_lowercase()));
                push_unique(&mut candidates, format!("ow_{}", mac.to_ascii_uppercase()));
                push_unique(&mut candidates, fallback_key);
                push_unique(&mut candidates, requested_id.to_string());
            }
            _ => {
                push_unique(&mut candidates, fallback_key);
                push_unique(&mut candidates, requested_id.to_string());
            }
        }

        return GatewayCacheKeyLookup::Candidates(candidates);
    }

    // 2. 12-hex MAC aliases: ow_<mac>, OW_<mac>, P1M5_<mac>, p1m5_<mac>, <mac>
    let maybe_mac = requested_id
        .strip_prefix("ow_")
        .or_else(|| requested_id.strip_prefix("OW_"))
        .or_else(|| requested_id.strip_prefix("P1M5_"))
        .or_else(|| requested_id.strip_prefix("p1m5_"))
        .filter(|m| is_hex12(m))
        .or_else(|| is_hex12(requested_id).then_some(requested_id));

    if let Some(mac) = maybe_mac {
        let mac_lower = mac.to_ascii_lowercase();
        let mac_upper = mac.to_ascii_uppercase();
        let fallback_key = format!("p1m5_p1{}", &mac_lower[6..12]);

        push_unique(&mut candidates, requested_id.to_string());
        push_unique(&mut candidates, format!("ow_{mac_lower}"));
        push_unique(&mut candidates, format!("ow_{mac_upper}"));
        for entry in &registry {
            if let Some(reg_mac) = entry.dongle.strip_prefix("P1M5_") {
                if is_hex12(reg_mac) && reg_mac.eq_ignore_ascii_case(&mac_lower) {
                    push_unique(&mut candidates, format!("ow_{reg_mac}"));
                }
            }
        }
        push_unique(&mut candidates, fallback_key);
        return GatewayCacheKeyLookup::Candidates(candidates);
    }

    // 3. Exact key match (e.g. p1m5_p1855ea8 or non-hex12 P1M5_<serial>)
    push_unique(&mut candidates, requested_id.to_string());
    if let Some(serial) = requested_id
        .strip_prefix("P1M5_")
        .or_else(|| requested_id.strip_prefix("p1m5_"))
        .filter(|s| !s.is_empty())
    {
        push_unique(&mut candidates, format!("ow_{serial}"));
    }

    GatewayCacheKeyLookup::Candidates(candidates)
}

async fn admin_lan_discovered(
    State(state): State<AppState>,
    Path(device_id): Path<String>,
) -> Result<Json<LanDiscoveredResponse>, ApiError> {
    if let Err(msg) = validate_device_id(&device_id) {
        return Err(err_response(StatusCode::BAD_REQUEST, msg));
    }

    let candidates = match resolve_gateway_cache_keys(&device_id, &state.auth) {
        GatewayCacheKeyLookup::Candidates(c) => c,
        GatewayCacheKeyLookup::Ambiguous => {
            return Err(err_response(StatusCode::CONFLICT, "ambiguous device alias"));
        }
    };

    for key in &candidates {
        if let Some((entry, age_secs)) = state.stats.get_lan_discovered(key) {
            return Ok(Json(LanDiscoveredResponse {
                device_id,
                gateway_id: entry.gateway_id,
                client_id: entry.client_id,
                received_at: entry.received_at,
                age_secs,
                ttl_secs: crate::devices::p1m5_lan::LAN_CACHE_TTL_SECS,
                payload: entry.payload,
            }));
        }
    }

    Err(err_response(
        StatusCode::NOT_FOUND,
        "no recent lan discovery for device",
    ))
}

async fn admin_lan_config(
    State(state): State<AppState>,
    Path(device_id): Path<String>,
) -> Result<Json<LanConfigResponse>, ApiError> {
    if let Err(msg) = validate_device_id(&device_id) {
        return Err(err_response(StatusCode::BAD_REQUEST, msg));
    }

    let candidates = match resolve_gateway_cache_keys(&device_id, &state.auth) {
        GatewayCacheKeyLookup::Candidates(c) => c,
        GatewayCacheKeyLookup::Ambiguous => {
            return Err(err_response(StatusCode::CONFLICT, "ambiguous device alias"));
        }
    };

    for key in &candidates {
        if let Some((entry, age_secs)) = state.stats.get_lan_config(key) {
            return Ok(Json(LanConfigResponse {
                device_id,
                gateway_id: entry.gateway_id,
                client_id: entry.client_id,
                received_at: entry.received_at,
                age_secs,
                ttl_secs: crate::devices::p1m5_lan::LAN_CACHE_TTL_SECS,
                payload: entry.payload,
            }));
        }
    }

    Err(err_response(
        StatusCode::NOT_FOUND,
        "no recent lan config for device",
    ))
}

static NEXT_PACKET_ID: AtomicU16 = AtomicU16::new(1);

fn allocate_packet_id() -> u16 {
    loop {
        let current = NEXT_PACKET_ID.load(Ordering::Relaxed);
        let id = if current == 0 { 1 } else { current };
        let next = if id == u16::MAX { 1 } else { id + 1 };
        if NEXT_PACKET_ID
            .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return id;
        }
    }
}

#[derive(serde::Deserialize)]
struct CommandRequest {
    payload: serde_json::Value,
    #[serde(default)]
    topic: Option<String>,
    #[serde(default)]
    qos: Option<u8>,
}

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err_response(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({ "error": msg })))
}

fn validate_device_id(device_id: &str) -> Result<(), &'static str> {
    if device_id.is_empty() || device_id.len() > 128 {
        return Err("invalid device_id");
    }
    if device_id.contains("..") {
        return Err("invalid device_id");
    }
    if device_id.bytes().any(|b| {
        b < 0x20 || b == 0x7F || matches!(b, b'/' | b'+' | b'#' | b'\0') || b.is_ascii_whitespace()
    }) || device_id.chars().any(char::is_whitespace)
    {
        return Err("invalid device_id");
    }
    Ok(())
}

fn validate_explicit_topic(topic: &str, max_depth: usize) -> Result<(), &'static str> {
    if topic.is_empty() || topic.len() > 256 {
        return Err("invalid topic");
    }
    if topic
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || matches!(b, b'+' | b'#' | b'\0'))
    {
        return Err("invalid topic");
    }
    let mut depth = 0usize;
    for segment in topic.split('/') {
        if segment.is_empty() || segment == ".." {
            return Err("invalid topic");
        }
        depth += 1;
    }
    if depth > max_depth {
        return Err("topic exceeds max depth");
    }
    Ok(())
}

fn is_hex12(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_p1_hex6_ci(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 8
        && b[0].eq_ignore_ascii_case(&b'p')
        && b[1] == b'1'
        && b[2..].iter().all(|c| c.is_ascii_hexdigit())
}

enum ResolveResult {
    Connected(String, mpsc::UnboundedSender<Packet>),
    Offline,
    Unknown,
    Ambiguous,
}

fn mac_alias_candidates(requested_id: &str) -> Vec<String> {
    if let Some(mac) = requested_id
        .strip_prefix("P1M5_")
        .or_else(|| requested_id.strip_prefix("p1m5_"))
        .filter(|m| is_hex12(m))
    {
        let mac_lower = mac.to_ascii_lowercase();
        let mac_upper = mac.to_ascii_uppercase();
        let p1_id = format!("P1{}", &mac_upper[6..12]);
        return vec![
            format!("P1M5_{mac_lower}"),
            format!("P1M5_{mac_upper}"),
            p1_id,
        ];
    }

    if let Some(mac) = requested_id
        .strip_prefix("ow_")
        .or_else(|| requested_id.strip_prefix("OW_"))
        .filter(|m| is_hex12(m))
    {
        let mac_lower = mac.to_ascii_lowercase();
        let mac_upper = mac.to_ascii_uppercase();
        let p1_id = format!("P1{}", &mac_upper[6..12]);
        return vec![
            format!("ow_{mac_lower}"),
            format!("ow_{mac_upper}"),
            p1_id,
            format!("P1M5_{mac_lower}"),
            format!("P1M5_{mac_upper}"),
            mac_upper,
            mac_lower,
        ];
    }

    if is_hex12(requested_id) {
        let mac_lower = requested_id.to_ascii_lowercase();
        let mac_upper = requested_id.to_ascii_uppercase();
        let p1_id = format!("P1{}", &mac_upper[6..12]);
        return vec![
            mac_upper,
            mac_lower.clone(),
            format!("ow_{mac_lower}"),
            p1_id,
            format!("P1M5_{mac_lower}"),
        ];
    }

    Vec::new()
}

fn resolve_command_target(
    requested_id: &str,
    subs: &HashMap<String, mpsc::UnboundedSender<Packet>>,
    auth: &CompositeAuth,
) -> ResolveResult {
    // 1. Exact Match (O(1) fast path)
    if let Some(tx) = subs.get(requested_id) {
        return ResolveResult::Connected(requested_id.to_string(), tx.clone());
    }

    let registry = auth.registry();

    // 2. Case-Insensitive P1<HEX6> Resolution
    if is_p1_hex6_ci(requested_id) {
        let upper = requested_id.to_ascii_uppercase();
        if let Some(tx) = subs.get(&upper) {
            return ResolveResult::Connected(upper, tx.clone());
        }

        let suffix = &upper[2..];
        let mut matches: Vec<String> = Vec::new();
        for entry in &registry {
            if let Some(mac) = entry.dongle.strip_prefix("P1M5_") {
                if is_hex12(mac)
                    && mac[6..12].eq_ignore_ascii_case(suffix)
                    && subs.contains_key(&entry.dongle)
                    && !matches.contains(&entry.dongle)
                {
                    matches.push(entry.dongle.clone());
                }
            }
        }
        match matches.len() {
            1 => {
                let resolved = matches.remove(0);
                if let Some(tx) = subs.get(&resolved) {
                    return ResolveResult::Connected(resolved, tx.clone());
                }
            }
            n if n > 1 => return ResolveResult::Ambiguous,
            _ => {}
        }

        // Offline vs Unknown check for P1<HEX6>
        let known = auth.has_static_device(requested_id)
            || auth.has_static_device(&upper)
            || registry.iter().any(|e| {
                e.dongle == requested_id
                    || e.dongle == upper
                    || e.dongle
                        .strip_prefix("P1M5_")
                        .is_some_and(|mac| is_hex12(mac) && mac[6..12].eq_ignore_ascii_case(suffix))
            });
        return if known {
            ResolveResult::Offline
        } else {
            ResolveResult::Unknown
        };
    }

    // 3. 12-Hex MAC Alias Resolution
    let candidates = mac_alias_candidates(requested_id);
    for candidate in &candidates {
        if let Some(tx) = subs.get(candidate) {
            return ResolveResult::Connected(candidate.clone(), tx.clone());
        }
    }

    // 4. Offline vs Unknown Classification
    let known = std::iter::once(requested_id)
        .chain(candidates.iter().map(String::as_str))
        .any(|id| auth.has_static_device(id) || registry.iter().any(|e| e.dongle == id));

    if known {
        ResolveResult::Offline
    } else {
        ResolveResult::Unknown
    }
}

async fn command_send(
    State(state): State<AppState>,
    Path(device_id): Path<String>,
    body: Result<axum::Json<CommandRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    if let Err(msg) = validate_device_id(&device_id) {
        return Err(err_response(StatusCode::BAD_REQUEST, msg));
    }

    let axum::Json(body) = body.map_err(|rej| {
        if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
            err_response(StatusCode::PAYLOAD_TOO_LARGE, "payload too large")
        } else {
            err_response(StatusCode::BAD_REQUEST, "invalid json")
        }
    })?;

    let qos = body.qos.unwrap_or(0);
    if qos > 1 {
        return Err(err_response(
            StatusCode::BAD_REQUEST,
            "invalid qos: must be 0 or 1",
        ));
    }

    if let Some(ref explicit_topic) = body.topic {
        if let Err(msg) = validate_explicit_topic(explicit_topic, state.limits.max_topic_depth) {
            return Err(err_response(StatusCode::BAD_REQUEST, msg));
        }
    }

    let payload_bytes = serde_json::to_vec(&body.payload)
        .map_err(|_| err_response(StatusCode::BAD_REQUEST, "invalid payload"))?;
    if payload_bytes.len() > state.limits.max_payload_bytes {
        return Err(err_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload too large",
        ));
    }
    let payload_len = payload_bytes.len();

    let mqtt_target = {
        let subs = state.command_subs.read().await;
        resolve_command_target(&device_id, &subs, &state.auth)
    };

    let (resolved_device_id, tx) = match mqtt_target {
        ResolveResult::Connected(resolved, tx) => (resolved, tx),
        ResolveResult::Ambiguous => {
            return Err(err_response(StatusCode::CONFLICT, "ambiguous device alias"));
        }
        other => {
            // Not connected on MQTT: check active OCPP session first, then known
            // offline OCPP device (503), before falling back to MQTT offline/unknown.
            if state.ocpp_sessions.is_connected(&device_id).await {
                return dispatch_ocpp_command(&state, &device_id, &body.payload).await;
            }
            if state
                .ocpp_sessions
                .is_known_ocpp_device(&device_id, &state.auth)
            {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "error": "charger offline",
                        "device_id": device_id,
                    })),
                ));
            }
            match other {
                ResolveResult::Offline => {
                    return Err(err_response(StatusCode::CONFLICT, "device not connected"));
                }
                ResolveResult::Unknown => {
                    return Err(err_response(StatusCode::NOT_FOUND, "device not found"));
                }
                ResolveResult::Connected(_, _) | ResolveResult::Ambiguous => unreachable!(),
            }
        }
    };

    let topic = match body.topic {
        Some(explicit_topic) => explicit_topic,
        None => {
            let adapter = state.auth.resolve_adapter(&resolved_device_id);
            format_command_topic_for_adapter(&resolved_device_id, adapter.as_deref())
        }
    };

    if !state
        .auth
        .check_topic_access(&resolved_device_id, &topic, true)
        .allowed
    {
        return Err(err_response(
            StatusCode::FORBIDDEN,
            "topic not allowed for device",
        ));
    }

    let packet_id = if qos == 1 {
        Some(allocate_packet_id())
    } else {
        None
    };

    let publish = Packet::Publish(crate::mqtt::protocol::Publish {
        dup: false,
        qos,
        retain: false,
        topic: topic.clone(),
        packet_id,
        payload: bytes::Bytes::from(payload_bytes),
    });

    tx.send(publish)
        .map_err(|_| err_response(StatusCode::CONFLICT, "device not connected"))?;

    tracing::info!(
        device_id = %device_id,
        resolved_device_id = %resolved_device_id,
        topic = %topic,
        qos = qos,
        payload_len = payload_len,
        "command enqueued"
    );

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "delivered",
            "device_id": device_id,
            "resolved_device_id": resolved_device_id,
            "topic": topic,
            "qos": qos,
        })),
    ))
}

async fn dispatch_ocpp_command(
    state: &AppState,
    device_id: &str,
    payload: &serde_json::Value,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    use crate::ocpp::commands::{
        parse_capability_envelope, CommandDispatchError, CommandMetadata, OcppReply,
    };

    let cmd = parse_capability_envelope(payload)
        .map_err(|e| err_response(StatusCode::BAD_REQUEST, &e.to_string()))?;

    let result = state
        .ocpp_sessions
        .dispatch(device_id, cmd)
        .await
        .map_err(|err| match err {
            CommandDispatchError::Validation(msg) => err_response(StatusCode::BAD_REQUEST, &msg),
            CommandDispatchError::FirmwareUnsupported {
                reason,
                firmware_version,
                charge_control,
                power_control,
            } => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": reason,
                    "firmware_version": firmware_version,
                    "charge_control": charge_control,
                    "power_control": power_control,
                })),
            ),
            CommandDispatchError::NoActiveTransaction => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "no active transaction",
                    "code": "no_active_transaction",
                    "device_id": device_id,
                })),
            ),
            CommandDispatchError::ResetInProgress => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "reset already in progress",
                    "code": "reset_in_progress",
                    "device_id": device_id,
                })),
            ),
            CommandDispatchError::FinishingResetRequired => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "connector is in Finishing state; Soft Reset required before starting a new session",
                    "code": "connector_finishing_reset_required",
                    "connector_state": "Finishing",
                    "suggested_action": {
                        "capability": "reset",
                        "args": { "type": "Soft" }
                    },
                    "device_id": device_id,
                })),
            ),
            CommandDispatchError::ChargerOffline => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "charger offline",
                    "device_id": device_id,
                })),
            ),
            CommandDispatchError::ChargerDisconnected => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "charger disconnected",
                    "device_id": device_id,
                })),
            ),
            CommandDispatchError::ChargerBusy => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "charger command queue full",
                    "device_id": device_id,
                })),
            ),
            CommandDispatchError::Timeout { capability, action } => (
                StatusCode::GATEWAY_TIMEOUT,
                Json(serde_json::json!({
                    "error": "ocpp command timed out",
                    "device_id": device_id,
                    "capability": capability,
                    "action": action,
                })),
            ),
        })?;

    match result.reply {
        OcppReply::CallResult(resp_payload) => {
            let status = resp_payload
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown");
            match result.metadata {
                CommandMetadata::SetAmps {
                    requested_amps,
                    applied_amps,
                    clamped,
                } => {
                    if status == "Accepted" {
                        tracing::info!(
                            device_id = %device_id,
                            resolved_device_id = %result.ow_id,
                            capability = result.capability,
                            action = result.action,
                            requested_amps,
                            applied_amps,
                            clamped,
                            "OCPP command accepted"
                        );
                        Ok((
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "status": "Accepted",
                                "device_id": device_id,
                                "resolved_device_id": result.ow_id,
                                "capability": result.capability,
                                "action": result.action,
                                "requested_amps": requested_amps,
                                "applied_amps": applied_amps,
                                "clamped": clamped,
                            })),
                        ))
                    } else {
                        Err((
                            StatusCode::BAD_GATEWAY,
                            Json(serde_json::json!({
                                "error": "charger rejected command",
                                "status": status,
                                "device_id": device_id,
                                "capability": result.capability,
                                "action": result.action,
                            })),
                        ))
                    }
                }
                CommandMetadata::SwitchStart => {
                    tracing::info!(
                        device_id = %device_id,
                        resolved_device_id = %result.ow_id,
                        capability = result.capability,
                        action = result.action,
                        ocpp_status = status,
                        "OCPP switch start completed"
                    );
                    Ok((
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "status": status,
                            "device_id": device_id,
                            "resolved_device_id": result.ow_id,
                            "capability": result.capability,
                            "action": result.action,
                        })),
                    ))
                }
                CommandMetadata::SwitchStop { transaction_id } => {
                    tracing::info!(
                        device_id = %device_id,
                        resolved_device_id = %result.ow_id,
                        capability = result.capability,
                        action = result.action,
                        transaction_id,
                        ocpp_status = status,
                        "OCPP switch stop completed"
                    );
                    Ok((
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "status": status,
                            "device_id": device_id,
                            "resolved_device_id": result.ow_id,
                            "capability": result.capability,
                            "action": result.action,
                            "transaction_id": transaction_id,
                        })),
                    ))
                }
                CommandMetadata::Reset { reset_type } => {
                    tracing::info!(
                        device_id = %device_id,
                        resolved_device_id = %result.ow_id,
                        capability = result.capability,
                        action = result.action,
                        reset_type = reset_type.as_str(),
                        ocpp_status = status,
                        "OCPP reset completed"
                    );
                    Ok((
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "status": status,
                            "device_id": device_id,
                            "resolved_device_id": result.ow_id,
                            "capability": result.capability,
                            "action": result.action,
                            "reset_type": reset_type.as_str(),
                        })),
                    ))
                }
                CommandMetadata::SwitchAutoReset { reset_type } => {
                    if status == "Accepted" {
                        tracing::info!(
                            device_id = %device_id,
                            resolved_device_id = %result.ow_id,
                            capability = result.capability,
                            action = result.action,
                            reset_type = reset_type.as_str(),
                            "OCPP Autel Finishing auto-reset accepted"
                        );
                        Ok((
                            StatusCode::ACCEPTED,
                            Json(serde_json::json!({
                                "status": "Resetting",
                                "ocpp_status": "Accepted",
                                "device_id": device_id,
                                "resolved_device_id": result.ow_id,
                                "capability": result.capability,
                                "action": result.action,
                                "reset_type": reset_type.as_str(),
                                "reason": "connector_finishing_autel_reset",
                                "retry_after_secs": crate::ocpp::autel::AUTEL_FINISHING_RESET_RETRY_AFTER_SECS,
                            })),
                        ))
                    } else {
                        Err((
                            StatusCode::CONFLICT,
                            Json(serde_json::json!({
                                "error": "connector in Finishing state and Soft Reset was rejected",
                                "code": "finishing_reset_rejected",
                                "ocpp_status": status,
                                "device_id": device_id,
                            })),
                        ))
                    }
                }
            }
        }
        OcppReply::CallError {
            error_code,
            error_description,
            error_details,
        } => Err((
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "error": "ocpp call error",
                "ocpp_error_code": error_code,
                "ocpp_error_description": error_description,
                "ocpp_error_details": error_details,
                "device_id": device_id,
                "capability": result.capability,
                "action": result.action,
            })),
        )),
    }
}

pub fn format_command_topic(client_id: &str) -> String {
    format_command_topic_for_adapter(client_id, None)
}

pub fn format_command_topic_for_adapter(client_id: &str, adapter: Option<&str>) -> String {
    if let Some(short_id) = crate::devices::extract_device_short_id(client_id) {
        crate::devices::default_command_topic(short_id, adapter)
    } else if is_p1_hex6(client_id) {
        format!("P1M5/{client_id}/cmd")
    } else if let Some(serial) = client_id.strip_prefix("P1M5_").filter(|s| !s.is_empty()) {
        format!("P1M5/{serial}/cmd")
    } else if let Some(mac) = client_id.strip_prefix("ow_").filter(|s| !s.is_empty()) {
        format!("BEPR/{mac}/cmd")
    } else if is_hex12(client_id) {
        format!("BEPR/{}/cmd", client_id.to_ascii_lowercase())
    } else {
        format!("{client_id}/cmd")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_command_topic_rules() {
        assert_eq!(format_command_topic("P1855EA8"), "P1M5/P1855EA8/cmd");
        assert_eq!(
            format_command_topic("P1M5_d4d4da855ea8"),
            "P1M5/d4d4da855ea8/cmd"
        );
        assert_eq!(
            format_command_topic("ow_3030f9fd9234"),
            "BEPR/3030f9fd9234/cmd"
        );
        assert_eq!(
            format_command_topic("3030F9FD9234"),
            "BEPR/3030f9fd9234/cmd"
        );
        assert_eq!(format_command_topic("dev01"), "dev01/cmd");
        assert_eq!(format_command_topic("dev_plug01"), "DEV/plug01/cmd");
        assert_eq!(
            format_command_topic_for_adapter("dev_plug01", Some("shelly_gen2_mqtt")),
            "DEV/plug01/rpc"
        );
        assert_eq!(
            format_command_topic_for_adapter("dev_plug01", Some("generic_mqtt")),
            "DEV/plug01/cmd"
        );
    }

    #[test]
    fn test_validate_device_id() {
        assert!(validate_device_id("P1855EA8").is_ok());
        assert!(validate_device_id("P1M5_d4d4da855ea8").is_ok());
        assert!(validate_device_id("ow_3030f9fd9234").is_ok());
        assert!(validate_device_id("").is_err());
        assert!(validate_device_id("P1855EA8#").is_err());
        assert!(validate_device_id("P1855EA8+").is_err());
        assert!(validate_device_id("../foo").is_err());
        assert!(validate_device_id("P1855EA8\n").is_err());
        assert!(validate_device_id("P1855EA8\0").is_err());
        assert!(validate_device_id("a b").is_err());
        assert!(validate_device_id(&"a".repeat(129)).is_err());
    }

    #[test]
    fn test_validate_explicit_topic() {
        assert!(validate_explicit_topic("P1M5/P1855EA8/cmd", 8).is_ok());
        assert!(validate_explicit_topic("PLUG/shelly01/rpc", 8).is_ok());
        assert!(validate_explicit_topic("", 8).is_err());
        assert!(validate_explicit_topic("P1M5/+/cmd", 8).is_err());
        assert!(validate_explicit_topic("P1M5/#", 8).is_err());
        assert!(validate_explicit_topic("P1M5/P1855EA8\0/cmd", 8).is_err());
        assert!(validate_explicit_topic("P1M5/P1855EA8\n/cmd", 8).is_err());
        assert!(validate_explicit_topic("P1M5/../cmd", 8).is_err());
        assert!(validate_explicit_topic("/P1M5/P1855EA8/cmd", 8).is_err());
        assert!(validate_explicit_topic("P1M5/P1855EA8/cmd/", 8).is_err());
        assert!(validate_explicit_topic("a/b/c/d/e/f/g/h/i", 8).is_err());
        assert!(validate_explicit_topic("a/b/c/d/e/f/g/h", 8).is_ok());
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn test_allocate_packet_id_nonzero() {
        for _ in 0..10 {
            let id = allocate_packet_id();
            assert_ne!(id, 0);
        }
    }

    #[test]
    fn test_is_p1_hex6_ci_multibyte_utf8() {
        assert!(is_p1_hex6_ci("P1855EA8"));
        assert!(is_p1_hex6_ci("p1855ea8"));
        assert!(is_p1_hex6_ci("p1855EA8"));
        assert!(!is_p1_hex6_ci("P1855EA"));
        assert!(!is_p1_hex6_ci("P1855EA89"));
        assert!(!is_p1_hex6_ci("P2855EA8"));
        assert!(!is_p1_hex6_ci("P1ZZZZZZ"));
        // 8-byte UTF-8 strings where byte index 2 is NOT a char boundary
        for s in ["€12345", "🔥1234", "aé12345"] {
            assert_eq!(s.len(), 8);
            assert!(!is_p1_hex6_ci(s));
        }
    }

    #[test]
    fn test_extract_bearer_token_parsing() {
        let req_with_header = |val: Option<&[u8]>| {
            let mut builder = Request::builder().uri("/status");
            if let Some(bytes) = val {
                builder = builder.header(
                    "authorization",
                    axum::http::HeaderValue::from_bytes(bytes).unwrap(),
                );
            }
            builder.body(axum::body::Body::empty()).unwrap()
        };

        assert_eq!(
            extract_bearer_token(&req_with_header(Some(b"Bearer my-token"))),
            Some(b"my-token".as_slice())
        );
        // Preserves trailing/leading whitespace on presented token (must NOT trim)
        assert_eq!(
            extract_bearer_token(&req_with_header(Some(b"Bearer my-token "))),
            Some(b"my-token ".as_slice())
        );
        assert_eq!(
            extract_bearer_token(&req_with_header(Some(b"Bearer  my-token"))),
            Some(b" my-token".as_slice())
        );
        // Empty, wrong scheme, missing, or non-UTF8 rejected
        assert_eq!(extract_bearer_token(&req_with_header(None)), None);
        assert_eq!(
            extract_bearer_token(&req_with_header(Some(b"Bearer "))),
            None
        );
        assert_eq!(
            extract_bearer_token(&req_with_header(Some(b"Bearer"))),
            None
        );
        assert_eq!(
            extract_bearer_token(&req_with_header(Some(b"bearer my-token"))),
            None
        );
        assert_eq!(
            extract_bearer_token(&req_with_header(Some(b"Basic dXNlcjpwYXNz"))),
            None
        );
        assert_eq!(
            extract_bearer_token(&req_with_header(Some(b"Bearer \xff\xfe"))),
            None
        );
    }

    async fn spawn_test_api(
        admin_token: &str,
        read_token: &str,
        registry_url: String,
    ) -> (String, mpsc::UnboundedReceiver<Packet>) {
        let auth = Arc::new(CompositeAuth::new("unit-test-salt".into()));
        let command_subs: Arc<tokio::sync::RwLock<HashMap<String, mpsc::UnboundedSender<Packet>>>> =
            Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let (tx, rx) = mpsc::unbounded_channel();
        command_subs.write().await.insert("P1855EA8".into(), tx);

        let state = AppState {
            stats: ServerStats::new(),
            influx_flushed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            influx_failed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            auth,
            command_subs,
            ocpp_sessions: crate::ocpp::commands::OcppSessionRegistry::empty(),
            registry_config: RegistryConfig {
                url: registry_url,
                api_key: "reg-key".into(),
                reload_interval_secs: None,
            },
            admin_token: admin_token.to_string(),
            read_token: read_token.to_string(),
            limits: LimitsConfig {
                max_connections: 10,
                max_payload_bytes: 65536,
                max_topic_depth: 8,
                keep_alive_grace_secs: 30,
                connection_timeout_secs: 10,
            },
            uptime: std::time::Instant::now(),
            tls_enabled: false,
            plain_enabled: true,
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), rx)
    }

    async fn spawn_mock_registry() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/reg",
            get(|| async { Json(serde_json::json!({ "devices": [] })) }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}/reg")
    }

    #[tokio::test]
    async fn test_api_token_split_truth_table() {
        let reg_url = spawn_mock_registry().await;
        let http = reqwest::Client::new();

        // Case 1: Both empty or whitespace-only -> /health 200, all others 401
        for (adm, rd) in [("", ""), ("   \n", "\t\r\n")] {
            let (base, mut rx) = spawn_test_api(adm, rd, reg_url.clone()).await;
            assert_eq!(
                http.get(format!("{base}/health"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
            for path in ["/status", "/metrics", "/admin/clients", "/admin/firmware"] {
                let r = http
                    .get(format!("{base}{path}"))
                    .header("Authorization", "Bearer ")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), 401, "path={path} adm={adm:?} rd={rd:?}");
            }
            for (path, body) in [
                ("/admin/reload", None),
                (
                    "/command/P1855EA8",
                    Some(serde_json::json!({"payload":{"cmd":"ping"}})),
                ),
            ] {
                let mut req = http
                    .post(format!("{base}{path}"))
                    .header("Authorization", "Bearer anything");
                if let Some(b) = body {
                    req = req.json(&b);
                }
                assert_eq!(req.send().await.unwrap().status(), 401);
            }
            assert!(rx.try_recv().is_err());
        }

        // Case 2: Admin empty/ws, Read="R" -> Read gets 200 on read routes, 401 (fail closed) on write
        let (base, mut rx) = spawn_test_api("  \n", "read-tok", reg_url.clone()).await;
        assert_eq!(
            http.get(format!("{base}/health"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        for path in ["/status", "/metrics", "/admin/clients", "/admin/firmware"] {
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .bearer_auth("read-tok")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .bearer_auth("wrong")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
        }
        assert_eq!(
            http.post(format!("{base}/admin/reload"))
                .bearer_auth("read-tok")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            http.post(format!("{base}/command/P1855EA8"))
                .bearer_auth("read-tok")
                .json(&serde_json::json!({"payload":{"cmd":"ping"}}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert!(rx.try_recv().is_err());

        // Case 3: Distinct Admin="A", Read="R" (with surrounding whitespace/newlines in config)
        let (base, mut rx) =
            spawn_test_api("  admin-tok\r\n", "\tread-tok\n", reg_url.clone()).await;
        assert_eq!(
            http.get(format!("{base}/health"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        for path in ["/status", "/metrics", "/admin/clients", "/admin/firmware"] {
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .bearer_auth("read-tok")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .bearer_auth("admin-tok")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
            // Presented token with extra whitespace after "Bearer " must NOT be trimmed -> 401
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .header("Authorization", "Bearer  read-tok")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .bearer_auth("old-revoked-token")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
        }
        // Read token on write routes -> 403 Forbidden (zero packets enqueued)
        assert_eq!(
            http.post(format!("{base}/admin/reload"))
                .bearer_auth("read-tok")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            http.post(format!("{base}/command/P1855EA8"))
                .bearer_auth("read-tok")
                .json(&serde_json::json!({"payload":{"cmd":"ping"}}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert!(rx.try_recv().is_err());
        // Admin token on write routes -> 200
        assert_eq!(
            http.post(format!("{base}/admin/reload"))
                .bearer_auth("admin-tok")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            http.post(format!("{base}/command/P1855EA8"))
                .bearer_auth("admin-tok")
                .json(&serde_json::json!({"payload":{"cmd":"ping"}}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert!(rx.try_recv().is_ok());
        // Presented admin token with extra space after "Bearer " -> 401
        assert_eq!(
            http.post(format!("{base}/admin/reload"))
                .header("Authorization", "Bearer  admin-tok")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // Case 4: READ == ADMIN -> works as admin (200 on write routes, not 403)
        let (base, mut rx) = spawn_test_api("same-tok", "same-tok", reg_url.clone()).await;
        assert_eq!(
            http.get(format!("{base}/admin/firmware"))
                .bearer_auth("same-tok")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            http.get(format!("{base}/admin/firmware"))
                .bearer_auth("wrong")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            http.post(format!("{base}/admin/reload"))
                .bearer_auth("same-tok")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            http.post(format!("{base}/command/P1855EA8"))
                .bearer_auth("same-tok")
                .json(&serde_json::json!({"payload":{"cmd":"ping"}}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert!(rx.try_recv().is_ok());
        assert_eq!(
            http.post(format!("{base}/admin/reload"))
                .bearer_auth("wrong")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // Case 5: Backwards compat (Admin="A", Read="")
        let (base, _rx) = spawn_test_api("admin-only", "", reg_url).await;
        for path in ["/status", "/metrics", "/admin/clients", "/admin/firmware"] {
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .bearer_auth("admin-only")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .bearer_auth("wrong")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
        }
        assert_eq!(
            http.post(format!("{base}/admin/reload"))
                .bearer_auth("admin-only")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            http.post(format!("{base}/admin/reload"))
                .bearer_auth("wrong")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }

    #[tokio::test]
    async fn test_status_and_metrics_expose_dual_salt_and_fallback_counters() {
        use base64::Engine;
        use sha2::{Digest, Sha256};

        let static_devices = crate::auth::static_devices::StaticDeviceAuth::from_embedded();
        let auth = Arc::new(CompositeAuth::with_options(
            "primary-salt".into(),
            Some("legacy-salt".into()),
            true,
            static_devices,
        ));
        auth.update_registry(vec![crate::auth::registry::DeviceEntry::salt(
            "P1M5_aabbccddeeff",
        )]);

        let make_pw = |salt: &str, id: &str| {
            let mut h = Sha256::new();
            h.update(format!("{salt}{id}"));
            let digest = h.finalize();
            base64::engine::general_purpose::STANDARD
                .encode(&digest[..10])
                .into_bytes()
        };

        // 1 registered legacy auth + 1 unregistered fallback primary auth
        auth.authenticate(&crate::mqtt::protocol::Connect {
            clean_session: true,
            keep_alive: 60,
            client_id: "P1M5_aabbccddeeff".into(),
            username: Some("P1M5_aabbccddeeff".into()),
            password: Some(make_pw("legacy-salt", "P1M5_aabbccddeeff")),
            will: None,
        })
        .await
        .unwrap();
        auth.authenticate(&crate::mqtt::protocol::Connect {
            clean_session: true,
            keep_alive: 60,
            client_id: "P1123456".into(),
            username: Some("P1123456".into()),
            password: Some(make_pw("primary-salt", "P1123456")),
            will: None,
        })
        .await
        .unwrap();

        let state = AppState {
            stats: ServerStats::new(),
            influx_flushed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            influx_failed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            auth,
            command_subs: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            ocpp_sessions: crate::ocpp::commands::OcppSessionRegistry::empty(),
            registry_config: RegistryConfig {
                url: String::new(),
                api_key: String::new(),
                reload_interval_secs: None,
            },
            admin_token: "admin-tok".into(),
            read_token: "read-tok".into(),
            limits: LimitsConfig {
                max_connections: 10,
                max_payload_bytes: 65536,
                max_topic_depth: 8,
                keep_alive_grace_secs: 30,
                connection_timeout_secs: 10,
            },
            uptime: std::time::Instant::now(),
            tls_enabled: false,
            plain_enabled: true,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router(state)).await;
        });

        let http = reqwest::Client::new();
        let status_json: serde_json::Value = http
            .get(format!("http://{addr}/status"))
            .bearer_auth("read-tok")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status_json["legacy_salt_auths"], 1);
        assert_eq!(status_json["legacy_salt_devices"], 1);
        assert_eq!(status_json["allow_unregistered_fallback"], true);
        assert_eq!(status_json["unregistered_fallback_auths"], 1);

        let metrics_text = http
            .get(format!("http://{addr}/metrics"))
            .bearer_auth("read-tok")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics_text.contains("conduit_auth_legacy_salt_total 1\n"));
        assert!(metrics_text.contains("conduit_auth_legacy_salt_devices 1\n"));
        assert!(metrics_text.contains("conduit_auth_unregistered_fallback_total 1\n"));
    }

    #[tokio::test]
    async fn test_status_exposes_recent_parse_errors_with_authz() {
        let stats = ServerStats::new();
        let state = AppState {
            stats: stats.clone(),
            influx_flushed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            influx_failed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            auth: Arc::new(CompositeAuth::new("unit-test-salt".into())),
            command_subs: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            ocpp_sessions: crate::ocpp::commands::OcppSessionRegistry::empty(),
            registry_config: RegistryConfig {
                url: String::new(),
                api_key: String::new(),
                reload_interval_secs: None,
            },
            admin_token: "admin-tok".into(),
            read_token: "read-tok".into(),
            limits: LimitsConfig {
                max_connections: 10,
                max_payload_bytes: 65536,
                max_topic_depth: 8,
                keep_alive_grace_secs: 30,
                connection_timeout_secs: 10,
            },
            uptime: std::time::Instant::now(),
            tls_enabled: false,
            plain_enabled: true,
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router(state)).await;
        });

        let http = reqwest::Client::new();
        let url = format!("http://{addr}/status");

        // Unauthenticated -> 401
        assert_eq!(http.get(&url).send().await.unwrap().status(), 401);

        // Initially empty array
        let initial: serde_json::Value = http
            .get(&url)
            .bearer_auth("read-tok")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(initial["recent_parse_errors"], serde_json::json!([]));

        // Record two parse errors -> newest-first with exact 4 keys
        stats.record_parse_error("P1000001", "P1M5/P1000001/data/readings", "JSON: eof");
        stats.record_parse_error("dev_plug01", "DEV/plug01/status/switch:0", "invalid json");

        let body: serde_json::Value = http
            .get(&url)
            .bearer_auth("admin-tok")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let arr = body["recent_parse_errors"].as_array().unwrap();
        assert_eq!(arr.len(), 2);

        let first = arr[0].as_object().unwrap();
        let mut keys: Vec<&String> = first.keys().collect();
        keys.sort();
        assert_eq!(keys, vec!["device_id", "error", "timestamp", "topic"]);
        assert_eq!(first["device_id"], "dev_plug01");
        assert_eq!(first["topic"], "DEV/plug01/status/switch:0");
        assert_eq!(first["error"], "invalid json");
        assert!(chrono::DateTime::parse_from_rfc3339(first["timestamp"].as_str().unwrap()).is_ok());

        assert_eq!(arr[1]["device_id"], "P1000001");
        assert_eq!(arr[1]["topic"], "P1M5/P1000001/data/readings");
        assert_eq!(arr[1]["error"], "JSON: eof");
    }
}
