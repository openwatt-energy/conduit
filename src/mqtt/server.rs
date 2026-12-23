use crate::config::LimitsConfig;
use crate::devices::p1m5_lan::{
    self, BoundedTtlCache, CachedLanConfig, CachedLanDiscovered, GatewaySubdeviceTracker,
    LanConfigPayload, LanDiscoveredPayload, P1m5LanTopic, LAN_CACHE_TTL, LAN_SUBDEVICE_TTL,
    MAX_LAN_CONFIG_PAYLOAD_BYTES, MAX_LAN_DISCOVERED_PAYLOAD_BYTES, MAX_LAN_GATEWAYS,
    MAX_LAN_SUBDEVICES_PER_GATEWAY, MAX_LAN_TELEMETRY_PAYLOAD_BYTES,
};
use crate::mqtt::protocol::*;
use crate::parser::{FieldValue, ParsedReading, TelemetryPacket};
use bytes::BytesMut;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::Duration;
use tracing::{debug, info, warn};

/// Aggregated `(firmwares, vendors)` count vectors returned by [`ServerStats::firmware_summary`].
pub type FirmwareSummary = (Vec<(String, usize)>, Vec<(String, usize)>);

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuthFailure {
    pub timestamp: String,
    pub username: String,
    pub client_id: String,
    pub ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ParseError {
    pub timestamp: String,
    pub device_id: String,
    pub topic: String,
    pub error: String,
}

/// First authorized MQTT topic namespace observed on an authenticated session,
/// used only as a fallback disambiguator when classifying connected devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedTopicPrefix {
    P1m5,
    Bepr,
    Dev,
}

impl ObservedTopicPrefix {
    pub fn from_topic(topic: &str) -> Option<Self> {
        let trimmed = topic.trim_start_matches('/');
        if trimmed.starts_with("P1M5/") {
            Some(Self::P1m5)
        } else if trimmed
            .as_bytes()
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"BEPR/"))
        {
            Some(Self::Bepr)
        } else if trimmed.starts_with("DEV/") {
            Some(Self::Dev)
        } else {
            None
        }
    }
}

/// Transport-level non-PII metadata for one currently connected authenticated
/// MQTT client session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveMqttSession {
    pub connection_id: u64,
    pub mqtt_client_id: String,
    pub observed_topic_prefix: Option<ObservedTopicPrefix>,
}

#[derive(Clone)]
pub struct ServerStats {
    pub connections: Arc<std::sync::atomic::AtomicUsize>,
    pub auth_failures: Arc<std::sync::atomic::AtomicUsize>,
    pub messages_processed: Arc<std::sync::atomic::AtomicUsize>,
    pub parse_errors: Arc<std::sync::atomic::AtomicUsize>,
    pub lan_telemetry_total: Arc<std::sync::atomic::AtomicUsize>,
    pub recent_auth_failures: Arc<Mutex<Vec<AuthFailure>>>,
    pub recent_parse_errors: Arc<Mutex<Vec<ParseError>>>,
    /// Active authenticated MQTT sessions keyed by authenticated `device_id`,
    /// deduplicated and guarded by a monotonic `connection_id`.
    pub active_mqtt_clients: Arc<Mutex<HashMap<String, ActiveMqttSession>>>,
    next_mqtt_conn_id: Arc<std::sync::atomic::AtomicU64>,
    /// Global dedup of ACL denials, keyed by `device|topic` with last-seen
    /// timestamp. Prevents reconnection from re-spamming the same denial.
    pub denied_seen: Arc<Mutex<HashMap<String, std::time::Instant>>>,
    /// Known-device metadata from `/sys/` telemetry, keyed by `client_id`: `(fw_version, customer)`.
    pub firmware: Arc<Mutex<HashMap<String, (String, String)>>>,
    /// Bounded TTL cache of sanitized `P1M5/{p1_id}/lan/discovered` snapshots keyed by canonical gateway `ow_id`.
    pub lan_discovered: Arc<Mutex<BoundedTtlCache<CachedLanDiscovered>>>,
    /// Bounded TTL cache of sanitized `P1M5/{p1_id}/lan/config` acks/snapshots keyed by canonical gateway `ow_id`.
    pub lan_config: Arc<Mutex<BoundedTtlCache<CachedLanConfig>>>,
    /// Per-gateway distinct `sub_id` cardinality tracker (`MAX_LAN_SUBDEVICES_PER_GATEWAY` per 1h TTL).
    pub lan_subdevices: Arc<Mutex<GatewaySubdeviceTracker>>,
}

const MAX_RECENT_FAILURES: usize = 50;
const MAX_RECENT_PARSE_ERRORS: usize = 50;
const DENIAL_DEDUP_TTL: std::time::Duration = std::time::Duration::from_secs(3600);
const MAX_DENIAL_CACHE: usize = 512;
const MAX_FIRMWARE_ENTRIES: usize = 10_000;
const MAX_METADATA_LEN: usize = 128;
const MAX_PARSE_ERROR_TEXT_LEN: usize = 256;

impl ServerStats {
    pub fn new() -> Self {
        Self {
            connections: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            auth_failures: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            messages_processed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            parse_errors: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            lan_telemetry_total: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            recent_auth_failures: Arc::new(Mutex::new(Vec::new())),
            recent_parse_errors: Arc::new(Mutex::new(Vec::new())),
            active_mqtt_clients: Arc::new(Mutex::new(HashMap::new())),
            next_mqtt_conn_id: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            denied_seen: Arc::new(Mutex::new(HashMap::new())),
            firmware: Arc::new(Mutex::new(HashMap::new())),
            lan_discovered: Arc::new(Mutex::new(BoundedTtlCache::new(
                MAX_LAN_GATEWAYS,
                LAN_CACHE_TTL,
            ))),
            lan_config: Arc::new(Mutex::new(BoundedTtlCache::new(
                MAX_LAN_GATEWAYS,
                LAN_CACHE_TTL,
            ))),
            lan_subdevices: Arc::new(Mutex::new(GatewaySubdeviceTracker::new(
                MAX_LAN_GATEWAYS,
                MAX_LAN_SUBDEVICES_PER_GATEWAY,
                LAN_SUBDEVICE_TTL,
            ))),
        }
    }

    /// Register an authenticated MQTT session after `CONNACK(Accepted)` is sent.
    ///
    /// Returns a monotonic `connection_id` so reconnect overlap deduplicates by
    /// `device_id` and stale socket teardown can never evict the newer session.
    pub fn register_mqtt_session(&self, device_id: &str, mqtt_client_id: &str) -> u64 {
        let connection_id = self
            .next_mqtt_conn_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        let sanitized_client_id: String = mqtt_client_id
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_METADATA_LEN)
            .collect();
        let mut clients = self
            .active_mqtt_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clients.insert(
            device_id.to_string(),
            ActiveMqttSession {
                connection_id,
                mqtt_client_id: sanitized_client_id,
                observed_topic_prefix: None,
            },
        );
        connection_id
    }

    /// Record the first authorized MQTT topic prefix observed for `(device_id, connection_id)`.
    pub fn record_mqtt_topic_prefix(
        &self,
        device_id: &str,
        connection_id: u64,
        prefix: ObservedTopicPrefix,
    ) {
        let mut clients = self
            .active_mqtt_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(session) = clients.get_mut(device_id) {
            if session.connection_id == connection_id && session.observed_topic_prefix.is_none() {
                session.observed_topic_prefix = Some(prefix);
            }
        }
    }

    /// Unregister an authenticated MQTT session only if its `connection_id` still matches.
    pub fn unregister_mqtt_session(&self, device_id: &str, connection_id: u64) {
        let mut clients = self
            .active_mqtt_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if clients
            .get(device_id)
            .is_some_and(|s| s.connection_id == connection_id)
        {
            clients.remove(device_id);
        }
    }

    /// Snapshot all currently active authenticated MQTT sessions.
    pub fn snapshot_active_mqtt_sessions(&self) -> Vec<(String, ActiveMqttSession)> {
        let clients = self
            .active_mqtt_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clients
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn record_lan_discovered(
        &self,
        gateway_id: &str,
        client_id: &str,
        payload: LanDiscoveredPayload,
    ) {
        let now = std::time::Instant::now();
        let entry = CachedLanDiscovered {
            gateway_id: gateway_id.to_string(),
            client_id: client_id.to_string(),
            received_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            stored_at: now,
            payload,
        };
        let mut cache = self
            .lan_discovered
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.insert_at(gateway_id.to_string(), entry, now);
    }

    pub fn get_lan_discovered(&self, gateway_id: &str) -> Option<(CachedLanDiscovered, u64)> {
        let cache = self
            .lan_discovered
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache
            .get_fresh(gateway_id)
            .map(|(entry, age)| (entry.clone(), age))
    }

    pub fn lan_discovered_cached_count(&self) -> usize {
        let cache = self
            .lan_discovered
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.count_fresh()
    }

    pub fn record_lan_config(&self, gateway_id: &str, client_id: &str, payload: LanConfigPayload) {
        let now = std::time::Instant::now();
        let entry = CachedLanConfig {
            gateway_id: gateway_id.to_string(),
            client_id: client_id.to_string(),
            received_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            stored_at: now,
            payload,
        };
        let mut cache = self.lan_config.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert_at(gateway_id.to_string(), entry, now);
    }

    pub fn get_lan_config(&self, gateway_id: &str) -> Option<(CachedLanConfig, u64)> {
        let cache = self.lan_config.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get_fresh(gateway_id)
            .map(|(entry, age)| (entry.clone(), age))
    }

    pub fn lan_config_cached_count(&self) -> usize {
        let cache = self.lan_config.lock().unwrap_or_else(|e| e.into_inner());
        cache.count_fresh()
    }

    pub fn check_and_record_lan_subdevice(&self, gateway_id: &str, sub_id: &str) -> bool {
        let mut tracker = self
            .lan_subdevices
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        tracker.check_and_record(gateway_id, sub_id)
    }

    /// Record a device's firmware version + customer from `/sys/` telemetry.
    pub fn record_firmware(&self, client_id: &str, fw_version: &str, customer: &str) {
        let client_id = client_id.trim();
        let fw_version = fw_version.trim();
        let customer = customer.trim();
        if client_id.is_empty() || fw_version.is_empty() {
            return;
        }
        let fw: String = fw_version.chars().take(MAX_METADATA_LEN).collect();
        let cust: String = customer.chars().take(MAX_METADATA_LEN).collect();

        let mut map = self.firmware.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(client_id) || map.len() < MAX_FIRMWARE_ENTRIES {
            map.insert(client_id.to_string(), (fw, cust));
        }
    }

    /// Summarise firmware + vendor distribution over currently-known devices.
    pub fn firmware_summary(&self) -> FirmwareSummary {
        let mut fw: HashMap<String, usize> = HashMap::new();
        let mut vendors: HashMap<String, usize> = HashMap::new();
        {
            let map = self.firmware.lock().unwrap_or_else(|e| e.into_inner());
            for (fw_ver, customer) in map.values() {
                *fw.entry(fw_ver.clone()).or_insert(0) += 1;
                let vendor = if customer.is_empty() {
                    "unknown"
                } else {
                    customer.as_str()
                };
                *vendors.entry(vendor.to_string()).or_insert(0) += 1;
            }
        }
        let mut fw_vec: Vec<(String, usize)> = fw.into_iter().collect();
        let mut vendor_vec: Vec<(String, usize)> = vendors.into_iter().collect();
        fw_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        vendor_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        (fw_vec, vendor_vec)
    }

    pub fn record_auth_failure(&self, username: &str, client_id: &str, ip: &str) {
        let mut failures = self.recent_auth_failures.lock().unwrap();
        failures.insert(
            0,
            AuthFailure {
                timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                username: username.to_string(),
                client_id: client_id.to_string(),
                ip: ip.to_string(),
            },
        );
        failures.truncate(MAX_RECENT_FAILURES);
    }

    pub fn record_parse_error(&self, device_id: &str, topic: &str, error: &str) {
        let device_id: String = device_id.chars().take(MAX_METADATA_LEN).collect();
        let topic: String = topic.chars().take(MAX_PARSE_ERROR_TEXT_LEN).collect();
        let error: String = error.chars().take(MAX_PARSE_ERROR_TEXT_LEN).collect();

        let mut errors = self
            .recent_parse_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        errors.insert(
            0,
            ParseError {
                timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                device_id,
                topic,
                error,
            },
        );
        errors.truncate(MAX_RECENT_PARSE_ERRORS);
    }

    /// Returns true if this denial has NOT been logged recently and should be.
    pub fn should_log_denial(&self, device_id: &str, topic: &str) -> bool {
        let key = format!("{device_id}|{topic}");
        let mut seen = self.denied_seen.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();

        // Opportunistically evict expired entries
        if seen.len() >= MAX_DENIAL_CACHE {
            seen.retain(|_, t| now.duration_since(*t) < DENIAL_DEDUP_TTL);
        }

        if let Some(t) = seen.get(&key) {
            if now.duration_since(*t) < DENIAL_DEDUP_TTL {
                return false;
            }
        }
        seen.insert(key, now);
        true
    }
}

impl Default for ServerStats {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn run_tcp_listener(
    addr: std::net::SocketAddr,
    auth: Arc<dyn crate::auth::AuthProvider>,
    influx_tx: mpsc::Sender<ParsedReading>,
    command_subscribers: Arc<
        tokio::sync::RwLock<std::collections::HashMap<String, mpsc::UnboundedSender<Packet>>>,
    >,
    stats: ServerStats,
    limits: LimitsConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!("MQTT TCP listener on {}", addr);
    serve_tcp_listener(
        listener,
        auth,
        influx_tx,
        command_subscribers,
        stats,
        limits,
    )
    .await
}

pub async fn serve_tcp_listener(
    listener: tokio::net::TcpListener,
    auth: Arc<dyn crate::auth::AuthProvider>,
    influx_tx: mpsc::Sender<ParsedReading>,
    command_subscribers: Arc<
        tokio::sync::RwLock<std::collections::HashMap<String, mpsc::UnboundedSender<Packet>>>,
    >,
    stats: ServerStats,
    limits: LimitsConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!("connection limit reached, rejecting {peer_addr}");
                drop(stream);
                continue;
            }
        };

        let auth = auth.clone();
        let influx_tx = influx_tx.clone();
        let cmd_subs = command_subscribers.clone();
        let stats = stats.clone();
        let limits = limits.clone();

        tokio::spawn(async move {
            let _permit = permit;
            stats
                .connections
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Err(e) =
                handle_connection(stream, auth, influx_tx, cmd_subs, stats.clone(), limits).await
            {
                debug!("peer {peer_addr} disconnected: {e}");
            }
            stats
                .connections
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
}

struct MqttSessionGuard {
    stats: ServerStats,
    device_id: String,
    connection_id: u64,
}

impl Drop for MqttSessionGuard {
    fn drop(&mut self) {
        self.stats
            .unregister_mqtt_session(&self.device_id, self.connection_id);
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    auth: Arc<dyn crate::auth::AuthProvider>,
    influx_tx: mpsc::Sender<ParsedReading>,
    command_subscribers: Arc<
        tokio::sync::RwLock<std::collections::HashMap<String, mpsc::UnboundedSender<Packet>>>,
    >,
    stats: ServerStats,
    limits: LimitsConfig,
) -> Result<(), String> {
    let mut read_buf = BytesMut::with_capacity(4096);

    let connect = read_connect_packet(&mut stream, &mut read_buf, limits.connection_timeout_secs)
        .await
        .map_err(|e| format!("CONNECT: {e}"))?;

    let device_id = match auth.authenticate(&connect).await {
        Ok(id) => id,
        Err(_) => {
            let username = connect.username.clone().unwrap_or_default();
            let client_id = connect.client_id.clone();
            let ip = stream
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "?".into());
            warn!("auth failed: user={username:?} client={client_id} ip={ip}");
            stats.record_auth_failure(&username, &client_id, &ip);
            let _ = send_connack(&mut stream, ConnAckCode::BadUsernameOrPassword).await;
            stats
                .auth_failures
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err("auth failed".into());
        }
    };

    send_connack(&mut stream, ConnAckCode::Accepted)
        .await
        .map_err(|e| format!("CONNACK: {e}"))?;
    let mqtt_conn_id = stats.register_mqtt_session(&device_id, &connect.client_id);
    let _session_guard = MqttSessionGuard {
        stats: stats.clone(),
        device_id: device_id.clone(),
        connection_id: mqtt_conn_id,
    };
    let mut topic_prefix_recorded = false;
    info!("device {device_id} connected");

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Packet>();
    {
        let mut subs = command_subscribers.write().await;
        subs.insert(device_id.clone(), cmd_tx.clone());
    }

    let keep_alive = Duration::from_secs(connect.keep_alive as u64 + limits.keep_alive_grace_secs);

    loop {
        let packet = tokio::select! {
            result = read_packet(&mut stream, &mut read_buf, keep_alive) => {
                match result {
                    Ok(Some(p)) => p,
                    Ok(None) => break,
                    Err(e) => {
                        debug!("read error from {device_id}: {e}");
                        break;
                    }
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                let mut out = BytesMut::new();
                cmd.encode(&mut out);
                if let Err(e) = stream.write_all(&out).await {
                    warn!("downlink write error to {device_id}: {e}");
                    break;
                }
                continue;
            }
        };

        match packet {
            Packet::Publish(publish) => {
                stats
                    .messages_processed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

                if !auth
                    .check_topic_access(&device_id, &publish.topic, false)
                    .allowed
                {
                    if stats.should_log_denial(&device_id, &publish.topic) {
                        warn!("ACL denied PUBLISH from {device_id} to {}", publish.topic);
                    }
                    continue;
                }

                if !topic_prefix_recorded {
                    if let Some(prefix) = ObservedTopicPrefix::from_topic(&publish.topic) {
                        stats.record_mqtt_topic_prefix(&device_id, mqtt_conn_id, prefix);
                        topic_prefix_recorded = true;
                    }
                }

                if crate::devices::is_device_topic(&publish.topic) {
                    let ow_id = auth.resolve_ow_id(&device_id);
                    let adapter = auth.resolve_adapter(&device_id);
                    let topic = publish.topic.clone();
                    let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
                    match crate::devices::parse_device_telemetry(
                        adapter.as_deref(),
                        &ow_id,
                        &topic,
                        &publish.payload,
                        now,
                    ) {
                        Ok(crate::devices::DeviceTelemetryOutcome::Reading(reading)) => {
                            if influx_tx.send(reading).await.is_err() {
                                warn!("influx channel closed");
                                break;
                            }
                        }
                        Ok(crate::devices::DeviceTelemetryOutcome::Ignore) => {}
                        Err(e) => {
                            warn!("device parse error from {device_id} topic={topic}: {e}");
                            stats
                                .parse_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            stats.record_parse_error(&device_id, &topic, &e);
                        }
                    }
                } else if let Some(lan_topic) = p1m5_lan::parse_p1m5_lan_topic(&publish.topic) {
                    let topic = publish.topic.clone();
                    match lan_topic {
                        P1m5LanTopic::Telemetry { sub_id, .. } => {
                            let max_len =
                                MAX_LAN_TELEMETRY_PAYLOAD_BYTES.min(limits.max_payload_bytes);
                            if publish.payload.len() > max_len {
                                warn!(
                                    "oversized LAN telemetry payload from {device_id} topic={topic} len={} max={max_len}",
                                    publish.payload.len()
                                );
                                stats
                                    .parse_errors
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                stats.record_parse_error(
                                    &device_id,
                                    &topic,
                                    &format!(
                                        "oversized LAN telemetry payload: len={} max={max_len}",
                                        publish.payload.len()
                                    ),
                                );
                            } else {
                                let candidate_ow_id = format!("dev_{sub_id}");
                                if auth.is_token_v1_device(&candidate_ow_id) {
                                    if stats.should_log_denial(&device_id, &topic) {
                                        warn!(
                                            "blocked LAN telemetry collision with token_v1 device {candidate_ow_id} from {device_id}"
                                        );
                                    }
                                    stats
                                        .parse_errors
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    stats.record_parse_error(
                                        &device_id,
                                        &topic,
                                        &format!(
                                            "LAN telemetry collision with token_v1 device {candidate_ow_id}"
                                        ),
                                    );
                                } else {
                                    let gateway_id = auth.resolve_ow_id(&device_id);
                                    let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
                                    match p1m5_lan::parse_lan_telemetry(
                                        sub_id,
                                        &gateway_id,
                                        &publish.payload,
                                        now,
                                    ) {
                                        Ok(reading) => {
                                            if !stats
                                                .check_and_record_lan_subdevice(&gateway_id, sub_id)
                                            {
                                                if stats.should_log_denial(
                                                    &device_id,
                                                    &format!("lan_subdevice_cap:{sub_id}"),
                                                ) {
                                                    warn!(
                                                        "LAN sub_id cardinality cap exceeded for gateway {gateway_id} sub_id={sub_id}"
                                                    );
                                                }
                                                stats.parse_errors.fetch_add(
                                                    1,
                                                    std::sync::atomic::Ordering::Relaxed,
                                                );
                                                stats.record_parse_error(
                                                    &device_id,
                                                    &topic,
                                                    &format!(
                                                        "LAN sub_id cardinality cap exceeded for gateway {gateway_id} sub_id={sub_id}"
                                                    ),
                                                );
                                            } else if influx_tx.send(reading).await.is_err() {
                                                warn!("influx channel closed");
                                                break;
                                            } else {
                                                stats.lan_telemetry_total.fetch_add(
                                                    1,
                                                    std::sync::atomic::Ordering::Relaxed,
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            warn!(
                                                "LAN telemetry parse error from {device_id} topic={topic}: {e}"
                                            );
                                            stats
                                                .parse_errors
                                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                            stats.record_parse_error(&device_id, &topic, &e);
                                        }
                                    }
                                }
                            }
                        }
                        P1m5LanTopic::Discovered { .. } => {
                            let max_len =
                                MAX_LAN_DISCOVERED_PAYLOAD_BYTES.min(limits.max_payload_bytes);
                            if publish.payload.len() > max_len {
                                warn!(
                                    "oversized lan/discovered payload from {device_id} len={} max={max_len}",
                                    publish.payload.len()
                                );
                                stats
                                    .parse_errors
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                stats.record_parse_error(
                                    &device_id,
                                    &topic,
                                    &format!(
                                        "oversized lan/discovered payload: len={} max={max_len}",
                                        publish.payload.len()
                                    ),
                                );
                            } else {
                                match p1m5_lan::parse_lan_discovered(&publish.payload) {
                                    Ok(sanitized) => {
                                        let gateway_id = auth.resolve_ow_id(&device_id);
                                        stats.record_lan_discovered(
                                            &gateway_id,
                                            &device_id,
                                            sanitized,
                                        );
                                    }
                                    Err(e) => {
                                        warn!(
                                            "lan/discovered parse error from {device_id} topic={topic}: {e}"
                                        );
                                        stats
                                            .parse_errors
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        stats.record_parse_error(&device_id, &topic, &e);
                                    }
                                }
                            }
                        }
                        P1m5LanTopic::Config { .. } => {
                            let max_len =
                                MAX_LAN_CONFIG_PAYLOAD_BYTES.min(limits.max_payload_bytes);
                            if publish.payload.len() > max_len {
                                warn!(
                                    "oversized lan/config payload from {device_id} len={} max={max_len}",
                                    publish.payload.len()
                                );
                                stats
                                    .parse_errors
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                stats.record_parse_error(
                                    &device_id,
                                    &topic,
                                    &format!(
                                        "oversized lan/config payload: len={} max={max_len}",
                                        publish.payload.len()
                                    ),
                                );
                            } else {
                                match p1m5_lan::parse_lan_config(&publish.payload) {
                                    Ok(sanitized) => {
                                        let gateway_id = auth.resolve_ow_id(&device_id);
                                        stats.record_lan_config(&gateway_id, &device_id, sanitized);
                                    }
                                    Err(e) => {
                                        warn!(
                                            "lan/config parse error from {device_id} topic={topic}: {e}"
                                        );
                                        stats
                                            .parse_errors
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        stats.record_parse_error(&device_id, &topic, &e);
                                    }
                                }
                            }
                        }
                        P1m5LanTopic::Other { .. } => {
                            debug!(
                                "ignoring unrecognized P1M5 LAN topic from {device_id}: {topic}"
                            );
                        }
                    }
                } else if publish.topic.contains("/data") || publish.topic.contains("/sys") {
                    let ow_id = auth.resolve_ow_id(&device_id);
                    let topic = publish.topic.clone();
                    match crate::parser::parse_telemetry(&TelemetryPacket {
                        ow_id,
                        topic: publish.topic,
                        payload: publish.payload,
                    }) {
                        Ok(reading) => {
                            if topic.contains("/sys/") {
                                let mut fw = String::new();
                                let mut customer = String::new();
                                for (name, value) in &reading.fields {
                                    match (name.as_str(), value) {
                                        ("fw", FieldValue::String(v)) => fw = v.clone(),
                                        ("customer", FieldValue::String(v)) => customer = v.clone(),
                                        _ => {}
                                    }
                                }
                                if !fw.trim().is_empty() {
                                    stats.record_firmware(&device_id, &fw, &customer);
                                }
                            }
                            if influx_tx.send(reading).await.is_err() {
                                warn!("influx channel closed");
                                break;
                            }
                        }
                        Err(e) => {
                            warn!("parse error from {device_id} topic={topic}: {e}");
                            stats
                                .parse_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            stats.record_parse_error(&device_id, &topic, &e);
                        }
                    }
                }

                if publish.qos > 0 {
                    if let Some(id) = publish.packet_id {
                        let puback = Packet::PubAck(id);
                        let mut out = BytesMut::new();
                        puback.encode(&mut out);
                        let _ = stream.write_all(&out).await;
                    }
                }
            }
            Packet::Subscribe(sub) => {
                let mut codes = Vec::new();
                for (topic, requested_qos) in &sub.topics {
                    let acl = auth.check_topic_access(&device_id, topic, true);
                    codes.push(if acl.allowed {
                        *requested_qos & 0x03
                    } else {
                        0x80
                    });
                }
                let suback = Packet::SubAck(SubAck {
                    packet_id: sub.packet_id,
                    return_codes: codes,
                });
                let mut out = BytesMut::new();
                suback.encode(&mut out);
                let _ = stream.write_all(&out).await;
            }
            Packet::Unsubscribe(unsub) => {
                let unsuback = Packet::UnsubAck(unsub.packet_id);
                let mut out = BytesMut::new();
                unsuback.encode(&mut out);
                let _ = stream.write_all(&out).await;
            }
            Packet::PubAck(id) => {
                debug!("PUBACK packet_id={id} from {device_id}");
            }
            Packet::PingReq => {
                let mut out = BytesMut::new();
                Packet::PingResp.encode(&mut out);
                let _ = stream.write_all(&out).await;
            }
            Packet::Disconnect => {
                debug!("{device_id} disconnected");
                break;
            }
            _ => {}
        }
    }

    {
        let mut subs = command_subscribers.write().await;
        if subs
            .get(&device_id)
            .is_some_and(|existing| existing.same_channel(&cmd_tx))
        {
            subs.remove(&device_id);
        }
    }

    Ok(())
}

async fn read_connect_packet(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    timeout_secs: u64,
) -> Result<Connect, String> {
    let dur = tokio::time::Duration::from_secs(timeout_secs);
    loop {
        let n = tokio::time::timeout(dur, stream.read_buf(buf))
            .await
            .map_err(|_| "connect timeout".to_string())?
            .map_err(|e| format!("read: {e}"))?;

        if n == 0 {
            return Err("connection closed before CONNECT".into());
        }

        if let Ok(Some(Packet::Connect(c))) = Packet::decode(buf) {
            return Ok(c);
        }

        if buf.len() > 65536 {
            return Err("CONNECT packet too large".into());
        }
    }
}

async fn send_connack(stream: &mut TcpStream, code: ConnAckCode) -> Result<(), String> {
    let ack = Packet::ConnAck(ConnAck {
        session_present: false,
        return_code: code,
    });
    let mut out = BytesMut::new();
    ack.encode(&mut out);
    stream
        .write_all(&out)
        .await
        .map_err(|e| format!("write: {e}"))
}

async fn read_packet(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    timeout_dur: tokio::time::Duration,
) -> Result<Option<Packet>, String> {
    loop {
        if !buf.is_empty() {
            match Packet::decode(buf) {
                Ok(Some(p)) => return Ok(Some(p)),
                Ok(None) => {
                    if buf.len() > 65536 {
                        return Err("buffer overflow".into());
                    }
                }
                Err(_) => return Err("decode error".into()),
            }
        }

        let n = tokio::time::timeout(timeout_dur, stream.read_buf(buf))
            .await
            .map_err(|_| "read timeout".to_string())?
            .map_err(|e| format!("read: {e}"))?;

        if n == 0 {
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_firmware_insert_update_and_sanitization() {
        let stats = ServerStats::new();
        assert_eq!(stats.firmware_summary(), (vec![], vec![]));

        // Distinct client_ids aggregate accurately
        stats.record_firmware("P1000001", "v1.0.49-ow", "openwatt");
        stats.record_firmware("P1000002", "v1.0.49-ow", "openwatt");
        stats.record_firmware("P1000003", "v1.0.47-ow", "soliseco");
        // Empty / whitespace customer maps to "unknown"
        stats.record_firmware("P1000004", "v1.0.47-ow", "   ");
        stats.record_firmware("P1000005", "v1.0.47-ow", "");
        // Empty / whitespace client_id or fw_version are ignored
        stats.record_firmware("", "v1.0.49-ow", "openwatt");
        stats.record_firmware("   ", "v1.0.49-ow", "openwatt");
        stats.record_firmware("P1000006", "", "openwatt");
        stats.record_firmware("P1000006", "   \t\n ", "openwatt");

        let (fw, vendors) = stats.firmware_summary();
        assert_eq!(fw, vec![("v1.0.47-ow".into(), 3), ("v1.0.49-ow".into(), 2)]);
        assert_eq!(
            vendors,
            vec![
                ("openwatt".into(), 2),
                ("unknown".into(), 2),
                ("soliseco".into(), 1),
            ]
        );

        // Re-recording an existing client_id replaces previous entry without double-counting
        stats.record_firmware("P1000003", "v1.0.49-ow", "openwatt");
        let (fw, vendors) = stats.firmware_summary();
        assert_eq!(fw, vec![("v1.0.49-ow".into(), 3), ("v1.0.47-ow".into(), 2)]);
        assert_eq!(vendors, vec![("openwatt".into(), 3), ("unknown".into(), 2)]);
    }

    #[test]
    fn test_record_firmware_utf8_truncation() {
        let stats = ServerStats::new();
        // Multi-byte UTF-8 strings longer than 128 chars must truncate on char boundaries without panic
        let long_fw = "é".repeat(150);
        let long_cust = "⚡".repeat(200);
        stats.record_firmware("P1UTF801", &long_fw, &long_cust);

        let (fw, vendors) = stats.firmware_summary();
        assert_eq!(fw.len(), 1);
        assert_eq!(fw[0].0.chars().count(), MAX_METADATA_LEN);
        assert_eq!(fw[0].1, 1);
        assert_eq!(vendors.len(), 1);
        assert_eq!(vendors[0].0.chars().count(), MAX_METADATA_LEN);
        assert_eq!(vendors[0].1, 1);
    }

    #[test]
    fn test_firmware_summary_deterministic_tie_breaking() {
        let stats = ServerStats::new();
        stats.record_firmware("d1", "v1.0.50", "zeta");
        stats.record_firmware("d2", "v1.0.48", "alpha");
        stats.record_firmware("d3", "v1.0.49", "mid");
        stats.record_firmware("d4", "v1.0.49", "beta");
        stats.record_firmware("d5", "v1.0.48", "beta");

        let (fw, vendors) = stats.firmware_summary();
        // Counts: v1.0.48 (2), v1.0.49 (2), v1.0.50 (1) -> ties sorted ascending
        assert_eq!(
            fw,
            vec![
                ("v1.0.48".into(), 2),
                ("v1.0.49".into(), 2),
                ("v1.0.50".into(), 1),
            ]
        );
        // Counts: beta (2), alpha (1), mid (1), zeta (1) -> ties sorted ascending
        assert_eq!(
            vendors,
            vec![
                ("beta".into(), 2),
                ("alpha".into(), 1),
                ("mid".into(), 1),
                ("zeta".into(), 1),
            ]
        );
    }

    #[test]
    fn test_record_firmware_capacity_cap_allows_existing_updates() {
        let stats = ServerStats::new();
        for i in 0..MAX_FIRMWARE_ENTRIES {
            stats.record_firmware(&format!("dev-{i:05}"), "v1.0.0", "openwatt");
        }
        assert_eq!(stats.firmware.lock().unwrap().len(), MAX_FIRMWARE_ENTRIES);

        // New key beyond capacity is silently dropped
        stats.record_firmware("dev-overflow", "v9.9.9", "other");
        assert_eq!(stats.firmware.lock().unwrap().len(), MAX_FIRMWARE_ENTRIES);
        assert!(!stats.firmware.lock().unwrap().contains_key("dev-overflow"));

        // Existing key update still succeeds at capacity
        stats.record_firmware("dev-00000", "v2.0.0", "soliseco");
        assert_eq!(stats.firmware.lock().unwrap().len(), MAX_FIRMWARE_ENTRIES);
        let (fw, vendors) = stats.firmware_summary();
        assert_eq!(
            fw,
            vec![
                ("v1.0.0".into(), MAX_FIRMWARE_ENTRIES - 1),
                ("v2.0.0".into(), 1),
            ]
        );
        assert_eq!(
            vendors,
            vec![
                ("openwatt".into(), MAX_FIRMWARE_ENTRIES - 1),
                ("soliseco".into(), 1),
            ]
        );
    }

    #[test]
    fn test_record_firmware_recovers_from_poisoned_mutex() {
        let stats = ServerStats::new();
        let fw_arc = stats.firmware.clone();
        let _ = std::thread::spawn(move || {
            let _guard = fw_arc.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        stats.record_firmware("P1POISON", "v1.0.49", "openwatt");
        let (fw, vendors) = stats.firmware_summary();
        assert_eq!(fw, vec![("v1.0.49".into(), 1)]);
        assert_eq!(vendors, vec![("openwatt".into(), 1)]);
    }

    #[test]
    fn test_record_parse_error_order_cap_and_eviction() {
        let stats = ServerStats::new();
        assert!(stats.recent_parse_errors.lock().unwrap().is_empty());

        for i in 0..75 {
            stats.record_parse_error(
                &format!("P1{:06X}", i),
                &format!("P1M5/P1{:06X}/data/readings", i),
                &format!("JSON: error #{i}"),
            );
        }

        let errors = stats.recent_parse_errors.lock().unwrap().clone();
        assert_eq!(errors.len(), MAX_RECENT_PARSE_ERRORS);
        // Newest-first: index 0 is #74, index 49 is #25 (#0..#24 evicted)
        assert_eq!(errors[0].device_id, "P100004A");
        assert_eq!(errors[0].topic, "P1M5/P100004A/data/readings");
        assert_eq!(errors[0].error, "JSON: error #74");
        assert!(
            chrono::DateTime::parse_from_rfc3339(&errors[0].timestamp).is_ok(),
            "expected valid RFC 3339 timestamp, got {}",
            errors[0].timestamp
        );
        assert!(errors[0].timestamp.ends_with('Z'));

        assert_eq!(errors[49].device_id, "P1000019");
        assert_eq!(errors[49].error, "JSON: error #25");
    }

    #[test]
    fn test_record_parse_error_utf8_truncation() {
        let stats = ServerStats::new();
        let long_device = "é".repeat(200);
        let long_topic = "⚡".repeat(350);
        let long_error = "\u{FFFD}".repeat(400);

        stats.record_parse_error(&long_device, &long_topic, &long_error);

        let errors = stats.recent_parse_errors.lock().unwrap().clone();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].device_id.chars().count(), MAX_METADATA_LEN);
        assert_eq!(errors[0].topic.chars().count(), MAX_PARSE_ERROR_TEXT_LEN);
        assert_eq!(errors[0].error.chars().count(), MAX_PARSE_ERROR_TEXT_LEN);
    }

    #[test]
    fn test_record_parse_error_recovers_from_poisoned_mutex() {
        let stats = ServerStats::new();
        let err_arc = stats.recent_parse_errors.clone();
        let _ = std::thread::spawn(move || {
            let _guard = err_arc.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        stats.record_parse_error("P1POISON", "P1M5/P1POISON/data/readings", "JSON: EOF");
        let errors = stats
            .recent_parse_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].device_id, "P1POISON");
        assert_eq!(errors[0].error, "JSON: EOF");
    }

    #[test]
    fn test_mqtt_session_lifecycle_reconnect_guard_and_topic_prefix() {
        let stats = ServerStats::new();
        assert!(stats.snapshot_active_mqtt_sessions().is_empty());

        let c1 = stats.register_mqtt_session("dev_plug01", "shellyplugsg3-aabbcc");
        let c2 = stats.register_mqtt_session("dev_plug01", "shellyplugsg3-aabbcc");
        assert!(c2 > c1);
        // Deduplicated by device_id
        assert_eq!(stats.snapshot_active_mqtt_sessions().len(), 1);

        // Stale c1 cannot update topic prefix or evict c2
        stats.record_mqtt_topic_prefix("dev_plug01", c1, ObservedTopicPrefix::P1m5);
        stats.unregister_mqtt_session("dev_plug01", c1);
        let snap = stats.snapshot_active_mqtt_sessions();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].1.connection_id, c2);
        assert_eq!(snap[0].1.observed_topic_prefix, None);

        // Current c2 records first topic prefix and does not overwrite on second call
        stats.record_mqtt_topic_prefix("dev_plug01", c2, ObservedTopicPrefix::Dev);
        stats.record_mqtt_topic_prefix("dev_plug01", c2, ObservedTopicPrefix::Bepr);
        let snap = stats.snapshot_active_mqtt_sessions();
        assert_eq!(
            snap[0].1.observed_topic_prefix,
            Some(ObservedTopicPrefix::Dev)
        );

        // Unregistering current c2 clears the session
        stats.unregister_mqtt_session("dev_plug01", c2);
        assert!(stats.snapshot_active_mqtt_sessions().is_empty());

        // ObservedTopicPrefix::from_topic parsing
        assert_eq!(
            ObservedTopicPrefix::from_topic("P1M5/P1855EA8/data/readings"),
            Some(ObservedTopicPrefix::P1m5)
        );
        assert_eq!(
            ObservedTopicPrefix::from_topic("/BEPR/3030f9fd9234/data"),
            Some(ObservedTopicPrefix::Bepr)
        );
        assert_eq!(
            ObservedTopicPrefix::from_topic("bepr/3030f9fd9234/data"),
            Some(ObservedTopicPrefix::Bepr)
        );
        assert_eq!(
            ObservedTopicPrefix::from_topic("DEV/plug01/status/switch:0"),
            Some(ObservedTopicPrefix::Dev)
        );
        assert_eq!(ObservedTopicPrefix::from_topic("other/topic"), None);
    }

    #[test]
    fn test_mqtt_session_client_id_truncation_and_poison_recovery() {
        let stats = ServerStats::new();
        let noisy_cid = format!("shelly\r\n\t{}", "é".repeat(200));
        let cid_conn = stats.register_mqtt_session("dev_utf8", &noisy_cid);
        let snap = stats.snapshot_active_mqtt_sessions();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].1.mqtt_client_id.chars().count(), MAX_METADATA_LEN);
        assert!(!snap[0].1.mqtt_client_id.chars().any(char::is_control));

        // Poison mutex and verify recovery
        let map_arc = stats.active_mqtt_clients.clone();
        let _ = std::thread::spawn(move || {
            let _guard = map_arc.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        assert_eq!(stats.snapshot_active_mqtt_sessions().len(), 1);
        stats.unregister_mqtt_session("dev_utf8", cid_conn);
        assert!(stats.snapshot_active_mqtt_sessions().is_empty());
    }
}
