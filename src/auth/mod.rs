pub mod registry;
pub mod static_devices;

use crate::auth::static_devices::StaticDeviceAuth;
use crate::mqtt::protocol::Connect;
use async_trait::async_trait;
use base64::Engine;
use tracing::warn;

pub fn is_p1_hex6(id: &str) -> bool {
    id.len() == 8 && id.starts_with("P1") && id[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn topic_matches_prefix(topic: &str, prefix: &str) -> bool {
    topic == prefix
        || topic
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (chunks, _) = bytes.as_chunks::<2>();
    for (i, &[hi_b, lo_b]) in chunks.iter().enumerate() {
        let hi = decode_hex_nibble(hi_b)?;
        let lo = decode_hex_nibble(lo_b)?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn verify_token_v1(expected_hash_hex: &str, password: &[u8]) -> bool {
    if password.is_empty() {
        return false;
    }
    let Some(expected) = decode_sha256_hex(expected_hash_hex) else {
        return false;
    };
    use sha2::{Digest, Sha256};
    let actual = Sha256::digest(password);
    constant_time_eq(&expected, &actual)
}

#[derive(Debug, Clone)]
pub struct AclResult {
    pub allowed: bool,
}

#[async_trait]
pub trait AuthProvider: Send + Sync {
    async fn authenticate(&self, connect: &Connect) -> Result<String, AuthError>;

    fn check_topic_access(&self, client_id: &str, topic: &str, is_subscribe: bool) -> AclResult;

    /// Resolve the canonical ow_id (InfluxDB tag) for a given authenticated client_id.
    fn resolve_ow_id(&self, _client_id: &str) -> String {
        _client_id.to_string()
    }

    /// Resolve the configured protocol adapter (e.g. `"shelly_gen2_mqtt"`) for a client_id, if any.
    fn resolve_adapter(&self, _client_id: &str) -> Option<String> {
        None
    }

    /// Returns `true` if `device_id` (e.g. `"dev_<sub_id>"`) is registered with `auth == "token_v1"`.
    fn is_token_v1_device(&self, _device_id: &str) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub enum AuthError {
    InvalidCredentials,
    UnknownDevice,
    ServerError(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::InvalidCredentials => write!(f, "invalid credentials"),
            AuthError::UnknownDevice => write!(f, "unknown device"),
            AuthError::ServerError(s) => write!(f, "server error: {s}"),
        }
    }
}

pub struct PasswordAuth {
    salt: String,
    legacy_salt: Option<String>,
    allow_unregistered_fallback: bool,
    registry: std::sync::RwLock<Vec<registry::DeviceEntry>>,
    legacy_salt_auths: std::sync::atomic::AtomicUsize,
    legacy_salt_devices: std::sync::RwLock<std::collections::HashSet<String>>,
    unregistered_fallback_auths: std::sync::atomic::AtomicUsize,
}

enum SaltMatch {
    Primary,
    Legacy,
    None,
}

impl PasswordAuth {
    pub fn new(salt: String) -> Self {
        Self::with_options(salt, None, true)
    }

    pub fn with_options(
        salt: String,
        legacy_salt: Option<String>,
        allow_unregistered_fallback: bool,
    ) -> Self {
        let legacy_salt = legacy_salt.filter(|s| !s.is_empty());
        Self {
            salt,
            legacy_salt,
            allow_unregistered_fallback,
            registry: std::sync::RwLock::new(Vec::new()),
            legacy_salt_auths: std::sync::atomic::AtomicUsize::new(0),
            legacy_salt_devices: std::sync::RwLock::new(std::collections::HashSet::new()),
            unregistered_fallback_auths: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn update_registry(&self, entries: Vec<registry::DeviceEntry>) {
        *self.registry.write().unwrap() = entries;
    }

    pub fn registry(&self) -> Vec<registry::DeviceEntry> {
        self.registry.read().unwrap().clone()
    }

    pub fn legacy_salt_auths(&self) -> usize {
        self.legacy_salt_auths
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn legacy_salt_devices_count(&self) -> usize {
        self.legacy_salt_devices.read().unwrap().len()
    }

    pub fn unregistered_fallback_auths(&self) -> usize {
        self.unregistered_fallback_auths
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn allow_unregistered_fallback(&self) -> bool {
        self.allow_unregistered_fallback
    }

    fn verify_password_with_salt(salt: &str, device_id: &str, password: &[u8]) -> bool {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(format!("{salt}{device_id}"));
        let hash = hasher.finalize();
        let expected = base64::engine::general_purpose::STANDARD.encode(&hash[..10]);
        constant_time_eq(expected.as_bytes(), password)
    }

    fn verify_password(&self, device_id: &str, password: &[u8]) -> SaltMatch {
        if Self::verify_password_with_salt(&self.salt, device_id, password) {
            return SaltMatch::Primary;
        }
        if let Some(ref legacy) = self.legacy_salt {
            if Self::verify_password_with_salt(legacy, device_id, password) {
                return SaltMatch::Legacy;
            }
        }
        SaltMatch::None
    }

    fn record_legacy_salt_auth(&self, username: &str) {
        self.legacy_salt_auths
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.legacy_salt_devices
            .write()
            .unwrap()
            .insert(username.to_string());
    }
}

#[async_trait]
impl AuthProvider for PasswordAuth {
    async fn authenticate(&self, connect: &Connect) -> Result<String, AuthError> {
        let username = connect
            .username
            .as_ref()
            .ok_or(AuthError::InvalidCredentials)?;

        let password = connect
            .password
            .as_ref()
            .ok_or(AuthError::InvalidCredentials)?;

        let registry = self.registry.read().unwrap();

        let entry = registry.iter().find(|e| e.dongle == *username);

        match entry {
            Some(entry)
                if entry.auth == crate::ocpp::OCPP_AUTH_KEY_V1
                    || entry.adapter.as_deref() == Some(crate::ocpp::ADAPTER_ID) =>
            {
                // OCPP charge point credentials must never authenticate on the MQTT lane.
                return Err(AuthError::InvalidCredentials);
            }
            Some(entry) if entry.auth == "openwatt_salt_v1" => {
                match self.verify_password(username, password) {
                    SaltMatch::Primary => return Ok(username.clone()),
                    SaltMatch::Legacy => {
                        self.record_legacy_salt_auth(username);
                        warn!("device authenticated with legacy SALT: {username}");
                        return Ok(username.clone());
                    }
                    SaltMatch::None => return Err(AuthError::InvalidCredentials),
                }
            }
            Some(entry) if entry.auth == "token_v1" => {
                if !crate::devices::is_device_client(username) {
                    return Err(AuthError::InvalidCredentials);
                }
                if let Some(ref expected_hash) = entry.token_hash {
                    if verify_token_v1(expected_hash, password) {
                        return Ok(username.clone());
                    }
                }
                return Err(AuthError::InvalidCredentials);
            }
            Some(_) => {
                return Err(AuthError::InvalidCredentials);
            }
            None => {
                if !self.allow_unregistered_fallback {
                    return Err(AuthError::UnknownDevice);
                }
                // Fallback: device not in registry — verify password anyway.
                // Genuine P1M5 dongles share the same SALT_STRING, so they
                // produce a valid hash even without a registry entry.
                if is_p1_hex6(username) {
                    match self.verify_password(username, password) {
                        SaltMatch::Primary => {
                            self.unregistered_fallback_auths
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            warn!("unregistered device accepted via fallback: {username}");
                            return Ok(username.clone());
                        }
                        SaltMatch::Legacy => {
                            self.unregistered_fallback_auths
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            self.record_legacy_salt_auth(username);
                            warn!(
                                "unregistered device accepted via fallback with legacy SALT: {username}"
                            );
                            return Ok(username.clone());
                        }
                        SaltMatch::None => {}
                    }
                }
                return Err(AuthError::UnknownDevice);
            }
        }
    }

    fn check_topic_access(&self, client_id: &str, topic: &str, is_subscribe: bool) -> AclResult {
        let allowed = topic_owned_by_client(client_id, topic, is_subscribe);
        AclResult { allowed }
    }

    fn resolve_ow_id(&self, client_id: &str) -> String {
        // v1.0.47+ P1<HEX6> format: look up the corresponding P1M5_<MAC> entry
        if is_p1_hex6(client_id) {
            let registry = self.registry.read().unwrap();
            // Search for a P1M5_<MAC> entry whose last 6 hex chars match client_id[2..]
            let suffix = &client_id[2..].to_lowercase();
            for entry in registry.iter() {
                if let Some(mac) = entry.dongle.strip_prefix("P1M5_") {
                    if mac.len() == 12
                        && mac.bytes().all(|b| b.is_ascii_hexdigit())
                        && mac[6..12].eq_ignore_ascii_case(suffix)
                    {
                        return format!("ow_{mac}");
                    }
                }
            }
            // Fallback: no registry entry — derive p1m5_ prefix from client_id
            return format!("p1m5_{}", client_id.to_lowercase());
        }
        // P1M5_<MAC> format: return ow_<MAC>
        if let Some(mac) = client_id.strip_prefix("P1M5_") {
            return format!("ow_{mac}");
        }
        client_id.to_string()
    }

    fn resolve_adapter(&self, client_id: &str) -> Option<String> {
        let registry = self.registry.read().unwrap();
        registry
            .iter()
            .find(|e| e.dongle == client_id)
            .and_then(|e| e.adapter.clone())
    }

    fn is_token_v1_device(&self, device_id: &str) -> bool {
        let registry = self.registry.read().unwrap_or_else(|e| e.into_inner());
        registry
            .iter()
            .any(|e| e.dongle == device_id && e.auth == "token_v1")
    }
}

pub(crate) fn topic_has_disallowed_chars_or_traversal(topic: &str, is_subscribe: bool) -> bool {
    if topic.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return true;
    }
    if !is_subscribe && topic.bytes().any(|b| b == b'+' || b == b'#') {
        return true;
    }
    topic.split('/').any(|seg| seg == "..")
}

fn topic_owned_by_client(client_id: &str, topic: &str, is_subscribe: bool) -> bool {
    if crate::devices::is_device_client(client_id) {
        return crate::devices::topic_allowed_for_device(client_id, topic, is_subscribe);
    }

    if client_id == "control" {
        return true;
    }

    if topic_has_disallowed_chars_or_traversal(topic, is_subscribe) {
        return false;
    }

    if let Some(serial) = client_id.strip_prefix("P1M5_") {
        if !serial.is_empty() && topic_matches_prefix(topic, &format!("P1M5/{serial}")) {
            return true;
        }
    }

    // v1.0.47+ firmware format: P1<HEX6> (e.g., P1855EA8)
    // Publishes to P1M5/<device_id>/data/readings, P1M5/<device_id>/lan/*, and subscribes to P1M5/<device_id>/cmd.
    if is_p1_hex6(client_id) && topic_matches_prefix(topic, &format!("P1M5/{client_id}")) {
        return true;
    }

    if let Some(mac) = client_id.strip_prefix("ow_") {
        if !mac.is_empty() && topic_matches_prefix(topic, &format!("BEPR/{mac}")) {
            return true;
        }
    }

    false
}

fn has_dev_prefix_ci(id: &str) -> bool {
    id.as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"dev_"))
}

pub struct CompositeAuth {
    password: PasswordAuth,
    static_devices: StaticDeviceAuth,
}

impl CompositeAuth {
    pub fn new(salt: String) -> Self {
        Self::with_static_devices(salt, StaticDeviceAuth::from_embedded())
    }

    pub fn with_static_devices(salt: String, static_devices: StaticDeviceAuth) -> Self {
        Self::with_options(salt, None, true, static_devices)
    }

    pub fn with_options(
        salt: String,
        legacy_salt: Option<String>,
        allow_unregistered_fallback: bool,
        static_devices: StaticDeviceAuth,
    ) -> Self {
        Self {
            password: PasswordAuth::with_options(salt, legacy_salt, allow_unregistered_fallback),
            static_devices,
        }
    }

    pub fn from_env(salt: String) -> Result<Self, String> {
        let static_devices = StaticDeviceAuth::from_env_or_embedded()?;
        Ok(Self::with_static_devices(salt, static_devices))
    }

    pub fn from_config(config: &crate::config::AuthConfig) -> Result<Self, String> {
        let static_devices = StaticDeviceAuth::from_env_or_embedded()?;
        Ok(Self::with_options(
            config.salt.clone(),
            config.legacy_salt.clone(),
            config.allow_unregistered_fallback,
            static_devices,
        ))
    }

    pub fn update_registry(&self, entries: Vec<registry::DeviceEntry>) {
        self.password.update_registry(entries);
    }

    pub fn registry(&self) -> Vec<registry::DeviceEntry> {
        self.password.registry()
    }

    pub fn has_static_device(&self, client_id: &str) -> bool {
        !has_dev_prefix_ci(client_id) && self.static_devices.passwords.contains_key(client_id)
    }

    /// Look up a `StaticDeviceAuth` credential entry `(canonical_key, password)`
    /// matching `client_id` case-insensitively (preferring an exact key match,
    /// with deterministic lexicographical tie-breaking on case-insensitive matches).
    pub fn static_device_entry_ignore_ascii_case(&self, client_id: &str) -> Option<(&str, &str)> {
        if let Some((k, v)) = self.static_devices.passwords.get_key_value(client_id) {
            return Some((k.as_str(), v.as_str()));
        }
        self.static_devices
            .passwords
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(client_id))
            .min_by(|(a, _), (b, _)| a.cmp(b))
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn static_device_password(&self, client_id: &str) -> Option<&str> {
        self.static_device_entry_ignore_ascii_case(client_id)
            .map(|(_, v)| v)
    }

    pub fn legacy_salt_auths(&self) -> usize {
        self.password.legacy_salt_auths()
    }

    pub fn legacy_salt_devices_count(&self) -> usize {
        self.password.legacy_salt_devices_count()
    }

    pub fn unregistered_fallback_auths(&self) -> usize {
        self.password.unregistered_fallback_auths()
    }

    pub fn allow_unregistered_fallback(&self) -> bool {
        self.password.allow_unregistered_fallback()
    }
}

#[async_trait]
impl AuthProvider for CompositeAuth {
    async fn authenticate(&self, connect: &Connect) -> Result<String, AuthError> {
        // Never allow `dev_*` usernames (controllable / OCPP devices) to
        // authenticate on MQTT via StaticDeviceAuth (1st-gen .be static file);
        // `dev_*` MQTT devices must authenticate through PasswordAuth (`token_v1`).
        let is_dev_user = connect.username.as_deref().is_some_and(has_dev_prefix_ci);
        if !is_dev_user {
            // Try static device auth first (1st-gen .be devices)
            if let Ok(id) = self.static_devices.authenticate(connect).await {
                return Ok(id);
            }
        }
        self.password.authenticate(connect).await
    }

    fn check_topic_access(&self, client_id: &str, topic: &str, is_subscribe: bool) -> AclResult {
        if !has_dev_prefix_ci(client_id) && self.static_devices.passwords.contains_key(client_id) {
            return self
                .static_devices
                .check_topic_access(client_id, topic, is_subscribe);
        }
        self.password
            .check_topic_access(client_id, topic, is_subscribe)
    }

    fn resolve_ow_id(&self, client_id: &str) -> String {
        // Check if it's a known static device
        if !has_dev_prefix_ci(client_id) && self.static_devices.passwords.contains_key(client_id) {
            return self.static_devices.resolve_ow_id(client_id);
        }
        self.password.resolve_ow_id(client_id)
    }

    fn resolve_adapter(&self, client_id: &str) -> Option<String> {
        if !has_dev_prefix_ci(client_id) && self.static_devices.passwords.contains_key(client_id) {
            return None;
        }
        self.password.resolve_adapter(client_id)
    }

    fn is_token_v1_device(&self, device_id: &str) -> bool {
        self.password.is_token_v1_device(device_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn sha256_hex(input: &[u8]) -> String {
        let digest = Sha256::digest(input);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn connect_pkt(client_id: &str, username: &str, password: &[u8]) -> Connect {
        Connect {
            clean_session: true,
            keep_alive: 60,
            client_id: client_id.to_string(),
            username: Some(username.to_string()),
            password: Some(password.to_vec()),
            will: None,
        }
    }

    #[tokio::test]
    async fn test_token_v1_auth_and_fail_closed_cases() {
        let auth = CompositeAuth::new("test-salt".into());
        let secret = b"ow_tok_super_secret_value_1234";
        let hash_lower = sha256_hex(secret);
        let hash_upper = hash_lower.to_ascii_uppercase();

        auth.update_registry(vec![
            registry::DeviceEntry::token_v1(
                "dev_plug01",
                hash_lower.clone(),
                Some("shelly_gen2_mqtt".into()),
            ),
            registry::DeviceEntry::token_v1("dev_plug02", hash_upper, None),
            registry::DeviceEntry {
                dongle: "dev_nohash".into(),
                auth: "token_v1".into(),
                token_hash: None,
                adapter: Some("shelly_gen2_mqtt".into()),
                category: None,
                model: None,
            },
            registry::DeviceEntry::token_v1("dev_badhash", "not-a-valid-sha256-hex", None),
            registry::DeviceEntry::token_v1("P1855EA8", hash_lower.clone(), None),
        ]);

        // Valid lowercase hash, even when Shelly uses factory client_id
        let ok = auth
            .authenticate(&connect_pkt(
                "shellyplusplugs-aabbccddeeff",
                "dev_plug01",
                secret,
            ))
            .await;
        assert_eq!(ok.unwrap(), "dev_plug01");
        assert_eq!(auth.resolve_ow_id("dev_plug01"), "dev_plug01");
        assert_eq!(
            auth.resolve_adapter("dev_plug01").as_deref(),
            Some("shelly_gen2_mqtt")
        );

        // Valid uppercase hash, no adapter
        let ok2 = auth
            .authenticate(&connect_pkt("dev_plug02", "dev_plug02", secret))
            .await;
        assert_eq!(ok2.unwrap(), "dev_plug02");
        assert_eq!(auth.resolve_adapter("dev_plug02"), None);

        // Wrong token rejected
        assert!(matches!(
            auth.authenticate(&connect_pkt("dev_plug01", "dev_plug01", b"wrong-token"))
                .await,
            Err(AuthError::InvalidCredentials)
        ));

        // Empty password rejected (even if hash matches sha256(""))
        assert!(matches!(
            auth.authenticate(&connect_pkt("dev_plug01", "dev_plug01", b""))
                .await,
            Err(AuthError::InvalidCredentials)
        ));

        // Missing or malformed token_hash fails closed
        assert!(matches!(
            auth.authenticate(&connect_pkt("dev_nohash", "dev_nohash", secret))
                .await,
            Err(AuthError::InvalidCredentials)
        ));
        assert!(matches!(
            auth.authenticate(&connect_pkt("dev_badhash", "dev_badhash", secret))
                .await,
            Err(AuthError::InvalidCredentials)
        ));

        // Non-dev_ username cannot authenticate with token_v1
        assert!(matches!(
            auth.authenticate(&connect_pkt("P1855EA8", "P1855EA8", secret))
                .await,
            Err(AuthError::InvalidCredentials)
        ));

        // Unregistered dev_ client fails closed with UnknownDevice (no P1M5 fallback)
        assert!(matches!(
            auth.authenticate(&connect_pkt("dev_unknown", "dev_unknown", secret))
                .await,
            Err(AuthError::UnknownDevice)
        ));
    }

    #[test]
    fn test_dev_acl_via_composite_auth() {
        let auth = CompositeAuth::new("test-salt".into());

        assert!(
            auth.check_topic_access("dev_shelly01", "DEV/shelly01/rpc", true)
                .allowed
        );
        assert!(
            auth.check_topic_access("dev_shelly01", "DEV/shelly01/status/switch:0", false)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("dev_shelly01", "DEV/shelly01extra/rpc", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("dev_shelly01", "DEV/shelly02/status/switch:0", false)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("dev_shelly01", "P1M5/P1855EA8/cmd", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("dev_", "DEV/anything/rpc", true)
                .allowed
        );
    }

    #[test]
    fn test_is_p1_hex6() {
        assert!(is_p1_hex6("P1855EA8"));
        assert!(is_p1_hex6("P1855ea8"));
        assert!(!is_p1_hex6("P1855EA"));
        assert!(!is_p1_hex6("P1855EA89"));
        assert!(!is_p1_hex6("P1ZZZZZZ"));
        assert!(!is_p1_hex6("P1M5_123"));
        assert!(!is_p1_hex6("p1855ea8"));
    }

    #[test]
    fn test_acl_boundary_isolation() {
        let auth = CompositeAuth::new("test-salt".into());

        // P1M5_<serial> segment boundary
        assert!(
            auth.check_topic_access("P1M5_abc", "P1M5/abc/cmd", true)
                .allowed
        );
        assert!(
            auth.check_topic_access("P1M5_abc", "P1M5/abc", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("P1M5_abc", "P1M5/abcdef/cmd", true)
                .allowed
        );

        // P1<HEX6> segment boundary
        assert!(
            auth.check_topic_access("P1855EA8", "P1M5/P1855EA8/cmd", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("P1855EA8", "P1M5/P1855EA8X/cmd", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("P1855EA8", "P1M5/P1FFFFFF/cmd", true)
                .allowed
        );

        // ow_<mac> via PasswordAuth must NOT be shadowed by StaticDeviceAuth
        assert!(
            auth.check_topic_access("ow_3030f9fd9234", "BEPR/3030f9fd9234/cmd", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("ow_3030f9fd9234", "BEPR/3030f9fd9234extra/cmd", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("ow_3030f9fd9234", "BEPR/other/cmd", true)
                .allowed
        );

        // 1st-gen static BEPR device
        assert!(
            auth.check_topic_access("3030F9FD9234", "BEPR/3030f9fd9234/cmd", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("3030F9FD9234", "BEPR/3030f9fd9234extra/cmd", true)
                .allowed
        );

        // Empty prefix suffixes must never match
        assert!(
            !auth
                .check_topic_access("P1M5_", "P1M5/anything/cmd", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("ow_", "BEPR/anything/cmd", true)
                .allowed
        );
    }

    #[test]
    fn test_resolve_ow_id_skips_multibyte_utf8_mac() {
        let auth = PasswordAuth::new("test-salt".into());
        // 12-byte UTF-8 MAC strings where byte index 6 is NOT a char boundary
        let bad_mac = "12345€1234";
        assert_eq!(bad_mac.len(), 12);
        let bad_mac2 = "ab€€1234";
        assert_eq!(bad_mac2.len(), 12);

        auth.update_registry(vec![
            registry::DeviceEntry::salt(format!("P1M5_{bad_mac}")),
            registry::DeviceEntry::salt(format!("P1M5_{bad_mac2}")),
            registry::DeviceEntry::salt("P1M5_d4d4da855ea8"),
        ]);

        assert_eq!(auth.resolve_ow_id("P1855EA8"), "ow_d4d4da855ea8");
        assert_eq!(auth.resolve_ow_id("P1000000"), "p1m5_p1000000");
    }

    #[tokio::test]
    async fn test_composite_auth_with_custom_static_devices_and_env_fail_closed() {
        let static_devices = StaticDeviceAuth::from_json_str(
            r#"{"password": "custom-pw", "devices": ["AA00BB11CC22"]}"#,
        )
        .unwrap();
        let auth = CompositeAuth::with_static_devices("test-salt".into(), static_devices);
        assert!(auth.has_static_device("AA00BB11CC22"));
        assert!(!auth.has_static_device("34B7DA9882EF"));

        let ok = auth
            .authenticate(&connect_pkt("AA00BB11CC22", "AA00BB11CC22", b"custom-pw"))
            .await;
        assert_eq!(ok.unwrap(), "AA00BB11CC22");

        let prev = std::env::var_os("CONDUIT_STATIC_DEVICES_FILE");
        std::env::set_var(
            "CONDUIT_STATIC_DEVICES_FILE",
            "/nonexistent/missing-be-devices.json",
        );
        let res = CompositeAuth::from_env("test-salt".into());
        match prev {
            Some(v) => std::env::set_var("CONDUIT_STATIC_DEVICES_FILE", v),
            None => std::env::remove_var("CONDUIT_STATIC_DEVICES_FILE"),
        }
        assert!(res.is_err());
    }

    fn salt_password(salt: &str, device_id: &str) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(format!("{salt}{device_id}"));
        let hash = hasher.finalize();
        base64::engine::general_purpose::STANDARD
            .encode(&hash[..10])
            .into_bytes()
    }

    #[tokio::test]
    async fn test_dual_salt_primary_legacy_and_counters() {
        let auth = PasswordAuth::with_options("new-salt".into(), Some("old-salt".into()), true);
        auth.update_registry(vec![
            registry::DeviceEntry::salt("P1M5_aabbccddeeff"),
            registry::DeviceEntry::salt("P1M5_112233445566"),
        ]);

        // Primary salt accepted, legacy counters remain 0
        let pw_new = salt_password("new-salt", "P1M5_aabbccddeeff");
        assert_eq!(
            auth.authenticate(&connect_pkt(
                "P1M5_aabbccddeeff",
                "P1M5_aabbccddeeff",
                &pw_new
            ))
            .await
            .unwrap(),
            "P1M5_aabbccddeeff"
        );
        assert_eq!(auth.legacy_salt_auths(), 0);
        assert_eq!(auth.legacy_salt_devices_count(), 0);

        // Legacy salt accepted and counted; repeat auth by same device deduplicates device count
        let pw_old_1 = salt_password("old-salt", "P1M5_aabbccddeeff");
        assert_eq!(
            auth.authenticate(&connect_pkt(
                "P1M5_aabbccddeeff",
                "P1M5_aabbccddeeff",
                &pw_old_1
            ))
            .await
            .unwrap(),
            "P1M5_aabbccddeeff"
        );
        assert_eq!(auth.legacy_salt_auths(), 1);
        assert_eq!(auth.legacy_salt_devices_count(), 1);

        assert_eq!(
            auth.authenticate(&connect_pkt(
                "P1M5_aabbccddeeff",
                "P1M5_aabbccddeeff",
                &pw_old_1
            ))
            .await
            .unwrap(),
            "P1M5_aabbccddeeff"
        );
        assert_eq!(auth.legacy_salt_auths(), 2);
        assert_eq!(auth.legacy_salt_devices_count(), 1);

        // Second distinct device authenticating with legacy salt increments distinct device count
        let pw_old_2 = salt_password("old-salt", "P1M5_112233445566");
        assert_eq!(
            auth.authenticate(&connect_pkt(
                "P1M5_112233445566",
                "P1M5_112233445566",
                &pw_old_2
            ))
            .await
            .unwrap(),
            "P1M5_112233445566"
        );
        assert_eq!(auth.legacy_salt_auths(), 3);
        assert_eq!(auth.legacy_salt_devices_count(), 2);

        // Wrong password rejected even when legacy salt is configured
        assert!(matches!(
            auth.authenticate(&connect_pkt(
                "P1M5_aabbccddeeff",
                "P1M5_aabbccddeeff",
                b"wrong-password"
            ))
            .await,
            Err(AuthError::InvalidCredentials)
        ));
        assert_eq!(auth.legacy_salt_auths(), 3);
    }

    #[tokio::test]
    async fn test_legacy_salt_unset_rejects_old_salt() {
        let auth = PasswordAuth::with_options("new-salt".into(), None, true);
        auth.update_registry(vec![registry::DeviceEntry::salt("P1M5_aabbccddeeff")]);

        let pw_old = salt_password("old-salt", "P1M5_aabbccddeeff");
        assert!(matches!(
            auth.authenticate(&connect_pkt(
                "P1M5_aabbccddeeff",
                "P1M5_aabbccddeeff",
                &pw_old
            ))
            .await,
            Err(AuthError::InvalidCredentials)
        ));

        let pw_new = salt_password("new-salt", "P1M5_aabbccddeeff");
        assert_eq!(
            auth.authenticate(&connect_pkt(
                "P1M5_aabbccddeeff",
                "P1M5_aabbccddeeff",
                &pw_new
            ))
            .await
            .unwrap(),
            "P1M5_aabbccddeeff"
        );
    }

    #[tokio::test]
    async fn test_unregistered_p1_fallback_toggle() {
        let pw_primary = salt_password("new-salt", "P1AABBCC");
        let pw_legacy = salt_password("old-salt", "P1DDEEFF");

        // Fallback enabled -> unregistered P1XXXXXX accepted and counted (both primary and legacy)
        let auth_open =
            PasswordAuth::with_options("new-salt".into(), Some("old-salt".into()), true);
        assert!(auth_open.allow_unregistered_fallback());
        assert_eq!(
            auth_open
                .authenticate(&connect_pkt("P1AABBCC", "P1AABBCC", &pw_primary))
                .await
                .unwrap(),
            "P1AABBCC"
        );
        assert_eq!(auth_open.unregistered_fallback_auths(), 1);
        assert_eq!(auth_open.legacy_salt_auths(), 0);

        assert_eq!(
            auth_open
                .authenticate(&connect_pkt("P1DDEEFF", "P1DDEEFF", &pw_legacy))
                .await
                .unwrap(),
            "P1DDEEFF"
        );
        assert_eq!(auth_open.unregistered_fallback_auths(), 2);
        assert_eq!(auth_open.legacy_salt_auths(), 1);
        assert_eq!(auth_open.legacy_salt_devices_count(), 1);

        // Fallback disabled -> unregistered P1XXXXXX rejected with UnknownDevice
        let auth_strict =
            PasswordAuth::with_options("new-salt".into(), Some("old-salt".into()), false);
        assert!(!auth_strict.allow_unregistered_fallback());
        assert!(matches!(
            auth_strict
                .authenticate(&connect_pkt("P1AABBCC", "P1AABBCC", &pw_primary))
                .await,
            Err(AuthError::UnknownDevice)
        ));
        assert!(matches!(
            auth_strict
                .authenticate(&connect_pkt("P1DDEEFF", "P1DDEEFF", &pw_legacy))
                .await,
            Err(AuthError::UnknownDevice)
        ));
        assert_eq!(auth_strict.unregistered_fallback_auths(), 0);
        assert_eq!(auth_strict.legacy_salt_auths(), 0);
    }

    #[test]
    fn test_p1m5_lan_acl_hardening_and_token_v1_lookup() {
        let auth = CompositeAuth::new("test-salt".into());
        auth.update_registry(vec![
            registry::DeviceEntry::salt("P1855EA8"),
            registry::DeviceEntry::token_v1("dev_plug01", "a".repeat(64), None),
        ]);

        assert!(auth.is_token_v1_device("dev_plug01"));
        assert!(!auth.is_token_v1_device("P1855EA8"));
        assert!(!auth.is_token_v1_device("dev_sma_3001234567"));

        // Own P1M5 LAN topics allowed on PUBLISH & SUBSCRIBE
        for topic in [
            "P1M5/P1855EA8/lan/sma_3001234567/telemetry",
            "P1M5/P1855EA8/lan/data/telemetry",
            "P1M5/P1855EA8/lan/discovered",
            "P1M5/P1855EA8/lan/config",
        ] {
            assert!(auth.check_topic_access("P1855EA8", topic, false).allowed);
            assert!(auth.check_topic_access("P1855EA8", topic, true).allowed);
        }
        assert!(
            auth.check_topic_access(
                "P1M5_d4d4da855ea8",
                "P1M5/d4d4da855ea8/lan/discovered",
                false
            )
            .allowed
        );

        // Cross-gateway & prefix collisions denied
        for topic in [
            "P1M5/P1FFFFFF/lan/sma_01/telemetry",
            "P1M5/P1855EA8X/lan/discovered",
            "DEV/plug01/status/switch:0",
            "BEPR/d4d4da855ea8/data",
        ] {
            assert!(!auth.check_topic_access("P1855EA8", topic, false).allowed);
            assert!(!auth.check_topic_access("P1855EA8", topic, true).allowed);
        }

        // Wildcards allowed on SUBSCRIBE within own namespace, DENIED on PUBLISH
        assert!(
            auth.check_topic_access("P1855EA8", "P1M5/P1855EA8/#", true)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("P1855EA8", "P1M5/P1855EA8/#", false)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("P1855EA8", "P1M5/P1855EA8/lan/+/telemetry", false)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("P1M5_d4d4da855ea8", "P1M5/d4d4da855ea8/lan/#", false)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("ow_3030f9fd9234", "BEPR/3030f9fd9234/+", false)
                .allowed
        );

        // Traversal & control characters denied on both PUBLISH & SUBSCRIBE
        for bad in [
            "P1M5/P1855EA8/lan/../other/telemetry",
            "P1M5/P1855EA8/lan/discovered\n",
            "P1M5/P1855EA8/lan/discovered\0",
            "P1M5/P1855EA8/lan/discovered\x7F",
            "P1M5/P1855EA8/lan/discovered\r",
        ] {
            assert!(!auth.check_topic_access("P1855EA8", bad, false).allowed);
            assert!(!auth.check_topic_access("P1855EA8", bad, true).allowed);
        }
        assert!(
            !auth
                .check_topic_access("3030F9FD9234", "BEPR/3030f9fd9234/../other", false)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("3030F9FD9234", "BEPR/3030f9fd9234/+", false)
                .allowed
        );
    }

    #[tokio::test]
    async fn test_mqtt_password_auth_rejects_ocpp_registry_entries() {
        let auth = CompositeAuth::new("test-salt".into());
        let key40 = "0123456789abcdef0123456789abcdef01234567";
        let key_hash = sha256_hex(key40.as_bytes());

        auth.update_registry(vec![
            registry::DeviceEntry::ocpp_auth_key_v1(
                "dev_AUTEL01",
                key_hash.clone(),
                Some(crate::ocpp::ADAPTER_ID.to_string()),
            ),
            registry::DeviceEntry::ocpp_auth_key_v1("dev_OCPP_NO_ADAPTER", key_hash.clone(), None),
            // Even a legacy token_v1 entry carrying the OCPP adapter must be blocked on MQTT.
            registry::DeviceEntry::token_v1(
                "dev_AUTEL_TOK",
                key_hash.clone(),
                Some(crate::ocpp::ADAPTER_ID.to_string()),
            ),
        ]);

        for dev in ["dev_AUTEL01", "dev_OCPP_NO_ADAPTER", "dev_AUTEL_TOK"] {
            let res = auth
                .authenticate(&connect_pkt(dev, dev, key40.as_bytes()))
                .await;
            assert!(
                matches!(res, Err(AuthError::InvalidCredentials)),
                "expected MQTT auth rejection for OCPP device {dev}, got {res:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_mqtt_composite_auth_blocks_dev_entries_in_static_devices() {
        let key40 = "0123456789abcdef0123456789abcdef01234567";
        let key_hash = sha256_hex(key40.as_bytes());
        let static_devices = StaticDeviceAuth::from_json_str(&format!(
            r#"{{
                "password": "be-password",
                "devices": ["AA00BB11CC22"],
                "extra_users": {{
                    "dev_AUTEL_STATIC": "{key40}",
                    "DEV_AUTEL_UPPER": "{key40}",
                    "dev_AUTEL_BOTH": "{key40}"
                }}
            }}"#
        ))
        .unwrap();

        // Direct StaticDeviceAuth rejects `dev_*` / `DEV_*` entries.
        for dev in ["dev_AUTEL_STATIC", "DEV_AUTEL_UPPER"] {
            assert!(matches!(
                static_devices
                    .authenticate(&connect_pkt(dev, dev, key40.as_bytes()))
                    .await,
                Err(AuthError::InvalidCredentials)
            ));
        }

        let auth = CompositeAuth::with_static_devices("test-salt".into(), static_devices);
        auth.update_registry(vec![
            registry::DeviceEntry::ocpp_auth_key_v1(
                "dev_AUTEL_BOTH",
                key_hash,
                Some(crate::ocpp::ADAPTER_ID.to_string()),
            ),
            registry::DeviceEntry::token_v1(
                "dev_SHELLY_OK",
                sha256_hex(b"shelly-secret"),
                Some("shelly_gen2_mqtt".to_string()),
            ),
        ]);

        // OCPP static `extra_users` entries (whether registry-backed or static-only)
        // must NEVER authenticate on MQTT via CompositeAuth.
        assert!(auth
            .authenticate(&connect_pkt(
                "dev_AUTEL_STATIC",
                "dev_AUTEL_STATIC",
                key40.as_bytes()
            ))
            .await
            .is_err());
        assert!(auth
            .authenticate(&connect_pkt(
                "DEV_AUTEL_UPPER",
                "DEV_AUTEL_UPPER",
                key40.as_bytes()
            ))
            .await
            .is_err());
        assert!(matches!(
            auth.authenticate(&connect_pkt(
                "dev_AUTEL_BOTH",
                "dev_AUTEL_BOTH",
                key40.as_bytes()
            ))
            .await,
            Err(AuthError::InvalidCredentials)
        ));

        // Normal 1st-gen static device and token_v1 Shelly device still work.
        assert_eq!(
            auth.authenticate(&connect_pkt("AA00BB11CC22", "AA00BB11CC22", b"be-password"))
                .await
                .unwrap(),
            "AA00BB11CC22"
        );
        assert_eq!(
            auth.authenticate(&connect_pkt(
                "dev_SHELLY_OK",
                "dev_SHELLY_OK",
                b"shelly-secret"
            ))
            .await
            .unwrap(),
            "dev_SHELLY_OK"
        );
        assert!(!auth.has_static_device("dev_AUTEL_STATIC"));
        assert!(auth.has_static_device("AA00BB11CC22"));
    }
}
