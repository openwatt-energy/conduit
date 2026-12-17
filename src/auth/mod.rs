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

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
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
    registry: std::sync::RwLock<Vec<registry::DeviceEntry>>,
}

impl PasswordAuth {
    pub fn new(salt: String) -> Self {
        Self {
            salt,
            registry: std::sync::RwLock::new(Vec::new()),
        }
    }

    pub fn update_registry(&self, entries: Vec<registry::DeviceEntry>) {
        *self.registry.write().unwrap() = entries;
    }

    pub fn registry(&self) -> Vec<registry::DeviceEntry> {
        self.registry.read().unwrap().clone()
    }

    fn verify_password(&self, device_id: &str, password: &[u8]) -> bool {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(format!("{}{}", self.salt, device_id));
        let hash = hasher.finalize();
        let expected = base64::engine::general_purpose::STANDARD.encode(&hash[..10]);
        constant_time_eq(expected.as_bytes(), password)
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
            Some(entry) if entry.auth == "openwatt_salt_v1" => {
                if self.verify_password(username, password) {
                    return Ok(username.clone());
                }
                return Err(AuthError::InvalidCredentials);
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
                // Fallback: device not in registry — verify password anyway.
                // Genuine P1M5 dongles share the same SALT_STRING, so they
                // produce a valid hash even without a registry entry.
                if is_p1_hex6(username) && self.verify_password(username, password) {
                    warn!("unregistered device accepted via fallback: {username}");
                    return Ok(username.clone());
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
}

fn topic_owned_by_client(client_id: &str, topic: &str, is_subscribe: bool) -> bool {
    if crate::devices::is_device_client(client_id) {
        return crate::devices::topic_allowed_for_device(client_id, topic, is_subscribe);
    }

    if let Some(serial) = client_id.strip_prefix("P1M5_") {
        if !serial.is_empty() && topic_matches_prefix(topic, &format!("P1M5/{serial}")) {
            return true;
        }
    }

    // v1.0.47+ firmware format: P1<HEX6> (e.g., P1855EA8)
    // Publishes to P1M5/<device_id>/data/readings and subscribes to P1M5/<device_id>/cmd.
    if is_p1_hex6(client_id) && topic_matches_prefix(topic, &format!("P1M5/{client_id}")) {
        return true;
    }

    if let Some(mac) = client_id.strip_prefix("ow_") {
        if !mac.is_empty() && topic_matches_prefix(topic, &format!("BEPR/{mac}")) {
            return true;
        }
    }

    client_id == "control"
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
        Self {
            password: PasswordAuth::new(salt),
            static_devices,
        }
    }

    pub fn from_env(salt: String) -> Result<Self, String> {
        let static_devices = StaticDeviceAuth::from_env_or_embedded()?;
        Ok(Self::with_static_devices(salt, static_devices))
    }

    pub fn update_registry(&self, entries: Vec<registry::DeviceEntry>) {
        self.password.update_registry(entries);
    }

    pub fn registry(&self) -> Vec<registry::DeviceEntry> {
        self.password.registry()
    }

    pub fn has_static_device(&self, client_id: &str) -> bool {
        self.static_devices.passwords.contains_key(client_id)
    }
}

#[async_trait]
impl AuthProvider for CompositeAuth {
    async fn authenticate(&self, connect: &Connect) -> Result<String, AuthError> {
        // Try static device auth first (1st-gen .be devices)
        if let Ok(id) = self.static_devices.authenticate(connect).await {
            return Ok(id);
        }
        self.password.authenticate(connect).await
    }

    fn check_topic_access(&self, client_id: &str, topic: &str, is_subscribe: bool) -> AclResult {
        if self.static_devices.passwords.contains_key(client_id) {
            return self
                .static_devices
                .check_topic_access(client_id, topic, is_subscribe);
        }
        self.password
            .check_topic_access(client_id, topic, is_subscribe)
    }

    fn resolve_ow_id(&self, client_id: &str) -> String {
        // Check if it's a known static device
        if self.static_devices.passwords.contains_key(client_id) {
            return self.static_devices.resolve_ow_id(client_id);
        }
        self.password.resolve_ow_id(client_id)
    }

    fn resolve_adapter(&self, client_id: &str) -> Option<String> {
        if self.static_devices.passwords.contains_key(client_id) {
            return None;
        }
        self.password.resolve_adapter(client_id)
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
}
