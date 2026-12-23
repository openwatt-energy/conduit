use crate::auth::{constant_time_eq, AclResult, AuthError, AuthProvider};
use crate::mqtt::protocol::Connect;
use async_trait::async_trait;
use std::collections::HashMap;

static BE_DEVICES_JSON: &str = include_str!("../../configs/be-devices.json");

const STATIC_DEVICES_FILE_ENV: &str = "CONDUIT_STATIC_DEVICES_FILE";

#[derive(Debug, Clone)]
pub struct StaticDeviceAuth {
    pub passwords: HashMap<String, String>,
}

impl StaticDeviceAuth {
    pub fn from_json_str(content: &str) -> Result<Self, String> {
        let raw: serde_json::Value = serde_json::from_str(content)
            .map_err(|e| format!("failed to parse static devices JSON: {e}"))?;
        let obj = raw
            .as_object()
            .ok_or_else(|| "static devices JSON root must be an object".to_string())?;

        let mut passwords = HashMap::new();

        let default_pw = match obj.get("password") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| "static devices JSON 'password' must be a string".to_string())?,
            ),
        };

        if let Some(devices_val) = obj.get("devices") {
            let devices = devices_val
                .as_array()
                .ok_or_else(|| "static devices JSON 'devices' must be an array".to_string())?;
            if !devices.is_empty() {
                let pw = default_pw.filter(|p| !p.is_empty()).ok_or_else(|| {
                    "static devices JSON has 'devices' entries but missing or empty 'password'"
                        .to_string()
                })?;
                for d in devices {
                    let mac = d.as_str().ok_or_else(|| {
                        "static devices JSON 'devices' entries must be strings".to_string()
                    })?;
                    passwords.insert(mac.to_string(), pw.to_string());
                }
            }
        }

        if let Some(extra_val) = obj.get("extra_users") {
            let extra = extra_val
                .as_object()
                .ok_or_else(|| "static devices JSON 'extra_users' must be an object".to_string())?;
            for (user, pw) in extra {
                let p = pw.as_str().ok_or_else(|| {
                    "static devices JSON 'extra_users' values must be strings".to_string()
                })?;
                passwords.insert(user.clone(), p.to_string());
            }
        }

        Ok(StaticDeviceAuth { passwords })
    }

    pub fn from_file(path: &str) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read static devices file '{path}': {e}"))?;
        let auth = Self::from_json_str(&content)
            .map_err(|e| format!("invalid static devices file '{path}': {e}"))?;
        tracing::info!(
            "loaded {} static device credentials from file",
            auth.passwords.len()
        );
        Ok(auth)
    }

    pub fn from_embedded() -> Self {
        Self::from_json_str(BE_DEVICES_JSON).expect("failed to parse be-devices.json")
    }

    pub fn from_env_or_embedded() -> Result<Self, String> {
        match std::env::var(STATIC_DEVICES_FILE_ENV) {
            Ok(raw) => {
                let path = raw.trim();
                if path.is_empty() {
                    let auth = Self::from_embedded();
                    tracing::info!(
                        "loaded {} static device credentials (embedded)",
                        auth.passwords.len()
                    );
                    Ok(auth)
                } else {
                    Self::from_file(path)
                }
            }
            Err(std::env::VarError::NotPresent) => {
                let auth = Self::from_embedded();
                tracing::info!(
                    "loaded {} static device credentials (embedded)",
                    auth.passwords.len()
                );
                Ok(auth)
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(format!("{STATIC_DEVICES_FILE_ENV} is not valid UTF-8"))
            }
        }
    }
}

#[async_trait]
impl AuthProvider for StaticDeviceAuth {
    async fn authenticate(&self, connect: &Connect) -> Result<String, AuthError> {
        let username = connect.username.clone().unwrap_or_default();

        // `dev_*` entries in `extra_users` are reserved for OCPP / controllable
        // devices and must never authenticate on the MQTT lane via StaticDeviceAuth.
        if username
            .as_bytes()
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"dev_"))
        {
            return Err(AuthError::InvalidCredentials);
        }

        if let Some(expected_pw) = self.passwords.get(&username) {
            if let Some(provided_pw) = connect.password.as_deref() {
                if constant_time_eq(provided_pw, expected_pw.as_bytes()) {
                    return Ok(username);
                }
            }
        }

        Err(AuthError::UnknownDevice)
    }

    fn check_topic_access(&self, client_id: &str, topic: &str, is_subscribe: bool) -> AclResult {
        if crate::auth::topic_has_disallowed_chars_or_traversal(topic, is_subscribe) {
            return AclResult { allowed: false };
        }
        let mac_lower = client_id.to_lowercase();
        if mac_lower.is_empty() {
            return AclResult { allowed: false };
        }
        let topic_clean = topic.trim_start_matches('/').to_lowercase();
        let allowed = crate::auth::topic_matches_prefix(&topic_clean, &format!("bepr/{mac_lower}"));
        AclResult { allowed }
    }

    fn resolve_ow_id(&self, client_id: &str) -> String {
        // Use mac without colons, lowercased, with ow_ prefix
        format!("ow_{}", client_id.to_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_loads_devices() {
        let auth = StaticDeviceAuth::from_embedded();
        assert!(auth.passwords.contains_key("34B7DA9882EF"));
        assert!(auth.passwords.contains_key("3030F9FD9234"));
        assert_eq!(auth.passwords.get("34B7DA9882EF").unwrap(), "0p3nW404tt");
        assert_eq!(auth.passwords.get("BEPR_SD001").unwrap(), "jabra");
    }

    #[tokio::test]
    async fn test_auth_success() {
        let auth = StaticDeviceAuth::from_embedded();
        let connect = Connect {
            clean_session: true,
            keep_alive: 60,
            client_id: "3030F9FD9234".into(),
            username: Some("3030F9FD9234".into()),
            password: Some(b"0p3nW404tt".to_vec()),
            will: None,
        };
        let result = auth.authenticate(&connect).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "3030F9FD9234");
    }

    #[tokio::test]
    async fn test_auth_bad_password() {
        let auth = StaticDeviceAuth::from_embedded();
        let connect = Connect {
            clean_session: true,
            keep_alive: 60,
            client_id: "34B7DA9882EF".into(),
            username: Some("34B7DA9882EF".into()),
            password: Some(b"wrong".to_vec()),
            will: None,
        };
        assert!(auth.authenticate(&connect).await.is_err());
    }

    #[tokio::test]
    async fn test_auth_unknown() {
        let auth = StaticDeviceAuth::from_embedded();
        let connect = Connect {
            clean_session: true,
            keep_alive: 60,
            client_id: "UNKNOWN".into(),
            username: Some("UNKNOWN".into()),
            password: Some(b"x".to_vec()),
            will: None,
        };
        assert!(auth.authenticate(&connect).await.is_err());
    }

    #[test]
    fn test_acl_bepr_topic() {
        let auth = StaticDeviceAuth::from_embedded();
        assert!(
            auth.check_topic_access("3030F9FD9234", "BEPR/3030f9fd9234/data", false)
                .allowed
        );
        assert!(
            !auth
                .check_topic_access("3030F9FD9234", "BEPR/other/data", false)
                .allowed
        );
        // Leading slash
        assert!(
            auth.check_topic_access("3030F9FD9234", "/BEPR/3030f9fd9234/LWT", false)
                .allowed
        );
        // Exact segment boundary
        assert!(
            !auth
                .check_topic_access("3030F9FD9234", "BEPR/3030f9fd9234extra/cmd", true)
                .allowed
        );
    }

    #[test]
    fn test_ow_id() {
        let auth = StaticDeviceAuth::from_embedded();
        assert_eq!(auth.resolve_ow_id("3030F9FD9234"), "ow_3030f9fd9234");
        assert_eq!(auth.resolve_ow_id("34B7DA9882EF"), "ow_34b7da9882ef");
    }

    struct TempFileGuard(std::path::PathBuf);

    impl TempFileGuard {
        fn new(name: &str, content: &str) -> Self {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "conduit-static-test-{}-{}-{name}.json",
                std::process::id(),
                unique
            ));
            std::fs::write(&path, content).expect("failed to write temp test file");
            Self(path)
        }

        fn path_str(&self) -> &str {
            self.0.to_str().expect("temp path should be UTF-8")
        }
    }

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn new(key: &'static str) -> Self {
            Self {
                key,
                prev: std::env::var_os(key),
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn test_from_json_str_valid_and_invalid() {
        let json = r#"{
            "password": "test-shared-password",
            "devices": ["AA11BB22CC33", "DD44EE55FF66"],
            "extra_users": {
                "EXTRA_DEV_1": "extra-secret-1",
                "EXTRA_DEV_2": "extra-secret-2"
            }
        }"#;
        let auth = StaticDeviceAuth::from_json_str(json).expect("valid JSON should parse");
        assert_eq!(auth.passwords.len(), 4);
        assert_eq!(
            auth.passwords.get("AA11BB22CC33").map(String::as_str),
            Some("test-shared-password")
        );
        assert_eq!(
            auth.passwords.get("DD44EE55FF66").map(String::as_str),
            Some("test-shared-password")
        );
        assert_eq!(
            auth.passwords.get("EXTRA_DEV_1").map(String::as_str),
            Some("extra-secret-1")
        );
        assert_eq!(
            auth.passwords.get("EXTRA_DEV_2").map(String::as_str),
            Some("extra-secret-2")
        );

        // extra_users only (no devices/password)
        let extra_only = StaticDeviceAuth::from_json_str(r#"{"extra_users": {"ONLY_USER": "pw"}}"#)
            .expect("extra_users-only JSON should parse");
        assert_eq!(extra_only.passwords.len(), 1);
        assert_eq!(
            extra_only.passwords.get("ONLY_USER").map(String::as_str),
            Some("pw")
        );

        // Invalid syntax
        assert!(StaticDeviceAuth::from_json_str("{not json").is_err());
        // Non-object root
        assert!(StaticDeviceAuth::from_json_str("[]").is_err());
        // Non-empty devices without password
        assert!(StaticDeviceAuth::from_json_str(r#"{"devices": ["AA11BB22CC33"]}"#).is_err());
        // Non-empty devices with empty password
        assert!(StaticDeviceAuth::from_json_str(
            r#"{"password": "", "devices": ["AA11BB22CC33"]}"#
        )
        .is_err());
        // Wrong field types
        assert!(StaticDeviceAuth::from_json_str(r#"{"devices": "not-an-array"}"#).is_err());
        assert!(StaticDeviceAuth::from_json_str(r#"{"extra_users": ["not-an-object"]}"#).is_err());
        assert!(
            StaticDeviceAuth::from_json_str(r#"{"password": "ok", "devices": [123]}"#).is_err()
        );
        assert!(StaticDeviceAuth::from_json_str(r#"{"extra_users": {"U": 42}}"#).is_err());
    }

    #[tokio::test]
    async fn test_from_file_valid_missing_and_invalid() {
        let valid_file = TempFileGuard::new(
            "valid",
            r#"{
                "password": "file-password",
                "devices": ["112233445566"],
                "extra_users": {"LEGACY_UNIT": "unit-pass"}
            }"#,
        );
        let auth = StaticDeviceAuth::from_file(valid_file.path_str())
            .expect("valid static devices file should load");
        assert_eq!(auth.passwords.len(), 2);

        // Valid device auth
        let ok_dev = auth
            .authenticate(&Connect {
                clean_session: true,
                keep_alive: 60,
                client_id: "112233445566".into(),
                username: Some("112233445566".into()),
                password: Some(b"file-password".to_vec()),
                will: None,
            })
            .await;
        assert_eq!(ok_dev.unwrap(), "112233445566");

        // Wrong password rejected
        let bad_dev = auth
            .authenticate(&Connect {
                clean_session: true,
                keep_alive: 60,
                client_id: "112233445566".into(),
                username: Some("112233445566".into()),
                password: Some(b"wrong-password".to_vec()),
                will: None,
            })
            .await;
        assert!(bad_dev.is_err());

        // Missing password rejected
        let none_pw = auth
            .authenticate(&Connect {
                clean_session: true,
                keep_alive: 60,
                client_id: "112233445566".into(),
                username: Some("112233445566".into()),
                password: None,
                will: None,
            })
            .await;
        assert!(none_pw.is_err());

        // Valid extra_users auth
        let ok_extra = auth
            .authenticate(&Connect {
                clean_session: true,
                keep_alive: 60,
                client_id: "LEGACY_UNIT".into(),
                username: Some("LEGACY_UNIT".into()),
                password: Some(b"unit-pass".to_vec()),
                will: None,
            })
            .await;
        assert_eq!(ok_extra.unwrap(), "LEGACY_UNIT");

        // Wrong extra_users password rejected
        let bad_extra = auth
            .authenticate(&Connect {
                clean_session: true,
                keep_alive: 60,
                client_id: "LEGACY_UNIT".into(),
                username: Some("LEGACY_UNIT".into()),
                password: Some(b"file-password".to_vec()),
                will: None,
            })
            .await;
        assert!(bad_extra.is_err());

        // Missing file -> Err
        let missing_path = std::env::temp_dir().join(format!(
            "conduit-does-not-exist-{}.json",
            std::process::id()
        ));
        assert!(StaticDeviceAuth::from_file(missing_path.to_str().unwrap()).is_err());

        // Invalid JSON file -> Err
        let invalid_file = TempFileGuard::new("invalid", "{ broken json");
        assert!(StaticDeviceAuth::from_file(invalid_file.path_str()).is_err());
    }

    #[test]
    fn test_from_env_or_embedded() {
        let _guard = EnvGuard::new(STATIC_DEVICES_FILE_ENV);

        // Unset -> falls back to embedded
        std::env::remove_var(STATIC_DEVICES_FILE_ENV);
        let embedded = StaticDeviceAuth::from_env_or_embedded()
            .expect("unset env should fall back to embedded");
        assert!(embedded.passwords.contains_key("34B7DA9882EF"));
        assert!(embedded.passwords.contains_key("3030F9FD9234"));
        assert!(embedded.passwords.contains_key("BEPR_SD001"));

        // Empty / whitespace -> falls back to embedded
        std::env::set_var(STATIC_DEVICES_FILE_ENV, "   \t\n ");
        let embedded_ws = StaticDeviceAuth::from_env_or_embedded()
            .expect("whitespace-only env should fall back to embedded");
        assert_eq!(embedded_ws.passwords, embedded.passwords);

        // Valid file (with surrounding whitespace in env var) -> loads file only
        let valid_file = TempFileGuard::new(
            "env-valid",
            r#"{"password": "pw", "devices": ["AABBCCDDEEFF"], "extra_users": {"U1": "p1"}}"#,
        );
        std::env::set_var(
            STATIC_DEVICES_FILE_ENV,
            format!("  {}\n", valid_file.path_str()),
        );
        let from_file =
            StaticDeviceAuth::from_env_or_embedded().expect("valid env file should load");
        assert_eq!(from_file.passwords.len(), 2);
        assert!(from_file.passwords.contains_key("AABBCCDDEEFF"));
        assert!(from_file.passwords.contains_key("U1"));
        assert!(!from_file.passwords.contains_key("34B7DA9882EF"));

        // Missing file -> fails closed (Err)
        std::env::set_var(
            STATIC_DEVICES_FILE_ENV,
            "/nonexistent/conduit-static-devices-file.json",
        );
        assert!(StaticDeviceAuth::from_env_or_embedded().is_err());

        // Invalid JSON file -> fails closed (Err)
        let bad_file = TempFileGuard::new("env-invalid", "not valid json");
        std::env::set_var(STATIC_DEVICES_FILE_ENV, bad_file.path_str());
        assert!(StaticDeviceAuth::from_env_or_embedded().is_err());
    }
}
