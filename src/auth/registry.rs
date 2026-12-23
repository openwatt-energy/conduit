use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceEntry {
    #[serde(alias = "device_id")]
    pub dongle: String,
    pub auth: String,
    /// SHA-256 hex digest for `auth == "token_v1"` or `auth == "ocpp_auth_key_v1"` devices.
    /// Never serialized out of Conduit (e.g. `/admin/clients`) and redacted in `Debug`.
    #[serde(default, skip_serializing)]
    pub token_hash: Option<String>,
    /// Optional protocol adapter identifier (e.g. `"shelly_gen2_mqtt"`, `"autel_maxicharger_ocpp16j"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<String>,
    /// Optional device category hint (e.g. `"p1_dongle"`, `"relay"`, `"smart_plug"`, `"ev_charger"`).
    #[serde(
        default,
        alias = "asset_type",
        alias = "device_type",
        skip_serializing_if = "Option::is_none"
    )]
    pub category: Option<String>,
    /// Optional device model hint (e.g. `"Shelly Plug Gen3"`, `"CloudFree Plug"`).
    #[serde(
        default,
        alias = "device_model",
        skip_serializing_if = "Option::is_none"
    )]
    pub model: Option<String>,
}

impl fmt::Debug for DeviceEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceEntry")
            .field("dongle", &self.dongle)
            .field("auth", &self.auth)
            .field(
                "token_hash",
                &self.token_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .field("adapter", &self.adapter)
            .field("category", &self.category)
            .field("model", &self.model)
            .finish()
    }
}

impl DeviceEntry {
    /// Construct a standard P1M5/SmartStuff salt-authenticated registry entry.
    pub fn salt(dongle: impl Into<String>) -> Self {
        Self {
            dongle: dongle.into(),
            auth: "openwatt_salt_v1".to_string(),
            token_hash: None,
            adapter: None,
            category: None,
            model: None,
        }
    }

    /// Construct a `token_v1` controllable-device registry entry.
    pub fn token_v1(
        device_id: impl Into<String>,
        token_hash: impl Into<String>,
        adapter: Option<String>,
    ) -> Self {
        Self {
            dongle: device_id.into(),
            auth: "token_v1".to_string(),
            token_hash: Some(token_hash.into()),
            adapter,
            category: None,
            model: None,
        }
    }

    /// Construct an `ocpp_auth_key_v1` OCPP 1.6-J charge point registry entry.
    ///
    /// `token_hash` is the 64-char lowercase SHA-256 hex digest of the
    /// lowercased 40-hex OCPP 1.6-J authorization key.
    pub fn ocpp_auth_key_v1(
        device_id: impl Into<String>,
        token_hash: impl Into<String>,
        adapter: Option<String>,
    ) -> Self {
        Self {
            dongle: device_id.into(),
            auth: crate::ocpp::OCPP_AUTH_KEY_V1.to_string(),
            token_hash: Some(token_hash.into()),
            adapter,
            category: None,
            model: None,
        }
    }

    /// Attach optional category/model classification hints to this registry entry.
    pub fn with_metadata(mut self, category: Option<String>, model: Option<String>) -> Self {
        self.category = category;
        self.model = model;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryResponse {
    pub devices: Vec<DeviceEntry>,
}

/// Parse device registry JSON returned by `GET /api/devices/authorized`.
/// Supports either a top-level JSON array or `{"devices": [...]}`.
pub fn parse_registry_json(json: &serde_json::Value) -> Result<Vec<DeviceEntry>, &'static str> {
    let arr = match json {
        serde_json::Value::Array(a) => a,
        _ => json
            .get("devices")
            .and_then(|v| v.as_array())
            .ok_or("expected JSON array or {devices: [...]}")?,
    };

    let entries = arr
        .iter()
        .filter_map(|v| {
            let dongle = v
                .get("dongle")
                .or_else(|| v.get("device_id"))
                .and_then(|s| s.as_str())?
                .to_string();
            let auth = v.get("auth")?.as_str()?.to_string();
            let token_hash = v
                .get("token_hash")
                .and_then(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let adapter = v
                .get("adapter")
                .and_then(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let category = v
                .get("category")
                .or_else(|| v.get("asset_type"))
                .or_else(|| v.get("device_type"))
                .and_then(|s| s.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let model = v
                .get("model")
                .or_else(|| v.get("device_model"))
                .and_then(|s| s.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Some(DeviceEntry {
                dongle,
                auth,
                token_hash,
                adapter,
                category,
                model,
            })
        })
        .collect();

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_registry_json_mixed_devices() {
        let json = serde_json::json!({
            "devices": [
                {
                    "dongle": "P1855EA8",
                    "auth": "openwatt_salt_v1"
                },
                {
                    "dongle": "dev_plug01",
                    "auth": "token_v1",
                    "token_hash": "a".repeat(64),
                    "adapter": "shelly_gen2_mqtt"
                },
                {
                    "device_id": "dev_gen01",
                    "auth": "token_v1",
                    "token_hash": "b".repeat(64)
                }
            ]
        });

        let entries = parse_registry_json(&json).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].dongle, "P1855EA8");
        assert_eq!(entries[0].token_hash, None);
        assert_eq!(entries[0].adapter, None);

        assert_eq!(entries[1].dongle, "dev_plug01");
        assert_eq!(entries[1].auth, "token_v1");
        assert_eq!(entries[1].token_hash, Some("a".repeat(64)));
        assert_eq!(entries[1].adapter.as_deref(), Some("shelly_gen2_mqtt"));

        assert_eq!(entries[2].dongle, "dev_gen01");
        assert_eq!(entries[2].adapter, None);
    }

    #[test]
    fn test_token_hash_not_serialized_and_redacted_in_debug() {
        let secret_hash = "deadbeef".repeat(8);
        let entry = DeviceEntry::token_v1(
            "dev_plug01",
            secret_hash.clone(),
            Some("shelly_gen2_mqtt".into()),
        );

        let serialized = serde_json::to_string(&entry).unwrap();
        assert!(!serialized.contains(&secret_hash));
        assert!(!serialized.contains("token_hash"));
        assert!(serialized.contains("shelly_gen2_mqtt"));

        let dbg = format!("{entry:?}");
        assert!(!dbg.contains(&secret_hash));
        assert!(dbg.contains("[REDACTED]"));

        let ocpp_entry = DeviceEntry::ocpp_auth_key_v1(
            "dev_SN123",
            secret_hash.clone(),
            Some("autel_maxicharger_ocpp16j".into()),
        );
        let ocpp_serialized = serde_json::to_string(&ocpp_entry).unwrap();
        assert!(!ocpp_serialized.contains(&secret_hash));
        assert!(!ocpp_serialized.contains("token_hash"));
        assert!(ocpp_serialized.contains("ocpp_auth_key_v1"));
        assert!(ocpp_serialized.contains("autel_maxicharger_ocpp16j"));
        assert!(!ocpp_serialized.contains("category"));
        assert!(!ocpp_serialized.contains("model"));
    }

    #[test]
    fn test_parse_registry_json_optional_category_and_model_aliases() {
        let json = serde_json::json!({
            "devices": [
                {
                    "dongle": "dev_plug1",
                    "auth": "token_v1",
                    "token_hash": "a".repeat(64),
                    "adapter": "shelly_gen2_mqtt",
                    "category": "smart_plug",
                    "model": "Shelly Plug Gen3"
                },
                {
                    "device_id": "dev_plug2",
                    "auth": "token_v1",
                    "token_hash": "b".repeat(64),
                    "asset_type": "smart_plug",
                    "device_model": "CloudFree Plug"
                },
                {
                    "dongle": "dev_relay1",
                    "auth": "token_v1",
                    "token_hash": "c".repeat(64),
                    "device_type": "relay",
                    "model": "   "
                },
                {
                    "dongle": "P1855EA8",
                    "auth": "openwatt_salt_v1"
                }
            ]
        });

        let entries = parse_registry_json(&json).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].category.as_deref(), Some("smart_plug"));
        assert_eq!(entries[0].model.as_deref(), Some("Shelly Plug Gen3"));

        assert_eq!(entries[1].category.as_deref(), Some("smart_plug"));
        assert_eq!(entries[1].model.as_deref(), Some("CloudFree Plug"));

        assert_eq!(entries[2].category.as_deref(), Some("relay"));
        assert_eq!(entries[2].model, None);

        assert_eq!(entries[3].category, None);
        assert_eq!(entries[3].model, None);

        // Serde deserialization supports the same aliases and optional defaults.
        let de_direct: DeviceEntry = serde_json::from_value(serde_json::json!({
            "device_id": "dev_serde",
            "auth": "token_v1",
            "asset_type": "smart_plug",
            "device_model": "Shelly Plus Plug"
        }))
        .unwrap();
        assert_eq!(de_direct.dongle, "dev_serde");
        assert_eq!(de_direct.category.as_deref(), Some("smart_plug"));
        assert_eq!(de_direct.model.as_deref(), Some("Shelly Plus Plug"));

        let de_minimal: DeviceEntry = serde_json::from_value(serde_json::json!({
            "dongle": "P1000001",
            "auth": "openwatt_salt_v1"
        }))
        .unwrap();
        assert_eq!(de_minimal.category, None);
        assert_eq!(de_minimal.model, None);
    }
}
