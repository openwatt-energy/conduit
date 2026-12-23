//! OCPP 1.6-J Central System transport lane (4th ingestion lane).
//!
//! OCPP is an **inbound** protocol: the charger dials out to a Central System we
//! host and holds a single long-lived WebSocket open. It has no MQTT topic, so it
//! is deliberately **not** a [`crate::devices::DeviceAdapter`]. Instead this
//! sibling module shares only the two cross-cutting pieces of the existing
//! pipeline:
//!
//! 1. The `ParsedReading -> device_telemetry` InfluxDB write path
//!    (`mpsc::Sender<ParsedReading>`).
//! 2. The `POST /command/{device_id}` downlink contract (`{capability, args}`).
//!
//! MR1 implemented the read-only telemetry slice. MR2 adds the downlink command
//! dispatcher (`set_amps` -> Absolute `ChargePointMaxProfile`), Autel firmware
//! floor gate, and OCPP 1.6-J Security Profile 2 Basic-Auth 40-hex key
//! verification (`ocpp_auth_key_v1`). MR3 adds `switch` (`RemoteStartTransaction`
//! / `RemoteStopTransaction`), `reset` (`Reset`), Autel `Finishing -> Reset`
//! recovery, and connector/transaction session state tracking.

pub mod autel;
pub mod commands;
pub mod framing;
pub mod handlers;
pub mod listener;
pub mod session;

use crate::auth::CompositeAuth;
use std::fmt;
use std::sync::Arc;

/// Canonical `adapter` tag for every `device_telemetry` point this lane emits.
pub const ADAPTER_ID: &str = "autel_maxicharger_ocpp16j";

/// Canonical `auth` type in backend registry sync (`GET /api/devices/authorized`)
/// for OCPP 1.6-J Security Profile 2 40-hex Authorization Key credentials.
///
/// `token_hash` carries the 64-char lowercase SHA-256 hex digest of the
/// lowercased 40-hex authorization key.
pub const OCPP_AUTH_KEY_V1: &str = "ocpp_auth_key_v1";

/// Canonical `channel` tag. CTO decision OQ-6: single-EVSE chargers may report
/// `connectorId` 0 (station) or 1 (connector) depending on firmware; both are
/// normalized to `0` for the one physical EVSE.
pub const CHANNEL_TAG: &str = "0";

/// OCPP 1.6-J WebSocket subprotocol token offered by the charger and echoed back
/// by the server in the 101 response.
pub const OCPP_SUBPROTOCOL: &str = "ocpp1.6";

/// Maximum length of a charge point identity (`<identity>` URL segment / Basic
/// auth username). Mirrors the driver-manifest `charge_point_identity` pattern.
const MAX_IDENTITY_LEN: usize = 64;

/// Validate a charge point identity: `^[A-Za-z0-9_-]{1,64}$` (ASCII only).
pub fn is_valid_identity(identity: &str) -> bool {
    (1..=MAX_IDENTITY_LEN).contains(&identity.len())
        && identity
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validate an OCPP 1.6-J 20-byte authorization key formatted as 40 ASCII hex chars.
pub fn is_valid_auth_key_hex40(key: &str) -> bool {
    key.len() == 40 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Normalize a 40-char ASCII hex authorization key to lowercase bytes.
pub fn normalize_auth_key_hex40(key: &str) -> Option<[u8; 40]> {
    if !is_valid_auth_key_hex40(key) {
        return None;
    }
    let mut out = [0u8; 40];
    for (dst, src) in out.iter_mut().zip(key.bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    Some(out)
}

/// Map an OCPP charge point identity to the canonical `ow_id` (CTO OQ-3).
///
/// `dev_<identity>` is preserved verbatim (no lowercasing): the backend registers
/// the asset under exactly `dev_<identity>` and `/command/{device_id}` resolves
/// against the same string.
pub fn ow_id_from_identity(identity: &str) -> String {
    format!("dev_{identity}")
}

/// Static OCPP charge point identity entry parsed from `CONDUIT_OCPP_IDENTITIES`.
///
/// Supports `<identity>` (keyless dev/test) or `<identity>:<40-hex-key>`
/// (key-enforced). Secret key bytes are redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct StaticOcppIdentity {
    pub identity: String,
    pub auth_key: Option<[u8; 40]>,
}

impl fmt::Debug for StaticOcppIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticOcppIdentity")
            .field("identity", &self.identity)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl StaticOcppIdentity {
    pub fn keyless(identity: impl Into<String>) -> Self {
        Self {
            identity: identity.into(),
            auth_key: None,
        }
    }

    pub fn with_key(identity: impl Into<String>, key: &str) -> Result<Self, String> {
        let identity = identity.into();
        if !is_valid_identity(&identity) {
            return Err(format!("invalid OCPP identity '{identity}'"));
        }
        let normalized = normalize_auth_key_hex40(key).ok_or_else(|| {
            format!(
                "invalid OCPP authorization key for '{identity}': expected 40 ASCII hex characters"
            )
        })?;
        Ok(Self {
            identity,
            auth_key: Some(normalized),
        })
    }

    /// Parse one comma-separated entry from `CONDUIT_OCPP_IDENTITIES`.
    /// Fails closed if a `:` is present and the key is not valid 40-hex or the
    /// identity is invalid (never includes the key material in errors).
    pub fn parse_env_entry(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if let Some((id, key)) = trimmed.split_once(':') {
            let id = id.trim();
            let key = key.trim();
            Self::with_key(id, key)
        } else {
            if !is_valid_identity(trimmed) {
                return Err(format!("invalid OCPP identity '{trimmed}'"));
            }
            Ok(Self::keyless(trimmed))
        }
    }
}

/// Credential requirement resolved for a known OCPP charge point identity.
#[derive(Clone, PartialEq, Eq)]
pub enum OcppAuthRequirement {
    /// Backend registry entry: verify SHA-256 of lowercased 40-hex Basic-Auth password.
    RequiredSha256([u8; 32]),
    /// Static config / static devices file entry: verify lowercased 40-hex key directly.
    RequiredRawHex40([u8; 40]),
    /// Registry or static-file entry exists for this OCPP identity, but its stored
    /// credential is missing or malformed — fail closed (HTTP 401).
    InvalidConfig,
    /// Keyless static dev/test identity (`CONDUIT_OCPP_IDENTITIES=SN123`).
    None,
}

impl fmt::Debug for OcppAuthRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequiredSha256(_) => f.write_str("RequiredSha256([REDACTED])"),
            Self::RequiredRawHex40(_) => f.write_str("RequiredRawHex40([REDACTED])"),
            Self::InvalidConfig => f.write_str("InvalidConfig"),
            Self::None => f.write_str("None"),
        }
    }
}

/// Resolves whether a charge point identity is authorized to connect and what
/// HTTP Basic-Auth credential (if any) must be enforced on WebSocket upgrade.
#[derive(Clone)]
pub struct IdentityRegistry {
    auth: Option<Arc<CompositeAuth>>,
    static_entries: Vec<StaticOcppIdentity>,
}

impl IdentityRegistry {
    /// Construct from an optional `CompositeAuth` and bare static identity strings
    /// (keyless dev/test entries).
    pub fn new(
        auth: Option<Arc<CompositeAuth>>,
        static_identities: impl IntoIterator<Item = String>,
    ) -> Self {
        Self::with_static_entries(
            auth,
            static_identities
                .into_iter()
                .map(StaticOcppIdentity::keyless),
        )
    }

    /// Construct from an optional `CompositeAuth` and parsed [`StaticOcppIdentity`]
    /// entries (supporting both keyless and 40-hex keyed static entries).
    pub fn with_static_entries(
        auth: Option<Arc<CompositeAuth>>,
        entries: impl IntoIterator<Item = StaticOcppIdentity>,
    ) -> Self {
        Self {
            auth,
            static_entries: entries.into_iter().collect(),
        }
    }

    /// Registry-free keyless allowlist (used by tests and pre-backend deployments).
    pub fn from_static(static_identities: impl IntoIterator<Item = String>) -> Self {
        Self::new(None, static_identities)
    }

    /// Registry-free keyed allowlist `(identity, 40-hex-key)` for unit/e2e tests.
    pub fn from_static_with_keys(
        entries: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, String> {
        let mut parsed = Vec::new();
        for (id, key) in entries {
            parsed.push(StaticOcppIdentity::with_key(id, &key)?);
        }
        Ok(Self::with_static_entries(None, parsed))
    }

    /// Resolve whether `identity` is known and what Basic-Auth key check applies.
    ///
    /// Returns `None` if the identity is unknown (caller responds HTTP `404`).
    /// Backend registry entries take precedence over static entries so a
    /// registry-managed device can never be downgraded by a keyless static entry.
    pub fn resolve_auth(&self, identity: &str) -> Option<OcppAuthRequirement> {
        let ow_id = ow_id_from_identity(identity);

        // 1. Backend registry takes precedence (fail closed if token_hash missing/malformed).
        if let Some(auth) = &self.auth {
            let reg_entry = auth.registry().into_iter().find(|e| {
                e.dongle == ow_id
                    && (e.adapter.as_deref() == Some(ADAPTER_ID) || e.auth == OCPP_AUTH_KEY_V1)
            });
            if let Some(entry) = reg_entry {
                if entry.auth == OCPP_AUTH_KEY_V1 || entry.auth == "token_v1" {
                    if let Some(digest) = entry
                        .token_hash
                        .as_deref()
                        .and_then(crate::auth::decode_sha256_hex)
                    {
                        return Some(OcppAuthRequirement::RequiredSha256(digest));
                    }
                }
                return Some(OcppAuthRequirement::InvalidConfig);
            }
        }

        // 2. Static config entries (CONDUIT_OCPP_IDENTITIES) + optional StaticDeviceAuth override.
        if let Some(static_entry) = self
            .static_entries
            .iter()
            .find(|s| s.identity.eq_ignore_ascii_case(identity))
        {
            if let Some(key) = static_entry.auth_key {
                return Some(OcppAuthRequirement::RequiredRawHex40(key));
            }
            if let Some(auth) = &self.auth {
                if let Some(pw) = auth.static_device_password(&ow_id) {
                    return match normalize_auth_key_hex40(pw) {
                        Some(key) => Some(OcppAuthRequirement::RequiredRawHex40(key)),
                        None => Some(OcppAuthRequirement::InvalidConfig),
                    };
                }
            }
            return Some(OcppAuthRequirement::None);
        }

        // 3. StaticDeviceAuth (`CONDUIT_STATIC_DEVICES_FILE` `extra_users`) entry for `dev_<identity>`
        //    carrying a valid 40-hex OCPP authorization key.
        if let Some(auth) = &self.auth {
            if let Some(pw) = auth.static_device_password(&ow_id) {
                if let Some(key) = normalize_auth_key_hex40(pw) {
                    return Some(OcppAuthRequirement::RequiredRawHex40(key));
                }
            }
        }

        None
    }

    pub fn is_authorized(&self, identity: &str) -> bool {
        self.resolve_auth(identity).is_some()
    }
}

/// ADR-011 driver-registry manifest for the first OCPP 1.6-J driver.
///
/// Downstream systems branch on `capabilities[]`, never on the vendor.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DriverManifest {
    pub driver_id: String,
    pub category: String,
    pub transport: String,
    pub capabilities: Vec<String>,
    pub supported_models: Vec<String>,
    pub status: String,
    pub setup_schema: serde_json::Value,
    pub docs_slug: String,
}

/// Build the `autel_maxicharger_ocpp16j` driver manifest (see GitLab #245 §2 & #258).
pub fn autel_maxicharger_ocpp16j_manifest() -> DriverManifest {
    DriverManifest {
        driver_id: ADAPTER_ID.to_string(),
        category: "ev_charger".to_string(),
        transport: "ocpp_central_system".to_string(),
        capabilities: vec![
            "switch".to_string(),
            "power_meter".to_string(),
            "energy_meter".to_string(),
            "set_amps".to_string(),
        ],
        supported_models: vec![
            "MaxiCharger AC Wallbox (7.4 kW)".to_string(),
            "MaxiCharger AC Wallbox (11 kW)".to_string(),
            "MaxiCharger AC Wallbox (22 kW)".to_string(),
        ],
        status: "beta".to_string(),
        setup_schema: serde_json::json!({
            "type": "object",
            "required": ["ocpp_endpoint_url", "charge_point_identity"],
            "properties": {
                "ocpp_endpoint_url": {
                    "type": "string",
                    "format": "uri",
                    "pattern": "^wss://",
                    "description": "OpenWatt OCPP Central System base URL (charger appends its identity)."
                },
                "charge_point_identity": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9_-]{1,64}$",
                    "description": "Issued charge point identity; defaults to the charger serial number."
                },
                "authorization_key": {
                    "type": "string",
                    "pattern": "^[0-9a-fA-F]{40}$",
                    "description": "Optional OCPP 1.6-J 20-byte authorization key as 40 hex chars (Security Profile 2)."
                }
            }
        }),
        docs_slug: "autel-maxicharger-ocpp16j".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::static_devices::StaticDeviceAuth;

    #[test]
    fn test_identity_validation() {
        for valid in [
            "SN1234567890",
            "autel_0123",
            "maxi-charger-7k4",
            "A1b2C3",
            "a".repeat(64).as_str(),
        ] {
            assert!(is_valid_identity(valid), "expected valid identity: {valid}");
        }
        for invalid in [
            "",
            "a/b",
            "a b",
            "a+b",
            "a=b",
            "a,b",
            "a\u{00e9}",
            "a".repeat(65).as_str(),
        ] {
            assert!(
                !is_valid_identity(invalid),
                "expected invalid identity: {invalid:?}"
            );
        }
    }

    #[test]
    fn test_ow_id_from_identity_preserves_case() {
        assert_eq!(ow_id_from_identity("SN1234567890"), "dev_SN1234567890");
        assert_eq!(ow_id_from_identity("autel-01"), "dev_autel-01");
    }

    #[test]
    fn test_auth_key_hex40_validation_and_normalization() {
        let lower = "0123456789abcdef0123456789abcdef01234567";
        let upper = "0123456789ABCDEF0123456789ABCDEF01234567";
        assert!(is_valid_auth_key_hex40(lower));
        assert!(is_valid_auth_key_hex40(upper));
        assert_eq!(
            normalize_auth_key_hex40(upper).unwrap().as_slice(),
            lower.as_bytes()
        );

        for bad in [
            "",
            "0123456789abcdef0123456789abcdef0123456", // 39
            "0123456789abcdef0123456789abcdef012345678", // 41
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", // non-hex
        ] {
            assert!(!is_valid_auth_key_hex40(bad), "expected invalid: {bad}");
            assert!(normalize_auth_key_hex40(bad).is_none());
        }
    }

    #[test]
    fn test_static_ocpp_identity_parsing_and_redacted_debug() {
        let key = "0123456789ABCDEF0123456789ABCDEF01234567";
        let keyed = StaticOcppIdentity::parse_env_entry(&format!("SN123:{key}")).unwrap();
        assert_eq!(keyed.identity, "SN123");
        assert!(keyed.auth_key.is_some());
        let dbg = format!("{keyed:?}");
        assert!(!dbg.contains("0123456789"));
        assert!(dbg.contains("[REDACTED]"));

        let keyless = StaticOcppIdentity::parse_env_entry("SN123").unwrap();
        assert_eq!(keyless.identity, "SN123");
        assert!(keyless.auth_key.is_none());

        // Malformed key fails closed and never leaks key in error message.
        let bad_key = "SUPERSECRET_NOT_HEX_40";
        let err = StaticOcppIdentity::parse_env_entry(&format!("SN123:{bad_key}")).unwrap_err();
        assert!(!err.contains(bad_key));
    }

    #[test]
    fn test_identity_registry_static_registry_and_precedence() {
        let static_only =
            IdentityRegistry::from_static(vec!["SN123".to_string(), "autel-01".to_string()]);
        assert_eq!(
            static_only.resolve_auth("sn123"),
            Some(OcppAuthRequirement::None)
        );
        assert!(static_only.is_authorized("autel-01"));
        assert!(!static_only.is_authorized("unknown"));

        // Registry-backed: dev_<identity> with ocpp_auth_key_v1 takes precedence over keyless static.
        let auth = Arc::new(CompositeAuth::new("test-salt".into()));
        auth.update_registry(vec![
            crate::auth::registry::DeviceEntry::ocpp_auth_key_v1(
                "dev_registered_01",
                "a".repeat(64),
                Some(ADAPTER_ID.to_string()),
            ),
            crate::auth::registry::DeviceEntry {
                dongle: "dev_missing_hash".to_string(),
                auth: OCPP_AUTH_KEY_V1.to_string(),
                token_hash: None,
                adapter: Some(ADAPTER_ID.to_string()),
            },
            crate::auth::registry::DeviceEntry::token_v1(
                "dev_other_01",
                "b".repeat(64),
                Some("shelly_gen2_mqtt".to_string()),
            ),
        ]);
        let registry = IdentityRegistry::new(Some(auth), vec!["registered_01".to_string()]);
        // Registry entry wins over keyless static entry!
        assert!(matches!(
            registry.resolve_auth("registered_01"),
            Some(OcppAuthRequirement::RequiredSha256(_))
        ));
        // Missing token_hash fails closed (InvalidConfig).
        assert_eq!(
            registry.resolve_auth("missing_hash"),
            Some(OcppAuthRequirement::InvalidConfig)
        );
        // Non-OCPP adapter is not authorized on OCPP.
        assert!(!registry.is_authorized("other_01"));
        assert!(!registry.is_authorized("missing"));
    }

    #[test]
    fn test_identity_registry_static_devices_file_integration() {
        let key40 = "0123456789abcdef0123456789abcdef01234567";
        let static_devices = StaticDeviceAuth::from_json_str(&format!(
            r#"{{"extra_users": {{"dev_GOOD": "{key40}", "dev_BAD": "not-40-hex"}}}}"#
        ))
        .unwrap();
        let auth = Arc::new(CompositeAuth::with_static_devices(
            "test-salt".into(),
            static_devices,
        ));
        let registry = IdentityRegistry::new(Some(auth), vec!["BAD".to_string()]);
        assert!(matches!(
            registry.resolve_auth("GOOD"),
            Some(OcppAuthRequirement::RequiredRawHex40(_))
        ));
        // OCPP identity with non-40-hex extra_users entry fails closed.
        assert_eq!(
            registry.resolve_auth("BAD"),
            Some(OcppAuthRequirement::InvalidConfig)
        );
    }

    #[test]
    fn test_driver_manifest_shape_and_json_parity() {
        let manifest = autel_maxicharger_ocpp16j_manifest();
        assert_eq!(manifest.driver_id, ADAPTER_ID);
        assert_eq!(manifest.category, "ev_charger");
        assert_eq!(manifest.transport, "ocpp_central_system");
        assert_eq!(
            manifest.capabilities,
            vec!["switch", "power_meter", "energy_meter", "set_amps"]
        );
        assert_eq!(
            manifest.supported_models,
            vec![
                "MaxiCharger AC Wallbox (7.4 kW)",
                "MaxiCharger AC Wallbox (11 kW)",
                "MaxiCharger AC Wallbox (22 kW)",
            ]
        );
        assert_eq!(manifest.status, "beta");
        assert_eq!(manifest.docs_slug, "autel-maxicharger-ocpp16j");

        // Verify exact parity with configs/drivers/autel_maxicharger_ocpp16j.json.
        let file_json: DriverManifest = serde_json::from_str(include_str!(
            "../../configs/drivers/autel_maxicharger_ocpp16j.json"
        ))
        .expect("driver manifest JSON should parse");
        assert_eq!(manifest, file_json);
    }
}
