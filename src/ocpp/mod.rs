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
//! 2. (MR2/MR3) the `POST /command/{device_id}` downlink contract.
//!
//! MR1 implements the read-only telemetry slice: listener + framing + auth +
//! `BootNotification`/`Authorize`/`StatusNotification`/`MeterValues`/
//! `StartTransaction`/`StopTransaction`/`Heartbeat` -> `device_telemetry`.

pub mod autel;
pub mod framing;
pub mod handlers;
pub mod listener;
pub mod session;

use crate::auth::CompositeAuth;
use std::collections::HashSet;
use std::sync::Arc;

/// Canonical `adapter` tag for every `device_telemetry` point this lane emits.
pub const ADAPTER_ID: &str = "autel_maxicharger_ocpp16j";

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

/// Map an OCPP charge point identity to the canonical `ow_id` (CTO OQ-3).
///
/// `dev_<identity>` is preserved verbatim (no lowercasing): the backend registers
/// the asset under exactly `dev_<identity>` and `/command/{device_id}` resolves
/// against the same string.
pub fn ow_id_from_identity(identity: &str) -> String {
    format!("dev_{identity}")
}

/// Resolves whether a charge point identity is authorized to connect.
///
/// An identity is authorized if it appears in the static allowlist (from
/// `CONDUIT_OCPP_IDENTITIES`) or — once the backend companion change lands — a
/// registry entry `dev_<identity>` with `adapter == "autel_maxicharger_ocpp16j"`
/// exists. Unknown identities are rejected with HTTP 404 on the upgrade so an
/// unprovisioned charger can never write telemetry.
#[derive(Clone)]
pub struct IdentityRegistry {
    auth: Option<Arc<CompositeAuth>>,
    static_identities: HashSet<String>,
}

impl IdentityRegistry {
    pub fn new(
        auth: Option<Arc<CompositeAuth>>,
        static_identities: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            auth,
            static_identities: static_identities.into_iter().collect(),
        }
    }

    /// Registry-free allowlist (used by tests and pre-backend deployments).
    pub fn from_static(static_identities: impl IntoIterator<Item = String>) -> Self {
        Self::new(None, static_identities)
    }

    pub fn is_authorized(&self, identity: &str) -> bool {
        if self
            .static_identities
            .iter()
            .any(|s| s.eq_ignore_ascii_case(identity))
        {
            return true;
        }

        if let Some(auth) = &self.auth {
            let ow_id = ow_id_from_identity(identity);
            return auth
                .registry()
                .iter()
                .any(|e| e.dongle == ow_id && e.adapter.as_deref() == Some(ADAPTER_ID));
        }

        false
    }
}

/// ADR-011 driver-registry manifest for the first OCPP 1.6-J driver.
///
/// Downstream systems branch on `capabilities[]`, never on the vendor. `switch`
/// and `set_amps` are declared here but not wired in MR1 (they land in MR2/MR3).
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

/// Build the `autel_maxicharger_ocpp16j` driver manifest (see GitLab #245 §2).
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
        supported_models: vec!["MaxiCharger AC Wallbox (7.4 kW)".to_string()],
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
    fn test_identity_registry_static_and_registry_backed() {
        let static_only =
            IdentityRegistry::from_static(vec!["SN123".to_string(), "autel-01".to_string()]);
        assert!(static_only.is_authorized("sn123")); // case-insensitive
        assert!(static_only.is_authorized("autel-01"));
        assert!(!static_only.is_authorized("unknown"));

        // Registry-backed: dev_<identity> with the OCPP adapter.
        let auth = Arc::new(CompositeAuth::new("test-salt".into()));
        auth.update_registry(vec![
            crate::auth::registry::DeviceEntry::token_v1(
                "dev_registered_01",
                "a".repeat(64),
                Some(ADAPTER_ID.to_string()),
            ),
            crate::auth::registry::DeviceEntry::token_v1(
                "dev_other_01",
                "b".repeat(64),
                Some("shelly_gen2_mqtt".to_string()),
            ),
        ]);
        let registry = IdentityRegistry::new(Some(auth), Vec::<String>::new());
        assert!(registry.is_authorized("registered_01"));
        assert!(!registry.is_authorized("other_01"));
        assert!(!registry.is_authorized("missing"));
    }

    #[test]
    fn test_driver_manifest_shape() {
        let manifest = autel_maxicharger_ocpp16j_manifest();
        assert_eq!(manifest.driver_id, ADAPTER_ID);
        assert_eq!(manifest.category, "ev_charger");
        assert_eq!(manifest.transport, "ocpp_central_system");
        assert_eq!(
            manifest.capabilities,
            vec!["switch", "power_meter", "energy_meter", "set_amps"]
        );
        assert_eq!(manifest.status, "beta");
        assert_eq!(manifest.docs_slug, "autel-maxicharger-ocpp16j");
        let schema = manifest.setup_schema;
        assert_eq!(schema["required"][0], "ocpp_endpoint_url");
        assert_eq!(
            schema["properties"]["ocpp_endpoint_url"]["pattern"],
            "^wss://"
        );
    }
}
