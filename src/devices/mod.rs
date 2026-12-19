pub mod p1m5_lan;
pub mod shelly_gen2;

use crate::auth::topic_matches_prefix;
use crate::parser::ParsedReading;

/// Canonical InfluxDB measurement for all controllable devices.
pub const DEVICE_TELEMETRY_MEASUREMENT: &str = "device_telemetry";

/// Canonical client/username prefix for controllable devices (`dev_<id>`).
pub const DEVICE_CLIENT_PREFIX: &str = "dev_";

/// Canonical MQTT topic namespace prefix for controllable devices (`DEV/<id>/*`).
pub const DEVICE_TOPIC_PREFIX: &str = "DEV/";

/// Maximum length of the `<id>` segment inside `dev_<id>`.
const MAX_DEVICE_SHORT_ID_LEN: usize = 64;

/// Outcome of routing an incoming `DEV/<id>/<subtopic>` publish through a `DeviceAdapter`.
#[derive(Debug, Clone)]
pub enum DeviceTelemetryOutcome {
    /// Normalized telemetry point targeting InfluxDB measurement `device_telemetry`.
    Reading(ParsedReading),
    /// Recognized non-telemetry subtopic (silently ignored; does not increment `parse_errors`).
    Ignore,
}

/// Modular protocol-adapter boundary for controllable third-party devices.
///
/// Keeps `conduit` core broker and P1M5/SmartStuff ingestion paths lean and device-agnostic.
/// New adapters (`soliseco`, `tesla_ble`, `tasmota_mqtt`, `esphome_mqtt`, ...) implement this
/// trait and register in `find_adapter()` without modifying core server loops.
pub trait DeviceAdapter: Send + Sync {
    /// Canonical adapter identifier written as the InfluxDB `adapter` tag.
    fn id(&self) -> &'static str;

    /// Default MQTT downlink topic for `POST /command/dev_<id>` when no explicit `topic` is set.
    fn default_command_topic(&self, device_short_id: &str) -> String;

    /// Parse an incoming publish under `DEV/<id>/<subtopic>`.
    fn parse_telemetry(
        &self,
        ow_id: &str,
        subtopic: &str,
        payload: &[u8],
        timestamp_ns: i64,
    ) -> Result<DeviceTelemetryOutcome, String>;
}

/// Fallback adapter for controllable devices without a vendor-specific parser.
/// Routes default commands to `DEV/<id>/cmd` and silently ignores unknown telemetry subtopics.
pub struct GenericMqttAdapter;

pub static GENERIC_MQTT: GenericMqttAdapter = GenericMqttAdapter;

impl DeviceAdapter for GenericMqttAdapter {
    fn id(&self) -> &'static str {
        "generic_mqtt"
    }

    fn default_command_topic(&self, device_short_id: &str) -> String {
        format!("DEV/{device_short_id}/cmd")
    }

    fn parse_telemetry(
        &self,
        _ow_id: &str,
        _subtopic: &str,
        _payload: &[u8],
        _timestamp_ns: i64,
    ) -> Result<DeviceTelemetryOutcome, String> {
        Ok(DeviceTelemetryOutcome::Ignore)
    }
}

/// Look up a registered adapter by exact identifier.
pub fn find_adapter(name: &str) -> Option<&'static dyn DeviceAdapter> {
    match name {
        "shelly_gen2_mqtt" => Some(&shelly_gen2::SHELLY_GEN2_MQTT),
        "generic_mqtt" => Some(&GENERIC_MQTT),
        // Future adapters register here:
        // "soliseco" | "tesla_ble" | "tasmota_mqtt" | "esphome_mqtt"
        _ => None,
    }
}

/// Resolve an optional adapter identifier to a concrete `DeviceAdapter`, falling back
/// to `GENERIC_MQTT` when omitted or unrecognized.
pub fn resolve_adapter(name: Option<&str>) -> &'static dyn DeviceAdapter {
    name.and_then(find_adapter).unwrap_or(&GENERIC_MQTT)
}

/// Extract and validate the `<id>` segment from a canonical controllable device ID (`dev_<id>`).
///
/// Only ASCII `[A-Za-z0-9_-]` (length 1..=64) is permitted, preventing MQTT topic/wildcard
/// injection, path traversal, and InfluxDB line-protocol tag injection.
pub fn extract_device_short_id(client_id: &str) -> Option<&str> {
    let short_id = client_id.strip_prefix(DEVICE_CLIENT_PREFIX)?;
    if short_id.is_empty() || short_id.len() > MAX_DEVICE_SHORT_ID_LEN {
        return None;
    }
    if !short_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(short_id)
}

/// Returns `true` if `client_id` is a valid controllable-device identifier (`dev_<id>`).
pub fn is_device_client(client_id: &str) -> bool {
    extract_device_short_id(client_id).is_some()
}

/// Returns `true` if `topic` belongs to the controllable-device namespace (`DEV/...`).
pub fn is_device_topic(topic: &str) -> bool {
    topic.starts_with(DEVICE_TOPIC_PREFIX)
}

/// Split `DEV/<id>/<subtopic>` into `(<id>, <subtopic>)`.
pub fn split_device_topic(topic: &str) -> Option<(&str, &str)> {
    let rest = topic.strip_prefix(DEVICE_TOPIC_PREFIX)?;
    let (short_id, subtopic) = rest.split_once('/')?;
    if short_id.is_empty() || subtopic.is_empty() {
        return None;
    }
    Some((short_id, subtopic))
}

/// Enforce exact segment-boundary ACL isolation for a `dev_<id>` client on `DEV/<id>/*`.
///
/// Rejects:
/// - Prefix collisions (`dev_abc` accessing `DEV/abcdef/*`)
/// - Cross-device access (`dev_a` accessing `DEV/b/*`)
/// - Path traversal segments (`..`) and ASCII control characters
/// - Wildcards (`+`, `#`) on PUBLISH topics (`is_subscribe == false`)
pub fn topic_allowed_for_device(client_id: &str, topic: &str, is_subscribe: bool) -> bool {
    let Some(short_id) = extract_device_short_id(client_id) else {
        return false;
    };

    if topic.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return false;
    }

    if !is_subscribe && topic.bytes().any(|b| b == b'+' || b == b'#') {
        return false;
    }

    if topic.split('/').any(|seg| seg == "..") {
        return false;
    }

    let prefix = format!("DEV/{short_id}");
    topic_matches_prefix(topic, &prefix)
}

/// Resolve the default MQTT downlink topic for a `dev_<id>` client given its optional adapter.
pub fn default_command_topic(device_short_id: &str, adapter: Option<&str>) -> String {
    resolve_adapter(adapter).default_command_topic(device_short_id)
}

/// Route an incoming `DEV/<id>/<subtopic>` publish to the device's configured adapter.
pub fn parse_device_telemetry(
    adapter: Option<&str>,
    ow_id: &str,
    topic: &str,
    payload: &[u8],
    timestamp_ns: i64,
) -> Result<DeviceTelemetryOutcome, String> {
    let Some((_short_id, subtopic)) = split_device_topic(topic) else {
        return Ok(DeviceTelemetryOutcome::Ignore);
    };

    resolve_adapter(adapter).parse_telemetry(ow_id, subtopic, payload, timestamp_ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_device_short_id_validation() {
        assert_eq!(extract_device_short_id("dev_plug01"), Some("plug01"));
        assert_eq!(
            extract_device_short_id("dev_550e8400-e29b-41d4-a716-446655440000"),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
        assert_eq!(extract_device_short_id("dev_pro_4pm-1"), Some("pro_4pm-1"));

        // Invalid cases
        assert_eq!(extract_device_short_id("dev_"), None);
        assert_eq!(extract_device_short_id("P1855EA8"), None);
        assert_eq!(extract_device_short_id("dev_a/b"), None);
        assert_eq!(extract_device_short_id("dev_a+b"), None);
        assert_eq!(extract_device_short_id("dev_a#b"), None);
        assert_eq!(extract_device_short_id("dev_a,b"), None);
        assert_eq!(extract_device_short_id("dev_a=b"), None);
        assert_eq!(extract_device_short_id("dev_a b"), None);
        assert_eq!(extract_device_short_id("dev_.."), None);
        assert_eq!(
            extract_device_short_id(&format!("dev_{}", "a".repeat(65))),
            None
        );
    }

    #[test]
    fn test_adapter_resolution_and_default_command_topics() {
        assert_eq!(
            resolve_adapter(Some("shelly_gen2_mqtt")).id(),
            "shelly_gen2_mqtt"
        );
        assert_eq!(resolve_adapter(Some("generic_mqtt")).id(), "generic_mqtt");
        assert_eq!(resolve_adapter(None).id(), "generic_mqtt");
        assert_eq!(resolve_adapter(Some("future_adapter")).id(), "generic_mqtt");

        assert_eq!(
            default_command_topic("plug01", Some("shelly_gen2_mqtt")),
            "DEV/plug01/rpc"
        );
        assert_eq!(
            default_command_topic("plug01", Some("generic_mqtt")),
            "DEV/plug01/cmd"
        );
        assert_eq!(default_command_topic("plug01", None), "DEV/plug01/cmd");
    }

    #[test]
    fn test_device_acl_segment_boundary_and_hardening() {
        // Allowed own topics
        assert!(topic_allowed_for_device("dev_abc", "DEV/abc/rpc", true));
        assert!(topic_allowed_for_device("dev_abc", "DEV/abc/cmd", true));
        assert!(topic_allowed_for_device("dev_abc", "DEV/abc/#", true));
        assert!(topic_allowed_for_device(
            "dev_abc",
            "DEV/abc/status/switch:0",
            false
        ));
        assert!(topic_allowed_for_device(
            "dev_abc",
            "DEV/abc/status/switch:3",
            false
        ));

        // Segment boundary & cross-device denials
        assert!(!topic_allowed_for_device("dev_abc", "DEV/abcdef/rpc", true));
        assert!(!topic_allowed_for_device(
            "dev_abc",
            "DEV/abcdef/status/switch:0",
            false
        ));
        assert!(!topic_allowed_for_device("dev_a", "DEV/b/rpc", true));
        assert!(!topic_allowed_for_device(
            "dev_a",
            "DEV/b/status/switch:0",
            false
        ));
        assert!(!topic_allowed_for_device("dev_a", "DEV/+/rpc", true));
        assert!(!topic_allowed_for_device("dev_a", "DEV/#", true));
        assert!(!topic_allowed_for_device("dev_a", "#", true));
        assert!(!topic_allowed_for_device(
            "dev_a",
            "P1M5/P1855EA8/cmd",
            true
        ));

        // Traversal, wildcards on PUBLISH, control chars, invalid client_id
        assert!(!topic_allowed_for_device("dev_a", "DEV/a/../b/rpc", true));
        assert!(!topic_allowed_for_device("dev_a", "DEV/a/status/+", false));
        assert!(!topic_allowed_for_device("dev_a", "DEV/a/#", false));
        assert!(!topic_allowed_for_device("dev_a", "DEV/a/rpc\n", true));
        assert!(!topic_allowed_for_device("dev_", "DEV/a/rpc", true));
    }

    #[test]
    fn test_generic_adapter_ignores_unknown_subtopics() {
        let outcome =
            parse_device_telemetry(None, "dev_gen01", "DEV/gen01/status/custom", b"anything", 1)
                .unwrap();
        assert!(matches!(outcome, DeviceTelemetryOutcome::Ignore));
    }
}
