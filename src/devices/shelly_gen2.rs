use crate::devices::{DeviceAdapter, DeviceTelemetryOutcome, DEVICE_TELEMETRY_MEASUREMENT};
use crate::parser::{FieldValue, ParsedReading};

/// Maximum supported Shelly Gen2/Gen3 switch channel index (`0..=15`).
/// Bounded to prevent InfluxDB tag cardinality explosion.
pub const MAX_SWITCH_CHANNEL: u8 = 15;

/// Adapter #1: Shelly Gen2 / Gen3 devices over native outbound MQTT.
///
/// Covers:
/// - Shelly Smart Plug (Plus Plug S, Plug S Gen3) — `switch:0` with power metering
/// - Simple non-PM Shelly relays (Plus 1, 1 Gen3, 1 Mini Gen3) — `switch:0` with `output` (+ optional `temperature.tC`)
/// - Multi-channel relays (Shelly Pro 4PM, Plus 2PM, Pro 2PM) — `switch:0..=15` over one `dev_<id>` MQTT connection
pub struct ShellyGen2MqttAdapter;

pub static SHELLY_GEN2_MQTT: ShellyGen2MqttAdapter = ShellyGen2MqttAdapter;

impl DeviceAdapter for ShellyGen2MqttAdapter {
    fn id(&self) -> &'static str {
        "shelly_gen2_mqtt"
    }

    fn default_command_topic(&self, device_short_id: &str) -> String {
        format!("DEV/{device_short_id}/rpc")
    }

    fn parse_telemetry(
        &self,
        ow_id: &str,
        subtopic: &str,
        payload: &[u8],
        timestamp_ns: i64,
    ) -> Result<DeviceTelemetryOutcome, String> {
        let Some(channel_raw) = subtopic.strip_prefix("status/switch:") else {
            // Silently ignore benign Shelly non-switch subtopics:
            // status/sys, status/wifi, status/mqtt, events/rpc, online, ow/rpc, etc.
            return Ok(DeviceTelemetryOutcome::Ignore);
        };

        let channel = parse_channel_index(channel_raw)?;
        let reading = parse_switch_status_json(ow_id, self.id(), channel, payload, timestamp_ns)?;
        Ok(DeviceTelemetryOutcome::Reading(reading))
    }
}

/// Parse a canonical channel index string in `0..=15`.
/// Rejects empty strings, leading zeros (`"00"`, `"01"`), signs, non-digits, and values > 15.
fn parse_channel_index(raw: &str) -> Result<u8, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid shelly switch channel: '{raw}'"));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(format!("non-canonical shelly switch channel: '{raw}'"));
    }
    let ch: u8 = raw
        .parse()
        .map_err(|_| format!("shelly switch channel out of range: '{raw}'"))?;
    if ch > MAX_SWITCH_CHANNEL {
        return Err(format!(
            "shelly switch channel {ch} exceeds maximum {MAX_SWITCH_CHANNEL}"
        ));
    }
    Ok(ch)
}

fn extract_finite_f64(val: Option<&serde_json::Value>) -> Option<f64> {
    val.and_then(|v| v.as_f64()).filter(|n| n.is_finite())
}

fn parse_switch_status_json(
    ow_id: &str,
    adapter_id: &str,
    channel: u8,
    payload: &[u8],
    timestamp_ns: i64,
) -> Result<ParsedReading, String> {
    let json: serde_json::Value =
        serde_json::from_slice(payload).map_err(|e| format!("invalid shelly JSON: {e}"))?;

    let obj = json
        .as_object()
        .ok_or_else(|| "shelly switch status payload must be a JSON object".to_string())?;

    let state_on = obj
        .get("output")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| "missing required boolean field 'output'".to_string())?;

    let mut fields = Vec::with_capacity(6);
    fields.push(("state_on".to_string(), FieldValue::Boolean(state_on)));

    if let Some(power_w) = extract_finite_f64(obj.get("apower")) {
        fields.push(("power_w".to_string(), FieldValue::Float(power_w)));
    }

    if let Some(energy_wh) = extract_finite_f64(obj.get("aenergy").and_then(|ae| ae.get("total"))) {
        fields.push(("energy_wh".to_string(), FieldValue::Float(energy_wh)));
    }

    if let Some(voltage_v) = extract_finite_f64(obj.get("voltage")) {
        fields.push(("voltage_v".to_string(), FieldValue::Float(voltage_v)));
    }

    if let Some(current_a) = extract_finite_f64(obj.get("current")) {
        fields.push(("current_a".to_string(), FieldValue::Float(current_a)));
    }

    if let Some(temp_c) = extract_finite_f64(obj.get("temperature").and_then(|t| t.get("tC"))) {
        fields.push(("temp_c".to_string(), FieldValue::Float(temp_c)));
    }

    Ok(ParsedReading {
        measurement: Some(DEVICE_TELEMETRY_MEASUREMENT.to_string()),
        ow_id: ow_id.to_string(),
        device_type: String::new(),
        sn_or_mac: String::new(),
        tags: vec![
            ("adapter".to_string(), adapter_id.to_string()),
            ("channel".to_string(), channel.to_string()),
        ],
        fields,
        timestamp_ns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_default_command_topic() {
        assert_eq!(
            SHELLY_GEN2_MQTT.default_command_topic("plug01"),
            "DEV/plug01/rpc"
        );
    }

    #[test]
    fn test_parse_smart_plug_full_pm_payload() {
        let payload = br#"{
            "id": 0,
            "source": "HTTP",
            "output": true,
            "apower": 1245.3,
            "voltage": 231.4,
            "freq": 50.0,
            "current": 5.382,
            "aenergy": {
                "total": 4321.842,
                "by_minute": [20.1, 20.5, 20.3],
                "minute_ts": 1700000000
            },
            "temperature": {
                "tC": 41.2,
                "tF": 106.1
            }
        }"#;

        let outcome = SHELLY_GEN2_MQTT
            .parse_telemetry(
                "dev_plug01",
                "status/switch:0",
                payload,
                1_700_000_000_000_000_000,
            )
            .unwrap();

        let reading = match outcome {
            DeviceTelemetryOutcome::Reading(r) => r,
            DeviceTelemetryOutcome::Ignore => panic!("expected Reading"),
        };

        assert_eq!(reading.measurement.as_deref(), Some("device_telemetry"));
        assert_eq!(reading.ow_id, "dev_plug01");
        assert_eq!(
            reading.tags,
            vec![
                ("adapter".to_string(), "shelly_gen2_mqtt".to_string()),
                ("channel".to_string(), "0".to_string()),
            ]
        );

        let fields: HashMap<&str, &FieldValue> = reading
            .fields
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        assert_eq!(fields.get("state_on"), Some(&&FieldValue::Boolean(true)));
        assert_eq!(fields.get("power_w"), Some(&&FieldValue::Float(1245.3)));
        assert_eq!(fields.get("energy_wh"), Some(&&FieldValue::Float(4321.842)));
        assert_eq!(fields.get("voltage_v"), Some(&&FieldValue::Float(231.4)));
        assert_eq!(fields.get("current_a"), Some(&&FieldValue::Float(5.382)));
        assert_eq!(fields.get("temp_c"), Some(&&FieldValue::Float(41.2)));

        let lp = reading.to_line_protocol("p1_dongles");
        assert!(
            lp.starts_with("device_telemetry,ow_id=dev_plug01,adapter=shelly_gen2_mqtt,channel=0 ")
        );
        assert!(lp.contains("state_on=true"));
        assert!(lp.contains("power_w=1245.3"));
        assert!(lp.contains("energy_wh=4321.842"));
        assert!(lp.contains("voltage_v=231.4"));
        assert!(lp.contains("current_a=5.382"));
        assert!(lp.contains("temp_c=41.2"));
        assert!(lp.ends_with(" 1700000000000000000"));
    }

    #[test]
    fn test_parse_non_pm_simple_relay_output_only() {
        let payload = br#"{"id": 0, "source": "switch", "output": false}"#;
        let outcome = SHELLY_GEN2_MQTT
            .parse_telemetry("dev_relay01", "status/switch:0", payload, 42_000_000_000)
            .unwrap();

        let reading = match outcome {
            DeviceTelemetryOutcome::Reading(r) => r,
            DeviceTelemetryOutcome::Ignore => panic!("expected Reading"),
        };

        assert_eq!(
            reading.fields,
            vec![("state_on".to_string(), FieldValue::Boolean(false))]
        );
        assert_eq!(
            reading.to_line_protocol("p1_dongles"),
            "device_telemetry,ow_id=dev_relay01,adapter=shelly_gen2_mqtt,channel=0 state_on=false 42000000000"
        );
    }

    #[test]
    fn test_parse_non_pm_relay_with_optional_temp_and_null_temp() {
        let with_temp = br#"{"id": 0, "output": true, "temperature": {"tC": 34.8, "tF": 94.6}}"#;
        let reading = match SHELLY_GEN2_MQTT
            .parse_telemetry("dev_relay01", "status/switch:0", with_temp, 100)
            .unwrap()
        {
            DeviceTelemetryOutcome::Reading(r) => r,
            DeviceTelemetryOutcome::Ignore => panic!("expected Reading"),
        };
        assert_eq!(
            reading.fields,
            vec![
                ("state_on".to_string(), FieldValue::Boolean(true)),
                ("temp_c".to_string(), FieldValue::Float(34.8)),
            ]
        );

        let with_null_temp =
            br#"{"id": 0, "output": true, "temperature": {"tC": null, "tF": null}}"#;
        let reading = match SHELLY_GEN2_MQTT
            .parse_telemetry("dev_relay01", "status/switch:0", with_null_temp, 101)
            .unwrap()
        {
            DeviceTelemetryOutcome::Reading(r) => r,
            DeviceTelemetryOutcome::Ignore => panic!("expected Reading"),
        };
        assert_eq!(
            reading.fields,
            vec![("state_on".to_string(), FieldValue::Boolean(true))]
        );
    }

    #[test]
    fn test_parse_multichannel_pro_4pm_and_max_channel() {
        for ch in [0u8, 1, 2, 3, 15] {
            let subtopic = format!("status/switch:{ch}");
            let payload = format!(r#"{{"id": {ch}, "output": true, "apower": 500}}"#);
            let reading = match SHELLY_GEN2_MQTT
                .parse_telemetry("dev_pro4pm", &subtopic, payload.as_bytes(), 1)
                .unwrap()
            {
                DeviceTelemetryOutcome::Reading(r) => r,
                DeviceTelemetryOutcome::Ignore => panic!("expected Reading for ch {ch}"),
            };
            assert!(reading
                .tags
                .contains(&("channel".to_string(), ch.to_string())));
        }
    }

    #[test]
    fn test_reject_invalid_or_out_of_range_channels() {
        let payload = br#"{"output": true}"#;
        for bad in [
            "status/switch:",
            "status/switch:16",
            "status/switch:99",
            "status/switch:-1",
            "status/switch:00",
            "status/switch:01",
            "status/switch:abc",
            "status/switch:0/extra",
        ] {
            assert!(
                SHELLY_GEN2_MQTT
                    .parse_telemetry("dev_pro4pm", bad, payload, 1)
                    .is_err(),
                "expected error for subtopic {bad}"
            );
        }
    }

    #[test]
    fn test_ignore_non_switch_subtopics_without_error() {
        for subtopic in [
            "status/sys",
            "status/wifi",
            "status/mqtt",
            "status/cloud",
            "status/input:0",
            "events/rpc",
            "online",
            "ow/rpc",
            "rpc",
        ] {
            let outcome = SHELLY_GEN2_MQTT
                .parse_telemetry("dev_plug01", subtopic, b"true", 1)
                .unwrap();
            assert!(
                matches!(outcome, DeviceTelemetryOutcome::Ignore),
                "expected Ignore for {subtopic}"
            );
        }
    }

    #[test]
    fn test_reject_missing_output_or_malformed_json() {
        for bad_payload in [
            b"{not-json".as_slice(),
            b"[]".as_slice(),
            b"{}".as_slice(),
            br#"{"apower": 100.0}"#.as_slice(),
            br#"{"output": "true"}"#.as_slice(),
            br#"{"output": 1}"#.as_slice(),
        ] {
            assert!(
                SHELLY_GEN2_MQTT
                    .parse_telemetry("dev_plug01", "status/switch:0", bad_payload, 1)
                    .is_err(),
                "expected error for payload {:?}",
                String::from_utf8_lossy(bad_payload)
            );
        }
    }
}
