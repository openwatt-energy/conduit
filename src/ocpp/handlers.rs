//! Inbound OCPP 1.6-J action handlers.
//!
//! Each handler maps an inbound CALL payload to (a) zero or more normalized
//! [`crate::parser::ParsedReading`] points destined for the `device_telemetry`
//! measurement and (b) the CALLRESULT payload. Handlers never fail the whole
//! connection: malformed fields are dropped benignly and a minimal, valid ack is
//! always returned.

use crate::devices::DEVICE_TELEMETRY_MEASUREMENT;
use crate::ocpp::session::{ConnectorStatus, Session};
use crate::ocpp::{ADAPTER_ID, CHANNEL_TAG};
use crate::parser::{FieldValue, ParsedReading};
use chrono::{SecondsFormat, Utc};
use serde_json::Value;

/// Result of dispatching one inbound OCPP action.
#[derive(Debug)]
pub struct HandledCall {
    /// Normalized telemetry points to forward to InfluxDB.
    pub readings: Vec<ParsedReading>,
    /// CALLRESULT payload (an object; empty `{}` when nothing to report).
    pub response: Value,
}

/// Dispatch an inbound action to its handler.
pub fn handle_call(
    session: &mut Session,
    action: &str,
    payload: &Value,
    timestamp_ns: i64,
) -> HandledCall {
    session.touch();
    match action {
        "BootNotification" => boot_notification(session, payload, timestamp_ns),
        "Authorize" => authorize(session, payload, timestamp_ns),
        "StatusNotification" => status_notification(session, payload, timestamp_ns),
        "MeterValues" => meter_values(session, payload, timestamp_ns),
        "StartTransaction" => start_transaction(session, payload, timestamp_ns),
        "StopTransaction" => stop_transaction(session, payload, timestamp_ns),
        "Heartbeat" => heartbeat(),
        // Minimal acks so an unhandled action never drops the socket.
        "DiagnosticsStatusNotification"
        | "FirmwareStatusNotification"
        | "DataTransfer"
        | "SecurityEventNotification" => ack_empty(),
        _ => ack_empty(),
    }
}

fn boot_notification(session: &mut Session, payload: &Value, timestamp_ns: i64) -> HandledCall {
    let mut fields: Vec<(String, FieldValue)> =
        vec![("online".to_string(), FieldValue::Boolean(true))];

    if let Some(v) = bounded_string(payload, "chargePointVendor") {
        session.vendor = Some(v.clone());
        fields.push(("vendor".to_string(), FieldValue::String(v)));
    }
    if let Some(v) = bounded_string(payload, "chargePointModel") {
        session.model = Some(v.clone());
        fields.push(("model".to_string(), FieldValue::String(v)));
    }
    if let Some(v) = bounded_string(payload, "chargeBoxSerialNumber") {
        fields.push(("serial".to_string(), FieldValue::String(v)));
    }
    if let Some(v) = bounded_string(payload, "chargePointSerialNumber") {
        fields.push(("charge_point_serial".to_string(), FieldValue::String(v)));
    }
    if let Some(v) = bounded_string(payload, "firmwareVersion") {
        session.module_versions = crate::ocpp::autel::parse_firmware_modules(Some(&v));
        session.firmware_version = Some(v.clone());
        fields.push(("firmware_version".to_string(), FieldValue::String(v)));
    }

    HandledCall {
        readings: vec![reading(&session.ow_id, fields, timestamp_ns)],
        response: serde_json::json!({
            "status": "Accepted",
            "currentTime": now_iso8601(),
            "interval": 60,
        }),
    }
}

fn authorize(session: &Session, payload: &Value, timestamp_ns: i64) -> HandledCall {
    let mut readings = Vec::new();
    if let Some(id_tag) = bounded_string(payload, "idTag") {
        readings.push(reading(
            &session.ow_id,
            vec![("id_tag".to_string(), FieldValue::String(id_tag))],
            timestamp_ns,
        ));
    }
    HandledCall {
        readings,
        response: serde_json::json!({ "idTagInfo": { "status": "Accepted" } }),
    }
}

fn status_notification(session: &mut Session, payload: &Value, timestamp_ns: i64) -> HandledCall {
    let status = bounded_string(payload, "status").unwrap_or_else(|| "Unknown".to_string());
    let connector_id = payload.get("connectorId").and_then(|v| v.as_u64());
    session.update_connector_status(connector_id, ConnectorStatus::from_ocpp_str(&status));

    let charging = status == "Charging";

    let mut fields = vec![
        ("state".to_string(), FieldValue::String(status)),
        ("charging".to_string(), FieldValue::Boolean(charging)),
    ];
    if let Some(err) = bounded_string(payload, "errorCode") {
        fields.push(("error_code".to_string(), FieldValue::String(err)));
    }

    let ts = payload
        .get("timestamp")
        .and_then(|v| v.as_str())
        .and_then(parse_iso8601_ns)
        .unwrap_or(timestamp_ns);

    HandledCall {
        readings: vec![reading(&session.ow_id, fields, ts)],
        response: serde_json::json!({}),
    }
}

fn meter_values(session: &mut Session, payload: &Value, timestamp_ns: i64) -> HandledCall {
    if let Some(tx_id) = payload
        .get("transactionId")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&id| id > 0)
    {
        session.recover_transaction_id(tx_id);
    }

    let mut readings = Vec::new();

    let Some(meter_values) = payload.get("meterValue").and_then(|v| v.as_array()) else {
        return HandledCall {
            readings,
            response: serde_json::json!({}),
        };
    };

    for meter_value in meter_values {
        let ts = meter_value
            .get("timestamp")
            .and_then(|v| v.as_str())
            .and_then(parse_iso8601_ns)
            .unwrap_or(timestamp_ns);

        let Some(samples) = meter_value.get("sampledValue").and_then(|v| v.as_array()) else {
            continue;
        };

        let mut fields: Vec<(String, FieldValue)> = Vec::new();
        for sample in samples {
            if let Some((field, value)) = sampled_value(sample) {
                fields.push((field, value));
            }
        }
        if !fields.is_empty() {
            readings.push(reading(&session.ow_id, fields, ts));
        }
    }

    HandledCall {
        readings,
        response: serde_json::json!({}),
    }
}

fn start_transaction(session: &mut Session, payload: &Value, timestamp_ns: i64) -> HandledCall {
    let meter_start = payload.get("meterStart").and_then(|v| v.as_i64());
    let transaction_id = session.begin_transaction(meter_start);

    let mut fields = Vec::new();
    if let Some(id_tag) = bounded_string(payload, "idTag") {
        fields.push(("id_tag".to_string(), FieldValue::String(id_tag)));
    }
    if let Some(start) = meter_start {
        fields.push(("meter_start_wh".to_string(), FieldValue::Integer(start)));
    }

    let mut readings = Vec::new();
    if !fields.is_empty() {
        readings.push(reading(&session.ow_id, fields, timestamp_ns));
    }

    HandledCall {
        readings,
        response: serde_json::json!({
            "transactionId": transaction_id,
            "idTagInfo": { "status": "Accepted" },
        }),
    }
}

fn stop_transaction(session: &mut Session, payload: &Value, timestamp_ns: i64) -> HandledCall {
    let meter_stop = payload.get("meterStop").and_then(|v| v.as_i64());
    let transaction_id = payload
        .get("transactionId")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok());
    let (_tx, delta) = session.end_transaction(transaction_id, meter_stop);

    let mut fields = Vec::new();
    if let Some(id_tag) = bounded_string(payload, "idTag") {
        fields.push(("id_tag".to_string(), FieldValue::String(id_tag)));
    }
    if let Some(stop) = meter_stop {
        fields.push(("meter_stop_wh".to_string(), FieldValue::Integer(stop)));
    }
    if let Some(energy_wh) = delta {
        fields.push((
            "energy_session_wh".to_string(),
            FieldValue::Integer(energy_wh),
        ));
    }

    let mut readings = Vec::new();
    if !fields.is_empty() {
        readings.push(reading(&session.ow_id, fields, timestamp_ns));
    }

    HandledCall {
        readings,
        response: serde_json::json!({ "idTagInfo": { "status": "Accepted" } }),
    }
}

fn heartbeat() -> HandledCall {
    HandledCall {
        readings: Vec::new(),
        response: serde_json::json!({ "currentTime": now_iso8601() }),
    }
}

fn ack_empty() -> HandledCall {
    HandledCall {
        readings: Vec::new(),
        response: serde_json::json!({}),
    }
}

/// Build a `device_telemetry` `ParsedReading` with the fixed OCPP tag set.
fn reading(ow_id: &str, fields: Vec<(String, FieldValue)>, timestamp_ns: i64) -> ParsedReading {
    ParsedReading {
        measurement: Some(DEVICE_TELEMETRY_MEASUREMENT.to_string()),
        ow_id: ow_id.to_string(),
        device_type: String::new(),
        sn_or_mac: String::new(),
        tags: vec![
            ("adapter".to_string(), ADAPTER_ID.to_string()),
            ("channel".to_string(), CHANNEL_TAG.to_string()),
        ],
        fields,
        timestamp_ns,
    }
}

/// Map one `sampledValue[]` entry to a normalized `(field, value)` tuple.
///
/// Unknown/unhandled measurands return `None` (benign, no `parse_errors`),
/// mirroring the `DeviceTelemetryOutcome::Ignore` philosophy.
fn sampled_value(sample: &Value) -> Option<(String, FieldValue)> {
    let value = sample.get("value")?.as_str()?.parse::<f64>().ok()?;
    if !value.is_finite() {
        return None;
    }
    let measurand = sample
        .get("measurand")
        .and_then(|v| v.as_str())
        .unwrap_or("Energy.Active.Import.Register");
    let unit = sample.get("unit").and_then(|v| v.as_str());
    let phase = sample.get("phase").and_then(|v| v.as_str());

    let (field, scaled) = match measurand {
        "Power.Active.Import" => ("power_w".to_string(), scale_power(value, unit)),
        "Power.Active.Export" => ("power_w".to_string(), -scale_power(value, unit)),
        "Energy.Active.Import.Register" => ("energy_wh".to_string(), scale_energy(value, unit)),
        "Current.Import" | "Current.Offered" => ("current_a".to_string(), value),
        "Voltage" => match phase {
            Some("L1") | Some("L1-N") => ("voltage_l1".to_string(), value),
            Some("L2") | Some("L2-N") => ("voltage_l2".to_string(), value),
            Some("L3") | Some("L3-N") => ("voltage_l3".to_string(), value),
            _ => ("voltage_v".to_string(), value),
        },
        "Temperature" => ("temp_c".to_string(), value),
        "SoC" => ("soc_pct".to_string(), value),
        _ => return None,
    };

    Some((field, FieldValue::Float(scaled)))
}

/// Normalize power units to W.
fn scale_power(value: f64, unit: Option<&str>) -> f64 {
    match unit {
        Some("kW") => value * 1000.0,
        _ => value,
    }
}

/// Normalize energy units to Wh.
fn scale_energy(value: f64, unit: Option<&str>) -> f64 {
    match unit {
        Some("kWh") => value * 1000.0,
        _ => value,
    }
}

fn parse_iso8601_ns(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .and_then(|dt| dt.timestamp_nanos_opt())
}

fn now_iso8601() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Extract an optional string field, sanitized to printable ASCII and bounded to
/// 128 chars (prevents oversized or control-char-bearing firmware/model strings
/// from reaching InfluxDB).
fn bounded_string(payload: &Value, key: &str) -> Option<String> {
    let s = payload.get(key)?.as_str()?;
    let cleaned: String = s
        .chars()
        .filter(|c| matches!(c, ' '..='~'))
        .take(128)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn fields_map(r: &ParsedReading) -> HashMap<&str, &FieldValue> {
        r.fields.iter().map(|(k, v)| (k.as_str(), v)).collect()
    }

    fn session() -> Session {
        Session::new("dev_SN123".to_string())
    }

    #[test]
    fn test_boot_notification_captures_firmware_and_metadata() {
        let mut s = session();
        let payload = serde_json::json!({
            "chargePointVendor": "Autel",
            "chargePointModel": "MaxiChargerAC",
            "chargeBoxSerialNumber": "BOX-001",
            "chargePointSerialNumber": "SN-001",
            "firmwareVersion": "PFA0102|V0.00.00|V1.38.00||2.4.3.0"
        });

        let handled = handle_call(&mut s, "BootNotification", &payload, 1_700_000_000);

        assert_eq!(handled.response["status"], "Accepted");
        assert_eq!(handled.response["interval"], 60);
        assert!(handled.response["currentTime"].is_string());

        assert_eq!(
            s.firmware_version.as_deref(),
            Some("PFA0102|V0.00.00|V1.38.00||2.4.3.0")
        );

        assert_eq!(handled.readings.len(), 1);
        let r = &handled.readings[0];
        assert_eq!(r.measurement.as_deref(), Some("device_telemetry"));
        assert_eq!(r.ow_id, "dev_SN123");
        assert_eq!(
            r.tags,
            vec![
                ("adapter".to_string(), ADAPTER_ID.to_string()),
                ("channel".to_string(), "0".to_string()),
            ]
        );
        let f = fields_map(r);
        assert_eq!(f.get("vendor"), Some(&&FieldValue::String("Autel".into())));
        assert_eq!(
            f.get("model"),
            Some(&&FieldValue::String("MaxiChargerAC".into()))
        );
        assert_eq!(
            f.get("firmware_version"),
            Some(&&FieldValue::String(
                "PFA0102|V0.00.00|V1.38.00||2.4.3.0".into()
            ))
        );
        assert_eq!(f.get("online"), Some(&&FieldValue::Boolean(true)));
    }

    #[test]
    fn test_meter_values_maps_power_energy_current_voltage() {
        let mut s = session();
        let payload = serde_json::json!({
            "connectorId": 1,
            "meterValue": [{
                "timestamp": "2026-12-22T13:33:14.000Z",
                "sampledValue": [
                    {"measurand": "Power.Active.Import", "unit": "W", "value": "7400.0"},
                    {"measurand": "Energy.Active.Import.Register", "unit": "Wh", "value": "12345.6"},
                    {"measurand": "Current.Import", "unit": "A", "value": "32.0"},
                    {"measurand": "Voltage", "phase": "L1", "unit": "V", "value": "230.1"},
                    {"measurand": "Voltage", "phase": "L2", "unit": "V", "value": "231.0"},
                    {"measurand": "Voltage", "phase": "L3", "unit": "V", "value": "229.4"},
                    {"measurand": "SoC", "unit": "Percent", "value": "80"}
                ]
            }]
        });

        let handled = handle_call(&mut s, "MeterValues", &payload, 1_700_000_000);
        assert_eq!(handled.response, serde_json::json!({}));
        assert_eq!(handled.readings.len(), 1);

        let r = &handled.readings[0];
        let f = fields_map(r);
        assert_eq!(f.get("power_w"), Some(&&FieldValue::Float(7400.0)));
        assert_eq!(f.get("energy_wh"), Some(&&FieldValue::Float(12345.6)));
        assert_eq!(f.get("current_a"), Some(&&FieldValue::Float(32.0)));
        assert_eq!(f.get("voltage_l1"), Some(&&FieldValue::Float(230.1)));
        assert_eq!(f.get("voltage_l2"), Some(&&FieldValue::Float(231.0)));
        assert_eq!(f.get("voltage_l3"), Some(&&FieldValue::Float(229.4)));
        assert_eq!(f.get("soc_pct"), Some(&&FieldValue::Float(80.0)));

        // Timestamp from sampled value honored (not the receive-time fallback).
        assert_ne!(r.timestamp_ns, 1_700_000_000);

        // Unrecognized measurands are ignored without error.
        let unknown = serde_json::json!({
            "meterValue": [{"sampledValue": [
                {"measurand": "Power.Reactive.Import", "value": "100"},
                {"measurand": "Frequency", "value": "50"}
            ]}]
        });
        let handled2 = handle_call(&mut s, "MeterValues", &unknown, 42);
        assert!(handled2.readings.is_empty());
    }

    #[test]
    fn test_meter_values_unit_normalization() {
        let mut s = session();
        let payload = serde_json::json!({
            "meterValue": [
                {"sampledValue": [{"measurand": "Power.Active.Import", "unit": "kW", "value": "7.4"}]},
                {"sampledValue": [{"measurand": "Energy.Active.Import.Register", "unit": "kWh", "value": "12.345"}]}
            ]
        });
        let handled = handle_call(&mut s, "MeterValues", &payload, 0);
        assert_eq!(handled.readings.len(), 2);
        assert_eq!(
            fields_map(&handled.readings[0]).get("power_w"),
            Some(&&FieldValue::Float(7400.0))
        );
        assert_eq!(
            fields_map(&handled.readings[1]).get("energy_wh"),
            Some(&&FieldValue::Float(12345.0))
        );

        // Export power is signed negative.
        let export = serde_json::json!({
            "meterValue": [{"sampledValue": [{"measurand": "Power.Active.Export", "unit": "W", "value": "1000"}]}]
        });
        let handled2 = handle_call(&mut s, "MeterValues", &export, 0);
        assert_eq!(
            fields_map(&handled2.readings[0]).get("power_w"),
            Some(&&FieldValue::Float(-1000.0))
        );
    }

    #[test]
    fn test_status_notification_maps_state_and_charging() {
        let mut s = session();
        let charging = serde_json::json!({
            "connectorId": 1, "status": "Charging", "errorCode": "NoError"
        });
        let handled = handle_call(&mut s, "StatusNotification", &charging, 5);
        let f = fields_map(&handled.readings[0]);
        assert_eq!(
            f.get("state"),
            Some(&&FieldValue::String("Charging".into()))
        );
        assert_eq!(f.get("charging"), Some(&&FieldValue::Boolean(true)));
        assert_eq!(
            f.get("error_code"),
            Some(&&FieldValue::String("NoError".into()))
        );

        let faulted = serde_json::json!({"status": "Faulted"});
        let handled2 = handle_call(&mut s, "StatusNotification", &faulted, 6);
        let f2 = fields_map(&handled2.readings[0]);
        assert_eq!(
            f2.get("state"),
            Some(&&FieldValue::String("Faulted".into()))
        );
        assert_eq!(f2.get("charging"), Some(&&FieldValue::Boolean(false)));
    }

    #[test]
    fn test_start_stop_transaction_energy_delta() {
        let mut s = session();
        let start = serde_json::json!({"connectorId": 1, "idTag": "RFID-001", "meterStart": 1000});
        let handled = handle_call(&mut s, "StartTransaction", &start, 10);
        assert_eq!(handled.response["transactionId"], 1);
        assert_eq!(handled.response["idTagInfo"]["status"], "Accepted");
        assert_eq!(s.active_transaction_id, Some(1));

        let stop = serde_json::json!({"transactionId": 1, "idTag": "RFID-001", "meterStop": 1420});
        let handled2 = handle_call(&mut s, "StopTransaction", &stop, 20);
        assert_eq!(handled2.response["idTagInfo"]["status"], "Accepted");
        assert_eq!(s.active_transaction_id, None);
        let f = fields_map(&handled2.readings[0]);
        assert_eq!(f.get("meter_stop_wh"), Some(&&FieldValue::Integer(1420)));
        assert_eq!(f.get("energy_session_wh"), Some(&&FieldValue::Integer(420)));
    }

    #[test]
    fn test_heartbeat_and_minimal_acks() {
        let mut s = session();
        let hb = handle_call(&mut s, "Heartbeat", &serde_json::json!({}), 1);
        assert!(hb.response["currentTime"].is_string());
        assert!(hb.readings.is_empty());

        for action in [
            "DiagnosticsStatusNotification",
            "FirmwareStatusNotification",
            "DataTransfer",
            "SecurityEventNotification",
            "SomethingWeird",
        ] {
            let handled = handle_call(&mut s, action, &serde_json::json!({}), 1);
            assert_eq!(handled.response, serde_json::json!({}), "action={action}");
            assert!(handled.readings.is_empty());
        }
    }

    #[test]
    fn test_meter_values_missing_and_malformed_sampled_values() {
        let mut s = session();
        let payload = serde_json::json!({
            "meterValue": [{
                "sampledValue": [
                    // Missing `value` -> skipped.
                    {"measurand": "Power.Active.Import", "unit": "W"},
                    // Non-numeric `value` -> skipped.
                    {"measurand": "Power.Active.Import", "value": "oops"},
                    // Non-finite `value` -> skipped.
                    {"measurand": "Power.Active.Import", "value": "NaN"},
                    {"measurand": "Power.Active.Import", "value": "Infinity"},
                    // Missing `measurand` defaults to Energy.Active.Import.Register (OCPP default).
                    {"value": "4321.5"},
                    // Extra unknown sampled-value fields are ignored.
                    {"measurand": "Power.Active.Import", "value": "100", "unit": "W",
                     "context": "Sample.Periodic", "format": "Raw", "location": "Outlet"}
                ]
            }]
        });
        let handled = handle_call(&mut s, "MeterValues", &payload, 42);
        // Only the two well-formed samples survive: default-energy + power.
        assert_eq!(handled.readings.len(), 1);
        let f = fields_map(&handled.readings[0]);
        assert_eq!(f.get("energy_wh"), Some(&&FieldValue::Float(4321.5)));
        assert_eq!(f.get("power_w"), Some(&&FieldValue::Float(100.0)));
        // No NaN/Infinity or string value leaked in.
        for (_, v) in &handled.readings[0].fields {
            if let FieldValue::Float(x) = v {
                assert!(x.is_finite());
            }
        }
    }

    #[test]
    fn test_meter_values_empty_sampled_value_and_missing_sampled_value() {
        let mut s = session();
        // Empty sampledValue[] -> no reading, still `{}` ack.
        let empty = serde_json::json!({"meterValue": [{"timestamp": "2026-12-22T13:33:14Z", "sampledValue": []}]});
        let handled = handle_call(&mut s, "MeterValues", &empty, 1);
        assert_eq!(handled.response, serde_json::json!({}));
        assert!(handled.readings.is_empty());

        // meterValue entry with no sampledValue -> skipped.
        let no_samples = serde_json::json!({"meterValue": [{"timestamp": "2026-12-22T13:33:14Z"}]});
        let handled2 = handle_call(&mut s, "MeterValues", &no_samples, 1);
        assert!(handled2.readings.is_empty());

        // No meterValue array at all -> `{}` ack, no crash.
        let missing = serde_json::json!({"connectorId": 1});
        let handled3 = handle_call(&mut s, "MeterValues", &missing, 1);
        assert_eq!(handled3.response, serde_json::json!({}));
        assert!(handled3.readings.is_empty());
    }

    #[test]
    fn test_meter_values_voltage_phase_variants_and_current_offered() {
        let mut s = session();
        let payload = serde_json::json!({
            "meterValue": [{
                "sampledValue": [
                    // No phase -> voltage_v (aggregate).
                    {"measurand": "Voltage", "value": "230.0"},
                    // L1-N alias -> voltage_l1.
                    {"measurand": "Voltage", "phase": "L1-N", "value": "231.0"},
                    {"measurand": "Voltage", "phase": "L2-N", "value": "232.0"},
                    {"measurand": "Voltage", "phase": "L3-N", "value": "233.0"},
                    // Current.Offered is treated like Current.Import.
                    {"measurand": "Current.Offered", "value": "32.0"}
                ]
            }]
        });
        let handled = handle_call(&mut s, "MeterValues", &payload, 42);
        assert_eq!(handled.readings.len(), 1);
        let f = fields_map(&handled.readings[0]);
        assert_eq!(f.get("voltage_v"), Some(&&FieldValue::Float(230.0)));
        assert_eq!(f.get("voltage_l1"), Some(&&FieldValue::Float(231.0)));
        assert_eq!(f.get("voltage_l2"), Some(&&FieldValue::Float(232.0)));
        assert_eq!(f.get("voltage_l3"), Some(&&FieldValue::Float(233.0)));
        assert_eq!(f.get("current_a"), Some(&&FieldValue::Float(32.0)));
    }

    #[test]
    fn test_status_notification_full_enum_charging_only_when_charging() {
        // OCPP 1.6-J status enum (complete).
        let all = [
            "Available",
            "Preparing",
            "Charging",
            "SuspendedEVSE",
            "SuspendedEV",
            "Finishing",
            "Reserved",
            "Unavailable",
            "Faulted",
        ];
        let mut s = session();
        for status in all {
            let payload = serde_json::json!({"connectorId": 0, "status": status});
            let handled = handle_call(&mut s, "StatusNotification", &payload, 5);
            assert_eq!(handled.readings.len(), 1, "status={status}");
            let f = fields_map(&handled.readings[0]);
            assert_eq!(
                f.get("state"),
                Some(&&FieldValue::String(status.to_string())),
                "status={status}"
            );
            assert_eq!(
                f.get("charging"),
                Some(&&FieldValue::Boolean(status == "Charging")),
                "status={status}"
            );
        }
    }

    #[test]
    fn test_status_notification_unknown_status_does_not_panic() {
        let mut s = session();
        // A future/unknown status string is passed through as `state`; charging=false.
        let handled = handle_call(
            &mut s,
            "StatusNotification",
            &serde_json::json!({"status": "SomeFutureState"}),
            5,
        );
        let f = fields_map(&handled.readings[0]);
        assert_eq!(
            f.get("state"),
            Some(&&FieldValue::String("SomeFutureState".into()))
        );
        assert_eq!(f.get("charging"), Some(&&FieldValue::Boolean(false)));
    }

    #[test]
    fn test_authorize_accepts_all_and_handles_missing_id_tag() {
        let mut s = session();
        let with_tag = handle_call(
            &mut s,
            "Authorize",
            &serde_json::json!({"idTag": "RFID-0001"}),
            1,
        );
        assert_eq!(
            with_tag.response,
            serde_json::json!({"idTagInfo": {"status": "Accepted"}})
        );
        assert_eq!(with_tag.readings.len(), 1);
        let f = fields_map(&with_tag.readings[0]);
        assert_eq!(
            f.get("id_tag"),
            Some(&&FieldValue::String("RFID-0001".into()))
        );

        // Missing idTag -> still Accepted, no telemetry point.
        let no_tag = handle_call(&mut s, "Authorize", &serde_json::json!({}), 2);
        assert_eq!(
            no_tag.response,
            serde_json::json!({"idTagInfo": {"status": "Accepted"}})
        );
        assert!(no_tag.readings.is_empty());
    }

    #[test]
    fn test_stop_transaction_without_active_transaction_is_benign() {
        let mut s = session();
        // No prior StartTransaction: end_transaction returns (None, None); still ack.
        let stop = handle_call(
            &mut s,
            "StopTransaction",
            &serde_json::json!({"transactionId": 99, "meterStop": 500}),
            1,
        );
        assert_eq!(
            stop.response,
            serde_json::json!({"idTagInfo": {"status": "Accepted"}})
        );
        // meter_stop_wh is still recorded, but no energy_session_wh (no start).
        let f = fields_map(&stop.readings[0]);
        assert_eq!(f.get("meter_stop_wh"), Some(&&FieldValue::Integer(500)));
        assert_eq!(f.get("energy_session_wh"), None);
    }

    #[test]
    fn test_start_transaction_without_meter_start_allocates_id_without_delta_basis() {
        let mut s = session();
        let start = handle_call(
            &mut s,
            "StartTransaction",
            &serde_json::json!({"connectorId": 1, "idTag": "RFID-1"}),
            1,
        );
        assert_eq!(start.response["transactionId"], 1);
        assert_eq!(start.response["idTagInfo"]["status"], "Accepted");
        assert_eq!(s.active_transaction_id, Some(1));
        // No meter_start_wh field emitted when meterStart is absent.
        let f = fields_map(&start.readings[0]);
        assert_eq!(f.get("meter_start_wh"), None);

        // A subsequent StopTransaction without meterStop yields no energy delta.
        let stop = handle_call(
            &mut s,
            "StopTransaction",
            &serde_json::json!({"transactionId": 1}),
            2,
        );
        assert_eq!(s.active_transaction_id, None);
        assert!(stop.readings.is_empty());
    }

    #[test]
    fn test_status_notification_connector_scoping_and_sanitization() {
        let mut s = session();

        // Connector 1 enters Finishing.
        let h1 = handle_call(
            &mut s,
            "StatusNotification",
            &serde_json::json!({"connectorId": 1, "status": "Finishing"}),
            1,
        );
        assert_eq!(s.connector_state, Some(ConnectorStatus::Finishing));
        assert_eq!(
            fields_map(&h1.readings[0]).get("state"),
            Some(&&FieldValue::String("Finishing".into()))
        );
        assert!(h1.readings[0]
            .tags
            .contains(&("channel".to_string(), "0".to_string())));

        // Connector 0 Available MUST NOT overwrite connector 1's Finishing state,
        // while still emitting device_telemetry with channel="0".
        let h2 = handle_call(
            &mut s,
            "StatusNotification",
            &serde_json::json!({"connectorId": 0, "status": "Available"}),
            2,
        );
        assert_eq!(s.connector_state, Some(ConnectorStatus::Finishing));
        assert_eq!(
            fields_map(&h2.readings[0]).get("state"),
            Some(&&FieldValue::String("Available".into()))
        );

        // Control chars and oversized status strings are sanitized via bounded_string.
        let oversized = format!("Ch\narg\ting{}", "x".repeat(200));
        let h3 = handle_call(
            &mut s,
            "StatusNotification",
            &serde_json::json!({"connectorId": 1, "status": oversized}),
            3,
        );
        let FieldValue::String(sanitized) = fields_map(&h3.readings[0]).get("state").unwrap()
        else {
            panic!("expected string state");
        };
        assert_eq!(sanitized.len(), 128);
        assert!(sanitized.starts_with("Charging"));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\t'));

        // Control-only status falls back to "Unknown".
        let h4 = handle_call(
            &mut s,
            "StatusNotification",
            &serde_json::json!({"connectorId": 1, "status": "\r\n\t"}),
            4,
        );
        assert_eq!(
            fields_map(&h4.readings[0]).get("state"),
            Some(&&FieldValue::String("Unknown".into()))
        );
        assert_eq!(
            s.connector_state,
            Some(ConnectorStatus::Unknown("Unknown".into()))
        );
    }

    #[test]
    fn test_stop_transaction_mismatched_id_preserves_active_session() {
        let mut s = session();
        let start = handle_call(
            &mut s,
            "StartTransaction",
            &serde_json::json!({"connectorId": 1, "idTag": "RFID-1", "meterStart": 1000}),
            1,
        );
        assert_eq!(start.response["transactionId"], 1);
        assert_eq!(s.active_transaction_id, Some(1));

        // Late StopTransaction for stale transactionId=99: ACKed, records meter_stop_wh,
        // does NOT clear active_transaction_id and does NOT emit energy_session_wh.
        let stale_stop = handle_call(
            &mut s,
            "StopTransaction",
            &serde_json::json!({"transactionId": 99, "meterStop": 5000}),
            2,
        );
        assert_eq!(
            stale_stop.response,
            serde_json::json!({"idTagInfo": {"status": "Accepted"}})
        );
        assert_eq!(s.active_transaction_id, Some(1));
        let f_stale = fields_map(&stale_stop.readings[0]);
        assert_eq!(
            f_stale.get("meter_stop_wh"),
            Some(&&FieldValue::Integer(5000))
        );
        assert_eq!(f_stale.get("energy_session_wh"), None);

        // Matching StopTransaction(1) now completes the active transaction cleanly.
        let real_stop = handle_call(
            &mut s,
            "StopTransaction",
            &serde_json::json!({"transactionId": 1, "meterStop": 1600}),
            3,
        );
        assert_eq!(s.active_transaction_id, None);
        let f_real = fields_map(&real_stop.readings[0]);
        assert_eq!(
            f_real.get("energy_session_wh"),
            Some(&&FieldValue::Integer(600))
        );
    }

    #[test]
    fn test_meter_values_recovers_transaction_id_without_bogus_energy_delta() {
        let mut s = session();
        assert_eq!(s.active_transaction_id, None);

        // transactionId: 0 is ignored.
        let _ = handle_call(
            &mut s,
            "MeterValues",
            &serde_json::json!({"connectorId": 1, "transactionId": 0, "meterValue": []}),
            1,
        );
        assert_eq!(s.active_transaction_id, None);

        // Positive transactionId restores active_transaction_id.
        let _ = handle_call(
            &mut s,
            "MeterValues",
            &serde_json::json!({
                "connectorId": 1,
                "transactionId": 7,
                "meterValue": [{
                    "sampledValue": [{"measurand": "Power.Active.Import", "unit": "W", "value": "3680"}]
                }]
            }),
            2,
        );
        assert_eq!(s.active_transaction_id, Some(7));

        // Subsequent StopTransaction(7) clears active tx without fabricating energy_session_wh.
        let stop = handle_call(
            &mut s,
            "StopTransaction",
            &serde_json::json!({"transactionId": 7, "meterStop": 25000}),
            3,
        );
        assert_eq!(s.active_transaction_id, None);
        let f = fields_map(&stop.readings[0]);
        assert_eq!(f.get("meter_stop_wh"), Some(&&FieldValue::Integer(25000)));
        assert_eq!(f.get("energy_session_wh"), None);
    }
}
