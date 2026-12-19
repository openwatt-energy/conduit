use bytes::Bytes;
use serde::Serialize;

pub mod config;
pub mod p1m5;
pub mod smart_stuff;

#[derive(Debug, Clone)]
pub struct TelemetryPacket {
    pub ow_id: String,
    pub topic: String,
    pub payload: Bytes,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedReading {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement: Option<String>,
    pub ow_id: String,
    pub device_type: String,
    pub sn_or_mac: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<(String, String)>,
    pub fields: Vec<(String, FieldValue)>,
    pub timestamp_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum FieldValue {
    Integer(i64),
    Float(f64),
    String(String),
    Boolean(bool),
}

fn escape_lp_tag(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            ',' | '=' | ' ' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' | '\r' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn escape_lp_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out
}

impl ParsedReading {
    pub fn to_line_protocol(&self, default_measurement: &str) -> String {
        let mut s = String::new();
        let measurement = self.measurement.as_deref().unwrap_or(default_measurement);

        s.push_str(measurement);
        s.push_str(",ow_id=");
        s.push_str(&escape_lp_tag(&self.ow_id));
        if !self.device_type.is_empty() {
            s.push_str(",device_type=");
            s.push_str(&escape_lp_tag(&self.device_type));
        }
        for (k, v) in &self.tags {
            if !k.is_empty() && !v.is_empty() {
                s.push(',');
                s.push_str(&escape_lp_tag(k));
                s.push('=');
                s.push_str(&escape_lp_tag(v));
            }
        }

        s.push(' ');
        for (i, (name, value)) in self.fields.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(name);
            s.push('=');
            match value {
                FieldValue::Integer(v) => {
                    s.push_str(&format!("{v}i"));
                }
                FieldValue::Float(v) => {
                    s.push_str(&format!("{v}"));
                }
                FieldValue::String(v) => {
                    s.push('"');
                    s.push_str(&escape_lp_string(v));
                    s.push('"');
                }
                FieldValue::Boolean(v) => {
                    s.push_str(if *v { "true" } else { "false" });
                }
            }
        }

        s.push(' ');
        s.push_str(&self.timestamp_ns.to_string());

        s
    }
}

pub fn derive_ow_id(client_id: &str, topic: &str) -> String {
    if client_id.starts_with("P1M5_") {
        client_id.to_string()
    } else if client_id.len() == 8 && client_id.starts_with("P1") {
        // v1.0.47+ format: P1855EA8
        format!("p1m5_{}", client_id)
    } else if client_id.starts_with("ow_") {
        client_id.to_string()
    } else if topic.starts_with("P1M5/") {
        let parts: Vec<&str> = topic.split('/').collect();
        if parts.len() >= 2 {
            format!("p1m5_{}", parts[1])
        } else {
            client_id.to_string()
        }
    } else if topic.starts_with("BEPR/") {
        let parts: Vec<&str> = topic.split('/').collect();
        if parts.len() >= 2 {
            format!("ow_{}", parts[1])
        } else {
            client_id.to_string()
        }
    } else {
        client_id.to_string()
    }
}

pub fn parse_telemetry(packet: &TelemetryPacket) -> Result<ParsedReading, String> {
    let topic = &packet.topic;
    let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);

    if topic.contains("/data")
        || topic.contains("/sys")
        || topic.contains("/firmware")
        || topic.contains("/identification")
        || topic.contains("/equipment_id")
        || topic.contains("/ip_address")
        || topic.contains("/wifi_rssi")
        || topic.contains("/mac")
        || topic.contains("/p1_version")
    {
        let text = String::from_utf8_lossy(&packet.payload).to_string();
        let t = topic.trim_start_matches('/');

        if t.starts_with("P1M5/") {
            if p1m5::is_json(&packet.payload) {
                let json: serde_json::Value =
                    serde_json::from_slice(&packet.payload).map_err(|e| format!("JSON: {e}"))?;
                if topic.contains("/data/") {
                    p1m5::parse_json_data(&json, &packet.ow_id, now)
                } else if topic.contains("/sys/") {
                    p1m5::parse_json_config(&json, &packet.ow_id, now)
                } else {
                    p1m5::parse_dsmr(&text, &packet.ow_id, now)
                }
            } else {
                p1m5::parse_dsmr(&text, &packet.ow_id, now)
            }
        } else if t.starts_with("BEPR/") {
            let parts: Vec<&str> = t.split('/').collect();
            if parts.len() >= 3 && parts[2] == "data" {
                smart_stuff::parse_json(&text, &packet.ow_id, now)
            } else if parts.len() >= 3 {
                let variable = parts[2];
                smart_stuff::parse_variable(variable, &text, &packet.ow_id, now)
            } else {
                Err(format!("invalid BEPR topic: {topic}"))
            }
        } else {
            Err(format!("unknown data topic: {topic}"))
        }
    } else {
        Err(format!("not a data topic: {topic}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_to_line_protocol_escapes_string_fields_and_strips_control_chars() {
        let reading = ParsedReading {
            measurement: Some("device_telemetry".into()),
            ow_id: "dev_sma_01".into(),
            device_type: String::new(),
            sn_or_mac: String::new(),
            tags: vec![
                ("gateway_id".into(), "ow_aabbccddeeff".into()),
                ("adapter".into(), "sma_modbus_tcp".into()),
                ("channel".into(), "0".into()),
            ],
            fields: vec![
                (
                    "note".into(),
                    FieldValue::String("a\\b\"c\r\nd\0e\\\"".into()),
                ),
                ("grid_voltage_l1_v".into(), FieldValue::Float(236.0)),
            ],
            timestamp_ns: 123456,
        };

        let lp = reading.to_line_protocol("p1_dongles");
        assert_eq!(
            lp,
            "device_telemetry,ow_id=dev_sma_01,gateway_id=ow_aabbccddeeff,adapter=sma_modbus_tcp,channel=0 note=\"a\\\\b\\\"cde\\\\\\\"\",grid_voltage_l1_v=236 123456"
        );
        assert!(!lp.contains('\n'));
        assert!(!lp.contains('\r'));
        assert!(!lp.contains('\0'));
    }
}
