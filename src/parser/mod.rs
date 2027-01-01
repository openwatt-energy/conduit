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
            '\x00'..='\x1F' => {}
            _ => out.push(ch),
        }
    }
    // In InfluxDB Line Protocol tags, `\` does not escape `\`, so a trailing `\`
    // would escape the following `,`, `=`, or ` ` delimiter.
    while out.ends_with('\\') {
        out.pop();
    }
    out
}

fn escape_lp_string(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\x00'..='\x1F' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

/// InfluxDB points are stored at whole-second resolution. Sub-second arrival
/// jitter barely compresses (~6.5 bytes per value against ~0.3).
const NANOS_PER_SECOND: i64 = 1_000_000_000;

impl ParsedReading {
    pub fn to_line_protocol(&self, default_measurement: &str) -> String {
        let mut s = String::new();
        let measurement = self.measurement.as_deref().unwrap_or(default_measurement);

        s.push_str(measurement);
        s.push_str(",ow_id=");
        s.push_str(&escape_lp_tag(&self.ow_id));
        let device_type = escape_lp_tag(&self.device_type);
        if !device_type.is_empty() {
            s.push_str(",device_type=");
            s.push_str(&device_type);
        }
        for (k, v) in &self.tags {
            let ek = escape_lp_tag(k);
            let ev = escape_lp_tag(v);
            if !ek.is_empty() && !ev.is_empty() {
                s.push(',');
                s.push_str(&ek);
                s.push('=');
                s.push_str(&ev);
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

        // Still written as nanoseconds, so the writer keeps `precision=ns`.
        let timestamp_ns = self.timestamp_ns - self.timestamp_ns.rem_euclid(NANOS_PER_SECOND);

        s.push(' ');
        s.push_str(&timestamp_ns.to_string());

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

fn parse_p1m5_json(payload: &[u8], ow_id: &str, topic: &str) -> Result<serde_json::Value, String> {
    let err = match serde_json::from_slice::<serde_json::Value>(payload) {
        Ok(json) => return Ok(json),
        Err(e) => e,
    };

    let has_control_bytes = payload.iter().any(|&b| b <= 0x1F);
    if !has_control_bytes && std::str::from_utf8(payload).is_ok() {
        return Err(format!("JSON: {err}"));
    }

    let sanitized: String = String::from_utf8_lossy(payload)
        .chars()
        .map(|ch| {
            if matches!(ch, '\x00'..='\x1F') {
                ' '
            } else {
                ch
            }
        })
        .collect();

    match serde_json::from_str::<serde_json::Value>(&sanitized) {
        Ok(json) => {
            tracing::debug!(
                ow_id = %ow_id,
                topic = %topic,
                "parsed P1M5 JSON after byte sanitization fallback"
            );
            Ok(json)
        }
        Err(e) => Err(format!("JSON: {e}")),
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
        let t = topic.trim_start_matches('/');

        if t.starts_with("P1M5/") {
            if p1m5::is_json(&packet.payload) {
                let json = parse_p1m5_json(&packet.payload, &packet.ow_id, topic)?;
                if topic.contains("/data/") {
                    p1m5::parse_json_data(&json, &packet.ow_id, now)
                } else if topic.contains("/sys/") {
                    p1m5::parse_json_config(&json, &packet.ow_id, now)
                } else {
                    let text = String::from_utf8_lossy(&packet.payload);
                    p1m5::parse_dsmr(&text, &packet.ow_id, now)
                }
            } else {
                let text = String::from_utf8_lossy(&packet.payload);
                p1m5::parse_dsmr(&text, &packet.ow_id, now)
            }
        } else if t.starts_with("BEPR/") {
            let text = String::from_utf8_lossy(&packet.payload);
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
    use std::collections::HashMap;

    #[test]
    fn test_to_line_protocol_truncates_timestamp_to_whole_seconds() {
        let reading = ParsedReading {
            measurement: None,
            ow_id: "p1m5_TEST".to_string(),
            device_type: String::new(),
            sn_or_mac: String::new(),
            tags: Vec::new(),
            fields: vec![("v_l1".to_string(), FieldValue::Integer(230))],
            timestamp_ns: 1_766_180_000_999_999_999,
        };

        assert!(reading
            .to_line_protocol("p1_dongles")
            .ends_with(" 1766180000000000000"));
    }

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
            timestamp_ns: 123_000_000_000,
        };

        let lp = reading.to_line_protocol("p1_dongles");
        assert_eq!(
            lp,
            "device_telemetry,ow_id=dev_sma_01,gateway_id=ow_aabbccddeeff,adapter=sma_modbus_tcp,channel=0 note=\"a\\\\b\\\"c  d e\\\\\\\"\",grid_voltage_l1_v=236 123000000000"
        );
        assert!(!lp.contains('\n'));
        assert!(!lp.contains('\r'));
        assert!(!lp.contains('\0'));
        assert!(!lp.chars().any(|c| matches!(c, '\x00'..='\x1F')));
    }

    fn packet(topic: &str, payload: &[u8]) -> TelemetryPacket {
        TelemetryPacket {
            ow_id: "p1m5_P1851D28".into(),
            topic: topic.into(),
            payload: Bytes::copy_from_slice(payload),
        }
    }

    fn fields_map(reading: &ParsedReading) -> HashMap<&str, &FieldValue> {
        reading
            .fields
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect()
    }

    #[test]
    fn test_ac2_1_clean_p1m5_json_fast_path() {
        let data_payload = br#"{"0-0:96.1.1":"31534147","1-0:1.7.0":{"value":0.450,"unit":"kW"},"1-0:32.7.0":{"value":231.4,"unit":"V"}}"#;
        let reading =
            parse_telemetry(&packet("P1M5/P1851D28/data/readings", data_payload)).unwrap();
        let fields = fields_map(&reading);
        assert_eq!(
            fields.get("w_delivered").copied(),
            Some(&FieldValue::Float(450.0))
        );
        assert_eq!(fields.get("v_l1").copied(), Some(&FieldValue::Float(231.4)));

        let sys_payload = br#"{"fw_ver":"v1.0.49-ow","wifi_ssid":"HomeWiFi","uptime":1200}"#;
        let sys_reading =
            parse_telemetry(&packet("P1M5/P1851D28/sys/config", sys_payload)).unwrap();
        let sys_fields = fields_map(&sys_reading);
        assert_eq!(
            sys_fields.get("fw").copied(),
            Some(&FieldValue::String("v1.0.49-ow".into()))
        );
        assert_eq!(
            sys_fields.get("wifi_ssid").copied(),
            Some(&FieldValue::String("HomeWiFi".into()))
        );
        assert_eq!(
            sys_fields.get("uptime").copied(),
            Some(&FieldValue::Integer(1200))
        );
    }

    #[test]
    fn test_ac2_2_non_utf8_bytes_recovered_in_data_and_sys() {
        // Production failure mode: raw 0xFF / Latin-1 0xE9 inside equipment ID and unit strings
        let mut data_payload = Vec::new();
        data_payload.extend_from_slice(br#"{"0-0:96.1.1":"SAG"#);
        data_payload.extend_from_slice(&[0xFF, 0xE9]);
        data_payload.extend_from_slice(br#"3100","1-0:1.7.0":{"value":1.250,"unit":"kW"#);
        data_payload.push(0xFF);
        data_payload.extend_from_slice(
            br#""},"1-0:32.7.0":{"value":234.8,"unit":"V"},"1-0:31.7.0":{"value":5.4,"unit":"A"},"1-0:1.8.1":{"value":12345.67,"unit":"kWh"}}"#,
        );

        let reading =
            parse_telemetry(&packet("P1M5/P1851D28/data/readings", &data_payload)).unwrap();
        let fields = fields_map(&reading);
        assert_eq!(
            fields.get("w_delivered").copied(),
            Some(&FieldValue::Float(1250.0))
        );
        assert_eq!(fields.get("v_l1").copied(), Some(&FieldValue::Float(234.8)));
        assert_eq!(fields.get("a_l1").copied(), Some(&FieldValue::Float(5.4)));
        assert_eq!(
            fields.get("kwh_delivered_t1").copied(),
            Some(&FieldValue::Float(12345.67))
        );

        // /sys/config with Latin-1 0xE9 in wifi_ssid ("Caf\xE9")
        let mut sys_payload = Vec::new();
        sys_payload.extend_from_slice(br#"{"fw_ver":"v1.0.49-ow","wifi_ssid":"Caf"#);
        sys_payload.push(0xE9);
        sys_payload.extend_from_slice(br#"","uptime":42}"#);

        let sys_reading =
            parse_telemetry(&packet("P1M5/P1851D28/sys/config", &sys_payload)).unwrap();
        let sys_fields = fields_map(&sys_reading);
        assert_eq!(
            sys_fields.get("wifi_ssid").copied(),
            Some(&FieldValue::String("Caf\u{FFFD}".into()))
        );
        assert_eq!(
            sys_fields.get("uptime").copied(),
            Some(&FieldValue::Integer(42))
        );
    }

    #[test]
    fn test_ac2_3_control_bytes_recovered_and_single_line_protocol() {
        // Production failure mode: raw unescaped 0x00, 0x07, 0x0A, 0x0D, 0x1B inside JSON strings
        // plus pretty-printed outer whitespace (\n, \t) and combined non-UTF-8 byte.
        let mut data_payload = Vec::new();
        data_payload.extend_from_slice(b"{\n\t\"0-0:96.1.1\": \"EQ");
        data_payload.extend_from_slice(&[0x00, 0x07, 0x0A, 0x0D, 0x1B, 0xFF]);
        data_payload.extend_from_slice(
            b"ID\",\n\t\"1-0:1.7.0\": {\"value\": 0.75, \"unit\": \"kW\x00\x0A\"},\n\t\"1-0:32.7.0\": {\"value\": 230.5, \"unit\": \"V\"}\n}",
        );

        let reading =
            parse_telemetry(&packet("P1M5/P183B0BC/data/readings", &data_payload)).unwrap();
        let fields = fields_map(&reading);
        assert_eq!(
            fields.get("w_delivered").copied(),
            Some(&FieldValue::Float(750.0))
        );
        assert_eq!(fields.get("v_l1").copied(), Some(&FieldValue::Float(230.5)));

        let lp = reading.to_line_protocol("readings");
        assert!(
            !lp.contains('\n'),
            "line protocol must be single-line: {lp}"
        );
        assert!(
            !lp.contains('\r'),
            "line protocol must not contain CR: {lp}"
        );
        assert!(
            !lp.contains('\0'),
            "line protocol must not contain NUL: {lp}"
        );

        // String field that survives into ParsedReading/Line Protocol (e.g., wifi_ssid on /sys/config)
        let mut sys_payload = Vec::new();
        sys_payload.extend_from_slice(br#"{"fw_ver":"v1.0.49-ow","wifi_ssid":"Net"#);
        sys_payload.extend_from_slice(&[0x00, 0x07, 0x0A, 0x0D, 0x1B]);
        sys_payload.extend_from_slice(br#"Home"}"#);

        let sys_reading =
            parse_telemetry(&packet("P1M5/P183B0BC/sys/config", &sys_payload)).unwrap();
        let sys_fields = fields_map(&sys_reading);
        assert_eq!(
            sys_fields.get("wifi_ssid").copied(),
            Some(&FieldValue::String("Net     Home".into()))
        );
        let sys_lp = sys_reading.to_line_protocol("readings");
        assert!(!sys_lp.contains('\n'));
        assert!(!sys_lp.contains('\r'));
        assert!(!sys_lp.contains('\0'));
    }

    #[test]
    fn test_ac2_4_corrupt_numeric_and_empty_payloads_rejected() {
        // Truncated JSON
        let err = parse_telemetry(&packet(
            "P1M5/P1851D28/data/readings",
            br#"{"1-0:1.7.0":{"value":"#,
        ))
        .unwrap_err();
        assert!(err.starts_with("JSON: "), "unexpected error: {err}");

        // Control byte inside numeric literal must fail closed (becomes `2 30.5`, NOT `230.5`)
        let err_nul_num = parse_telemetry(&packet(
            "P1M5/P1851D28/data/readings",
            b"{\"1-0:32.7.0\":{\"value\":2\x0030.5}}",
        ))
        .unwrap_err();
        assert!(
            err_nul_num.starts_with("JSON: "),
            "unexpected error: {err_nul_num}"
        );

        // Non-UTF-8 byte inside numeric literal must fail closed
        let err_utf8_num = parse_telemetry(&packet(
            "P1M5/P1851D28/data/readings",
            b"{\"1-0:32.7.0\":{\"value\":2\xFF30.5}}",
        ))
        .unwrap_err();
        assert!(
            err_utf8_num.starts_with("JSON: "),
            "unexpected error: {err_utf8_num}"
        );

        // Empty JSON object or unrecognized keys only on /data/ still fails
        assert!(parse_telemetry(&packet("P1M5/P1851D28/data/readings", b"{}")).is_err());
        assert!(parse_telemetry(&packet(
            "P1M5/P1851D28/data/readings",
            b"{\"unknown_key\":\"val\xFF\"}"
        ))
        .is_err());

        // Control byte splitting fractional digits in a numeric literal must fail closed
        let err_frac_num = parse_telemetry(&packet(
            "P1M5/P1851D28/data/readings",
            b"{\"1-0:32.7.0\":{\"value\":230.\x0A5}}",
        ))
        .unwrap_err();
        assert!(
            err_frac_num.starts_with("JSON: "),
            "unexpected error: {err_frac_num}"
        );
    }

    #[test]
    fn test_ac2_3_all_ascii_control_bytes_0x00_to_0x1f_sanitized() {
        let mut sys_payload = Vec::new();
        sys_payload.extend_from_slice(br#"{"fw_ver":"v1.0.49-ow","wifi_ssid":"A"#);
        for b in 0x00u8..=0x1Fu8 {
            sys_payload.push(b);
        }
        sys_payload.extend_from_slice(br#"B"}"#);

        let reading = parse_telemetry(&packet("P1M5/P183B0BC/sys/config", &sys_payload)).unwrap();
        let fields = fields_map(&reading);
        let expected = format!("A{}B", " ".repeat(32));
        assert_eq!(
            fields.get("wifi_ssid").copied(),
            Some(&FieldValue::String(expected))
        );

        let lp = reading.to_line_protocol("readings");
        assert!(!lp.chars().any(|c| matches!(c, '\x00'..='\x1F')));
    }

    /// Strict InfluxDB Line Protocol validator for a single-line reading containing
    /// a quoted string field `field_name="..."`.
    /// Verifies zero control chars, single line, valid `\\` / `\"` escaping inside
    /// quotes, and clean delimiter termination (`','` or `' <timestamp>'`).
    fn assert_safe_lp_string_field(lp: &str, field_name: &str) -> String {
        assert_eq!(lp.lines().count(), 1, "LP must be a single line: {lp:?}");
        assert!(
            !lp.chars().any(|c| matches!(c, '\x00'..='\x1F')),
            "LP must not contain ASCII control chars: {lp:?}"
        );

        let prefix = format!("{field_name}=\"");
        let start = lp
            .find(&prefix)
            .unwrap_or_else(|| panic!("missing field {prefix} in LP: {lp:?}"))
            + prefix.len();
        let mut chars = lp[start..].chars();
        let mut decoded = String::new();
        let mut closed = false;

        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    let next = chars.next().unwrap_or_else(|| {
                        panic!("dangling trailing backslash in LP string: {lp:?}")
                    });
                    assert!(
                        next == '\\' || next == '"',
                        "unexpected escape \\{next} in LP string: {lp:?}"
                    );
                    decoded.push(next);
                }
                '"' => {
                    closed = true;
                    break;
                }
                _ => decoded.push(ch),
            }
        }

        assert!(closed, "unterminated LP string field in: {lp:?}");
        let rest: String = chars.collect();
        assert!(
            rest.starts_with(',')
                || (rest.starts_with(' ')
                    && rest.len() > 1
                    && rest[1..].chars().all(|c| c.is_ascii_digit())),
            "LP string breakout detected — unexpected suffix {rest:?} in: {lp:?}"
        );
        decoded
    }

    #[test]
    fn test_escape_lp_string_prevents_quote_backslash_and_control_breakout() {
        assert_eq!(escape_lp_string(r"trailing\"), r"trailing\\");
        assert_eq!(escape_lp_string(r#"a\"b"#), r#"a\\\"b"#);
        assert_eq!(escape_lp_string(r"a\\b"), r"a\\\\b");
        assert_eq!(escape_lp_string("line1\nline2\r\0\t"), "line1 line2   ");

        let breakout = "a\\\" 1\np1_dongles,ow_id=p1m5_VICTIM w_delivered=9999 1\n#";
        let reading = ParsedReading {
            measurement: None,
            ow_id: "p1m5_ATTACKER".into(),
            device_type: "P1M5".into(),
            sn_or_mac: "ATTACKER".into(),
            tags: Vec::new(),
            fields: vec![
                ("wifi_ssid".into(), FieldValue::String(breakout.into())),
                ("fw".into(), FieldValue::String(r"v1.0.49\".into())),
            ],
            timestamp_ns: 1766180000000000000,
        };

        let lp = reading.to_line_protocol("p1_dongles");
        let decoded_ssid = assert_safe_lp_string_field(&lp, "wifi_ssid");
        assert_eq!(
            decoded_ssid,
            "a\\\" 1 p1_dongles,ow_id=p1m5_VICTIM w_delivered=9999 1 #"
        );
        let decoded_fw = assert_safe_lp_string_field(&lp, "fw");
        assert_eq!(decoded_fw, r"v1.0.49\");
        assert!(lp.ends_with(" 1766180000000000000"));
    }

    #[test]
    fn test_p1m5_json_lp_injection_blocked_on_fast_and_fallback_paths() {
        // 1. Clean JSON fast path (`serde_json::from_slice`):
        //    - Exact `\"` + `\n` breakout payload
        //    - Trailing `\` in another string field
        //    - JSON-escaped `\n`, `\r`, `\u0000`
        let fast_payload = br#"{"wifi_ssid":"a\\\" 1\np1_dongles,ow_id=p1m5_VICTIM w_delivered=9999 1\n#","fw_ver":"v1\\","customer":"c\r\n\u0000end"}"#;
        let fast_reading =
            parse_telemetry(&packet("P1M5/P1851D28/sys/config", fast_payload)).unwrap();
        let fast_lp = fast_reading.to_line_protocol("p1_dongles");
        assert_eq!(
            assert_safe_lp_string_field(&fast_lp, "wifi_ssid"),
            "a\\\" 1 p1_dongles,ow_id=p1m5_VICTIM w_delivered=9999 1 #"
        );
        assert_eq!(assert_safe_lp_string_field(&fast_lp, "fw"), r"v1\");
        assert_eq!(assert_safe_lp_string_field(&fast_lp, "customer"), "c   end");

        // 2. Sanitization fallback path (raw 0xFF invalid UTF-8 + raw 0x07 control byte
        //    forces `parse_p1m5_json` fallback alongside JSON-escaped breakout sequences):
        let mut fallback_payload = Vec::new();
        fallback_payload.extend_from_slice(
            br#"{"wifi_ssid":"a\\\" 1\np1_dongles,ow_id=p1m5_VICTIM w_delivered=9999 1\n#"#,
        );
        fallback_payload.extend_from_slice(&[0xFF, 0x07]);
        fallback_payload.extend_from_slice(br#"","fw_ver":"v1\\","customer":"c\r\n\u0000end"}"#);

        // Confirm `from_slice` genuinely rejects it so the fallback path is exercised.
        assert!(serde_json::from_slice::<serde_json::Value>(&fallback_payload).is_err());

        let fallback_reading =
            parse_telemetry(&packet("P1M5/P1851D28/sys/config", &fallback_payload)).unwrap();
        let fallback_lp = fallback_reading.to_line_protocol("p1_dongles");
        assert_eq!(
            assert_safe_lp_string_field(&fallback_lp, "wifi_ssid"),
            "a\\\" 1 p1_dongles,ow_id=p1m5_VICTIM w_delivered=9999 1 #\u{FFFD} "
        );
        assert_eq!(assert_safe_lp_string_field(&fallback_lp, "fw"), r"v1\");
        assert_eq!(
            assert_safe_lp_string_field(&fallback_lp, "customer"),
            "c   end"
        );
    }

    #[test]
    fn test_escape_lp_tag_hardening_against_trailing_backslash_and_control_chars() {
        assert_eq!(escape_lp_tag("normal_id-01"), "normal_id-01");
        assert_eq!(escape_lp_tag("a,b=c d"), r"a\,b\=c\ d");
        assert_eq!(escape_lp_tag(r"p1m5_ABC\"), "p1m5_ABC");
        assert_eq!(escape_lp_tag(r"p1m5_ABC\\\"), "p1m5_ABC");
        assert_eq!(escape_lp_tag("p1m5_ABC\\\n\r\0\x1B"), "p1m5_ABC");
        assert_eq!(escape_lp_tag(r"\\\"), "");

        let reading = ParsedReading {
            measurement: None,
            ow_id: r"p1m5_TEST\".into(),
            device_type: r"P1M5\".into(),
            sn_or_mac: "TEST".into(),
            tags: vec![
                ("channel".into(), r"0\".into()),
                ("empty_after_strip".into(), r"\\\".into()),
            ],
            fields: vec![("v_l1".into(), FieldValue::Float(230.0))],
            timestamp_ns: 42_000_000_000,
        };
        let lp = reading.to_line_protocol("p1_dongles");
        assert_eq!(
            lp,
            "p1_dongles,ow_id=p1m5_TEST,device_type=P1M5,channel=0 v_l1=230 42000000000"
        );
    }
}
