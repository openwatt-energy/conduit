use crate::devices::DEVICE_TELEMETRY_MEASUREMENT;
use crate::parser::{FieldValue, ParsedReading};
use serde::Serialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// Maximum incoming payload size for `P1M5/{p1_id}/lan/{sub_id}/telemetry`.
pub const MAX_LAN_TELEMETRY_PAYLOAD_BYTES: usize = 2048;

/// Maximum incoming payload size for `P1M5/{p1_id}/lan/discovered`.
pub const MAX_LAN_DISCOVERED_PAYLOAD_BYTES: usize = 4096;

/// Maximum incoming payload size for `P1M5/{p1_id}/lan/config`.
pub const MAX_LAN_CONFIG_PAYLOAD_BYTES: usize = 4096;

/// Maximum dynamic telemetry fields permitted in a single LAN telemetry message.
pub const MAX_LAN_DYNAMIC_FIELDS: usize = 32;

/// Maximum byte length of a printable-ASCII dynamic string telemetry field.
pub const MAX_LAN_STRING_FIELD_BYTES: usize = 64;

/// Cache TTL for `lan_discovered` and `lan_config` snapshots (5 minutes).
pub const LAN_CACHE_TTL_SECS: u64 = 300;
pub const LAN_CACHE_TTL: Duration = Duration::from_secs(LAN_CACHE_TTL_SECS);

/// Maximum distinct gateways tracked in bounded LAN caches and sub-device tracker.
pub const MAX_LAN_GATEWAYS: usize = 1024;

/// Maximum discovered LAN devices retained per gateway snapshot.
pub const MAX_LAN_DISCOVERED_DEVICES: usize = 32;

/// Maximum configured LAN devices retained per gateway config snapshot.
pub const MAX_LAN_CONFIG_DEVICES: usize = 8;

/// Maximum register definitions retained per configured LAN device.
pub const MAX_LAN_CONFIG_REGS_PER_DEVICE: usize = 16;

/// Maximum HTTP endpoints retained per configured LAN HTTP device.
pub const MAX_LAN_CONFIG_ENDPOINTS_PER_DEVICE: usize = 3;

/// Maximum HTTP field mappings retained per configured LAN HTTP device.
pub const MAX_LAN_CONFIG_FIELDS_PER_DEVICE: usize = 16;

/// Maximum characters retained in sanitized `lan_config.detail`.
pub const MAX_LAN_CONFIG_DETAIL_CHARS: usize = 128;

/// Maximum distinct `sub_id`s allowed per gateway within `LAN_SUBDEVICE_TTL`.
pub const MAX_LAN_SUBDEVICES_PER_GATEWAY: usize = 16;

/// Rolling TTL window for per-gateway `sub_id` cardinality tracking (1 hour).
pub const LAN_SUBDEVICE_TTL_SECS: u64 = 3600;
pub const LAN_SUBDEVICE_TTL: Duration = Duration::from_secs(LAN_SUBDEVICE_TTL_SECS);

/// Default `adapter` tag when omitted or unrecognized (valid syntax).
pub const DEFAULT_LAN_ADAPTER: &str = "p1m5_lan_modbus";

/// Allowlisted `adapter` tags for P1M5 LAN sub-device telemetry (prevents tag cardinality explosion).
pub const ALLOWED_LAN_ADAPTERS: &[&str] = &[
    "p1m5_lan_modbus",
    "sma_modbus_tcp",
    "sunspec_modbus_tcp",
    "soliseco_modbus_tcp",
    "p1m5_lan_http",
    "tesla_wc3_http",
    "soliseco_boiler_http",
    "soliseco_http",
    "fronius_solar_api",
    "alfen_modbus_tcp",
    "peblar_modbus_tcp",
    "huawei_modbus_tcp",
    "goodwe_modbus_tcp",
    "sungrow_modbus_tcp",
];

const ALLOWED_DISCOVERED_STATUSES: &[&str] = &["ok", "busy", "rate_limited", "wifi_disconnected"];
const ALLOWED_DISCOVERED_PROTOS: &[&str] = &[
    "sma",
    "sunspec",
    "modbus_tcp",
    "http",
    "tesla_wc3",
    "soliseco",
    "fronius",
];
const ALLOWED_CONFIG_STATUSES: &[&str] = &["ok", "error"];
const ALLOWED_CONFIG_EVENTS: &[&str] =
    &["get", "set", "upserted", "deleted", "cleared", "ip_healed"];
const ALLOWED_CONFIG_PROTOS: &[&str] = &["modbus_tcp", "http_json"];
const ALLOWED_HTTP_FIELD_TYPES: &[&str] = &["num", "bool", "str"];

/// Parsed route for an incoming `P1M5/{p1_id}/lan/...` PUBLISH topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P1m5LanTopic<'a> {
    Telemetry { p1_id: &'a str, sub_id: &'a str },
    Discovered { p1_id: &'a str },
    Config { p1_id: &'a str },
    Other { p1_id: &'a str },
}

/// Exact segment parser for `P1M5/{p1_id}/lan/*` topics.
///
/// Must be called **before** generic `/data` and `/sys` substring routing so
/// `sub_id == "data"` or `"sys"` never misroutes into P1 DSMR/JSON handlers.
pub fn parse_p1m5_lan_topic(topic: &str) -> Option<P1m5LanTopic<'_>> {
    let mut parts = topic.split('/');
    let prefix = parts.next()?;
    if prefix != "P1M5" {
        return None;
    }
    let p1_id = parts.next()?;
    if p1_id.is_empty() {
        return None;
    }
    let lan = parts.next()?;
    if lan != "lan" {
        return None;
    }

    match (parts.next(), parts.next(), parts.next()) {
        (Some("discovered"), None, None) => Some(P1m5LanTopic::Discovered { p1_id }),
        (Some("config"), None, None) => Some(P1m5LanTopic::Config { p1_id }),
        (Some(sub_id), Some("telemetry"), None) => Some(P1m5LanTopic::Telemetry { p1_id, sub_id }),
        _ => Some(P1m5LanTopic::Other { p1_id }),
    }
}

/// Validate LAN sub-device identifier: `^[a-zA-Z0-9_-]{4,32}$` (ASCII only).
pub fn is_valid_sub_id(s: &str) -> bool {
    (4..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validate adapter tag syntax: `^[a-z0-9_-]{2,24}$`.
pub fn is_valid_adapter_syntax(s: &str) -> bool {
    (2..=24).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Validate error code syntax: `^[a-z0-9_]{1,32}$`.
pub fn is_valid_err_code(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Validate dynamic telemetry field key: `^[a-z][a-z0-9_]{0,31}$`.
pub fn is_valid_field_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Validate discovery `req_id`: `^[a-zA-Z0-9_-]{1,24}$`.
pub fn is_valid_req_id(s: &str) -> bool {
    (1..=24).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validate device serial string (`^[a-zA-Z0-9_-]{1,32}$` when `allow_empty` is false,
/// or `^[a-zA-Z0-9_-]{0,32}$` when `allow_empty` is true).
pub fn is_valid_serial(s: &str, allow_empty: bool) -> bool {
    if s.is_empty() {
        return allow_empty;
    }
    s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validate register data-type label: `^[a-z0-9_]{1,16}$`.
fn is_valid_reg_type(s: &str) -> bool {
    (1..=16).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Returns `true` iff every byte is printable ASCII (`0x20..=0x7E`).
pub fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// Strict RFC1918 private IPv4 address validator.
///
/// Accepts ONLY `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`.
/// Rejects public IPs, loopback (`127/8`), link-local (`169.254/16`), CGNAT (`100.64/10`),
/// multicast (`224/4`), `0/8`, `240/4`, `255.255.255.255`, and malformed IP strings.
pub fn is_rfc1918_ipv4(s: &str) -> bool {
    let Ok(ip) = s.parse::<Ipv4Addr>() else {
        return false;
    };
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

/// Validate `<rfc1918_ipv4>/<prefix>` with `8 <= prefix <= 32`.
pub fn is_valid_rfc1918_subnet(s: &str) -> bool {
    let Some((ip_part, prefix_part)) = s.split_once('/') else {
        return false;
    };
    if !is_rfc1918_ipv4(ip_part) {
        return false;
    }
    if prefix_part.is_empty() || !prefix_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(prefix_part.parse::<u8>(), Ok(8..=32))
}

/// Allowed LAN TCP port (`80` local HTTP, `502` Modbus TCP, or unprivileged `>= 1024`).
pub fn is_allowed_lan_port(port: u16) -> bool {
    port == 80 || port == 502 || port >= 1024
}

/// Validate local HTTP request path: `^/[a-zA-Z0-9/_.-]{1,64}$`, no `..`, no `//`.
pub fn is_valid_http_path(s: &str) -> bool {
    if !s.starts_with('/') || !(2..=65).contains(&s.len()) {
        return false;
    }
    if s.contains("..") || s.contains("//") {
        return false;
    }
    s.as_bytes()[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-'))
}

/// Validate dot-separated JSON extraction path: 1..=35 bytes, 1..=6 non-empty `[a-zA-Z0-9_-]` segments.
pub fn is_valid_json_path(s: &str) -> bool {
    if !(1..=35).contains(&s.len()) {
        return false;
    }
    let mut seg_count = 0usize;
    for seg in s.split('.') {
        seg_count += 1;
        if seg.is_empty()
            || seg_count > 6
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return false;
        }
    }
    seg_count >= 1
}

/// Validate discovery `model_name`: `^[a-zA-Z0-9_ .-]{1,32}$`.
pub fn is_valid_model_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
}

/// Validate discovery `part_number`: `^[a-zA-Z0-9_.-]{1,32}$`.
pub fn is_valid_part_number(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Validate discovery `fw_version`: `^[a-zA-Z0-9_.+-]{1,32}$`.
pub fn is_valid_fw_version(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
}

fn sanitize_detail(raw: &str) -> String {
    raw.bytes()
        .filter(|b| (0x20..=0x7E).contains(b))
        .take(MAX_LAN_CONFIG_DETAIL_CHARS)
        .map(char::from)
        .collect()
}

fn resolve_lan_adapter(raw: Option<&serde_json::Value>) -> Result<&'static str, String> {
    match raw {
        None | Some(serde_json::Value::Null) => Ok(DEFAULT_LAN_ADAPTER),
        Some(serde_json::Value::String(s)) => {
            if !is_valid_adapter_syntax(s) {
                return Err(format!("invalid LAN adapter syntax: '{s}'"));
            }
            if let Some(&allowed) = ALLOWED_LAN_ADAPTERS.iter().find(|&&a| a == s.as_str()) {
                Ok(allowed)
            } else {
                debug!(
                    adapter = %s,
                    fallback = DEFAULT_LAN_ADAPTER,
                    "unrecognized LAN adapter; falling back to default"
                );
                Ok(DEFAULT_LAN_ADAPTER)
            }
        }
        Some(_) => Err("field 'adapter' must be a string".to_string()),
    }
}

/// Parse and normalize a `P1M5/{p1_id}/lan/{sub_id}/telemetry` JSON payload into
/// a `device_telemetry` InfluxDB `ParsedReading`.
pub fn parse_lan_telemetry(
    topic_sub_id: &str,
    gateway_id: &str,
    payload: &[u8],
    timestamp_ns: i64,
) -> Result<ParsedReading, String> {
    if !is_valid_sub_id(topic_sub_id) {
        return Err(format!("invalid LAN sub_id: '{topic_sub_id}'"));
    }

    let json: serde_json::Value =
        serde_json::from_slice(payload).map_err(|e| format!("invalid LAN telemetry JSON: {e}"))?;

    let obj = json
        .as_object()
        .ok_or_else(|| "LAN telemetry payload must be a JSON object".to_string())?;

    // If payload includes "sub_id", it MUST match the topic segment verbatim.
    if let Some(val) = obj.get("sub_id") {
        match val.as_str() {
            Some(s) if s == topic_sub_id => {}
            Some(s) => {
                return Err(format!(
                    "payload sub_id '{s}' does not match topic sub_id '{topic_sub_id}'"
                ));
            }
            None => return Err("field 'sub_id' must be a string".to_string()),
        }
    }

    let online = obj
        .get("online")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| "missing required boolean field 'online'".to_string())?;

    let adapter = resolve_lan_adapter(obj.get("adapter"))?;

    let mut fields: Vec<(String, FieldValue)> = Vec::with_capacity(obj.len().min(36));
    fields.push(("online".to_string(), FieldValue::Boolean(online)));

    if let Some(val) = obj.get("err") {
        if !val.is_null() {
            let err_str = val
                .as_str()
                .ok_or_else(|| "field 'err' must be a string".to_string())?;
            if !is_valid_err_code(err_str) {
                return Err(format!("invalid LAN error code: '{err_str}'"));
            }
            fields.push(("err".to_string(), FieldValue::String(err_str.to_string())));
        }
    }

    if let Some(val) = obj.get("ip") {
        if !val.is_null() {
            let ip_str = val
                .as_str()
                .ok_or_else(|| "field 'ip' must be a string".to_string())?;
            if !is_rfc1918_ipv4(ip_str) {
                return Err(format!("non-RFC1918 or invalid LAN ip: '{ip_str}'"));
            }
            fields.push(("ip".to_string(), FieldValue::String(ip_str.to_string())));
        }
    }

    let mut dynamic_count: usize = 0;
    for (key, val) in obj {
        if matches!(
            key.as_str(),
            "ts" | "sub_id" | "adapter" | "online" | "err" | "ip"
        ) {
            continue;
        }

        dynamic_count += 1;
        if dynamic_count > MAX_LAN_DYNAMIC_FIELDS {
            return Err(format!(
                "too many dynamic telemetry fields (max {MAX_LAN_DYNAMIC_FIELDS})"
            ));
        }

        if !is_valid_field_key(key) {
            return Err(format!("invalid LAN telemetry field key: '{key}'"));
        }

        match val {
            serde_json::Value::Number(n) => {
                if let Some(f) = n.as_f64().filter(|v| v.is_finite()) {
                    fields.push((key.clone(), FieldValue::Float(f)));
                }
            }
            serde_json::Value::Bool(b) => {
                fields.push((key.clone(), FieldValue::Boolean(*b)));
            }
            serde_json::Value::String(s) => {
                if !is_printable_ascii(s) {
                    return Err(format!(
                        "dynamic string field '{key}' contains non-printable ASCII"
                    ));
                }
                if s.len() > MAX_LAN_STRING_FIELD_BYTES {
                    return Err(format!(
                        "dynamic string field '{key}' exceeds {MAX_LAN_STRING_FIELD_BYTES} bytes"
                    ));
                }
                fields.push((key.clone(), FieldValue::String(s.clone())));
            }
            serde_json::Value::Null
            | serde_json::Value::Array(_)
            | serde_json::Value::Object(_) => {
                // Skip null / nested structures silently without failing the point.
            }
        }
    }

    Ok(ParsedReading {
        measurement: Some(DEVICE_TELEMETRY_MEASUREMENT.to_string()),
        ow_id: format!("dev_{topic_sub_id}"),
        device_type: String::new(),
        sn_or_mac: String::new(),
        tags: vec![
            ("gateway_id".to_string(), gateway_id.to_string()),
            ("adapter".to_string(), adapter.to_string()),
            ("channel".to_string(), "0".to_string()),
        ],
        fields,
        timestamp_ns,
    })
}

/// Sanitized single device entry from `P1M5/{p1_id}/lan/discovered`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LanDiscoveredDevice {
    pub ip: String,
    pub port: u16,
    pub proto: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_id: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modbus: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fw_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sunspec: Option<bool>,
}

/// Sanitized payload from `P1M5/{p1_id}/lan/discovered`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LanDiscoveredPayload {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub req_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_s: Option<u32>,
    pub deep: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts: Option<u64>,
    pub devices: Vec<LanDiscoveredDevice>,
}

/// Cached `lan_discovered` snapshot with monotonic storage timestamp.
#[derive(Debug, Clone)]
pub struct CachedLanDiscovered {
    pub gateway_id: String,
    pub client_id: String,
    pub received_at: String,
    pub stored_at: Instant,
    pub payload: LanDiscoveredPayload,
}

fn opt_u32_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<u32>, String> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("field '{key}' must be an unsigned integer"))?;
            u32::try_from(n)
                .map(Some)
                .map_err(|_| format!("field '{key}' out of u32 range"))
        }
    }
}

fn opt_u64_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<u64>, String> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("field '{key}' must be an unsigned integer")),
    }
}

fn opt_bool_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<bool>, String> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("field '{key}' must be a boolean")),
    }
}

fn parse_discovered_device(val: &serde_json::Value) -> Option<LanDiscoveredDevice> {
    let obj = val.as_object()?;
    let ip = obj.get("ip").and_then(|v| v.as_str())?;
    if !is_rfc1918_ipv4(ip) {
        warn!(ip = %ip, "skipping discovered LAN device with non-RFC1918 IP");
        return None;
    }

    let port = match obj.get("port") {
        None | Some(serde_json::Value::Null) => 502u16,
        Some(v) => {
            let Some(p) = v.as_u64().and_then(|n| u16::try_from(n).ok()) else {
                warn!(ip = %ip, "skipping discovered LAN device with invalid port");
                return None;
            };
            p
        }
    };
    if !is_allowed_lan_port(port) {
        warn!(ip = %ip, port = port, "skipping discovered LAN device with disallowed port");
        return None;
    }

    let Some(proto) = obj.get("proto").and_then(|v| v.as_str()) else {
        warn!(ip = %ip, "skipping discovered LAN device with missing proto");
        return None;
    };
    if !ALLOWED_DISCOVERED_PROTOS.contains(&proto) {
        warn!(ip = %ip, proto = %proto, "skipping discovered LAN device with disallowed proto");
        return None;
    }

    let unit_id = obj
        .get("unit_id")
        .and_then(|v| v.as_u64())
        .and_then(|n| u8::try_from(n).ok());
    let modbus = obj.get("modbus").and_then(|v| v.as_bool());
    let http = obj.get("http").and_then(|v| v.as_bool());
    let model_id = obj
        .get("model_id")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok());
    let model_name = obj
        .get("model_name")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_model_name(s))
        .map(str::to_string);
    let serial = obj
        .get("serial")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_serial(s, false))
        .map(str::to_string);
    let part_number = obj
        .get("part_number")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_part_number(s))
        .map(str::to_string);
    let fw_version = obj
        .get("fw_version")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_fw_version(s))
        .map(str::to_string);
    let api_version = obj
        .get("api_version")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok());
    let sunspec = obj.get("sunspec").and_then(|v| v.as_bool());

    Some(LanDiscoveredDevice {
        ip: ip.to_string(),
        port,
        proto: proto.to_string(),
        unit_id,
        modbus,
        http,
        model_id,
        model_name,
        serial,
        part_number,
        fw_version,
        api_version,
        sunspec,
    })
}

/// Parse and sanitize a `P1M5/{p1_id}/lan/discovered` JSON snapshot.
pub fn parse_lan_discovered(payload: &[u8]) -> Result<LanDiscoveredPayload, String> {
    let json: serde_json::Value =
        serde_json::from_slice(payload).map_err(|e| format!("invalid lan/discovered JSON: {e}"))?;
    let obj = json
        .as_object()
        .ok_or_else(|| "lan/discovered payload must be a JSON object".to_string())?;

    let status = obj
        .get("status")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing required string field 'status'".to_string())?;
    if !ALLOWED_DISCOVERED_STATUSES.contains(&status) {
        return Err(format!("invalid lan/discovered status: '{status}'"));
    }

    let req_id = match obj.get("req_id") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        Some(serde_json::Value::String(s)) => {
            if !is_valid_req_id(s) {
                return Err(format!("invalid req_id: '{s}'"));
            }
            Some(s.clone())
        }
        Some(_) => return Err("field 'req_id' must be a string".to_string()),
    };

    let retry_after_s = opt_u32_field(obj, "retry_after_s")?;
    let deep = opt_bool_field(obj, "deep")?.unwrap_or(false);
    let duration_ms = opt_u32_field(obj, "duration_ms")?;

    let subnet = match obj.get("subnet") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if is_valid_rfc1918_subnet(s) => Some(s.clone()),
        Some(_) => None,
    };

    let mut truncated = opt_bool_field(obj, "truncated")?.unwrap_or(false);
    let ts = opt_u64_field(obj, "ts")?;

    let mut devices = Vec::new();
    if let Some(dev_val) = obj.get("devices") {
        if !dev_val.is_null() {
            let arr = dev_val
                .as_array()
                .ok_or_else(|| "field 'devices' must be an array".to_string())?;
            if arr.len() > MAX_LAN_DISCOVERED_DEVICES {
                truncated = true;
            }
            for item in arr {
                if let Some(dev) = parse_discovered_device(item) {
                    if devices.len() >= MAX_LAN_DISCOVERED_DEVICES {
                        truncated = true;
                        break;
                    }
                    devices.push(dev);
                }
            }
        }
    }

    Ok(LanDiscoveredPayload {
        status: status.to_string(),
        req_id,
        retry_after_s,
        deep,
        duration_ms,
        subnet,
        truncated,
        ts,
        devices,
    })
}

/// Validated Modbus register tuple `[fc, addr, count, type, scale, key]`.
pub type LanConfigRegisterTuple = (u8, u16, u8, String, f64, String);

/// Validated HTTP JSON field mapping tuple `[ep_idx, json_path, type, scale, key]`.
pub type LanConfigHttpFieldTuple = (u8, String, String, f64, String);

/// Sanitized single device entry from `P1M5/{p1_id}/lan/config`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LanConfigDevice {
    pub sub_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    pub adapter: String,
    pub ip: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_id: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval_s: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reg_count: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_count: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_count: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fails: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regs: Option<Vec<LanConfigRegisterTuple>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<LanConfigHttpFieldTuple>>,
}

/// Sanitized payload from `P1M5/{p1_id}/lan/config`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LanConfigPayload {
    pub status: String,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_heap: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regs_omitted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<LanConfigDevice>>,
}

/// Cached `lan_config` ack/snapshot with monotonic storage timestamp.
#[derive(Debug, Clone)]
pub struct CachedLanConfig {
    pub gateway_id: String,
    pub client_id: String,
    pub received_at: String,
    pub stored_at: Instant,
    pub payload: LanConfigPayload,
}

fn parse_config_reg_tuple(val: &serde_json::Value) -> Option<LanConfigRegisterTuple> {
    let arr = val.as_array()?;
    if arr.len() != 6 {
        return None;
    }
    let fc = arr[0].as_u64().and_then(|n| u8::try_from(n).ok())?;
    let addr = arr[1].as_u64().and_then(|n| u16::try_from(n).ok())?;
    let count = arr[2].as_u64().and_then(|n| u8::try_from(n).ok())?;
    let reg_type = arr[3]
        .as_str()
        .filter(|s| is_valid_reg_type(s))?
        .to_string();
    let scale = arr[4].as_f64().filter(|f| f.is_finite())?;
    let key = arr[5]
        .as_str()
        .filter(|s| is_valid_field_key(s))?
        .to_string();
    Some((fc, addr, count, reg_type, scale, key))
}

fn parse_config_http_field_tuple(val: &serde_json::Value) -> Option<LanConfigHttpFieldTuple> {
    let arr = val.as_array()?;
    if arr.len() != 5 {
        return None;
    }
    let ep_idx = arr[0]
        .as_u64()
        .and_then(|n| u8::try_from(n).ok())
        .filter(|&idx| usize::from(idx) < MAX_LAN_CONFIG_ENDPOINTS_PER_DEVICE)?;
    let json_path = arr[1]
        .as_str()
        .filter(|s| is_valid_json_path(s))?
        .to_string();
    let field_type = arr[2]
        .as_str()
        .filter(|s| ALLOWED_HTTP_FIELD_TYPES.contains(s))?
        .to_string();
    let scale = arr[3]
        .as_f64()
        .filter(|f| f.is_finite() && *f != 0.0 && (field_type == "num" || *f == 1.0))?;
    let key = arr[4]
        .as_str()
        .filter(|s| is_valid_field_key(s))?
        .to_string();
    Some((ep_idx, json_path, field_type, scale, key))
}

fn parse_config_device(val: &serde_json::Value) -> Option<LanConfigDevice> {
    let obj = val.as_object()?;
    let sub_id = obj.get("sub_id").and_then(|v| v.as_str())?;
    if !is_valid_sub_id(sub_id) {
        warn!(sub_id = %sub_id, "skipping lan/config device with invalid sub_id");
        return None;
    }

    let proto = obj
        .get("proto")
        .and_then(|v| v.as_str())
        .filter(|s| ALLOWED_CONFIG_PROTOS.contains(s))
        .map(str::to_string);

    let adapter = obj.get("adapter").and_then(|v| v.as_str())?;
    if !is_valid_adapter_syntax(adapter) {
        warn!(sub_id = %sub_id, adapter = %adapter, "skipping lan/config device with invalid adapter");
        return None;
    }

    let ip = obj.get("ip").and_then(|v| v.as_str())?;
    if !is_rfc1918_ipv4(ip) {
        warn!(sub_id = %sub_id, ip = %ip, "skipping lan/config device with non-RFC1918 IP");
        return None;
    }

    let port = match obj.get("port") {
        None | Some(serde_json::Value::Null) => 502u16,
        Some(v) => {
            let Some(p) = v.as_u64().and_then(|n| u16::try_from(n).ok()) else {
                warn!(sub_id = %sub_id, "skipping lan/config device with invalid port");
                return None;
            };
            p
        }
    };
    if !is_allowed_lan_port(port) {
        warn!(sub_id = %sub_id, port = port, "skipping lan/config device with disallowed port");
        return None;
    }

    let unit_id = obj
        .get("unit_id")
        .and_then(|v| v.as_u64())
        .and_then(|n| u8::try_from(n).ok());
    let interval_s = obj
        .get("interval_s")
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok());
    let serial = obj
        .get("serial")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_serial(s, true))
        .map(str::to_string);
    let reg_count = obj
        .get("reg_count")
        .and_then(|v| v.as_u64())
        .and_then(|n| u8::try_from(n).ok());
    let endpoint_count = obj
        .get("endpoint_count")
        .and_then(|v| v.as_u64())
        .and_then(|n| u8::try_from(n).ok())
        .filter(|&c| usize::from(c) <= MAX_LAN_CONFIG_ENDPOINTS_PER_DEVICE);
    let field_count = obj
        .get("field_count")
        .and_then(|v| v.as_u64())
        .and_then(|n| u8::try_from(n).ok())
        .filter(|&c| usize::from(c) <= MAX_LAN_CONFIG_FIELDS_PER_DEVICE);
    let fails = obj
        .get("fails")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok());

    let regs = obj.get("regs").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(parse_config_reg_tuple)
            .take(MAX_LAN_CONFIG_REGS_PER_DEVICE)
            .collect::<Vec<_>>()
    });
    let endpoints = obj.get("endpoints").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str())
            .filter(|s| is_valid_http_path(s))
            .take(MAX_LAN_CONFIG_ENDPOINTS_PER_DEVICE)
            .map(str::to_string)
            .collect::<Vec<_>>()
    });
    let fields = obj.get("fields").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(parse_config_http_field_tuple)
            .take(MAX_LAN_CONFIG_FIELDS_PER_DEVICE)
            .collect::<Vec<_>>()
    });

    Some(LanConfigDevice {
        sub_id: sub_id.to_string(),
        proto,
        adapter: adapter.to_string(),
        ip: ip.to_string(),
        port,
        unit_id,
        interval_s,
        serial,
        reg_count,
        endpoint_count,
        field_count,
        fails,
        regs,
        endpoints,
        fields,
    })
}

/// Parse and sanitize a `P1M5/{p1_id}/lan/config` ack/snapshot JSON payload.
pub fn parse_lan_config(payload: &[u8]) -> Result<LanConfigPayload, String> {
    let json: serde_json::Value =
        serde_json::from_slice(payload).map_err(|e| format!("invalid lan/config JSON: {e}"))?;
    let obj = json
        .as_object()
        .ok_or_else(|| "lan/config payload must be a JSON object".to_string())?;

    let status = obj
        .get("status")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing required string field 'status'".to_string())?;
    if !ALLOWED_CONFIG_STATUSES.contains(&status) {
        return Err(format!("invalid lan/config status: '{status}'"));
    }

    let event = obj
        .get("event")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing required string field 'event'".to_string())?;
    if !ALLOWED_CONFIG_EVENTS.contains(&event) {
        return Err(format!("invalid lan/config event: '{event}'"));
    }

    let ts = opt_u64_field(obj, "ts")?;
    let free_heap = opt_u32_field(obj, "free_heap")?;

    let count = match obj.get("count") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| "field 'count' must be an unsigned integer".to_string())?;
            let c = u8::try_from(n).map_err(|_| "field 'count' out of u8 range".to_string())?;
            if usize::from(c) > MAX_LAN_CONFIG_DEVICES {
                return Err(format!(
                    "field 'count' {c} exceeds maximum {MAX_LAN_CONFIG_DEVICES}"
                ));
            }
            Some(c)
        }
    };

    let regs_omitted = opt_bool_field(obj, "regs_omitted")?;

    let error = match obj.get("error") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        Some(serde_json::Value::String(s)) => {
            if !is_valid_err_code(s) {
                return Err(format!("invalid lan/config error code: '{s}'"));
            }
            Some(s.clone())
        }
        Some(_) => return Err("field 'error' must be a string".to_string()),
    };

    let detail = match obj.get("detail") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => {
            let clean = sanitize_detail(s);
            if clean.is_empty() {
                None
            } else {
                Some(clean)
            }
        }
        Some(_) => return Err("field 'detail' must be a string".to_string()),
    };

    let devices = match obj.get("devices") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| "field 'devices' must be an array".to_string())?;
            let sanitized: Vec<LanConfigDevice> = arr
                .iter()
                .filter_map(parse_config_device)
                .take(MAX_LAN_CONFIG_DEVICES)
                .collect();
            Some(sanitized)
        }
    };

    Ok(LanConfigPayload {
        status: status.to_string(),
        event: event.to_string(),
        ts,
        free_heap,
        count,
        regs_omitted,
        error,
        detail,
        devices,
    })
}

/// Trait for cached values carrying a monotonic `Instant` timestamp.
pub trait HasStoredAt {
    fn stored_at(&self) -> Instant;
}

impl HasStoredAt for CachedLanDiscovered {
    fn stored_at(&self) -> Instant {
        self.stored_at
    }
}

impl HasStoredAt for CachedLanConfig {
    fn stored_at(&self) -> Instant {
        self.stored_at
    }
}

/// Bounded in-memory TTL cache keyed by canonical gateway `ow_id`.
///
/// On insert at capacity for a new key:
/// 1. Purges all entries with `elapsed >= ttl`.
/// 2. If still at capacity, evicts the entry with the oldest `stored_at`.
#[derive(Debug, Clone)]
pub struct BoundedTtlCache<T> {
    entries: HashMap<String, T>,
    max_entries: usize,
    ttl: Duration,
}

impl<T: HasStoredAt> BoundedTtlCache<T> {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
            ttl,
        }
    }

    pub fn insert(&mut self, key: String, value: T) {
        self.insert_at(key, value, Instant::now());
    }

    pub fn insert_at(&mut self, key: String, value: T, now: Instant) {
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            self.entries
                .retain(|_, v| now.saturating_duration_since(v.stored_at()) < self.ttl);
            if self.entries.len() >= self.max_entries {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by(|(ka, va), (kb, vb)| {
                        va.stored_at().cmp(&vb.stored_at()).then_with(|| ka.cmp(kb))
                    })
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }
        self.entries.insert(key, value);
    }

    /// Look up `key` if present and still fresh (`elapsed < ttl`).
    /// Returns `(entry, age_secs)`.
    pub fn get_fresh(&self, key: &str) -> Option<(&T, u64)> {
        self.get_fresh_at(key, Instant::now())
    }

    pub fn get_fresh_at(&self, key: &str, now: Instant) -> Option<(&T, u64)> {
        let entry = self.entries.get(key)?;
        let elapsed = now.saturating_duration_since(entry.stored_at());
        if elapsed < self.ttl {
            Some((entry, elapsed.as_secs()))
        } else {
            None
        }
    }

    /// Count currently non-expired entries.
    pub fn count_fresh(&self) -> usize {
        self.count_fresh_at(Instant::now())
    }

    pub fn count_fresh_at(&self, now: Instant) -> usize {
        self.entries
            .values()
            .filter(|v| now.saturating_duration_since(v.stored_at()) < self.ttl)
            .count()
    }
}

/// Bounded per-gateway distinct `sub_id` cardinality tracker (prevents InfluxDB cardinality DoS).
#[derive(Debug, Clone)]
pub struct GatewaySubdeviceTracker {
    gateways: HashMap<String, HashMap<String, Instant>>,
    max_gateways: usize,
    max_subdevices_per_gateway: usize,
    ttl: Duration,
}

impl GatewaySubdeviceTracker {
    pub fn new(max_gateways: usize, max_subdevices_per_gateway: usize, ttl: Duration) -> Self {
        Self {
            gateways: HashMap::new(),
            max_gateways,
            max_subdevices_per_gateway,
            ttl,
        }
    }

    pub fn check_and_record(&mut self, gateway_id: &str, sub_id: &str) -> bool {
        self.check_and_record_at(gateway_id, sub_id, Instant::now())
    }

    pub fn check_and_record_at(&mut self, gateway_id: &str, sub_id: &str, now: Instant) -> bool {
        if !self.gateways.contains_key(gateway_id) && self.gateways.len() >= self.max_gateways {
            self.gateways.retain(|_, subs| {
                subs.retain(|_, t| now.saturating_duration_since(*t) < self.ttl);
                !subs.is_empty()
            });

            if self.gateways.len() >= self.max_gateways {
                if let Some(oldest_gw) = self
                    .gateways
                    .iter()
                    .min_by(|(ka, sa), (kb, sb)| {
                        let max_a = sa.values().max().copied();
                        let max_b = sb.values().max().copied();
                        max_a.cmp(&max_b).then_with(|| ka.cmp(kb))
                    })
                    .map(|(k, _)| k.clone())
                {
                    self.gateways.remove(&oldest_gw);
                }
            }
        }

        let subs = self.gateways.entry(gateway_id.to_string()).or_default();
        subs.retain(|_, t| now.saturating_duration_since(*t) < self.ttl);

        if let Some(ts) = subs.get_mut(sub_id) {
            *ts = now;
            return true;
        }

        if subs.len() >= self.max_subdevices_per_gateway {
            return false;
        }

        subs.insert(sub_id.to_string(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_p1m5_lan_topic_variants_and_data_collision() {
        assert_eq!(
            parse_p1m5_lan_topic("P1M5/P1855EA8/lan/sma_3001234567/telemetry"),
            Some(P1m5LanTopic::Telemetry {
                p1_id: "P1855EA8",
                sub_id: "sma_3001234567",
            })
        );
        // Critical routing trap: sub_id == "data" or "sys" MUST match LAN Telemetry
        assert_eq!(
            parse_p1m5_lan_topic("P1M5/P1855EA8/lan/data/telemetry"),
            Some(P1m5LanTopic::Telemetry {
                p1_id: "P1855EA8",
                sub_id: "data",
            })
        );
        assert_eq!(
            parse_p1m5_lan_topic("P1M5/P1855EA8/lan/sys1/telemetry"),
            Some(P1m5LanTopic::Telemetry {
                p1_id: "P1855EA8",
                sub_id: "sys1",
            })
        );
        assert_eq!(
            parse_p1m5_lan_topic("P1M5/P1855EA8/lan/discovered"),
            Some(P1m5LanTopic::Discovered { p1_id: "P1855EA8" })
        );
        assert_eq!(
            parse_p1m5_lan_topic("P1M5/d4d4da855ea8/lan/config"),
            Some(P1m5LanTopic::Config {
                p1_id: "d4d4da855ea8"
            })
        );
        // Unknown lan/* subtopics map to Other (never fall through to /data or /sys)
        assert_eq!(
            parse_p1m5_lan_topic("P1M5/P1855EA8/lan/unknown"),
            Some(P1m5LanTopic::Other { p1_id: "P1855EA8" })
        );
        assert_eq!(
            parse_p1m5_lan_topic("P1M5/P1855EA8/lan/data/extra"),
            Some(P1m5LanTopic::Other { p1_id: "P1855EA8" })
        );
        // Non-LAN topics return None
        assert_eq!(parse_p1m5_lan_topic("P1M5/P1855EA8/data/readings"), None);
        assert_eq!(parse_p1m5_lan_topic("P1M5/P1855EA8/sys/config"), None);
        assert_eq!(parse_p1m5_lan_topic("DEV/plug01/status/switch:0"), None);
        assert_eq!(parse_p1m5_lan_topic("BEPR/3030f9fd9234/data"), None);
        assert_eq!(parse_p1m5_lan_topic("P1M5//lan/discovered"), None);
    }

    #[test]
    fn test_is_rfc1918_ipv4_and_subnet() {
        for valid in [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.1.42",
        ] {
            assert!(is_rfc1918_ipv4(valid), "expected valid RFC1918 IP: {valid}");
        }

        for invalid in [
            "0.0.0.0",
            "255.255.255.255",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.167.1.1",
            "192.169.1.1",
            "8.8.8.8",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "not-an-ip",
            "192.168.1.42 ",
            " 192.168.1.42",
            "192.168.1.999",
        ] {
            assert!(
                !is_rfc1918_ipv4(invalid),
                "expected invalid RFC1918 IP: {invalid}"
            );
        }

        assert!(is_valid_rfc1918_subnet("192.168.1.0/24"));
        assert!(is_valid_rfc1918_subnet("10.0.0.0/8"));
        assert!(is_valid_rfc1918_subnet("172.16.4.12/32"));
        assert!(!is_valid_rfc1918_subnet("192.168.1.0/7"));
        assert!(!is_valid_rfc1918_subnet("192.168.1.0/33"));
        assert!(!is_valid_rfc1918_subnet("8.8.8.0/24"));
        assert!(!is_valid_rfc1918_subnet("192.168.1.0"));
        assert!(!is_valid_rfc1918_subnet("192.168.1.0/+24"));
    }

    #[test]
    fn test_parse_lan_telemetry_online_full_and_float_consistency() {
        let payload = br#"{
            "ts": 123475,
            "sub_id": "sma_3001234567",
            "adapter": "sma_modbus_tcp",
            "ip": "192.168.1.42",
            "online": true,
            "ac_power_w": 3420,
            "daily_yield_wh": 12450,
            "total_yield_wh": 18423100,
            "dc_power_s1_w": 1810,
            "dc_power_s2_w": 1650,
            "grid_voltage_l1_v": 236,
            "status_code": 307,
            "extra_null": null,
            "nested_obj": {"a": 1},
            "nested_arr": [1, 2]
        }"#;

        let reading = parse_lan_telemetry(
            "sma_3001234567",
            "ow_d4d4da855ea8",
            payload,
            1_700_000_000_000_000_000,
        )
        .unwrap();

        assert_eq!(reading.measurement.as_deref(), Some("device_telemetry"));
        assert_eq!(reading.ow_id, "dev_sma_3001234567");
        assert_eq!(
            reading.tags,
            vec![
                ("gateway_id".to_string(), "ow_d4d4da855ea8".to_string()),
                ("adapter".to_string(), "sma_modbus_tcp".to_string()),
                ("channel".to_string(), "0".to_string()),
            ]
        );
        assert_eq!(reading.timestamp_ns, 1_700_000_000_000_000_000);

        let lp = reading.to_line_protocol("p1_dongles");
        assert!(lp.starts_with(
            "device_telemetry,ow_id=dev_sma_3001234567,gateway_id=ow_d4d4da855ea8,adapter=sma_modbus_tcp,channel=0 "
        ));
        assert!(lp.contains("online=true"));
        assert!(lp.contains("ip=\"192.168.1.42\""));
        assert!(lp.contains("ac_power_w=3420,") || lp.contains("ac_power_w=3420 "));
        assert!(!lp.contains("ac_power_w=3420i"));
        assert!(lp.contains("grid_voltage_l1_v=236,") || lp.contains("grid_voltage_l1_v=236 "));
        assert!(!lp.contains("grid_voltage_l1_v=236i"));
        assert!(!lp.contains("ts="));
        assert!(!lp.contains("sub_id="));
        assert!(!lp.contains("extra_null"));
        assert!(!lp.contains("nested_obj"));
        assert!(!lp.contains("nested_arr"));
        assert!(lp.ends_with(" 1700000000000000000"));

        // Alternating whole number 236 vs decimal 236.42 both serialize as FieldValue::Float (no `i`)
        let payload2 = br#"{"online":true,"grid_voltage_l1_v":236.42}"#;
        let r2 = parse_lan_telemetry("sma_3001234567", "ow_d4d4da855ea8", payload2, 1_700_000_001)
            .unwrap();
        assert!(r2
            .fields
            .contains(&("grid_voltage_l1_v".to_string(), FieldValue::Float(236.42))));
    }

    #[test]
    fn test_parse_lan_telemetry_standby_offline_and_adapter_fallback() {
        // Nighttime standby
        let standby = br#"{"ts":123500,"sub_id":"sma_3001234567","adapter":"sma_modbus_tcp","ip":"192.168.1.42","online":true}"#;
        let r = parse_lan_telemetry("sma_3001234567", "ow_aabbccddeeff", standby, 10).unwrap();
        assert_eq!(
            r.fields,
            vec![
                ("online".to_string(), FieldValue::Boolean(true)),
                ("ip".to_string(), FieldValue::String("192.168.1.42".into())),
            ]
        );

        // Offline pulse — must NOT synthesize 0 W
        let offline = br#"{"ts":123520,"sub_id":"sma_3001234567","adapter":"sma_modbus_tcp","ip":"192.168.1.42","online":false,"err":"tcp_timeout"}"#;
        let r_off = parse_lan_telemetry("sma_3001234567", "ow_aabbccddeeff", offline, 11).unwrap();
        assert_eq!(
            r_off.fields,
            vec![
                ("online".to_string(), FieldValue::Boolean(false)),
                ("err".to_string(), FieldValue::String("tcp_timeout".into())),
                ("ip".to_string(), FieldValue::String("192.168.1.42".into())),
            ]
        );

        // Unrecognized valid adapter falls back to p1m5_lan_modbus; omitted adapter defaults too
        for payload in [
            br#"{"online":true,"adapter":"custom_vendor_v2"}"#.as_slice(),
            br#"{"online":true}"#.as_slice(),
            br#"{"online":true,"adapter":null}"#.as_slice(),
        ] {
            let r_fb = parse_lan_telemetry("inv_0001", "ow_aabbccddeeff", payload, 12).unwrap();
            assert!(r_fb
                .tags
                .contains(&("adapter".to_string(), DEFAULT_LAN_ADAPTER.to_string())));
        }
    }

    #[test]
    fn test_parse_lan_telemetry_rejections() {
        // Invalid sub_id
        for bad_sub in ["abc", "a/b/c", "sma$1234", &"a".repeat(33)] {
            assert!(
                parse_lan_telemetry(bad_sub, "ow_aabbccddeeff", br#"{"online":true}"#, 1).is_err()
            );
        }

        // Mismatched sub_id
        assert!(parse_lan_telemetry(
            "sma_1234",
            "ow_aabbccddeeff",
            br#"{"sub_id":"sma_9999","online":true}"#,
            1
        )
        .is_err());

        // Missing or non-bool online
        for p in [
            br#"{}"#.as_slice(),
            br#"{"online":"true"}"#.as_slice(),
            br#"{"online":1}"#.as_slice(),
            b"[]".as_slice(),
            b"{bad".as_slice(),
        ] {
            assert!(parse_lan_telemetry("sma_1234", "ow_aabbccddeeff", p, 1).is_err());
        }

        // Invalid adapter syntax
        assert!(parse_lan_telemetry(
            "sma_1234",
            "ow_aabbccddeeff",
            br#"{"online":true,"adapter":"BAD,TAG"}"#,
            1
        )
        .is_err());

        // Non-RFC1918 ip
        assert!(parse_lan_telemetry(
            "sma_1234",
            "ow_aabbccddeeff",
            br#"{"online":true,"ip":"8.8.8.8"}"#,
            1
        )
        .is_err());

        // Invalid err code
        assert!(parse_lan_telemetry(
            "sma_1234",
            "ow_aabbccddeeff",
            br#"{"online":false,"err":"BAD ERR\n"}"#,
            1
        )
        .is_err());

        // Invalid dynamic field keys
        for bad_payload in [
            br#"{"online":true,"BadUpper":1}"#.as_slice(),
            br#"{"online":true,"1starts_digit":1}"#.as_slice(),
            br#"{"online":true,"has-dash":1}"#.as_slice(),
            br#"{"online":true,"key,inject=1":1}"#.as_slice(),
            br#"{"online":true,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":1}"#.as_slice(),
        ] {
            assert!(
                parse_lan_telemetry("sma_1234", "ow_aabbccddeeff", bad_payload, 1).is_err(),
                "expected error for {}",
                String::from_utf8_lossy(bad_payload)
            );
        }

        // Control chars / oversized string value rejected
        assert!(parse_lan_telemetry(
            "sma_1234",
            "ow_aabbccddeeff",
            br#"{"online":true,"mode":"ok\ninjected"}"#,
            1
        )
        .is_err());
        let big_str = format!(r#"{{"online":true,"mode":"{}"}}"#, "x".repeat(65));
        assert!(parse_lan_telemetry("sma_1234", "ow_aabbccddeeff", big_str.as_bytes(), 1).is_err());

        // > 32 dynamic fields rejected
        let mut map = serde_json::Map::new();
        map.insert("online".into(), serde_json::Value::Bool(true));
        for i in 0..33 {
            map.insert(format!("f_{i}"), serde_json::json!(i));
        }
        let too_many = serde_json::to_vec(&serde_json::Value::Object(map)).unwrap();
        assert!(parse_lan_telemetry("sma_1234", "ow_aabbccddeeff", &too_many, 1).is_err());
    }

    #[test]
    fn test_parse_lan_discovered_sanitization_and_truncation() {
        // Mix of valid, non-RFC1918, disallowed port, disallowed proto, and unknown fields
        let mut devices = vec![
            serde_json::json!({
                "ip": "8.8.8.8", "port": 502, "proto": "sma"
            }),
            serde_json::json!({
                "ip": "192.168.1.10", "port": 22, "proto": "sma"
            }),
            serde_json::json!({
                "ip": "192.168.1.11", "port": 502, "proto": "ssh"
            }),
        ];
        for i in 1..=35 {
            devices.push(serde_json::json!({
                "ip": format!("192.168.1.{}", 20 + i),
                "port": 502,
                "proto": "sma",
                "unit_id": 3,
                "modbus": true,
                "model_id": 9319,
                "serial": format!("30012345{i:02}"),
                "sunspec": true,
                "extra_evil_field": "drop_me"
            }));
        }

        let payload = serde_json::json!({
            "status": "ok",
            "req_id": "scan_01",
            "deep": true,
            "duration_ms": 4200,
            "subnet": "192.168.1.0/24",
            "truncated": false,
            "ts": 999,
            "devices": devices
        });

        let parsed = parse_lan_discovered(&serde_json::to_vec(&payload).unwrap()).unwrap();
        assert_eq!(parsed.status, "ok");
        assert_eq!(parsed.req_id.as_deref(), Some("scan_01"));
        assert!(parsed.deep);
        assert!(parsed.truncated);
        assert_eq!(parsed.subnet.as_deref(), Some("192.168.1.0/24"));
        assert_eq!(parsed.devices.len(), 32);
        assert_eq!(parsed.devices[0].ip, "192.168.1.21");
        assert_eq!(parsed.devices[0].serial.as_deref(), Some("3001234501"));

        // Invalid status rejected
        assert!(parse_lan_discovered(br#"{"status":"evil"}"#).is_err());
        // Invalid req_id rejected
        assert!(parse_lan_discovered(br#"{"status":"ok","req_id":"bad req!"}"#).is_err());
        // Invalid subnet omitted (not fatal)
        let bad_subnet =
            parse_lan_discovered(br#"{"status":"ok","subnet":"8.8.8.0/24","devices":[]}"#).unwrap();
        assert_eq!(bad_subnet.subnet, None);
    }

    #[test]
    fn test_parse_lan_config_sanitization_and_error_acks() {
        // Error ack with control chars and >128 char detail
        let long_detail = format!("bad\r\ncontrol\x07 {}", "a".repeat(200));
        let err_payload = serde_json::json!({
            "status": "error",
            "event": "set",
            "error": "too_many_devices",
            "detail": long_detail,
            "ts": 555
        });
        let parsed_err = parse_lan_config(&serde_json::to_vec(&err_payload).unwrap()).unwrap();
        assert_eq!(parsed_err.status, "error");
        assert_eq!(parsed_err.event, "set");
        assert_eq!(parsed_err.error.as_deref(), Some("too_many_devices"));
        let detail = parsed_err.detail.unwrap();
        assert_eq!(detail.len(), 128);
        assert!(is_printable_ascii(&detail));
        assert!(detail.starts_with("badcontrol "));

        // Config snapshot with 9 valid devices (cap 8), 1 invalid IP skipped, valid regs
        let snap = serde_json::json!({
            "status": "ok",
            "event": "ip_healed",
            "count": 8,
            "free_heap": 120000,
            "regs_omitted": false,
            "devices": [
                {
                    "sub_id": "bad_public",
                    "adapter": "sma_modbus_tcp",
                    "ip": "1.2.3.4",
                    "port": 502
                },
                {
                    "sub_id": "sma_0001",
                    "adapter": "sma_modbus_tcp",
                    "ip": "192.168.1.42",
                    "port": 502,
                    "unit_id": 3,
                    "interval_s": 5,
                    "serial": "3001234567",
                    "reg_count": 2,
                    "fails": 0,
                    "regs": [
                        [3, 30775, 2, "s32", 1, "ac_power_w"],
                        [3, 30783, 2, "u32", 0.01, "grid_voltage_l1_v"]
                    ]
                },
                {"sub_id": "sma_0002", "adapter": "sma_modbus_tcp", "ip": "192.168.1.43", "port": 502},
                {"sub_id": "sma_0003", "adapter": "sma_modbus_tcp", "ip": "192.168.1.44", "port": 502},
                {"sub_id": "sma_0004", "adapter": "sma_modbus_tcp", "ip": "192.168.1.45", "port": 502},
                {"sub_id": "sma_0005", "adapter": "sma_modbus_tcp", "ip": "192.168.1.46", "port": 502},
                {"sub_id": "sma_0006", "adapter": "sma_modbus_tcp", "ip": "192.168.1.47", "port": 502},
                {"sub_id": "sma_0007", "adapter": "sma_modbus_tcp", "ip": "192.168.1.48", "port": 502},
                {"sub_id": "sma_0008", "adapter": "sma_modbus_tcp", "ip": "192.168.1.49", "port": 502},
                {"sub_id": "sma_0009", "adapter": "sma_modbus_tcp", "ip": "192.168.1.50", "port": 502}
            ]
        });
        let parsed = parse_lan_config(&serde_json::to_vec(&snap).unwrap()).unwrap();
        assert_eq!(parsed.event, "ip_healed");
        let devs = parsed.devices.unwrap();
        assert_eq!(devs.len(), 8);
        assert_eq!(devs[0].sub_id, "sma_0001");
        assert_eq!(devs[0].regs.as_ref().unwrap().len(), 2);
        assert_eq!(devs[7].sub_id, "sma_0008");

        // Invalid status / event / count > 8 rejected
        assert!(parse_lan_config(br#"{"status":"unknown","event":"get"}"#).is_err());
        assert!(parse_lan_config(br#"{"status":"ok","event":"hacked"}"#).is_err());
        assert!(parse_lan_config(br#"{"status":"ok","event":"set","count":9}"#).is_err());
    }

    #[test]
    fn test_phase2a_port80_adapters_discovery_and_http_config() {
        // Port allowlist: 80, 502, >= 1024 allowed; privileged ports rejected
        assert!(is_allowed_lan_port(80));
        assert!(is_allowed_lan_port(502));
        assert!(is_allowed_lan_port(1024));
        assert!(is_allowed_lan_port(8080));
        for bad_port in [0, 22, 53, 79, 81, 443, 445, 501, 503, 1023] {
            assert!(
                !is_allowed_lan_port(bad_port),
                "port {bad_port} must be disallowed"
            );
        }

        // HTTP path & JSON path validators
        assert!(is_valid_http_path("/api/1/vitals"));
        assert!(is_valid_http_path("/readings"));
        assert!(is_valid_http_path(
            "/solar_api/v1/GetPowerFlowRealtimeData.fcgi"
        ));
        for bad_path in [
            "",
            "/",
            "api/1/vitals",
            "/api/../etc/passwd",
            "/api//vitals",
            "/api/1/vitals?key=secret",
            "/api/1/vitals#frag",
            "/api/%2e%2e",
            "/api/bad space",
            &format!("/{}", "a".repeat(65)),
        ] {
            assert!(!is_valid_http_path(bad_path), "path must fail: {bad_path}");
        }

        assert!(is_valid_json_path("contactor_closed"));
        assert!(is_valid_json_path("Body.Data.Site.P_PV"));
        assert!(is_valid_json_path("a.b.c.d.e.f"));
        for bad_jp in [
            "",
            ".leading",
            "trailing.",
            "a..b",
            "items[0].w",
            "a.b.c.d.e.f.g",
            &"a".repeat(36),
        ] {
            assert!(!is_valid_json_path(bad_jp), "json_path must fail: {bad_jp}");
        }

        // Phase 2A/2B adapters accepted verbatim
        for adapter in [
            "tesla_wc3_http",
            "soliseco_boiler_http",
            "soliseco_http",
            "fronius_solar_api",
            "alfen_modbus_tcp",
            "peblar_modbus_tcp",
            "huawei_modbus_tcp",
            "goodwe_modbus_tcp",
            "sungrow_modbus_tcp",
        ] {
            let p = format!(r#"{{"online":true,"adapter":"{adapter}"}}"#);
            let r = parse_lan_telemetry("dev_0001", "ow_aabbccddeeff", p.as_bytes(), 100).unwrap();
            assert!(
                r.tags
                    .contains(&("adapter".to_string(), adapter.to_string())),
                "adapter {adapter} should not fall back"
            );
        }

        // Discovery: Tesla WC3, SolisEco, Fronius + bad metadata filtered out
        let disc = serde_json::json!({
            "status": "ok",
            "req_id": "http_scan_1",
            "deep": true,
            "duration_ms": 12000,
            "subnet": "10.13.20.0/24",
            "devices": [
                {
                    "ip": "10.13.20.30",
                    "port": 80,
                    "proto": "tesla_wc3",
                    "http": true,
                    "serial": "PGT12345678901",
                    "part_number": "1529455-02-D",
                    "fw_version": "24.36.0+g529f6d73377a"
                },
                {
                    "ip": "10.13.20.109",
                    "port": 80,
                    "proto": "soliseco",
                    "http": true,
                    "model_name": "1P_Intraheat",
                    "serial": "6CC84019B7A8",
                    "fw_version": "v5.1.0-rc1-201"
                },
                {
                    "ip": "10.13.20.40",
                    "port": 80,
                    "proto": "fronius",
                    "http": true,
                    "api_version": 1,
                    "fw_version": "1.5-18",
                    "part_number": "bad\npart",
                    "model_name": "bad$model"
                }
            ]
        });
        let parsed_disc = parse_lan_discovered(&serde_json::to_vec(&disc).unwrap()).unwrap();
        assert_eq!(parsed_disc.devices.len(), 3);
        assert_eq!(parsed_disc.devices[0].proto, "tesla_wc3");
        assert_eq!(parsed_disc.devices[0].port, 80);
        assert_eq!(parsed_disc.devices[0].http, Some(true));
        assert_eq!(
            parsed_disc.devices[0].part_number.as_deref(),
            Some("1529455-02-D")
        );
        assert_eq!(
            parsed_disc.devices[0].fw_version.as_deref(),
            Some("24.36.0+g529f6d73377a")
        );
        assert_eq!(parsed_disc.devices[1].proto, "soliseco");
        assert_eq!(
            parsed_disc.devices[1].model_name.as_deref(),
            Some("1P_Intraheat")
        );
        assert_eq!(
            parsed_disc.devices[1].serial.as_deref(),
            Some("6CC84019B7A8")
        );
        assert_eq!(
            parsed_disc.devices[1].fw_version.as_deref(),
            Some("v5.1.0-rc1-201")
        );
        assert_eq!(parsed_disc.devices[2].proto, "fronius");
        assert_eq!(parsed_disc.devices[2].api_version, Some(1));
        assert_eq!(parsed_disc.devices[2].part_number, None);
        assert_eq!(parsed_disc.devices[2].model_name, None);

        // Config snapshot: upserted & deleted events + HTTP device endpoints & fields sanitization
        let upsert_snap = serde_json::json!({
            "status": "ok",
            "event": "upserted",
            "count": 1,
            "devices": [{
                "sub_id": "twc3_PGT12345678901",
                "proto": "http_json",
                "adapter": "tesla_wc3_http",
                "ip": "10.13.20.30",
                "port": 80,
                "interval_s": 15,
                "serial": "PGT12345678901",
                "endpoint_count": 2,
                "field_count": 3,
                "endpoints": ["/api/1/vitals", "/api/1/lifetime", "/bad/../path"],
                "fields": [
                    [0, "contactor_closed", "bool", 1, "contactor_closed"],
                    [0, "grid_v", "num", 1, "grid_v"],
                    [1, "energy_wh", "num", 1, "total_wh"],
                    [3, "bad_ep_idx", "num", 1, "bad_ep"],
                    [0, "bad..path", "num", 1, "bad_jp"],
                    [0, "ok_path", "badtype", 1, "bad_ty"],
                    [0, "ok_path", "bool", 2, "bad_bool_scale"]
                ]
            }]
        });
        let parsed_up = parse_lan_config(&serde_json::to_vec(&upsert_snap).unwrap()).unwrap();
        assert_eq!(parsed_up.event, "upserted");
        let udev = &parsed_up.devices.unwrap()[0];
        assert_eq!(udev.proto.as_deref(), Some("http_json"));
        assert_eq!(udev.port, 80);
        assert_eq!(udev.endpoint_count, Some(2));
        assert_eq!(udev.field_count, Some(3));
        assert_eq!(
            udev.endpoints.as_deref(),
            Some(&["/api/1/vitals".to_string(), "/api/1/lifetime".to_string()][..])
        );
        assert_eq!(udev.fields.as_ref().unwrap().len(), 3);

        let del_snap = serde_json::json!({
            "status": "ok",
            "event": "deleted",
            "count": 0,
            "devices": []
        });
        let parsed_del = parse_lan_config(&serde_json::to_vec(&del_snap).unwrap()).unwrap();
        assert_eq!(parsed_del.event, "deleted");
        assert_eq!(parsed_del.count, Some(0));
    }

    #[test]
    fn test_bounded_ttl_cache_expiry_and_oldest_eviction() {
        let base = Instant::now();
        let mut cache: BoundedTtlCache<CachedLanDiscovered> =
            BoundedTtlCache::new(2, Duration::from_secs(300));

        let make_entry = |gw: &str, t: Instant| CachedLanDiscovered {
            gateway_id: gw.to_string(),
            client_id: "P1855EA8".to_string(),
            received_at: "2026-12-19T10:00:00Z".to_string(),
            stored_at: t,
            payload: LanDiscoveredPayload {
                status: "ok".into(),
                req_id: None,
                retry_after_s: None,
                deep: false,
                duration_ms: None,
                subnet: None,
                truncated: false,
                ts: None,
                devices: vec![],
            },
        };

        cache.insert_at("gw1".into(), make_entry("gw1", base), base);
        cache.insert_at(
            "gw2".into(),
            make_entry("gw2", base + Duration::from_secs(10)),
            base + Duration::from_secs(10),
        );
        assert_eq!(cache.count_fresh_at(base + Duration::from_secs(20)), 2);

        // Inserting gw3 at capacity (all fresh) evicts oldest (gw1)
        cache.insert_at(
            "gw3".into(),
            make_entry("gw3", base + Duration::from_secs(20)),
            base + Duration::from_secs(20),
        );
        assert!(cache
            .get_fresh_at("gw1", base + Duration::from_secs(20))
            .is_none());
        assert!(cache
            .get_fresh_at("gw2", base + Duration::from_secs(20))
            .is_some());
        assert!(cache
            .get_fresh_at("gw3", base + Duration::from_secs(20))
            .is_some());

        // At base + 310s, gw2 (stored at +10s) is expired (elapsed == 300s), gw3 (stored at +20s) is fresh (290s)
        assert!(cache
            .get_fresh_at("gw2", base + Duration::from_secs(310))
            .is_none());
        assert_eq!(
            cache
                .get_fresh_at("gw3", base + Duration::from_secs(310))
                .map(|(_, age)| age),
            Some(290)
        );
        assert_eq!(cache.count_fresh_at(base + Duration::from_secs(310)), 1);
    }

    #[test]
    fn test_gateway_subdevice_cardinality_cap_and_ttl_reset() {
        let base = Instant::now();
        let mut tracker = GatewaySubdeviceTracker::new(2, 16, Duration::from_secs(3600));

        // 16 distinct sub_ids succeed
        for i in 0..16 {
            assert!(tracker.check_and_record_at("gw_a", &format!("sub_{i:02}"), base));
        }
        // Repeat of existing sub_id succeeds
        assert!(tracker.check_and_record_at("gw_a", "sub_00", base + Duration::from_secs(60)));
        // 17th distinct sub_id within TTL rejected
        assert!(!tracker.check_and_record_at("gw_a", "sub_16", base + Duration::from_secs(60)));
        // Different gateway still gets its own 16 slots
        assert!(tracker.check_and_record_at("gw_b", "sub_16", base + Duration::from_secs(60)));

        // After 1h TTL expires for sub_01..sub_15 (stored at base), new sub_id succeeds
        assert!(tracker.check_and_record_at("gw_a", "sub_16", base + Duration::from_secs(3600)));
    }
}
