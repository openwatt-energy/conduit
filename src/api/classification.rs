//! Deterministic, zero-PII connected-device classification for `GET /status`.
//!
//! Computes both `connected_devices` and the hierarchical `connected_by_type`
//! breakdown from a single snapshot of active authenticated MQTT sessions,
//! active OCPP 1.6-J sessions, and the current `DeviceEntry` registry.

use crate::auth::is_p1_hex6;
use crate::auth::registry::DeviceEntry;
use crate::mqtt::server::{ActiveMqttSession, ObservedTopicPrefix};
use crate::ocpp::commands::OcppSessionSnapshot;
use serde::Serialize;
use std::collections::HashMap;

/// Maximum distinct dynamic subtypes emitted per category before overflow folds
/// into the category's overflow bucket (e.g. `ocpp_other`).
pub const MAX_DYNAMIC_SUBTYPES: usize = 32;

const MAX_SUBTYPE_LABEL_LEN: usize = 48;
const MAX_SUBTYPE_ID_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectedSubtype {
    pub id: String,
    pub label: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectedCategory {
    pub id: &'static str,
    pub label: &'static str,
    pub count: usize,
    pub children: Vec<ConnectedSubtype>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Category {
    P1,
    Relay,
    SmartPlug,
    EvCharger,
    Other,
}

impl Category {
    const ALL_ORDERED: [Self; 5] = [
        Self::P1,
        Self::Relay,
        Self::SmartPlug,
        Self::EvCharger,
        Self::Other,
    ];

    fn id(self) -> &'static str {
        match self {
            Self::P1 => "p1",
            Self::Relay => "relay",
            Self::SmartPlug => "smart_plug",
            Self::EvCharger => "ev_charger",
            Self::Other => "other",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::P1 => "P1 Meters",
            Self::Relay => "Relays",
            Self::SmartPlug => "Smart Plugs",
            Self::EvCharger => "EV Chargers",
            Self::Other => "Other",
        }
    }

    fn overflow_subtype(self) -> (&'static str, &'static str) {
        match self {
            Self::P1 => ("p1_other", "Other P1 Meter"),
            Self::Relay => ("relay_other", "Other Relay"),
            Self::SmartPlug => ("smart_plug_other", "Other Smart Plug"),
            Self::EvCharger => ("ocpp_other", "Other OCPP Charger"),
            Self::Other => ("other_model", "Other Device"),
        }
    }

    fn always_emit(self) -> bool {
        !matches!(self, Self::Other)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Classification {
    category: Category,
    subtype_id: String,
    subtype_label: String,
    is_dynamic: bool,
}

impl Classification {
    fn known(category: Category, subtype_id: &'static str, subtype_label: &'static str) -> Self {
        Self {
            category,
            subtype_id: subtype_id.to_string(),
            subtype_label: subtype_label.to_string(),
            is_dynamic: false,
        }
    }
}

/// Sanitize untrusted metadata (OCPP vendor/model or registry model) into a
/// bounded printable-ASCII label (<= 48 chars), collapsing whitespace.
pub(crate) fn sanitize_label(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_space = true;
    for ch in raw.chars() {
        if !matches!(ch, ' '..='~') {
            continue;
        }
        if ch == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
        if out.len() >= MAX_SUBTYPE_LABEL_LEN {
            break;
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Build a bounded ASCII `[a-z0-9_]` slug (<= 32 chars) with an optional prefix.
/// Returns `None` if `text` contains no ASCII alphanumerics.
pub(crate) fn slugify_subtype_id(prefix: &str, text: &str) -> Option<String> {
    let mut slug = String::new();
    let mut prev_underscore = true;
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() {
            slug.push(b.to_ascii_lowercase() as char);
            prev_underscore = false;
        } else if !prev_underscore {
            slug.push('_');
            prev_underscore = true;
        }
    }
    let slug = slug.trim_matches('_');
    if slug.is_empty() {
        return None;
    }

    let mut combined = String::with_capacity((prefix.len() + slug.len()).min(MAX_SUBTYPE_ID_LEN));
    combined.push_str(prefix);
    let remaining = MAX_SUBTYPE_ID_LEN.saturating_sub(combined.len());
    if remaining == 0 {
        return None;
    }
    combined.push_str(&slug[..slug.len().min(remaining)]);
    while combined.ends_with('_') {
        combined.pop();
    }
    if combined.len() <= prefix.len() {
        None
    } else {
        Some(combined)
    }
}

fn parse_registry_category(raw: &str) -> Option<Category> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "p1" | "p1_dongle" | "p1_meter" => Some(Category::P1),
        "relay" => Some(Category::Relay),
        "smart_plug" | "plug" => Some(Category::SmartPlug),
        "ev_charger" | "evse" => Some(Category::EvCharger),
        "other" => Some(Category::Other),
        _ => None,
    }
}

/// Normalize a sanitized `entry.model` string against the known-model table,
/// falling back to a bounded dynamic subtype within `category`.
fn classify_from_model(category: Category, sanitized_model: &str) -> Classification {
    let lower = sanitized_model.to_ascii_lowercase();

    if lower == "p1m5" {
        return Classification::known(category, "p1m5", "P1M5");
    }
    if lower == "smartstuff" || lower == "smart stuff" {
        return Classification::known(category, "smartstuff", "SmartStuff");
    }
    if lower.contains("cloudfree") {
        return Classification::known(category, "cloudfree_plug", "CloudFree Plug");
    }
    if lower.contains("shelly") {
        if lower.contains("plug") {
            if lower.contains("gen3") || lower.contains("g3") {
                return Classification::known(category, "shelly_plug_gen3", "Shelly Plug Gen3");
            }
            if lower.contains("gen4") || lower.contains("g4") {
                return Classification::known(category, "shelly_plug_gen4", "Shelly Plug Gen4");
            }
            if lower.contains("plus") {
                return Classification::known(category, "shelly_plus_plug", "Shelly Plus Plug");
            }
            return Classification::known(category, "shelly_plug", "Shelly Plug");
        }
        return Classification::known(category, "shelly_gen2", "Shelly Gen2");
    }
    if lower.contains("autel") || lower.contains("maxicharger") {
        return Classification::known(category, "autel_maxicharger", "Autel MaxiCharger");
    }

    let prefix = if category == Category::EvCharger {
        "ocpp_"
    } else {
        ""
    };
    match slugify_subtype_id(prefix, sanitized_model) {
        Some(id) => {
            let (overflow_id, overflow_label) = category.overflow_subtype();
            if id == overflow_id {
                Classification::known(category, overflow_id, overflow_label)
            } else {
                Classification {
                    category,
                    subtype_id: id,
                    subtype_label: sanitized_model.to_string(),
                    is_dynamic: true,
                }
            }
        }
        None => {
            let (overflow_id, overflow_label) = category.overflow_subtype();
            Classification::known(category, overflow_id, overflow_label)
        }
    }
}

fn classify_shelly_plug_by_cid_or_model(
    cid: &str,
    reg_model: Option<&str>,
) -> Option<(&'static str, &'static str)> {
    if cid.starts_with("shellyplug") && cid.contains("g3") {
        return Some(("shelly_plug_gen3", "Shelly Plug Gen3"));
    }
    if cid.starts_with("shellyplug") && cid.contains("g4") {
        return Some(("shelly_plug_gen4", "Shelly Plug Gen4"));
    }
    if cid.starts_with("shellyplusplug") || cid.starts_with("shellyplug") {
        return Some(("shelly_plus_plug", "Shelly Plus Plug"));
    }
    if let Some(model) = reg_model {
        let lower = model.to_ascii_lowercase();
        if lower.contains("shelly") && lower.contains("plug") {
            if lower.contains("gen3") || lower.contains("g3") {
                return Some(("shelly_plug_gen3", "Shelly Plug Gen3"));
            }
            if lower.contains("gen4") || lower.contains("g4") {
                return Some(("shelly_plug_gen4", "Shelly Plug Gen4"));
            }
            if lower.contains("plus") {
                return Some(("shelly_plus_plug", "Shelly Plus Plug"));
            }
            return Some(("shelly_plug", "Shelly Plug"));
        }
    }
    None
}

fn classify_mqtt_constrained_to_category(
    category: Category,
    device_id: &str,
    cid: &str,
    adapter: Option<&str>,
) -> Classification {
    let is_cloudfree =
        matches!(adapter, Some("cloudfree_mqtt" | "cloudfree_plug")) || cid.contains("cloudfree");
    let is_shelly = adapter == Some("shelly_gen2_mqtt") || cid.starts_with("shelly");
    let is_tasmota = adapter == Some("tasmota_mqtt") || cid.starts_with("tasmota");
    let is_esphome = adapter == Some("esphome_mqtt") || cid.starts_with("esphome");

    match category {
        Category::P1 => Classification::known(Category::P1, "p1_other", "P1 Meter"),
        Category::SmartPlug => {
            if is_cloudfree {
                Classification::known(Category::SmartPlug, "cloudfree_plug", "CloudFree Plug")
            } else if is_shelly {
                if let Some((id, label)) = classify_shelly_plug_by_cid_or_model(cid, None) {
                    Classification::known(Category::SmartPlug, id, label)
                } else {
                    Classification::known(Category::SmartPlug, "shelly_plug", "Shelly Plug")
                }
            } else if is_tasmota {
                Classification::known(Category::SmartPlug, "tasmota_plug", "Tasmota Plug")
            } else if is_esphome {
                Classification::known(Category::SmartPlug, "esphome_plug", "ESPHome Plug")
            } else {
                Classification::known(Category::SmartPlug, "smart_plug_other", "Smart Plug")
            }
        }
        Category::Relay => {
            if is_shelly {
                Classification::known(Category::Relay, "shelly_gen2", "Shelly Gen2")
            } else if is_tasmota {
                Classification::known(Category::Relay, "tasmota_relay", "Tasmota Relay")
            } else if is_esphome {
                Classification::known(Category::Relay, "esphome_relay", "ESPHome Relay")
            } else {
                Classification::known(Category::Relay, "relay_other", "Relay")
            }
        }
        Category::EvCharger => {
            if adapter == Some(crate::ocpp::ADAPTER_ID) {
                Classification::known(
                    Category::EvCharger,
                    "autel_maxicharger",
                    "Autel MaxiCharger",
                )
            } else {
                Classification::known(Category::EvCharger, "ev_charger_other", "EV Charger")
            }
        }
        Category::Other => {
            if device_id == "control" {
                Classification::known(Category::Other, "control", "Control Client")
            } else if adapter == Some("generic_mqtt") || crate::devices::is_device_client(device_id)
            {
                Classification::known(Category::Other, "generic_mqtt", "Generic MQTT")
            } else {
                Classification::known(Category::Other, "unclassified", "Unclassified")
            }
        }
    }
}

/// Classify a single authenticated MQTT session following strict priority order.
///
/// Raw `device_id` and `mqtt_client_id` are never copied into output fields.
fn classify_mqtt_session(
    device_id: &str,
    session: &ActiveMqttSession,
    entry: Option<&DeviceEntry>,
    is_static_device: bool,
) -> Classification {
    let reg_category = entry
        .and_then(|e| e.category.as_deref())
        .and_then(parse_registry_category);
    let reg_model = entry
        .and_then(|e| e.model.as_deref())
        .and_then(sanitize_label);
    let adapter = entry
        .and_then(|e| e.adapter.as_deref())
        .map(|s| s.trim().to_ascii_lowercase());
    let cid = session.mqtt_client_id.to_ascii_lowercase();

    // Control client catch-all before static-device check (unless explicitly overridden).
    if device_id == "control" && reg_category.is_none() {
        return Classification::known(Category::Other, "control", "Control Client");
    }

    // Rule 1: P1 Meters (unless registry explicitly overrides category to non-P1).
    let non_p1_override = reg_category.is_some_and(|c| c != Category::P1);
    if !non_p1_override {
        if reg_category == Some(Category::P1) {
            if let Some(ref model) = reg_model {
                return classify_from_model(Category::P1, model);
            }
        }
        if is_p1_hex6(device_id)
            || device_id.starts_with("P1M5_")
            || session.observed_topic_prefix == Some(ObservedTopicPrefix::P1m5)
        {
            return Classification::known(Category::P1, "p1m5", "P1M5");
        }
        if is_static_device
            || device_id.starts_with("ow_")
            || session.observed_topic_prefix == Some(ObservedTopicPrefix::Bepr)
        {
            return Classification::known(Category::P1, "smartstuff", "SmartStuff");
        }
        if reg_category == Some(Category::P1) {
            return Classification::known(Category::P1, "p1_other", "P1 Meter");
        }
    }

    // Rule 2: Explicit Registry Metadata Hint (category present).
    if let Some(cat) = reg_category {
        if let Some(ref model) = reg_model {
            return classify_from_model(cat, model);
        }
        return classify_mqtt_constrained_to_category(cat, device_id, &cid, adapter.as_deref());
    }

    // Rule 3: Controllable MQTT devices (adapter / mqtt_client_id / model heuristics).
    if matches!(
        adapter.as_deref(),
        Some("cloudfree_mqtt" | "cloudfree_plug")
    ) || cid.contains("cloudfree")
        || reg_model
            .as_deref()
            .is_some_and(|m| m.to_ascii_lowercase().contains("cloudfree"))
    {
        return Classification::known(Category::SmartPlug, "cloudfree_plug", "CloudFree Plug");
    }

    if adapter.as_deref() == Some("shelly_gen2_mqtt") || cid.starts_with("shelly") {
        if let Some((id, label)) = classify_shelly_plug_by_cid_or_model(&cid, reg_model.as_deref())
        {
            return Classification::known(Category::SmartPlug, id, label);
        }
        return Classification::known(Category::Relay, "shelly_gen2", "Shelly Gen2");
    }

    if adapter.as_deref() == Some("tasmota_mqtt") || cid.starts_with("tasmota") {
        return Classification::known(Category::SmartPlug, "tasmota_plug", "Tasmota Plug");
    }

    if adapter.as_deref() == Some("esphome_mqtt") || cid.starts_with("esphome") {
        return Classification::known(Category::SmartPlug, "esphome_plug", "ESPHome Plug");
    }

    if crate::devices::is_device_client(device_id)
        || session.observed_topic_prefix == Some(ObservedTopicPrefix::Dev)
        || adapter.is_some()
    {
        if adapter.is_none() || adapter.as_deref() == Some("generic_mqtt") {
            return Classification::known(Category::Other, "generic_mqtt", "Generic MQTT");
        }
        return Classification::known(Category::Other, "other_adapter", "Other Device");
    }

    // Rule 4: Catch-all.
    Classification::known(Category::Other, "unclassified", "Unclassified")
}

/// Classify a single active OCPP 1.6-J session under `ev_charger`.
fn classify_ocpp_session(
    session: &OcppSessionSnapshot,
    entry: Option<&DeviceEntry>,
) -> Classification {
    let vendor = session.vendor.as_deref().and_then(sanitize_label);
    let model = session.model.as_deref().and_then(sanitize_label);
    let adapter = entry
        .and_then(|e| e.adapter.as_deref())
        .map(|s| s.trim().to_ascii_lowercase());
    let reg_model = entry
        .and_then(|e| e.model.as_deref())
        .and_then(sanitize_label);

    // Rule 1: Autel MaxiCharger (via BootNotification or registry adapter).
    if vendor
        .as_deref()
        .is_some_and(|v| v.to_ascii_lowercase().contains("autel"))
        || model
            .as_deref()
            .is_some_and(|m| m.to_ascii_lowercase().contains("maxicharger"))
        || adapter.as_deref() == Some(crate::ocpp::ADAPTER_ID)
    {
        return Classification::known(
            Category::EvCharger,
            "autel_maxicharger",
            "Autel MaxiCharger",
        );
    }

    // Rule 2: Other OCPP vendor/model from BootNotification (bounded & cardinality-capped).
    if let Some(v) = vendor {
        let combined_raw = match model {
            Some(ref m) if !m.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) => {
                format!("{v} {m}")
            }
            Some(m) => m,
            None => v,
        };
        let label = sanitize_label(&combined_raw).unwrap_or_else(|| "Other OCPP Charger".into());
        return match slugify_subtype_id("ocpp_", &label) {
            Some(id) if id != "ocpp_other" => Classification {
                category: Category::EvCharger,
                subtype_id: id,
                subtype_label: label,
                is_dynamic: true,
            },
            _ => Classification::known(Category::EvCharger, "ocpp_other", "Other OCPP Charger"),
        };
    }

    // Optional registry model hint before BootNotification arrives.
    if let Some(ref rm) = reg_model {
        return classify_from_model(Category::EvCharger, rm);
    }

    // Rule 3: Fallback before BootNotification.
    Classification::known(Category::EvCharger, "ocpp_generic", "OCPP Charger")
}

/// Build `(connected_devices, connected_by_type)` from a single atomic snapshot.
///
/// Guarantees:
/// - `sum(cat.count for cat in connected_by_type) == connected_devices`
/// - `sum(child.count for child in cat.children) == cat.count`
/// - `connected_devices == mqtt_sessions.len() + ocpp_sessions.len()`
pub fn build_connected_breakdown<F>(
    mqtt_sessions: &[(String, ActiveMqttSession)],
    ocpp_sessions: &[OcppSessionSnapshot],
    registry: &[DeviceEntry],
    is_static_device: F,
) -> (usize, Vec<ConnectedCategory>)
where
    F: Fn(&str) -> bool,
{
    let mut registry_exact: HashMap<&str, &DeviceEntry> = HashMap::with_capacity(registry.len());
    let mut registry_lower: HashMap<String, &DeviceEntry> = HashMap::with_capacity(registry.len());
    for entry in registry {
        registry_exact.entry(entry.dongle.as_str()).or_insert(entry);
        registry_lower
            .entry(entry.dongle.to_ascii_lowercase())
            .or_insert(entry);
    }

    let mut known_by_cat: HashMap<Category, HashMap<String, (String, usize)>> = HashMap::new();
    let mut dynamic_by_cat: HashMap<Category, HashMap<String, (String, usize)>> = HashMap::new();

    let mut record = |c: Classification| {
        let map = if c.is_dynamic {
            dynamic_by_cat.entry(c.category).or_default()
        } else {
            known_by_cat.entry(c.category).or_default()
        };
        let slot = map.entry(c.subtype_id).or_insert((c.subtype_label, 0));
        slot.1 += 1;
    };

    for (device_id, session) in mqtt_sessions {
        let entry = registry_exact.get(device_id.as_str()).copied();
        let c = classify_mqtt_session(device_id, session, entry, is_static_device(device_id));
        record(c);
    }

    for session in ocpp_sessions {
        let entry = registry_exact
            .get(session.ow_id.as_str())
            .copied()
            .or_else(|| {
                registry_lower
                    .get(&session.ow_id.to_ascii_lowercase())
                    .copied()
            });
        let c = classify_ocpp_session(session, entry);
        record(c);
    }

    let total_connected = mqtt_sessions.len() + ocpp_sessions.len();
    let mut categories = Vec::with_capacity(Category::ALL_ORDERED.len());

    for cat in Category::ALL_ORDERED {
        let mut merged: HashMap<String, (String, usize)> =
            known_by_cat.remove(&cat).unwrap_or_default();

        if let Some(dyn_map) = dynamic_by_cat.remove(&cat) {
            let mut dyn_items: Vec<(String, String, usize)> = Vec::new();
            for (id, (label, count)) in dyn_map {
                // If a dynamic slug collides with an already-present known subtype,
                // fold into the known subtype without consuming a dynamic slot.
                if let Some(existing) = merged.get_mut(&id) {
                    existing.1 += count;
                } else {
                    dyn_items.push((id, label, count));
                }
            }
            // Deterministic cap: retain top MAX_DYNAMIC_SUBTYPES by (count DESC, id ASC).
            dyn_items.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));

            let (overflow_id, overflow_label) = cat.overflow_subtype();
            for (idx, (id, label, count)) in dyn_items.into_iter().enumerate() {
                if idx < MAX_DYNAMIC_SUBTYPES {
                    merged.insert(id, (label, count));
                } else {
                    let slot = merged
                        .entry(overflow_id.to_string())
                        .or_insert_with(|| (overflow_label.to_string(), 0));
                    slot.1 += count;
                }
            }
        }

        let mut children: Vec<ConnectedSubtype> = merged
            .into_iter()
            .filter(|(_, (_, count))| *count > 0)
            .map(|(id, (label, count))| ConnectedSubtype { id, label, count })
            .collect();
        children.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));

        let cat_count: usize = children.iter().map(|c| c.count).sum();
        if cat_count > 0 || cat.always_emit() {
            categories.push(ConnectedCategory {
                id: cat.id(),
                label: cat.label(),
                count: cat_count,
                children,
            });
        }
    }

    (total_connected, categories)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mqtt_sess(
        device_id: &str,
        mqtt_client_id: &str,
        prefix: Option<ObservedTopicPrefix>,
    ) -> (String, ActiveMqttSession) {
        (
            device_id.to_string(),
            ActiveMqttSession {
                connection_id: 1,
                mqtt_client_id: mqtt_client_id.to_string(),
                observed_topic_prefix: prefix,
            },
        )
    }

    fn ocpp_sess(ow_id: &str, vendor: Option<&str>, model: Option<&str>) -> OcppSessionSnapshot {
        OcppSessionSnapshot {
            ow_id: ow_id.to_string(),
            vendor: vendor.map(str::to_string),
            model: model.map(str::to_string),
        }
    }

    fn assert_invariants(total: usize, cats: &[ConnectedCategory]) {
        let sum_cats: usize = cats.iter().map(|c| c.count).sum();
        assert_eq!(sum_cats, total, "category sum must equal total");
        for cat in cats {
            let sum_children: usize = cat.children.iter().map(|ch| ch.count).sum();
            assert_eq!(
                sum_children, cat.count,
                "children sum must equal category {} count",
                cat.id
            );
            for ch in &cat.children {
                assert!(ch.count > 0, "zero-count child must not be emitted");
            }
        }
    }

    fn find_cat<'a>(cats: &'a [ConnectedCategory], id: &str) -> &'a ConnectedCategory {
        cats.iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("missing category {id}"))
    }

    #[test]
    fn test_empty_state_emits_four_primary_categories_and_omits_other() {
        let (total, cats) = build_connected_breakdown(&[], &[], &[], |_| false);
        assert_eq!(total, 0);
        assert_invariants(total, &cats);
        let ids: Vec<&str> = cats.iter().map(|c| c.id).collect();
        assert_eq!(ids, vec!["p1", "relay", "smart_plug", "ev_charger"]);
        for cat in &cats {
            assert_eq!(cat.count, 0);
            assert!(cat.children.is_empty());
        }
    }

    #[test]
    fn test_p1_classification_rules() {
        let mqtt = vec![
            mqtt_sess("P1855EA8", "P1855EA8", None),
            mqtt_sess("P1M5_d4d4da855ea8", "P1M5_d4d4da855ea8", None),
            mqtt_sess("custom_p1", "custom_p1", Some(ObservedTopicPrefix::P1m5)),
            mqtt_sess("3030F9FD9234", "3030F9FD9234", None),
            mqtt_sess("ow_aabbccddeeff", "ow_aabbccddeeff", None),
            mqtt_sess(
                "legacy_bepr",
                "legacy_bepr",
                Some(ObservedTopicPrefix::Bepr),
            ),
        ];

        let (total, cats) = build_connected_breakdown(&mqtt, &[], &[], |id| id == "3030F9FD9234");
        assert_eq!(total, 6);
        assert_invariants(total, &cats);

        let p1 = find_cat(&cats, "p1");
        assert_eq!(p1.count, 6);
        // Tie-break: p1m5 (3) before smartstuff (3) alphabetically by id
        assert_eq!(
            p1.children,
            vec![
                ConnectedSubtype {
                    id: "p1m5".into(),
                    label: "P1M5".into(),
                    count: 3,
                },
                ConnectedSubtype {
                    id: "smartstuff".into(),
                    label: "SmartStuff".into(),
                    count: 3,
                },
            ]
        );
    }

    #[test]
    fn test_relays_and_smart_plugs_classification() {
        let registry = vec![
            DeviceEntry::token_v1("dev_r1", "a".repeat(64), Some("shelly_gen2_mqtt".into())),
            DeviceEntry::token_v1("dev_r2", "a".repeat(64), Some("shelly_gen2_mqtt".into())),
            DeviceEntry::token_v1("dev_r3", "a".repeat(64), Some("shelly_gen2_mqtt".into())),
            DeviceEntry::token_v1("dev_pg3", "a".repeat(64), Some("shelly_gen2_mqtt".into())),
            DeviceEntry::token_v1("dev_pg4", "a".repeat(64), Some("shelly_gen2_mqtt".into())),
            DeviceEntry::token_v1("dev_pp1", "a".repeat(64), Some("shelly_gen2_mqtt".into())),
            DeviceEntry::token_v1("dev_cf1", "a".repeat(64), Some("cloudfree_mqtt".into())),
            DeviceEntry::token_v1("dev_cf2", "a".repeat(64), Some("tasmota_mqtt".into())),
            DeviceEntry::token_v1("dev_cf3", "a".repeat(64), None)
                .with_metadata(None, Some("CloudFree Plug P2".into())),
            DeviceEntry::token_v1("dev_tas_p", "a".repeat(64), Some("tasmota_mqtt".into())),
            DeviceEntry::token_v1("dev_tas_r", "a".repeat(64), Some("tasmota_mqtt".into()))
                .with_metadata(Some("relay".into()), None),
            DeviceEntry::token_v1("dev_esp_p", "a".repeat(64), Some("esphome_mqtt".into())),
            DeviceEntry::token_v1("dev_esp_r", "a".repeat(64), Some("esphome_mqtt".into()))
                .with_metadata(Some("relay".into()), None),
            DeviceEntry::token_v1(
                "dev_sh_custom_plug",
                "a".repeat(64),
                Some("shelly_gen2_mqtt".into()),
            )
            .with_metadata(Some("smart_plug".into()), None),
        ];

        let mqtt = vec![
            mqtt_sess("dev_r1", "shellyplus1pm-aabbcc112233", None),
            mqtt_sess("dev_r2", "shellypro4pm-aabbcc112233", None),
            mqtt_sess("dev_r3", "custom-relay-cid", None),
            mqtt_sess("dev_pg3", "shellyplugsg3-aabbcc112233", None),
            mqtt_sess("dev_pg4", "shellyplugpmg4-aabbcc112233", None),
            mqtt_sess("dev_pp1", "shellyplusplugs-aabbcc112233", None),
            mqtt_sess("dev_cf1", "tasmota_1234", None),
            mqtt_sess("dev_cf2", "cloudfree_plug_01", None),
            mqtt_sess("dev_cf3", "dev_cf3", None),
            mqtt_sess("dev_tas_p", "tasmota_plug_99", None),
            mqtt_sess("dev_tas_r", "tasmota_relay_01", None),
            mqtt_sess("dev_esp_p", "esphome-plug-01", None),
            mqtt_sess("dev_esp_r", "esphome-relay-01", None),
            mqtt_sess("dev_sh_custom_plug", "my-custom-shelly-id", None),
        ];

        let (total, cats) = build_connected_breakdown(&mqtt, &[], &registry, |_| false);
        assert_eq!(total, 14);
        assert_invariants(total, &cats);

        let relay = find_cat(&cats, "relay");
        assert_eq!(relay.count, 5);
        assert_eq!(
            relay.children,
            vec![
                ConnectedSubtype {
                    id: "shelly_gen2".into(),
                    label: "Shelly Gen2".into(),
                    count: 3,
                },
                ConnectedSubtype {
                    id: "esphome_relay".into(),
                    label: "ESPHome Relay".into(),
                    count: 1,
                },
                ConnectedSubtype {
                    id: "tasmota_relay".into(),
                    label: "Tasmota Relay".into(),
                    count: 1,
                },
            ]
        );

        let plug = find_cat(&cats, "smart_plug");
        assert_eq!(plug.count, 9);
        assert_eq!(
            plug.children,
            vec![
                ConnectedSubtype {
                    id: "cloudfree_plug".into(),
                    label: "CloudFree Plug".into(),
                    count: 3,
                },
                ConnectedSubtype {
                    id: "esphome_plug".into(),
                    label: "ESPHome Plug".into(),
                    count: 1,
                },
                ConnectedSubtype {
                    id: "shelly_plug".into(),
                    label: "Shelly Plug".into(),
                    count: 1,
                },
                ConnectedSubtype {
                    id: "shelly_plug_gen3".into(),
                    label: "Shelly Plug Gen3".into(),
                    count: 1,
                },
                ConnectedSubtype {
                    id: "shelly_plug_gen4".into(),
                    label: "Shelly Plug Gen4".into(),
                    count: 1,
                },
                ConnectedSubtype {
                    id: "shelly_plus_plug".into(),
                    label: "Shelly Plus Plug".into(),
                    count: 1,
                },
                ConnectedSubtype {
                    id: "tasmota_plug".into(),
                    label: "Tasmota Plug".into(),
                    count: 1,
                },
            ]
        );
    }

    #[test]
    fn test_registry_metadata_overrides_heuristics() {
        let registry = vec![
            // ow_ prefix overridden to relay with custom model
            DeviceEntry::salt("ow_customrelay")
                .with_metadata(Some("relay".into()), Some("Finder Opta Relay".into())),
            // Shelly plug client_id overridden to relay with known model
            DeviceEntry::token_v1(
                "dev_override",
                "a".repeat(64),
                Some("shelly_gen2_mqtt".into()),
            )
            .with_metadata(Some("relay".into()), Some("Shelly Gen2".into())),
            // Custom client_id overridden to smart_plug with known model
            DeviceEntry::token_v1(
                "dev_hint_plug",
                "a".repeat(64),
                Some("shelly_gen2_mqtt".into()),
            )
            .with_metadata(Some("smart_plug".into()), Some("Shelly Plug Gen3".into())),
        ];

        let mqtt = vec![
            mqtt_sess("ow_customrelay", "ow_customrelay", None),
            mqtt_sess("dev_override", "shellyplugsg3-deadbeef", None),
            mqtt_sess("dev_hint_plug", "user-renamed-client", None),
        ];

        let (total, cats) = build_connected_breakdown(&mqtt, &[], &registry, |_| false);
        assert_eq!(total, 3);
        assert_invariants(total, &cats);

        assert_eq!(find_cat(&cats, "p1").count, 0);
        let relay = find_cat(&cats, "relay");
        assert_eq!(relay.count, 2);
        assert_eq!(
            relay.children,
            vec![
                ConnectedSubtype {
                    id: "finder_opta_relay".into(),
                    label: "Finder Opta Relay".into(),
                    count: 1,
                },
                ConnectedSubtype {
                    id: "shelly_gen2".into(),
                    label: "Shelly Gen2".into(),
                    count: 1,
                },
            ]
        );
        let plug = find_cat(&cats, "smart_plug");
        assert_eq!(
            plug.children,
            vec![ConnectedSubtype {
                id: "shelly_plug_gen3".into(),
                label: "Shelly Plug Gen3".into(),
                count: 1,
            }]
        );
    }

    #[test]
    fn test_ocpp_classification_and_dynamic_subtype_cardinality_cap() {
        let registry = vec![DeviceEntry::ocpp_auth_key_v1(
            "dev_AUTEL_PREBOOT",
            "a".repeat(64),
            Some(crate::ocpp::ADAPTER_ID.to_string()),
        )];

        let mut ocpp = vec![
            // Autel via registry adapter before BootNotification
            ocpp_sess("dev_AUTEL_PREBOOT", None, None),
            // Autel via BootNotification vendor (even without registry entry)
            ocpp_sess("dev_AUTEL_BOOT", Some("Autel"), Some("MaxiChargerAC")),
            // Generic static OCPP charger before BootNotification
            ocpp_sess("dev_STATIC_WAIT", None, None),
            // Vendor already prefixes model -> no duplicate vendor word
            ocpp_sess("dev_ALFEN_1", Some("Alfen"), Some("Alfen Eve Single Pro")),
            ocpp_sess("dev_ALFEN_2", Some("Alfen"), Some("Alfen Eve Single Pro")),
        ];

        // Add 35 more distinct dynamic OCPP vendor/models (total 36 dynamic -> top 32 kept, 4 folded to ocpp_other)
        for i in 0..35 {
            ocpp.push(ocpp_sess(
                &format!("dev_DYN_{i:02}"),
                Some(&format!("Vendor{i:02}")),
                Some("ACBox"),
            ));
        }

        let (total, cats) = build_connected_breakdown(&[], &ocpp, &registry, |_| false);
        assert_eq!(total, 40);
        assert_invariants(total, &cats);

        let ev = find_cat(&cats, "ev_charger");
        assert_eq!(ev.count, 40);

        // Verify Autel MaxiCharger (2), Alfen Eve Single Pro (2), OCPP Charger (1), and ocpp_other (4)
        let find_sub = |id: &str| {
            ev.children
                .iter()
                .find(|c| c.id == id)
                .unwrap_or_else(|| panic!("missing subtype {id}"))
        };
        assert_eq!(find_sub("autel_maxicharger").count, 2);
        assert_eq!(find_sub("autel_maxicharger").label, "Autel MaxiCharger");
        assert_eq!(find_sub("ocpp_alfen_eve_single_pro").count, 2);
        assert_eq!(
            find_sub("ocpp_alfen_eve_single_pro").label,
            "Alfen Eve Single Pro"
        );
        assert_eq!(find_sub("ocpp_generic").count, 1);
        assert_eq!(find_sub("ocpp_other").count, 4);
        assert_eq!(find_sub("ocpp_other").label, "Other OCPP Charger");

        // Total distinct dynamic subtypes (excluding known autel_maxicharger, ocpp_generic, ocpp_other) == 32
        let dynamic_count = ev
            .children
            .iter()
            .filter(|c| {
                !matches!(
                    c.id.as_str(),
                    "autel_maxicharger" | "ocpp_generic" | "ocpp_other"
                )
            })
            .count();
        assert_eq!(dynamic_count, MAX_DYNAMIC_SUBTYPES);
    }

    #[test]
    fn test_other_catch_all_and_zero_pii_sanitization() {
        let registry = vec![
            DeviceEntry::token_v1("dev_gen", "a".repeat(64), Some("generic_mqtt".into())),
            DeviceEntry::token_v1("dev_no_adp", "a".repeat(64), None),
            DeviceEntry::token_v1(
                "dev_weird",
                "a".repeat(64),
                Some("acme_secret_proto".into()),
            ),
        ];

        let secret_client_id = "shellyplus1pm-SECRET_MAC_AABBCCDDEEFF_user@example.com";
        let mqtt = vec![
            mqtt_sess("control", "control-session-ip-10.0.0.5", None),
            mqtt_sess("dev_gen", "dev_gen_192.168.1.42", None),
            mqtt_sess("dev_no_adp", "dev_no_adp_secret", None),
            mqtt_sess("dev_weird", "dev_weird_secret", None),
            mqtt_sess("unknown_client_99", "unknown_client_99_pii", None),
            mqtt_sess("dev_sh_pii", secret_client_id, None),
        ];

        let ocpp = vec![ocpp_sess(
            "dev_HOSTILE_SN999",
            Some("  Wallbox\r\n\t⚡  "),
            Some(&format!("Pulsar {}", "X".repeat(80))),
        )];

        let (total, cats) =
            build_connected_breakdown(&mqtt, &ocpp, &registry, |id| id == "control");
        assert_eq!(total, 7);
        assert_invariants(total, &cats);

        let other = find_cat(&cats, "other");
        assert_eq!(other.count, 5);
        assert_eq!(
            other.children,
            vec![
                ConnectedSubtype {
                    id: "generic_mqtt".into(),
                    label: "Generic MQTT".into(),
                    count: 2,
                },
                ConnectedSubtype {
                    id: "control".into(),
                    label: "Control Client".into(),
                    count: 1,
                },
                ConnectedSubtype {
                    id: "other_adapter".into(),
                    label: "Other Device".into(),
                    count: 1,
                },
                ConnectedSubtype {
                    id: "unclassified".into(),
                    label: "Unclassified".into(),
                    count: 1,
                },
            ]
        );

        // Zero-PII check across serialized JSON
        let serialized = serde_json::to_string(&cats).unwrap();
        for forbidden in [
            "SECRET_MAC",
            "AABBCCDDEEFF",
            "user@example.com",
            "10.0.0.5",
            "192.168.1.42",
            "unknown_client_99",
            "dev_HOSTILE_SN999",
            "acme_secret_proto",
            "\r",
            "\n",
            "\t",
            "⚡",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "serialized breakdown must not leak {forbidden:?}: {serialized}"
            );
        }

        // OCPP dynamic subtype label <= 48 chars and id <= 32 chars, ASCII only
        let ev = find_cat(&cats, "ev_charger");
        assert_eq!(ev.children.len(), 1);
        let child = &ev.children[0];
        assert!(child.label.len() <= MAX_SUBTYPE_LABEL_LEN);
        assert!(child.id.len() <= MAX_SUBTYPE_ID_LEN);
        assert!(child.id.starts_with("ocpp_"));
        assert!(child
            .id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
        assert!(child.label.bytes().all(|b| (0x20..=0x7E).contains(&b)));
    }

    #[test]
    fn test_mqtt_registry_model_dynamic_subtype_cardinality_cap() {
        let mut registry = Vec::new();
        let mut mqtt = Vec::new();
        // 35 distinct custom relay models -> top 32 retained deterministically, 3 folded to relay_other
        for i in 0..35 {
            let dev_id = format!("dev_rel_{i:02}");
            registry.push(
                DeviceEntry::token_v1(&dev_id, "a".repeat(64), Some("generic_mqtt".into()))
                    .with_metadata(Some("relay".into()), Some(format!("Acme Relay {i:02}"))),
            );
            mqtt.push(mqtt_sess(&dev_id, &format!("cid_{i:02}"), None));
        }

        let (total, cats) = build_connected_breakdown(&mqtt, &[], &registry, |_| false);
        assert_eq!(total, 35);
        assert_invariants(total, &cats);

        let relay = find_cat(&cats, "relay");
        assert_eq!(relay.count, 35);
        let overflow = relay
            .children
            .iter()
            .find(|c| c.id == "relay_other")
            .expect("overflow subtype relay_other must be emitted");
        assert_eq!(overflow.label, "Other Relay");
        assert_eq!(overflow.count, 3);
        let dynamic_count = relay
            .children
            .iter()
            .filter(|c| c.id != "relay_other")
            .count();
        assert_eq!(dynamic_count, MAX_DYNAMIC_SUBTYPES);
    }

    #[test]
    fn test_ocpp_edge_cases_model_only_autel_other_collision_and_case_insensitive_registry() {
        let registry = vec![DeviceEntry::ocpp_auth_key_v1(
            "dev_AUTEL_UPPER",
            "a".repeat(64),
            Some(crate::ocpp::ADAPTER_ID.to_string()),
        )];
        let ocpp = vec![
            // Case-insensitive ow_id lookup against uppercase registry dongle
            ocpp_sess("dev_autel_upper", None, None),
            // Vendor missing, model contains MaxiCharger -> still Autel MaxiCharger
            ocpp_sess("dev_AUTEL_MODEL_ONLY", None, Some("MaxiCharger AC Ultra")),
            // Vendor "Other" collides with ocpp_other -> folds cleanly into known overflow bucket
            ocpp_sess("dev_OTHER_VENDOR", Some("Other"), None),
            // Non-ASCII / punctuation-only vendor -> safely falls back to ocpp_generic / ocpp_other without empty id
            ocpp_sess("dev_EMOJI_VENDOR", Some("⚡⚡⚡"), None),
            ocpp_sess("dev_PUNCT_VENDOR", Some("---"), None),
        ];

        let (total, cats) = build_connected_breakdown(&[], &ocpp, &registry, |_| false);
        assert_eq!(total, 5);
        assert_invariants(total, &cats);

        let ev = find_cat(&cats, "ev_charger");
        assert_eq!(ev.count, 5);
        let find_sub = |id: &str| {
            ev.children
                .iter()
                .find(|c| c.id == id)
                .unwrap_or_else(|| panic!("missing subtype {id}: {:?}", ev.children))
        };
        assert_eq!(find_sub("autel_maxicharger").count, 2);
        assert_eq!(find_sub("ocpp_other").count, 2);
        assert_eq!(find_sub("ocpp_generic").count, 1);
    }
}
