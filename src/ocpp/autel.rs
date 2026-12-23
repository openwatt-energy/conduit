//! Autel MaxiCharger AC Wallbox vendor-specific logic (kept vendor-isolated).
//!
//! Covers:
//! - Autel Charge Control / Power Control module firmware-floor gate
//!   (`CHARGE_CONTROL_MIN = V1.51.00`, `POWER_CONTROL_MIN = V1.19.00`).
//! - Safe `set_amps` clamping, pause (`0 A`), and OCPP 1.6-J §7.14 0.1 A rounding.
//! - Absolute `ChargePointMaxProfile` builder (`connectorId: 0`,
//!   `chargingProfileKind: "Absolute"` — never `"Relative"`).
//! - Optional post-boot `GetConfiguration` module-version probe payload & parser.
//! - Autel `Finishing -> Reset` recovery detection (`requires_reset_before_start`).
//!
//! See GitLab `openwatt/openwatt-infra#245` §4, `#258`, and `#259`.

use crate::ocpp::session::{ConnectorStatus, Session};
use serde_json::Value;
use std::fmt;

/// Minimum Charge Control Module version required before the station current
/// ceiling (`ChargePointMaxProfile`) is honoured by the Autel firmware.
pub const CHARGE_CONTROL_MIN: &str = "V1.51.00";

/// Minimum Power Control Module version required before the station current
/// ceiling is honoured by the Autel firmware.
pub const POWER_CONTROL_MIN: &str = "V1.19.00";

/// Parsed [`CHARGE_CONTROL_MIN`].
pub const CHARGE_CONTROL_MIN_VERSION: ModuleVersion = ModuleVersion(1, 51, 0);

/// Parsed [`POWER_CONTROL_MIN`].
pub const POWER_CONTROL_MIN_VERSION: ModuleVersion = ModuleVersion(1, 19, 0);

/// IEC 61851 minimum active pilot current (amps). Values in `(0, 6)` clamp down
/// to `0.0 A` (safe pause) rather than up to `6.0 A` to avoid breaker/surplus
/// overshoot.
pub const AUTEL_MIN_ACTIVE_AMPS: f64 = 6.0;

/// Maximum per-phase AC current ceiling for MaxiCharger AC Wallbox (7.4 / 11 / 22 kW).
pub const AUTEL_MAX_AMPS: f64 = 32.0;

/// Fixed UTC anchor for Absolute `ChargePointMaxProfile` (`validFrom` &
/// `chargingSchedule.startSchedule`).
pub const ABSOLUTE_ANCHOR_UTC: &str = "2020-01-01T00:00:00Z";

/// Fixed `chargingProfileId` for the station ceiling profile so each update
/// overwrites the previous cap cleanly rather than exhausting profile slots.
pub const STATION_MAX_PROFILE_ID: u32 = 1;

/// Semantic triple `V{major}.{minor:02}.{patch:02}` for Autel firmware modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleVersion(pub u32, pub u32, pub u32);

impl fmt::Display for ModuleVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "V{}.{:02}.{:02}", self.0, self.1, self.2)
    }
}

/// Parsed Charge Control & Power Control module versions reported by an Autel charger.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModuleVersions {
    pub charge_control: Option<ModuleVersion>,
    pub power_control: Option<ModuleVersion>,
}

impl ModuleVersions {
    /// Merge newly discovered non-`None` module versions into `self`.
    pub fn merge(&mut self, other: ModuleVersions) {
        if other.charge_control.is_some() {
            self.charge_control = other.charge_control;
        }
        if other.power_control.is_some() {
            self.power_control = other.power_control;
        }
    }
}

/// Policy knobs controlling how the firmware-floor gate handles confirmed-low
/// and unknown module versions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FirmwareFloorPolicy {
    /// Reject `set_amps` when module versions cannot be confirmed (default: `false`).
    pub strict: bool,
    /// Operator override: warn and allow even when confirmed below floor (default: `false`).
    pub ignore_floor: bool,
}

/// Firmware-floor verdict for the `set_amps` capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareFloorVerdict {
    /// Both module versions confirmed at or above the Autel floor.
    Allowed,
    /// One or both module versions unknown, neither confirmed below floor, and
    /// policy is non-strict — allow conservatively with a warning.
    AllowedUnknown,
    /// Confirmed below floor, but operator set `ignore_floor = true`.
    AllowedOverridden,
    /// Rejected deterministically — `set_amps` must return HTTP `409 Conflict`
    /// with zero OCPP frames emitted.
    Rejected { reason: &'static str },
}

impl FirmwareFloorVerdict {
    pub fn is_allowed(&self) -> bool {
        !matches!(self, Self::Rejected { .. })
    }
}

/// Result of validating and clamping a requested `set_amps` value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClampedAmps {
    pub requested: f64,
    pub applied: f64,
    pub clamped: bool,
}

/// Parse an Autel module version string such as `"V1.51.00"` or `"1.19.00"`.
///
/// Treats `(0, 0, 0)` (e.g. Autel placeholder `"V0.00.00"`) as `None`
/// (absent/unknown), never as below floor.
pub fn parse_module_version(raw: &str) -> Option<ModuleVersion> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('V')
        .or_else(|| trimmed.strip_prefix('v'))
        .unwrap_or(trimmed);

    let mut parts = stripped.split('.');
    let major = parse_ascii_u32(parts.next()?)?;
    let minor = parse_ascii_u32(parts.next()?)?;
    let patch = parse_ascii_u32(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }

    if (major, minor, patch) == (0, 0, 0) {
        return None;
    }

    Some(ModuleVersion(major, minor, patch))
}

fn parse_ascii_u32(part: &str) -> Option<u32> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u32>().ok()
}

fn is_charge_control_label(label: &str) -> bool {
    label.eq_ignore_ascii_case("ChargeControl")
        || label.eq_ignore_ascii_case("ChargeControlVersion")
        || label.eq_ignore_ascii_case("CCM")
        || label.eq_ignore_ascii_case("CCMVersion")
}

fn is_power_control_label(label: &str) -> bool {
    label.eq_ignore_ascii_case("PowerControl")
        || label.eq_ignore_ascii_case("PowerControlVersion")
        || label.eq_ignore_ascii_case("PCM")
        || label.eq_ignore_ascii_case("PCMVersion")
}

/// Extract explicitly labeled Charge Control / Power Control module versions
/// from `BootNotification.firmwareVersion`.
///
/// Unlabeled strings (e.g. `"V1.38.00"` or `"PFA0102|V0.00.00|V1.38.00||2.4.3.0"`)
/// do **not** guess positional module mapping (CTO OQ-5) and yield
/// `ModuleVersions { charge_control: None, power_control: None }`.
pub fn parse_firmware_modules(firmware_version: Option<&str>) -> ModuleVersions {
    let Some(raw) = firmware_version else {
        return ModuleVersions::default();
    };

    let mut out = ModuleVersions::default();
    for token in raw.split(|c: char| matches!(c, '|' | ';' | ',') || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let Some((label, value)) = token.split_once(':').or_else(|| token.split_once('=')) else {
            continue;
        };
        let label = label.trim();
        let value = value.trim();
        if is_charge_control_label(label) {
            if let Some(v) = parse_module_version(value) {
                out.charge_control = Some(v);
            }
        } else if is_power_control_label(label) {
            if let Some(v) = parse_module_version(value) {
                out.power_control = Some(v);
            }
        }
    }
    out
}

/// Extract Charge Control / Power Control module versions from an OCPP
/// `GetConfiguration.conf` payload (`{"configurationKey": [{"key": ..., "value": ...}]}`).
pub fn parse_get_configuration_modules(payload: &Value) -> ModuleVersions {
    let mut out = ModuleVersions::default();
    let Some(keys) = payload.get("configurationKey").and_then(|v| v.as_array()) else {
        return out;
    };
    for entry in keys {
        let Some(key) = entry.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(val) = entry.get("value").and_then(|v| v.as_str()) else {
            continue;
        };
        if is_charge_control_label(key) {
            if let Some(v) = parse_module_version(val) {
                out.charge_control = Some(v);
            }
        } else if is_power_control_label(key) {
            if let Some(v) = parse_module_version(val) {
                out.power_control = Some(v);
            }
        }
    }
    out
}

/// Evaluate the Autel firmware floor gate for `set_amps`.
pub fn firmware_floor_gate(
    modules: &ModuleVersions,
    policy: &FirmwareFloorPolicy,
) -> FirmwareFloorVerdict {
    let cc_below = modules
        .charge_control
        .is_some_and(|v| v < CHARGE_CONTROL_MIN_VERSION);
    let pc_below = modules
        .power_control
        .is_some_and(|v| v < POWER_CONTROL_MIN_VERSION);

    if cc_below || pc_below {
        if policy.ignore_floor {
            return FirmwareFloorVerdict::AllowedOverridden;
        }
        return FirmwareFloorVerdict::Rejected {
            reason: "set_amps unsupported on this firmware",
        };
    }

    if modules.charge_control.is_some() && modules.power_control.is_some() {
        return FirmwareFloorVerdict::Allowed;
    }

    if policy.strict && !policy.ignore_floor {
        FirmwareFloorVerdict::Rejected {
            reason: "module versions unknown under strict firmware floor",
        }
    } else {
        FirmwareFloorVerdict::AllowedUnknown
    }
}

/// Validate and normalize a requested `set_amps` value according to IEC 61851,
/// Autel MaxiCharger limits, and OCPP 1.6-J §7.14 (max 1 decimal place).
pub fn clamp_amps(requested: f64) -> Result<ClampedAmps, &'static str> {
    if !requested.is_finite() || requested < 0.0 {
        return Err("amps must be a finite non-negative number");
    }
    if requested == 0.0 {
        return Ok(ClampedAmps {
            requested: 0.0,
            applied: 0.0,
            clamped: false,
        });
    }
    if requested < AUTEL_MIN_ACTIVE_AMPS {
        return Ok(ClampedAmps {
            requested,
            applied: 0.0,
            clamped: true,
        });
    }
    if requested > AUTEL_MAX_AMPS {
        return Ok(ClampedAmps {
            requested,
            applied: AUTEL_MAX_AMPS,
            clamped: true,
        });
    }
    let rounded = (requested * 10.0).round() / 10.0;
    Ok(ClampedAmps {
        requested,
        applied: rounded,
        clamped: false,
    })
}

/// Build the OCPP 1.6-J `SetChargingProfile` payload for Autel MaxiCharger.
///
/// Always emits an **Absolute** `ChargePointMaxProfile` on `connectorId: 0`
/// with fixed `chargingProfileId: 1`, `stackLevel: 0`, UTC anchor
/// `2020-01-01T00:00:00Z`, and a single period `{startPeriod: 0, limit}`.
/// Never emits `"Relative"` (Autel rejects Relative station profiles).
pub fn build_set_charging_profile_payload(limit_amps: f64) -> Value {
    serde_json::json!({
        "connectorId": 0,
        "csChargingProfiles": {
            "chargingProfileId": STATION_MAX_PROFILE_ID,
            "stackLevel": 0,
            "chargingProfilePurpose": "ChargePointMaxProfile",
            "chargingProfileKind": "Absolute",
            "validFrom": ABSOLUTE_ANCHOR_UTC,
            "chargingSchedule": {
                "startSchedule": ABSOLUTE_ANCHOR_UTC,
                "chargingRateUnit": "A",
                "chargingSchedulePeriod": [
                    {
                        "startPeriod": 0,
                        "limit": limit_amps
                    }
                ]
            }
        }
    })
}

/// Suggested caller retry delay (seconds) after an automatic `Reset(Soft)` is
/// accepted to clear Autel's `Finishing` state.
pub const AUTEL_FINISHING_RESET_RETRY_AFTER_SECS: u64 = 30;

/// Build the optional post-boot `GetConfiguration` module-version probe payload.
pub fn build_firmware_probe_payload() -> Value {
    serde_json::json!({
        "key": ["ChargeControlVersion", "PowerControlVersion"]
    })
}

/// Returns `true` when the Autel MaxiCharger requires a `Soft` `Reset` before
/// `RemoteStartTransaction` can succeed.
///
/// After `RemoteStopTransaction` + `StopTransaction`, Autel firmware holds
/// connector 1 in `Finishing` indefinitely while the cable remains plugged in
/// and rejects `RemoteStartTransaction` until unplugged or soft-reset.
pub fn requires_reset_before_start(session: &Session) -> bool {
    session.connector_state == Some(ConnectorStatus::Finishing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_firmware_floor_constants_documented() {
        assert_eq!(CHARGE_CONTROL_MIN, "V1.51.00");
        assert_eq!(POWER_CONTROL_MIN, "V1.19.00");
        assert_eq!(CHARGE_CONTROL_MIN_VERSION.to_string(), CHARGE_CONTROL_MIN);
        assert_eq!(POWER_CONTROL_MIN_VERSION.to_string(), POWER_CONTROL_MIN);
    }

    #[test]
    fn test_parse_module_version_and_placeholder() {
        assert_eq!(
            parse_module_version("V1.51.00"),
            Some(ModuleVersion(1, 51, 0))
        );
        assert_eq!(
            parse_module_version("v1.19.02"),
            Some(ModuleVersion(1, 19, 2))
        );
        assert_eq!(
            parse_module_version("  2.0.5  "),
            Some(ModuleVersion(2, 0, 5))
        );
        // Autel placeholder V0.00.00 is treated as unknown (None), never below floor.
        assert_eq!(parse_module_version("V0.00.00"), None);
        assert_eq!(parse_module_version("0.0.0"), None);
        assert_eq!(parse_module_version("v0.00.00"), None);
        // Malformed strings -> None.
        for bad in ["", "V1.51", "V1.51.00.1", "V1.a.0", "PFA0102", "V-1.0.0"] {
            assert_eq!(parse_module_version(bad), None, "bad={bad}");
        }
    }

    #[test]
    fn test_parse_firmware_modules_labeled_vs_unlabeled() {
        // Unlabeled real Autel BootNotification strings must NOT guess positional mapping.
        assert_eq!(
            parse_firmware_modules(Some("PFA0102|V0.00.00|V1.38.00||2.4.3.0")),
            ModuleVersions::default()
        );
        assert_eq!(
            parse_firmware_modules(Some("V1.38.00")),
            ModuleVersions::default()
        );
        assert_eq!(parse_firmware_modules(None), ModuleVersions::default());

        // Explicit labeled formats with various separators & aliases.
        let m1 = parse_firmware_modules(Some("ChargeControl=V1.51.00|PowerControl=V1.19.00"));
        assert_eq!(m1.charge_control, Some(ModuleVersion(1, 51, 0)));
        assert_eq!(m1.power_control, Some(ModuleVersion(1, 19, 0)));

        let m2 = parse_firmware_modules(Some("ccm:V1.50.99; pcm:v1.18.05"));
        assert_eq!(m2.charge_control, Some(ModuleVersion(1, 50, 99)));
        assert_eq!(m2.power_control, Some(ModuleVersion(1, 18, 5)));

        let m3 = parse_firmware_modules(Some(
            "PFA0102 ChargeControlVersion=V1.52.00, PCMVersion:V0.00.00",
        ));
        assert_eq!(m3.charge_control, Some(ModuleVersion(1, 52, 0)));
        assert_eq!(m3.power_control, None);
    }

    #[test]
    fn test_parse_get_configuration_modules() {
        let payload = serde_json::json!({
            "configurationKey": [
                {"key": "ChargeControlVersion", "readonly": true, "value": "V1.51.00"},
                {"key": "PowerControlVersion", "readonly": true, "value": "V1.18.99"},
                {"key": "OtherKey", "readonly": false, "value": "42"}
            ]
        });
        let m = parse_get_configuration_modules(&payload);
        assert_eq!(m.charge_control, Some(ModuleVersion(1, 51, 0)));
        assert_eq!(m.power_control, Some(ModuleVersion(1, 18, 99)));

        // Malformed / empty payload returns default without panic.
        assert_eq!(
            parse_get_configuration_modules(&serde_json::json!({})),
            ModuleVersions::default()
        );
    }

    #[test]
    fn test_firmware_floor_gate_truth_table() {
        let default_policy = FirmwareFloorPolicy::default();
        let strict_policy = FirmwareFloorPolicy {
            strict: true,
            ignore_floor: false,
        };
        let override_policy = FirmwareFloorPolicy {
            strict: true,
            ignore_floor: true,
        };

        // Both meet exact floor -> Allowed under all policies.
        let exact = ModuleVersions {
            charge_control: Some(ModuleVersion(1, 51, 0)),
            power_control: Some(ModuleVersion(1, 19, 0)),
        };
        assert_eq!(
            firmware_floor_gate(&exact, &default_policy),
            FirmwareFloorVerdict::Allowed
        );
        assert_eq!(
            firmware_floor_gate(&exact, &strict_policy),
            FirmwareFloorVerdict::Allowed
        );

        // Charge control below floor -> Rejected unless ignore_floor.
        let low_cc = ModuleVersions {
            charge_control: Some(ModuleVersion(1, 50, 99)),
            power_control: Some(ModuleVersion(1, 20, 0)),
        };
        assert!(!firmware_floor_gate(&low_cc, &default_policy).is_allowed());
        assert!(!firmware_floor_gate(&low_cc, &strict_policy).is_allowed());
        assert_eq!(
            firmware_floor_gate(&low_cc, &override_policy),
            FirmwareFloorVerdict::AllowedOverridden
        );

        // Power control below floor (even if charge control is unknown) -> Rejected unless ignore_floor.
        let low_pc = ModuleVersions {
            charge_control: None,
            power_control: Some(ModuleVersion(1, 18, 99)),
        };
        assert!(!firmware_floor_gate(&low_pc, &default_policy).is_allowed());
        assert_eq!(
            firmware_floor_gate(&low_pc, &override_policy),
            FirmwareFloorVerdict::AllowedOverridden
        );

        // Unknown versions (e.g. unlabeled Autel firmware with V0.00.00 placeholder):
        // AllowedUnknown by default, Rejected under strict, AllowedUnknown under ignore_floor.
        let unknown = parse_firmware_modules(Some("PFA0102|V0.00.00|V1.38.00||2.4.3.0"));
        assert_eq!(
            firmware_floor_gate(&unknown, &default_policy),
            FirmwareFloorVerdict::AllowedUnknown
        );
        assert!(!firmware_floor_gate(&unknown, &strict_policy).is_allowed());
        assert_eq!(
            firmware_floor_gate(&unknown, &override_policy),
            FirmwareFloorVerdict::AllowedUnknown
        );

        // One known above floor, one unknown -> AllowedUnknown default, Rejected strict.
        let partial = ModuleVersions {
            charge_control: Some(ModuleVersion(1, 52, 0)),
            power_control: None,
        };
        assert_eq!(
            firmware_floor_gate(&partial, &default_policy),
            FirmwareFloorVerdict::AllowedUnknown
        );
        assert!(!firmware_floor_gate(&partial, &strict_policy).is_allowed());
    }

    #[test]
    fn test_clamp_amps_semantics() {
        // 0 -> pause, not clamped.
        assert_eq!(
            clamp_amps(0.0).unwrap(),
            ClampedAmps {
                requested: 0.0,
                applied: 0.0,
                clamped: false,
            }
        );
        assert_eq!(
            clamp_amps(-0.0).unwrap(),
            ClampedAmps {
                requested: 0.0,
                applied: 0.0,
                clamped: false,
            }
        );

        // (0, 6) -> clamp DOWN to 0.0 pause (never up to 6 A).
        for v in [0.1, 3.5, 5.99] {
            assert_eq!(
                clamp_amps(v).unwrap(),
                ClampedAmps {
                    requested: v,
                    applied: 0.0,
                    clamped: true,
                }
            );
        }

        // [6, 32] -> rounded to 1 decimal place, not clamped.
        assert_eq!(
            clamp_amps(6.0).unwrap(),
            ClampedAmps {
                requested: 6.0,
                applied: 6.0,
                clamped: false,
            }
        );
        assert_eq!(
            clamp_amps(16.36).unwrap(),
            ClampedAmps {
                requested: 16.36,
                applied: 16.4,
                clamped: false,
            }
        );
        assert_eq!(
            clamp_amps(32.0).unwrap(),
            ClampedAmps {
                requested: 32.0,
                applied: 32.0,
                clamped: false,
            }
        );

        // > 32 -> clamp down to 32.0.
        assert_eq!(
            clamp_amps(40.0).unwrap(),
            ClampedAmps {
                requested: 40.0,
                applied: 32.0,
                clamped: true,
            }
        );

        // Negative or non-finite -> Err.
        for bad in [-0.1, -16.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(clamp_amps(bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn test_build_set_charging_profile_payload_autel_invariants() {
        let p = build_set_charging_profile_payload(16.0);
        assert_eq!(p["connectorId"], 0);
        let cp = &p["csChargingProfiles"];
        assert_eq!(cp["chargingProfileId"], 1);
        assert_eq!(cp["stackLevel"], 0);
        assert_eq!(cp["chargingProfilePurpose"], "ChargePointMaxProfile");
        assert_eq!(cp["chargingProfileKind"], "Absolute");
        assert_eq!(cp["validFrom"], "2020-01-01T00:00:00Z");
        // Optional fields omitted.
        assert!(cp.get("recurrencyKind").is_none());
        assert!(cp.get("validTo").is_none());
        assert!(cp.get("transactionId").is_none());

        let sched = &cp["chargingSchedule"];
        assert_eq!(sched["startSchedule"], "2020-01-01T00:00:00Z");
        assert_eq!(sched["chargingRateUnit"], "A");
        assert!(sched.get("duration").is_none());
        assert!(sched.get("minChargingRate").is_none());

        let periods = sched["chargingSchedulePeriod"].as_array().unwrap();
        assert_eq!(periods.len(), 1);
        assert_eq!(periods[0]["startPeriod"], 0);
        assert_eq!(periods[0]["limit"], 16.0);
        assert!(periods[0].get("numberPhases").is_none());
    }

    #[test]
    fn test_requires_reset_before_start_only_when_finishing() {
        let mut session = Session::new("dev_AUTEL01".to_string());
        assert!(!requires_reset_before_start(&session));

        for status in [
            ConnectorStatus::Available,
            ConnectorStatus::Preparing,
            ConnectorStatus::Charging,
            ConnectorStatus::SuspendedEVSE,
            ConnectorStatus::SuspendedEV,
            ConnectorStatus::Reserved,
            ConnectorStatus::Unavailable,
            ConnectorStatus::Faulted,
            ConnectorStatus::Unknown("Other".into()),
        ] {
            session.connector_state = Some(status.clone());
            assert!(
                !requires_reset_before_start(&session),
                "should not require reset for {status:?}"
            );
        }

        session.connector_state = Some(ConnectorStatus::Finishing);
        assert!(requires_reset_before_start(&session));
    }
}
