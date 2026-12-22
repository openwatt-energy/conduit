//! Autel MaxiCharger AC Wallbox vendor-specific logic (kept vendor-isolated).
//!
//! MR1 only captures `BootNotification.firmwareVersion`. The `set_amps` firmware
//! floor gate and the absolute `ChargePointMaxProfile` builder land in MR2, and
//! the `Finishing -> Reset` start/stop semantics land in MR3. See GitLab
//! `openwatt/openwatt-infra#245` §4.

/// Minimum Charge Control Module version required before the station current
/// ceiling (`ChargePointMaxProfile`) is honoured by the Autel firmware.
pub const CHARGE_CONTROL_MIN: &str = "V1.51.00";

/// Minimum Power Control Module version required before the station current
/// ceiling is honoured by the Autel firmware.
pub const POWER_CONTROL_MIN: &str = "V1.19.00";

/// Firmware-floor verdict for the `set_amps` capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareFloorVerdict {
    /// Floor met (or module versions not yet known) — `set_amps` allowed.
    Allowed,
    /// Firmware below the floor — `set_amps` must be rejected deterministically.
    Rejected,
}

/// Evaluate the firmware floor for `set_amps`.
///
/// MR1: `BootNotification.firmwareVersion` carries only the charger firmware
/// (e.g. `PFA0102|V0.00.00|V1.38.00||2.4.3.0`) and does not reliably expose the
/// Charge Control / Power Control module versions (issue OQ-5). Until MR2 adds a
/// `GetConfiguration`/`DataTransfer` module-version probe, we conservatively
/// *allow* `set_amps` rather than silently disabling it.
pub fn firmware_floor_gate(_firmware_version: Option<&str>) -> FirmwareFloorVerdict {
    FirmwareFloorVerdict::Allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mr1_firmware_floor_gate_allows_when_module_versions_unknown() {
        // Until MR2 reads module versions, the gate never blocks `set_amps`.
        assert_eq!(
            firmware_floor_gate(Some("PFA0102|V0.00.00|V1.38.00||2.4.3.0")),
            FirmwareFloorVerdict::Allowed
        );
        assert_eq!(firmware_floor_gate(None), FirmwareFloorVerdict::Allowed);
    }

    #[test]
    fn test_firmware_floor_constants_documented() {
        assert_eq!(CHARGE_CONTROL_MIN, "V1.51.00");
        assert_eq!(POWER_CONTROL_MIN, "V1.19.00");
    }
}
