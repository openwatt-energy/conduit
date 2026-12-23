//! OCPP 1.6-J downlink command abstraction, validation, and active session registry.
//!
//! Designed so MR3 (`#259`: `switch`, `Reset`) adds variants to
//! [`CapabilityCommand`] and [`CommandMetadata`] without refactoring
//! [`crate::ocpp::listener`] or [`crate::api`].

use crate::auth::CompositeAuth;
use crate::ocpp::autel::{self, FirmwareFloorPolicy, FirmwareFloorVerdict};
use crate::ocpp::session::Session;
use crate::ocpp::{IdentityRegistry, ADAPTER_ID, OCPP_AUTH_KEY_V1};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio::time::Duration;

/// Default bounded timeout for waiting on an OCPP `CALLRESULT`/`CALLERROR`.
pub const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 10;

/// Default OCPP 1.6-J `idTag` used by `switch(on: true)` when `args.id_tag` is
/// omitted and `CONDUIT_OCPP_DEFAULT_ID_TAG` is unset.
pub const DEFAULT_ID_TAG: &str = "openwatt";

/// Bounded per-session outbound command queue depth.
pub const SESSION_COMMAND_QUEUE_CAPACITY: usize = 16;

/// Validate an OCPP 1.6-J `CiString20Type` `idTag`: `1..=20` printable ASCII
/// characters (`0x20..=0x7E`, no control chars or non-ASCII bytes).
pub fn is_valid_id_tag(tag: &str) -> bool {
    (1..=20).contains(&tag.len()) && tag.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// OCPP 1.6-J `ResetType` enum (`"Soft"` | `"Hard"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetType {
    Soft,
    Hard,
}

impl ResetType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Soft => "Soft",
            Self::Hard => "Hard",
        }
    }
}

/// Validated capability command parsed from the `{capability, args}` HTTP envelope
/// (CTO decision OQ-7).
#[derive(Debug, Clone, PartialEq)]
pub enum CapabilityCommand {
    SetAmps {
        amps: f64,
        connector_id: Option<u32>,
    },
    Switch {
        on: bool,
        id_tag: Option<String>,
        connector_id: Option<u32>,
        auto_reset: bool,
    },
    Reset {
        reset_type: ResetType,
    },
}

impl CapabilityCommand {
    pub fn capability_name(&self) -> &'static str {
        match self {
            Self::SetAmps { .. } => "set_amps",
            Self::Switch { .. } => "switch",
            Self::Reset { .. } => "reset",
        }
    }

    pub fn ocpp_action(&self) -> &'static str {
        match self {
            Self::SetAmps { .. } => "SetChargingProfile",
            Self::Switch { on: true, .. } => "RemoteStartTransaction",
            Self::Switch { on: false, .. } => "RemoteStopTransaction",
            Self::Reset { .. } => "Reset",
        }
    }
}

/// Validation failure when parsing a `{capability, args}` command envelope
/// (maps to HTTP `400 Bad Request`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CommandValidationError(pub String);

/// Capability-specific metadata returned alongside an OCPP `CALLRESULT`.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandMetadata {
    SetAmps {
        requested_amps: f64,
        applied_amps: f64,
        clamped: bool,
    },
    SwitchStart,
    SwitchStop {
        transaction_id: u32,
    },
    SwitchAutoReset {
        reset_type: ResetType,
    },
    Reset {
        reset_type: ResetType,
    },
}

/// Serialized OCPP `CALL` built from a validated [`CapabilityCommand`] after
/// running session-dependent guards (e.g. Autel firmware floor or `Finishing` state).
#[derive(Debug, Clone)]
pub struct OutboundCall {
    pub capability: &'static str,
    pub action: &'static str,
    pub payload: Value,
    pub metadata: CommandMetadata,
}

/// Correlated reply returned by the charge point for an outbound OCPP `CALL`.
#[derive(Debug, Clone, PartialEq)]
pub enum OcppReply {
    CallResult(Value),
    CallError {
        error_code: String,
        error_description: String,
        error_details: Value,
    },
}

/// Full correlated outcome returned to the HTTP caller when the charger answers.
#[derive(Debug, Clone, PartialEq)]
pub struct DispatchedCommandResult {
    pub ow_id: String,
    pub capability: &'static str,
    pub action: &'static str,
    pub metadata: CommandMetadata,
    pub reply: OcppReply,
}

/// Failure modes when building or dispatching an OCPP downlink command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandDispatchError {
    Validation(String),
    FirmwareUnsupported {
        reason: String,
        firmware_version: Option<String>,
        charge_control: Option<String>,
        power_control: Option<String>,
    },
    NoActiveTransaction,
    ResetInProgress,
    FinishingResetRequired,
    ChargerOffline,
    ChargerDisconnected,
    ChargerBusy,
    Timeout {
        capability: &'static str,
        action: &'static str,
    },
}

/// Request enqueued onto a connected OCPP session task.
pub struct OcppOutboundRequest {
    pub command: CapabilityCommand,
    pub reply_tx: oneshot::Sender<Result<DispatchedCommandResult, CommandDispatchError>>,
}

/// Handle to one live OCPP WebSocket session stored in [`OcppSessionRegistry`].
#[derive(Clone)]
pub struct OcppSessionHandle {
    pub connection_id: u64,
    pub ow_id: String,
    pub tx: mpsc::Sender<OcppOutboundRequest>,
    pub vendor: Option<String>,
    pub model: Option<String>,
}

/// Non-PII snapshot of one active OCPP 1.6-J session for `/status` classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcppSessionSnapshot {
    pub ow_id: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
}

/// Shared registry of currently connected OCPP charge point sessions keyed by
/// canonical `ow_id` (`dev_<identity>`).
///
/// Includes a monotonic `connection_id` guard so a slow/closing stale socket
/// task can never evict a newer reconnected session for the same `ow_id`.
#[derive(Clone)]
pub struct OcppSessionRegistry {
    sessions: Arc<RwLock<HashMap<String, OcppSessionHandle>>>,
    next_conn_id: Arc<AtomicU64>,
    command_timeout: Duration,
    identities: Option<Arc<IdentityRegistry>>,
}

impl OcppSessionRegistry {
    pub fn new(command_timeout: Duration, identities: Option<Arc<IdentityRegistry>>) -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            next_conn_id: Arc::new(AtomicU64::new(0)),
            command_timeout,
            identities,
        }
    }

    /// Create an empty registry with default 10s command timeout and no static
    /// identity registry (used when OCPP is disabled or in non-OCPP tests).
    pub fn empty() -> Self {
        Self::new(Duration::from_secs(DEFAULT_COMMAND_TIMEOUT_SECS), None)
    }

    pub fn command_timeout(&self) -> Duration {
        self.command_timeout
    }

    fn session_key(ow_id: &str) -> String {
        ow_id.to_ascii_lowercase()
    }

    /// Register a newly negotiated OCPP session. Returns its monotonic
    /// `connection_id` for guarded cleanup on disconnect.
    pub async fn register(&self, ow_id: String, tx: mpsc::Sender<OcppOutboundRequest>) -> u64 {
        let connection_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        let key = Self::session_key(&ow_id);
        let handle = OcppSessionHandle {
            connection_id,
            ow_id,
            tx,
            vendor: None,
            model: None,
        };
        self.sessions.write().await.insert(key, handle);
        connection_id
    }

    /// Update sanitized `BootNotification` vendor/model metadata for an active
    /// OCPP session, guarded by `connection_id` so a stale socket cannot
    /// overwrite a newer session's metadata.
    pub async fn update_boot_metadata(
        &self,
        ow_id: &str,
        connection_id: u64,
        vendor: Option<String>,
        model: Option<String>,
    ) {
        let key = Self::session_key(ow_id);
        let mut map = self.sessions.write().await;
        if let Some(handle) = map.get_mut(&key) {
            if handle.connection_id == connection_id {
                if vendor.is_some() {
                    handle.vendor = vendor;
                }
                if model.is_some() {
                    handle.model = model;
                }
            }
        }
    }

    /// Snapshot all currently active OCPP sessions for `/status` classification.
    pub async fn snapshot_sessions(&self) -> Vec<OcppSessionSnapshot> {
        self.sessions
            .read()
            .await
            .values()
            .map(|h| OcppSessionSnapshot {
                ow_id: h.ow_id.clone(),
                vendor: h.vendor.clone(),
                model: h.model.clone(),
            })
            .collect()
    }

    /// Remove `ow_id` **only if** the stored handle still matches `connection_id`.
    pub async fn unregister(&self, ow_id: &str, connection_id: u64) {
        let key = Self::session_key(ow_id);
        let mut map = self.sessions.write().await;
        if map
            .get(&key)
            .is_some_and(|h| h.connection_id == connection_id)
        {
            map.remove(&key);
        }
    }

    pub async fn get(&self, ow_id: &str) -> Option<OcppSessionHandle> {
        self.sessions
            .read()
            .await
            .get(&Self::session_key(ow_id))
            .cloned()
    }

    pub async fn is_connected(&self, ow_id: &str) -> bool {
        self.sessions
            .read()
            .await
            .contains_key(&Self::session_key(ow_id))
    }

    /// Returns `true` when `device_id` (`dev_<identity>`) is a known OCPP charge
    /// point (either via backend registry sync or static OCPP identities).
    pub fn is_known_ocpp_device(&self, device_id: &str, auth: &CompositeAuth) -> bool {
        if auth.registry().iter().any(|e| {
            e.dongle.eq_ignore_ascii_case(device_id)
                && (e.adapter.as_deref() == Some(ADAPTER_ID) || e.auth == OCPP_AUTH_KEY_V1)
        }) {
            return true;
        }

        if let Some(identity) = device_id.strip_prefix("dev_") {
            if let Some(ref ids) = self.identities {
                return ids.is_authorized(identity);
            }
        }

        false
    }

    /// Dispatch a validated [`CapabilityCommand`] to the connected OCPP session
    /// for `ow_id` and await its correlated reply within `command_timeout`.
    pub async fn dispatch(
        &self,
        ow_id: &str,
        command: CapabilityCommand,
    ) -> Result<DispatchedCommandResult, CommandDispatchError> {
        let handle = self
            .get(ow_id)
            .await
            .ok_or(CommandDispatchError::ChargerOffline)?;

        let capability = command.capability_name();
        let action = command.ocpp_action();
        let (reply_tx, reply_rx) = oneshot::channel();
        let req = OcppOutboundRequest { command, reply_tx };

        let deadline = tokio::time::Instant::now() + self.command_timeout;
        match tokio::time::timeout_at(deadline, handle.tx.send(req)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(CommandDispatchError::ChargerDisconnected),
            Err(_) => {
                return Err(CommandDispatchError::Timeout { capability, action });
            }
        }

        match tokio::time::timeout_at(deadline, reply_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(CommandDispatchError::ChargerDisconnected),
            Err(_) => Err(CommandDispatchError::Timeout { capability, action }),
        }
    }
}

/// Parse and validate an HTTP `POST /command/{device_id}` `{capability, args}`
/// envelope into a [`CapabilityCommand`].
pub fn parse_capability_envelope(
    payload: &Value,
) -> Result<CapabilityCommand, CommandValidationError> {
    let obj = payload.as_object().ok_or_else(|| {
        CommandValidationError("payload must be a JSON object with capability and args".into())
    })?;

    let capability = obj
        .get("capability")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CommandValidationError("missing or invalid capability".into()))?;

    let args_opt = match obj.get("args") {
        None => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            return Err(CommandValidationError("missing or invalid args".into()));
        }
    };

    match capability {
        "set_amps" => {
            let args =
                args_opt.ok_or_else(|| CommandValidationError("missing or invalid args".into()))?;
            let amps = args
                .get("amps")
                .and_then(|v| v.as_f64())
                .ok_or_else(|| CommandValidationError("missing or invalid args.amps".into()))?;
            // Validate finite & non-negative up front so invalid values fail with 400.
            autel::clamp_amps(amps).map_err(|e| CommandValidationError(e.to_string()))?;

            let connector_id = match args.get("connector_id") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let raw = v.as_u64().ok_or_else(|| {
                        CommandValidationError(
                            "args.connector_id must be a non-negative integer".into(),
                        )
                    })?;
                    let cid = u32::try_from(raw).map_err(|_| {
                        CommandValidationError("args.connector_id out of range".into())
                    })?;
                    if cid != 0 {
                        return Err(CommandValidationError(
                            "ChargePointMaxProfile requires connectorId 0".into(),
                        ));
                    }
                    Some(cid)
                }
            };

            Ok(CapabilityCommand::SetAmps { amps, connector_id })
        }
        "switch" => {
            let args =
                args_opt.ok_or_else(|| CommandValidationError("missing or invalid args".into()))?;
            let on = args
                .get("on")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| CommandValidationError("switch requires boolean args.on".into()))?;

            let id_tag = match args.get("id_tag") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if is_valid_id_tag(s) => Some(s.clone()),
                Some(_) => {
                    return Err(CommandValidationError(
                        "invalid id_tag: must be 1..=20 printable ASCII chars".into(),
                    ));
                }
            };

            let connector_id = match args.get("connector_id") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let raw = v.as_u64().ok_or_else(|| {
                        CommandValidationError("invalid connector_id: must be integer >= 1".into())
                    })?;
                    if raw < 1 {
                        return Err(CommandValidationError(
                            "invalid connector_id: must be integer >= 1".into(),
                        ));
                    }
                    let cid = u32::try_from(raw).map_err(|_| {
                        CommandValidationError("invalid connector_id: must be integer >= 1".into())
                    })?;
                    Some(cid)
                }
            };

            let auto_reset = match args.get("auto_reset") {
                None => true,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(CommandValidationError(
                        "invalid auto_reset: must be boolean".into(),
                    ));
                }
            };

            Ok(CapabilityCommand::Switch {
                on,
                id_tag,
                connector_id,
                auto_reset,
            })
        }
        "reset" => {
            let reset_type = match args_opt.and_then(|a| a.get("type")) {
                None => ResetType::Soft,
                Some(Value::String(s)) if s == "Soft" => ResetType::Soft,
                Some(Value::String(s)) if s == "Hard" => ResetType::Hard,
                Some(_) => {
                    return Err(CommandValidationError(
                        "invalid reset type: must be Soft or Hard".into(),
                    ));
                }
            };
            Ok(CapabilityCommand::Reset { reset_type })
        }
        other => Err(CommandValidationError(format!(
            "unsupported capability: {other}"
        ))),
    }
}

/// Translate a validated [`CapabilityCommand`] into an outbound OCPP `CALL`
/// after checking session-dependent guards (such as the Autel firmware floor,
/// active transaction presence, `reset_pending`, and Autel `Finishing` state).
pub fn build_call(
    session: &Session,
    cmd: &CapabilityCommand,
    policy: &FirmwareFloorPolicy,
    default_id_tag: &str,
) -> Result<OutboundCall, CommandDispatchError> {
    match cmd {
        CapabilityCommand::SetAmps { amps, connector_id } => {
            if connector_id.is_some_and(|c| c != 0) {
                return Err(CommandDispatchError::Validation(
                    "ChargePointMaxProfile requires connectorId 0".into(),
                ));
            }
            let clamped = autel::clamp_amps(*amps)
                .map_err(|e| CommandDispatchError::Validation(e.to_string()))?;

            match autel::firmware_floor_gate(&session.module_versions, policy) {
                FirmwareFloorVerdict::Allowed => {}
                FirmwareFloorVerdict::AllowedUnknown => {
                    tracing::warn!(
                        ow_id = %session.ow_id,
                        firmware_version = ?session.firmware_version,
                        "Autel module versions unknown; allowing set_amps conservatively"
                    );
                }
                FirmwareFloorVerdict::AllowedOverridden => {
                    tracing::warn!(
                        ow_id = %session.ow_id,
                        firmware_version = ?session.firmware_version,
                        charge_control = ?session.module_versions.charge_control,
                        power_control = ?session.module_versions.power_control,
                        "Autel firmware below floor; allowing set_amps via ignore_floor override"
                    );
                }
                FirmwareFloorVerdict::Rejected { reason } => {
                    return Err(CommandDispatchError::FirmwareUnsupported {
                        reason: reason.to_string(),
                        firmware_version: session.firmware_version.clone(),
                        charge_control: session
                            .module_versions
                            .charge_control
                            .map(|v| v.to_string()),
                        power_control: session.module_versions.power_control.map(|v| v.to_string()),
                    });
                }
            }

            let payload = autel::build_set_charging_profile_payload(clamped.applied);
            Ok(OutboundCall {
                capability: cmd.capability_name(),
                action: cmd.ocpp_action(),
                payload,
                metadata: CommandMetadata::SetAmps {
                    requested_amps: clamped.requested,
                    applied_amps: clamped.applied,
                    clamped: clamped.clamped,
                },
            })
        }
        CapabilityCommand::Switch {
            on: true,
            id_tag,
            connector_id,
            auto_reset,
        } => {
            if session.reset_pending {
                return Err(CommandDispatchError::ResetInProgress);
            }

            if autel::requires_reset_before_start(session) {
                if *auto_reset {
                    return Ok(OutboundCall {
                        capability: "switch",
                        action: "Reset",
                        payload: serde_json::json!({
                            "type": ResetType::Soft.as_str(),
                        }),
                        metadata: CommandMetadata::SwitchAutoReset {
                            reset_type: ResetType::Soft,
                        },
                    });
                } else {
                    return Err(CommandDispatchError::FinishingResetRequired);
                }
            }

            let resolved_id_tag = id_tag.as_deref().unwrap_or(default_id_tag);
            if !is_valid_id_tag(resolved_id_tag) {
                return Err(CommandDispatchError::Validation(
                    "invalid id_tag: must be 1..=20 printable ASCII chars".into(),
                ));
            }

            let cid = connector_id.unwrap_or(1);
            if cid < 1 {
                return Err(CommandDispatchError::Validation(
                    "invalid connector_id: must be integer >= 1".into(),
                ));
            }

            Ok(OutboundCall {
                capability: "switch",
                action: "RemoteStartTransaction",
                payload: serde_json::json!({
                    "connectorId": cid,
                    "idTag": resolved_id_tag,
                }),
                metadata: CommandMetadata::SwitchStart,
            })
        }
        CapabilityCommand::Switch { on: false, .. } => {
            let Some(tx_id) = session.active_transaction_id else {
                return Err(CommandDispatchError::NoActiveTransaction);
            };
            Ok(OutboundCall {
                capability: "switch",
                action: "RemoteStopTransaction",
                payload: serde_json::json!({
                    "transactionId": tx_id,
                }),
                metadata: CommandMetadata::SwitchStop {
                    transaction_id: tx_id,
                },
            })
        }
        CapabilityCommand::Reset { reset_type } => Ok(OutboundCall {
            capability: "reset",
            action: "Reset",
            payload: serde_json::json!({
                "type": reset_type.as_str(),
            }),
            metadata: CommandMetadata::Reset {
                reset_type: *reset_type,
            },
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocpp::autel::{ModuleVersion, ModuleVersions};

    #[test]
    fn test_parse_capability_envelope_set_amps_valid_and_invalid() {
        let ok = parse_capability_envelope(&serde_json::json!({
            "capability": "set_amps",
            "args": { "amps": 16 }
        }))
        .unwrap();
        assert_eq!(
            ok,
            CapabilityCommand::SetAmps {
                amps: 16.0,
                connector_id: None,
            }
        );

        let ok_cid0 = parse_capability_envelope(&serde_json::json!({
            "capability": "set_amps",
            "args": { "amps": 16.36, "connector_id": 0 }
        }))
        .unwrap();
        assert_eq!(
            ok_cid0,
            CapabilityCommand::SetAmps {
                amps: 16.36,
                connector_id: Some(0),
            }
        );

        // Invalid shapes and values -> Err.
        for bad in [
            serde_json::json!("not-an-object"),
            serde_json::json!({}),
            serde_json::json!({"capability": 123, "args": {}}),
            serde_json::json!({"capability": "set_amps"}),
            serde_json::json!({"capability": "set_amps", "args": "nope"}),
            serde_json::json!({"capability": "unknown_cap", "args": {}}),
            serde_json::json!({"capability": "set_amps", "args": {}}),
            serde_json::json!({"capability": "set_amps", "args": {"amps": "16"}}),
            serde_json::json!({"capability": "set_amps", "args": {"amps": -1}}),
            serde_json::json!({"capability": "set_amps", "args": {"amps": 16, "connector_id": 1}}),
            serde_json::json!({"capability": "set_amps", "args": {"amps": 16, "connector_id": -1}}),
            serde_json::json!({"capability": "set_amps", "args": {"amps": 16, "connector_id": "0"}}),
        ] {
            assert!(
                parse_capability_envelope(&bad).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn test_build_call_applies_firmware_floor_and_clamping() {
        let mut session = Session::new("dev_AUTEL01".to_string());
        session.firmware_version = Some("ChargeControl=V1.50.00|PowerControl=V1.20.00".into());
        session.module_versions = ModuleVersions {
            charge_control: Some(ModuleVersion(1, 50, 0)),
            power_control: Some(ModuleVersion(1, 20, 0)),
        };

        let cmd = CapabilityCommand::SetAmps {
            amps: 16.0,
            connector_id: None,
        };
        let err = build_call(
            &session,
            &cmd,
            &FirmwareFloorPolicy::default(),
            DEFAULT_ID_TAG,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CommandDispatchError::FirmwareUnsupported {
                charge_control: Some(ref cc),
                power_control: Some(ref pc),
                ..
            } if cc == "V1.50.00" && pc == "V1.20.00"
        ));

        // Override policy allows it.
        let allowed = build_call(
            &session,
            &cmd,
            &FirmwareFloorPolicy {
                strict: false,
                ignore_floor: true,
            },
            DEFAULT_ID_TAG,
        )
        .unwrap();
        assert_eq!(allowed.action, "SetChargingProfile");
        assert_eq!(
            allowed.payload["csChargingProfiles"]["chargingProfileKind"],
            "Absolute"
        );
    }

    #[test]
    fn test_is_valid_id_tag() {
        assert!(is_valid_id_tag("openwatt"));
        assert!(is_valid_id_tag("A"));
        assert!(is_valid_id_tag("RFID-001 23456789012")); // 20 printable ASCII chars
        assert!(!is_valid_id_tag(""));
        assert!(!is_valid_id_tag(&"a".repeat(21)));
        assert!(!is_valid_id_tag("bad\ntag"));
        assert!(!is_valid_id_tag("bad\ttag"));
        assert!(!is_valid_id_tag("bad\x7ftag"));
        assert!(!is_valid_id_tag("café"));
    }

    #[test]
    fn test_parse_capability_envelope_switch_and_reset_validation() {
        // Valid switch(on: true) defaults
        let sw_on = parse_capability_envelope(&serde_json::json!({
            "capability": "switch",
            "args": { "on": true }
        }))
        .unwrap();
        assert_eq!(
            sw_on,
            CapabilityCommand::Switch {
                on: true,
                id_tag: None,
                connector_id: None,
                auto_reset: true,
            }
        );

        // Valid switch(on: true) with explicit args
        let sw_custom = parse_capability_envelope(&serde_json::json!({
            "capability": "switch",
            "args": {
                "on": true,
                "id_tag": "CUSTOM-TAG",
                "connector_id": 2,
                "auto_reset": false
            }
        }))
        .unwrap();
        assert_eq!(
            sw_custom,
            CapabilityCommand::Switch {
                on: true,
                id_tag: Some("CUSTOM-TAG".into()),
                connector_id: Some(2),
                auto_reset: false,
            }
        );

        // Valid switch(on: false)
        let sw_off = parse_capability_envelope(&serde_json::json!({
            "capability": "switch",
            "args": { "on": false }
        }))
        .unwrap();
        assert_eq!(
            sw_off,
            CapabilityCommand::Switch {
                on: false,
                id_tag: None,
                connector_id: None,
                auto_reset: true,
            }
        );

        // Valid reset: omitted args, empty args, Soft, Hard
        assert_eq!(
            parse_capability_envelope(&serde_json::json!({ "capability": "reset" })).unwrap(),
            CapabilityCommand::Reset {
                reset_type: ResetType::Soft
            }
        );
        assert_eq!(
            parse_capability_envelope(&serde_json::json!({ "capability": "reset", "args": {} }))
                .unwrap(),
            CapabilityCommand::Reset {
                reset_type: ResetType::Soft
            }
        );
        assert_eq!(
            parse_capability_envelope(&serde_json::json!({
                "capability": "reset",
                "args": { "type": "Soft" }
            }))
            .unwrap(),
            CapabilityCommand::Reset {
                reset_type: ResetType::Soft
            }
        );
        assert_eq!(
            parse_capability_envelope(&serde_json::json!({
                "capability": "reset",
                "args": { "type": "Hard" }
            }))
            .unwrap(),
            CapabilityCommand::Reset {
                reset_type: ResetType::Hard
            }
        );

        // Invalid switch / reset envelopes -> Err
        for bad in [
            serde_json::json!({"capability": "switch"}),
            serde_json::json!({"capability": "switch", "args": {}}),
            serde_json::json!({"capability": "switch", "args": {"on": "true"}}),
            serde_json::json!({"capability": "switch", "args": {"on": 1}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "id_tag": ""}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "id_tag": "123456789012345678901"}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "id_tag": "bad\ntag"}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "id_tag": "café"}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "id_tag": 42}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "connector_id": 0}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "connector_id": -1}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "connector_id": 1.5}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "connector_id": "1"}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "auto_reset": "yes"}}),
            serde_json::json!({"capability": "switch", "args": {"on": true, "auto_reset": null}}),
            serde_json::json!({"capability": "reset", "args": "Soft"}),
            serde_json::json!({"capability": "reset", "args": null}),
            serde_json::json!({"capability": "reset", "args": {"type": "soft"}}),
            serde_json::json!({"capability": "reset", "args": {"type": "hard"}}),
            serde_json::json!({"capability": "reset", "args": {"type": "Reboot"}}),
            serde_json::json!({"capability": "reset", "args": {"type": 1}}),
            serde_json::json!({"capability": "reset", "args": {"type": null}}),
        ] {
            assert!(
                parse_capability_envelope(&bad).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn test_build_call_switch_reset_and_autel_finishing_guards() {
        use crate::ocpp::session::ConnectorStatus;

        let policy = FirmwareFloorPolicy::default();
        let mut session = Session::new("dev_AUTEL01".to_string());
        session.connector_state = Some(ConnectorStatus::Preparing);

        // 1. switch(on: true) -> RemoteStartTransaction with default idTag and connectorId 1
        let start_cmd = CapabilityCommand::Switch {
            on: true,
            id_tag: None,
            connector_id: None,
            auto_reset: true,
        };
        let call = build_call(&session, &start_cmd, &policy, DEFAULT_ID_TAG).unwrap();
        assert_eq!(call.capability, "switch");
        assert_eq!(call.action, "RemoteStartTransaction");
        assert_eq!(
            call.payload,
            serde_json::json!({"connectorId": 1, "idTag": "openwatt"})
        );
        assert_eq!(call.metadata, CommandMetadata::SwitchStart);

        // 2. switch(on: false) without active tx -> NoActiveTransaction
        let stop_cmd = CapabilityCommand::Switch {
            on: false,
            id_tag: None,
            connector_id: None,
            auto_reset: true,
        };
        assert_eq!(
            build_call(&session, &stop_cmd, &policy, DEFAULT_ID_TAG).unwrap_err(),
            CommandDispatchError::NoActiveTransaction
        );

        // With active tx -> RemoteStopTransaction
        session.active_transaction_id = Some(42);
        let stop_call = build_call(&session, &stop_cmd, &policy, DEFAULT_ID_TAG).unwrap();
        assert_eq!(stop_call.action, "RemoteStopTransaction");
        assert_eq!(stop_call.payload, serde_json::json!({"transactionId": 42}));
        assert_eq!(
            stop_call.metadata,
            CommandMetadata::SwitchStop { transaction_id: 42 }
        );

        // 3. Autel Finishing state: auto_reset=true -> Reset(Soft), auto_reset=false -> FinishingResetRequired
        session.connector_state = Some(ConnectorStatus::Finishing);
        let auto_call = build_call(&session, &start_cmd, &policy, DEFAULT_ID_TAG).unwrap();
        assert_eq!(auto_call.capability, "switch");
        assert_eq!(auto_call.action, "Reset");
        assert_eq!(auto_call.payload, serde_json::json!({"type": "Soft"}));
        assert_eq!(
            auto_call.metadata,
            CommandMetadata::SwitchAutoReset {
                reset_type: ResetType::Soft
            }
        );

        let no_auto_cmd = CapabilityCommand::Switch {
            on: true,
            id_tag: None,
            connector_id: None,
            auto_reset: false,
        };
        assert_eq!(
            build_call(&session, &no_auto_cmd, &policy, DEFAULT_ID_TAG).unwrap_err(),
            CommandDispatchError::FinishingResetRequired
        );

        // 4. reset_pending=true blocks switch(on: true) with ResetInProgress
        session.reset_pending = true;
        assert_eq!(
            build_call(&session, &start_cmd, &policy, DEFAULT_ID_TAG).unwrap_err(),
            CommandDispatchError::ResetInProgress
        );

        // 5. Explicit reset still builds Reset(Hard)
        let hard_reset = CapabilityCommand::Reset {
            reset_type: ResetType::Hard,
        };
        let reset_call = build_call(&session, &hard_reset, &policy, DEFAULT_ID_TAG).unwrap();
        assert_eq!(reset_call.capability, "reset");
        assert_eq!(reset_call.action, "Reset");
        assert_eq!(reset_call.payload, serde_json::json!({"type": "Hard"}));
        assert_eq!(
            reset_call.metadata,
            CommandMetadata::Reset {
                reset_type: ResetType::Hard
            }
        );
    }

    #[tokio::test]
    async fn test_session_registry_reconnect_race_guard() {
        let reg = OcppSessionRegistry::empty();
        let (tx1, _rx1) = mpsc::channel(1);
        let (tx2, _rx2) = mpsc::channel(1);

        let c1 = reg.register("dev_SN1".into(), tx1).await;
        let c2 = reg.register("dev_SN1".into(), tx2).await;
        assert!(c2 > c1);

        // Stale connection c1 unregistering or updating metadata MUST NOT affect c2.
        reg.update_boot_metadata(
            "dev_SN1",
            c1,
            Some("StaleVendor".into()),
            Some("StaleModel".into()),
        )
        .await;
        reg.unregister("dev_SN1", c1).await;
        let current = reg.get("dev_SN1").await.expect("c2 must still be active");
        assert_eq!(current.connection_id, c2);
        assert_eq!(current.vendor, None);
        assert_eq!(current.model, None);

        // Current connection c2 metadata update is reflected in snapshot.
        reg.update_boot_metadata(
            "dev_SN1",
            c2,
            Some("Autel".into()),
            Some("MaxiChargerAC".into()),
        )
        .await;
        let snap = reg.snapshot_sessions().await;
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].ow_id, "dev_SN1");
        assert_eq!(snap[0].vendor.as_deref(), Some("Autel"));
        assert_eq!(snap[0].model.as_deref(), Some("MaxiChargerAC"));

        // Current connection c2 unregistering removes the entry.
        reg.unregister("dev_SN1", c2).await;
        assert!(reg.get("dev_SN1").await.is_none());
        assert!(reg.snapshot_sessions().await.is_empty());

        // Case-insensitive lookup and reconnect guard consistency.
        let (tx3, _rx3) = mpsc::channel(1);
        let c3 = reg.register("dev_registered_01".into(), tx3).await;
        assert!(reg.is_connected("dev_registered_01").await);
        assert!(reg.is_connected("dev_REGISTERED_01").await);
        assert_eq!(
            reg.get("dev_REGISTERED_01").await.unwrap().connection_id,
            c3
        );
        reg.unregister("dev_REGISTERED_01", c3).await;
        assert!(!reg.is_connected("dev_registered_01").await);
    }
}
