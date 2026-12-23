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

/// Bounded per-session outbound command queue depth.
pub const SESSION_COMMAND_QUEUE_CAPACITY: usize = 16;

/// Validated capability command parsed from the `{capability, args}` HTTP envelope
/// (CTO decision OQ-7).
#[derive(Debug, Clone, PartialEq)]
pub enum CapabilityCommand {
    SetAmps {
        amps: f64,
        connector_id: Option<u32>,
    },
    // MR3 (#259) extends this enum directly:
    // Switch { on: bool, id_tag: Option<String>, connector_id: Option<u32> },
    // Reset { reset_type: ResetType },
}

impl CapabilityCommand {
    pub fn capability_name(&self) -> &'static str {
        match self {
            Self::SetAmps { .. } => "set_amps",
        }
    }

    pub fn ocpp_action(&self) -> &'static str {
        match self {
            Self::SetAmps { .. } => "SetChargingProfile",
        }
    }
}

/// Validation failure when parsing a `{capability, args}` command envelope
/// (maps to HTTP `400 Bad Request`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CommandValidationError(pub String);

/// Capability-specific metadata returned alongside an accepted OCPP `CALLRESULT`.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandMetadata {
    SetAmps {
        requested_amps: f64,
        applied_amps: f64,
        clamped: bool,
    },
}

/// Serialized OCPP `CALL` built from a validated [`CapabilityCommand`] after
/// running session-dependent guards (e.g. Autel firmware floor).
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
    pub tx: mpsc::Sender<OcppOutboundRequest>,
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
        let handle = OcppSessionHandle { connection_id, tx };
        self.sessions
            .write()
            .await
            .insert(Self::session_key(&ow_id), handle);
        connection_id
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

    let args = obj
        .get("args")
        .and_then(|v| v.as_object())
        .ok_or_else(|| CommandValidationError("missing or invalid args".into()))?;

    match capability {
        "set_amps" => {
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
        other => Err(CommandValidationError(format!(
            "unsupported capability: {other}"
        ))),
    }
}

/// Translate a validated [`CapabilityCommand`] into an outbound OCPP `CALL`
/// after checking session-dependent guards (such as the Autel firmware floor).
pub fn build_call(
    session: &Session,
    cmd: &CapabilityCommand,
    policy: &FirmwareFloorPolicy,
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
        let err = build_call(&session, &cmd, &FirmwareFloorPolicy::default()).unwrap_err();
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
        )
        .unwrap();
        assert_eq!(allowed.action, "SetChargingProfile");
        assert_eq!(
            allowed.payload["csChargingProfiles"]["chargingProfileKind"],
            "Absolute"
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

        // Stale connection c1 unregistering MUST NOT evict c2.
        reg.unregister("dev_SN1", c1).await;
        let current = reg.get("dev_SN1").await.expect("c2 must still be active");
        assert_eq!(current.connection_id, c2);

        // Current connection c2 unregistering removes the entry.
        reg.unregister("dev_SN1", c2).await;
        assert!(reg.get("dev_SN1").await.is_none());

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
