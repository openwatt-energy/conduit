//! Per-connection OCPP session state.

use crate::ocpp::autel::ModuleVersions;
use crate::ocpp::commands::{CommandDispatchError, CommandMetadata, DispatchedCommandResult};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// Maximum number of concurrent in-flight outbound OCPP `CALL`s tracked per session.
pub const MAX_PENDING_CALLS: usize = 16;

/// Lifetime before an unanswered internal firmware probe entry is pruned.
const FIRMWARE_PROBE_PRUNE_AGE: Duration = Duration::from_secs(60);

/// An outbound Central System -> Charge Point `CALL` awaiting a correlated
/// `CALLRESULT` or `CALLERROR`.
#[derive(Debug)]
pub enum PendingCall {
    Command {
        capability: &'static str,
        action: &'static str,
        metadata: CommandMetadata,
        reply_tx: oneshot::Sender<Result<DispatchedCommandResult, CommandDispatchError>>,
    },
    FirmwareProbe {
        created_at: Instant,
    },
}

/// OCPP 1.6-J `ChargePointStatus` values reported via `StatusNotification`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorStatus {
    Available,
    Preparing,
    Charging,
    SuspendedEVSE,
    SuspendedEV,
    Finishing,
    Reserved,
    Unavailable,
    Faulted,
    Unknown(String),
}

impl ConnectorStatus {
    pub fn from_ocpp_str(status: &str) -> Self {
        match status {
            "Available" => Self::Available,
            "Preparing" => Self::Preparing,
            "Charging" => Self::Charging,
            "SuspendedEVSE" => Self::SuspendedEVSE,
            "SuspendedEV" => Self::SuspendedEV,
            "Finishing" => Self::Finishing,
            "Reserved" => Self::Reserved,
            "Unavailable" => Self::Unavailable,
            "Faulted" => Self::Faulted,
            other => Self::Unknown(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Available => "Available",
            Self::Preparing => "Preparing",
            Self::Charging => "Charging",
            Self::SuspendedEVSE => "SuspendedEVSE",
            Self::SuspendedEV => "SuspendedEV",
            Self::Finishing => "Finishing",
            Self::Reserved => "Reserved",
            Self::Unavailable => "Unavailable",
            Self::Faulted => "Faulted",
            Self::Unknown(s) => s.as_str(),
        }
    }
}

/// State tracked for the lifetime of a single charger WebSocket connection.
pub struct Session {
    /// Canonical device id (`dev_<identity>`).
    pub ow_id: String,
    /// Active transaction id (allocated on `StartTransaction`, cleared on
    /// matching `StopTransaction`, or recovered from `MeterValues.transactionId`).
    pub active_transaction_id: Option<u32>,
    /// Meter reading (`Wh`) captured at the most recent `StartTransaction`, used
    /// to compute the session energy delta on `StopTransaction`.
    meter_start_wh: Option<i64>,
    /// Latest connector status reported by `StatusNotification` (scoped so
    /// routine `connectorId: 0` `Available` cannot clobber connector 1).
    pub connector_state: Option<ConnectorStatus>,
    /// Set to `true` once a `Reset` CALL receives `CALLRESULT {status: "Accepted"}`
    /// on this WebSocket connection to prevent duplicate reset storms before reboot.
    pub reset_pending: bool,
    /// Raw firmware string from the most recent `BootNotification` (MR2 gate).
    pub firmware_version: Option<String>,
    /// Sanitized `chargePointVendor` from the most recent `BootNotification`.
    pub vendor: Option<String>,
    /// Sanitized `chargePointModel` from the most recent `BootNotification`.
    pub model: Option<String>,
    /// Parsed Autel Charge Control / Power Control module versions (from
    /// `BootNotification.firmwareVersion` and/or optional `GetConfiguration` probe).
    pub module_versions: ModuleVersions,
    /// Monotonic last-activity marker for idle/timeout enforcement.
    pub last_activity: Instant,
    next_transaction_id: u32,
    next_call_id: u64,
    pending_calls: HashMap<String, PendingCall>,
}

impl Session {
    pub fn new(ow_id: String) -> Self {
        Self {
            ow_id,
            active_transaction_id: None,
            meter_start_wh: None,
            connector_state: None,
            reset_pending: false,
            firmware_version: None,
            vendor: None,
            model: None,
            module_versions: ModuleVersions::default(),
            last_activity: Instant::now(),
            next_transaction_id: 1,
            next_call_id: 1,
            pending_calls: HashMap::new(),
        }
    }

    /// Update `connector_state` following the OCPP connector scoping rule:
    ///
    /// - `connectorId >= 1` (or omitted): always updates `connector_state`.
    /// - `connectorId == 0` (station controller): updates `connector_state` only
    ///   when `connector_state` is `None` OR the reported status is `Faulted` or
    ///   `Unavailable`. Routine `connectorId: 0, Available` never clobbers
    ///   connector 1's `Finishing` or `Charging` state.
    pub fn update_connector_status(&mut self, connector_id: Option<u64>, status: ConnectorStatus) {
        if connector_id == Some(0) {
            if self.connector_state.is_none()
                || matches!(
                    status,
                    ConnectorStatus::Faulted | ConnectorStatus::Unavailable
                )
            {
                self.connector_state = Some(status);
            }
        } else {
            self.connector_state = Some(status);
        }
    }

    /// Allocate a strictly positive (`>= 1`, skipping `0` on wrap) transaction
    /// id, record the meter start, and mark the transaction active.
    pub fn begin_transaction(&mut self, meter_start_wh: Option<i64>) -> u32 {
        let id = self.next_transaction_id.max(1);
        let next = id.wrapping_add(1);
        self.next_transaction_id = if next == 0 { 1 } else { next };
        self.active_transaction_id = Some(id);
        self.meter_start_wh = meter_start_wh;
        id
    }

    /// End the active transaction when `transaction_id` matches or is omitted.
    ///
    /// If `active_transaction_id` is `Some(active)` and `transaction_id` is
    /// `Some(id)` with `id != active`, leaves `active_transaction_id` and
    /// `meter_start_wh` intact and returns `(None, None)` so late/stale
    /// `StopTransaction` frames never clobber the current session.
    pub fn end_transaction(
        &mut self,
        transaction_id: Option<u32>,
        meter_stop_wh: Option<i64>,
    ) -> (Option<u32>, Option<i64>) {
        if let (Some(active), Some(incoming)) = (self.active_transaction_id, transaction_id) {
            if incoming != active {
                return (None, None);
            }
        }
        let tx = self.active_transaction_id.take();
        let delta = match (self.meter_start_wh, meter_stop_wh) {
            (Some(start), Some(stop)) => Some(stop - start),
            _ => None,
        };
        self.meter_start_wh = None;
        (tx, delta)
    }

    /// Recover an active transaction id from an inbound `MeterValues` frame
    /// after a mid-charge reconnect. Leaves `meter_start_wh` as `None` so no
    /// bogus `energy_session_wh` delta is fabricated on `StopTransaction`.
    pub fn recover_transaction_id(&mut self, tx_id: u32) {
        if tx_id == 0 || self.active_transaction_id.is_some() {
            return;
        }
        self.active_transaction_id = Some(tx_id);
        if self.next_transaction_id <= tx_id {
            self.next_transaction_id = tx_id.wrapping_add(1).max(1);
        }
    }

    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    /// Allocate a monotonic per-session outbound `messageId` (`cs-<n>`).
    pub fn next_message_id(&mut self) -> String {
        let id = self.next_call_id;
        self.next_call_id = self.next_call_id.wrapping_add(1);
        format!("cs-{id}")
    }

    /// Drop pending entries whose HTTP caller has already timed out/cancelled
    /// (or stale internal firmware probes) so capacity is reclaimed cleanly.
    pub fn prune_pending(&mut self) {
        let now = Instant::now();
        self.pending_calls.retain(|_, pending| match pending {
            PendingCall::Command { reply_tx, .. } => !reply_tx.is_closed(),
            PendingCall::FirmwareProbe { created_at } => {
                now.saturating_duration_since(*created_at) < FIRMWARE_PROBE_PRUNE_AGE
            }
        });
    }

    /// Number of currently tracked pending outbound calls.
    pub fn pending_len(&self) -> usize {
        self.pending_calls.len()
    }

    /// Register a pending outbound `CALL`, pruning closed waiters first.
    /// Returns `Err(call)` if the session is already at [`MAX_PENDING_CALLS`].
    pub fn insert_pending(&mut self, msg_id: String, call: PendingCall) -> Result<(), PendingCall> {
        self.prune_pending();
        if self.pending_calls.len() >= MAX_PENDING_CALLS {
            return Err(call);
        }
        self.pending_calls.insert(msg_id, call);
        Ok(())
    }

    /// Remove and return the pending outbound `CALL` for `msg_id`, if present.
    pub fn take_pending(&mut self, msg_id: &str) -> Option<PendingCall> {
        self.pending_calls.remove(msg_id)
    }

    /// Fail all remaining in-flight pending calls immediately when the charger
    /// disconnects (so HTTP callers receive `503` without waiting for timeout).
    pub fn fail_all_pending(&mut self) {
        for (_, pending) in self.pending_calls.drain() {
            if let PendingCall::Command { reply_tx, .. } = pending {
                let _ = reply_tx.send(Err(CommandDispatchError::ChargerDisconnected));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transaction_lifecycle_and_energy_delta() {
        let mut session = Session::new("dev_test".to_string());
        assert_eq!(session.active_transaction_id, None);
        assert_eq!(session.connector_state, None);
        assert!(!session.reset_pending);

        let id = session.begin_transaction(Some(1000));
        assert_eq!(id, 1);
        assert_eq!(session.active_transaction_id, Some(1));

        // Mismatched transaction_id MUST NOT clear the active transaction or emit delta.
        let (tx_mismatch, delta_mismatch) = session.end_transaction(Some(99), Some(1500));
        assert_eq!(tx_mismatch, None);
        assert_eq!(delta_mismatch, None);
        assert_eq!(session.active_transaction_id, Some(1));

        // Matching transaction_id clears and computes delta.
        let (tx, delta) = session.end_transaction(Some(1), Some(1500));
        assert_eq!(tx, Some(1));
        assert_eq!(delta, Some(500));
        assert_eq!(session.active_transaction_id, None);

        // A second transaction without a meter start yields no delta; omitted tx_id ends it.
        let id2 = session.begin_transaction(None);
        assert_eq!(id2, 2);
        let (tx2, delta2) = session.end_transaction(None, None);
        assert_eq!(tx2, Some(2));
        assert_eq!(delta2, None);
        assert_eq!(session.active_transaction_id, None);
    }

    #[test]
    fn test_begin_transaction_skips_zero_on_wrap() {
        let mut session = Session::new("dev_wrap".to_string());
        session.next_transaction_id = u32::MAX;
        assert_eq!(session.begin_transaction(None), u32::MAX);
        assert_eq!(session.begin_transaction(None), 1);
        assert_eq!(session.begin_transaction(None), 2);
    }

    #[test]
    fn test_recover_transaction_id_from_meter_values() {
        let mut session = Session::new("dev_rec".to_string());
        // Zero is ignored.
        session.recover_transaction_id(0);
        assert_eq!(session.active_transaction_id, None);

        // Positive tx_id adopted when None, advancing next_transaction_id.
        session.recover_transaction_id(7);
        assert_eq!(session.active_transaction_id, Some(7));

        // Does not overwrite an already-active transaction.
        session.recover_transaction_id(42);
        assert_eq!(session.active_transaction_id, Some(7));

        // Ending the recovered transaction yields no fabricated energy delta.
        let (tx, delta) = session.end_transaction(Some(7), Some(9999));
        assert_eq!(tx, Some(7));
        assert_eq!(delta, None);

        // Next allocated transaction id is strictly greater than 7.
        assert_eq!(session.begin_transaction(Some(100)), 8);
    }

    #[test]
    fn test_connector_status_scoping_rules() {
        let mut session = Session::new("dev_conn".to_string());
        // Initial connectorId: 0 populates None.
        session.update_connector_status(Some(0), ConnectorStatus::Available);
        assert_eq!(session.connector_state, Some(ConnectorStatus::Available));

        // Connector 1 transitions to Finishing.
        session.update_connector_status(Some(1), ConnectorStatus::Finishing);
        assert_eq!(session.connector_state, Some(ConnectorStatus::Finishing));

        // Routine connectorId: 0 Available MUST NOT overwrite connector 1 Finishing.
        session.update_connector_status(Some(0), ConnectorStatus::Available);
        assert_eq!(session.connector_state, Some(ConnectorStatus::Finishing));

        // Routine connectorId: 0 Preparing MUST NOT overwrite connector 1 Finishing.
        session.update_connector_status(Some(0), ConnectorStatus::Preparing);
        assert_eq!(session.connector_state, Some(ConnectorStatus::Finishing));

        // Station-wide Faulted / Unavailable on connectorId: 0 DOES overwrite.
        session.update_connector_status(Some(0), ConnectorStatus::Faulted);
        assert_eq!(session.connector_state, Some(ConnectorStatus::Faulted));
        session.update_connector_status(Some(1), ConnectorStatus::Charging);
        assert_eq!(session.connector_state, Some(ConnectorStatus::Charging));
        // Routine connectorId: 0 Available MUST NOT overwrite connector 1 Charging.
        session.update_connector_status(Some(0), ConnectorStatus::Available);
        assert_eq!(session.connector_state, Some(ConnectorStatus::Charging));
        session.update_connector_status(Some(0), ConnectorStatus::Unavailable);
        assert_eq!(session.connector_state, Some(ConnectorStatus::Unavailable));

        // Omitted connectorId updates normally.
        session.update_connector_status(None, ConnectorStatus::Preparing);
        assert_eq!(session.connector_state, Some(ConnectorStatus::Preparing));
    }

    #[test]
    fn test_pending_calls_capacity_pruning_and_fail_all() {
        let mut session = Session::new("dev_test".to_string());
        assert_eq!(session.next_message_id(), "cs-1");
        assert_eq!(session.next_message_id(), "cs-2");

        let mut receivers = Vec::new();
        for i in 0..MAX_PENDING_CALLS {
            let (tx, rx) = oneshot::channel();
            receivers.push(rx);
            session
                .insert_pending(
                    format!("m-{i}"),
                    PendingCall::Command {
                        capability: "set_amps",
                        action: "SetChargingProfile",
                        metadata: CommandMetadata::SetAmps {
                            requested_amps: 16.0,
                            applied_amps: 16.0,
                            clamped: false,
                        },
                        reply_tx: tx,
                    },
                )
                .expect("should fit within MAX_PENDING_CALLS");
        }

        // 17th call rejected while all 16 receivers are open.
        let (tx_extra, _rx_extra) = oneshot::channel();
        assert!(session
            .insert_pending(
                "m-extra".to_string(),
                PendingCall::Command {
                    capability: "set_amps",
                    action: "SetChargingProfile",
                    metadata: CommandMetadata::SetAmps {
                        requested_amps: 16.0,
                        applied_amps: 16.0,
                        clamped: false,
                    },
                    reply_tx: tx_extra,
                },
            )
            .is_err());

        // Dropping one receiver frees a slot upon pruning.
        receivers.pop();
        let (tx_after, mut rx_after) = oneshot::channel();
        session
            .insert_pending(
                "m-after".to_string(),
                PendingCall::Command {
                    capability: "set_amps",
                    action: "SetChargingProfile",
                    metadata: CommandMetadata::SetAmps {
                        requested_amps: 16.0,
                        applied_amps: 16.0,
                        clamped: false,
                    },
                    reply_tx: tx_after,
                },
            )
            .expect("pruning closed receiver should free slot");

        // fail_all_pending delivers ChargerDisconnected to all open waiters.
        session.fail_all_pending();
        assert_eq!(session.pending_len(), 0);
        assert_eq!(
            rx_after.try_recv().unwrap(),
            Err(CommandDispatchError::ChargerDisconnected)
        );
    }
}
