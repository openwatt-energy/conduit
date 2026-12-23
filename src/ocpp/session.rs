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

/// State tracked for the lifetime of a single charger WebSocket connection.
pub struct Session {
    /// Canonical device id (`dev_<identity>`).
    pub ow_id: String,
    /// Active transaction id (allocated on `StartTransaction`, cleared on
    /// `StopTransaction`). Used by MR3 `switch off` to target `RemoteStopTransaction`.
    pub active_transaction_id: Option<u32>,
    /// Meter reading (`Wh`) captured at the most recent `StartTransaction`, used
    /// to compute the session energy delta on `StopTransaction`.
    meter_start_wh: Option<i64>,
    /// Raw firmware string from the most recent `BootNotification` (MR2 gate).
    pub firmware_version: Option<String>,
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
            firmware_version: None,
            module_versions: ModuleVersions::default(),
            last_activity: Instant::now(),
            next_transaction_id: 1,
            next_call_id: 1,
            pending_calls: HashMap::new(),
        }
    }

    /// Allocate a fresh transaction id, record the meter start, and mark the
    /// transaction active.
    pub fn begin_transaction(&mut self, meter_start_wh: Option<i64>) -> u32 {
        let id = self.next_transaction_id;
        self.next_transaction_id = self.next_transaction_id.wrapping_add(1);
        self.active_transaction_id = Some(id);
        self.meter_start_wh = meter_start_wh;
        id
    }

    /// End the active transaction. Returns `(transaction_id, session_energy_wh)`
    /// where the energy delta is `meterStop - meterStart` when both are known.
    pub fn end_transaction(&mut self, meter_stop_wh: Option<i64>) -> (Option<u32>, Option<i64>) {
        let tx = self.active_transaction_id.take();
        let delta = match (self.meter_start_wh, meter_stop_wh) {
            (Some(start), Some(stop)) => Some(stop - start),
            _ => None,
        };
        self.meter_start_wh = None;
        (tx, delta)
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

        let id = session.begin_transaction(Some(1000));
        assert_eq!(id, 1);
        assert_eq!(session.active_transaction_id, Some(1));

        let (tx, delta) = session.end_transaction(Some(1500));
        assert_eq!(tx, Some(1));
        assert_eq!(delta, Some(500));
        assert_eq!(session.active_transaction_id, None);

        // A second transaction without a meter start yields no delta.
        let id2 = session.begin_transaction(None);
        assert_eq!(id2, 2);
        let (_, delta2) = session.end_transaction(None);
        assert_eq!(delta2, None);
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
