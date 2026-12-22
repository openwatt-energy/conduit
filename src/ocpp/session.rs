//! Per-connection OCPP session state.

use std::time::Instant;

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
    /// Monotonic last-activity marker for idle/timeout enforcement.
    pub last_activity: Instant,
    next_transaction_id: u32,
}

impl Session {
    pub fn new(ow_id: String) -> Self {
        Self {
            ow_id,
            active_transaction_id: None,
            meter_start_wh: None,
            firmware_version: None,
            last_activity: Instant::now(),
            next_transaction_id: 1,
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
}
