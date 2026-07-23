//! Ergonomic batching of transfers for a single `apply_batch` call.
//!
//! `apply_batch` already takes a slice — this is sugar so callers can
//! collect transfers fluently and apply in one chained call:
//!
//! ```rust,ignore
//! TransferBatch::new()
//!     .push(payroll_transfer)
//!     .push(rent_transfer)
//!     .extend(refunds.into_iter())
//!     .apply(&mut ledger, &mut oracle, ts);
//! ```
//!
//! The kernel still validates the whole batch atomically and fails any
//! event whose state-mutation would produce an invalid post-state; the
//! batch wrapper adds no policy of its own.

use alloc::vec::Vec;

use crate::error::EventResult;
use crate::state::{LedgerState, Oracle};
use crate::types::Transfer;

/// Collected transfers awaiting application.
#[derive(Default, Clone)]
pub struct TransferBatch {
    transfers: Vec<Transfer>,
}

impl TransferBatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve space for `cap` transfers up-front. Useful when the
    /// batch size is known.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            transfers: Vec::with_capacity(cap),
        }
    }

    pub fn push(mut self, t: Transfer) -> Self {
        self.transfers.push(t);
        self
    }

    pub fn extend<I: IntoIterator<Item = Transfer>>(mut self, iter: I) -> Self {
        self.transfers.extend(iter);
        self
    }

    pub fn len(&self) -> usize {
        self.transfers.len()
    }
    pub fn is_empty(&self) -> bool {
        self.transfers.is_empty()
    }
    pub fn transfers(&self) -> &[Transfer] {
        &self.transfers
    }

    /// Apply the batch through the kernel. `timestamp` is the
    /// host-stamped batch seed; per-event timestamps are derived from
    /// it deterministically inside the kernel.
    pub fn apply<L: LedgerState, O: Oracle>(
        self,
        ledger: &mut L,
        oracle: &mut O,
        timestamp: u64,
    ) -> Vec<EventResult> {
        crate::kernel::apply_batch(ledger, &self.transfers, oracle, timestamp)
    }
}
