//! Ergonomic batching of transfer events for one `apply_batch` call.
//!
//! ```
//! use cipher_clerk::prelude::*;
//!
//! let journal = JournalId([1; 16]);
//! let cash = Account::<Value>::new(AccountId([2; 16]), journal, [7; 32], 840u32, 1u16, Direction::Debit);
//! let wallet = Account::new(AccountId([3; 16]), journal, [8; 32], 840u32, 1u16, Direction::Credit);
//! let pay = |id: u8| {
//!     let t = TransferBuilder::new(TransferId([id; 16]), journal)
//!         .debit(&cash, Layer::Settled, Value(10))
//!         .credit(&wallet, Layer::Settled, Value(10))
//!         .build();
//!     Authorized::new(t, Authority::of([cash.owner]))
//! };
//! let batch = TransferBatch::new().push(pay(1)).push(pay(2));
//! assert_eq!(batch.len(), 2);
//! // batch.apply(&mut ledger, timestamp) runs both through the kernel.
//! ```
//!
//! The kernel still checks every event; the batch adds no policy of
//! its own.

use alloc::vec::Vec;

use crate::error::EventResult;
use crate::kernel::{TransferEvent, Value, ValueModel};
use crate::state::LedgerState;

/// Transfer events awaiting application.
pub struct TransferBatch<V: ValueModel = Value> {
    events: Vec<TransferEvent<V>>,
}

impl<V: ValueModel> Default for TransferBatch<V> {
    fn default() -> Self {
        Self { events: Vec::new() }
    }
}

impl<V: ValueModel> TransferBatch<V> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve space for `cap` events up front.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            events: Vec::with_capacity(cap),
        }
    }

    pub fn push(mut self, event: TransferEvent<V>) -> Self {
        self.events.push(event);
        self
    }

    pub fn extend<I: IntoIterator<Item = TransferEvent<V>>>(mut self, iter: I) -> Self {
        self.events.extend(iter);
        self
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn events(&self) -> &[TransferEvent<V>] {
        &self.events
    }

    /// Apply the batch through the kernel. `timestamp` is the
    /// host-stamped batch timestamp; the kernel derives each event's
    /// from it.
    pub fn apply<L: LedgerState<Value = V>>(
        self,
        ledger: &mut L,
        timestamp: u64,
    ) -> Vec<EventResult> {
        crate::kernel::apply_batch(ledger, &self.events, timestamp)
    }
}
