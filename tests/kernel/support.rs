//! The harness the kernel specification runs on, generic over the
//! value model: a [`Model`] adds what a test needs beyond
//! `ValueModel`, and [`Book`] is a journal on the reference store with
//! fresh ids and a clock.
//!
//! Every behaviour test is a generic function `fn name<V: Model>()`;
//! [`spec!`] instantiates each one once per model.

#![allow(dead_code, unused_imports)]

pub use cipher_clerk::codec::{self, Codec};
pub use cipher_clerk::helpers::MemLedger;
pub use cipher_clerk::ids::{AccountId, ExternalId, JournalId, Owner, TransferId, TxTemplateId};
pub use cipher_clerk::kernel::{
    Account, AccountFlags, Authority, Authorized, BalancePair, Direction, Entry, EventResult,
    EventStatus, Journal, Layer, LedgerState, Net, PendingStatus, Transfer, TransferBuilder,
    TransferEvent, TransferFlags, Value, ValueModel, apply_account_creations, apply_batch,
};
pub use cipher_clerk::state::Marker;

/// Instantiates each named generic test once per value model.
macro_rules! spec {
    ($($test:ident),* $(,)?) => {
        mod value {
            $(
                #[test]
                fn $test() {
                    super::$test::<cipher_clerk::kernel::Value>();
                }
            )*
        }
    };
}

/// What the specification needs from a value model beyond the
/// kernel's trait.
pub trait Model: ValueModel {
    /// The amount worth `value` in the currency's smallest unit.
    fn amount(value: u64) -> Self;

    /// The honest witness for `transfer` against `state`.
    fn witness<S: LedgerState<Value = Self>>(state: &S, transfer: &Transfer<Self>)
    -> Self::Witness;

    /// The plain value an amount holds, as the test that made it knows.
    fn plain(amount: &Self) -> u64;
}

impl Model for Value {
    fn amount(value: u64) -> Self {
        Value(value)
    }

    fn witness<S: LedgerState<Value = Self>>(_: &S, _: &Transfer<Self>) {}

    fn plain(amount: &Self) -> u64 {
        amount.0
    }
}

pub const REGISTRAR: Owner = [0xEE; 32];
pub const BANK: Owner = [0xB0; 32];
pub const ALICE: Owner = [0xA1; 32];
pub const BOB: Owner = [0xB1; 32];
pub const CAROL: Owner = [0xC1; 32];
pub const MALLORY: Owner = [0x3A; 32];
pub const JOURNAL: JournalId = JournalId([1; 16]);
pub const USD: u32 = 840;
/// A reservation's lifetime long enough that no test outlives it
/// unless it means to.
pub const TIMEOUT: u64 = 1_000_000_000;
pub const EUR: u32 = 978;

/// An authority holding `owners`.
pub fn by(owners: &[Owner]) -> Authority {
    Authority::of(owners.iter().copied())
}

/// The statuses of `results`.
pub fn statuses(results: &[EventResult]) -> Vec<EventStatus> {
    results.iter().map(|r| r.status).collect()
}

/// One journal on the reference store, registered by [`REGISTRAR`].
#[derive(Clone)]
pub struct Book<V> {
    pub ledger: MemLedger<V>,
    pub journal: JournalId,
    ids: u64,
    clock: u64,
}

impl<V: Model> Book<V> {
    pub fn new() -> Self {
        let mut ledger = MemLedger::new();
        ledger.put_journal(Journal::new(JOURNAL, REGISTRAR, 1));
        Self {
            ledger,
            journal: JOURNAL,
            ids: 0,
            clock: 1_000,
        }
    }

    /// A fresh nonzero id.
    pub fn id<T: From<[u8; 16]>>(&mut self) -> T {
        self.ids += 1;
        let mut bytes = [0xFF; 16];
        bytes[8..].copy_from_slice(&self.ids.to_be_bytes());
        T::from(bytes)
    }

    /// The next batch timestamp; each is 1000 after the last.
    pub fn tick(&mut self) -> u64 {
        self.clock += 1_000;
        self.clock
    }

    /// A new account in USD with code 1, created under the registrar.
    pub fn open(&mut self, owner: Owner, normal: Direction, flags: AccountFlags) -> Account<V> {
        let account = Account::new(self.id(), self.journal, owner, USD, 1u16, normal);
        self.create(account.with_flags(flags))
    }

    /// Creates `account` under the registrar and returns it as stored.
    pub fn create(&mut self, account: Account<V>) -> Account<V> {
        let id = account.id;
        let ts = self.tick();
        let results = apply_account_creations(
            &mut self.ledger,
            &[Authorized::new(account, by(&[REGISTRAR]))],
            ts,
        );
        assert_eq!(statuses(&results), [EventStatus::Created]);
        self.account(id)
    }

    /// An account as stored now.
    pub fn account(&self, id: AccountId) -> Account<V> {
        self.ledger.accounts[&id.0].clone()
    }

    /// An account's net on `layer`, on its normal side.
    pub fn net(&self, id: AccountId, layer: Layer) -> i128 {
        let account = &self.ledger.accounts[&id.0];
        let pair = account.balance(layer);
        let (dr, cr) = (
            i128::from(V::plain(&pair.dr)),
            i128::from(V::plain(&pair.cr)),
        );
        match account.normal_balance {
            Direction::Debit => dr - cr,
            Direction::Credit => cr - dr,
        }
    }

    /// What a flagged account can spend: its Settled net less the holds
    /// of pending reservations on its reducing side.
    pub fn available(&self, id: AccountId) -> i128 {
        let account = &self.ledger.accounts[&id.0];
        let pending = account.balance(Layer::Pending);
        let held = match account.normal_balance {
            Direction::Debit => &pending.cr,
            Direction::Credit => &pending.dr,
        };
        self.net(id, Layer::Settled) - i128::from(V::plain(held))
    }

    /// A builder for a transfer in this journal with a fresh id.
    pub fn builder(&mut self) -> TransferBuilder<V> {
        TransferBuilder::new(self.id(), self.journal)
    }

    /// `amount` from `from` to `to` on the Settled layer.
    pub fn pay(&mut self, from: &Account<V>, to: &Account<V>, amount: u64) -> Transfer<V> {
        self.builder()
            .debit(from, Layer::Settled, V::amount(amount))
            .credit(to, Layer::Settled, V::amount(amount))
            .build()
    }

    /// A transfer finalizing `pending` with `flag`.
    pub fn finalize(&mut self, pending: TransferId, flag: TransferFlags) -> Transfer<V> {
        self.builder().finalizing(pending).flags(flag).build()
    }

    /// Each transfer under its authority, with its honest witness.
    pub fn events(&self, events: Vec<(Transfer<V>, Authority)>) -> Vec<TransferEvent<V>> {
        events
            .into_iter()
            .map(|(event, authority)| Authorized {
                witness: V::witness(&self.ledger, &event),
                event,
                authority,
            })
            .collect()
    }

    /// Applies one batch at the next timestamp.
    pub fn apply(&mut self, events: Vec<(Transfer<V>, Authority)>) -> Vec<EventResult> {
        let ts = self.tick();
        self.apply_at(events, ts)
    }

    /// Applies one batch at `timestamp`.
    pub fn apply_at(
        &mut self,
        events: Vec<(Transfer<V>, Authority)>,
        timestamp: u64,
    ) -> Vec<EventResult> {
        let events = self.events(events);
        apply_batch(&mut self.ledger, &events, timestamp)
    }

    /// Applies one transfer under `owners` and returns its status.
    pub fn submit(&mut self, transfer: Transfer<V>, owners: &[Owner]) -> EventStatus {
        self.apply(vec![(transfer, by(owners))])[0].status
    }
}

/// The bank's cash, debit-normal and owned by [`BANK`], and Alice's
/// wallet, credit-normal: neither flagged. Paying from cash to the
/// wallet needs the bank alone.
pub fn pair<V: Model>() -> (Book<V>, Account<V>, Account<V>) {
    let mut book = Book::new();
    let cash = book.open(BANK, Direction::Debit, AccountFlags::NONE);
    let wallet = book.open(ALICE, Direction::Credit, AccountFlags::NONE);
    (book, cash, wallet)
}
