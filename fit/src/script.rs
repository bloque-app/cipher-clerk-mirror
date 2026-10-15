//! The fit check's scenario: every kind of event the kernel takes, in
//! batches, each with what it is and the status it must end with.

use cipher_clerk::codec;
use cipher_clerk::ids::{AccountId, ExternalId, JournalId, Owner, TransferId};
use cipher_clerk::types::TransferBuilder;
use cipher_clerk::{
    Account, AccountFlags, Authority, Authorized, BalancePair, Direction, Entry, EventStatus,
    Journal, Layer, Transfer, TransferEvent, TransferFlags, Value,
};
use cipher_clerk_fit_scenario::Step;

pub const JOURNAL: JournalId = JournalId([0x10; 16]);
pub const REGISTRAR: Owner = [0xEE; 32];
pub const BANK: Owner = [0xB0; 32];
pub const ALICE: Owner = [0xA1; 32];
pub const BOB: Owner = [0xB1; 32];
pub const CAROL: Owner = [0xC1; 32];
pub const DAVE: Owner = [0xD1; 32];
pub const MALLORY: Owner = [0x3A; 32];
pub const USD: u32 = 840;
pub const EUR: u32 = 978;

/// The accounts the scenario opens, by id byte.
pub const CASH: u8 = 1;
pub const ALICE_USD: u8 = 2;
pub const BOB_USD: u8 = 3;
pub const CAROL_USD: u8 = 4;
pub const SHOP: u8 = 5;
pub const CASH_EUR: u8 = 6;
pub const ALICE_EUR: u8 = 7;
pub const DAVE_USD: u8 = 8;

/// What an event is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    CreateAccount,
    Transfer,
    MultiCurrency,
    Pending,
    Post,
    VoidPending,
    VoidExpired,
    Void,
    Closing,
    Imported,
    Linked,
    Refused,
}

/// A script and what each of its events must end with, in order.
#[derive(Clone, Debug, Default)]
pub struct Script {
    pub steps: Vec<Step>,
    pub expected: Vec<(Kind, EventStatus)>,
    clock: u64,
}

impl Script {
    pub fn bytes(&self) -> Vec<u8> {
        codec::to_bytes(&self.steps)
    }

    /// The next batch's timestamp, a second after the last.
    fn tick(&mut self) -> u64 {
        self.clock += 1_000;
        self.clock
    }

    fn journal(&mut self, journal: Journal) {
        self.steps.push(Step::Journal(journal));
    }

    fn accounts(&mut self, events: Vec<(Kind, Authorized<Account<Value>>, EventStatus)>) {
        let timestamp = self.tick();
        let mut batch = Vec::new();
        for (kind, event, status) in events {
            self.expected.push((kind, status));
            batch.push(event);
        }
        self.steps.push(Step::Accounts {
            timestamp,
            events: batch,
        });
    }

    fn transfers(&mut self, events: Vec<(Kind, TransferEvent<Value>, EventStatus)>) {
        let timestamp = self.tick();
        let mut batch = Vec::new();
        for (kind, event, status) in events {
            self.expected.push((kind, status));
            batch.push(event);
        }
        self.steps.push(Step::Transfers {
            timestamp,
            events: batch,
        });
    }

    /// The last batch's timestamp.
    pub fn now(&self) -> u64 {
        self.clock
    }
}

pub fn account_id(id: u8) -> AccountId {
    AccountId([id; 16])
}

pub fn transfer_id(id: u8) -> TransferId {
    TransferId([id; 16])
}

fn open(
    id: u8,
    owner: Owner,
    ledger: u32,
    normal: Direction,
    flags: AccountFlags,
) -> Account<Value> {
    Account::new(account_id(id), JOURNAL, owner, ledger, 1u16, normal).with_flags(flags)
}

/// The scenario's accounts, as the kernel would hold them before any
/// transfer: enough to build entries.
pub fn row(id: u8) -> Account<Value> {
    let never_negative = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;
    match id {
        CASH => open(id, BANK, USD, Direction::Debit, AccountFlags::NONE),
        ALICE_USD => open(id, ALICE, USD, Direction::Credit, never_negative),
        BOB_USD => open(id, BOB, USD, Direction::Credit, never_negative),
        CAROL_USD => open(id, CAROL, USD, Direction::Credit, AccountFlags::NONE),
        SHOP => open(
            id,
            CAROL,
            USD,
            Direction::Credit,
            AccountFlags::CREDITS_NEED_OWNER,
        ),
        CASH_EUR => open(id, BANK, EUR, Direction::Debit, AccountFlags::NONE),
        ALICE_EUR => open(id, ALICE, EUR, Direction::Credit, never_negative),
        DAVE_USD => open(id, DAVE, USD, Direction::Credit, AccountFlags::NONE),
        _ => panic!("no account {id}"),
    }
}

fn by(owners: &[Owner]) -> Authority {
    Authority::of(owners.iter().copied())
}

fn authorized(transfer: Transfer<Value>, owners: &[Owner]) -> TransferEvent<Value> {
    Authorized::new(transfer, by(owners))
}

fn tx(id: u8) -> TransferBuilder<Value> {
    TransferBuilder::new(transfer_id(id), JOURNAL)
}

/// A transfer of `amount` from `from` to `to` on the Settled layer.
pub fn pay(id: u8, from: u8, to: u8, amount: u64) -> TransferBuilder<Value> {
    tx(id)
        .debit(&row(from), Layer::Settled, Value(amount))
        .credit(&row(to), Layer::Settled, Value(amount))
}

/// A reservation of `amount` from `from` for `to`.
fn reserve(id: u8, from: u8, to: u8, amount: u64, timeout: u64) -> Transfer<Value> {
    tx(id)
        .flags(TransferFlags::PENDING)
        .timeout(timeout)
        .debit(&row(from), Layer::Pending, Value(amount))
        .credit(&row(to), Layer::Pending, Value(amount))
        .build()
}

fn finalize(id: u8, pending: u8, post: bool) -> Transfer<Value> {
    let flags = if post {
        TransferFlags::POST_PENDING_TRANSFER
    } else {
        TransferFlags::VOID_PENDING_TRANSFER
    };
    tx(id).finalizing(transfer_id(pending)).flags(flags).build()
}

/// The journal and the accounts, funded: what the other scripts build
/// on.
pub fn setup() -> Script {
    use EventStatus::*;
    use Kind::*;
    let mut s = Script::default();
    s.journal(Journal::new(JOURNAL, REGISTRAR, 1));
    let created = |id| {
        (
            CreateAccount,
            Authorized::new(row(id), by(&[REGISTRAR])),
            Created,
        )
    };
    let mut accounts: Vec<_> = [
        CASH, ALICE_USD, BOB_USD, CAROL_USD, SHOP, CASH_EUR, ALICE_EUR, DAVE_USD,
    ]
    .into_iter()
    .map(created)
    .collect();
    let refused = |account: Account<Value>, authority: Authority, status| {
        (Refused, Authorized::new(account, authority), status)
    };
    accounts.extend([
        refused(row(ALICE_USD), by(&[REGISTRAR]), AccountIdAlreadyExists),
        refused(
            Account {
                id: account_id(9),
                owner: [0; 32],
                ..row(CAROL_USD)
            },
            by(&[REGISTRAR]),
            InvalidOwner,
        ),
        refused(
            Account {
                id: account_id(10),
                ..row(CAROL_USD)
            },
            by(&[MALLORY]),
            Unauthorized,
        ),
        refused(
            Account {
                id: account_id(11),
                balances: [
                    BalancePair {
                        dr: Value(0),
                        cr: Value(5),
                    },
                    BalancePair::zero(),
                ],
                ..row(CAROL_USD)
            },
            by(&[REGISTRAR]),
            BalancesMustBeZeroOnCreate,
        ),
        refused(
            Account {
                id: account_id(12),
                journal_id: JournalId([0x99; 16]),
                ..row(CAROL_USD)
            },
            by(&[REGISTRAR]),
            JournalNotFound,
        ),
        refused(
            Account {
                id: AccountId([0; 16]),
                ..row(CAROL_USD)
            },
            by(&[REGISTRAR]),
            IdMustNotBeZero,
        ),
    ]);
    s.accounts(accounts);
    s.transfers(vec![
        (
            Transfer,
            authorized(pay(0x01, CASH, ALICE_USD, 10_000).build(), &[BANK]),
            Created,
        ),
        (
            Transfer,
            authorized(pay(0x02, CASH, BOB_USD, 5_000).build(), &[BANK]),
            Created,
        ),
    ]);
    s
}

/// Every kind of event, after [`setup`].
pub fn every_kind() -> Script {
    use EventStatus::*;
    use Kind::*;
    let mut s = setup();
    let external = ExternalId([0x55; 32]);
    let exchange = tx(0x19)
        .debit(&row(ALICE_USD), Layer::Settled, Value(100))
        .credit(&row(CASH), Layer::Settled, Value(100))
        .debit(&row(CASH_EUR), Layer::Settled, Value(90))
        .credit(&row(ALICE_EUR), Layer::Settled, Value(90))
        .build();
    let mislabelled = tx(0x1B)
        .entry(Entry::debit(
            account_id(ALICE_USD),
            Layer::Settled,
            Value(5),
            EUR,
            1,
        ))
        .entry(Entry::credit(
            account_id(BOB_USD),
            Layer::Settled,
            Value(5),
            EUR,
            1,
        ))
        .build();
    let unbalanced = tx(0x1A)
        .debit(&row(ALICE_USD), Layer::Settled, Value(10))
        .credit(&row(BOB_USD), Layer::Settled, Value(9))
        .build();
    // Later than every stamp before it in its batch, which ends at the
    // next tick.
    let imported_at = s.now() + 999;
    let imported = pay(0x1C, CASH, CAROL_USD, 7)
        .flags(TransferFlags::IMPORTED)
        .build();
    let imported = cipher_clerk::Transfer {
        timestamp: imported_at,
        ..imported
    };
    let unknown = tx(0x22)
        .entry(Entry::debit(
            account_id(0x77),
            Layer::Settled,
            Value(1),
            USD,
            1,
        ))
        .credit(&row(BOB_USD), Layer::Settled, Value(1))
        .build();
    s.transfers(vec![
        (
            Transfer,
            authorized(
                pay(0x11, ALICE_USD, BOB_USD, 100)
                    .external_id(external)
                    .build(),
                &[ALICE],
            ),
            Created,
        ),
        (
            Refused,
            authorized(
                pay(0x12, ALICE_USD, BOB_USD, 1)
                    .external_id(external)
                    .build(),
                &[ALICE],
            ),
            ExternalIdAlreadyUsed,
        ),
        (
            Refused,
            authorized(pay(0x13, ALICE_USD, BOB_USD, 50_000).build(), &[ALICE]),
            BalanceMustNotBeNegative,
        ),
        (
            Refused,
            authorized(pay(0x14, ALICE_USD, BOB_USD, 1).build(), &[MALLORY]),
            Unauthorized,
        ),
        (
            Refused,
            authorized(pay(0x15, ALICE_USD, SHOP, 10).build(), &[ALICE]),
            Unauthorized,
        ),
        (
            Transfer,
            authorized(pay(0x16, ALICE_USD, SHOP, 10).build(), &[ALICE, CAROL]),
            Created,
        ),
        (MultiCurrency, authorized(exchange, &[ALICE, BANK]), Created),
        (
            Refused,
            authorized(unbalanced, &[ALICE]),
            UnbalancedTransfer,
        ),
        (
            Refused,
            authorized(mislabelled, &[ALICE]),
            EntryLedgerMismatch,
        ),
        (
            Imported,
            Authorized::new(imported.clone(), by(&[BANK]).with_host()),
            Created,
        ),
        (
            Refused,
            authorized(
                cipher_clerk::Transfer {
                    id: transfer_id(0x1D),
                    ..imported
                },
                &[BANK],
            ),
            ImportedRequiresHost,
        ),
        (
            Linked,
            authorized(
                pay(0x1E, ALICE_USD, CAROL_USD, 1)
                    .flags(TransferFlags::LINKED)
                    .build(),
                &[ALICE],
            ),
            Created,
        ),
        (
            Linked,
            authorized(pay(0x1F, ALICE_USD, CAROL_USD, 1).build(), &[ALICE]),
            Created,
        ),
        (
            Linked,
            authorized(
                pay(0x20, ALICE_USD, CAROL_USD, 1)
                    .flags(TransferFlags::LINKED)
                    .build(),
                &[ALICE],
            ),
            LinkedEventFailed,
        ),
        (
            Linked,
            authorized(pay(0x21, ALICE_USD, CAROL_USD, 99_999).build(), &[ALICE]),
            BalanceMustNotBeNegative,
        ),
        (Refused, authorized(unknown, &[ALICE, BOB]), AccountNotFound),
        (
            Refused,
            authorized(pay(0x11, ALICE_USD, BOB_USD, 1).build(), &[ALICE]),
            TransferIdAlreadyExists,
        ),
    ]);
    // Two-phase: the payee posts or voids; once expired, the payer voids.
    s.transfers(vec![
        (
            Pending,
            authorized(reserve(0x31, ALICE_USD, BOB_USD, 50, 1_000_000), &[ALICE]),
            Created,
        ),
        (
            Pending,
            authorized(reserve(0x32, ALICE_USD, BOB_USD, 30, 1_000_000), &[ALICE]),
            Created,
        ),
        (
            Pending,
            authorized(reserve(0x33, ALICE_USD, BOB_USD, 20, 1), &[ALICE]),
            Created,
        ),
        (
            Refused,
            authorized(finalize(0x34, 0x31, true), &[ALICE]),
            Unauthorized,
        ),
        (
            Post,
            authorized(finalize(0x35, 0x31, true), &[BOB]),
            Created,
        ),
        (
            VoidPending,
            authorized(finalize(0x36, 0x32, false), &[BOB]),
            Created,
        ),
        (
            Refused,
            authorized(finalize(0x37, 0x31, false), &[BOB]),
            PendingTransferAlreadyPosted,
        ),
    ]);
    let paid = pay(0x41, ALICE_USD, CAROL_USD, 10).build();
    s.transfers(vec![
        (
            Refused,
            authorized(finalize(0x38, 0x33, true), &[BOB]),
            PendingTransferExpired,
        ),
        (
            VoidExpired,
            authorized(finalize(0x39, 0x33, false), &[ALICE]),
            Created,
        ),
        (Transfer, authorized(paid.clone(), &[ALICE]), Created),
        (
            Void,
            authorized(paid.mirrored(transfer_id(0x42)), &[CAROL]),
            Created,
        ),
        (
            Refused,
            authorized(paid.mirrored(transfer_id(0x43)), &[CAROL]),
            TransferAlreadyVoided,
        ),
    ]);
    // Closing: the owner of every account it closes.
    s.transfers(vec![
        (
            Transfer,
            authorized(pay(0x51, CASH, DAVE_USD, 10).build(), &[BANK]),
            Created,
        ),
        (
            Closing,
            authorized(
                pay(0x52, DAVE_USD, CAROL_USD, 10)
                    .flags(TransferFlags::CLOSING_DEBIT)
                    .build(),
                &[DAVE],
            ),
            Created,
        ),
        (
            Refused,
            authorized(pay(0x53, CASH, DAVE_USD, 1).build(), &[BANK]),
            CreditAccountAlreadyClosed,
        ),
        (
            Closing,
            authorized(
                pay(0x54, CASH, BOB_USD, 0)
                    .flags(TransferFlags::CLOSING_CREDIT)
                    .build(),
                &[BANK, BOB],
            ),
            Created,
        ),
    ]);
    s
}

/// [`setup`], then `n` payments from Alice to Bob in one batch: what
/// per-transfer costs are measured on.
pub fn payments(n: usize) -> Script {
    let mut s = setup();
    let events = (0..n)
        .map(|k| {
            let mut id = [0xF0; 16];
            id[8..].copy_from_slice(&(k as u64).to_be_bytes());
            let t = TransferBuilder::new(TransferId(id), JOURNAL)
                .debit(&row(ALICE_USD), Layer::Settled, Value(1))
                .credit(&row(BOB_USD), Layer::Settled, Value(1))
                .build();
            (
                Kind::Transfer,
                authorized(t, &[ALICE]),
                EventStatus::Created,
            )
        })
        .collect();
    s.transfers(events);
    s
}
