//! Inputs for fuzzing the kernel: arbitrary bytes, valid scripts with
//! bytes changed, and arbitrary events.
//!
//! Every input is a script for `cipher_clerk_fit_scenario::run`, which
//! decodes it, applies it and encodes the result: a panic anywhere on
//! that path is a handler a VOS agent loses.

use proptest::prelude::*;

use cipher_clerk::codec;
use cipher_clerk::ids::{AccountId, ExternalId, JournalId, Owner, TransferId, TxTemplateId};
use cipher_clerk::{
    Account, AccountFlags, Authority, Authorized, BalancePair, Direction, Entry, Layer, Transfer,
    TransferEvent, TransferFlags, Value,
};
use cipher_clerk_fit_scenario::Step;

use crate::script::{self, JOURNAL};

/// Arbitrary bytes.
pub fn bytes() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..512)
}

/// A change to a byte string.
#[derive(Clone, Debug)]
enum Edit {
    Set(usize, u8),
    Insert(usize, u8),
    Remove(usize),
    Truncate(usize),
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        4 => (any::<usize>(), any::<u8>()).prop_map(|(at, b)| Edit::Set(at, b)),
        1 => (any::<usize>(), any::<u8>()).prop_map(|(at, b)| Edit::Insert(at, b)),
        1 => any::<usize>().prop_map(Edit::Remove),
        1 => any::<usize>().prop_map(Edit::Truncate),
    ]
}

/// A valid script, encoded, with up to eight bytes changed: decoders
/// meet near-valid input, and the kernel the field values that still
/// decode.
pub fn mutated() -> impl Strategy<Value = Vec<u8>> {
    (script(), prop::collection::vec(edit(), 1..8)).prop_map(|(steps, edits)| {
        let mut bytes = codec::to_bytes(&steps);
        for e in edits {
            let len = bytes.len().max(1);
            match e {
                Edit::Set(at, b) => {
                    if !bytes.is_empty() {
                        bytes[at % len] = b;
                    }
                }
                Edit::Insert(at, b) => bytes.insert(at % (bytes.len() + 1), b),
                Edit::Remove(at) => {
                    if !bytes.is_empty() {
                        bytes.remove(at % len);
                    }
                }
                Edit::Truncate(at) => bytes.truncate(at % len),
            }
        }
        bytes
    })
}

/// Ids drawn mostly from those the setup holds, so events meet real
/// rows; sometimes zero, sometimes anything.
fn id16(pool: &'static [u8]) -> impl Strategy<Value = [u8; 16]> {
    prop_oneof![
        6 => prop::sample::select(pool).prop_map(|b| [b; 16]),
        1 => Just([0; 16]),
        1 => any::<[u8; 16]>(),
    ]
}

const ACCOUNTS: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
const TRANSFERS: &[u8] = &[0x01, 0x02, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65];

fn owner() -> impl Strategy<Value = Owner> {
    prop_oneof![
        6 => prop::sample::select(&[
            script::REGISTRAR, script::BANK, script::ALICE, script::BOB,
            script::CAROL, script::DAVE, script::MALLORY,
        ][..]),
        1 => Just([0; 32]),
        1 => any::<[u8; 32]>(),
    ]
}

fn amount() -> impl Strategy<Value = Value> {
    prop_oneof![
        4 => (0..2_000u64).prop_map(Value),
        1 => Just(Value(u64::MAX)),
        1 => any::<u64>().prop_map(Value),
    ]
}

fn ledger() -> impl Strategy<Value = u32> {
    prop_oneof![4 => Just(script::USD), 2 => Just(script::EUR), 1 => any::<u32>()]
}

fn code() -> impl Strategy<Value = u16> {
    prop_oneof![4 => Just(1u16), 1 => any::<u16>()]
}

fn timestamp() -> impl Strategy<Value = u64> {
    prop_oneof![
        2 => Just(0u64),
        3 => 1u64..100_000,
        1 => Just(u64::MAX),
        1 => any::<u64>(),
    ]
}

fn direction() -> impl Strategy<Value = Direction> {
    prop_oneof![Just(Direction::Debit), Just(Direction::Credit)]
}

fn layer() -> impl Strategy<Value = Layer> {
    prop_oneof![Just(Layer::Settled), Just(Layer::Pending)]
}

fn entry() -> impl Strategy<Value = Entry<Value>> {
    (
        id16(ACCOUNTS),
        direction(),
        layer(),
        amount(),
        ledger(),
        code(),
    )
        .prop_map(|(id, direction, layer, amount, ledger, code)| Entry {
            account_id: AccountId(id),
            direction,
            layer,
            amount,
            ledger,
            code,
        })
}

fn authority() -> impl Strategy<Value = Authority> {
    (
        prop::collection::vec(owner(), 0..4),
        any::<bool>(),
        prop::option::weighted(0.2, prop::collection::vec(id16(ACCOUNTS), 0..3)),
    )
        .prop_map(|(owners, host, accounts)| {
            let mut authority = Authority::of(owners);
            if host {
                authority = authority.with_host();
            }
            match accounts {
                Some(ids) => authority.limited_to(ids.into_iter().map(AccountId)),
                None => authority,
            }
        })
}

/// Flags: mostly the meaningful ones, sometimes any bits.
fn transfer_flags() -> impl Strategy<Value = TransferFlags> {
    prop_oneof![
        6 => prop::sample::subsequence(&[1u16 << 0, 1 << 1, 1 << 3, 1 << 4, 1 << 5, 1 << 6, 1 << 7][..], 0..3)
            .prop_map(|bits| TransferFlags(bits.into_iter().fold(0, |a, b| a | b))),
        1 => any::<u16>().prop_map(TransferFlags),
    ]
}

prop_compose! {
    fn transfer()(
        id in id16(TRANSFERS),
        journal in prop_oneof![6 => Just(JOURNAL.0), 1 => any::<[u8; 16]>()],
        template in any::<[u8; 16]>(),
        external in prop::option::weighted(0.3, prop_oneof![Just([0x55; 32]), any::<[u8; 32]>()]),
        pending in prop::option::weighted(0.3, id16(TRANSFERS)),
        void_of in prop::option::weighted(0.2, id16(TRANSFERS)),
        timeout in prop_oneof![Just(0u64), Just(1u64), Just(1_000_000u64), any::<u64>()],
        flags in transfer_flags(),
        stamp in timestamp(),
        entries in prop::collection::vec(entry(), 0..6),
    ) -> Transfer<Value> {
        Transfer {
            id: TransferId(id),
            journal_id: JournalId(journal),
            tx_template_id: TxTemplateId(template),
            external_id: external.map(ExternalId),
            correlation_id: TransferId(id),
            void_of: void_of.map(TransferId),
            pending_id: pending.map(TransferId),
            timeout,
            flags,
            timestamp: stamp,
            entries,
            user_data: [0; 32],
        }
    }
}

prop_compose! {
    fn account()(
        id in id16(&[1, 2, 9, 10, 11, 12]),
        journal in prop_oneof![6 => Just(JOURNAL.0), 1 => any::<[u8; 16]>()],
        owner in owner(),
        ledger in ledger(),
        code in code(),
        flags in prop_oneof![4 => (0u16..16).prop_map(AccountFlags), 1 => any::<u16>().prop_map(AccountFlags)],
        normal in direction(),
        balance in prop_oneof![4 => Just((Value(0), Value(0))), 1 => (amount(), amount())],
        stamp in timestamp(),
    ) -> Account<Value> {
        Account {
            id: AccountId(id),
            journal_id: JournalId(journal),
            owner,
            ledger,
            code,
            flags,
            normal_balance: normal,
            balances: [BalancePair { dr: balance.0, cr: balance.1 }, BalancePair::zero()],
            timestamp: stamp,
            user_data: [0; 32],
        }
    }
}

fn transfer_event() -> impl Strategy<Value = TransferEvent<Value>> {
    (transfer(), authority()).prop_map(|(t, a)| Authorized::new(t, a))
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        1 => (timestamp(), prop::collection::vec((account(), authority()), 1..4)).prop_map(
            |(timestamp, events)| Step::Accounts {
                timestamp,
                events: events.into_iter().map(|(a, auth)| Authorized::new(a, auth)).collect(),
            }
        ),
        4 => (timestamp(), prop::collection::vec(transfer_event(), 1..8))
            .prop_map(|(timestamp, events)| Step::Transfers { timestamp, events }),
    ]
}

/// Arbitrary events after the setup: transfers and account creations
/// with fields drawn from the setup's rows, from zero and from anything.
pub fn script() -> impl Strategy<Value = Vec<Step>> {
    prop::collection::vec(step(), 1..5).prop_map(|steps| {
        let mut script = script::setup().steps;
        // Reservations for the events to finalize, live and expiring.
        script.push(Step::Transfers {
            timestamp: 50_000,
            events: [(0x60, 50, 1_000_000), (0x61, 30, 1), (0x62, 20, 10_000)]
                .into_iter()
                .map(|(id, amount, timeout)| {
                    let t = script::pay(id, script::ALICE_USD, script::BOB_USD, amount)
                        .flags(TransferFlags::PENDING)
                        .timeout(timeout)
                        .build();
                    let t = Transfer {
                        entries: t
                            .entries
                            .into_iter()
                            .map(|e| Entry {
                                layer: Layer::Pending,
                                ..e
                            })
                            .collect(),
                        ..t
                    };
                    Authorized::new(t, Authority::of([script::ALICE]))
                })
                .collect(),
        });
        script.extend(steps);
        script
    })
}
