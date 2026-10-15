//! The surface the kernel shows a host: point keys, canonical rows, one
//! authority form, and a value witness that travels with each event.

use super::kv::{Access, KvLedger, Table, key};
use super::support::*;

const RESERVE: AccountId = AccountId([2; 16]);
const WALLET: AccountId = AccountId([3; 16]);

/// The bank's reserve and Alice's wallet on a key-value store, created
/// under the registrar.
fn opened<V: ValueModel>() -> KvLedger<V> {
    let mut ledger = KvLedger::new();
    ledger.put_journal(&Journal::new(JOURNAL, REGISTRAR, 1));
    let reserve = Account::new(RESERVE, JOURNAL, BANK, USD, 1u16, Direction::Debit);
    let wallet = Account::new(WALLET, JOURNAL, ALICE, USD, 1u16, Direction::Credit)
        .with_flags(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE);
    let created = apply_account_creations(
        &mut ledger,
        &[
            Authorized::new(reserve, by(&[REGISTRAR])),
            Authorized::new(wallet, by(&[REGISTRAR])),
        ],
        10,
    );
    assert_eq!(statuses(&created), [EventStatus::Created; 2]);
    ledger.take_log();
    ledger
}

fn transfer<V: Clone>(id: u8, debit: AccountId, credit: AccountId, amount: V) -> Transfer<V> {
    Transfer::draft(
        TransferId([id; 16]),
        JOURNAL,
        vec![
            Entry::debit(debit, Layer::Settled, amount.clone(), USD, 1),
            Entry::credit(credit, Layer::Settled, amount, USD, 1),
        ],
    )
}

fn a_transfer_touches_only_point_keys_and_stores_canonical_rows<V: Model>() {
    let mut ledger = opened::<V>();
    let issue = transfer(1, RESERVE, WALLET, V::amount(100));
    let event = Authorized {
        witness: V::witness(&ledger, &issue),
        event: issue.clone(),
        authority: by(&[BANK]),
    };

    let results = apply_batch(&mut ledger, &[event], 20);

    assert_eq!(
        results,
        [EventResult {
            timestamp: 20,
            status: EventStatus::Created
        }]
    );
    let read = |table, id: &[u8]| (Access::Read, key(table, id));
    let write = |table, id: &[u8]| (Access::Write, key(table, id));
    assert_eq!(
        ledger.take_log(),
        [
            read(Table::Transfers, &issue.id.0),
            read(Table::Accounts, &RESERVE.0),
            read(Table::Accounts, &WALLET.0),
            write(Table::Accounts, &RESERVE.0),
            write(Table::Accounts, &WALLET.0),
            write(Table::Transfers, &issue.id.0),
        ],
    );

    let reserve = ledger.get_account(&RESERVE).unwrap();
    assert_eq!(reserve.balances[0].dr, V::amount(100));
    assert_eq!(reserve.balances[0].cr, V::zero());
    assert_eq!(
        (
            reserve.timestamp,
            ledger.get_account(&WALLET).unwrap().timestamp
        ),
        (20, 20)
    );
    let stored = ledger.get_transfer(&issue.id).unwrap();
    assert_eq!(
        stored,
        Transfer {
            timestamp: 20,
            ..issue
        }
    );
    assert_eq!(codec::from_bytes(&codec::to_bytes(&stored)), Some(stored));
}

fn the_bookkeeping_sets_are_point_rows<V: Model>() {
    let mut ledger = KvLedger::<V>::new();
    let id = TransferId([9; 16]);

    assert!(!ledger.transfer_voided(&id));
    assert_eq!(ledger.pending_status(&id), None);
    ledger.mark_transfer_voided(&id);
    ledger.mark_pending_status(&id, PendingStatus::Posted);

    assert!(ledger.transfer_voided(&id));
    assert_eq!(ledger.pending_status(&id), Some(PendingStatus::Posted));
    let keys: Vec<Vec<u8>> = ledger.take_log().into_iter().map(|(_, k)| k).collect();
    assert!(
        keys.iter()
            .all(|k| *k == key(Table::Voided, &id.0) || *k == key(Table::Pending, &id.0))
    );
}

fn a_value_has_one_width<V: Model>() {
    for value in [0, 1, u64::MAX] {
        let bytes = codec::to_bytes(&V::amount(value));
        assert_eq!(bytes.len(), V::ENCODED_LEN);
        assert_eq!(codec::from_bytes(&bytes), Some(V::amount(value)));
        assert_eq!(codec::from_bytes::<V>(&bytes[..bytes.len() - 1]), None);
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(codec::from_bytes::<V>(&longer), None);
    }
}

spec!(
    a_transfer_touches_only_point_keys_and_stores_canonical_rows,
    the_bookkeeping_sets_are_point_rows,
    a_value_has_one_width,
);

#[test]
fn an_authority_has_one_form() {
    assert_eq!(by(&[ALICE, BANK, ALICE]), by(&[BANK, ALICE]));
    assert_eq!(by(&[[0; 32], BANK]), by(&[BANK]));
    assert_ne!(by(&[BANK]), by(&[BANK]).with_host());
    assert!(!Authority::host().holds(&[0; 32]));
}

#[test]
fn a_plain_value_is_eight_little_endian_bytes() {
    assert_eq!(
        codec::to_bytes(&Value(0x0102_0304_0506_0708)),
        [8, 7, 6, 5, 4, 3, 2, 1]
    );
    assert_eq!(Value(5).sub(&Value(6)), None);
    assert_eq!(Value(u64::MAX).add(&Value(1)), None);
}

/// A model whose witness lists the nets it expects, as a confidential
/// model's witness holds one balance proof per net an event reduced.
#[derive(Clone, Debug, PartialEq)]
struct Listed(u64);

#[derive(Clone, Debug, PartialEq)]
struct Expected(Vec<(AccountId, NetKind, bool)>);

impl Codec for Listed {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Listed(u64::decode(input)?))
    }
}

impl Codec for Expected {
    fn encode(&self, out: &mut Vec<u8>) {
        (self.0.len() as u32).encode(out);
        for (account, kind, reduced) in &self.0 {
            account.encode(out);
            out.push(*kind as u8);
            out.push(u8::from(*reduced));
        }
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        let count = u32::decode(input)?;
        let mut nets = Vec::new();
        for _ in 0..count {
            let account = AccountId::decode(input)?;
            let kind = match codec::take(input)? {
                [0] => NetKind::Available,
                [1] => NetKind::Encumbered,
                _ => return None,
            };
            let reduced = match codec::take(input)? {
                [0] => false,
                [1] => true,
                _ => return None,
            };
            nets.push((account, kind, reduced));
        }
        Some(Expected(nets))
    }
}

impl ValueModel for Listed {
    type Witness = Expected;

    const ENCODED_LEN: usize = 8;

    fn zero() -> Self {
        Listed(0)
    }

    fn add(&self, rhs: &Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Listed)
    }

    fn sub(&self, rhs: &Self) -> Option<Self> {
        self.0.checked_sub(rhs.0).map(Listed)
    }

    fn check_zero_sum(_: &[Entry<Self>], _: &Expected) -> Result<(), EventStatus> {
        Ok(())
    }

    fn check_non_negative(nets: &[Net<'_, Self>], witness: &Expected) -> Result<(), EventStatus> {
        let nets: Vec<_> = nets
            .iter()
            .map(|n| (n.account, n.kind, n.reduced))
            .collect();
        if nets == witness.0 {
            Ok(())
        } else {
            Err(EventStatus::InvalidWitness)
        }
    }
}

#[test]
fn a_witness_travels_per_event_and_meets_the_layers_it_reduced() {
    let mut ledger = opened::<Listed>();
    let move_ = |id: u8, debit, credit, reduced| Authorized {
        event: transfer(id, debit, credit, Listed(40)),
        authority: by(&[ALICE, BANK]),
        witness: Expected(vec![(WALLET, NetKind::Available, reduced)]),
    };
    let wrong = move_(2, WALLET, RESERVE, false);
    assert_eq!(
        codec::from_bytes(&codec::to_bytes(&wrong.witness)),
        Some(wrong.witness.clone())
    );

    let results = apply_batch(
        &mut ledger,
        &[
            // Credited on its normal side, the wallet only grew.
            move_(1, RESERVE, WALLET, false),
            // Debited, it may have fallen; a witness for another
            // reading is refused.
            wrong,
            move_(3, WALLET, RESERVE, true),
        ],
        60,
    );

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::InvalidWitness,
            EventStatus::Created
        ]
    );
}

#[test]
fn the_kernel_reports_which_nets_each_event_reduced() {
    let never_negative = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;
    let dave_id = AccountId([4; 16]);
    let mut ledger = MemLedger::<Listed>::new();
    ledger.put_journal(Journal::new(JOURNAL, REGISTRAR, 1));
    let reserve = Account::new(RESERVE, JOURNAL, BANK, USD, 1u16, Direction::Debit);
    let wallet = Account::new(WALLET, JOURNAL, ALICE, USD, 1u16, Direction::Credit)
        .with_flags(never_negative);
    let dave = Account::new(dave_id, JOURNAL, CAROL, USD, 1u16, Direction::Credit)
        .with_flags(never_negative);
    let created = apply_account_creations(
        &mut ledger,
        &[reserve.clone(), wallet.clone(), dave.clone()]
            .map(|a| Authorized::new(a, by(&[REGISTRAR]))),
        10,
    );
    assert_eq!(statuses(&created), [EventStatus::Created; 3]);

    let on =
        |id: u8, layer, flags: TransferFlags, pairs: &[(&Account<Listed>, Direction)]| Transfer {
            flags,
            timeout: if flags.contains(TransferFlags::PENDING) {
                TIMEOUT
            } else {
                0
            },
            ..Transfer::draft(
                TransferId([id; 16]),
                JOURNAL,
                pairs
                    .iter()
                    .map(|(a, d)| Entry::on(a, *d, layer, Listed(10)))
                    .collect(),
            )
        };
    let finalize = |id: u8, pending: u8, flag| {
        Transfer::draft(TransferId([id; 16]), JOURNAL, vec![])
            .finalizing(TransferId([pending; 16]))
            .with_flags(flag)
    };
    let (debit, credit) = (Direction::Debit, Direction::Credit);
    let (available, encumbered) = (NetKind::Available, NetKind::Encumbered);
    let event = |t, owners: &[Owner], nets: &[(AccountId, NetKind, bool)]| Authorized {
        event: t,
        authority: by(owners),
        witness: Expected(nets.to_vec()),
    };
    let pending = TransferFlags::PENDING;
    let events = [
        // Funding only grows the wallet.
        event(
            on(
                1,
                Layer::Settled,
                TransferFlags::NONE,
                &[(&reserve, debit), (&wallet, credit)],
            ),
            &[BANK],
            &[(WALLET, available, false)],
        ),
        // A hold lowers what the wallet may spend; the payee's credit
        // counts only once posted.
        event(
            on(
                2,
                Layer::Pending,
                pending,
                &[(&wallet, debit), (&dave, credit)],
            ),
            &[ALICE],
            &[(WALLET, available, true), (dave_id, available, false)],
        ),
        // A post releases the hold and settles it: nothing falls. A
        // witness claiming otherwise is refused, so the post is checked.
        event(
            finalize(3, 2, TransferFlags::POST_PENDING_TRANSFER),
            &[CAROL],
            &[(WALLET, available, true), (dave_id, available, false)],
        ),
        event(
            finalize(4, 2, TransferFlags::POST_PENDING_TRANSFER),
            &[CAROL],
            &[(WALLET, available, false), (dave_id, available, false)],
        ),
        event(
            on(
                5,
                Layer::Pending,
                pending,
                &[(&wallet, debit), (&dave, credit)],
            ),
            &[ALICE],
            &[(WALLET, available, true), (dave_id, available, false)],
        ),
        // A void gives the hold back.
        event(
            finalize(6, 5, TransferFlags::VOID_PENDING_TRANSFER),
            &[CAROL],
            &[(WALLET, available, false), (dave_id, available, false)],
        ),
        // Encumbrance is a net of its own.
        event(
            on(
                7,
                Layer::Encumbrance,
                TransferFlags::NONE,
                &[(&reserve, debit), (&wallet, credit)],
            ),
            &[BANK],
            &[(WALLET, encumbered, false)],
        ),
        event(
            on(
                8,
                Layer::Encumbrance,
                TransferFlags::NONE,
                &[(&wallet, debit), (&reserve, credit)],
            ),
            &[ALICE, BANK],
            &[(WALLET, encumbered, true)],
        ),
    ];

    let results = apply_batch(&mut ledger, &events, 100);

    let mut expected = [EventStatus::Created; 8];
    expected[2] = EventStatus::InvalidWitness;
    assert_eq!(statuses(&results), expected);
}
