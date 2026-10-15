use alloc::vec;
use alloc::vec::Vec;

use super::kv::{Access, KvLedger, Table, key};
use super::*;

const BANK: Owner = [0xB0; 32];
const ALICE: Owner = [0xA1; 32];
const REGISTRAR: Owner = [0xEE; 32];
const JOURNAL: JournalId = JournalId([1; 16]);
const RESERVE: AccountId = AccountId([2; 16]);
const WALLET: AccountId = AccountId([3; 16]);
const USD: u32 = 840;

fn account<V: ValueModel>(
    id: AccountId,
    owner: Owner,
    normal_balance: Direction,
    flags: AccountFlags,
) -> Account<V> {
    Account {
        id,
        journal_id: JOURNAL,
        owner,
        ledger: USD,
        code: 1,
        flags,
        normal_balance,
        balances: core::array::from_fn(|_| BalancePair::zero()),
        timestamp: 0,
    }
}

fn entry<V>(account_id: AccountId, direction: Direction, amount: V) -> Entry<V> {
    Entry {
        account_id,
        direction,
        layer: Layer::Settled,
        amount,
        ledger: USD,
        code: 1,
    }
}

fn transfer<V: Clone>(id: u8, debit: AccountId, credit: AccountId, amount: V) -> Transfer<V> {
    Transfer {
        id: TransferId([id; 16]),
        journal_id: JOURNAL,
        external_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries: vec![
            entry(debit, Direction::Debit, amount.clone()),
            entry(credit, Direction::Credit, amount),
        ],
    }
}

/// The bank's reserve (debit-normal, unflagged) and Alice's wallet
/// (credit-normal, never negative), created under the registrar.
fn opened<V: ValueModel>() -> KvLedger<V> {
    let mut ledger = KvLedger::new();
    ledger.put_journal(&Journal {
        id: JOURNAL,
        registrar: REGISTRAR,
    });
    let registrar = Authority::of([REGISTRAR]);
    let reserve = account(RESERVE, BANK, Direction::Debit, AccountFlags::NONE);
    let wallet = account(
        WALLET,
        ALICE,
        Direction::Credit,
        AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE,
    );
    let created = apply_account_creations(
        &mut ledger,
        &[
            Authorized::new(reserve, registrar.clone()),
            Authorized::new(wallet, registrar),
        ],
        10,
    );
    assert_eq!(created, [Status::Created; 2]);
    ledger.take_log();
    ledger
}

#[test]
fn a_plain_two_entry_transfer_under_the_debtors_authority() {
    let mut ledger = opened();
    let issue = transfer(1, RESERVE, WALLET, Value(100));

    let statuses = apply_batch(
        &mut ledger,
        &[Authorized::new(issue.clone(), Authority::of([BANK]))],
        20,
    );

    assert_eq!(statuses, [Status::Created]);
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
    let wallet = ledger.get_account(&WALLET).unwrap();
    assert_eq!(
        reserve.balances[0],
        BalancePair {
            dr: Value(100),
            cr: Value(0)
        }
    );
    assert_eq!(reserve.balances[0].net(Direction::Debit), 100);
    assert_eq!(wallet.balances[0].net(Direction::Credit), 100);
    assert_eq!((reserve.timestamp, wallet.timestamp), (20, 20));
    assert_eq!(
        ledger.get_transfer(&issue.id),
        Some(Transfer {
            timestamp: 20,
            ..issue
        })
    );
}

#[test]
fn the_rules_a_transfer_decides_itself() {
    let mut ledger = opened();
    let issue = transfer(1, RESERVE, WALLET, Value(100));
    let imported = Transfer {
        flags: TransferFlags::IMPORTED,
        timestamp: 15,
        ..transfer(2, RESERVE, WALLET, Value(1))
    };
    let closing = Transfer {
        flags: TransferFlags::CLOSING_CREDIT,
        ..transfer(3, RESERVE, WALLET, Value(1))
    };

    let refused = apply_batch(
        &mut ledger,
        &[
            // Alice cannot debit the bank's reserve.
            Authorized::new(issue, Authority::of([ALICE])),
            // An import needs the host marker ...
            Authorized::new(imported.clone(), Authority::of([BANK])),
            // ... which confers no owner.
            Authorized::new(imported.clone(), Authority::host()),
            // Closing Alice's wallet needs Alice as well as the bank.
            Authorized::new(closing.clone(), Authority::of([BANK])),
        ],
        30,
    );
    assert_eq!(
        refused,
        [
            Status::Unauthorized,
            Status::ImportedRequiresHost,
            Status::Unauthorized,
            Status::Unauthorized,
        ]
    );

    let accepted = apply_batch(
        &mut ledger,
        &[
            Authorized::new(imported, Authority::of([BANK]).with_host()),
            Authorized::new(closing, Authority::of([ALICE, BANK])),
        ],
        40,
    );
    assert_eq!(accepted, [Status::Created; 2]);
    let wallet = ledger.get_account(&WALLET).unwrap();
    assert!(wallet.flags.contains(AccountFlags::CLOSED));
    assert_eq!(
        ledger.get_transfer(&TransferId([2; 16])).unwrap().timestamp,
        15
    );
}

#[test]
fn the_value_model_checks_sums_nets_and_range() {
    let mut ledger = opened();
    let unbalanced = Transfer {
        entries: vec![
            entry(RESERVE, Direction::Debit, Value(5)),
            entry(WALLET, Direction::Credit, Value(4)),
        ],
        ..transfer(5, RESERVE, WALLET, Value(0))
    };

    let statuses = apply_batch(
        &mut ledger,
        &[
            Authorized::new(
                transfer(1, RESERVE, WALLET, Value(100)),
                Authority::of([BANK]),
            ),
            // Alice spends more than her wallet holds, then all of it.
            Authorized::new(
                transfer(2, WALLET, RESERVE, Value(101)),
                Authority::of([ALICE]),
            ),
            Authorized::new(
                transfer(3, WALLET, RESERVE, Value(100)),
                Authority::of([ALICE]),
            ),
            // The reserve's debits would pass u64::MAX.
            Authorized::new(
                transfer(4, RESERVE, WALLET, Value(u64::MAX)),
                Authority::of([BANK]),
            ),
            Authorized::new(unbalanced, Authority::of([BANK])),
        ],
        50,
    );

    assert_eq!(
        statuses,
        [
            Status::Created,
            Status::BalanceMustNotBeNegative,
            Status::Created,
            Status::OverflowsBalance,
            Status::UnbalancedTransfer,
        ]
    );
    let wallet = ledger.get_account(&WALLET).unwrap();
    assert_eq!(wallet.balances[0].net(Direction::Credit), 0);
}

#[test]
fn account_creation_is_authorized_against_the_registrar() {
    let mut ledger = KvLedger::<Value>::new();
    ledger.put_journal(&Journal {
        id: JOURNAL,
        registrar: REGISTRAR,
    });
    let reserve = account(RESERVE, BANK, Direction::Debit, AccountFlags::NONE);
    let ownerless = Account {
        owner: [0; 32],
        ..reserve.clone()
    };

    let statuses = apply_account_creations(
        &mut ledger,
        &[
            Authorized::new(reserve.clone(), Authority::of([BANK])),
            Authorized::new(reserve.clone(), Authority::host()),
            Authorized::new(ownerless, Authority::of([REGISTRAR])),
            Authorized::new(reserve, Authority::of([REGISTRAR])),
        ],
        10,
    );

    assert_eq!(
        statuses,
        [
            Status::Unauthorized,
            Status::Unauthorized,
            Status::InvalidOwner,
            Status::Created,
        ]
    );
}

#[test]
fn an_authority_has_one_form_and_a_value_one_width() {
    assert_eq!(
        Authority::of([ALICE, BANK, ALICE]),
        Authority::of([BANK, ALICE])
    );
    assert_ne!(Authority::of([BANK]), Authority::of([BANK]).with_host());

    let mut bytes = Vec::new();
    Value(0x0102_0304_0506_0708).encode(&mut bytes);
    assert_eq!(bytes, [8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(Value::decode(&bytes), Some(Value(0x0102_0304_0506_0708)));
    assert_eq!(Value::decode(&bytes[..7]), None);
    assert_eq!(Value::decode(&[0; 9]), None);
}

#[test]
fn the_bookkeeping_sets_are_point_rows() {
    let mut ledger = KvLedger::<Value>::new();
    let id = TransferId([9; 16]);

    assert!(!ledger.transfer_voided(&id));
    assert_eq!(ledger.pending_status(&id), None);
    ledger.mark_transfer_voided(&id);
    ledger.mark_pending_status(&id, PendingStatus::Posted);

    assert!(ledger.transfer_voided(&id));
    assert_eq!(ledger.pending_status(&id), Some(PendingStatus::Posted));
    assert_eq!(Value(5).sub(&Value(6)), None);
    let keys: Vec<Vec<u8>> = ledger.take_log().into_iter().map(|(_, k)| k).collect();
    assert!(
        keys.iter()
            .all(|k| *k == key(Table::Voided, &id.0) || *k == key(Table::Pending, &id.0))
    );
}

/// A model whose witness lists the nets it expects, as a confidential
/// model's witness holds one proof per layer an event reduced.
#[derive(Clone, Debug, PartialEq)]
struct Listed(u64);

impl ValueModel for Listed {
    type Witness = Vec<(AccountId, Layer, bool)>;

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

    fn check_zero_sum(_: &[Entry<Self>], _: &Self::Witness) -> Result<(), Status> {
        Ok(())
    }

    fn check_non_negative(nets: &[Net<'_, Self>], witness: &Self::Witness) -> Result<(), Status> {
        let nets: Vec<_> = nets
            .iter()
            .map(|n| (n.account, n.layer, n.reduced))
            .collect();
        require(nets == *witness, Status::BalanceMustNotBeNegative)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Listed(u64::from_le_bytes(bytes.try_into().ok()?)))
    }
}

#[test]
fn a_witness_travels_per_event_and_meets_the_layers_it_reduced() {
    let mut ledger = opened::<Listed>();
    let move_ = |id: u8, debit, credit, witness| Authorized {
        event: transfer(id, debit, credit, Listed(40)),
        authority: Authority::of([ALICE, BANK]),
        witness,
    };
    let settled = |reduced| vec![(WALLET, Layer::Settled, reduced)];

    let statuses = apply_batch(
        &mut ledger,
        &[
            // Credited on its normal side, the wallet only grew.
            move_(1, RESERVE, WALLET, settled(false)),
            // Debited, it may have fallen; a witness for another
            // reading is refused.
            move_(2, WALLET, RESERVE, settled(false)),
            move_(3, WALLET, RESERVE, settled(true)),
        ],
        60,
    );

    assert_eq!(
        statuses,
        [
            Status::Created,
            Status::BalanceMustNotBeNegative,
            Status::Created,
        ]
    );
}
