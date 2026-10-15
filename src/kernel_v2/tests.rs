use alloc::vec;
use alloc::vec::Vec;

use super::kv::{Access, KvLedger, Table, decode_row, encode_row, key};
use super::*;

const BANK: Owner = [0xB0; 32];
const ALICE: Owner = [0xA1; 32];
const BOB: Owner = [0xB1; 32];
const MALLORY: Owner = [0x3A; 32];
const REGISTRAR: Owner = [0xEE; 32];
const JOURNAL: JournalId = JournalId([1; 16]);
/// The bank's cash: debit-normal, may go negative.
const RESERVE: AccountId = AccountId([2; 16]);
/// Alice's and Bob's deposits with the bank: credit-normal, never negative.
const WALLET: AccountId = AccountId([3; 16]);
const BOB_WALLET: AccountId = AccountId([4; 16]);
/// Assets Alice and Mallory hold: debit-normal.
const ALICE_ASSET: AccountId = AccountId([5; 16]);
const MALLORY_ASSET: AccountId = AccountId([6; 16]);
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

fn under(transfer: Transfer<Value>, owners: &[Owner]) -> TransferEvent<Value> {
    Authorized::new(transfer, Authority::of(owners.iter().copied()))
}

fn statuses(results: Vec<EventResult>) -> Vec<Status> {
    results.into_iter().map(|r| r.status).collect()
}

/// Every account above, created under the registrar at timestamps 6 to 10.
fn opened<V: ValueModel>() -> KvLedger<V> {
    let mut ledger = KvLedger::new();
    ledger.put_journal(&Journal {
        id: JOURNAL,
        registrar: REGISTRAR,
    });
    let never_negative = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;
    let accounts = [
        account(RESERVE, BANK, Direction::Debit, AccountFlags::NONE),
        account(WALLET, ALICE, Direction::Credit, never_negative),
        account(BOB_WALLET, BOB, Direction::Credit, never_negative),
        account(ALICE_ASSET, ALICE, Direction::Debit, never_negative),
        account(MALLORY_ASSET, MALLORY, Direction::Debit, AccountFlags::NONE),
    ];
    let created = apply_account_creations(
        &mut ledger,
        &accounts.map(|a| Authorized::new(a, Authority::of([REGISTRAR]))),
        10,
    );
    assert_eq!(statuses(created), [Status::Created; 5]);
    ledger.take_log();
    ledger
}

#[test]
fn a_plain_two_entry_transfer_under_its_owners_authority() {
    let mut ledger = opened();
    let issue = transfer(1, RESERVE, WALLET, Value(100));

    let results = apply_batch(&mut ledger, &[under(issue.clone(), &[BANK])], 20);

    assert_eq!(
        results,
        [EventResult {
            timestamp: 20,
            status: Status::Created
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
fn a_credit_cannot_drain_a_debit_normal_account() {
    let mut ledger = opened();
    let fund = transfer(1, ALICE_ASSET, RESERVE, Value(50));
    let drain = transfer(2, MALLORY_ASSET, ALICE_ASSET, Value(50));

    let results = apply_batch(
        &mut ledger,
        &[
            under(fund, &[ALICE, BANK]),
            // Mallory debits her own asset and credits Alice's, which
            // lowers it: Alice must agree.
            under(drain.clone(), &[MALLORY]),
            under(drain, &[MALLORY, ALICE]),
        ],
        20,
    );

    assert_eq!(
        statuses(results),
        [Status::Created, Status::Unauthorized, Status::Created]
    );
}

#[test]
fn a_deposit_needs_the_owner_of_the_asset_it_debits() {
    let mut ledger = opened();
    // Alice records cash the bank never received.
    let deposit = transfer(1, RESERVE, WALLET, Value(100));

    let results = apply_batch(
        &mut ledger,
        &[under(deposit.clone(), &[ALICE]), under(deposit, &[BANK])],
        20,
    );

    assert_eq!(statuses(results), [Status::Unauthorized, Status::Created]);
}

#[test]
fn a_push_payment_needs_only_the_payer_and_a_withdrawal_both_sides() {
    let mut ledger = opened();
    let withdrawal = transfer(3, WALLET, RESERVE, Value(20));

    let results = apply_batch(
        &mut ledger,
        &[
            under(transfer(1, RESERVE, WALLET, Value(100)), &[BANK]),
            under(transfer(2, WALLET, BOB_WALLET, Value(10)), &[ALICE]),
            // The bank pays the cash out, so it must agree.
            under(withdrawal.clone(), &[ALICE]),
            under(withdrawal, &[ALICE, BANK]),
        ],
        20,
    );

    assert_eq!(
        statuses(results),
        [
            Status::Created,
            Status::Created,
            Status::Unauthorized,
            Status::Created,
        ]
    );
}

#[test]
fn imports_need_the_host_and_closing_credits_the_creditor() {
    let mut ledger = opened();
    let imported = |timestamp| Transfer {
        flags: TransferFlags::IMPORTED,
        timestamp,
        ..transfer(2, RESERVE, WALLET, Value(1))
    };
    let closing = Transfer {
        flags: TransferFlags::CLOSING_CREDIT,
        ..transfer(3, RESERVE, WALLET, Value(1))
    };
    let bank_as_host = || Authority::of([BANK]).with_host();

    let refused = apply_batch(
        &mut ledger,
        &[
            under(imported(15), &[BANK]),
            // The marker confers no owner.
            Authorized::new(imported(15), Authority::host()),
            Authorized::new(imported(0), bank_as_host()),
            Authorized::new(imported(5), bank_as_host()),
            // A push payment that closes Alice's wallet needs Alice.
            under(closing.clone(), &[BANK]),
        ],
        30,
    );
    assert_eq!(
        statuses(refused),
        [
            Status::ImportedRequiresHost,
            Status::Unauthorized,
            Status::ImportedTimestampMustBeNonzero,
            Status::ImportedTimestampMustPostdateAccount,
            Status::Unauthorized,
        ]
    );

    let accepted = apply_batch(
        &mut ledger,
        &[
            Authorized::new(imported(15), bank_as_host()),
            under(closing, &[ALICE, BANK]),
        ],
        40,
    );
    assert_eq!(
        accepted,
        [
            EventResult {
                timestamp: 15,
                status: Status::Created
            },
            EventResult {
                timestamp: 40,
                status: Status::Created
            },
        ]
    );
    let wallet = ledger.get_account(&WALLET).unwrap();
    assert!(wallet.flags.contains(AccountFlags::CLOSED));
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

    let results = apply_batch(
        &mut ledger,
        &[
            under(transfer(1, RESERVE, WALLET, Value(100)), &[BANK]),
            // Alice spends more than her wallet holds, then all of it.
            under(transfer(2, WALLET, RESERVE, Value(101)), &[ALICE, BANK]),
            under(transfer(3, WALLET, RESERVE, Value(100)), &[ALICE, BANK]),
            // The reserve's debits would pass u64::MAX.
            under(transfer(4, RESERVE, WALLET, Value(u64::MAX)), &[BANK]),
            under(unbalanced, &[BANK]),
        ],
        50,
    );

    assert_eq!(
        statuses(results),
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
    // A registrar the host wrote as zero matches no authority.
    let unset = JournalId([7; 16]);
    ledger.put_journal(&Journal {
        id: unset,
        registrar: [0; 32],
    });
    let reserve = account(RESERVE, BANK, Direction::Debit, AccountFlags::NONE);
    let ownerless = Account {
        owner: [0; 32],
        ..reserve.clone()
    };
    let unset_reserve = Account {
        journal_id: unset,
        ..reserve.clone()
    };

    let results = apply_account_creations(
        &mut ledger,
        &[
            Authorized::new(reserve.clone(), Authority::of([BANK])),
            Authorized::new(reserve.clone(), Authority::host()),
            Authorized::new(unset_reserve, Authority::of([[0; 32]])),
            Authorized::new(ownerless, Authority::of([REGISTRAR])),
            Authorized::new(reserve, Authority::of([REGISTRAR])),
        ],
        10,
    );

    assert_eq!(
        statuses(results),
        [
            Status::Unauthorized,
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
    assert_eq!(Authority::of([[0; 32], BANK]), Authority::of([BANK]));
    assert_ne!(Authority::of([BANK]), Authority::of([BANK]).with_host());

    let bytes = encode_row(&Value(0x0102_0304_0506_0708));
    assert_eq!(bytes, [8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(bytes.len(), Value::ENCODED_LEN);
    assert_eq!(decode_row(&bytes), Some(Value(0x0102_0304_0506_0708)));
    assert_eq!(decode_row::<Value>(&bytes[..7]), None);
    assert_eq!(decode_row::<Value>(&[0; 9]), None);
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

#[derive(Clone, Debug, PartialEq)]
struct Expected(Vec<(AccountId, Layer, bool)>);

impl Codec for Listed {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Listed(u64::from_le_bytes(take(input)?)))
    }
}

impl Codec for Expected {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.0.len() as u32).to_le_bytes());
        for (account, layer, reduced) in &self.0 {
            out.extend_from_slice(&account.0);
            layer.encode(out);
            out.push(u8::from(*reduced));
        }
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        let count = u32::from_le_bytes(take(input)?);
        let mut nets = Vec::new();
        for _ in 0..count {
            let account = AccountId(take(input)?);
            let layer = Layer::decode(input)?;
            let reduced = match take(input)? {
                [0] => false,
                [1] => true,
                _ => return None,
            };
            nets.push((account, layer, reduced));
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

    fn check_zero_sum(_: &[Entry<Self>], _: &Expected) -> Result<(), Status> {
        Ok(())
    }

    fn check_non_negative(nets: &[Net<'_, Self>], witness: &Expected) -> Result<(), Status> {
        let nets: Vec<_> = nets
            .iter()
            .map(|n| (n.account, n.layer, n.reduced))
            .collect();
        require(nets == witness.0, Status::InvalidWitness)
    }
}

#[test]
fn a_witness_travels_per_event_and_meets_the_layers_it_reduced() {
    let mut ledger = opened::<Listed>();
    let move_ = |id: u8, debit, credit, reduced| Authorized {
        event: transfer(id, debit, credit, Listed(40)),
        authority: Authority::of([ALICE, BANK]),
        witness: Expected(vec![(WALLET, Layer::Settled, reduced)]),
    };
    let wrong = move_(2, WALLET, RESERVE, false);
    assert_eq!(
        decode_row(&encode_row(&wrong.witness)),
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
        statuses(results),
        [Status::Created, Status::InvalidWitness, Status::Created]
    );
}
