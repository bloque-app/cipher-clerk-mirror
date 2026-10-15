//! Flagged accounts across the two-phase lifecycle.
//!
//! A pending's creation range-checks the flagged layers it changes. Its
//! post moves its entries onto Settled, which creation never checked: a
//! pending debit offset by a pending credit leaves the account's Pending
//! net at zero, and posting the debit alone takes Settled negative. So a
//! post range-checks the Settled net of each flagged account it moves
//! against its normal side, and nothing else in a post or void is
//! range-checked: the other changes only raise a Settled net or release
//! Pending, which is not spendable. These tests pin the creation
//! refusals, the refused post, that no other party's transfers can block
//! a finalization, and that no sequence of transfers, posts, voids and
//! mirror voids leaves a flagged Settled or Encumbrance layer negative.

#![cfg(feature = "helpers")]

use std::collections::BTreeSet;

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;
use cipher_clerk::state::PendingStatus;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use proptest::prelude::*;

fn open_account_flagged(
    ledger: &mut MemLedger,
    oracle: &mut MemOracle,
    journal: JournalId,
    registrar: &Keypair,
    kind: AccountKind,
    currency: u32,
    flagged: bool,
) -> (Account, Keypair) {
    let kp = Keypair::generate();
    let mut account = Account::open(kind, journal, kp.public, currency, BankCode::Checking);
    if flagged {
        account = account.with_flags(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE);
    }
    let r = cipher_clerk::apply_account_creations(
        ledger,
        &[CreateAccount::signed(account.clone(), &registrar.secret)],
        oracle,
        500_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    (account, kp)
}

/// Post or void `pending`, signed by its debited account's key.
fn finalize(
    journal: JournalId,
    pending: TransferId,
    flags: TransferFlags,
    signer: &Keypair,
) -> Transfer {
    Transfer::draft(TransferId::random(), journal, vec![])
        .finalizing(pending)
        .with_flags(flags)
        .signed_by(&[&signer.secret])
}

fn statuses(r: &[EventResult]) -> Vec<EventStatus> {
    r.iter().map(|x| x.status).collect()
}

#[test]
fn pending_credit_side_on_flagged_asset_is_rejected_at_creation() {
    // Audit's scenario: flagged debit-normal asset receiving a
    // credit-side pending entry. If allowed, the subsequent post
    // would add credit to Settled and could push Settled net
    // negative. The kernel must reject the pending creation itself.
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let (asset_acct, _asset_kp) = open_account_flagged(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
        Iso4217::USD.as_ledger_id(),
        /* flagged */ true,
    );
    // The other side is a liability — has no flag, can absorb the
    // counter-debit on Pending.
    let (liab, liab_kp) = open_account_flagged(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
        Iso4217::USD.as_ledger_id(),
        /* flagged */ false,
    );

    let amt = oracle.commit(100);
    // Try to credit the flagged asset on Pending. Pending net for a
    // dr-normal account = dr − cr = −100 → negative → rejected.
    let pending_t = Transfer::builder(journal)
        .flags(TransferFlags::PENDING)
        .debit(&liab, Layer::Pending, amt)
        .credit(&asset_acct, Layer::Pending, amt)
        .signed_with(&[(&liab, &liab_kp.secret)]);
    let r = ledger.apply_batch_with_openings(&[pending_t], &mut oracle, 600_000);
    assert_eq!(r[0].status, EventStatus::BalanceMustNotBeNegative);
}

#[test]
fn pending_debit_side_on_flagged_liability_is_rejected_at_creation() {
    // Symmetric case: flagged credit-normal liability receiving a
    // debit-side pending entry. Pending net for cr-normal = cr − dr
    // = −100 → negative → rejected at creation.
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let (liab, liab_kp) = open_account_flagged(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
        Iso4217::USD.as_ledger_id(),
        true,
    );
    let (asset_acct, _) = open_account_flagged(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
        Iso4217::USD.as_ledger_id(),
        false,
    );

    let amt = oracle.commit(50);
    let pending_t = Transfer::builder(journal)
        .flags(TransferFlags::PENDING)
        .debit(&liab, Layer::Pending, amt)
        .credit(&asset_acct, Layer::Pending, amt)
        .signed_with(&[(&liab, &liab_kp.secret)]);
    let r = ledger.apply_batch_with_openings(&[pending_t], &mut oracle, 700_000);
    assert_eq!(r[0].status, EventStatus::BalanceMustNotBeNegative);
}

/// The bank holds an unflagged reserve and a flagged asset account;
/// Alice's wallet is flagged, Dave's and Mallory's are not.
struct World {
    ledger: MemLedger,
    oracle: MemOracle,
    journal: JournalId,
    bank_kp: Keypair,
    reserve: Account,
    bank_asset: Account,
    alice_kp: Keypair,
    alice: Account,
    dave: Account,
    mallory_kp: Keypair,
    mallory: Account,
}

fn world() -> World {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let bank_kp = Keypair::generate();
    let alice_kp = Keypair::generate();
    let dave_kp = Keypair::generate();
    let mallory_kp = Keypair::generate();
    let never_negative = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;
    let reserve = Account::asset(journal, bank_kp.public, 840, 100);
    let bank_asset = Account::asset(journal, bank_kp.public, 840, 101).with_flags(never_negative);
    let alice = Account::liability(journal, alice_kp.public, 840, 200).with_flags(never_negative);
    let dave = Account::liability(journal, dave_kp.public, 840, 200);
    let mallory = Account::liability(journal, mallory_kp.public, 840, 200);
    let r = cipher_clerk::apply_account_creations(
        &mut ledger,
        &[
            CreateAccount::signed(reserve.clone(), &registrar.secret),
            CreateAccount::signed(bank_asset.clone(), &registrar.secret),
            CreateAccount::signed(alice.clone(), &registrar.secret),
            CreateAccount::signed(dave.clone(), &registrar.secret),
            CreateAccount::signed(mallory.clone(), &registrar.secret),
        ],
        &mut oracle,
        500_000,
    );
    assert!(r.iter().all(|s| s.status == EventStatus::Created), "{r:?}");
    World {
        ledger,
        oracle,
        journal,
        bank_kp,
        reserve,
        bank_asset,
        alice_kp,
        alice,
        dave,
        mallory_kp,
        mallory,
    }
}

impl World {
    /// The bank pends `value` from its reserve to Alice.
    fn bank_pends_to_alice(&mut self, value: u64, ts: u64) -> (TransferId, Amount) {
        let amount = self.oracle.commit(value);
        let p = Transfer::builder(self.journal)
            .debit(&self.reserve, Layer::Pending, amount)
            .credit(&self.alice, Layer::Pending, amount)
            .flags(TransferFlags::PENDING)
            .signed_with(&[(&self.reserve, &self.bank_kp.secret)]);
        let id = p.id;
        let r = self
            .ledger
            .apply_batch_with_openings(&[p], &mut self.oracle, ts);
        assert_eq!(r[0].status, EventStatus::Created);
        (id, amount)
    }
}

/// The bank pends 100 to Alice's flagged wallet, and Alice pends 100 to
/// Dave against it, so her Pending net is zero. Alice's Settled starts at
/// `alice_settled`.
struct PendingOnPending {
    w: World,
    amount: Amount,
    funding: TransferId,
    spend: TransferId,
}

fn pending_on_pending(alice_settled: u64) -> PendingOnPending {
    let mut w = world();
    if alice_settled > 0 {
        let deposit = w.oracle.commit(alice_settled);
        let t = Transfer::builder(w.journal)
            .debit(&w.reserve, Layer::Settled, deposit)
            .credit(&w.alice, Layer::Settled, deposit)
            .signed_with(&[(&w.reserve, &w.bank_kp.secret)]);
        let r = w
            .ledger
            .apply_batch_with_openings(&[t], &mut w.oracle, 550_000);
        assert_eq!(r[0].status, EventStatus::Created);
    }
    let (funding, amount) = w.bank_pends_to_alice(100, 600_000);
    let spend = Transfer::builder(w.journal)
        .debit(&w.alice, Layer::Pending, amount)
        .credit(&w.dave, Layer::Pending, amount)
        .flags(TransferFlags::PENDING)
        .signed_with(&[(&w.alice, &w.alice_kp.secret)]);
    let spend_id = spend.id;
    let r = w
        .ledger
        .apply_batch_with_openings(&[spend], &mut w.oracle, 700_000);
    assert_eq!(r[0].status, EventStatus::Created);
    PendingOnPending {
        w,
        amount,
        funding,
        spend: spend_id,
    }
}

#[test]
fn posting_a_pending_funded_by_a_pending_cannot_overdraw_a_flagged_wallet() {
    let PendingOnPending {
        mut w,
        amount,
        funding,
        spend,
    } = pending_on_pending(0);

    // A direct spend of money Alice does not have is refused.
    let direct = Transfer::builder(w.journal)
        .debit(&w.alice, Layer::Settled, amount)
        .credit(&w.dave, Layer::Settled, amount)
        .signed_with(&[(&w.alice, &w.alice_kp.secret)]);
    let r = w
        .ledger
        .apply_batch_with_openings(&[direct], &mut w.oracle, 750_000);
    assert_eq!(r[0].status, EventStatus::BalanceMustNotBeNegative);

    // Alice posts hers before the bank's settles, which would take her
    // Settled to −100; the bank then voids its own.
    let post = finalize(
        w.journal,
        spend,
        TransferFlags::POST_PENDING_TRANSFER,
        &w.alice_kp,
    );
    let void = finalize(
        w.journal,
        funding,
        TransferFlags::VOID_PENDING_TRANSFER,
        &w.bank_kp,
    );
    let r = w
        .ledger
        .apply_batch_with_openings(&[post, void], &mut w.oracle, 800_000);
    assert_eq!(
        statuses(&r),
        [EventStatus::BalanceMustNotBeNegative, EventStatus::Created]
    );

    let a = &w.ledger.accounts[&w.alice.id.0];
    assert_eq!(a.balance(Layer::Settled), &BalancePair::ZERO);
    let d = &w.ledger.accounts[&w.dave.id.0];
    assert_eq!(d.balance(Layer::Settled), &BalancePair::ZERO);
    assert_eq!(w.ledger.pending_statuses[&spend.0], PendingStatus::Pending);

    // Alice can still void hers, which clears her Pending layer.
    let void = finalize(
        w.journal,
        spend,
        TransferFlags::VOID_PENDING_TRANSFER,
        &w.alice_kp,
    );
    let r = w
        .ledger
        .apply_batch_with_openings(&[void], &mut w.oracle, 900_000);
    assert_eq!(r[0].status, EventStatus::Created);
    let a = &w.ledger.accounts[&w.alice.id.0];
    assert_eq!(a.balance(Layer::Pending), &BalancePair::ZERO);
}

#[test]
fn a_funding_pending_posted_first_covers_the_pending_it_funds() {
    let PendingOnPending {
        mut w,
        amount,
        funding,
        spend,
    } = pending_on_pending(0);

    // The bank's post lands although Alice's pending is outstanding, and
    // its Settled credit then covers her post.
    let post_funding = finalize(
        w.journal,
        funding,
        TransferFlags::POST_PENDING_TRANSFER,
        &w.bank_kp,
    );
    let post_spend = finalize(
        w.journal,
        spend,
        TransferFlags::POST_PENDING_TRANSFER,
        &w.alice_kp,
    );
    let r = w
        .ledger
        .apply_batch_with_openings(&[post_funding, post_spend], &mut w.oracle, 800_000);
    assert_eq!(statuses(&r), [EventStatus::Created, EventStatus::Created]);

    let a = &w.ledger.accounts[&w.alice.id.0];
    assert_eq!(
        a.balance(Layer::Settled),
        &BalancePair {
            dr: amount,
            cr: amount
        }
    );
    assert_eq!(a.balance(Layer::Pending), &BalancePair::ZERO);
    let d = &w.ledger.accounts[&w.dave.id.0];
    assert_eq!(d.balance(Layer::Settled).cr, amount);
}

#[test]
fn posting_a_pending_covered_by_settled_funds_lands() {
    let PendingOnPending {
        mut w,
        amount,
        funding,
        spend,
    } = pending_on_pending(100);

    // Alice's Settled covers her pending, so her post lands; the bank's
    // post then moves the Pending credit that funded it onto Settled.
    let post_spend = finalize(
        w.journal,
        spend,
        TransferFlags::POST_PENDING_TRANSFER,
        &w.alice_kp,
    );
    let post_funding = finalize(
        w.journal,
        funding,
        TransferFlags::POST_PENDING_TRANSFER,
        &w.bank_kp,
    );
    let r = w
        .ledger
        .apply_batch_with_openings(&[post_spend, post_funding], &mut w.oracle, 800_000);
    assert_eq!(statuses(&r), [EventStatus::Created, EventStatus::Created]);

    let a = &w.ledger.accounts[&w.alice.id.0];
    assert_eq!(a.balance(Layer::Settled).dr, amount);
    assert_eq!(a.balance(Layer::Pending), &BalancePair::ZERO);
    let d = &w.ledger.accounts[&w.dave.id.0];
    assert_eq!(d.balance(Layer::Settled).cr, amount);
}

#[test]
fn a_post_against_the_normal_side_needs_the_settled_net_opening() {
    let PendingOnPending { mut w, spend, .. } = pending_on_pending(100);

    // Without the post-state Settled net opening the covered post is
    // refused; with it, it lands.
    let post = finalize(
        w.journal,
        spend,
        TransferFlags::POST_PENDING_TRANSFER,
        &w.alice_kp,
    );
    let r = cipher_clerk::apply_batch(
        &mut w.ledger,
        core::slice::from_ref(&post),
        &mut w.oracle,
        800_000,
    );
    assert_eq!(r[0].status, EventStatus::BalanceMustNotBeNegative);
    let r = w
        .ledger
        .apply_batch_with_openings(&[post], &mut w.oracle, 810_000);
    assert_eq!(r[0].status, EventStatus::Created);
}

#[test]
fn a_post_or_void_along_the_normal_side_reveals_nothing() {
    let mut w = world();
    let (posted, _) = w.bank_pends_to_alice(100, 600_000);
    let (voided, _) = w.bank_pends_to_alice(30, 610_000);

    // A strict oracle panics on any opening it was not given.
    w.oracle.strict = true;
    let post = finalize(
        w.journal,
        posted,
        TransferFlags::POST_PENDING_TRANSFER,
        &w.bank_kp,
    );
    let void = finalize(
        w.journal,
        voided,
        TransferFlags::VOID_PENDING_TRANSFER,
        &w.bank_kp,
    );
    let r = cipher_clerk::apply_batch(&mut w.ledger, &[post, void], &mut w.oracle, 700_000);
    assert_eq!(statuses(&r), [EventStatus::Created, EventStatus::Created]);
}

#[test]
fn the_payee_cannot_freeze_the_payers_pending() {
    let mut w = world();
    let (p, amount) = w.bank_pends_to_alice(100, 600_000);

    // Alice moves the incoming Pending credit on to Dave.
    let moved = Transfer::builder(w.journal)
        .debit(&w.alice, Layer::Pending, amount)
        .credit(&w.dave, Layer::Pending, amount)
        .signed_with(&[(&w.alice, &w.alice_kp.secret)]);
    let r = w
        .ledger
        .apply_batch_with_openings(&[moved], &mut w.oracle, 650_000);
    assert_eq!(r[0].status, EventStatus::Created);

    let void = finalize(
        w.journal,
        p,
        TransferFlags::VOID_PENDING_TRANSFER,
        &w.bank_kp,
    );
    let r = w
        .ledger
        .apply_batch_with_openings(&[void], &mut w.oracle, 700_000);
    assert_eq!(r[0].status, EventStatus::Created);
    let a = &w.ledger.accounts[&w.alice.id.0];
    assert_eq!(a.balance(Layer::Settled), &BalancePair::ZERO);
}

#[test]
fn a_third_party_credit_cannot_block_a_flagged_payers_post() {
    let mut w = world();
    let amount = w.oracle.commit(100);
    let p = Transfer::builder(w.journal)
        .debit(&w.bank_asset, Layer::Pending, amount)
        .credit(&w.alice, Layer::Pending, amount)
        .flags(TransferFlags::PENDING)
        .signed_with(&[(&w.bank_asset, &w.bank_kp.secret)]);
    let p_id = p.id;
    // Mallory credits the bank's flagged asset account on Pending, which
    // lowers it.
    let push = Transfer::builder(w.journal)
        .debit(&w.mallory, Layer::Pending, amount)
        .credit(&w.bank_asset, Layer::Pending, amount)
        .signed_with(&[(&w.mallory, &w.mallory_kp.secret)]);
    let r = w
        .ledger
        .apply_batch_with_openings(&[p, push], &mut w.oracle, 600_000);
    assert_eq!(statuses(&r), [EventStatus::Created, EventStatus::Created]);

    let post = finalize(
        w.journal,
        p_id,
        TransferFlags::POST_PENDING_TRANSFER,
        &w.bank_kp,
    );
    let r = w
        .ledger
        .apply_batch_with_openings(&[post], &mut w.oracle, 700_000);
    assert_eq!(r[0].status, EventStatus::Created);
}

#[test]
fn a_pending_and_its_post_land_in_one_linked_chain() {
    let mut w = world();
    let amount = w.oracle.commit(100);
    let p = Transfer::builder(w.journal)
        .debit(&w.reserve, Layer::Pending, amount)
        .credit(&w.alice, Layer::Pending, amount)
        .flags(TransferFlags::PENDING.union(TransferFlags::LINKED))
        .signed_with(&[(&w.reserve, &w.bank_kp.secret)]);
    let post = finalize(
        w.journal,
        p.id,
        TransferFlags::POST_PENDING_TRANSFER,
        &w.bank_kp,
    );
    let r = w
        .ledger
        .apply_batch_with_openings(&[p, post], &mut w.oracle, 600_000);
    assert_eq!(statuses(&r), [EventStatus::Created, EventStatus::Created]);
    let a = &w.ledger.accounts[&w.alice.id.0];
    assert_eq!(a.balance(Layer::Settled).cr, amount);
}

// ----- no sequence of transfers, posts, voids and mirror voids leaves a
// flagged Settled or Encumbrance layer negative -----

const ACCOUNTS: usize = 4;
const LAYERS: [Layer; Layer::COUNT] = [Layer::Settled, Layer::Pending, Layer::Encumbrance];

#[derive(Clone, Copy, Debug)]
enum Op {
    /// `kind` 0: on Settled; 1: a `PENDING` transfer; 2: a plain transfer
    /// on the Pending layer.
    Transfer {
        from: usize,
        to: usize,
        kind: u8,
        value: u64,
    },
    /// Post the outstanding pending at this index, modulo their count.
    Post(usize),
    /// Void the outstanding pending at this index, modulo their count.
    Void(usize),
    /// Mirror-void the applied transfer at this index, modulo their count.
    VoidOf(usize),
}

fn op() -> impl Strategy<Value = Op> {
    // Half the transfers are `PENDING`, and amounts are small, so pendings
    // often offset one another before a post.
    let kind = prop_oneof![1 => Just(0u8), 2 => Just(1u8), 1 => Just(2u8)];
    prop_oneof![
        4 => (0..ACCOUNTS, 0..ACCOUNTS, kind, 1..=10u64)
            .prop_map(|(from, to, kind, value)| Op::Transfer { from, to, kind, value }),
        2 => (0..16usize).prop_map(Op::Post),
        1 => (0..16usize).prop_map(Op::Void),
        1 => (0..16usize).prop_map(Op::VoidOf),
    ]
}

/// Plaintext value and blinding sum of one side of a balance slot, and
/// the sum of the commitments that moved it.
#[derive(Clone, Copy)]
struct Side {
    value: u64,
    blinding: Scalar,
    point: RistrettoPoint,
}

/// The plaintext book the kernel's balances must equal.
#[derive(Clone)]
struct Book {
    normal: [Direction; ACCOUNTS],
    /// `[account][layer][0 = dr, 1 = cr]`.
    slots: [[[Side; 2]; Layer::COUNT]; ACCOUNTS],
}

/// A two-entry transfer of `value` from `from` to `to` on `layer`, and
/// whether it is a `PENDING` transfer.
#[derive(Clone)]
struct Moved {
    id: TransferId,
    from: usize,
    to: usize,
    layer: Layer,
    pending: bool,
    value: u64,
    amount: Amount,
    blinding: Scalar,
    point: RistrettoPoint,
}

impl Book {
    fn new(normal: [Direction; ACCOUNTS]) -> Self {
        let zero = Side {
            value: 0,
            blinding: Scalar::ZERO,
            point: RistrettoPoint::identity(),
        };
        Self {
            normal,
            slots: [[[zero; 2]; Layer::COUNT]; ACCOUNTS],
        }
    }

    fn change(&mut self, account: usize, layer: Layer, side: Direction, by: &Moved, add: bool) {
        let side = match side {
            Direction::Debit => 0,
            Direction::Credit => 1,
        };
        let s = &mut self.slots[account][layer.as_index()][side];
        if add {
            s.value += by.value;
            s.blinding += by.blinding;
            s.point += by.point;
        } else {
            s.value -= by.value;
            s.blinding -= by.blinding;
            s.point -= by.point;
        }
    }

    fn net(&self, account: usize, layer: Layer) -> i128 {
        let [dr, cr] = self.slots[account][layer.as_index()];
        let (dr, cr) = (i128::from(dr.value), i128::from(cr.value));
        match self.normal[account] {
            Direction::Debit => dr - cr,
            Direction::Credit => cr - dr,
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, .. ProptestConfig::default() })]

    /// Random transfers on Settled and Pending, posts, voids and mirror
    /// voids over flagged and unflagged accounts of both normal sides.
    /// Each event's status matches the plaintext book's prediction: a
    /// transfer is refused when it leaves a flagged layer it touches
    /// negative, and a post when it leaves the Settled layer of a flagged
    /// account it moves against its normal side negative; a mirror void of
    /// a pending is refused. The kernel's balances equal the book's, which
    /// opens them, and no flagged account's Settled or Encumbrance layer
    /// is ever negative.
    #[test]
    fn no_sequence_leaves_a_flagged_settled_or_encumbrance_layer_negative(
        ops in prop::collection::vec(op(), 1..32),
    ) {
        let mut ledger = MemLedger::new();
        let mut oracle = MemOracle::new();
        let registrar = Keypair::generate();
        let journal = ledger.bootstrap_journal(registrar.public, 1);
        let configs = [
            (AccountKind::Liability, true),
            (AccountKind::Asset, true),
            (AccountKind::Asset, false),
            (AccountKind::Liability, false),
        ];
        let mut accounts = Vec::new();
        let mut keys = Vec::new();
        let mut flagged = [false; ACCOUNTS];
        let mut normal = [Direction::Debit; ACCOUNTS];
        for (i, (kind, f)) in configs.into_iter().enumerate() {
            let (a, kp) =
                open_account_flagged(&mut ledger, &mut oracle, journal, &registrar, kind, 840, f);
            flagged[i] = f;
            normal[i] = a.normal_balance;
            accounts.push(a);
            keys.push(kp);
        }
        let mut book = Book::new(normal);
        let mut outstanding: Vec<Moved> = Vec::new();
        let mut applied: Vec<Moved> = Vec::new();
        let mut voided: BTreeSet<[u8; 16]> = BTreeSet::new();
        let mut ts = 1_000_000u64;

        for op in ops {
            ts += 10;
            let mut next = book.clone();
            let mut touched: Vec<(usize, Layer)> = Vec::new();
            let mut created = None;
            let mut finalized = None;
            let mut mirrored = None;
            let (event, expected, parties) = match op {
                Op::Transfer { from, to, kind, value } => {
                    if from == to {
                        continue;
                    }
                    let layer = if kind == 0 { Layer::Settled } else { Layer::Pending };
                    let amount = oracle.commit(value);
                    let blinding =
                        Scalar::from_canonical_bytes(oracle.openings[&amount.0].1.0).unwrap();
                    let pending = kind == 1;
                    let flags = if pending { TransferFlags::PENDING } else { TransferFlags::NONE };
                    let t = Transfer::builder(journal)
                        .debit(&accounts[from], layer, amount)
                        .credit(&accounts[to], layer, amount)
                        .flags(flags)
                        .signed_with(&[(&accounts[from], &keys[from].secret)]);
                    let m = Moved {
                        id: t.id,
                        from,
                        to,
                        layer,
                        pending,
                        value,
                        amount,
                        blinding,
                        point: amount.to_point().unwrap(),
                    };
                    next.change(from, layer, Direction::Debit, &m, true);
                    next.change(to, layer, Direction::Credit, &m, true);
                    touched.extend([(from, layer), (to, layer)]);
                    created = Some(m);
                    (t, None, [from, to])
                }
                Op::Post(k) | Op::Void(k) => {
                    if outstanding.is_empty() {
                        continue;
                    }
                    let is_post = matches!(op, Op::Post(_));
                    let p = outstanding[k % outstanding.len()].clone();
                    let flags = if is_post {
                        TransferFlags::POST_PENDING_TRANSFER
                    } else {
                        TransferFlags::VOID_PENDING_TRANSFER
                    };
                    let t = finalize(journal, p.id, flags, &keys[p.from]);
                    next.change(p.from, Layer::Pending, Direction::Debit, &p, false);
                    next.change(p.to, Layer::Pending, Direction::Credit, &p, false);
                    let mut overdraws = false;
                    if is_post {
                        next.change(p.from, Layer::Settled, Direction::Debit, &p, true);
                        next.change(p.to, Layer::Settled, Direction::Credit, &p, true);
                        overdraws = (flagged[p.from]
                            && normal[p.from] != Direction::Debit
                            && next.net(p.from, Layer::Settled) < 0)
                            || (flagged[p.to]
                                && normal[p.to] != Direction::Credit
                                && next.net(p.to, Layer::Settled) < 0);
                    }
                    finalized = Some(p.id);
                    let expected = if overdraws {
                        EventStatus::BalanceMustNotBeNegative
                    } else {
                        EventStatus::Created
                    };
                    (t, Some(expected), [p.from, p.to])
                }
                Op::VoidOf(k) => {
                    let candidates: Vec<&Moved> =
                        applied.iter().filter(|m| !voided.contains(&m.id.0)).collect();
                    if candidates.is_empty() {
                        continue;
                    }
                    let m = candidates[k % candidates.len()].clone();
                    let t = Transfer::builder(journal)
                        .voiding(m.id)
                        .credit(&accounts[m.from], m.layer, m.amount)
                        .debit(&accounts[m.to], m.layer, m.amount)
                        .signed_with(&[(&accounts[m.to], &keys[m.to].secret)]);
                    next.change(m.from, m.layer, Direction::Credit, &m, true);
                    next.change(m.to, m.layer, Direction::Debit, &m, true);
                    touched.extend([(m.from, m.layer), (m.to, m.layer)]);
                    mirrored = Some(m.id);
                    let expected = m
                        .pending
                        .then_some(EventStatus::PendingFinalizationMustNotVoid);
                    (t, expected, [m.from, m.to])
                }
            };
            let expected = expected.unwrap_or_else(|| {
                if touched.iter().any(|&(a, l)| flagged[a] && next.net(a, l) < 0) {
                    EventStatus::BalanceMustNotBeNegative
                } else {
                    EventStatus::Created
                }
            });
            let r = ledger.apply_batch_with_openings(&[event], &mut oracle, ts);
            prop_assert_eq!(r[0].status, expected, "{:?}", op);
            if expected == EventStatus::Created {
                book = next;
                if let Some(m) = created {
                    if m.pending {
                        outstanding.push(m.clone());
                    }
                    applied.push(m);
                }
                outstanding.retain(|p| Some(p.id) != finalized);
                if let Some(id) = mirrored {
                    voided.insert(id.0);
                }
            }

            // Only the event's two accounts can have changed.
            for i in parties {
                let stored = &ledger.accounts[&accounts[i].id.0];
                for (layer, [dr, cr]) in LAYERS.into_iter().zip(book.slots[i]) {
                    prop_assert_eq!(stored.balance(layer).dr, Amount::from_point(&dr.point));
                    prop_assert_eq!(stored.balance(layer).cr, Amount::from_point(&cr.point));
                }
            }
            for i in (0..ACCOUNTS).filter(|&i| flagged[i]) {
                for layer in [Layer::Settled, Layer::Encumbrance] {
                    prop_assert!(
                        book.net(i, layer) >= 0,
                        "account {} {:?} after {:?}",
                        i,
                        layer,
                        op
                    );
                }
            }
        }

        for (i, account) in accounts.iter().enumerate() {
            let stored = &ledger.accounts[&account.id.0];
            for (layer, [dr, cr]) in LAYERS.into_iter().zip(book.slots[i]) {
                for (kernel, side) in [(stored.balance(layer).dr, dr), (stored.balance(layer).cr, cr)] {
                    let opening = Amount::commit(side.value, &Blinding(side.blinding.to_bytes()));
                    prop_assert_eq!(kernel, opening);
                }
            }
        }
    }
}
