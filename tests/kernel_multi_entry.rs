//! Multi-entry, multi-currency, multi-layer transfers.
//!
//! Exercises the per-(ledger, layer) zero-sum invariant beyond the
//! 1-debit-1-credit shape covered elsewhere.
//!
//! Run with `cargo test --features signing`.

#![cfg(feature = "signing")]

extern crate alloc;

use alloc::collections::BTreeMap;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rand_core::{OsRng, RngCore};

use cipher_clerk::crypto::{Amount, AuthKey, Blinding, Keypair, SecretKey, Signature, sign};
use cipher_clerk::error::EventStatus;
use cipher_clerk::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::kernel::apply::signing_message_for;
use cipher_clerk::state::{LedgerState, MerklePath, Oracle, PendingStatus, Reveal};
use cipher_clerk::types::{Account, Direction, Entry, Journal, Layer, Transfer};

#[derive(Default)]
struct MemState {
    accounts: BTreeMap<[u8; 16], Account>,
    transfers: BTreeMap<[u8; 16], Transfer>,
    external_ids: alloc::collections::BTreeSet<[u8; 32]>,
    voided: alloc::collections::BTreeSet<[u8; 16]>,
    journals: BTreeMap<[u8; 16], Journal>,
    pending_statuses: BTreeMap<[u8; 16], PendingStatus>,
}
impl LedgerState for MemState {
    fn root(&self) -> [u8; 32] {
        [0u8; 32]
    }
    fn get_account(&self, id: &AccountId, _: &mut dyn Oracle) -> Option<Account> {
        self.accounts.get(&id.0).cloned()
    }
    fn put_account(&mut self, a: Account, _: &mut dyn Oracle) {
        self.accounts.insert(a.id.0, a);
    }
    fn get_transfer(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<Transfer> {
        self.transfers.get(&id.0).cloned()
    }
    fn put_transfer(&mut self, t: Transfer, _: &mut dyn Oracle) {
        self.transfers.insert(t.id.0, t);
    }
    fn external_id_seen(&self, eid: &ExternalId, _: &mut dyn Oracle) -> bool {
        self.external_ids.contains(&eid.0)
    }
    fn mark_external_id(&mut self, eid: &ExternalId, _: &mut dyn Oracle) {
        self.external_ids.insert(eid.0);
    }
    fn transfer_voided(&self, id: &TransferId, _: &mut dyn Oracle) -> bool {
        self.voided.contains(&id.0)
    }
    fn mark_transfer_voided(&mut self, id: &TransferId, _: &mut dyn Oracle) {
        self.voided.insert(id.0);
    }
    fn get_journal(&self, id: &JournalId, _: &mut dyn Oracle) -> Option<Journal> {
        self.journals.get(&id.0).cloned()
    }
    fn put_journal(&mut self, j: Journal, _: &mut dyn Oracle) {
        self.journals.insert(j.id.0, j);
    }
    fn pending_status(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<PendingStatus> {
        self.pending_statuses.get(&id.0).copied()
    }
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, _: &mut dyn Oracle) {
        self.pending_statuses.insert(id.0, status);
    }
}

#[derive(Default)]
struct TestOracle {
    openings: BTreeMap<[u8; 32], (u64, Blinding)>,
}
impl Oracle for TestOracle {
    fn reveal_amount(&mut self, c: &Amount) -> Reveal {
        let (value, blinding) = self.openings.get(&c.0).copied().expect("missing opening");
        Reveal { value, blinding }
    }
    fn merkle_path(&mut self, _: &[u8; 32]) -> MerklePath {
        MerklePath {
            leaf: [0u8; 32],
            siblings: alloc::vec![],
            directions: alloc::vec![],
        }
    }
    fn next_blinding(&mut self) -> Blinding {
        Blinding::ZERO
    }
}

fn rand_id_16() -> [u8; 16] {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b
}
fn rand_dalek_scalar() -> DalekScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    DalekScalar::from_bytes_mod_order_wide(&buf)
}
fn random_blinding() -> (DalekScalar, Blinding) {
    let s = rand_dalek_scalar();
    (s, Blinding(s.to_bytes()))
}
fn keypair() -> (SecretKey, AuthKey) {
    let kp = Keypair::generate();
    (kp.secret, kp.public)
}

/// Add an account to state and return (account, secret-key).
fn fresh_acct(
    state: &mut MemState,
    journal: JournalId,
    ledger: u32,
    normal: Direction,
) -> (Account, SecretKey) {
    let (sk, auth) = keypair();
    let a = Account::new(AccountId(rand_id_16()), journal, auth, ledger, 100, normal);
    let mut o = TestOracle::default();
    state.put_account(a.clone(), &mut o);
    (a, sk)
}

/// Record an opening for an Amount in the oracle.
fn record(oracle: &mut TestOracle, amount: Amount, value: u64, blinding: Blinding) {
    oracle.openings.insert(amount.0, (value, blinding));
}

#[test]
fn three_debits_three_credits_same_layer() {
    // Three debiting accounts, three crediting accounts, one journal,
    // one ledger, all on Layer::Settled. Sum of debits = sum of credits.
    // Blindings: pick 5 freely, derive the 6th to make zero-sum hold.
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());

    let (d1, sk1) = fresh_acct(&mut state, journal, 840, Direction::Debit);
    let (d2, sk2) = fresh_acct(&mut state, journal, 840, Direction::Debit);
    let (d3, sk3) = fresh_acct(&mut state, journal, 840, Direction::Debit);
    let (c1, _) = fresh_acct(&mut state, journal, 840, Direction::Credit);
    let (c2, _) = fresh_acct(&mut state, journal, 840, Direction::Credit);
    let (c3, _) = fresh_acct(&mut state, journal, 840, Direction::Credit);

    let mut oracle = TestOracle::default();

    // Values: debits 10 + 20 + 30 = 60. Credits 25 + 15 + 20 = 60.
    let dv = [10u64, 20, 30];
    let cv = [25u64, 15, 20];

    // Pick 5 random blindings; derive the 6th.
    let (b_d1_dalek, b_d1) = random_blinding();
    let (b_d2_dalek, b_d2) = random_blinding();
    let (b_d3_dalek, b_d3) = random_blinding();
    let (b_c1_dalek, b_c1) = random_blinding();
    let (b_c2_dalek, b_c2) = random_blinding();
    // sum_debit_blindings = sum_credit_blindings
    // b_c3 = b_d1 + b_d2 + b_d3 - b_c1 - b_c2
    let b_c3_dalek = b_d1_dalek + b_d2_dalek + b_d3_dalek - b_c1_dalek - b_c2_dalek;
    let b_c3 = Blinding(b_c3_dalek.to_bytes());

    let a_d1 = Amount::commit(dv[0], &b_d1);
    let a_d2 = Amount::commit(dv[1], &b_d2);
    let a_d3 = Amount::commit(dv[2], &b_d3);
    let a_c1 = Amount::commit(cv[0], &b_c1);
    let a_c2 = Amount::commit(cv[1], &b_c2);
    let a_c3 = Amount::commit(cv[2], &b_c3);

    record(&mut oracle, a_d1, dv[0], b_d1);
    record(&mut oracle, a_d2, dv[1], b_d2);
    record(&mut oracle, a_d3, dv[2], b_d3);
    record(&mut oracle, a_c1, cv[0], b_c1);
    record(&mut oracle, a_c2, cv[1], b_c2);
    record(&mut oracle, a_c3, cv[2], b_c3);

    let tid = TransferId(rand_id_16());
    let entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            d1.id,
            Layer::Settled,
            a_d1,
            840,
            100,
        ),
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            d2.id,
            Layer::Settled,
            a_d2,
            840,
            100,
        ),
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            d3.id,
            Layer::Settled,
            a_d3,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            c1.id,
            Layer::Settled,
            a_c1,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            c2.id,
            Layer::Settled,
            a_c2,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            c3.id,
            Layer::Settled,
            a_c3,
            840,
            100,
        ),
    ];
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO; 3], // three debited accounts
    );
    let msg = signing_message_for(&t);
    t.signatures = vec![
        sign(&sk1, &msg, &mut OsRng),
        sign(&sk2, &msg, &mut OsRng),
        sign(&sk3, &msg, &mut OsRng),
    ];

    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created, "{:?}", r);

    // Sanity: each debit account's settled.dr now holds the right
    // commitment.
    assert_eq!(
        state.accounts[&d1.id.0].balances[Layer::Settled as usize].dr,
        a_d1
    );
    assert_eq!(
        state.accounts[&d2.id.0].balances[Layer::Settled as usize].dr,
        a_d2
    );
}

#[test]
fn multi_currency_in_one_transfer() {
    // One transfer that touches two currencies (ledger 840 = USD,
    // ledger 978 = EUR). Each ledger group balances independently.
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());

    let (alice_usd, sk_alice_usd) = fresh_acct(&mut state, journal, 840, Direction::Debit);
    let (bob_usd, _) = fresh_acct(&mut state, journal, 840, Direction::Credit);
    let (alice_eur, sk_alice_eur) = fresh_acct(&mut state, journal, 978, Direction::Debit);
    let (bob_eur, _) = fresh_acct(&mut state, journal, 978, Direction::Credit);

    let mut oracle = TestOracle::default();

    // USD: 100 each side, same blinding (trivial zero-sum).
    let (_, b_usd) = random_blinding();
    let a_usd = Amount::commit(100, &b_usd);
    record(&mut oracle, a_usd, 100, b_usd);

    // EUR: 50 each side, different but coordinated blinding.
    let (_, b_eur) = random_blinding();
    let a_eur = Amount::commit(50, &b_eur);
    record(&mut oracle, a_eur, 50, b_eur);

    let tid = TransferId(rand_id_16());
    let entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice_usd.id,
            Layer::Settled,
            a_usd,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            bob_usd.id,
            Layer::Settled,
            a_usd,
            840,
            100,
        ),
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice_eur.id,
            Layer::Settled,
            a_eur,
            978,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            bob_eur.id,
            Layer::Settled,
            a_eur,
            978,
            100,
        ),
    ];
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO; 2],
    );
    let msg = signing_message_for(&t);
    t.signatures = vec![
        sign(&sk_alice_usd, &msg, &mut OsRng),
        sign(&sk_alice_eur, &msg, &mut OsRng),
    ];

    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created, "{:?}", r);

    // Each currency lands on its own pair.
    assert_eq!(
        state.accounts[&alice_usd.id.0].balances[Layer::Settled as usize].dr,
        a_usd
    );
    assert_eq!(
        state.accounts[&alice_eur.id.0].balances[Layer::Settled as usize].dr,
        a_eur
    );
}

#[test]
fn multi_layer_in_one_transfer() {
    // One transfer touches both Settled and Pending layers; each layer
    // group balances independently. A single account can be debited on
    // one layer and credited on another in the same transfer.
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());

    let (alice, sk_alice) = fresh_acct(&mut state, journal, 840, Direction::Debit);
    let (bob, _) = fresh_acct(&mut state, journal, 840, Direction::Credit);

    let mut oracle = TestOracle::default();

    let (_, b_settled) = random_blinding();
    let a_settled = Amount::commit(40, &b_settled);
    record(&mut oracle, a_settled, 40, b_settled);

    let (_, b_pending) = random_blinding();
    let a_pending = Amount::commit(60, &b_pending);
    record(&mut oracle, a_pending, 60, b_pending);

    let tid = TransferId(rand_id_16());
    let entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice.id,
            Layer::Settled,
            a_settled,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            bob.id,
            Layer::Settled,
            a_settled,
            840,
            100,
        ),
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice.id,
            Layer::Pending,
            a_pending,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            bob.id,
            Layer::Pending,
            a_pending,
            840,
            100,
        ),
    ];
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO; 1],
    );
    let msg = signing_message_for(&t);
    t.signatures = vec![sign(&sk_alice, &msg, &mut OsRng)];

    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    let alice_after = &state.accounts[&alice.id.0];
    assert_eq!(alice_after.balances[Layer::Settled as usize].dr, a_settled);
    assert_eq!(alice_after.balances[Layer::Pending as usize].dr, a_pending);
}

#[test]
fn unbalanced_when_one_currency_off() {
    // Two currencies in one transfer; USD balances, EUR doesn't.
    // The whole transfer must reject because the per-(ledger, layer)
    // check is independent: ANY group failing fails the transfer.
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());

    let (alice, sk_alice) = fresh_acct(&mut state, journal, 840, Direction::Debit);
    let (bob, _) = fresh_acct(&mut state, journal, 840, Direction::Credit);
    let (alice_eur, sk_alice_eur) = fresh_acct(&mut state, journal, 978, Direction::Debit);
    let (bob_eur, _) = fresh_acct(&mut state, journal, 978, Direction::Credit);

    let mut oracle = TestOracle::default();

    let (_, b_usd) = random_blinding();
    let a_usd = Amount::commit(100, &b_usd);
    record(&mut oracle, a_usd, 100, b_usd);

    // Different EUR amounts → unbalanced on EUR side.
    let (_, b_eur1) = random_blinding();
    let (_, b_eur2) = random_blinding();
    let a_eur_dr = Amount::commit(50, &b_eur1);
    let a_eur_cr = Amount::commit(51, &b_eur2);
    record(&mut oracle, a_eur_dr, 50, b_eur1);
    record(&mut oracle, a_eur_cr, 51, b_eur2);

    let tid = TransferId(rand_id_16());
    let entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice.id,
            Layer::Settled,
            a_usd,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            bob.id,
            Layer::Settled,
            a_usd,
            840,
            100,
        ),
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice_eur.id,
            Layer::Settled,
            a_eur_dr,
            978,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            bob_eur.id,
            Layer::Settled,
            a_eur_cr,
            978,
            100,
        ),
    ];
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO; 2],
    );
    let msg = signing_message_for(&t);
    t.signatures = vec![
        sign(&sk_alice, &msg, &mut OsRng),
        sign(&sk_alice_eur, &msg, &mut OsRng),
    ];

    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::UnbalancedTransfer);

    // No balance updates anywhere.
    assert_eq!(
        state.accounts[&alice.id.0].balances[Layer::Settled as usize].dr,
        cipher_clerk::crypto::Amount::ZERO
    );
}

#[test]
fn self_transfer_nets_to_zero() {
    // Same account on both sides: alice debits and credits herself the
    // same amount. The transfer is balanced (sum debit = sum credit on
    // alice for this ledger/layer), and after applying her debit and
    // credit balances both increase by the amount commitment.
    // Net (dr - cr or cr - dr depending on normal_balance) is zero.
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice, sk_alice) = fresh_acct(&mut state, journal, 840, Direction::Debit);

    let mut oracle = TestOracle::default();
    let (_, b) = random_blinding();
    let a = Amount::commit(77, &b);
    record(&mut oracle, a, 77, b);

    let tid = TransferId(rand_id_16());
    let entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice.id,
            Layer::Settled,
            a,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice.id,
            Layer::Settled,
            a,
            840,
            100,
        ),
    ];
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO; 1],
    );
    let msg = signing_message_for(&t);
    t.signatures = vec![sign(&sk_alice, &msg, &mut OsRng)];

    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    let alice_after = &state.accounts[&alice.id.0];
    // Both dr and cr now hold the same point.
    assert_eq!(
        alice_after.balances[Layer::Settled as usize].dr,
        alice_after.balances[Layer::Settled as usize].cr
    );
}
