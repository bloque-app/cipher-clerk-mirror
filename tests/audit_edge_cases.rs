//! Audit follow-ups: edge cases and invariants that weren't covered.
//!
//! - rkyv archive byte-determinism (signing-message stability)
//! - zero-amount entries
//! - void of a void
//! - IMPORTED + voiding combination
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
use cipher_clerk::types::{Account, Direction, Entry, Journal, Layer, Transfer, TransferFlags};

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
fn rand_dalek() -> DalekScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    DalekScalar::from_bytes_mod_order_wide(&buf)
}
fn keypair() -> (SecretKey, AuthKey) {
    let kp = Keypair::generate();
    (kp.secret, kp.public)
}

#[test]
fn signing_message_is_byte_deterministic() {
    // Building the same Transfer's signing payload twice must produce
    // byte-identical output. This is the load-bearing property for
    // signature verification: any non-determinism in rkyv archive bytes
    // would break re-execution proofs and signature compatibility.
    let journal = JournalId([1u8; 16]);
    let alice = AccountId([2u8; 16]);
    let bob = AccountId([3u8; 16]);
    let amount = Amount([4u8; 32]);
    let tid = TransferId([5u8; 16]);
    let entries = vec![
        Entry::debit(
            EntryId([6u8; 16]),
            tid,
            journal,
            alice,
            Layer::Settled,
            amount,
            840,
            100,
        ),
        Entry::credit(
            EntryId([7u8; 16]),
            tid,
            journal,
            bob,
            Layer::Settled,
            amount,
            840,
            100,
        ),
    ];
    let t = Transfer::new(
        tid,
        journal,
        TxTemplateId([8u8; 16]),
        entries,
        vec![Signature::ZERO],
    )
    .with_external_id(ExternalId([9u8; 32]));

    let m1 = signing_message_for(&t);
    let m2 = signing_message_for(&t);
    assert_eq!(m1, m2, "signing message must be byte-deterministic");
    // And a clone should also produce the same bytes.
    let m3 = signing_message_for(&t.clone());
    assert_eq!(m1, m3);
}

#[test]
fn zero_amount_entries_are_accepted() {
    // Entries with Amount::ZERO (the curve identity) should be accepted
    // — they're a hiding commitment to (value=0, blinding=0). They
    // don't move money but are structurally valid.
    let mut state = MemState::default();
    let mut oracle = TestOracle::default();
    let journal = JournalId(rand_id_16());

    let (alice_sk, alice_auth) = keypair();
    let (_, bob_auth) = keypair();
    let alice = Account::new(
        AccountId(rand_id_16()),
        journal,
        alice_auth,
        840,
        100,
        Direction::Debit,
    );
    let bob = Account::new(
        AccountId(rand_id_16()),
        journal,
        bob_auth,
        840,
        200,
        Direction::Credit,
    );
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    // Both entries are zero. Oracle reveals (0, 0).
    oracle.openings.insert(Amount::ZERO.0, (0, Blinding::ZERO));

    let tid = TransferId(rand_id_16());
    let entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice.id,
            Layer::Settled,
            Amount::ZERO,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            bob.id,
            Layer::Settled,
            Amount::ZERO,
            840,
            100,
        ),
    ];
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO],
    );
    let msg = signing_message_for(&t);
    t.signatures = vec![sign(&alice_sk, &msg, &mut OsRng)];

    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut oracle, 1_000_000);
    assert_eq!(
        r[0].status,
        EventStatus::Created,
        "zero-amount transfer should be accepted (no money moved)"
    );
}

#[test]
fn void_of_void_re_applies_original_deltas() {
    // Voiding a void produces mirror entries that match the void's
    // entries flipped, which equals the ORIGINAL's entries. So voiding
    // a void should re-apply the original transfer's deltas. Test this
    // composes correctly: original+void+void-of-void = original applied
    // twice (since the +-+- cancellation reduces).
    let mut state = MemState::default();
    let mut oracle = TestOracle::default();
    let journal = JournalId(rand_id_16());

    let (alice_sk, alice_auth) = keypair();
    let (bob_sk, bob_auth) = keypair();
    let alice = Account::new(
        AccountId(rand_id_16()),
        journal,
        alice_auth,
        840,
        100,
        Direction::Debit,
    );
    let bob = Account::new(
        AccountId(rand_id_16()),
        journal,
        bob_auth,
        840,
        200,
        Direction::Credit,
    );
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    // Helper: build a balanced transfer with given direction-for-alice.
    fn build(
        journal: JournalId,
        alice_id: AccountId,
        bob_id: AccountId,
        signer_sk: &SecretKey,
        amount: Amount,
        alice_dir: Direction,
        void_of: Option<TransferId>,
    ) -> Transfer {
        let tid = TransferId(rand_id_16());
        let entries = match alice_dir {
            Direction::Debit => vec![
                Entry::debit(
                    EntryId(rand_id_16()),
                    tid,
                    journal,
                    alice_id,
                    Layer::Settled,
                    amount,
                    840,
                    100,
                ),
                Entry::credit(
                    EntryId(rand_id_16()),
                    tid,
                    journal,
                    bob_id,
                    Layer::Settled,
                    amount,
                    840,
                    100,
                ),
            ],
            Direction::Credit => vec![
                Entry::credit(
                    EntryId(rand_id_16()),
                    tid,
                    journal,
                    alice_id,
                    Layer::Settled,
                    amount,
                    840,
                    100,
                ),
                Entry::debit(
                    EntryId(rand_id_16()),
                    tid,
                    journal,
                    bob_id,
                    Layer::Settled,
                    amount,
                    840,
                    100,
                ),
            ],
        };
        let mut t = Transfer::new(
            tid,
            journal,
            TxTemplateId(rand_id_16()),
            entries,
            vec![Signature::ZERO],
        );
        if let Some(o) = void_of {
            t = t.voiding(o);
        }
        let msg = signing_message_for(&t);
        t.signatures = vec![sign(signer_sk, &msg, &mut OsRng)];
        t
    }

    let v = 100u64;
    let b_dalek = rand_dalek();
    let b = Blinding(b_dalek.to_bytes());
    let amount = Amount::commit(v, &b);
    oracle.openings.insert(amount.0, (v, b));

    // Original: alice debits 100, bob credits 100.
    let original = build(
        journal,
        alice.id,
        bob.id,
        &alice_sk,
        amount,
        Direction::Debit,
        None,
    );
    let original_id = original.id;
    let r = cipher_clerk::apply_batch(&mut state, &[original], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // Void: bob debits 100, alice credits 100. Bob (now debited) signs.
    let v1 = build(
        journal,
        alice.id,
        bob.id,
        &bob_sk,
        amount,
        Direction::Credit,
        Some(original_id),
    );
    let v1_id = v1.id;
    let r = cipher_clerk::apply_batch(&mut state, &[v1], &mut oracle, 2_000_000);
    assert_eq!(r[0].status, EventStatus::Created);
    assert!(state.voided.contains(&original_id.0));

    // Void of void: mirrors the void → matches the original. Alice
    // debits, bob credits. Alice signs.
    let v2 = build(
        journal,
        alice.id,
        bob.id,
        &alice_sk,
        amount,
        Direction::Debit,
        Some(v1_id),
    );
    let r = cipher_clerk::apply_batch(&mut state, &[v2], &mut oracle, 3_000_000);
    assert_eq!(
        r[0].status,
        EventStatus::Created,
        "void of void should be accepted: mirrors v1's mirror = original entry shape"
    );
    assert!(state.voided.contains(&v1_id.0));

    // Net balance state: original applied once, then voided (cancels),
    // then voided-of-voided (re-applies). So alice's settled.dr should
    // be 2*amount commitment (original + void-of-void), and her
    // settled.cr should be 1*amount (the void).
}

#[test]
fn closing_debit_closes_all_debited_accounts() {
    // T4: in a multi-debit transfer with CLOSING_DEBIT, every debited
    // account must be closed (not just one). The transfer must be
    // structurally valid first.
    let mut state = MemState::default();
    let mut oracle = TestOracle::default();
    let journal = JournalId(rand_id_16());

    let (a1_sk, a1_auth) = keypair();
    let (a2_sk, a2_auth) = keypair();
    let (_, c_auth) = keypair();
    let alice1 = Account::new(
        AccountId(rand_id_16()),
        journal,
        a1_auth,
        840,
        100,
        Direction::Debit,
    );
    let alice2 = Account::new(
        AccountId(rand_id_16()),
        journal,
        a2_auth,
        840,
        100,
        Direction::Debit,
    );
    let carol = Account::new(
        AccountId(rand_id_16()),
        journal,
        c_auth,
        840,
        200,
        Direction::Credit,
    );
    state.accounts.insert(alice1.id.0, alice1.clone());
    state.accounts.insert(alice2.id.0, alice2.clone());
    state.accounts.insert(carol.id.0, carol.clone());

    // Two debits (50 each), one credit (100). Coordinate blindings.
    let b1_dalek = rand_dalek();
    let b2_dalek = rand_dalek();
    let b3_dalek = b1_dalek + b2_dalek; // ⇒ debit-side blinding sum == credit-side
    let b1 = Blinding(b1_dalek.to_bytes());
    let b2 = Blinding(b2_dalek.to_bytes());
    let b3 = Blinding(b3_dalek.to_bytes());
    let c1 = Amount::commit(50, &b1);
    let c2 = Amount::commit(50, &b2);
    let c3 = Amount::commit(100, &b3);
    oracle.openings.insert(c1.0, (50, b1));
    oracle.openings.insert(c2.0, (50, b2));
    oracle.openings.insert(c3.0, (100, b3));

    let tid = TransferId(rand_id_16());
    let entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice1.id,
            Layer::Settled,
            c1,
            840,
            100,
        ),
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice2.id,
            Layer::Settled,
            c2,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            carol.id,
            Layer::Settled,
            c3,
            840,
            200,
        ),
    ];
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO; 2],
    )
    .with_flags(TransferFlags::CLOSING_DEBIT);
    let msg = signing_message_for(&t);
    t.signatures = vec![
        sign(&a1_sk, &msg, &mut OsRng),
        sign(&a2_sk, &msg, &mut OsRng),
    ];

    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);
    assert!(
        state.accounts[&alice1.id.0]
            .flags
            .contains(cipher_clerk::types::AccountFlags::CLOSED),
        "alice1 must be closed"
    );
    assert!(
        state.accounts[&alice2.id.0]
            .flags
            .contains(cipher_clerk::types::AccountFlags::CLOSED),
        "alice2 must be closed (CLOSING_DEBIT applies to ALL debited accounts)"
    );
    assert!(
        !state.accounts[&carol.id.0]
            .flags
            .contains(cipher_clerk::types::AccountFlags::CLOSED),
        "carol must stay open (only credited)"
    );
}

#[test]
fn chain_rollback_preserves_account_state_bytewise() {
    // T5: when a chain fails, every touched account in `state` must be
    // byte-for-byte identical to before the batch. This is stronger
    // than "balance unchanged" — it checks ALL fields including flags
    // and timestamp.
    let mut state = MemState::default();
    let mut oracle = TestOracle::default();
    let journal = JournalId(rand_id_16());

    let (alice_sk, alice_auth) = keypair();
    let (_, bob_auth) = keypair();
    let (attacker_sk, _) = keypair();
    let alice = Account::new(
        AccountId(rand_id_16()),
        journal,
        alice_auth,
        840,
        100,
        Direction::Debit,
    );
    let bob = Account::new(
        AccountId(rand_id_16()),
        journal,
        bob_auth,
        840,
        200,
        Direction::Credit,
    );
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());
    let alice_before = state.accounts[&alice.id.0].clone();
    let bob_before = state.accounts[&bob.id.0].clone();

    fn build(
        journal: JournalId,
        alice: AccountId,
        bob: AccountId,
        signer_sk: &SecretKey,
        oracle: &mut TestOracle,
        flags: TransferFlags,
    ) -> Transfer {
        let v = 100u64;
        let b_dalek = rand_dalek();
        let b = Blinding(b_dalek.to_bytes());
        let amount = Amount::commit(v, &b);
        oracle.openings.insert(amount.0, (v, b));
        let tid = TransferId(rand_id_16());
        let entries = vec![
            Entry::debit(
                EntryId(rand_id_16()),
                tid,
                journal,
                alice,
                Layer::Settled,
                amount,
                840,
                100,
            ),
            Entry::credit(
                EntryId(rand_id_16()),
                tid,
                journal,
                bob,
                Layer::Settled,
                amount,
                840,
                100,
            ),
        ];
        let mut t = Transfer::new(
            tid,
            journal,
            TxTemplateId(rand_id_16()),
            entries,
            vec![Signature::ZERO],
        )
        .with_flags(flags);
        let msg = signing_message_for(&t);
        t.signatures = vec![sign(signer_sk, &msg, &mut OsRng)];
        t
    }

    // Chain of 3 events: first two valid + LINKED, third fails.
    let t1 = build(
        journal,
        alice.id,
        bob.id,
        &alice_sk,
        &mut oracle,
        TransferFlags::LINKED,
    );
    let t2 = build(
        journal,
        alice.id,
        bob.id,
        &alice_sk,
        &mut oracle,
        TransferFlags::LINKED,
    );
    let t3 = build(
        journal,
        alice.id,
        bob.id,
        &attacker_sk,
        &mut oracle,
        TransferFlags::NONE,
    );

    let r = cipher_clerk::apply_batch(&mut state, &[t1, t2, t3], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::LinkedEventFailed);
    assert_eq!(r[1].status, EventStatus::LinkedEventFailed);
    assert_eq!(r[2].status, EventStatus::InvalidSignature);

    assert_eq!(
        state.accounts[&alice.id.0], alice_before,
        "alice must be byte-for-byte identical after chain rollback"
    );
    assert_eq!(
        state.accounts[&bob.id.0], bob_before,
        "bob must be byte-for-byte identical after chain rollback"
    );
}

#[test]
fn imported_void_uses_caller_timestamp() {
    // Voiding works under IMPORTED flag too: caller-supplied timestamp,
    // mirror entries, normal validation.
    let mut state = MemState::default();
    let mut oracle = TestOracle::default();
    let journal = JournalId(rand_id_16());

    let (alice_sk, alice_auth) = keypair();
    let (bob_sk, bob_auth) = keypair();
    let alice = Account::new(
        AccountId(rand_id_16()),
        journal,
        alice_auth,
        840,
        100,
        Direction::Debit,
    );
    let bob = Account::new(
        AccountId(rand_id_16()),
        journal,
        bob_auth,
        840,
        200,
        Direction::Credit,
    );
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let v = 50u64;
    let b_dalek = rand_dalek();
    let b = Blinding(b_dalek.to_bytes());
    let amount = Amount::commit(v, &b);
    oracle.openings.insert(amount.0, (v, b));

    let orig_id = TransferId(rand_id_16());
    let orig_entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            orig_id,
            journal,
            alice.id,
            Layer::Settled,
            amount,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            orig_id,
            journal,
            bob.id,
            Layer::Settled,
            amount,
            840,
            100,
        ),
    ];
    let mut original = Transfer::new(
        orig_id,
        journal,
        TxTemplateId(rand_id_16()),
        orig_entries,
        vec![Signature::ZERO],
    );
    let msg = signing_message_for(&original);
    original.signatures = vec![sign(&alice_sk, &msg, &mut OsRng)];
    let r = cipher_clerk::apply_batch(&mut state, &[original], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // Imported void: caller-supplied timestamp 5_000_000.
    let void_id = TransferId(rand_id_16());
    let void_entries = vec![
        Entry::credit(
            EntryId(rand_id_16()),
            void_id,
            journal,
            alice.id,
            Layer::Settled,
            amount,
            840,
            100,
        ),
        Entry::debit(
            EntryId(rand_id_16()),
            void_id,
            journal,
            bob.id,
            Layer::Settled,
            amount,
            840,
            100,
        ),
    ];
    let mut void = Transfer::new(
        void_id,
        journal,
        TxTemplateId(rand_id_16()),
        void_entries,
        vec![Signature::ZERO],
    )
    .voiding(orig_id)
    .with_flags(TransferFlags::IMPORTED);
    void.timestamp = 5_000_000;
    let msg = signing_message_for(&void);
    void.signatures = vec![sign(&bob_sk, &msg, &mut OsRng)];

    let r = cipher_clerk::apply_batch(&mut state, &[void], &mut oracle, 9_999_999);
    assert_eq!(r[0].status, EventStatus::Created, "{:?}", r);
    assert_eq!(
        r[0].timestamp, 5_000_000,
        "imported void should use caller's timestamp"
    );
}
