//! End-to-end seal/open: account → note pool → account, with kernel
//! transfers on a shielded-pool pseudo-account mirroring the pool's
//! unspent notes, each under the authority the rule asks for.

#![cfg(all(feature = "helpers", feature = "viewing-keys", feature = "notes"))]

use cipher_clerk::crypto::Blinding;
use cipher_clerk::helpers::MemLedger;
use cipher_clerk::notes::{Note, NotePool, NotePoolError, open, seal, seal_many};
use cipher_clerk::prelude::*;
use cipher_clerk::viewing_keys::SpendKey;
use rand_core::RngCore;

const REGISTRAR: Owner = [0xEE; 32];
const BANK: Owner = [0xB0; 32];

/// A clerk: Alice's and Bob's wallets, the bank's vault and the
/// shielded pool, an asset the bank holds. Alice holds `funds`.
struct Clerk {
    ledger: MemLedger,
    journal: JournalId,
    alice: Account<Value>,
    bob: Account<Value>,
    bob_kp: Keypair,
    pool_account: Account<Value>,
}

fn clerk(funds: u64) -> Clerk {
    let mut ledger = MemLedger::new();
    let journal = ledger.bootstrap_journal(JournalId::from_os_rng(), REGISTRAR, 1);
    let alice_kp = Keypair::generate(&mut rand_core::OsRng);
    let bob_kp = Keypair::generate(&mut rand_core::OsRng);
    let usd = Iso4217::USD;
    let open = |kind, holder| {
        Account::open(
            AccountId::from_os_rng(),
            kind,
            journal,
            holder,
            usd,
            BankCode::Checking,
        )
        .unwrap()
    };
    let alice = open(AccountKind::Liability, Holder::User(alice_kp.public.0));
    let bob = open(AccountKind::Liability, Holder::User(bob_kp.public.0));
    let vault = open(AccountKind::Asset, Holder::Operator(BANK));
    let pool_account = open(AccountKind::Asset, Holder::Operator(BANK));
    let accounts = [&alice, &bob, &vault, &pool_account]
        .map(|a| Authorized::new(a.clone(), Authority::of([REGISTRAR])));
    let r = cipher_clerk::apply_account_creations(&mut ledger, &accounts, 500_000);
    assert!(r.iter().all(|r| r.status == EventStatus::Created));
    let fund = Transfer::builder(TransferId::from_os_rng(), journal)
        .debit(&vault, Layer::Settled, Value(funds))
        .credit(&alice, Layer::Settled, Value(funds))
        .build();
    let r = cipher_clerk::apply_batch(
        &mut ledger,
        &[Authorized::new(fund, Authority::of([BANK]))],
        600_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    Clerk {
        ledger,
        journal,
        alice,
        bob,
        bob_kp,
        pool_account,
    }
}

impl Clerk {
    /// Alice seals; the pool, an asset, shrinks by the credit, so the
    /// bank agrees.
    fn seal(
        &mut self,
        pool: &mut NotePool,
        notes: Vec<Note>,
        ts: u64,
    ) -> Result<Vec<[u8; 32]>, NotePoolError> {
        let authority = Authority::of([self.alice.owner, BANK]);
        let stx = seal_many(
            &mut self.ledger,
            pool,
            self.journal,
            TransferId::from_os_rng(),
            &self.alice,
            &self.pool_account,
            authority,
            notes,
            ts,
        )?;
        Ok(stx.created.iter().map(|c| c.0).collect())
    }

    /// The bank pays a note out of the pool to Bob.
    fn open(
        &mut self,
        pool: &mut NotePool,
        note: &Note,
        authority: Authority,
        ts: u64,
    ) -> Result<(), NotePoolError> {
        let spend = SpendKey::from_bytes(self.bob_kp.secret.to_bytes()).unwrap();
        open(
            &mut self.ledger,
            pool,
            self.journal,
            TransferId::from_os_rng(),
            note,
            &spend,
            &self.pool_account,
            &self.bob,
            authority,
            ts,
        )
        .map(|_| ())
    }

    fn settled(&self, account: &Account<Value>) -> i128 {
        self.ledger.accounts[&account.id.0].net(Layer::Settled)
    }
}

fn random_rho() -> [u8; 32] {
    let mut buf = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut buf);
    buf
}

fn note(value: u64, owner: AuthKey) -> Note {
    Note {
        asset_tag: Iso4217::USD.as_ledger_id(),
        value,
        owner,
        blinding: Blinding::random(&mut rand_core::OsRng),
        rho: random_rho(),
    }
}

#[test]
fn seal_open_round_trip_with_double_spend_protection() {
    let mut c = clerk(200);
    let mut pool = NotePool::new();
    let n = note(50, c.bob_kp.public);

    let stx = seal(
        &mut c.ledger,
        &mut pool,
        c.journal,
        TransferId::from_os_rng(),
        &c.alice,
        &c.pool_account,
        Authority::of([c.alice.owner, BANK]),
        n.clone(),
        700_000,
    )
    .expect("seal succeeds");
    assert_eq!(stx.created.len(), 1);
    assert!(pool.contains_commitment(&n.commitment().unwrap()));

    c.open(&mut pool, &n, Authority::of([BANK]), 800_000)
        .expect("open succeeds");
    let spend = SpendKey::from_bytes(c.bob_kp.secret.to_bytes()).unwrap();
    assert!(pool.is_spent(&n.nullifier(&spend).unwrap()));
    assert_eq!(
        c.open(&mut pool, &n, Authority::of([BANK]), 900_000),
        Err(NotePoolError::DoubleSpend)
    );

    // Alice −50, Bob +50, and the pool back at 0.
    assert_eq!(c.settled(&c.alice), 150);
    assert_eq!(c.settled(&c.bob), 50);
    assert_eq!(c.settled(&c.pool_account), 0);
}

#[test]
fn a_refused_transfer_leaves_the_pool_and_the_note_as_they_were() {
    let mut c = clerk(200);
    let mut pool = NotePool::new();
    let n = note(50, c.bob_kp.public);

    // Without the bank, the credit to its pool is refused.
    let refused = seal(
        &mut c.ledger,
        &mut pool,
        c.journal,
        TransferId::from_os_rng(),
        &c.alice,
        &c.pool_account,
        Authority::of([c.alice.owner]),
        n.clone(),
        700_000,
    );
    assert_eq!(
        refused.unwrap_err(),
        NotePoolError::Refused(EventStatus::Unauthorized)
    );
    assert_eq!(pool.version_count(), 0);

    c.seal(&mut pool, vec![n.clone()], 750_000).unwrap();
    // Bob cannot pay himself out of the bank's pool, and the refusal
    // spends no nullifier.
    assert_eq!(
        c.open(&mut pool, &n, Authority::of([c.bob.owner]), 800_000),
        Err(NotePoolError::Refused(EventStatus::Unauthorized))
    );
    assert!(pool.nullifiers.is_empty());
    c.open(&mut pool, &n, Authority::of([BANK]), 850_000)
        .expect("the note is still spendable");
}

#[test]
fn open_rejects_note_not_in_pool() {
    let mut c = clerk(0);
    let mut pool = NotePool::new();
    let n = note(10, c.bob_kp.public);
    assert_eq!(
        c.open(&mut pool, &n, Authority::of([BANK]), 700_000),
        Err(NotePoolError::NoteNotInTree)
    );
}

#[test]
fn seal_many_mints_three_notes_from_one_debit() {
    let mut c = clerk(300);
    let mut pool = NotePool::new();
    let notes: Vec<Note> = [40, 60, 100]
        .map(|v| note(v, Keypair::generate(&mut rand_core::OsRng).public))
        .into();

    let created = c
        .seal(&mut pool, notes.clone(), 700_000)
        .expect("seal_many succeeds");

    // Three commitments, in input order.
    let expected: Vec<[u8; 32]> = notes.iter().map(|n| n.commitment().unwrap().0).collect();
    assert_eq!(created, expected);
    // Each historical anchor is kept.
    assert_eq!(pool.version_count(), 3);
    assert!((0..3).all(|v| pool.anchor_at(v).is_some()));
    // Alice's wallet shrank by exactly the notes' total.
    assert_eq!(c.settled(&c.alice), 100);
    assert_eq!(c.settled(&c.pool_account), -200);
}

#[test]
fn seal_many_rejects_empty_input() {
    let mut c = clerk(0);
    let mut pool = NotePool::new();
    assert_eq!(
        c.seal(&mut pool, vec![], 700_000).unwrap_err(),
        NotePoolError::UnbalancedShieldedTransfer
    );
}

#[test]
fn seal_many_refuses_a_note_already_sealed_before_debiting() {
    let mut c = clerk(0);
    let mut pool = NotePool::new();
    let n = note(10, Keypair::generate(&mut rand_core::OsRng).public);

    assert_eq!(
        c.seal(&mut pool, vec![n.clone(), n.clone()], 700_000)
            .unwrap_err(),
        NotePoolError::DuplicateCommitment
    );
    c.seal(&mut pool, vec![n.clone()], 800_000)
        .expect("first copy seals");
    assert_eq!(
        c.seal(&mut pool, vec![n], 900_000).unwrap_err(),
        NotePoolError::DuplicateCommitment
    );
    // Only the one accepted seal debited Alice.
    assert_eq!(pool.commitments.len(), 1);
    let debits = c
        .ledger
        .transfers
        .values()
        .filter(|t| t.entries.iter().any(|e| e.account_id == c.alice.id))
        .count();
    // The funding transfer and the one seal.
    assert_eq!(debits, 2);
}

#[test]
fn seal_many_rejects_mixed_assets() {
    let mut c = clerk(0);
    let mut pool = NotePool::new();
    let owner = Keypair::generate(&mut rand_core::OsRng).public;
    let n_usd = note(10, owner);
    let n_eur = Note {
        asset_tag: Iso4217::EUR.as_ledger_id(),
        ..note(10, owner)
    };
    assert_eq!(
        c.seal(&mut pool, vec![n_usd, n_eur], 700_000).unwrap_err(),
        NotePoolError::UnbalancedShieldedTransfer
    );
}

#[test]
fn seal_many_one_note_matches_seal() {
    let mut c = clerk(100);
    let mut pool = NotePool::new();
    let n = note(25, Keypair::generate(&mut rand_core::OsRng).public);
    let created = c.seal(&mut pool, vec![n.clone()], 700_000).unwrap();
    assert_eq!(created, [n.commitment().unwrap().0]);
    assert_eq!(pool.version_count(), 1);
}
