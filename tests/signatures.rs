//! The `signatures` edge helper: Schnorr-signed events become kernel
//! authorities for a standalone host. The kernel never sees a
//! signature.

#![cfg(all(feature = "signatures", feature = "helpers"))]

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;

use cipher_clerk::codec;
use cipher_clerk::conventions::{AccountKind, Holder};
use cipher_clerk::crypto::{AuthKey, Keypair, Signature};
use cipher_clerk::helpers::MemLedger;
use cipher_clerk::ids::{AccountId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::kernel::{
    Account, Authority, Direction, Entry, EventStatus, Layer, Transfer, Value,
    apply_account_creations, apply_batch,
};
use cipher_clerk::signatures::{ACCOUNT_DOMAIN, Signable, SignatureError, Signed, TRANSFER_DOMAIN};

/// A journal whose registrar is a key, an asset account owned by the
/// bank's key and a wallet owned by Alice's.
struct Standalone {
    ledger: MemLedger,
    registrar: Keypair,
    bank: Keypair,
    cash: Account<Value>,
    wallet: Account<Value>,
}

fn standalone() -> Standalone {
    let mut ledger = MemLedger::new();
    let registrar = Keypair::generate(&mut rand_core::OsRng);
    let journal = ledger.bootstrap_journal(JournalId::from_os_rng(), registrar.public, 1);
    let bank = Keypair::generate(&mut rand_core::OsRng);
    let alice = Keypair::generate(&mut rand_core::OsRng);
    let cash = open(AccountKind::Asset, journal, Holder::Operator(bank.public.0));
    let wallet = open(
        AccountKind::Liability,
        journal,
        Holder::User(alice.public.0),
    );
    let creations: Vec<_> = [cash.clone(), wallet.clone()]
        .into_iter()
        .map(|a| {
            Signed::sign_with(a, &[&registrar.secret], &mut rand_core::OsRng)
                .authorize()
                .unwrap()
        })
        .collect();
    let results = apply_account_creations(&mut ledger, &creations, 10);
    assert!(results.iter().all(|r| r.status == EventStatus::Created));
    Standalone {
        ledger,
        registrar,
        bank,
        cash,
        wallet,
    }
}

fn open(kind: AccountKind, journal: JournalId, holder: Holder) -> Account<Value> {
    Account::open(
        AccountId::from_os_rng(),
        kind,
        journal,
        holder,
        840u32,
        1u16,
    )
    .unwrap()
}

fn issue(s: &Standalone, amount: u64) -> Transfer<Value> {
    Transfer::builder(TransferId::from_os_rng(), s.cash.journal_id)
        .debit(&s.cash, Layer::Settled, Value(amount))
        .credit(&s.wallet, Layer::Settled, Value(amount))
        .build()
}

#[test]
fn a_transfer_signed_by_its_owners_is_applied() {
    let mut s = standalone();
    let event = Signed::sign_with(issue(&s, 100), &[&s.bank.secret], &mut rand_core::OsRng)
        .authorize()
        .unwrap();

    let results = apply_batch(&mut s.ledger, &[event], 1_000);

    assert_eq!(results[0].status, EventStatus::Created);
    assert_eq!(s.ledger.accounts[&s.wallet.id.0].net(Layer::Settled), 100);
}

#[test]
fn signatures_by_other_keys_or_none_authorize_nothing() {
    let mut s = standalone();
    let attacker = Keypair::generate(&mut rand_core::OsRng);
    let by_attacker = Signed::sign_with(issue(&s, 50), &[&attacker.secret], &mut rand_core::OsRng);
    let unsigned = Signed {
        event: issue(&s, 50),
        signatures: vec![],
    };

    // Each verifies, as the attacker's own or no signature at all; the
    // kernel then finds the bank's authority missing.
    let events = [by_attacker, unsigned].map(|signed| signed.authorize().unwrap());
    let results = apply_batch(&mut s.ledger, &events, 1_000);

    assert!(
        results
            .iter()
            .all(|r| r.status == EventStatus::Unauthorized)
    );
}

#[test]
fn a_signature_covers_every_field_including_user_data() {
    let s = standalone();
    let mut signed = Signed::sign_with(
        issue(&s, 100).with_user_data([0xAA; 32]),
        &[&s.bank.secret],
        &mut rand_core::OsRng,
    );
    signed.event.user_data = [0xBB; 32];

    assert_eq!(
        signed.authority(),
        Err(SignatureError::InvalidSignature {
            signer: s.bank.public
        })
    );
}

#[test]
fn one_bad_signature_refuses_the_whole_event() {
    let s = standalone();
    let alice = Keypair::generate(&mut rand_core::OsRng);
    let mut signed = Signed::sign_with(
        issue(&s, 100),
        &[&s.bank.secret, &alice.secret],
        &mut rand_core::OsRng,
    );
    signed.signatures[1].1 = Signature::ZERO;

    assert_eq!(
        signed.authority(),
        Err(SignatureError::InvalidSignature {
            signer: alice.public
        })
    );
}

/// `(R = s·G, s)` verifies under the identity key for every message.
fn forged() -> Signature {
    let s = Scalar::from(7u64);
    Signature {
        r: (&s * RISTRETTO_BASEPOINT_TABLE).compress().to_bytes(),
        s: s.to_bytes(),
    }
}

#[test]
fn the_identity_key_signs_nothing() {
    let mut s = standalone();
    // An account whose owner bytes are the identity's, stored directly
    // as a ledger written before creation refused them could hold it.
    let orphan = Account::new(
        AccountId([9; 16]),
        s.cash.journal_id,
        [0; 32],
        840u32,
        1u16,
        Direction::Debit,
    );
    s.ledger.accounts.insert(orphan.id.0, orphan.clone());
    let drain = Transfer::builder(TransferId::from_os_rng(), orphan.journal_id)
        .debit(&orphan, Layer::Settled, Value(100))
        .credit(&s.wallet, Layer::Settled, Value(100))
        .build();
    let signed = Signed {
        event: drain,
        signatures: vec![(AuthKey([0; 32]), forged())],
    };

    assert_eq!(signed.authority(), Err(SignatureError::IdentityKey));
}

#[test]
fn account_creation_follows_the_registrars_signature() {
    let mut s = standalone();
    let attacker = Keypair::generate(&mut rand_core::OsRng);
    let journal = s.cash.journal_id;
    let fresh = || {
        let holder = Holder::User(Keypair::generate(&mut rand_core::OsRng).public.0);
        open(AccountKind::Liability, journal, holder)
    };
    let events = [
        Signed::sign_with(fresh(), &[&attacker.secret], &mut rand_core::OsRng),
        Signed::sign_with(fresh(), &[&s.registrar.secret], &mut rand_core::OsRng),
    ]
    .map(|signed| signed.authorize().unwrap());

    let results = apply_account_creations(&mut s.ledger, &events, 20);

    let statuses: Vec<_> = results.iter().map(|r| r.status).collect();
    assert_eq!(statuses, [EventStatus::Unauthorized, EventStatus::Created]);
}

fn sample_transfer() -> Transfer<Value> {
    Transfer::new(
        TransferId([5; 16]),
        JournalId([2; 16]),
        TxTemplateId([6; 16]),
        vec![Entry::debit(
            AccountId([1; 16]),
            Layer::Settled,
            Value(7),
            840,
            100,
        )],
    )
    .with_external_id(ExternalId([8; 32]))
}

#[test]
fn a_stored_transfer_verifies_with_its_timestamp_zeroed() {
    let mut s = standalone();
    let signed = Signed::sign_with(issue(&s, 100), &[&s.bank.secret], &mut rand_core::OsRng);
    let id = signed.event.id;
    let event = signed.clone().authorize().unwrap();
    assert_eq!(
        apply_batch(&mut s.ledger, &[event], 1_000)[0].status,
        EventStatus::Created
    );

    // The kernel stamped the stored row, which the signature did not
    // cover; zeroing the stamp recovers the signed payload.
    let stored = s.ledger.transfers[&id.0].clone();
    assert_eq!(stored.timestamp, 1_000);
    let as_stored = Signed {
        event: stored.clone(),
        signatures: signed.signatures.clone(),
    };
    assert!(as_stored.authority().is_err());
    let recomputed = Signed {
        event: Transfer {
            timestamp: 0,
            ..stored
        },
        signatures: signed.signatures,
    };
    assert_eq!(recomputed.authority(), Ok(Authority::of([s.bank.public.0])));
}

#[test]
fn the_signing_payloads_are_a_domain_tag_and_the_canonical_encoding() {
    let t = sample_transfer();
    let payload = t.signing_payload();
    assert_eq!(payload, t.clone().signing_payload());
    assert_eq!(payload, [TRANSFER_DOMAIN, &codec::to_bytes(&t)].concat());
    // tag, version, three ids, the external id, the correlation id, two
    // absent ids, timeout, flags, timestamp, one entry, user data.
    let entry = 16 + 1 + 1 + 8 + 4 + 2;
    let expected =
        TRANSFER_DOMAIN.len() + 1 + 16 * 3 + 33 + 16 + 1 + 1 + 8 + 2 + 8 + 4 + entry + 32;
    assert_eq!(payload.len(), expected);

    let account = Account::<Value>::new(
        AccountId([1; 16]),
        JournalId([2; 16]),
        [3; 32],
        840u32,
        100u16,
        Direction::Debit,
    );
    let payload = account.signing_payload();
    assert_eq!(
        payload,
        [ACCOUNT_DOMAIN, &codec::to_bytes(&account)].concat()
    );
    // tag, version, two ids, owner, ledger, code, flags, normal side,
    // two balance pairs, timestamp, user data.
    let expected = ACCOUNT_DOMAIN.len() + 1 + 16 * 2 + 32 + 4 + 2 + 2 + 1 + 2 * 16 + 8 + 32;
    assert_eq!(payload.len(), expected);
}
