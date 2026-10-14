//! The identity point verifies every Schnorr signature
//! (`s·G = R + e·0`), so no path may accept it as a key.

#![cfg(feature = "helpers")]

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;

use cipher_clerk::crypto::{SecretKey, verify_signature};
use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;

const IDENTITY: AuthKey = AuthKey([0u8; 32]);

/// `(R = s·G, s)`: valid under the identity key for every message.
fn forged_signature() -> Signature {
    let s = Scalar::from(7u64);
    Signature {
        r: (&s * RISTRETTO_BASEPOINT_TABLE).compress().to_bytes(),
        s: s.to_bytes(),
    }
}

#[test]
fn verify_signature_refuses_the_identity_key() {
    assert!(IDENTITY.is_identity());
    assert!(!verify_signature(
        &IDENTITY,
        b"any message",
        &forged_signature()
    ));
}

#[test]
fn account_creation_refuses_the_identity_key() {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let account = Account::asset(journal, IDENTITY, 840, 100);
    let r = cipher_clerk::apply_account_creations(
        &mut ledger,
        &[CreateAccount::signed(account.clone(), &registrar.secret)],
        &mut oracle,
        1_000,
    );
    assert_eq!(r[0].status, EventStatus::InvalidAuthKey);
    assert!(!ledger.accounts.contains_key(&account.id.0));
}

#[test]
fn an_existing_identity_keyed_account_cannot_be_debited() {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let bob_kp = Keypair::generate();
    // Stored directly, as a ledger written before the creation check
    // could hold it.
    let victim = Account::asset(journal, IDENTITY, 840, 100);
    ledger.put_account(victim.clone(), &mut oracle);
    let bob = Account::liability(journal, bob_kp.public, 840, 100);
    ledger.put_account(bob.clone(), &mut oracle);

    let amount = oracle.commit(100);
    let mut t = Transfer::builder(journal)
        .debit(&victim, Layer::Settled, amount)
        .credit(&bob, Layer::Settled, amount)
        .build_unsigned();
    t.signatures = vec![forged_signature()];
    let r = ledger.apply_batch_with_openings(&[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::InvalidSignature);
}

#[test]
fn zero_secret_keys_are_refused() {
    assert!(SecretKey::from_bytes([0u8; 32]).is_none());
    let mut one = [0u8; 32];
    one[0] = 1;
    assert!(SecretKey::from_bytes(one).is_some());
}

#[cfg(feature = "viewing-keys")]
#[test]
fn zero_spend_keys_are_refused() {
    use cipher_clerk::viewing_keys::SpendKey;
    assert!(SpendKey::from_bytes([0u8; 32]).is_none());
    let mut one = [0u8; 32];
    one[0] = 1;
    assert!(SpendKey::from_bytes(one).is_some());
}
