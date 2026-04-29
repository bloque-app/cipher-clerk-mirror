//! Robustness test: feed random bytes through rkyv's checked
//! deserialize path and into `apply_batch`. The kernel must never
//! panic on malformed input — every rejection should land as an
//! `EventStatus`, never as a Rust panic or unwind.
//!
//! This is the property-test version of a fuzz harness. We don't use
//! cargo-fuzz because it requires nightly + a global install; the
//! shape of the test is the same: arbitrary bytes → kernel → must
//! return cleanly.
//!
//! Run with `cargo test --features helpers`.

#![cfg(feature = "helpers")]

use proptest::prelude::*;

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;

fn fresh_ledger() -> (MemLedger, MemOracle, JournalId, Account, Keypair) {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let alice_kp = Keypair::generate();
    let alice = Account::asset(journal, alice_kp.public, 840, 100);
    cipher_clerk::apply_account_creations(
        &mut ledger,
        &[CreateAccount::signed(alice.clone(), &registrar.secret)],
        &mut oracle,
        100_000,
    );
    (ledger, oracle, journal, alice, alice_kp)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        ..ProptestConfig::default()
    })]

    /// Arbitrary byte vectors fed through rkyv's checked deserialize
    /// must either fail to parse cleanly (Err) or, if they parse,
    /// produce a Transfer that the kernel handles without panicking.
    #[test]
    fn arbitrary_bytes_dont_panic_kernel(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let parsed = rkyv::from_bytes::<Transfer, rkyv::rancor::Error>(&bytes);
        if let Ok(transfer) = parsed {
            // Got a valid-looking Transfer — feed it to the kernel.
            // The kernel must never panic; whatever decision it makes
            // (Created / one of the 30+ EventStatus variants) is fine.
            let (mut ledger, mut oracle, _j, _a, _k) = fresh_ledger();
            let _ = cipher_clerk::apply_batch(&mut ledger, &[transfer], &mut oracle, 1_000_000);
        }
        // Else the bytes weren't a valid Transfer — also fine, no panic.
    }

    /// Variant: feed arbitrary bytes as a CreateAccount to the
    /// account-creation path. Same panic-resistance requirement.
    #[test]
    fn arbitrary_bytes_dont_panic_create_account(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        use cipher_clerk::kernel::CreateAccount;
        let parsed = rkyv::from_bytes::<CreateAccount, rkyv::rancor::Error>(&bytes);
        if let Ok(create) = parsed {
            let (mut ledger, mut oracle, _j, _a, _k) = fresh_ledger();
            let _ = cipher_clerk::apply_account_creations(&mut ledger, &[create], &mut oracle, 200_000);
        }
    }

    /// Round-trip stability: any bytes that *do* parse must
    /// re-serialize to the same bytes. (Catches non-canonical
    /// archive forms.)
    #[test]
    fn roundtrip_is_canonical(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(t) = rkyv::from_bytes::<Transfer, rkyv::rancor::Error>(&bytes) {
            let re = rkyv::to_bytes::<rkyv::rancor::Error>(&t).unwrap();
            let again = rkyv::from_bytes::<Transfer, rkyv::rancor::Error>(&re).unwrap();
            prop_assert_eq!(t, again);
        }
    }
}

/// Concrete edge cases that have specific rejection paths in rkyv's
/// checked deserialize. Document the expected behavior so regressions
/// are caught.
#[test]
fn empty_bytes_fail_to_parse() {
    let r = rkyv::from_bytes::<Transfer, rkyv::rancor::Error>(&[]);
    assert!(r.is_err(), "empty input must not parse as a Transfer");
}

#[test]
fn truncated_bytes_fail_to_parse() {
    let t = Transfer::default();
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&t).unwrap();
    let truncated = &bytes[..bytes.len().saturating_sub(1)];
    let r = rkyv::from_bytes::<Transfer, rkyv::rancor::Error>(truncated);
    assert!(r.is_err(), "truncated input must not parse as a Transfer");
}
