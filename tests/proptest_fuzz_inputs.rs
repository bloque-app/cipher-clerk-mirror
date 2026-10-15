//! Bytes from an rkyv transport (feature `transport`): arbitrary input
//! through rkyv's checked deserialize must fail cleanly or reach the
//! kernel as a record, and the kernel answers every record with a
//! status, never a panic. The canonical `Codec` decoding has the same
//! properties in `tests/kernel/properties.rs`.

#![cfg(all(feature = "helpers", feature = "transport"))]

use proptest::prelude::*;

use cipher_clerk::helpers::MemLedger;
use cipher_clerk::prelude::*;

const REGISTRAR: Owner = [0xEE; 32];
const OWNER: Owner = [0xA1; 32];

fn fresh_ledger() -> MemLedger {
    let mut ledger = MemLedger::new();
    let journal = ledger.bootstrap_journal(JournalId::from_os_rng(), REGISTRAR, 1);
    let account = Account::open(
        AccountId::from_os_rng(),
        AccountKind::Asset,
        journal,
        Holder::Operator(OWNER),
        840u32,
        100u16,
    )
    .unwrap();
    cipher_clerk::apply_account_creations(
        &mut ledger,
        &[Authorized::new(account, Authority::of([REGISTRAR]))],
        100_000,
    );
    ledger
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        ..ProptestConfig::default()
    })]

    /// Whatever parses as a `Transfer` is handled without a panic.
    #[test]
    fn arbitrary_bytes_dont_panic_kernel(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(transfer) = rkyv::from_bytes::<Transfer<Value>, rkyv::rancor::Error>(&bytes) {
            let mut ledger = fresh_ledger();
            let event = Authorized::new(transfer, Authority::of([OWNER, REGISTRAR]).with_host());
            let _ = cipher_clerk::apply_batch(&mut ledger, &[event], 1_000_000);
        }
    }

    /// The same for an account creation.
    #[test]
    fn arbitrary_bytes_dont_panic_create_account(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(account) = rkyv::from_bytes::<Account<Value>, rkyv::rancor::Error>(&bytes) {
            let mut ledger = fresh_ledger();
            let event = Authorized::new(account, Authority::of([REGISTRAR]));
            let _ = cipher_clerk::apply_account_creations(&mut ledger, &[event], 200_000);
        }
    }

    /// Bytes that parse re-serialize to a record that parses the same.
    #[test]
    fn roundtrip_is_canonical(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(t) = rkyv::from_bytes::<Transfer<Value>, rkyv::rancor::Error>(&bytes) {
            let re = rkyv::to_bytes::<rkyv::rancor::Error>(&t).unwrap();
            let again = rkyv::from_bytes::<Transfer<Value>, rkyv::rancor::Error>(&re).unwrap();
            prop_assert_eq!(t, again);
        }
    }
}

#[test]
fn empty_bytes_fail_to_parse() {
    let r = rkyv::from_bytes::<Transfer<Value>, rkyv::rancor::Error>(&[]);
    assert!(r.is_err(), "empty input must not parse as a Transfer");
}

#[test]
fn truncated_bytes_fail_to_parse() {
    let t = Transfer::<Value>::default();
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&t).unwrap();
    let truncated = &bytes[..bytes.len().saturating_sub(1)];
    let r = rkyv::from_bytes::<Transfer<Value>, rkyv::rancor::Error>(truncated);
    assert!(r.is_err(), "truncated input must not parse as a Transfer");
}
