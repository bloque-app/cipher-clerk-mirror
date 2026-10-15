//! The records archive and round-trip through rkyv, the transport
//! encoding, as well as their canonical `Codec` rows.

use cipher_clerk::codec;
use cipher_clerk::ids::{AccountId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::kernel::Value;
use cipher_clerk::types::{Account, AccountFlags, Direction, Entry, Layer, Transfer};

fn sample_account() -> Account<Value> {
    Account::new(
        AccountId([1u8; 16]),
        JournalId([2u8; 16]),
        [3u8; 32],
        840u32,
        100u16,
        Direction::Debit,
    )
    .with_flags(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE)
}

fn sample_entry() -> Entry<Value> {
    Entry::debit(AccountId([1u8; 16]), Layer::Settled, Value(7), 840, 100)
}

fn sample_transfer() -> Transfer<Value> {
    Transfer::new(
        TransferId([5u8; 16]),
        JournalId([2u8; 16]),
        TxTemplateId([6u8; 16]),
        vec![sample_entry()],
    )
    .with_external_id(ExternalId([8u8; 32]))
}

#[test]
fn account_roundtrips() {
    let a = sample_account();
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&a).unwrap();
    let back = rkyv::from_bytes::<Account<Value>, rkyv::rancor::Error>(&bytes).unwrap();
    assert_eq!(a, back);
    assert_eq!(codec::from_bytes(&codec::to_bytes(&a)), Some(a));
}

#[test]
fn entry_roundtrips() {
    let e = sample_entry();
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&e).unwrap();
    let back = rkyv::from_bytes::<Entry<Value>, rkyv::rancor::Error>(&bytes).unwrap();
    assert_eq!(e, back);
    assert_eq!(codec::from_bytes(&codec::to_bytes(&e)), Some(e));
}

#[test]
fn transfer_roundtrips() {
    let t = sample_transfer();
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&t).unwrap();
    let back = rkyv::from_bytes::<Transfer<Value>, rkyv::rancor::Error>(&bytes).unwrap();
    assert_eq!(t, back);
    assert_eq!(codec::from_bytes(&codec::to_bytes(&t)), Some(t));
}

#[test]
fn flags_compose() {
    let f = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE | AccountFlags::CLOSED;
    assert!(f.contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE));
    assert!(f.contains(AccountFlags::CLOSED));
    assert!(!AccountFlags::CLOSED.contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE));
}
