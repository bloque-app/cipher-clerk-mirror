//! Smoke tests that the value types archive and round-trip via rkyv.

use cipher_clerk::crypto::{Amount, AuthKey, Signature};
use cipher_clerk::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Layer, Transfer, TransferFlags,
};

fn sample_account() -> Account {
    Account {
        id: AccountId([1u8; 16]),
        journal_id: JournalId([2u8; 16]),
        auth_key: AuthKey([3u8; 32]),
        ledger: 840,
        code: 100,
        flags: AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE,
        normal_balance: Direction::Debit,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
        user_data: [0u8; 32],
    }
}

fn sample_entry() -> Entry {
    Entry {
        id: EntryId([4u8; 16]),
        transfer_id: TransferId([5u8; 16]),
        journal_id: JournalId([2u8; 16]),
        account_id: AccountId([1u8; 16]),
        direction: Direction::Debit,
        layer: Layer::Settled,
        amount: Amount([7u8; 32]),
        ledger: 840,
        code: 100,
        timestamp: 0,
    }
}

fn sample_transfer() -> Transfer {
    Transfer {
        id: TransferId([5u8; 16]),
        journal_id: JournalId([2u8; 16]),
        tx_template_id: TxTemplateId([6u8; 16]),
        external_id: Some(ExternalId([8u8; 32])),
        correlation_id: TransferId([5u8; 16]),
        void_of: None,
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries: alloc::vec![sample_entry()],
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    }
}

extern crate alloc;

#[test]
fn account_roundtrips() {
    let a = sample_account();
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&a).unwrap();
    let back: Account = rkyv::from_bytes::<Account, rkyv::rancor::Error>(&bytes).unwrap();
    assert_eq!(a, back);
}

#[test]
fn entry_roundtrips() {
    let e = sample_entry();
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&e).unwrap();
    let back: Entry = rkyv::from_bytes::<Entry, rkyv::rancor::Error>(&bytes).unwrap();
    assert_eq!(e, back);
}

#[test]
fn transfer_roundtrips() {
    let t = sample_transfer();
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&t).unwrap();
    let back: Transfer = rkyv::from_bytes::<Transfer, rkyv::rancor::Error>(&bytes).unwrap();
    assert_eq!(t, back);
}

#[test]
fn flags_compose() {
    let f = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE | AccountFlags::CLOSED;
    assert!(f.contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE));
    assert!(f.contains(AccountFlags::CLOSED));
    assert!(!AccountFlags::CLOSED.contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE));
}
