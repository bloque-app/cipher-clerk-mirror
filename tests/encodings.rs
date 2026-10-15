//! The pinned encodings: every record a host stores, logs, hashes or
//! signs, written out field by field. A layout change shows up here as
//! a diff, and must bump the record's version byte; a domain tag never
//! changes.

use cipher_clerk::codec::{self, Codec, Record, Tagged};
use cipher_clerk::ids::{AccountId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::kernel::{Authority, Authorized, Value};
use cipher_clerk::state::{Marker, PendingStatus};
use cipher_clerk::types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer, TransferFlags,
};
use cipher_clerk::{EventResult, EventStatus};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `byte` repeated `n` times, in hex.
fn fill(byte: u8, n: usize) -> String {
    format!("{byte:02x}").repeat(n)
}

/// Refused with any other version byte, cut short, or with a byte
/// after it.
fn strict<T: Record + PartialEq + core::fmt::Debug>(value: &T) {
    let bytes = codec::to_bytes(value);
    assert_eq!(bytes[0], T::VERSION);
    assert_eq!(codec::from_bytes::<T>(&bytes).as_ref(), Some(value));
    for version in [0, T::VERSION + 1, 0xFF] {
        let mut other = bytes.clone();
        other[0] = version;
        assert_eq!(codec::from_bytes::<T>(&other), None);
    }
    assert_eq!(codec::from_bytes::<T>(&bytes[..bytes.len() - 1]), None);
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(codec::from_bytes::<T>(&longer), None);
}

fn sample_account() -> Account<Value> {
    let mut account = Account::new(
        AccountId([0x11; 16]),
        JournalId([0x22; 16]),
        [0x33; 32],
        840u32,
        100u16,
        Direction::Credit,
    )
    .with_flags(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE)
    .with_user_data([0x44; 32]);
    account.balances = [
        BalancePair {
            dr: Value(5),
            cr: Value(300),
        },
        BalancePair {
            dr: Value(7),
            cr: Value(0),
        },
    ];
    account.timestamp = 0x0102_0304_0506_0708;
    account
}

fn sample_entry(account: u8, direction: Direction) -> Entry<Value> {
    Entry {
        account_id: AccountId([account; 16]),
        direction,
        layer: Layer::Pending,
        amount: Value(250),
        ledger: 840,
        code: 100,
    }
}

fn sample_transfer() -> Transfer<Value> {
    Transfer::new(
        TransferId([0x55; 16]),
        JournalId([0x22; 16]),
        TxTemplateId([0x66; 16]),
        vec![
            sample_entry(0x11, Direction::Debit),
            sample_entry(0x12, Direction::Credit),
        ],
    )
    .with_external_id(ExternalId([0x77; 32]))
    .with_flags(TransferFlags::PENDING)
    .with_timeout(3_600)
    .with_user_data([0x88; 32])
}

fn account_hex() -> String {
    [
        "01".into(),               // version
        fill(0x11, 16),            // id
        fill(0x22, 16),            // journal id
        fill(0x33, 32),            // owner
        "48030000".into(),         // ledger 840
        "6400".into(),             // code 100
        "0100".into(),             // flags: BALANCE_MUST_NOT_BE_NEGATIVE
        "01".into(),               // normal side: credit
        "0500000000000000".into(), // Settled dr 5
        "2c01000000000000".into(), // Settled cr 300
        "0700000000000000".into(), // Pending dr 7
        "0000000000000000".into(), // Pending cr 0
        "0807060504030201".into(), // timestamp
        fill(0x44, 32),            // user data
    ]
    .concat()
}

fn entry_hex(account: u8, direction: &str) -> String {
    [
        fill(account, 16),         // account id
        direction.into(),          // 00 debit, 01 credit
        "01".into(),               // layer: Pending
        "fa00000000000000".into(), // amount 250
        "48030000".into(),         // ledger 840
        "6400".into(),             // code 100
    ]
    .concat()
}

fn transfer_hex() -> String {
    [
        "01".into(),               // version
        fill(0x55, 16),            // id
        fill(0x22, 16),            // journal id
        fill(0x66, 16),            // template id
        "01".into(),               // external id: present
        fill(0x77, 32),            //   its bytes
        fill(0x55, 16),            // correlation id
        "00".into(),               // void_of: absent
        "00".into(),               // pending_id: absent
        "100e000000000000".into(), // timeout 3600
        "2000".into(),             // flags: PENDING
        "0000000000000000".into(), // timestamp
        "02000000".into(),         // two entries
        entry_hex(0x11, "00"),
        entry_hex(0x12, "01"),
        fill(0x88, 32), // user data
    ]
    .concat()
}

#[test]
fn an_account_row_is_pinned() {
    let account = sample_account();
    assert_eq!(hex(&codec::to_bytes(&account)), account_hex());
    strict(&account);
}

#[test]
fn a_transfer_row_and_its_entries_are_pinned() {
    let transfer = sample_transfer();
    assert_eq!(hex(&codec::to_bytes(&transfer)), transfer_hex());
    strict(&transfer);
    // An entry travels only inside its transfer, with no version.
    let entry = sample_entry(0x11, Direction::Debit);
    assert_eq!(hex(&codec::to_bytes(&entry)), entry_hex(0x11, "00"));
    assert_eq!(codec::from_bytes(&codec::to_bytes(&entry)), Some(entry));
}

#[test]
fn a_journal_row_is_pinned() {
    let journal = Journal::new(JournalId([0x22; 16]), [0xEE; 32], 7);
    let expected = [
        "01".into(),    // version
        fill(0x22, 16), // id
        fill(0xEE, 32), // registrar
        "0700".into(),  // code
        fill(0x00, 32), // reserved
    ]
    .concat();
    assert_eq!(hex(&codec::to_bytes(&journal)), expected);
    strict(&journal);
}

#[test]
fn an_event_result_is_pinned() {
    let result = EventResult {
        timestamp: 1_000,
        status: EventStatus::Unauthorized,
    };
    // Version, timestamp 1000, status 140.
    assert_eq!(hex(&codec::to_bytes(&result)), "01e8030000000000008c000000");
    strict(&result);
    let mut unknown = codec::to_bytes(&result);
    unknown[9] = 5;
    assert_eq!(codec::from_bytes::<EventResult>(&unknown), None);
}

#[test]
fn the_bookkeeping_rows_are_pinned() {
    // A set's member: the version alone.
    assert_eq!(codec::to_bytes(&Marker), [0x01]);
    strict(&Marker);
    // A reservation's status: the version, then its code.
    for (status, row) in [
        (PendingStatus::Pending, [0x01, 0]),
        (PendingStatus::Posted, [0x01, 1]),
        (PendingStatus::Voided, [0x01, 2]),
    ] {
        assert_eq!(codec::to_bytes(&status), row);
        strict(&status);
    }
    assert_eq!(codec::from_bytes::<PendingStatus>(&[0x01, 3]), None);
}

fn narrowed() -> Authority {
    Authority::of([[0xB0; 32], [0xA1; 32]])
        .limited_to([AccountId([0x12; 16]), AccountId([0x11; 16])])
        .with_host()
}

fn narrowed_hex() -> String {
    [
        "02000000".into(), // two owners, ascending
        fill(0xA1, 32),
        fill(0xB0, 32),
        "01".into(),       // an account set
        "02000000".into(), //   of two, ascending
        fill(0x11, 16),
        fill(0x12, 16),
        "01".into(), // the host marker
    ]
    .concat()
}

#[test]
fn an_authority_is_pinned_and_has_one_encoding() {
    assert_eq!(hex(&codec::to_bytes(&narrowed())), narrowed_hex());
    assert_eq!(
        hex(&codec::to_bytes(&Authority::of([[0xA1; 32]]))),
        ["01000000".into(), fill(0xA1, 32), "00".into(), "00".into()].concat()
    );
    assert_eq!(hex(&codec::to_bytes(&Authority::host())), "000000000001");
    for authority in [narrowed(), Authority::of([[0xA1; 32]]), Authority::host()] {
        assert_eq!(
            codec::from_bytes(&codec::to_bytes(&authority)),
            Some(authority)
        );
    }

    // Owners or accounts out of order, repeated or zero are bytes no
    // authority encodes to.
    let set = |items: &[[u8; 32]]| {
        let mut out = codec::to_bytes(&items.to_vec());
        out.extend([0, 0]);
        out
    };
    for owners in [
        &[[0xB0; 32], [0xA1; 32]][..],
        &[[0xA1; 32], [0xA1; 32]],
        &[[0; 32], [0xA1; 32]],
    ] {
        assert_eq!(codec::from_bytes::<Authority>(&set(owners)), None);
    }
    let accounts = |ids: &[AccountId]| {
        let mut out = codec::to_bytes(&Vec::<[u8; 32]>::new());
        Some(ids.to_vec()).encode(&mut out);
        false.encode(&mut out);
        out
    };
    let (zero, one, two) = (AccountId::ZERO, AccountId([1; 16]), AccountId([2; 16]));
    assert!(codec::from_bytes::<Authority>(&accounts(&[one, two])).is_some());
    for ids in [&[two, one][..], &[one, one], &[zero, one]] {
        assert_eq!(codec::from_bytes::<Authority>(&accounts(ids)), None);
    }
    let mut marker = codec::to_bytes(&Authority::host());
    *marker.last_mut().unwrap() = 2;
    assert_eq!(codec::from_bytes::<Authority>(&marker), None);
}

#[test]
fn a_logged_input_is_its_version_event_authority_and_witness() {
    let transfer = Authorized {
        event: sample_transfer(),
        authority: narrowed(),
        witness: (),
    };
    assert_eq!(
        hex(&codec::to_bytes(&transfer)),
        ["01".into(), transfer_hex(), narrowed_hex()].concat()
    );
    strict(&transfer);

    let creation = Authorized::new(sample_account(), Authority::of([[0xEE; 32]]));
    assert_eq!(
        hex(&codec::to_bytes(&creation)),
        [
            "01".into(),
            account_hex(),
            "01000000".into(),
            fill(0xEE, 32),
            "0000".into()
        ]
        .concat()
    );
    strict(&creation);

    // Hashed, the two kinds of input have tags of their own.
    assert_eq!(
        hex(&codec::tagged(&transfer)),
        [
            hex(b"cipher-clerk/input/transfer"),
            hex(&codec::to_bytes(&transfer))
        ]
        .concat()
    );
    assert_eq!(
        hex(&codec::tagged(&creation)),
        [
            hex(b"cipher-clerk/input/account"),
            hex(&codec::to_bytes(&creation))
        ]
        .concat()
    );
}

#[test]
fn what_is_signed_is_a_domain_tag_then_the_record() {
    assert_eq!(
        <Transfer<Value> as Tagged>::DOMAIN,
        b"cipher-clerk/transfer"
    );
    assert_eq!(<Account<Value> as Tagged>::DOMAIN, b"cipher-clerk/account");
    let transfer = sample_transfer();
    assert_eq!(
        hex(&codec::tagged(&transfer)),
        [hex(b"cipher-clerk/transfer"), transfer_hex()].concat()
    );
    let account = sample_account();
    assert_eq!(
        hex(&codec::tagged(&account)),
        [hex(b"cipher-clerk/account"), account_hex()].concat()
    );
}

#[test]
fn the_flag_bits_are_pinned() {
    assert_eq!(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE.0, 1 << 0);
    assert_eq!(AccountFlags::CLOSED.0, 1 << 2);
    assert_eq!(AccountFlags::CREDITS_NEED_OWNER.0, 1 << 3);
    assert_eq!(TransferFlags::LINKED.0, 1 << 0);
    assert_eq!(TransferFlags::IMPORTED.0, 1 << 1);
    assert_eq!(TransferFlags::CLOSING_DEBIT.0, 1 << 3);
    assert_eq!(TransferFlags::CLOSING_CREDIT.0, 1 << 4);
    assert_eq!(TransferFlags::PENDING.0, 1 << 5);
    assert_eq!(TransferFlags::POST_PENDING_TRANSFER.0, 1 << 6);
    assert_eq!(TransferFlags::VOID_PENDING_TRANSFER.0, 1 << 7);
}

/// The number of each status, which never changes. Adding a status
/// fails to compile here until it is pinned below.
fn pinned(status: EventStatus) -> u32 {
    use EventStatus::*;
    match status {
        Created => 0,
        IdMustNotBeZero => 1,
        JournalIdMustNotBeZero => 2,
        LedgerMustNotBeZero => 3,
        EntriesMustNotBeEmpty => 4,
        InvalidOwner => 8,
        AccountNotFound => 20,
        TransferNotFound => 21,
        JournalNotFound => 23,
        AccountIdAlreadyExists => 24,
        TransferIdAlreadyExists => 25,
        TransferAlreadyVoided => 26,
        PendingTransferAlreadyPosted => 27,
        PendingTransferAlreadyVoided => 28,
        PendingIdMustBeSet => 29,
        PendingIdMustNotBeSet => 30,
        PendingTransferNotMarkedPending => 31,
        PendingFlagRequiresPendingLayer => 32,
        PendingFinalizationMustHaveNoEntries => 33,
        PendingFinalizationMustNotVoid => 34,
        PendingLayerRequiresPendingFlag => 35,
        PendingTimeoutMustBeNonzero => 36,
        TimeoutReservedForPendingTransfer => 37,
        PendingTransferExpired => 38,
        AccountsMustHaveSameJournal => 40,
        EntryLedgerMismatch => 41,
        VoidEntriesMustMirror => 43,
        VoidMustNotBeTwoPhase => 45,
        UnbalancedTransfer => 80,
        BalanceMustNotBeNegative => 81,
        OverflowsBalance => 82,
        DebitAccountAlreadyClosed => 83,
        CreditAccountAlreadyClosed => 84,
        BalancesMustBeZeroOnCreate => 87,
        InvalidWitness => 88,
        ClosingRequiresNoPendingBalance => 89,
        ExternalIdAlreadyUsed => 100,
        LinkedEventFailed => 101,
        LinkedChainOpen => 102,
        TimestampMustBeZero => 120,
        ImportedTimestampMustPostdateAccount => 121,
        ImportedTimestampMustBeNonzero => 122,
        Unauthorized => 140,
        ImportedRequiresHost => 141,
    }
}

#[test]
fn every_status_number_is_pinned() {
    // `ALL` lists every status, in number order.
    let numbers: Vec<u32> = EventStatus::ALL.iter().map(|s| pinned(*s)).collect();
    assert!(numbers.windows(2).all(|pair| pair[0] < pair[1]));
    for &status in EventStatus::ALL {
        let number = pinned(status);
        assert_eq!(status.code(), number);
        assert_eq!(EventStatus::from_code(number), Some(status));
        assert_eq!(codec::to_bytes(&status), number.to_le_bytes());
    }
    // No other number decodes, reserved ones included.
    for code in 0..=1_000 {
        if !numbers.contains(&code) {
            assert_eq!(EventStatus::from_code(code), None, "{code}");
        }
    }
}

#[test]
fn no_domain_tag_is_a_prefix_of_another() {
    let tags = [
        <Account<Value> as Tagged>::DOMAIN,
        <Transfer<Value> as Tagged>::DOMAIN,
        <Authorized<Transfer<Value>> as Tagged>::DOMAIN,
        <Authorized<Account<Value>> as Tagged>::DOMAIN,
        <cipher_clerk::payment::Payment as Tagged>::DOMAIN,
        cipher_clerk::payment::PAYMENT_EXTERNAL_ID_DOMAIN,
        cipher_clerk::conventions::PSEUDO_ACCOUNT_ID_DOMAIN,
        cipher_clerk::conventions::CLIENT_EXTERNAL_ID_DOMAIN,
        #[cfg(feature = "settlement")]
        <cipher_clerk::settlement::NetFlow as Tagged>::DOMAIN,
    ];
    for (i, a) in tags.iter().enumerate() {
        for (j, b) in tags.iter().enumerate() {
            assert!(i == j || !b.starts_with(a), "{:?}", core::str::from_utf8(a));
        }
    }
}
