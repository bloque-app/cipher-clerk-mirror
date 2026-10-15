//! Payments between two spaces, each a ledger of its own: the
//! pseudo-accounts that carry them, both halves' transfers, the
//! message's encoding, and deduplication through the external-id set.

#![cfg(feature = "helpers")]

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use proptest::prelude::*;

use cipher_clerk::codec::{self, Record, Tagged};
use cipher_clerk::conventions::{INCOMING, OUTGOING, client_external_id};
use cipher_clerk::helpers::MemLedger;
use cipher_clerk::payment::{self, PaymentError};
use cipher_clerk::prelude::*;
use cipher_clerk::{apply_account_creations, apply_batch};

const SPACE_A: SpaceId = [0xA0; 32];
const SPACE_B: SpaceId = [0xB0; 32];
const SPACE_C: SpaceId = [0xC0; 32];
const REGISTRAR: Owner = [0xEE; 32];
const OPERATOR: Owner = [0x0E; 32];
const ALICE: Owner = [0xA1; 32];
const BOB: Owner = [0xB1; 32];
const USD: u32 = 840;
const EUR: u32 = 978;

/// One space's ledger: a journal, the operator's reserve, a user's
/// wallet and its pseudo-accounts with each peer.
struct Space {
    id: SpaceId,
    ledger: MemLedger,
    journal: JournalId,
    ids: u8,
    clock: u64,
}

impl Space {
    fn new(id: SpaceId) -> Self {
        let mut ledger = MemLedger::new();
        let journal = JournalId([id[0]; 16]);
        ledger.put_journal(Journal::new(journal, REGISTRAR, 1));
        Self {
            id,
            ledger,
            journal,
            ids: 0,
            clock: 1_000,
        }
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1_000;
        self.clock
    }

    fn fresh<T: From<[u8; 16]>>(&mut self) -> T {
        self.ids += 1;
        let mut id = [self.id[0]; 16];
        id[15] = self.ids;
        T::from(id)
    }

    fn create(&mut self, account: Account<Value>) -> Account<Value> {
        let ts = self.tick();
        let results = apply_account_creations(
            &mut self.ledger,
            &[Authorized::new(account.clone(), Authority::of([REGISTRAR]))],
            ts,
        );
        assert_eq!(results[0].status, EventStatus::Created);
        self.account(account.id)
    }

    fn open(&mut self, owner: Owner, normal: Direction, currency: u32) -> Account<Value> {
        let account = Account::new(self.fresh(), self.journal, owner, currency, 1u16, normal);
        self.create(account)
    }

    /// The pseudo-accounts with `peer` in `currency`: what this space
    /// owes it, and what it owes this space.
    fn peer_with(&mut self, peer: SpaceId, currency: u32) -> (Account<Value>, Account<Value>) {
        let outgoing = PseudoAccount::outgoing_to(peer, currency).open(self.journal, OPERATOR);
        let incoming = PseudoAccount::incoming_from(peer, currency).open(self.journal, OPERATOR);
        (self.create(outgoing), self.create(incoming))
    }

    fn account(&self, id: AccountId) -> Account<Value> {
        self.ledger.accounts[&id.0].clone()
    }

    fn apply(&mut self, transfer: Transfer<Value>, owners: &[Owner]) -> EventStatus {
        let ts = self.tick();
        let event = Authorized::new(transfer, Authority::of(owners.iter().copied()));
        apply_batch(&mut self.ledger, &[event], ts)[0].status
    }

    /// A wallet for `owner` holding `amount`, issued from the reserve.
    fn funded(&mut self, owner: Owner, currency: u32, amount: u64) -> Account<Value> {
        let reserve = self.open(OPERATOR, Direction::Debit, currency);
        let wallet = self.open(owner, Direction::Credit, currency);
        let issue = TransferBuilder::new(self.fresh(), self.journal)
            .debit(&reserve, Layer::Settled, Value(amount))
            .credit(&wallet, Layer::Settled, Value(amount))
            .build();
        assert_eq!(self.apply(issue, &[OPERATOR]), EventStatus::Created);
        self.account(wallet.id)
    }
}

/// Space A with Alice holding 1000, space B with Bob's empty wallet,
/// each peered with the other in USD.
struct Pair {
    a: Space,
    b: Space,
    alice: Account<Value>,
    bob: Account<Value>,
    a_outgoing: Account<Value>,
    b_incoming: Account<Value>,
}

fn pair() -> Pair {
    let mut a = Space::new(SPACE_A);
    let mut b = Space::new(SPACE_B);
    let alice = a.funded(ALICE, USD, 1_000);
    let bob = b.open(BOB, Direction::Credit, USD);
    let (a_outgoing, _) = a.peer_with(SPACE_B, USD);
    let (_, b_incoming) = b.peer_with(SPACE_A, USD);
    Pair {
        a,
        b,
        alice,
        bob,
        a_outgoing,
        b_incoming,
    }
}

impl Pair {
    /// A's half of a payment of `amount` from Alice to Bob, under
    /// `sequence`.
    fn send(&mut self, sequence: u64, amount: u64) -> (Transfer<Value>, Payment) {
        let id = self.a.fresh();
        payment::send(
            SPACE_A,
            sequence,
            &self.alice,
            &self.a_outgoing,
            self.bob.id,
            Value(amount),
            id,
        )
        .unwrap()
    }

    /// B's half of `message`.
    fn receive(&mut self, message: &Payment) -> Transfer<Value> {
        let id = self.b.fresh();
        payment::receive(SPACE_B, message, &self.b_incoming, &self.bob, id).unwrap()
    }
}

#[test]
fn a_payment_moves_its_amount_from_one_space_to_another() {
    let mut p = pair();
    let (sent, message) = p.send(1, 250);
    assert_eq!(p.a.apply(sent.clone(), &[ALICE]), EventStatus::Created);

    // The message crosses as bytes.
    let delivered: Payment = codec::from_bytes(&codec::to_bytes(&message)).unwrap();
    let received = p.receive(&delivered);
    assert_eq!(
        p.b.apply(received.clone(), &[OPERATOR]),
        EventStatus::Created
    );

    assert_eq!(
        message,
        Payment {
            from_space: SPACE_A,
            to_space: SPACE_B,
            sequence: 1,
            currency: USD,
            amount: Value(250),
            recipient: p.bob.id,
        }
    );
    assert_eq!(p.a.account(p.alice.id).net(Layer::Settled), 750);
    assert_eq!(p.a.account(p.a_outgoing.id).net(Layer::Settled), 250);
    assert_eq!(p.b.account(p.b_incoming.id).net(Layer::Settled), 250);
    assert_eq!(p.b.account(p.bob.id).net(Layer::Settled), 250);
    // Both halves carry the payment's external id.
    assert_eq!(sent.external_id, Some(message.external_id()));
    assert_eq!(received.external_id, Some(message.external_id()));
}

#[test]
fn a_payment_is_credited_once_per_sequence() {
    let mut p = pair();
    let (sent, message) = p.send(7, 100);
    assert_eq!(p.a.apply(sent, &[ALICE]), EventStatus::Created);
    let first = p.receive(&message);
    let again = p.receive(&message);
    // The same sequence with another amount is the same payment.
    let altered = p.receive(&Payment {
        amount: Value(900),
        ..message
    });
    let next = p.receive(&Payment {
        sequence: 8,
        ..message
    });

    let statuses = [first, again, altered, next].map(|t| p.b.apply(t, &[OPERATOR]));

    assert_eq!(
        statuses,
        [
            EventStatus::Created,
            EventStatus::ExternalIdAlreadyUsed,
            EventStatus::ExternalIdAlreadyUsed,
            EventStatus::Created,
        ]
    );
    assert_eq!(p.b.account(p.bob.id).net(Layer::Settled), 200);
}

#[test]
fn a_replayed_transfer_and_a_reused_sequence_are_refused() {
    let mut p = pair();
    let (sent, message) = p.send(1, 100);
    assert_eq!(p.a.apply(sent.clone(), &[ALICE]), EventStatus::Created);
    let received = p.receive(&message);
    assert_eq!(
        p.b.apply(received.clone(), &[OPERATOR]),
        EventStatus::Created
    );

    // The same transfers again, byte for byte.
    assert_eq!(
        p.a.apply(sent, &[ALICE]),
        EventStatus::TransferIdAlreadyExists
    );
    assert_eq!(
        p.b.apply(received, &[OPERATOR]),
        EventStatus::TransferIdAlreadyExists
    );
    // A cannot send a second payment under a sequence it used.
    let (reused, _) = p.send(1, 50);
    assert_eq!(
        p.a.apply(reused, &[ALICE]),
        EventStatus::ExternalIdAlreadyUsed
    );
    assert_eq!(p.a.account(p.alice.id).net(Layer::Settled), 900);
    assert_eq!(p.b.account(p.bob.id).net(Layer::Settled), 100);
}

#[test]
fn a_payment_for_another_space_is_refused() {
    let mut p = pair();
    let (_, message) = p.send(1, 100);
    let mut c = Space::new(SPACE_C);
    let carol = c.open(BOB, Direction::Credit, USD);
    let (_, c_incoming) = c.peer_with(SPACE_A, USD);
    let id = c.fresh();

    assert_eq!(
        payment::receive(SPACE_C, &message, &c_incoming, &carol, id),
        Err(PaymentError::ForAnotherSpace)
    );
    let to_itself = Payment {
        from_space: SPACE_B,
        ..message
    };
    assert_eq!(
        payment::receive(SPACE_B, &to_itself, &p.b_incoming, &p.bob, id),
        Err(PaymentError::SameSpace)
    );
}

#[test]
fn each_half_names_the_pseudo_accounts_and_currency_it_moves_through() {
    let mut p = pair();
    let (_, message) = p.send(1, 100);
    let b_outgoing = p.b.account(PseudoAccount::outgoing_to(SPACE_A, USD).id());
    let (_, b_incoming_eur) = p.b.peer_with(SPACE_A, EUR);
    let (_, b_incoming_from_c) = p.b.peer_with(SPACE_C, USD);
    let bob_eur = p.b.open(BOB, Direction::Credit, EUR);
    let id = p.b.fresh();
    let receive = |incoming: &Account<Value>, recipient: &Account<Value>, message: &Payment| {
        payment::receive(SPACE_B, message, incoming, recipient, id)
    };

    for incoming in [&b_outgoing, &b_incoming_eur, &b_incoming_from_c, &p.bob] {
        assert_eq!(
            receive(incoming, &p.bob, &message),
            Err(PaymentError::WrongPseudoAccount)
        );
    }
    assert_eq!(
        receive(&p.b_incoming, &bob_eur, &message),
        Err(PaymentError::WrongRecipient)
    );
    let to_bob_eur = Payment {
        recipient: bob_eur.id,
        ..message
    };
    assert_eq!(
        receive(&p.b_incoming, &bob_eur, &to_bob_eur),
        Err(PaymentError::CurrencyMismatch)
    );
    let nothing = Payment {
        amount: Value(0),
        ..message
    };
    assert_eq!(
        receive(&p.b_incoming, &p.bob, &nothing),
        Err(PaymentError::ZeroAmount)
    );

    // The sending half reads its destination and currency from the
    // outgoing row.
    let a_incoming = p.a.account(PseudoAccount::incoming_from(SPACE_B, USD).id());
    let alice_eur = p.a.funded(ALICE, EUR, 10);
    let send = |payer: &Account<Value>, outgoing: &Account<Value>, amount| {
        payment::send(SPACE_A, 2, payer, outgoing, p.bob.id, Value(amount), id)
    };
    assert_eq!(
        send(&p.alice, &a_incoming, 10).map(|(_, m)| m),
        Err(PaymentError::WrongPseudoAccount)
    );
    assert_eq!(
        send(&alice_eur, &p.a_outgoing, 10).map(|(_, m)| m),
        Err(PaymentError::CurrencyMismatch)
    );
    assert_eq!(
        send(&p.alice, &p.a_outgoing, 0).map(|(_, m)| m),
        Err(PaymentError::ZeroAmount)
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Whatever the amount, currency and sequence, the message and both
    /// halves carry them exactly, and both ledgers move by the amount.
    #[test]
    fn amounts_and_currency_are_carried_exactly(
        amount in 1..=u64::MAX,
        currency in 1..=u32::MAX,
        sequence in any::<u64>(),
    ) {
        let mut a = Space::new(SPACE_A);
        let mut b = Space::new(SPACE_B);
        let alice = a.funded(ALICE, currency, amount);
        let bob = b.open(BOB, Direction::Credit, currency);
        let (outgoing, _) = a.peer_with(SPACE_B, currency);
        let (_, incoming) = b.peer_with(SPACE_A, currency);
        let id = a.fresh();
        let (sent, message) =
            payment::send(SPACE_A, sequence, &alice, &outgoing, bob.id, Value(amount), id).unwrap();
        let delivered: Payment = codec::from_bytes(&codec::to_bytes(&message)).unwrap();
        prop_assert_eq!(delivered, message);
        let id = b.fresh();
        let received = payment::receive(SPACE_B, &delivered, &incoming, &bob, id).unwrap();

        for e in sent.entries.iter().chain(&received.entries) {
            prop_assert_eq!(e.amount, Value(amount));
            prop_assert_eq!(e.ledger, currency);
        }
        prop_assert_eq!((message.sequence, message.currency), (sequence, currency));
        prop_assert_eq!(a.apply(sent, &[ALICE]), EventStatus::Created);
        prop_assert_eq!(b.apply(received, &[OPERATOR]), EventStatus::Created);
        prop_assert_eq!(a.account(alice.id).net(Layer::Settled), 0);
        prop_assert_eq!(a.account(outgoing.id).net(Layer::Settled), i128::from(amount));
        prop_assert_eq!(b.account(incoming.id).net(Layer::Settled), i128::from(amount));
        prop_assert_eq!(b.account(bob.id).net(Layer::Settled), i128::from(amount));
    }
}

#[test]
fn a_pseudo_account_is_read_back_and_a_decoy_is_not() {
    let outgoing = PseudoAccount::outgoing_to(SPACE_B, USD);
    let row: Account<Value> = outgoing.open(JournalId([1; 16]), OPERATOR);
    assert_eq!(
        (row.code, row.normal_balance, row.user_data, row.ledger),
        (OUTGOING, Direction::Credit, SPACE_B, USD)
    );
    assert_eq!(PseudoAccount::of(&row), Some(outgoing));
    let incoming: Account<Value> =
        PseudoAccount::incoming_from(SPACE_B, USD).open(JournalId([1; 16]), OPERATOR);
    assert_eq!(
        (incoming.code, incoming.normal_balance),
        (INCOMING, Direction::Debit)
    );

    // Its id, its normal side and its code must all agree with what it
    // claims.
    let decoys = [
        Account {
            id: AccountId([9; 16]),
            ..row.clone()
        },
        Account {
            normal_balance: Direction::Debit,
            ..row.clone()
        },
        Account {
            code: INCOMING,
            ..row.clone()
        },
        Account {
            user_data: SPACE_C,
            ..row.clone()
        },
        Account {
            ledger: EUR,
            ..row.clone()
        },
        Account { code: 1, ..row },
    ];
    for decoy in &decoys {
        assert_eq!(PseudoAccount::of(decoy), None);
    }
}

fn blake2b_256(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    h.update(domain);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_payment_and_its_ids_are_pinned() {
    let message = Payment {
        from_space: SPACE_A,
        to_space: SPACE_B,
        sequence: 0x0102_0304,
        currency: USD,
        amount: Value(250),
        recipient: AccountId([0x11; 16]),
    };
    let expected = [
        "01".to_string(),          // version
        "a0".repeat(32),           // from space
        "b0".repeat(32),           // to space
        "0403020100000000".into(), // sequence
        "48030000".into(),         // currency 840
        "fa00000000000000".into(), // amount 250
        "11".repeat(16),           // recipient
    ]
    .concat();
    assert_eq!(hex(&codec::to_bytes(&message)), expected);
    assert_eq!(Payment::VERSION, 1);
    assert_eq!(
        codec::tagged(&message),
        [
            b"cipher-clerk/payment".as_slice(),
            &codec::to_bytes(&message)
        ]
        .concat()
    );
    assert_eq!(<Payment as Tagged>::DOMAIN, b"cipher-clerk/payment");
    let mut other = codec::to_bytes(&message);
    other[0] = 2;
    assert_eq!(codec::from_bytes::<Payment>(&other), None);

    // The external id: the spaces and the sequence, hashed under the
    // payments' domain.
    let id = blake2b_256(
        b"cipher-clerk/external-id/payment",
        &[&SPACE_A, &SPACE_B, &0x0102_0304u64.to_le_bytes()],
    );
    assert_eq!(message.external_id(), ExternalId(id));
    assert_eq!(
        hex(&id),
        "1278342abd43cc51e8627b96432b24dc575605885ef6583fbf9f8eb42c00be20"
    );

    // A pseudo-account's id: the first 16 bytes of its flow's code, its
    // peer and its currency, hashed.
    let pseudo = blake2b_256(
        b"cipher-clerk/pseudo-account-id",
        &[&OUTGOING.to_le_bytes(), &SPACE_B, &USD.to_le_bytes()],
    );
    let id = PseudoAccount::outgoing_to(SPACE_B, USD).id();
    assert_eq!(id.0, pseudo[..16]);
    assert_eq!(hex(&id.0), "e215a39f5ae430188af4b3a08f66c07e");

    // A client's key, under a domain of its own.
    let key = [0x42; 32];
    let client = blake2b_256(b"cipher-clerk/external-id/client", &[&ALICE, &key]);
    assert_eq!(client_external_id(&ALICE, &key), ExternalId(client));
    assert_eq!(
        hex(&client),
        "5217ba760abd8b9d1dc0550f3c6f038e737346e0c21b4846b62ecd9d46451ff0"
    );
}

#[test]
fn a_client_key_never_meets_a_payment_or_another_client() {
    let message = Payment {
        from_space: SPACE_A,
        to_space: SPACE_B,
        sequence: 1,
        currency: USD,
        amount: Value(1),
        recipient: AccountId([1; 16]),
    };
    let key = message.external_id().0;
    assert_ne!(client_external_id(&ALICE, &key), message.external_id());
    assert_ne!(
        client_external_id(&ALICE, &key),
        client_external_id(&BOB, &key)
    );
}
