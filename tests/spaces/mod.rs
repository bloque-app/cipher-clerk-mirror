//! Spaces for the tests that run payments and settlement between them:
//! each a ledger of its own on the reference store.

#![allow(dead_code)]

use cipher_clerk::helpers::MemLedger;
use cipher_clerk::prelude::*;
use cipher_clerk::{apply_account_creations, apply_batch};

pub const SPACE_A: SpaceId = [0xA0; 32];
pub const SPACE_B: SpaceId = [0xB0; 32];
pub const SPACE_C: SpaceId = [0xC0; 32];
pub const REGISTRAR: Owner = [0xEE; 32];
pub const OPERATOR: Owner = [0x0E; 32];
pub const ALICE: Owner = [0xA1; 32];
pub const BOB: Owner = [0xB1; 32];
pub const USD: u32 = 840;
pub const EUR: u32 = 978;

/// One space's ledger on the reference store: the journals its
/// registrar creates accounts in, its operator's accounts and its
/// users'. `journal` is the first; [`Space::add_journal`] adds others.
pub struct Space {
    pub id: SpaceId,
    pub ledger: MemLedger,
    pub journal: JournalId,
    journals: Vec<JournalId>,
    ids: u64,
    clock: u64,
}

impl Space {
    pub fn new(id: SpaceId) -> Self {
        let mut ledger = MemLedger::new();
        let journal = JournalId([id[0]; 16]);
        ledger.put_journal(Journal::new(journal, REGISTRAR, 1));
        Self {
            id,
            ledger,
            journal,
            journals: vec![journal],
            ids: 0,
            clock: 1_000,
        }
    }

    pub fn tick(&mut self) -> u64 {
        self.clock += 1_000;
        self.clock
    }

    pub fn fresh<T: From<[u8; 16]>>(&mut self) -> T {
        self.ids += 1;
        let mut id = [self.id[0]; 16];
        id[8..].copy_from_slice(&self.ids.to_be_bytes());
        T::from(id)
    }

    pub fn create(&mut self, account: Account<Value>) -> Account<Value> {
        let ts = self.tick();
        let results = apply_account_creations(
            &mut self.ledger,
            &[Authorized::new(account.clone(), Authority::of([REGISTRAR]))],
            ts,
        );
        assert_eq!(results[0].status, EventStatus::Created);
        self.account(account.id)
    }

    /// Another journal under the same registrar.
    pub fn add_journal(&mut self) -> JournalId {
        let journal = JournalId([self.id[0] ^ self.journals.len() as u8; 16]);
        self.ledger.put_journal(Journal::new(journal, REGISTRAR, 1));
        self.journals.push(journal);
        journal
    }

    pub fn open(&mut self, owner: Owner, normal: Direction, currency: u32) -> Account<Value> {
        self.open_in(self.journal, owner, normal, currency)
    }

    pub fn open_in(
        &mut self,
        journal: JournalId,
        owner: Owner,
        normal: Direction,
        currency: u32,
    ) -> Account<Value> {
        let account = Account::new(self.fresh(), journal, owner, currency, 1u16, normal);
        self.create(account)
    }

    /// The pseudo-accounts with `peer` in `currency`: what this space
    /// owes it, and what it owes this space.
    pub fn peer_with(&mut self, peer: SpaceId, currency: u32) -> (Account<Value>, Account<Value>) {
        self.peer_in(self.journal, peer, currency)
    }

    /// The same, in `journal`.
    pub fn peer_in(
        &mut self,
        journal: JournalId,
        peer: SpaceId,
        currency: u32,
    ) -> (Account<Value>, Account<Value>) {
        let outgoing = self.open_pseudo(PseudoAccount::outgoing_to(journal, peer, currency));
        let incoming = self.open_pseudo(PseudoAccount::incoming_from(journal, peer, currency));
        (outgoing, incoming)
    }

    /// One pseudo-account, without its twin.
    pub fn open_pseudo(&mut self, pseudo: PseudoAccount) -> Account<Value> {
        self.create(pseudo.open(OPERATOR))
    }

    pub fn account(&self, id: AccountId) -> Account<Value> {
        self.ledger.accounts[&id.0].clone()
    }

    pub fn apply(&mut self, transfer: Transfer<Value>, owners: &[Owner]) -> EventStatus {
        let ts = self.tick();
        let event = Authorized::new(transfer, Authority::of(owners.iter().copied()));
        apply_batch(&mut self.ledger, &[event], ts)[0].status
    }

    /// A wallet for `owner` holding `amount`, issued from the reserve.
    pub fn funded(&mut self, owner: Owner, currency: u32, amount: u64) -> Account<Value> {
        self.funded_in(self.journal, owner, currency, amount)
    }

    /// The same, in `journal`.
    pub fn funded_in(
        &mut self,
        journal: JournalId,
        owner: Owner,
        currency: u32,
        amount: u64,
    ) -> Account<Value> {
        let reserve = self.open_in(journal, OPERATOR, Direction::Debit, currency);
        let wallet = self.open_in(journal, owner, Direction::Credit, currency);
        let issue = TransferBuilder::new(self.fresh(), journal)
            .debit(&reserve, Layer::Settled, Value(amount))
            .credit(&wallet, Layer::Settled, Value(amount))
            .build();
        assert_eq!(self.apply(issue, &[OPERATOR]), EventStatus::Created);
        self.account(wallet.id)
    }
}

impl Space {
    /// This space's pseudo-account rows with `peer` in `currency`, in
    /// every journal that holds them, as stored now: what a host reads
    /// at an anchor.
    /// Those absent now are left out: a host proves their absence
    /// against the anchor's root.
    pub fn rows_with(&self, peer: SpaceId, currency: u32) -> Vec<Account<Value>> {
        self.journals
            .iter()
            .flat_map(|&journal| {
                [
                    PseudoAccount::outgoing_to(journal, peer, currency),
                    PseudoAccount::incoming_from(journal, peer, currency),
                ]
            })
            .filter_map(|pseudo| self.ledger.accounts.get(&pseudo.id().0).cloned())
            .collect()
    }
}
