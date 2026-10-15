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

/// One space's ledger on the reference store: a journal its registrar
/// creates accounts in, its operator's accounts and its users'.
pub struct Space {
    pub id: SpaceId,
    pub ledger: MemLedger,
    pub journal: JournalId,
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

    pub fn open(&mut self, owner: Owner, normal: Direction, currency: u32) -> Account<Value> {
        let account = Account::new(self.fresh(), self.journal, owner, currency, 1u16, normal);
        self.create(account)
    }

    /// The pseudo-accounts with `peer` in `currency`: what this space
    /// owes it, and what it owes this space.
    pub fn peer_with(&mut self, peer: SpaceId, currency: u32) -> (Account<Value>, Account<Value>) {
        let outgoing = PseudoAccount::outgoing_to(peer, currency).open(self.journal, OPERATOR);
        let incoming = PseudoAccount::incoming_from(peer, currency).open(self.journal, OPERATOR);
        (self.create(outgoing), self.create(incoming))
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

impl Space {
    /// This space's pseudo-account rows with `peer` in `currency`, as
    /// stored now: what a host reads at an anchor.
    pub fn rows_with(&self, peer: SpaceId, currency: u32) -> Vec<Account<Value>> {
        [
            PseudoAccount::outgoing_to(peer, currency),
            PseudoAccount::incoming_from(peer, currency),
        ]
        .map(|pseudo| self.account(pseudo.id()))
        .to_vec()
    }
}
