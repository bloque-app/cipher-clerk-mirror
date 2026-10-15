# The v0.2 kernel surface

The kernel's public shape under D1 to D4 of `docs/viability-plan.md`.
It uses only `core` and `alloc`, and builds for
`riscv32imac-unknown-none-elf` and for VOS's PVM target,
`riscv64em-vos` (`fit/`).

## `ValueModel`: the amount seam (D1)

```rust
pub trait Codec: Sized {           // crate::codec: canonical bytes, read off the front of input
    fn encode(&self, out: &mut Vec<u8>);
    fn decode(input: &mut &[u8]) -> Option<Self>;  // None: bytes encode never makes
}

pub trait ValueModel: Codec + Clone + PartialEq + Debug {
    type Witness: Codec;           // one per event, logged with it; () when plain
    const ENCODED_LEN: usize;      // every value encodes to this width
    fn zero() -> Self;
    fn add(&self, rhs: &Self) -> Option<Self>;   // None: out of range
    fn sub(&self, rhs: &Self) -> Option<Self>;
    fn check_zero_sum(entries: &[Entry<Self>], w: &Self::Witness) -> Result<(), EventStatus>;
    fn check_non_negative(nets: &[Net<'_, Self>], w: &Self::Witness) -> Result<(), EventStatus>;
}

pub struct Net<'a, V> {            // a flagged account's available balance, after the deltas
    pub account: AccountId, pub normal: Direction,
    pub balances: &'a [BalancePair<V>; Layer::COUNT],
    pub reduced: bool,             // some delta of the event lowered it
}
```

- **The kernel touches amounts only through the model:**
  - zero-sum, once per event, over all its entries;
  - deltas, through `add` and `sub`; `None` is `OverflowsBalance`;
  - negativity, once per event, over the available balance of every
    flagged account it touches.
- **`Witness: Codec`:** the host logs every input with its witness,
  so the first VOS use encodes it, and a bound added later would
  change every implementor.
- **A fixed width** keeps records that hold values at fixed layouts.
- **Naming:** the type keeps `Value`, which users write; the trait is
  `ValueModel`, as the plan calls an instance a model.

**The only model shipped is `Value(u64)`:**
- `Witness = ()`; 8 bytes, little-endian;
- zero-sum adds each `(ledger, layer)` group in `u128`, so it cannot
  overflow;
- `BalancePair<Value>::net(normal) -> i128` is `dr − cr` when
  debit-normal and `cr − dr` when credit-normal;
- a net below zero is `BalanceMustNotBeNegative`;
- a balance side past `u64::MAX` is `OverflowsBalance`.

## Holds: what a flagged account may spend (F26)

An account flagged `BALANCE_MUST_NOT_BE_NEGATIVE` keeps its available
balance non-negative, as TigerBeetle does: **the Settled net less the
holds against it.** A pending entry on the account's reducing side (a
debit of a credit-normal account, a credit of a debit-normal one)
holds its amount from the moment the pending is created until it is
posted or voided. A pending entry on the normal side counts only once
posted. In `Value`, `available = settled.net(normal) − pending[reducing
side]`, which `Account::available` reads.

The check runs when an event touches the balance: a transfer or a
pending over the layer its entries name, a post or void over the
Pending and Settled layers it moves. `reduced` comes from the deltas, summed per
entry: a post releases a hold and settles the same amount, so it leaves
`Available` where it was; a void raises it. **No post or void reduces a
net:** the hold was taken, and checked, when the pending was created.

Before v0.2 each layer was checked on its own, and finalization not at
all, so a reservation could fund a spend that was never received (F26
in the plan).

## The Pending layer is the lifecycle's

Holds are sound only if every Pending amount belongs to a live
reservation that a post or void will release. So:
- **only a `PENDING` transfer writes the Pending layer**, and it writes
  nothing else (`PendingLayerRequiresPendingFlag`,
  `PendingFlagRequiresPendingLayer`);
- **a reservation ends only by its own post or void:** a void never
  names a two-phase transfer, and a `PENDING` transfer voids nothing
  (`VoidMustNotBeTwoPhase`). A mirror void would mark the reservation
  voided while it stayed postable;
- **an account holding reservations does not close**, on either side
  of them, and a `PENDING` transfer closes nothing
  (`ClosingRequiresNoPendingBalance`): a closed account takes no post
  or void, so its reservations could never be settled or released.

## `Authority`: who each event acts for (D2)

```rust
pub type Owner = [u8; 32];         // crate::ids
pub struct Authority {             // sets sorted, unique, never zero
    owners: Vec<Owner>,
    accounts: Option<Vec<AccountId>>,  // when present, the only accounts it acts for
    host: bool,
}
// Authority::of(ids), ::host(), .with_host(), .limited_to(accounts)
// .controls(&account) for an account, .holds(&id) for a registrar,
// .reaches(&id) for the account set; .is_host(), .owners(), .accounts()

pub struct Authorized<T, W = ()> { pub event: T, pub authority: Authority, pub witness: W }
pub type TransferEvent<V> = Authorized<Transfer<V>, V::Witness>;
pub struct EventResult { pub timestamp: u64, pub status: EventStatus }  // timestamp 0 if refused

pub fn apply_batch<S: LedgerState>(
    state: &mut S, events: &[TransferEvent<S::Value>], ts: u64) -> Vec<EventResult>;
pub fn apply_account_creations<S: LedgerState>(
    state: &mut S, events: &[Authorized<Account<S::Value>>], ts: u64) -> Vec<EventResult>;
```

- **The host builds one per event:** under VOS from the logged origin
  and its authority set (the identity, plus role or grant ids such as
  the registrar's); standalone from verified signatures, through the
  `signatures` helper.
- **`Authority::of` drops the zero id,** so a zero registrar the host
  wrote by mistake matches no one.
- **An account set narrows it** ("this app may move A but not B", when
  one identity owns both): `controls(&account)` is "the owner held,
  and the account named when a set is present". `limited_to` narrows,
  and narrowing again keeps the accounts in both sets, so it never
  widens. An account creation under a narrowed authority names the new
  account. Amount limits ("up to 100") stay an agent guard, not a
  kernel rule.
- **The host marker** allows only the host-only operations: `IMPORTED`,
  and voiding an expired reservation. It confers no owner, so a
  mislabelled client input never gains every account; the host names
  the owners it acts for.
- **`Authorized`, not `(Transfer, Authority)`,** because the witness
  travels with each event too. Plain callers write
  `Authorized::new(transfer, authority)`.

**The rule: every entry needs its account owner's authority, except a
credit to a credit-normal account.** That credit is a push payment
into a liability or equity account, which its owner need not accept.
An account flagged `CREDITS_NEED_OWNER` (bit 3) refuses pushes: every
credit to it needs its owner too. Pseudo-accounts carry it, so no user
can credit `outgoing_to` outside a payment; a merchant that accepts
payments only through its own flows may too.

| Entry | Effect | Owner needed |
|---|---|---|
| debit, debit-normal | an asset grows | yes: its owner vouches it arrived |
| debit, credit-normal | a deposit is spent | yes |
| credit, debit-normal | an asset shrinks | yes |
| credit, credit-normal | a push payment | no, unless the account refuses pushes |

- **Debits alone are not enough** (F25): a user debits their own
  wallet and credits the bank's cash, or debits their own asset and
  credits someone else's.
- **Reducing entries alone are not enough:** debiting the bank's cash
  and crediting a wallet would fabricate a deposit.
- So issuance needs the bank, a withdrawal needs the user and the
  bank, a payment between wallets needs only the payer, and moving an
  asset between holders needs both.

**The ownership convention the rule rests on.** The first row trusts a
debit-normal account's owner to vouch that its asset grew. On a ledger
holding deposits, debit-normal accounts therefore belong to a party
trusted with that (the operator or a custodian), and an obligation
belongs to its creditor: a customer owns the liability the ledger owes
them. `Account::open(id, kind, journal, holder, ledger, code)` takes
a `conventions::Holder` and refuses a `Holder::User` a debit-normal
account; `Account::new` is the raw constructor and checks nothing.
Both take the id from the caller, as `Transfer::builder(id, journal)`
does: a VOS agent derives ids from its batch's seed, so every replica
agrees, and nothing in the library draws one. The kernel does not know who is a
user, so the enforcement that counts is the registrar's policy in the
agent that creates accounts: a registrar that gives a user a
debit-normal account lets that user vouch for assets that never
arrived.

| Event | The authority must hold |
|---|---|
| a transfer | the rule over its entries |
| creating a pending | the rule over its entries: its debtors |
| posting or voiding a pending, before it expires | the owners its credit entries name |
| posting a pending, once expired | refused (`PendingTransferExpired`) |
| voiding a pending, once expired | its creditors' owners, its debtors' owners, or the host marker |
| `CLOSING_DEBIT`, `CLOSING_CREDIT` | also the owner of every account it closes |
| a void | the rule over the void's own mirrored entries: the original's creditors, and its debtors where the void reduces them |
| `IMPORTED` | the host marker, besides the rule |
| account creation | the journal's `registrar` |
| every event | at least one owner of an account it touches |

- **Two-phase payments: the payee consents.** Creating a pending
  carries its debtors' authority, which takes the hold. Posting or
  voiding it needs the authority of the owners its credit entries
  name, so the payee captures or releases the reservation and the
  payer cannot claw it back. *This is a decision the owner may
  overturn;* the alternative is the rule over the pending's entries,
  which would make the payer consent instead.
- **Reservations expire, as TigerBeetle's do.** Without expiry a payee
  who never finalizes would hold the payer's funds for ever. *Also a
  decision the owner may overturn.*
  - A `PENDING` transfer carries a `timeout`, required and nonzero
    (`PendingTimeoutMustBeNonzero`); every other transfer carries none
    (`TimeoutReservedForPendingTransfer`).
  - It expires at its kernel timestamp plus its timeout. The kernel's
    time is the timestamp it stamps each event with, from the host's
    batch timestamp; it reads no clock.
  - Before expiry, posting or voiding needs the payee, as above.
  - At or after expiry, a post is refused (`PendingTransferExpired`),
    and a void needs only its payer, or its payee, or the host marker
    alone. The kernel does not void on its own: the host or either
    side does.
  - **The expiry saturates:** a reservation expires at
    `timestamp.saturating_add(timeout)`, so `timeout = u64::MAX` never
    expires before the last timestamp. Only the payer can choose that,
    since the reservation is authorized by its debtors; the payee then
    holds it until it posts or voids, as before expiry existed.
  - **An imported finalization carries the host's own stamp,** and
    expiry is judged at that stamp, so a host can post a reservation
    past its expiry by importing an earlier timestamp (one that still
    postdates the accounts). `IMPORTED` needs the host marker, so this
    is the host's to decide, as every imported timestamp is.
  - **A post can still be refused near the overflow:** it adds the
    amount to the payee's Settled side, and past `u64::MAX` that is
    `OverflowsBalance`. A void only releases Pending amounts, so it
    stays the reservation's exit. A balance that close to the range's
    end is not one a currency's smallest unit reaches in practice.
- **Every event acts for someone.** A balanced transfer that moves
  value has a debit, which needs its owner already; the last row
  refuses the rest, such as a zero credit under an empty authority,
  which would restamp an account and spend an external id. Zero
  amounts stay legal, since closing an empty account is a zero-amount
  `CLOSING_DEBIT`. What remains is that an account's owner may restamp
  another account's timestamp with a zero credit to it, which only
  moves the floor `ImportedTimestampMustPostdateAccount` checks.
- **A reduction has its owner present.** Every entry that lowers a
  flagged account's net is on its reducing side and needs its owner,
  and no post or void lowers one (holds, above). So the owner who can
  make the balance proof a confidential model asks for is always
  present when one is needed.
- A missing owner is `Unauthorized`. `IMPORTED` without the marker is
  `ImportedRequiresHost`, which closes F15 in the kernel.
- **The kernel authorizes after loading accounts,** so a caller learns
  that an account exists, or is closed, before `Unauthorized`. This is
  deliberate: inside a space every caller is authenticated.

## `LedgerState`: point reads and writes (D4)

```rust
pub trait LedgerState {
    type Value: ValueModel;
    fn get_account(&self, id: &AccountId) -> Option<Account<Self::Value>>;
    fn put_account(&mut self, account: Account<Self::Value>);
    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<Self::Value>>;
    fn put_transfer(&mut self, transfer: Transfer<Self::Value>);
    fn get_journal(&self, id: &JournalId) -> Option<Journal>;
    fn external_id_seen(&self, id: &ExternalId) -> bool;
    fn mark_external_id(&mut self, id: &ExternalId);
    fn transfer_voided(&self, id: &TransferId) -> bool;
    fn mark_transfer_voided(&mut self, id: &TransferId);
    fn pending_status(&self, id: &TransferId) -> Option<PendingStatus>;
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus);
}
```

- **No `root()` and no oracle:** the host owns roots, proofs and
  witnessed reads.
- **Every access is a point read or write on one key,** never a scan,
  so the host can witness what a step touched.
- **A read the host cannot serve or witness aborts the step.** It
  never returns `None`, which the kernel would take for a missing row:
  a wrong result, not a refusal.
- **The bookkeeping sets** (external ids, voided, pending status) are
  methods, so the host commits them in its maps: a `Marker` row per
  member of a set, a `PendingStatus` row per reservation.
- **One model per store,** as an associated type. **The host writes
  journals;** the kernel only reads them.
- **`StagedLedger` stays** for chain rollback; the host stages
  durability.
- **`MemLedger` is the reference store:** every table in a `BTreeMap`,
  plus an account-history index.

## Records

- **`Account<V>`:** `owner: Owner` replaces `auth_key`: an identity id
  under VOS, a public key standalone. Creation refuses the zero owner
  (`InvalidOwner`); those bytes also encode the Ristretto identity, so
  F13's check survives without a curve operation.
- **`Journal`:** `registrar: Owner` replaces `registrar_auth_key`.
- **`Transfer<V>`** gains `timeout` (on `PENDING` transfers only) and
  loses `signatures`; its timestamp stamps it and
  its entries.
- **`Entry<V>` is `{ account_id, direction, layer, amount, ledger,
  code }`:**
  - `transfer_id` and `journal_id` go: they repeat the transfer's and
    existed only to be checked;
  - `id` goes: no kernel rule addresses an entry, and no host API does
    (VOS's clerk-ledger keys its records by transfer id). An entry is
    its transfer's id and its position;
  - `timestamp` goes, to the transfer's;
  - `ledger` and `code` stay: the client's labels, which zero-sum
    groups by and F2's check compares with the account;
  - `layer` stays, though with two layers it is now implied: an entry
    is on the Pending layer exactly when its transfer is `PENDING`.
    Keeping it costs one validated byte, and dropping it would change
    zero-sum's grouping and every entry constructor for nothing sound.
- **Two layers, Settled and Pending:** the Encumbrance layer is gone
  (D3). Zero-sum per layer meant nothing could move Settled funds into
  it, so it was a parallel book, not collateral set aside from a
  balance; every hold against a balance is a pending reservation, and
  no consumer used it. Collateral is an account of its own, and a
  parallel book is another `ledger`. Its byte, 2, stays reserved.

## Encodings (D3)

Every record a host stores, logs, hashes or signs, and every message
or statement that leaves a space, has one `Codec` encoding:

- **A record leads with its version byte** (`codec::Record`). The
  values inside one carry none: its version fixes their layout, so a
  row never mixes versions.

  | Record | Version | Where |
  |---|---|---|
  | `Account<V>` | 1 | the accounts table; signed standalone |
  | `Transfer<V>` | 1 | the transfers table; signed standalone |
  | `Journal` | 1 | the journals table, which the host writes |
  | `EventResult` | 1 | the host's log of outcomes |
  | `PendingStatus` | 1 | the pending-status set |
  | `Marker` | 1 | a member of the external-id or voided set |
  | `Authorized<T, W>` | 1 | the host's log of inputs |

- **Inside a record:** fields in declaration order; integers
  little-endian; a `bool` as `0` or `1`; an `Option` as `0`, or `1` and
  the value; a `Vec` as a `u32` count and the items; a status as its
  `u32` number; an `Entry` as its six fields; an `Authority` as its
  owners, its optional account set and its host marker.
- **What is hashed or signed is a domain tag, then the record**
  (`codec::Tagged`, `codec::tagged`): `cipher-clerk/account` and
  `cipher-clerk/transfer`, which the `signatures` helper signs, and
  `cipher-clerk/input/transfer` and `cipher-clerk/input/account` for a
  logged input. The two kinds of input share `Authorized`'s layout, so
  the host's log knows each entry's kind; hashed, their tags keep them
  apart. The tag names what the bytes are and the
  version byte after it their layout, so a layout change bumps the
  version and never the tag. No tag is a prefix of another.
- **Decoding refuses bytes encoding never makes:** another version, a
  truncation, a trailing byte, an unknown status or lifecycle code, an
  authority's set out of order, repeated or holding the zero id.
  Readers are bounded takes off the front of the input, the voucher
  parser's style: a forged count runs out of input rather than
  allocating.
- **rkyv is off the hashed, signed and stored paths** (F17). Its
  derives stay behind the `transport` feature, off by default, for
  transports that speak it; the CLI stores `Codec` rows.
- `tests/encodings.rs` pins each record byte for byte, with a version
  other than its own refused, and every status number.

## Where the witness travels

- **One `V::Witness` per event,** beside the transfer and its
  authority: logged with the input, never stored with the record.
- **The kernel never reads it.** It hands it to both checks, each
  called at most once per event, so a model can verify one aggregated
  proof for each part. A post or void has no entries of its own, so
  only the negativity check sees its witness.
- **A confidential model's witness has two parts:**
  - **entry range proofs, checked in `check_zero_sum`,** which alone
    sees the amounts. Without them, a negative amount credited to an
    unflagged account drains it. The zero-sum itself needs no witness:
    the commitments are summed homomorphically;
  - **balance proofs, checked in `check_non_negative`:** one per net
    the event reduced, showing it is still non-negative. The
    account's owner, present by the rule above, makes it from the
    blindings it tracks. A net the event did not reduce needs none,
    which is why the kernel reports `reduced`.
- **A plain model passes `()`,** which `Authorized::new` fills in.

## Statuses

`EventStatus`, numbered as listed in the code. Each number is part of
the encoding and pinned (`tests/encodings.rs`); numbers of retired
statuses stay reserved. `EventStatus::ALL` lists every status, and
`code`/`from_code` convert.
- **Fields:** `IdMustNotBeZero`, `JournalIdMustNotBeZero`,
  `LedgerMustNotBeZero`, `EntriesMustNotBeEmpty`, `InvalidOwner`.
- **Existence:** `AccountNotFound`, `TransferNotFound`,
  `JournalNotFound`, `AccountIdAlreadyExists`,
  `TransferIdAlreadyExists`, `TransferAlreadyVoided`.
- **Two-phase:** `PendingIdMustBeSet`, `PendingIdMustNotBeSet`,
  `PendingTransferNotMarkedPending`, `PendingTransferAlreadyPosted`,
  `PendingTransferAlreadyVoided`, `PendingFlagRequiresPendingLayer`,
  `PendingFinalizationMustHaveNoEntries`,
  `PendingFinalizationMustNotVoid`, `PendingLayerRequiresPendingFlag`,
  `PendingTimeoutMustBeNonzero`, `TimeoutReservedForPendingTransfer`,
  `PendingTransferExpired`.
- **Consistency:** `AccountsMustHaveSameJournal`,
  `EntryLedgerMismatch`, `VoidEntriesMustMirror`,
  `VoidMustNotBeTwoPhase`.
- **Authority:** `Unauthorized`, `ImportedRequiresHost`.
- **Amounts and closing:** `UnbalancedTransfer`,
  `BalanceMustNotBeNegative`, `OverflowsBalance`, `InvalidWitness` (a
  missing or malformed proof, not a false statement),
  `BalancesMustBeZeroOnCreate`, `DebitAccountAlreadyClosed`,
  `CreditAccountAlreadyClosed`, `ClosingRequiresNoPendingBalance`.
- **Idempotency and chains:** `ExternalIdAlreadyUsed`,
  `LinkedEventFailed`, `LinkedChainOpen`.
- **Timestamps:** `TimestampMustBeZero`,
  `ImportedTimestampMustBeNonzero`,
  `ImportedTimestampMustPostdateAccount`.

Gone:
- `InvalidSignature` and `SignatureCountMismatch` become the
  `signatures` helper's `SignatureError`;
- `InvalidAmount`, `RangeCheckFailed` and `BlindingMismatch` go with
  the Pedersen model;
- `DuplicateEntryId` and `EntryTransferIdMismatch` go with the entry
  fields;
- `InvalidAuthKey` becomes `InvalidOwner`.

## The `signatures` helper

Feature `signatures`; the kernel never calls it. `Signed<T>` carries an
event and `(AuthKey, Signature)` pairs over its signing payload, the
event's domain tag (`cipher-clerk/transfer`, `cipher-clerk/account`)
followed by its `Codec` encoding, version byte first. `Signed::authority` verifies
every pair, refuses the identity key (F13), and returns the authority
of the keys that signed; which owners the event needs is the kernel's
rule, so the signers follow no order.

The payload is the event as submitted, timestamp included: zero for a
transfer the kernel stamps, the caller's own for an `IMPORTED` one,
which the signature therefore covers (F15 in the standalone path). To
recompute a stored transfer's payload, a verifier zeroes its timestamp
unless it is `IMPORTED`.

## Payments between spaces (D5)

Outside the kernel, in `conventions` and `payment`; the kernel applies
both halves as ordinary transfers.

```rust
pub type SpaceId = [u8; 32];                // crate::ids
pub enum Flow { Outgoing, Incoming }        // codes OUTGOING = 500, INCOMING = 501
pub struct PseudoAccount { pub flow: Flow, pub journal: JournalId, pub peer: SpaceId, pub currency: u32 }
// PseudoAccount::outgoing_to(journal, peer, currency), ::incoming_from(journal, peer, currency)
// .id(), .open(operator), PseudoAccount::of(&account) -> Option<Self>

pub struct Payment {                        // version 1, tag cipher-clerk/payment
    pub from_space: SpaceId, pub to_space: SpaceId, pub sequence: u64,
    pub currency: u32, pub amount: Value, pub recipient: AccountId,
}
// Payment::external_id(): both halves' dedup key
pub fn send(here, sequence, payer, outgoing, recipient, amount, id) -> Result<(Transfer, Payment), PaymentError>;
pub fn receive(here, sender, payment, incoming, recipient, id) -> Result<Transfer, PaymentError>;
```

- **A pseudo-account is one space's running balance with a peer,** in
  one currency, one direction and one journal: `outgoing_to(B)` is what this space
  owes B, a credit-normal liability; `incoming_from(A)` is what A owes
  it, a debit-normal asset. Its row carries its flow in `code`, the
  peer in `user_data` and the currency in `ledger`.
- **Its id is derived** from its flow's code, its journal, its peer and
  its currency (the first 16 bytes of a BLAKE2b hash under
  `cipher-clerk/pseudo-account-id`), so the host reads it by key and
  `PseudoAccount::of` refuses a decoy: a row whose id, code, normal
  side, journal, peer or currency disagree with each other. A space
  keeps a pair per peer and currency in every journal whose accounts
  pay or are paid across spaces; since a host's tables key accounts by
  id alone, the journal in the id is what lets two journals each hold
  one. A payment moves through its payer's or recipient's journal's
  pair.
- **It belongs to the space's operator.** `incoming_from` is
  debit-normal, which the ownership convention gives only to a party
  trusted to vouch that an asset arrived; `outgoing_to` is the
  operator's obligation. Pseudo-accounts are moved by the agent on an
  authenticated message, never by an operator signature (F9).
- **It refuses pushes** (`CREDITS_NEED_OWNER`), and `PseudoAccount::of`
  refuses a row without the flag. Otherwise any user of A could credit
  `outgoing_to(B)` with a plain transfer, outside any payment, and A's
  window would exceed B's until the operator voided the stray.
- **Space A's half** (`send`): debit the payer, credit
  `outgoing_to(B)`. The destination and the currency come from the
  outgoing row. The transfer needs the payer's authority and the
  operator's, since `outgoing_to` refuses pushes: the agent gives the
  operator's as it sends the message. So only the agent builds
  payments, which is the intent: a client cannot move `outgoing_to(B)`
  without a message going out beside it.
- **Space B's half** (`receive`): debit `incoming_from(A)`, credit the
  recipient, under the operator's authority. `sender` is the space the
  agent-pair transport authenticated, and a message whose `from_space`
  is any other is refused (`NotFromSender`): otherwise a third space
  could make B debit what A owes it. It also refuses a payment
  addressed to another space (`ForAnotherSpace`), from B itself
  (`SameSpace`), through the wrong pseudo-account, to an account other
  than the one named, in another currency, or of nothing.
- **Pseudo-accounts are only the space's side** (`PseudoAccountAsParty`).
  Both halves carry the operator's authority, which owns every
  pseudo-account. A payer that is one would pay out of nothing; a
  recipient that is one, such as B's `outgoing_to(A)`, would move B's
  side of the pair while A's moves too, so the pair's windows would
  never reconcile again. Refusing is not enough on its own: A has
  already debited its payer into `outgoing_to(B)`. What keeps the
  windows matching is the refusal and then the agent's booking of the
  payment into suspense (below), which grows `incoming_from(A)` by the
  same amount.
- **The recipient takes a push** (`RecipientRefusesPushes`): B's half
  carries no authority of the recipient's owner, so it credits only a
  credit-normal account that does not refuse pushes. A payment refused
  for that also goes to suspense.
- **Deduplication is the external-id set.** Both halves carry
  `Payment::external_id()`, a BLAKE2b hash of `(from_space, to_space,
  sequence)` under `cipher-clerk/external-id/payment`. B refuses a
  second delivery of a sequence, whatever else it says, as
  `ExternalIdAlreadyUsed`; A refuses to send a second payment under a
  sequence it used. The key binds `to_space` too, which is always B at
  B, so it is B's `(from_space, sequence)` set and lets A keep a
  sequence per destination.
- **Clients stay out of that namespace.** A client that could choose a
  raw external id could spend a payment's id before the payment
  arrives, and B would refuse the payment. A host that admits client
  idempotency keys derives their ids with
  `conventions::client_external_id(client, key)`, under a domain of
  its own, which also keeps two clients' keys apart.
- **B trusts A until the window settles:** the windows over both
  spaces' pseudo-accounts net the sum (`settlement`).

## Settlement windows (D5)

Feature `settlement`; pure functions over rows.

```rust
pub struct Anchor { pub window: u64, pub root: [u8; 32] }  // a point of a space's root chain
pub struct NetFlow {                        // version 1, tag cipher-clerk/net-flow
    pub from_space: SpaceId, pub to_space: SpaceId, pub currency: u32,
    pub anchor_i: Anchor, pub anchor_j: Anchor,
    pub net: i128,                          // positive: from_space owes to_space
}
pub struct Reads {                          // one pseudo-account at the two anchors
    pub at_i: Option<Account<Value>>,       // None: proven absent at anchor_i
    pub at_j: Account<Value>,
}
pub fn window(space: SpaceId, anchor_i: Anchor, anchor_j: Anchor,
              reads: &[Reads]) -> Result<NetFlow, WindowError>;
pub fn reconcile(a: &NetFlow, b: &NetFlow) -> Result<(), ReconcileError>;
```

- **The statement:** what `space` owes its peer over the window is how
  much more its `outgoing_to(peer)` rows grew than its
  `incoming_from(peer)` rows on the Settled layer, between the rows
  read at `anchor_i` and at `anchor_j`, summed over every journal that
  holds one.
- **An account absent at `anchor_i` counts from zero.** A journal, or a
  pair created lazily, may first exist inside the window; its whole
  balance at `anchor_j` grew in it. Without this, a payment through a
  pair created after `anchor_i` would sit in the pair's baseline from
  the next window on and be netted in none, while the peer's statement
  counts it, so no window from `anchor_i` would reconcile.
- **Absence must be witnessed, never asserted.** The input says it:
  `at_i: None` is the host's claim that it proved the account absent
  against `anchor_i`'s root (the VOS tree's batch proof proves
  non-inclusion). The library cannot tell a proof from a claim; a row
  claimed absent that exists counts its whole balance, which is the
  host's lie, and the peer's statement refuses to pair with it.
- **A lone half counts.** A journal may hold an `outgoing_to` without
  its `incoming_from`, or the reverse; the twin, absent at both
  anchors, moved nothing and is left out. An account read at
  `anchor_i` is read at `anchor_j` too: accounts are never deleted, so
  `Reads` has no way to say otherwise.
- **Which accounts exist is the host's to witness:** in every journal it
  reads both pseudo-accounts the peer and the currency derive, and
  leaves out only those absent at `anchor_j`. One left out that exists
  skews the net, and `reconcile` refuses the pair unless the peer's
  statement is skewed by the same amount.
- **No free inputs.** `space` and the two anchors are what the host
  binds: the space whose state it read and the anchors it read the
  rows against. Everything else comes from the rows: `to_space` from
  their `user_data`, `currency` from their `ledger`, the direction of
  each from its `code`.
- **Rows that disagree are refused:** no rows (`NoRows`); not a
  pseudo-account, or a decoy whose id does not derive from what it
  claims (`NotAPseudoAccount`); an account given twice
  (`RowRepeated`); another peer or currency, a read at `anchor_i` of
  another account than its read at `anchor_j`, or an account whose
  owner changed between the anchors (`RowsDisagree`); a row at
  `anchor_j` older than at `anchor_i` (`RowsOutOfOrder`); a peer that
  is the space itself (`SameSpace`); and anchors whose windows do not
  increase (`AnchorsOutOfOrder`).
- **An anchor names its window,** so two spaces' statements, each over
  its own root chain, can be paired. Its root is what the JAM agent
  checks against the space's anchor sequence.
- **`reconcile` is the JAM agent's bilateral check:** each statement's
  destination is the other's source, the currency agrees, both cover
  the same windows, and the nets cancel (`checked_add` to zero). The
  agent then moves the net between the spaces' aggregates, and must
  refuse one that would take an aggregate below zero, the backstop of
  the tier-1 trust boundary.
- **The nets cancel only at a consistent cut.** A payment A sent before
  its `anchor_j` that B credited after its own leaves the two statements
  apart by its amount, and `reconcile` refuses them; the window from
  the same start to a later anchor, once B has credited it, reconciles.
  Which cuts spaces settle at (for instance, holding new sends near a
  boundary until the peer acknowledges every payment of the window) is
  VOS's protocol: it decides *when* a window closes, and the JAM
  agent's last settled anchor decides *from where* (below).
- **Pseudo-accounts stay cumulative.** A space books what the JAM
  agent moved in accounts of its own (its reserve, a receivable from
  the agent), never back into its pseudo-accounts: an entry that
  cleared `outgoing_to(B)` would count in the next window as a payment
  from B, and both statements would net it, so the agent would move it
  back. Only payments move pseudo-accounts.
- **`SettlementClaim` is gone in its favour:** a claim was a clerk's
  signature over a number it chose (F5), with no sequence (F10). What a
  space proves now is its window's net, bound to its anchors, in the
  proof VOS's attestable method makes.
- **`settlement` stays behind its feature.** It is sound as a pure
  function, so it could be a default module; nothing turns on it, and
  the feature keeps the default build to what every host needs.

## What the agents must enforce

The window statement is safe only beside rules the library cannot
check, because they need state across statements, the transport, or
policy. The Clerk agent in each space and the JAM settlement agent
carry them:

- **The sender is the transport's** (Clerk agent). `receive` takes the
  space the agent-pair transport authenticated and refuses a message
  claiming another source; the agent passes the authenticated origin,
  never a field of the message.
- **Windows are consecutive per pair** (JAM agent). For each
  `(A, B, currency)` the agent keeps the last settled `anchor_j`, and
  accepts a pair of statements only if their `anchor_i.window` is that
  window. `reconcile` is stateless: without the rule, a pair that
  settled windows 1 to 3 could present 2 to 3 and move the aggregates
  a second time. The agent also checks each anchor's root against the
  space's anchor sequence.
- **Window numbers follow one schedule** (VOS). An anchor's window is a
  number on a shared schedule derived from JAM time, never a counter
  each space keeps, or two spaces' "window 7" would name unrelated
  spans.
- **Only payments move pseudo-accounts** (Clerk agent). The agent holds
  the operator's authority, which owns every pseudo-account, so any
  other transfer it applied under that authority could debit
  `incoming_from(A)` into a user's account, minting, or push into
  `outgoing_to(B)` outside a payment. It applies no transfer that
  touches a pseudo-account but a payment's two halves.
- **The payer is the client's own account** (Clerk agent). `send`'s
  transfer carries the operator's authority beside the payer's, and
  that authority covers every account the operator owns: a payer that
  is the operator's vault would pay out of the bank's assets on the
  client's request. `send` refuses a pseudo-account as payer; the other
  operator accounts are the agent's to refuse, and the agent narrows
  the authority to the payer and `outgoing_to(B)` with `limited_to`.
- **No void of a payment** (Clerk agent). Voiding a sent payment
  mirrors it as a credit to the payer and a debit of `outgoing_to(B)`,
  which A's operator alone may authorize after B has credited the
  recipient, shrinking A's window against B's. The agent refuses
  `void_of` on any transfer that touches a pseudo-account; a reversal
  is a payment the other way.
- **B's exposure is a window's worth of credits** (Clerk agent). B
  credits a spendable balance on A's word until the window settles, so
  a fabricated or unbacked payment costs B what it credited. The agent
  bounds it with a per-peer exposure cap, or holds inbound credits as
  reservations until the window reconciles. Under the payee-consent
  rule only the recipient (or, once expired, the payer or the host)
  posts a reservation, so "post on settlement" needs the host to post a
  reservation it created itself, or the credit to land in a suspense
  account first; the agent's design decides, and may feed one kernel
  rule back.
- **An undeliverable payment goes to suspense and bounces** (Clerk
  agent). A has debited its payer before B sees the message, so B's
  refusal alone leaves the windows apart for good. Every authentic
  payment (from the transport's sender, for B, under a sequence not
  yet credited) that `receive` refuses because of its recipient is
  received into a suspense account instead: a recipient that is a
  pseudo-account (`PseudoAccountAsParty`), refuses pushes
  (`RecipientRefusesPushes`), holds another currency
  (`CurrencyMismatch`), is closed, or is missing. `incoming_from(A)`
  then still grows and the windows match, and the payment is returned
  as a new payment from B to the payer. A library `bounce` helper can
  follow once the suspense account's convention is fixed.

## Predicates over an account row (D6)

`predicates::{balance_at_least, balance_at_most, balance_within}`:
pure functions of one `Account<Value>` row, over its available balance
(`Account::available`, the Settled net less the holds against it), so
funds a reservation holds never count and a reservation for the account
counts only once posted. A statement built on one discloses only its
answer; the credential format, and the anchor the row was read at, are
VOS's attestation primitive's. They replace `disclosure`, whose
statements compared values the prover supplied (F5).

## Its tests

`tests/kernel/` states every rule above once, as functions generic over
a `Model` (a `ValueModel` the harness can build amounts and witnesses
for), and `spec!` runs each for `Value`. A second model adds one line
to `spec!`. Beside the rules they pin the surface: the exact point keys
a transfer reads and writes on a key-value store holding `Codec` rows,
one authority form, one value width, and a witness that is not `()`
meeting the nets an event reduced. `tests/encodings.rs` pins the
encodings; `tests/payments.rs` runs payments between two spaces' stores
and pins the message and its ids; `tests/settlement.rs` computes and
reconciles their windows and pins the `NetFlow`; `tests/predicates.rs`
checks the predicates on rows the kernel left holds in.

The VOS fit check (`fit/`, its own workspace) runs the kernel as an
agent would: the same scripts natively and as a PVM guest on the
interpreter VOS master pins, compared byte for byte; a recording store
showing each event touches only point keys it names; the guest linking
no hash or curve function; the heap per event; and fuzzing under
`panic = "abort"`. The book's "Running inside VOS" has its numbers.
