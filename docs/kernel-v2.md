# The v0.2 kernel surface

The kernel's public shape under D1, D2 and D4 of
`docs/viability-plan.md`, settled before the port. `src/kernel_v2/`
builds it as a test-only prototype that uses only `core` and `alloc`
and none of the v0.1 kernel.

## `ValueModel`: the amount seam (D1)

```rust
pub trait Codec: Sized {           // canonical bytes, read off the front of input
    fn encode(&self, out: &mut Vec<u8>);
    fn decode(input: &mut &[u8]) -> Option<Self>;  // None: bytes encode never makes
}

pub trait ValueModel: Codec + Clone + PartialEq + Debug {
    type Witness: Codec;           // one per event, logged with it; () when plain
    const ENCODED_LEN: usize;      // every value encodes to this width
    fn zero() -> Self;
    fn add(&self, rhs: &Self) -> Option<Self>;   // None: out of range
    fn sub(&self, rhs: &Self) -> Option<Self>;
    fn check_zero_sum(entries: &[Entry<Self>], w: &Self::Witness) -> Result<(), Status>;
    fn check_non_negative(nets: &[Net<'_, Self>], w: &Self::Witness) -> Result<(), Status>;
}

pub struct Net<'a, V> {            // a flagged account's touched layer, after the deltas
    pub account: AccountId, pub layer: Layer, pub normal: Direction,
    pub balance: &'a BalancePair<V>,
    pub reduced: bool,             // moved against its normal side by this event
}
```

- **The kernel touches amounts only through the model:**
  - zero-sum, once per event, over all its entries;
  - deltas, through `add` and `sub`; `None` is `OverflowsBalance`;
  - negativity, once per event, over every touched layer of every
    flagged account.
- **`Witness: Codec` now:** the host logs every input with its
  witness, so the first VOS use encodes it, and a bound added later
  would change every implementor. `Codec` is the seed of D3's shared
  encoding.
- **A fixed width** keeps records that hold values at fixed layouts.
- **Naming:** the type keeps `Value`, which users write; the trait is
  `ValueModel`, as the plan calls an instance a model.

**The only model shipped is `Value(u64)`:**
- `Witness = ()`; 8 bytes, little-endian;
- zero-sum adds each `(ledger, layer)` group in `u128`, so it cannot
  overflow;
- `BalancePair<Value>::net(normal) -> i128` is `dr − cr` when
  debit-normal and `cr − dr` when credit-normal; below zero is
  `BalanceMustNotBeNegative`;
- a balance side past `u64::MAX` is `OverflowsBalance`.

## `Authority`: who each event acts for (D2)

```rust
pub type Owner = [u8; 32];
pub struct Authority { owners: Vec<Owner>, host: bool }  // sorted, unique, never zero
// Authority::of(ids), ::host(), .with_host(), .is_host()
// .controls(&account) for an account, .holds(&id) for a registrar

pub struct Authorized<T, W = ()> { pub event: T, pub authority: Authority, pub witness: W }
pub type TransferEvent<V> = Authorized<Transfer<V>, V::Witness>;
pub struct EventResult { pub timestamp: u64, pub status: Status }  // timestamp 0 if refused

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
- **`controls` takes the account record,** so an optional account set
  ("this app may move A but not B") lands inside it with D3: control
  becomes "owner held, and the account named when a set is present".
  Amount limits ("up to 100") stay an agent guard, not a kernel rule.
- **The host marker** allows only the host-only operation, `IMPORTED`.
  It confers no owner, so a mislabelled client input never gains every
  account; the host names the owners it acts for.
- **`Authorized`, not `(Transfer, Authority)`,** because the witness
  travels with each event too. Plain callers write
  `Authorized::new(transfer, authority)`.

**The rule: every entry needs its account owner's authority, except a
credit to a credit-normal account.** That credit is a push payment
into a liability or equity account, which its owner need not accept.

| Entry | Effect | Owner needed |
|---|---|---|
| debit, debit-normal | an asset grows | yes: its owner vouches it arrived |
| debit, credit-normal | a deposit is spent | yes |
| credit, debit-normal | an asset shrinks | yes |
| credit, credit-normal | a push payment | no |

- **Debits alone are not enough** (F25): a user debits their own
  wallet and credits the bank's cash, or debits their own asset and
  credits someone else's.
- **Reducing entries alone are not enough:** debiting the bank's cash
  and crediting a wallet would fabricate a deposit.
- So issuance needs the bank, a withdrawal needs the user and the
  bank, a payment between wallets needs only the payer, and moving an
  asset between holders needs both.
- Every layer an event reduces then has its owner present, who can
  supply the proof a confidential model asks for.

| Event | The authority must hold |
|---|---|
| a transfer | the rule over its entries |
| `CLOSING_DEBIT`, `CLOSING_CREDIT` | also the owner of every account it closes |
| a void | the rule over the void's own mirrored entries: the original's creditors, and its debtors where the void reduces them |
| posting or voiding a pending | the rule over the stored pending's entries |
| `IMPORTED` | the host marker, besides the rule |
| account creation | the journal's `registrar` |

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
  methods, so the host commits them in its maps.
- **One model per store,** as an associated type. **The host writes
  journals;** the kernel only reads them.
- **`StagedLedger` stays** for chain rollback; the host stages
  durability.

## Records

- **`Account<V>`:** `owner: Owner` replaces `auth_key`: an identity id
  under VOS, a public key standalone. Creation refuses the zero owner
  (`InvalidOwner`); those bytes also encode the Ristretto identity, so
  F13's check survives without a curve operation.
- **`Journal`:** `registrar: Owner` replaces `registrar_auth_key`.
- **`Transfer<V>`** loses `signatures`; its timestamp stamps it and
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
    groups by and F2's check compares with the account.

## Where the witness travels

- **One `V::Witness` per event,** beside the transfer and its
  authority: logged with the input, never stored with the record.
- **The kernel never reads it.** It hands it to both checks, each
  called once per event, so a model can verify one aggregated proof
  for each part.
- **A confidential model's witness has two parts:**
  - **entry range proofs, checked in `check_zero_sum`,** which alone
    sees the amounts. Without them, a negative amount credited to an
    unflagged account drains it. The zero-sum itself needs no witness:
    the commitments are summed homomorphically;
  - **balance proofs, checked in `check_non_negative`:** one per
    flagged account and layer the event reduced, showing the new net
    is non-negative. Its owner, present by the rule above, makes it
    from the blinding it tracks. A layer only credited on its normal
    side grew and needs none, which is why the kernel reports
    `reduced`.
- **A plain model passes `()`,** which `Authorized::new` fills in.

## Statuses

The port's full set; D3 pins their codes.
- **Fields:** `IdMustNotBeZero`, `JournalIdMustNotBeZero`,
  `LedgerMustNotBeZero`, `EntriesMustNotBeEmpty`, `InvalidOwner`.
- **Existence:** `AccountNotFound`, `TransferNotFound`,
  `JournalNotFound`, `AccountIdAlreadyExists`,
  `TransferIdAlreadyExists`, `TransferAlreadyVoided`.
- **Two-phase:** `PendingIdMustBeSet`, `PendingIdMustNotBeSet`,
  `PendingTransferNotMarkedPending`, `PendingTransferAlreadyPosted`,
  `PendingTransferAlreadyVoided`, `PendingFlagRequiresPendingLayer`,
  `PendingFinalizationMustHaveNoEntries`,
  `PendingFinalizationMustNotVoid`.
- **Consistency:** `AccountsMustHaveSameJournal`,
  `EntryLedgerMismatch`, `VoidEntriesMustMirror`.
- **Authority:** `Unauthorized`, `ImportedRequiresHost`.
- **Amounts and closing:** `UnbalancedTransfer`,
  `BalanceMustNotBeNegative`, `OverflowsBalance`, `InvalidWitness` (a
  missing or malformed proof, not a false statement),
  `BalancesMustBeZeroOnCreate`, `DebitAccountAlreadyClosed`,
  `CreditAccountAlreadyClosed`.
- **Idempotency and chains:** `ExternalIdAlreadyUsed`,
  `LinkedEventFailed`, `LinkedChainOpen`.
- **Timestamps:** `TimestampMustBeZero`,
  `ImportedTimestampMustBeNonzero`,
  `ImportedTimestampMustPostdateAccount`.

Gone:
- `InvalidSignature` and `SignatureCountMismatch` move to the
  `signatures` helper;
- `InvalidAmount`, `RangeCheckFailed` and `BlindingMismatch` go with
  the Pedersen model;
- `DuplicateEntryId` and `EntryTransferIdMismatch` go with the entry
  fields;
- `InvalidAuthKey` becomes `InvalidOwner`.

## The prototype

`src/kernel_v2/` adds a single-event kernel (no chains, pending
transfers or voids); `KvLedger`, a `LedgerState` over one
`BTreeMap<Vec<u8>, Vec<u8>>` keyed by table tag and id, holding
`Codec` rows and logging every key it reads or writes; and `Listed`,
a test model whose witness is not `()`. Its tests:
- **apply one plain two-entry transfer** under its owners' authority,
  and assert the result's timestamp, the balances and nets, the
  encoding round trip and the exact keys: one transfer read, two
  account reads, two account writes, one transfer write;
- **pin the rule:** the asset drain and the fabricated deposit
  refused; a push payment on the payer alone; a withdrawal on both;
- **pin the rest:** `IMPORTED` without the marker, under the marker
  alone, at zero and before an account's timestamp; `CLOSING_CREDIT`
  without the creditor; creation without the registrar, against a
  zero registrar and with a zero owner; an overdraft, an overflow and
  an unbalanced transfer;
- **carry a `Listed` witness through `apply_batch`** and its encoding:
  the kernel reports a credited layer as not reduced and a debited one
  as reduced, and a wrong witness is `InvalidWitness`.

The module's files build for `riscv32imac-unknown-none-elf`.

## Open question for the owner

May a payee void a pending transfer alone? Under the rule, posting or
voiding a pending needs its payer, since the pending's debit is
theirs.
