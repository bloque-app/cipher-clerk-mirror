# The v0.2 kernel surface

The kernel's public shape under D1, D2 and D4 of
`docs/viability-plan.md`, settled before the port. `src/kernel_v2/`
builds it as a test-only prototype that uses only `core` and `alloc`
and none of the v0.1 kernel.

## `ValueModel`: the amount seam (D1)

```rust
pub trait ValueModel: Clone + PartialEq + Debug {
    type Witness;                  // one per event; () when amounts are plain
    const ENCODED_LEN: usize;      // every value encodes to this width
    fn zero() -> Self;
    fn add(&self, rhs: &Self) -> Option<Self>;   // None: out of range
    fn sub(&self, rhs: &Self) -> Option<Self>;
    fn check_zero_sum(entries: &[Entry<Self>], w: &Self::Witness) -> Result<(), Status>;
    fn check_non_negative(nets: &[Net<'_, Self>], w: &Self::Witness) -> Result<(), Status>;
    fn encode(&self, out: &mut Vec<u8>);
    fn decode(bytes: &[u8]) -> Option<Self>;     // None: bytes encode never makes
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
- **A fixed width** keeps records that hold values at fixed layouts.
- **Naming:** a trait and a type cannot share one name. The type keeps
  `Value`, which users write; the trait is `ValueModel`, as the plan
  calls an instance a model.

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
pub struct Authority { owners: Vec<Owner>, host: bool }  // owners sorted, unique
// Authority::of(owners), ::host(), .with_host(), .controls(&owner), .is_host()

pub struct Authorized<T, W = ()> { pub event: T, pub authority: Authority, pub witness: W }
pub type TransferEvent<V> = Authorized<Transfer<V>, V::Witness>;

pub fn apply_batch<S: LedgerState>(
    state: &mut S, events: &[TransferEvent<S::Value>], ts: u64) -> Vec<..>;
pub fn apply_account_creations<S: LedgerState>(
    state: &mut S, events: &[Authorized<Account<S::Value>>], ts: u64) -> Vec<..>;
```

- **The host builds one per event:** under VOS from the logged origin
  and its authority set (the identity, plus role or grant ids such as
  the registrar's); standalone from verified signatures, through the
  `signatures` helper. Sorted owners give it one encoding.
- **The host marker** allows only the host-only operation, `IMPORTED`.
  It confers no owner: the host names the owners it acts for.
- **`Authorized`, not `(Transfer, Authority)`,** because the witness
  travels with each event too. Plain callers write
  `Authorized::new(transfer, authority)`.

**The rules that signatures used to encode:**

| Event | The authority must hold |
|---|---|
| any transfer | the owner of every debited account |
| `CLOSING_CREDIT` | also the owner of every credited account |
| a void | the original's credited owners: the void's debits, since mirroring flips directions, so the first rule covers it |
| posting or voiding a pending | the owners of the stored pending's debited accounts |
| `IMPORTED` | the host marker, besides the rules above |
| account creation | the journal's `registrar` |

A missing owner is `Unauthorized`. `IMPORTED` without the marker is
`ImportedRequiresHost`, which closes F15 in the kernel.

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
- **The bookkeeping sets** (external ids, voided, pending status) are
  methods, so the host commits them in its maps.
- **One model per store,** as an associated type.
- **The host writes journals;** the kernel only reads them.
- **Reads cannot fail.** A host that cannot serve one, such as a JAM
  refine missing a witness, aborts the step.
- **`StagedLedger` stays** for chain rollback; the host stages
  durability.

## Records

- **`Account<V>`:** `owner: Owner` replaces `auth_key`: an identity id
  under VOS, a public key standalone. Creation refuses the zero owner
  (`InvalidOwner`); those bytes also encode the Ristretto identity, so
  F13's check survives without a curve operation.
- **`Journal`:** `registrar: Owner` replaces `registrar_auth_key`.
- **`Transfer<V>`** loses `signatures`; **`Entry<V>`** has
  `amount: V`. Other fields stay; D3 fixes their layouts.

## Where the witness travels

- **One `V::Witness` per event,** beside the transfer and its
  authority: logged with the input, never stored with the record.
- **The kernel never reads it.** It hands it to both checks, each
  called once per event, so a model can verify one aggregated proof.
- **A confidential model needs two kinds of proof in it:**
  - **per entry,** a range proof on the amount. Without one, a
    negative amount credited to an unflagged account drains it on the
    debtor's authority alone. This is why `check_zero_sum` takes the
    witness;
  - **per flagged account and layer the event reduced,** a proof that
    the new net is non-negative, made by the owner from the blinding
    it tracks. A layer only credited on its normal side grew and needs
    none, which is why the kernel reports `reduced`.
- **A plain model passes `()`,** which `Authorized::new` fills in.

## Statuses

- **Added:** `Unauthorized`, `ImportedRequiresHost`, and
  `InvalidOwner` in place of `InvalidAuthKey`.
- **Emitted again:** `OverflowsBalance`.
- **Removed:** `InvalidSignature` and `SignatureCountMismatch` (to the
  `signatures` helper); `InvalidAmount`, `RangeCheckFailed` and
  `BlindingMismatch` (with the Pedersen model).

## The prototype

`src/kernel_v2/` adds a single-event kernel (no chains, pending
transfers or voids); `KvLedger`, a `LedgerState` over one
`BTreeMap<Vec<u8>, Vec<u8>>` keyed by table tag and id, holding
explicit row encodings and logging every key it reads or writes; and
`Listed`, a test model whose witness is not `()`. Its tests:
- **apply one plain two-entry transfer** under the debtor's authority,
  and assert the balances, nets, encoding round trip and exact keys:
  one transfer read, two account reads, two account writes, one
  transfer write;
- **pin the rules:** a debit without its owner; `IMPORTED` without the
  marker and under the marker alone; `CLOSING_CREDIT` without the
  creditor; creation without the registrar and with a zero owner; an
  overdraft, an overflow and an unbalanced transfer;
- **carry a `Listed` witness through `apply_batch`,** where the kernel
  reports a credited layer as not reduced and a debited one as
  reduced.

The module builds for `riscv32imac-unknown-none-elf`.

## Open questions

1. **Naming:** `ValueModel` with `Value(u64)`, or `Value` with another
   name for the plain type.
2. **The host marker:** orthogonal to owners (as built), or a system
   authority that passes every owner check. Orthogonal keeps a
   mislabelled client input from gaining every account; it costs a
   host import naming the owners it debits.
3. **Grants naming one account:** the agent narrows them before it
   builds an owners-only authority (as built), or the authority gains
   an account set. Its fields are private, so the set can come later.
4. **An encoding bound on `Witness`,** needed once `Authorized` is
   logged or sent (D3): add it then, since no shipped model changes, or
   now.
5. **A credit that reduces a flagged debit-normal account** needs no
   authority. The plain model refuses it only below zero; a
   confidential one could not get the owner's proof. Should the rule
   cover every flagged layer an event reduces?
6. **A confidential model's failures:** reuse `UnbalancedTransfer` and
   `BalanceMustNotBeNegative`, or add `InvalidWitness`.
