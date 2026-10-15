# Making cipher-clerk a base to build on

This plan turns cipher-clerk into the library the VOS Clerk agent wraps:
- first, an operator-readable ledger with payments and settlement
  across spaces;
- later, if spaces choose it, private payments proven on the device.

It answers the design and implementation review of 2026-10-15 (HEAD
`e9a7b08`). Finding numbers (F1–F24) refer to that review; F25 and
F26 are recorded [below](#f25-a-credit-drains-a-debit-normal-account). Version
2 folds the review of this plan's first version. Work happens on the
local branch `viability`; nothing is published.

**The owner's principle:** VOS builds primitives, and each space chooses
its privacy model. So this library ships the operator-readable ledger
now, keeps a seam for a confidential one, and records the private tier
as postponed rather than dropped.

## What "viable" means

1. **The ledger kernel runs inside a VOS agent as is:**
   - no signature checks;
   - no curve arithmetic or hashing;
   - no randomness;
   - only point reads and writes;
   - deterministic, explicit encodings;
   - statuses, never panics;
   - storage through a trait an agent's committed maps implement;
   - no Merkle roots of its own.
2. **Every statement it defines binds what it claims.** A statement or
   message that leaves a space names its source, its destination and
   its sequence. It is computed from state rows the host can witness,
   never from free inputs.
3. **A payment can cross spaces,** and the sum of payments settles.
4. **The private tier's entry criteria are written down** (Phase 3),
   so resuming it starts from a reviewed checklist.
5. **The docs say what the code does.**

## The trust boundary of the first tier

With plain amounts (D1) and no roots in the library (D4), the validity
of a space's ledger is not provable to another space, by design:
- **inside a space,** its operators are trusted (VOS core model §5);
- **across spaces,** the backstop is the JAM agent's aggregate balance
  per space (core model §12), which must refuse a window's net that
  would take a space's aggregate below zero.

Nobody should re-add a transition proof by reflex: what a space proves
to others is its window's net, bound to its anchors.

## F25: a credit drains a debit-normal account

Found while settling the v2 kernel surface (`docs/kernel-v2.md`).
**High** in any deployment where users own debit-normal accounts.
- **The gap:** the kernel requires signatures from debited accounts
  only (`src/kernel/apply.rs`), and master's `clerk-ledger` pre-gate
  mirrors it. A credit to a debit-normal account reduces it.
  - Mallory debits her own asset account and credits Alice's: only
    Mallory signs, and Alice's asset moves to her.
  - A customer debits their wallet and credits the bank's cash: the
    bank pays out without agreeing.
- **Present in v0.1.1.** The examples and the CLI make user accounts
  credit-normal, but nothing enforces it, and the registrar chooses.
- **v0.1.x mitigation:** the actor refuses to create debit-normal
  accounts for owners other than the operator, and the hazard is
  documented. Fixing the kernel there would change the convention that
  orders signatures by debited account.
- **Fixed in v2** by D2's rule: every entry needs its owner, except a
  credit to a credit-normal account. The fix rests on an ownership
  convention, since the rule trusts a debit-normal account's owner to
  vouch that its asset grew:
  - on a ledger holding deposits, debit-normal accounts belong to a
    party trusted with that, the operator or a custodian, and an
    obligation belongs to its creditor;
  - `conventions::Holder` enforces it for accounts opened through it:
    a `Holder::User` cannot open a debit-normal account;
  - the kernel cannot know who is a user, so "do not give users
    debit-normal accounts" stays a rule for registrars in v2.

## F26: finalization skips the negativity check

Found by the review of Phase 2a. **High** in any deployment with
flagged accounts that both receive and make reservations.
- **The gap:** v0.1.1 checks a flagged account's layers each on its
  own when a pending is created, and not at all when it is posted or
  voided, arguing that a post cannot take Settled below zero. It can,
  once a pending debit is offset by a pending credit.
  - The bank reserves 100 for Alice's never-negative wallet; Alice
    reserves 100 for Dave against it, so her Pending net is 0. Alice
    posts hers, the bank voids its own: every event is accepted, and
    her Settled side ends at debits 100, credits 0.
- **Present in v0.1.1,** and in the kernel master's `clerk-ledger`
  pins (`e9a7b08`), which hands pendings and their finalizers to it.
- **Fixed in v2 by holds, as TigerBeetle has them.** On a flagged
  account a pending entry on the reducing side holds its amount until
  posted or voided, and one on the normal side counts only once posted.
  The kernel keeps the available balance (the Settled net less the
  holds) non-negative, checked when a pending is created and when it is
  posted or voided, with `reduced` taken from the deltas. (The
  Encumbrance layer, a bucket of its own beside it, went with D3.)

## Decisions

- **D1: plain integers, behind a small `Value` seam.**
  - The kernel is generic over a `Value` trait with:
    - `zero`, `add`, `sub`;
    - `check_zero_sum(entries)`;
    - `check_non_negative(balance, witness)`;
    - a canonical encoding;
    - an associated `Witness` type.
    Only three places touch amounts: zero-sum, delta application and
    the negativity check.
  - **The only model shipped** is `Value(u64)`, with `Witness = ()`,
    `i128` nets and `OverflowsBalance` emitted. The kernel's
    vocabulary drops `Amount`.
  - **The oracle-opened Pedersen model is deleted.** It hides nothing
    from the operator, since the node receives every opening. It costs
    curve arithmetic, which JAM lacks.
  - **A confidential account model** (Zether-style: Pedersen balances
    with client range proofs, the operator verifying what it cannot
    open) is a primitive a space could want between "trust the
    operator" and full privacy. `docs/confidential-value.md` writes its
    `Value` instance on one page, to validate the seam, and records it
    as postponed with its requirements:
    - client range proofs;
    - balance-blinding tracking;
    - envelope delivery of blindings;
    - a negativity proof on the debtor's post-balance;
    - the Ristretto precompile;
    - the graph staying visible.
  - The kernel test corpus is parameterized over `Value` once, during
    the port.
- **D2: authority comes from the host, per event.**
  - `apply_batch` takes `&[Authorized<Transfer>]`, each carrying its
    `Authority` and its value witness (`docs/kernel-v2.md`). An
    `Authority` is the set of owners the caller proved control of (VOS:
    the origin's identity, or the accounts its grants name), plus a
    host marker for system inputs.
  - `Account.auth_key` becomes `owner: [u8; 32]`: an identity id under
    VOS, or a public key for standalone use.
  - **The rules, explicit and stricter than the signatures were:**
    - every entry needs its account owner's authority, except a credit
      to a credit-normal account (a push payment). Signatures covered
      debits only, which lets a credit drain a debit-normal account
      (F25);
    - creating a pending transfer applies the rule to its entries, so
      its debtors take the hold; posting or voiding it needs the owners
      its credit entries name, so the payee captures or releases the
      reservation and the payer cannot claw it back. *A decision the
      owner may overturn* for the rule over the pending's entries,
      which would make the payer consent instead;
    - reservations expire, as TigerBeetle's do: a `PENDING` transfer
      carries a required, nonzero `timeout` and expires at its kernel
      timestamp plus it. Before expiry, posting or voiding needs the
      payee; at or after it, a post is refused and a void needs only
      the payer, or the payee, or the host marker. *Also a decision
      the owner may overturn;* without it a payee could hold a payer's
      funds for ever;
    - every event needs at least one owner of an account it touches,
      so a zero credit under an empty authority is refused;
    - a void applies it to its own mirrored entries, so it needs the
      original's creditors, and its debtors where the void reduces
      them;
    - `CLOSING_DEBIT` and `CLOSING_CREDIT` need the owner of every
      account they close: closing an account is its owner's decision;
    - `IMPORTED` is accepted only under the host marker, which closes
      F15 in the kernel.
  - **Account creation** is authorized against the journal's
    registrar, which under VOS is a role or grant. A threshold
    registrar is the identity agent's policy (F9).
  - Schnorr verification survives as an edge helper (feature
    `signatures`) that turns signed transfers into authorities, with
    F13's identity check. The kernel never calls it.
- **D3: explicit encodings.**
  - Every record that is hashed, signed, stored or sent across spaces
    has a fixed layout with a version byte and a domain tag, and test
    vectors are pinned.
  - The voucher parser's bounded-reader helpers become the shared
    encoding utility.
  - rkyv leaves the hashed and signed paths (F17). It stays behind a
    `transport` feature, which today's VOS actors enable; the default
    build omits it.
  - `Authority` and `Authorized` get their encoding here, for the
    host's log of inputs, with the optional account set in
    `Authority`.
  - D3 considers dropping the Encumbrance layer if no consumer names
    a use: holds against a balance are pending reservations, and
    Encumbrance is a parallel book.
  - **Done** (`docs/kernel-v2.md`, "Encodings"):
    - a record leads with its version byte, and its nested values
      carry none; what is hashed or signed is a domain tag naming it,
      then the record, so a layout change bumps the version, never the
      tag;
    - pinned in `tests/encodings.rs`: `Account`, `Transfer`, `Entry`,
      `Journal`, `EventResult`, the `PendingStatus` and `Marker` rows,
      `Authority`, `Authorized`, the signing payloads and every
      `EventStatus` number;
    - `Authority` gains its account set (`limited_to`): control is
      "owner held, and the account named when a set is present";
    - **the Encumbrance layer is dropped:** nothing could move Settled
      funds into it, no consumer named a use, and collateral is an
      account or a reservation. Its byte stays reserved;
    - rkyv is behind `transport`, off by default; the CLI stores
      `Codec` rows.
- **D4: no roots or witnesses in the library.**
  - Remove:
    - `state_root`;
    - the depth-128 SMT in `merkle`;
    - `succinct`;
    - `snapshot`;
    - `kernel::proof`;
    - `refine` (`apply_batch_refine`);
    - `SnapshotLedger`.
  - **The host owns roots, proofs and witnessed reads.**
  - **`LedgerState` loses `root()` and the oracle,** and keeps the
    bookkeeping sets (external ids, voided, pending status) as its own
    methods, so the host commits them.
  - **Kernel access stays point reads and writes,** with no scans, so
    the host can witness it.
  - `StagedLedger` stays, for chain rollback; durability is the host's
    staging.
- **D5: payments and settlement across spaces.**
  - **Pseudo-accounts carry their peer:** `conventions` fixes
    `code = OUTGOING | INCOMING` and the peer space's id in the
    account's data field.
  - **A payment message** (the voucher's successor) is
    `Payment { from_space, to_space, sequence, currency, amount, recipient }`.
    - Space A builds it beside the transfer that debits the payer into
      `outgoing_to(B)`.
    - The agent-pair transport carries it, authenticated by that
      transport.
    - Space B deduplicates it by `(from_space, sequence)`, through the
      external-id set, and credits the recipient from
      `incoming_from(A)` on receipt.
    - B trusts A until the window settles. The library provides both
      halves' transfers and the dedup key.
    - **Done** (`docs/kernel-v2.md`, "Payments between spaces"):
      `conventions::PseudoAccount` (codes 500 and 501, the peer in
      `user_data`, an id derived from flow, peer and currency so a
      decoy is refused, owned by the operator); `payment::Payment`
      (version 1, pinned); `payment::send` and `payment::receive`;
      `Payment::external_id`, a hash of `(from_space, to_space,
      sequence)`, which both halves carry, so B credits a sequence once
      and A sends one once. **Found on the way:** a client choosing a
      raw external id could spend a payment's before it arrives, so
      `conventions::client_external_id` gives client keys a namespace
      of their own, and the host must use it.
  - **The window statement** `settlement::window(reads)`, over each
    pseudo-account's rows at the two anchors, derives `to_space` and
    `currency` from the rows, and refuses rows that disagree.
    - `from_space` and the window come from the anchors the host binds.
    - The attestable's public output is
      `(from_space, to_space, currency, anchor_i, anchor_j, net: i128)`.
    - **No free inputs.**
  - **`settlement::reconcile(a, b)`** is the JAM agent's bilateral
    check: the pair's nets cancel per currency, and the spaces and
    anchors pair.
  - **Done** (`docs/kernel-v2.md`, "Settlement windows"): `window`
    takes the space and the two anchors from the host and everything
    else from the rows, refusing rows that disagree or decoys; an
    `Anchor` names its window, so `reconcile` checks both statements
    cover the same windows; `NetFlow` is version 1, tagged and pinned.
    `SettlementClaim` and `reconcile_multi_peer` are removed in its
    favour, with the CLI's `settle` commands, which D8 replaces.
    **Open:** the nets cancel only at a consistent cut; a payment in
    flight at a boundary makes the window fail to reconcile until a
    later anchor covers its credit. The cut rule is VOS's protocol.
    And pseudo-accounts stay cumulative: a space books what the JAM
    agent moved in other accounts, since an entry clearing a
    pseudo-account would count as a payment in the next window.
  - **From the review of phase 2c,** fixed: `receive` binds the
    transport's authenticated sender; pseudo-accounts refuse pushes
    (`CREDITS_NEED_OWNER`), so no user can wedge a window; their ids
    include the journal, and a window sums a space's journals. Recorded
    for the Clerk and JAM agents, which the library cannot enforce
    (`docs/kernel-v2.md`, "What the agents must enforce"): consecutive
    windows per pair from the last settled anchor; window numbers on
    one JAM-derived schedule; no void of a payment; B's exposure,
    bounded by a cap or by holding inbound credits; undeliverable
    payments to suspense, bounced as payments.
  - **From the check of the multi-journal window,** fixed: a pair
    created between the anchors wedged its window for ever, since its
    first payments landed in its baseline. A pseudo-account the host
    proved absent at `anchor_i` (`Reads::at_i = None`) now counts from
    zero, and a lone half counts without its twin; absence is
    witnessed, never asserted.
  - This resolves F4, F5, F6, F10 and F11. Pseudo-accounts are credited
    by the agent on an authenticated message, never by an operator
    signature (F9).
- **D6: disclosure becomes predicates:** `balance_at_least(account, threshold)`
  and similar pure functions over an account row. The credential
  format belongs to VOS's attestation primitive. The vacuous
  `disclosure::proof` goes (F5).
  - **Done:** `predicates::{balance_at_least, balance_at_most,
    balance_within}` over `Account::available`, the Settled net less
    the holds against it.
- **D7: the private tier is postponed** (the owner's decision):
  - `notes`, `fmd` and `stealth` stay off by default and are marked not
    for value, with the interim fixes of Phase 1;
  - inside one clerk, `notes` hides nothing from the operator (F18),
    and its pool is a prototype (F21). Both are said in the marker;
  - Phase 3's checklist is the entry criteria for resuming.
- **D8: the CLI shrinks to a showcase of the transparent ledger and
  cross-space payments.** The shielded, voucher and old settlement
  commands go; their paths are dead or unsound (F8, F9).

## Phases

Each step:
- leaves `cargo test --workspace` and the no_std builds green;
- is reviewed by an independent reviewer;
- is committed locally.

### Phase 1: soundness fixes on today's API, released as v0.1.1

1. **F2:**
   - `apply_one` rejects unless every entry's `ledger` and `code` equal
     its account's, with `EntryLedgerMismatch`;
   - the transfer-id mismatch it is misused for today gets its own
     status;
   - the same check in `apply_pending_finalize`.
   - Tests:
     - the 1:1 cross-currency conversion refused;
     - a correct two-currency exchange still passes.
2. **F13:** reject the identity key in `verify_signature`, in account
   creation and in `SpendKey::from_bytes`.
3. **F14,** scoped to `Note::commitment`: one canonical-scalar check on
   the host and `pvm-precompile` paths, with a test feeding a scalar in
   `[ℓ, 2^255)` to both. `Amount`'s paths go with D1.
4. **F12:** `verify_with_envelope` and `scan` check
   `Amount::commit(value, blinding) == amount_commit`. VOS's bridge
   uses this path until the re-pin.
5. **F1 (interim):** `notes::proof::check` requires
   `spend_key.public() == note.owner`.
6. **F3 (interim):** refuse duplicate `rho` among created outputs, and
   derive the nullifier over the note commitment under a new domain. A
   test records Faerie Gold as refused within a transaction; across
   transactions it remains a known gap until Phase 3.
7. **F19:**
   - `check_void_mirrors` compares `code`;
   - remove the never-emitted statuses or emit them;
   - `ISSUER` read or removed.
8. **F20:** hedged Schnorr nonces.
9. **F22 and F7's zeroization:**
   - the envelope takes caller-supplied associated data;
   - key and nonce domains split;
   - `FullViewingKey::from_bytes` validates;
   - every secret scalar is zeroized on drop.
10. **Documents:**
    - the self-audit's "no fundamental soundness flaws" and "could
      plausibly run against real money" are withdrawn, citing the
      review;
    - STATUS says which modules are not for value.
11. **Tag `v0.1.1` locally.**
    - Re-pinning VOS's consumers (`actors/clerk-ledger`,
      `actors/clerk-bridge`, the `voucher-check` fixture) to it needs
      the tag published, which is the owner's call.
    - Until then, master's `clerk-ledger` carries its own F2 check, a
      gate in front of the kernel.

### Phase 2: the shape VOS needs (breaking, v0.2.0)

In this order, with each step updating the docs it invalidates:
1. **A trait spike:**
   - `LedgerState` over a key-value map, no_std, the per-event
     `Authority` and the `Value` seam;
   - the shape settled before any test is ported, in
     `docs/kernel-v2.md`.
2. **Deletions:**
   - D4's modules;
   - `voucher`;
   - `settlement::proof`;
   - `disclosure`, all of it;
   - `proof`;
   - their tests.
3. **D1:**
   - the `Value` seam and `Value(u64)`;
   - the Pedersen model deleted;
   - the kernel corpus ported and parameterized over `Value`. No test
     is dropped without a reason in its commit;
   - property tests for zero-sum per currency and layer, negativity,
     two-phase, voids and chains;
   - `docs/confidential-value.md`.
4. **D2:**
   - the per-event `Authority`;
   - `owner`;
   - the explicit authority rules;
   - `IMPORTED` under the host marker;
   - the `signatures` helper.
5. **D3:** encodings with version bytes, domain tags and pinned
   vectors; rkyv behind `transport`. *Done.*
6. **D5 and D6:**
   - the conventions;
   - `Payment` and both halves' transfers;
   - the dedup key;
   - `settlement::window` and `reconcile`;
   - the predicates.

   *Done,* with the cut rule for windows open (D5).
7. **D8:** the CLI on the new API, with a two-space payment and a
   settled window as its showcase.

   *Done:* a ledger directory is one space and the CLI its host,
   signing for the owners who act; accounts open with their holders;
   transfers, reservations with expiry, voids and predicates; `pay`,
   `receive`, `anchor`, `window` and `reconcile` between two spaces.
   The shielded, FMD, stealth and audit commands go: the shielded ones
   ran, but their pool did not survive a reload, and one process held
   every key and opening (F18). `cli/tests/showcase.rs` and
   `examples/demo.sh` run it.
8. **The VOS fit check,** a test crate that does not depend on
   vos-core:
   - **host and PVM agree:** the same batch natively and on
     `riscv64em-javm`, with state bytes and statuses compared byte for
     byte;
   - **witnessable:** a recording `LedgerState` asserts the kernel
     touched only point keys;
   - **cheap:** the counts of hashes and curve operations in the kernel
     are asserted zero; allocations and bytes per transfer are measured
     against a stated heap budget;
   - **panic-free:** fuzz the kernel with arbitrary transfer bytes
     under `panic = "abort"`;
   - **steps:** a step count under master's pinned `vos-pvm`
     interpreter if it is reachable; otherwise the counts above stand
     in, said as such.

   *Done* (`fit/`, and the book's "Running inside VOS" for the
   numbers). `vos-pvm` is reachable without vos-core, so the guest runs
   on it as a refine invocation; the target is VOS's `riscv64em-vos`,
   the name `riscv64em-javm` now goes by. The interpreter reports gas,
   not steps: about 175,000 per payment, decoding and dumping
   included. The hash and curve counts are zero by construction: the
   unoptimized guest links no hash or curve function at all.

### Phase 3: the private tier (postponed; entry criteria)

A design document, reviewed before any code, must settle:
1. **Spend authorization without an embedded curve.** The M31 and
   Poseidon2 circuit has no embedded curve for Sapling's
   re-randomizable signature. Cost these and choose one:
   - the device proves, with `ak = Poseidon(ask)`;
   - a non-native signature verified in the circuit;
   - per-note one-time hash-based spend keys, which give delegated
     proving with hash-only circuits.
2. **Owner binding without curve operations:**
   - an owner commitment `Poseidon(ak, nk, d)` inside the note
     commitment, proven in the circuit;
   - `pk_d` kept outside it for key agreement and checked by the
     recipient on receipt (F8);
   - the circuit never touches `pk_d`.
3. **`rho` fixed by the protocol** (position, or a consumed note's
   nullifier), and nullifiers scoped to the pool's id (F3).
4. **Fixed-shape actions** of one spend and one output, padded with
   dummies:
   - 64-bit range checks on every output and sum;
   - the asset inside the commitment, and the fee's asset named.
5. **A transaction digest** over:
   - the anchor;
   - the nullifiers;
   - the commitments;
   - the ciphertext hash;
   - the fee;
   - the transparent legs;
   - the pool's id.

   The authorization signs it and the proof binds it.
6. **Outgoing ciphertext** under `ovk`, so a sender recovers its own
   outputs.
7. **The pool's ingress order:**
   - verify the proof;
   - check every nullifier unseen and the anchor in the window;
   - apply everything atomically;
   - define the anchor window and the age an old anchor leaks.
8. **Poseidon2 on the PVM:**
   - the cost per permutation;
   - the tree's depth and incremental frontier;
   - whether VOS needs a Poseidon2 precompile.
9. **Deposits and withdrawals** as kernel transfers on a pool
   pseudo-account the agent owns:
   - a deposit is authorized by the depositor's `Authority`;
   - a withdrawal is authorized by the proof and the digest.
10. **Recovery:**
    - every key derived from one seed;
    - the lost-phone case;
    - no rotation, and what a compromised `ask` means.
11. **Equivalence and refusals:**
    - the reference check is bit-identical with the circuit, with
      shared vectors;
    - the refused cases:
      - Faerie Gold;
      - a sender spending back;
      - a double spend;
      - an anchor out of the window;
      - a fee mismatch;
      - a ciphertext-hash mismatch;
      - an overflow;
      - a wrong pool;
      - a mismatched owner on receipt.
12. **Cross-space shielded payments** are out of scope (withdraw,
    settle, deposit) unless one pool spans spaces.

### Phase 4: the document sweep

- README, STATUS, PLAN, CHANGELOG and the book say what the code does.
- `docs/architecture/vos-integration` is rewritten for D2, D4 and D5.

*Done,* with the version at 0.2.0, untagged. The VOS page is the
book's [Running inside VOS](src/integration/vos.md), since the v0.1
pages went with the voucher.

## Out of scope here

All of these are VOS's:
- the attestable methods;
- anchors and the JAM agent, including its refusal of a negative
  aggregate;
- the identity agent and origins;
- the prover and its masking;
- the relay layer;
- the Clerk agent itself.

## Risks

- **Porting the kernel corpus** to plain values and per-event
  authority is most of Phase 2's effort. Each port must keep its
  test's intent.
- **The `Value` seam's witness parameter** must be right now. A later
  confidential model cannot add it without changing the kernel's
  signature.
- **Phase 1 reaches VOS only when the tag is published and the
  consumers re-pin.**
