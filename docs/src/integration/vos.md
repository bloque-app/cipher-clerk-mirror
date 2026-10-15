# Running inside VOS

cipher-clerk is the library the VOS Clerk agent wraps: one agent per
space applies its ledger with the kernel, pays other spaces, and
states its window for settlement. The kernel stays pure; everything
that needs identity, storage, time, transport or proofs is the host's.
This chapter says what the host does, what the agents must enforce,
and what the fit check shows about the kernel running there.

## The trust boundary

- **Inside a space,** its operators are trusted. The agent reads every
  amount; the ledger is operator-readable.
- **Across spaces,** what a space proves is its window's net, bound to
  its anchors. The backstop is the JAM agent's aggregate balance per
  space, which refuses a net that would take an aggregate below zero.
  No space proves its ledger's validity to another; nobody should add
  a transition proof back for that.

## The host's job

### Ingress: evidence becomes an `Authority`

VOS authenticates the origin of each input. The host turns that
evidence into one `Authority` per event and the kernel checks it
against its rule; the kernel checks no signature.

- **Owners:** the origin's identity, plus the role and grant ids it
  holds. The journal's registrar is a role or a grant (a threshold
  registrar is the identity agent's policy).
- **Account set:** a grant that names accounts narrows the authority
  with `limited_to`: "this app may move A, not B".
- **The host marker** (`with_host`) only on system inputs: an
  `IMPORTED` event, or the void of an expired reservation. It confers
  no owner.
- **The log:** the host logs each input as `Authorized<T>`, hashed
  under its tag (`cipher-clerk/input/transfer`,
  `cipher-clerk/input/account`). A client's idempotency key becomes an
  external id through `conventions::client_external_id`, so it cannot
  collide with a payment's.

### Ids and randomness come from the batch

The kernel draws nothing. The agent derives every account, transfer and
journal id it creates from its batch's seed, so every replica agrees,
and passes any rng a helper needs (sealing, key generation). Nothing in
the library reads the OS random source unless the caller passes it or
uses a `helpers` convenience, and a guest has none.

### Storage: committed maps implement `LedgerState`

- **One row per record,** its `Codec` encoding led by its version
  byte: accounts and transfers by id, journals by id (the host writes
  them), a `Marker` row per member of the external-id and voided sets,
  a `PendingStatus` row per reservation.
- **Point reads and writes only.** Every access names one key, so the
  host can witness what a step touched. A read the host cannot serve
  or witness aborts the step; it never answers `None`, which the
  kernel would take for a missing row.
- **Roots are the committed maps'.** The library keeps none.
  `StagedLedger` stays for a linked chain's rollback; durability is the
  host's staging.
- **Time:** the host passes each batch's timestamp from its trusted
  clock. The kernel stamps events from it and reads no clock;
  reservations expire against those stamps.

### Payments between spaces

- **Space A** builds `payment::send` beside the payer's transfer into
  `outgoing_to(B)`. The transfer needs the payer's authority and the
  operator's, since pseudo-accounts refuse pushes, so only the agent
  builds payments. The `Payment` message goes out on the agent-pair
  transport.
- **Space B** applies `payment::receive` under the operator's
  authority, with `sender` set to the origin the transport
  authenticated, never a field of the message. The external-id set
  credits each `(from_space, sequence)` once.

### Attestable methods: the window statement over witnessed rows

- For a pair `(peer, currency)`, the method reads, in every journal,
  the two pseudo-account ids the peer and currency derive, at both
  anchors: the row, or its absence proven against that anchor's root.
  It runs `settlement::window(space, anchor_i, anchor_j, reads)`.
- **Absence is witnessed, never asserted.** An account absent at
  `anchor_i` counts from zero, so a claimed absence of a row that
  exists counts its whole balance again.
- The statement's public output is the `NetFlow`, tagged
  `cipher-clerk/net-flow`: `(from_space, to_space, currency,
  anchor_i, anchor_j, net)`. The space and the anchors are what the
  host binds; everything else comes from the rows.
- A predicate (`balance_at_least` and its kin) over one witnessed
  account row is the same shape: the credential that carries it is
  VOS's attestation primitive's.

### Anchors and settlement

- An anchor is a window number on the schedule the spaces share,
  derived from JAM time, and the space's root at it.
- The JAM agent checks each anchor against the space's anchor
  sequence, pairs two statements with `settlement::reconcile`, moves
  the net between the spaces' aggregates, and refuses an aggregate
  below zero.

## What the agents must enforce

The window statement is safe only beside rules the library cannot
check, because they need state across statements, the transport, or
policy:

- **The sender is the transport's** (Clerk agent): `receive` gets the
  authenticated origin.
- **Windows are consecutive per pair** (JAM agent): for each
  `(A, B, currency)` the agent keeps the last settled `anchor_j` and
  accepts statements only from it. `reconcile` is stateless, so
  without this a settled window could be presented again.
- **Window numbers follow one schedule** (VOS), never a counter each
  space keeps.
- **Only payments move pseudo-accounts** (Clerk agent): the agent holds
  the operator's authority, which owns them, so any other transfer it
  applied could mint from `incoming_from` or push into `outgoing_to`.
  It applies no transfer that touches one but a payment's two halves.
- **The payer is the client's own account** (Clerk agent): `send` adds
  the operator's authority, which covers every account the operator
  owns. The library refuses a pseudo-account as payer but cannot tell
  the operator's other accounts from a client's, so the agent passes
  only an account the client controls, and narrows the authority to
  the payer and `outgoing_to` (`limited_to`).
- **No void of a payment** (Clerk agent): a reversal is a payment the
  other way.
- **B's exposure is a window's worth of credits** (Clerk agent): a
  per-peer cap, or inbound credits held as reservations until the
  window reconciles.
- **An undeliverable payment goes to suspense and bounces** (Clerk
  agent). A has already debited its payer, so B refusing is not
  enough: B books into a suspense account every authentic payment
  `receive` refuses because of its recipient (a pseudo-account, an
  account that refuses pushes, another currency, a closed or missing
  account), so both windows still match, and pays it back to the payer.
- **The cut** at which windows close is VOS's protocol: the nets cancel
  only when every payment one space sent before its anchor the other
  credited before its own.

`docs/kernel-v2.md` states each rule with its reason.

## The fit check

`fit/` runs the kernel as a VOS agent would, depending on nothing of
VOS's agent framework, only on the PVM interpreter and ELF linker VOS
master pins (`vos-pvm`, `vos-pvm-compiler`):

```sh
cargo test --manifest-path fit/Cargo.toml -- --nocapture
```

It builds the guest with the guest recipe of VOS's vos-core branch
(`pvm/guest/`): the `riscv64em-vos` target, which master's actors build
for too (RV64EM, `lp64e`, abort on panic), the standard-program linker
script and the pinned guest toolchain. It links the ELF with
`link_elf_spi` and runs it on master's interpreter as a refine
invocation. A payment below is a two-entry transfer within one space,
from a wallet to a wallet.

| Check | What it shows | Measured |
|---|---|---|
| Host and PVM agree | Every status and every state row, byte for byte, natively and on the PVM, from an optimized and an unoptimized guest build | A scenario of 49 events of every kind, a batch of payments, and 600 arbitrary inputs, 237 of which decode as scripts and run the kernel |
| Witnessable | Every key the kernel touches is a point key its event names, or the row it finalizes or voids names | 196 accesses over 47 events or chains; at most 10 for one |
| No hashing, no curve | The unoptimized guest, whose every reachable function keeps its symbol, links nothing of `blake2`, `digest`, `sha2`, `curve25519-dalek` or `cipher_clerk::crypto` | 0 for any input |
| Heap | The kernel's agent-side heap per event, against a handler's 64 KiB | At most 5.2 KB at peak for any event; 34 allocations and 7.4 KB asked per payment; a batch of 1000 payments peaks at 20.7 KB. The guest's own heap holds its in-guest store, so it is not an agent's |
| Gas | The interpreter's metering of a payment on the guest's own store, including decoding it from the script and writing its rows out | About 175,000 gas per payment |
| No OS randomness | Built with every feature but `helpers`, the library's dependency graph holds no `getrandom` | Asserted on the graph |
| Panic-free | Arbitrary bytes, mutated scripts and arbitrary events, under `panic = "abort"` natively and on the PVM | 15,000 cases per run natively, of which about 5,800 run the kernel (150,000 in a longer run); 600 on the PVM, of which 237 run it |

What it does not show: determinism for every input, as opposed to
the inputs it runs; the host's side (serving witnessed reads from
committed maps, which the guest replaces with an in-guest store); the
cost of proving; and the absence of panics, which fuzzing samples
rather than proves. The helpers beside the kernel do hash: a payment's
external id and a pseudo-account's id are BLAKE2b hashes the agent
computes.
