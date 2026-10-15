# Payments between spaces

Two ledger directories are two spaces. A payment leaves space A as a
message beside the transfer that debits the payer; space B credits the
recipient on receipt. Each space states its net over a window between
two anchors, and the two statements settle each other.

The CLI stands in for what VOS provides:
- **the transport:** `pay` writes the message to a file, and
  `receive --from` names the sender the agent-pair transport would
  have authenticated;
- **the anchors:** `anchor <window>` records a window number on the
  schedule the spaces share, a stand-in root (a hash of the space's
  account rows), and every pseudo-account row as read there;
- **the JAM agent:** `reconcile` checks two spaces' statements.

## A payment

```sh
SA=$(cipherclerk -p ./a space); SB=$(cipherclerk -p ./b space)
BOB=$(cipherclerk -p ./b account id bob)

cipherclerk -p ./a anchor 1; cipherclerk -p ./b anchor 1
cipherclerk -p ./a pay alice --to "$SB" --recipient "$BOB" 100 -o pay-1.hex
cipherclerk -p ./b receive pay-1.hex --from "$SA"
```

- `pay` runs `payment::send`: it debits alice and credits A's
  `outgoing_to(B)`, signed by alice and the operator, since that
  pseudo-account refuses pushes, and acting only for those two
  accounts: the operator's authority reaches no other account it owns.
  The sequence is A's next for B. The space is saved before the message
  is written, so a message never leaves without its debit.
- `receive` runs `payment::receive`: it debits B's `incoming_from(A)`
  and credits bob, signed by the operator alone and acting only for
  `incoming_from(A)`.
- Each pseudo-account opens on first use, so a space holds only the
  halves it has used. Only `pay` and `receive` move one: every other
  command refuses a pseudo-account, and a payment is never voided but
  paid back the other way.
- B credits a payment once: a second delivery is refused as
  `ExternalIdAlreadyUsed`, a message whose source is not the sender as
  `NotFromSender`, one naming one of B's pseudo-accounts as recipient
  as `PseudoAccountAsParty`, and one for an account that refuses pushes
  as `RecipientRefusesPushes`.
- **The CLI books no suspense.** A payment B refuses because of its
  recipient (one of B's pseudo-accounts, an account that refuses
  pushes, another currency, a closed account, or one that does not
  exist) stays debited in A and uncredited in B, so the two spaces'
  windows stay apart from then on. A VOS agent books it into a
  suspense account and pays it back
  ([Running inside VOS](../integration/vos.md)).
- `pay` takes only a client's account as payer: it adds the operator's
  authority, so it refuses an account the operator owns, such as a
  vault.
- Saving writes each file whole and renames it into place, the
  external-id set before the balances, so after a crash a payment B
  credited is never credited again.

## A settled window

```sh
cipherclerk -p ./a anchor 2; cipherclerk -p ./b anchor 2
cipherclerk -p ./a window "$SB" 1 2 -o a.hex     # net 70: A owes B
cipherclerk -p ./b window "$SA" 1 2 -o b.hex     # net -70
cipherclerk reconcile a.hex b.hex
```

`window` runs `settlement::window` over each pseudo-account with the
peer, read at both anchors. One opened inside the window is absent at
the first anchor, which the CLI's complete record of that anchor's
rows stands in for proving, and counts from zero. `reconcile` runs
`settlement::reconcile`: the spaces pair, the currency and the windows
agree, and the nets cancel.

The nets cancel only at a consistent cut. A payment A sent before its
anchor that B credited after its own leaves the window apart, and
`reconcile` refuses it; the window from the same start to a later
anchor, once B has credited it, settles.
