# Privacy commands

Privacy-preserving flows mapped to the layer chapters:

| Layer | Subcommand group |
|---|---|
| L2 graph privacy | `shielded seal` / `shielded open` / `shielded list` |
| L3 metadata | `fmd clue-key` / `fmd detection-key` |
| L3 payee | `stealth address` |
| Audit | `audit export` |

Settlement between spaces is the library's `settlement::window` and
`settlement::reconcile`, over the pseudo-accounts payments move
through; the CLI has no command for it yet.

## Local note pool (L2)

Alice moves value from a transparent account into the clerk's note
pool, minting a note for Bob; Bob later opens it into a transparent
account:

```sh
cipherclerk -p clerkA shielded seal alice bob 250
cipherclerk -p clerkA shielded list
cipherclerk -p clerkA shielded open <commit-prefix> bob
```

## Stealth addresses (L3 payee)

Bob publishes an unlinkable Bech32m address per channel:

```sh
cipherclerk -p clerkB stealth address bob --index 7
# → cclerk1pkr2052tw...
```

## FMD keys (L3 metadata)

Bob hands out a detection key scoped to one address:

```sh
cipherclerk -p clerkB fmd detection-key bob \
    --address "$ADDR" \
    --precision 8 \
    --out dk_for_addr.bin
```

For a single wallet-level FMD identity, omit `--address`:

```sh
cipherclerk -p clerkB fmd clue-key bob --out ck.bin
cipherclerk -p clerkB fmd detection-key bob --precision 8 --out dk.bin
```

This uses the standard form (capability-separable per precision).

## Audit

Full-viewing-key handoff for a regulator (decrypts everything;
cannot sign):

```sh
cipherclerk -p clerkB audit export bob
```
