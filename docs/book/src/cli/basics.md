# CLI basics

The `cipherclerk` binary (workspace member `cipherclerk-cli`) is a
showcase wrapper around the library, backed by a CSV state file at
`--path`. It demonstrates the full library surface and is the
quickest way to drive end-to-end flows.

> **Production note.** The CLI's CSV state layer is reload-on-every-
> command demo glue; it is **not** a deployment target. Real
> deployments implement [`LedgerState`] against a real KV store.

## Bootstrap

```sh
cipherclerk -p ./mystate init
```

Creates a journal with a freshly-generated registrar key. State
lives in `./mystate/` (ledger CSVs + secrets + an oracle).

## Accounts

```sh
cipherclerk -p ./mystate account create alice
cipherclerk -p ./mystate account create vault --kind asset --currency USD

# Print the IVK pubkey (hex) — share with senders.
cipherclerk -p ./mystate account ivk-pk alice

# Print the clerk's pubkey (hex) — used by other clerks for cross-clerk receive.
cipherclerk -p ./mystate clerk-pubkey
```

Default account is a `Liability` (the "user owes us" pattern).
`--kind asset` for vaults; `--kind expense`/`revenue`/`equity` for
the rest of the chart of accounts.

## Money in, money around, money out

```sh
# Deposit 1000 to alice (creates a kernel transfer from vault → alice).
cipherclerk -p ./mystate deposit alice 1000

# Transfer 250 alice → bob.
cipherclerk -p ./mystate transfer alice bob 250

# Two-phase: reserve, then post or void.
cipherclerk -p ./mystate pending alice bob 250 --out reserve.id
cipherclerk -p ./mystate post $(cat reserve.id)
# OR
cipherclerk -p ./mystate void $(cat reserve.id)

# Multi-currency exchange (4-entry form, optional --fee for FX revenue).
cipherclerk -p ./mystate exchange alice 100 USD bob 95 EUR --fee 5

# Close an account (final transfer + sets CLOSED flag).
cipherclerk -p ./mystate close alice carol 100
```

## Reading

```sh
cipherclerk -p ./mystate balance alice
cipherclerk -p ./mystate history alice
cipherclerk -p ./mystate state-root
cipherclerk -p ./mystate list                 # all accounts
cipherclerk -p ./mystate notes-list           # all L2 notes
cipherclerk -p ./mystate voucher-inspect file.bin
```

## REPL

For repeated commands, drop into a session:

```sh
cipherclerk -p ./mystate repl
```

Each line is parsed as a regular subcommand and dispatched against
held state. `:save` writes to disk, `:quit` exits with auto-save,
`:exit` exits without saving, `:help` lists builtins.

→ The privacy commands (cross-clerk, shielded, FMD, stealth, audit,
disclosure, settlement) are in [Privacy
commands](privacy.md).
