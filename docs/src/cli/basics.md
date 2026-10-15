# CLI basics

The `cipherclerk` binary drives one space's ledger from the shell.
A ledger directory (`--path`, default `./ledger`) is one space: its
id, one journal, a registrar, an operator and their accounts, kept as
CSV with each row's `Codec` encoding.

The CLI is the space's host. It holds every owner's key and signs each
event with the keys of the owners who act: by default those the
kernel's rule asks for, or the accounts `--by` names. The `signatures`
helper turns the signatures into the event's `Authority`, as a
standalone host does, so the rule's refusals show: a stranger moving
someone's funds, a payer capturing its own reservation.

`examples/demo.sh` runs everything below, and the payments between
spaces of the [next page](spaces.md), checking each refusal.

## A space

```sh
cipherclerk -p ./a init           # prints the space id, journal, registrar, operator
cipherclerk -p ./a info
cipherclerk -p ./a space          # just the space id
```

## Accounts

Accounts open through `Account::open`, which keeps the ownership
convention: a user holds credit-normal accounts (what the ledger owes
them), and only the operator may hold a debit-normal one, whose owner
vouches that its asset grew.

```sh
cipherclerk -p ./a account open alice                  # a liability, for a new user
cipherclerk -p ./a account open alice-eur --currency EUR --owner-of alice
cipherclerk -p ./a account open chuck --allow-negative
cipherclerk -p ./a account open hoard --kind asset     # refused: a user may not hold it
cipherclerk -p ./a account open hoard --kind asset --operator
cipherclerk -p ./a account open shop --refuse-pushes   # credits need the owner too
cipherclerk -p ./a account id alice
cipherclerk -p ./a accounts
```

Accounts may not go negative unless `--allow-negative`. `--operator`
opens an account the operator owns; `--owner-of` shares another
account's owner, and the account is the operator's only when that owner
is. The operator's standing accounts open on first use:
`vault-<currency>` backs deposits, `fx_position-<currency>` and
`fx_revenue-<currency>` carry exchanges, and `outgoing_to-…` and
`incoming_from-…` carry payments between spaces. Only `pay` and
`receive` move those last two; every other command refuses them.

## Moving funds

```sh
cipherclerk -p ./a deposit alice 1000             # a push from the vault, on the operator's authority alone
cipherclerk -p ./a transfer alice chuck 50        # the payer's authority
cipherclerk -p ./a transfer alice chuck 5 --by chuck   # refused: Unauthorized
cipherclerk -p ./a exchange alice alice-eur 100 90 --fee 2
cipherclerk -p ./a close dave alice 10            # drain and close
```

## Two-phase payments

A reservation holds the payer's funds until the payee posts or voids
it. It expires after `--timeout-ms`: then it can no longer be posted,
and the payer may void it too.

```sh
cipherclerk -p ./a pending alice chuck 20         # prints the id
cipherclerk -p ./a post <id> --by alice           # refused: the payee posts
cipherclerk -p ./a post <id>
cipherclerk -p ./a pending alice chuck 30 --timeout-ms 1
cipherclerk -p ./a post <id>                      # refused: PendingTransferExpired
cipherclerk -p ./a void <id> --by alice
```

## Voids

A settled transfer is voided by its mirror, under the authority the
rule asks of the mirror: the original's payee gives the funds back.

```sh
cipherclerk -p ./a reverse <transfer id>
```

A payment between spaces is never voided; it is paid back.

## Reading

```sh
cipherclerk -p ./a balance alice      # available, settled and held
cipherclerk -p ./a history alice --limit 20
cipherclerk -p ./a check alice at-least 900
cipherclerk -p ./a check alice within 900 1000
```

`check` answers a predicate (`predicates::balance_at_least` and its
kin) over the account's available balance: the Settled net less the
holds of reservations against it.

## The shell

```sh
cipherclerk -p ./a repl
```

Each line is a command without the program name. `:save` writes the
state, `:quit` saves and leaves, `:exit` leaves without saving.
