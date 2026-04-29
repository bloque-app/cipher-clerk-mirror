//! CipherClerk CLI showcase.
//!
//! Walks through bootstrapping a journal, creating accounts, posting
//! transfers with hidden amounts, and reading balances + paginated
//! history — all backed by CSV files on disk.
//!
//! ```text
//!   cipherclerk init
//!   cipherclerk account create alice --kind asset --code 100
//!   cipherclerk account create bob   --kind liability --code 200
//!   cipherclerk transfer alice bob 100
//!   cipherclerk balance alice
//!   cipherclerk history alice --limit 20
//!   cipherclerk list
//! ```

mod state;

use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use cipher_clerk::prelude::*;
use state::State;

/// Local CLI mirror of `AccountKind` for clap's ValueEnum derive.
/// Shipped at the CLI layer so we don't put a clap dep on the lib.
#[derive(Clone, Copy, ValueEnum)]
enum CliKind {
    Asset,
    Liability,
    Equity,
    Revenue,
    Expense,
}

impl From<CliKind> for AccountKind {
    fn from(c: CliKind) -> Self {
        match c {
            CliKind::Asset     => AccountKind::Asset,
            CliKind::Liability => AccountKind::Liability,
            CliKind::Equity    => AccountKind::Equity,
            CliKind::Revenue   => AccountKind::Revenue,
            CliKind::Expense   => AccountKind::Expense,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "cipherclerk",
    version,
    about = "Confidential double-entry ledger CLI showcase"
)]
struct Cli {
    /// Path to the ledger directory (created on first use).
    #[arg(short, long, default_value = "./ledger")]
    path: PathBuf,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Bootstrap a fresh journal in the ledger directory.
    Init {
        /// Application-defined journal code (e.g. tenant id).
        #[arg(long, default_value_t = 1)]
        code: u16,
    },
    /// Account-management subcommands.
    #[command(subcommand)]
    Account(AccountCmd),
    /// Apply a transfer from one account to another.
    ///
    /// Semantics: debits `from`, credits `to`. For two customer-style
    /// liability accounts (the default), this means `from`'s balance
    /// decreases and `to`'s increases — the natural consumer-banking
    /// flow. The kernel requires the debited account holder to sign.
    Transfer {
        /// Account name being debited (must exist).
        from: String,
        /// Account name being credited (must exist).
        to: String,
        /// Plaintext amount. The CLI commits and hides it on write.
        amount: u64,
    },
    /// Introduce new value into the ledger by funding an account from
    /// the vault. Models real-world flows like fiat → stablecoin: the
    /// clerk's asset reserve grows (vault dr+) and the customer's
    /// liability balance grows (clerk now owes them that much).
    /// Created automatically by `init` as account "vault".
    Deposit {
        /// Account to credit (must exist).
        account: String,
        /// Amount to deposit.
        amount: u64,
    },
    /// Authorize a payment without settling it (two-phase first leg).
    /// Posts entries on `Layer::Pending`. Note: this puts the source's
    /// pending-layer balance into a hold, which trips the
    /// non-negative flag — `pending` requires the source account to
    /// have been created with `--allow-negative`.
    Pending {
        from: String,
        to: String,
        amount: u64,
    },
    /// Finalize a prior `pending` by releasing its hold and posting
    /// to `Layer::Settled`. Pass any unique prefix of the pending
    /// transfer's id (12 chars usually suffices).
    Post {
        pending_id_prefix: String,
    },
    /// Cancel a prior `pending` by releasing its hold without
    /// settling. Pass any unique prefix of the pending transfer's id.
    Void {
        pending_id_prefix: String,
    },
    /// Cross-currency exchange via a 4-entry transfer that satisfies
    /// the kernel's per-(ledger, layer) zero-sum invariant for *each*
    /// currency independently.
    ///
    /// Posts: debit `from`, credit `vault-{from-currency}`, debit
    /// `vault-{to-currency}`, credit `to`. The destination vault is
    /// auto-created if missing. Both `from` and the destination vault
    /// are debited, so both must sign.
    Exchange {
        /// Source account (debited in its own currency).
        from: String,
        /// Destination account (credited in its own currency).
        to: String,
        /// Amount given up in `from`'s currency.
        from_amount: u64,
        /// Amount received in `to`'s currency.
        to_amount: u64,
    },
    /// Show the current balance for an account.
    Balance {
        name: String,
    },
    /// Page through transfer history for an account, newest first.
    History {
        name: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// List every account in the journal.
    List,
}

#[derive(Subcommand)]
enum AccountCmd {
    /// Create a new account in the journal.
    ///
    /// Defaults to `liability` — the standard bank-customer pattern,
    /// where the account holds money the clerk owes its user. Pick
    /// `asset` for vault-style accounts (clerk's reserves, escrows).
    Create {
        name: String,
        #[arg(long, value_enum, default_value_t = CliKind::Liability)]
        kind: CliKind,
        /// Application-defined account-type code (kernel does not
        /// interpret it). Defaults to BankCode::Checking (100).
        #[arg(long, default_value_t = 100)]
        code: u16,
        /// Currency / sub-ledger tag — ISO 4217 for fiat (e.g.
        /// 840 = USD, 978 = EUR), pick a higher namespace for crypto
        /// or your own assets. Two accounts with different currency
        /// values cannot transact directly.
        #[arg(long, default_value_t = 840)]
        currency: u32,
        /// Allow this account to go negative. Default: false (kernel
        /// enforces non-negativity via the BALANCE_MUST_NOT_BE_NEGATIVE
        /// flag — overdrafts are rejected).
        #[arg(long, default_value_t = false)]
        allow_negative: bool,
    },
}

fn main() -> Result<()> {
    let args = Cli::parse();
    let mut state = State::load(&args.path).context("load state")?;

    match args.cmd {
        Cmd::Init { code } => {
            init(&mut state, code)?;
            state.save(&args.path).context("save state")?;
        }
        Cmd::Account(AccountCmd::Create { name, kind, code, currency, allow_negative }) => {
            account_create(&mut state, &name, kind, code, currency, allow_negative)?;
            state.save(&args.path).context("save state")?;
        }
        Cmd::Transfer { from, to, amount } => {
            transfer(&mut state, &from, &to, amount)?;
            state.save(&args.path).context("save state")?;
        }
        Cmd::Deposit { account, amount } => {
            deposit(&mut state, &account, amount)?;
            state.save(&args.path).context("save state")?;
        }
        Cmd::Pending { from, to, amount } => {
            pending(&mut state, &from, &to, amount)?;
            state.save(&args.path).context("save state")?;
        }
        Cmd::Post { pending_id_prefix } => {
            post_or_void(&mut state, &pending_id_prefix, true)?;
            state.save(&args.path).context("save state")?;
        }
        Cmd::Void { pending_id_prefix } => {
            post_or_void(&mut state, &pending_id_prefix, false)?;
            state.save(&args.path).context("save state")?;
        }
        Cmd::Exchange { from, to, from_amount, to_amount } => {
            exchange(&mut state, &from, &to, from_amount, to_amount)?;
            state.save(&args.path).context("save state")?;
        }
        Cmd::Balance { name } => show_balance(&state, &name)?,
        Cmd::History { name, limit } => show_history(&state, &name, limit)?,
        Cmd::List => list_accounts(&state)?,
    }
    Ok(())
}

/// Reserved name prefix for per-currency standing vault accounts.
const VAULT_PREFIX: &str = "vault-";

/// Compute the standing vault name for a currency. Pretty-prints the
/// currency symbol when ISO 4217 recognizes it, falls back to the
/// numeric ledger id otherwise.
fn vault_name(currency: u32) -> String {
    match Iso4217::from_ledger_id(currency) {
        Some(c) => format!("{VAULT_PREFIX}{c:?}"),
        None => format!("{VAULT_PREFIX}{currency}"),
    }
}

fn init(state: &mut State, code: u16) -> Result<()> {
    if state.journal_id.is_some() {
        bail!("ledger already initialized; delete the directory to start over");
    }
    let registrar = Keypair::generate();
    let journal = state.ledger.bootstrap_journal(registrar.public, code);
    state.journal_id = Some(journal);
    state.registrar_secret = Some(registrar.secret);
    println!("initialized journal {} (code {})", hex::encode(journal.0), code);

    // Bootstrap a USD vault as the default standing account; further
    // currencies get vaults auto-created on first `deposit`/`exchange`.
    ensure_vault(state, Iso4217::USD.as_ledger_id())?;
    Ok(())
}

/// Look up (or create) the standing vault asset account for a given
/// currency. Idempotent — returns the existing one if present, else
/// generates a keypair, builds an asset account with `BankCode::Vault`,
/// kernel-creates it, and inserts into the name + secrets indexes.
/// Vaults intentionally don't carry `BALANCE_MUST_NOT_BE_NEGATIVE` —
/// they're the asset side and may legitimately shrink during exchanges.
fn ensure_vault(state: &mut State, currency: u32) -> Result<Account> {
    let name = vault_name(currency);
    if let Some(id) = state.names.get(&name).copied() {
        return state
            .ledger
            .accounts
            .get(&id.0)
            .cloned()
            .ok_or_else(|| anyhow!("`{name}` in name index but missing in ledger"));
    }
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized — run `cipherclerk init` first"))?;
    let registrar = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;
    let kp = Keypair::generate();
    let vault =
        Account::open(AccountKind::Asset, journal, kp.public, currency, BankCode::Vault);
    let create = CreateAccount::signed(vault.clone(), registrar);
    let results = cipher_clerk::apply_account_creations(
        &mut state.ledger,
        &[create],
        &mut state.oracle,
        timestamp_seed(),
    );
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected vault creation for `{name}`: {:?}", results[0].status);
    }
    state.names.insert(name.clone(), vault.id);
    state.secrets.insert(vault.id.0, kp.secret);
    println!("created standing vault account `{name}` ({})", hex::encode(vault.id.0));
    Ok(vault)
}

fn account_create(
    state: &mut State,
    name: &str,
    kind: CliKind,
    code: u16,
    currency: u32,
    allow_negative: bool,
) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized — run `cipherclerk init` first"))?;
    if name.starts_with(VAULT_PREFIX) {
        bail!("`{VAULT_PREFIX}*` names are reserved for standing vault accounts");
    }
    if state.names.contains_key(name) {
        bail!("account named `{name}` already exists");
    }
    let registrar = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing — re-init"))?;
    let kp = Keypair::generate();
    let kind: AccountKind = kind.into();
    let mut account = Account::open(kind, journal, kp.public, currency, code);
    if !allow_negative {
        account = account.with_flags(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE);
    }
    let create = CreateAccount::signed(account.clone(), registrar);
    let results = cipher_clerk::apply_account_creations(
        &mut state.ledger,
        &[create],
        &mut state.oracle,
        timestamp_seed(),
    );
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected account creation: {:?}", results[0].status);
    }
    state.names.insert(name.to_string(), account.id);
    state.secrets.insert(account.id.0, kp.secret);
    let currency_label = Iso4217::from_ledger_id(currency)
        .map(|c| format!("{c:?}"))
        .unwrap_or_else(|| format!("ledger={currency}"));
    println!(
        "created {kind:?} `{name}` ({}, {currency_label}, code={code})",
        hex::encode(account.id.0),
    );
    Ok(())
}

fn transfer(state: &mut State, from: &str, to: &str, amount: u64) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(from)?.clone();
    let to_acc = state.account_by_name(to)?.clone();
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{from}`"))?
        .clone();

    let amt = state.oracle.commit(amount);
    let t = Transfer::builder(journal)
        .debit(&from_acc, Layer::Settled, amt)
        .credit(&to_acc, Layer::Settled, amt)
        .signed_with(&[(&from_acc, &from_secret)]);
    let transfer_id = t.id;

    let results = state.ledger.apply_batch_with_openings(
        &[t],
        &mut state.oracle,
        timestamp_seed(),
    );
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!("kernel rejected transfer: {:?}", r.status);
    }
    println!(
        "transferred {amount} from `{from}` to `{to}` (transfer {}, ts {})",
        hex::encode(transfer_id.0),
        r.timestamp,
    );
    Ok(())
}

fn deposit(state: &mut State, account: &str, amount: u64) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized — run `cipherclerk init` first"))?;
    if account.starts_with(VAULT_PREFIX) {
        bail!("cannot deposit into a vault account");
    }
    let target = state.account_by_name(account)?.clone();
    let vault = ensure_vault(state, target.ledger)?;
    let vault_secret = state
        .secrets
        .get(&vault.id.0)
        .ok_or_else(|| anyhow!("no secret on file for the vault account"))?
        .clone();

    let amt = state.oracle.commit(amount);
    let t = Transfer::builder(journal)
        .debit(&vault, Layer::Settled, amt)
        .credit(&target, Layer::Settled, amt)
        .signed_with(&[(&vault, &vault_secret)]);
    let transfer_id = t.id;

    let results = state.ledger.apply_batch_with_openings(
        &[t],
        &mut state.oracle,
        timestamp_seed(),
    );
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!("kernel rejected deposit: {:?}", r.status);
    }
    println!(
        "deposited {amount} → `{account}` (transfer {}, ts {})",
        hex::encode(transfer_id.0),
        r.timestamp,
    );
    Ok(())
}

fn exchange(
    state: &mut State,
    from: &str,
    to: &str,
    from_amount: u64,
    to_amount: u64,
) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(from)?.clone();
    let to_acc = state.account_by_name(to)?.clone();
    if from_acc.ledger == to_acc.ledger {
        bail!(
            "exchange requires accounts in different currencies; use `transfer` for same-currency moves"
        );
    }
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{from}`"))?
        .clone();
    let from_vault = ensure_vault(state, from_acc.ledger)?;
    let to_vault = ensure_vault(state, to_acc.ledger)?;
    let to_vault_secret = state
        .secrets
        .get(&to_vault.id.0)
        .ok_or_else(|| anyhow!("no secret on file for vault `{}`", vault_name(to_acc.ledger)))?
        .clone();

    let from_amt = state.oracle.commit(from_amount);
    let to_amt = state.oracle.commit(to_amount);

    // Four entries; per-currency zero-sum holds independently.
    let t = Transfer::builder(journal)
        .debit(&from_acc, Layer::Settled, from_amt)
        .credit(&from_vault, Layer::Settled, from_amt)
        .debit(&to_vault, Layer::Settled, to_amt)
        .credit(&to_acc, Layer::Settled, to_amt)
        .signed_with(&[(&from_acc, &from_secret), (&to_vault, &to_vault_secret)]);
    let transfer_id = t.id;

    let results =
        state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!("kernel rejected exchange: {:?}", r.status);
    }
    let from_label = Iso4217::from_ledger_id(from_acc.ledger)
        .map(|c| format!("{c:?}"))
        .unwrap_or_else(|| from_acc.ledger.to_string());
    let to_label = Iso4217::from_ledger_id(to_acc.ledger)
        .map(|c| format!("{c:?}"))
        .unwrap_or_else(|| to_acc.ledger.to_string());
    println!(
        "exchanged {from_amount} {from_label} from `{from}` for {to_amount} {to_label} into `{to}` (transfer {}, ts {})",
        hex::encode(transfer_id.0),
        r.timestamp,
    );
    Ok(())
}

fn pending(state: &mut State, from: &str, to: &str, amount: u64) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(from)?.clone();
    let to_acc = state.account_by_name(to)?.clone();
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{from}`"))?
        .clone();

    let amt = state.oracle.commit(amount);
    let t = Transfer::builder(journal)
        .flags(TransferFlags::PENDING)
        .debit(&from_acc, Layer::Pending, amt)
        .credit(&to_acc, Layer::Pending, amt)
        .signed_with(&[(&from_acc, &from_secret)]);
    let pending_id = t.id;

    let results =
        state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!("kernel rejected pending: {:?}", r.status);
    }
    let prefix = &hex::encode(pending_id.0)[..12];
    println!(
        "pending {amount} from `{from}` to `{to}` (id {}, ts {}) — finalize with `post {prefix}` or `void {prefix}`",
        hex::encode(pending_id.0),
        r.timestamp,
    );
    Ok(())
}

fn post_or_void(state: &mut State, pending_id_prefix: &str, is_post: bool) -> Result<()> {
    use cipher_clerk::ids::TxTemplateId;
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let pending = find_transfer_by_prefix(&state.ledger, pending_id_prefix)?;

    // Collect debited accounts in first-appearance order.
    let mut debited: Vec<AccountId> = Vec::new();
    for e in &pending.entries {
        if e.direction == Direction::Debit && !debited.iter().any(|a| *a == e.account_id) {
            debited.push(e.account_id);
        }
    }
    let secrets: Vec<SecretKey> = debited
        .iter()
        .map(|id| {
            state
                .secrets
                .get(&id.0)
                .cloned()
                .ok_or_else(|| anyhow!("no secret for debited account {}", hex::encode(id.0)))
        })
        .collect::<Result<_>>()?;

    let flags = if is_post {
        TransferFlags::POST_PENDING_TRANSFER
    } else {
        TransferFlags::VOID_PENDING_TRANSFER
    };
    let mut t = Transfer::default();
    t.id = TransferId::random();
    t.journal_id = journal;
    t.tx_template_id = TxTemplateId::random();
    t.correlation_id = t.id;
    t.pending_id = Some(pending.id);
    t.flags = flags;

    let msg = t
        .signing_payload()
        .ok_or_else(|| anyhow!("invalid transfer payload"))?;
    use rand_core::OsRng;
    t.signatures = secrets.iter().map(|sk| sk.sign(&msg, &mut OsRng)).collect();

    let results = state.ledger.apply_batch_with_openings(
        &[t.clone()],
        &mut state.oracle,
        timestamp_seed(),
    );
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!(
            "kernel rejected {}: {:?}",
            if is_post { "post" } else { "void" },
            r.status
        );
    }
    println!(
        "{} pending {} (transfer {}, ts {})",
        if is_post { "posted" } else { "voided" },
        hex::encode(pending.id.0),
        hex::encode(t.id.0),
        r.timestamp,
    );
    Ok(())
}

fn find_transfer_by_prefix(
    ledger: &cipher_clerk::helpers::MemLedger,
    prefix: &str,
) -> Result<Transfer> {
    let bytes = hex::decode(prefix.trim()).map_err(|_| anyhow!("invalid hex prefix"))?;
    let mut hits: Vec<&Transfer> = ledger
        .transfers
        .values()
        .filter(|t| t.id.0.starts_with(&bytes))
        .collect();
    if hits.is_empty() {
        bail!("no transfer found matching `{prefix}`");
    }
    if hits.len() > 1 {
        bail!("ambiguous prefix `{prefix}`: matches {} transfers", hits.len());
    }
    Ok(hits.remove(0).clone())
}

fn show_balance(state: &State, name: &str) -> Result<()> {
    let account = state.account_by_name(name)?;
    let value = state.balance_value(account)?;
    let kind = match account.normal_balance {
        Direction::Debit => "asset",
        Direction::Credit => "liability",
    };
    println!("{name}: {value}  ({kind}, currency {})", account.ledger);
    Ok(())
}

fn show_history(state: &State, name: &str, limit: usize) -> Result<()> {
    let account = state.account_by_name(name)?;
    let page = state.ledger.account_history(&account.id, None, limit);
    if page.transfers.is_empty() {
        println!("{name}: no transfers yet");
        return Ok(());
    }
    println!("{:<12} {:<14} {:<10} {:<10} {:>10}", "TRANSFER", "TIMESTAMP", "FROM", "TO", "VALUE");
    for transfer in &page.transfers {
        let mut from = "?".to_string();
        let mut to = "?".to_string();
        let mut value: u64 = 0;
        for entry in &transfer.entries {
            let n = state.name_by_id(&entry.account_id).unwrap_or("?").to_string();
            match entry.direction {
                Direction::Debit => from = n,
                Direction::Credit => to = n,
            }
            if let Some((v, _)) = state.oracle.openings.get(&entry.amount.0) {
                value = *v;
            }
        }
        let id_short = &hex::encode(transfer.id.0)[..12];
        println!("{:<12} {:<14} {:<10} {:<10} {:>10}", id_short, transfer.timestamp, from, to, value);
    }
    if page.next_cursor.is_some() {
        println!("\n... more results — increase --limit to see them");
    }
    Ok(())
}

fn list_accounts(state: &State) -> Result<()> {
    if state.names.is_empty() {
        println!("no accounts");
        return Ok(());
    }
    println!("{:<16} {:<14} {:<10} {:<10} {:>10}", "NAME", "ID", "KIND", "CURRENCY", "BALANCE");
    for (name, id) in &state.names {
        let account = state.ledger.accounts.get(&id.0).expect("name index → ledger");
        let value = state.balance_value(account).unwrap_or(0);
        let kind = match account.normal_balance {
            Direction::Debit => "asset",
            Direction::Credit => "liability",
        };
        let currency = Iso4217::from_ledger_id(account.ledger)
            .map(|c| format!("{c:?}"))
            .unwrap_or_else(|| account.ledger.to_string());
        println!(
            "{:<16} {:<14} {:<10} {:<10} {:>10}",
            name,
            &hex::encode(id.0)[..12],
            kind,
            currency,
            value,
        );
    }
    Ok(())
}

/// Real systems read a wall-clock ms timestamp; for the demo we step
/// from a fixed epoch using a counter file in the ledger dir would be
/// fine, but a single-shot CLI invocation can't share state between
/// commands. So we just use the current time in ms; the kernel still
/// stamps strictly-monotonic per-event timestamps internally.
fn timestamp_seed() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}
