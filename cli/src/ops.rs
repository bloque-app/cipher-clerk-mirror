//! One space's ledger: accounts, transfers, reservations, voids and
//! predicates.

use anyhow::{Result, anyhow, bail};

use cipher_clerk::conventions::{Holder, PseudoAccount};
use cipher_clerk::predicates::{balance_at_least, balance_at_most, balance_within};
use cipher_clerk::prelude::*;

use crate::currency::currency_display;
use crate::state::{SpaceMeta, State};

/// Names the CLI gives the operator's standing accounts, which users
/// may not take.
pub const RESERVED: [&str; 5] = [
    "vault-",
    "fx_position-",
    "fx_revenue-",
    "outgoing_to-",
    "incoming_from-",
];

pub fn init(state: &mut State, code: u16, space: Option<SpaceId>) -> Result<()> {
    if state.space.is_some() {
        bail!("ledger already initialized; delete the directory to start over");
    }
    let id = space.unwrap_or_else(|| {
        let mut id = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut id);
        id
    });
    let registrar = state.new_owner();
    let operator = state.new_owner();
    let journal = state
        .ledger
        .bootstrap_journal(JournalId::from_os_rng(), registrar, code);
    state.space = Some(SpaceMeta {
        id,
        journal,
        registrar,
        operator,
    });
    println!("initialized space {}", hex::encode(id));
    println!("  journal   {} (code {code})", hex::encode(journal.0));
    println!("  registrar {}", hex::encode(registrar));
    println!("  operator  {}", hex::encode(operator));
    Ok(())
}

pub fn info(state: &State) -> Result<()> {
    let space = state.space()?;
    println!("space     {}", hex::encode(space.id));
    println!("journal   {}", hex::encode(space.journal.0));
    println!("registrar {}", hex::encode(space.registrar));
    println!("operator  {}", hex::encode(space.operator));
    println!("accounts  {}", state.names.len());
    println!("transfers {}", state.ledger.transfers.len());
    let windows: Vec<String> = (state.anchors.iter())
        .map(|a| a.anchor.window.to_string())
        .collect();
    println!("anchors   [{}]", windows.join(", "));
    Ok(())
}

/// How to open an account.
pub struct Opening {
    pub kind: AccountKind,
    pub operator: bool,
    pub owner_of: Option<String>,
    pub currency: u32,
    pub code: u16,
    pub flags: AccountFlags,
}

/// Opens an account through `Account::open`, which keeps the ownership
/// convention: a user may not hold a debit-normal account.
pub fn open(state: &mut State, name: &str, how: Opening) -> Result<()> {
    let space = state.space()?;
    if let Some(prefix) = RESERVED.iter().find(|p| name.starts_with(*p)) {
        bail!("`{prefix}*` names the operator's standing accounts");
    }
    if name == "operator" {
        bail!("`operator` names the space's operator in `--by`");
    }
    let owner = match (&how.owner_of, how.operator) {
        (Some(other), _) => state.user_account(other)?.owner,
        (None, true) => space.operator,
        (None, false) => state.new_owner(),
    };
    // The operator holds what the operator owns, and nothing else.
    let holder = if owner == space.operator {
        Holder::Operator(owner)
    } else {
        Holder::User(owner)
    };
    let account = Account::open(
        AccountId::from_os_rng(),
        how.kind,
        space.journal,
        holder,
        how.currency,
        how.code,
    )
    .map_err(|_| {
        anyhow!(
            "a user may not hold a debit-normal account ({:?}): its owner vouches for \
                 assets arriving (pass --operator)",
            how.kind
        )
    })?
    .with_flags(how.flags);
    let account = state.create(name, account)?;
    println!(
        "opened {:?} `{name}` ({}, {}, {}, owner {})",
        how.kind,
        hex::encode(account.id.0),
        currency_display(account.ledger),
        match holder {
            Holder::Operator(_) => "operator",
            Holder::User(_) => "user",
        },
        hex::encode(&account.owner[..6]),
    );
    Ok(())
}

/// The operator's standing account named `prefix` and the currency,
/// opened on first use.
fn standing(
    state: &mut State,
    prefix: &str,
    kind: AccountKind,
    code: BankCode,
    currency: u32,
) -> Result<Account<Value>> {
    let name = format!("{prefix}{}", currency_display(currency));
    if state.names.contains_key(&name) {
        return state.account(&name);
    }
    let space = state.space()?;
    let holder = Holder::Operator(space.operator);
    let account = Account::open(
        AccountId::from_os_rng(),
        kind,
        space.journal,
        holder,
        currency,
        code,
    )
    .map_err(|e| anyhow!("{e:?}"))?;
    let account = state.create(&name, account)?;
    println!("opened `{name}` ({})", hex::encode(account.id.0));
    Ok(account)
}

/// The asset account that backs `currency`'s deposits.
fn vault(state: &mut State, currency: u32) -> Result<Account<Value>> {
    standing(
        state,
        "vault-",
        AccountKind::Asset,
        BankCode::Vault,
        currency,
    )
}

/// Names a pseudo-account for display: its flow, the peer's first eight
/// bytes, and the currency.
pub fn pseudo_name(pseudo: &PseudoAccount) -> String {
    let flow = match pseudo.flow {
        Flow::Outgoing => "outgoing_to",
        Flow::Incoming => "incoming_from",
    };
    format!(
        "{flow}-{}-{}",
        hex::encode(&pseudo.peer[..8]),
        currency_display(pseudo.currency)
    )
}

/// The pseudo-account, opened on first use: a space keeps only the
/// halves it has used, and a window counts a lone half.
pub fn pseudo_account(state: &mut State, pseudo: PseudoAccount) -> Result<Account<Value>> {
    if let Some(account) = state.ledger.get_account(&pseudo.id()) {
        return Ok(account);
    }
    let name = pseudo_name(&pseudo);
    let account = state.create(&name, pseudo.open(state.space()?.operator))?;
    println!("opened `{name}` ({})", hex::encode(account.id.0));
    Ok(account)
}

/// Applies `t`, refusing on any status but `Created`.
fn applied(state: &mut State, t: Transfer<Value>, by: &[String], what: &str) -> Result<u64> {
    let result = state.apply(t, by)?;
    if result.status != EventStatus::Created {
        bail!("the kernel refused the {what}: {:?}", result.status);
    }
    Ok(result.timestamp)
}

/// Issues `amount` into `account` from its currency's vault, on the
/// operator's authority alone, acting only for the vault: a push, so an
/// account that refuses pushes refuses it.
pub fn deposit(state: &mut State, name: &str, amount: u64) -> Result<()> {
    let target = state.user_account(name)?;
    let vault = vault(state, target.ledger)?;
    let t = Transfer::builder(TransferId::from_os_rng(), state.space()?.journal)
        .debit(&vault, Layer::Settled, Value(amount))
        .credit(&target, Layer::Settled, Value(amount))
        .build();
    let id = t.id;
    let operator = state.space()?.operator;
    let result = state.apply_as(t, &[operator], &[vault.id])?;
    if result.status != EventStatus::Created {
        bail!("the kernel refused the deposit: {:?}", result.status);
    }
    let ts = result.timestamp;
    println!(
        "deposited {amount} into `{name}` (transfer {}, ts {ts})",
        hex::encode(id.0)
    );
    Ok(())
}

pub fn transfer(state: &mut State, from: &str, to: &str, amount: u64, by: &[String]) -> Result<()> {
    let (debited, credited) = (state.user_account(from)?, state.user_account(to)?);
    let t = Transfer::builder(TransferId::from_os_rng(), state.space()?.journal)
        .debit(&debited, Layer::Settled, Value(amount))
        .credit(&credited, Layer::Settled, Value(amount))
        .build();
    let id = t.id;
    let ts = applied(state, t, by, "transfer")?;
    println!(
        "transferred {amount} from `{from}` to `{to}` (transfer {}, ts {ts})",
        hex::encode(id.0)
    );
    Ok(())
}

/// A reservation: the payer's funds are held until the payee posts or
/// voids it, or it expires.
pub fn pending(
    state: &mut State,
    from: &str,
    to: &str,
    amount: u64,
    timeout: u64,
    by: &[String],
) -> Result<()> {
    let (payer, payee) = (state.user_account(from)?, state.user_account(to)?);
    let t = Transfer::builder(TransferId::from_os_rng(), state.space()?.journal)
        .flags(TransferFlags::PENDING)
        .timeout(timeout)
        .debit(&payer, Layer::Pending, Value(amount))
        .credit(&payee, Layer::Pending, Value(amount))
        .build();
    let id = t.id;
    let ts = applied(state, t, by, "reservation")?;
    println!(
        "reserved {amount} from `{from}` for `{to}`: id {}, expires at {}",
        hex::encode(id.0),
        ts.saturating_add(timeout)
    );
    Ok(())
}

/// Posts or voids a reservation: its payee does by default.
pub fn finalize(state: &mut State, prefix: &str, post: bool, by: &[String]) -> Result<()> {
    let pending = transfer_by_prefix(state, prefix)?;
    let flags = if post {
        TransferFlags::POST_PENDING_TRANSFER
    } else {
        TransferFlags::VOID_PENDING_TRANSFER
    };
    let t = Transfer::builder(TransferId::from_os_rng(), state.space()?.journal)
        .finalizing(pending.id)
        .flags(flags)
        .build();
    let verb = if post { "post" } else { "void" };
    let ts = applied(state, t, by, verb)?;
    println!(
        "{verb}ed reservation {} (ts {ts})",
        hex::encode(pending.id.0)
    );
    Ok(())
}

/// Voids a settled transfer with its mirror. A payment between spaces
/// is never voided, since it moves a pseudo-account: it is paid back
/// the other way.
pub fn reverse(state: &mut State, prefix: &str, by: &[String]) -> Result<()> {
    let original = transfer_by_prefix(state, prefix)?;
    let t = original.mirrored(TransferId::from_os_rng());
    let id = t.id;
    let ts = applied(state, t, by, "void")?;
    println!(
        "voided transfer {} with {} (ts {ts})",
        hex::encode(original.id.0),
        hex::encode(id.0)
    );
    Ok(())
}

/// Drains `account` into `to` and closes it.
pub fn close(state: &mut State, account: &str, to: &str, amount: u64) -> Result<()> {
    let (closed, credited) = (state.user_account(account)?, state.user_account(to)?);
    let t = Transfer::builder(TransferId::from_os_rng(), state.space()?.journal)
        .flags(TransferFlags::CLOSING_DEBIT)
        .debit(&closed, Layer::Settled, Value(amount))
        .credit(&credited, Layer::Settled, Value(amount))
        .build();
    let ts = applied(state, t, &[], "close")?;
    println!("closed `{account}`, draining {amount} into `{to}` (ts {ts})");
    Ok(())
}

/// The operator's position in `currency` on its exchanges: credited
/// with what it takes in, debited with what it pays out.
fn fx_position(state: &mut State, currency: u32) -> Result<Account<Value>> {
    standing(
        state,
        "fx_position-",
        AccountKind::Equity,
        BankCode::Equity,
        currency,
    )
}

/// Four entries through the operator's positions, or five with a fee
/// in the `from` currency: each currency's debits equal its credits.
pub fn exchange(
    state: &mut State,
    from: &str,
    to: &str,
    amounts: (u64, u64),
    fee: u64,
) -> Result<()> {
    let (source, target) = (state.user_account(from)?, state.user_account(to)?);
    if source.ledger == target.ledger {
        bail!("an exchange is between currencies; use `transfer` within one");
    }
    let (from_amount, to_amount) = amounts;
    let taken = fx_position(state, source.ledger)?;
    let paid = fx_position(state, target.ledger)?;
    let total = from_amount
        .checked_add(fee)
        .ok_or_else(|| anyhow!("amount and fee overflow"))?;
    let mut t = Transfer::builder(TransferId::from_os_rng(), state.space()?.journal)
        .debit(&source, Layer::Settled, Value(total))
        .credit(&taken, Layer::Settled, Value(from_amount));
    if fee > 0 {
        let revenue = standing(
            state,
            "fx_revenue-",
            AccountKind::Revenue,
            BankCode::Revenue,
            source.ledger,
        )?;
        t = t.credit(&revenue, Layer::Settled, Value(fee));
    }
    let t = t
        .debit(&paid, Layer::Settled, Value(to_amount))
        .credit(&target, Layer::Settled, Value(to_amount))
        .build();
    let ts = applied(state, t, &[], "exchange")?;
    println!(
        "exchanged {from_amount} {} from `{from}` for {to_amount} {} into `{to}`{} (ts {ts})",
        currency_display(source.ledger),
        currency_display(target.ledger),
        if fee > 0 {
            format!(", fee {fee}")
        } else {
            String::new()
        },
    );
    Ok(())
}

pub fn balance(state: &State, name: &str) -> Result<()> {
    let account = state.account(name)?;
    let settled = account.net(Layer::Settled);
    let held = settled - account.available();
    println!(
        "{name}: {} available, {settled} settled, {held} held ({}, {:?}-normal)",
        account.available(),
        currency_display(account.ledger),
        account.normal_balance,
    );
    Ok(())
}

pub fn history(state: &State, name: &str, limit: usize) -> Result<()> {
    let account = state.account(name)?;
    let page = state.ledger.account_history(&account.id, None, limit);
    if page.transfers.is_empty() {
        println!("{name}: no transfers");
        return Ok(());
    }
    println!(
        "{:<12} {:<14} {:<24} {:<24} {:>10}",
        "TRANSFER", "TIMESTAMP", "FROM", "TO", "VALUE"
    );
    for t in &page.transfers {
        let (from, to, value) = state.summary(t);
        println!(
            "{:<12} {:<14} {from:<24} {to:<24} {value:>10}",
            &hex::encode(t.id.0)[..12],
            t.timestamp,
        );
    }
    if page.next_cursor.is_some() {
        println!("... more: raise --limit");
    }
    Ok(())
}

pub fn accounts(state: &State) -> Result<()> {
    if state.names.is_empty() {
        println!("no accounts");
        return Ok(());
    }
    println!(
        "{:<28} {:<14} {:<7} {:<6} {:>10} {:>10}",
        "NAME", "ID", "NORMAL", "CUR", "SETTLED", "AVAILABLE"
    );
    for (name, id) in &state.names {
        let Some(account) = state.ledger.get_account(id) else {
            continue;
        };
        let closed = if account.flags.contains(AccountFlags::CLOSED) {
            " (closed)"
        } else {
            ""
        };
        println!(
            "{name:<28} {:<14} {:<7} {:<6} {:>10} {:>10}{closed}",
            &hex::encode(id.0)[..12],
            format!("{:?}", account.normal_balance),
            currency_display(account.ledger),
            account.net(Layer::Settled),
            account.available(),
        );
    }
    Ok(())
}

/// A predicate over an account's available balance.
pub enum Predicate {
    AtLeast(u64),
    AtMost(u64),
    Within(u64, u64),
}

/// Answers a predicate over the account's row: what a space can state
/// about an account without disclosing its balance.
pub fn check(state: &State, name: &str, predicate: Predicate) -> Result<()> {
    let account = state.account(name)?;
    let (holds, statement) = match predicate {
        Predicate::AtLeast(n) => (
            balance_at_least(&account, Value(n)),
            format!("at least {n}"),
        ),
        Predicate::AtMost(n) => (balance_at_most(&account, Value(n)), format!("at most {n}")),
        Predicate::Within(low, high) => (
            balance_within(&account, Value(low), Value(high)),
            format!("between {low} and {high}"),
        ),
    };
    println!(
        "`{name}` holds {statement} available: {}",
        if holds { "yes" } else { "no" }
    );
    Ok(())
}

/// The one transfer whose id starts with the hex `prefix`.
fn transfer_by_prefix(state: &State, prefix: &str) -> Result<Transfer<Value>> {
    let bytes = hex::decode(prefix.trim()).map_err(|_| anyhow!("`{prefix}` is not hex"))?;
    let mut hits = (state.ledger.transfers.values()).filter(|t| t.id.0.starts_with(&bytes));
    let found = hits
        .next()
        .ok_or_else(|| anyhow!("no transfer matches `{prefix}`"))?;
    if hits.next().is_some() {
        bail!("`{prefix}` matches several transfers");
    }
    Ok(found.clone())
}
