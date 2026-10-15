//! One space's state on disk, and the host duties the CLI performs for
//! it.
//!
//! A ledger directory (`--path`, default `./ledger`) is one space:
//! - `meta.csv`: the space's id, its journal, its registrar and its
//!   operator, and the clock;
//! - `keys.csv`: every owner's secret key, which the CLI holds so it can
//!   sign for whoever acts;
//! - `accounts.csv`, `transfers.csv`: a name and summary columns beside
//!   each row's `Codec` encoding in hex, which is what loads;
//! - `pending.csv`, `voided.csv`, `external_ids.csv`: the kernel's
//!   bookkeeping sets;
//! - `sequences.csv`: the last payment sequence sent to each peer;
//! - `anchors.csv`, `anchor_rows.csv`: each anchor recorded, and every
//!   pseudo-account row as read at it.
//!
//! `load` hydrates the reference store, `MemLedger`, and `save` writes
//! it all back: snapshot persistence, enough for a showcase.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use cipher_clerk::codec::{self, Codec};
use cipher_clerk::helpers::MemLedger;
use cipher_clerk::kernel::needs_owner;
use cipher_clerk::prelude::*;
use cipher_clerk::settlement::Anchor;
use cipher_clerk::signatures::Signable;

/// Who runs the space: its id, its one journal, and the owners of the
/// journal's registrar role and of the operator's accounts.
#[derive(Clone, Copy)]
pub struct SpaceMeta {
    pub id: SpaceId,
    pub journal: JournalId,
    pub registrar: Owner,
    pub operator: Owner,
}

/// An anchor the CLI recorded, standing in for a point of the space's
/// root chain, with every pseudo-account row as it read them there.
/// The rows are complete, so an account missing from them was absent:
/// the stand-in for a host's proof of non-inclusion.
pub struct AnchorRecord {
    pub anchor: Anchor,
    pub rows: Vec<Account<Value>>,
}

#[derive(Default)]
pub struct State {
    pub ledger: MemLedger,
    pub space: Option<SpaceMeta>,
    /// The last timestamp handed to the kernel.
    pub clock: u64,
    /// name → account id.
    pub names: BTreeMap<String, AccountId>,
    /// owner → its secret key.
    pub keys: BTreeMap<Owner, SecretKey>,
    /// peer → the last payment sequence sent to it.
    pub sequences: BTreeMap<SpaceId, u64>,
    pub anchors: Vec<AnchorRecord>,
}

#[derive(Serialize, Deserialize)]
struct MetaRow {
    space_hex: String,
    journal_id_hex: String,
    journal_code: u16,
    registrar_hex: String,
    operator_hex: String,
    clock: u64,
}

#[derive(Serialize, Deserialize)]
struct KeyRow {
    owner_hex: String,
    secret_hex: String,
}

#[derive(Serialize, Deserialize)]
struct AccountRow {
    name: String,
    id_hex: String,
    normal: String,
    code: u16,
    currency: u32,
    owner_hex: String,
    /// hex of the account's `Codec` row.
    row_hex: String,
}

#[derive(Serialize, Deserialize)]
struct TransferRow {
    id_hex: String,
    timestamp: u64,
    debit_account: String,
    credit_account: String,
    value: u64,
    /// hex of the transfer's `Codec` row.
    row_hex: String,
}

#[derive(Serialize, Deserialize)]
struct PendingStatusRow {
    transfer_id_hex: String,
    /// hex of the `PendingStatus` row.
    row_hex: String,
}

#[derive(Serialize, Deserialize)]
struct IdRow {
    id_hex: String,
}

#[derive(Serialize, Deserialize)]
struct SequenceRow {
    peer_hex: String,
    last: u64,
}

#[derive(Serialize, Deserialize)]
struct AnchorRow {
    window: u64,
    root_hex: String,
}

#[derive(Serialize, Deserialize)]
struct AnchorAccountRow {
    window: u64,
    row_hex: String,
}

impl State {
    pub fn load(path: &Path) -> Result<Self> {
        let mut state = Self::default();
        if !path.join("meta.csv").exists() {
            return Ok(state);
        }

        let meta: MetaRow = read_one(&path.join("meta.csv"))?;
        let space = SpaceMeta {
            id: decode(&meta.space_hex, "space")?,
            journal: JournalId(decode(&meta.journal_id_hex, "journal")?),
            registrar: decode(&meta.registrar_hex, "registrar")?,
            operator: decode(&meta.operator_hex, "operator")?,
        };
        state.ledger.put_journal(Journal::new(
            space.journal,
            space.registrar,
            meta.journal_code,
        ));
        state.space = Some(space);
        state.clock = meta.clock;

        for row in read_all::<KeyRow>(&path.join("keys.csv"))? {
            let secret = SecretKey::from_bytes(decode(&row.secret_hex, "secret key")?)
                .ok_or_else(|| anyhow!("non-canonical secret key"))?;
            state.keys.insert(decode(&row.owner_hex, "owner")?, secret);
        }
        for row in read_all::<AccountRow>(&path.join("accounts.csv"))? {
            let account: Account<Value> = decode_row(&row.row_hex, "account")?;
            state.names.insert(row.name, account.id);
            state.ledger.put_account(account);
        }
        for row in read_all::<TransferRow>(&path.join("transfers.csv"))? {
            // `put_transfer` also rebuilds the history index.
            state
                .ledger
                .put_transfer(decode_row(&row.row_hex, "transfer")?);
        }
        for row in read_all::<PendingStatusRow>(&path.join("pending.csv"))? {
            let id = TransferId(decode(&row.transfer_id_hex, "pending")?);
            let status = decode_row(&row.row_hex, "pending status")?;
            state.ledger.mark_pending_status(&id, status);
        }
        for row in read_all::<IdRow>(&path.join("voided.csv"))? {
            let id = TransferId(decode(&row.id_hex, "voided")?);
            state.ledger.mark_transfer_voided(&id);
        }
        for row in read_all::<IdRow>(&path.join("external_ids.csv"))? {
            let id = ExternalId(decode(&row.id_hex, "external id")?);
            state.ledger.mark_external_id(&id);
        }
        for row in read_all::<SequenceRow>(&path.join("sequences.csv"))? {
            let peer = decode(&row.peer_hex, "peer")?;
            state.sequences.insert(peer, row.last);
        }
        for row in read_all::<AnchorRow>(&path.join("anchors.csv"))? {
            state.anchors.push(AnchorRecord {
                anchor: Anchor {
                    window: row.window,
                    root: decode(&row.root_hex, "anchor root")?,
                },
                rows: Vec::new(),
            });
        }
        for row in read_all::<AnchorAccountRow>(&path.join("anchor_rows.csv"))? {
            let account = decode_row(&row.row_hex, "anchored account")?;
            state
                .anchors
                .iter_mut()
                .find(|a| a.anchor.window == row.window)
                .ok_or_else(|| anyhow!("a row for unknown anchor {}", row.window))?
                .rows
                .push(account);
        }
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let Some(space) = self.space else {
            return Ok(());
        };
        std::fs::create_dir_all(path).context("create ledger dir")?;
        let journal = self
            .ledger
            .get_journal(&space.journal)
            .ok_or_else(|| anyhow!("journal missing"))?;
        write_all(
            &path.join("meta.csv"),
            &[MetaRow {
                space_hex: hex::encode(space.id),
                journal_id_hex: hex::encode(space.journal.0),
                journal_code: journal.code,
                registrar_hex: hex::encode(space.registrar),
                operator_hex: hex::encode(space.operator),
                clock: self.clock,
            }],
        )?;
        let keys: Vec<KeyRow> = self
            .keys
            .iter()
            .map(|(owner, secret)| KeyRow {
                owner_hex: hex::encode(owner),
                secret_hex: hex::encode(secret.to_bytes()),
            })
            .collect();
        write_all(&path.join("keys.csv"), &keys)?;

        let accounts: Vec<AccountRow> = self
            .ledger
            .accounts
            .values()
            .map(|account| AccountRow {
                name: self.name_of(&account.id),
                id_hex: hex::encode(account.id.0),
                normal: format!("{:?}", account.normal_balance),
                code: account.code,
                currency: account.ledger,
                owner_hex: hex::encode(account.owner),
                row_hex: hex::encode(codec::to_bytes(account)),
            })
            .collect();
        write_all(&path.join("accounts.csv"), &accounts)?;

        let mut transfers: Vec<TransferRow> = self
            .ledger
            .transfers
            .values()
            .map(|t| {
                let (debit_account, credit_account, value) = self.summary(t);
                TransferRow {
                    id_hex: hex::encode(t.id.0),
                    timestamp: t.timestamp,
                    debit_account,
                    credit_account,
                    value,
                    row_hex: hex::encode(codec::to_bytes(t)),
                }
            })
            .collect();
        transfers.sort_by_key(|r| r.timestamp);
        write_all(&path.join("transfers.csv"), &transfers)?;

        let pending: Vec<PendingStatusRow> = self
            .ledger
            .pending_statuses
            .iter()
            .map(|(id, status)| PendingStatusRow {
                transfer_id_hex: hex::encode(id),
                row_hex: hex::encode(codec::to_bytes(status)),
            })
            .collect();
        write_all(&path.join("pending.csv"), &pending)?;
        let voided: Vec<IdRow> = (self.ledger.voided.iter())
            .map(|id| IdRow {
                id_hex: hex::encode(id),
            })
            .collect();
        write_all(&path.join("voided.csv"), &voided)?;
        let external_ids: Vec<IdRow> = (self.ledger.external_ids.iter())
            .map(|id| IdRow {
                id_hex: hex::encode(id),
            })
            .collect();
        write_all(&path.join("external_ids.csv"), &external_ids)?;

        let sequences: Vec<SequenceRow> = self
            .sequences
            .iter()
            .map(|(peer, last)| SequenceRow {
                peer_hex: hex::encode(peer),
                last: *last,
            })
            .collect();
        write_all(&path.join("sequences.csv"), &sequences)?;
        let anchors: Vec<AnchorRow> = self
            .anchors
            .iter()
            .map(|a| AnchorRow {
                window: a.anchor.window,
                root_hex: hex::encode(a.anchor.root),
            })
            .collect();
        write_all(&path.join("anchors.csv"), &anchors)?;
        let anchor_rows: Vec<AnchorAccountRow> = self
            .anchors
            .iter()
            .flat_map(|a| {
                a.rows.iter().map(|row| AnchorAccountRow {
                    window: a.anchor.window,
                    row_hex: hex::encode(codec::to_bytes(row)),
                })
            })
            .collect();
        write_all(&path.join("anchor_rows.csv"), &anchor_rows)?;
        Ok(())
    }

    pub fn space(&self) -> Result<SpaceMeta> {
        self.space
            .ok_or_else(|| anyhow!("ledger not initialized; run `cipherclerk init` first"))
    }

    pub fn account(&self, name: &str) -> Result<Account<Value>> {
        let id = self
            .names
            .get(name)
            .ok_or_else(|| anyhow!("no account named `{name}`"))?;
        self.ledger
            .get_account(id)
            .ok_or_else(|| anyhow!("account `{name}` is named but not stored"))
    }

    /// The account's name, or a short hex of its id.
    pub fn name_of(&self, id: &AccountId) -> String {
        self.names
            .iter()
            .find(|(_, v)| *v == id)
            .map(|(name, _)| name.clone())
            .unwrap_or_else(|| hex::encode(&id.0[..6]))
    }

    /// The first debited and credited accounts' names, and the amount.
    pub fn summary(&self, t: &Transfer<Value>) -> (String, String, u64) {
        let side = |d: Direction| t.entries.iter().find(|e| e.direction == d);
        let name = |d| side(d).map(|e| self.name_of(&e.account_id));
        (
            name(Direction::Debit).unwrap_or_else(|| "-".into()),
            name(Direction::Credit).unwrap_or_else(|| "-".into()),
            side(Direction::Debit).map_or(0, |e| e.amount.0),
        )
    }

    /// The next timestamp: the wall clock in milliseconds, or one past
    /// the last, so every event the CLI hands the kernel is later than
    /// the one before.
    pub fn tick(&mut self) -> u64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        self.clock = now.max(self.clock + 1);
        self.clock
    }

    /// A fresh owner, whose key the CLI keeps.
    pub fn new_owner(&mut self) -> Owner {
        let keypair = Keypair::generate();
        self.keys.insert(keypair.public.0, keypair.secret);
        keypair.public.0
    }

    /// The owners whose authority the named accounts carry; `operator`
    /// names the space's operator.
    pub fn owners_of(&self, names: &[String]) -> Result<Vec<Owner>> {
        names
            .iter()
            .map(|name| match name.as_str() {
                "operator" => Ok(self.space()?.operator),
                _ => Ok(self.account(name)?.owner),
            })
            .collect()
    }

    /// `event` under the authority of `owners`, as a standalone host
    /// builds it: each owner signs, and the `signatures` helper turns
    /// the verified signatures into the authority.
    pub fn sign<T: Signable>(&self, event: T, owners: &[Owner]) -> Result<Authorized<T>> {
        let keys = owners
            .iter()
            .map(|owner| {
                self.keys
                    .get(owner)
                    .ok_or_else(|| anyhow!("no key for owner {}", hex::encode(&owner[..6])))
            })
            .collect::<Result<Vec<_>>>()?;
        Signed::sign(event, &keys)
            .authorize()
            .map_err(|e| anyhow!("signatures refused: {e:?}"))
    }

    /// Creates `account`, named `name`, under the registrar's authority.
    pub fn create(&mut self, name: &str, account: Account<Value>) -> Result<Account<Value>> {
        if self.names.contains_key(name) {
            bail!("an account named `{name}` exists");
        }
        let event = self.sign(account.clone(), &[self.space()?.registrar])?;
        let ts = self.tick();
        let result = cipher_clerk::apply_account_creations(&mut self.ledger, &[event], ts)[0];
        if result.status != EventStatus::Created {
            bail!("the kernel refused account `{name}`: {:?}", result.status);
        }
        self.names.insert(name.to_string(), account.id);
        self.ledger
            .get_account(&account.id)
            .ok_or_else(|| anyhow!("account `{name}` missing after creation"))
    }

    /// Applies `t` under the authority of the accounts `by` names when
    /// given, and otherwise of the owners the kernel's rule asks of it,
    /// which the CLI can always give since it holds every key.
    pub fn apply(&mut self, t: Transfer<Value>, by: &[String]) -> Result<EventResult> {
        let owners = if by.is_empty() {
            self.owners_needed(&t)
        } else {
            self.owners_of(by)?
        };
        let event = self.sign(t, &owners)?;
        let ts = self.tick();
        Ok(cipher_clerk::apply_batch(&mut self.ledger, &[event], ts)[0])
    }

    /// What the rule asks of `t`: each entry's owner but a push
    /// payment's; for a post or void of a reservation, its payee's.
    fn owners_needed(&self, t: &Transfer<Value>) -> Vec<Owner> {
        let account = |e: &Entry<Value>| self.ledger.get_account(&e.account_id);
        let finalizing = t.flags.contains(TransferFlags::POST_PENDING_TRANSFER)
            || t.flags.contains(TransferFlags::VOID_PENDING_TRANSFER);
        if finalizing {
            let pending = t.pending_id.and_then(|id| self.ledger.get_transfer(&id));
            return pending
                .into_iter()
                .flat_map(|p| p.entries)
                .filter(|e| e.direction == Direction::Credit)
                .filter_map(|e| Some(account(&e)?.owner))
                .collect();
        }
        let closing_credit = t.flags.contains(TransferFlags::CLOSING_CREDIT);
        t.entries
            .iter()
            .filter_map(|e| {
                let a = account(e)?;
                needs_owner(e.direction, &a, closing_credit).then_some(a.owner)
            })
            .collect()
    }
}

/// Fixed-width bytes from hex.
pub fn decode<const N: usize>(s: &str, what: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(s.trim()).with_context(|| format!("{what}: not hex"))?;
    bytes
        .try_into()
        .map_err(|b: Vec<u8>| anyhow!("{what}: expected {N} bytes, got {}", b.len()))
}

/// A `Codec` value from hex, refusing trailing bytes.
pub fn decode_row<T: Codec>(s: &str, what: &str) -> Result<T> {
    let bytes = hex::decode(s.trim()).with_context(|| format!("{what}: not hex"))?;
    codec::from_bytes(&bytes).ok_or_else(|| anyhow!("{what}: malformed row"))
}

fn read_one<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    read_all(path)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("{}: no row", path.display()))
}

fn read_all<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut reader =
        csv::Reader::from_path(path).with_context(|| format!("open {}", path.display()))?;
    reader
        .deserialize()
        .collect::<Result<Vec<T>, _>>()
        .with_context(|| format!("parse {}", path.display()))
}

fn write_all<T: Serialize>(path: &Path, rows: &[T]) -> Result<()> {
    let mut writer =
        csv::Writer::from_path(path).with_context(|| format!("create {}", path.display()))?;
    for row in rows {
        writer.serialize(row).context("serialize row")?;
    }
    writer.flush()?;
    Ok(())
}
