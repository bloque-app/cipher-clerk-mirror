//! Disk format and state container for the cipherclerk CLI showcase.
//!
//! The "ledger directory" lives wherever `--path` points (default
//! `./ledger`). Inside it, four CSVs:
//!
//! - `meta.csv` — the journal id and registrar key. One row.
//! - `accounts.csv` — name + summary fields + a hex'd rkyv archive of
//!   the full kernel-side `Account` for round-trip fidelity.
//! - `transfers.csv` — the same shape for `Transfer`.
//! - `openings.csv` — the demo-mode plaintext oracle (commit → value +
//!   blinding). In a privacy-preserving deployment this lives in the
//!   user's wallet, not on disk; we keep it here so `balance` and
//!   `history` can show numbers.
//!
//! On `load`, the on-disk state is hydrated into an in-memory
//! `MemLedger` + `MemOracle`. On `save`, both are flattened back to
//! CSV. This is "snapshot persistence" — fine for a demo at small
//! scales; production would mutate per-record.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use cipher_clerk::crypto::Blinding;
use cipher_clerk::helpers::{HistoryEntry, MemLedger, MemOracle};
use cipher_clerk::notes::{Note, NotePool, Nullifier};
use cipher_clerk::prelude::*;
use cipher_clerk::state::PendingStatus;

/// Demo state. `pub` everywhere for the CLI's convenience.
pub struct State {
    pub ledger: MemLedger,
    pub oracle: MemOracle,
    pub journal_id: Option<JournalId>,
    pub registrar_secret: Option<SecretKey>,
    /// name → account id.
    pub names: BTreeMap<String, AccountId>,
    /// account id bytes → secret key (demo-mode key escrow; real
    /// wallets would hold these).
    pub secrets: BTreeMap<[u8; 16], SecretKey>,
    /// Note pool (commitments + nullifiers).
    pub note_pool: NotePool,
    /// commit-hex → Note record (so unspent notes can be looked up
    /// by commitment prefix).
    pub notes: BTreeMap<[u8; 32], Note>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            ledger: MemLedger::new(),
            oracle: MemOracle::new(),
            journal_id: None,
            registrar_secret: None,
            names: BTreeMap::new(),
            secrets: BTreeMap::new(),
            note_pool: NotePool::new(),
            notes: BTreeMap::new(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct MetaRow {
    journal_id_hex: String,
    registrar_pub_hex: String,
    registrar_secret_hex: String,
    code: u16,
}

#[derive(Serialize, Deserialize)]
struct AccountRow {
    name: String,
    id_hex: String,
    kind: String,
    code: u16,
    ledger_currency: u32,
    secret_hex: String,
    /// hex(rkyv archive of the full Account). Round-trips every
    /// kernel-side field (including all balance commitments).
    archive_hex: String,
}

#[derive(Serialize, Deserialize)]
struct TransferRow {
    id_hex: String,
    timestamp: u64,
    debit_account: String,
    credit_account: String,
    value: u64,
    archive_hex: String,
}

#[derive(Serialize, Deserialize)]
struct OpeningRow {
    amount_commit_hex: String,
    value: u64,
    blinding_hex: String,
}

#[derive(Serialize, Deserialize)]
struct PendingStatusRow {
    transfer_id_hex: String,
    /// `pending` | `posted` | `voided`
    status: String,
}

#[derive(Serialize, Deserialize)]
struct VoidedRow {
    transfer_id_hex: String,
}

#[derive(Serialize, Deserialize)]
struct NoteRow {
    commit_hex: String,
    asset_tag: u32,
    value: u64,
    owner_hex: String,
    blinding_hex: String,
    rho_hex: String,
}

#[derive(Serialize, Deserialize)]
struct NullifierRow {
    nullifier_hex: String,
}

impl State {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.join("meta.csv").exists() {
            return Ok(Self::default());
        }
        let mut state = Self::default();

        // --- meta + journal ---
        let meta: MetaRow = read_one(&path.join("meta.csv"))?;
        let jid = decode_id_16(&meta.journal_id_hex, "journal_id")?;
        let registrar_pub = AuthKey(decode_bytes_32(&meta.registrar_pub_hex, "registrar_pub")?);
        let registrar_secret = SecretKey::from_bytes(decode_bytes_32(
            &meta.registrar_secret_hex,
            "registrar_secret",
        )?)
        .ok_or_else(|| anyhow!("non-canonical registrar secret"))?;
        let journal = Journal::new(JournalId(jid), registrar_pub, meta.code);
        state.ledger.journals.insert(jid, journal);
        state.journal_id = Some(JournalId(jid));
        state.registrar_secret = Some(registrar_secret);

        // --- accounts ---
        let accounts: Vec<AccountRow> = read_all(&path.join("accounts.csv"))?;
        for row in accounts {
            let id_bytes = decode_id_16(&row.id_hex, "account.id")?;
            let archive_bytes = hex::decode(&row.archive_hex).context("account.archive_hex")?;
            let account: Account = rkyv::from_bytes::<Account, rkyv::rancor::Error>(&archive_bytes)
                .context("rkyv-deserialize account")?;
            state.ledger.accounts.insert(id_bytes, account);
            state.names.insert(row.name.clone(), AccountId(id_bytes));
            let secret = SecretKey::from_bytes(decode_bytes_32(&row.secret_hex, "account.secret")?)
                .ok_or_else(|| anyhow!("non-canonical account secret for {}", row.name))?;
            state.secrets.insert(id_bytes, secret);
        }

        // --- transfers + history index ---
        let transfers: Vec<TransferRow> = read_all(&path.join("transfers.csv"))?;
        for row in transfers {
            let id_bytes = decode_id_16(&row.id_hex, "transfer.id")?;
            let archive_bytes = hex::decode(&row.archive_hex).context("transfer.archive_hex")?;
            let transfer: Transfer =
                rkyv::from_bytes::<Transfer, rkyv::rancor::Error>(&archive_bytes)
                    .context("rkyv-deserialize transfer")?;
            // Rebuild secondary index entries from the transfer's entries.
            let mut seen = std::collections::BTreeSet::new();
            for entry in &transfer.entries {
                if seen.insert(entry.account_id.0) {
                    state
                        .ledger
                        .account_transfers
                        .entry(entry.account_id.0)
                        .or_default()
                        .push(HistoryEntry {
                            timestamp: transfer.timestamp,
                            transfer_id: transfer.id,
                        });
                }
            }
            state.ledger.transfers.insert(id_bytes, transfer);
        }

        // --- openings ---
        let openings: Vec<OpeningRow> = read_all(&path.join("openings.csv"))?;
        for row in openings {
            let commit_bytes = decode_bytes_32(&row.amount_commit_hex, "amount_commit")?;
            let blinding_bytes = decode_bytes_32(&row.blinding_hex, "blinding")?;
            let blinding = Blinding::from_bytes(blinding_bytes)
                .ok_or_else(|| anyhow!("non-canonical blinding"))?;
            state
                .oracle
                .openings
                .insert(commit_bytes, (row.value, blinding));
        }

        // --- pending statuses ---
        let pending_rows: Vec<PendingStatusRow> = read_all(&path.join("pending.csv"))?;
        for row in pending_rows {
            let id_bytes = decode_id_16(&row.transfer_id_hex, "pending.transfer_id")?;
            let status = match row.status.as_str() {
                "pending" => PendingStatus::Pending,
                "posted" => PendingStatus::Posted,
                "voided" => PendingStatus::Voided,
                other => bail!("unknown pending status `{other}`"),
            };
            state.ledger.pending_statuses.insert(id_bytes, status);
        }

        // --- voided transfers (for double-void protection) ---
        let voided_rows: Vec<VoidedRow> = read_all(&path.join("voided.csv"))?;
        for row in voided_rows {
            let id_bytes = decode_id_16(&row.transfer_id_hex, "voided.transfer_id")?;
            state.ledger.voided.insert(id_bytes);
        }

        // --- note pool ---
        let note_rows: Vec<NoteRow> = read_all(&path.join("notes.csv"))?;
        for row in note_rows {
            let commit_bytes = decode_bytes_32(&row.commit_hex, "note.commit")?;
            let owner_bytes = decode_bytes_32(&row.owner_hex, "note.owner")?;
            let blinding_bytes = decode_bytes_32(&row.blinding_hex, "note.blinding")?;
            let rho = decode_bytes_32(&row.rho_hex, "note.rho")?;
            let blinding = Blinding::from_bytes(blinding_bytes)
                .ok_or_else(|| anyhow!("non-canonical note blinding"))?;
            let note = Note {
                asset_tag: row.asset_tag,
                value: row.value,
                owner: AuthKey(owner_bytes),
                blinding,
                rho,
            };
            // Re-insert the commitment into the pool (in original
            // order; round-trip approximation).
            state
                .note_pool
                .insert_commitment(cipher_clerk::crypto::Amount(commit_bytes))
                .map_err(|e| anyhow!("note commitment in notes.csv: {e:?}"))?;
            state.notes.insert(commit_bytes, note);
        }

        let nf_rows: Vec<NullifierRow> = read_all(&path.join("nullifiers.csv"))?;
        for row in nf_rows {
            let nf = decode_bytes_32(&row.nullifier_hex, "nullifier")?;
            state.note_pool.spend(Nullifier(nf)).ok();
        }

        // CSV bulk-load wrote directly into the ledger's BTreeMaps,
        // bypassing the SMT-aware `put_*` methods. Rebuild the
        // sub-SMTs so `state.ledger.root()` reflects the loaded data.
        state.ledger.rebuild_smt_indexes();

        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        std::fs::create_dir_all(path).context("create ledger dir")?;

        // --- meta ---
        let meta = self
            .journal_id
            .zip(self.registrar_secret.as_ref())
            .map(|(jid, sec)| {
                let journal = self.ledger.journals.get(&jid.0).expect("journal present");
                MetaRow {
                    journal_id_hex: hex::encode(jid.0),
                    registrar_pub_hex: hex::encode(journal.registrar_auth_key.0),
                    registrar_secret_hex: hex::encode(sec.to_bytes()),
                    code: journal.code,
                }
            });
        if let Some(meta) = meta {
            write_one(&path.join("meta.csv"), &meta)?;
        }

        // --- accounts ---
        let mut account_rows: Vec<AccountRow> = Vec::new();
        // name → id; iterate sorted so output is stable.
        let mut by_id: BTreeMap<&[u8; 16], &String> = BTreeMap::new();
        for (name, id) in &self.names {
            by_id.insert(&id.0, name);
        }
        for (id_bytes, account) in &self.ledger.accounts {
            let name = by_id
                .get(id_bytes)
                .map(|s| s.as_str())
                .unwrap_or("<unnamed>")
                .to_string();
            let secret_hex = self
                .secrets
                .get(id_bytes)
                .map(|s| hex::encode(s.to_bytes()))
                .unwrap_or_default();
            let archive =
                rkyv::to_bytes::<rkyv::rancor::Error>(account).context("rkyv-serialize account")?;
            account_rows.push(AccountRow {
                name,
                id_hex: hex::encode(id_bytes),
                kind: match account.normal_balance {
                    Direction::Debit => "Asset".into(),
                    Direction::Credit => "Liability".into(),
                },
                code: account.code,
                ledger_currency: account.ledger,
                secret_hex,
                archive_hex: hex::encode(archive.as_ref()),
            });
        }
        write_all(&path.join("accounts.csv"), &account_rows)?;

        // --- transfers ---
        let mut transfer_rows: Vec<TransferRow> = Vec::new();
        for (id_bytes, transfer) in &self.ledger.transfers {
            let (debit_account, credit_account, amount, value) =
                summarize_transfer(transfer, &self.oracle, &by_id);
            let archive = rkyv::to_bytes::<rkyv::rancor::Error>(transfer)
                .context("rkyv-serialize transfer")?;
            transfer_rows.push(TransferRow {
                id_hex: hex::encode(id_bytes),
                timestamp: transfer.timestamp,
                debit_account,
                credit_account,
                value,
                archive_hex: hex::encode(archive.as_ref()),
            });
            let _ = amount;
        }
        // Stable order: oldest-first.
        transfer_rows.sort_by_key(|r| r.timestamp);
        write_all(&path.join("transfers.csv"), &transfer_rows)?;

        // --- openings ---
        let opening_rows: Vec<OpeningRow> = self
            .oracle
            .openings
            .iter()
            .map(|(commit, (value, blinding))| OpeningRow {
                amount_commit_hex: hex::encode(commit),
                value: *value,
                blinding_hex: hex::encode(blinding.0),
            })
            .collect();
        write_all(&path.join("openings.csv"), &opening_rows)?;

        // --- pending statuses ---
        let pending_rows: Vec<PendingStatusRow> = self
            .ledger
            .pending_statuses
            .iter()
            .map(|(id, status)| PendingStatusRow {
                transfer_id_hex: hex::encode(id),
                status: match status {
                    PendingStatus::Pending => "pending",
                    PendingStatus::Posted => "posted",
                    PendingStatus::Voided => "voided",
                }
                .to_string(),
            })
            .collect();
        write_all(&path.join("pending.csv"), &pending_rows)?;

        // --- voided ---
        let voided_rows: Vec<VoidedRow> = self
            .ledger
            .voided
            .iter()
            .map(|id| VoidedRow {
                transfer_id_hex: hex::encode(id),
            })
            .collect();
        write_all(&path.join("voided.csv"), &voided_rows)?;

        // --- notes (commitment + opening side-table) ---
        let note_rows: Vec<NoteRow> = self
            .notes
            .iter()
            .map(|(commit, n)| NoteRow {
                commit_hex: hex::encode(commit),
                asset_tag: n.asset_tag,
                value: n.value,
                owner_hex: hex::encode(n.owner.0),
                blinding_hex: hex::encode(n.blinding.0),
                rho_hex: hex::encode(n.rho),
            })
            .collect();
        write_all(&path.join("notes.csv"), &note_rows)?;

        // --- nullifier set ---
        let nf_rows: Vec<NullifierRow> = self
            .note_pool
            .nullifiers
            .iter()
            .map(|nf| NullifierRow {
                nullifier_hex: hex::encode(nf),
            })
            .collect();
        write_all(&path.join("nullifiers.csv"), &nf_rows)?;

        Ok(())
    }

    pub fn account_by_name(&self, name: &str) -> Result<&Account> {
        let id = self
            .names
            .get(name)
            .ok_or_else(|| anyhow!("no account named {name}"))?;
        self.ledger
            .accounts
            .get(&id.0)
            .ok_or_else(|| anyhow!("account {name} present in name index but missing in ledger"))
    }

    pub fn name_by_id(&self, id: &AccountId) -> Option<&str> {
        self.names
            .iter()
            .find(|(_, v)| v.0 == id.0)
            .map(|(k, _)| k.as_str())
    }

    /// Compute the *Settled-layer* signed net balance for `account`,
    /// summing entry values per side and applying the auto-derived
    /// effects of any post/void of a pending transfer.
    pub fn balance_value(&self, account: &Account) -> Result<i64> {
        let id = account.id;
        let mut settled_dr: u64 = 0;
        let mut settled_cr: u64 = 0;

        // First pass: account for direct entries on Settled.
        for transfer in self.ledger.transfers.values() {
            for entry in &transfer.entries {
                if entry.account_id != id || entry.layer != Layer::Settled {
                    continue;
                }
                let (value, _) = self
                    .oracle
                    .openings
                    .get(&entry.amount.0)
                    .copied()
                    .ok_or_else(|| {
                        anyhow!(
                            "opening missing for entry on transfer {}",
                            hex::encode(transfer.id.0)
                        )
                    })?;
                match entry.direction {
                    Direction::Debit => settled_dr = settled_dr.saturating_add(value),
                    Direction::Credit => settled_cr = settled_cr.saturating_add(value),
                }
            }
        }

        // Second pass: posts of a prior pending also add to Settled
        // (kernel's auto-derived delta).
        for transfer in self.ledger.transfers.values() {
            if !transfer
                .flags
                .contains(TransferFlags::POST_PENDING_TRANSFER)
            {
                continue;
            }
            let pending_id = match transfer.pending_id {
                Some(id) => id,
                None => continue,
            };
            let pending = match self.ledger.transfers.get(&pending_id.0) {
                Some(p) => p,
                None => continue,
            };
            for entry in &pending.entries {
                if entry.account_id != id {
                    continue;
                }
                let (value, _) = self
                    .oracle
                    .openings
                    .get(&entry.amount.0)
                    .copied()
                    .ok_or_else(|| {
                        anyhow!(
                            "opening missing for pending entry on transfer {}",
                            hex::encode(pending.id.0)
                        )
                    })?;
                match entry.direction {
                    Direction::Debit => settled_dr = settled_dr.saturating_add(value),
                    Direction::Credit => settled_cr = settled_cr.saturating_add(value),
                }
            }
        }

        let net = settled_cr as i128 - settled_dr as i128;
        let net = match account.normal_balance {
            Direction::Debit => -net,
            Direction::Credit => net,
        };
        Ok(net as i64)
    }
}

fn summarize_transfer(
    t: &Transfer,
    oracle: &MemOracle,
    name_by_id: &BTreeMap<&[u8; 16], &String>,
) -> (String, String, [u8; 32], u64) {
    let mut debit_name = String::from("?");
    let mut credit_name = String::from("?");
    let mut value: u64 = 0;
    let mut commit_bytes = [0u8; 32];
    for entry in &t.entries {
        let n = name_by_id
            .get(&entry.account_id.0)
            .map(|s| s.as_str())
            .unwrap_or("?")
            .to_string();
        match entry.direction {
            Direction::Debit => debit_name = n,
            Direction::Credit => credit_name = n,
        }
        commit_bytes = entry.amount.0;
        if let Some((v, _)) = oracle.openings.get(&entry.amount.0) {
            value = *v;
        }
    }
    (debit_name, credit_name, commit_bytes, value)
}

// ----- CSV helpers -----

fn read_one<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let mut rdr = csv::Reader::from_path(path).context(format!("open {}", path.display()))?;
    let mut iter = rdr.deserialize::<T>();
    let row: T = iter
        .next()
        .ok_or_else(|| anyhow!("{}: expected one row, found zero", path.display()))?
        .context(format!("parse {}", path.display()))?;
    Ok(row)
}

fn read_all<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut rdr = csv::Reader::from_path(path).context(format!("open {}", path.display()))?;
    rdr.deserialize::<T>()
        .collect::<Result<Vec<_>, _>>()
        .context(format!("parse {}", path.display()))
}

fn write_one<T: Serialize>(path: &Path, row: &T) -> Result<()> {
    let mut wtr = csv::Writer::from_path(path).context(format!("create {}", path.display()))?;
    wtr.serialize(row).context("serialize row")?;
    wtr.flush()?;
    Ok(())
}

fn write_all<T: Serialize>(path: &Path, rows: &[T]) -> Result<()> {
    let mut wtr = csv::Writer::from_path(path).context(format!("create {}", path.display()))?;
    for r in rows {
        wtr.serialize(r).context("serialize row")?;
    }
    wtr.flush()?;
    Ok(())
}

// ----- decode helpers -----

fn decode_id_16(s: &str, ctx: &str) -> Result<[u8; 16]> {
    let v = hex::decode(s).context(format!("hex decode {ctx}"))?;
    if v.len() != 16 {
        bail!("{ctx}: expected 16 bytes, got {}", v.len());
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&v);
    Ok(out)
}

fn decode_bytes_32(s: &str, ctx: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s).context(format!("hex decode {ctx}"))?;
    if v.len() != 32 {
        bail!("{ctx}: expected 32 bytes, got {}", v.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}
