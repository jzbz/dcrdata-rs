//! Lock-free live unconfirmed Decred mempool tracking regular and stake transactions.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use dcrdata_db::{
    AddrKey, ChainStore, DcrNetwork, MixTxInfo, ScriptKind, TxKind, classify_mix_tx,
    classify_standalone_tx,
};
use dcroxide_chainhash::Hash;
use dcroxide_txscript::{Engine, ScriptFlags, is_unspendable};
use dcroxide_wire::{MsgTx, TxSerializeType};
use serde::Serialize;

/// Maximum possible Decred supply in atoms (21,000,000 DCR).
const MAX_ATOMS: u64 = 21_000_000 * 100_000_000;
/// Maximum unconfirmed transactions retained in memory.
const MAX_MEMPOOL_TXS: usize = 5_000;
/// Maximum aggregate serialized transaction bytes retained in memory (`64 MiB`).
pub const MAX_MEMPOOL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum orphan transactions buffered while waiting for an out-of-order 0-conf parent.
const MAX_ORPHAN_TXS: usize = 128;
/// Maximum aggregate bytes retained in the orphan buffer (`4 MiB`).
const MAX_ORPHAN_BYTES: usize = 4 * 1024 * 1024;
/// Maximum concurrent unconfirmed `TreasurySpend` transactions retained in mempool.
const MAX_MEMPOOL_TSPENDS: usize = 7;
/// Maximum inputs accepted for a single unsolicited P2P mempool transaction.
const MAX_P2P_MEMPOOL_TX_INPUTS: usize = 256;
/// Maximum inputs accepted for an HTTP-broadcast transaction (prevents multi-thousand-input
/// historical block-read DoS while still permitting standard UTXO consolidations).
const MAX_BROADCAST_TX_INPUTS: usize = 512;
/// Maximum distinct historical parent blocks loaded while validating an HTTP broadcast tx.
const MAX_BROADCAST_PARENT_BLOCKS: usize = 256;

fn verify_relay_tspend(
    tx: &MsgTx,
    store: &ChainStore,
    total_in_atoms: u64,
    total_out_atoms: u64,
) -> std::result::Result<(), String> {
    let tip_height = store
        .chain_summary()
        .map_err(|e| e.to_string())?
        .indexed_height
        .unwrap_or(0);
    let next_height = tip_height.saturating_add(1);
    if !store.network().is_treasury_active(next_height) {
        return Err("treasury agenda is not active".into());
    }
    if total_in_atoms > MAX_ATOMS || total_out_atoms > MAX_ATOMS {
        return Err("tspend value exceeds max atoms".into());
    }
    if total_in_atoms < total_out_atoms {
        return Err("tspend outputs exceed input".into());
    }
    let (sig_bytes, pub_key) =
        dcroxide_stake::check_tspend(tx).map_err(|e| format!("invalid tspend: {e}"))?;
    let params = store.network().params();
    if !params.pi_key_exists(&pub_key) {
        return Err("tspend uses unrecognized Pi key".into());
    }
    let (start, end) = dcroxide_standalone::calc_tspend_window(
        tx.expiry,
        params.treasury_vote_interval,
        params.treasury_vote_interval_multiplier,
    )
    .map_err(|e| format!("invalid tspend expiry: {e}"))?;
    let tvi = u32::try_from(params.treasury_vote_interval).unwrap_or(u32::MAX);
    if next_height > end || next_height.saturating_add(tvi) < start {
        return Err("tspend expiry outside active relay window".into());
    }
    let sig_hash =
        dcroxide_txscript::calc_signature_hash_checked(&[], dcroxide_txscript::SIG_HASH_ALL, tx, 0)
            .map_err(|e| format!("tspend sighash failed: {e}"))?;
    let sig = dcroxide_dcrec::secp256k1::schnorr::parse_signature(&sig_bytes)
        .map_err(|e| format!("tspend bad signature: {e}"))?;
    let pk = dcroxide_dcrec::secp256k1::schnorr::parse_pub_key(&pub_key)
        .map_err(|e| format!("tspend bad pubkey: {e}"))?;
    if !sig.verify(&sig_hash, &pk) {
        return Err("tspend Schnorr signature verification failed".into());
    }
    Ok(())
}

fn standard_verify_flags(kind: TxKind) -> ScriptFlags {
    let base = ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS
        | ScriptFlags::VERIFY_CLEAN_STACK
        | ScriptFlags::VERIFY_CHECK_LOCK_TIME_VERIFY
        | ScriptFlags::VERIFY_CHECK_SEQUENCE_VERIFY
        | ScriptFlags::VERIFY_SIG_PUSH_ONLY
        | ScriptFlags::VERIFY_SHA256;
    if matches!(kind, TxKind::TreasuryAdd) {
        base | ScriptFlags::VERIFY_TREASURY
    } else {
        base
    }
}

fn verify_input_script(
    tx: &MsgTx,
    txid: &Hash,
    vin_idx: usize,
    prev_version: u16,
    prev_pk_script: &[u8],
    flags: ScriptFlags,
) -> std::result::Result<(), String> {
    if prev_version != 0 {
        return Err(format!(
            "input {vin_idx} spends non-standard script version {prev_version}"
        ));
    }
    let mut engine = Engine::new(prev_pk_script, tx, vin_idx, flags, prev_version)
        .map_err(|e| format!("input {vin_idx} script invalid: {e}"))?;
    engine.set_tx_hash(txid);
    engine
        .execute()
        .map_err(|e| format!("input {vin_idx} script verification failed: {e}"))
}

const fn is_ticket_spend_input(kind: TxKind, vin_idx: usize) -> bool {
    (matches!(kind, TxKind::Vote) && vin_idx == 1)
        || (matches!(kind, TxKind::Revocation) && vin_idx == 0)
}

/// Validates standalone Decred transaction sanity and rejects block-only (`Coinbase` and
/// `TreasuryBase`), non-`Full` serializations, or illegal null-outpoint transactions unsuitable
/// for mempool/P2P relay.
pub fn validate_relay_tx(tx: &MsgTx, network: DcrNetwork) -> std::result::Result<TxKind, String> {
    if tx.ser_type != TxSerializeType::Full {
        return Err("transaction must use full serialization (prefix + witness)".into());
    }
    let max_tx_size = network.params().max_tx_size as u64;
    dcroxide_standalone::check_transaction_sanity(tx, max_tx_size).map_err(|e| e.to_string())?;

    let kind = classify_standalone_tx(tx);
    if matches!(kind, TxKind::Coinbase | TxKind::TreasuryBase) {
        return Err("coinbase and treasurybase transactions cannot be relayed standalone".into());
    }

    let mut seen_outpoints = HashSet::with_capacity(tx.tx_in.len());
    for (vin_idx, inp) in tx.tx_in.iter().enumerate() {
        let op = &inp.previous_out_point;
        let is_null = op.hash == Hash::ZERO && op.index == u32::MAX;
        let allow_stakebase = vin_idx == 0 && matches!(kind, TxKind::Vote | TxKind::TreasurySpend);
        if is_null {
            if !allow_stakebase {
                return Err("transaction input references a null outpoint".into());
            }
        } else if !seen_outpoints.insert((op.hash, op.index)) {
            return Err(format!(
                "duplicate transaction input {}:{}",
                op.hash, op.index
            ));
        }
    }

    Ok(kind)
}

struct ConfirmedInputRef {
    vin_idx: usize,
    prev_hash: Hash,
    prev_vout: u32,
    prev_val: u64,
    tree: u8,
    tx_index: u32,
}

struct ValidatedBroadcast {
    txid: Hash,
    tx_kind: TxKind,
    size: usize,
    total_in_atoms: u64,
    total_out_atoms: u64,
    fee_atoms: u64,
    confirmed_outpoints: Vec<(Hash, u32)>,
    mempool_parents: Vec<Hash>,
}

fn validate_broadcast_inputs(
    tx: &MsgTx,
    store: &ChainStore,
    mempool: &Mempool,
) -> std::result::Result<ValidatedBroadcast, String> {
    let kind = validate_relay_tx(tx, store.network())?;
    if kind == TxKind::TreasurySpend {
        return Err("treasury spend transactions cannot be broadcast via HTTP relay".into());
    }
    if tx.tx_in.len() > MAX_BROADCAST_TX_INPUTS {
        return Err(format!(
            "transaction has {} inputs (max {MAX_BROADCAST_TX_INPUTS} allowed for HTTP broadcast)",
            tx.tx_in.len()
        ));
    }

    let txid = tx.tx_hash();
    let tip_height = store
        .chain_summary()
        .map_err(|e| e.to_string())?
        .indexed_height
        .unwrap_or(0);
    let params = store.network().params();
    let coinbase_maturity = u32::from(params.coinbase_maturity);
    let ticket_maturity = u32::from(params.ticket_maturity);
    let max_vote_subsidy = u64::try_from(params.base_subsidy).unwrap_or(0);
    let flags = standard_verify_flags(kind);

    let total_out_atoms: u64 = tx.tx_out.iter().try_fold(0u64, |acc, o| {
        u64::try_from(o.value)
            .ok()
            .and_then(|v| acc.checked_add(v))
            .ok_or_else(|| "transaction output value overflow".to_string())
    })?;

    let mut non_null_vins: Vec<(usize, Hash, u32, i8)> = Vec::with_capacity(tx.tx_in.len());
    for (vin_idx, inp) in tx.tx_in.iter().enumerate() {
        let op = &inp.previous_out_point;
        if vin_idx == 0 && kind == TxKind::Vote && op.hash == Hash::ZERO && op.index == u32::MAX {
            continue;
        }
        if mempool.is_outpoint_spent_by_other(&op.hash, op.index, &txid) {
            return Err(format!(
                "input {}:{} is already spent in mempool",
                op.hash, op.index
            ));
        }
        non_null_vins.push((vin_idx, op.hash, op.index, op.tree));
    }

    if non_null_vins.is_empty() {
        return Err("transaction has no verifiable inputs".into());
    }

    let query_ops: Vec<(Hash, u32)> = non_null_vins
        .iter()
        .map(|&(_, h, idx, _)| (h, idx))
        .collect();
    let utxos = store.get_utxos(&query_ops).map_err(|e| e.to_string())?;

    let mut confirmed_items: Vec<(usize, Hash, u32, u64)> = Vec::new();
    let mut confirmed_parent_hashes: Vec<Hash> = Vec::new();
    let mut confirmed_outpoints: Vec<(Hash, u32)> = Vec::new();
    let mut mempool_parents: Vec<Hash> = Vec::new();
    let mut total_in_atoms = 0u64;
    let mut verified_inputs = 0usize;

    for (&(vin_idx, prev_hash, prev_vout, prev_tree), utxo_opt) in non_null_vins.iter().zip(utxos) {
        let ticket_slot = is_ticket_spend_input(kind, vin_idx);
        if let Some(utxo) = utxo_opt {
            if i8::try_from(utxo.tree).ok() != Some(prev_tree) {
                return Err(format!(
                    "input {prev_hash}:{prev_vout} tree mismatch (expected {}, got {prev_tree})",
                    utxo.tree
                ));
            }
            if (utxo.script_kind == ScriptKind::TicketSubmission) != ticket_slot {
                if utxo.script_kind == ScriptKind::TicketSubmission {
                    return Err(format!(
                        "ticket submission output {prev_hash}:{prev_vout} can only be spent by a vote or revocation"
                    ));
                }
                return Err(format!(
                    "ticket input {prev_hash}:{prev_vout} must reference a ticket submission output"
                ));
            }
            if utxo.script_kind == ScriptKind::TicketSubmission {
                let required = ticket_maturity.saturating_add(1);
                let spend_height = tip_height.saturating_add(1);
                if spend_height.saturating_sub(utxo.height) < required {
                    return Err(format!(
                        "ticket input {prev_hash}:{prev_vout} has not reached required ticket maturity ({required})"
                    ));
                }
            }
            if matches!(
                utxo.tx_kind,
                TxKind::Coinbase | TxKind::TreasuryBase | TxKind::Vote | TxKind::Revocation
            ) {
                let spend_height = tip_height.saturating_add(1);
                if spend_height.saturating_sub(utxo.height) < coinbase_maturity {
                    return Err(format!(
                        "input {prev_hash}:{prev_vout} has not reached required maturity ({coinbase_maturity})"
                    ));
                }
            }
            confirmed_items.push((vin_idx, prev_hash, prev_vout, utxo.value_atoms));
            confirmed_parent_hashes.push(prev_hash);
            confirmed_outpoints.push((prev_hash, prev_vout));
        } else if let Some(parent_mp) = mempool.get(&prev_hash) {
            if ticket_slot {
                return Err(format!(
                    "ticket input {prev_hash}:{prev_vout} cannot spend an unconfirmed transaction"
                ));
            }
            let Some(prev_out) = parent_mp.tx.tx_out.get(prev_vout as usize) else {
                return Err(format!(
                    "unconfirmed input {prev_hash}:{prev_vout} output index out of bounds"
                ));
            };
            if AddrKey::from_script(prev_out.version, &prev_out.pk_script, store.network()).0
                == ScriptKind::TicketSubmission
            {
                return Err(format!(
                    "unconfirmed ticket submission output {prev_hash}:{prev_vout} cannot be spent"
                ));
            }
            if is_unspendable(prev_out.value, &prev_out.pk_script) {
                return Err(format!(
                    "unconfirmed input {prev_hash}:{prev_vout} is unspendable"
                ));
            }
            let val = u64::try_from(prev_out.value)
                .map_err(|_| format!("negative output value on input {prev_hash}:{prev_vout}"))?;
            verify_input_script(
                tx,
                &txid,
                vin_idx,
                prev_out.version,
                &prev_out.pk_script,
                flags,
            )?;
            total_in_atoms = total_in_atoms
                .checked_add(val)
                .ok_or_else(|| "transaction input value overflow".to_string())?;
            verified_inputs += 1;
            if !mempool_parents.contains(&prev_hash) {
                mempool_parents.push(prev_hash);
            }
        } else {
            return Err(format!(
                "input {prev_hash}:{prev_vout} is missing or already spent"
            ));
        }
    }

    if !confirmed_items.is_empty() {
        let locs = store
            .get_tx_locs(&confirmed_parent_hashes)
            .map_err(|e| e.to_string())?;
        let mut by_height: BTreeMap<u32, Vec<ConfirmedInputRef>> = BTreeMap::new();
        for ((vin_idx, prev_hash, prev_vout, prev_val), loc_opt) in
            confirmed_items.into_iter().zip(locs)
        {
            let Some(loc) = loc_opt else {
                return Err(format!("missing parent transaction {prev_hash}"));
            };
            if loc.disapproved {
                return Err(format!(
                    "input {prev_hash}:{prev_vout} belongs to a disapproved transaction"
                ));
            }
            by_height
                .entry(loc.height)
                .or_default()
                .push(ConfirmedInputRef {
                    vin_idx,
                    prev_hash,
                    prev_vout,
                    prev_val,
                    tree: loc.tree,
                    tx_index: loc.tx_index,
                });
        }

        if by_height.len() > MAX_BROADCAST_PARENT_BLOCKS {
            return Err(format!(
                "transaction references {} distinct parent blocks (max {MAX_BROADCAST_PARENT_BLOCKS} allowed for HTTP broadcast)",
                by_height.len()
            ));
        }

        for (height, items) in by_height {
            let Some(blk) = store.read_block_arc(height).map_err(|e| e.to_string())? else {
                return Err(format!("missing parent block at height {height}"));
            };
            for item in items {
                let slice = if item.tree == 0 {
                    &blk.transactions
                } else {
                    &blk.stransactions
                };
                let Some(prev_tx) = slice.get(item.tx_index as usize) else {
                    return Err(format!("missing parent transaction {}", item.prev_hash));
                };
                let Some(prev_out) = prev_tx.tx_out.get(item.prev_vout as usize) else {
                    return Err(format!(
                        "input {}:{} output index out of bounds",
                        item.prev_hash, item.prev_vout
                    ));
                };
                verify_input_script(
                    tx,
                    &txid,
                    item.vin_idx,
                    prev_out.version,
                    &prev_out.pk_script,
                    flags,
                )?;
                total_in_atoms = total_in_atoms
                    .checked_add(item.prev_val)
                    .ok_or_else(|| "transaction input value overflow".to_string())?;
                verified_inputs += 1;
            }
        }
    }

    if verified_inputs == 0 {
        return Err("transaction has no verifiable inputs".into());
    }
    if kind == TxKind::Vote {
        let max_vote_out = total_in_atoms.saturating_add(max_vote_subsidy);
        if total_out_atoms > max_vote_out {
            return Err(format!(
                "vote transaction outputs ({total_out_atoms}) exceed ticket input plus max subsidy ({max_vote_out})"
            ));
        }
    } else if total_in_atoms < total_out_atoms {
        return Err(format!(
            "transaction inputs ({total_in_atoms}) are less than outputs ({total_out_atoms})"
        ));
    }

    let fee_atoms = if matches!(kind, TxKind::Coinbase | TxKind::TreasuryBase | TxKind::Vote) {
        0
    } else {
        total_in_atoms.saturating_sub(total_out_atoms)
    };

    Ok(ValidatedBroadcast {
        txid,
        tx_kind: kind,
        size: tx.serialize_size(),
        total_in_atoms,
        total_out_atoms,
        fee_atoms,
        confirmed_outpoints,
        mempool_parents,
    })
}

/// Validates a user-submitted HTTP broadcast transaction against active [`ChainStore`] and
/// [`Mempool`] UTXOs, enforcing input existence, unspentness, coinbase/stake maturity, fee
/// non-negativity, and full `dcroxide_txscript` input signature/script execution.
///
/// Prevents prefix-hash (`txid`) mempool pinning where an attacker submits a valid Decred
/// transaction prefix with a bogus witness (`signature_script`).
pub fn validate_broadcast_tx(
    tx: &MsgTx,
    store: &ChainStore,
    mempool: &Mempool,
) -> std::result::Result<TxKind, String> {
    validate_broadcast_inputs(tx, store, mempool).map(|v| v.tx_kind)
}

/// Single live transaction held in the explorer mempool.
#[derive(Debug, Clone)]
pub struct MempoolEntry {
    /// Transaction hash.
    pub txid: Hash,
    /// Decoded Decred transaction.
    pub tx: MsgTx,
    /// Classified Decred transaction kind (`Regular`, `Ticket`, `Vote`, `Revocation`, `TAdd`, `TSpend`).
    pub tx_kind: TxKind,
    /// Serialized wire size in bytes.
    pub size: usize,
    /// Sum of inputs in atoms.
    pub total_in_atoms: u64,
    /// Sum of outputs in atoms.
    pub total_out_atoms: u64,
    /// Estimated fee in atoms.
    pub fee_atoms: u64,
    /// Unix timestamp (seconds) when first observed.
    pub first_seen: u64,
    /// Detected StakeShuffle mixing metadata if this is a CoinShuffle++ or mixed split tx.
    pub mix_info: Option<MixTxInfo>,
}

impl MempoolEntry {
    /// Converts this entry into a compact [`MempoolSummary`] for REST/WebSocket feeds.
    pub fn summary(&self) -> MempoolSummary {
        MempoolSummary {
            txid: self.txid.to_string(),
            tx_kind: self.tx_kind.api_name(),
            tx_kind_label: self.tx_kind.label(),
            size: self.size,
            total_out_atoms: self.total_out_atoms,
            fee_atoms: self.fee_atoms,
            first_seen: self.first_seen,
            mix_kind: self.mix_info.map(|m| m.kind.api_name()),
            mix_kind_label: self.mix_info.map(|m| m.kind.label()),
            mix_denom_atoms: self.mix_info.map(|m| m.denom_atoms),
            mix_count: self.mix_info.map(|m| m.mix_count),
        }
    }
}

/// Serializable compact mempool transaction summary for REST/WebSocket APIs.
#[derive(Debug, Clone, Serialize)]
pub struct MempoolSummary {
    /// Display hex txid.
    pub txid: String,
    /// Short tx kind identifier (`regular`, `ticket`, `vote`, `revocation`, `tadd`, `tspend`).
    pub tx_kind: &'static str,
    /// Display label (`Regular`, `Ticket`, `Vote`, `Revocation`, `TAdd`, `TSpend`).
    pub tx_kind_label: &'static str,
    /// Serialized size in bytes.
    pub size: usize,
    /// Total output value in atoms.
    pub total_out_atoms: u64,
    /// Fee in atoms.
    pub fee_atoms: u64,
    /// Unix timestamp first observed.
    pub first_seen: u64,
    /// Optional mixing subtype identifier (`coinshuffle` or `mixed_split`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mix_kind: Option<&'static str>,
    /// Optional mixing subtype label (`CoinShuffle++` or `Mixed Split`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mix_kind_label: Option<&'static str>,
    /// Optional mixed output denomination in atoms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mix_denom_atoms: Option<u64>,
    /// Optional number of outputs matching `mix_denom_atoms`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mix_count: Option<u32>,
}

/// Point-in-time snapshot of the live mempool.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MempoolSnapshot {
    /// Total unconfirmed transactions currently held.
    pub tx_count: usize,
    /// Total serialized bytes across all mempool transactions.
    pub total_bytes: usize,
    /// Total estimated fees in atoms.
    pub total_fees_atoms: u64,
    /// Unconfirmed stakeholder votes (`SSGen`).
    pub vote_count: usize,
    /// Unconfirmed ticket purchases (`SStx`).
    pub ticket_count: usize,
    /// Unconfirmed ticket revocations (`SSRtx`).
    pub revocation_count: usize,
    /// Unconfirmed StakeShuffle mixing transactions (`CoinShuffle++` + `MixedSplit`).
    pub mix_tx_count: usize,
    /// Aggregate mixed output volume across unconfirmed StakeShuffle transactions (atoms).
    pub mix_volume_atoms: u64,
    /// Most recent transactions sorted newest-first.
    pub txs: Vec<MempoolSummary>,
}

struct OrphanEntry {
    tx: MsgTx,
    size: usize,
    first_seen: u64,
    missing_parents: Vec<Hash>,
}

#[derive(Default)]
struct MempoolState {
    entries: HashMap<Hash, Arc<MempoolEntry>>,
    spent_outpoints: HashMap<(Hash, u32), Hash>,
    by_age: BTreeSet<(u64, Hash)>,
    total_bytes: usize,
    generation: u64,
    orphans: HashMap<Hash, OrphanEntry>,
    orphans_by_parent: HashMap<Hash, Vec<Hash>>,
    orphan_order: VecDeque<Hash>,
    orphan_bytes: usize,
}

impl MempoolState {
    fn insert_entry(&mut self, entry: Arc<MempoolEntry>) {
        let txid = entry.txid;
        for (vin_idx, inp) in entry.tx.tx_in.iter().enumerate() {
            let op = &inp.previous_out_point;
            let is_null = op.hash == Hash::ZERO && op.index == u32::MAX;
            if is_null || (entry.tx_kind == TxKind::Vote && vin_idx == 0) {
                continue;
            }
            self.spent_outpoints.insert((op.hash, op.index), txid);
        }
        self.by_age.insert((entry.first_seen, txid));
        self.total_bytes = self.total_bytes.saturating_add(entry.size);
        self.entries.insert(txid, entry);
        self.generation = self.generation.wrapping_add(1);
    }

    fn remove_entry(&mut self, txid: &Hash) -> Option<Arc<MempoolEntry>> {
        let removed = self.entries.remove(txid)?;
        self.total_bytes = self.total_bytes.saturating_sub(removed.size);
        self.by_age.remove(&(removed.first_seen, *txid));
        for inp in &removed.tx.tx_in {
            let key = (inp.previous_out_point.hash, inp.previous_out_point.index);
            if self.spent_outpoints.get(&key) == Some(txid) {
                self.spent_outpoints.remove(&key);
            }
        }
        self.generation = self.generation.wrapping_add(1);
        Some(removed)
    }

    fn remove_orphan(&mut self, txid: &Hash) -> Option<OrphanEntry> {
        let removed = self.orphans.remove(txid)?;
        self.orphan_bytes = self.orphan_bytes.saturating_sub(removed.size);
        self.orphan_order.retain(|h| h != txid);
        for parent in &removed.missing_parents {
            if let Some(list) = self.orphans_by_parent.get_mut(parent) {
                list.retain(|h| h != txid);
                if list.is_empty() {
                    self.orphans_by_parent.remove(parent);
                }
            }
        }
        Some(removed)
    }

    fn insert_orphan(&mut self, txid: Hash, tx: MsgTx, size: usize, missing_parents: Vec<Hash>) {
        if self.orphans.contains_key(&txid) || size > MAX_ORPHAN_BYTES {
            return;
        }
        while !self.orphans.is_empty()
            && (self.orphans.len() >= MAX_ORPHAN_TXS
                || self.orphan_bytes.saturating_add(size) > MAX_ORPHAN_BYTES)
        {
            let Some(oldest) = self.orphan_order.pop_front() else {
                break;
            };
            let _ = self.remove_orphan(&oldest);
        }
        let first_seen = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for &parent in &missing_parents {
            self.orphans_by_parent.entry(parent).or_default().push(txid);
        }
        self.orphan_bytes = self.orphan_bytes.saturating_add(size);
        self.orphan_order.push_back(txid);
        self.orphans.insert(
            txid,
            OrphanEntry {
                tx,
                size,
                first_seen,
                missing_parents,
            },
        );
    }

    fn take_orphans_for_parent(&mut self, parent: &Hash) -> Vec<MsgTx> {
        let Some(child_ids) = self.orphans_by_parent.remove(parent) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(child_ids.len());
        for child_id in child_ids {
            if let Some(entry) = self.remove_orphan(&child_id) {
                out.push(entry.tx);
            }
        }
        out
    }
}

/// Thread-safe bounded live mempool.
pub struct Mempool {
    inner: RwLock<MempoolState>,
    max_txs: usize,
    max_bytes: usize,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new()
    }
}

impl Mempool {
    /// Creates an empty [`Mempool`] with default transaction count (`5,000`) and byte (`64 MiB`) bounds.
    pub fn new() -> Self {
        Self::with_limits(MAX_MEMPOOL_TXS, MAX_MEMPOOL_BYTES)
    }

    /// Creates an empty [`Mempool`] with explicit transaction count and aggregate byte bounds.
    pub fn with_limits(max_txs: usize, max_bytes: usize) -> Self {
        Self {
            inner: RwLock::new(MempoolState::default()),
            max_txs: max_txs.max(1),
            max_bytes: max_bytes.max(1),
        }
    }

    /// Checks whether `(txid, vout)` is already spent by another active mempool transaction
    /// distinct from `ignore_txid`.
    pub fn is_outpoint_spent_by_other(
        &self,
        prev_txid: &Hash,
        prev_vout: u32,
        ignore_txid: &Hash,
    ) -> bool {
        let Ok(guard) = self.inner.read() else {
            return false;
        };
        guard
            .spent_outpoints
            .get(&(*prev_txid, prev_vout))
            .is_some_and(|spender| spender != ignore_txid)
    }

    /// Inserts an unconfirmed transaction if sane, inputs resolve to active UTXOs in `store`
    /// or `self`, and input scripts pass verification. Transactions referencing missing
    /// unconfirmed parents are buffered in a bounded orphan pool and promoted automatically
    /// once their parent arrives.
    pub fn insert(&self, tx: MsgTx, store: &ChainStore) -> Option<Arc<MempoolEntry>> {
        let inserted = self.insert_with_orphans(tx, store);
        inserted.into_iter().next()
    }

    /// Inserts an unconfirmed transaction and returns it along with any buffered orphan
    /// children unlocked by its arrival.
    pub fn insert_with_orphans(&self, tx: MsgTx, store: &ChainStore) -> Vec<Arc<MempoolEntry>> {
        let mut accepted = Vec::new();
        let Some(first) = self.insert_inner(tx, store, false) else {
            return accepted;
        };
        let mut queue = VecDeque::new();
        queue.push_back(first.txid);
        accepted.push(first);

        while let Some(parent_txid) = queue.pop_front() {
            if accepted.len() > MAX_ORPHAN_TXS {
                break;
            }
            let children = {
                let Ok(mut guard) = self.inner.write() else {
                    break;
                };
                guard.take_orphans_for_parent(&parent_txid)
            };
            for child_tx in children {
                if let Some(child_entry) = self.insert_inner(child_tx, store, false) {
                    queue.push_back(child_entry.txid);
                    accepted.push(child_entry);
                }
            }
        }
        accepted
    }

    /// Single-pass atomic validation and insertion for user-submitted HTTP broadcast
    /// transactions. Validates inputs, maturity, and scripts once, then atomically re-checks
    /// mempool double-spend conflicts, unconfirmed parent presence, and confirmed UTXO
    /// presence under the write lock before inserting.
    pub fn accept_broadcast_tx(
        &self,
        tx: MsgTx,
        store: &ChainStore,
    ) -> std::result::Result<Arc<MempoolEntry>, String> {
        let validated = validate_broadcast_inputs(&tx, store, self)?;
        if validated.size > self.max_bytes {
            return Err("transaction exceeds mempool byte capacity".into());
        }

        let first_seen = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        let mix_info = (validated.tx_kind == TxKind::Regular)
            .then(|| {
                let sbits = store.chain_summary().map_or(0, |s| s.current_sbits as i64);
                classify_mix_tx(&tx, sbits)
            })
            .flatten();

        let entry = Arc::new(MempoolEntry {
            txid: validated.txid,
            tx,
            tx_kind: validated.tx_kind,
            size: validated.size,
            total_in_atoms: validated.total_in_atoms,
            total_out_atoms: validated.total_out_atoms,
            fee_atoms: validated.fee_atoms,
            first_seen,
            mix_info,
        });

        let mut guard = self
            .inner
            .write()
            .map_err(|_| "mempool lock poisoned".to_string())?;

        // Re-check for concurrent double-spend conflicts under the write lock.
        for (vin_idx, inp) in entry.tx.tx_in.iter().enumerate() {
            let op = &inp.previous_out_point;
            let is_null = op.hash == Hash::ZERO && op.index == u32::MAX;
            if is_null || (entry.tx_kind == TxKind::Vote && vin_idx == 0) {
                continue;
            }
            if guard
                .spent_outpoints
                .get(&(op.hash, op.index))
                .is_some_and(|spender| spender != &validated.txid)
            {
                return Err(format!(
                    "input {}:{} is already spent in mempool",
                    op.hash, op.index
                ));
            }
        }
        for parent in &validated.mempool_parents {
            if !guard.entries.contains_key(parent) {
                return Err(format!(
                    "unconfirmed parent {parent} is no longer in mempool"
                ));
            }
        }
        if !validated.confirmed_outpoints.is_empty()
            && !store
                .all_utxos_present(&validated.confirmed_outpoints)
                .map_err(|e| e.to_string())?
        {
            return Err("confirmed input was spent concurrently".into());
        }

        if guard.entries.contains_key(&validated.txid) {
            guard.remove_entry(&validated.txid);
        }
        while !guard.entries.is_empty()
            && (guard.entries.len() >= self.max_txs
                || guard.total_bytes.saturating_add(validated.size) > self.max_bytes)
        {
            let Some(&(_, oldest_key)) = guard.by_age.first() else {
                break;
            };
            guard.remove_entry(&oldest_key);
        }
        guard.insert_entry(Arc::clone(&entry));
        Ok(entry)
    }

    /// Inserts or replaces an already-validated unconfirmed transaction in the mempool.
    #[cfg(test)]
    pub fn insert_or_replace(&self, tx: MsgTx, store: &ChainStore) -> Option<Arc<MempoolEntry>> {
        self.insert_inner(tx, store, true)
    }

    fn insert_inner(
        &self,
        tx: MsgTx,
        store: &ChainStore,
        replace_existing: bool,
    ) -> Option<Arc<MempoolEntry>> {
        self.insert_inner_with_hook(tx, store, replace_existing, || {})
    }

    fn insert_inner_with_hook<F: FnOnce()>(
        &self,
        tx: MsgTx,
        store: &ChainStore,
        replace_existing: bool,
        before_write_lock: F,
    ) -> Option<Arc<MempoolEntry>> {
        if !replace_existing && tx.tx_in.len() > MAX_P2P_MEMPOOL_TX_INPUTS {
            return None;
        }
        let tx_kind = validate_relay_tx(&tx, store.network()).ok()?;
        let size = tx.serialize_size();
        if size > self.max_bytes {
            return None;
        }

        let txid = tx.tx_hash();
        if !replace_existing
            && let Ok(guard) = self.inner.read()
            && guard.entries.contains_key(&txid)
        {
            return None;
        }

        let flags = standard_verify_flags(tx_kind);
        let total_out_atoms: u64 = tx
            .tx_out
            .iter()
            .try_fold(0u64, |acc, o| u64::try_from(o.value).ok()?.checked_add(acc))?;

        let mut missing_parents: Vec<Hash> = Vec::new();
        let mut confirmed_outpoints: Vec<(Hash, u32)> = Vec::new();
        let mut mempool_parents: Vec<Hash> = Vec::new();
        let mut verified_inputs = 0usize;
        let total_in_atoms = match tx_kind {
            TxKind::Coinbase | TxKind::TreasuryBase => total_out_atoms,
            TxKind::TreasurySpend => {
                let debit = u64::try_from(tx.tx_in.first()?.value_in).ok()?;
                verify_relay_tspend(&tx, store, debit, total_out_atoms).ok()?;
                debit
            }
            _ => {
                let mut sum = 0u64;
                let mut stakebase_atoms = 0u64;
                let mut non_null_vins: Vec<(usize, Hash, u32, i8)> =
                    Vec::with_capacity(tx.tx_in.len());
                for (vin_idx, inp) in tx.tx_in.iter().enumerate() {
                    if tx_kind == TxKind::Vote && vin_idx == 0 {
                        stakebase_atoms = u64::try_from(inp.value_in).ok()?;
                        continue;
                    }
                    let op = &inp.previous_out_point;
                    if self.is_outpoint_spent_by_other(&op.hash, op.index, &txid) {
                        return None;
                    }
                    non_null_vins.push((vin_idx, op.hash, op.index, op.tree));
                }

                let query_ops: Vec<(Hash, u32)> = non_null_vins
                    .iter()
                    .map(|&(_, h, idx, _)| (h, idx))
                    .collect();
                let utxos = store.get_utxos(&query_ops).ok()?;

                let mut confirmed_items: Vec<(usize, Hash, u32, u64)> = Vec::new();
                let mut confirmed_parent_hashes: Vec<Hash> = Vec::new();
                let mut missing_candidates: Vec<Hash> = Vec::new();

                for (&(vin_idx, prev_hash, prev_vout, prev_tree), utxo_opt) in
                    non_null_vins.iter().zip(utxos)
                {
                    let ticket_slot = is_ticket_spend_input(tx_kind, vin_idx);
                    if let Some(utxo) = utxo_opt {
                        if i8::try_from(utxo.tree).ok() != Some(prev_tree) {
                            return None;
                        }
                        if (utxo.script_kind == ScriptKind::TicketSubmission) != ticket_slot {
                            return None;
                        }
                        confirmed_items.push((vin_idx, prev_hash, prev_vout, utxo.value_atoms));
                        confirmed_parent_hashes.push(prev_hash);
                        confirmed_outpoints.push((prev_hash, prev_vout));
                    } else if let Some(parent_mp) = self.get(&prev_hash) {
                        if ticket_slot {
                            return None;
                        }
                        let prev_out = parent_mp.tx.tx_out.get(prev_vout as usize)?;
                        if AddrKey::from_script(
                            prev_out.version,
                            &prev_out.pk_script,
                            store.network(),
                        )
                        .0 == ScriptKind::TicketSubmission
                        {
                            return None;
                        }
                        if is_unspendable(prev_out.value, &prev_out.pk_script) {
                            return None;
                        }
                        if !replace_existing
                            && verify_input_script(
                                &tx,
                                &txid,
                                vin_idx,
                                prev_out.version,
                                &prev_out.pk_script,
                                flags,
                            )
                            .is_err()
                        {
                            return None;
                        }
                        sum = sum.checked_add(u64::try_from(prev_out.value).ok()?)?;
                        verified_inputs += 1;
                        if !mempool_parents.contains(&prev_hash) {
                            mempool_parents.push(prev_hash);
                        }
                    } else if !missing_candidates.contains(&prev_hash) {
                        missing_candidates.push(prev_hash);
                    }
                }

                if !missing_candidates.is_empty() {
                    let locs = store.get_tx_locs(&missing_candidates).ok()?;
                    for (parent_hash, loc_opt) in missing_candidates.into_iter().zip(locs) {
                        // If the parent is already confirmed (and not disapproved) in `store`,
                        // this outpoint is already spent or invalid — reject instead of buffering.
                        if let Some(loc) = loc_opt
                            && !loc.disapproved
                        {
                            return None;
                        }
                        missing_parents.push(parent_hash);
                    }
                }

                if missing_parents.is_empty() && !confirmed_items.is_empty() {
                    let locs = store.get_tx_locs(&confirmed_parent_hashes).ok()?;
                    let mut by_height: BTreeMap<u32, Vec<ConfirmedInputRef>> = BTreeMap::new();
                    for ((vin_idx, prev_hash, prev_vout, prev_val), loc_opt) in
                        confirmed_items.into_iter().zip(locs)
                    {
                        let loc = loc_opt?;
                        if loc.disapproved {
                            return None;
                        }
                        by_height
                            .entry(loc.height)
                            .or_default()
                            .push(ConfirmedInputRef {
                                vin_idx,
                                prev_hash,
                                prev_vout,
                                prev_val,
                                tree: loc.tree,
                                tx_index: loc.tx_index,
                            });
                    }

                    for (height, items) in by_height {
                        let blk = store.read_block_arc(height).ok()??;
                        for item in items {
                            let slice = if item.tree == 0 {
                                &blk.transactions
                            } else {
                                &blk.stransactions
                            };
                            let prev_tx = slice.get(item.tx_index as usize)?;
                            let prev_out = prev_tx.tx_out.get(item.prev_vout as usize)?;
                            if !replace_existing
                                && verify_input_script(
                                    &tx,
                                    &txid,
                                    item.vin_idx,
                                    prev_out.version,
                                    &prev_out.pk_script,
                                    flags,
                                )
                                .is_err()
                            {
                                return None;
                            }
                            sum = sum.checked_add(item.prev_val)?;
                            verified_inputs += 1;
                        }
                    }
                }
                if missing_parents.is_empty() && tx_kind == TxKind::Vote {
                    let max_vote_subsidy =
                        u64::try_from(store.network().params().base_subsidy).unwrap_or(0);
                    if stakebase_atoms > max_vote_subsidy
                        || total_out_atoms > sum.saturating_add(max_vote_subsidy)
                    {
                        return None;
                    }
                    sum = sum.saturating_add(stakebase_atoms);
                }
                sum
            }
        };

        if !missing_parents.is_empty() {
            if !replace_existing && let Ok(mut guard) = self.inner.write() {
                guard.insert_orphan(txid, tx, size, missing_parents);
            }
            return None;
        }

        if tx_kind != TxKind::TreasurySpend {
            if verified_inputs == 0 {
                return None;
            }
            if tx_kind != TxKind::Vote && total_in_atoms < total_out_atoms {
                return None;
            }
        }

        let fee_atoms = if matches!(
            tx_kind,
            TxKind::Coinbase | TxKind::TreasuryBase | TxKind::Vote
        ) {
            0
        } else {
            total_in_atoms.saturating_sub(total_out_atoms)
        };

        let first_seen = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        let mix_info = (tx_kind == TxKind::Regular)
            .then(|| {
                let sbits = store.chain_summary().map_or(0, |s| s.current_sbits as i64);
                classify_mix_tx(&tx, sbits)
            })
            .flatten();

        let entry = Arc::new(MempoolEntry {
            txid,
            tx,
            tx_kind,
            size,
            total_in_atoms,
            total_out_atoms,
            fee_atoms,
            first_seen,
            mix_info,
        });

        before_write_lock();
        let Ok(mut guard) = self.inner.write() else {
            return None;
        };
        if guard.entries.contains_key(&txid) && !replace_existing {
            return None;
        }
        // Re-check for a concurrent double-spend under the write lock (including replacements).
        for (vin_idx, inp) in entry.tx.tx_in.iter().enumerate() {
            let op = &inp.previous_out_point;
            let is_null = op.hash == Hash::ZERO && op.index == u32::MAX;
            if is_null || (tx_kind == TxKind::Vote && vin_idx == 0) {
                continue;
            }
            if guard
                .spent_outpoints
                .get(&(op.hash, op.index))
                .is_some_and(|spender| spender != &txid)
            {
                return None;
            }
        }
        for parent in &mempool_parents {
            if !guard.entries.contains_key(parent) {
                return None;
            }
        }
        match store.get_tx_loc(&txid) {
            Ok(Some(loc)) if !loc.disapproved => return None,
            Ok(_) => {}
            Err(_) => return None,
        }
        if !confirmed_outpoints.is_empty()
            && !store
                .all_utxos_present(&confirmed_outpoints)
                .unwrap_or(false)
        {
            return None;
        }
        if tx_kind == TxKind::TreasurySpend {
            let active_tspends = guard
                .entries
                .values()
                .filter(|e| e.tx_kind == TxKind::TreasurySpend && e.txid != txid)
                .count();
            if active_tspends >= MAX_MEMPOOL_TSPENDS {
                return None;
            }
        }
        if guard.entries.contains_key(&txid) {
            guard.remove_entry(&txid);
        }
        while !guard.entries.is_empty()
            && (guard.entries.len() >= self.max_txs
                || guard.total_bytes.saturating_add(size) > self.max_bytes)
        {
            let Some(&(_, oldest_key)) = guard.by_age.first() else {
                break;
            };
            guard.remove_entry(&oldest_key);
        }
        guard.insert_entry(Arc::clone(&entry));
        Some(entry)
    }

    /// Returns whether `txid` is currently tracked in the mempool.
    pub fn contains(&self, txid: &Hash) -> bool {
        self.inner
            .read()
            .is_ok_and(|g| g.entries.contains_key(txid))
    }

    /// Looks up a single mempool transaction by `txid`.
    pub fn get(&self, txid: &Hash) -> Option<Arc<MempoolEntry>> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.entries.get(txid).cloned())
    }

    /// Removes confirmed transactions after a block batch commits.
    pub fn evict_confirmed(&self, txids: &[Hash]) -> usize {
        if txids.is_empty() {
            return 0;
        }
        let Ok(mut guard) = self.inner.write() else {
            return 0;
        };
        let mut removed = 0usize;
        for id in txids {
            if guard.remove_entry(id).is_some() {
                removed += 1;
            }
            let _ = guard.remove_orphan(id);
        }
        removed
    }

    /// Prunes stale mempool entries older than `max_age_secs`.
    pub fn prune_older_than(&self, max_age_secs: u64) -> usize {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let cutoff = now.saturating_sub(max_age_secs);
        let Ok(mut guard) = self.inner.write() else {
            return 0;
        };
        let expired: Vec<Hash> = guard
            .by_age
            .iter()
            .take_while(|&&(ts, _)| ts < cutoff)
            .map(|&(_, id)| id)
            .collect();
        let mut removed = 0usize;
        for id in expired {
            if guard.remove_entry(&id).is_some() {
                removed += 1;
            }
        }
        let expired_orphans: Vec<Hash> = guard
            .orphans
            .iter()
            .filter_map(|(&id, e)| (e.first_seen < cutoff).then_some(id))
            .collect();
        for id in expired_orphans {
            let _ = guard.remove_orphan(&id);
        }
        let MempoolState {
            orphans,
            orphan_order,
            ..
        } = &mut *guard;
        orphan_order.retain(|id| orphans.contains_key(id));
        removed
    }

    /// Returns `(tx_count, total_bytes)` in O(1) without sorting or cloning transaction summaries.
    pub fn counts(&self) -> (usize, usize) {
        let Ok(guard) = self.inner.read() else {
            return (0, 0);
        };
        (guard.entries.len(), guard.total_bytes)
    }

    /// Monotonic generation counter incremented whenever mempool entries change.
    pub fn generation(&self) -> u64 {
        self.inner.read().map_or(0, |g| g.generation)
    }

    /// Builds a [`MempoolSnapshot`] containing accurate aggregate totals across the entire
    /// mempool and at most `limit` newest-first transaction summaries.
    pub fn snapshot_top(&self, limit: usize) -> MempoolSnapshot {
        let Ok(guard) = self.inner.read() else {
            return MempoolSnapshot::default();
        };

        let tx_count = guard.entries.len();
        let mut total_bytes = 0usize;
        let mut total_fees_atoms = 0u64;
        let mut vote_count = 0usize;
        let mut ticket_count = 0usize;
        let mut revocation_count = 0usize;
        let mut mix_tx_count = 0usize;
        let mut mix_volume_atoms = 0u64;

        let mut entries: Vec<&Arc<MempoolEntry>> = Vec::with_capacity(tx_count);
        for e in guard.entries.values() {
            total_bytes = total_bytes.saturating_add(e.size);
            total_fees_atoms = total_fees_atoms.saturating_add(e.fee_atoms);
            match e.tx_kind {
                TxKind::Vote => vote_count += 1,
                TxKind::Ticket => ticket_count += 1,
                TxKind::Revocation => revocation_count += 1,
                _ => {}
            }
            if let Some(m) = e.mix_info {
                mix_tx_count += 1;
                mix_volume_atoms = mix_volume_atoms.saturating_add(m.mixed_volume_atoms());
            }
            if limit > 0 {
                entries.push(e);
            }
        }

        let cmp = |a: &&Arc<MempoolEntry>, b: &&Arc<MempoolEntry>| {
            b.first_seen.cmp(&a.first_seen).then(a.txid.cmp(&b.txid))
        };
        if limit == 0 {
            entries.clear();
        } else if entries.len() > limit {
            entries.select_nth_unstable_by(limit, cmp);
            entries.truncate(limit);
            entries.sort_by(cmp);
        } else {
            entries.sort_by(cmp);
        }

        let txs = entries.into_iter().map(|e| e.summary()).collect();

        MempoolSnapshot {
            tx_count,
            total_bytes,
            total_fees_atoms,
            vote_count,
            ticket_count,
            revocation_count,
            mix_tx_count,
            mix_volume_atoms,
            txs,
        }
    }

    /// Builds a sorted [`MempoolSnapshot`] (newest-first).
    pub fn snapshot(&self) -> MempoolSnapshot {
        self.snapshot_top(usize::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcroxide_wire::{BlockHeader, MsgBlock, OutPoint, TX_TREE_REGULAR, TxIn, TxOut};
    use tempfile::tempdir;

    fn make_coinbase(height: u32, value: i64) -> MsgTx {
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: value,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![0x04, height as u8, (height >> 8) as u8, 0x01, 0x02],
            }],
            tx_out: vec![TxOut {
                value,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: height,
            expiry: 0,
        }
    }

    fn make_block(
        prev_hash: Hash,
        height: u32,
        timestamp: u32,
        vote_bits: u16,
        transactions: Vec<MsgTx>,
    ) -> MsgBlock {
        MsgBlock {
            header: BlockHeader {
                version: 9,
                prev_block: prev_hash,
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits,
                final_state: [0; 6],
                voters: 0,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 0,
                bits: 0x207f_ffff,
                sbits: 2_0000_0000,
                height,
                size: 0,
                timestamp,
                nonce: height,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions,
            stransactions: Vec::new(),
        }
    }

    #[test]
    fn insert_inner_rechecks_confirmed_tx_utxos_and_mempool_parents_under_write_lock() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let cb1 = make_coinbase(1, 10_0000_0000);
        let cb1_id = cb1.tx_hash();
        let blk1 = make_block(
            genesis.block_hash(),
            1,
            genesis.header.timestamp + 60,
            1,
            vec![cb1],
        );
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let tx1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_id,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 10_0000_0000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 9_9999_0000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let tx1_id = tx1.tx_hash();
        let cb2 = make_coinbase(2, 10_0000_0000);
        let cb2_id = cb2.tx_hash();
        let blk2 = make_block(
            blk1.block_hash(),
            2,
            blk1.header.timestamp + 60,
            1,
            vec![cb2, tx1.clone()],
        );

        // 1. Concurrent block commit confirming `tx1` (and spending `cb1_id:0`) right before
        //    `insert_inner` acquires `self.inner.write()` must cause `insert_inner` to reject.
        let mp = Mempool::new();
        let res = mp.insert_inner_with_hook(tx1.clone(), &store, false, || {
            store.connect_blocks_batch(&[(2, &blk2)]).unwrap();
            mp.evict_confirmed(&[tx1_id]);
        });
        assert!(
            res.is_none() && !mp.contains(&tx1_id),
            "already-confirmed tx must not be inserted into mempool after concurrent block commit"
        );

        // Also direct `insert_or_replace` on an already-confirmed non-disapproved tx must reject.
        assert!(mp.insert_or_replace(tx1.clone(), &store).is_none());

        // 2. Concurrent eviction of unconfirmed `parent_tx` right before `child_tx` acquires
        //    `self.inner.write()` must cause `insert_inner` to reject `child_tx`.
        let parent_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb2_id,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 10_0000_0000,
                block_height: 2,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 9_9999_0000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let parent_id = parent_tx.tx_hash();
        let child_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: parent_id,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 9_9999_0000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 9_9998_0000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let child_id = child_tx.tx_hash();
        let mp_evict = Mempool::new();
        assert!(mp_evict.insert(parent_tx, &store).is_some());
        let child_res = mp_evict.insert_inner_with_hook(child_tx, &store, false, || {
            mp_evict.evict_confirmed(&[parent_id]);
        });
        assert!(
            child_res.is_none() && !mp_evict.contains(&child_id),
            "child tx must not be inserted if its unconfirmed mempool parent was evicted before write lock"
        );

        // 3. When block 3 disapproves block 2's regular tree (`vote_bits = 0`), `tx1` has
        //    `loc.disapproved == true` and its input UTXO is restored, so `mp.insert(tx1)` must succeed.
        let cb3 = make_coinbase(3, 10_0000_0000);
        let blk3 = make_block(
            blk2.block_hash(),
            3,
            blk2.header.timestamp + 60,
            0,
            vec![cb3],
        );
        store.connect_blocks_batch(&[(3, &blk3)]).unwrap();
        assert!(
            mp.insert(tx1, &store).is_some() && mp.contains(&tx1_id),
            "disapproved regular transaction must still be re-admitted to mempool"
        );
    }

    #[test]
    fn broadcast_input_cap_orphan_order_cleanup_and_mempool_counts_snapshot_top() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let genesis = &DcrNetwork::Simnet.params().genesis_block;
        store.connect_blocks_batch(&[(0, genesis)]).unwrap();

        // 1. Broadcast tx exceeding MAX_BROADCAST_TX_INPUTS is rejected immediately before DB work.
        let many_inputs: Vec<TxIn> = (0..=MAX_BROADCAST_TX_INPUTS)
            .map(|i| TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([1u8; 32]),
                    index: i as u32,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 1000,
                block_height: 0,
                block_index: 0,
                signature_script: Vec::new(),
            })
            .collect();
        let big_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: many_inputs,
            tx_out: vec![TxOut {
                value: 1000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let mp = Mempool::new();
        let err = mp.accept_broadcast_tx(big_tx, &store).unwrap_err();
        assert!(
            err.contains("inputs"),
            "expected broadcast input cap error, got: {err}"
        );

        // 2. remove_orphan cleans orphan_order so repeated orphan churn does not leak entries.
        {
            let mut state = mp.inner.write().unwrap();
            let dummy = MsgTx {
                ser_type: TxSerializeType::Full,
                version: 1,
                tx_in: Vec::new(),
                tx_out: Vec::new(),
                lock_time: 0,
                expiry: 0,
            };
            for i in 0u32..500 {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_le_bytes());
                let h = Hash(id);
                let parent = Hash([0xaa; 32]);
                state.insert_orphan(h, dummy.clone(), 128, vec![parent]);
                assert!(state.remove_orphan(&h).is_some());
            }
            assert!(state.orphans.is_empty());
            assert!(
                state.orphan_order.is_empty(),
                "orphan_order must not retain removed orphan IDs"
            );
        }

        // 3. counts() and snapshot_top() match full snapshot() accurately.
        {
            let mut state = mp.inner.write().unwrap();
            for i in 0u64..15 {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&i.to_le_bytes());
                let entry = Arc::new(MempoolEntry {
                    txid: Hash(id),
                    tx: MsgTx {
                        ser_type: TxSerializeType::Full,
                        version: 1,
                        tx_in: Vec::new(),
                        tx_out: Vec::new(),
                        lock_time: i as u32,
                        expiry: 0,
                    },
                    tx_kind: TxKind::Regular,
                    size: 100 + i as usize,
                    total_in_atoms: 1_000,
                    total_out_atoms: 900,
                    fee_atoms: 100,
                    first_seen: 1_700_000_000 + i,
                    mix_info: None,
                });
                state.insert_entry(entry);
            }
        }
        let full = mp.snapshot();
        let (cnt, bytes) = mp.counts();
        assert_eq!(cnt, full.tx_count);
        assert_eq!(bytes, full.total_bytes);
        let top5 = mp.snapshot_top(5);
        assert_eq!(top5.tx_count, full.tx_count);
        assert_eq!(top5.total_bytes, full.total_bytes);
        assert_eq!(top5.total_fees_atoms, full.total_fees_atoms);
        assert_eq!(top5.txs.len(), 5);
        for (a, b) in top5.txs.iter().zip(full.txs.iter().take(5)) {
            assert_eq!(a.txid, b.txid);
        }
    }
}
