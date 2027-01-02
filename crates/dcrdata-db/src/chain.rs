//! `chain.redb` blockchain store: headers, dual-tree sequential block/tx/UTXO/address/
//! staking/treasury/governance indexing, rolling undo log for reorgs & parent regular-tree
//! disapprovals, and lock-free read queries.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use dcroxide_chainhash::Hash;
use dcroxide_wire::{BlockHeader, MsgBlock, MsgTx};
use redb::{
    Database, Durability, ReadOnlyDatabase, ReadableDatabase, ReadableTable, Table, TableDefinition,
};

use crate::blobs::{BlockBlobStore, PreparedBlob};
use crate::error::{DbError, Result};
use crate::network::DcrNetwork;
use crate::types::{
    AddrKey, AddrTotals, AddrUndoDelta, AgendaChoiceTally, AgendaSummary, BlockHeaderInfo,
    BlockMeta, BlockMixUndo, BlockSwapUndo, BlockUndo, ChainSummary, DailyMixStats, DailyStats,
    DailySwapStats, HeaderMeta, MIN_SWAP_SIG_SCRIPT_LEN, MIX_UTXO_FLAG_STAKE_TREE,
    MIX_UTXO_FLAG_TICKET, MixEvent, MixTreeUndo, MixTxKind, MixingSummary, PowEra,
    ResolvedAddrUtxo, ScriptKind, SwapDirection, SwapEvent, SwapStatus, SwapSummary, SwapUndoEvent,
    TreasuryEvent, TreasuryEventKind, TreeUndo, TxKind, TxLoc, TxSwapAnnotation, TxSwapRole,
    UtxoEntry, classify_mix_tx, classify_tx, cspp_denom_index, extract_swap_from_sig_script,
    infer_dex_swap_direction,
};

/// Maximum possible Decred supply in atoms (21,000,000 DCR).
const MAX_ATOMS: u64 = 21_000_000 * 100_000_000;

/// Rolling number of recent blocks retained in `undo_log` for instant reorg rollback.
pub const MAX_UNDO_DEPTH: u32 = 200;

/// Maximum contiguous 180-byte raw wire headers served in one Web-SPV batch (`9.0 MiB` raw).
pub const MAX_RAW_HEADERS_BATCH: u32 = 50_000;

/// Fixed serialized Decred wire block header length in bytes.
const RAW_HEADER_LEN: usize = 180;

/// Grandfathered Decred same-block-stake-spend (SBSS) regular transaction outputs
/// (`(height, txid_internal_bytes)`). In each of these 7 historical blocks, a stake
/// transaction spent output 0 of a regular transaction in the same block before the
/// consensus rule forbidding same-block stake spends was enforced.
const SBSS_VIOLATIONS_MAINNET: &[(u32, [u8; 32])] = &[
    (
        1_106_817,
        [
            0x3b, 0x61, 0x39, 0xb9, 0xe3, 0xe5, 0x2d, 0x88, 0x09, 0xdb, 0x3a, 0x2a, 0x88, 0x39,
            0x66, 0x78, 0x5e, 0x5b, 0xfd, 0x31, 0x43, 0xd5, 0xe0, 0x6e, 0xaa, 0xc8, 0x12, 0x5f,
            0xdc, 0xec, 0x75, 0x08,
        ],
    ),
    (
        1_106_831,
        [
            0x27, 0xee, 0x80, 0x7c, 0xc3, 0xb0, 0xae, 0xfe, 0xcd, 0xba, 0x38, 0x7b, 0xa6, 0x0c,
            0x44, 0xa3, 0x3e, 0xd4, 0x53, 0x08, 0x90, 0xd2, 0x0f, 0x48, 0x33, 0xcd, 0x37, 0x89,
            0x35, 0x71, 0x4e, 0x71,
        ],
    ),
    (
        1_106_837,
        [
            0x18, 0xcd, 0xda, 0x2c, 0x3c, 0xa3, 0x38, 0x9f, 0xd6, 0x88, 0x3f, 0x26, 0x3c, 0x64,
            0xa7, 0xcd, 0x37, 0xbd, 0x40, 0x7f, 0xf2, 0x68, 0x3e, 0xc1, 0xe3, 0x34, 0xa3, 0xef,
            0xa4, 0x09, 0xba, 0xae,
        ],
    ),
    (
        1_106_854,
        [
            0x39, 0xa4, 0xc7, 0x70, 0x14, 0x15, 0xc8, 0x28, 0xcf, 0xb3, 0xdb, 0xd2, 0xa9, 0xc2,
            0x55, 0xd7, 0xa6, 0xac, 0x19, 0x93, 0x47, 0x2e, 0xaa, 0x84, 0x70, 0xdd, 0xd6, 0xd9,
            0x66, 0x82, 0x22, 0x17,
        ],
    ),
    (
        1_106_860,
        [
            0x6d, 0x4e, 0xfc, 0x70, 0x92, 0x9b, 0x1f, 0x06, 0x58, 0xfd, 0x7d, 0x45, 0x66, 0x57,
            0x03, 0x5e, 0xc2, 0x52, 0xf4, 0xa1, 0xdc, 0x74, 0x94, 0x96, 0x03, 0x9f, 0x60, 0x1b,
            0xed, 0xd3, 0xd6, 0x20,
        ],
    ),
    (
        1_107_195,
        [
            0xd3, 0xb2, 0x0a, 0xac, 0x85, 0xab, 0xd3, 0x4d, 0xa6, 0xde, 0xe8, 0x6b, 0x82, 0xf1,
            0x72, 0x97, 0x8d, 0xcf, 0xb3, 0x6f, 0x90, 0xb1, 0x95, 0xb7, 0x1c, 0x63, 0x0c, 0xfe,
            0x98, 0x18, 0x2e, 0x5d,
        ],
    ),
];

const SBSS_VIOLATIONS_TESTNET3: &[(u32, [u8; 32])] = &[(
    1_980_161,
    [
        0x58, 0xbb, 0xdc, 0xb3, 0x76, 0xa6, 0xb7, 0xc6, 0x5f, 0xb7, 0xad, 0x63, 0xd8, 0xb7, 0xbe,
        0x4c, 0x44, 0x9e, 0x0a, 0xe1, 0xdb, 0xc1, 0xb5, 0xbb, 0xc5, 0x7b, 0x77, 0x1a, 0xed, 0x6e,
        0x1b, 0x45,
    ],
)];

fn sbss_violation_txid(network: DcrNetwork, height: u32) -> Option<[u8; 32]> {
    let table: &[(u32, [u8; 32])] = match network {
        DcrNetwork::Mainnet => SBSS_VIOLATIONS_MAINNET,
        DcrNetwork::Testnet3 => SBSS_VIOLATIONS_TESTNET3,
        DcrNetwork::Simnet | DcrNetwork::Regnet => return None,
    };
    table
        .iter()
        .find_map(|&(h, txid)| (h == height).then_some(txid))
}

#[derive(Clone, Copy)]
struct PreseededSbss {
    txid: [u8; 32],
    vout: u32,
    value_atoms: u64,
    addr_key: Option<AddrKey>,
}

fn preseed_sbss_output(
    height: u32,
    block: &MsgBlock,
    reg_txids: &[[u8; 32]],
    treasury_active: bool,
    network: DcrNetwork,
    overlay: &mut BatchOverlay,
) -> Option<PreseededSbss> {
    if height == 0 {
        return None;
    }
    let sbss_txid = sbss_violation_txid(network, height)?;
    preseed_sbss_output_for_txid(
        height,
        sbss_txid,
        block,
        reg_txids,
        treasury_active,
        network,
        overlay,
    )
}

fn preseed_sbss_output_for_txid(
    height: u32,
    sbss_txid: [u8; 32],
    block: &MsgBlock,
    reg_txids: &[[u8; 32]],
    treasury_active: bool,
    network: DcrNetwork,
    overlay: &mut BatchOverlay,
) -> Option<PreseededSbss> {
    if height == 0 {
        return None;
    }
    let (tx_idx_usize, tx) = block
        .transactions
        .iter()
        .enumerate()
        .zip(reg_txids)
        .find_map(|((idx, tx), &txid)| (txid == sbss_txid).then_some((idx, tx)))?;
    let out = tx.tx_out.first()?;
    if dcroxide_txscript::is_unspendable(out.value, &out.pk_script) {
        return None;
    }
    let val_atoms = u64::try_from(out.value).ok().filter(|&v| v <= MAX_ATOMS)?;
    let tx_kind = classify_tx(tx, 0, tx_idx_usize as u32, treasury_active);
    let (script_kind, addr_key) = AddrKey::from_script(out.version, &out.pk_script, network);
    let utxo = UtxoEntry {
        value_atoms: val_atoms,
        height,
        tree: 0,
        tx_kind,
        script_kind,
        addr_key,
    };
    overlay.utxos.insert_fresh((sbss_txid, 0), utxo);
    if let Some(ak) = addr_key {
        overlay
            .addr_utxos
            .insert_fresh((ak, sbss_txid, 0), val_atoms);
    }
    Some(PreseededSbss {
        txid: sbss_txid,
        vout: 0,
        value_atoms: val_atoms,
        addr_key,
    })
}

/// Schema version stored in `meta["schema_version"]`.
const SCHEMA_VERSION: u32 = 2;
const META_KEY_SCHEMA: &str = "schema_version";
const META_KEY_NETWORK: &str = "network";
const META_KEY_SUMMARY: &str = "chain_summary";
const META_KEY_MIXING_SUMMARY: &str = "mixing_summary";
const META_KEY_MIXING_BACKFILLED: &str = "mixing_backfilled_height";
const META_KEY_SWAP_SUMMARY: &str = "swap_summary";

// ── redb table definitions ───────────────────────────────────────────────────

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const HEADERS_BY_HEIGHT: TableDefinition<u32, &[u8]> = TableDefinition::new("headers_by_height");
const HEADER_HEIGHT_BY_HASH: TableDefinition<&[u8], u32> =
    TableDefinition::new("header_height_by_hash");
const BLOCKS_BY_HEIGHT: TableDefinition<u32, &[u8]> = TableDefinition::new("blocks_by_height");
const HEIGHT_BY_HASH: TableDefinition<&[u8], u32> = TableDefinition::new("height_by_hash");
const TX_LOC: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tx_loc");
type OutPointKey<'a> = (&'a [u8], u32);
const UTXOS: TableDefinition<OutPointKey<'_>, &[u8]> = TableDefinition::new("utxos");
const SPENT_BY: TableDefinition<OutPointKey<'_>, OutPointKey<'_>> =
    TableDefinition::new("spent_by");
const ADDR_SUMMARY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("addr_summary");
/// Key: `(addr_key_21, height, tree, tx_index)` -> signed net atoms delta for that tx.
const ADDR_TXS: TableDefinition<(&[u8], u32, u8, u32), i64> = TableDefinition::new("addr_txs");
const ADDR_UTXOS: TableDefinition<(&[u8], &[u8], u32), u64> = TableDefinition::new("addr_utxos");
/// Key: `(height, stake_tx_index)` -> serialized [`TreasuryEvent`] (`TAdd` / `TSpend`).
const TREASURY_EVENTS: TableDefinition<(u32, u32), &[u8]> = TableDefinition::new("treasury_events");
/// Key: `(stake_version, vote_bits)` -> cumulative count of `SSGen` votes cast.
const VOTE_TALLIES: TableDefinition<(u32, u16), u64> = TableDefinition::new("vote_tallies");
const CHART_DAILY: TableDefinition<u32, &[u8]> = TableDefinition::new("chart_daily");
const UNDO_LOG: TableDefinition<u32, &[u8]> = TableDefinition::new("undo_log");
/// Additive per-height packed txid table: `[reg_count: u32 LE, reg_txids.., stake_txids..]`.
const BLOCK_TXIDS: TableDefinition<u32, &[u8]> = TableDefinition::new("block_txids");
/// Additive per-height 6-byte consensus lottery `final_state` table.
const BLOCK_FINAL_STATE: TableDefinition<u32, &[u8]> = TableDefinition::new("block_final_state");
/// Additive active unspent mixed UTXOs: `(txid, vout) -> (value_atoms, created_height, flags)`.
const MIXED_UTXOS: TableDefinition<OutPointKey<'_>, (u64, u32, u8)> =
    TableDefinition::new("mixed_utxos");
/// Additive StakeShuffle mixing transaction events: `(height, reg_tx_index) -> MixEvent`.
const MIX_EVENTS: TableDefinition<(u32, u32), &[u8]> = TableDefinition::new("mix_events");
/// Additive per-UTC-day StakeShuffle mixing statistics: `utc_day -> DailyMixStats`.
const MIX_DAILY: TableDefinition<u32, &[u8]> = TableDefinition::new("mix_daily");
/// Additive rolling per-height mixing undo records: `height -> BlockMixUndo`.
const MIX_UNDO: TableDefinition<u32, &[u8]> = TableDefinition::new("mix_undo");
/// Atomic swap spend events: `(height, event_idx) -> SwapEvent`.
const SWAP_EVENTS: TableDefinition<(u32, u32), &[u8]> = TableDefinition::new("swap_events");
/// Per-UTC-day atomic swap aggregates: `utc_day -> DailySwapStats`.
const SWAP_DAILY: TableDefinition<u32, &[u8]> = TableDefinition::new("swap_daily");
/// Rolling per-height atomic swap undo records: `height -> BlockSwapUndo`.
const SWAP_UNDO: TableDefinition<u32, &[u8]> = TableDefinition::new("swap_undo");
/// Additive archive of active disapproved regular transaction locations:
/// `(txid, height) -> TxLoc` (`disapproved: true`).
const DISAPPROVED_TX_LOCS: TableDefinition<OutPointKey<'_>, &[u8]> =
    TableDefinition::new("disapproved_tx_locs");

fn pack_block_txids(reg: &[[u8; 32]], stk: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + (reg.len() + stk.len()) * 32);
    out.extend_from_slice(&(reg.len() as u32).to_le_bytes());
    for id in reg {
        out.extend_from_slice(id);
    }
    for id in stk {
        out.extend_from_slice(id);
    }
    out
}

fn unpack_block_txids(raw: &[u8]) -> Option<(Vec<Hash>, Vec<Hash>)> {
    if raw.len() < 4 || !(raw.len() - 4).is_multiple_of(32) {
        return None;
    }
    let reg_count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let total = (raw.len() - 4) / 32;
    if reg_count > total {
        return None;
    }
    let stk_count = total - reg_count;
    let mut reg = Vec::with_capacity(reg_count);
    let mut stk = Vec::with_capacity(stk_count);
    let payload = &raw[4..];
    for &chunk in payload[..reg_count * 32].as_chunks::<32>().0 {
        reg.push(Hash(chunk));
    }
    for &chunk in payload[reg_count * 32..].as_chunks::<32>().0 {
        stk.push(Hash(chunk));
    }
    Some((reg, stk))
}

fn txid_at_position(raw: &[u8], tree: u8, tx_index: u32) -> Option<Hash> {
    if raw.len() < 4 || !(raw.len() - 4).is_multiple_of(32) {
        return None;
    }
    let reg_count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let total = (raw.len() - 4) / 32;
    if reg_count > total {
        return None;
    }
    let idx = tx_index as usize;
    let slot = if tree == 0 {
        if idx >= reg_count {
            return None;
        }
        idx
    } else {
        let stk_count = total - reg_count;
        if idx >= stk_count {
            return None;
        }
        reg_count + idx
    };
    let start = 4 + slot * 32;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw[start..start + 32]);
    Some(Hash(arr))
}

fn encode<T: serde::Serialize>(val: &T) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(val)?)
}

fn encode_into<'a, T: serde::Serialize>(val: &T, buf: &'a mut Vec<u8>) -> Result<&'a [u8]> {
    let mut scratch = std::mem::take(buf);
    scratch.clear();
    let filled = postcard::to_extend(val, scratch)?;
    *buf = filled;
    Ok(buf.as_slice())
}

fn decode<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) -> Result<T> {
    Ok(postcard::from_bytes(bytes)?)
}

/// Pre-verified, pre-hashed, and pre-compressed block prepared on parallel worker
/// threads so the single-threaded [`ChainStore`] indexer avoids redundant serialization,
/// LZ4 compression, and transaction hashing.
#[derive(Debug, Clone)]
pub struct PreparedBlock {
    /// Block height on the canonical header chain.
    pub height: u32,
    /// Decoded wire block.
    pub block: MsgBlock,
    /// Precomputed block hash (internal little-endian bytes).
    pub block_hash: [u8; 32],
    /// Precomputed regular-tree transaction IDs (`MsgTx::tx_hash`).
    pub reg_txids: Vec<[u8; 32]>,
    /// Precomputed stake-tree transaction IDs (`MsgTx::tx_hash`).
    pub stake_txids: Vec<[u8; 32]>,
    /// Pre-compressed block blob ready for [`BlockBlobStore::append_prepared_batch`].
    pub blob: PreparedBlob,
}

impl PreparedBlock {
    /// Builds a [`PreparedBlock`] from a decoded [`MsgBlock`] and optional raw wire payload bytes
    /// (avoiding `block.serialize()` when canonical raw bytes were captured on receive), hashing
    /// both transaction trees via 8-way multi-buffer BLAKE-256 (`MsgTx::tx_hashes_batch`).
    pub fn new(
        height: u32,
        block: MsgBlock,
        block_hash: [u8; 32],
        raw_bytes: Option<&[u8]>,
    ) -> Result<Self> {
        let reg_txids: Vec<[u8; 32]> = MsgTx::tx_hashes_batch(&block.transactions)
            .into_iter()
            .map(|h| *h.as_bytes())
            .collect();
        let stake_txids: Vec<[u8; 32]> = MsgTx::tx_hashes_batch(&block.stransactions)
            .into_iter()
            .map(|h| *h.as_bytes())
            .collect();
        let blob = match raw_bytes {
            Some(raw) => PreparedBlob::from_raw_bytes(raw)?,
            None => PreparedBlob::from_block(&block)?,
        };
        Ok(Self {
            height,
            block,
            block_hash,
            reg_txids,
            stake_txids,
            blob,
        })
    }
}

/// Per-tree address balance, UTXO count, and transaction index accumulator.
#[derive(Default)]
struct TreeAddrDelta {
    rec_atoms: u64,
    sp_atoms: u64,
    created_utxos: u64,
    spent_utxos: u64,
    tx_keys: Vec<(u8, u32)>,
}

type DailyStatsCacheKey = (Option<u32>, [u8; 32]);
type DailyStatsCache = Mutex<Option<(DailyStatsCacheKey, Arc<Vec<(u32, DailyStats)>>)>>;
type DailyMixCacheKey = (Option<u32>, [u8; 32], Option<u32>, u64, u64);
type DailyMixCache = Mutex<Option<(DailyMixCacheKey, Arc<Vec<(u32, DailyMixStats)>>)>>;
type DailySwapCacheKey = (Option<u32>, [u8; 32], u64, u64);
type DailySwapCache = Mutex<Option<(DailySwapCacheKey, Arc<Vec<(u32, DailySwapStats)>>)>>;

/// Embedded `redb` + LZ4-segment Decred blockchain store.
pub struct ChainStore {
    db: Database,
    blobs: BlockBlobStore,
    blobs_dirty: AtomicBool,
    write_gen: AtomicU64,
    spv_headers: Mutex<File>,
    daily_stats_cache: DailyStatsCache,
    daily_mix_cache: DailyMixCache,
    daily_swap_cache: DailySwapCache,
    network: DcrNetwork,
}

impl ChainStore {
    /// Opens or creates `chain.redb`, `blocks/`, and `spv_headers.dat` inside `data_dir`.
    pub fn open(
        data_dir: impl AsRef<Path>,
        network: DcrNetwork,
        cache_bytes: usize,
    ) -> Result<Self> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;

        let db_path = dir.join("chain.redb");
        let (db, _) = crate::open_redb_with_repair_log(&db_path, "chain.redb", cache_bytes, false)?;
        let blobs = BlockBlobStore::open(dir.join("blocks"))?;
        let spv_headers = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(dir.join("spv_headers.dat"))?;

        let store = Self {
            db,
            blobs,
            blobs_dirty: AtomicBool::new(false),
            write_gen: AtomicU64::new(0),
            spv_headers: Mutex::new(spv_headers),
            daily_stats_cache: Mutex::new(None),
            daily_mix_cache: Mutex::new(None),
            daily_swap_cache: Mutex::new(None),
            network,
        };
        store.init_tables()?;
        store.reconcile_blob_tail()?;
        Ok(store)
    }

    /// Monotonic generation incremented after committed state mutations for cache invalidation.
    #[inline]
    pub fn write_generation(&self) -> u64 {
        self.write_gen.load(Ordering::Acquire)
    }

    #[inline]
    fn bump_write_gen(&self) {
        self.write_gen.fetch_add(1, Ordering::Release);
    }

    /// Fsyncs the active block blob segment whenever preceding relaxed (`Durability::None`)
    /// block batches left un-fsynced blob records that a durable `redb` commit would persist.
    fn sync_blobs_if_dirty(&self) -> Result<()> {
        if self.blobs_dirty.load(Ordering::Acquire) {
            self.blobs.sync()?;
            self.blobs_dirty.store(false, Ordering::Release);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn blob_sync_count(&self) -> u64 {
        self.blobs.sync_count()
    }

    /// Reads chain, StakeShuffle mixing, and atomic swap status metadata from `chain.redb`
    /// strictly read-only without creating directories, opening `spv_headers.dat`, starting
    /// write transactions, or running `reconcile_blob_tail()`.
    pub fn read_status_read_only(
        data_dir: impl AsRef<Path>,
    ) -> Result<(ChainSummary, Option<u32>, MixingSummary, SwapSummary)> {
        let db_path = data_dir.as_ref().join("chain.redb");
        let db = ReadOnlyDatabase::open(&db_path)?;
        let txn = db.begin_read()?;
        let meta = match txn.open_table(META) {
            Ok(tbl) => tbl,
            Err(redb::TableError::TableDoesNotExist(_)) => {
                return Ok((
                    ChainSummary::default(),
                    None,
                    MixingSummary::default(),
                    SwapSummary::default(),
                ));
            }
            Err(e) => return Err(e.into()),
        };
        if let Some(ver) = meta
            .get(META_KEY_SCHEMA)?
            .map(|v| decode::<u32>(v.value()))
            .transpose()?
            && ver != SCHEMA_VERSION
        {
            return Err(DbError::Invariant(format!(
                "unsupported chain.redb schema version {ver} (expected {SCHEMA_VERSION}); remove old data and re-sync"
            )));
        }
        let summary = match meta.get(META_KEY_SUMMARY)? {
            Some(v) => decode(v.value())?,
            None => ChainSummary::default(),
        };
        let mix_backfilled = meta
            .get(META_KEY_MIXING_BACKFILLED)?
            .map(|v| decode(v.value()))
            .transpose()?;
        let mix_summary = match meta.get(META_KEY_MIXING_SUMMARY)? {
            Some(v) => decode(v.value())?,
            None => MixingSummary::default(),
        };
        let swap_summary = match meta.get(META_KEY_SWAP_SUMMARY)? {
            Some(v) => decode(v.value())?,
            None => SwapSummary::default(),
        };
        Ok((summary, mix_backfilled, mix_summary, swap_summary))
    }

    /// Rewinds `blocks/blkNNNNN.dat` to the exact end offset of the highest committed block
    /// in `blocks_by_height`, reclaiming any unreferenced tail bytes or segments left behind
    /// by an aborted batch commit, crash, or rollback.
    fn reconcile_blob_tail(&self) -> Result<u64> {
        let target = {
            let txn = self.db.begin_read()?;
            let meta_tbl = txn.open_table(META)?;
            let summary: ChainSummary = meta_tbl
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();
            if let Some(tip_h) = summary.indexed_height {
                let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
                let Some(tip_raw) = blocks_tbl.get(tip_h)? else {
                    return Ok(0);
                };
                let tip_meta: BlockMeta = decode(tip_raw.value())?;
                (
                    tip_meta.blob.file_id,
                    crate::blobs::record_end_offset(tip_meta.blob),
                )
            } else {
                (0u32, 0u64)
            }
        };
        let reclaimed = self.blobs.truncate_to(target.0, target.1)?;
        if reclaimed > 0 {
            tracing::info!("reclaimed {reclaimed} orphaned bytes from block segment store");
        }
        Ok(reclaimed)
    }

    /// Returns the Decred network this store is configured for.
    #[inline]
    pub const fn network(&self) -> DcrNetwork {
        self.network
    }

    /// Ensures every table exists and initializes schema metadata if fresh.
    fn init_tables(&self) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut meta = txn.open_table(META)?;
            let headers_tbl = txn.open_table(HEADERS_BY_HEIGHT)?;
            let _ = txn.open_table(HEADER_HEIGHT_BY_HASH)?;
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let _ = txn.open_table(HEIGHT_BY_HASH)?;
            let _ = txn.open_table(TX_LOC)?;
            let _ = txn.open_table(UTXOS)?;
            let _ = txn.open_table(SPENT_BY)?;
            let _ = txn.open_table(ADDR_SUMMARY)?;
            let _ = txn.open_table(ADDR_TXS)?;
            let _ = txn.open_table(ADDR_UTXOS)?;
            let _ = txn.open_table(TREASURY_EVENTS)?;
            let _ = txn.open_table(VOTE_TALLIES)?;
            let _ = txn.open_table(CHART_DAILY)?;
            let _ = txn.open_table(UNDO_LOG)?;
            let _ = txn.open_table(BLOCK_TXIDS)?;
            let _ = txn.open_table(BLOCK_FINAL_STATE)?;
            let _ = txn.open_table(MIXED_UTXOS)?;
            let _ = txn.open_table(MIX_EVENTS)?;
            let _ = txn.open_table(MIX_DAILY)?;
            let _ = txn.open_table(MIX_UNDO)?;
            let _ = txn.open_table(SWAP_EVENTS)?;
            let _ = txn.open_table(SWAP_DAILY)?;
            let _ = txn.open_table(SWAP_UNDO)?;
            let _ = txn.open_table(DISAPPROVED_TX_LOCS)?;

            let existing_ver = meta
                .get(META_KEY_SCHEMA)?
                .map(|v| decode::<u32>(v.value()))
                .transpose()?;
            if let Some(ver) = existing_ver {
                if ver != SCHEMA_VERSION {
                    return Err(DbError::Invariant(format!(
                        "unsupported chain.redb schema version {ver} (expected {SCHEMA_VERSION}); remove old data and re-sync"
                    )));
                }
                let stored_net = meta
                    .get(META_KEY_NETWORK)?
                    .map(|v| decode::<DcrNetwork>(v.value()))
                    .transpose()?;
                if let Some(net) = stored_net {
                    if net != self.network {
                        return Err(DbError::Invariant(format!(
                            "chain.redb was initialized for network {net}, refusing to open as {}",
                            self.network
                        )));
                    }
                } else {
                    let expected_genesis = *self.network.params().genesis_hash.as_bytes();
                    if let Some(raw_blk0) = blocks_tbl.get(0)? {
                        let blk0: BlockMeta = decode(raw_blk0.value())?;
                        if blk0.hash != expected_genesis {
                            return Err(DbError::Invariant(format!(
                                "chain.redb genesis block hash does not match network {}",
                                self.network
                            )));
                        }
                    }
                    if let Some(raw_hdr0) = headers_tbl.get(0)? {
                        let hdr0: HeaderMeta = decode(raw_hdr0.value())?;
                        if hdr0.hash != expected_genesis {
                            return Err(DbError::Invariant(format!(
                                "chain.redb genesis header hash does not match network {}",
                                self.network
                            )));
                        }
                    }
                    meta.insert(META_KEY_NETWORK, encode(&self.network)?.as_slice())?;
                }
            } else {
                meta.insert(META_KEY_SCHEMA, encode(&SCHEMA_VERSION)?.as_slice())?;
                meta.insert(META_KEY_NETWORK, encode(&self.network)?.as_slice())?;
                meta.insert(
                    META_KEY_SUMMARY,
                    encode(&ChainSummary::default())?.as_slice(),
                )?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Returns the current [`ChainSummary`].
    pub fn chain_summary(&self) -> Result<ChainSummary> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        match meta.get(META_KEY_SUMMARY)? {
            Some(v) => decode(v.value()),
            None => Ok(ChainSummary::default()),
        }
    }

    // ── Header operations ────────────────────────────────────────────────────

    /// Persists a batch of contiguous headers in a single durable `redb` write transaction.
    pub fn put_headers_batch(&self, headers: &[(u32, HeaderMeta)]) -> Result<()> {
        self.put_headers_batch_with_durability(headers, true)
    }

    /// Persists a batch of contiguous headers in a single `redb` write transaction, allowing
    /// callers during IBD to commit with `Durability::None` between periodic durable checkpoints
    /// (followed by [`Self::flush_durable`]).
    ///
    /// Writes `headers_by_height` sequentially and sorts `(hash, height)` before writing
    /// `header_height_by_hash` so `redb`'s B-tree inserts walk pages in ascending key order.
    pub fn put_headers_batch_with_durability(
        &self,
        headers: &[(u32, HeaderMeta)],
        durable: bool,
    ) -> Result<()> {
        if headers.is_empty() {
            return Ok(());
        }
        let mut txn = self.db.begin_write()?;
        if !durable {
            txn.set_durability(Durability::None)
                .map_err(|e| DbError::Redb(Box::new(e.into())))?;
        }
        {
            let mut by_height = txn.open_table(HEADERS_BY_HEIGHT)?;
            let mut by_hash = txn.open_table(HEADER_HEIGHT_BY_HASH)?;
            let mut meta = txn.open_table(META)?;

            let mut summary: ChainSummary = meta
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();

            let mut scratch = Vec::with_capacity(256);
            let mut hash_order: Vec<([u8; 32], u32)> = Vec::with_capacity(headers.len());

            for (height, hdr) in headers {
                let encoded = encode_into(hdr, &mut scratch)?;
                by_height.insert(*height, encoded)?;
                hash_order.push((hdr.hash, *height));
                if summary.header_height.is_none_or(|cur| *height >= cur) {
                    summary.header_height = Some(*height);
                    summary.header_hash = hdr.hash;
                }
            }

            if hash_order.len() > 1 {
                hash_order.sort_unstable_by_key(|&(hash, _)| hash);
            }
            for (hash, height) in hash_order {
                by_hash.insert(hash.as_slice(), height)?;
            }

            let summary_bytes = encode_into(&summary, &mut scratch)?;
            meta.insert(META_KEY_SUMMARY, summary_bytes)?;
        }
        if durable {
            self.sync_blobs_if_dirty()?;
        }
        txn.commit()?;
        self.bump_write_gen();
        Ok(())
    }

    /// Commits an empty durable `redb` write transaction, making all preceding relaxed
    /// (`Durability::None`) header commits (and any dirty block blobs) durable on disk.
    pub fn flush_durable(&self) -> Result<()> {
        let txn = self.db.begin_write()?;
        self.sync_blobs_if_dirty()?;
        txn.commit()?;
        Ok(())
    }

    /// Fsyncs the active block blob segment file and commits an empty durable `redb` write
    /// transaction so all preceding relaxed (`Durability::None`) block commits and their
    /// referenced blobs are durable on disk.
    pub fn flush_durable_with_blobs(&self) -> Result<()> {
        let txn = self.db.begin_write()?;
        self.blobs.sync()?;
        self.blobs_dirty.store(false, Ordering::Release);
        txn.commit()?;
        Ok(())
    }

    /// Removes stored headers strictly above `keep_height` (used when switching to a better fork).
    pub fn truncate_headers_above(&self, keep_height: u32) -> Result<u32> {
        let txn = self.db.begin_write()?;
        let mut removed = 0u32;
        {
            let mut by_height = txn.open_table(HEADERS_BY_HEIGHT)?;
            let mut by_hash = txn.open_table(HEADER_HEIGHT_BY_HASH)?;
            let mut meta = txn.open_table(META)?;

            let mut summary: ChainSummary = meta
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();

            if let Some(tip) = summary.header_height {
                for h in (keep_height.saturating_add(1))..=tip {
                    if let Some(val) = by_height.remove(h)? {
                        let hdr: HeaderMeta = decode(val.value())?;
                        by_hash.remove(hdr.hash.as_slice())?;
                        removed += 1;
                    }
                }
                if let Some(new_tip) = by_height.get(keep_height)? {
                    let hdr: HeaderMeta = decode(new_tip.value())?;
                    summary.header_height = Some(keep_height);
                    summary.header_hash = hdr.hash;
                } else {
                    summary.header_height = None;
                    summary.header_hash = [0u8; 32];
                }
                meta.insert(META_KEY_SUMMARY, encode(&summary)?.as_slice())?;
            }
        }
        self.sync_blobs_if_dirty()?;
        txn.commit()?;
        self.bump_write_gen();
        Ok(removed)
    }

    /// Reads header metadata at `height`.
    pub fn get_header(&self, height: u32) -> Result<Option<HeaderMeta>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(HEADERS_BY_HEIGHT)?;
        table.get(height)?.map(|v| decode(v.value())).transpose()
    }

    /// Returns `(height, hash)` pairs for all stored headers in `start_height..=end_height`
    /// using a single `redb` read transaction.
    pub fn list_header_hashes(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<(u32, Hash)>> {
        if start_height > end_height {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(HEADERS_BY_HEIGHT)?;
        let mut out = Vec::with_capacity((end_height - start_height + 1) as usize);
        for item in table.range(start_height..=end_height)? {
            let (k, v) = item?;
            let hdr: HeaderMeta = decode(v.value())?;
            out.push((k.value(), Hash(hdr.hash)));
        }
        Ok(out)
    }

    /// Looks up a header height by block hash.
    pub fn get_header_height_by_hash(&self, hash: &Hash) -> Result<Option<u32>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(HEADER_HEIGHT_BY_HASH)?;
        Ok(table.get(hash.as_bytes().as_slice())?.map(|v| v.value()))
    }

    /// Builds an exponential Decred block locator starting from the current header tip
    /// (dense for the last 10 blocks, then exponentially sparser down to genesis).
    pub fn build_header_locator(&self) -> Result<Vec<Hash>> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        let summary: ChainSummary = meta
            .get(META_KEY_SUMMARY)?
            .map(|v| decode(v.value()))
            .transpose()?
            .unwrap_or_default();

        let genesis = self.network.params().genesis_hash;
        let Some(mut height) = summary.header_height else {
            return Ok(vec![genesis]);
        };

        let table = txn.open_table(HEADERS_BY_HEIGHT)?;
        let mut locator = Vec::with_capacity(32);
        let mut step: u32 = 1;

        loop {
            if let Some(v) = table.get(height)? {
                let hdr: HeaderMeta = decode(v.value())?;
                locator.push(Hash(hdr.hash));
            }
            if height == 0 {
                break;
            }
            if locator.len() >= 10 {
                step = step.saturating_mul(2);
            }
            height = height.saturating_sub(step);
        }

        if locator.last() != Some(&genesis) {
            locator.push(genesis);
        }
        Ok(locator)
    }

    // ── Sequential block indexing ────────────────────────────────────────────

    /// Connects and indexes a contiguous batch of validated blocks starting at
    /// `summary.indexed_height.map_or(0, |h| h + 1)` inside a single atomic `redb` transaction.
    pub fn connect_blocks_batch(&self, blocks: &[(u32, &MsgBlock)]) -> Result<ChainSummary> {
        self.connect_blocks_batch_with_txids(blocks, false)
            .map(|(summary, _)| summary)
    }

    /// Connects and indexes a contiguous batch of validated blocks and, when
    /// `collect_txids` is `true`, returns all indexed regular and stake
    /// transaction hashes computed during the batch without re-hashing.
    pub fn connect_blocks_batch_with_txids(
        &self,
        blocks: &[(u32, &MsgBlock)],
        collect_txids: bool,
    ) -> Result<(ChainSummary, Vec<Hash>)> {
        if blocks.is_empty() {
            return Ok((self.chain_summary()?, Vec::new()));
        }
        let mut prepared = Vec::with_capacity(blocks.len());
        for &(height, block) in blocks {
            let hash = *block.block_hash().as_bytes();
            prepared.push(PreparedBlock::new(height, block.clone(), hash, None)?);
        }
        self.connect_prepared_blocks_batch(&prepared, collect_txids, true)
    }

    /// Connects and indexes a contiguous batch of pre-verified, pre-hashed, and
    /// pre-compressed [`PreparedBlock`]s inside a single atomic `redb` transaction.
    ///
    /// When `durable` is `false` (during initial block download between periodic checkpoints),
    /// skips per-batch `blobs.sync()` and commits `redb` with `Durability::None`. On every
    /// `durable == true` checkpoint (and via [`Self::flush_durable_with_blobs`]), the blob
    /// segment is fsynced before `redb` commits durably; any crash tail in `blocks/` is
    /// truncated automatically by `reconcile_blob_tail()` on reopen.
    pub fn connect_prepared_blocks_batch(
        &self,
        blocks: &[PreparedBlock],
        collect_txids: bool,
        durable: bool,
    ) -> Result<(ChainSummary, Vec<Hash>)> {
        if blocks.is_empty() {
            return Ok((self.chain_summary()?, Vec::new()));
        }

        let (prev_blob_file, prev_blob_offset) = self.blobs.cursor()?;
        let commit_res = (|| -> Result<(ChainSummary, Vec<Hash>)> {
            let blob_refs: Vec<&PreparedBlob> = blocks.iter().map(|b| &b.blob).collect();
            let blob_ptrs = self.blobs.append_prepared_refs(&blob_refs)?;
            if durable {
                self.blobs.sync()?;
                self.blobs_dirty.store(false, Ordering::Release);
            } else {
                self.blobs_dirty.store(true, Ordering::Release);
            }

            let mut txn = self.db.begin_write()?;
            if !durable {
                txn.set_durability(Durability::None)
                    .map_err(|e| DbError::Redb(Box::new(e.into())))?;
            }
            let (final_summary, confirmed_txids) = {
                let mut meta_tbl = txn.open_table(META)?;
                let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
                let mut hash_tbl = txn.open_table(HEIGHT_BY_HASH)?;
                let mut tx_loc_tbl = txn.open_table(TX_LOC)?;
                let mut utxos_tbl = txn.open_table(UTXOS)?;
                let mut spent_by_tbl = txn.open_table(SPENT_BY)?;
                let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY)?;
                let mut addr_txs_tbl = txn.open_table(ADDR_TXS)?;
                let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS)?;
                let mut treasury_events_tbl = txn.open_table(TREASURY_EVENTS)?;
                let mut vote_tallies_tbl = txn.open_table(VOTE_TALLIES)?;
                let mut chart_daily_tbl = txn.open_table(CHART_DAILY)?;
                let mut undo_tbl = txn.open_table(UNDO_LOG)?;
                let mut block_txids_tbl = txn.open_table(BLOCK_TXIDS)?;
                let mut block_final_state_tbl = txn.open_table(BLOCK_FINAL_STATE)?;
                let mut mixed_utxos_tbl = txn.open_table(MIXED_UTXOS)?;
                let mut mix_events_tbl = txn.open_table(MIX_EVENTS)?;
                let mut mix_daily_tbl = txn.open_table(MIX_DAILY)?;
                let mut mix_undo_tbl = txn.open_table(MIX_UNDO)?;
                let mut swap_events_tbl = txn.open_table(SWAP_EVENTS)?;
                let mut swap_daily_tbl = txn.open_table(SWAP_DAILY)?;
                let mut swap_undo_tbl = txn.open_table(SWAP_UNDO)?;

                let mut summary: ChainSummary = meta_tbl
                    .get(META_KEY_SUMMARY)?
                    .map(|v| decode(v.value()))
                    .transpose()?
                    .unwrap_or_default();
                let mut mixing_summary: MixingSummary = meta_tbl
                    .get(META_KEY_MIXING_SUMMARY)?
                    .map(|v| decode(v.value()))
                    .transpose()?
                    .unwrap_or_default();
                let mut swap_summary: SwapSummary = meta_tbl
                    .get(META_KEY_SWAP_SUMMARY)?
                    .map(|v| decode(v.value()))
                    .transpose()?
                    .unwrap_or_default();
                let mixing_backfilled_height: Option<u32> = meta_tbl
                    .get(META_KEY_MIXING_BACKFILLED)?
                    .map(|v| decode(v.value()))
                    .transpose()?;
                let mixing_enabled = mixing_backfilled_height == summary.indexed_height;
                let has_db_mixed_utxos = mixing_enabled && mixing_summary.mixed_utxo_count > 0;
                let mut any_disapproved = false;

                let mut overlay = BatchOverlay::default();

                let total_txs: usize = blocks
                    .iter()
                    .map(|b| b.reg_txids.len() + b.stake_txids.len())
                    .sum();
                let mut batch_txids: HashSet<[u8; 32]> = HashSet::with_capacity(total_txs);
                for b in blocks {
                    batch_txids.extend(b.reg_txids.iter().copied());
                    batch_txids.extend(b.stake_txids.iter().copied());
                }

                let mut external_outpoints: Vec<([u8; 32], u32)> =
                    Vec::with_capacity(total_txs.saturating_mul(2));
                for pb in blocks {
                    let height = pb.height;
                    let block = &pb.block;
                    let treasury_active = self.network.is_treasury_active(height);
                    for (tx_idx_usize, tx) in block.transactions.iter().enumerate() {
                        let tx_index = tx_idx_usize as u32;
                        let tx_kind = classify_tx(tx, 0, tx_index, treasury_active);
                        let is_coinbase =
                            tx_kind == TxKind::Coinbase || (height == 0 && tx_index == 0);
                        if !is_coinbase {
                            for inp in &tx.tx_in {
                                let prev_txid = *inp.previous_out_point.hash.as_bytes();
                                if !batch_txids.contains(&prev_txid) {
                                    external_outpoints
                                        .push((prev_txid, inp.previous_out_point.index));
                                }
                            }
                        }
                    }
                    for (tx_idx_usize, tx) in block.stransactions.iter().enumerate() {
                        let tx_index = tx_idx_usize as u32;
                        let tx_kind = classify_tx(tx, 1, tx_index, treasury_active);
                        if matches!(tx_kind, TxKind::TreasuryBase | TxKind::TreasurySpend) {
                            continue;
                        }
                        for (vin_usize, inp) in tx.tx_in.iter().enumerate() {
                            if tx_kind == TxKind::Vote && vin_usize == 0 {
                                continue;
                            }
                            let prev_txid = *inp.previous_out_point.hash.as_bytes();
                            if !batch_txids.contains(&prev_txid) {
                                external_outpoints.push((prev_txid, inp.previous_out_point.index));
                            }
                        }
                    }
                }
                external_outpoints.sort_unstable();
                external_outpoints.dedup();
                overlay.prefetch_utxos(&utxos_tbl, &external_outpoints)?;
                if has_db_mixed_utxos {
                    overlay.prefetch_mixed_utxos(&mixed_utxos_tbl, &external_outpoints)?;
                }

                for (pb, blob_ptr) in blocks.iter().zip(blob_ptrs) {
                    let height = &pb.height;
                    let block = &pb.block;
                    let reg_txids = &pb.reg_txids;
                    let stake_txids = &pb.stake_txids;

                    let expected = summary.indexed_height.map_or(0, |h| h + 1);
                    if *height != expected {
                        return Err(DbError::Invariant(format!(
                            "non-contiguous block height {height} (expected {expected})"
                        )));
                    }

                    let block_hash_bytes = pb.block_hash;
                    let prev_hash_bytes = *block.header.prev_block.as_bytes();
                    if *height > 0 && prev_hash_bytes != summary.indexed_hash {
                        return Err(DbError::Invariant(format!(
                            "block {height} prev_hash does not match indexed tip"
                        )));
                    }

                    let approves_parent = (block.header.vote_bits & 0x0001) != 0;
                    let disapproved_parent = *height > 1 && !approves_parent;

                    // 1. If block `height` (> 1) disapproves its parent's regular tree
                    //    (`vote_bits & 1 == 0`), reverse `height - 1`'s regular tree effects
                    //    while leaving `height - 1`'s stake tree intact.
                    if disapproved_parent {
                        any_disapproved = true;
                        let parent_h = *height - 1;
                        let parent_undo_opt = overlay
                            .undo_log
                            .get(parent_h, |h| {
                                undo_tbl.get(h)?.map(|v| decode(v.value())).transpose()
                            })?
                            .cloned();
                        if let Some(mut parent_undo) = parent_undo_opt {
                            let reg_undo = std::mem::take(&mut parent_undo.regular_undo);
                            undo_tree_changes(
                                parent_h,
                                &reg_undo,
                                true,
                                &tx_loc_tbl,
                                &mut overlay,
                            )?;

                            // Reverse parent's regular-tree contribution to daily charts & summary.
                            let parent_daily_opt = overlay
                                .chart_daily
                                .get(parent_undo.day, |d| {
                                    chart_daily_tbl
                                        .get(d)?
                                        .map(|v| decode(v.value()))
                                        .transpose()
                                })?
                                .copied();
                            if let Some(mut parent_daily) = parent_daily_opt {
                                parent_daily.tx_count = parent_daily
                                    .tx_count
                                    .saturating_sub(u64::from(reg_undo.tx_count));
                                parent_daily.total_fees_atoms = parent_daily
                                    .total_fees_atoms
                                    .saturating_sub(reg_undo.total_fees_atoms);
                                overlay
                                    .chart_daily
                                    .insert_any(parent_undo.day, parent_daily);
                            }
                            summary.total_txs = summary
                                .total_txs
                                .saturating_sub(u64::from(reg_undo.tx_count));

                            overlay.undo_log.insert_any(parent_h, parent_undo);
                        }

                        if mixing_enabled {
                            let parent_mix_undo_opt = overlay
                                .mix_undo
                                .get(parent_h, |h| {
                                    mix_undo_tbl.get(h)?.map(|v| decode(v.value())).transpose()
                                })?
                                .cloned();
                            if let Some(mut parent_mix_undo) = parent_mix_undo_opt {
                                let reg_mix_undo =
                                    std::mem::take(&mut parent_mix_undo.regular_undo);
                                undo_mix_tree_changes(
                                    parent_h,
                                    &reg_mix_undo,
                                    true,
                                    &mut overlay,
                                    &mut mixing_summary,
                                );

                                let parent_mix_daily_opt = overlay
                                    .mix_daily
                                    .get(parent_mix_undo.day, |d| {
                                        mix_daily_tbl.get(d)?.map(|v| decode(v.value())).transpose()
                                    })?
                                    .copied();
                                if let Some(mut pmd) = parent_mix_daily_opt {
                                    for &(_, kind, denom, cnt) in &reg_mix_undo.mix_events {
                                        apply_daily_mix_event_remove(&mut pmd, kind, denom, cnt);
                                    }
                                    if mixing_summary.total_all_mix_txs() == 0
                                        && parent_mix_undo.had_daily_entry
                                    {
                                        pmd.block_count = pmd.block_count.saturating_sub(1);
                                        parent_mix_undo.had_daily_entry = false;
                                    }
                                    if pmd.block_count == 0 {
                                        overlay.mix_daily.remove_blind(parent_mix_undo.day);
                                    } else {
                                        pmd.end_anonymity_set_atoms =
                                            mixing_summary.anonymity_set_atoms;
                                        pmd.end_mixed_ticket_atoms =
                                            mixing_summary.mixed_ticket_atoms;
                                        pmd.end_total_issued_atoms = summary.total_issued_atoms;
                                        overlay.mix_daily.insert_any(parent_mix_undo.day, pmd);
                                    }
                                }
                                overlay.mix_undo.insert_any(parent_h, parent_mix_undo);
                            }
                        }

                        if let Some(parent_swap_undo) =
                            overlay.swap_undo.remove_returning(parent_h, |h| {
                                swap_undo_tbl.get(h)?.map(|v| decode(v.value())).transpose()
                            })?
                        {
                            undo_swap_block_events(
                                parent_h,
                                &parent_swap_undo,
                                &swap_daily_tbl,
                                &mut overlay,
                                &mut swap_summary,
                            )?;
                        }

                        let parent_meta_opt = overlay
                            .blocks
                            .get(parent_h, |h| {
                                blocks_tbl.get(h)?.map(|v| decode(v.value())).transpose()
                            })?
                            .cloned();
                        if let Some(mut parent_meta) = parent_meta_opt {
                            parent_meta.regular_disapproved = true;
                            overlay.blocks.insert_any(parent_h, parent_meta);
                        }
                    }

                    // 2. Index Stake tree (`tree = 1`) first, then Regular tree (`tree = 0`) second,
                    //    matching Decred consensus order so regular transactions can spend same-block
                    //    stake outputs (such as `SStxChange`). For the 7 grandfathered historical
                    //    SBSS blocks, pre-seed the exempted regular output 0 before connecting the
                    //    stake tree so the stake spend resolves cleanly.
                    let treasury_active = self.network.is_treasury_active(*height);
                    let preseeded_sbss = preseed_sbss_output(
                        *height,
                        block,
                        reg_txids,
                        treasury_active,
                        self.network,
                        &mut overlay,
                    );

                    let mut stake_res = connect_stake_tree(
                        *height,
                        block,
                        stake_txids,
                        treasury_active,
                        self.network,
                        preseeded_sbss,
                        &utxos_tbl,
                        &mixed_utxos_tbl,
                        mixing_enabled.then_some((&mut mixing_summary, has_db_mixed_utxos)),
                        &mut overlay,
                    )?;

                    let (
                        regular_undo,
                        regular_mix_undo,
                        regular_swap_events,
                        regular_out_atoms,
                        regular_fees_atoms,
                        pow_subsidy_atoms,
                    ) = connect_regular_tree(
                        *height,
                        block,
                        reg_txids,
                        treasury_active,
                        self.network,
                        preseeded_sbss,
                        &blocks_tbl,
                        &utxos_tbl,
                        &mixed_utxos_tbl,
                        mixing_enabled.then_some((&mut mixing_summary, has_db_mixed_utxos)),
                        &mut swap_summary,
                        &mut overlay,
                    )?;

                    let total_out_atoms =
                        regular_out_atoms.saturating_add(stake_res.total_out_atoms);
                    let total_fees_atoms =
                        regular_fees_atoms.saturating_add(stake_res.undo.total_fees_atoms);
                    // Match `dcrd` `calculateAddedSubsidy`: parent's regular-tree PoW coinbase is
                    // credited to circulating supply only when this child block approves it
                    // (`height > 1 && approves_parent`). Storing the total approved delta on
                    // `stake_undo.issued_atoms` guarantees a later disapproval of this block's
                    // own regular tree never wipes the undo delta for the parent PoW it approved.
                    let approved_parent_pow = if *height > 1 && approves_parent {
                        overlay
                            .blocks
                            .get(*height - 1, |h| {
                                blocks_tbl.get(h)?.map(|v| decode(v.value())).transpose()
                            })?
                            .map_or(0, |m| m.pow_subsidy_atoms)
                    } else {
                        0
                    };
                    let total_block_issued = approved_parent_pow
                        .saturating_add(stake_res.pos_subsidy_atoms)
                        .saturating_add(stake_res.treasury_subsidy_atoms);
                    stake_res.undo.issued_atoms = total_block_issued;

                    // 3. Stage `BlockMeta` and `height_by_hash`.
                    let block_meta = BlockMeta {
                        height: *height,
                        hash: block_hash_bytes,
                        prev_hash: prev_hash_bytes,
                        merkle_root: *block.header.merkle_root.as_bytes(),
                        stake_root: *block.header.stake_root.as_bytes(),
                        version: block.header.version,
                        time: block.header.timestamp,
                        bits: block.header.bits,
                        sbits: block.header.sbits,
                        pool_size: block.header.pool_size,
                        voters: block.header.voters,
                        fresh_stake: block.header.fresh_stake,
                        revocations: block.header.revocations,
                        vote_bits: block.header.vote_bits,
                        stake_version: block.header.stake_version,
                        pow_era: PowEra::for_height(self.network, *height),
                        nonce: block.header.nonce,
                        size: blob_ptr.raw_len,
                        regular_tx_count: block.transactions.len() as u32,
                        stake_tx_count: block.stransactions.len() as u32,
                        total_out_atoms,
                        total_fees_atoms,
                        pow_subsidy_atoms,
                        pos_subsidy_atoms: stake_res.pos_subsidy_atoms,
                        treasury_subsidy_atoms: stake_res.treasury_subsidy_atoms,
                        approves_parent,
                        regular_disapproved: false,
                        blob: blob_ptr,
                    };
                    let block_tx_total = u64::from(block_meta.total_tx_count());
                    let block_size = block_meta.size;
                    overlay.blocks.insert_fresh(*height, block_meta);
                    overlay
                        .height_by_hash
                        .insert_fresh(block_hash_bytes, *height);
                    overlay
                        .block_txids
                        .insert_fresh(*height, pack_block_txids(reg_txids, stake_txids));
                    overlay
                        .block_final_state
                        .insert_fresh(*height, block.header.final_state);

                    // 4. Update UTC daily chart aggregates.
                    let day = block.header.timestamp / 86_400;
                    let mut daily: DailyStats = overlay
                        .chart_daily
                        .get(day, |d| {
                            chart_daily_tbl
                                .get(d)?
                                .map(|v| decode(v.value()))
                                .transpose()
                        })?
                        .copied()
                        .unwrap_or_default();
                    daily.block_count = daily.block_count.saturating_add(1);
                    daily.tx_count = daily.tx_count.saturating_add(block_tx_total);
                    daily.ticket_count = daily
                        .ticket_count
                        .saturating_add(u64::from(stake_res.tickets));
                    daily.vote_count = daily.vote_count.saturating_add(u64::from(stake_res.votes));
                    daily.revoke_count = daily
                        .revoke_count
                        .saturating_add(u64::from(stake_res.revocations));
                    daily.total_size_bytes =
                        daily.total_size_bytes.saturating_add(u64::from(block_size));
                    daily.total_fees_atoms =
                        daily.total_fees_atoms.saturating_add(total_fees_atoms);
                    daily.issued_atoms = daily.issued_atoms.saturating_add(total_block_issued);
                    daily.last_bits = block.header.bits;
                    daily.last_sbits = block.header.sbits.max(0) as u64;
                    daily.last_pool_size = block.header.pool_size;
                    overlay.chart_daily.insert_any(day, daily);

                    // 5. Stage rolling undo record and prune entries beyond MAX_UNDO_DEPTH.
                    let undo = BlockUndo {
                        block_hash: block_hash_bytes,
                        day,
                        size: block_size,
                        disapproved_parent,
                        regular_undo,
                        stake_undo: stake_res.undo,
                        votes_cast: stake_res.votes_cast,
                        treasury_event_indices: stake_res.treasury_event_indices,
                        treasury_delta: (
                            stake_res.treasury_subsidy_atoms,
                            stake_res.tadd_atoms,
                            stake_res.tspend_debited_atoms,
                            stake_res.tspend_payout_atoms,
                            stake_res.tbase_count,
                            stake_res.tadd_count,
                            stake_res.tspend_count,
                        ),
                        stake_counts: (stake_res.tickets, stake_res.votes, stake_res.revocations),
                    };
                    overlay.undo_log.insert_fresh(*height, undo);
                    if let Some(prune_h) = height.checked_sub(MAX_UNDO_DEPTH) {
                        overlay.undo_log.remove_blind(prune_h);
                    }

                    // 6. Advance ChainSummary.
                    summary.indexed_height = Some(*height);
                    summary.indexed_hash = block_hash_bytes;
                    summary.total_issued_atoms = summary
                        .total_issued_atoms
                        .saturating_add(total_block_issued);
                    summary.total_txs = summary.total_txs.saturating_add(block_tx_total);
                    summary.total_tickets = summary
                        .total_tickets
                        .saturating_add(u64::from(stake_res.tickets));
                    summary.total_votes = summary
                        .total_votes
                        .saturating_add(u64::from(stake_res.votes));
                    summary.total_revocations = summary
                        .total_revocations
                        .saturating_add(u64::from(stake_res.revocations));
                    summary.current_sbits = block.header.sbits.max(0) as u64;
                    summary.current_pool_size = block.header.pool_size;
                    summary.current_stake_version = block.header.stake_version;
                    summary.treasury_balance_atoms = summary
                        .treasury_balance_atoms
                        .saturating_add(stake_res.treasury_subsidy_atoms)
                        .saturating_add(stake_res.tadd_atoms)
                        .saturating_sub(stake_res.tspend_debited_atoms);
                    summary.treasury_tbase_atoms = summary
                        .treasury_tbase_atoms
                        .saturating_add(stake_res.treasury_subsidy_atoms);
                    summary.treasury_tadd_atoms = summary
                        .treasury_tadd_atoms
                        .saturating_add(stake_res.tadd_atoms);
                    summary.treasury_tspend_atoms = summary
                        .treasury_tspend_atoms
                        .saturating_add(stake_res.tspend_payout_atoms);
                    summary.treasury_tbase_count = summary
                        .treasury_tbase_count
                        .saturating_add(stake_res.tbase_count);
                    summary.treasury_tadd_count = summary
                        .treasury_tadd_count
                        .saturating_add(stake_res.tadd_count);
                    summary.treasury_tspend_count = summary
                        .treasury_tspend_count
                        .saturating_add(stake_res.tspend_count);

                    // 7. Update daily StakeShuffle mixing stats and rolling mixing undo log.
                    if mixing_enabled {
                        let has_mixing = mixing_summary.total_all_mix_txs() > 0;
                        if has_mixing {
                            let mut mix_daily: DailyMixStats = overlay
                                .mix_daily
                                .get(day, |d| {
                                    mix_daily_tbl.get(d)?.map(|v| decode(v.value())).transpose()
                                })?
                                .copied()
                                .unwrap_or_default();
                            mix_daily.block_count = mix_daily.block_count.saturating_add(1);
                            for &(_, kind, denom, cnt) in &regular_mix_undo.mix_events {
                                apply_daily_mix_event_add(&mut mix_daily, kind, denom, cnt);
                            }
                            mix_daily.end_anonymity_set_atoms = mixing_summary.anonymity_set_atoms;
                            mix_daily.end_mixed_ticket_atoms = mixing_summary.mixed_ticket_atoms;
                            mix_daily.end_total_issued_atoms = summary.total_issued_atoms;
                            overlay.mix_daily.insert_any(day, mix_daily);
                        }
                        let block_mix_undo = BlockMixUndo {
                            day,
                            had_daily_entry: has_mixing,
                            regular_undo: regular_mix_undo,
                            stake_undo: stake_res.mix_undo,
                        };
                        overlay.mix_undo.insert_fresh(*height, block_mix_undo);
                        if let Some(prune_h) = height.checked_sub(MAX_UNDO_DEPTH) {
                            overlay.mix_undo.remove_blind(prune_h);
                        }
                    }

                    // 8. Update daily atomic swap stats and rolling swap undo log.
                    if !regular_swap_events.is_empty() {
                        let mut swap_daily: DailySwapStats = overlay
                            .swap_daily
                            .get(day, |d| {
                                swap_daily_tbl
                                    .get(d)?
                                    .map(|v| decode(v.value()))
                                    .transpose()
                            })?
                            .copied()
                            .unwrap_or_default();
                        for ev in &regular_swap_events {
                            apply_daily_swap_event_add(
                                &mut swap_daily,
                                ev.status,
                                ev.direction,
                                ev.amount_atoms,
                            );
                        }
                        overlay.swap_daily.insert_any(day, swap_daily);
                        overlay.swap_undo.insert_fresh(
                            *height,
                            BlockSwapUndo {
                                day,
                                events: regular_swap_events,
                            },
                        );
                    }
                    if let Some(prune_h) = height.checked_sub(MAX_UNDO_DEPTH)
                        && swap_summary
                            .first_swap_height
                            .is_some_and(|fh| prune_h >= fh)
                    {
                        overlay.swap_undo.remove_blind(prune_h);
                    }
                }

                if !overlay.disapproved_tx_locs.entries.is_empty() {
                    let mut disapproved_tx_locs_tbl = txn.open_table(DISAPPROVED_TX_LOCS)?;
                    overlay.take_and_flush_disapproved_tx_locs(&mut disapproved_tx_locs_tbl)?;
                }
                overlay.flush(
                    &mut blocks_tbl,
                    &mut hash_tbl,
                    &mut tx_loc_tbl,
                    &mut utxos_tbl,
                    &mut spent_by_tbl,
                    &mut addr_summary_tbl,
                    &mut addr_txs_tbl,
                    &mut addr_utxos_tbl,
                    &mut treasury_events_tbl,
                    &mut vote_tallies_tbl,
                    &mut chart_daily_tbl,
                    &mut undo_tbl,
                    &mut block_txids_tbl,
                    &mut block_final_state_tbl,
                    &mut mixed_utxos_tbl,
                    &mut mix_events_tbl,
                    &mut mix_daily_tbl,
                    &mut mix_undo_tbl,
                    &mut swap_events_tbl,
                    &mut swap_daily_tbl,
                    &mut swap_undo_tbl,
                )?;
                meta_tbl.insert(META_KEY_SUMMARY, encode(&summary)?.as_slice())?;
                if mixing_enabled {
                    if any_disapproved {
                        refresh_mix_height_bounds(&mut mixing_summary, &mix_events_tbl)?;
                    }
                    meta_tbl
                        .insert(META_KEY_MIXING_SUMMARY, encode(&mixing_summary)?.as_slice())?;
                    if let Some(tip_h) = summary.indexed_height {
                        meta_tbl.insert(META_KEY_MIXING_BACKFILLED, encode(&tip_h)?.as_slice())?;
                    }
                }
                if any_disapproved {
                    refresh_swap_height_bounds(&mut swap_summary, &swap_events_tbl)?;
                }
                meta_tbl.insert(META_KEY_SWAP_SUMMARY, encode(&swap_summary)?.as_slice())?;
                let confirmed_txids = if collect_txids {
                    blocks
                        .iter()
                        .flat_map(|b| b.reg_txids.iter().chain(b.stake_txids.iter()))
                        .copied()
                        .map(Hash)
                        .collect()
                } else {
                    Vec::new()
                };
                (summary, confirmed_txids)
            };
            txn.commit()?;
            self.bump_write_gen();
            Ok((final_summary, confirmed_txids))
        })();

        let (final_summary, confirmed_txids) = match commit_res {
            Ok(outcome) => outcome,
            Err(e) => {
                let _ = self.blobs.truncate_to(prev_blob_file, prev_blob_offset);
                return Err(e);
            }
        };
        self.append_spv_headers_from_prepared(blocks);
        Ok((final_summary, confirmed_txids))
    }

    /// Atomically rolls back indexed blocks above `target_height` using `undo_log`.
    pub fn rollback_to_height(&self, target_height: u32) -> Result<ChainSummary> {
        let txn = self.db.begin_write()?;
        let final_summary = {
            let mut meta_tbl = txn.open_table(META)?;
            let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut hash_tbl = txn.open_table(HEIGHT_BY_HASH)?;
            let mut tx_loc_tbl = txn.open_table(TX_LOC)?;
            let mut utxos_tbl = txn.open_table(UTXOS)?;
            let mut spent_by_tbl = txn.open_table(SPENT_BY)?;
            let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY)?;
            let mut addr_txs_tbl = txn.open_table(ADDR_TXS)?;
            let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS)?;
            let mut treasury_events_tbl = txn.open_table(TREASURY_EVENTS)?;
            let mut vote_tallies_tbl = txn.open_table(VOTE_TALLIES)?;
            let mut chart_daily_tbl = txn.open_table(CHART_DAILY)?;
            let mut undo_tbl = txn.open_table(UNDO_LOG)?;
            let mut block_txids_tbl = txn.open_table(BLOCK_TXIDS)?;
            let mut block_final_state_tbl = txn.open_table(BLOCK_FINAL_STATE)?;
            let mut mixed_utxos_tbl = txn.open_table(MIXED_UTXOS)?;
            let mut mix_events_tbl = txn.open_table(MIX_EVENTS)?;
            let mut mix_daily_tbl = txn.open_table(MIX_DAILY)?;
            let mut mix_undo_tbl = txn.open_table(MIX_UNDO)?;
            let mut swap_events_tbl = txn.open_table(SWAP_EVENTS)?;
            let mut swap_daily_tbl = txn.open_table(SWAP_DAILY)?;
            let mut swap_undo_tbl = txn.open_table(SWAP_UNDO)?;
            let mut disapproved_tx_locs_tbl = txn.open_table(DISAPPROVED_TX_LOCS)?;

            let mut summary: ChainSummary = meta_tbl
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();
            let mut mixing_summary: MixingSummary = meta_tbl
                .get(META_KEY_MIXING_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();
            let mut swap_summary: SwapSummary = meta_tbl
                .get(META_KEY_SWAP_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();
            let mixing_backfilled_height: Option<u32> = meta_tbl
                .get(META_KEY_MIXING_BACKFILLED)?
                .map(|v| decode(v.value()))
                .transpose()?;

            let Some(current_tip) = summary.indexed_height else {
                return Ok(summary);
            };
            if target_height >= current_tip {
                return Ok(summary);
            }
            let mixing_enabled = mixing_backfilled_height == Some(current_tip);

            let mut overlay = BatchOverlay::default();
            let mut legacy_sbss_addrs: HashSet<AddrKey> = HashSet::new();
            let mut rolled_back_reg_txids: HashSet<[u8; 32]> = HashSet::new();
            let mut surviving_touched_days: HashSet<u32> = HashSet::new();

            for h in ((target_height + 1)..=current_tip).rev() {
                let Some(undo) = overlay.undo_log.remove_returning(h, |k| {
                    undo_tbl.get(k)?.map(|v| decode(v.value())).transpose()
                })?
                else {
                    return Err(DbError::Invariant(format!(
                        "missing undo_log entry at height {h} (rollback exceeds MAX_UNDO_DEPTH={MAX_UNDO_DEPTH})"
                    )));
                };
                rolled_back_reg_txids.extend(undo.regular_undo.created_txids.iter().copied());

                if let Some(sbss_txid) = sbss_violation_txid(self.network, h) {
                    let spent_sbss_addr =
                        undo.stake_undo
                            .spent_utxos
                            .iter()
                            .find_map(|(tid, vout, utxo)| {
                                (*tid == sbss_txid && *vout == 0)
                                    .then_some(utxo.addr_key)
                                    .flatten()
                            });
                    let recorded_in_stake_created = undo
                        .stake_undo
                        .created_utxos
                        .iter()
                        .any(|&(tid, vout, _)| tid == sbss_txid && vout == 0);
                    if let Some(ak) = spent_sbss_addr
                        && !recorded_in_stake_created
                    {
                        legacy_sbss_addrs.insert(ak);
                    }
                }

                overlay.blocks.remove_blind(h);
                overlay.height_by_hash.remove_blind(undo.block_hash);
                overlay.block_txids.remove_blind(h);
                overlay.block_final_state.remove_blind(h);

                // Reverse regular tree first, then stake tree second (inverse of connect order).
                undo_tree_changes(h, &undo.regular_undo, false, &tx_loc_tbl, &mut overlay)?;
                undo_tree_changes(h, &undo.stake_undo, false, &tx_loc_tbl, &mut overlay)?;

                // Reverse StakeShuffle mixing state (regular tree first, then stake tree).
                if mixing_enabled
                    && let Some(mix_undo) = overlay.mix_undo.remove_returning(h, |k| {
                        mix_undo_tbl.get(k)?.map(|v| decode(v.value())).transpose()
                    })?
                {
                    undo_mix_tree_changes(
                        h,
                        &mix_undo.regular_undo,
                        false,
                        &mut overlay,
                        &mut mixing_summary,
                    );
                    undo_mix_tree_changes(
                        h,
                        &mix_undo.stake_undo,
                        false,
                        &mut overlay,
                        &mut mixing_summary,
                    );
                    if mix_undo.had_daily_entry {
                        let existing_mix_day = overlay
                            .mix_daily
                            .get(mix_undo.day, |d| {
                                mix_daily_tbl.get(d)?.map(|v| decode(v.value())).transpose()
                            })?
                            .copied();
                        if let Some(mut md) = existing_mix_day {
                            md.block_count = md.block_count.saturating_sub(1);
                            for &(_, kind, denom, cnt) in &mix_undo.regular_undo.mix_events {
                                apply_daily_mix_event_remove(&mut md, kind, denom, cnt);
                            }
                            if md.block_count == 0 {
                                overlay.mix_daily.remove_blind(mix_undo.day);
                            } else {
                                overlay.mix_daily.insert_any(mix_undo.day, md);
                            }
                        }
                    }
                }

                // Reverse atomic swap state for this block.
                if let Some(swap_undo) = overlay.swap_undo.remove_returning(h, |k| {
                    swap_undo_tbl.get(k)?.map(|v| decode(v.value())).transpose()
                })? {
                    undo_swap_block_events(
                        h,
                        &swap_undo,
                        &swap_daily_tbl,
                        &mut overlay,
                        &mut swap_summary,
                    )?;
                }

                // Reverse vote tallies.
                for &(ver, bits) in &undo.votes_cast {
                    *overlay.vote_tallies_deltas.entry((ver, bits)).or_insert(0) -= 1;
                }

                // Reverse treasury events (`TAdd` / `TSpend`).
                for &stx_idx in &undo.treasury_event_indices {
                    overlay.treasury_events.remove_blind((h, stx_idx));
                }

                // Reverse daily chart aggregates.
                let block_tx_count = u64::from(
                    undo.regular_undo
                        .tx_count
                        .saturating_add(undo.stake_undo.tx_count),
                );
                let block_fees = undo
                    .regular_undo
                    .total_fees_atoms
                    .saturating_add(undo.stake_undo.total_fees_atoms);
                let block_issued = undo
                    .regular_undo
                    .issued_atoms
                    .saturating_add(undo.stake_undo.issued_atoms);

                let existing_day = overlay
                    .chart_daily
                    .get(undo.day, |d| {
                        chart_daily_tbl
                            .get(d)?
                            .map(|v| decode(v.value()))
                            .transpose()
                    })?
                    .copied();
                if let Some(mut daily) = existing_day {
                    daily.block_count = daily.block_count.saturating_sub(1);
                    daily.tx_count = daily.tx_count.saturating_sub(block_tx_count);
                    daily.ticket_count = daily
                        .ticket_count
                        .saturating_sub(u64::from(undo.stake_counts.0));
                    daily.vote_count = daily
                        .vote_count
                        .saturating_sub(u64::from(undo.stake_counts.1));
                    daily.revoke_count = daily
                        .revoke_count
                        .saturating_sub(u64::from(undo.stake_counts.2));
                    daily.total_size_bytes =
                        daily.total_size_bytes.saturating_sub(u64::from(undo.size));
                    daily.total_fees_atoms = daily.total_fees_atoms.saturating_sub(block_fees);
                    daily.issued_atoms = daily.issued_atoms.saturating_sub(block_issued);
                    if daily.block_count == 0 {
                        surviving_touched_days.remove(&undo.day);
                        overlay.chart_daily.remove_blind(undo.day);
                    } else {
                        surviving_touched_days.insert(undo.day);
                        overlay.chart_daily.insert_any(undo.day, daily);
                    }
                }

                let (
                    tbase_atoms,
                    tadd_atoms,
                    tspend_debited,
                    tspend_payout,
                    tbase_cnt,
                    tadd_cnt,
                    tspend_cnt,
                ) = undo.treasury_delta;
                summary.total_issued_atoms =
                    summary.total_issued_atoms.saturating_sub(block_issued);
                summary.total_txs = summary.total_txs.saturating_sub(block_tx_count);
                summary.total_tickets = summary
                    .total_tickets
                    .saturating_sub(u64::from(undo.stake_counts.0));
                summary.total_votes = summary
                    .total_votes
                    .saturating_sub(u64::from(undo.stake_counts.1));
                summary.total_revocations = summary
                    .total_revocations
                    .saturating_sub(u64::from(undo.stake_counts.2));
                summary.treasury_balance_atoms = summary
                    .treasury_balance_atoms
                    .saturating_add(tspend_debited)
                    .saturating_sub(tbase_atoms)
                    .saturating_sub(tadd_atoms);
                summary.treasury_tbase_atoms =
                    summary.treasury_tbase_atoms.saturating_sub(tbase_atoms);
                summary.treasury_tadd_atoms =
                    summary.treasury_tadd_atoms.saturating_sub(tadd_atoms);
                summary.treasury_tspend_atoms =
                    summary.treasury_tspend_atoms.saturating_sub(tspend_payout);
                summary.treasury_tbase_count =
                    summary.treasury_tbase_count.saturating_sub(tbase_cnt);
                summary.treasury_tadd_count = summary.treasury_tadd_count.saturating_sub(tadd_cnt);
                summary.treasury_tspend_count =
                    summary.treasury_tspend_count.saturating_sub(tspend_cnt);

                // If block `h` had disapproved its parent (`h - 1`)'s regular tree,
                // reconnect `h - 1`'s regular tree from `BlockBlobStore` so state at `h - 1`
                // matches the exact pre-`h` state!
                if undo.disapproved_parent && h > 1 {
                    let parent_h = h - 1;
                    let parent_meta_opt = overlay
                        .blocks
                        .get(parent_h, |k| {
                            blocks_tbl.get(k)?.map(|v| decode(v.value())).transpose()
                        })?
                        .cloned();
                    if let Some(mut parent_meta) = parent_meta_opt {
                        let parent_block = self.blobs.read_block(parent_meta.blob)?;
                        let parent_treasury = self.network.is_treasury_active(parent_h);
                        let reg_txids: Vec<[u8; 32]> = parent_block
                            .transactions
                            .iter()
                            .map(|tx| *tx.tx_hash().as_bytes())
                            .collect();
                        for &txid in &reg_txids {
                            overlay.disapproved_tx_locs.remove_blind((txid, parent_h));
                        }
                        let (
                            restored_reg_undo,
                            restored_reg_mix_undo,
                            restored_swap_events,
                            _,
                            restored_fees,
                            _restored_pow,
                        ) = connect_regular_tree(
                            parent_h,
                            &parent_block,
                            &reg_txids,
                            parent_treasury,
                            self.network,
                            None,
                            &blocks_tbl,
                            &utxos_tbl,
                            &mixed_utxos_tbl,
                            mixing_enabled.then_some((&mut mixing_summary, true)),
                            &mut swap_summary,
                            &mut overlay,
                        )?;
                        parent_meta.regular_disapproved = false;
                        let parent_day = parent_meta.time / 86_400;
                        overlay.blocks.insert_any(parent_h, parent_meta);

                        let mut parent_daily: DailyStats = overlay
                            .chart_daily
                            .get(parent_day, |d| {
                                chart_daily_tbl
                                    .get(d)?
                                    .map(|v| decode(v.value()))
                                    .transpose()
                            })?
                            .copied()
                            .unwrap_or_default();
                        parent_daily.tx_count = parent_daily
                            .tx_count
                            .saturating_add(u64::from(restored_reg_undo.tx_count));
                        parent_daily.total_fees_atoms =
                            parent_daily.total_fees_atoms.saturating_add(restored_fees);
                        overlay.chart_daily.insert_any(parent_day, parent_daily);

                        // `parent_h` becomes the unapproved tip again; its PoW coinbase is only
                        // credited to `total_issued_atoms` once a child block approves it.
                        summary.total_txs = summary
                            .total_txs
                            .saturating_add(u64::from(restored_reg_undo.tx_count));

                        let parent_undo_opt = overlay
                            .undo_log
                            .get(parent_h, |k| {
                                undo_tbl.get(k)?.map(|v| decode(v.value())).transpose()
                            })?
                            .cloned();
                        if let Some(mut parent_undo) = parent_undo_opt {
                            parent_undo.regular_undo = restored_reg_undo;
                            overlay.undo_log.insert_any(parent_h, parent_undo);
                        }

                        if mixing_enabled {
                            let parent_mix_undo_opt = overlay
                                .mix_undo
                                .get(parent_h, |k| {
                                    mix_undo_tbl.get(k)?.map(|v| decode(v.value())).transpose()
                                })?
                                .cloned();
                            if let Some(mut parent_mix_undo) = parent_mix_undo_opt {
                                let has_mixing = mixing_summary.total_all_mix_txs() > 0;
                                if has_mixing {
                                    let mut pmd: DailyMixStats = overlay
                                        .mix_daily
                                        .get(parent_day, |d| {
                                            mix_daily_tbl
                                                .get(d)?
                                                .map(|v| decode(v.value()))
                                                .transpose()
                                        })?
                                        .copied()
                                        .unwrap_or_default();
                                    if !parent_mix_undo.had_daily_entry {
                                        pmd.block_count = pmd.block_count.saturating_add(1);
                                        parent_mix_undo.had_daily_entry = true;
                                    }
                                    for &(_, kind, denom, cnt) in &restored_reg_mix_undo.mix_events
                                    {
                                        apply_daily_mix_event_add(&mut pmd, kind, denom, cnt);
                                    }
                                    pmd.end_anonymity_set_atoms =
                                        mixing_summary.anonymity_set_atoms;
                                    pmd.end_mixed_ticket_atoms = mixing_summary.mixed_ticket_atoms;
                                    pmd.end_total_issued_atoms = summary.total_issued_atoms;
                                    overlay.mix_daily.insert_any(parent_day, pmd);
                                }
                                parent_mix_undo.regular_undo = restored_reg_mix_undo;
                                overlay.mix_undo.insert_any(parent_h, parent_mix_undo);
                            }
                        }

                        if !restored_swap_events.is_empty() {
                            let mut psd: DailySwapStats = overlay
                                .swap_daily
                                .get(parent_day, |d| {
                                    swap_daily_tbl
                                        .get(d)?
                                        .map(|v| decode(v.value()))
                                        .transpose()
                                })?
                                .copied()
                                .unwrap_or_default();
                            for ev in &restored_swap_events {
                                apply_daily_swap_event_add(
                                    &mut psd,
                                    ev.status,
                                    ev.direction,
                                    ev.amount_atoms,
                                );
                            }
                            overlay.swap_daily.insert_any(parent_day, psd);
                            overlay.swap_undo.insert_any(
                                parent_h,
                                BlockSwapUndo {
                                    day: parent_day,
                                    events: restored_swap_events,
                                },
                            );
                        }
                    }
                }
            }

            let new_tip_meta: BlockMeta = overlay
                .blocks
                .get(target_height, |k| {
                    blocks_tbl.get(k)?.map(|v| decode(v.value())).transpose()
                })?
                .cloned()
                .ok_or_else(|| {
                    DbError::Invariant(format!(
                        "missing block at rollback target height {target_height}"
                    ))
                })?;
            overlay.take_and_flush_disapproved_tx_locs(&mut disapproved_tx_locs_tbl)?;
            overlay.flush(
                &mut blocks_tbl,
                &mut hash_tbl,
                &mut tx_loc_tbl,
                &mut utxos_tbl,
                &mut spent_by_tbl,
                &mut addr_summary_tbl,
                &mut addr_txs_tbl,
                &mut addr_utxos_tbl,
                &mut treasury_events_tbl,
                &mut vote_tallies_tbl,
                &mut chart_daily_tbl,
                &mut undo_tbl,
                &mut block_txids_tbl,
                &mut block_final_state_tbl,
                &mut mixed_utxos_tbl,
                &mut mix_events_tbl,
                &mut mix_daily_tbl,
                &mut mix_undo_tbl,
                &mut swap_events_tbl,
                &mut swap_daily_tbl,
                &mut swap_undo_tbl,
            )?;

            for txid in rolled_back_reg_txids {
                if tx_loc_tbl.get(txid.as_slice())?.is_none() {
                    let restored_bytes = {
                        let mut range = disapproved_tx_locs_tbl
                            .range((txid.as_slice(), 0u32)..=(txid.as_slice(), target_height))?;
                        range
                            .next_back()
                            .transpose()?
                            .map(|(_, v)| v.value().to_vec())
                    };
                    if let Some(raw_loc) = restored_bytes {
                        tx_loc_tbl.insert(txid.as_slice(), raw_loc.as_slice())?;
                    }
                }
            }

            for ak in legacy_sbss_addrs {
                let ak_bytes = ak.as_bytes().as_slice();
                let lo_hash = [0u8; 32];
                let hi_hash = [0xffu8; 32];
                let mut exact_balance = 0u64;
                let mut exact_utxos = 0u64;
                for item in addr_utxos_tbl.range(
                    (ak_bytes, lo_hash.as_slice(), 0u32)..=(ak_bytes, hi_hash.as_slice(), u32::MAX),
                )? {
                    let (_, v) = item?;
                    exact_balance = exact_balance.saturating_add(v.value());
                    exact_utxos = exact_utxos.saturating_add(1);
                }
                let existing = addr_summary_tbl
                    .get(ak_bytes)?
                    .map(|v| decode::<AddrTotals>(v.value()))
                    .transpose()?;
                if let Some(mut totals) = existing {
                    totals.balance_atoms = exact_balance;
                    totals.utxo_count = exact_utxos;
                    if totals.tx_count == 0 && totals.utxo_count == 0 {
                        addr_summary_tbl.remove(ak_bytes)?;
                    } else {
                        addr_summary_tbl.insert(ak_bytes, encode(&totals)?.as_slice())?;
                    }
                } else if exact_utxos > 0 {
                    let mut exact_txs = 0u64;
                    for item in addr_txs_tbl.range(
                        (ak_bytes, 0u32, 0u8, 0u32)..=(ak_bytes, u32::MAX, u8::MAX, u32::MAX),
                    )? {
                        let _ = item?;
                        exact_txs = exact_txs.saturating_add(1);
                    }
                    let totals = AddrTotals {
                        balance_atoms: exact_balance,
                        received_atoms: exact_balance,
                        spent_atoms: 0,
                        tx_count: exact_txs,
                        utxo_count: exact_utxos,
                    };
                    addr_summary_tbl.insert(ak_bytes, encode(&totals)?.as_slice())?;
                }
            }

            let tip_day = new_tip_meta.time / 86_400;
            if surviving_touched_days.remove(&tip_day) {
                let tip_daily_opt = chart_daily_tbl
                    .get(tip_day)?
                    .map(|v| decode::<DailyStats>(v.value()))
                    .transpose()?;
                if let Some(mut tip_daily) = tip_daily_opt {
                    tip_daily.last_bits = new_tip_meta.bits;
                    tip_daily.last_sbits = new_tip_meta.sbits.max(0) as u64;
                    tip_daily.last_pool_size = new_tip_meta.pool_size;
                    chart_daily_tbl.insert(tip_day, encode(&tip_daily)?.as_slice())?;
                }
            }
            if !surviving_touched_days.is_empty() && target_height > 0 {
                for scan_h in (0..target_height).rev() {
                    let Some(raw_meta) = blocks_tbl.get(scan_h)? else {
                        continue;
                    };
                    let meta: BlockMeta = decode(raw_meta.value())?;
                    drop(raw_meta);
                    let d = meta.time / 86_400;
                    if surviving_touched_days.remove(&d) {
                        let daily_opt = chart_daily_tbl
                            .get(d)?
                            .map(|v| decode::<DailyStats>(v.value()))
                            .transpose()?;
                        if let Some(mut daily) = daily_opt {
                            daily.last_bits = meta.bits;
                            daily.last_sbits = meta.sbits.max(0) as u64;
                            daily.last_pool_size = meta.pool_size;
                            chart_daily_tbl.insert(d, encode(&daily)?.as_slice())?;
                        }
                        if surviving_touched_days.is_empty() {
                            break;
                        }
                    }
                }
            }

            summary.indexed_height = Some(target_height);
            summary.indexed_hash = new_tip_meta.hash;
            summary.current_sbits = new_tip_meta.sbits.max(0) as u64;
            summary.current_pool_size = new_tip_meta.pool_size;
            summary.current_stake_version = new_tip_meta.stake_version;
            meta_tbl.insert(META_KEY_SUMMARY, encode(&summary)?.as_slice())?;
            if mixing_enabled {
                refresh_mix_height_bounds(&mut mixing_summary, &mix_events_tbl)?;
                let tip_day = new_tip_meta.time / 86_400;
                let tip_mix_day_opt = mix_daily_tbl
                    .get(tip_day)?
                    .map(|v| decode::<DailyMixStats>(v.value()))
                    .transpose()?;
                if let Some(mut tip_mix_day) = tip_mix_day_opt {
                    tip_mix_day.end_anonymity_set_atoms = mixing_summary.anonymity_set_atoms;
                    tip_mix_day.end_mixed_ticket_atoms = mixing_summary.mixed_ticket_atoms;
                    tip_mix_day.end_total_issued_atoms = summary.total_issued_atoms;
                    mix_daily_tbl.insert(tip_day, encode(&tip_mix_day)?.as_slice())?;
                }
                meta_tbl.insert(META_KEY_MIXING_SUMMARY, encode(&mixing_summary)?.as_slice())?;
                meta_tbl.insert(
                    META_KEY_MIXING_BACKFILLED,
                    encode(&target_height)?.as_slice(),
                )?;
            } else if mixing_backfilled_height.is_some_and(|bh| bh > target_height) {
                meta_tbl.remove(META_KEY_MIXING_BACKFILLED)?;
            }
            refresh_swap_height_bounds(&mut swap_summary, &swap_events_tbl)?;
            meta_tbl.insert(META_KEY_SWAP_SUMMARY, encode(&swap_summary)?.as_slice())?;
            summary
        };
        self.sync_blobs_if_dirty()?;
        txn.commit()?;
        self.bump_write_gen();
        self.truncate_spv_headers_to(target_height);
        let _ = self.reconcile_blob_tail();
        Ok(final_summary)
    }

    // ── Read queries ─────────────────────────────────────────────────────────

    /// Reads indexed block metadata by height.
    pub fn get_block_meta(&self, height: u32) -> Result<Option<BlockMeta>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BLOCKS_BY_HEIGHT)?;
        table.get(height)?.map(|v| decode(v.value())).transpose()
    }

    /// Reads indexed block metadata by block hash.
    pub fn get_block_by_hash(&self, hash: &Hash) -> Result<Option<BlockMeta>> {
        let txn = self.db.begin_read()?;
        let hash_tbl = txn.open_table(HEIGHT_BY_HASH)?;
        let Some(height) = hash_tbl.get(hash.as_bytes().as_slice())?.map(|v| v.value()) else {
            return Ok(None);
        };
        let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
        blocks_tbl
            .get(height)?
            .map(|v| decode(v.value()))
            .transpose()
    }

    /// Reads a contiguous height range `start_height..=end_height` of [`BlockMeta`]
    /// records in descending height order using a single `redb` read transaction.
    pub fn list_block_metas_desc(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<BlockMeta>> {
        if start_height > end_height {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BLOCKS_BY_HEIGHT)?;
        let mut out = Vec::with_capacity((end_height - start_height + 1) as usize);
        for item in table.range(start_height..=end_height)?.rev() {
            let (_, v) = item?;
            out.push(decode(v.value())?);
        }
        Ok(out)
    }

    /// Reads and decodes a full consensus [`MsgBlock`] from the LZ4 segment store,
    /// reusing the bounded in-memory LRU decoded-block cache.
    pub fn read_block_arc(&self, height: u32) -> Result<Option<Arc<MsgBlock>>> {
        let Some(meta) = self.get_block_meta(height)? else {
            return Ok(None);
        };
        Ok(Some(self.blobs.read_block_arc(meta.blob)?))
    }

    /// Reads and decodes a full consensus [`MsgBlock`] from the LZ4 segment store.
    pub fn read_block(&self, height: u32) -> Result<Option<MsgBlock>> {
        Ok(self.read_block_arc(height)?.map(|arc| (*arc).clone()))
    }

    /// Reads the raw consensus wire-encoded [`MsgBlock`] bytes at `height`.
    pub fn read_raw_block_bytes(&self, height: u32) -> Result<Option<Vec<u8>>> {
        let Some(meta) = self.get_block_meta(height)? else {
            return Ok(None);
        };
        Ok(Some(self.blobs.read_raw_block_bytes(meta.blob)?))
    }

    /// Reads the raw consensus wire-encoded [`MsgBlock`] bytes identified by `hash`.
    pub fn read_raw_block_bytes_by_hash(&self, hash: &Hash) -> Result<Option<Vec<u8>>> {
        let Some(meta) = self.get_block_by_hash(hash)? else {
            return Ok(None);
        };
        Ok(Some(self.blobs.read_raw_block_bytes(meta.blob)?))
    }

    /// Appends newly committed contiguous block headers to `spv_headers.dat` when the slab
    /// is already aligned up to `blocks[0].height`. Any mismatch (or lock contention during
    /// an active backfill) is reconciled lazily on read.
    fn append_spv_headers_from_prepared(&self, blocks: &[PreparedBlock]) {
        let Some(first) = blocks.first() else {
            return;
        };
        let Ok(mut file) = self.spv_headers.try_lock() else {
            return;
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        let expected_offset = u64::from(first.height) * (RAW_HEADER_LEN as u64);
        if meta.len() != expected_offset {
            return;
        }
        let mut buf = Vec::with_capacity(blocks.len() * RAW_HEADER_LEN);
        for pb in blocks {
            buf.extend_from_slice(&pb.block.header.serialize());
        }
        if file.seek(SeekFrom::Start(expected_offset)).is_ok() && file.write_all(&buf).is_ok() {
            let _ = file.flush();
        }
    }

    /// Truncates `spv_headers.dat` after a main-chain rollback to `target_height`.
    fn truncate_spv_headers_to(&self, target_height: u32) {
        let Ok(mut file) = self.spv_headers.lock() else {
            return;
        };
        let keep_bytes = (u64::from(target_height) + 1) * (RAW_HEADER_LEN as u64);
        if let Ok(meta) = file.metadata()
            && meta.len() > keep_bytes
        {
            let _ = file.set_len(keep_bytes);
            let _ = file.flush();
        }
    }

    /// Ensures `spv_headers.dat` contains exact contiguous 180-byte raw wire headers for
    /// `0..=indexed_height` matching `chain.redb`, lazily backfilling any missing tail
    /// (including first boot on an existing database or recovery after an unclean reorg).
    fn ensure_spv_headers_synced(&self, file: &mut File) -> Result<Option<u32>> {
        let summary = self.chain_summary()?;
        let Some(tip_height) = summary.indexed_height else {
            return Ok(None);
        };

        let expected_count = tip_height.saturating_add(1);
        let expected_bytes = u64::from(expected_count) * (RAW_HEADER_LEN as u64);
        let raw_len = file.metadata()?.len();
        let mut synced_count = (raw_len / (RAW_HEADER_LEN as u64)) as u32;

        if raw_len > expected_bytes || raw_len % (RAW_HEADER_LEN as u64) != 0 {
            let trimmed_count = synced_count.min(expected_count);
            file.set_len(u64::from(trimmed_count) * (RAW_HEADER_LEN as u64))?;
            synced_count = trimmed_count;
        }

        // Fast path: verify tip header hash matches `summary.indexed_hash`.
        if synced_count == expected_count {
            let mut tip_raw = [0u8; RAW_HEADER_LEN];
            file.seek(SeekFrom::Start(
                u64::from(tip_height) * (RAW_HEADER_LEN as u64),
            ))?;
            file.read_exact(&mut tip_raw)?;
            if let Ok((hdr, _)) = BlockHeader::from_bytes(&tip_raw)
                && *hdr.block_hash().as_bytes() == summary.indexed_hash
            {
                return Ok(Some(tip_height));
            }
            // Tip hash diverged (e.g. unclean shutdown mid-reorg): rewind to matching ancestor.
            let txn = self.db.begin_read()?;
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut match_count = 0u32;
            let scan_floor = tip_height.saturating_sub(MAX_UNDO_DEPTH + 16);
            let mut h = tip_height;
            while h > scan_floor {
                h -= 1;
                if let Some(raw_meta) = blocks_tbl.get(h)? {
                    let meta: BlockMeta = decode(raw_meta.value())?;
                    let mut hbuf = [0u8; RAW_HEADER_LEN];
                    file.seek(SeekFrom::Start(u64::from(h) * (RAW_HEADER_LEN as u64)))?;
                    file.read_exact(&mut hbuf)?;
                    if let Ok((hdr, _)) = BlockHeader::from_bytes(&hbuf)
                        && *hdr.block_hash().as_bytes() == meta.hash
                    {
                        match_count = h + 1;
                        break;
                    }
                }
            }
            file.set_len(u64::from(match_count) * (RAW_HEADER_LEN as u64))?;
            synced_count = match_count;
        }

        if synced_count < expected_count {
            let txn = self.db.begin_read()?;
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut seg_files = BTreeMap::new();
            let mut write_buf = Vec::with_capacity(64 * 1024);

            file.seek(SeekFrom::Start(
                u64::from(synced_count) * (RAW_HEADER_LEN as u64),
            ))?;

            for height in synced_count..=tip_height {
                let raw_hdr = if let Some(raw_meta) = blocks_tbl.get(height)? {
                    let meta: BlockMeta = decode(raw_meta.value())?;
                    if seg_files.len() >= 8 && !seg_files.contains_key(&meta.blob.file_id) {
                        seg_files.clear();
                    }
                    self.blobs
                        .read_raw_header_bytes_with_files(meta.blob, &mut seg_files)?
                } else if height == 0 {
                    self.network.params().genesis_block.header.serialize()
                } else {
                    break;
                };
                write_buf.extend_from_slice(&raw_hdr);
                if write_buf.len() >= 64 * 1024 {
                    file.write_all(&write_buf)?;
                    write_buf.clear();
                }
            }
            if !write_buf.is_empty() {
                file.write_all(&write_buf)?;
            }
            file.flush()?;
        }

        Ok(Some(tip_height))
    }

    /// Synchronizes `spv_headers.dat` up to the current indexed tip so initial Web-SPV
    /// header requests do not trigger a full backfill on the request path.
    pub fn sync_spv_headers(&self) -> Result<()> {
        let mut file = self
            .spv_headers
            .lock()
            .map_err(|_| DbError::Invariant("spv_headers mutex poisoned".into()))?;
        let _ = self.ensure_spv_headers_synced(&mut file)?;
        Ok(())
    }

    /// Reads up to `count` (capped at [`MAX_RAW_HEADERS_BATCH`] = `50,000`) contiguous
    /// 180-byte raw wire [`dcroxide_wire::BlockHeader`]s starting at `start_height` from
    /// the flat `spv_headers.dat` slab in a single sequential read.
    pub fn read_raw_headers_batch(&self, start_height: u32, count: u32) -> Result<Vec<u8>> {
        let capped = count.min(MAX_RAW_HEADERS_BATCH);
        if capped == 0 {
            return Ok(Vec::new());
        }

        let mut file = self
            .spv_headers
            .lock()
            .map_err(|_| DbError::Invariant("spv_headers mutex poisoned".into()))?;
        let Some(tip_height) = self.ensure_spv_headers_synced(&mut file)? else {
            if start_height == 0 {
                return Ok(self
                    .network
                    .params()
                    .genesis_block
                    .header
                    .serialize()
                    .to_vec());
            }
            return Ok(Vec::new());
        };

        if start_height > tip_height {
            return Ok(Vec::new());
        }
        let avail = tip_height - start_height + 1;
        let to_read_headers = capped.min(avail) as usize;
        let byte_len = to_read_headers * RAW_HEADER_LEN;
        let mut out = vec![0u8; byte_len];
        file.seek(SeekFrom::Start(
            u64::from(start_height) * (RAW_HEADER_LEN as u64),
        ))?;
        file.read_exact(&mut out)?;
        Ok(out)
    }

    /// Returns the number of full-block decode cache misses (test helper).
    #[cfg(test)]
    pub fn block_decode_misses(&self) -> usize {
        self.blobs.decode_misses()
    }

    /// Returns `(reg_txids, stake_txids)` for block `height` from `block_txids`,
    /// falling back to the cached block blob only on pre-existing un-backfilled heights.
    pub fn get_block_txids(&self, height: u32) -> Result<Option<(Vec<Hash>, Vec<Hash>)>> {
        let blob_ptr = {
            let txn = self.db.begin_read()?;
            let tbl = txn.open_table(BLOCK_TXIDS)?;
            if let Some(raw) = tbl.get(height)?
                && let Some(parsed) = unpack_block_txids(raw.value())
            {
                return Ok(Some(parsed));
            }
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let Some(meta) = blocks_tbl
                .get(height)?
                .map(|v| decode::<BlockMeta>(v.value()))
                .transpose()?
            else {
                return Ok(None);
            };
            meta.blob
        };
        let blk = self.blobs.read_block_arc(blob_ptr)?;
        let reg = blk.transactions.iter().map(MsgTx::tx_hash).collect();
        let stk = blk.stransactions.iter().map(MsgTx::tx_hash).collect();
        Ok(Some((reg, stk)))
    }

    /// Resolves `(height, tree, tx_index)` positions into txids using a single `redb`
    /// read transaction over `block_txids`, falling back to `read_block_arc` only for
    /// legacy heights missing a `block_txids` row.
    pub fn resolve_positioned_txids(
        &self,
        positions: &[(u32, u8, u32)],
    ) -> Result<Vec<Option<Hash>>> {
        if positions.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = vec![None; positions.len()];
        let mut missing_by_height: BTreeMap<u32, Vec<(usize, u8, u32)>> = BTreeMap::new();
        {
            let txn = self.db.begin_read()?;
            let tbl = txn.open_table(BLOCK_TXIDS)?;
            for (idx, &(height, tree, tx_index)) in positions.iter().enumerate() {
                if let Some(raw) = tbl.get(height)?
                    && let Some(txid) = txid_at_position(raw.value(), tree, tx_index)
                {
                    out[idx] = Some(txid);
                } else {
                    missing_by_height
                        .entry(height)
                        .or_default()
                        .push((idx, tree, tx_index));
                }
            }
        }
        for (height, entries) in missing_by_height {
            let Some(blk) = self.read_block_arc(height)? else {
                continue;
            };
            for (orig_idx, tree, tx_index) in entries {
                let slice = if tree == 0 {
                    &blk.transactions
                } else {
                    &blk.stransactions
                };
                if let Some(tx) = slice.get(tx_index as usize) {
                    out[orig_idx] = Some(tx.tx_hash());
                }
            }
        }
        Ok(out)
    }

    /// Reads block header metadata, indexed tip height, next block hash, 11-block
    /// median time past, and 6-byte `final_state` in a single `redb` read transaction.
    pub fn get_block_header_info(&self, height: u32) -> Result<Option<BlockHeaderInfo>> {
        self.read_block_header_info_inner(Some(height), None)
    }

    /// Hash-addressed variant of [`Self::get_block_header_info`].
    pub fn get_block_header_info_by_hash(&self, hash: &Hash) -> Result<Option<BlockHeaderInfo>> {
        self.read_block_header_info_inner(None, Some(hash))
    }

    fn read_block_header_info_inner(
        &self,
        height_opt: Option<u32>,
        hash_opt: Option<&Hash>,
    ) -> Result<Option<BlockHeaderInfo>> {
        let (meta, tip_height, next_hash, median_time, final_state_opt) = {
            let txn = self.db.begin_read()?;
            let height = match (height_opt, hash_opt) {
                (Some(h), _) => h,
                (None, Some(hash)) => {
                    let hash_tbl = txn.open_table(HEIGHT_BY_HASH)?;
                    let Some(h) = hash_tbl.get(hash.as_bytes().as_slice())?.map(|v| v.value())
                    else {
                        return Ok(None);
                    };
                    h
                }
                (None, None) => return Ok(None),
            };
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let Some(meta) = blocks_tbl
                .get(height)?
                .map(|v| decode::<BlockMeta>(v.value()))
                .transpose()?
            else {
                return Ok(None);
            };
            let meta_tbl = txn.open_table(META)?;
            let tip_height = meta_tbl
                .get(META_KEY_SUMMARY)?
                .map(|v| decode::<ChainSummary>(v.value()))
                .transpose()?
                .and_then(|s| s.indexed_height)
                .unwrap_or(height);
            let next_hash = height
                .checked_add(1)
                .and_then(|next_h| blocks_tbl.get(next_h).ok().flatten())
                .and_then(|v| decode::<BlockMeta>(v.value()).ok())
                .map(|m| m.hash);

            let start = height.saturating_sub(10);
            let mut times = Vec::with_capacity(11);
            for item in blocks_tbl.range(start..=height)? {
                let (_, v) = item?;
                let bm: BlockMeta = decode(v.value())?;
                times.push(bm.time);
            }
            let median_time = if times.is_empty() {
                meta.time
            } else {
                times.sort_unstable();
                times[times.len() / 2]
            };

            let fs_tbl = txn.open_table(BLOCK_FINAL_STATE)?;
            let final_state_opt = fs_tbl
                .get(height)?
                .and_then(|v| <[u8; 6]>::try_from(v.value()).ok());
            (meta, tip_height, next_hash, median_time, final_state_opt)
        };

        let final_state = match final_state_opt {
            Some(fs) => fs,
            None => self.blobs.read_block_header(meta.blob)?.final_state,
        };
        Ok(Some(BlockHeaderInfo {
            meta,
            tip_height,
            next_hash,
            median_time,
            final_state,
        }))
    }

    /// Resolves up to `limit` live UTXOs for `addr_key` in a single `redb` read
    /// transaction, reconstructing standard v0 `pk_script`s without reading block blobs.
    pub fn resolve_addr_utxos_fast(
        &self,
        addr_key: &AddrKey,
        limit: usize,
    ) -> Result<(u32, Vec<ResolvedAddrUtxo>)> {
        let txn = self.db.begin_read()?;
        let meta_tbl = txn.open_table(META)?;
        let tip_height = meta_tbl
            .get(META_KEY_SUMMARY)?
            .map(|v| decode::<ChainSummary>(v.value()))
            .transpose()?
            .and_then(|s| s.indexed_height)
            .unwrap_or(0);

        let addr_utxos_tbl = txn.open_table(ADDR_UTXOS)?;
        let utxos_tbl = txn.open_table(UTXOS)?;
        let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;

        let ak_bytes = addr_key.as_bytes().as_slice();
        let min_txid = [0u8; 32];
        let max_txid = [0xffu8; 32];
        let mut block_cache: HashMap<u32, (u32, [u8; 32])> = HashMap::new();
        let mut out = Vec::new();

        for item in addr_utxos_tbl.range(
            (ak_bytes, min_txid.as_slice(), 0u32)..=(ak_bytes, max_txid.as_slice(), u32::MAX),
        )? {
            if out.len() >= limit {
                break;
            }
            let (k, v) = item?;
            let (_, txid_slice, vout) = k.value();
            let Ok(txid_arr) = <[u8; 32]>::try_from(txid_slice) else {
                continue;
            };
            let Some(utxo) = utxos_tbl
                .get((txid_arr.as_slice(), vout))?
                .map(|raw| decode::<UtxoEntry>(raw.value()))
                .transpose()?
            else {
                continue;
            };
            let (block_time, block_hash) = if let Some(&cached) = block_cache.get(&utxo.height) {
                cached
            } else {
                let info = blocks_tbl
                    .get(utxo.height)?
                    .map(|raw| decode::<BlockMeta>(raw.value()))
                    .transpose()?
                    .map_or((0, [0u8; 32]), |m| (m.time, m.hash));
                block_cache.insert(utxo.height, info);
                info
            };
            let pk_script = utxo
                .addr_key
                .and_then(|ak| ak.reconstruct_v0_pk_script(utxo.script_kind));
            out.push(ResolvedAddrUtxo {
                txid: Hash(txid_arr),
                vout,
                value_atoms: v.value(),
                height: utxo.height,
                block_time,
                block_hash,
                tree: utxo.tree,
                pk_script,
            });
        }
        Ok((tip_height, out))
    }

    /// Reads a transaction's index location (`TxLoc`) by txid.
    pub fn get_tx_loc(&self, txid: &Hash) -> Result<Option<TxLoc>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TX_LOC)?;
        table
            .get(txid.as_bytes().as_slice())?
            .map(|v| decode(v.value()))
            .transpose()
    }

    /// Reads index locations (`TxLoc`) for a batch of `txids` in slice order within a
    /// single `redb` read transaction.
    pub fn get_tx_locs(&self, txids: &[Hash]) -> Result<Vec<Option<TxLoc>>> {
        if txids.is_empty() {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TX_LOC)?;
        let mut out = Vec::with_capacity(txids.len());
        for txid in txids {
            let loc = table
                .get(txid.as_bytes().as_slice())?
                .map(|v| decode(v.value()))
                .transpose()?;
            out.push(loc);
        }
        Ok(out)
    }

    /// Checks which `txids` exist as active (non-disapproved) entries in `tx_loc` within a single
    /// `redb` read transaction, returning booleans aligned to `txids`. Disapproved regular
    /// transactions return `false` so live P2P listeners can re-fetch them if returned to mempool.
    pub fn has_txs(&self, txids: &[Hash]) -> Result<Vec<bool>> {
        if txids.is_empty() {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TX_LOC)?;
        let mut out = Vec::with_capacity(txids.len());
        for txid in txids {
            let active = table
                .get(txid.as_bytes().as_slice())?
                .map(|v| decode::<TxLoc>(v.value()))
                .transpose()?
                .is_some_and(|loc| !loc.disapproved);
            out.push(active);
        }
        Ok(out)
    }

    /// Reads a full confirmed [`MsgTx`] and its [`TxLoc`] by txid from a single `redb`
    /// MVCC read snapshot.
    pub fn read_tx(&self, txid: &Hash) -> Result<Option<(TxLoc, MsgTx)>> {
        let (loc, blob_ptr) = {
            let txn = self.db.begin_read()?;
            let tx_tbl = txn.open_table(TX_LOC)?;
            let Some(loc) = tx_tbl
                .get(txid.as_bytes().as_slice())?
                .map(|v| decode::<TxLoc>(v.value()))
                .transpose()?
            else {
                return Ok(None);
            };
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let Some(meta) = blocks_tbl
                .get(loc.height)?
                .map(|v| decode::<BlockMeta>(v.value()))
                .transpose()?
            else {
                return Ok(None);
            };
            (loc, meta.blob)
        };
        let block = self.blobs.read_block_arc(blob_ptr)?;
        let slice = if loc.tree == 0 {
            &block.transactions
        } else {
            &block.stransactions
        };
        let tx = slice
            .get(loc.tx_index as usize)
            .cloned()
            .ok_or_else(|| DbError::Invariant(format!("tx index out of bounds for {txid}")))?;
        Ok(Some((loc, tx)))
    }

    /// Looks up an active UTXO by outpoint `(txid, vout)`.
    pub fn get_utxo(&self, txid: &Hash, vout: u32) -> Result<Option<UtxoEntry>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(UTXOS)?;
        table
            .get((txid.as_bytes().as_slice(), vout))?
            .map(|v| decode(v.value()))
            .transpose()
    }

    /// Batch-reads active UTXOs for `outpoints` inside a single `redb` read transaction.
    pub fn get_utxos(&self, outpoints: &[(Hash, u32)]) -> Result<Vec<Option<UtxoEntry>>> {
        if outpoints.is_empty() {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(UTXOS)?;
        let mut out = Vec::with_capacity(outpoints.len());
        for &(ref txid, vout) in outpoints {
            let entry = table
                .get((txid.as_bytes().as_slice(), vout))?
                .map(|v| decode(v.value()))
                .transpose()?;
            out.push(entry);
        }
        Ok(out)
    }

    /// Checks whether every `(txid, vout)` outpoint in `outpoints` is still present in `utxos`
    /// within a single `redb` read transaction.
    pub fn all_utxos_present(&self, outpoints: &[(Hash, u32)]) -> Result<bool> {
        if outpoints.is_empty() {
            return Ok(true);
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(UTXOS)?;
        for &(ref txid, vout) in outpoints {
            if table.get((txid.as_bytes().as_slice(), vout))?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Returns `(spending_txid, vin_index)` if `(txid, vout)` has been spent.
    pub fn get_spent_by(&self, txid: &Hash, vout: u32) -> Result<Option<(Hash, u32)>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SPENT_BY)?;
        Ok(table
            .get((txid.as_bytes().as_slice(), vout))?
            .and_then(|v| {
                let (raw_txid, vin) = v.value();
                <[u8; 32]>::try_from(raw_txid)
                    .ok()
                    .map(|arr| (Hash(arr), vin))
            }))
    }

    /// Returns spending `(spending_txid, vin_index)` entries for output indices `0..vout_count`
    /// of `txid` using a single `redb` read transaction and contiguous B-tree range scan.
    pub fn get_spent_by_outputs(
        &self,
        txid: &Hash,
        vout_count: u32,
    ) -> Result<Vec<Option<(Hash, u32)>>> {
        if vout_count == 0 {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SPENT_BY)?;
        let txid_bytes = txid.as_bytes().as_slice();
        let mut out = vec![None; vout_count as usize];
        for item in table.range((txid_bytes, 0)..(txid_bytes, vout_count))? {
            let (k, v) = item?;
            let (_, vout) = k.value();
            let (raw_txid, vin) = v.value();
            if let Ok(arr) = <[u8; 32]>::try_from(raw_txid)
                && let Some(slot) = out.get_mut(vout as usize)
            {
                *slot = Some((Hash(arr), vin));
            }
        }
        Ok(out)
    }

    /// Returns O(1) balance/activity totals for `addr_key`.
    pub fn get_addr_summary(&self, addr_key: &AddrKey) -> Result<Option<AddrTotals>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(ADDR_SUMMARY)?;
        table
            .get(addr_key.as_bytes().as_slice())?
            .map(|v| decode(v.value()))
            .transpose()
    }

    /// Returns reverse-chronological `(height, tree, tx_index, net_delta_atoms)` rows for `addr_key`,
    /// paginated strictly before cursor `before = Some((height, tree, tx_index))`.
    pub fn list_addr_txs(
        &self,
        addr_key: &AddrKey,
        before: Option<(u32, u8, u32)>,
        limit: usize,
    ) -> Result<Vec<(u32, u8, u32, i64)>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(ADDR_TXS)?;
        let ak = addr_key.as_bytes().as_slice();
        let lower = (ak, 0u32, 0u8, 0u32);
        let upper = match before {
            Some((h, t, i)) => {
                if i > 0 {
                    (ak, h, t, i - 1)
                } else if t > 0 {
                    (ak, h, t - 1, u32::MAX)
                } else if h > 0 {
                    (ak, h - 1, u8::MAX, u32::MAX)
                } else {
                    return Ok(Vec::new());
                }
            }
            None => (ak, u32::MAX, u8::MAX, u32::MAX),
        };

        let mut out = Vec::with_capacity(limit.min(256));
        for item in table.range(lower..=upper)?.rev() {
            let (k, v) = item?;
            let (_, h, tree, idx) = k.value();
            out.push((h, tree, idx, v.value()));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Returns active unspent outputs `(txid, vout, value_atoms)` for `addr_key` (up to `limit`).
    pub fn list_addr_utxos(
        &self,
        addr_key: &AddrKey,
        limit: usize,
    ) -> Result<Vec<(Hash, u32, u64)>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(ADDR_UTXOS)?;
        let ak = addr_key.as_bytes().as_slice();
        let lo_hash = [0u8; 32];
        let hi_hash = [0xffu8; 32];
        let lower = (ak, lo_hash.as_slice(), 0u32);
        let upper = (ak, hi_hash.as_slice(), u32::MAX);

        let mut out = Vec::with_capacity(limit.min(256));
        for item in table.range(lower..=upper)? {
            let (k, v) = item?;
            let (_, raw_txid, vout) = k.value();
            if let Ok(arr) = <[u8; 32]>::try_from(raw_txid) {
                out.push((Hash(arr), vout, v.value()));
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Lists recent decentralized treasury events (`TAdd` / `TSpend`) in reverse chronological order.
    pub fn list_treasury_events(&self, limit: usize) -> Result<Vec<TreasuryEvent>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TREASURY_EVENTS)?;
        let mut out = Vec::with_capacity(limit.min(256));
        for item in table.iter()?.rev() {
            let (_, v) = item?;
            out.push(decode(v.value())?);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Returns all on-chain consensus deployment agendas from `chaincfg` enriched with
    /// indexed `SSGen` vote counts from `vote_tallies` and known activation heights.
    #[allow(clippy::cast_precision_loss)]
    pub fn agenda_summaries(&self) -> Result<Vec<AgendaSummary>> {
        let txn = self.db.begin_read()?;
        let tally_tbl = txn.open_table(VOTE_TALLIES)?;
        let meta_tbl = txn.open_table(META)?;
        let summary: ChainSummary = meta_tbl
            .get(META_KEY_SUMMARY)?
            .map(|v| decode(v.value()))
            .transpose()?
            .unwrap_or_default();

        let mut tallies_by_ver: HashMap<u32, Vec<(u16, u64)>> = HashMap::new();
        for item in tally_tbl.iter()? {
            let (k, v) = item?;
            let (ver, bits) = k.value();
            tallies_by_ver
                .entry(ver)
                .or_default()
                .push((bits, v.value()));
        }

        let tip_time = if let Some(indexed_h) = summary.indexed_height {
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            blocks_tbl
                .get(indexed_h)?
                .map(|v| decode::<BlockMeta>(v.value()))
                .transpose()?
                .map_or(0u64, |m| u64::from(m.time))
        } else {
            0
        };

        let params = self.network.params();
        let mut out = Vec::new();

        for &(stake_version, ref deployments) in params.deployments.iter().rev() {
            let ver_votes = tallies_by_ver.get(&stake_version);
            for dep in deployments {
                let mut counts = vec![0u64; dep.vote.choices.len()];
                let mut total_votes = 0u64;
                if let Some(entries) = ver_votes {
                    for &(bits, cnt) in entries {
                        if let Some(idx) = dep.vote.vote_index(bits) {
                            counts[idx] = counts[idx].saturating_add(cnt);
                            total_votes = total_votes.saturating_add(cnt);
                        }
                    }
                }

                let choices = dep
                    .vote
                    .choices
                    .iter()
                    .enumerate()
                    .map(|(idx, c)| {
                        let votes = counts[idx];
                        let percent = if total_votes > 0 {
                            (votes as f64 / total_votes as f64) * 100.0
                        } else {
                            0.0
                        };
                        AgendaChoiceTally {
                            id: c.id.to_string(),
                            description: c.description.to_string(),
                            bits: c.bits,
                            is_abstain: c.is_abstain,
                            is_no: c.is_no,
                            votes,
                            percent,
                        }
                    })
                    .collect();

                let activation_height = self.network.historical_agenda_activation(dep.vote.id);
                let status = if let Some(act_h) = activation_height {
                    if summary.indexed_height.is_some_and(|h| h >= act_h) {
                        "Active".to_string()
                    } else if total_votes > 0 {
                        "Voting".to_string()
                    } else {
                        "Defined".to_string()
                    }
                } else if !dep.forced_choice_id.is_empty() {
                    "Active".to_string()
                } else if tip_time > 0 && tip_time >= dep.expire_time {
                    "Finished".to_string()
                } else if tip_time >= dep.start_time && dep.start_time > 0 {
                    "Voting".to_string()
                } else {
                    "Defined".to_string()
                };

                out.push(AgendaSummary {
                    stake_version,
                    id: dep.vote.id.to_string(),
                    description: dep.vote.description.to_string(),
                    mask: dep.vote.mask,
                    start_time: dep.start_time,
                    expire_time: dep.expire_time,
                    status,
                    activation_height,
                    total_votes,
                    choices,
                });
            }
        }
        Ok(out)
    }

    /// Returns all daily chart points `(utc_day, DailyStats)` sorted ascending by day,
    /// reusing a tip-keyed in-memory snapshot across reads while the indexed tip is unchanged.
    pub fn list_daily_stats_arc(&self) -> Result<Arc<Vec<(u32, DailyStats)>>> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        let summary: ChainSummary = meta
            .get(META_KEY_SUMMARY)?
            .map(|v| decode(v.value()))
            .transpose()?
            .unwrap_or_default();
        let cache_key = (summary.indexed_height, summary.indexed_hash);
        if let Ok(guard) = self.daily_stats_cache.lock()
            && let Some((cached_key, cached)) = guard.as_ref()
            && *cached_key == cache_key
        {
            return Ok(Arc::clone(cached));
        }

        let table = txn.open_table(CHART_DAILY)?;
        let mut out = Vec::new();
        for item in table.iter()? {
            let (k, v) = item?;
            out.push((k.value(), decode(v.value())?));
        }
        let arc = Arc::new(out);
        if let Ok(mut guard) = self.daily_stats_cache.lock() {
            *guard = Some((cache_key, Arc::clone(&arc)));
        }
        Ok(arc)
    }

    /// Returns all daily chart points `(utc_day, DailyStats)` sorted ascending by day.
    pub fn list_daily_stats(&self) -> Result<Vec<(u32, DailyStats)>> {
        Ok((*self.list_daily_stats_arc()?).clone())
    }

    // ── StakeShuffle / CoinShuffle++ mixing queries & backfill ───────────────

    /// Returns the current [`MixingSummary`] (or default zeros if mixing has not been indexed yet).
    pub fn mixing_summary(&self) -> Result<MixingSummary> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        match meta.get(META_KEY_MIXING_SUMMARY)? {
            Some(v) => decode(v.value()),
            None => Ok(MixingSummary::default()),
        }
    }

    /// Returns the highest block height indexed into the StakeShuffle mixing tables, if any.
    pub fn mixing_backfilled_height(&self) -> Result<Option<u32>> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        meta.get(META_KEY_MIXING_BACKFILLED)?
            .map(|v| decode(v.value()))
            .transpose()
    }

    /// Lists recent StakeShuffle mixing events (`CoinShuffle++` and `MixedSplit`) in reverse
    /// chronological order.
    pub fn list_mix_events(&self, limit: usize) -> Result<Vec<MixEvent>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(MIX_EVENTS)?;
        let mut out = Vec::with_capacity(limit.min(256));
        for item in table.iter()?.rev() {
            let (_, v) = item?;
            out.push(decode(v.value())?);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Returns all daily mixing statistics `(utc_day, DailyMixStats)` sorted ascending by day,
    /// reusing a tip- and mixing-state-keyed in-memory snapshot across reads.
    pub fn list_daily_mix_stats_arc(&self) -> Result<Arc<Vec<(u32, DailyMixStats)>>> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        let summary: ChainSummary = meta
            .get(META_KEY_SUMMARY)?
            .map(|v| decode(v.value()))
            .transpose()?
            .unwrap_or_default();
        let mix_backfilled: Option<u32> = meta
            .get(META_KEY_MIXING_BACKFILLED)?
            .map(|v| decode(v.value()))
            .transpose()?;
        let mix: MixingSummary = meta
            .get(META_KEY_MIXING_SUMMARY)?
            .map(|v| decode(v.value()))
            .transpose()?
            .unwrap_or_default();
        let cache_key = (
            summary.indexed_height,
            summary.indexed_hash,
            mix_backfilled,
            mix.total_mix_txs,
            mix.total_mixed_split_txs,
        );
        if let Ok(guard) = self.daily_mix_cache.lock()
            && let Some((cached_key, cached)) = guard.as_ref()
            && *cached_key == cache_key
        {
            return Ok(Arc::clone(cached));
        }

        let table = txn.open_table(MIX_DAILY)?;
        let mut out = Vec::new();
        for item in table.iter()? {
            let (k, v) = item?;
            out.push((k.value(), decode(v.value())?));
        }
        let arc = Arc::new(out);
        if let Ok(mut guard) = self.daily_mix_cache.lock() {
            *guard = Some((cache_key, Arc::clone(&arc)));
        }
        Ok(arc)
    }

    /// Returns all daily mixing statistics `(utc_day, DailyMixStats)` sorted ascending by day.
    pub fn list_daily_mix_stats(&self) -> Result<Vec<(u32, DailyMixStats)>> {
        Ok((*self.list_daily_mix_stats_arc()?).clone())
    }

    /// Returns the most recent UTC day's mixing statistics `(utc_day, DailyMixStats)`, if any.
    pub fn latest_daily_mix_stats(&self) -> Result<Option<(u32, DailyMixStats)>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(MIX_DAILY)?;
        table
            .last()?
            .map(|(k, v)| Ok((k.value(), decode(v.value())?)))
            .transpose()
    }

    /// Returns `true` if `(txid, vout)` is currently tracked as an active unspent mixed UTXO.
    pub fn is_mixed_utxo(&self, txid: &Hash, vout: u32) -> Result<bool> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(MIXED_UTXOS)?;
        Ok(table.get((txid.as_bytes().as_slice(), vout))?.is_some())
    }

    /// Returns active unspent mixed-UTXO flags for output indices `0..vout_count` of `txid`
    /// using a single `redb` read transaction and contiguous B-tree range scan.
    pub fn get_mixed_outputs(&self, txid: &Hash, vout_count: u32) -> Result<Vec<bool>> {
        if vout_count == 0 {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(MIXED_UTXOS)?;
        let txid_bytes = txid.as_bytes().as_slice();
        let mut out = vec![false; vout_count as usize];
        for item in table.range((txid_bytes, 0)..(txid_bytes, vout_count))? {
            let (k, _) = item?;
            let (_, vout) = k.value();
            if let Some(slot) = out.get_mut(vout as usize) {
                *slot = true;
            }
        }
        Ok(out)
    }

    // ── Atomic swap queries ──────────────────────────────────────────────────

    /// Returns the current [`SwapSummary`] (or default zeros if no swaps have been indexed).
    pub fn swap_summary(&self) -> Result<SwapSummary> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        match meta.get(META_KEY_SWAP_SUMMARY)? {
            Some(v) => decode(v.value()),
            None => Ok(SwapSummary::default()),
        }
    }

    /// Lists atomic swap events in reverse chronological order (`height DESC, event_idx DESC`).
    ///
    /// When `from_height` is `Some(max_h)`, restricts results to blocks `height <= max_h`
    /// so callers can page through older swaps without scanning newer heights.
    pub fn list_swap_events(
        &self,
        from_height: Option<u32>,
        limit: usize,
    ) -> Result<Vec<SwapEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SWAP_EVENTS)?;
        let mut out = Vec::with_capacity(limit.min(256));
        if let Some(max_h) = from_height {
            for item in table.range(..=(max_h, u32::MAX))?.rev() {
                let (_, v) = item?;
                out.push(decode(v.value())?);
                if out.len() >= limit {
                    break;
                }
            }
        } else {
            for item in table.iter()?.rev() {
                let (_, v) = item?;
                out.push(decode(v.value())?);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Returns all daily atomic swap statistics `(utc_day, DailySwapStats)` sorted ascending
    /// by UTC day, reusing a tip- and swap-count-keyed in-memory snapshot across reads.
    pub fn list_daily_swap_stats_arc(&self) -> Result<Arc<Vec<(u32, DailySwapStats)>>> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        let summary: ChainSummary = meta
            .get(META_KEY_SUMMARY)?
            .map(|v| decode(v.value()))
            .transpose()?
            .unwrap_or_default();
        let swaps: SwapSummary = meta
            .get(META_KEY_SWAP_SUMMARY)?
            .map(|v| decode(v.value()))
            .transpose()?
            .unwrap_or_default();
        let cache_key = (
            summary.indexed_height,
            summary.indexed_hash,
            swaps.total_redeem_count,
            swaps.total_refund_count,
        );
        if let Ok(guard) = self.daily_swap_cache.lock()
            && let Some((cached_key, cached)) = guard.as_ref()
            && *cached_key == cache_key
        {
            return Ok(Arc::clone(cached));
        }

        let table = txn.open_table(SWAP_DAILY)?;
        let mut out = Vec::new();
        for item in table.iter()? {
            let (k, v) = item?;
            out.push((k.value(), decode(v.value())?));
        }
        let arc = Arc::new(out);
        if let Ok(mut guard) = self.daily_swap_cache.lock() {
            *guard = Some((cache_key, Arc::clone(&arc)));
        }
        Ok(arc)
    }

    /// Returns all daily atomic swap statistics `(utc_day, DailySwapStats)` sorted ascending
    /// by UTC day.
    pub fn list_daily_swap_stats(&self) -> Result<Vec<(u32, DailySwapStats)>> {
        Ok((*self.list_daily_swap_stats_arc()?).clone())
    }

    /// Returns the most recent UTC day's atomic swap statistics `(utc_day, DailySwapStats)`.
    pub fn latest_daily_swap_stats(&self) -> Result<Option<(u32, DailySwapStats)>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SWAP_DAILY)?;
        table
            .last()?
            .map(|(k, v)| Ok((k.value(), decode(v.value())?)))
            .transpose()
    }

    /// On-demand atomic swap inspection for a single transaction without requiring any extra
    /// per-transaction database index.
    ///
    /// - Inspects `tx.tx_in` signature scripts for atomic swap redemptions and refunds
    ///   (supported for both confirmed and unconfirmed regular transactions).
    /// - For confirmed, non-disapproved regular transactions, inspects spent P2SH outputs via
    ///   `spent_outputs` to identify funded atomic swap contracts whose spend revealed the
    ///   contract redeem script.
    pub fn inspect_tx_swaps(
        &self,
        txid: &Hash,
        tx: &MsgTx,
        loc: Option<&TxLoc>,
        block_time: Option<u32>,
        spent_outputs: &[Option<(Hash, u32)>],
    ) -> Result<Vec<TxSwapAnnotation>> {
        if loc.is_some_and(|l| l.tree != 0 || l.disapproved) {
            return Ok(Vec::new());
        }

        let mut annotations = Vec::new();
        let mut tx_cache: HashMap<Hash, Option<(TxLoc, MsgTx)>> = HashMap::new();
        let mut time_cache: HashMap<u32, u32> = HashMap::new();

        // 1. Check spending inputs for atomic swap redemptions / refunds.
        for (vin_usize, inp) in tx.tx_in.iter().enumerate() {
            let prev_txid = inp.previous_out_point.hash;
            let prev_vout = inp.previous_out_point.index;
            if prev_txid == Hash::ZERO && prev_vout == u32::MAX {
                continue;
            }
            if inp.signature_script.len() < MIN_SWAP_SIG_SCRIPT_LEN {
                continue;
            }
            let Some(parsed) = extract_swap_from_sig_script(&inp.signature_script) else {
                continue;
            };

            if let std::collections::hash_map::Entry::Vacant(e) = tx_cache.entry(prev_txid) {
                e.insert(self.read_tx(&prev_txid)?);
            }
            let (amount_atoms, funding_height, funding_time) = if let Some((prev_loc, prev_tx)) =
                tx_cache.get(&prev_txid).and_then(|o| o.as_ref())
            {
                let Some(prev_out) = prev_tx.tx_out.get(prev_vout as usize) else {
                    continue;
                };
                if AddrKey::from_script(prev_out.version, &prev_out.pk_script, self.network).0
                    != ScriptKind::P2sh
                {
                    continue;
                }
                let f_time = if let Some(&t) = time_cache.get(&prev_loc.height) {
                    Some(t)
                } else if let Some(meta) = self.get_block_meta(prev_loc.height)? {
                    time_cache.insert(prev_loc.height, meta.time);
                    Some(meta.time)
                } else {
                    None
                };
                (
                    u64::try_from(prev_out.value).unwrap_or(0),
                    Some(prev_loc.height),
                    f_time,
                )
            } else {
                (u64::try_from(inp.value_in).unwrap_or(0), None, None)
            };

            let direction =
                funding_time.and_then(|ft| infer_dex_swap_direction(parsed.lock_time, ft));
            let role = match parsed.status {
                SwapStatus::Redeemed => TxSwapRole::Redeem,
                SwapStatus::Refunded => TxSwapRole::Refund,
            };
            annotations.push(TxSwapAnnotation {
                role,
                status: parsed.status,
                vin: Some(vin_usize as u32),
                vout: None,
                contract_txid: *prev_txid.as_bytes(),
                contract_vout: prev_vout,
                spend_txid: *txid.as_bytes(),
                spend_vin: vin_usize as u32,
                funding_height,
                funding_time,
                spend_height: loc.map(|l| l.height),
                amount_atoms,
                direction,
                lock_time: parsed.lock_time,
                secret_hash: parsed.secret_hash,
                secret: parsed.secret,
                recipient_address: AddrKey::from_p2pkh_ecdsa(parsed.recipient_hash160)
                    .to_address_string(self.network),
                refund_address: AddrKey::from_p2pkh_ecdsa(parsed.refund_hash160)
                    .to_address_string(self.network),
            });
        }

        // 2. Check spent P2SH outputs for funded atomic swap contracts (confirmed regular txs).
        if let Some(loc) = loc {
            for (vout_usize, out) in tx.tx_out.iter().enumerate() {
                let Some(Some((spend_txid, spend_vin))) = spent_outputs.get(vout_usize) else {
                    continue;
                };
                if AddrKey::from_script(out.version, &out.pk_script, self.network).0
                    != ScriptKind::P2sh
                {
                    continue;
                }
                if let std::collections::hash_map::Entry::Vacant(e) = tx_cache.entry(*spend_txid) {
                    e.insert(self.read_tx(spend_txid)?);
                }
                let Some((spend_loc, spend_tx)) = tx_cache.get(spend_txid).and_then(|o| o.as_ref())
                else {
                    continue;
                };
                if spend_loc.tree != 0 || spend_loc.disapproved {
                    continue;
                }
                let Some(spend_inp) = spend_tx.tx_in.get(*spend_vin as usize) else {
                    continue;
                };
                let Some(parsed) = extract_swap_from_sig_script(&spend_inp.signature_script) else {
                    continue;
                };
                let direction =
                    block_time.and_then(|ft| infer_dex_swap_direction(parsed.lock_time, ft));
                annotations.push(TxSwapAnnotation {
                    role: TxSwapRole::Contract,
                    status: parsed.status,
                    vin: None,
                    vout: Some(vout_usize as u32),
                    contract_txid: *txid.as_bytes(),
                    contract_vout: vout_usize as u32,
                    spend_txid: *spend_txid.as_bytes(),
                    spend_vin: *spend_vin,
                    funding_height: Some(loc.height),
                    funding_time: block_time,
                    spend_height: Some(spend_loc.height),
                    amount_atoms: u64::try_from(out.value).unwrap_or(0),
                    direction,
                    lock_time: parsed.lock_time,
                    secret_hash: parsed.secret_hash,
                    secret: parsed.secret,
                    recipient_address: AddrKey::from_p2pkh_ecdsa(parsed.recipient_hash160)
                        .to_address_string(self.network),
                    refund_address: AddrKey::from_p2pkh_ecdsa(parsed.refund_hash160)
                        .to_address_string(self.network),
                });
            }
        }

        Ok(annotations)
    }

    /// Populates the additive StakeShuffle mixing tables (`mixed_utxos`, `mix_events`,
    /// `mix_daily`, `mix_undo`, and `meta["mixing_summary"]`) for an already-synced database
    /// without requiring a re-sync. Returns the number of blocks scanned (`0` when already
    /// up to date or empty).
    pub fn backfill_mixing(&self) -> Result<u32> {
        const CHUNK: u32 = 10_000;
        type MixedOutPointRow = (([u8; 32], u32), (u64, u32, u8));

        let tip_h = {
            let txn = self.db.begin_read()?;
            let meta = txn.open_table(META)?;
            let summary: ChainSummary = meta
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();
            let Some(tip_h) = summary.indexed_height else {
                return Ok(0);
            };
            let backfilled: Option<u32> = meta
                .get(META_KEY_MIXING_BACKFILLED)?
                .map(|v| decode(v.value()))
                .transpose()?;
            if backfilled == Some(tip_h) {
                return Ok(0);
            }
            tip_h
        };

        let started = std::time::Instant::now();
        tracing::info!("backfilling StakeShuffle mixing index across blocks 0..={tip_h}...");

        let mut active_mixed: HashMap<([u8; 32], u32), (u64, u32, u8)> = HashMap::new();
        let mut mixing_summary = MixingSummary::default();
        let mut mix_events: Vec<((u32, u32), MixEvent)> = Vec::new();
        let mut mix_daily: BTreeMap<u32, DailyMixStats> = BTreeMap::new();
        let mut recent_undos: Vec<(u32, BlockMixUndo)> =
            Vec::with_capacity(MAX_UNDO_DEPTH as usize + 1);
        let mut running_issued_atoms = 0u64;
        let mut prev_pow_subsidy_atoms = 0u64;

        let mut chunk_start = 0u32;
        while chunk_start <= tip_h {
            let chunk_end = chunk_start.saturating_add(CHUNK - 1).min(tip_h);
            let txn = self.db.begin_read()?;
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let tx_loc_tbl = txn.open_table(TX_LOC)?;

            for item in blocks_tbl.range(chunk_start..=chunk_end)? {
                let (h_guard, meta_guard) = item?;
                let height = h_guard.value();
                let meta: BlockMeta = decode(meta_guard.value())?;

                let approved_parent_pow = if height > 1 && meta.approves_parent {
                    prev_pow_subsidy_atoms
                } else {
                    0
                };
                let block_issued = approved_parent_pow
                    .saturating_add(meta.pos_subsidy_atoms)
                    .saturating_add(meta.treasury_subsidy_atoms);
                running_issued_atoms = running_issued_atoms.saturating_add(block_issued);
                prev_pow_subsidy_atoms = meta.pow_subsidy_atoms;

                let keep_undo = height.saturating_add(MAX_UNDO_DEPTH) > tip_h;
                let mut stake_mix_undo = MixTreeUndo::default();
                let mut reg_mix_undo = MixTreeUndo::default();
                let mut block_mix_events: Vec<(u32, MixTxKind, u64, u32)> = Vec::new();

                let needs_regular = !meta.regular_disapproved && meta.regular_tx_count > 1;
                let needs_stake = !active_mixed.is_empty() && meta.stake_tx_count > 0;

                if height > 0 && (needs_regular || needs_stake) {
                    let block = self.blobs.read_block(meta.blob)?;
                    let treasury_active = self.network.is_treasury_active(height);

                    // 1. Stake tree (connected first in Decred consensus order).
                    if needs_stake {
                        for (stx_idx_usize, tx) in block.stransactions.iter().enumerate() {
                            let tx_kind = classify_tx(tx, 1, stx_idx_usize as u32, treasury_active);
                            if matches!(tx_kind, TxKind::TreasuryBase | TxKind::TreasurySpend) {
                                continue;
                            }
                            let mut non_null_inputs = 0u32;
                            let mut mixed_inputs = 0u32;
                            for (vin_usize, inp) in tx.tx_in.iter().enumerate() {
                                if tx_kind == TxKind::Vote && vin_usize == 0 {
                                    continue;
                                }
                                non_null_inputs = non_null_inputs.saturating_add(1);
                                let prev_txid = *inp.previous_out_point.hash.as_bytes();
                                let prev_vout = inp.previous_out_point.index;
                                if let Some((mval, morig_h, mflags)) =
                                    active_mixed.remove(&(prev_txid, prev_vout))
                                {
                                    mixed_inputs = mixed_inputs.saturating_add(1);
                                    apply_mix_utxo_remove(&mut mixing_summary, mval, mflags);
                                    if keep_undo {
                                        stake_mix_undo
                                            .spent_mixed
                                            .push((prev_txid, prev_vout, mval, morig_h, mflags));
                                    }
                                }
                            }
                            if matches!(tx_kind, TxKind::Ticket | TxKind::Vote | TxKind::Revocation)
                                && non_null_inputs > 0
                                && mixed_inputs == non_null_inputs
                            {
                                let txid_bytes = *tx.tx_hash().as_bytes();
                                for (vout_usize, out) in tx.tx_out.iter().enumerate() {
                                    if dcroxide_txscript::is_unspendable(out.value, &out.pk_script)
                                    {
                                        continue;
                                    }
                                    let Ok(val_atoms) = u64::try_from(out.value) else {
                                        continue;
                                    };
                                    let is_ticket = tx_kind == TxKind::Ticket
                                        && AddrKey::from_script(
                                            out.version,
                                            &out.pk_script,
                                            self.network,
                                        )
                                        .0 == ScriptKind::TicketSubmission;
                                    let flags = MIX_UTXO_FLAG_STAKE_TREE
                                        | if is_ticket { MIX_UTXO_FLAG_TICKET } else { 0 };
                                    let vout = vout_usize as u32;
                                    active_mixed
                                        .insert((txid_bytes, vout), (val_atoms, height, flags));
                                    apply_mix_utxo_add(&mut mixing_summary, val_atoms, flags);
                                    if keep_undo {
                                        stake_mix_undo
                                            .created_mixed
                                            .push((txid_bytes, vout, val_atoms, flags));
                                    }
                                }
                            }
                        }
                    }

                    // 2. Regular tree (connected second, skipped if disapproved).
                    if needs_regular {
                        for (tx_idx_usize, tx) in block.transactions.iter().enumerate().skip(1) {
                            let tx_index = tx_idx_usize as u32;
                            if !active_mixed.is_empty() {
                                for inp in &tx.tx_in {
                                    let prev_txid = *inp.previous_out_point.hash.as_bytes();
                                    let prev_vout = inp.previous_out_point.index;
                                    if let Some((mval, morig_h, mflags)) =
                                        active_mixed.remove(&(prev_txid, prev_vout))
                                    {
                                        apply_mix_utxo_remove(&mut mixing_summary, mval, mflags);
                                        if keep_undo {
                                            reg_mix_undo.spent_mixed.push((
                                                prev_txid, prev_vout, mval, morig_h, mflags,
                                            ));
                                        }
                                    }
                                }
                            }
                            if let Some(info) = classify_mix_tx(tx, block.header.sbits) {
                                let txid_bytes = *tx.tx_hash().as_bytes();
                                let mut total_out_atoms = 0u64;
                                for (vout_usize, out) in tx.tx_out.iter().enumerate() {
                                    let Ok(val_atoms) = u64::try_from(out.value) else {
                                        continue;
                                    };
                                    total_out_atoms = total_out_atoms.saturating_add(val_atoms);
                                    if val_atoms == info.denom_atoms
                                        && !dcroxide_txscript::is_unspendable(
                                            out.value,
                                            &out.pk_script,
                                        )
                                    {
                                        let vout = vout_usize as u32;
                                        active_mixed
                                            .insert((txid_bytes, vout), (val_atoms, height, 0u8));
                                        apply_mix_utxo_add(&mut mixing_summary, val_atoms, 0u8);
                                        if keep_undo {
                                            reg_mix_undo
                                                .created_mixed
                                                .push((txid_bytes, vout, val_atoms, 0u8));
                                        }
                                    }
                                }
                                let fee_atoms = tx_loc_tbl
                                    .get(txid_bytes.as_slice())?
                                    .map(|v| decode::<TxLoc>(v.value()))
                                    .transpose()?
                                    .map_or(0, |l| l.fee_atoms);
                                let ev = MixEvent {
                                    height,
                                    tx_index,
                                    txid: txid_bytes,
                                    time: block.header.timestamp,
                                    kind: info.kind,
                                    denom_atoms: info.denom_atoms,
                                    mix_count: info.mix_count,
                                    vin_count: tx.tx_in.len() as u32,
                                    vout_count: tx.tx_out.len() as u32,
                                    total_out_atoms,
                                    fee_atoms,
                                };
                                mix_events.push(((height, tx_index), ev));
                                apply_mix_event_add(
                                    &mut mixing_summary,
                                    height,
                                    info.kind,
                                    info.denom_atoms,
                                    info.mix_count,
                                );
                                block_mix_events.push((
                                    tx_index,
                                    info.kind,
                                    info.denom_atoms,
                                    info.mix_count,
                                ));
                            }
                        }
                    }
                }

                let day = meta.time / 86_400;
                let has_mixing = mixing_summary.total_all_mix_txs() > 0;
                if has_mixing {
                    let daily = mix_daily.entry(day).or_default();
                    daily.block_count = daily.block_count.saturating_add(1);
                    for &(_, kind, denom, cnt) in &block_mix_events {
                        apply_daily_mix_event_add(daily, kind, denom, cnt);
                    }
                    daily.end_anonymity_set_atoms = mixing_summary.anonymity_set_atoms;
                    daily.end_mixed_ticket_atoms = mixing_summary.mixed_ticket_atoms;
                    daily.end_total_issued_atoms = running_issued_atoms;
                }
                if keep_undo {
                    reg_mix_undo.mix_events = block_mix_events;
                    recent_undos.push((
                        height,
                        BlockMixUndo {
                            day,
                            had_daily_entry: has_mixing,
                            regular_undo: reg_mix_undo,
                            stake_undo: stake_mix_undo,
                        },
                    ));
                }
            }

            if chunk_end < tip_h && (chunk_end + 1).is_multiple_of(100_000) {
                tracing::info!(
                    "StakeShuffle mixing backfill progress: {}/{tip_h} blocks ({} mixes, {} splits, {} mixed UTXOs)",
                    chunk_end + 1,
                    mixing_summary.total_mix_txs,
                    mixing_summary.total_mixed_split_txs,
                    mixing_summary.mixed_utxo_count,
                );
            }
            if chunk_end == tip_h {
                break;
            }
            chunk_start = chunk_end.saturating_add(1);
        }

        let mut sorted_mixed: Vec<MixedOutPointRow> = active_mixed.into_iter().collect();
        sorted_mixed.sort_unstable_by_key(|&(k, _)| k);

        let txn = self.db.begin_write()?;
        {
            let mut meta_tbl = txn.open_table(META)?;
            let mut mixed_utxos_tbl = txn.open_table(MIXED_UTXOS)?;
            let mut mix_events_tbl = txn.open_table(MIX_EVENTS)?;
            let mut mix_daily_tbl = txn.open_table(MIX_DAILY)?;
            let mut mix_undo_tbl = txn.open_table(MIX_UNDO)?;

            while mixed_utxos_tbl.pop_first()?.is_some() {}
            while mix_events_tbl.pop_first()?.is_some() {}
            while mix_daily_tbl.pop_first()?.is_some() {}
            while mix_undo_tbl.pop_first()?.is_some() {}

            let mut scratch = Vec::with_capacity(256);
            for ((txid, vout), val) in sorted_mixed {
                mixed_utxos_tbl.insert((txid.as_slice(), vout), val)?;
            }
            for (key, ev) in mix_events {
                mix_events_tbl.insert(key, encode_into(&ev, &mut scratch)?)?;
            }
            for (day, stats) in mix_daily {
                mix_daily_tbl.insert(day, encode_into(&stats, &mut scratch)?)?;
            }
            for (h, undo) in recent_undos {
                mix_undo_tbl.insert(h, encode_into(&undo, &mut scratch)?)?;
            }
            meta_tbl.insert(
                META_KEY_MIXING_SUMMARY,
                encode_into(&mixing_summary, &mut scratch)?,
            )?;
            meta_tbl.insert(META_KEY_MIXING_BACKFILLED, encode(&tip_h)?.as_slice())?;
        }
        self.sync_blobs_if_dirty()?;
        txn.commit()?;
        self.bump_write_gen();

        tracing::info!(
            "StakeShuffle mixing backfill complete in {:.1}s across {} blocks: {} mixes, {} splits, {} mixed UTXOs ({} DCR anonymity set)",
            started.elapsed().as_secs_f64(),
            tip_h.saturating_add(1),
            mixing_summary.total_mix_txs,
            mixing_summary.total_mixed_split_txs,
            mixing_summary.mixed_utxo_count,
            mixing_summary.anonymity_set_atoms / 100_000_000,
        );
        Ok(tip_h.saturating_add(1))
    }

    #[cfg(test)]
    pub(crate) fn debug_set_schema_version(&self, ver: u32) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut meta_tbl = txn.open_table(META)?;
            meta_tbl.insert(META_KEY_SCHEMA, encode(&ver)?.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn debug_dump_all_tables(&self) -> Result<TableDumpMap> {
        let txn = self.db.begin_read()?;
        let mut out = TableDumpMap::new();

        {
            let tbl = txn.open_table(META)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().as_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("meta", rows);
        }
        {
            let tbl = txn.open_table(HEADERS_BY_HEIGHT)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("headers_by_height", rows);
        }
        {
            let tbl = txn.open_table(HEADER_HEIGHT_BY_HASH)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_vec(), v.value().to_be_bytes().to_vec()));
            }
            out.insert("header_height_by_hash", rows);
        }
        {
            let tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("blocks_by_height", rows);
        }
        {
            let tbl = txn.open_table(HEIGHT_BY_HASH)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_vec(), v.value().to_be_bytes().to_vec()));
            }
            out.insert("height_by_hash", rows);
        }
        {
            let tbl = txn.open_table(TX_LOC)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_vec(), v.value().to_vec()));
            }
            out.insert("tx_loc", rows);
        }
        {
            let tbl = txn.open_table(UTXOS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (txid, vout) = k.value();
                let mut kb = Vec::with_capacity(txid.len() + 4);
                kb.extend_from_slice(txid);
                kb.extend_from_slice(&vout.to_be_bytes());
                rows.push((kb, v.value().to_vec()));
            }
            out.insert("utxos", rows);
        }
        {
            let tbl = txn.open_table(SPENT_BY)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (prev_tx, prev_vout) = k.value();
                let (sp_tx, sp_vin) = v.value();
                let mut kb = Vec::with_capacity(prev_tx.len() + 4);
                kb.extend_from_slice(prev_tx);
                kb.extend_from_slice(&prev_vout.to_be_bytes());
                let mut vb = Vec::with_capacity(sp_tx.len() + 4);
                vb.extend_from_slice(sp_tx);
                vb.extend_from_slice(&sp_vin.to_be_bytes());
                rows.push((kb, vb));
            }
            out.insert("spent_by", rows);
        }
        {
            let tbl = txn.open_table(ADDR_SUMMARY)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_vec(), v.value().to_vec()));
            }
            out.insert("addr_summary", rows);
        }
        {
            let tbl = txn.open_table(ADDR_TXS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (ak, h, tree, idx) = k.value();
                let mut kb = Vec::with_capacity(ak.len() + 9);
                kb.extend_from_slice(ak);
                kb.extend_from_slice(&h.to_be_bytes());
                kb.push(tree);
                kb.extend_from_slice(&idx.to_be_bytes());
                rows.push((kb, v.value().to_be_bytes().to_vec()));
            }
            out.insert("addr_txs", rows);
        }
        {
            let tbl = txn.open_table(ADDR_UTXOS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (ak, txid, vout) = k.value();
                let mut kb = Vec::with_capacity(ak.len() + txid.len() + 4);
                kb.extend_from_slice(ak);
                kb.extend_from_slice(txid);
                kb.extend_from_slice(&vout.to_be_bytes());
                rows.push((kb, v.value().to_be_bytes().to_vec()));
            }
            out.insert("addr_utxos", rows);
        }
        {
            let tbl = txn.open_table(TREASURY_EVENTS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (h, idx) = k.value();
                let mut kb = Vec::with_capacity(8);
                kb.extend_from_slice(&h.to_be_bytes());
                kb.extend_from_slice(&idx.to_be_bytes());
                rows.push((kb, v.value().to_vec()));
            }
            out.insert("treasury_events", rows);
        }
        {
            let tbl = txn.open_table(VOTE_TALLIES)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (ver, bits) = k.value();
                let mut kb = Vec::with_capacity(6);
                kb.extend_from_slice(&ver.to_be_bytes());
                kb.extend_from_slice(&bits.to_be_bytes());
                rows.push((kb, v.value().to_be_bytes().to_vec()));
            }
            out.insert("vote_tallies", rows);
        }
        {
            let tbl = txn.open_table(CHART_DAILY)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("chart_daily", rows);
        }
        {
            let tbl = txn.open_table(UNDO_LOG)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("undo_log", rows);
        }
        {
            let tbl = txn.open_table(BLOCK_TXIDS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("block_txids", rows);
        }
        {
            let tbl = txn.open_table(BLOCK_FINAL_STATE)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("block_final_state", rows);
        }
        {
            let tbl = txn.open_table(MIXED_UTXOS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (txid, vout) = k.value();
                let (val, h, flags) = v.value();
                let mut kb = Vec::with_capacity(txid.len() + 4);
                kb.extend_from_slice(txid);
                kb.extend_from_slice(&vout.to_be_bytes());
                let mut vb = Vec::with_capacity(13);
                vb.extend_from_slice(&val.to_be_bytes());
                vb.extend_from_slice(&h.to_be_bytes());
                vb.push(flags);
                rows.push((kb, vb));
            }
            out.insert("mixed_utxos", rows);
        }
        {
            let tbl = txn.open_table(MIX_EVENTS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (h, idx) = k.value();
                let mut kb = Vec::with_capacity(8);
                kb.extend_from_slice(&h.to_be_bytes());
                kb.extend_from_slice(&idx.to_be_bytes());
                rows.push((kb, v.value().to_vec()));
            }
            out.insert("mix_events", rows);
        }
        {
            let tbl = txn.open_table(MIX_DAILY)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("mix_daily", rows);
        }
        {
            let tbl = txn.open_table(MIX_UNDO)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("mix_undo", rows);
        }
        {
            let tbl = txn.open_table(SWAP_EVENTS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (h, idx) = k.value();
                let mut kb = Vec::with_capacity(8);
                kb.extend_from_slice(&h.to_be_bytes());
                kb.extend_from_slice(&idx.to_be_bytes());
                rows.push((kb, v.value().to_vec()));
            }
            out.insert("swap_events", rows);
        }
        {
            let tbl = txn.open_table(SWAP_DAILY)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("swap_daily", rows);
        }
        {
            let tbl = txn.open_table(SWAP_UNDO)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("swap_undo", rows);
        }
        {
            let tbl = txn.open_table(DISAPPROVED_TX_LOCS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (txid, h) = k.value();
                let mut kb = Vec::with_capacity(txid.len() + 4);
                kb.extend_from_slice(txid);
                kb.extend_from_slice(&h.to_be_bytes());
                rows.push((kb, v.value().to_vec()));
            }
            out.insert("disapproved_tx_locs", rows);
        }

        Ok(out)
    }

    #[cfg(test)]
    pub(crate) fn debug_clear_mixing_tables(&self) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut meta_tbl = txn.open_table(META)?;
            let mut mixed_utxos_tbl = txn.open_table(MIXED_UTXOS)?;
            let mut mix_events_tbl = txn.open_table(MIX_EVENTS)?;
            let mut mix_daily_tbl = txn.open_table(MIX_DAILY)?;
            let mut mix_undo_tbl = txn.open_table(MIX_UNDO)?;
            meta_tbl.remove(META_KEY_MIXING_SUMMARY)?;
            meta_tbl.remove(META_KEY_MIXING_BACKFILLED)?;
            while mixed_utxos_tbl.pop_first()?.is_some() {}
            while mix_events_tbl.pop_first()?.is_some() {}
            while mix_daily_tbl.pop_first()?.is_some() {}
            while mix_undo_tbl.pop_first()?.is_some() {}
        }
        txn.commit()?;
        Ok(())
    }
}

// ── In-memory batch write-coalescing overlay ─────────────────────────────────

#[cfg(test)]
type TableRows = Vec<(Vec<u8>, Vec<u8>)>;
#[cfg(test)]
type TableDumpMap = BTreeMap<&'static str, TableRows>;

enum EntryState<V> {
    Absent,
    Clean(V),
    FreshInsert(V),
    DirtyUpdate(V),
    DirtyDelete,
}

struct StagedTable<K, V> {
    entries: BTreeMap<K, EntryState<V>>,
}

impl<K, V> Default for StagedTable<K, V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Copy, V> StagedTable<K, V> {
    fn get<F>(&mut self, key: K, load: F) -> Result<Option<&V>>
    where
        F: FnOnce(K) -> Result<Option<V>>,
    {
        if let std::collections::btree_map::Entry::Vacant(e) = self.entries.entry(key) {
            let state = match load(key)? {
                Some(v) => EntryState::Clean(v),
                None => EntryState::Absent,
            };
            e.insert(state);
        }
        Ok(match self.entries.get(&key) {
            Some(
                EntryState::Clean(v) | EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v),
            ) => Some(v),
            Some(EntryState::Absent | EntryState::DirtyDelete) | None => None,
        })
    }

    fn insert_fresh(&mut self, key: K, val: V) {
        let next = match self.entries.remove(&key) {
            None | Some(EntryState::Absent | EntryState::FreshInsert(_)) => {
                EntryState::FreshInsert(val)
            }
            Some(EntryState::Clean(_) | EntryState::DirtyUpdate(_) | EntryState::DirtyDelete) => {
                EntryState::DirtyUpdate(val)
            }
        };
        self.entries.insert(key, next);
    }

    fn insert_any(&mut self, key: K, val: V) {
        let next = match self.entries.remove(&key) {
            Some(EntryState::Absent | EntryState::FreshInsert(_)) => EntryState::FreshInsert(val),
            None
            | Some(EntryState::Clean(_) | EntryState::DirtyUpdate(_) | EntryState::DirtyDelete) => {
                EntryState::DirtyUpdate(val)
            }
        };
        self.entries.insert(key, next);
    }

    fn remove_returning<F>(&mut self, key: K, load: F) -> Result<Option<V>>
    where
        F: FnOnce(K) -> Result<Option<V>>,
    {
        match self.entries.remove(&key) {
            Some(EntryState::Absent) => {
                self.entries.insert(key, EntryState::Absent);
                Ok(None)
            }
            Some(EntryState::DirtyDelete) => {
                self.entries.insert(key, EntryState::DirtyDelete);
                Ok(None)
            }
            Some(EntryState::FreshInsert(v)) => {
                self.entries.insert(key, EntryState::Absent);
                Ok(Some(v))
            }
            Some(EntryState::Clean(v) | EntryState::DirtyUpdate(v)) => {
                self.entries.insert(key, EntryState::DirtyDelete);
                Ok(Some(v))
            }
            None => {
                if let Some(v) = load(key)? {
                    self.entries.insert(key, EntryState::DirtyDelete);
                    Ok(Some(v))
                } else {
                    self.entries.insert(key, EntryState::Absent);
                    Ok(None)
                }
            }
        }
    }

    fn remove_blind(&mut self, key: K) {
        let next = match self.entries.remove(&key) {
            Some(EntryState::Absent | EntryState::FreshInsert(_)) => EntryState::Absent,
            None
            | Some(EntryState::Clean(_) | EntryState::DirtyUpdate(_) | EntryState::DirtyDelete) => {
                EntryState::DirtyDelete
            }
        };
        self.entries.insert(key, next);
    }
}

#[derive(Clone, Copy)]
enum AddrStep {
    Connect {
        rec_atoms: u64,
        sp_atoms: u64,
        tx_count: u64,
        created_utxos: u64,
        spent_utxos: u64,
    },
    Undo {
        rec_atoms: u64,
        sp_atoms: u64,
        tx_count: u64,
        created_utxos: u64,
        spent_utxos: u64,
    },
}

struct AddrMutations {
    first: AddrStep,
    rest: Vec<AddrStep>,
}

impl AddrMutations {
    const fn new(first: AddrStep) -> Self {
        Self {
            first,
            rest: Vec::new(),
        }
    }

    fn push(&mut self, step: AddrStep) {
        self.rest.push(step);
    }

    fn apply(&self, initial: Option<AddrTotals>) -> Option<AddrTotals> {
        let mut current = initial;
        for step in std::iter::once(&self.first).chain(self.rest.iter()) {
            match *step {
                AddrStep::Connect {
                    rec_atoms,
                    sp_atoms,
                    tx_count,
                    created_utxos,
                    spent_utxos,
                } => {
                    let mut totals = current.unwrap_or_default();
                    totals.received_atoms = totals.received_atoms.saturating_add(rec_atoms);
                    totals.spent_atoms = totals.spent_atoms.saturating_add(sp_atoms);
                    totals.balance_atoms = totals
                        .balance_atoms
                        .saturating_add(rec_atoms)
                        .saturating_sub(sp_atoms);
                    totals.tx_count = totals.tx_count.saturating_add(tx_count);
                    totals.utxo_count = totals
                        .utxo_count
                        .saturating_add(created_utxos)
                        .saturating_sub(spent_utxos);
                    current = Some(totals);
                }
                AddrStep::Undo {
                    rec_atoms,
                    sp_atoms,
                    tx_count,
                    created_utxos,
                    spent_utxos,
                } => {
                    if let Some(mut totals) = current {
                        totals.received_atoms = totals.received_atoms.saturating_sub(rec_atoms);
                        totals.spent_atoms = totals.spent_atoms.saturating_sub(sp_atoms);
                        totals.balance_atoms = totals
                            .balance_atoms
                            .saturating_add(sp_atoms)
                            .saturating_sub(rec_atoms);
                        totals.tx_count = totals.tx_count.saturating_sub(tx_count);
                        totals.utxo_count = totals
                            .utxo_count
                            .saturating_add(spent_utxos)
                            .saturating_sub(created_utxos);
                        if totals.tx_count == 0 && totals.utxo_count == 0 {
                            current = None;
                        } else {
                            current = Some(totals);
                        }
                    }
                }
            }
        }
        current
    }
}

#[derive(Default)]
struct BatchOverlay {
    blocks: StagedTable<u32, BlockMeta>,
    height_by_hash: StagedTable<[u8; 32], u32>,
    tx_loc: StagedTable<[u8; 32], TxLoc>,
    utxos: StagedTable<([u8; 32], u32), UtxoEntry>,
    spent_by: StagedTable<([u8; 32], u32), ([u8; 32], u32)>,
    addr_mutations: BTreeMap<AddrKey, AddrMutations>,
    addr_txs: StagedTable<(AddrKey, u32, u8, u32), i64>,
    addr_utxos: StagedTable<(AddrKey, [u8; 32], u32), u64>,
    treasury_events: StagedTable<(u32, u32), TreasuryEvent>,
    vote_tallies_deltas: BTreeMap<(u32, u16), i64>,
    chart_daily: StagedTable<u32, DailyStats>,
    undo_log: StagedTable<u32, BlockUndo>,
    block_txids: StagedTable<u32, Vec<u8>>,
    block_final_state: StagedTable<u32, [u8; 6]>,
    mixed_utxos: StagedTable<([u8; 32], u32), (u64, u32, u8)>,
    mix_events: StagedTable<(u32, u32), MixEvent>,
    mix_daily: StagedTable<u32, DailyMixStats>,
    mix_undo: StagedTable<u32, BlockMixUndo>,
    swap_events: StagedTable<(u32, u32), SwapEvent>,
    swap_daily: StagedTable<u32, DailySwapStats>,
    swap_undo: StagedTable<u32, BlockSwapUndo>,
    disapproved_tx_locs: StagedTable<([u8; 32], u32), TxLoc>,
}

impl BatchOverlay {
    fn prefetch_utxos(
        &mut self,
        utxos_tbl: &Table<OutPointKey<'_>, &[u8]>,
        sorted_keys: &[([u8; 32], u32)],
    ) -> Result<()> {
        for &key in sorted_keys {
            let state = match utxos_tbl.get((key.0.as_slice(), key.1))? {
                Some(raw) => EntryState::Clean(decode(raw.value())?),
                None => EntryState::Absent,
            };
            self.utxos.entries.insert(key, state);
        }
        Ok(())
    }

    fn prefetch_mixed_utxos(
        &mut self,
        mixed_utxos_tbl: &Table<OutPointKey<'_>, (u64, u32, u8)>,
        sorted_keys: &[([u8; 32], u32)],
    ) -> Result<()> {
        for &key in sorted_keys {
            let state = match mixed_utxos_tbl.get((key.0.as_slice(), key.1))? {
                Some(raw) => EntryState::Clean(raw.value()),
                None => EntryState::Absent,
            };
            self.mixed_utxos.entries.insert(key, state);
        }
        Ok(())
    }

    fn push_addr_step(&mut self, ak: AddrKey, step: AddrStep) {
        self.addr_mutations
            .entry(ak)
            .and_modify(|m| m.push(step))
            .or_insert_with(|| AddrMutations::new(step));
    }

    fn take_and_flush_disapproved_tx_locs(
        &mut self,
        tbl: &mut Table<OutPointKey<'_>, &[u8]>,
    ) -> Result<()> {
        let entries = std::mem::take(&mut self.disapproved_tx_locs.entries);
        if entries.is_empty() {
            return Ok(());
        }
        let mut scratch = Vec::with_capacity(128);
        for ((txid, h), state) in entries {
            match state {
                EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v) => {
                    tbl.insert((txid.as_slice(), h), encode_into(&v, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    tbl.remove((txid.as_slice(), h))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn flush(
        self,
        blocks_tbl: &mut Table<u32, &[u8]>,
        hash_tbl: &mut Table<&[u8], u32>,
        tx_loc_tbl: &mut Table<&[u8], &[u8]>,
        utxos_tbl: &mut Table<OutPointKey<'_>, &[u8]>,
        spent_by_tbl: &mut Table<OutPointKey<'_>, OutPointKey<'_>>,
        addr_summary_tbl: &mut Table<&[u8], &[u8]>,
        addr_txs_tbl: &mut Table<(&[u8], u32, u8, u32), i64>,
        addr_utxos_tbl: &mut Table<(&[u8], &[u8], u32), u64>,
        treasury_events_tbl: &mut Table<(u32, u32), &[u8]>,
        vote_tallies_tbl: &mut Table<(u32, u16), u64>,
        chart_daily_tbl: &mut Table<u32, &[u8]>,
        undo_tbl: &mut Table<u32, &[u8]>,
        block_txids_tbl: &mut Table<u32, &[u8]>,
        block_final_state_tbl: &mut Table<u32, &[u8]>,
        mixed_utxos_tbl: &mut Table<OutPointKey<'_>, (u64, u32, u8)>,
        mix_events_tbl: &mut Table<(u32, u32), &[u8]>,
        mix_daily_tbl: &mut Table<u32, &[u8]>,
        mix_undo_tbl: &mut Table<u32, &[u8]>,
        swap_events_tbl: &mut Table<(u32, u32), &[u8]>,
        swap_daily_tbl: &mut Table<u32, &[u8]>,
        swap_undo_tbl: &mut Table<u32, &[u8]>,
    ) -> Result<()> {
        let mut scratch = Vec::with_capacity(512);
        for (h, state) in self.blocks.entries {
            match state {
                EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v) => {
                    blocks_tbl.insert(h, encode_into(&v, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    blocks_tbl.remove(h)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (hash, state) in self.height_by_hash.entries {
            match state {
                EntryState::FreshInsert(h) | EntryState::DirtyUpdate(h) => {
                    hash_tbl.insert(hash.as_slice(), h)?;
                }
                EntryState::DirtyDelete => {
                    hash_tbl.remove(hash.as_slice())?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (txid, state) in self.tx_loc.entries {
            match state {
                EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v) => {
                    tx_loc_tbl.insert(txid.as_slice(), encode_into(&v, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    tx_loc_tbl.remove(txid.as_slice())?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for ((txid, vout), state) in self.utxos.entries {
            match state {
                EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v) => {
                    utxos_tbl.insert((txid.as_slice(), vout), encode_into(&v, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    utxos_tbl.remove((txid.as_slice(), vout))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for ((prev_txid, prev_vout), state) in self.spent_by.entries {
            match state {
                EntryState::FreshInsert((sp_txid, sp_vin))
                | EntryState::DirtyUpdate((sp_txid, sp_vin)) => {
                    spent_by_tbl.insert(
                        (prev_txid.as_slice(), prev_vout),
                        (sp_txid.as_slice(), sp_vin),
                    )?;
                }
                EntryState::DirtyDelete => {
                    spent_by_tbl.remove((prev_txid.as_slice(), prev_vout))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (ak, muts) in self.addr_mutations {
            let initial = addr_summary_tbl
                .get(ak.as_bytes().as_slice())?
                .map(|v| decode::<AddrTotals>(v.value()))
                .transpose()?;
            let had_initial = initial.is_some();
            match muts.apply(initial) {
                Some(totals) => {
                    addr_summary_tbl.insert(
                        ak.as_bytes().as_slice(),
                        encode_into(&totals, &mut scratch)?,
                    )?;
                }
                None => {
                    if had_initial {
                        addr_summary_tbl.remove(ak.as_bytes().as_slice())?;
                    }
                }
            }
        }
        for ((ak, h, tree, idx), state) in self.addr_txs.entries {
            match state {
                EntryState::FreshInsert(delta) | EntryState::DirtyUpdate(delta) => {
                    addr_txs_tbl.insert((ak.as_bytes().as_slice(), h, tree, idx), delta)?;
                }
                EntryState::DirtyDelete => {
                    addr_txs_tbl.remove((ak.as_bytes().as_slice(), h, tree, idx))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for ((ak, txid, vout), state) in self.addr_utxos.entries {
            match state {
                EntryState::FreshInsert(val) | EntryState::DirtyUpdate(val) => {
                    addr_utxos_tbl
                        .insert((ak.as_bytes().as_slice(), txid.as_slice(), vout), val)?;
                }
                EntryState::DirtyDelete => {
                    addr_utxos_tbl.remove((ak.as_bytes().as_slice(), txid.as_slice(), vout))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (key, state) in self.treasury_events.entries {
            match state {
                EntryState::FreshInsert(ev) | EntryState::DirtyUpdate(ev) => {
                    treasury_events_tbl.insert(key, encode_into(&ev, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    treasury_events_tbl.remove(key)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (key, delta) in self.vote_tallies_deltas {
            if delta == 0 {
                continue;
            }
            let existing = vote_tallies_tbl.get(key)?.map(|v| v.value());
            if delta > 0 {
                let next = existing.unwrap_or(0).saturating_add(delta as u64);
                vote_tallies_tbl.insert(key, next)?;
            } else if let Some(cnt) = existing {
                let next = cnt.saturating_sub(delta.unsigned_abs());
                if next == 0 {
                    vote_tallies_tbl.remove(key)?;
                } else {
                    vote_tallies_tbl.insert(key, next)?;
                }
            }
        }
        for (day, state) in self.chart_daily.entries {
            match state {
                EntryState::FreshInsert(daily) | EntryState::DirtyUpdate(daily) => {
                    chart_daily_tbl.insert(day, encode_into(&daily, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    chart_daily_tbl.remove(day)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (h, state) in self.undo_log.entries {
            match state {
                EntryState::FreshInsert(undo) | EntryState::DirtyUpdate(undo) => {
                    undo_tbl.insert(h, encode_into(&undo, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    undo_tbl.remove(h)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (h, state) in self.block_txids.entries {
            match state {
                EntryState::FreshInsert(raw) | EntryState::DirtyUpdate(raw) => {
                    block_txids_tbl.insert(h, raw.as_slice())?;
                }
                EntryState::DirtyDelete => {
                    block_txids_tbl.remove(h)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (h, state) in self.block_final_state.entries {
            match state {
                EntryState::FreshInsert(fs) | EntryState::DirtyUpdate(fs) => {
                    block_final_state_tbl.insert(h, fs.as_slice())?;
                }
                EntryState::DirtyDelete => {
                    block_final_state_tbl.remove(h)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for ((txid, vout), state) in self.mixed_utxos.entries {
            match state {
                EntryState::FreshInsert(val) | EntryState::DirtyUpdate(val) => {
                    mixed_utxos_tbl.insert((txid.as_slice(), vout), val)?;
                }
                EntryState::DirtyDelete => {
                    mixed_utxos_tbl.remove((txid.as_slice(), vout))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (key, state) in self.mix_events.entries {
            match state {
                EntryState::FreshInsert(ev) | EntryState::DirtyUpdate(ev) => {
                    mix_events_tbl.insert(key, encode_into(&ev, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    mix_events_tbl.remove(key)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (day, state) in self.mix_daily.entries {
            match state {
                EntryState::FreshInsert(daily) | EntryState::DirtyUpdate(daily) => {
                    mix_daily_tbl.insert(day, encode_into(&daily, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    mix_daily_tbl.remove(day)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (h, state) in self.mix_undo.entries {
            match state {
                EntryState::FreshInsert(undo) | EntryState::DirtyUpdate(undo) => {
                    mix_undo_tbl.insert(h, encode_into(&undo, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    mix_undo_tbl.remove(h)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (key, state) in self.swap_events.entries {
            match state {
                EntryState::FreshInsert(ev) | EntryState::DirtyUpdate(ev) => {
                    swap_events_tbl.insert(key, encode_into(&ev, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    swap_events_tbl.remove(key)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (day, state) in self.swap_daily.entries {
            match state {
                EntryState::FreshInsert(daily) | EntryState::DirtyUpdate(daily) => {
                    swap_daily_tbl.insert(day, encode_into(&daily, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    swap_daily_tbl.remove(day)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (h, state) in self.swap_undo.entries {
            match state {
                EntryState::FreshInsert(undo) | EntryState::DirtyUpdate(undo) => {
                    swap_undo_tbl.insert(h, encode_into(&undo, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    swap_undo_tbl.remove(h)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        Ok(())
    }
}

// ── Consensus subsidy extraction helpers ─────────────────────────────────────

/// Extracts the coinbase subsidy (excluding regular & stake fees) from `block.transactions[0]`.
///
/// Under Decred consensus (`dcrd` `BadCoinbaseAmountIn`), `tx_in[0].value_in` commits to the
/// exact block subsidy without fees for all blocks `height > 0` (Block 1 premine, pre-treasury
/// PoW + legacy org tax, or post-treasury PoW). Falls back to `coinbase_out - regular_fees`
/// only for synthetic blocks that leave `value_in` unset (`< 0`).
fn extract_coinbase_subsidy(
    height: u32,
    block: &MsgBlock,
    coinbase_out_atoms: u64,
    regular_fees_atoms: u64,
) -> u64 {
    if height == 0 {
        return 0;
    }
    block
        .transactions
        .first()
        .and_then(|cb| cb.tx_in.first())
        .and_then(|inp| u64::try_from(inp.value_in).ok())
        .filter(|&v| v <= MAX_ATOMS)
        .unwrap_or(coinbase_out_atoms.saturating_sub(regular_fees_atoms))
}

/// Extracts the `TreasuryBase` subsidy from `tx_in[0].value_in` (consensus-identical to
/// `tx_out[0].value`), falling back to `tx_out[0].value` if `value_in` is unset.
fn extract_treasury_base_subsidy(tx: &MsgTx) -> u64 {
    tx.tx_in
        .first()
        .and_then(|inp| u64::try_from(inp.value_in).ok())
        .filter(|&v| v <= MAX_ATOMS)
        .unwrap_or_else(|| tx.tx_out.first().map_or(0, |o| o.value.max(0) as u64))
}

/// Extracts the `SSGen` vote subsidy from `tx_in[0].value_in` (matching `dcrd`
/// `calculateAddedSubsidy`), falling back to `tx_out_atoms - tx_in_atoms` if unset.
fn extract_vote_subsidy(tx: &MsgTx, tx_out_atoms: u64, tx_in_atoms: u64) -> u64 {
    tx.tx_in
        .first()
        .and_then(|inp| u64::try_from(inp.value_in).ok())
        .filter(|&v| v <= MAX_ATOMS)
        .unwrap_or(tx_out_atoms.saturating_sub(tx_in_atoms))
}

// ── Per-tree connect / disconnect helpers ────────────────────────────────────

struct StakeConnectResult {
    undo: TreeUndo,
    total_out_atoms: u64,
    pos_subsidy_atoms: u64,
    treasury_subsidy_atoms: u64,
    tadd_atoms: u64,
    tspend_debited_atoms: u64,
    tspend_payout_atoms: u64,
    tbase_count: u64,
    tadd_count: u64,
    tspend_count: u64,
    tickets: u32,
    votes: u32,
    revocations: u32,
    votes_cast: Vec<(u32, u16)>,
    treasury_event_indices: Vec<u32>,
    mix_undo: MixTreeUndo,
}

#[allow(clippy::too_many_arguments)]
fn connect_regular_tree(
    height: u32,
    block: &MsgBlock,
    txids: &[[u8; 32]],
    treasury_active: bool,
    network: DcrNetwork,
    preseeded_sbss: Option<PreseededSbss>,
    blocks_tbl: &Table<u32, &[u8]>,
    utxos_tbl: &Table<OutPointKey<'_>, &[u8]>,
    mixed_utxos_tbl: &Table<OutPointKey<'_>, (u64, u32, u8)>,
    mut mixing_ctx: Option<(&mut MixingSummary, bool)>,
    swap_summary: &mut SwapSummary,
    overlay: &mut BatchOverlay,
) -> Result<(TreeUndo, MixTreeUndo, Vec<SwapUndoEvent>, u64, u64, u64)> {
    const TREE: u8 = 0;

    let mut created_txids = Vec::with_capacity(block.transactions.len());
    let mut created_utxos = Vec::new();
    let mut spent_utxos = Vec::new();
    let mut addr_deltas: BTreeMap<AddrKey, TreeAddrDelta> = BTreeMap::new();
    let mut mix_undo = MixTreeUndo::default();
    let mut swap_undo_events = Vec::new();

    let mut non_cb_out_atoms = 0u64;
    let mut regular_fees_atoms = 0u64;
    let mut coinbase_out_atoms = 0u64;

    for ((tx_idx_usize, tx), &txid_bytes) in block.transactions.iter().enumerate().zip(txids) {
        let tx_index = tx_idx_usize as u32;
        created_txids.push(txid_bytes);

        let tx_kind = classify_tx(tx, TREE, tx_index, treasury_active);
        let is_coinbase = tx_kind == TxKind::Coinbase || (height == 0 && tx_index == 0);

        let mut tx_in_atoms = 0u64;
        let mut tx_out_atoms = 0u64;
        let mut tx_addr_net: BTreeMap<AddrKey, i64> = BTreeMap::new();

        if !is_coinbase {
            for (vin_usize, inp) in tx.tx_in.iter().enumerate() {
                let prev_txid = *inp.previous_out_point.hash.as_bytes();
                let prev_vout = inp.previous_out_point.index;
                if let Some(utxo) = overlay
                    .utxos
                    .remove_returning((prev_txid, prev_vout), |k| {
                        utxos_tbl
                            .get((k.0.as_slice(), k.1))?
                            .map(|v| decode(v.value()))
                            .transpose()
                    })?
                {
                    if i8::try_from(utxo.tree).ok() != Some(inp.previous_out_point.tree) {
                        return Err(DbError::Invariant(format!(
                            "block {height} regular tx {} input {vin_usize} tree mismatch: expected {}, got {}",
                            Hash(txid_bytes),
                            utxo.tree,
                            inp.previous_out_point.tree
                        )));
                    }
                    tx_in_atoms = tx_in_atoms.checked_add(utxo.value_atoms).ok_or_else(|| {
                        DbError::Invariant(format!(
                            "block {height} regular tx {} input sum overflow",
                            Hash(txid_bytes)
                        ))
                    })?;

                    overlay
                        .spent_by
                        .insert_fresh((prev_txid, prev_vout), (txid_bytes, vin_usize as u32));

                    if let Some(ak) = utxo.addr_key {
                        overlay.addr_utxos.remove_blind((ak, prev_txid, prev_vout));
                        let entry = addr_deltas.entry(ak).or_default();
                        entry.sp_atoms = entry.sp_atoms.saturating_add(utxo.value_atoms);
                        entry.spent_utxos = entry.spent_utxos.saturating_add(1);
                        *tx_addr_net.entry(ak).or_insert(0) -= utxo.value_atoms as i64;
                    }
                    if height > 0
                        && utxo.script_kind == ScriptKind::P2sh
                        && inp.signature_script.len() >= MIN_SWAP_SIG_SCRIPT_LEN
                        && let Some(parsed) = extract_swap_from_sig_script(&inp.signature_script)
                    {
                        let funding_time = if utxo.height == height {
                            block.header.timestamp
                        } else {
                            overlay
                                .blocks
                                .get(utxo.height, |h| {
                                    blocks_tbl.get(h)?.map(|v| decode(v.value())).transpose()
                                })?
                                .map_or(0, |m| m.time)
                        };
                        let direction = infer_dex_swap_direction(parsed.lock_time, funding_time);
                        let event_idx = swap_undo_events.len() as u32;
                        let ev = SwapEvent {
                            height,
                            event_idx,
                            time: block.header.timestamp,
                            txid: txid_bytes,
                            spend_vin: vin_usize as u32,
                            contract_txid: prev_txid,
                            contract_vout: prev_vout,
                            funding_height: utxo.height,
                            funding_time,
                            amount_atoms: utxo.value_atoms,
                            status: parsed.status,
                            direction,
                            lock_time: parsed.lock_time,
                            secret_hash: parsed.secret_hash,
                        };
                        overlay.swap_events.insert_fresh((height, event_idx), ev);
                        apply_swap_event_add(
                            swap_summary,
                            height,
                            parsed.status,
                            direction,
                            utxo.value_atoms,
                        );
                        swap_undo_events.push(SwapUndoEvent {
                            event_idx,
                            status: parsed.status,
                            direction,
                            amount_atoms: utxo.value_atoms,
                        });
                    }
                    spent_utxos.push((prev_txid, prev_vout, utxo));
                    if let Some((ref mut mix_sum, has_db_mixed)) = mixing_ctx
                        && let Some((mval, morig_h, mflags)) = overlay
                            .mixed_utxos
                            .remove_returning((prev_txid, prev_vout), |k| {
                                if has_db_mixed {
                                    Ok(mixed_utxos_tbl
                                        .get((k.0.as_slice(), k.1))?
                                        .map(|v| v.value()))
                                } else {
                                    Ok(None)
                                }
                            })?
                    {
                        apply_mix_utxo_remove(mix_sum, mval, mflags);
                        mix_undo
                            .spent_mixed
                            .push((prev_txid, prev_vout, mval, morig_h, mflags));
                    }
                } else {
                    return Err(DbError::Invariant(format!(
                        "block {height} regular tx {} input {vin_usize} spends missing UTXO {}:{}",
                        Hash(txid_bytes),
                        Hash(prev_txid),
                        prev_vout
                    )));
                }
            }
        }

        let mix_info = if mixing_ctx.is_some() && !is_coinbase && height > 0 {
            classify_mix_tx(tx, block.header.sbits)
        } else {
            None
        };

        for (vout_usize, out) in tx.tx_out.iter().enumerate() {
            let vout = vout_usize as u32;
            let val_atoms = u64::try_from(out.value).map_err(|_| {
                DbError::Invariant(format!(
                    "block {height} regular tx {} output {vout} has negative value {}",
                    Hash(txid_bytes),
                    out.value
                ))
            })?;
            if val_atoms > MAX_ATOMS {
                return Err(DbError::Invariant(format!(
                    "block {height} regular tx {} output {vout} exceeds max atoms",
                    Hash(txid_bytes)
                )));
            }
            tx_out_atoms = tx_out_atoms
                .checked_add(val_atoms)
                .filter(|&sum| sum <= MAX_ATOMS)
                .ok_or_else(|| {
                    DbError::Invariant(format!(
                        "block {height} regular tx {} output sum exceeds max atoms",
                        Hash(txid_bytes)
                    ))
                })?;

            // Genesis block outputs are unspendable and never enter the UTXO set.
            if height == 0 {
                continue;
            }

            let is_spendable = !dcroxide_txscript::is_unspendable(out.value, &out.pk_script);
            let (script_kind, addr_key) =
                AddrKey::from_script(out.version, &out.pk_script, network);

            if is_spendable {
                created_utxos.push((txid_bytes, vout, addr_key));
                let utxo = UtxoEntry {
                    value_atoms: val_atoms,
                    height,
                    tree: TREE,
                    tx_kind,
                    script_kind,
                    addr_key,
                };
                overlay.utxos.insert_fresh((txid_bytes, vout), utxo);

                if let Some(ak) = addr_key {
                    overlay
                        .addr_utxos
                        .insert_fresh((ak, txid_bytes, vout), val_atoms);
                }

                if let (Some(info), Some((mix_sum, _))) = (mix_info, mixing_ctx.as_mut())
                    && val_atoms == info.denom_atoms
                {
                    overlay
                        .mixed_utxos
                        .insert_fresh((txid_bytes, vout), (val_atoms, height, 0u8));
                    apply_mix_utxo_add(mix_sum, val_atoms, 0u8);
                    mix_undo
                        .created_mixed
                        .push((txid_bytes, vout, val_atoms, 0u8));
                }

                // In the 7 grandfathered historical SBSS blocks, `connect_stake_tree` spent the
                // pre-seeded output 0 and recorded a `spent_by` link before `connect_regular_tree`
                // re-adds output 0 as unspent (matching `dcrd` / `dcroxide`). Clear that stale
                // `spent_by` entry while the resurrected UTXO is live again.
                if preseeded_sbss.is_some_and(|s| s.txid == txid_bytes && s.vout == vout) {
                    overlay.spent_by.remove_blind((txid_bytes, vout));
                }
            }

            if let Some(ak) = addr_key {
                let entry = addr_deltas.entry(ak).or_default();
                entry.rec_atoms = entry.rec_atoms.saturating_add(val_atoms);
                if is_spendable {
                    entry.created_utxos = entry.created_utxos.saturating_add(1);
                }
                *tx_addr_net.entry(ak).or_insert(0) += val_atoms as i64;
            }
        }

        for (ak, delta) in tx_addr_net {
            overlay
                .addr_txs
                .insert_fresh((ak, height, TREE, tx_index), delta);
            addr_deltas
                .entry(ak)
                .or_default()
                .tx_keys
                .push((TREE, tx_index));
        }

        let fee_atoms = if is_coinbase {
            coinbase_out_atoms = coinbase_out_atoms.saturating_add(tx_out_atoms);
            0
        } else {
            if tx_out_atoms > tx_in_atoms {
                return Err(DbError::Invariant(format!(
                    "block {height} regular tx {} outputs ({tx_out_atoms}) exceed inputs ({tx_in_atoms})",
                    Hash(txid_bytes)
                )));
            }
            non_cb_out_atoms = non_cb_out_atoms.saturating_add(tx_out_atoms);
            let fee = tx_in_atoms - tx_out_atoms;
            regular_fees_atoms = regular_fees_atoms.saturating_add(fee);
            fee
        };

        if let (Some(info), Some((mix_sum, _))) = (mix_info, mixing_ctx.as_mut()) {
            let ev = MixEvent {
                height,
                tx_index,
                txid: txid_bytes,
                time: block.header.timestamp,
                kind: info.kind,
                denom_atoms: info.denom_atoms,
                mix_count: info.mix_count,
                vin_count: tx.tx_in.len() as u32,
                vout_count: tx.tx_out.len() as u32,
                total_out_atoms: tx_out_atoms,
                fee_atoms,
            };
            overlay.mix_events.insert_fresh((height, tx_index), ev);
            apply_mix_event_add(mix_sum, height, info.kind, info.denom_atoms, info.mix_count);
            mix_undo
                .mix_events
                .push((tx_index, info.kind, info.denom_atoms, info.mix_count));
        }

        let tx_loc = TxLoc {
            height,
            tree: TREE,
            tx_index,
            tx_kind: if is_coinbase {
                TxKind::Coinbase
            } else {
                tx_kind
            },
            total_in_atoms: if is_coinbase {
                tx_out_atoms
            } else {
                tx_in_atoms
            },
            total_out_atoms: tx_out_atoms,
            fee_atoms,
            disapproved: false,
        };
        overlay.tx_loc.insert_fresh(txid_bytes, tx_loc);
    }

    if let Some(sbss) = preseeded_sbss
        && spent_utxos
            .iter()
            .any(|&(tid, vout, _)| tid == sbss.txid && vout == sbss.vout)
    {
        created_utxos.push((sbss.txid, sbss.vout, sbss.addr_key));
        if let Some(ak) = sbss.addr_key {
            let entry = addr_deltas.entry(ak).or_default();
            entry.rec_atoms = entry.rec_atoms.saturating_add(sbss.value_atoms);
            entry.created_utxos = entry.created_utxos.saturating_add(1);
        }
    }

    let undo_addr_deltas = record_addr_deltas(addr_deltas, overlay);
    let pow_subsidy_atoms =
        extract_coinbase_subsidy(height, block, coinbase_out_atoms, regular_fees_atoms);

    // Regular coinbase subsidy is credited to circulating supply (`total_issued_atoms` /
    // `chart_daily.issued_atoms`) only when the child block approves this regular tree, so
    // `regular_undo.issued_atoms` stays 0 (the approved delta lives on the child's `stake_undo`).
    let undo = TreeUndo {
        tx_count: block.transactions.len() as u32,
        total_fees_atoms: regular_fees_atoms,
        issued_atoms: 0,
        created_txids,
        created_utxos,
        spent_utxos,
        addr_deltas: undo_addr_deltas,
    };

    Ok((
        undo,
        mix_undo,
        swap_undo_events,
        non_cb_out_atoms,
        regular_fees_atoms,
        pow_subsidy_atoms,
    ))
}

#[allow(clippy::too_many_arguments)]
fn connect_stake_tree(
    height: u32,
    block: &MsgBlock,
    txids: &[[u8; 32]],
    treasury_active: bool,
    network: DcrNetwork,
    preseeded_sbss: Option<PreseededSbss>,
    utxos_tbl: &Table<OutPointKey<'_>, &[u8]>,
    mixed_utxos_tbl: &Table<OutPointKey<'_>, (u64, u32, u8)>,
    mut mixing_ctx: Option<(&mut MixingSummary, bool)>,
    overlay: &mut BatchOverlay,
) -> Result<StakeConnectResult> {
    const TREE: u8 = 1;

    let mut created_txids = Vec::with_capacity(block.stransactions.len());
    let mut created_utxos = Vec::new();
    let mut spent_utxos = Vec::new();
    let mut addr_deltas: BTreeMap<AddrKey, TreeAddrDelta> = BTreeMap::new();
    let mut mix_undo = MixTreeUndo::default();

    let mut total_out_atoms = 0u64;
    let mut stake_fees_atoms = 0u64;
    let mut pos_subsidy_atoms = 0u64;
    let mut treasury_subsidy_atoms = 0u64;
    let mut tadd_atoms = 0u64;
    let mut tspend_debited_atoms = 0u64;
    let mut tspend_payout_atoms = 0u64;
    let mut tbase_count = 0u64;
    let mut tadd_count = 0u64;
    let mut tspend_count = 0u64;
    let mut tickets = 0u32;
    let mut votes = 0u32;
    let mut revocations = 0u32;
    let mut votes_cast = Vec::new();
    let mut treasury_event_indices = Vec::new();

    for ((tx_idx_usize, tx), &txid_bytes) in block.stransactions.iter().enumerate().zip(txids) {
        let tx_index = tx_idx_usize as u32;
        created_txids.push(txid_bytes);

        let tx_kind = classify_tx(tx, TREE, tx_index, treasury_active);

        match tx_kind {
            TxKind::TreasuryBase => {
                // TreasuryBase has no spendable inputs or UTXO outputs: tx_out[0] credits
                // the decentralized Treasury account directly (never a dummy P2PKH address!).
                let amount = extract_treasury_base_subsidy(tx);
                treasury_subsidy_atoms = treasury_subsidy_atoms.saturating_add(amount);
                tbase_count = tbase_count.saturating_add(1);
                let tx_loc = TxLoc {
                    height,
                    tree: TREE,
                    tx_index,
                    tx_kind,
                    total_in_atoms: amount,
                    total_out_atoms: amount,
                    fee_atoms: 0,
                    disapproved: false,
                };
                overlay.tx_loc.insert_fresh(txid_bytes, tx_loc);
                continue;
            }
            TxKind::Ticket => tickets = tickets.saturating_add(1),
            TxKind::Vote => votes = votes.saturating_add(1),
            TxKind::Revocation => revocations = revocations.saturating_add(1),
            _ => {}
        }

        let mut tx_in_atoms = 0u64;
        let mut tx_out_atoms = 0u64;
        let mut tx_addr_net: BTreeMap<AddrKey, i64> = BTreeMap::new();
        let mut non_null_inputs = 0u32;
        let mut mixed_inputs = 0u32;

        // 1. Spend inputs (skipping SSGen stakebase input 0 and TSpend treasury input 0).
        if tx_kind == TxKind::TreasurySpend {
            let debit = tx
                .tx_in
                .first()
                .map(|i| u64::try_from(i.value_in))
                .transpose()
                .map_err(|_| {
                    DbError::Invariant(format!(
                        "block {height} tspend {} has negative input value",
                        Hash(txid_bytes)
                    ))
                })?
                .unwrap_or(0);
            if debit > MAX_ATOMS {
                return Err(DbError::Invariant(format!(
                    "block {height} tspend {} input exceeds max atoms",
                    Hash(txid_bytes)
                )));
            }
            tx_in_atoms = debit;
            tspend_debited_atoms = tspend_debited_atoms.saturating_add(debit);
        } else {
            for (vin_usize, inp) in tx.tx_in.iter().enumerate() {
                if tx_kind == TxKind::Vote && vin_usize == 0 {
                    continue;
                }
                let prev_txid = *inp.previous_out_point.hash.as_bytes();
                let prev_vout = inp.previous_out_point.index;
                if let Some(utxo) = overlay
                    .utxos
                    .remove_returning((prev_txid, prev_vout), |k| {
                        utxos_tbl
                            .get((k.0.as_slice(), k.1))?
                            .map(|v| decode(v.value()))
                            .transpose()
                    })?
                {
                    if i8::try_from(utxo.tree).ok() != Some(inp.previous_out_point.tree) {
                        return Err(DbError::Invariant(format!(
                            "block {height} stake tx {} input {vin_usize} tree mismatch: expected {}, got {}",
                            Hash(txid_bytes),
                            utxo.tree,
                            inp.previous_out_point.tree
                        )));
                    }
                    tx_in_atoms = tx_in_atoms.checked_add(utxo.value_atoms).ok_or_else(|| {
                        DbError::Invariant(format!(
                            "block {height} stake tx {} input sum overflow",
                            Hash(txid_bytes)
                        ))
                    })?;

                    overlay
                        .spent_by
                        .insert_fresh((prev_txid, prev_vout), (txid_bytes, vin_usize as u32));

                    if let Some(ak) = utxo.addr_key {
                        overlay.addr_utxos.remove_blind((ak, prev_txid, prev_vout));
                        let entry = addr_deltas.entry(ak).or_default();
                        entry.sp_atoms = entry.sp_atoms.saturating_add(utxo.value_atoms);
                        entry.spent_utxos = entry.spent_utxos.saturating_add(1);
                        *tx_addr_net.entry(ak).or_insert(0) -= utxo.value_atoms as i64;
                    }
                    spent_utxos.push((prev_txid, prev_vout, utxo));
                    non_null_inputs = non_null_inputs.saturating_add(1);
                    if let Some((ref mut mix_sum, has_db_mixed)) = mixing_ctx
                        && let Some((mval, morig_h, mflags)) = overlay
                            .mixed_utxos
                            .remove_returning((prev_txid, prev_vout), |k| {
                                if has_db_mixed {
                                    Ok(mixed_utxos_tbl
                                        .get((k.0.as_slice(), k.1))?
                                        .map(|v| v.value()))
                                } else {
                                    Ok(None)
                                }
                            })?
                    {
                        mixed_inputs = mixed_inputs.saturating_add(1);
                        apply_mix_utxo_remove(mix_sum, mval, mflags);
                        mix_undo
                            .spent_mixed
                            .push((prev_txid, prev_vout, mval, morig_h, mflags));
                    }
                } else {
                    return Err(DbError::Invariant(format!(
                        "block {height} stake tx {} input {vin_usize} spends missing UTXO {}:{}",
                        Hash(txid_bytes),
                        Hash(prev_txid),
                        prev_vout
                    )));
                }
            }
        }

        let propagate_mixed = mixing_ctx.is_some()
            && matches!(tx_kind, TxKind::Ticket | TxKind::Vote | TxKind::Revocation)
            && non_null_inputs > 0
            && mixed_inputs == non_null_inputs;

        // 2. Create outputs (skipping TAdd output 0 and provably unspendable OP_RETURN outputs).
        let mut tx_tadd_amount = 0u64;
        for (vout_usize, out) in tx.tx_out.iter().enumerate() {
            let vout = vout_usize as u32;
            let val_atoms = u64::try_from(out.value).map_err(|_| {
                DbError::Invariant(format!(
                    "block {height} stake tx {} output {vout} has negative value {}",
                    Hash(txid_bytes),
                    out.value
                ))
            })?;
            if val_atoms > MAX_ATOMS {
                return Err(DbError::Invariant(format!(
                    "block {height} stake tx {} output {vout} exceeds max atoms",
                    Hash(txid_bytes)
                )));
            }
            tx_out_atoms = tx_out_atoms
                .checked_add(val_atoms)
                .filter(|&sum| sum <= MAX_ATOMS)
                .ok_or_else(|| {
                    DbError::Invariant(format!(
                        "block {height} stake tx {} output sum exceeds max atoms",
                        Hash(txid_bytes)
                    ))
                })?;

            if tx_kind == TxKind::TreasuryAdd && vout == 0 {
                tx_tadd_amount = val_atoms;
                continue;
            }

            let is_spendable = !dcroxide_txscript::is_unspendable(out.value, &out.pk_script);
            let (script_kind, addr_key) =
                AddrKey::from_script(out.version, &out.pk_script, network);

            if is_spendable {
                let utxo = UtxoEntry {
                    value_atoms: val_atoms,
                    height,
                    tree: TREE,
                    tx_kind,
                    script_kind,
                    addr_key,
                };
                overlay.utxos.insert_fresh((txid_bytes, vout), utxo);
                created_utxos.push((txid_bytes, vout, addr_key));

                if let Some(ak) = addr_key {
                    overlay
                        .addr_utxos
                        .insert_fresh((ak, txid_bytes, vout), val_atoms);
                }

                if propagate_mixed && let Some((mix_sum, _)) = mixing_ctx.as_mut() {
                    let is_ticket =
                        tx_kind == TxKind::Ticket && script_kind == ScriptKind::TicketSubmission;
                    let flags =
                        MIX_UTXO_FLAG_STAKE_TREE | if is_ticket { MIX_UTXO_FLAG_TICKET } else { 0 };
                    overlay
                        .mixed_utxos
                        .insert_fresh((txid_bytes, vout), (val_atoms, height, flags));
                    apply_mix_utxo_add(mix_sum, val_atoms, flags);
                    mix_undo
                        .created_mixed
                        .push((txid_bytes, vout, val_atoms, flags));
                }
            }

            if let Some(ak) = addr_key {
                let entry = addr_deltas.entry(ak).or_default();
                entry.rec_atoms = entry.rec_atoms.saturating_add(val_atoms);
                if is_spendable {
                    entry.created_utxos = entry.created_utxos.saturating_add(1);
                }
                *tx_addr_net.entry(ak).or_insert(0) += val_atoms as i64;
            }
        }

        for (ak, delta) in tx_addr_net {
            overlay
                .addr_txs
                .insert_fresh((ak, height, TREE, tx_index), delta);
            addr_deltas
                .entry(ak)
                .or_default()
                .tx_keys
                .push((TREE, tx_index));
        }

        // 3. Per-kind accounting (Vote rewards/agendas, TAdd, TSpend, Ticket/Revocation fees).
        if !matches!(tx_kind, TxKind::TreasuryBase | TxKind::Vote) && tx_out_atoms > tx_in_atoms {
            return Err(DbError::Invariant(format!(
                "block {height} stake tx {} outputs ({tx_out_atoms}) exceed inputs ({tx_in_atoms})",
                Hash(txid_bytes)
            )));
        }
        let (final_in_atoms, fee_atoms) = match tx_kind {
            TxKind::Vote => {
                let reward = extract_vote_subsidy(tx, tx_out_atoms, tx_in_atoms);
                pos_subsidy_atoms = pos_subsidy_atoms.saturating_add(reward);
                let vote_ver = dcroxide_stake::ssgen_version(tx);
                let vote_bits = dcroxide_stake::ssgen_vote_bits(tx);
                *overlay
                    .vote_tallies_deltas
                    .entry((vote_ver, vote_bits))
                    .or_insert(0) += 1;
                votes_cast.push((vote_ver, vote_bits));
                (tx_out_atoms, 0)
            }
            TxKind::TreasuryAdd => {
                let fee = tx_in_atoms.saturating_sub(tx_out_atoms);
                stake_fees_atoms = stake_fees_atoms.saturating_add(fee);
                tadd_atoms = tadd_atoms.saturating_add(tx_tadd_amount);
                tadd_count = tadd_count.saturating_add(1);
                let ev = TreasuryEvent {
                    height,
                    tx_index,
                    txid: txid_bytes,
                    kind: TreasuryEventKind::TAdd,
                    amount_atoms: tx_tadd_amount,
                    fee_atoms: fee,
                };
                overlay.treasury_events.insert_fresh((height, tx_index), ev);
                treasury_event_indices.push(tx_index);
                (tx_in_atoms, fee)
            }
            TxKind::TreasurySpend => {
                let fee = tx_in_atoms.saturating_sub(tx_out_atoms);
                stake_fees_atoms = stake_fees_atoms.saturating_add(fee);
                tspend_payout_atoms = tspend_payout_atoms.saturating_add(tx_out_atoms);
                tspend_count = tspend_count.saturating_add(1);
                let ev = TreasuryEvent {
                    height,
                    tx_index,
                    txid: txid_bytes,
                    kind: TreasuryEventKind::TSpend,
                    amount_atoms: tx_out_atoms,
                    fee_atoms: fee,
                };
                overlay.treasury_events.insert_fresh((height, tx_index), ev);
                treasury_event_indices.push(tx_index);
                (tx_in_atoms, fee)
            }
            _ => {
                let fee = tx_in_atoms.saturating_sub(tx_out_atoms);
                stake_fees_atoms = stake_fees_atoms.saturating_add(fee);
                (tx_in_atoms, fee)
            }
        };

        total_out_atoms = total_out_atoms.saturating_add(tx_out_atoms);

        let tx_loc = TxLoc {
            height,
            tree: TREE,
            tx_index,
            tx_kind,
            total_in_atoms: final_in_atoms,
            total_out_atoms: tx_out_atoms,
            fee_atoms,
            disapproved: false,
        };
        overlay.tx_loc.insert_fresh(txid_bytes, tx_loc);
    }

    if let Some(sbss) = preseeded_sbss
        && spent_utxos
            .iter()
            .any(|&(tid, vout, _)| tid == sbss.txid && vout == sbss.vout)
    {
        created_utxos.push((sbss.txid, sbss.vout, sbss.addr_key));
        if let Some(ak) = sbss.addr_key {
            let entry = addr_deltas.entry(ak).or_default();
            entry.rec_atoms = entry.rec_atoms.saturating_add(sbss.value_atoms);
            entry.created_utxos = entry.created_utxos.saturating_add(1);
        }
    }

    let undo_addr_deltas = record_addr_deltas(addr_deltas, overlay);

    let undo = TreeUndo {
        tx_count: block.stransactions.len() as u32,
        total_fees_atoms: stake_fees_atoms,
        issued_atoms: pos_subsidy_atoms.saturating_add(treasury_subsidy_atoms),
        created_txids,
        created_utxos,
        spent_utxos,
        addr_deltas: undo_addr_deltas,
    };

    Ok(StakeConnectResult {
        undo,
        total_out_atoms,
        pos_subsidy_atoms,
        treasury_subsidy_atoms,
        tadd_atoms,
        tspend_debited_atoms,
        tspend_payout_atoms,
        tbase_count,
        tadd_count,
        tspend_count,
        tickets,
        votes,
        revocations,
        votes_cast,
        treasury_event_indices,
        mix_undo,
    })
}

fn apply_mix_utxo_add(summary: &mut MixingSummary, value_atoms: u64, flags: u8) {
    summary.anonymity_set_atoms = summary.anonymity_set_atoms.saturating_add(value_atoms);
    summary.mixed_utxo_count = summary.mixed_utxo_count.saturating_add(1);
    if (flags & MIX_UTXO_FLAG_TICKET) != 0 {
        summary.mixed_ticket_atoms = summary.mixed_ticket_atoms.saturating_add(value_atoms);
        summary.mixed_ticket_count = summary.mixed_ticket_count.saturating_add(1);
    }
}

fn apply_mix_utxo_remove(summary: &mut MixingSummary, value_atoms: u64, flags: u8) {
    summary.anonymity_set_atoms = summary.anonymity_set_atoms.saturating_sub(value_atoms);
    summary.mixed_utxo_count = summary.mixed_utxo_count.saturating_sub(1);
    if (flags & MIX_UTXO_FLAG_TICKET) != 0 {
        summary.mixed_ticket_atoms = summary.mixed_ticket_atoms.saturating_sub(value_atoms);
        summary.mixed_ticket_count = summary.mixed_ticket_count.saturating_sub(1);
    }
}

fn apply_mix_event_add(
    summary: &mut MixingSummary,
    height: u32,
    kind: MixTxKind,
    denom_atoms: u64,
    mix_count: u32,
) {
    let vol = denom_atoms.saturating_mul(u64::from(mix_count));
    match kind {
        MixTxKind::CoinShuffle => {
            summary.total_mix_txs = summary.total_mix_txs.saturating_add(1);
            summary.total_mix_volume_atoms = summary.total_mix_volume_atoms.saturating_add(vol);
            summary.total_mix_outputs = summary
                .total_mix_outputs
                .saturating_add(u64::from(mix_count));
            if let Some(di) = cspp_denom_index(denom_atoms) {
                summary.denom_tx_counts[di] = summary.denom_tx_counts[di].saturating_add(1);
                summary.denom_output_counts[di] =
                    summary.denom_output_counts[di].saturating_add(u64::from(mix_count));
            }
        }
        MixTxKind::MixedSplit => {
            summary.total_mixed_split_txs = summary.total_mixed_split_txs.saturating_add(1);
            summary.total_split_volume_atoms = summary.total_split_volume_atoms.saturating_add(vol);
            summary.total_split_outputs = summary
                .total_split_outputs
                .saturating_add(u64::from(mix_count));
        }
    }
    if summary.first_mix_height.is_none_or(|h| height < h) {
        summary.first_mix_height = Some(height);
    }
    if summary.last_mix_height.is_none_or(|h| height > h) {
        summary.last_mix_height = Some(height);
    }
}

fn apply_mix_event_remove(
    summary: &mut MixingSummary,
    kind: MixTxKind,
    denom_atoms: u64,
    mix_count: u32,
) {
    let vol = denom_atoms.saturating_mul(u64::from(mix_count));
    match kind {
        MixTxKind::CoinShuffle => {
            summary.total_mix_txs = summary.total_mix_txs.saturating_sub(1);
            summary.total_mix_volume_atoms = summary.total_mix_volume_atoms.saturating_sub(vol);
            summary.total_mix_outputs = summary
                .total_mix_outputs
                .saturating_sub(u64::from(mix_count));
            if let Some(di) = cspp_denom_index(denom_atoms) {
                summary.denom_tx_counts[di] = summary.denom_tx_counts[di].saturating_sub(1);
                summary.denom_output_counts[di] =
                    summary.denom_output_counts[di].saturating_sub(u64::from(mix_count));
            }
        }
        MixTxKind::MixedSplit => {
            summary.total_mixed_split_txs = summary.total_mixed_split_txs.saturating_sub(1);
            summary.total_split_volume_atoms = summary.total_split_volume_atoms.saturating_sub(vol);
            summary.total_split_outputs = summary
                .total_split_outputs
                .saturating_sub(u64::from(mix_count));
        }
    }
}

fn apply_daily_mix_event_add(
    daily: &mut DailyMixStats,
    kind: MixTxKind,
    denom_atoms: u64,
    mix_count: u32,
) {
    let vol = denom_atoms.saturating_mul(u64::from(mix_count));
    match kind {
        MixTxKind::CoinShuffle => {
            daily.mix_tx_count = daily.mix_tx_count.saturating_add(1);
            daily.mix_volume_atoms = daily.mix_volume_atoms.saturating_add(vol);
            daily.mix_outputs = daily.mix_outputs.saturating_add(u64::from(mix_count));
        }
        MixTxKind::MixedSplit => {
            daily.mixed_split_tx_count = daily.mixed_split_tx_count.saturating_add(1);
            daily.split_volume_atoms = daily.split_volume_atoms.saturating_add(vol);
            daily.split_outputs = daily.split_outputs.saturating_add(u64::from(mix_count));
        }
    }
}

fn apply_daily_mix_event_remove(
    daily: &mut DailyMixStats,
    kind: MixTxKind,
    denom_atoms: u64,
    mix_count: u32,
) {
    let vol = denom_atoms.saturating_mul(u64::from(mix_count));
    match kind {
        MixTxKind::CoinShuffle => {
            daily.mix_tx_count = daily.mix_tx_count.saturating_sub(1);
            daily.mix_volume_atoms = daily.mix_volume_atoms.saturating_sub(vol);
            daily.mix_outputs = daily.mix_outputs.saturating_sub(u64::from(mix_count));
        }
        MixTxKind::MixedSplit => {
            daily.mixed_split_tx_count = daily.mixed_split_tx_count.saturating_sub(1);
            daily.split_volume_atoms = daily.split_volume_atoms.saturating_sub(vol);
            daily.split_outputs = daily.split_outputs.saturating_sub(u64::from(mix_count));
        }
    }
}

fn undo_mix_tree_changes(
    height: u32,
    undo: &MixTreeUndo,
    mark_disapproved: bool,
    overlay: &mut BatchOverlay,
    mixing_summary: &mut MixingSummary,
) {
    let mut add_anon = 0u64;
    let mut add_cnt = 0u64;
    let mut add_tkt_atoms = 0u64;
    let mut add_tkt_cnt = 0u64;
    for &(txid, vout, val, orig_h, flags) in &undo.spent_mixed {
        add_anon = add_anon.saturating_add(val);
        add_cnt = add_cnt.saturating_add(1);
        if (flags & MIX_UTXO_FLAG_TICKET) != 0 {
            add_tkt_atoms = add_tkt_atoms.saturating_add(val);
            add_tkt_cnt = add_tkt_cnt.saturating_add(1);
        }
        let orig_tree = u8::from((flags & MIX_UTXO_FLAG_STAKE_TREE) != 0);
        if orig_h == height && (!mark_disapproved || orig_tree == 0) {
            continue;
        }
        overlay
            .mixed_utxos
            .insert_any((txid, vout), (val, orig_h, flags));
    }

    let mut sub_anon = 0u64;
    let mut sub_cnt = 0u64;
    let mut sub_tkt_atoms = 0u64;
    let mut sub_tkt_cnt = 0u64;
    for &(txid, vout, val, flags) in &undo.created_mixed {
        sub_anon = sub_anon.saturating_add(val);
        sub_cnt = sub_cnt.saturating_add(1);
        if (flags & MIX_UTXO_FLAG_TICKET) != 0 {
            sub_tkt_atoms = sub_tkt_atoms.saturating_add(val);
            sub_tkt_cnt = sub_tkt_cnt.saturating_add(1);
        }
        overlay.mixed_utxos.remove_blind((txid, vout));
    }

    mixing_summary.anonymity_set_atoms = mixing_summary
        .anonymity_set_atoms
        .saturating_add(add_anon)
        .saturating_sub(sub_anon);
    mixing_summary.mixed_utxo_count = mixing_summary
        .mixed_utxo_count
        .saturating_add(add_cnt)
        .saturating_sub(sub_cnt);
    mixing_summary.mixed_ticket_atoms = mixing_summary
        .mixed_ticket_atoms
        .saturating_add(add_tkt_atoms)
        .saturating_sub(sub_tkt_atoms);
    mixing_summary.mixed_ticket_count = mixing_summary
        .mixed_ticket_count
        .saturating_add(add_tkt_cnt)
        .saturating_sub(sub_tkt_cnt);

    for &(tx_index, kind, denom, count) in &undo.mix_events {
        overlay.mix_events.remove_blind((height, tx_index));
        apply_mix_event_remove(mixing_summary, kind, denom, count);
    }
}

fn refresh_mix_height_bounds(
    mixing_summary: &mut MixingSummary,
    mix_events_tbl: &Table<(u32, u32), &[u8]>,
) -> Result<()> {
    mixing_summary.first_mix_height = mix_events_tbl.first()?.map(|(k, _)| k.value().0);
    mixing_summary.last_mix_height = mix_events_tbl.last()?.map(|(k, _)| k.value().0);
    Ok(())
}

fn apply_swap_event_add(
    summary: &mut SwapSummary,
    height: u32,
    status: SwapStatus,
    direction: Option<SwapDirection>,
    amount_atoms: u64,
) {
    match status {
        SwapStatus::Redeemed => {
            summary.total_redeem_count = summary.total_redeem_count.saturating_add(1);
            summary.total_redeem_atoms = summary.total_redeem_atoms.saturating_add(amount_atoms);
            match direction {
                Some(SwapDirection::Buy) => {
                    summary.total_buy_count = summary.total_buy_count.saturating_add(1);
                    summary.total_buy_atoms = summary.total_buy_atoms.saturating_add(amount_atoms);
                }
                Some(SwapDirection::Sell) => {
                    summary.total_sell_count = summary.total_sell_count.saturating_add(1);
                    summary.total_sell_atoms =
                        summary.total_sell_atoms.saturating_add(amount_atoms);
                }
                None => {}
            }
        }
        SwapStatus::Refunded => {
            summary.total_refund_count = summary.total_refund_count.saturating_add(1);
            summary.total_refund_atoms = summary.total_refund_atoms.saturating_add(amount_atoms);
        }
    }
    if summary.first_swap_height.is_none_or(|h| height < h) {
        summary.first_swap_height = Some(height);
    }
    if summary.last_swap_height.is_none_or(|h| height > h) {
        summary.last_swap_height = Some(height);
    }
}

fn apply_swap_event_remove(
    summary: &mut SwapSummary,
    status: SwapStatus,
    direction: Option<SwapDirection>,
    amount_atoms: u64,
) {
    match status {
        SwapStatus::Redeemed => {
            summary.total_redeem_count = summary.total_redeem_count.saturating_sub(1);
            summary.total_redeem_atoms = summary.total_redeem_atoms.saturating_sub(amount_atoms);
            match direction {
                Some(SwapDirection::Buy) => {
                    summary.total_buy_count = summary.total_buy_count.saturating_sub(1);
                    summary.total_buy_atoms = summary.total_buy_atoms.saturating_sub(amount_atoms);
                }
                Some(SwapDirection::Sell) => {
                    summary.total_sell_count = summary.total_sell_count.saturating_sub(1);
                    summary.total_sell_atoms =
                        summary.total_sell_atoms.saturating_sub(amount_atoms);
                }
                None => {}
            }
        }
        SwapStatus::Refunded => {
            summary.total_refund_count = summary.total_refund_count.saturating_sub(1);
            summary.total_refund_atoms = summary.total_refund_atoms.saturating_sub(amount_atoms);
        }
    }
}

fn apply_daily_swap_event_add(
    daily: &mut DailySwapStats,
    status: SwapStatus,
    direction: Option<SwapDirection>,
    amount_atoms: u64,
) {
    match status {
        SwapStatus::Redeemed => {
            daily.redeem_count = daily.redeem_count.saturating_add(1);
            daily.redeem_atoms = daily.redeem_atoms.saturating_add(amount_atoms);
            match direction {
                Some(SwapDirection::Buy) => {
                    daily.buy_count = daily.buy_count.saturating_add(1);
                    daily.buy_atoms = daily.buy_atoms.saturating_add(amount_atoms);
                }
                Some(SwapDirection::Sell) => {
                    daily.sell_count = daily.sell_count.saturating_add(1);
                    daily.sell_atoms = daily.sell_atoms.saturating_add(amount_atoms);
                }
                None => {}
            }
        }
        SwapStatus::Refunded => {
            daily.refund_count = daily.refund_count.saturating_add(1);
            daily.refund_atoms = daily.refund_atoms.saturating_add(amount_atoms);
        }
    }
}

fn apply_daily_swap_event_remove(
    daily: &mut DailySwapStats,
    status: SwapStatus,
    direction: Option<SwapDirection>,
    amount_atoms: u64,
) {
    match status {
        SwapStatus::Redeemed => {
            daily.redeem_count = daily.redeem_count.saturating_sub(1);
            daily.redeem_atoms = daily.redeem_atoms.saturating_sub(amount_atoms);
            match direction {
                Some(SwapDirection::Buy) => {
                    daily.buy_count = daily.buy_count.saturating_sub(1);
                    daily.buy_atoms = daily.buy_atoms.saturating_sub(amount_atoms);
                }
                Some(SwapDirection::Sell) => {
                    daily.sell_count = daily.sell_count.saturating_sub(1);
                    daily.sell_atoms = daily.sell_atoms.saturating_sub(amount_atoms);
                }
                None => {}
            }
        }
        SwapStatus::Refunded => {
            daily.refund_count = daily.refund_count.saturating_sub(1);
            daily.refund_atoms = daily.refund_atoms.saturating_sub(amount_atoms);
        }
    }
}

fn undo_swap_block_events(
    height: u32,
    undo: &BlockSwapUndo,
    swap_daily_tbl: &Table<u32, &[u8]>,
    overlay: &mut BatchOverlay,
    swap_summary: &mut SwapSummary,
) -> Result<()> {
    for ev in &undo.events {
        overlay.swap_events.remove_blind((height, ev.event_idx));
        apply_swap_event_remove(swap_summary, ev.status, ev.direction, ev.amount_atoms);
    }
    let existing_day = overlay
        .swap_daily
        .get(undo.day, |d| {
            swap_daily_tbl
                .get(d)?
                .map(|v| decode(v.value()))
                .transpose()
        })?
        .copied();
    if let Some(mut daily) = existing_day {
        for ev in &undo.events {
            apply_daily_swap_event_remove(&mut daily, ev.status, ev.direction, ev.amount_atoms);
        }
        if daily.is_empty() {
            overlay.swap_daily.remove_blind(undo.day);
        } else {
            overlay.swap_daily.insert_any(undo.day, daily);
        }
    }
    Ok(())
}

fn refresh_swap_height_bounds(
    swap_summary: &mut SwapSummary,
    swap_events_tbl: &Table<(u32, u32), &[u8]>,
) -> Result<()> {
    swap_summary.first_swap_height = swap_events_tbl.first()?.map(|(k, _)| k.value().0);
    swap_summary.last_swap_height = swap_events_tbl.last()?.map(|(k, _)| k.value().0);
    Ok(())
}

fn record_addr_deltas(
    deltas: BTreeMap<AddrKey, TreeAddrDelta>,
    overlay: &mut BatchOverlay,
) -> Vec<AddrUndoDelta> {
    let mut undo_addr_deltas = Vec::with_capacity(deltas.len());
    for (ak, delta) in deltas {
        overlay.push_addr_step(
            ak,
            AddrStep::Connect {
                rec_atoms: delta.rec_atoms,
                sp_atoms: delta.sp_atoms,
                tx_count: delta.tx_keys.len() as u64,
                created_utxos: delta.created_utxos,
                spent_utxos: delta.spent_utxos,
            },
        );
        undo_addr_deltas.push((ak, delta.rec_atoms, delta.sp_atoms, delta.tx_keys));
    }
    undo_addr_deltas
}

fn undo_tree_changes(
    height: u32,
    undo: &TreeUndo,
    mark_disapproved: bool,
    tx_loc_tbl: &Table<&[u8], &[u8]>,
    overlay: &mut BatchOverlay,
) -> Result<()> {
    // 1. Update or remove `tx_loc` rows.
    for &txid in &undo.created_txids {
        if mark_disapproved {
            let existing = overlay
                .tx_loc
                .get(txid, |id| {
                    tx_loc_tbl
                        .get(id.as_slice())?
                        .map(|v| decode(v.value()))
                        .transpose()
                })?
                .cloned();
            if let Some(mut loc) = existing {
                loc.disapproved = true;
                overlay
                    .disapproved_tx_locs
                    .insert_any((txid, height), loc.clone());
                overlay.tx_loc.insert_any(txid, loc);
            }
        } else {
            overlay.tx_loc.remove_blind(txid);
        }
    }

    // 2. Restore UTXOs spent by this tree (skipping intra-block spends whose creator is
    //    also being undone so rolled-back outputs never reappear as phantom UTXOs; when
    //    disapproving only the regular tree, same-block stake outputs remain active and
    //    must be restored).
    for (txid, vout, utxo) in &undo.spent_utxos {
        overlay.spent_by.remove_blind((*txid, *vout));
        if utxo.height == height && (!mark_disapproved || utxo.tree == 0) {
            continue;
        }
        overlay.utxos.insert_any((*txid, *vout), utxo.clone());
        if let Some(ak) = utxo.addr_key {
            overlay
                .addr_utxos
                .insert_any((ak, *txid, *vout), utxo.value_atoms);
        }
    }

    // 3. Remove UTXOs created by this tree.
    for (txid, vout, addr_key) in &undo.created_utxos {
        overlay.utxos.remove_blind((*txid, *vout));
        if let Some(ak) = addr_key {
            overlay.addr_utxos.remove_blind((*ak, *txid, *vout));
        }
    }

    // 4. Reverse `addr_txs` and `addr_summary`.
    let mut utxo_counts: HashMap<AddrKey, (u64, u64)> =
        HashMap::with_capacity(undo.addr_deltas.len());
    for (_, _, addr_key) in &undo.created_utxos {
        if let Some(ak) = addr_key {
            let entry = utxo_counts.entry(*ak).or_default();
            entry.0 = entry.0.saturating_add(1);
        }
    }
    for (_, _, utxo) in &undo.spent_utxos {
        if let Some(ak) = utxo.addr_key {
            let entry = utxo_counts.entry(ak).or_default();
            entry.1 = entry.1.saturating_add(1);
        }
    }

    for (ak, rec_atoms, sp_atoms, tx_keys) in &undo.addr_deltas {
        for &(tree, tx_idx) in tx_keys {
            overlay.addr_txs.remove_blind((*ak, height, tree, tx_idx));
        }
        let (created_for_ak, spent_for_ak) = utxo_counts.get(ak).copied().unwrap_or((0, 0));
        overlay.push_addr_step(
            *ak,
            AddrStep::Undo {
                rec_atoms: *rec_atoms,
                sp_atoms: *sp_atoms,
                tx_count: tx_keys.len() as u64,
                created_utxos: created_for_ak,
                spent_utxos: spent_for_ak,
            },
        );
    }

    Ok(())
}

#[cfg(test)]
mod sbss_tests {
    use dcroxide_chainhash::Hash;
    use dcroxide_txscript::{
        OP_0, OP_CHECKSIG, OP_DATA_20, OP_DUP, OP_EQUALVERIFY, OP_HASH160, OP_RETURN, OP_SSTX,
        OP_SSTXCHANGE, ScriptBuilder,
    };
    use dcroxide_wire::{
        MsgBlock, MsgTx, NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX, OutPoint, TX_TREE_REGULAR, TxIn,
        TxOut, TxSerializeType,
    };
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn sbss_violation_table_covers_all_seven_grandfathered_blocks() {
        for height in [
            1_106_817, 1_106_831, 1_106_837, 1_106_854, 1_106_860, 1_107_195,
        ] {
            assert!(sbss_violation_txid(DcrNetwork::Mainnet, height).is_some());
            assert!(sbss_violation_txid(DcrNetwork::Testnet3, height).is_none());
        }
        assert!(sbss_violation_txid(DcrNetwork::Testnet3, 1_980_161).is_some());
        assert!(sbss_violation_txid(DcrNetwork::Mainnet, 1_980_161).is_none());
        assert!(sbss_violation_txid(DcrNetwork::Simnet, 1_106_817).is_none());
    }

    #[test]
    fn sbss_resurrection_chained_spends_and_rollback_preserve_utxos_and_addr_totals() {
        let make_p2pkh = |hash: [u8; 20]| {
            let mut s = vec![OP_DUP, OP_HASH160, OP_DATA_20];
            s.extend_from_slice(&hash);
            s.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
            s
        };
        let make_ticket = |spend_txid: [u8; 32], height: u32, in_val: i64, owner: [u8; 20]| {
            let p2pkh = make_p2pkh(owner);
            let mut sstx_pk = vec![OP_SSTX];
            sstx_pk.extend_from_slice(&p2pkh);
            let mut sstx_chg = vec![OP_SSTXCHANGE];
            sstx_chg.extend_from_slice(&p2pkh);

            let mut commit_data = Vec::with_capacity(30);
            commit_data.extend_from_slice(&owner);
            commit_data.extend_from_slice(&20_0000_0000u64.to_le_bytes());
            commit_data.extend_from_slice(&0u16.to_le_bytes());
            let commit_script = ScriptBuilder::new()
                .add_op(OP_RETURN)
                .add_data(&commit_data)
                .script()
                .unwrap();

            MsgTx {
                ser_type: TxSerializeType::Full,
                version: 1,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash(spend_txid),
                        index: 0,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: in_val,
                    block_height: height,
                    block_index: 0,
                    signature_script: vec![OP_0],
                }],
                tx_out: vec![
                    TxOut {
                        value: 20_0000_0000,
                        version: 0,
                        pk_script: sstx_pk,
                    },
                    TxOut {
                        value: 0,
                        version: 0,
                        pk_script: commit_script,
                    },
                    TxOut {
                        value: in_val - 20_0100_0000,
                        version: 0,
                        pk_script: sstx_chg,
                    },
                ],
                lock_time: 0,
                expiry: 0,
            }
        };

        for (prior_balance, prior_utxos, separate_batches) in [
            (0u64, 0u64, false),
            (10_0000_0000u64, 1u64, false),
            (10_0000_0000u64, 1u64, true),
        ] {
            let dir = tempdir().unwrap();
            let store = ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap();
            let owner = [0x33u8; 20];
            let stake_owner = [0x44u8; 20];
            let owner_p2pkh = make_p2pkh(owner);
            let (_, owner_ak_opt) = AddrKey::from_script(0, &owner_p2pkh, DcrNetwork::Mainnet);
            let owner_ak = owner_ak_opt.unwrap();

            let initial_totals = (prior_utxos > 0).then_some(AddrTotals {
                balance_atoms: prior_balance,
                received_atoms: prior_balance,
                spent_atoms: 0,
                tx_count: prior_utxos,
                utxo_count: prior_utxos,
            });
            if let Some(totals) = initial_totals {
                let txn = store.db.begin_write().unwrap();
                {
                    let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY).unwrap();
                    let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS).unwrap();
                    addr_summary_tbl
                        .insert(
                            owner_ak.as_bytes().as_slice(),
                            encode(&totals).unwrap().as_slice(),
                        )
                        .unwrap();
                    addr_utxos_tbl
                        .insert(
                            (owner_ak.as_bytes().as_slice(), [0x99u8; 32].as_slice(), 0),
                            prior_balance,
                        )
                        .unwrap();
                }
                txn.commit().unwrap();
            }

            // Block A (modeled on 1,106,817): regular tx A creates output 0 (50 DCR to owner);
            // same-block stake tx A spends (reg_tx_a, 0).
            let reg_tx_a = MsgTx {
                ser_type: TxSerializeType::Full,
                version: dcroxide_stake::TX_VERSION_TREASURY,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 50_0000_0000,
                    block_height: NULL_BLOCK_HEIGHT,
                    block_index: NULL_BLOCK_INDEX,
                    signature_script: vec![1, 2, 3, 4],
                }],
                tx_out: vec![TxOut {
                    value: 50_0000_0000,
                    version: 0,
                    pk_script: owner_p2pkh.clone(),
                }],
                lock_time: 0,
                expiry: 0,
            };
            let reg_txid_a = *reg_tx_a.tx_hash().as_bytes();
            let stake_tx_a = make_ticket(reg_txid_a, 1_106_817, 50_0000_0000, stake_owner);
            let stake_txid_a = *stake_tx_a.tx_hash().as_bytes();
            let mut hdr_a = DcrNetwork::Mainnet.params().genesis_block.header;
            hdr_a.height = 1_106_817;
            let blk_a = MsgBlock {
                header: hdr_a,
                transactions: vec![reg_tx_a],
                stransactions: vec![stake_tx_a],
            };

            // Block B (modeled on 1,106,831): coinbase + regular tx B spending Block A's
            // resurrected SBSS output (reg_txid_a, 0) and paying 49.99 DCR to owner; same-block
            // stake tx B spends (reg_txid_b, 0).
            let cb_b = MsgTx {
                ser_type: TxSerializeType::Full,
                version: dcroxide_stake::TX_VERSION_TREASURY,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 100_0000,
                    block_height: NULL_BLOCK_HEIGHT,
                    block_index: NULL_BLOCK_INDEX,
                    signature_script: vec![5, 6, 7, 8],
                }],
                tx_out: vec![TxOut {
                    value: 100_0000,
                    version: 0,
                    pk_script: make_p2pkh(stake_owner),
                }],
                lock_time: 0,
                expiry: 0,
            };
            let reg_tx_b = MsgTx {
                ser_type: TxSerializeType::Full,
                version: 1,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash(reg_txid_a),
                        index: 0,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 50_0000_0000,
                    block_height: 1_106_817,
                    block_index: 0,
                    signature_script: vec![OP_0],
                }],
                tx_out: vec![TxOut {
                    value: 49_9900_0000,
                    version: 0,
                    pk_script: owner_p2pkh.clone(),
                }],
                lock_time: 0,
                expiry: 0,
            };
            let cb_txid_b = *cb_b.tx_hash().as_bytes();
            let reg_txid_b = *reg_tx_b.tx_hash().as_bytes();
            let stake_tx_b = make_ticket(reg_txid_b, 1_106_831, 49_9900_0000, stake_owner);
            let stake_txid_b = *stake_tx_b.tx_hash().as_bytes();
            let mut hdr_b = hdr_a;
            hdr_b.height = 1_106_831;
            let blk_b = MsgBlock {
                header: hdr_b,
                transactions: vec![cb_b, reg_tx_b],
                stransactions: vec![stake_tx_b],
            };

            let (stake_undo_a, reg_undo_a, stake_undo_b, reg_undo_b) = if separate_batches {
                let (su_a, ru_a) = {
                    let txn = store.db.begin_write().unwrap();
                    let out = {
                        let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT).unwrap();
                        let mut hash_tbl = txn.open_table(HEIGHT_BY_HASH).unwrap();
                        let mut tx_loc_tbl = txn.open_table(TX_LOC).unwrap();
                        let mut utxos_tbl = txn.open_table(UTXOS).unwrap();
                        let mut spent_by_tbl = txn.open_table(SPENT_BY).unwrap();
                        let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY).unwrap();
                        let mut addr_txs_tbl = txn.open_table(ADDR_TXS).unwrap();
                        let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS).unwrap();
                        let mut treasury_events_tbl = txn.open_table(TREASURY_EVENTS).unwrap();
                        let mut vote_tallies_tbl = txn.open_table(VOTE_TALLIES).unwrap();
                        let mut chart_daily_tbl = txn.open_table(CHART_DAILY).unwrap();
                        let mut undo_tbl = txn.open_table(UNDO_LOG).unwrap();
                        let mut block_txids_tbl = txn.open_table(BLOCK_TXIDS).unwrap();
                        let mut block_final_state_tbl = txn.open_table(BLOCK_FINAL_STATE).unwrap();
                        let mut mixed_utxos_tbl = txn.open_table(MIXED_UTXOS).unwrap();
                        let mut mix_events_tbl = txn.open_table(MIX_EVENTS).unwrap();
                        let mut mix_daily_tbl = txn.open_table(MIX_DAILY).unwrap();
                        let mut mix_undo_tbl = txn.open_table(MIX_UNDO).unwrap();
                        let mut swap_events_tbl = txn.open_table(SWAP_EVENTS).unwrap();
                        let mut swap_daily_tbl = txn.open_table(SWAP_DAILY).unwrap();
                        let mut swap_undo_tbl = txn.open_table(SWAP_UNDO).unwrap();
                        let mut overlay = BatchOverlay::default();

                        let pre_a = preseed_sbss_output_for_txid(
                            1_106_817,
                            reg_txid_a,
                            &blk_a,
                            &[reg_txid_a],
                            true,
                            DcrNetwork::Mainnet,
                            &mut overlay,
                        );
                        let stake_a = connect_stake_tree(
                            1_106_817,
                            &blk_a,
                            &[stake_txid_a],
                            true,
                            DcrNetwork::Mainnet,
                            pre_a,
                            &utxos_tbl,
                            &mixed_utxos_tbl,
                            None,
                            &mut overlay,
                        )
                        .unwrap();
                        let mut dummy_swaps = SwapSummary::default();
                        let (reg_a, _, _, _, _, _) = connect_regular_tree(
                            1_106_817,
                            &blk_a,
                            &[reg_txid_a],
                            true,
                            DcrNetwork::Mainnet,
                            pre_a,
                            &blocks_tbl,
                            &utxos_tbl,
                            &mixed_utxos_tbl,
                            None,
                            &mut dummy_swaps,
                            &mut overlay,
                        )
                        .unwrap();
                        overlay
                            .flush(
                                &mut blocks_tbl,
                                &mut hash_tbl,
                                &mut tx_loc_tbl,
                                &mut utxos_tbl,
                                &mut spent_by_tbl,
                                &mut addr_summary_tbl,
                                &mut addr_txs_tbl,
                                &mut addr_utxos_tbl,
                                &mut treasury_events_tbl,
                                &mut vote_tallies_tbl,
                                &mut chart_daily_tbl,
                                &mut undo_tbl,
                                &mut block_txids_tbl,
                                &mut block_final_state_tbl,
                                &mut mixed_utxos_tbl,
                                &mut mix_events_tbl,
                                &mut mix_daily_tbl,
                                &mut mix_undo_tbl,
                                &mut swap_events_tbl,
                                &mut swap_daily_tbl,
                                &mut swap_undo_tbl,
                            )
                            .unwrap();
                        (stake_a.undo, reg_a)
                    };
                    txn.commit().unwrap();
                    out
                };

                // After Block A is flushed to redb: output 0 MUST be live & unspent, spent_by None.
                assert!(store.get_utxo(&Hash(reg_txid_a), 0).unwrap().is_some());
                assert!(store.get_spent_by(&Hash(reg_txid_a), 0).unwrap().is_none());
                let mid_tot = store.get_addr_summary(&owner_ak).unwrap().unwrap();
                assert_eq!(mid_tot.balance_atoms, prior_balance + 50_0000_0000);
                assert_eq!(mid_tot.utxo_count, prior_utxos + 1);

                // Connect Block B in a second redb transaction.
                let (su_b, ru_b) = {
                    let txn = store.db.begin_write().unwrap();
                    let out = {
                        let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT).unwrap();
                        let mut hash_tbl = txn.open_table(HEIGHT_BY_HASH).unwrap();
                        let mut tx_loc_tbl = txn.open_table(TX_LOC).unwrap();
                        let mut utxos_tbl = txn.open_table(UTXOS).unwrap();
                        let mut spent_by_tbl = txn.open_table(SPENT_BY).unwrap();
                        let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY).unwrap();
                        let mut addr_txs_tbl = txn.open_table(ADDR_TXS).unwrap();
                        let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS).unwrap();
                        let mut treasury_events_tbl = txn.open_table(TREASURY_EVENTS).unwrap();
                        let mut vote_tallies_tbl = txn.open_table(VOTE_TALLIES).unwrap();
                        let mut chart_daily_tbl = txn.open_table(CHART_DAILY).unwrap();
                        let mut undo_tbl = txn.open_table(UNDO_LOG).unwrap();
                        let mut block_txids_tbl = txn.open_table(BLOCK_TXIDS).unwrap();
                        let mut block_final_state_tbl = txn.open_table(BLOCK_FINAL_STATE).unwrap();
                        let mut mixed_utxos_tbl = txn.open_table(MIXED_UTXOS).unwrap();
                        let mut mix_events_tbl = txn.open_table(MIX_EVENTS).unwrap();
                        let mut mix_daily_tbl = txn.open_table(MIX_DAILY).unwrap();
                        let mut mix_undo_tbl = txn.open_table(MIX_UNDO).unwrap();
                        let mut swap_events_tbl = txn.open_table(SWAP_EVENTS).unwrap();
                        let mut swap_daily_tbl = txn.open_table(SWAP_DAILY).unwrap();
                        let mut swap_undo_tbl = txn.open_table(SWAP_UNDO).unwrap();
                        let mut overlay = BatchOverlay::default();

                        let pre_b = preseed_sbss_output_for_txid(
                            1_106_831,
                            reg_txid_b,
                            &blk_b,
                            &[cb_txid_b, reg_txid_b],
                            true,
                            DcrNetwork::Mainnet,
                            &mut overlay,
                        );
                        let stake_b = connect_stake_tree(
                            1_106_831,
                            &blk_b,
                            &[stake_txid_b],
                            true,
                            DcrNetwork::Mainnet,
                            pre_b,
                            &utxos_tbl,
                            &mixed_utxos_tbl,
                            None,
                            &mut overlay,
                        )
                        .unwrap();
                        let mut dummy_swaps = SwapSummary::default();
                        let (reg_b, _, _, _, _, _) = connect_regular_tree(
                            1_106_831,
                            &blk_b,
                            &[cb_txid_b, reg_txid_b],
                            true,
                            DcrNetwork::Mainnet,
                            pre_b,
                            &blocks_tbl,
                            &utxos_tbl,
                            &mixed_utxos_tbl,
                            None,
                            &mut dummy_swaps,
                            &mut overlay,
                        )
                        .unwrap();
                        overlay
                            .flush(
                                &mut blocks_tbl,
                                &mut hash_tbl,
                                &mut tx_loc_tbl,
                                &mut utxos_tbl,
                                &mut spent_by_tbl,
                                &mut addr_summary_tbl,
                                &mut addr_txs_tbl,
                                &mut addr_utxos_tbl,
                                &mut treasury_events_tbl,
                                &mut vote_tallies_tbl,
                                &mut chart_daily_tbl,
                                &mut undo_tbl,
                                &mut block_txids_tbl,
                                &mut block_final_state_tbl,
                                &mut mixed_utxos_tbl,
                                &mut mix_events_tbl,
                                &mut mix_daily_tbl,
                                &mut mix_undo_tbl,
                                &mut swap_events_tbl,
                                &mut swap_daily_tbl,
                                &mut swap_undo_tbl,
                            )
                            .unwrap();
                        (stake_b.undo, reg_b)
                    };
                    txn.commit().unwrap();
                    out
                };
                (su_a, ru_a, su_b, ru_b)
            } else {
                // Single multi-block batch covering both Block A and Block B in one overlay.
                let txn = store.db.begin_write().unwrap();
                let out = {
                    let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT).unwrap();
                    let mut hash_tbl = txn.open_table(HEIGHT_BY_HASH).unwrap();
                    let mut tx_loc_tbl = txn.open_table(TX_LOC).unwrap();
                    let mut utxos_tbl = txn.open_table(UTXOS).unwrap();
                    let mut spent_by_tbl = txn.open_table(SPENT_BY).unwrap();
                    let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY).unwrap();
                    let mut addr_txs_tbl = txn.open_table(ADDR_TXS).unwrap();
                    let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS).unwrap();
                    let mut treasury_events_tbl = txn.open_table(TREASURY_EVENTS).unwrap();
                    let mut vote_tallies_tbl = txn.open_table(VOTE_TALLIES).unwrap();
                    let mut chart_daily_tbl = txn.open_table(CHART_DAILY).unwrap();
                    let mut undo_tbl = txn.open_table(UNDO_LOG).unwrap();
                    let mut block_txids_tbl = txn.open_table(BLOCK_TXIDS).unwrap();
                    let mut block_final_state_tbl = txn.open_table(BLOCK_FINAL_STATE).unwrap();
                    let mut mixed_utxos_tbl = txn.open_table(MIXED_UTXOS).unwrap();
                    let mut mix_events_tbl = txn.open_table(MIX_EVENTS).unwrap();
                    let mut mix_daily_tbl = txn.open_table(MIX_DAILY).unwrap();
                    let mut mix_undo_tbl = txn.open_table(MIX_UNDO).unwrap();
                    let mut swap_events_tbl = txn.open_table(SWAP_EVENTS).unwrap();
                    let mut swap_daily_tbl = txn.open_table(SWAP_DAILY).unwrap();
                    let mut swap_undo_tbl = txn.open_table(SWAP_UNDO).unwrap();
                    let mut overlay = BatchOverlay::default();

                    let pre_a = preseed_sbss_output_for_txid(
                        1_106_817,
                        reg_txid_a,
                        &blk_a,
                        &[reg_txid_a],
                        true,
                        DcrNetwork::Mainnet,
                        &mut overlay,
                    );
                    let stake_a = connect_stake_tree(
                        1_106_817,
                        &blk_a,
                        &[stake_txid_a],
                        true,
                        DcrNetwork::Mainnet,
                        pre_a,
                        &utxos_tbl,
                        &mixed_utxos_tbl,
                        None,
                        &mut overlay,
                    )
                    .unwrap();
                    let mut dummy_swaps = SwapSummary::default();
                    let (reg_a, _, _, _, _, _) = connect_regular_tree(
                        1_106_817,
                        &blk_a,
                        &[reg_txid_a],
                        true,
                        DcrNetwork::Mainnet,
                        pre_a,
                        &blocks_tbl,
                        &utxos_tbl,
                        &mixed_utxos_tbl,
                        None,
                        &mut dummy_swaps,
                        &mut overlay,
                    )
                    .unwrap();
                    assert!(
                        overlay
                            .utxos
                            .get((reg_txid_a, 0), |_| Ok(None))
                            .unwrap()
                            .is_some(),
                        "regular tree must resurrect SBSS output 0 as unspent"
                    );
                    assert!(
                        overlay
                            .spent_by
                            .get((reg_txid_a, 0), |_| Ok(None))
                            .unwrap()
                            .is_none(),
                        "resurrected SBSS output 0 must not keep stale spent_by while live"
                    );

                    let pre_b = preseed_sbss_output_for_txid(
                        1_106_831,
                        reg_txid_b,
                        &blk_b,
                        &[cb_txid_b, reg_txid_b],
                        true,
                        DcrNetwork::Mainnet,
                        &mut overlay,
                    );
                    let stake_b = connect_stake_tree(
                        1_106_831,
                        &blk_b,
                        &[stake_txid_b],
                        true,
                        DcrNetwork::Mainnet,
                        pre_b,
                        &utxos_tbl,
                        &mixed_utxos_tbl,
                        None,
                        &mut overlay,
                    )
                    .unwrap();
                    let (reg_b, _, _, _, _, _) = connect_regular_tree(
                        1_106_831,
                        &blk_b,
                        &[cb_txid_b, reg_txid_b],
                        true,
                        DcrNetwork::Mainnet,
                        pre_b,
                        &blocks_tbl,
                        &utxos_tbl,
                        &mixed_utxos_tbl,
                        None,
                        &mut dummy_swaps,
                        &mut overlay,
                    )
                    .unwrap();

                    overlay
                        .flush(
                            &mut blocks_tbl,
                            &mut hash_tbl,
                            &mut tx_loc_tbl,
                            &mut utxos_tbl,
                            &mut spent_by_tbl,
                            &mut addr_summary_tbl,
                            &mut addr_txs_tbl,
                            &mut addr_utxos_tbl,
                            &mut treasury_events_tbl,
                            &mut vote_tallies_tbl,
                            &mut chart_daily_tbl,
                            &mut undo_tbl,
                            &mut block_txids_tbl,
                            &mut block_final_state_tbl,
                            &mut mixed_utxos_tbl,
                            &mut mix_events_tbl,
                            &mut mix_daily_tbl,
                            &mut mix_undo_tbl,
                            &mut swap_events_tbl,
                            &mut swap_daily_tbl,
                            &mut swap_undo_tbl,
                        )
                        .unwrap();
                    (stake_a.undo, reg_a, stake_b.undo, reg_b)
                };
                txn.commit().unwrap();
                out
            };

            // After Block B: (reg_txid_a, 0) was spent by reg_tx_b, while (reg_txid_b, 0) is live.
            assert!(store.get_utxo(&Hash(reg_txid_a), 0).unwrap().is_none());
            assert_eq!(
                store.get_spent_by(&Hash(reg_txid_a), 0).unwrap(),
                Some((Hash(reg_txid_b), 0))
            );
            assert!(store.get_utxo(&Hash(reg_txid_b), 0).unwrap().is_some());
            assert!(store.get_spent_by(&Hash(reg_txid_b), 0).unwrap().is_none());
            let after_b_tot = store.get_addr_summary(&owner_ak).unwrap().unwrap();
            assert_eq!(after_b_tot.balance_atoms, prior_balance + 49_9900_0000);
            assert_eq!(after_b_tot.utxo_count, prior_utxos + 1);
            assert_eq!(
                after_b_tot.received_atoms - after_b_tot.spent_atoms,
                after_b_tot.balance_atoms
            );

            // Roll back Block B (regular first, stake second) -> restores exact post-Block-A state.
            {
                let txn = store.db.begin_write().unwrap();
                {
                    let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT).unwrap();
                    let mut hash_tbl = txn.open_table(HEIGHT_BY_HASH).unwrap();
                    let mut tx_loc_tbl = txn.open_table(TX_LOC).unwrap();
                    let mut utxos_tbl = txn.open_table(UTXOS).unwrap();
                    let mut spent_by_tbl = txn.open_table(SPENT_BY).unwrap();
                    let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY).unwrap();
                    let mut addr_txs_tbl = txn.open_table(ADDR_TXS).unwrap();
                    let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS).unwrap();
                    let mut treasury_events_tbl = txn.open_table(TREASURY_EVENTS).unwrap();
                    let mut vote_tallies_tbl = txn.open_table(VOTE_TALLIES).unwrap();
                    let mut chart_daily_tbl = txn.open_table(CHART_DAILY).unwrap();
                    let mut undo_tbl = txn.open_table(UNDO_LOG).unwrap();
                    let mut block_txids_tbl = txn.open_table(BLOCK_TXIDS).unwrap();
                    let mut block_final_state_tbl = txn.open_table(BLOCK_FINAL_STATE).unwrap();
                    let mut mixed_utxos_tbl = txn.open_table(MIXED_UTXOS).unwrap();
                    let mut mix_events_tbl = txn.open_table(MIX_EVENTS).unwrap();
                    let mut mix_daily_tbl = txn.open_table(MIX_DAILY).unwrap();
                    let mut mix_undo_tbl = txn.open_table(MIX_UNDO).unwrap();
                    let mut swap_events_tbl = txn.open_table(SWAP_EVENTS).unwrap();
                    let mut swap_daily_tbl = txn.open_table(SWAP_DAILY).unwrap();
                    let mut swap_undo_tbl = txn.open_table(SWAP_UNDO).unwrap();
                    let mut overlay = BatchOverlay::default();

                    undo_tree_changes(1_106_831, &reg_undo_b, false, &tx_loc_tbl, &mut overlay)
                        .unwrap();
                    undo_tree_changes(1_106_831, &stake_undo_b, false, &tx_loc_tbl, &mut overlay)
                        .unwrap();
                    overlay
                        .flush(
                            &mut blocks_tbl,
                            &mut hash_tbl,
                            &mut tx_loc_tbl,
                            &mut utxos_tbl,
                            &mut spent_by_tbl,
                            &mut addr_summary_tbl,
                            &mut addr_txs_tbl,
                            &mut addr_utxos_tbl,
                            &mut treasury_events_tbl,
                            &mut vote_tallies_tbl,
                            &mut chart_daily_tbl,
                            &mut undo_tbl,
                            &mut block_txids_tbl,
                            &mut block_final_state_tbl,
                            &mut mixed_utxos_tbl,
                            &mut mix_events_tbl,
                            &mut mix_daily_tbl,
                            &mut mix_undo_tbl,
                            &mut swap_events_tbl,
                            &mut swap_daily_tbl,
                            &mut swap_undo_tbl,
                        )
                        .unwrap();
                }
                txn.commit().unwrap();
            }
            assert!(store.get_utxo(&Hash(reg_txid_a), 0).unwrap().is_some());
            assert!(store.get_spent_by(&Hash(reg_txid_a), 0).unwrap().is_none());
            assert!(store.get_utxo(&Hash(reg_txid_b), 0).unwrap().is_none());
            let after_rb_b = store.get_addr_summary(&owner_ak).unwrap().unwrap();
            assert_eq!(after_rb_b.balance_atoms, prior_balance + 50_0000_0000);
            assert_eq!(after_rb_b.utxo_count, prior_utxos + 1);

            // Roll back Block A -> zero phantom UTXOs and exact pre-Block-A AddrTotals.
            {
                let txn = store.db.begin_write().unwrap();
                {
                    let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT).unwrap();
                    let mut hash_tbl = txn.open_table(HEIGHT_BY_HASH).unwrap();
                    let mut tx_loc_tbl = txn.open_table(TX_LOC).unwrap();
                    let mut utxos_tbl = txn.open_table(UTXOS).unwrap();
                    let mut spent_by_tbl = txn.open_table(SPENT_BY).unwrap();
                    let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY).unwrap();
                    let mut addr_txs_tbl = txn.open_table(ADDR_TXS).unwrap();
                    let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS).unwrap();
                    let mut treasury_events_tbl = txn.open_table(TREASURY_EVENTS).unwrap();
                    let mut vote_tallies_tbl = txn.open_table(VOTE_TALLIES).unwrap();
                    let mut chart_daily_tbl = txn.open_table(CHART_DAILY).unwrap();
                    let mut undo_tbl = txn.open_table(UNDO_LOG).unwrap();
                    let mut block_txids_tbl = txn.open_table(BLOCK_TXIDS).unwrap();
                    let mut block_final_state_tbl = txn.open_table(BLOCK_FINAL_STATE).unwrap();
                    let mut mixed_utxos_tbl = txn.open_table(MIXED_UTXOS).unwrap();
                    let mut mix_events_tbl = txn.open_table(MIX_EVENTS).unwrap();
                    let mut mix_daily_tbl = txn.open_table(MIX_DAILY).unwrap();
                    let mut mix_undo_tbl = txn.open_table(MIX_UNDO).unwrap();
                    let mut swap_events_tbl = txn.open_table(SWAP_EVENTS).unwrap();
                    let mut swap_daily_tbl = txn.open_table(SWAP_DAILY).unwrap();
                    let mut swap_undo_tbl = txn.open_table(SWAP_UNDO).unwrap();
                    let mut overlay = BatchOverlay::default();

                    undo_tree_changes(1_106_817, &reg_undo_a, false, &tx_loc_tbl, &mut overlay)
                        .unwrap();
                    undo_tree_changes(1_106_817, &stake_undo_a, false, &tx_loc_tbl, &mut overlay)
                        .unwrap();
                    overlay
                        .flush(
                            &mut blocks_tbl,
                            &mut hash_tbl,
                            &mut tx_loc_tbl,
                            &mut utxos_tbl,
                            &mut spent_by_tbl,
                            &mut addr_summary_tbl,
                            &mut addr_txs_tbl,
                            &mut addr_utxos_tbl,
                            &mut treasury_events_tbl,
                            &mut vote_tallies_tbl,
                            &mut chart_daily_tbl,
                            &mut undo_tbl,
                            &mut block_txids_tbl,
                            &mut block_final_state_tbl,
                            &mut mixed_utxos_tbl,
                            &mut mix_events_tbl,
                            &mut mix_daily_tbl,
                            &mut mix_undo_tbl,
                            &mut swap_events_tbl,
                            &mut swap_daily_tbl,
                            &mut swap_undo_tbl,
                        )
                        .unwrap();
                }
                txn.commit().unwrap();
            }
            assert!(
                store.get_utxo(&Hash(reg_txid_a), 0).unwrap().is_none(),
                "SBSS rollback must not leave phantom regular output"
            );
            assert!(store.get_utxo(&Hash(stake_txid_a), 0).unwrap().is_none());
            assert!(store.get_utxo(&Hash(stake_txid_a), 2).unwrap().is_none());
            assert_eq!(store.get_addr_summary(&owner_ak).unwrap(), initial_totals);
        }
    }

    #[test]
    fn rollback_reconciles_legacy_prefix_sbss_undo_addr_totals() {
        let sbss_height = SBSS_VIOLATIONS_MAINNET[0].0;
        let sbss_txid = SBSS_VIOLATIONS_MAINNET[0].1;
        let sbss_val = 50_0000_0000u64;

        for (prior_balance, prior_utxos) in [(0u64, 0u64), (10_0000_0000u64, 1u64)] {
            let dir = tempdir().unwrap();
            let store = ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap();

            let owner = [0x61u8; 20];
            let mut p2pkh = vec![OP_DUP, OP_HASH160, OP_DATA_20];
            p2pkh.extend_from_slice(&owner);
            p2pkh.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
            let (_, ak_opt) = AddrKey::from_script(0, &p2pkh, DcrNetwork::Mainnet);
            let ak = ak_opt.unwrap();

            let base_blob = store.blobs.append_raw_bytes(b"parent-blk").unwrap();
            let sbss_blob = store.blobs.append_raw_bytes(b"sbss-blk").unwrap();
            let parent_meta = BlockMeta {
                height: sbss_height - 1,
                hash: [0x11u8; 32],
                prev_hash: [0x10u8; 32],
                merkle_root: [0u8; 32],
                stake_root: [0u8; 32],
                version: 1,
                time: 1_700_000_000,
                bits: 0x1b01_ffff,
                sbits: 100_0000_0000,
                pool_size: 40_960,
                voters: 5,
                fresh_stake: 0,
                revocations: 0,
                vote_bits: 1,
                stake_version: 11,
                pow_era: PowEra::Blake3,
                nonce: 1,
                size: base_blob.raw_len,
                regular_tx_count: 1,
                stake_tx_count: 0,
                total_out_atoms: 0,
                total_fees_atoms: 0,
                pow_subsidy_atoms: 0,
                pos_subsidy_atoms: 0,
                treasury_subsidy_atoms: 0,
                approves_parent: true,
                regular_disapproved: false,
                blob: base_blob,
            };
            let sbss_meta = BlockMeta {
                height: sbss_height,
                hash: [0x22u8; 32],
                prev_hash: parent_meta.hash,
                blob: sbss_blob,
                ..parent_meta.clone()
            };

            // Simulate state written by the pre-fix binary at 1,106,817:
            // - stake_undo spent (sbss_txid, 0) without recording it in stake_undo.created_utxos,
            //   clamping balance/utxo_count if prior < sbss_val
            // - regular_undo created (sbss_txid, 0) in created_utxos and addr_deltas without
            //   inserting it into utxos/addr_utxos
            let legacy_totals = AddrTotals {
                balance_atoms: prior_balance
                    .saturating_sub(sbss_val)
                    .saturating_add(sbss_val),
                received_atoms: prior_balance + sbss_val,
                spent_atoms: sbss_val,
                tx_count: prior_utxos + 2,
                utxo_count: prior_utxos.saturating_sub(1).saturating_add(1),
            };
            let legacy_undo = BlockUndo {
                block_hash: sbss_meta.hash,
                day: sbss_meta.time / 86_400,
                size: sbss_meta.size,
                disapproved_parent: false,
                regular_undo: TreeUndo {
                    tx_count: 1,
                    total_fees_atoms: 0,
                    issued_atoms: 0,
                    created_txids: vec![sbss_txid],
                    created_utxos: vec![(sbss_txid, 0, Some(ak))],
                    spent_utxos: Vec::new(),
                    addr_deltas: vec![(ak, sbss_val, 0, vec![(0, 0)])],
                },
                stake_undo: TreeUndo {
                    tx_count: 1,
                    total_fees_atoms: 0,
                    issued_atoms: 0,
                    created_txids: vec![[0xaa; 32]],
                    created_utxos: Vec::new(),
                    spent_utxos: vec![(
                        sbss_txid,
                        0,
                        UtxoEntry {
                            value_atoms: sbss_val,
                            height: sbss_height,
                            tree: 0,
                            tx_kind: TxKind::Regular,
                            script_kind: crate::types::ScriptKind::P2pkhEcdsa,
                            addr_key: Some(ak),
                        },
                    )],
                    addr_deltas: vec![(ak, 0, sbss_val, vec![(1, 0)])],
                },
                votes_cast: Vec::new(),
                treasury_event_indices: Vec::new(),
                treasury_delta: (0, 0, 0, 0, 0, 0, 0),
                stake_counts: (1, 0, 0),
            };

            let txn = store.db.begin_write().unwrap();
            {
                let mut meta_tbl = txn.open_table(META).unwrap();
                let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT).unwrap();
                let mut undo_tbl = txn.open_table(UNDO_LOG).unwrap();
                let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY).unwrap();
                let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS).unwrap();

                blocks_tbl
                    .insert(sbss_height - 1, encode(&parent_meta).unwrap().as_slice())
                    .unwrap();
                blocks_tbl
                    .insert(sbss_height, encode(&sbss_meta).unwrap().as_slice())
                    .unwrap();
                undo_tbl
                    .insert(sbss_height, encode(&legacy_undo).unwrap().as_slice())
                    .unwrap();
                addr_summary_tbl
                    .insert(
                        ak.as_bytes().as_slice(),
                        encode(&legacy_totals).unwrap().as_slice(),
                    )
                    .unwrap();
                if prior_utxos > 0 {
                    addr_utxos_tbl
                        .insert(
                            (ak.as_bytes().as_slice(), [0x77u8; 32].as_slice(), 0),
                            prior_balance,
                        )
                        .unwrap();
                }
                let summary = ChainSummary {
                    indexed_height: Some(sbss_height),
                    indexed_hash: sbss_meta.hash,
                    ..ChainSummary::default()
                };
                meta_tbl
                    .insert(META_KEY_SUMMARY, encode(&summary).unwrap().as_slice())
                    .unwrap();
            }
            txn.commit().unwrap();

            let rolled = store.rollback_to_height(sbss_height - 1).unwrap();
            assert_eq!(rolled.indexed_height, Some(sbss_height - 1));
            if prior_utxos == 0 {
                assert_eq!(
                    store.get_addr_summary(&ak).unwrap(),
                    None,
                    "rolling back legacy pre-fix SBSS block must not leave phantom address row"
                );
            } else {
                let reconciled = store.get_addr_summary(&ak).unwrap().unwrap();
                assert_eq!(reconciled.balance_atoms, prior_balance);
                assert_eq!(reconciled.utxo_count, prior_utxos);
                assert_eq!(reconciled.received_atoms, prior_balance);
                assert_eq!(reconciled.spent_atoms, 0);
                assert_eq!(reconciled.tx_count, prior_utxos);
            }
        }
    }

    #[test]
    fn failed_batch_rewinds_blob_store_and_reopen_reclaims_orphaned_tail() {
        let dir = tempdir().unwrap();
        let genesis = DcrNetwork::Mainnet.params().genesis_block.clone();
        let mut blk1 = MsgBlock {
            header: genesis.header,
            transactions: Vec::new(),
            stransactions: Vec::new(),
        };
        blk1.header.version = 1;
        blk1.header.prev_block = genesis.block_hash();
        blk1.header.height = 1;
        blk1.header.timestamp = genesis.header.timestamp + 300;
        blk1.header.vote_bits = 1;

        let committed_len = {
            let store = ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap();
            store
                .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
                .unwrap();

            let seg0 = dir.path().join("blocks").join("blk00000.dat");
            let len_before = fs::metadata(&seg0).unwrap().len();

            // Block 2 spending a missing UTXO must abort the redb batch AND rewind blk00000.dat.
            let bad_tx = MsgTx {
                ser_type: TxSerializeType::Full,
                version: 1,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash([0xde; 32]),
                        index: 0,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 1_0000_0000,
                    block_height: 1,
                    block_index: 0,
                    signature_script: vec![OP_0],
                }],
                tx_out: vec![TxOut {
                    value: 9999_0000,
                    version: 0,
                    pk_script: vec![0x51],
                }],
                lock_time: 0,
                expiry: 0,
            };
            let mut blk2 = blk1.clone();
            blk2.header.prev_block = blk1.block_hash();
            blk2.header.height = 2;
            blk2.header.timestamp = blk1.header.timestamp + 300;
            blk2.transactions = vec![bad_tx.clone(), bad_tx];

            let err = store.connect_blocks_batch(&[(2, &blk2)]).unwrap_err();
            assert!(matches!(err, DbError::Invariant(_)));
            assert_eq!(
                fs::metadata(&seg0).unwrap().len(),
                len_before,
                "failed connect_blocks_batch must rewind BlockBlobStore to pre-batch length"
            );
            len_before
        };

        // Simulate orphaned tail bytes + orphaned blk00001.dat left behind by an earlier retry loop.
        let seg0 = dir.path().join("blocks").join("blk00000.dat");
        let seg1 = dir.path().join("blocks").join("blk00001.dat");
        {
            let mut f = OpenOptions::new().append(true).open(&seg0).unwrap();
            f.write_all(b"orphaned retry tail bytes").unwrap();
        }
        fs::write(&seg1, b"orphaned retry segment file").unwrap();

        let reopened = ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap();
        assert!(
            !seg1.exists(),
            "ChainStore::open must remove unreferenced higher block segments"
        );
        assert_eq!(
            fs::metadata(&seg0).unwrap().len(),
            committed_len,
            "ChainStore::open must truncate orphaned trailing bytes in active block segment"
        );
        assert_eq!(
            reopened.read_block(1).unwrap().unwrap().block_hash(),
            blk1.block_hash()
        );
    }

    #[test]
    fn spv_headers_slab_backfills_and_handles_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap();

        // Empty DB still serves genesis at height 0.
        let gen_only = store.read_raw_headers_batch(0, 10).unwrap();
        assert_eq!(gen_only.len(), RAW_HEADER_LEN);
        assert_eq!(
            gen_only.as_slice(),
            DcrNetwork::Mainnet
                .params()
                .genesis_block
                .header
                .serialize()
        );

        // Connect genesis + 5 synthetic blocks.
        let genesis = DcrNetwork::Mainnet.params().genesis_block.clone();
        let base_hdr = genesis.header;
        let mut prev = genesis.header.block_hash();
        let mut chain_blocks = vec![(0u32, genesis)];
        for h in 1..=5u32 {
            let mut blk = MsgBlock {
                header: base_hdr,
                transactions: Vec::new(),
                stransactions: Vec::new(),
            };
            blk.header.version = 1;
            blk.header.prev_block = prev;
            blk.header.height = h;
            blk.header.timestamp = 1_454_954_400 + h * 300;
            blk.header.bits = 0x1b01_ffff;
            blk.header.nonce = h * 17;
            blk.header.vote_bits = 1;
            prev = blk.header.block_hash();
            chain_blocks.push((h, blk));
        }
        let refs: Vec<(u32, &MsgBlock)> = chain_blocks.iter().map(|(h, b)| (*h, b)).collect();
        store.connect_blocks_batch(&refs).unwrap();

        let all = store
            .read_raw_headers_batch(0, MAX_RAW_HEADERS_BATCH)
            .unwrap();
        assert_eq!(all.len(), 6 * RAW_HEADER_LEN);
        for (h, blk) in &chain_blocks {
            let off = (*h as usize) * RAW_HEADER_LEN;
            assert_eq!(&all[off..off + RAW_HEADER_LEN], &blk.header.serialize());
        }

        // Simulate existing production DB upgrade (empty spv_headers.dat) -> lazy backfill.
        {
            let f = store.spv_headers.lock().unwrap();
            f.set_len(0).unwrap();
        }
        let refilled = store.read_raw_headers_batch(2, 4).unwrap();
        assert_eq!(refilled.len(), 4 * RAW_HEADER_LEN);
        assert_eq!(
            &refilled[..RAW_HEADER_LEN],
            &chain_blocks[2].1.header.serialize()
        );
        assert_eq!(
            &refilled[3 * RAW_HEADER_LEN..],
            &chain_blocks[5].1.header.serialize()
        );

        // Rollback to height 3 truncates spv_headers.dat cleanly.
        store.rollback_to_height(3).unwrap();
        let after_rb = store.read_raw_headers_batch(0, 10).unwrap();
        assert_eq!(after_rb.len(), 4 * RAW_HEADER_LEN);
        assert_eq!(store.read_raw_headers_batch(4, 10).unwrap().len(), 0);

        // Reconnect an alternate block 4 with a different nonce -> slab reflects new tip.
        let mut alt4 = MsgBlock {
            header: base_hdr,
            transactions: Vec::new(),
            stransactions: Vec::new(),
        };
        alt4.header.version = 1;
        alt4.header.prev_block = chain_blocks[3].1.header.block_hash();
        alt4.header.height = 4;
        alt4.header.timestamp = 1_454_954_400 + 4 * 300;
        alt4.header.bits = 0x1b01_ffff;
        alt4.header.nonce = 99_999;
        alt4.header.vote_bits = 1;
        store.connect_blocks_batch(&[(4, &alt4)]).unwrap();
        let got4 = store.read_raw_headers_batch(4, 1).unwrap();
        assert_eq!(got4.as_slice(), &alt4.header.serialize());
    }

    #[test]
    fn durable_header_commit_flushes_dirty_block_blobs() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap();
        let genesis = DcrNetwork::Mainnet.params().genesis_block.clone();
        let gen_hash = genesis.header.block_hash();
        let prepared = PreparedBlock::new(0, genesis.clone(), *gen_hash.as_bytes(), None).unwrap();

        // Non-durable block connect marks blobs dirty without fsyncing yet.
        store
            .connect_prepared_blocks_batch(&[prepared], false, false)
            .unwrap();
        assert_eq!(store.blob_sync_count(), 0);

        // A subsequent durable header commit must fsync dirty block blobs before redb commits.
        let hdr = HeaderMeta {
            height: 0,
            hash: *gen_hash.as_bytes(),
            prev_hash: *genesis.header.prev_block.as_bytes(),
            merkle_root: *genesis.header.merkle_root.as_bytes(),
            stake_root: *genesis.header.stake_root.as_bytes(),
            version: genesis.header.version,
            time: genesis.header.timestamp,
            bits: genesis.header.bits,
            sbits: genesis.header.sbits,
            pool_size: genesis.header.pool_size,
            voters: genesis.header.voters,
            fresh_stake: genesis.header.fresh_stake,
            revocations: genesis.header.revocations,
            stake_version: genesis.header.stake_version,
            vote_bits: genesis.header.vote_bits,
            size: genesis.header.size,
            pow_era: PowEra::Blake256,
            chain_work: [0u8; 32],
        };
        store.put_headers_batch(&[(0, hdr)]).unwrap();
        assert_eq!(store.blob_sync_count(), 1);

        // Once clean, another durable commit must not perform redundant blob fsyncs.
        store.flush_durable().unwrap();
        assert_eq!(store.blob_sync_count(), 1);
    }
}
