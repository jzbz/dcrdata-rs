//! Parallel multi-peer P2P block downloader, pre/post-DCP-0005 merkle verifier,
//! sequential indexer bridge, and reorg reconciler.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dcrdata_db::{ChainStore, ChainSummary, DcrNetwork, PreparedBlock, TxKind, classify_tx};
use dcroxide_chainhash::Hash;
use dcroxide_wire::{InvType, InvVect, Message, MsgBlock, MsgGetData, MsgNotFound};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::SyncStatus;
use crate::error::{Result, SyncError};
use crate::live::{LiveEvent, TxBroadcaster};
use crate::mempool::Mempool;
use crate::peer_pool::{bulk_sync_peer_config, connect_peer_with_config};

/// Maximum unrequested `Message::Block` frames tolerated from a peer during a single chunk fetch.
const MAX_UNEXPECTED_BLOCKS_PER_CHUNK: usize = 2;
/// Maximum non-block P2P frames tolerated from a peer during a single chunk fetch.
const MAX_NON_BLOCK_FRAMES_PER_CHUNK: usize = 64;
/// Maximum blocks committed non-durably during IBD before forcing a paired blob + `redb` fsync.
const IBD_DURABLE_INTERVAL_BLOCKS: usize = 8_192;
/// Maximum per-candidate TCP dial + handshake timeout so one blackholed peer does not stall a worker.
const MAX_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// Cooldown applied to a candidate peer after a dial/fetch failure before retrying it.
const CANDIDATE_COOLDOWN: Duration = Duration::from_secs(30);

type FailedPeers = Arc<std::sync::Mutex<HashMap<SocketAddr, Instant>>>;

/// Tuning parameters for parallel block downloading and batch indexing.
#[derive(Debug, Clone)]
pub struct BlockSyncConfig {
    /// Number of concurrent P2P block-download worker tasks.
    pub workers: usize,
    /// Number of blocks requested per `getdata` message.
    pub chunk_size: usize,
    /// Number of contiguous blocks committed per `redb` transaction during IBD.
    pub ibd_batch_size: usize,
    /// Maximum out-of-order verified blocks buffered in memory ahead of the indexer.
    pub max_buffered_blocks: usize,
    /// Per-operation peer I/O timeout.
    pub peer_timeout: Duration,
}

impl Default for BlockSyncConfig {
    fn default() -> Self {
        Self {
            workers: 6,
            chunk_size: 64,
            ibd_batch_size: 512,
            max_buffered_blocks: 1024,
            peer_timeout: Duration::from_secs(20),
        }
    }
}

/// Validates a downloaded Decred [`MsgBlock`]'s hash, height, serialized size,
/// transaction merkle roots (pre-DCP-0005 separate regular+stake roots or DCP-0005
/// combined merkle root), coinbase placement, per-tx sanity, stake tree types,
/// TSpend Schnorr signature against sanctioned Pi keys, and header stake counters.
pub fn verify_block_integrity(
    block: &MsgBlock,
    expected_height: u32,
    expected_hash: Hash,
    network: DcrNetwork,
) -> Result<()> {
    let actual_hash = block.block_hash();
    if actual_hash != expected_hash {
        return Err(SyncError::Protocol(format!(
            "block hash mismatch at height {expected_height}: expected {expected_hash}, got {actual_hash}"
        )));
    }
    if block.header.height != expected_height {
        return Err(SyncError::Protocol(format!(
            "block header height mismatch: expected {expected_height}, got {}",
            block.header.height
        )));
    }
    if expected_height > 0 {
        let actual_size = block.serialize_size() as u32;
        if block.header.size != actual_size {
            return Err(SyncError::Protocol(format!(
                "block size mismatch at height {expected_height}: header says {}, actual {actual_size}",
                block.header.size
            )));
        }
    }

    if network.is_dcp0005_active(expected_height) {
        let combined = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
            &block.transactions,
            &block.stransactions,
        );
        if combined != block.header.merkle_root {
            return Err(SyncError::Protocol(format!(
                "DCP-0005 combined merkle root mismatch at height {expected_height}: header {}, computed {combined}",
                block.header.merkle_root
            )));
        }
    } else {
        let reg_root = dcroxide_standalone::calc_tx_tree_merkle_root(&block.transactions);
        if reg_root != block.header.merkle_root {
            return Err(SyncError::Protocol(format!(
                "regular merkle root mismatch at height {expected_height}: header {}, computed {reg_root}",
                block.header.merkle_root
            )));
        }
        let stake_root = dcroxide_standalone::calc_tx_tree_merkle_root(&block.stransactions);
        if stake_root != block.header.stake_root {
            return Err(SyncError::Protocol(format!(
                "stake merkle root mismatch at height {expected_height}: header {}, computed {stake_root}",
                block.header.stake_root
            )));
        }
    }

    if expected_height > 0 {
        let params = network.params();
        let max_tx_size = params.max_tx_size as u64;
        let treasury_active = network.is_treasury_active(expected_height);

        if block.transactions.is_empty() {
            return Err(SyncError::Protocol(format!(
                "block {expected_height} has no regular transactions (missing coinbase)"
            )));
        }
        if !dcroxide_standalone::is_coin_base_tx(&block.transactions[0], treasury_active) {
            return Err(SyncError::Protocol(format!(
                "block {expected_height} transactions[0] is not a valid coinbase"
            )));
        }
        for (idx, tx) in block.transactions.iter().enumerate() {
            dcroxide_standalone::check_transaction_sanity(tx, max_tx_size).map_err(|e| {
                SyncError::Protocol(format!(
                    "block {expected_height} regular tx[{idx}] failed sanity check: {e}"
                ))
            })?;
            if idx > 0 && dcroxide_standalone::is_coin_base_tx(tx, treasury_active) {
                return Err(SyncError::Protocol(format!(
                    "block {expected_height} regular tx[{idx}] is an unexpected coinbase"
                )));
            }
        }

        let mut voters = 0u32;
        let mut fresh_stake = 0u32;
        let mut revocations = 0u32;
        for (idx, stx) in block.stransactions.iter().enumerate() {
            dcroxide_standalone::check_transaction_sanity(stx, max_tx_size).map_err(|e| {
                SyncError::Protocol(format!(
                    "block {expected_height} stake tx[{idx}] failed sanity check: {e}"
                ))
            })?;
            match classify_tx(stx, 1, idx as u32, treasury_active) {
                TxKind::Vote => voters = voters.saturating_add(1),
                TxKind::Ticket => fresh_stake = fresh_stake.saturating_add(1),
                TxKind::Revocation => revocations = revocations.saturating_add(1),
                TxKind::TreasuryBase => {
                    if !treasury_active || idx != 0 {
                        return Err(SyncError::Protocol(format!(
                            "block {expected_height} stake tx[{idx}] unexpected treasurybase"
                        )));
                    }
                }
                TxKind::TreasuryAdd => {
                    if !treasury_active {
                        return Err(SyncError::Protocol(format!(
                            "block {expected_height} stake tx[{idx}] treasuryadd before activation"
                        )));
                    }
                }
                TxKind::TreasurySpend => {
                    if !treasury_active {
                        return Err(SyncError::Protocol(format!(
                            "block {expected_height} stake tx[{idx}] tspend before activation"
                        )));
                    }
                    let (sig_bytes, pub_key) = dcroxide_stake::check_tspend(stx).map_err(|e| {
                        SyncError::Protocol(format!(
                            "block {expected_height} stake tx[{idx}] invalid tspend: {e}"
                        ))
                    })?;
                    if !params.pi_key_exists(&pub_key) {
                        return Err(SyncError::Protocol(format!(
                            "block {expected_height} stake tx[{idx}] tspend uses unrecognized Pi key"
                        )));
                    }
                    let sig_hash = dcroxide_txscript::calc_signature_hash_checked(
                        &[],
                        dcroxide_txscript::SIG_HASH_ALL,
                        stx,
                        0,
                    )
                    .map_err(|e| {
                        SyncError::Protocol(format!(
                            "block {expected_height} stake tx[{idx}] tspend sighash error: {e}"
                        ))
                    })?;
                    let sig = dcroxide_dcrec::secp256k1::schnorr::parse_signature(&sig_bytes)
                        .map_err(|e| {
                            SyncError::Protocol(format!(
                                "block {expected_height} stake tx[{idx}] tspend bad signature: {e}"
                            ))
                        })?;
                    let pk = dcroxide_dcrec::secp256k1::schnorr::parse_pub_key(&pub_key).map_err(
                        |e| {
                            SyncError::Protocol(format!(
                                "block {expected_height} stake tx[{idx}] tspend bad pubkey: {e}"
                            ))
                        },
                    )?;
                    if !sig.verify(&sig_hash, &pk) {
                        return Err(SyncError::Protocol(format!(
                            "block {expected_height} stake tx[{idx}] tspend Schnorr signature failed"
                        )));
                    }
                }
                TxKind::Regular | TxKind::Coinbase => {
                    return Err(SyncError::Protocol(format!(
                        "block {expected_height} stake tx[{idx}] is not a valid stake transaction"
                    )));
                }
            }
        }

        if voters != u32::from(block.header.voters)
            || fresh_stake != u32::from(block.header.fresh_stake)
            || revocations != u32::from(block.header.revocations)
        {
            return Err(SyncError::Protocol(format!(
                "block {expected_height} stake counts mismatch: header ({},{},{}) != body ({voters},{fresh_stake},{revocations})",
                block.header.voters, block.header.fresh_stake, block.header.revocations
            )));
        }
    }
    Ok(())
}

/// Ensures genesis block (height `0`) is indexed if `chain.redb` has no blocks yet.
pub fn ensure_genesis_block(store: &ChainStore) -> Result<()> {
    let summary = store.chain_summary()?;
    if summary.indexed_height.is_some() {
        return Ok(());
    }
    let genesis = &store.network().params().genesis_block;
    store.connect_blocks_batch(&[(0, genesis)])?;
    info!("indexed genesis block 0 ({})", genesis.block_hash());
    Ok(())
}

/// Reconciles the indexed chain against the verified header chain, rolling back
/// via `undo_log` if a reorg moved the canonical header tip onto a different branch.
pub fn reconcile_reorg(store: &ChainStore) -> Result<Option<u32>> {
    let summary = store.chain_summary()?;
    let (Some(indexed_h), Some(header_h)) = (summary.indexed_height, summary.header_height) else {
        return Ok(None);
    };

    let check_h = indexed_h.min(header_h);
    let indexed_matches = match (store.get_block_meta(check_h)?, store.get_header(check_h)?) {
        (Some(b), Some(h)) => b.hash == h.hash,
        _ => false,
    };
    if indexed_h <= header_h && indexed_matches {
        return Ok(None);
    }

    let mut ancestor = check_h;
    loop {
        if let (Some(b), Some(h)) = (store.get_block_meta(ancestor)?, store.get_header(ancestor)?)
            && b.hash == h.hash
        {
            break;
        }
        if ancestor == 0 {
            return Err(SyncError::Protocol(
                "genesis block hash mismatch between indexed blocks and headers".into(),
            ));
        }
        ancestor -= 1;
    }

    warn!(
        "reorg detected: rolling back indexed chain from height {indexed_h} to common ancestor {ancestor}"
    );
    store.rollback_to_height(ancestor)?;
    Ok(Some(ancestor))
}

struct BatchCommitOutcome {
    summary: ChainSummary,
    confirmed_txids: Vec<Hash>,
    live_events: Vec<LiveEvent>,
}

enum IndexerCmd {
    PrepareSync {
        reply: oneshot::Sender<Result<()>>,
    },
    ConnectBatch {
        blocks: Vec<PreparedBlock>,
        collect_txids: bool,
        collect_events: bool,
        durable: bool,
        reply: oneshot::Sender<Result<BatchCommitOutcome>>,
    },
    FlushDurable {
        reply: oneshot::Sender<Result<()>>,
    },
}

struct IndexerHandle {
    tx: Option<std::sync::mpsc::SyncSender<IndexerCmd>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for IndexerHandle {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Persistent dedicated OS thread executing synchronous [`ChainStore`] block commits.
///
/// Pinning all `redb` batch writes and page-cache evictions to one long-lived OS thread
/// prevents Tokio work-stealing migrations from multiplying `4 KiB` `Arc<[u8]>` page
/// allocations across per-thread allocator heaps and keeps async worker threads unblocked.
pub(crate) struct BlockIndexer {
    store: Arc<ChainStore>,
    worker: std::sync::Mutex<Option<IndexerHandle>>,
}

impl BlockIndexer {
    pub(crate) fn new(store: Arc<ChainStore>) -> Self {
        Self {
            store,
            worker: std::sync::Mutex::new(None),
        }
    }

    fn send(&self, cmd: IndexerCmd) -> Result<()> {
        let mut guard = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let needs_spawn = match guard.as_ref() {
            None => true,
            Some(h) => h
                .join
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished),
        };
        if needs_spawn {
            let (tx, rx) = std::sync::mpsc::sync_channel::<IndexerCmd>(1);
            let store = Arc::clone(&self.store);
            let join = std::thread::Builder::new()
                .name("dcrdata-indexer".into())
                .spawn(move || run_indexer_thread(&store, rx))
                .map_err(SyncError::Io)?;
            *guard = Some(IndexerHandle {
                tx: Some(tx),
                join: Some(join),
            });
        }
        let sender = guard
            .as_ref()
            .and_then(|h| h.tx.as_ref())
            .cloned()
            .ok_or_else(|| SyncError::Protocol("block indexer channel unavailable".into()))?;
        drop(guard);
        sender
            .send(cmd)
            .map_err(|_| SyncError::Protocol("block indexer worker thread exited".into()))
    }

    async fn prepare_sync(&self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send(IndexerCmd::PrepareSync { reply: reply_tx })?;
        reply_rx
            .await
            .map_err(|_| SyncError::Protocol("block indexer worker dropped prepare reply".into()))?
    }

    fn start_connect_batch(
        &self,
        blocks: Vec<PreparedBlock>,
        collect_txids: bool,
        collect_events: bool,
        durable: bool,
    ) -> Result<oneshot::Receiver<Result<BatchCommitOutcome>>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send(IndexerCmd::ConnectBatch {
            blocks,
            collect_txids,
            collect_events,
            durable,
            reply: reply_tx,
        })?;
        Ok(reply_rx)
    }

    async fn connect_batch(
        &self,
        blocks: Vec<PreparedBlock>,
        collect_txids: bool,
        collect_events: bool,
        durable: bool,
    ) -> Result<BatchCommitOutcome> {
        let reply_rx = self.start_connect_batch(blocks, collect_txids, collect_events, durable)?;
        reply_rx
            .await
            .map_err(|_| SyncError::Protocol("block indexer worker dropped batch reply".into()))?
    }

    async fn flush_durable(&self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send(IndexerCmd::FlushDurable { reply: reply_tx })?;
        reply_rx
            .await
            .map_err(|_| SyncError::Protocol("block indexer worker dropped flush reply".into()))?
    }
}

fn run_indexer_thread(store: &ChainStore, rx: std::sync::mpsc::Receiver<IndexerCmd>) {
    for cmd in rx {
        match cmd {
            IndexerCmd::PrepareSync { reply } => {
                let res = ensure_genesis_block(store).and_then(|()| {
                    let _ = reconcile_reorg(store)?;
                    Ok(())
                });
                let _ = reply.send(res);
            }
            IndexerCmd::ConnectBatch {
                blocks,
                collect_txids,
                collect_events,
                durable,
                reply,
            } => {
                let res = store
                    .connect_prepared_blocks_batch(&blocks, collect_txids, durable)
                    .map_err(SyncError::from)
                    .map(|(summary, confirmed_txids)| {
                        let live_events = if collect_events {
                            build_live_events(&blocks)
                        } else {
                            Vec::new()
                        };
                        BatchCommitOutcome {
                            summary,
                            confirmed_txids,
                            live_events,
                        }
                    });
                drop(blocks);
                let _ = reply.send(res);
            }
            IndexerCmd::FlushDurable { reply } => {
                let res = store.flush_durable_with_blobs().map_err(SyncError::from);
                let _ = reply.send(res);
            }
        }
    }
}

/// Downloads and sequentially indexes blocks up to `target_height` using parallel
/// P2P workers, updating `status` on every committed batch.
pub async fn sync_blocks_to_height(
    store: Arc<ChainStore>,
    candidates: Vec<SocketAddr>,
    target_height: u32,
    cfg: &BlockSyncConfig,
    status: Arc<ArcSwap<SyncStatus>>,
    shutdown: watch::Receiver<bool>,
) -> Result<u32> {
    let indexer = BlockIndexer::new(Arc::clone(&store));
    sync_blocks_to_height_with_hooks(
        store,
        &indexer,
        candidates,
        target_height,
        cfg,
        status,
        shutdown,
        None,
        None,
        None,
    )
    .await
}

/// Number of headers loaded per lazy window during block sync so IBD does not
/// materialize the entire chain's header hashes upfront.
const HEADER_PREFETCH_WINDOW: u32 = 2_048;

struct LazyChunkQueue {
    store: Arc<ChainStore>,
    requeued: VecDeque<Vec<(u32, Hash)>>,
    prefetched: VecDeque<Vec<(u32, Hash)>>,
    next_load_height: u32,
    target_height: u32,
    chunk_size: usize,
}

impl LazyChunkQueue {
    fn new(
        store: Arc<ChainStore>,
        start_height: u32,
        target_height: u32,
        chunk_size: usize,
    ) -> Result<Self> {
        let mut q = Self {
            store,
            requeued: VecDeque::new(),
            prefetched: VecDeque::new(),
            next_load_height: start_height,
            target_height,
            chunk_size: chunk_size.max(1),
        };
        q.refill_if_needed()?;
        Ok(q)
    }

    fn refill_if_needed(&mut self) -> Result<()> {
        if !self.prefetched.is_empty() || self.next_load_height > self.target_height {
            return Ok(());
        }
        let end = self
            .next_load_height
            .saturating_add(HEADER_PREFETCH_WINDOW.saturating_sub(1))
            .min(self.target_height);
        let header_hashes = self.store.list_header_hashes(self.next_load_height, end)?;
        let mut header_iter = header_hashes.into_iter();
        let mut cur_chunk = Vec::with_capacity(self.chunk_size);
        for expected in self.next_load_height..=end {
            let Some((h, hash)) = header_iter.next() else {
                return Err(SyncError::Protocol(format!(
                    "missing header at height {expected} during block sync"
                )));
            };
            if h != expected {
                return Err(SyncError::Protocol(format!(
                    "missing header at height {expected} during block sync"
                )));
            }
            cur_chunk.push((h, hash));
            if cur_chunk.len() >= self.chunk_size {
                self.prefetched.push_back(std::mem::take(&mut cur_chunk));
                cur_chunk = Vec::with_capacity(self.chunk_size);
            }
        }
        if !cur_chunk.is_empty() {
            self.prefetched.push_back(cur_chunk);
        }
        self.next_load_height = end.saturating_add(1);
        Ok(())
    }

    fn peek_front_height(&mut self) -> Result<Option<u32>> {
        if let Some(h) = self
            .requeued
            .front()
            .and_then(|c| c.first())
            .map(|&(h, _)| h)
        {
            return Ok(Some(h));
        }
        if self.prefetched.is_empty() && self.next_load_height <= self.target_height {
            self.refill_if_needed()?;
        }
        Ok(self
            .prefetched
            .front()
            .and_then(|c| c.first())
            .map(|&(h, _)| h))
    }

    fn has_work(&mut self) -> Result<bool> {
        Ok(self.peek_front_height()?.is_some())
    }

    fn pop_front(&mut self) -> Result<Option<Vec<(u32, Hash)>>> {
        if let Some(c) = self.requeued.pop_front() {
            return Ok(Some(c));
        }
        if self.prefetched.is_empty() && self.next_load_height <= self.target_height {
            self.refill_if_needed()?;
        }
        Ok(self.prefetched.pop_front())
    }

    fn requeue(&mut self, chunk: Vec<(u32, Hash)>) {
        requeue_chunk_sorted(&mut self.requeued, chunk);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn sync_blocks_to_height_with_hooks(
    store: Arc<ChainStore>,
    indexer: &BlockIndexer,
    candidates: Vec<SocketAddr>,
    target_height: u32,
    cfg: &BlockSyncConfig,
    status: Arc<ArcSwap<SyncStatus>>,
    shutdown: watch::Receiver<bool>,
    mempool: Option<Arc<Mempool>>,
    broadcaster: Option<Arc<TxBroadcaster>>,
    events_tx: Option<broadcast::Sender<LiveEvent>>,
) -> Result<u32> {
    indexer.prepare_sync().await?;

    let summary = store.chain_summary()?;
    let start_height = summary.indexed_height.map_or(0, |h| h + 1);
    if start_height > target_height {
        return Ok(0);
    }
    if candidates.is_empty() {
        return Err(SyncError::NoPeers);
    }

    let chunk_queue = LazyChunkQueue::new(
        Arc::clone(&store),
        start_height,
        target_height,
        cfg.chunk_size,
    )?;

    let total_needed = target_height - start_height + 1;
    let total_chunks = (total_needed as usize).div_ceil(cfg.chunk_size.max(1));
    let worker_count = cfg.workers.min(candidates.len()).max(1);
    info!(
        "downloading {total_needed} blocks ({start_height}..={target_height}) across {worker_count} workers ({total_chunks} chunks)"
    );

    let queue: ChunkQueue = Arc::new(Mutex::new(chunk_queue));
    let buffered_count = Arc::new(AtomicUsize::new(0));
    let ibd_batch_size = cfg.ibd_batch_size.max(1);
    let effective_max_buffered = cfg
        .max_buffered_blocks
        .max(ibd_batch_size.saturating_mul(2));
    let batch_window = u32::try_from(ibd_batch_size).unwrap_or(512);
    let commit_horizon = Arc::new(AtomicU32::new(start_height.saturating_add(batch_window)));
    let chan_cap = effective_max_buffered
        .saturating_add(ibd_batch_size)
        .saturating_add(worker_count.saturating_mul(cfg.chunk_size))
        .max(128);
    let (tx, mut rx) = mpsc::channel::<PreparedBlock>(chan_cap);

    let network = store.network();
    let failed_peers: FailedPeers = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let mut handles = Vec::with_capacity(worker_count);

    for worker_id in 0..worker_count {
        let queue = Arc::clone(&queue);
        let candidates = candidates.clone();
        let failed_peers = Arc::clone(&failed_peers);
        let tx = tx.clone();
        let buffered_count = Arc::clone(&buffered_count);
        let commit_horizon = Arc::clone(&commit_horizon);
        let shutdown = shutdown.clone();
        let peer_timeout = cfg.peer_timeout;
        let max_buffered = effective_max_buffered;

        handles.push(tokio::spawn(async move {
            download_worker(
                worker_id,
                network,
                candidates,
                failed_peers,
                queue,
                tx,
                buffered_count,
                commit_horizon,
                max_buffered,
                peer_timeout,
                shutdown,
            )
            .await
        }));
    }
    drop(tx);

    let mut next_height = start_height;
    let mut pending: BTreeMap<u32, PreparedBlock> = BTreeMap::new();
    let mut indexed_count = 0u32;
    let mut blocks_since_durable = 0usize;
    let mut rx_closed = false;
    let mut in_flight: Option<(usize, bool, oneshot::Receiver<Result<BatchCommitOutcome>>)> = None;
    let started = Instant::now();
    let mut stop_rx = shutdown.clone();
    let collect_txids = mempool.is_some() || broadcaster.is_some();
    let collect_events = events_tx.is_some();

    let apply_outcome = |outcome: BatchCommitOutcome,
                         batch_len: usize,
                         was_durable: bool,
                         blocks_since_durable: &mut usize,
                         indexed_count: &mut u32| {
        let new_summary = outcome.summary;
        if let Some(mp) = &mempool {
            mp.evict_confirmed(&outcome.confirmed_txids);
        }
        if let Some(bc) = &broadcaster {
            bc.evict_confirmed(&outcome.confirmed_txids);
        }
        if let Some(ev_tx) = &events_tx {
            for ev in outcome.live_events {
                let _ = ev_tx.send(ev);
            }
        }
        buffered_count.fetch_sub(batch_len, Ordering::Relaxed);
        if was_durable {
            *blocks_since_durable = 0;
        } else {
            *blocks_since_durable = blocks_since_durable.saturating_add(batch_len);
        }
        *indexed_count = indexed_count.saturating_add(batch_len as u32);

        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        let bps = f64::from(*indexed_count) / elapsed;
        info!(
            "indexed block {}/{} ({:.1} blk/s, total_txs={})",
            new_summary.indexed_height.unwrap_or(0),
            target_height,
            bps,
            new_summary.total_txs
        );

        let mut snap = (**status.load()).clone();
        snap.indexed_height = new_summary.indexed_height.unwrap_or(0);
        snap.header_height = new_summary.header_height.unwrap_or(0);
        snap.syncing = snap.indexed_height < snap.header_height;
        snap.current_sbits = new_summary.current_sbits;
        snap.current_pool_size = new_summary.current_pool_size;
        status.store(Arc::new(snap));
    };

    let mut sync_res: Result<()> = async {
        loop {
            if *stop_rx.borrow_and_update() {
                break;
            }

            // Dispatch the next contiguous batch immediately whenever the indexer is idle.
            if in_flight.is_none() {
                let mut contiguous_end = next_height;
                for (&h, _) in pending.range(next_height..) {
                    if h != contiguous_end {
                        break;
                    }
                    contiguous_end += 1;
                    if (contiguous_end - next_height) as usize >= ibd_batch_size {
                        break;
                    }
                }
                let ready_len = (contiguous_end - next_height) as usize;
                let should_commit = ready_len > 0
                    && (ready_len >= ibd_batch_size
                        || contiguous_end > target_height
                        || total_needed <= 16);

                if should_commit {
                    let mut ready = Vec::with_capacity(ready_len);
                    while next_height < contiguous_end {
                        if let Some(blk) = pending.remove(&next_height) {
                            ready.push(blk);
                        }
                        next_height += 1;
                    }
                    let batch_len = ready.len();
                    let is_final = next_height > target_height || total_needed <= 32;
                    let durable = is_final
                        || blocks_since_durable.saturating_add(batch_len)
                            >= IBD_DURABLE_INTERVAL_BLOCKS;
                    // Advance `commit_horizon` immediately so workers fetch the next batch
                    // in parallel while `dcrdata-indexer` commits this one.
                    commit_horizon
                        .store(next_height.saturating_add(batch_window), Ordering::Release);
                    let rx_commit = indexer.start_connect_batch(
                        ready,
                        collect_txids,
                        collect_events,
                        durable,
                    )?;
                    in_flight = Some((batch_len, durable, rx_commit));
                }
            }

            if next_height > target_height && in_flight.is_none() {
                break;
            }
            if rx_closed && in_flight.is_none() {
                break;
            }

            if let Some((batch_len, was_durable, mut rx_commit)) = in_flight.take() {
                tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => {
                        // Await the already-dispatched commit cleanly before exiting.
                        let outcome = rx_commit
                            .await
                            .map_err(|_| SyncError::Protocol("block indexer worker dropped batch reply".into()))??;
                        apply_outcome(
                            outcome,
                            batch_len,
                            was_durable,
                            &mut blocks_since_durable,
                            &mut indexed_count,
                        );
                        break;
                    }
                    res = &mut rx_commit => {
                        let outcome = res
                            .map_err(|_| SyncError::Protocol("block indexer worker dropped batch reply".into()))??;
                        apply_outcome(
                            outcome,
                            batch_len,
                            was_durable,
                            &mut blocks_since_durable,
                            &mut indexed_count,
                        );
                    }
                    item = rx.recv(), if !rx_closed => {
                        in_flight = Some((batch_len, was_durable, rx_commit));
                        match item {
                            Some(pb) => {
                                let height = pb.height;
                                if height < next_height || pending.insert(height, pb).is_some() {
                                    buffered_count.fetch_sub(1, Ordering::Relaxed);
                                }
                                while let Ok(pb2) = rx.try_recv() {
                                    let h2 = pb2.height;
                                    if h2 < next_height || pending.insert(h2, pb2).is_some() {
                                        buffered_count.fetch_sub(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            None => {
                                rx_closed = true;
                            }
                        }
                    }
                }
            } else {
                let next_item = tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => break,
                    item = rx.recv() => item,
                };
                match next_item {
                    Some(pb) => {
                        let height = pb.height;
                        if height < next_height || pending.insert(height, pb).is_some() {
                            buffered_count.fetch_sub(1, Ordering::Relaxed);
                        }
                        while let Ok(pb2) = rx.try_recv() {
                            let h2 = pb2.height;
                            if h2 < next_height || pending.insert(h2, pb2).is_some() {
                                buffered_count.fetch_sub(1, Ordering::Relaxed);
                            }
                        }
                    }
                    None => {
                        rx_closed = true;
                    }
                }
            }
        }
        Ok(())
    }
    .await;

    if let Some((batch_len, was_durable, rx_commit)) = in_flight.take() {
        match drain_in_flight_commit(rx_commit).await {
            Ok(outcome) => apply_outcome(
                outcome,
                batch_len,
                was_durable,
                &mut blocks_since_durable,
                &mut indexed_count,
            ),
            Err(e) => {
                if sync_res.is_ok() {
                    sync_res = Err(e);
                }
            }
        }
    }

    if sync_res.is_ok() && !*shutdown.borrow() {
        let mut tail: Vec<PreparedBlock> = Vec::new();
        while let Some(blk) = pending.remove(&next_height) {
            tail.push(blk);
            next_height += 1;
        }
        if !tail.is_empty() {
            let tail_len = tail.len();
            match indexer
                .connect_batch(tail, collect_txids, collect_events, true)
                .await
            {
                Ok(outcome) => apply_outcome(
                    outcome,
                    tail_len,
                    true,
                    &mut blocks_since_durable,
                    &mut indexed_count,
                ),
                Err(e) => sync_res = Err(e),
            }
        }
    }

    if sync_res.is_ok()
        && blocks_since_durable > 0
        && let Err(e) = indexer.flush_durable().await
    {
        sync_res = Err(e);
    }

    drop(rx);
    for h in handles {
        if let Ok(Err(e)) = h.await
            && sync_res.is_ok()
        {
            sync_res = Err(e);
        }
    }

    sync_res?;

    if !*shutdown.borrow() && next_height <= target_height {
        return Err(SyncError::Protocol(format!(
            "block download workers exited before reaching target height {target_height} (stopped at {})",
            next_height.saturating_sub(1)
        )));
    }

    Ok(indexed_count)
}

fn build_live_events(committed: &[PreparedBlock]) -> Vec<LiveEvent> {
    if committed.len() <= 4 {
        committed
            .iter()
            .map(|pb| LiveEvent::NewBlock {
                height: pb.height,
                hash: Hash(pb.block_hash).to_string(),
                tx_count: (pb.block.transactions.len() + pb.block.stransactions.len()) as u32,
                voters: pb.block.header.voters,
                tickets: pb.block.header.fresh_stake,
                time: pb.block.header.timestamp,
            })
            .collect()
    } else if let Some(pb) = committed.last() {
        vec![LiveEvent::NewBlock {
            height: pb.height,
            hash: Hash(pb.block_hash).to_string(),
            tx_count: (pb.block.transactions.len() + pb.block.stransactions.len()) as u32,
            voters: pb.block.header.voters,
            tickets: pb.block.header.fresh_stake,
            time: pb.block.header.timestamp,
        }]
    } else {
        Vec::new()
    }
}

type ChunkQueue = Arc<Mutex<LazyChunkQueue>>;

fn requeue_chunk_sorted(q: &mut VecDeque<Vec<(u32, Hash)>>, chunk: Vec<(u32, Hash)>) {
    let Some(&(start_h, _)) = chunk.first() else {
        return;
    };
    let pos = q
        .iter()
        .position(|existing| existing.first().is_some_and(|&(h, _)| h > start_h))
        .unwrap_or(q.len());
    q.insert(pos, chunk);
}

#[allow(clippy::too_many_arguments)]
async fn download_worker(
    worker_id: usize,
    network: DcrNetwork,
    candidates: Vec<SocketAddr>,
    failed_peers: FailedPeers,
    queue: ChunkQueue,
    tx: mpsc::Sender<PreparedBlock>,
    buffered_count: Arc<AtomicUsize>,
    commit_horizon: Arc<AtomicU32>,
    max_buffered: usize,
    peer_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut peer_idx = worker_id % candidates.len();
    let mut conn_opt: Option<(SocketAddr, crate::wire_io::PeerConnection)> = None;
    let mut consecutive_failures = 0usize;
    let mut stop_rx = shutdown.clone();
    let dial_timeout = peer_timeout.min(MAX_DIAL_TIMEOUT);

    loop {
        if *stop_rx.borrow_and_update() {
            return Ok(());
        }

        // Ensure we hold a live full-node connection BEFORE popping a chunk so dead candidates
        // never pin a head-of-line chunk while dialing.
        if conn_opt.is_none() {
            let has_work = {
                let mut q = queue.lock().await;
                q.has_work()?
            };
            if !has_work {
                return Ok(());
            }

            let mut connected = false;
            let now = Instant::now();
            let all_cooled_down = failed_peers.lock().is_ok_and(|map| {
                candidates.iter().all(|addr| {
                    map.get(addr)
                        .is_some_and(|ts| now.saturating_duration_since(*ts) < CANDIDATE_COOLDOWN)
                })
            });

            for _ in 0..candidates.len() {
                if *stop_rx.borrow_and_update() {
                    return Ok(());
                }
                let addr = candidates[peer_idx % candidates.len()];
                peer_idx = peer_idx.wrapping_add(1);
                if !all_cooled_down
                    && failed_peers.lock().is_ok_and(|map| {
                        map.get(&addr).is_some_and(|ts| {
                            Instant::now().saturating_duration_since(*ts) < CANDIDATE_COOLDOWN
                        })
                    })
                {
                    continue;
                }
                let worker_cfg = bulk_sync_peer_config(network, 0, dial_timeout);
                let conn_res = tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => return Ok(()),
                    res = connect_peer_with_config(addr, &worker_cfg) => res,
                };
                match conn_res {
                    Ok((c, info)) if info.is_full_node() => {
                        debug!(
                            "worker {worker_id} connected to {addr} ({})",
                            info.user_agent
                        );
                        if let Ok(mut map) = failed_peers.lock() {
                            map.remove(&addr);
                        }
                        conn_opt = Some((addr, c));
                        connected = true;
                        break;
                    }
                    Ok(_) => {
                        if let Ok(mut map) = failed_peers.lock() {
                            map.insert(addr, Instant::now());
                        }
                    }
                    Err(e) => {
                        debug!("worker {worker_id} connect {addr} failed: {e}");
                        if let Ok(mut map) = failed_peers.lock() {
                            map.insert(addr, Instant::now());
                        }
                    }
                }
            }
            if !connected {
                consecutive_failures += 1;
                if consecutive_failures >= 3 {
                    warn!("worker {worker_id} could not connect to any full peer, exiting");
                    return Ok(());
                }
                tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => return Ok(()),
                    () = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
                continue;
            }
        }

        // Pop the next chunk, always allowing chunks within the active batch `commit_horizon`
        // so out-of-order blocks filling `max_buffered` can never deadlock the next commit.
        let chunk_opt = {
            let mut q = queue.lock().await;
            let horizon = commit_horizon.load(Ordering::Acquire);
            let front_needed_for_commit = q.peek_front_height()?.is_some_and(|h| h < horizon);
            if !front_needed_for_commit && buffered_count.load(Ordering::Relaxed) >= max_buffered {
                drop(q);
                tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => return Ok(()),
                    () = tokio::time::sleep(Duration::from_millis(25)) => {}
                }
                continue;
            }
            q.pop_front()?
        };
        let Some(chunk) = chunk_opt else {
            return Ok(());
        };

        let Some((peer_addr, conn)) = conn_opt.as_mut() else {
            let mut q = queue.lock().await;
            q.requeue(chunk);
            continue;
        };
        let peer_addr = *peer_addr;

        match fetch_chunk(conn, &chunk, network, peer_timeout, &shutdown).await {
            Ok(downloaded) => {
                consecutive_failures = 0;
                for pb in downloaded {
                    buffered_count.fetch_add(1, Ordering::Relaxed);
                    if tx.send(pb).await.is_err() {
                        buffered_count.fetch_sub(1, Ordering::Relaxed);
                        return Ok(());
                    }
                }
            }
            Err(SyncError::Shutdown) => {
                let mut q = queue.lock().await;
                q.requeue(chunk);
                return Ok(());
            }
            Err(e) => {
                debug!("worker {worker_id} chunk download failed: {e}");
                conn_opt = None;
                if let Ok(mut map) = failed_peers.lock() {
                    map.insert(peer_addr, Instant::now());
                }
                consecutive_failures += 1;
                {
                    let mut q = queue.lock().await;
                    q.requeue(chunk);
                }
                if consecutive_failures >= candidates.len().saturating_mul(2).max(6) {
                    warn!("worker {worker_id} hit retry limit, exiting");
                    return Ok(());
                }
            }
        }
    }
}

async fn fetch_chunk(
    conn: &mut crate::wire_io::PeerConnection,
    chunk: &[(u32, Hash)],
    network: DcrNetwork,
    peer_timeout: Duration,
    shutdown: &watch::Receiver<bool>,
) -> Result<Vec<PreparedBlock>> {
    let inv_list: Vec<InvVect> = chunk
        .iter()
        .map(|(_, hash)| InvVect {
            inv_type: InvType::BLOCK,
            hash: *hash,
        })
        .collect();
    conn.send(&Message::GetData(MsgGetData { inv_list }))
        .await?;

    let mut expected: HashMap<Hash, u32> = chunk.iter().map(|&(h, hash)| (hash, h)).collect();
    let mut verify_tasks: Vec<tokio::task::JoinHandle<Result<PreparedBlock>>> =
        Vec::with_capacity(chunk.len());
    let deadline = Instant::now() + peer_timeout.saturating_mul(chunk.len().min(8) as u32);
    let mut non_matching = 0usize;
    let mut unexpected_blocks = 0usize;
    let mut stop_rx = shutdown.clone();

    while !expected.is_empty() {
        if *stop_rx.borrow_and_update() {
            return Err(SyncError::Shutdown);
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(SyncError::Protocol(
                "chunk download deadline exceeded".into(),
            ));
        };
        let (msg, raw_block) = tokio::select! {
            biased;
            () = crate::wait_for_shutdown(&mut stop_rx) => return Err(SyncError::Shutdown),
            res = tokio::time::timeout(remaining.min(peer_timeout), conn.recv_raw_with_block_bytes()) => {
                res.map_err(|_| SyncError::Protocol("timed out waiting for block".into()))??
            }
        };

        match msg {
            Message::Block(blk) => {
                let hash = blk.block_hash();
                if let Some(height) = expected.remove(&hash) {
                    // Run block integrity verification, 8-way txid batch hashing, and LZ4
                    // compression off the async I/O executor in parallel across CPU cores.
                    verify_tasks.push(tokio::task::spawn_blocking(move || {
                        verify_block_integrity(&blk, height, hash, network)?;
                        let canonical_raw = raw_block.filter(|r| {
                            if height > 0 {
                                r.len() == blk.header.size as usize
                            } else {
                                r.len() == blk.serialize_size()
                            }
                        });
                        PreparedBlock::new(height, blk, *hash.as_bytes(), canonical_raw.as_deref())
                            .map_err(SyncError::from)
                    }));
                } else {
                    unexpected_blocks += 1;
                    if unexpected_blocks > MAX_UNEXPECTED_BLOCKS_PER_CHUNK {
                        return Err(SyncError::Protocol(
                            "too many unexpected block frames while waiting for chunk".into(),
                        ));
                    }
                }
            }
            Message::NotFound(nf) => {
                for iv in nf.inv_list {
                    if expected.contains_key(&iv.hash) {
                        return Err(SyncError::Protocol(format!(
                            "peer reported notfound for block {}",
                            iv.hash
                        )));
                    }
                }
            }
            Message::GetData(gd) => {
                non_matching += 1;
                if non_matching > MAX_NON_BLOCK_FRAMES_PER_CHUNK {
                    return Err(SyncError::Protocol(
                        "too many non-block frames while waiting for chunk".into(),
                    ));
                }
                if !gd.inv_list.is_empty() {
                    conn.send(&Message::NotFound(MsgNotFound {
                        inv_list: gd.inv_list,
                    }))
                    .await?;
                }
            }
            other => {
                non_matching += 1;
                if non_matching > MAX_NON_BLOCK_FRAMES_PER_CHUNK {
                    return Err(SyncError::Protocol(
                        "too many non-block frames while waiting for chunk".into(),
                    ));
                }
                let _ = conn.answer_peer_query(&other).await?;
            }
        }
    }

    let mut out = Vec::with_capacity(verify_tasks.len());
    for handle in verify_tasks {
        let pb = handle
            .await
            .map_err(|e| SyncError::Protocol(format!("block verify worker panicked: {e}")))??;
        out.push(pb);
    }

    Ok(out)
}

async fn drain_in_flight_commit(
    rx_commit: oneshot::Receiver<Result<BatchCommitOutcome>>,
) -> Result<BatchCommitOutcome> {
    rx_commit
        .await
        .map_err(|_| SyncError::Protocol("block indexer worker dropped batch reply".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcrdata_db::ChainSummary;

    #[tokio::test]
    async fn drain_in_flight_commit_propagates_batch_commit_and_channel_errors() {
        // 1. Batch commit error from `dcrdata-indexer` must propagate rather than being discarded.
        let (tx_err, rx_err) = oneshot::channel();
        assert!(
            tx_err
                .send(Err(SyncError::Protocol("simulated disk full".into())))
                .is_ok()
        );
        let Err(err) = drain_in_flight_commit(rx_err).await else {
            panic!("expected commit error to propagate");
        };
        assert!(err.to_string().contains("simulated disk full"));

        // 2. Dropped indexer reply channel must return a protocol error.
        let (tx_drop, rx_drop) = oneshot::channel::<Result<BatchCommitOutcome>>();
        drop(tx_drop);
        let Err(drop_err) = drain_in_flight_commit(rx_drop).await else {
            panic!("expected dropped channel error to propagate");
        };
        assert!(drop_err.to_string().contains("dropped batch reply"));

        // 3. Successful commit returns the outcome unchanged.
        let (tx_ok, rx_ok) = oneshot::channel();
        assert!(
            tx_ok
                .send(Ok(BatchCommitOutcome {
                    summary: ChainSummary::default(),
                    confirmed_txids: Vec::new(),
                    live_events: Vec::new(),
                }))
                .is_ok()
        );
        assert!(drain_in_flight_commit(rx_ok).await.is_ok());
    }

    #[test]
    fn lazy_chunk_queue_propagates_refill_errors_instead_of_returning_none() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap());
        // Header 0 exists, header 1 is missing -> refill must return Err on peek/pop.
        crate::headers::ensure_genesis_header(&store).unwrap();
        let mut q = LazyChunkQueue {
            store,
            requeued: VecDeque::new(),
            prefetched: VecDeque::new(),
            next_load_height: 1,
            target_height: 2,
            chunk_size: 1,
        };
        let peek_err = q.peek_front_height().unwrap_err();
        assert!(peek_err.to_string().contains("missing header at height 1"));
        let pop_err = q.pop_front().unwrap_err();
        assert!(pop_err.to_string().contains("missing header at height 1"));
    }
}
