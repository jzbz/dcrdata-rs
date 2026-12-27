//! Header-first P2P sync, checkpoint validation, chainwork comparison, and
//! full cryptographic BLAKE-256 / DCP-0011 BLAKE3 PoW verification on every header.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dcrdata_db::{ChainStore, DcrNetwork, HeaderMeta, PowEra};
use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_standalone::{BigInt, Sign, big_to_compact, calc_asert_diff, compact_to_big};
use dcroxide_wire::{
    BlockHeader, BlockLocator, MAX_BLOCK_HEADERS_PER_MSG, Message, MsgGetHeaders, MsgNotFound,
    NetAddressType,
};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::checkpoints::{
    add_u256_be, block_work_from_bits, highest_checkpoint_at_or_below, verify_checkpoint,
};
use crate::error::{Result, SyncError};
use crate::peer_pool::is_routable_clearnet;
use crate::wire_io::{PeerConnection, net_addr_to_socket};

/// Maximum number of clearnet peers harvested into [`HeaderSyncReport::discovered_peers`].
const MAX_DISCOVERED_PEERS: usize = 256;
/// Overall wall-clock deadline while waiting for a single `headers` reply.
const HEADER_REPLY_DEADLINE: Duration = Duration::from_secs(60);
/// Maximum non-`headers` frames tolerated while waiting for a single `headers` reply.
const MAX_NON_MATCHING_FRAMES: usize = 256;
/// Maximum headers in an unsolicited `sendheaders` tip announcement that may be ignored
/// if its parent is unknown while waiting for a `getheaders` reply (`dcrd` caps
/// unsolicited header announcements at 8 headers).
const MAX_UNSOLICITED_HEADER_ANNOUNCEMENT: usize = 8;
/// Maximum unsolicited disconnected `headers` announcements ignored per `getheaders` reply.
const MAX_UNSOLICITED_HEADER_FRAMES: usize = 8;
/// Maximum allowed clock drift into the future for a block header timestamp (2 hours).
const MAX_TIME_OFFSET_SECS: i64 = 2 * 60 * 60;
/// Number of prior blocks used for Decred's median-time-past (MTP) calculation.
const MEDIAN_TIME_BLOCKS: u32 = 11;
/// Height on Testnet3 where maximum-difficulty capping activated (disabling min-diff reduction).
const TESTNET3_MAX_DIFF_ACTIVATION_HEIGHT: i64 = 962_928;
/// Number of consecutive extension headers coalesced into one `redb` write transaction during IBD.
const HEADER_COALESCE_BATCH: usize = 20_000;
/// Maximum headers committed non-durably before a durable `redb` checkpoint during header sync.
const HEADER_DURABLE_INTERVAL: usize = 100_000;
/// Number of recent header diff nodes kept hot in RAM during header sync (covers all
/// coalesced unpersisted headers plus EMA 6*144=864 and MTP 11 lookbacks).
const HEADER_SESSION_CACHE_WINDOW: u32 = 22_000;

/// Minimal header fields needed for contextual PoW difficulty and MTP checks.
#[derive(Clone, Copy)]
struct HeaderDiffNode {
    height: u32,
    timestamp: i64,
    bits: u32,
}

/// Decodes compact Bitcoin/Decred difficulty bits into a 256-bit little-endian integer
/// (`[u64; 4]`) without heap allocation, returning `None` if negative or overflowing 256 bits.
fn compact_to_u256_le(compact: u32) -> Option<[u64; 4]> {
    let size = compact >> 24;
    let word = compact & 0x007f_ffff;
    let is_negative = word != 0 && (compact & 0x0080_0000) != 0;
    if is_negative {
        return None;
    }
    if word == 0 {
        return Some([0; 4]);
    }
    let is_overflow = (size > 34) || (word > 0xff && size > 33) || (word > 0xffff && size > 32);
    if is_overflow {
        return None;
    }

    if size <= 3 {
        let shifted = u64::from(word >> (8 * (3 - size)));
        return Some([shifted, 0, 0, 0]);
    }

    let shift_bits = (size - 3) * 8;
    let limb = (shift_bits / 64) as usize;
    let bit_off = shift_bits % 64;
    let val = u64::from(word);
    let mut out = [0u64; 4];
    if limb < 4 {
        out[limb] |= val << bit_off;
    }
    if bit_off > 0 && limb + 1 < 4 {
        out[limb + 1] |= val >> (64 - bit_off);
    }
    Some(out)
}

#[inline]
fn hash_to_u256_le(hash: &Hash) -> [u64; 4] {
    let b = hash.as_bytes();
    [
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

#[inline]
fn u256_le_gt(a: [u64; 4], b: [u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    false
}

/// Fast stack-only PoW check equivalent to `dcroxide_standalone::check_proof_of_work`.
fn check_pow_fast(pow_hash: &Hash, bits: u32, pow_limit_u256: [u64; 4]) -> Result<()> {
    let Some(target) = compact_to_u256_le(bits) else {
        return Err(SyncError::Rule(format!(
            "header bits 0x{bits:08x} encodes invalid negative or overflowing target"
        )));
    };
    if target == [0; 4] {
        return Err(SyncError::Rule("header target difficulty is zero".into()));
    }
    if u256_le_gt(target, pow_limit_u256) {
        return Err(SyncError::Rule(format!(
            "header target bits 0x{bits:08x} exceeds pow limit"
        )));
    }
    let hash_num = hash_to_u256_le(pow_hash);
    if u256_le_gt(hash_num, target) {
        return Err(SyncError::Rule(format!(
            "block hash {pow_hash} exceeds target bits 0x{bits:08x}"
        )));
    }
    Ok(())
}

/// Long-lived cache reused across batches during a header-sync session so contextual
/// checks (DCP-0011 BLAKE3 anchor, MTP 11-block lookback, EMA 6×144-block windows,
/// `pow_limit`, and `block_work_from_bits`) avoid per-header `redb` read transactions
/// and repeated `BigInt` allocations.
struct HeaderSessionCache {
    pow_limit: BigInt,
    pow_limit_u256: [u64; 4],
    min_testnet_target: Option<BigInt>,
    min_testnet_bits: Option<u32>,
    blake3_anchor: Option<HeaderDiffNode>,
    recent: HashMap<u32, HeaderDiffNode>,
    last_work_bits: Option<(u32, [u8; 32])>,
}

impl HeaderSessionCache {
    fn new(network: DcrNetwork) -> Self {
        let params = network.params();
        let pow_limit = BigInt::from_bytes_be(Sign::Plus, &params.pow_limit.to_be_bytes());
        let pow_limit_u256 = compact_to_u256_le(params.pow_limit_bits).unwrap_or([u64::MAX; 4]);
        let min_testnet_target = min_testnet_target(network, params);
        let min_testnet_bits = min_testnet_target.as_ref().map(big_to_compact);
        Self {
            pow_limit,
            pow_limit_u256,
            min_testnet_target,
            min_testnet_bits,
            blake3_anchor: None,
            recent: HashMap::with_capacity(4096),
            last_work_bits: None,
        }
    }

    fn clear_chain_state(&mut self) {
        self.blake3_anchor = None;
        self.recent.clear();
    }

    fn record(&mut self, node: HeaderDiffNode, blake3_anchor_h: Option<u32>) {
        if blake3_anchor_h == Some(node.height) {
            self.blake3_anchor = Some(node);
        }
        self.recent.insert(node.height, node);
    }

    fn prune_below(&mut self, tip_height: u32) {
        if self.recent.len() > 26_000 {
            let cutoff = tip_height.saturating_sub(HEADER_SESSION_CACHE_WINDOW);
            self.recent.retain(|&h, _| h >= cutoff);
        }
    }

    fn block_work(&mut self, bits: u32) -> [u8; 32] {
        if let Some((cached_bits, work)) = self.last_work_bits
            && cached_bits == bits
        {
            return work;
        }
        let work = block_work_from_bits(bits);
        self.last_work_bits = Some((bits, work));
        work
    }
}

struct HeaderView<'a> {
    store: &'a ChainStore,
    anchor_height: u32,
    staged: &'a [(u32, HeaderMeta)],
    cache: &'a mut HeaderSessionCache,
    blake3_anchor_h: Option<u32>,
}

impl<'a> HeaderView<'a> {
    fn new(
        store: &'a ChainStore,
        anchor_height: u32,
        staged: &'a [(u32, HeaderMeta)],
        cache: &'a mut HeaderSessionCache,
        network: DcrNetwork,
    ) -> Self {
        Self {
            store,
            anchor_height,
            staged,
            cache,
            blake3_anchor_h: blake3_anchor_height(network),
        }
    }

    fn get(&mut self, height: u32) -> Result<Option<HeaderDiffNode>> {
        if height > self.anchor_height {
            let idx = (height - self.anchor_height - 1) as usize;
            return Ok(self.staged.get(idx).map(|(h, meta)| HeaderDiffNode {
                height: *h,
                timestamp: i64::from(meta.time),
                bits: meta.bits,
            }));
        }
        if self.blake3_anchor_h == Some(height)
            && let Some(anchor) = self.cache.blake3_anchor
        {
            return Ok(Some(anchor));
        }
        if let Some(&node) = self.cache.recent.get(&height) {
            return Ok(Some(node));
        }
        let Some(meta) = self.store.get_header(height)? else {
            return Ok(None);
        };
        let node = HeaderDiffNode {
            height,
            timestamp: i64::from(meta.time),
            bits: meta.bits,
        };
        if self.blake3_anchor_h == Some(height) {
            self.cache.blake3_anchor = Some(node);
        } else {
            self.cache.recent.insert(height, node);
        }
        Ok(Some(node))
    }
}

fn go_big_div(x: &BigInt, y: &BigInt) -> BigInt {
    let q = x / y;
    let r = x % y;
    if r.sign() == Sign::Minus {
        if y.sign() == Sign::Minus {
            q + 1
        } else {
            q - 1
        }
    } else {
        q
    }
}

fn min_testnet_target(network: DcrNetwork, params: &Params) -> Option<BigInt> {
    if network != DcrNetwork::Testnet3 {
        return None;
    }
    let pow_limit = BigInt::from_bytes_be(Sign::Plus, &params.pow_limit.to_be_bytes());
    Some(pow_limit >> 6u32)
}

fn find_prev_testnet_difficulty(
    view: &mut HeaderView<'_>,
    start_height: u32,
    params: &Params,
) -> Result<u32> {
    let blocks_per_retarget =
        u32::try_from(params.work_diff_window_size * params.work_diff_windows).unwrap_or(u32::MAX);
    let mut h = start_height;
    loop {
        let Some(node) = view.get(h)? else {
            return Ok(params.pow_limit_bits);
        };
        if (blocks_per_retarget > 0 && node.height.is_multiple_of(blocks_per_retarget))
            || node.bits != params.pow_limit_bits
            || node.height == 0
        {
            return Ok(node.bits);
        }
        h = node.height - 1;
    }
}

fn calc_next_blake256_diff(
    view: &mut HeaderView<'_>,
    prev_node: HeaderDiffNode,
    new_block_time: i64,
    network: DcrNetwork,
    params: &Params,
) -> Result<u32> {
    let old_diff = prev_node.bits;
    let old_diff_big = compact_to_big(old_diff);
    let next_height = i64::from(prev_node.height) + 1;
    let is_testnet3 = network == DcrNetwork::Testnet3;

    if next_height % params.work_diff_window_size != 0 {
        if params.reduce_min_difficulty
            && (!is_testnet3 || next_height < TESTNET3_MAX_DIFF_ACTIVATION_HEIGHT)
        {
            let allow_min_time = prev_node
                .timestamp
                .wrapping_add(params.min_diff_reduction_time_secs);
            if new_block_time > allow_min_time {
                return Ok(params.pow_limit_bits);
            }
            return find_prev_testnet_difficulty(view, prev_node.height, params);
        }
        return Ok(old_diff);
    }

    let raf_big = BigInt::from(params.retarget_adjustment_factor);
    let next_diff_big_min = go_big_div(&old_diff_big, &raf_big);
    let next_diff_big_max = &old_diff_big * &raf_big;

    let alpha = params.work_diff_alpha;
    let window_size = u32::try_from(params.work_diff_window_size).unwrap_or(1);
    let num_windows = params.work_diff_windows;

    let mut weighted_sum = BigInt::from(0);
    let mut weights: u64 = 0;
    let mut recent_time = prev_node.timestamp;

    for window_period in 0..num_windows {
        let steps = window_size.saturating_mul((window_period + 1) as u32);
        let older_h = prev_node.height.saturating_sub(steps);
        let older_node = view.get(older_h)?.ok_or_else(|| {
            SyncError::Protocol(format!(
                "missing ancestor header at height {older_h} for difficulty calculation"
            ))
        })?;
        let older_time = older_node.timestamp;
        let time_difference = if older_node.height == 0 {
            params.target_timespan_secs
        } else {
            recent_time.wrapping_sub(older_time)
        };

        let time_dif_big = BigInt::from(time_difference) << 32u32;
        let target_temp = BigInt::from(params.target_timespan_secs);
        let shift = ((num_windows - window_period) * alpha) as u32;
        let window_adjusted = go_big_div(&time_dif_big, &target_temp) << shift;
        weights += 1u64 << shift;
        weighted_sum += window_adjusted;
        recent_time = older_time;
    }

    let weights_big = BigInt::from(weights as i64);
    let weighted_sum_div = go_big_div(&weighted_sum, &weights_big);
    let mut next_diff_big = (weighted_sum_div * &old_diff_big) >> 32u32;

    let zero = BigInt::from(0);
    let pow_limit = &view.cache.pow_limit;
    if old_diff_big == zero {
        // Unreachable for valid headers; keep parity with dcrd.
    } else if next_diff_big == zero {
        next_diff_big.clone_from(pow_limit);
    } else if next_diff_big > next_diff_big_max {
        next_diff_big = next_diff_big_max;
    } else if next_diff_big < next_diff_big_min {
        next_diff_big = next_diff_big_min;
    }

    if next_diff_big > *pow_limit {
        next_diff_big.clone_from(pow_limit);
    }

    if let Some(min_target) = &view.cache.min_testnet_target
        && next_diff_big < *min_target
        && (!is_testnet3 || next_height >= TESTNET3_MAX_DIFF_ACTIVATION_HEIGHT)
    {
        next_diff_big.clone_from(min_target);
    }

    Ok(big_to_compact(&next_diff_big))
}

fn blake3_anchor_height(network: DcrNetwork) -> Option<u32> {
    match network {
        DcrNetwork::Mainnet => Some(794_367),
        DcrNetwork::Testnet3 => Some(1_170_047),
        DcrNetwork::Simnet => Some(1),
        DcrNetwork::Regnet => None,
    }
}

fn calc_next_required_difficulty(
    view: &mut HeaderView<'_>,
    prev_node: HeaderDiffNode,
    new_block_time: i64,
    network: DcrNetwork,
) -> Result<u32> {
    let params = network.params();
    let next_height = prev_node.height.saturating_add(1);
    if network.is_blake3_pow_active(next_height) {
        if network == DcrNetwork::Simnet && prev_node.height == 0 {
            return Ok(params.work_diff_v2_blake3_start_bits);
        }
        let anchor_h = blake3_anchor_height(network).ok_or_else(|| {
            SyncError::Protocol(format!("missing DCP-0011 anchor height for {network}"))
        })?;
        let anchor = view.get(anchor_h)?.ok_or_else(|| {
            SyncError::Protocol(format!(
                "missing DCP-0011 anchor header at height {anchor_h}"
            ))
        })?;
        let time_delta = prev_node.timestamp.wrapping_sub(anchor.timestamp);
        let height_delta = i64::from(prev_node.height).wrapping_sub(i64::from(anchor.height));
        if height_delta < 0 {
            return Err(SyncError::Protocol(format!(
                "invalid DCP-0011 height delta {height_delta} at height {next_height}"
            )));
        }
        let mut next_diff = calc_asert_diff(
            params.work_diff_v2_blake3_start_bits,
            &view.cache.pow_limit,
            params.target_time_per_block_secs,
            time_delta,
            height_delta,
            params.work_diff_v2_half_life_secs,
        );
        if let Some(min_bits) = view.cache.min_testnet_bits
            && next_diff < min_bits
        {
            next_diff = min_bits;
        }
        return Ok(next_diff);
    }

    calc_next_blake256_diff(view, prev_node, new_block_time, network, params)
}

fn calc_median_time_past(view: &mut HeaderView<'_>, prev_height: u32) -> Result<i64> {
    let start = prev_height.saturating_sub(MEDIAN_TIME_BLOCKS - 1);
    let mut times = [0i64; MEDIAN_TIME_BLOCKS as usize];
    let mut len = 0usize;
    for h in start..=prev_height {
        let node = view.get(h)?.ok_or_else(|| {
            SyncError::Protocol(format!("missing header at height {h} for MTP calculation"))
        })?;
        times[len] = node.timestamp;
        len += 1;
    }
    times[..len].sort_unstable();
    Ok(times[len / 2])
}

fn verify_header_contextual(
    view: &mut HeaderView<'_>,
    hdr: &BlockHeader,
    height: u32,
    network: DcrNetwork,
    now_secs: i64,
) -> Result<()> {
    if height == 0 {
        return Ok(());
    }
    let ts = i64::from(hdr.timestamp);
    if ts > now_secs.saturating_add(MAX_TIME_OFFSET_SECS) {
        return Err(SyncError::Rule(format!(
            "header at height {height} timestamp {ts} is more than 2 hours in the future"
        )));
    }
    let prev_height = height - 1;
    let mtp = calc_median_time_past(view, prev_height)?;
    if ts <= mtp {
        return Err(SyncError::Rule(format!(
            "header at height {height} timestamp {ts} is not greater than median time past {mtp}"
        )));
    }
    let prev_node = view.get(prev_height)?.ok_or_else(|| {
        SyncError::Protocol(format!("missing parent header at height {prev_height}"))
    })?;
    let expected_bits = calc_next_required_difficulty(view, prev_node, ts, network)?;
    if hdr.bits != expected_bits {
        return Err(SyncError::Rule(format!(
            "header at height {height} difficulty bits 0x{:08x} do not match required 0x{expected_bits:08x}",
            hdr.bits
        )));
    }
    Ok(())
}

/// Verifies cryptographic Proof-of-Work for a Decred [`BlockHeader`] at `height` on `network`,
/// automatically selecting BLAKE-256 (`pow_hash_v1`) pre-DCP-0011 or BLAKE3 (`pow_hash_v2`)
/// at and after DCP-0011 activation.
pub fn verify_header_pow(header: &BlockHeader, height: u32, network: DcrNetwork) -> Result<PowEra> {
    if header.height != height {
        return Err(SyncError::Protocol(format!(
            "header height mismatch: expected {height}, got {}",
            header.height
        )));
    }
    let pow_era = PowEra::for_height(network, height);
    if height == 0 {
        return Ok(pow_era);
    }
    let pow_hash = match pow_era {
        PowEra::Blake256 => header.pow_hash_v1(),
        PowEra::Blake3 => header.pow_hash_v2(),
    };
    let pow_limit_u256 =
        compact_to_u256_le(network.params().pow_limit_bits).unwrap_or([u64::MAX; 4]);
    check_pow_fast(&pow_hash, header.bits, pow_limit_u256)?;
    Ok(pow_era)
}

/// Builds a [`HeaderMeta`] from a validated Decred [`BlockHeader`] and cumulative `chain_work`.
pub fn header_meta_from_wire(
    hdr: &BlockHeader,
    network: DcrNetwork,
    chain_work: [u8; 32],
) -> HeaderMeta {
    header_meta_from_wire_with_hash(hdr, hdr.block_hash(), network, chain_work)
}

/// Builds a [`HeaderMeta`] using a precomputed `hash` to avoid redundant BLAKE-256 hashing.
pub fn header_meta_from_wire_with_hash(
    hdr: &BlockHeader,
    hash: Hash,
    network: DcrNetwork,
    chain_work: [u8; 32],
) -> HeaderMeta {
    HeaderMeta {
        hash: *hash.as_bytes(),
        prev_hash: *hdr.prev_block.as_bytes(),
        merkle_root: *hdr.merkle_root.as_bytes(),
        stake_root: *hdr.stake_root.as_bytes(),
        version: hdr.version,
        height: hdr.height,
        size: hdr.size,
        time: hdr.timestamp,
        bits: hdr.bits,
        sbits: hdr.sbits,
        pool_size: hdr.pool_size,
        voters: hdr.voters,
        fresh_stake: hdr.fresh_stake,
        revocations: hdr.revocations,
        vote_bits: hdr.vote_bits,
        stake_version: hdr.stake_version,
        pow_era: PowEra::for_height(network, hdr.height),
        chain_work,
    }
}

/// Ensures height `0` (the canonical genesis header) is present in `headers_by_height`.
pub fn ensure_genesis_header(store: &ChainStore) -> Result<()> {
    if store.get_header(0)?.is_some() {
        return Ok(());
    }
    let network = store.network();
    let hdr = &network.params().genesis_block.header;
    let work = block_work_from_bits(hdr.bits);
    let meta = header_meta_from_wire(hdr, network, work);
    store.put_headers_batch(&[(0, meta)])?;
    Ok(())
}

/// Outcome of a `sync_headers_from_peer` run.
#[derive(Debug, Default)]
pub struct HeaderSyncReport {
    /// Total new headers accepted and persisted.
    pub headers_added: u32,
    /// Resulting header tip height.
    pub tip_height: u32,
    /// Additional clearnet peer addresses harvested from `addr`/`addrv2` frames.
    pub discovered_peers: Vec<SocketAddr>,
}

fn precompute_blake3_pow_hashes(
    batch: &[BlockHeader],
    anchor_height: u32,
    network: DcrNetwork,
) -> Vec<Option<Hash>> {
    let blake3_indices: Vec<usize> = batch
        .iter()
        .enumerate()
        .filter_map(|(i, _)| {
            let h = anchor_height.saturating_add(1 + i as u32);
            (PowEra::for_height(network, h) == PowEra::Blake3).then_some(i)
        })
        .collect();
    let mut out = vec![None; batch.len()];
    if blake3_indices.is_empty() {
        return out;
    }
    if blake3_indices.len() < 128 {
        for i in blake3_indices {
            out[i] = Some(batch[i].pow_hash_v2());
        }
        return out;
    }
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(4);
    let chunk_size = blake3_indices.len().div_ceil(workers);
    let computed: Vec<Vec<(usize, Hash)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for chunk in blake3_indices.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                chunk
                    .iter()
                    .map(|&idx| (idx, batch[idx].pow_hash_v2()))
                    .collect::<Vec<_>>()
            }));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    for part in computed {
        for (idx, h) in part {
            out[idx] = Some(h);
        }
    }
    out
}

async fn flush_pending_headers(
    store: &Arc<ChainStore>,
    pending: &mut Vec<(u32, HeaderMeta)>,
    durable: bool,
) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut batch = std::mem::take(pending);
    let store_bg = Arc::clone(store);
    let returned = tokio::task::spawn_blocking(move || -> Result<Vec<(u32, HeaderMeta)>> {
        store_bg.put_headers_batch_with_durability(&batch, durable)?;
        batch.clear();
        Ok(batch)
    })
    .await
    .map_err(|e| SyncError::Protocol(format!("header persist task failed: {e}")))??;
    *pending = returned;
    Ok(())
}

/// Pulls headers from `peer` via pipelined `getheaders` until the peer is caught up,
/// `max_headers` is reached (when `Some`), or `shutdown` triggers.
pub async fn sync_headers_from_peer(
    store: &Arc<ChainStore>,
    peer: &mut PeerConnection,
    max_headers: Option<u32>,
    shutdown: &watch::Receiver<bool>,
) -> Result<HeaderSyncReport> {
    ensure_genesis_header(store)?;
    let network = store.network();
    let blake3_anchor_h = blake3_anchor_height(network);
    let initial_summary = store.chain_summary()?;
    let mut logical_tip_height = initial_summary.header_height.unwrap_or(0);
    let mut logical_tip_meta = store.get_header(logical_tip_height)?;
    let mut logical_tip_hash = logical_tip_meta
        .as_ref()
        .map_or(network.params().genesis_hash, |h| Hash(h.hash));
    let mut logical_tip_work = logical_tip_meta
        .as_ref()
        .map_or([0u8; 32], |h| h.chain_work);
    let _ = logical_tip_meta.take();

    let mut report = HeaderSyncReport {
        tip_height: logical_tip_height,
        ..Default::default()
    };

    let mut session_cache = HeaderSessionCache::new(network);
    let mut pending_store: Vec<(u32, HeaderMeta)> = Vec::with_capacity(HEADER_COALESCE_BATCH);
    let mut headers_since_durable = 0usize;
    let mut in_flight_getheaders = false;
    let genesis_hash = network.params().genesis_hash;

    // Pipeline `getaddr` once so we harvest additional clearnet peers for parallel block downloads.
    let _ = peer.send(&Message::GetAddr).await;

    let sync_res: Result<()> = async {
        loop {
            if *shutdown.borrow() {
                break;
            }
            if let Some(cap) = max_headers
                && report.headers_added >= cap
            {
                break;
            }

            if !in_flight_getheaders {
                let locator = if pending_store.is_empty() {
                    store.build_header_locator()?
                } else {
                    let mut loc = Vec::with_capacity(4);
                    loc.push(logical_tip_hash);
                    if let Some((_, first_pending)) = pending_store.first() {
                        let prev = Hash(first_pending.prev_hash);
                        if prev != logical_tip_hash {
                            loc.push(prev);
                        }
                    }
                    if loc.last() != Some(&genesis_hash) {
                        loc.push(genesis_hash);
                    }
                    loc
                };
                let get_headers = Message::GetHeaders(MsgGetHeaders(BlockLocator {
                    protocol_version: peer.negotiated_pver(),
                    block_locator_hashes: locator,
                    hash_stop: Hash::ZERO,
                }));
                peer.send(&get_headers).await?;
            }
            in_flight_getheaders = false;

            let deadline = Instant::now() + HEADER_REPLY_DEADLINE;
            let mut non_matching_frames = 0usize;
            let mut unsolicited_headers = 0usize;
            let mut stop_rx = shutdown.clone();
            let batch = loop {
                if *stop_rx.borrow_and_update() {
                    return Ok(());
                }
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(SyncError::Protocol(
                        "timed out waiting for headers reply".into(),
                    ));
                };
                let msg = tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => return Ok(()),
                    res = tokio::time::timeout(remaining, peer.recv_raw()) => {
                        res.map_err(|_| SyncError::Protocol("timed out waiting for headers reply".into()))??
                    }
                };
                match msg {
                    Message::Headers(h) => {
                        if h.headers.is_empty() || h.headers[0].prev_block == logical_tip_hash {
                            break h.headers;
                        }
                        let first_prev = h.headers[0].prev_block;
                        let parent_known = pending_store
                            .iter()
                            .any(|(_, m)| Hash(m.hash) == first_prev)
                            || store.get_header_height_by_hash(&first_prev)?.is_some();
                        if parent_known {
                            break h.headers;
                        }
                        if h.headers.len() <= MAX_UNSOLICITED_HEADER_ANNOUNCEMENT
                            && unsolicited_headers < MAX_UNSOLICITED_HEADER_FRAMES
                        {
                            unsolicited_headers += 1;
                            non_matching_frames += 1;
                            if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                                return Err(SyncError::Protocol(
                                    "peer sent too many non-headers frames while waiting for headers"
                                        .into(),
                                ));
                            }
                            debug!(
                                "ignoring unsolicited disconnected headers announcement ({} header(s), unknown parent {first_prev}) while waiting for getheaders reply",
                                h.headers.len()
                            );
                            continue;
                        }
                        return Err(SyncError::Protocol(format!(
                            "received disconnected headers starting from unknown parent {first_prev}"
                        )));
                    }
                    other => {
                        non_matching_frames += 1;
                        if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                            return Err(SyncError::Protocol(
                                "peer sent too many non-headers frames while waiting for headers"
                                    .into(),
                            ));
                        }
                        match other {
                            Message::Addr(addrs) => {
                                let default_port = network.default_p2p_port();
                                for a in addrs.addr_list {
                                    if report.discovered_peers.len() >= MAX_DISCOVERED_PEERS {
                                        break;
                                    }
                                    if let Some(sock) = net_addr_to_socket(&a)
                                        && sock.port() == default_port
                                        && is_routable_clearnet(sock.ip())
                                    {
                                        report.discovered_peers.push(sock);
                                    }
                                }
                            }
                            Message::AddrV2(addrs) => {
                                let default_port = network.default_p2p_port();
                                for a in addrs.addr_list {
                                    if report.discovered_peers.len() >= MAX_DISCOVERED_PEERS {
                                        break;
                                    }
                                    if a.port != default_port {
                                        continue;
                                    }
                                    let sock = match a.addr_type {
                                        NetAddressType::IPV4 if a.encoded_addr.len() == 4 => {
                                            let ip = Ipv4Addr::new(
                                                a.encoded_addr[0],
                                                a.encoded_addr[1],
                                                a.encoded_addr[2],
                                                a.encoded_addr[3],
                                            );
                                            is_routable_clearnet(IpAddr::V4(ip))
                                                .then_some(SocketAddr::new(IpAddr::V4(ip), a.port))
                                        }
                                        NetAddressType::IPV6 if a.encoded_addr.len() == 16 => {
                                            let mut octets = [0u8; 16];
                                            octets.copy_from_slice(&a.encoded_addr);
                                            let ip = Ipv6Addr::from(octets);
                                            is_routable_clearnet(IpAddr::V6(ip))
                                                .then_some(SocketAddr::new(IpAddr::V6(ip), a.port))
                                        }
                                        _ => None,
                                    };
                                    if let Some(s) = sock {
                                        report.discovered_peers.push(s);
                                    }
                                }
                            }
                            Message::GetData(gd) => {
                                if !gd.inv_list.is_empty() {
                                    peer.send(&Message::NotFound(MsgNotFound {
                                        inv_list: gd.inv_list,
                                    }))
                                    .await?;
                                }
                            }
                            ctrl => {
                                let _ = peer.answer_peer_query(&ctrl).await?;
                            }
                        }
                    }
                }
            };

            if batch.is_empty() {
                break;
            }

            let first_prev = batch[0].prev_block;
            let is_direct_extension = first_prev == logical_tip_hash;

            // Pipeline the next `getheaders` BEFORE local validation/commit whenever this full
            // 2,000-header reply directly extends our tip and we still need more headers.
            let should_pipeline = is_direct_extension
                && (batch.len() as u64) >= MAX_BLOCK_HEADERS_PER_MSG
                && max_headers.is_none_or(|cap| {
                    report
                        .headers_added
                        .saturating_add(batch.len() as u32)
                        < cap
                })
                && !*shutdown.borrow();
            if should_pipeline
                && let Some(last_hdr) = batch.last()
            {
                let next_tip = last_hdr.block_hash();
                let mut loc = Vec::with_capacity(3);
                loc.push(next_tip);
                loc.push(logical_tip_hash);
                if genesis_hash != logical_tip_hash && genesis_hash != next_tip {
                    loc.push(genesis_hash);
                }
                let next_req = Message::GetHeaders(MsgGetHeaders(BlockLocator {
                    protocol_version: peer.negotiated_pver(),
                    block_locator_hashes: loc,
                    hash_stop: Hash::ZERO,
                }));
                peer.send(&next_req).await?;
                in_flight_getheaders = true;
            }

            let (anchor_height, anchor_work, is_fork) = if is_direct_extension {
                (logical_tip_height, logical_tip_work, false)
            } else {
                // Flush any coalesced pending headers first so fork lookup sees exact store state.
                if !pending_store.is_empty() {
                    flush_pending_headers(store, &mut pending_store, true).await?;
                    headers_since_durable = 0;
                }
                let Some(ah) = store.get_header_height_by_hash(&first_prev)? else {
                    return Err(SyncError::Protocol(format!(
                        "received disconnected headers starting from unknown parent {first_prev}"
                    )));
                };
                let anchor = store.get_header(ah)?.ok_or_else(|| {
                    SyncError::Protocol(format!("missing anchor header at height {ah}"))
                })?;
                let summary = store.chain_summary()?;
                let current_tip_height = summary.header_height.unwrap_or(0);
                if ah < current_tip_height
                    && let Some(cp_h) = highest_checkpoint_at_or_below(network, current_tip_height)
                    && ah < cp_h
                {
                    return Err(SyncError::Protocol(format!(
                        "rejecting header fork at height {ah} below reached checkpoint {cp_h}"
                    )));
                }
                (ah, anchor.chain_work, ah < current_tip_height)
            };

            let batch_hashes = BlockHeader::block_hashes_batch(&batch);
            let blake3_pow_hashes = precompute_blake3_pow_hashes(&batch, anchor_height, network);

            let mut prev_hash = first_prev;
            let mut work = anchor_work;
            let mut to_store: Vec<(u32, HeaderMeta)> = Vec::with_capacity(batch.len());
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);

            for (i, hdr) in batch.iter().enumerate() {
                if hdr.prev_block != prev_hash {
                    return Err(SyncError::Protocol(format!(
                        "non-contiguous header batch at offset {i}"
                    )));
                }
                let height = anchor_height.saturating_add(1 + i as u32);
                let hash = batch_hashes[i];

                verify_checkpoint(network, height, hash)?;
                {
                    let mut view = HeaderView::new(
                        store,
                        anchor_height,
                        &to_store,
                        &mut session_cache,
                        network,
                    );
                    verify_header_contextual(&mut view, hdr, height, network, now_secs)?;
                }
                if hdr.height != height {
                    return Err(SyncError::Protocol(format!(
                        "header height mismatch: expected {height}, got {}",
                        hdr.height
                    )));
                }
                if height > 0 {
                    let pow_hash = blake3_pow_hashes[i].unwrap_or(hash);
                    check_pow_fast(&pow_hash, hdr.bits, session_cache.pow_limit_u256)?;
                }

                let blk_work = session_cache.block_work(hdr.bits);
                work = add_u256_be(work, blk_work);
                to_store.push((
                    height,
                    header_meta_from_wire_with_hash(hdr, hash, network, work),
                ));
                prev_hash = hash;

                if let Some(cap) = max_headers
                    && report.headers_added + to_store.len() as u32 >= cap
                {
                    break;
                }
            }

            if to_store.is_empty() {
                break;
            }

            let new_tip_height = to_store.last().map_or(anchor_height, |(h, _)| *h);
            let new_tip_hash = to_store
                .last()
                .map_or(logical_tip_hash, |(_, m)| Hash(m.hash));
            let added = to_store.len() as u32;

            if is_fork {
                let summary = store.chain_summary()?;
                let current_tip_height = summary.header_height.unwrap_or(0);
                let current_tip_work = store
                    .get_header(current_tip_height)?
                    .map_or([0u8; 32], |h| h.chain_work);
                if work <= current_tip_work {
                    warn!(
                        "ignoring shorter/equal header fork ending at height {new_tip_height} (current tip {current_tip_height})"
                    );
                    break;
                }
                if let Some(indexed_h) = summary.indexed_height
                    && indexed_h.saturating_sub(anchor_height) > dcrdata_db::MAX_UNDO_DEPTH
                {
                    return Err(SyncError::Protocol(format!(
                        "rejecting header fork at height {anchor_height}: rollback from indexed height {indexed_h} exceeds MAX_UNDO_DEPTH ({})",
                        dcrdata_db::MAX_UNDO_DEPTH
                    )));
                }
                let store_bg = Arc::clone(store);
                let fork_batch = to_store;
                let removed = tokio::task::spawn_blocking(move || -> Result<u32> {
                    let removed = store_bg.truncate_headers_above(anchor_height)?;
                    store_bg.put_headers_batch_with_durability(&fork_batch, true)?;
                    Ok(removed)
                })
                .await
                .map_err(|e| SyncError::Protocol(format!("header fork-switch task failed: {e}")))??;
                session_cache.clear_chain_state();
                warn!(
                    "switching header chain at common ancestor {anchor_height} (truncated {removed} stale headers)"
                );
                headers_since_durable = 0;
            } else {
                for &(h, ref meta) in &to_store {
                    session_cache.record(
                        HeaderDiffNode {
                            height: h,
                            timestamp: i64::from(meta.time),
                            bits: meta.bits,
                        },
                        blake3_anchor_h,
                    );
                }
                session_cache.prune_below(new_tip_height);
                pending_store.extend(to_store);

                if pending_store.len() >= HEADER_COALESCE_BATCH {
                    headers_since_durable = headers_since_durable.saturating_add(pending_store.len());
                    let durable = headers_since_durable >= HEADER_DURABLE_INTERVAL;
                    flush_pending_headers(store, &mut pending_store, durable).await?;
                    if durable {
                        headers_since_durable = 0;
                    }
                }
            }

            logical_tip_height = new_tip_height;
            logical_tip_hash = new_tip_hash;
            logical_tip_work = work;
            report.headers_added = report.headers_added.saturating_add(added);
            report.tip_height = new_tip_height;

            if report.tip_height.is_multiple_of(20_000)
                || (batch.len() as u64) < MAX_BLOCK_HEADERS_PER_MSG
            {
                info!("synced headers to height {} (+{added})", report.tip_height);
            }

            if (batch.len() as u64) < MAX_BLOCK_HEADERS_PER_MSG {
                break;
            }
        }
        Ok(())
    }
    .await;

    // Always persist any buffered coalesced headers and make all relaxed header commits durable.
    if !pending_store.is_empty() {
        flush_pending_headers(store, &mut pending_store, true).await?;
    } else if headers_since_durable > 0 {
        let store_bg = Arc::clone(store);
        tokio::task::spawn_blocking(move || store_bg.flush_durable())
            .await
            .map_err(|e| SyncError::Protocol(format!("header flush task failed: {e}")))??;
    }

    sync_res?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn dummy_header(prev_block: Hash, height: u32, timestamp: u32, bits: u32) -> BlockHeader {
        BlockHeader {
            version: 1,
            prev_block,
            merkle_root: Hash::ZERO,
            stake_root: Hash::ZERO,
            vote_bits: 0,
            final_state: [0; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits,
            sbits: 0,
            height,
            size: 0,
            timestamp,
            nonce: 0,
            extra_data: [0; 32],
            stake_version: 0,
        }
    }

    #[test]
    fn contextual_header_checks_enforce_asert_difficulty_mtp_and_future_time() {
        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let store = ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap();
        ensure_genesis_header(&store).unwrap();
        let genesis = &network.params().genesis_block.header;
        let pow_limit_bits = network.params().pow_limit_bits;

        let mut cache = HeaderSessionCache::new(network);
        // Height 1 on Simnet: must use work_diff_v2_blake3_start_bits (pow_limit_bits).
        let now_secs = i64::from(genesis.timestamp) + 10_000;
        let h1 = dummy_header(
            genesis.block_hash(),
            1,
            genesis.timestamp + 10,
            pow_limit_bits,
        );
        {
            let mut view = HeaderView::new(&store, 0, &[], &mut cache, network);
            verify_header_contextual(&mut view, &h1, 1, network, now_secs).unwrap();
        }
        // Timestamp <= MTP (genesis timestamp) must fail.
        let h1_bad_mtp = dummy_header(genesis.block_hash(), 1, genesis.timestamp, pow_limit_bits);
        {
            let mut view = HeaderView::new(&store, 0, &[], &mut cache, network);
            assert!(
                verify_header_contextual(&mut view, &h1_bad_mtp, 1, network, now_secs).is_err()
            );
        }
        // Timestamp > now + 2 hours must fail.
        let h1_future = dummy_header(
            genesis.block_hash(),
            1,
            (now_secs + MAX_TIME_OFFSET_SECS + 10) as u32,
            pow_limit_bits,
        );
        {
            let mut view = HeaderView::new(&store, 0, &[], &mut cache, network);
            assert!(verify_header_contextual(&mut view, &h1_future, 1, network, now_secs).is_err());
        }

        // Stage height 1 and verify that a mismatched difficulty bits value is rejected at height 2.
        let mut staged = vec![(1u32, header_meta_from_wire(&h1, network, [0u8; 32]))];
        let h2_wrong_bits = dummy_header(h1.block_hash(), 2, h1.timestamp + 60, 0x1d00_ffff);
        {
            let mut view = HeaderView::new(&store, 0, &staged, &mut cache, network);
            let err = verify_header_contextual(&mut view, &h2_wrong_bits, 2, network, now_secs)
                .unwrap_err();
            assert!(
                err.to_string().contains("difficulty bits"),
                "expected difficulty bits mismatch, got: {err}"
            );
        }

        // Test BLAKE-256 EMA retarget on Regnet (where DCP-0011 is inactive):
        // fake pow_limit_bits at a non-retarget height after a harder block must be rejected.
        let dir_reg = tempdir().unwrap();
        let reg_store =
            ChainStore::open(dir_reg.path(), DcrNetwork::Regnet, 8 * 1024 * 1024).unwrap();
        ensure_genesis_header(&reg_store).unwrap();
        let reg_gen = &DcrNetwork::Regnet.params().genesis_block.header;
        let harder_bits = 0x1e0f_ffff;
        let reg_h1 = dummy_header(reg_gen.block_hash(), 1, reg_gen.timestamp + 10, harder_bits);
        staged.clear();
        staged.push((
            1,
            header_meta_from_wire(&reg_h1, DcrNetwork::Regnet, [0u8; 32]),
        ));
        let reg_h2_fake_min = dummy_header(
            reg_h1.block_hash(),
            2,
            reg_h1.timestamp + 10,
            DcrNetwork::Regnet.params().pow_limit_bits,
        );
        let mut reg_cache = HeaderSessionCache::new(DcrNetwork::Regnet);
        {
            let mut view =
                HeaderView::new(&reg_store, 0, &staged, &mut reg_cache, DcrNetwork::Regnet);
            let err = verify_header_contextual(
                &mut view,
                &reg_h2_fake_min,
                2,
                DcrNetwork::Regnet,
                i64::from(reg_gen.timestamp) + 10_000,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("difficulty bits"),
                "expected fake min-difficulty header to be rejected, got: {err}"
            );
        }
    }

    #[test]
    fn fast_pow_matches_dcroxide_standalone_across_boundaries() {
        let pow_limit_bits = DcrNetwork::Mainnet.params().pow_limit_bits;
        let pow_limit_big = dcroxide_standalone::compact_to_big(pow_limit_bits);
        let pow_limit_u256 = compact_to_u256_le(pow_limit_bits).unwrap();

        let sample_bits = [
            0u32,
            0x0080_0001,
            0x1d00_ffff,
            0x1a01_2345,
            0x207f_ffff,
            0x2101_0000,
            pow_limit_bits,
        ];
        let sample_hashes = [
            Hash([0u8; 32]),
            Hash([0xffu8; 32]),
            DcrNetwork::Mainnet.params().genesis_hash,
            Hash([
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
                0x00, 0x00, 0x00, 0x00,
            ]),
        ];
        for bits in sample_bits {
            for hash in sample_hashes {
                let ref_ok =
                    dcroxide_standalone::check_proof_of_work(&hash, bits, &pow_limit_big).is_ok();
                let fast_ok = check_pow_fast(&hash, bits, pow_limit_u256).is_ok();
                assert_eq!(
                    fast_ok, ref_ok,
                    "PoW mismatch for bits=0x{bits:08x}, hash={hash}"
                );
            }
        }
    }
}
