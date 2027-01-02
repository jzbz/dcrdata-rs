//! REST JSON API (`/api/v1/*`) and live WebSocket (`/ws`) for `dcrdata-rs`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::Engine as _;
use dcrdata_db::{
    AddrKey, CSPP_DENOM_EXPONENTS, CSPP_DENOMINATIONS, MIN_SWAP_SIG_SCRIPT_LEN, SwapDirection,
    TxKind, TxSwapAnnotation, classify_mix_tx, classify_standalone_tx,
};
use dcroxide_chainhash::{Hash, hash_b};
use dcroxide_dcrec::secp256k1::ecdsa;
use dcroxide_txscript::stdaddr::{
    decode_address_v0, hash160, new_address_pub_key_hash_ecdsa_secp256k1_v0,
};
use dcroxide_wire::write_var_int;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};

use crate::state::{
    AppState, RawTxDecodeError, WebCaches, decode_raw_tx_hex, difficulty_from_bits, fmt_dcr,
    parse_exact_hash,
};

/// Prefix written before every signed Decred message (`wallet/wallet.go`).
const SIGNED_MESSAGE_MAGIC: &str = "Decred Signed Message:\n";

/// Maximum number of transaction outputs materialized in a `POST /api/v1/tools/decode` response.
pub const MAX_DECODE_OUTPUTS: usize = 2_000;

/// Maximum base64 length accepted for a 65-byte compact message signature (88 chars + headroom).
const MAX_VERIFY_SIG_BASE64_LEN: usize = 128;

/// Bounds concurrent blocking `/api/v1/tools/decode` operations across all HTTP clients.
#[derive(Clone)]
pub struct DecodeLimiter {
    permits: Arc<Semaphore>,
}

impl DecodeLimiter {
    /// Creates a new [`DecodeLimiter`] allowing up to `max_concurrent` active decodes.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }
}

async fn run_blocking(f: impl FnOnce() -> Response + Send + 'static) -> Response {
    match tokio::task::spawn_blocking(f).await {
        Ok(resp) => resp,
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "worker task failed").into_response(),
    }
}

/// Returns pre-serialized JSON bytes with `application/json` content type without copying.
fn json_bytes_response(bytes: Bytes) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        bytes,
    )
        .into_response()
}

/// `GET /api/v1` — machine-readable index of available API endpoints.
pub async fn api_index(State(state): State<AppState>) -> Response {
    Json(json!({
        "service": "dcrdata-rs",
        "network": state.network.id(),
        "version": env!("CARGO_PKG_VERSION"),
        "docs": "/api",
        "endpoints": [
            { "method": "GET",  "path": "/api/v1",                      "description": "API endpoint index" },
            { "method": "GET",  "path": "/api/v1/status",               "description": "Chain, staking, treasury, mempool, and network-map health summary" },
            { "method": "GET",  "path": "/api/v1/price",                "description": "Cached multi-source DCR/USD and DCR/BTC exchange rates" },
            { "method": "GET",  "path": "/api/v1/blocks",               "query": "from=<height>&limit=<1..100>", "description": "Paginated block summaries" },
            { "method": "GET",  "path": "/api/v1/block/{id}",           "description": "Block header metadata and regular/stake txids (height, hash, or 'best')" },
            { "method": "GET",  "path": "/api/v1/tx/{txid}",            "description": "Confirmed or mempool transaction details" },
            { "method": "GET",  "path": "/api/v1/address/{addr}",       "description": "Address totals and up to 200 UTXOs" },
            { "method": "GET",  "path": "/api/v1/mempool",              "description": "Live mempool snapshot" },
            { "method": "GET",  "path": "/api/v1/staking",              "description": "Live ticket price, pool size, and PoS staking totals" },
            { "method": "GET",  "path": "/api/v1/privacy",              "description": "StakeShuffle / CoinShuffle++ live anonymity set, mixed tickets, denominations, daily series, and recent mix transactions" },
            { "method": "GET",  "path": "/api/v1/swaps",                "query": "from=<height>&limit=<1..200>", "description": "On-chain atomic swap summary, UTC daily volume and DCRDEX buy/sell breakdown, and paginated recent swap spends" },
            { "method": "GET",  "path": "/api/v1/treasury",             "description": "Decentralized treasury balance, totals, and recent TAdd/TSpend events" },
            { "method": "GET",  "path": "/api/v1/agendas",              "description": "On-chain consensus deployment agendas and SSGen vote tallies" },
            { "method": "GET",  "path": "/api/v1/charts",               "description": "Daily chain statistics time series" },
            { "method": "GET",  "path": "/api/v1/richlist",             "query": "limit=<1..500>", "description": "Top funded Decred addresses and balance-tier wealth distribution" },
            { "method": "GET",  "path": "/api/v1/map/summary",          "description": "Network map summary, top countries, ASNs, and user agents" },
            { "method": "GET",  "path": "/api/v1/map/nodes",            "description": "Reachable public P2P nodes" },
            { "method": "POST", "path": "/api/v1/tools/decode",         "description": "Decode a raw hex Decred transaction" },
            { "method": "POST", "path": "/api/v1/tools/broadcast",      "description": "Validate and relay a signed raw Decred transaction over P2P" },
            { "method": "POST", "path": "/api/v1/tools/verify-message", "description": "Verify a signed Decred message" },
            { "method": "GET",  "path": "/api/v1/spv/headers.bin",      "query": "from=<height>&count=<1..50000>", "description": "Raw 180-byte consensus wire block headers batch for Web-SPV" },
            { "method": "GET",  "path": "/api/v1/spv/block/{id}.bin",   "description": "Raw consensus wire MsgBlock bytes (height or hash) for Web-SPV" },
            { "method": "POST", "path": "/api/v1/dcrtime/{action}",     "description": "Stateless CORS forwarder to dcrtime v2 batch timestamp/verify" },
            { "method": "GET",  "path": "/api/v1/politeia/{*path}",     "description": "Stateless CORS forwarder to Politeia v1 records/ticketvote API" },
            { "method": "GET",  "path": "/ws",                          "description": "WebSocket live event stream" },
            { "method": "GET",  "path": "/ws/p2p",                      "description": "Allowlisted Decred P2P SPV + StakeShuffle WebSocket bridge" },
            { "method": "GET",  "path": "/download/address/{addr}.csv", "description": "Address transaction history CSV export" },
            { "method": "GET",  "path": "/api/block/best/height",       "description": "Go dcrdata compat: best indexed block height (text/plain)" },
            { "method": "GET",  "path": "/api/block/best/hash",         "description": "Go dcrdata compat: best indexed block hash (text/plain)" },
            { "method": "GET",  "path": "/api/block/{idx}/header",      "description": "Go dcrdata compat: verbose block header JSON" },
            { "method": "GET",  "path": "/api/block/hash/{hash}/verbose", "description": "Go dcrdata compat: verbose block JSON with tx/stx lists" },
            { "method": "GET",  "path": "/api/block/hash/{hash}/tx",    "description": "Go dcrdata compat: block regular and stake txids" },
            { "method": "GET",  "path": "/api/tx/{txid}",               "query": "spends=<bool>", "description": "Go dcrdata compat: decoded transaction JSON with output script versions" },
            { "method": "GET",  "path": "/api/supply",                  "description": "Go dcrdata compat: current mined and ultimate DCR coin supply in atoms" },
            { "method": "GET",  "path": "/api/supply/circulating",      "query": "dcr=<bool>", "description": "Go dcrdata compat: circulating (mined) DCR supply in atoms or decimal DCR" },
            { "method": "GET",  "path": "/api/exchangerate",            "query": "code=<fiat>", "description": "Go dcrdata compat: DCR/BTC fiat exchange rates and per-exchange quotes" },
            { "method": "GET",  "path": "/api/exchanges/codes",         "description": "Go dcrdata compat: supported fiat currency codes for /api/exchangerate" },
            { "method": "GET",  "path": "/insight/api/addr/{addr}",     "description": "Insight compat: address balance and transaction count summary" },
            { "method": "GET",  "path": "/insight/api/addr/{addr}/{command}", "description": "Insight compat: address utxo, balance, totalReceived, totalSent, unconfirmedBalance" },
            { "method": "GET",  "path": "/insight/api/tx/{txid}",       "description": "Insight compat: transaction JSON with spentTxId/spentIndex/spentHeight" },
            { "method": "GET",  "path": "/insight/api/rawtx/{txid}",    "description": "Insight compat: raw full-serialized hex transaction" },
            { "method": "POST", "path": "/insight/api/tx/send",         "description": "Insight compat: validate and relay a signed raw transaction" },
            { "method": "GET",  "path": "/insight/api/utils/estimatefee", "description": "Insight compat: relay fee rate estimate (DCR/kB)" }
        ]
    }))
    .into_response()
}

/// `GET /api/v1/price` — returns cached multi-source DCR/USD and DCR/BTC exchange rates.
pub async fn api_price(State(state): State<AppState>) -> Response {
    let Some(price_slot) = &state.price else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "price feed disabled" })),
        )
            .into_response();
    };
    let snap = price_slot.load();
    let Some(body) = snap.to_api_response() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "price data not yet available" })),
        )
            .into_response();
    };
    let cache_control = if body.stale {
        HeaderValue::from_static("no-cache")
    } else {
        HeaderValue::from_static("public, max-age=30")
    };
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, cache_control)],
        Json(body),
    )
        .into_response()
}

#[derive(Serialize)]
struct ApiStatusResponse {
    network: &'static str,
    version: &'static str,
    syncing: bool,
    header_height: Option<u32>,
    indexed_height: Option<u32>,
    indexed_hash: String,
    total_txs: u64,
    live_utxo_count: u64,
    funded_address_count: u64,
    total_issued_atoms: u64,
    total_issued_dcr: String,
    staked_atoms: u64,
    staked_dcr: String,
    staked_percent: f64,
    live_ticket_count: u64,
    anonymity_set_atoms: u64,
    anonymity_set_dcr: String,
    mixed_percent: f64,
    mixed_utxo_count: u64,
    mixed_ticket_atoms: u64,
    mixed_ticket_count: u64,
    total_mix_txs: u64,
    total_mixed_split_txs: u64,
    swap_redeem_count: u64,
    swap_redeem_atoms: u64,
    swap_redeem_dcr: String,
    swap_refund_count: u64,
    swap_refund_atoms: u64,
    swap_refund_dcr: String,
    ticket_price_atoms: u64,
    ticket_price_dcr: String,
    ticket_pool_size: u32,
    stake_version: u32,
    total_tickets: u64,
    total_votes: u64,
    total_revocations: u64,
    treasury_balance_atoms: u64,
    treasury_balance_dcr: String,
    mempool_txs: usize,
    mempool_bytes: usize,
    reachable_nodes: usize,
    discovered_nodes: usize,
}

/// `GET /api/v1/status` — returns chain, staking, treasury, mempool, and network-map health summary.
pub async fn api_status(State(state): State<AppState>) -> Response {
    let store = Arc::clone(&state.store);
    let (summary, mix, swaps) = tokio::task::spawn_blocking(move || {
        (
            store.chain_summary().unwrap_or_default(),
            store.mixing_summary().unwrap_or_default(),
            store.swap_summary().unwrap_or_default(),
        )
    })
    .await
    .unwrap_or_default();
    let sync = state.sync_status.load();
    let (mempool_txs, mempool_bytes) = state.mempool.counts();
    let net = state.crawler_snap.load();

    let code = if summary.indexed_height.is_some() || net.summary.total_reachable > 0 {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        code,
        Json(ApiStatusResponse {
            network: state.network.id(),
            version: env!("CARGO_PKG_VERSION"),
            syncing: sync.syncing,
            header_height: summary.header_height,
            indexed_height: summary.indexed_height,
            indexed_hash: Hash(summary.indexed_hash).to_string(),
            total_txs: summary.total_txs,
            live_utxo_count: summary.live_utxo_count,
            funded_address_count: summary.funded_address_count,
            total_issued_atoms: summary.total_issued_atoms,
            total_issued_dcr: fmt_dcr(summary.total_issued_atoms),
            staked_atoms: summary.staked_atoms,
            staked_dcr: fmt_dcr(summary.staked_atoms),
            staked_percent: summary.staked_percent(),
            live_ticket_count: summary.live_ticket_count,
            anonymity_set_atoms: mix.anonymity_set_atoms,
            anonymity_set_dcr: fmt_dcr(mix.anonymity_set_atoms),
            mixed_percent: mix.mixed_percent(summary.total_issued_atoms),
            mixed_utxo_count: mix.mixed_utxo_count,
            mixed_ticket_atoms: mix.mixed_ticket_atoms,
            mixed_ticket_count: mix.mixed_ticket_count,
            total_mix_txs: mix.total_mix_txs,
            total_mixed_split_txs: mix.total_mixed_split_txs,
            swap_redeem_count: swaps.total_redeem_count,
            swap_redeem_atoms: swaps.total_redeem_atoms,
            swap_redeem_dcr: fmt_dcr(swaps.total_redeem_atoms),
            swap_refund_count: swaps.total_refund_count,
            swap_refund_atoms: swaps.total_refund_atoms,
            swap_refund_dcr: fmt_dcr(swaps.total_refund_atoms),
            ticket_price_atoms: summary.current_sbits,
            ticket_price_dcr: fmt_dcr(summary.current_sbits),
            ticket_pool_size: summary.current_pool_size,
            stake_version: summary.current_stake_version,
            total_tickets: summary.total_tickets,
            total_votes: summary.total_votes,
            total_revocations: summary.total_revocations,
            treasury_balance_atoms: summary.treasury_balance_atoms,
            treasury_balance_dcr: fmt_dcr(summary.treasury_balance_atoms),
            mempool_txs,
            mempool_bytes,
            reachable_nodes: net.summary.total_reachable,
            discovered_nodes: net.summary.total_discovered,
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct ApiBlocksQuery {
    from: Option<u32>,
    limit: Option<u32>,
}

/// `GET /api/v1/blocks`
pub async fn api_blocks(
    State(state): State<AppState>,
    Query(q): Query<ApiBlocksQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(20).clamp(1, 100);
    let Some(tip) = state
        .store
        .chain_summary()
        .ok()
        .and_then(|s| s.indexed_height)
    else {
        return Json(json!([])).into_response();
    };
    let start = q.from.map_or(tip, |f| f.min(tip));
    let end = start.saturating_sub(limit - 1);
    let metas = state
        .store
        .list_block_metas_desc(end, start)
        .unwrap_or_default();
    let rows: Vec<_> = metas
        .into_iter()
        .map(|m| {
            json!({
                "height": m.height,
                "hash": Hash(m.hash).to_string(),
                "prev_hash": Hash(m.prev_hash).to_string(),
                "time": m.time,
                "bits": format!("{:08x}", m.bits),
                "difficulty": difficulty_from_bits(m.bits),
                "sbits": m.sbits,
                "pool_size": m.pool_size,
                "voters": m.voters,
                "fresh_stake": m.fresh_stake,
                "revocations": m.revocations,
                "vote_bits": m.vote_bits,
                "stake_version": m.stake_version,
                "pow_era": m.pow_era.label(),
                "size": m.size,
                "regular_tx_count": m.regular_tx_count,
                "stake_tx_count": m.stake_tx_count,
                "tx_count": m.total_tx_count(),
                "fees_atoms": m.total_fees_atoms,
                "subsidy_atoms": m.total_subsidy_atoms(),
                "approves_parent": m.approves_parent,
                "regular_disapproved": m.regular_disapproved,
            })
        })
        .collect();
    Json(rows).into_response()
}

/// `GET /api/v1/block/{id}` (height, 64-char hex hash, or `"best"`)
pub async fn api_block(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let meta = if id == "best" {
        state
            .store
            .chain_summary()
            .ok()
            .and_then(|s| s.indexed_height)
            .and_then(|h| state.store.get_block_meta(h).ok().flatten())
    } else if let Ok(h) = id.parse::<u32>() {
        state.store.get_block_meta(h).ok().flatten()
    } else if let Some(hash) = parse_exact_hash(&id) {
        state.store.get_block_by_hash(&hash).ok().flatten()
    } else {
        None
    };

    let Some(m) = meta else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "block not found" })),
        )
            .into_response();
    };
    let store_bg = Arc::clone(&state.store);
    let height = m.height;
    let (regular_txids, stake_txids): (Vec<String>, Vec<String>) =
        tokio::task::spawn_blocking(move || {
            store_bg.get_block_txids(height).ok().flatten().map_or_else(
                Default::default,
                |(reg, stk)| {
                    (
                        reg.into_iter().map(|h| h.to_string()).collect(),
                        stk.into_iter().map(|h| h.to_string()).collect(),
                    )
                },
            )
        })
        .await
        .unwrap_or_default();

    Json(json!({
        "height": m.height,
        "hash": Hash(m.hash).to_string(),
        "prev_hash": Hash(m.prev_hash).to_string(),
        "merkle_root": Hash(m.merkle_root).to_string(),
        "stake_root": Hash(m.stake_root).to_string(),
        "version": m.version,
        "time": m.time,
        "bits": format!("{:08x}", m.bits),
        "difficulty": difficulty_from_bits(m.bits),
        "sbits": m.sbits,
        "ticket_price_dcr": fmt_dcr(m.sbits.max(0) as u64),
        "pool_size": m.pool_size,
        "voters": m.voters,
        "fresh_stake": m.fresh_stake,
        "revocations": m.revocations,
        "vote_bits": m.vote_bits,
        "stake_version": m.stake_version,
        "pow_era": m.pow_era.label(),
        "nonce": m.nonce,
        "size": m.size,
        "regular_tx_count": m.regular_tx_count,
        "stake_tx_count": m.stake_tx_count,
        "tx_count": m.total_tx_count(),
        "fees_atoms": m.total_fees_atoms,
        "pow_subsidy_atoms": m.pow_subsidy_atoms,
        "pos_subsidy_atoms": m.pos_subsidy_atoms,
        "treasury_subsidy_atoms": m.treasury_subsidy_atoms,
        "approves_parent": m.approves_parent,
        "regular_disapproved": m.regular_disapproved,
        "regular_txids": regular_txids,
        "stake_txids": stake_txids,
    }))
    .into_response()
}

fn swap_annotation_json(ann: &TxSwapAnnotation) -> serde_json::Value {
    json!({
        "role": ann.role.api_name(),
        "role_label": ann.role.label(),
        "status": ann.status.api_name(),
        "vin": ann.vin,
        "vout": ann.vout,
        "contract_txid": Hash(ann.contract_txid).to_string(),
        "contract_vout": ann.contract_vout,
        "spend_txid": Hash(ann.spend_txid).to_string(),
        "spend_vin": ann.spend_vin,
        "funding_height": ann.funding_height,
        "funding_time": ann.funding_time,
        "spend_height": ann.spend_height,
        "amount_atoms": ann.amount_atoms,
        "amount_dcr": fmt_dcr(ann.amount_atoms),
        "direction": ann.direction.map(SwapDirection::api_name),
        "lock_time": ann.lock_time,
        "secret_hash": hex::encode(ann.secret_hash),
        "secret": ann.secret.as_deref().map(hex::encode),
        "recipient_address": ann.recipient_address,
        "refund_address": ann.refund_address,
    })
}

/// `GET /api/v1/tx/{txid}`
pub async fn api_tx(State(state): State<AppState>, Path(txid_str): Path<String>) -> Response {
    let Some(txid) = parse_exact_hash(&txid_str) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid txid" })),
        )
            .into_response();
    };

    let store_bg = Arc::clone(&state.store);
    if let Ok(Ok(Some((loc, tx, sbits, swaps)))) = tokio::task::spawn_blocking(move || {
        store_bg.read_tx(&txid).map(|opt| {
            opt.map(|(loc, tx)| {
                let bmeta = store_bg.get_block_meta(loc.height).ok().flatten();
                let sbits = bmeta.as_ref().map_or(0, |m| m.sbits);
                let btime = bmeta.as_ref().map(|m| m.time);
                let spent_outputs = if loc.tree == 0 && !loc.disapproved {
                    store_bg
                        .get_spent_by_outputs(&txid, tx.tx_out.len() as u32)
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let swaps = store_bg
                    .inspect_tx_swaps(&txid, &tx, Some(&loc), btime, &spent_outputs)
                    .unwrap_or_default();
                (loc, tx, sbits, swaps)
            })
        })
    })
    .await
    {
        let vote_meta = (loc.tx_kind == TxKind::Vote).then(|| {
            json!({
                "vote_version": dcroxide_stake::ssgen_version(&tx),
                "vote_bits": dcroxide_stake::ssgen_vote_bits(&tx),
            })
        });
        let mixing_meta = (loc.tree == 0 && loc.tx_kind == TxKind::Regular)
            .then(|| classify_mix_tx(&tx, sbits))
            .flatten()
            .map(|m| {
                json!({
                    "kind": m.kind.api_name(),
                    "kind_label": m.kind.label(),
                    "denom_atoms": m.denom_atoms,
                    "denom_dcr": fmt_dcr(m.denom_atoms),
                    "mix_count": m.mix_count,
                    "mixed_volume_atoms": m.mixed_volume_atoms(),
                    "mixed_volume_dcr": fmt_dcr(m.mixed_volume_atoms()),
                })
            });
        let swaps_json: Vec<_> = swaps.iter().map(swap_annotation_json).collect();
        return Json(json!({
            "txid": txid.to_string(),
            "confirmed": !loc.disapproved,
            "block_height": loc.height,
            "tree": if loc.tree == 0 { "regular" } else { "stake" },
            "tx_index": loc.tx_index,
            "tx_kind": loc.tx_kind.api_name(),
            "tx_kind_label": loc.tx_kind.label(),
            "disapproved": loc.disapproved,
            "version": tx.version,
            "lock_time": tx.lock_time,
            "expiry": tx.expiry,
            "size": tx.serialize_size(),
            "total_in_atoms": loc.total_in_atoms,
            "total_out_atoms": loc.total_out_atoms,
            "fee_atoms": loc.fee_atoms,
            "vin_count": tx.tx_in.len(),
            "vout_count": tx.tx_out.len(),
            "vote": vote_meta,
            "mixing": mixing_meta,
            "swaps": swaps_json,
        }))
        .into_response();
    }

    if let Some(entry) = state.mempool.get(&txid) {
        let mixing_meta = entry.mix_info.map(|m| {
            json!({
                "kind": m.kind.api_name(),
                "kind_label": m.kind.label(),
                "denom_atoms": m.denom_atoms,
                "denom_dcr": fmt_dcr(m.denom_atoms),
                "mix_count": m.mix_count,
                "mixed_volume_atoms": m.mixed_volume_atoms(),
                "mixed_volume_dcr": fmt_dcr(m.mixed_volume_atoms()),
            })
        });
        let has_candidate_swap_in = entry.tx_kind == TxKind::Regular
            && entry
                .tx
                .tx_in
                .iter()
                .any(|inp| inp.signature_script.len() >= MIN_SWAP_SIG_SCRIPT_LEN);
        let swaps_json: Vec<_> = if has_candidate_swap_in {
            let store_bg = Arc::clone(&state.store);
            let tx_clone = entry.tx.clone();
            tokio::task::spawn_blocking(move || {
                store_bg
                    .inspect_tx_swaps(&txid, &tx_clone, None, None, &[])
                    .unwrap_or_default()
            })
            .await
            .unwrap_or_default()
            .iter()
            .map(swap_annotation_json)
            .collect()
        } else {
            Vec::new()
        };
        return Json(json!({
            "txid": txid.to_string(),
            "confirmed": false,
            "tx_kind": entry.tx_kind.api_name(),
            "tx_kind_label": entry.tx_kind.label(),
            "version": entry.tx.version,
            "lock_time": entry.tx.lock_time,
            "expiry": entry.tx.expiry,
            "size": entry.size,
            "total_in_atoms": entry.total_in_atoms,
            "total_out_atoms": entry.total_out_atoms,
            "fee_atoms": entry.fee_atoms,
            "first_seen": entry.first_seen,
            "vin_count": entry.tx.tx_in.len(),
            "vout_count": entry.tx.tx_out.len(),
            "mixing": mixing_meta,
            "swaps": swaps_json,
        }))
        .into_response();
    }

    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "transaction not found" })),
    )
        .into_response()
}

/// `GET /api/v1/address/{addr}`
pub async fn api_address(State(state): State<AppState>, Path(addr_str): Path<String>) -> Response {
    let Ok(addr) = decode_address_v0(&addr_str, state.network.params()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid Decred address" })),
        )
            .into_response();
    };
    let key = AddrKey::from_address(&addr);
    let store = Arc::clone(&state.store);
    let (totals, raw_utxos) = tokio::task::spawn_blocking(move || {
        let totals = store
            .get_addr_summary(&key)
            .ok()
            .flatten()
            .unwrap_or_default();
        let utxos = store.list_addr_utxos(&key, 200).unwrap_or_default();
        (totals, utxos)
    })
    .await
    .unwrap_or_default();
    let utxos: Vec<_> = raw_utxos
        .into_iter()
        .map(|(txid, vout, val)| {
            json!({
                "txid": txid.to_string(),
                "vout": vout,
                "value_atoms": val,
                "value_dcr": fmt_dcr(val),
            })
        })
        .collect();

    Json(json!({
        "address": addr.encode(),
        "kind": key.kind_label(),
        "balance_atoms": totals.balance_atoms,
        "balance_dcr": fmt_dcr(totals.balance_atoms),
        "received_atoms": totals.received_atoms,
        "spent_atoms": totals.spent_atoms,
        "tx_count": totals.tx_count,
        "utxo_count": totals.utxo_count,
        "utxos": utxos,
    }))
    .into_response()
}

/// `GET /api/v1/mempool`
pub async fn api_mempool(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    let mp_gen = state.mempool.generation();
    if let Some(bytes) = caches.try_mempool_api_json_cached(mp_gen) {
        return json_bytes_response(bytes);
    }
    run_blocking(move || json_bytes_response(caches.mempool_api_json(&state.mempool))).await
}

/// `GET /api/v1/staking`
pub async fn api_staking(State(state): State<AppState>) -> Response {
    run_blocking(move || {
        let summary = state.store.chain_summary().unwrap_or_default();
        let params = state.network.params();
        let target_pool = u32::from(params.ticket_pool_size) * u32::from(params.tickets_per_block);
        Json(json!({
            "indexed_height": summary.indexed_height,
            "staked_atoms": summary.staked_atoms,
            "staked_dcr": fmt_dcr(summary.staked_atoms),
            "staked_percent": summary.staked_percent(),
            "live_ticket_count": summary.live_ticket_count,
            "ticket_price_atoms": summary.current_sbits,
            "ticket_price_dcr": fmt_dcr(summary.current_sbits),
            "pool_size": summary.current_pool_size,
            "target_pool_size": target_pool,
            "stake_version": summary.current_stake_version,
            "total_tickets": summary.total_tickets,
            "total_votes": summary.total_votes,
            "total_revocations": summary.total_revocations,
            "stake_diff_window_size": params.stake_diff_window_size,
            "ticket_maturity": params.ticket_maturity,
            "ticket_expiry": params.ticket_expiry,
        }))
        .into_response()
    })
    .await
}

/// `GET /api/v1/privacy`
#[allow(clippy::cast_precision_loss)]
pub async fn api_privacy(State(state): State<AppState>) -> Response {
    let store = Arc::clone(&state.store);
    let (summary, mix, recent_raw, daily_raw) = tokio::task::spawn_blocking(move || {
        let summary = store.chain_summary().unwrap_or_default();
        let mix = store.mixing_summary().unwrap_or_default();
        let recent = store.list_mix_events(100).unwrap_or_default();
        let daily = store.list_daily_mix_stats_arc().unwrap_or_default();
        (summary, mix, recent, daily)
    })
    .await
    .unwrap_or_default();
    let recent_events: Vec<_> = recent_raw
        .into_iter()
        .map(|ev| {
            json!({
                "height": ev.height,
                "tx_index": ev.tx_index,
                "txid": Hash(ev.txid).to_string(),
                "time": ev.time,
                "kind": ev.kind.api_name(),
                "kind_label": ev.kind.label(),
                "denom_atoms": ev.denom_atoms,
                "denom_dcr": fmt_dcr(ev.denom_atoms),
                "mix_count": ev.mix_count,
                "mixed_volume_atoms": ev.mixed_volume_atoms(),
                "mixed_volume_dcr": fmt_dcr(ev.mixed_volume_atoms()),
                "vin_count": ev.vin_count,
                "vout_count": ev.vout_count,
                "total_out_atoms": ev.total_out_atoms,
                "fee_atoms": ev.fee_atoms,
            })
        })
        .collect();
    let daily: Vec<_> = daily_raw
        .iter()
        .map(|(day, d)| {
            json!({
                "day": day,
                "block_count": d.block_count,
                "mix_tx_count": d.mix_tx_count,
                "mixed_split_tx_count": d.mixed_split_tx_count,
                "mix_volume_atoms": d.mix_volume_atoms,
                "split_volume_atoms": d.split_volume_atoms,
                "mix_outputs": d.mix_outputs,
                "split_outputs": d.split_outputs,
                "end_anonymity_set_atoms": d.end_anonymity_set_atoms,
                "end_mixed_ticket_atoms": d.end_mixed_ticket_atoms,
                "end_total_issued_atoms": d.end_total_issued_atoms,
                "end_mixed_percent": d.end_mixed_percent(),
            })
        })
        .collect();

    let total_cspp_vol = mix.total_mix_volume_atoms;
    let denominations: Vec<_> = (0..CSPP_DENOMINATIONS.len())
        .map(|i| {
            let denom = CSPP_DENOMINATIONS[i];
            let vol = denom.saturating_mul(mix.denom_output_counts[i]);
            let share = if total_cspp_vol > 0 {
                (vol as f64 / total_cspp_vol as f64) * 100.0
            } else {
                0.0
            };
            json!({
                "exponent": CSPP_DENOM_EXPONENTS[i],
                "denom_atoms": denom,
                "denom_dcr": fmt_dcr(denom),
                "tx_count": mix.denom_tx_counts[i],
                "output_count": mix.denom_output_counts[i],
                "volume_atoms": vol,
                "volume_dcr": fmt_dcr(vol),
                "volume_share_percent": share,
            })
        })
        .collect();

    let mixed_ticket_pool_percent = if summary.current_pool_size > 0 {
        ((mix.mixed_ticket_count as f64 / f64::from(summary.current_pool_size)) * 100.0)
            .clamp(0.0, 100.0)
    } else {
        0.0
    };

    Json(json!({
        "indexed_height": summary.indexed_height,
        "total_issued_atoms": summary.total_issued_atoms,
        "anonymity_set_atoms": mix.anonymity_set_atoms,
        "anonymity_set_dcr": fmt_dcr(mix.anonymity_set_atoms),
        "mixed_percent": mix.mixed_percent(summary.total_issued_atoms),
        "mixed_utxo_count": mix.mixed_utxo_count,
        "mixed_ticket_atoms": mix.mixed_ticket_atoms,
        "mixed_ticket_dcr": fmt_dcr(mix.mixed_ticket_atoms),
        "mixed_ticket_count": mix.mixed_ticket_count,
        "ticket_pool_size": summary.current_pool_size,
        "mixed_ticket_pool_percent": mixed_ticket_pool_percent,
        "total_mix_txs": mix.total_mix_txs,
        "total_mixed_split_txs": mix.total_mixed_split_txs,
        "total_mix_volume_atoms": mix.total_mix_volume_atoms,
        "total_mix_volume_dcr": fmt_dcr(mix.total_mix_volume_atoms),
        "total_split_volume_atoms": mix.total_split_volume_atoms,
        "total_split_volume_dcr": fmt_dcr(mix.total_split_volume_atoms),
        "total_mix_outputs": mix.total_mix_outputs,
        "total_split_outputs": mix.total_split_outputs,
        "first_mix_height": mix.first_mix_height,
        "last_mix_height": mix.last_mix_height,
        "denominations": denominations,
        "recent_events": recent_events,
        "daily": daily,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct ApiSwapsQuery {
    from: Option<u32>,
    limit: Option<u32>,
}

/// `GET /api/v1/swaps`
pub async fn api_swaps(State(state): State<AppState>, Query(q): Query<ApiSwapsQuery>) -> Response {
    let limit = q.limit.unwrap_or(50).clamp(1, 200) as usize;
    let from_height = q.from;
    let store = Arc::clone(&state.store);
    let (chain_summary, swaps, daily_raw, recent_raw) = tokio::task::spawn_blocking(move || {
        let chain_summary = store.chain_summary().unwrap_or_default();
        let swaps = store.swap_summary().unwrap_or_default();
        let daily = store.list_daily_swap_stats_arc().unwrap_or_default();
        let recent = store
            .list_swap_events(from_height, limit)
            .unwrap_or_default();
        (chain_summary, swaps, daily, recent)
    })
    .await
    .unwrap_or_default();

    let daily: Vec<_> = daily_raw
        .iter()
        .map(|(day, d)| {
            json!({
                "day": day,
                "redeem_count": d.redeem_count,
                "redeem_atoms": d.redeem_atoms,
                "redeem_dcr": fmt_dcr(d.redeem_atoms),
                "refund_count": d.refund_count,
                "refund_atoms": d.refund_atoms,
                "refund_dcr": fmt_dcr(d.refund_atoms),
                "buy_count": d.buy_count,
                "buy_atoms": d.buy_atoms,
                "sell_count": d.sell_count,
                "sell_atoms": d.sell_atoms,
            })
        })
        .collect();

    let recent: Vec<_> = recent_raw
        .into_iter()
        .map(|ev| {
            json!({
                "height": ev.height,
                "event_idx": ev.event_idx,
                "time": ev.time,
                "txid": Hash(ev.txid).to_string(),
                "spend_vin": ev.spend_vin,
                "contract_txid": Hash(ev.contract_txid).to_string(),
                "contract_vout": ev.contract_vout,
                "funding_height": ev.funding_height,
                "funding_time": ev.funding_time,
                "amount_atoms": ev.amount_atoms,
                "amount_dcr": fmt_dcr(ev.amount_atoms),
                "status": ev.status.api_name(),
                "direction": ev.direction.map(SwapDirection::api_name),
                "lock_time": ev.lock_time,
                "secret_hash": hex::encode(ev.secret_hash),
            })
        })
        .collect();

    Json(json!({
        "indexed_height": chain_summary.indexed_height,
        "summary": {
            "total_redeem_count": swaps.total_redeem_count,
            "total_redeem_atoms": swaps.total_redeem_atoms,
            "total_redeem_dcr": fmt_dcr(swaps.total_redeem_atoms),
            "total_refund_count": swaps.total_refund_count,
            "total_refund_atoms": swaps.total_refund_atoms,
            "total_refund_dcr": fmt_dcr(swaps.total_refund_atoms),
            "total_buy_count": swaps.total_buy_count,
            "total_buy_atoms": swaps.total_buy_atoms,
            "total_buy_dcr": fmt_dcr(swaps.total_buy_atoms),
            "total_sell_count": swaps.total_sell_count,
            "total_sell_atoms": swaps.total_sell_atoms,
            "total_sell_dcr": fmt_dcr(swaps.total_sell_atoms),
            "first_swap_height": swaps.first_swap_height,
            "last_swap_height": swaps.last_swap_height,
        },
        "daily": daily,
        "recent": recent,
    }))
    .into_response()
}

/// `GET /api/v1/treasury`
pub async fn api_treasury(State(state): State<AppState>) -> Response {
    run_blocking(move || {
        let summary = state.store.chain_summary().unwrap_or_default();
        let events: Vec<_> = state
            .store
            .list_treasury_events(100)
            .unwrap_or_default()
            .into_iter()
            .map(|ev| {
                json!({
                    "height": ev.height,
                    "tx_index": ev.tx_index,
                    "txid": Hash(ev.txid).to_string(),
                    "kind": ev.kind.label(),
                    "amount_atoms": ev.amount_atoms,
                    "amount_dcr": fmt_dcr(ev.amount_atoms),
                    "fee_atoms": ev.fee_atoms,
                })
            })
            .collect();
        Json(json!({
            "indexed_height": summary.indexed_height,
            "balance_atoms": summary.treasury_balance_atoms,
            "balance_dcr": fmt_dcr(summary.treasury_balance_atoms),
            "tbase_inflow_atoms": summary.treasury_tbase_atoms,
            "tadd_inflow_atoms": summary.treasury_tadd_atoms,
            "tspend_payout_atoms": summary.treasury_tspend_atoms,
            "tbase_count": summary.treasury_tbase_count,
            "tadd_count": summary.treasury_tadd_count,
            "tspend_count": summary.treasury_tspend_count,
            "recent_events": events,
        }))
        .into_response()
    })
    .await
}

/// `GET /api/v1/agendas`
pub async fn api_agendas(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    run_blocking(move || json_bytes_response(caches.agendas_api_json(&state.store))).await
}

/// `GET /api/v1/map/summary`
pub async fn api_map_summary(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    let snap = state.crawler_snap.load_full();
    if let Some((_, _, summary)) = caches.try_map_payloads_cached(&snap) {
        return json_bytes_response(summary);
    }
    run_blocking(move || json_bytes_response(caches.map_summary_api_json(&snap))).await
}

/// `GET /api/v1/map/nodes`
pub async fn api_map_nodes(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    let snap = state.crawler_snap.load_full();
    if let Some((_, nodes, _)) = caches.try_map_payloads_cached(&snap) {
        return json_bytes_response(nodes);
    }
    run_blocking(move || json_bytes_response(caches.map_nodes_api_json(&snap))).await
}

/// `GET /api/v1/charts`
pub async fn api_charts(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    run_blocking(move || json_bytes_response(caches.charts_api_json(&state.store))).await
}

#[derive(Deserialize)]
pub struct ApiRichlistQuery {
    limit: Option<u32>,
}

/// `GET /api/v1/richlist`
#[allow(clippy::cast_precision_loss)]
pub async fn api_richlist(
    State(state): State<AppState>,
    Query(q): Query<ApiRichlistQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 500) as usize;
    let store = Arc::clone(&state.store);
    let network = state.network;
    let (summary, rich_raw, dist_raw) = tokio::task::spawn_blocking(move || {
        let summary = store.chain_summary().unwrap_or_default();
        let rich = store.list_rich_addresses(limit).unwrap_or_default();
        let dist = store.wealth_distribution_arc().unwrap_or_default();
        (summary, rich, dist)
    })
    .await
    .unwrap_or_default();

    let issued = summary.total_issued_atoms;
    let richlist: Vec<_> = rich_raw
        .into_iter()
        .enumerate()
        .map(|(i, (ak, totals))| {
            let pct = if issued > 0 {
                (totals.balance_atoms as f64 / issued as f64) * 100.0
            } else {
                0.0
            };
            json!({
                "rank": i + 1,
                "address": ak.to_address_string(network).unwrap_or_default(),
                "kind": ak.kind_label(),
                "balance_atoms": totals.balance_atoms,
                "balance_dcr": fmt_dcr(totals.balance_atoms),
                "supply_percent": pct,
                "utxo_count": totals.utxo_count,
                "tx_count": totals.tx_count,
                "received_atoms": totals.received_atoms,
                "spent_atoms": totals.spent_atoms,
            })
        })
        .collect();

    let distribution: Vec<_> = dist_raw
        .iter()
        .map(|b| {
            let supply_pct = if issued > 0 {
                (b.balance_atoms as f64 / issued as f64) * 100.0
            } else {
                0.0
            };
            json!({
                "label": b.label,
                "min_atoms": b.min_atoms,
                "max_atoms": b.max_atoms,
                "address_count": b.address_count,
                "balance_atoms": b.balance_atoms,
                "balance_dcr": fmt_dcr(b.balance_atoms),
                "supply_percent": supply_pct,
            })
        })
        .collect();

    Json(json!({
        "indexed_height": summary.indexed_height,
        "total_issued_atoms": issued,
        "total_issued_dcr": fmt_dcr(issued),
        "funded_address_count": summary.funded_address_count,
        "live_utxo_count": summary.live_utxo_count,
        "distribution": distribution,
        "richlist": richlist,
    }))
    .into_response()
}

// ── Protocol Tools APIs ──────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct HexPayload {
    hex: String,
}

#[derive(Serialize)]
struct DecodedTxOutput {
    vout: usize,
    value_atoms: u64,
    value_dcr: String,
    script_version: u16,
    script_kind: &'static str,
    address: Option<String>,
    script_hex: String,
}

#[derive(Serialize)]
struct DecodedTxVote {
    vote_version: u32,
    vote_bits: u16,
}

#[derive(Serialize)]
struct DecodedTxResponse {
    txid: String,
    version: u16,
    ser_type: String,
    tx_kind: &'static str,
    tx_kind_label: &'static str,
    lock_time: u32,
    expiry: u32,
    size: usize,
    vin_count: usize,
    vout_count: usize,
    outputs_truncated: bool,
    outputs: Vec<DecodedTxOutput>,
    vote: Option<DecodedTxVote>,
}

/// `POST /api/v1/tools/decode` — decodes a raw hex Decred transaction.
pub async fn api_tool_decode(
    State(state): State<AppState>,
    Extension(decode_limiter): Extension<DecodeLimiter>,
    Json(body): Json<HexPayload>,
) -> Response {
    let Ok(permit) = Arc::clone(&decode_limiter.permits).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "too many concurrent transaction decode requests" })),
        )
            .into_response();
    };
    let network = state.network;
    let Ok(res) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (tx, bytes) = decode_raw_tx_hex(&body.hex, false)?;
        let kind = classify_standalone_tx(&tx);
        let vout_count = tx.tx_out.len();
        let outputs_truncated = vout_count > MAX_DECODE_OUTPUTS;
        let outputs: Vec<DecodedTxOutput> = tx
            .tx_out
            .iter()
            .take(MAX_DECODE_OUTPUTS)
            .enumerate()
            .map(|(i, o)| {
                let (script_kind, addr_key) =
                    AddrKey::from_script(o.version, &o.pk_script, network);
                let address = addr_key.and_then(|k| k.to_address_string(network));
                let atoms = o.value.max(0) as u64;
                DecodedTxOutput {
                    vout: i,
                    value_atoms: atoms,
                    value_dcr: fmt_dcr(atoms),
                    script_version: o.version,
                    script_kind: script_kind.label(),
                    address,
                    script_hex: hex::encode(&o.pk_script),
                }
            })
            .collect();

        let vote = (kind == TxKind::Vote).then(|| DecodedTxVote {
            vote_version: dcroxide_stake::ssgen_version(&tx),
            vote_bits: dcroxide_stake::ssgen_vote_bits(&tx),
        });

        Ok::<_, RawTxDecodeError>(DecodedTxResponse {
            txid: tx.tx_hash().to_string(),
            version: tx.version,
            ser_type: format!("{:?}", tx.ser_type),
            tx_kind: kind.api_name(),
            tx_kind_label: kind.label(),
            lock_time: tx.lock_time,
            expiry: tx.expiry,
            size: bytes.len(),
            vin_count: tx.tx_in.len(),
            vout_count,
            outputs_truncated,
            outputs,
            vote,
        })
    })
    .await
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "transaction decode failed" })),
        )
            .into_response();
    };

    match res {
        Ok(payload) => Json(payload).into_response(),
        Err(RawTxDecodeError::TooLarge) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": "transaction exceeds 4 MiB safety limit" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /api/v1/tools/broadcast` — decodes and queues a signed raw Decred tx for P2P relay.
pub async fn api_tool_broadcast(
    State(state): State<AppState>,
    Json(body): Json<HexPayload>,
) -> Response {
    let store_bg = Arc::clone(&state.store);
    let mempool_bg = Arc::clone(&state.mempool);
    let res = tokio::task::spawn_blocking(move || {
        let (tx, _) = decode_raw_tx_hex(&body.hex, true).map_err(|e| match e {
            RawTxDecodeError::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "transaction exceeds 4 MiB safety limit".to_string(),
            ),
            other => (StatusCode::BAD_REQUEST, other.to_string()),
        })?;
        let entry = mempool_bg
            .accept_broadcast_tx(tx, &store_bg)
            .map_err(|reason| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("transaction rejected: {reason}"),
                )
            })?;
        Ok::<_, (StatusCode, String)>(entry)
    })
    .await;

    let entry = match res {
        Ok(Ok(entry)) => entry,
        Ok(Err((code, msg))) => return (code, Json(json!({ "error": msg }))).into_response(),
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "broadcast validation failed" })),
            )
                .into_response();
        }
    };
    let _ = state
        .events_tx
        .send(dcrdata_sync::LiveEvent::MempoolTx(entry.summary()));
    let txid = state.broadcaster.queue_broadcast(entry.tx.clone());
    Json(json!({
        "status": "announced",
        "txid": txid.to_string(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct VerifyMessagePayload {
    address: String,
    signature: String,
    message: String,
}

/// `POST /api/v1/tools/verify-message` — verifies a `"Decred Signed Message:\n"` signature.
pub async fn api_tool_verify_message(
    State(state): State<AppState>,
    Json(body): Json<VerifyMessagePayload>,
) -> Response {
    let network = state.network;
    let Ok(resp) = tokio::task::spawn_blocking(move || {
        let Ok(addr) = decode_address_v0(body.address.trim(), network.params()) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid Decred address" })),
            )
                .into_response();
        };
        let sig_trimmed = body.signature.trim();
        if sig_trimmed.len() > MAX_VERIFY_SIG_BASE64_LEN {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "signature exceeds maximum length" })),
            )
                .into_response();
        }
        let Ok(sig_bytes) = base64::engine::general_purpose::STANDARD.decode(sig_trimmed) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid base64 signature" })),
            )
                .into_response();
        };
        if sig_bytes.len() != 65 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "signature must decode to 65 bytes" })),
            )
                .into_response();
        }

        let mut preimage = Vec::with_capacity(SIGNED_MESSAGE_MAGIC.len() + body.message.len() + 16);
        write_var_int(&mut preimage, SIGNED_MESSAGE_MAGIC.len() as u64);
        preimage.extend_from_slice(SIGNED_MESSAGE_MAGIC.as_bytes());
        write_var_int(&mut preimage, body.message.len() as u64);
        preimage.extend_from_slice(body.message.as_bytes());
        let digest = hash_b(&preimage);

        let (pub_key, was_compressed) = match ecdsa::recover_compact(&sig_bytes, &digest) {
            Ok(res) => res,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "valid": false,
                        "error": format!("signature recovery failed: {e:?}"),
                    })),
                )
                    .into_response();
            }
        };

        let pk_hash = if was_compressed {
            hash160(&pub_key.serialize_compressed())
        } else {
            hash160(&pub_key.serialize_uncompressed())
        };
        let Ok(recovered) = new_address_pub_key_hash_ecdsa_secp256k1_v0(&pk_hash, network.params())
        else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "valid": false, "error": "failed encoding recovered address" })),
            )
                .into_response();
        };

        let expected = addr.encode();
        let recovered_str = recovered.encode();
        Json(json!({
            "valid": recovered_str == expected,
            "address": expected,
            "recovered_address": recovered_str,
        }))
        .into_response()
    })
    .await
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "valid": false, "error": "message verification failed" })),
        )
            .into_response();
    };
    resp
}

// ── WebSocket (/ws) ──────────────────────────────────────────────────────────

/// Default interval between server-initiated WebSocket `Ping` keepalive frames on `/ws`.
const DEFAULT_WS_PING_INTERVAL: Duration = Duration::from_secs(30);
/// Default per-IP concurrent `/ws` connection cap (IPv6 normalized to `/64`).
const DEFAULT_WS_MAX_PER_IP: usize = 16;
/// Default global concurrent `/ws/p2p` relay cap.
const DEFAULT_P2P_WS_MAX_CONNECTIONS: usize = 128;
/// Default per-IP concurrent `/ws/p2p` relay cap (IPv6 normalized to `/64`).
const DEFAULT_P2P_WS_MAX_PER_IP: usize = 4;

pub(crate) struct WsIpPermit {
    ip: IpAddr,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for WsIpPermit {
    fn drop(&mut self) {
        if let Ok(mut map) = self.per_ip.lock()
            && let Some(count) = map.get_mut(&self.ip)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// Bounds concurrent active `/ws` and `/ws/p2p` WebSocket connections (with separate
/// budgets for lightweight `/ws` JSON listeners vs outbound-TCP `/ws/p2p` relays),
/// per-frame write/keepalive timeouts, and a shared pre-serialized `/ws` event fan-out bus.
#[derive(Clone)]
pub struct WsLimiter {
    permits: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
    p2p_permits: Arc<Semaphore>,
    p2p_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_p2p_per_ip: usize,
    trust_proxy: bool,
    send_timeout: Duration,
    ping_interval: Duration,
    p2p_idle_timeout: Duration,
    ws_json_tx: Arc<OnceLock<broadcast::Sender<Utf8Bytes>>>,
}

impl WsLimiter {
    /// Creates a new [`WsLimiter`] allowing up to `max_connections` simultaneous `/ws` sockets.
    pub fn new(max_connections: usize, send_timeout: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_connections.max(1))),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip: DEFAULT_WS_MAX_PER_IP,
            p2p_permits: Arc::new(Semaphore::new(
                DEFAULT_P2P_WS_MAX_CONNECTIONS.min(max_connections.max(1)),
            )),
            p2p_per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_p2p_per_ip: DEFAULT_P2P_WS_MAX_PER_IP,
            trust_proxy: false,
            send_timeout,
            ping_interval: DEFAULT_WS_PING_INTERVAL,
            p2p_idle_timeout: crate::spv::DEFAULT_P2P_WS_IDLE_TIMEOUT,
            ws_json_tx: Arc::new(OnceLock::new()),
        }
    }

    /// Sets the interval between server-initiated WebSocket `Ping` keepalive frames.
    pub fn with_ping_interval(mut self, interval: Duration) -> Self {
        self.ping_interval = interval;
        self
    }

    /// Sets the session idle timeout for `/ws/p2p` binary Decred P2P relay frames.
    pub fn with_p2p_idle_timeout(mut self, timeout: Duration) -> Self {
        self.p2p_idle_timeout = timeout;
        self
    }

    /// Sets the maximum concurrent `/ws` connections permitted per normalized IP (`/64` for IPv6).
    pub fn with_max_per_ip(mut self, max_per_ip: usize) -> Self {
        self.max_per_ip = max_per_ip.max(1);
        self.max_p2p_per_ip = self.max_p2p_per_ip.min(self.max_per_ip);
        self
    }

    /// Sets dedicated global and per-IP caps for `/ws/p2p` outbound P2P relay connections.
    pub fn with_p2p_limits(mut self, max_connections: usize, max_per_ip: usize) -> Self {
        self.p2p_permits = Arc::new(Semaphore::new(max_connections.max(1)));
        self.max_p2p_per_ip = max_per_ip.max(1);
        self
    }

    /// Sets whether proxy-overwritten `X-Real-IP` headers are trusted for per-IP caps.
    pub fn with_trust_proxy(mut self, trust_proxy: bool) -> Self {
        self.trust_proxy = trust_proxy;
        self
    }

    pub(crate) fn try_acquire_ip(&self, ip: IpAddr) -> Option<WsIpPermit> {
        let key = crate::ratelimit::normalize_ip(ip);
        let mut map = self.per_ip.lock().ok()?;
        let count = map.entry(key).or_insert(0);
        if *count >= self.max_per_ip {
            return None;
        }
        *count += 1;
        Some(WsIpPermit {
            ip: key,
            per_ip: Arc::clone(&self.per_ip),
        })
    }

    pub(crate) fn try_acquire_global(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.permits).try_acquire_owned().ok()
    }

    pub(crate) fn try_acquire_p2p_ip(&self, ip: IpAddr) -> Option<WsIpPermit> {
        let key = crate::ratelimit::normalize_ip(ip);
        let mut map = self.p2p_per_ip.lock().ok()?;
        let count = map.entry(key).or_insert(0);
        if *count >= self.max_p2p_per_ip {
            return None;
        }
        *count += 1;
        Some(WsIpPermit {
            ip: key,
            per_ip: Arc::clone(&self.p2p_per_ip),
        })
    }

    pub(crate) fn try_acquire_p2p_global(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.p2p_permits).try_acquire_owned().ok()
    }

    pub(crate) fn subscribe_ws_json(&self, state: &AppState) -> broadcast::Receiver<Utf8Bytes> {
        let tx = self.ws_json_tx.get_or_init(|| {
            let (json_tx, _) = broadcast::channel::<Utf8Bytes>(256);
            let mut raw_rx = state.events_tx.subscribe();
            let mut shutdown = state.shutdown.clone();
            let fanout_tx = json_tx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                        ev = raw_rx.recv() => {
                            match ev {
                                Ok(event) => {
                                    if let Ok(text) = serde_json::to_string(&event) {
                                        let _ = fanout_tx.send(Utf8Bytes::from(text));
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => {}
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });
            json_tx
        });
        tx.subscribe()
    }

    pub(crate) const fn trust_proxy(&self) -> bool {
        self.trust_proxy
    }

    pub(crate) const fn send_timeout(&self) -> Duration {
        self.send_timeout
    }

    pub(crate) const fn ping_interval(&self) -> Duration {
        self.ping_interval
    }

    pub(crate) const fn p2p_idle_timeout(&self) -> Duration {
        self.p2p_idle_timeout
    }
}

/// Maximum incoming client WebSocket frame/message size on the server-push `/ws` feed.
const MAX_WS_CLIENT_PAYLOAD_BYTES: usize = 4 * 1024;

/// `GET /ws` — live JSON event stream for dashboard and mempool updates.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Extension(ws_limiter): Extension<WsLimiter>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if *state.shutdown.borrow() {
        return (StatusCode::SERVICE_UNAVAILABLE, "server shutting down").into_response();
    }
    let client_ip = crate::ratelimit::client_ip_from_parts(
        &headers,
        connect_info.map(|Extension(ci)| ci.0),
        ws_limiter.trust_proxy,
    );
    let Some(ip_permit) = ws_limiter.try_acquire_ip(client_ip) else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many active WebSocket connections from this IP",
        )
            .into_response();
    };
    let Some(permit) = ws_limiter.try_acquire_global() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many active WebSocket connections",
        )
            .into_response();
    };
    let send_timeout = ws_limiter.send_timeout;
    let ping_interval = ws_limiter.ping_interval;
    let rx = ws_limiter.subscribe_ws_json(&state);
    ws.max_frame_size(MAX_WS_CLIENT_PAYLOAD_BYTES)
        .max_message_size(MAX_WS_CLIENT_PAYLOAD_BYTES)
        .on_upgrade(move |socket| {
            handle_ws(
                socket,
                state,
                rx,
                permit,
                ip_permit,
                send_timeout,
                ping_interval,
            )
        })
}

async fn send_ws_timed(socket: &mut WebSocket, msg: Message, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn handle_ws(
    mut socket: WebSocket,
    state: AppState,
    mut rx: broadcast::Receiver<Utf8Bytes>,
    _permit: OwnedSemaphorePermit,
    _ip_permit: WsIpPermit,
    send_timeout: Duration,
    ping_interval: Duration,
) {
    let mut shutdown = state.shutdown.clone();
    let sync = state.sync_status.load();
    let price = state.live_price();
    let hello = json!({
        "type": "hello",
        "network": state.network.id(),
        "indexed_height": sync.indexed_height,
        "header_height": sync.header_height,
        "syncing": sync.syncing,
        "dcr_usd": price.as_deref().and_then(crate::price::PriceSnapshot::dcr_usd_price),
        "dcr_btc": price.as_deref().and_then(crate::price::PriceSnapshot::dcr_btc_price),
        "price_stale": price.as_deref().is_some_and(crate::price::PriceSnapshot::is_stale),
    });
    if !send_ws_timed(
        &mut socket,
        Message::Text(hello.to_string().into()),
        send_timeout,
    )
    .await
    {
        return;
    }

    if *shutdown.borrow() {
        let _ = send_ws_timed(
            &mut socket,
            Message::Close(None),
            Duration::from_millis(250),
        )
        .await;
        return;
    }

    let period = ping_interval.max(Duration::from_millis(10));
    let liveness_deadline = period.saturating_mul(2).saturating_add(send_timeout);
    let mut last_activity = tokio::time::Instant::now();
    let mut ping_ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    let _ = send_ws_timed(
                        &mut socket,
                        Message::Close(None),
                        Duration::from_millis(250),
                    )
                    .await;
                    break;
                }
            }
            _ = ping_ticker.tick() => {
                if last_activity.elapsed() > liveness_deadline {
                    let _ = send_ws_timed(
                        &mut socket,
                        Message::Close(None),
                        Duration::from_millis(250),
                    )
                    .await;
                    break;
                }
                if !send_ws_timed(
                    &mut socket,
                    Message::Ping(axum::body::Bytes::new()),
                    send_timeout,
                )
                .await
                {
                    break;
                }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(text) => {
                        if !send_ws_timed(&mut socket, Message::Text(text), send_timeout).await {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(p))) => {
                        last_activity = tokio::time::Instant::now();
                        if !send_ws_timed(&mut socket, Message::Pong(p), send_timeout).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_) | Message::Text(_) | Message::Binary(_))) => {
                        last_activity = tokio::time::Instant::now();
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                }
            }
        }
    }
}
