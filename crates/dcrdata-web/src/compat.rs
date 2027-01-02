//! Go `decred/dcrdata` (`/api/*`) and BitPay Insight (`/insight/api/*`) drop-in
//! compatibility endpoints plus API CORS middleware for `dcrdata-rs`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use axum::middleware::Next;
use axum::response::IntoResponse;
use dcrdata_db::{AddrKey, BlockHeaderInfo, BlockMeta, ScriptKind, TxKind, TxLoc};
use dcroxide_chainhash::Hash;
use dcroxide_txscript::stdaddr::decode_address_v0;
use dcroxide_txscript::stdscript::{ScriptType, extract_addrs};
use dcroxide_wire::MsgTx;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::pages::DownloadLimiter;

use crate::state::{
    AppState, RawTxDecodeError, decode_raw_tx_hex, difficulty_from_bits, parse_exact_hash,
};

#[derive(Serialize)]
struct InsightUtxo {
    address: String,
    txid: String,
    vout: u32,
    ts: u32,
    #[serde(rename = "scriptPubKey")]
    script_pub_key: String,
    height: u32,
    block_hash: String,
    amount: f64,
    atoms: u64,
    satoshis: u64,
    confirmations: i64,
}

/// Maximum UTXOs returned by `/insight/api/addr/{address}/utxo`.
const MAX_INSIGHT_UTXOS: usize = 50_000;

/// Maximum distinct historical blocks decoded as a fallback for non-reconstructible
/// UTXO scripts (e.g. bare P2PK) on `/insight/api/addr/{address}/utxo`.
const MAX_UTXO_FALLBACK_BLOCK_READS: usize = 64;

/// Maximum distinct historical parent blocks decoded to enrich spent-input addresses
/// on `/insight/api/tx/{txid}` (unspent inputs resolve from `UTXOS` with zero block reads).
const MAX_INSIGHT_TX_PARENT_BLOCK_READS: usize = 32;

/// Standard Decred minimum relay fee rate (0.0001 DCR / kB = 10,000 atoms / kB).
const STANDARD_FEE_DCR_PER_KB: f64 = 0.0001;

/// Atoms per 1 DCR (`1e8`).
const ATOMS_PER_DCR: f64 = 100_000_000.0;

/// Axum middleware adding permissive CORS headers (`*`) and handling `OPTIONS`
/// preflight requests on `/api/*` and `/insight/api/*` endpoints.
pub async fn api_cors_middleware(req: Request<Body>, next: Next) -> Response<Body> {
    let path = req.uri().path();
    let is_api =
        path == "/api/v1" || path.starts_with("/api/") || path.starts_with("/insight/api/");

    if !is_api {
        return next.run(req).await;
    }

    if req.method() == Method::OPTIONS {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS")
            .header(header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type")
            .header(
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                "X-Start-Height, X-Header-Count, X-Tip-Height",
            )
            .header(header::ACCESS_CONTROL_MAX_AGE, "86400")
            .body(Body::empty())
            .expect("valid CORS preflight response");
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("X-Start-Height, X-Header-Count, X-Tip-Height"),
    );
    resp
}

// ── Helpers ──────────────────────────────────────────────────────────────────

#[allow(clippy::cast_precision_loss)]
fn atoms_to_dcr(atoms: i64) -> f64 {
    (atoms as f64) / ATOMS_PER_DCR
}

#[allow(clippy::cast_precision_loss)]
fn u64_atoms_to_dcr(atoms: u64) -> f64 {
    (atoms as f64) / ATOMS_PER_DCR
}

fn text_response(body: String) -> axum::response::Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> axum::response::Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn indexed_tip(state: &AppState) -> Option<u32> {
    state
        .store
        .chain_summary()
        .ok()
        .and_then(|s| s.indexed_height)
}

fn resolve_block_height(state: &AppState, id: &str) -> Option<u32> {
    if id == "best" {
        indexed_tip(state)
    } else if let Ok(h) = id.parse::<u32>() {
        Some(h)
    } else if let Some(hash) = parse_exact_hash(id) {
        state
            .store
            .get_block_by_hash(&hash)
            .ok()
            .flatten()
            .map(|m| m.height)
    } else {
        None
    }
}

fn build_header_json_from_info(info: &BlockHeaderInfo) -> Map<String, Value> {
    let meta = &info.meta;
    let confirmations = if info.tip_height >= meta.height {
        i64::from(info.tip_height - meta.height) + 1
    } else {
        0
    };
    let next_hash = info.next_hash.map(|h| Hash(h).to_string());
    let final_state = hex::encode(info.final_state);

    let mut obj = Map::new();
    obj.insert("hash".into(), json!(Hash(meta.hash).to_string()));
    obj.insert("confirmations".into(), json!(confirmations));
    obj.insert("version".into(), json!(meta.version));
    obj.insert(
        "merkleroot".into(),
        json!(Hash(meta.merkle_root).to_string()),
    );
    obj.insert("stakeroot".into(), json!(Hash(meta.stake_root).to_string()));
    obj.insert("votebits".into(), json!(meta.vote_bits));
    obj.insert("finalstate".into(), json!(final_state));
    obj.insert("voters".into(), json!(meta.voters));
    obj.insert("freshstake".into(), json!(meta.fresh_stake));
    obj.insert("revocations".into(), json!(meta.revocations));
    obj.insert("poolsize".into(), json!(meta.pool_size));
    obj.insert("bits".into(), json!(format!("{:08x}", meta.bits)));
    obj.insert("sbits".into(), json!(atoms_to_dcr(meta.sbits)));
    obj.insert("height".into(), json!(meta.height));
    obj.insert("size".into(), json!(meta.size));
    obj.insert("time".into(), json!(meta.time));
    obj.insert("mediantime".into(), json!(info.median_time));
    obj.insert("nonce".into(), json!(meta.nonce));
    obj.insert("stakeversion".into(), json!(meta.stake_version));
    obj.insert("difficulty".into(), json!(difficulty_from_bits(meta.bits)));
    if meta.height > 0 {
        obj.insert(
            "previousblockhash".into(),
            json!(Hash(meta.prev_hash).to_string()),
        );
    }
    if let Some(next) = next_hash {
        obj.insert("nextblockhash".into(), json!(next));
    }
    obj
}

const fn dcrd_script_type_name(st: ScriptType) -> &'static str {
    match st {
        ScriptType::PubKeyHashEcdsaSecp256k1 => "pubkeyhash",
        ScriptType::PubKeyHashEd25519 | ScriptType::PubKeyHashSchnorrSecp256k1 => "pubkeyhashalt",
        ScriptType::ScriptHash => "scripthash",
        ScriptType::PubKeyEcdsaSecp256k1 => "pubkey",
        ScriptType::PubKeyEd25519 | ScriptType::PubKeySchnorrSecp256k1 => "pubkeyalt",
        ScriptType::MultiSig => "multisig",
        ScriptType::NullData => "nulldata",
        ScriptType::StakeSubmissionPubKeyHash | ScriptType::StakeSubmissionScriptHash => {
            "stakesubmission"
        }
        ScriptType::StakeGenPubKeyHash | ScriptType::StakeGenScriptHash => "stakegen",
        ScriptType::StakeRevocationPubKeyHash | ScriptType::StakeRevocationScriptHash => {
            "stakerevoke"
        }
        ScriptType::StakeChangePubKeyHash | ScriptType::StakeChangeScriptHash => "sstxchange",
        ScriptType::TreasuryAdd => "treasuryadd",
        ScriptType::TreasuryGenPubKeyHash | ScriptType::TreasuryGenScriptHash => "treasurygen",
        ScriptType::NonStandard => "nonstandard",
    }
}

/// Formats a lightweight human-readable script summary for `scriptPubKey.asm`.
fn format_script_asm(pk_script: &[u8], kind: ScriptKind) -> String {
    if kind == ScriptKind::OpReturn && !pk_script.is_empty() && pk_script[0] == 0x6a {
        if pk_script.len() == 1 {
            return "OP_RETURN".to_string();
        }
        let op = pk_script[1];
        let payload = if (1..=75).contains(&op) && pk_script.len() == 2 + usize::from(op) {
            Some(&pk_script[2..])
        } else if op == 0x4c
            && pk_script.len() >= 3
            && pk_script.len() == 3 + usize::from(pk_script[2])
        {
            Some(&pk_script[3..])
        } else if op == 0x4d && pk_script.len() >= 4 {
            let n = usize::from(u16::from_le_bytes([pk_script[2], pk_script[3]]));
            (pk_script.len() == 4 + n).then(|| &pk_script[4..])
        } else {
            None
        };
        if let Some(data) = payload {
            return format!("OP_RETURN {}", hex::encode(data));
        }
    }
    hex::encode(pk_script)
}

fn build_script_pub_key_json(state: &AppState, version: u16, pk_script: &[u8]) -> Value {
    let (st, addrs) = extract_addrs(version, pk_script, state.network.params());
    let kind = ScriptKind::from_script_type(st);
    let addr_strings: Vec<String> = addrs
        .iter()
        .map(dcroxide_txscript::stdaddr::Address::encode)
        .collect();
    let req_sigs = usize::from(!addr_strings.is_empty());

    let mut spk = Map::new();
    spk.insert("asm".into(), json!(format_script_asm(pk_script, kind)));
    spk.insert("hex".into(), json!(hex::encode(pk_script)));
    spk.insert("version".into(), json!(version));
    spk.insert("type".into(), json!(dcrd_script_type_name(st)));
    if req_sigs > 0 {
        spk.insert("reqSigs".into(), json!(req_sigs));
    }
    if !addr_strings.is_empty() {
        spk.insert("addresses".into(), json!(addr_strings));
    }
    Value::Object(spk)
}

const fn dcrdata_tx_type_name(kind: TxKind) -> &'static str {
    match kind {
        TxKind::Regular | TxKind::Coinbase => "regular",
        TxKind::Ticket => "ticket",
        TxKind::Vote => "vote",
        TxKind::Revocation => "revocation",
        TxKind::TreasuryBase => "treasurybase",
        TxKind::TreasuryAdd => "treasury add",
        TxKind::TreasurySpend => "treasury spend",
    }
}

fn tx_tree_for_kind(kind: TxKind) -> i8 {
    match kind {
        TxKind::Regular | TxKind::Coinbase => 0,
        TxKind::Ticket
        | TxKind::Vote
        | TxKind::Revocation
        | TxKind::TreasuryBase
        | TxKind::TreasuryAdd
        | TxKind::TreasurySpend => 1,
    }
}

enum ResolvedTx {
    Confirmed {
        loc: TxLoc,
        tx: MsgTx,
        block_meta: Option<BlockMeta>,
        confirmations: i64,
    },
    Unconfirmed {
        tx: MsgTx,
        kind: TxKind,
        first_seen: u64,
        total_in_atoms: u64,
        total_out_atoms: u64,
        fee_atoms: u64,
        /// `0` for live mempool transactions, `-1` for consensus-disapproved
        /// regular-tree transactions not present in the mempool.
        confirmations: i64,
        block_meta: Option<BlockMeta>,
        tx_index: Option<u32>,
    },
}

fn resolve_tx(state: &AppState, txid: &Hash) -> Option<ResolvedTx> {
    if let Ok(Some((loc, tx))) = state.store.read_tx(txid) {
        if loc.disapproved {
            // Disapproved regular-tree tx: serve from mempool (confirmations = 0) if
            // re-queued, otherwise report confirmations = -1 so clients neither treat it
            // as confirmed nor mistake it for a live mempool transaction.
            if let Some(entry) = state.mempool.get(txid) {
                return Some(ResolvedTx::Unconfirmed {
                    tx: entry.tx.clone(),
                    kind: entry.tx_kind,
                    first_seen: entry.first_seen,
                    total_in_atoms: entry.total_in_atoms,
                    total_out_atoms: entry.total_out_atoms,
                    fee_atoms: entry.fee_atoms,
                    confirmations: 0,
                    block_meta: None,
                    tx_index: None,
                });
            }
            let block_meta = state.store.get_block_meta(loc.height).ok().flatten();
            return Some(ResolvedTx::Unconfirmed {
                tx,
                kind: loc.tx_kind,
                first_seen: block_meta.as_ref().map_or(0, |m| u64::from(m.time)),
                total_in_atoms: loc.total_in_atoms,
                total_out_atoms: loc.total_out_atoms,
                fee_atoms: loc.fee_atoms,
                confirmations: -1,
                block_meta,
                tx_index: Some(loc.tx_index),
            });
        }

        let tip = indexed_tip(state).unwrap_or(loc.height);
        let confirmations = if tip >= loc.height {
            i64::from(tip - loc.height) + 1
        } else {
            0
        };
        let block_meta = state.store.get_block_meta(loc.height).ok().flatten();
        return Some(ResolvedTx::Confirmed {
            loc,
            tx,
            block_meta,
            confirmations,
        });
    }

    if let Some(entry) = state.mempool.get(txid) {
        return Some(ResolvedTx::Unconfirmed {
            tx: entry.tx.clone(),
            kind: entry.tx_kind,
            first_seen: entry.first_seen,
            total_in_atoms: entry.total_in_atoms,
            total_out_atoms: entry.total_out_atoms,
            fee_atoms: entry.fee_atoms,
            confirmations: 0,
            block_meta: None,
            tx_index: None,
        });
    }

    None
}

// ── Native Go decred/dcrdata `/api/*` Compatibility Handlers ─────────────────

/// `GET /api/block/best/height` — plain-text best indexed block height.
pub async fn dcrdata_best_height(State(state): State<AppState>) -> axum::response::Response {
    match indexed_tip(&state) {
        Some(h) => text_response(h.to_string()),
        None => (StatusCode::SERVICE_UNAVAILABLE, "chain not indexed").into_response(),
    }
}

/// `GET /api/block/best/hash` — plain-text best indexed block hash.
pub async fn dcrdata_best_hash(State(state): State<AppState>) -> axum::response::Response {
    let summary = state.store.chain_summary().unwrap_or_default();
    if summary.indexed_height.is_some() {
        text_response(Hash(summary.indexed_hash).to_string())
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "chain not indexed").into_response()
    }
}

/// `GET /api/block/{idx}/header` — Go `dcrdata` block header verbose JSON.
pub async fn dcrdata_block_header(
    State(state): State<AppState>,
    Path(idx): Path<String>,
) -> axum::response::Response {
    let Ok(info_opt) = tokio::task::spawn_blocking(move || {
        let h = resolve_block_height(&state, &idx)?;
        state.store.get_block_header_info(h).ok().flatten()
    })
    .await
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Some(info) = info_opt else {
        return json_error(StatusCode::NOT_FOUND, "block not found");
    };
    Json(Value::Object(build_header_json_from_info(&info))).into_response()
}

/// `GET /api/block/hash/{blockhash}/header` — Go `dcrdata` block header by hash.
pub async fn dcrdata_block_header_by_hash(
    State(state): State<AppState>,
    Path(blockhash): Path<String>,
) -> axum::response::Response {
    let Some(hash) = parse_exact_hash(&blockhash) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid block hash");
    };
    let store_bg = Arc::clone(&state.store);
    let Ok(info_opt) = tokio::task::spawn_blocking(move || {
        store_bg.get_block_header_info_by_hash(&hash).ok().flatten()
    })
    .await
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Some(info) = info_opt else {
        return json_error(StatusCode::NOT_FOUND, "block not found");
    };
    Json(Value::Object(build_header_json_from_info(&info))).into_response()
}

fn build_block_verbose_value(state: &AppState, info: &BlockHeaderInfo) -> Value {
    let mut obj = build_header_json_from_info(info);
    let (txs, stxs): (Vec<String>, Vec<String>) = state
        .store
        .get_block_txids(info.meta.height)
        .ok()
        .flatten()
        .map_or_else(Default::default, |(reg, stk)| {
            (
                reg.into_iter().map(|h| h.to_string()).collect(),
                stk.into_iter().map(|h| h.to_string()).collect(),
            )
        });
    obj.insert("tx".into(), json!(txs));
    obj.insert("stx".into(), json!(stxs));
    Value::Object(obj)
}

/// `GET /api/block/{idx}/verbose` — Go `dcrdata` verbose block JSON.
pub async fn dcrdata_block_verbose(
    State(state): State<AppState>,
    Path(idx): Path<String>,
) -> axum::response::Response {
    let Ok(val_opt) = tokio::task::spawn_blocking(move || {
        let h = resolve_block_height(&state, &idx)?;
        let info = state.store.get_block_header_info(h).ok().flatten()?;
        Some(build_block_verbose_value(&state, &info))
    })
    .await
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Some(val) = val_opt else {
        return json_error(StatusCode::NOT_FOUND, "block not found");
    };
    Json(val).into_response()
}

/// `GET /api/block/hash/{blockhash}/verbose` — Go `dcrdata` verbose block JSON by hash.
pub async fn dcrdata_block_verbose_by_hash(
    State(state): State<AppState>,
    Path(blockhash): Path<String>,
) -> axum::response::Response {
    let Some(hash) = parse_exact_hash(&blockhash) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid block hash");
    };
    let Ok(val_opt) = tokio::task::spawn_blocking(move || {
        let info = state
            .store
            .get_block_header_info_by_hash(&hash)
            .ok()
            .flatten()?;
        Some(build_block_verbose_value(&state, &info))
    })
    .await
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Some(val) = val_opt else {
        return json_error(StatusCode::NOT_FOUND, "block not found");
    };
    Json(val).into_response()
}

fn build_block_tx_value(state: &AppState, height: u32) -> Value {
    let (txs, stxs): (Vec<String>, Vec<String>) = state
        .store
        .get_block_txids(height)
        .ok()
        .flatten()
        .map_or_else(Default::default, |(reg, stk)| {
            (
                reg.into_iter().map(|h| h.to_string()).collect(),
                stk.into_iter().map(|h| h.to_string()).collect(),
            )
        });
    json!({ "tx": txs, "stx": stxs })
}

/// `GET /api/block/{idx}/tx` — Go `dcrdata` block regular & stake txids.
pub async fn dcrdata_block_tx(
    State(state): State<AppState>,
    Path(idx): Path<String>,
) -> axum::response::Response {
    let Ok(val_opt) = tokio::task::spawn_blocking(move || {
        let h = resolve_block_height(&state, &idx)?;
        let _ = state.store.get_block_meta(h).ok().flatten()?;
        Some(build_block_tx_value(&state, h))
    })
    .await
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Some(val) = val_opt else {
        return json_error(StatusCode::NOT_FOUND, "block not found");
    };
    Json(val).into_response()
}

/// `GET /api/block/hash/{blockhash}/tx` — Go `dcrdata` block regular & stake txids by hash.
pub async fn dcrdata_block_tx_by_hash(
    State(state): State<AppState>,
    Path(blockhash): Path<String>,
) -> axum::response::Response {
    let Some(hash) = parse_exact_hash(&blockhash) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid block hash");
    };
    let Ok(val_opt) = tokio::task::spawn_blocking(move || {
        let meta = state.store.get_block_by_hash(&hash).ok().flatten()?;
        Some(build_block_tx_value(&state, meta.height))
    })
    .await
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Some(val) = val_opt else {
        return json_error(StatusCode::NOT_FOUND, "block not found");
    };
    Json(val).into_response()
}

#[derive(Deserialize, Default)]
pub struct DcrdataTxQuery {
    spends: Option<bool>,
}

/// `GET /api/tx/{txid}` — Go `dcrdata` `apitypes.Tx` JSON (supports `?spends=true`).
pub async fn dcrdata_tx(
    State(state): State<AppState>,
    Path(txid_str): Path<String>,
    Query(q): Query<DcrdataTxQuery>,
) -> axum::response::Response {
    let Some(txid) = parse_exact_hash(&txid_str) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid txid");
    };
    let include_spends = q.spends == Some(true);
    let Ok(out_opt) = tokio::task::spawn_blocking(move || {
        let resolved = resolve_tx(&state, &txid)?;

        let (tx, is_confirmed, tree, kind, confirmations, block_obj) = match resolved {
            ResolvedTx::Confirmed {
                loc,
                tx,
                block_meta,
                confirmations,
            } => {
                let block_info = block_meta.map(|bm| {
                    json!({
                        "blockhash": Hash(bm.hash).to_string(),
                        "blockheight": bm.height,
                        "blockindex": loc.tx_index,
                        "time": bm.time,
                        "blocktime": bm.time,
                    })
                });
                (
                    tx,
                    true,
                    loc.tree as i8,
                    loc.tx_kind,
                    confirmations,
                    block_info,
                )
            }
            ResolvedTx::Unconfirmed {
                tx,
                kind,
                confirmations,
                block_meta,
                tx_index,
                ..
            } => {
                let block_info = block_meta.map(|bm| {
                    json!({
                        "blockhash": Hash(bm.hash).to_string(),
                        "blockheight": bm.height,
                        "blockindex": tx_index.unwrap_or(0),
                        "time": bm.time,
                        "blocktime": bm.time,
                    })
                });
                (
                    tx,
                    false,
                    tx_tree_for_kind(kind),
                    kind,
                    confirmations,
                    block_info,
                )
            }
        };

        let spends_map: Vec<Option<(Hash, u32)>> = if include_spends && is_confirmed {
            let raw_spends = state
                .store
                .get_spent_by_outputs(&txid, tx.tx_out.len() as u32)
                .unwrap_or_default();
            let spend_txids: Vec<Hash> = raw_spends
                .iter()
                .filter_map(|opt| opt.map(|(h, _)| h))
                .collect();
            let valid_spends: HashMap<Hash, bool> = spend_txids
                .iter()
                .copied()
                .zip(state.store.get_tx_locs(&spend_txids).unwrap_or_default())
                .map(|(h, loc_opt)| (h, loc_opt.is_some_and(|l| !l.disapproved)))
                .collect();
            raw_spends
                .into_iter()
                .map(|opt| opt.filter(|(h, _)| valid_spends.get(h).copied().unwrap_or(false)))
                .collect()
        } else {
            Vec::new()
        };

        let vins: Vec<Value> = tx
            .tx_in
            .iter()
            .map(|inp| {
                let op = &inp.previous_out_point;
                let is_null = op.hash == Hash::ZERO && op.index == u32::MAX;
                let mut v = Map::new();
                if is_null {
                    let sig_hex = hex::encode(&inp.signature_script);
                    if tree == 0 {
                        v.insert("coinbase".into(), json!(sig_hex));
                    } else {
                        v.insert("stakebase".into(), json!(sig_hex));
                    }
                } else {
                    v.insert("txid".into(), json!(op.hash.to_string()));
                    v.insert("vout".into(), json!(op.index));
                    v.insert("tree".into(), json!(op.tree));
                    let sig_hex = hex::encode(&inp.signature_script);
                    v.insert(
                        "scriptSig".into(),
                        json!({
                            "asm": &sig_hex,
                            "hex": sig_hex,
                        }),
                    );
                }
                v.insert("sequence".into(), json!(inp.sequence));
                v.insert("amountin".into(), json!(atoms_to_dcr(inp.value_in)));
                v.insert("blockheight".into(), json!(inp.block_height));
                v.insert("blockindex".into(), json!(inp.block_index));
                Value::Object(v)
            })
            .collect();

        let vouts: Vec<Value> = tx
            .tx_out
            .iter()
            .enumerate()
            .map(|(n, o)| {
                let mut vout_obj = Map::new();
                vout_obj.insert("value".into(), json!(atoms_to_dcr(o.value)));
                vout_obj.insert("n".into(), json!(n));
                vout_obj.insert("version".into(), json!(o.version));
                vout_obj.insert(
                    "scriptPubKey".into(),
                    build_script_pub_key_json(&state, o.version, &o.pk_script),
                );
                if let Some(Some((sh, vin_idx))) = spends_map.get(n) {
                    vout_obj.insert(
                        "spend".into(),
                        json!({
                            "hash": sh.to_string(),
                            "vin_index": vin_idx,
                        }),
                    );
                }
                Value::Object(vout_obj)
            })
            .collect();

        let mut out = Map::new();
        out.insert("txid".into(), json!(txid.to_string()));
        out.insert("size".into(), json!(tx.serialize_size()));
        out.insert("version".into(), json!(tx.version));
        out.insert("locktime".into(), json!(tx.lock_time));
        out.insert("expiry".into(), json!(tx.expiry));
        out.insert("tree".into(), json!(tree));
        out.insert("type".into(), json!(dcrdata_tx_type_name(kind)));
        out.insert("confirmations".into(), json!(confirmations));
        if let Some(blk) = block_obj {
            out.insert("block".into(), blk);
        }
        out.insert("vin".into(), Value::Array(vins));
        out.insert("vout".into(), Value::Array(vouts));

        Some(Value::Object(out))
    })
    .await
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Some(out) = out_opt else {
        return json_error(StatusCode::NOT_FOUND, "transaction not found");
    };
    Json(out).into_response()
}

// ── BitPay Insight `/insight/api/*` Compatibility Handlers ───────────────────

/// `GET /insight/api/addr/{address}` — Go `dcrdata` `InsightAddressInfo` summary JSON.
pub async fn insight_addr_info(
    State(state): State<AppState>,
    Path(addr_str): Path<String>,
) -> axum::response::Response {
    let Ok(addr) = decode_address_v0(&addr_str, state.network.params()) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid Decred address");
    };
    let canonical_addr = addr.encode();
    let key = AddrKey::from_address(&addr);
    let totals = state
        .store
        .get_addr_summary(&key)
        .ok()
        .flatten()
        .unwrap_or_default();

    Json(json!({
        "addrStr": canonical_addr,
        "balance": u64_atoms_to_dcr(totals.balance_atoms),
        "balanceSat": totals.balance_atoms,
        "totalReceived": u64_atoms_to_dcr(totals.received_atoms),
        "totalReceivedSat": totals.received_atoms,
        "totalSent": u64_atoms_to_dcr(totals.spent_atoms),
        "totalSentSat": totals.spent_atoms,
        "unconfirmedBalance": 0.0,
        "unconfirmedBalanceSat": 0,
        "unconfirmedTxApperances": 0,
        "txApperances": totals.tx_count,
    }))
    .into_response()
}

/// `GET /insight/api/addr/{address}/{command}` — dispatches `utxo`, `balance`,
/// `totalReceived`, `totalSent`, and `unconfirmedBalance`.
pub async fn insight_addr_command(
    State(state): State<AppState>,
    Extension(dl_limiter): Extension<DownloadLimiter>,
    Path((addr_str, command)): Path<(String, String)>,
) -> axum::response::Response {
    let Ok(addr) = decode_address_v0(&addr_str, state.network.params()) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid Decred address");
    };
    let canonical_addr = addr.encode();
    let key = AddrKey::from_address(&addr);

    match command.as_str() {
        "balance" => {
            let totals = state
                .store
                .get_addr_summary(&key)
                .ok()
                .flatten()
                .unwrap_or_default();
            Json(totals.balance_atoms).into_response()
        }
        "totalReceived" => {
            let totals = state
                .store
                .get_addr_summary(&key)
                .ok()
                .flatten()
                .unwrap_or_default();
            Json(totals.received_atoms).into_response()
        }
        "totalSent" => {
            let totals = state
                .store
                .get_addr_summary(&key)
                .ok()
                .flatten()
                .unwrap_or_default();
            Json(totals.spent_atoms).into_response()
        }
        "unconfirmedBalance" => Json(0_i64).into_response(),
        "utxo" => {
            let Some(_permit) = dl_limiter.try_acquire() else {
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "too many concurrent UTXO queries",
                );
            };
            let store = state.store.clone();
            let canonical_addr_bg = canonical_addr.clone();
            let items = tokio::task::spawn_blocking(move || {
                let Ok((tip, fast_rows)) = store.resolve_addr_utxos_fast(&key, MAX_INSIGHT_UTXOS)
                else {
                    return Vec::new();
                };

                let mut ordered: Vec<(usize, InsightUtxo)> = Vec::with_capacity(fast_rows.len());
                let mut fallback_rows: Vec<(usize, dcrdata_db::ResolvedAddrUtxo)> = Vec::new();

                for (orig_idx, row) in fast_rows.into_iter().enumerate() {
                    if let Some(pk_script) = row.pk_script {
                        let confirmations = if tip >= row.height {
                            i64::from(tip - row.height) + 1
                        } else {
                            0
                        };
                        ordered.push((
                            orig_idx,
                            InsightUtxo {
                                address: canonical_addr_bg.clone(),
                                txid: row.txid.to_string(),
                                vout: row.vout,
                                ts: row.block_time,
                                script_pub_key: hex::encode(&pk_script),
                                height: row.height,
                                block_hash: Hash(row.block_hash).to_string(),
                                amount: u64_atoms_to_dcr(row.value_atoms),
                                atoms: row.value_atoms,
                                satoshis: row.value_atoms,
                                confirmations,
                            },
                        ));
                    } else {
                        fallback_rows.push((orig_idx, row));
                    }
                }

                // Only bare-pubkey / non-hash-reconstructible UTXOs need block blob reads,
                // grouped by height and bounded to prevent CPU/disk amplification.
                if !fallback_rows.is_empty() {
                    let fb_txids: Vec<Hash> = fallback_rows.iter().map(|(_, r)| r.txid).collect();
                    let fb_locs = store.get_tx_locs(&fb_txids).unwrap_or_default();
                    let mut by_height: BTreeMap<
                        u32,
                        Vec<(usize, dcrdata_db::ResolvedAddrUtxo, TxLoc)>,
                    > = BTreeMap::new();
                    for ((orig_idx, row), loc_opt) in fallback_rows.into_iter().zip(fb_locs) {
                        let Some(loc) = loc_opt else {
                            continue;
                        };
                        if loc.disapproved {
                            continue;
                        }
                        by_height
                            .entry(loc.height)
                            .or_default()
                            .push((orig_idx, row, loc));
                    }

                    for (height, entries) in
                        by_height.into_iter().take(MAX_UTXO_FALLBACK_BLOCK_READS)
                    {
                        let Some(blk) = store.read_block_arc(height).ok().flatten() else {
                            continue;
                        };
                        let confirmations = if tip >= height {
                            i64::from(tip - height) + 1
                        } else {
                            0
                        };
                        for (orig_idx, row, loc) in entries {
                            let tree_slice = if loc.tree == 0 {
                                &blk.transactions
                            } else {
                                &blk.stransactions
                            };
                            let Some(tx) = tree_slice.get(loc.tx_index as usize) else {
                                continue;
                            };
                            let Some(tx_out) = tx.tx_out.get(row.vout as usize) else {
                                continue;
                            };
                            if tx_out.version != 0 {
                                continue;
                            }
                            ordered.push((
                                orig_idx,
                                InsightUtxo {
                                    address: canonical_addr_bg.clone(),
                                    txid: row.txid.to_string(),
                                    vout: row.vout,
                                    ts: row.block_time,
                                    script_pub_key: hex::encode(&tx_out.pk_script),
                                    height: row.height,
                                    block_hash: Hash(row.block_hash).to_string(),
                                    amount: u64_atoms_to_dcr(row.value_atoms),
                                    atoms: row.value_atoms,
                                    satoshis: row.value_atoms,
                                    confirmations,
                                },
                            ));
                        }
                    }
                }

                ordered.sort_unstable_by_key(|(idx, _)| *idx);
                ordered
                    .into_iter()
                    .map(|(_, v)| v)
                    .collect::<Vec<InsightUtxo>>()
            })
            .await
            .unwrap_or_default();
            Json(items).into_response()
        }
        _ => json_error(StatusCode::NOT_FOUND, "unknown address command"),
    }
}

/// `GET /insight/api/tx/{txid}` — BitPay Insight / Go `dcrdata` transaction JSON
/// including per-output spend tracking (`spentTxId`, `spentIndex`, `spentHeight`).
pub async fn insight_tx(
    State(state): State<AppState>,
    Path(txid_str): Path<String>,
) -> axum::response::Response {
    let Some(txid) = parse_exact_hash(&txid_str) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid txid");
    };
    let Ok(out_opt) = tokio::task::spawn_blocking(move || {
        let resolved = resolve_tx(&state, &txid)?;

        let (
            tx,
            kind,
            is_confirmed,
            confirmations,
            block_hash,
            block_height,
            tx_time,
            total_in,
            total_out,
            fee,
        ) = match resolved {
            ResolvedTx::Confirmed {
                loc,
                tx,
                block_meta,
                confirmations,
            } => {
                let (bh, bt) = block_meta.map_or((None, 0_u64), |m| {
                    (Some(Hash(m.hash).to_string()), u64::from(m.time))
                });
                (
                    tx,
                    loc.tx_kind,
                    true,
                    confirmations,
                    bh,
                    i64::from(loc.height),
                    bt,
                    loc.total_in_atoms,
                    loc.total_out_atoms,
                    loc.fee_atoms,
                )
            }
            ResolvedTx::Unconfirmed {
                tx,
                kind,
                first_seen,
                total_in_atoms,
                total_out_atoms,
                fee_atoms,
                confirmations,
                block_meta,
                ..
            } => {
                let (bh, height, bt) = block_meta.map_or((None, -1_i64, first_seen), |m| {
                    (
                        Some(Hash(m.hash).to_string()),
                        i64::from(m.height),
                        u64::from(m.time),
                    )
                });
                (
                    tx,
                    kind,
                    false,
                    confirmations,
                    bh,
                    height,
                    bt,
                    total_in_atoms,
                    total_out_atoms,
                    fee_atoms,
                )
            }
        };

        // Resolve forward spends for confirmed outputs in one batch.
        let spent_info: Vec<Option<(Hash, u32)>> = if is_confirmed {
            state
                .store
                .get_spent_by_outputs(&txid, tx.tx_out.len() as u32)
                .unwrap_or_default()
        } else {
            vec![None; tx.tx_out.len()]
        };
        let spending_txids: Vec<Hash> = spent_info
            .iter()
            .filter_map(|opt| opt.map(|(h, _)| h))
            .collect();
        let spending_locs = state.store.get_tx_locs(&spending_txids).unwrap_or_default();
        let spending_heights: HashMap<Hash, i64> = spending_txids
            .into_iter()
            .zip(spending_locs)
            .filter_map(|(h, loc_opt)| {
                loc_opt
                    .filter(|l| !l.disapproved)
                    .map(|l| (h, i64::from(l.height)))
            })
            .collect();

        // Batch-resolve previous output addresses/values:
        // 1. Check active `UTXOS` first (resolves unspent/mempool-tx inputs with zero block reads).
        // 2. Fall back to cached height-grouped `read_block_arc` for remaining spent inputs,
        //    capped at `MAX_INSIGHT_TX_PARENT_BLOCK_READS` distinct blocks per request.
        let mut unique_outpoints: Vec<(Hash, u32)> = Vec::new();
        let mut seen_outpoints: HashSet<(Hash, u32)> = HashSet::new();
        for inp in &tx.tx_in {
            let op = &inp.previous_out_point;
            if !(op.hash == Hash::ZERO && op.index == u32::MAX)
                && seen_outpoints.insert((op.hash, op.index))
            {
                unique_outpoints.push((op.hash, op.index));
            }
        }
        let utxo_hits = state.store.get_utxos(&unique_outpoints).unwrap_or_default();
        let mut resolved_prevouts: HashMap<(Hash, u32), (Option<String>, i64)> = HashMap::new();
        let mut needed_outpoints: HashMap<Hash, Vec<u32>> = HashMap::new();
        let mut unique_parents = Vec::new();
        let mut seen_parents = HashSet::new();
        for (&(p_hash, vout), utxo_opt) in unique_outpoints.iter().zip(utxo_hits) {
            if let Some(utxo) = utxo_opt {
                let addr = utxo
                    .addr_key
                    .and_then(|k| k.to_address_string(state.network));
                resolved_prevouts.insert((p_hash, vout), (addr, utxo.value_atoms as i64));
            } else {
                needed_outpoints.entry(p_hash).or_default().push(vout);
                if seen_parents.insert(p_hash) {
                    unique_parents.push(p_hash);
                }
            }
        }
        if !unique_parents.is_empty() {
            let parent_locs = state.store.get_tx_locs(&unique_parents).unwrap_or_default();
            let mut parents_by_height: BTreeMap<u32, Vec<(Hash, TxLoc)>> = BTreeMap::new();
            for (p_hash, loc_opt) in unique_parents.into_iter().zip(parent_locs) {
                if let Some(loc) = loc_opt {
                    parents_by_height
                        .entry(loc.height)
                        .or_default()
                        .push((p_hash, loc));
                } else if let Some(mp_entry) = state.mempool.get(&p_hash)
                    && let Some(vouts) = needed_outpoints.get(&p_hash)
                {
                    for &vout in vouts {
                        if let Some(prev_out) = mp_entry.tx.tx_out.get(vout as usize) {
                            let (_, key) = AddrKey::from_script(
                                prev_out.version,
                                &prev_out.pk_script,
                                state.network,
                            );
                            let addr = key.and_then(|k| k.to_address_string(state.network));
                            resolved_prevouts.insert((p_hash, vout), (addr, prev_out.value));
                        }
                    }
                }
            }
            for (height, parent_entries) in parents_by_height
                .into_iter()
                .take(MAX_INSIGHT_TX_PARENT_BLOCK_READS)
            {
                let Some(blk) = state.store.read_block_arc(height).ok().flatten() else {
                    continue;
                };
                for (p_hash, loc) in parent_entries {
                    let slice = if loc.tree == 0 {
                        &blk.transactions
                    } else {
                        &blk.stransactions
                    };
                    let Some(prev_tx) = slice.get(loc.tx_index as usize) else {
                        continue;
                    };
                    let Some(vouts) = needed_outpoints.get(&p_hash) else {
                        continue;
                    };
                    for &vout in vouts {
                        if let Some(prev_out) = prev_tx.tx_out.get(vout as usize) {
                            let (_, key) = AddrKey::from_script(
                                prev_out.version,
                                &prev_out.pk_script,
                                state.network,
                            );
                            let addr = key.and_then(|k| k.to_address_string(state.network));
                            resolved_prevouts.insert((p_hash, vout), (addr, prev_out.value));
                        }
                    }
                }
            }
        }

        let vins: Vec<Value> = tx
            .tx_in
            .iter()
            .enumerate()
            .map(|(n, inp)| {
                let op = &inp.previous_out_point;
                let is_null = op.hash == Hash::ZERO && op.index == u32::MAX;
                let mut v = Map::new();
                v.insert("n".into(), json!(n));
                v.insert("sequence".into(), json!(inp.sequence));
                v.insert("amountin".into(), json!(atoms_to_dcr(inp.value_in)));
                v.insert("blockheight".into(), json!(inp.block_height));
                v.insert("blockindex".into(), json!(inp.block_index));
                if is_null {
                    v.insert("coinbase".into(), json!(hex::encode(&inp.signature_script)));
                } else {
                    v.insert("txid".into(), json!(op.hash.to_string()));
                    v.insert("vout".into(), json!(op.index));
                    v.insert("tree".into(), json!(op.tree));
                    let sig_hex = hex::encode(&inp.signature_script);
                    v.insert(
                        "scriptSig".into(),
                        json!({
                            "hex": &sig_hex,
                            "asm": sig_hex,
                        }),
                    );
                    let (addr_opt, val_atoms) = resolved_prevouts
                        .get(&(op.hash, op.index))
                        .cloned()
                        .unwrap_or((None, inp.value_in));
                    if let Some(a) = addr_opt {
                        v.insert("addr".into(), json!(a));
                    }
                    v.insert("valueSat".into(), json!(val_atoms));
                    v.insert("value".into(), json!(atoms_to_dcr(val_atoms)));
                }
                Value::Object(v)
            })
            .collect();

        let vouts: Vec<Value> = tx
            .tx_out
            .iter()
            .enumerate()
            .map(|(n, o)| {
                let (spent_txid, spent_idx, spent_height) =
                    match spent_info.get(n).copied().flatten() {
                        Some((sh, vin_idx)) => match spending_heights.get(&sh).copied() {
                            Some(h) => (Value::String(sh.to_string()), json!(vin_idx), json!(h)),
                            None => (Value::Null, Value::Null, Value::Null),
                        },
                        None => (Value::Null, Value::Null, Value::Null),
                    };
                json!({
                    "value": atoms_to_dcr(o.value),
                    "n": n,
                    "version": o.version,
                    "scriptPubKey": build_script_pub_key_json(&state, o.version, &o.pk_script),
                    "spentTxId": spent_txid,
                    "spentIndex": spent_idx,
                    "spentHeight": spent_height,
                })
            })
            .collect();

        let mut out = Map::new();
        out.insert("txid".into(), json!(txid.to_string()));
        out.insert("version".into(), json!(tx.version));
        out.insert("locktime".into(), json!(tx.lock_time));
        out.insert("expiry".into(), json!(tx.expiry));
        if kind == TxKind::Coinbase {
            out.insert("isCoinBase".into(), json!(true));
        }
        if kind == TxKind::TreasuryBase {
            out.insert("isTreasurybase".into(), json!(true));
        }
        out.insert("size".into(), json!(tx.serialize_size()));
        out.insert("confirmations".into(), json!(confirmations));
        out.insert(
            "blockhash".into(),
            block_hash.map_or(Value::Null, Value::String),
        );
        out.insert("blockheight".into(), json!(block_height));
        out.insert("time".into(), json!(tx_time));
        out.insert("blocktime".into(), json!(tx_time));
        out.insert("valueOut".into(), json!(u64_atoms_to_dcr(total_out)));
        out.insert("valueIn".into(), json!(u64_atoms_to_dcr(total_in)));
        out.insert("fees".into(), json!(u64_atoms_to_dcr(fee)));
        out.insert("vin".into(), Value::Array(vins));
        out.insert("vout".into(), Value::Array(vouts));

        Some(Value::Object(out))
    })
    .await
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Some(out) = out_opt else {
        return json_error(StatusCode::NOT_FOUND, "transaction not found");
    };
    Json(out).into_response()
}

/// `GET /insight/api/rawtx/{txid}` — returns `{"rawtx": "<hex>"}`.
pub async fn insight_rawtx(
    State(state): State<AppState>,
    Path(txid_str): Path<String>,
) -> axum::response::Response {
    let Some(txid) = parse_exact_hash(&txid_str) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid txid");
    };
    let store_bg = Arc::clone(&state.store);
    let mempool_bg = Arc::clone(&state.mempool);
    let Ok(tx_opt) = tokio::task::spawn_blocking(move || {
        if let Ok(Some((_, tx))) = store_bg.read_tx(&txid) {
            Some(tx)
        } else {
            mempool_bg.get(&txid).map(|entry| entry.tx.clone())
        }
    })
    .await
    else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Some(tx) = tx_opt else {
        return json_error(StatusCode::NOT_FOUND, "transaction not found");
    };
    Json(json!({ "rawtx": hex::encode(tx.serialize()) })).into_response()
}

#[derive(Deserialize)]
struct RawTxJsonPayload {
    rawtx: String,
}

fn extract_form_rawtx(s: &str) -> Option<String> {
    s.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == "rawtx").then(|| v.trim().to_string())
    })
}

fn extract_rawtx_hex(headers: &HeaderMap, body: &Bytes) -> Result<String, &'static str> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if ct.contains("application/x-www-form-urlencoded") {
        let s = std::str::from_utf8(body).map_err(|_| "invalid UTF-8 form body")?;
        return extract_form_rawtx(s).ok_or("missing rawtx form field");
    }

    if let Ok(parsed) = serde_json::from_slice::<RawTxJsonPayload>(body) {
        return Ok(parsed.rawtx.trim().to_string());
    }

    // Fallback for clients that send form-encoded body without setting Content-Type.
    if let Ok(s) = std::str::from_utf8(body)
        && let Some(v) = extract_form_rawtx(s)
    {
        return Ok(v);
    }

    Err("expected JSON {\"rawtx\":\"<hex>\"} or form rawtx=<hex>")
}

/// `POST /insight/api/tx/send` — validates and queues a signed raw transaction
/// for P2P relay, returning `{"txid": "<txid>"}`.
pub async fn insight_tx_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let raw_hex = match extract_rawtx_hex(&headers, &body) {
        Ok(h) if !h.is_empty() => h,
        Ok(_) => return json_error(StatusCode::BAD_REQUEST, "empty rawtx"),
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let store_bg = Arc::clone(&state.store);
    let mempool_bg = Arc::clone(&state.mempool);
    let res = tokio::task::spawn_blocking(move || {
        let (tx, _) = decode_raw_tx_hex(&raw_hex, true).map_err(|e| match e {
            RawTxDecodeError::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "transaction exceeds 4 MiB safety limit".to_string(),
            ),
            other => (StatusCode::BAD_REQUEST, other.to_string()),
        })?;
        mempool_bg
            .accept_broadcast_tx(tx, &store_bg)
            .map_err(|reason| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("transaction rejected: {reason}"),
                )
            })
    })
    .await;
    let entry = match res {
        Ok(Ok(entry)) => entry,
        Ok(Err((code, msg))) => return json_error(code, msg),
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "broadcast validation failed",
            );
        }
    };
    let _ = state
        .events_tx
        .send(dcrdata_sync::LiveEvent::MempoolTx(entry.summary()));
    let txid = state.broadcaster.queue_broadcast(entry.tx.clone());
    Json(json!({ "txid": txid.to_string() })).into_response()
}

#[derive(Deserialize)]
pub struct EstimateFeeQuery {
    #[serde(rename = "nbBlocks")]
    nb_blocks: Option<String>,
}

/// `GET /insight/api/utils/estimatefee?nbBlocks=6` — returns standard fee rate map
/// in DCR/kB (`{"6": 0.0001}`).
pub async fn insight_estimate_fee(Query(q): Query<EstimateFeeQuery>) -> axum::response::Response {
    let mut out = Map::new();
    let raw = q.nb_blocks.as_deref().unwrap_or("2");
    for part in raw.split(',') {
        let trimmed = part.trim();
        if let Ok(n) = trimmed.parse::<u32>()
            && n > 0
        {
            out.insert(n.to_string(), json!(STANDARD_FEE_DCR_PER_KB));
        }
    }
    if out.is_empty() {
        out.insert("2".to_string(), json!(STANDARD_FEE_DCR_PER_KB));
    }
    Json(Value::Object(out)).into_response()
}

/// Optional query parameters for `GET /api/supply/circulating`.
#[derive(Deserialize)]
pub struct CirculatingSupplyQuery {
    dcr: Option<String>,
}

/// Parses a Go `strconv.ParseBool` query value (`1/t/T/true/TRUE/True` and
/// `0/f/F/false/FALSE/False`).
fn parse_go_bool(raw: &str) -> Option<bool> {
    match raw {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// `GET /api/supply` — Go `decred/dcrdata` compatibility coin-supply JSON
/// (`block_height`, `block_hash`, `supply_mined`, `supply_ultimate`).
pub async fn dcrdata_supply(State(state): State<AppState>) -> axum::response::Response {
    let store = state.store.clone();
    let network = state.network;
    let Ok(summary_res) = tokio::task::spawn_blocking(move || store.chain_summary()).await else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Ok(summary) = summary_res else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "chain summary error");
    };
    let Some(height) = summary.indexed_height else {
        return json_error(StatusCode::SERVICE_UNAVAILABLE, "no indexed blocks yet");
    };
    Json(json!({
        "block_height": height,
        "block_hash": Hash(summary.indexed_hash).to_string(),
        "supply_mined": summary.total_issued_atoms,
        "supply_ultimate": network.ultimate_subsidy_atoms(),
    }))
    .into_response()
}

/// `GET /api/supply/circulating` — Go `decred/dcrdata` compatibility circulating (mined)
/// supply endpoint returning integer atoms by default, or exact 8-decimal DCR when
/// `?dcr=true`.
pub async fn dcrdata_supply_circulating(
    State(state): State<AppState>,
    Query(q): Query<CirculatingSupplyQuery>,
) -> axum::response::Response {
    let as_dcr = match q.dcr.as_deref() {
        None | Some("") => false,
        Some(raw) => match parse_go_bool(raw) {
            Some(v) => v,
            None => return json_error(StatusCode::BAD_REQUEST, "invalid dcr boolean parameter"),
        },
    };
    let store = state.store.clone();
    let Ok(summary_res) = tokio::task::spawn_blocking(move || store.chain_summary()).await else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let Ok(summary) = summary_res else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "chain summary error");
    };
    if summary.indexed_height.is_none() {
        return json_error(StatusCode::SERVICE_UNAVAILABLE, "no indexed blocks yet");
    }
    let atoms = summary.total_issued_atoms;
    let body = if as_dcr {
        format!("{}.{:08}", atoms / 100_000_000, atoms % 100_000_000)
    } else {
        atoms.to_string()
    };
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response()
}

/// Optional query parameters for `GET /api/exchangerate`.
#[derive(Deserialize)]
pub struct ExchangeRateQuery {
    code: Option<String>,
}

/// `GET /api/exchangerate` — Go `decred/dcrdata` compatibility exchange-rate endpoint.
pub async fn dcrdata_exchangerate(
    State(state): State<AppState>,
    Query(q): Query<ExchangeRateQuery>,
) -> axum::response::Response {
    let Some(price_slot) = &state.price else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "exchange rate monitoring disabled",
        );
    };
    let snap = price_slot.load();
    match snap.to_compat_exchange_rates(q.code.as_deref()) {
        Ok(Some(rates)) => {
            let cache_control = if snap.is_stale() {
                HeaderValue::from_static("no-cache")
            } else {
                HeaderValue::from_static("public, max-age=30")
            };
            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, cache_control)],
                Json(rates),
            )
                .into_response()
        }
        Ok(None) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "exchange rate data not yet available",
        ),
        Err(bad_code) => json_error(
            StatusCode::NOT_FOUND,
            format!("no exchange rate data for code {bad_code:?}"),
        ),
    }
}

/// `GET /api/exchanges/codes` — Go `decred/dcrdata` compatibility list of supported fiat codes.
pub async fn dcrdata_exchange_codes(State(state): State<AppState>) -> axum::response::Response {
    let Some(price_slot) = &state.price else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "exchange rate monitoring disabled",
        );
    };
    let snap = price_slot.load();
    let codes = snap.currency_codes();
    if codes.is_empty() {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "exchange rate data not yet available",
        );
    }
    Json(codes).into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Bytes;
    use axum::http::{HeaderMap, HeaderValue, header};

    use super::extract_rawtx_hex;

    #[test]
    fn extract_rawtx_hex_handles_json_explicit_form_and_fallback_form() {
        let mut form_headers = HeaderMap::new();
        form_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=UTF-8"),
        );
        assert_eq!(
            extract_rawtx_hex(
                &form_headers,
                &Bytes::from_static(b"foo=1&rawtx= deadbeef &bar=2")
            ),
            Ok("deadbeef".to_string())
        );
        assert_eq!(
            extract_rawtx_hex(&form_headers, &Bytes::from_static(b"foo=1&bar=2")),
            Err("missing rawtx form field")
        );
        assert_eq!(
            extract_rawtx_hex(&form_headers, &Bytes::from_static(&[0xff, 0xfe])),
            Err("invalid UTF-8 form body")
        );

        let empty_headers = HeaderMap::new();
        assert_eq!(
            extract_rawtx_hex(
                &empty_headers,
                &Bytes::from_static(br#"{"rawtx":" 01020304 "}"#)
            ),
            Ok("01020304".to_string())
        );
        assert_eq!(
            extract_rawtx_hex(&empty_headers, &Bytes::from_static(b"a=b&rawtx=cafebabe")),
            Ok("cafebabe".to_string())
        );
        assert_eq!(
            extract_rawtx_hex(&empty_headers, &Bytes::from_static(b"not-json-or-rawtx")),
            Err("expected JSON {\"rawtx\":\"<hex>\"} or form rawtx=<hex>")
        );
    }
}
