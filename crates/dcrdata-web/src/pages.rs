//! Askama server-rendered HTML pages, universal `/search`, and CSV address export.

use std::fmt::Write as _;
use std::sync::Arc;

use askama::Template;
use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use dcrdata_crawler::{NetworkNode, NetworkSummary, RankedCount};
use dcrdata_db::{
    AddrKey, AgendaSummary, BlockMeta, CSPP_DENOM_EXPONENTS, CSPP_DENOMINATIONS,
    MIN_SWAP_SIG_SCRIPT_LEN, MixTxKind, SwapDirection, SwapStatus, TxKind, TxSwapRole,
    classify_mix_tx, classify_tx,
};
use dcroxide_chainhash::Hash;
use dcroxide_txscript::LOCK_TIME_THRESHOLD;
use dcroxide_txscript::stdaddr::decode_address_v0;
use dcroxide_wire::MsgTx;
use serde::Deserialize;
use tokio::sync::Semaphore;

use crate::price::{PriceSnapshot, fmt_atoms_btc, fmt_atoms_usd, fmt_btc_rate, fmt_usd_price};
use crate::state::{
    AppState, Chrome, WebCaches, build_svg_series, difficulty_from_bits,
    escape_json_for_html_script, fmt_dcr, fmt_dcr_short, fmt_dcr_signed, fmt_float, fmt_int,
    fmt_utc, parse_exact_hash, script_kind_label, short_hash, tx_kind_badge_class,
};

#[allow(clippy::inline_always, clippy::unused_self, clippy::unnecessary_wraps)]
mod filters {
    use askama::{Result, Values};

    use crate::state::fmt_signed_int;

    pub trait CommaInt {
        fn into_i128(self) -> i128;
    }

    macro_rules! impl_comma_int {
        ($($t:ty),+ $(,)?) => {
            $(
                impl CommaInt for $t {
                    fn into_i128(self) -> i128 {
                        i128::from(self)
                    }
                }
            )+
        };
    }

    impl_comma_int!(u8, u16, u32, u64, i8, i16, i32, i64, i128);

    impl CommaInt for usize {
        fn into_i128(self) -> i128 {
            self as i128
        }
    }

    impl CommaInt for isize {
        fn into_i128(self) -> i128 {
            self as i128
        }
    }

    impl<T: CommaInt + Copy> CommaInt for &T {
        fn into_i128(self) -> i128 {
            (*self).into_i128()
        }
    }

    #[askama::filter_fn]
    pub fn commas<T: CommaInt>(n: T, _: &dyn Values) -> Result<String> {
        Ok(fmt_signed_int(n.into_i128()))
    }
}

/// Percent-encodes a URI path segment or query parameter value per RFC 3986 unreserved characters
/// (matching JavaScript `encodeURIComponent`).
fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn render_html<T: Template>(tmpl: &T) -> Response {
    match tmpl.render() {
        Ok(body) => Html(body).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("template render error: {e}"),
        )
            .into_response(),
    }
}

fn not_found(state: &AppState, heading: &str, message: impl Into<String>) -> Response {
    let tmpl = NotFoundTemplate {
        chrome: state.chrome("Not Found", ""),
        heading: heading.to_string(),
        message: message.into(),
    };
    (StatusCode::NOT_FOUND, render_html(&tmpl)).into_response()
}

/// Safely serializes JSON for embedding inside an HTML `<script type="application/json">` block.
pub fn json_for_html_script<T: serde::Serialize>(val: &T) -> String {
    let raw = serde_json::to_string(val).unwrap_or_else(|_| "[]".into());
    escape_json_for_html_script(raw)
}

fn contains_ascii_icase(haystack: &str, needle_lower: &str) -> bool {
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(n.len())
        .any(|w| w.eq_ignore_ascii_case(n))
}

// ── Shared view rows ─────────────────────────────────────────────────────────

struct BlockRow {
    height: u32,
    height_fmt: String,
    hash: String,
    hash_short: String,
    pow_era: &'static str,
    regular_tx_count: u32,
    stake_tx_count: u32,
    voters: u16,
    fresh_stake: u8,
    revocations: u8,
    sbits_dcr: String,
    pool_size: u32,
    subsidy_dcr: String,
    regular_disapproved: bool,
    size_fmt: String,
    time_utc: String,
}

impl BlockRow {
    fn from_meta(b: &BlockMeta) -> Self {
        let hash = Hash(b.hash).to_string();
        Self {
            height: b.height,
            height_fmt: fmt_int(u64::from(b.height)),
            hash_short: short_hash(&hash),
            hash,
            pow_era: b.pow_era.label(),
            regular_tx_count: b.regular_tx_count,
            stake_tx_count: b.stake_tx_count,
            voters: b.voters,
            fresh_stake: b.fresh_stake,
            revocations: b.revocations,
            sbits_dcr: fmt_dcr_short(b.sbits.max(0) as u64),
            pool_size: b.pool_size,
            subsidy_dcr: fmt_dcr(b.total_subsidy_atoms()),
            regular_disapproved: b.regular_disapproved,
            size_fmt: fmt_int(u64::from(b.size)),
            time_utc: fmt_utc(u64::from(b.time)),
        }
    }
}

struct MempoolRow {
    txid: String,
    txid_short: String,
    tx_kind_label: &'static str,
    badge_class: &'static str,
    mix_badge_label: Option<&'static str>,
    mix_badge_class: &'static str,
    out_dcr: String,
    fee_dcr: String,
    size: usize,
    first_seen_utc: String,
}

fn kind_badge_from_api_name(name: &str) -> &'static str {
    TxKind::from_api_name(name).map_or("badge", tx_kind_badge_class)
}

const fn mix_kind_badge_class(kind: MixTxKind) -> &'static str {
    match kind {
        MixTxKind::CoinShuffle => "badge badge-teal",
        MixTxKind::MixedSplit => "badge badge-violet",
    }
}

fn mix_badge_from_api_name(name: Option<&str>) -> &'static str {
    match name {
        Some("mixed_split") => "badge badge-violet",
        _ => "badge badge-teal",
    }
}

#[allow(clippy::cast_precision_loss)]
fn mixed_ticket_pool_percent(mixed_ticket_count: u64, pool_size: u32) -> f64 {
    if pool_size == 0 {
        0.0
    } else {
        ((mixed_ticket_count as f64 / f64::from(pool_size)) * 100.0).clamp(0.0, 100.0)
    }
}

// ── Dashboard (/) ────────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    chrome: Chrome,
    best_height: String,
    best_era: &'static str,
    best_diff: String,
    total_issued: String,
    total_txs: String,
    ticket_price: String,
    pool_size: String,
    treasury_balance: String,
    treasury_tspends: String,
    price_usd: Option<String>,
    price_btc: Option<String>,
    price_stale: bool,
    price_usd_sources: String,
    price_btc_sub: String,
    market_cap_usd: Option<String>,
    ticket_price_usd: Option<String>,
    treasury_usd: Option<String>,
    net_reachable: String,
    net_discovered: String,
    net_countries: usize,
    mempool_count: usize,
    mempool_bytes: String,
    mempool_votes: usize,
    mempool_tickets: usize,
    anonymity_set_dcr: String,
    mixed_percent: String,
    mixed_bar_pct: String,
    mixed_utxo_count: u64,
    mixed_ticket_dcr: String,
    mixed_ticket_count: u64,
    mixed_ticket_pool_pct: String,
    latest_day_mix_volume_dcr: String,
    latest_day_mix_txs: u64,
    latest_day_split_txs: u64,
    total_mix_txs: u64,
    total_mixed_split_txs: u64,
    total_mix_volume_dcr: String,
    blocks: Vec<BlockRow>,
    mempool_txs: Vec<MempoolRow>,
    top_countries: Vec<RankedCount>,
}

pub async fn dashboard(State(state): State<AppState>) -> Response {
    let summary = state.store.chain_summary().unwrap_or_default();
    let mix = state.store.mixing_summary().unwrap_or_default();
    let latest_mix_day = state
        .store
        .latest_daily_mix_stats()
        .ok()
        .flatten()
        .map_or_default(|(_, d)| d);
    let tip = summary.indexed_height;

    let mut blocks = Vec::new();
    let mut best_era = "—";
    let mut best_diff = "—".to_string();
    if let Some(h) = tip {
        let low = h.saturating_sub(14);
        for meta in state
            .store
            .list_block_metas_desc(low, h)
            .unwrap_or_default()
        {
            if meta.height == h {
                best_era = meta.pow_era.label();
                best_diff = fmt_float(difficulty_from_bits(meta.bits), 2);
            }
            blocks.push(BlockRow::from_meta(&meta));
        }
    }

    let mp = state.mempool.snapshot_top(8);
    let mempool_txs: Vec<MempoolRow> = mp
        .txs
        .iter()
        .map(|t| MempoolRow {
            txid_short: short_hash(&t.txid),
            txid: t.txid.clone(),
            tx_kind_label: t.tx_kind_label,
            badge_class: kind_badge_from_api_name(t.tx_kind),
            mix_badge_label: t.mix_kind_label,
            mix_badge_class: mix_badge_from_api_name(t.mix_kind),
            out_dcr: fmt_dcr(t.total_out_atoms),
            fee_dcr: fmt_dcr(t.fee_atoms),
            size: t.size,
            first_seen_utc: fmt_utc(t.first_seen),
        })
        .collect();

    let net = state.crawler_snap.load();
    let top_countries: Vec<RankedCount> = net.summary.countries.iter().take(8).cloned().collect();
    let mix_pct = mix.mixed_percent(summary.total_issued_atoms);
    let ticket_pool_pct =
        mixed_ticket_pool_percent(mix.mixed_ticket_count, summary.current_pool_size);

    let price_snap = state.live_price();
    let dcr_usd_val = price_snap.as_deref().and_then(PriceSnapshot::dcr_usd_price);
    let dcr_btc_val = price_snap.as_deref().and_then(PriceSnapshot::dcr_btc_price);
    let price_stale = price_snap.as_deref().is_some_and(PriceSnapshot::is_stale);
    let price_usd_sources = price_snap
        .as_deref()
        .and_then(|p| p.dcr_usd.as_ref())
        .map_or_else(String::new, |q| {
            format!("Median of {} sources", q.sources.len())
        });
    let price_btc_sub = price_snap
        .as_deref()
        .and_then(|p| p.dcr_btc.as_ref())
        .map_or_else(String::new, |q| {
            let prefix = if q.stale { "Cached (stale) · " } else { "" };
            if q.derived == Some(true) {
                format!("{prefix}Derived from DCR/USD ÷ BTC/USD")
            } else {
                format!("{prefix}Direct ({})", q.sources.join(", "))
            }
        });
    let market_cap_usd = dcr_usd_val.and_then(|u| {
        (summary.total_issued_atoms > 0).then(|| fmt_atoms_usd(summary.total_issued_atoms, u))
    });
    let ticket_price_usd = dcr_usd_val
        .and_then(|u| (summary.current_sbits > 0).then(|| fmt_atoms_usd(summary.current_sbits, u)));
    let treasury_usd = dcr_usd_val.and_then(|u| {
        (summary.treasury_balance_atoms > 0)
            .then(|| fmt_atoms_usd(summary.treasury_balance_atoms, u))
    });

    render_html(&DashboardTemplate {
        chrome: state.chrome("Dashboard", "dashboard"),
        best_height: tip.map_or_else(|| "—".into(), |h| fmt_int(u64::from(h))),
        best_era,
        best_diff,
        total_issued: fmt_dcr_short(summary.total_issued_atoms),
        total_txs: fmt_int(summary.total_txs),
        ticket_price: fmt_dcr_short(summary.current_sbits),
        pool_size: fmt_int(u64::from(summary.current_pool_size)),
        treasury_balance: fmt_dcr_short(summary.treasury_balance_atoms),
        treasury_tspends: fmt_int(summary.treasury_tspend_count),
        price_usd: dcr_usd_val.map(fmt_usd_price),
        price_btc: dcr_btc_val.map(fmt_btc_rate),
        price_stale,
        price_usd_sources,
        price_btc_sub,
        market_cap_usd,
        ticket_price_usd,
        treasury_usd,
        net_reachable: fmt_int(net.summary.total_reachable as u64),
        net_discovered: fmt_int(net.summary.total_discovered as u64),
        net_countries: net.summary.countries.len(),
        mempool_count: mp.tx_count,
        mempool_bytes: fmt_int(mp.total_bytes as u64),
        mempool_votes: mp.vote_count,
        mempool_tickets: mp.ticket_count,
        anonymity_set_dcr: fmt_dcr_short(mix.anonymity_set_atoms),
        mixed_percent: fmt_float(mix_pct, 1),
        mixed_bar_pct: format!("{:.1}", mix_pct.clamp(0.0, 100.0)),
        mixed_utxo_count: mix.mixed_utxo_count,
        mixed_ticket_dcr: fmt_dcr_short(mix.mixed_ticket_atoms),
        mixed_ticket_count: mix.mixed_ticket_count,
        mixed_ticket_pool_pct: fmt_float(ticket_pool_pct, 1),
        latest_day_mix_volume_dcr: fmt_dcr_short(latest_mix_day.total_volume_atoms()),
        latest_day_mix_txs: latest_mix_day.mix_tx_count,
        latest_day_split_txs: latest_mix_day.mixed_split_tx_count,
        total_mix_txs: mix.total_mix_txs,
        total_mixed_split_txs: mix.total_mixed_split_txs,
        total_mix_volume_dcr: fmt_dcr_short(mix.total_all_volume_atoms()),
        blocks,
        mempool_txs,
        top_countries,
    })
}

// ── Blocks (/blocks) ─────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct BlocksQuery {
    from: Option<u32>,
}

#[derive(Template)]
#[template(path = "blocks.html")]
struct BlocksTemplate {
    chrome: Chrome,
    tip_height: String,
    blocks: Vec<BlockRow>,
    newer_from: Option<u32>,
    older_from: Option<u32>,
    range_label: String,
}

pub async fn blocks_list(State(state): State<AppState>, Query(q): Query<BlocksQuery>) -> Response {
    const PAGE: u32 = 30;
    let tip = state
        .store
        .chain_summary()
        .ok()
        .and_then(|s| s.indexed_height);

    let mut blocks = Vec::new();
    let mut newer_from = None;
    let mut older_from = None;
    let mut range_label = "—".to_string();

    if let Some(tip_h) = tip {
        let start = q.from.map_or(tip_h, |f| f.min(tip_h));
        let end = start.saturating_sub(PAGE - 1);
        for meta in state
            .store
            .list_block_metas_desc(end, start)
            .unwrap_or_default()
        {
            blocks.push(BlockRow::from_meta(&meta));
        }
        if start < tip_h {
            newer_from = Some((start + PAGE).min(tip_h));
        }
        if end > 0 {
            older_from = Some(end - 1);
        }
        range_label = format!(
            "{}..={}",
            fmt_int(u64::from(end)),
            fmt_int(u64::from(start))
        );
    }

    render_html(&BlocksTemplate {
        chrome: state.chrome("Blocks", "blocks"),
        tip_height: tip.map_or_else(|| "—".into(), |h| fmt_int(u64::from(h))),
        blocks,
        newer_from,
        older_from,
        range_label,
    })
}

// ── Block Detail (/block/{id}) ───────────────────────────────────────────────

struct BlockTxRow {
    index: usize,
    txid: String,
    txid_short: String,
    kind_label: &'static str,
    badge_class: &'static str,
    mix_badge_label: Option<&'static str>,
    mix_badge_class: &'static str,
    disapproved: bool,
    vin_count: usize,
    vout_count: usize,
    out_dcr: String,
    fee_dcr: String,
}

#[derive(Template)]
#[template(path = "block.html")]
struct BlockDetailTemplate {
    chrome: Chrome,
    height: u32,
    height_fmt: String,
    hash: String,
    prev_hash: String,
    merkle_root: String,
    stake_root: String,
    pow_era: &'static str,
    time_utc: String,
    difficulty: String,
    bits_hex: String,
    sbits_dcr: String,
    pool_size: u32,
    voters: u16,
    fresh_stake: u8,
    revocations: u8,
    vote_bits_hex: String,
    stake_version: u32,
    approves_parent: bool,
    regular_disapproved: bool,
    nonce: u32,
    size_fmt: String,
    regular_tx_count: u32,
    stake_tx_count: u32,
    subsidy_dcr: String,
    fees_dcr: String,
    prev_height: Option<u32>,
    next_height: Option<u32>,
    stake_txs: Vec<BlockTxRow>,
    regular_txs: Vec<BlockTxRow>,
}

pub async fn block_detail(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let state_bg = state.clone();
    let id_bg = id.clone();
    let Ok(loaded) = tokio::task::spawn_blocking(move || {
        let meta = if let Ok(h) = id_bg.parse::<u32>() {
            state_bg.store.get_block_meta(h).ok().flatten()
        } else if let Some(hash) = parse_exact_hash(&id_bg) {
            state_bg.store.get_block_by_hash(&hash).ok().flatten()
        } else {
            None
        };
        let Some(meta) = meta else {
            return Ok::<_, ()>(None);
        };
        let Ok(Some(block)) = state_bg.store.read_block(meta.height) else {
            return Err(());
        };
        let tip = state_bg
            .store
            .chain_summary()
            .ok()
            .and_then(|s| s.indexed_height)
            .unwrap_or(meta.height);
        let treasury_active = state_bg.network.is_treasury_active(meta.height);

        let stake_len = block.stransactions.len();
        let all_txids: Vec<Hash> = block
            .stransactions
            .iter()
            .chain(block.transactions.iter())
            .map(MsgTx::tx_hash)
            .collect();
        let all_locs = state_bg
            .store
            .get_tx_locs(&all_txids)
            .unwrap_or_else(|_| vec![None; all_txids.len()]);

        let block_sbits = meta.sbits;
        let build_rows = |txs: &[MsgTx],
                          txids: &[Hash],
                          locs: &[Option<dcrdata_db::TxLoc>],
                          tree: u8|
         -> Vec<BlockTxRow> {
            txs.iter()
                .enumerate()
                .map(|(idx, tx)| {
                    let txid = txids[idx];
                    let loc = locs.get(idx).and_then(Clone::clone);
                    let kind = loc.as_ref().map_or_else(
                        || classify_tx(tx, tree, idx as u32, treasury_active),
                        |l| l.tx_kind,
                    );
                    let mix_info = (tree == 0 && kind == TxKind::Regular)
                        .then(|| classify_mix_tx(tx, block_sbits))
                        .flatten();
                    let txid_s = txid.to_string();
                    let out_atoms: u64 = tx
                        .tx_out
                        .iter()
                        .fold(0u64, |acc, o| acc.saturating_add(o.value.max(0) as u64));
                    BlockTxRow {
                        index: idx,
                        txid_short: short_hash(&txid_s),
                        txid: txid_s,
                        kind_label: kind.label(),
                        badge_class: tx_kind_badge_class(kind),
                        mix_badge_label: mix_info.map(|m| m.kind.label()),
                        mix_badge_class: mix_info
                            .map_or("badge badge-teal", |m| mix_kind_badge_class(m.kind)),
                        disapproved: loc.as_ref().is_some_and(|l| l.disapproved),
                        vin_count: tx.tx_in.len(),
                        vout_count: tx.tx_out.len(),
                        out_dcr: fmt_dcr(out_atoms),
                        fee_dcr: fmt_dcr(loc.map_or(0, |l| l.fee_atoms)),
                    }
                })
                .collect()
        };

        let stake_txs = build_rows(
            &block.stransactions,
            &all_txids[..stake_len],
            &all_locs[..stake_len],
            1,
        );
        let regular_txs = build_rows(
            &block.transactions,
            &all_txids[stake_len..],
            &all_locs[stake_len..],
            0,
        );
        Ok(Some((meta, tip, stake_txs, regular_txs)))
    })
    .await
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "block load failed").into_response();
    };

    let (meta, tip, stake_txs, regular_txs) = match loaded {
        Ok(Some(tuple)) => tuple,
        Ok(None) => {
            return not_found(
                &state,
                "Block Not Found",
                format!("No indexed block matches {id:?}."),
            );
        }
        Err(()) => {
            return not_found(
                &state,
                "Block Blob Missing",
                format!("Block {id:?} raw bytes unavailable."),
            );
        }
    };

    render_html(&BlockDetailTemplate {
        chrome: state.chrome(
            format!("Block #{}", fmt_int(u64::from(meta.height))),
            "blocks",
        ),
        height: meta.height,
        height_fmt: fmt_int(u64::from(meta.height)),
        hash: Hash(meta.hash).to_string(),
        prev_hash: Hash(meta.prev_hash).to_string(),
        merkle_root: Hash(meta.merkle_root).to_string(),
        stake_root: Hash(meta.stake_root).to_string(),
        pow_era: meta.pow_era.label(),
        time_utc: fmt_utc(u64::from(meta.time)),
        difficulty: fmt_float(difficulty_from_bits(meta.bits), 4),
        bits_hex: format!("{:08x}", meta.bits),
        sbits_dcr: fmt_dcr(meta.sbits.max(0) as u64),
        pool_size: meta.pool_size,
        voters: meta.voters,
        fresh_stake: meta.fresh_stake,
        revocations: meta.revocations,
        vote_bits_hex: format!("0x{:04x}", meta.vote_bits),
        stake_version: meta.stake_version,
        approves_parent: meta.approves_parent,
        regular_disapproved: meta.regular_disapproved,
        nonce: meta.nonce,
        size_fmt: fmt_int(u64::from(meta.size)),
        regular_tx_count: meta.regular_tx_count,
        stake_tx_count: meta.stake_tx_count,
        subsidy_dcr: fmt_dcr(meta.total_subsidy_atoms()),
        fees_dcr: fmt_dcr(meta.total_fees_atoms),
        prev_height: meta.height.checked_sub(1),
        next_height: (meta.height < tip).then_some(meta.height + 1),
        stake_txs,
        regular_txs,
    })
}

// ── Mempool (/mempool) ───────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "mempool.html")]
struct MempoolTemplate {
    chrome: Chrome,
    tx_count: usize,
    mix_tx_count: usize,
    total_bytes: String,
    total_fees: String,
    vote_count: usize,
    ticket_count: usize,
    txs: Vec<MempoolRow>,
}

pub async fn mempool_page(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || {
        let mp = state.mempool.snapshot();
        let txs: Vec<MempoolRow> = mp
            .txs
            .iter()
            .map(|t| MempoolRow {
                txid_short: short_hash(&t.txid),
                txid: t.txid.clone(),
                tx_kind_label: t.tx_kind_label,
                badge_class: kind_badge_from_api_name(t.tx_kind),
                mix_badge_label: t.mix_kind_label,
                mix_badge_class: mix_badge_from_api_name(t.mix_kind),
                out_dcr: fmt_dcr(t.total_out_atoms),
                fee_dcr: fmt_dcr(t.fee_atoms),
                size: t.size,
                first_seen_utc: fmt_utc(t.first_seen),
            })
            .collect();

        render_html(&MempoolTemplate {
            chrome: state.chrome("Mempool", "mempool"),
            tx_count: mp.tx_count,
            mix_tx_count: mp.mix_tx_count,
            total_bytes: fmt_int(mp.total_bytes as u64),
            total_fees: fmt_dcr(mp.total_fees_atoms),
            vote_count: mp.vote_count,
            ticket_count: mp.ticket_count,
            txs,
        })
    })
    .await
    {
        Ok(resp) => resp,
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "mempool render failed").into_response(),
    }
}

// ── Transaction Detail (/tx/{txid}) ──────────────────────────────────────────

const fn swap_status_badge_class(status: SwapStatus) -> &'static str {
    match status {
        SwapStatus::Redeemed => "badge badge-teal",
        SwapStatus::Refunded => "badge badge-amber",
    }
}

const fn swap_direction_badge_class(dir: SwapDirection) -> &'static str {
    match dir {
        SwapDirection::Buy => "badge badge-teal",
        SwapDirection::Sell => "badge badge-rose",
    }
}

const fn swap_role_badge_class(role: TxSwapRole) -> &'static str {
    match role {
        TxSwapRole::Contract => "badge badge-blue",
        TxSwapRole::Redeem => "badge badge-teal",
        TxSwapRole::Refund => "badge badge-amber",
    }
}

fn fmt_swap_lock_time(lock_time: u64) -> String {
    if lock_time >= LOCK_TIME_THRESHOLD as u64 {
        fmt_utc(lock_time)
    } else {
        format!("Block #{}", fmt_int(lock_time))
    }
}

struct TxSwapRow {
    role_label: &'static str,
    role_badge_class: &'static str,
    status_label: &'static str,
    status_badge_class: &'static str,
    direction_label: Option<&'static str>,
    direction_badge_class: &'static str,
    contract_txid: String,
    contract_txid_short: String,
    contract_vout: u32,
    spend_txid: String,
    spend_txid_short: String,
    spend_vin: u32,
    funding_height: Option<u32>,
    spend_height: Option<u32>,
    amount_dcr: String,
    lock_time_display: String,
    secret_hash: String,
    secret_hex: Option<String>,
    recipient_address: Option<String>,
    refund_address: Option<String>,
    is_contract: bool,
}

struct TxInputRow {
    index: usize,
    special_label: Option<&'static str>,
    prev_txid: String,
    prev_txid_short: String,
    prev_vout: u32,
    prev_tree: &'static str,
    value_dcr: String,
    swap_badge: Option<(&'static str, &'static str)>,
}

struct TxOutputRow {
    index: usize,
    value_dcr: String,
    script_kind: &'static str,
    is_mixed: bool,
    swap_badge: Option<(&'static str, &'static str)>,
    address: Option<String>,
    spent_by: Option<String>,
    spent_by_short: Option<String>,
}

#[derive(Template)]
#[template(path = "tx.html")]
struct TxDetailTemplate {
    chrome: Chrome,
    txid: String,
    confirmed: bool,
    confirmations: u32,
    block_height: Option<u32>,
    block_hash: Option<String>,
    block_time_utc: String,
    tree_label: &'static str,
    kind_label: &'static str,
    badge_class: &'static str,
    mix_kind_label: Option<&'static str>,
    mix_badge_class: &'static str,
    mix_denom_dcr: Option<String>,
    mix_count: Option<u32>,
    mix_volume_dcr: Option<String>,
    swap_badge_label: Option<String>,
    swap_badge_class: &'static str,
    swaps: Vec<TxSwapRow>,
    disapproved: bool,
    version: u16,
    lock_time: u32,
    expiry: u32,
    size_fmt: String,
    total_in_dcr: String,
    total_out_dcr: String,
    total_out_usd: Option<String>,
    fee_dcr: String,
    fee_usd: Option<String>,
    vote_version: Option<u32>,
    vote_bits_hex: Option<String>,
    inputs: Vec<TxInputRow>,
    outputs: Vec<TxOutputRow>,
}

pub async fn tx_detail(State(state): State<AppState>, Path(txid_str): Path<String>) -> Response {
    let Some(txid) = parse_exact_hash(&txid_str) else {
        return not_found(
            &state,
            "Invalid Transaction ID",
            format!("{txid_str:?} is not a 64-character hexadecimal transaction hash."),
        );
    };

    let state_bg = state.clone();
    let Ok(loaded) = tokio::task::spawn_blocking(move || {
        let summary = state_bg.store.chain_summary().unwrap_or_default();
        let (loaded_tx, tx_loc, block_time_u32) =
            if let Ok(Some((loc, tx))) = state_bg.store.read_tx(&txid) {
                let bmeta = state_bg.store.get_block_meta(loc.height).ok().flatten();
                let bhash = bmeta.as_ref().map(|m| Hash(m.hash).to_string());
                let btime_u32 = bmeta.as_ref().map(|m| m.time);
                let btime = bmeta
                    .as_ref()
                    .map_or_else(|| "—".into(), |m| fmt_utc(u64::from(m.time)));
                let sbits = bmeta.as_ref().map_or(0, |m| m.sbits);
                let row = (
                    !loc.disapproved,
                    Some(loc.height),
                    bhash,
                    btime,
                    if loc.tree == 0 { "Regular" } else { "Stake" },
                    loc.tx_kind,
                    loc.disapproved,
                    loc.total_in_atoms,
                    loc.total_out_atoms,
                    loc.fee_atoms,
                    sbits,
                    tx,
                );
                (row, Some(loc), btime_u32)
            } else {
                let entry = state_bg.mempool.get(&txid)?;
                let tree = if matches!(
                    entry.tx_kind,
                    TxKind::Ticket
                        | TxKind::Vote
                        | TxKind::Revocation
                        | TxKind::TreasuryBase
                        | TxKind::TreasuryAdd
                        | TxKind::TreasurySpend
                ) {
                    "Stake"
                } else {
                    "Regular"
                };
                let row = (
                    false,
                    None,
                    None,
                    fmt_utc(entry.first_seen),
                    tree,
                    entry.tx_kind,
                    false,
                    entry.total_in_atoms,
                    entry.total_out_atoms,
                    entry.fee_atoms,
                    summary.current_sbits as i64,
                    entry.tx.clone(),
                );
                (row, None, None)
            };

        let tip = summary.indexed_height.unwrap_or(0);
        let spent_outputs = if loaded_tx.0 {
            state_bg
                .store
                .get_spent_by_outputs(&txid, loaded_tx.11.tx_out.len() as u32)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mixed_flags: Vec<bool> = if loaded_tx.0 {
            state_bg
                .store
                .get_mixed_outputs(&txid, loaded_tx.11.tx_out.len() as u32)
                .unwrap_or_else(|_| vec![false; loaded_tx.11.tx_out.len()])
        } else {
            vec![false; loaded_tx.11.tx_out.len()]
        };
        let should_inspect_swaps = loaded_tx.4 == "Regular"
            && (tx_loc.is_some()
                || loaded_tx
                    .11
                    .tx_in
                    .iter()
                    .any(|inp| inp.signature_script.len() >= MIN_SWAP_SIG_SCRIPT_LEN));
        let swap_annotations = if should_inspect_swaps {
            state_bg
                .store
                .inspect_tx_swaps(
                    &txid,
                    &loaded_tx.11,
                    tx_loc.as_ref(),
                    block_time_u32,
                    &spent_outputs,
                )
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Some((loaded_tx, tip, spent_outputs, mixed_flags, swap_annotations))
    })
    .await
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "transaction load failed").into_response();
    };

    let Some((
        (
            confirmed,
            block_height,
            block_hash,
            block_time_utc,
            tree_label,
            kind,
            disapproved,
            total_in,
            total_out,
            fee,
            sbits,
            tx,
        ),
        tip,
        spent_outputs,
        mixed_flags,
        swap_annotations,
    )) = loaded
    else {
        return not_found(
            &state,
            "Transaction Not Found",
            format!("No confirmed or mempool transaction found for {txid}."),
        );
    };

    let mix_info = (tree_label == "Regular" && kind == TxKind::Regular)
        .then(|| classify_mix_tx(&tx, sbits))
        .flatten();

    let (swap_badge_label, swap_badge_class) = match swap_annotations.as_slice() {
        [] => (None, "badge badge-blue"),
        [single] => {
            let lbl = match single.role {
                TxSwapRole::Contract => "Atomic Swap Contract",
                TxSwapRole::Redeem => "Atomic Swap Redemption",
                TxSwapRole::Refund => "Atomic Swap Refund",
            };
            (Some(lbl.to_string()), swap_role_badge_class(single.role))
        }
        many => (
            Some(format!("Atomic Swaps ({})", many.len())),
            swap_role_badge_class(many[0].role),
        ),
    };

    let swaps: Vec<TxSwapRow> = swap_annotations
        .iter()
        .map(|ann| {
            let contract_txid = Hash(ann.contract_txid).to_string();
            let spend_txid = Hash(ann.spend_txid).to_string();
            TxSwapRow {
                role_label: ann.role.label(),
                role_badge_class: swap_role_badge_class(ann.role),
                status_label: ann.status.label(),
                status_badge_class: swap_status_badge_class(ann.status),
                direction_label: ann.direction.map(SwapDirection::label),
                direction_badge_class: ann.direction.map_or("badge", swap_direction_badge_class),
                contract_txid_short: short_hash(&contract_txid),
                contract_txid,
                contract_vout: ann.contract_vout,
                spend_txid_short: short_hash(&spend_txid),
                spend_txid,
                spend_vin: ann.spend_vin,
                funding_height: ann.funding_height,
                spend_height: ann.spend_height,
                amount_dcr: fmt_dcr(ann.amount_atoms),
                lock_time_display: fmt_swap_lock_time(ann.lock_time),
                secret_hash: hex::encode(ann.secret_hash),
                secret_hex: ann.secret.as_deref().map(hex::encode),
                recipient_address: ann.recipient_address.clone(),
                refund_address: ann.refund_address.clone(),
                is_contract: ann.role == TxSwapRole::Contract,
            }
        })
        .collect();

    let confirmations = if confirmed {
        block_height.map_or(0, |h| tip.saturating_sub(h).saturating_add(1))
    } else {
        0
    };

    let inputs: Vec<TxInputRow> = tx
        .tx_in
        .iter()
        .enumerate()
        .map(|(idx, inp)| {
            let op = &inp.previous_out_point;
            let is_null = op.hash == Hash::ZERO && op.index == u32::MAX;
            let special_label = if is_null {
                match kind {
                    TxKind::Coinbase => Some("Coinbase (Newly Generated)"),
                    TxKind::Vote if idx == 0 => Some("Stakebase (Vote Subsidy)"),
                    TxKind::TreasuryBase => Some("TreasuryBase (Block Subsidy)"),
                    TxKind::TreasurySpend => Some("Decentralized Treasury"),
                    _ => Some("Null Input"),
                }
            } else {
                None
            };
            let prev_txid = op.hash.to_string();
            let swap_badge = swap_annotations
                .iter()
                .find(|ann| ann.vin == Some(idx as u32))
                .map(|ann| (ann.role.label(), swap_role_badge_class(ann.role)));
            TxInputRow {
                index: idx,
                special_label,
                prev_txid_short: short_hash(&prev_txid),
                prev_txid,
                prev_vout: op.index,
                prev_tree: if op.tree == 0 { "Regular" } else { "Stake" },
                value_dcr: fmt_dcr(inp.value_in.max(0) as u64),
                swap_badge,
            }
        })
        .collect();

    let outputs: Vec<TxOutputRow> = tx
        .tx_out
        .iter()
        .enumerate()
        .map(|(idx, out)| {
            let (script_kind, addr_key) =
                AddrKey::from_script(out.version, &out.pk_script, state.network);
            let address = addr_key.and_then(|k| k.to_address_string(state.network));
            let spent = spent_outputs
                .get(idx)
                .and_then(|entry| entry.map(|(stx, _)| stx.to_string()));
            let spent_by_short = spent.as_deref().map(short_hash);
            let val_atoms = out.value.max(0) as u64;
            let is_mixed = mixed_flags.get(idx).copied().unwrap_or(false)
                || mix_info.is_some_and(|m| val_atoms == m.denom_atoms);
            let swap_badge = swap_annotations
                .iter()
                .find(|ann| ann.vout == Some(idx as u32))
                .map(|_| ("Swap Contract", "badge badge-blue"));
            TxOutputRow {
                index: idx,
                value_dcr: fmt_dcr(val_atoms),
                script_kind: script_kind_label(script_kind),
                is_mixed,
                swap_badge,
                address,
                spent_by: spent,
                spent_by_short,
            }
        })
        .collect();

    let (vote_version, vote_bits_hex) = if kind == TxKind::Vote {
        (
            Some(dcroxide_stake::ssgen_version(&tx)),
            Some(format!("0x{:04x}", dcroxide_stake::ssgen_vote_bits(&tx))),
        )
    } else {
        (None, None)
    };

    let txid_disp = txid.to_string();
    let dcr_usd_val = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::dcr_usd_price);
    let total_out_usd = dcr_usd_val.map(|u| fmt_atoms_usd(total_out, u));
    let fee_usd = dcr_usd_val.and_then(|u| (fee > 0).then(|| fmt_atoms_usd(fee, u)));
    render_html(&TxDetailTemplate {
        chrome: state.chrome(format!("Tx {}", short_hash(&txid_disp)), "blocks"),
        txid: txid_disp,
        confirmed,
        confirmations,
        block_height,
        block_hash,
        block_time_utc,
        tree_label,
        kind_label: kind.label(),
        badge_class: tx_kind_badge_class(kind),
        mix_kind_label: mix_info.map(|m| m.kind.label()),
        mix_badge_class: mix_info.map_or("badge badge-teal", |m| mix_kind_badge_class(m.kind)),
        mix_denom_dcr: mix_info.map(|m| fmt_dcr(m.denom_atoms)),
        mix_count: mix_info.map(|m| m.mix_count),
        mix_volume_dcr: mix_info.map(|m| fmt_dcr(m.mixed_volume_atoms())),
        swap_badge_label,
        swap_badge_class,
        swaps,
        disapproved,
        version: tx.version,
        lock_time: tx.lock_time,
        expiry: tx.expiry,
        size_fmt: fmt_int(tx.serialize_size() as u64),
        total_in_dcr: fmt_dcr(total_in),
        total_out_dcr: fmt_dcr(total_out),
        total_out_usd,
        fee_dcr: fmt_dcr(fee),
        fee_usd,
        vote_version,
        vote_bits_hex,
        inputs,
        outputs,
    })
}

// ── Address Detail (/address/{addr}) & CSV export ────────────────────────────

#[derive(Deserialize)]
pub struct AddrQuery {
    before: Option<String>,
}

struct AddrTxRow {
    height: u32,
    tree_label: &'static str,
    txid: String,
    txid_short: String,
    delta_dcr: String,
    is_positive: bool,
}

struct AddrUtxoRow {
    txid: String,
    txid_short: String,
    vout: u32,
    value_dcr: String,
}

#[derive(Template)]
#[template(path = "address.html")]
struct AddressTemplate {
    chrome: Chrome,
    address: String,
    kind_label: &'static str,
    balance_dcr: String,
    balance_usd: Option<String>,
    received_dcr: String,
    spent_dcr: String,
    tx_count: String,
    utxo_count: String,
    utxos: Vec<AddrUtxoRow>,
    txs: Vec<AddrTxRow>,
    next_cursor: Option<String>,
}

pub async fn address_page(
    State(state): State<AppState>,
    Path(addr_str): Path<String>,
    Query(q): Query<AddrQuery>,
) -> Response {
    let Ok(addr) = decode_address_v0(&addr_str, state.network.params()) else {
        return not_found(
            &state,
            "Invalid Decred Address",
            format!(
                "{addr_str:?} is not a valid Decred address for {}.",
                state.network
            ),
        );
    };

    let addr_key = AddrKey::from_address(&addr);
    let before = q.before.as_deref().and_then(parse_addr_cursor);
    let store_bg = Arc::clone(&state.store);
    let Ok((totals, utxos, txs, next_cursor)) = tokio::task::spawn_blocking(move || {
        let totals = store_bg
            .get_addr_summary(&addr_key)
            .ok()
            .flatten()
            .unwrap_or_default();

        let utxos: Vec<AddrUtxoRow> = store_bg
            .list_addr_utxos(&addr_key, 25)
            .unwrap_or_default()
            .into_iter()
            .map(|(txid, vout, val)| {
                let s = txid.to_string();
                AddrUtxoRow {
                    txid_short: short_hash(&s),
                    txid: s,
                    vout,
                    value_dcr: fmt_dcr(val),
                }
            })
            .collect();

        let raw_rows = store_bg
            .list_addr_txs(&addr_key, before, 50)
            .unwrap_or_default();

        let next_cursor = if raw_rows.len() == 50 {
            raw_rows
                .last()
                .map(|(h, tree, idx, _)| format!("{h}:{tree}:{idx}"))
        } else {
            None
        };

        let positions: Vec<(u32, u8, u32)> = raw_rows
            .iter()
            .map(|&(height, tree, tx_idx, _)| (height, tree, tx_idx))
            .collect();
        let resolved_ids = store_bg
            .resolve_positioned_txids(&positions)
            .unwrap_or_else(|_| vec![None; positions.len()]);

        let txs: Vec<AddrTxRow> = raw_rows
            .into_iter()
            .zip(resolved_ids)
            .map(|((height, tree, tx_idx, delta), txid_opt)| {
                let txid = txid_opt.map_or_else(
                    || format!("block-{height}-{tree}-{tx_idx}"),
                    |t| t.to_string(),
                );
                AddrTxRow {
                    height,
                    tree_label: if tree == 0 { "Regular" } else { "Stake" },
                    txid_short: short_hash(&txid),
                    txid,
                    delta_dcr: fmt_dcr_signed(delta),
                    is_positive: delta >= 0,
                }
            })
            .collect();
        (totals, utxos, txs, next_cursor)
    })
    .await
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "address load failed").into_response();
    };

    let addr_encoded = addr.encode();
    let balance_usd = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::dcr_usd_price)
        .map(|u| fmt_atoms_usd(totals.balance_atoms, u));
    render_html(&AddressTemplate {
        chrome: state.chrome(format!("Address {}", short_hash(&addr_encoded)), "blocks"),
        address: addr_encoded,
        kind_label: addr_key.kind_label(),
        balance_dcr: fmt_dcr(totals.balance_atoms),
        balance_usd,
        received_dcr: fmt_dcr(totals.received_atoms),
        spent_dcr: fmt_dcr(totals.spent_atoms),
        tx_count: fmt_int(totals.tx_count),
        utxo_count: fmt_int(totals.utxo_count),
        utxos,
        txs,
        next_cursor,
    })
}

/// Bounds concurrent blocking CSV export tasks across all HTTP clients.
#[derive(Clone)]
pub struct DownloadLimiter {
    permits: Arc<Semaphore>,
}

impl DownloadLimiter {
    /// Creates a new [`DownloadLimiter`] allowing up to `max_concurrent` active exports.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub(crate) fn try_acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.permits).try_acquire_owned().ok()
    }
}

pub async fn address_csv(
    State(state): State<AppState>,
    Extension(dl_limiter): Extension<DownloadLimiter>,
    Path(addr_csv): Path<String>,
) -> Response {
    let addr_str = addr_csv.strip_suffix(".csv").unwrap_or(&addr_csv);
    let Ok(addr) = decode_address_v0(addr_str, state.network.params()) else {
        return (StatusCode::BAD_REQUEST, "invalid Decred address").into_response();
    };
    let Ok(permit) = Arc::clone(&dl_limiter.permits).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent CSV exports",
        )
            .into_response();
    };

    let addr_key = AddrKey::from_address(&addr);
    let store = Arc::clone(&state.store);
    let Ok(csv) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let rows = store
            .list_addr_txs(&addr_key, None, 10_000)
            .unwrap_or_default();
        let positions: Vec<(u32, u8, u32)> = rows
            .iter()
            .map(|&(h, tree, idx, _)| (h, tree, idx))
            .collect();
        let resolved_ids = store
            .resolve_positioned_txids(&positions)
            .unwrap_or_else(|_| vec![None; positions.len()]);

        let mut csv = String::from("height,tree,tx_index,txid,delta_atoms,delta_dcr\n");
        for ((h, tree, idx, delta), txid_opt) in rows.into_iter().zip(resolved_ids) {
            let txid = txid_opt.map_or_else(String::new, |t| t.to_string());
            let tree_name = if tree == 0 { "regular" } else { "stake" };
            let sign = if delta >= 0 { '+' } else { '-' };
            let abs = delta.unsigned_abs();
            let whole = abs / 100_000_000;
            let frac = abs % 100_000_000;
            let _ = writeln!(
                csv,
                "{h},{tree_name},{idx},{txid},{delta},{sign}{whole}.{frac:08}"
            );
        }
        csv
    })
    .await
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "export failed").into_response();
    };

    let mut resp = Response::new(axum::body::Body::from(csv));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    resp
}

fn parse_addr_cursor(s: &str) -> Option<(u32, u8, u32)> {
    let mut parts = s.split(':');
    let h = parts.next()?.parse().ok()?;
    let tree = parts.next()?.parse().ok()?;
    let idx = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((h, tree, idx))
}

// ── Staking (/staking) ───────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "staking.html")]
struct StakingTemplate {
    chrome: Chrome,
    staked_dcr: String,
    staked_usd: Option<String>,
    staked_percent: String,
    staked_bar_pct: String,
    live_ticket_count: String,
    ticket_price_dcr: String,
    ticket_price_usd: Option<String>,
    ticket_price_btc: Option<String>,
    pool_size: String,
    target_pool_size: String,
    stake_version: u32,
    total_tickets: String,
    total_votes: String,
    total_revocations: String,
    window_size: i64,
    ticket_maturity: u16,
    ticket_expiry: u32,
    recent_blocks: Vec<BlockRow>,
}

pub async fn staking_page(State(state): State<AppState>) -> Response {
    let summary = state.store.chain_summary().unwrap_or_default();
    let params = state.network.params();
    let target_pool = u64::from(params.ticket_pool_size) * u64::from(params.tickets_per_block);

    let mut recent_blocks = Vec::new();
    if let Some(tip) = summary.indexed_height {
        let low = tip.saturating_sub(24);
        for m in state
            .store
            .list_block_metas_desc(low, tip)
            .unwrap_or_default()
        {
            recent_blocks.push(BlockRow::from_meta(&m));
        }
    }

    let price_snap = state.live_price();
    let dcr_usd = price_snap.as_deref().and_then(PriceSnapshot::dcr_usd_price);
    let staked_usd = dcr_usd
        .and_then(|u| (summary.staked_atoms > 0).then(|| fmt_atoms_usd(summary.staked_atoms, u)));
    let staked_pct = summary.staked_percent();
    let ticket_price_usd = dcr_usd
        .and_then(|u| (summary.current_sbits > 0).then(|| fmt_atoms_usd(summary.current_sbits, u)));
    let ticket_price_btc = price_snap
        .as_deref()
        .and_then(PriceSnapshot::dcr_btc_price)
        .and_then(|b| (summary.current_sbits > 0).then(|| fmt_atoms_btc(summary.current_sbits, b)));

    render_html(&StakingTemplate {
        chrome: state.chrome("Staking & Tickets", "staking"),
        staked_dcr: fmt_dcr_short(summary.staked_atoms),
        staked_usd,
        staked_percent: fmt_float(staked_pct, 1),
        staked_bar_pct: format!("{:.1}", staked_pct.clamp(0.0, 100.0)),
        live_ticket_count: fmt_int(summary.live_ticket_count),
        ticket_price_dcr: fmt_dcr(summary.current_sbits),
        ticket_price_usd,
        ticket_price_btc,
        pool_size: fmt_int(u64::from(summary.current_pool_size)),
        target_pool_size: fmt_int(target_pool),
        stake_version: summary.current_stake_version,
        total_tickets: fmt_int(summary.total_tickets),
        total_votes: fmt_int(summary.total_votes),
        total_revocations: fmt_int(summary.total_revocations),
        window_size: params.stake_diff_window_size,
        ticket_maturity: params.ticket_maturity,
        ticket_expiry: params.ticket_expiry,
        recent_blocks,
    })
}

// ── Privacy & StakeShuffle Mixing (/privacy) ─────────────────────────────────

struct MixDenomRow {
    denom_dcr: String,
    exponent: u8,
    tx_count: u64,
    output_count: u64,
    volume_dcr: String,
    share_pct: String,
    bar_pct: String,
}

struct MixEventRow {
    height: u32,
    txid: String,
    txid_short: String,
    kind_label: &'static str,
    badge_class: &'static str,
    denom_dcr: String,
    mix_count: u32,
    volume_dcr: String,
    vin_count: u32,
    vout_count: u32,
    fee_dcr: String,
    time_utc: String,
}

#[derive(Template)]
#[template(path = "privacy.html")]
struct PrivacyTemplate {
    chrome: Chrome,
    anonymity_set_dcr: String,
    total_issued_dcr: String,
    mixed_percent: String,
    mixed_bar_pct: String,
    mixed_ticket_dcr: String,
    mixed_ticket_count: u64,
    pool_size: u32,
    mixed_ticket_pool_pct: String,
    mixed_utxo_count: u64,
    total_mix_txs: u64,
    total_mix_volume_dcr: String,
    total_mix_outputs: u64,
    total_mixed_split_txs: u64,
    total_split_volume_dcr: String,
    total_split_outputs: u64,
    latest_day_volume_dcr: String,
    latest_day_mix_txs: u64,
    latest_day_split_txs: u64,
    latest_day_outputs: u64,
    mix_day_count: usize,
    first_mix_height: Option<u32>,
    last_mix_height: Option<u32>,
    charts: Vec<ChartCard>,
    denominations: Vec<MixDenomRow>,
    recent_events: Vec<MixEventRow>,
}

enum PrivacyChartFmt {
    Dcr,
    Pct,
    Int,
}

#[allow(clippy::cast_precision_loss)]
pub async fn privacy_page(State(state): State<AppState>) -> Response {
    let store = Arc::clone(&state.store);
    let (summary, mix, daily, recent_raw) = tokio::task::spawn_blocking(move || {
        let summary = store.chain_summary().unwrap_or_default();
        let mix = store.mixing_summary().unwrap_or_default();
        let daily = store.list_daily_mix_stats_arc().unwrap_or_default();
        let recent_raw = store.list_mix_events(50).unwrap_or_default();
        (summary, mix, daily, recent_raw)
    })
    .await
    .unwrap_or_default();

    let mix_pct = mix.mixed_percent(summary.total_issued_atoms);
    let ticket_pool_pct =
        mixed_ticket_pool_percent(mix.mixed_ticket_count, summary.current_pool_size);
    let latest_day = daily.last().map_or_default(|(_, d)| *d);

    let mut charts = Vec::new();
    if !daily.is_empty() {
        let anon_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.end_anonymity_set_atoms as f64) / 1e8)
            .collect();
        let pct_vals: Vec<f64> = daily.iter().map(|(_, d)| d.end_mixed_percent()).collect();
        let vol_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.total_volume_atoms() as f64) / 1e8)
            .collect();
        let tx_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| d.total_tx_count() as f64)
            .collect();

        let specs: [(&'static str, &'static str, Vec<f64>, PrivacyChartFmt); 4] = [
            (
                "Anonymity Set (Mixed Supply, DCR)",
                "#2ed6a1",
                anon_vals,
                PrivacyChartFmt::Dcr,
            ),
            (
                "Mixed Supply Share (%)",
                "#36c5e0",
                pct_vals,
                PrivacyChartFmt::Pct,
            ),
            (
                "Daily Mixed Volume (DCR)",
                "#5ba8ff",
                vol_vals,
                PrivacyChartFmt::Dcr,
            ),
            (
                "Daily Mixing Transactions",
                "#9b8cff",
                tx_vals,
                PrivacyChartFmt::Int,
            ),
        ];

        for (title, color, vals, kind) in specs {
            let (line_pts, area_pts, min_v, max_v) = build_svg_series(&vals, 600.0, 220.0);
            let latest = vals.last().copied().unwrap_or(0.0);
            let fmt = |v: f64| match kind {
                PrivacyChartFmt::Dcr => fmt_float(v, 2),
                PrivacyChartFmt::Pct => format!("{}%", fmt_float(v, 1)),
                PrivacyChartFmt::Int => fmt_int(v.max(0.0) as u64),
            };
            charts.push(ChartCard {
                title,
                color,
                line_pts,
                area_pts,
                min_fmt: fmt(min_v),
                max_fmt: fmt(max_v),
                latest_fmt: fmt(latest),
            });
        }
    }

    let denom_volumes: [u64; 10] =
        std::array::from_fn(|i| CSPP_DENOMINATIONS[i].saturating_mul(mix.denom_output_counts[i]));
    let max_denom_vol = denom_volumes.iter().copied().max().unwrap_or(0);
    let total_cspp_vol = mix.total_mix_volume_atoms;

    let denominations: Vec<MixDenomRow> = (0..CSPP_DENOMINATIONS.len())
        .map(|i| {
            let vol = denom_volumes[i];
            let share = if total_cspp_vol > 0 {
                (vol as f64 / total_cspp_vol as f64) * 100.0
            } else {
                0.0
            };
            let rel = if max_denom_vol > 0 {
                (vol as f64 / max_denom_vol as f64) * 100.0
            } else {
                0.0
            };
            MixDenomRow {
                denom_dcr: fmt_dcr(CSPP_DENOMINATIONS[i]),
                exponent: CSPP_DENOM_EXPONENTS[i],
                tx_count: mix.denom_tx_counts[i],
                output_count: mix.denom_output_counts[i],
                volume_dcr: fmt_dcr_short(vol),
                share_pct: fmt_float(share, 1),
                bar_pct: format!("{:.1}", rel.clamp(0.0, 100.0)),
            }
        })
        .collect();

    let recent_events: Vec<MixEventRow> = recent_raw
        .into_iter()
        .map(|ev| {
            let txid = Hash(ev.txid).to_string();
            MixEventRow {
                height: ev.height,
                txid_short: short_hash(&txid),
                txid,
                kind_label: ev.kind.label(),
                badge_class: mix_kind_badge_class(ev.kind),
                denom_dcr: fmt_dcr(ev.denom_atoms),
                mix_count: ev.mix_count,
                volume_dcr: fmt_dcr_short(ev.mixed_volume_atoms()),
                vin_count: ev.vin_count,
                vout_count: ev.vout_count,
                fee_dcr: fmt_dcr(ev.fee_atoms),
                time_utc: fmt_utc(u64::from(ev.time)),
            }
        })
        .collect();

    render_html(&PrivacyTemplate {
        chrome: state.chrome("Privacy & StakeShuffle", "privacy"),
        anonymity_set_dcr: fmt_dcr_short(mix.anonymity_set_atoms),
        total_issued_dcr: fmt_dcr_short(summary.total_issued_atoms),
        mixed_percent: fmt_float(mix_pct, 1),
        mixed_bar_pct: format!("{:.1}", mix_pct.clamp(0.0, 100.0)),
        mixed_ticket_dcr: fmt_dcr_short(mix.mixed_ticket_atoms),
        mixed_ticket_count: mix.mixed_ticket_count,
        pool_size: summary.current_pool_size,
        mixed_ticket_pool_pct: fmt_float(ticket_pool_pct, 1),
        mixed_utxo_count: mix.mixed_utxo_count,
        total_mix_txs: mix.total_mix_txs,
        total_mix_volume_dcr: fmt_dcr_short(mix.total_mix_volume_atoms),
        total_mix_outputs: mix.total_mix_outputs,
        total_mixed_split_txs: mix.total_mixed_split_txs,
        total_split_volume_dcr: fmt_dcr_short(mix.total_split_volume_atoms),
        total_split_outputs: mix.total_split_outputs,
        latest_day_volume_dcr: fmt_dcr_short(latest_day.total_volume_atoms()),
        latest_day_mix_txs: latest_day.mix_tx_count,
        latest_day_split_txs: latest_day.mixed_split_tx_count,
        latest_day_outputs: latest_day.total_outputs(),
        mix_day_count: daily.len(),
        first_mix_height: mix.first_mix_height,
        last_mix_height: mix.last_mix_height,
        charts,
        denominations,
        recent_events,
    })
}

// ── Atomic Swaps (/swaps) ────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SwapsQuery {
    from: Option<u32>,
}

struct SwapEventRow {
    height: u32,
    txid: String,
    txid_short: String,
    spend_vin: u32,
    contract_txid: String,
    contract_txid_short: String,
    contract_vout: u32,
    amount_dcr: String,
    status_label: &'static str,
    status_badge_class: &'static str,
    direction_label: Option<&'static str>,
    direction_badge_class: &'static str,
    lock_time_display: String,
    time_utc: String,
}

#[derive(Template)]
#[template(path = "swaps.html")]
struct SwapsTemplate {
    chrome: Chrome,
    total_redeem_dcr: String,
    total_redeem_usd: Option<String>,
    total_redeem_count: u64,
    total_refund_dcr: String,
    total_refund_count: u64,
    refund_rate_pct: String,
    total_buy_dcr: String,
    total_buy_count: u64,
    total_sell_dcr: String,
    total_sell_count: u64,
    buy_pct: String,
    sell_pct: String,
    buy_bar_pct: String,
    latest_day_redeem_dcr: String,
    latest_day_redeem_count: u64,
    latest_day_refund_count: u64,
    latest_day_buy_dcr: String,
    latest_day_buy_count: u64,
    latest_day_sell_dcr: String,
    latest_day_sell_count: u64,
    swap_day_count: usize,
    first_swap_height: Option<u32>,
    last_swap_height: Option<u32>,
    from_height: Option<u32>,
    next_from_height: Option<u32>,
    charts: Vec<ChartCard>,
    recent_events: Vec<SwapEventRow>,
}

enum SwapChartFmt {
    Dcr,
    Int,
}

#[allow(clippy::cast_precision_loss)]
pub async fn swaps_page(State(state): State<AppState>, Query(q): Query<SwapsQuery>) -> Response {
    const PAGE_SIZE: usize = 50;

    let from_height = q.from;
    let store = Arc::clone(&state.store);
    let (swaps, daily, mut recent_raw) = tokio::task::spawn_blocking(move || {
        let swaps = store.swap_summary().unwrap_or_default();
        let daily = store.list_daily_swap_stats_arc().unwrap_or_default();
        let recent_raw = store
            .list_swap_events(from_height, PAGE_SIZE + 1)
            .unwrap_or_default();
        (swaps, daily, recent_raw)
    })
    .await
    .unwrap_or_default();

    let has_more = recent_raw.len() > PAGE_SIZE;
    recent_raw.truncate(PAGE_SIZE);
    let next_from_height = if has_more {
        recent_raw.last().and_then(|ev| ev.height.checked_sub(1))
    } else {
        None
    };

    let latest_day = daily.last().map_or_default(|(_, d)| *d);
    let total_swaps = swaps.total_swap_count();
    let refund_rate = if total_swaps > 0 {
        (swaps.total_refund_count as f64 / total_swaps as f64) * 100.0
    } else {
        0.0
    };
    let classified_atoms = swaps.total_buy_atoms.saturating_add(swaps.total_sell_atoms);
    let buy_pct_val = swaps.buy_volume_percent();
    let sell_pct_val = if classified_atoms > 0 {
        (100.0 - buy_pct_val).clamp(0.0, 100.0)
    } else {
        0.0
    };

    let mut charts = Vec::new();
    if !daily.is_empty() {
        let vol_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.redeem_atoms as f64) / 1e8)
            .collect();
        let cnt_vals: Vec<f64> = daily.iter().map(|(_, d)| d.redeem_count as f64).collect();
        let buy_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.buy_atoms as f64) / 1e8)
            .collect();
        let sell_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.sell_atoms as f64) / 1e8)
            .collect();

        let specs: [(&'static str, &'static str, Vec<f64>, SwapChartFmt); 4] = [
            (
                "Daily Redeemed Volume (DCR)",
                "#2ed6a1",
                vol_vals,
                SwapChartFmt::Dcr,
            ),
            (
                "Daily Redeemed Swaps",
                "#5ba8ff",
                cnt_vals,
                SwapChartFmt::Int,
            ),
            (
                "Daily Inferred Buy Volume (DCR)",
                "#36c5e0",
                buy_vals,
                SwapChartFmt::Dcr,
            ),
            (
                "Daily Inferred Sell Volume (DCR)",
                "#f06578",
                sell_vals,
                SwapChartFmt::Dcr,
            ),
        ];

        for (title, color, vals, kind) in specs {
            let (line_pts, area_pts, min_v, max_v) = build_svg_series(&vals, 600.0, 220.0);
            let latest = vals.last().copied().unwrap_or(0.0);
            let fmt = |v: f64| match kind {
                SwapChartFmt::Dcr => fmt_float(v, 2),
                SwapChartFmt::Int => fmt_int(v.max(0.0) as u64),
            };
            charts.push(ChartCard {
                title,
                color,
                line_pts,
                area_pts,
                min_fmt: fmt(min_v),
                max_fmt: fmt(max_v),
                latest_fmt: fmt(latest),
            });
        }
    }

    let recent_events: Vec<SwapEventRow> = recent_raw
        .into_iter()
        .map(|ev| {
            let txid = Hash(ev.txid).to_string();
            let contract_txid = Hash(ev.contract_txid).to_string();
            SwapEventRow {
                height: ev.height,
                txid_short: short_hash(&txid),
                txid,
                spend_vin: ev.spend_vin,
                contract_txid_short: short_hash(&contract_txid),
                contract_txid,
                contract_vout: ev.contract_vout,
                amount_dcr: fmt_dcr(ev.amount_atoms),
                status_label: ev.status.label(),
                status_badge_class: swap_status_badge_class(ev.status),
                direction_label: ev.direction.map(SwapDirection::label),
                direction_badge_class: ev.direction.map_or("badge", swap_direction_badge_class),
                lock_time_display: fmt_swap_lock_time(ev.lock_time),
                time_utc: fmt_utc(u64::from(ev.time)),
            }
        })
        .collect();

    let dcr_usd_val = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::dcr_usd_price);
    let total_redeem_usd = dcr_usd_val.and_then(|u| {
        (swaps.total_redeem_atoms > 0).then(|| fmt_atoms_usd(swaps.total_redeem_atoms, u))
    });

    render_html(&SwapsTemplate {
        chrome: state.chrome("Atomic Swaps", "swaps"),
        total_redeem_dcr: fmt_dcr_short(swaps.total_redeem_atoms),
        total_redeem_usd,
        total_redeem_count: swaps.total_redeem_count,
        total_refund_dcr: fmt_dcr_short(swaps.total_refund_atoms),
        total_refund_count: swaps.total_refund_count,
        refund_rate_pct: fmt_float(refund_rate, 2),
        total_buy_dcr: fmt_dcr_short(swaps.total_buy_atoms),
        total_buy_count: swaps.total_buy_count,
        total_sell_dcr: fmt_dcr_short(swaps.total_sell_atoms),
        total_sell_count: swaps.total_sell_count,
        buy_pct: fmt_float(buy_pct_val, 1),
        sell_pct: fmt_float(sell_pct_val, 1),
        buy_bar_pct: format!("{:.1}", buy_pct_val.clamp(0.0, 100.0)),
        latest_day_redeem_dcr: fmt_dcr_short(latest_day.redeem_atoms),
        latest_day_redeem_count: latest_day.redeem_count,
        latest_day_refund_count: latest_day.refund_count,
        latest_day_buy_dcr: fmt_dcr_short(latest_day.buy_atoms),
        latest_day_buy_count: latest_day.buy_count,
        latest_day_sell_dcr: fmt_dcr_short(latest_day.sell_atoms),
        latest_day_sell_count: latest_day.sell_count,
        swap_day_count: daily.len(),
        first_swap_height: swaps.first_swap_height,
        last_swap_height: swaps.last_swap_height,
        from_height,
        next_from_height,
        charts,
        recent_events,
    })
}

// ── Treasury (/treasury) ─────────────────────────────────────────────────────

struct TreasuryEventRow {
    height: u32,
    txid: String,
    txid_short: String,
    kind_label: &'static str,
    is_spend: bool,
    amount_dcr: String,
    fee_dcr: String,
}

#[derive(Template)]
#[template(path = "treasury.html")]
struct TreasuryTemplate {
    chrome: Chrome,
    balance_dcr: String,
    balance_usd: Option<String>,
    tbase_inflow_dcr: String,
    tadd_inflow_dcr: String,
    tspend_payout_dcr: String,
    tbase_count: String,
    tadd_count: String,
    tspend_count: String,
    events: Vec<TreasuryEventRow>,
}

pub async fn treasury_page(State(state): State<AppState>) -> Response {
    let summary = state.store.chain_summary().unwrap_or_default();
    let events: Vec<TreasuryEventRow> = state
        .store
        .list_treasury_events(100)
        .unwrap_or_default()
        .into_iter()
        .map(|ev| {
            let txid = Hash(ev.txid).to_string();
            TreasuryEventRow {
                height: ev.height,
                txid_short: short_hash(&txid),
                txid,
                kind_label: ev.kind.label(),
                is_spend: ev.kind == dcrdata_db::TreasuryEventKind::TSpend,
                amount_dcr: fmt_dcr(ev.amount_atoms),
                fee_dcr: fmt_dcr(ev.fee_atoms),
            }
        })
        .collect();

    let balance_usd = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::dcr_usd_price)
        .and_then(|u| {
            (summary.treasury_balance_atoms > 0)
                .then(|| fmt_atoms_usd(summary.treasury_balance_atoms, u))
        });

    render_html(&TreasuryTemplate {
        chrome: state.chrome("Decentralized Treasury", "treasury"),
        balance_dcr: fmt_dcr(summary.treasury_balance_atoms),
        balance_usd,
        tbase_inflow_dcr: fmt_dcr(summary.treasury_tbase_atoms),
        tadd_inflow_dcr: fmt_dcr(summary.treasury_tadd_atoms),
        tspend_payout_dcr: fmt_dcr(summary.treasury_tspend_atoms),
        tbase_count: fmt_int(summary.treasury_tbase_count),
        tadd_count: fmt_int(summary.treasury_tadd_count),
        tspend_count: fmt_int(summary.treasury_tspend_count),
        events,
    })
}

// ── Governance (/governance) ─────────────────────────────────────────────────

struct AgendaChoiceRow {
    id: String,
    description: String,
    votes_fmt: String,
    percent_fmt: String,
    bar_width: u8,
}

struct AgendaCard {
    stake_version: u32,
    id: String,
    description: String,
    status: String,
    status_badge: &'static str,
    activation_height_fmt: Option<String>,
    total_votes_fmt: String,
    choices: Vec<AgendaChoiceRow>,
}

#[derive(Template)]
#[template(path = "governance.html")]
struct GovernanceTemplate {
    chrome: Chrome,
    agenda_count: usize,
    total_votes_indexed: String,
    current_stake_version: u32,
    agendas: Vec<AgendaCard>,
}

fn agenda_to_card(a: AgendaSummary) -> AgendaCard {
    let status_badge = match a.status.as_str() {
        "Active" => "badge badge-teal",
        "Voting" => "badge badge-blue",
        "Finished" => "badge badge-violet",
        _ => "badge",
    };
    let choices = a
        .choices
        .into_iter()
        .map(|c| AgendaChoiceRow {
            id: c.id,
            description: c.description,
            votes_fmt: fmt_int(c.votes),
            percent_fmt: fmt_float(c.percent, 1),
            bar_width: c.percent.round().clamp(0.0, 100.0) as u8,
        })
        .collect();
    AgendaCard {
        stake_version: a.stake_version,
        id: a.id,
        description: a.description,
        status: a.status,
        status_badge,
        activation_height_fmt: a.activation_height.map(|h| fmt_int(u64::from(h))),
        total_votes_fmt: fmt_int(a.total_votes),
        choices,
    }
}

pub async fn governance_page(State(state): State<AppState>) -> Response {
    let summary = state.store.chain_summary().unwrap_or_default();
    let agendas: Vec<AgendaCard> = state
        .store
        .agenda_summaries()
        .unwrap_or_default()
        .into_iter()
        .map(agenda_to_card)
        .collect();

    render_html(&GovernanceTemplate {
        chrome: state.chrome("On-Chain Governance", "governance"),
        agenda_count: agendas.len(),
        total_votes_indexed: fmt_int(summary.total_votes),
        current_stake_version: summary.current_stake_version,
        agendas,
    })
}

// ── Network Map (/map, /map/nodes, /map/node/{key}) ──────────────────────────

#[derive(Template)]
#[template(path = "map.html")]
struct MapTemplate {
    chrome: Chrome,
    summary: NetworkSummary,
    updated_utc: String,
    nodes_json: Arc<str>,
}

pub async fn map_page(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    let snap = state.crawler_snap.load_full();
    if let Some((nodes_json, _, _)) = caches.try_map_payloads_cached(&snap) {
        return render_html(&MapTemplate {
            chrome: state.chrome("Network Map", "map"),
            updated_utc: fmt_utc(snap.summary.updated_at),
            summary: snap.summary.clone(),
            nodes_json,
        });
    }
    match tokio::task::spawn_blocking(move || {
        let nodes_json = caches.map_nodes_html_json(&snap);
        render_html(&MapTemplate {
            chrome: state.chrome("Network Map", "map"),
            updated_utc: fmt_utc(snap.summary.updated_at),
            summary: snap.summary.clone(),
            nodes_json,
        })
    })
    .await
    {
        Ok(resp) => resp,
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "map render failed").into_response(),
    }
}

#[derive(Deserialize)]
pub struct NodesQuery {
    page: Option<usize>,
    q: Option<String>,
    net: Option<String>,
}

#[derive(Template)]
#[template(path = "map_nodes.html")]
struct MapNodesTemplate {
    chrome: Chrome,
    total_matched: usize,
    nodes: Vec<NetworkNode>,
    page: usize,
    total_pages: usize,
    filter_q: String,
    filter_net: String,
}

pub async fn map_nodes_page(
    State(state): State<AppState>,
    Query(q): Query<NodesQuery>,
) -> Response {
    const PER_PAGE: usize = 50;
    let snap = state.crawler_snap.load();
    let filter_q = q.q.unwrap_or_default().trim().to_string();
    let filter_net = q.net.unwrap_or_default().trim().to_string();
    let ql = filter_q.to_ascii_lowercase();

    let filtered: Vec<&NetworkNode> = snap
        .nodes
        .iter()
        .filter(|n| {
            let net_ok = match filter_net.as_str() {
                "" => true,
                "full" => n.is_full_node,
                other => n.net_type == other,
            };
            if !net_ok {
                return false;
            }
            if ql.is_empty() {
                return true;
            }
            contains_ascii_icase(&n.key, &ql)
                || contains_ascii_icase(&n.country_name, &ql)
                || contains_ascii_icase(&n.city, &ql)
                || contains_ascii_icase(&n.user_agent, &ql)
                || contains_ascii_icase(&n.asn, &ql)
        })
        .collect();

    let total_matched = filtered.len();
    let total_pages = total_matched.div_ceil(PER_PAGE).max(1);
    let page = q.page.unwrap_or(1).clamp(1, total_pages);
    let start = (page - 1) * PER_PAGE;
    let nodes = filtered
        .into_iter()
        .skip(start)
        .take(PER_PAGE)
        .cloned()
        .collect();

    render_html(&MapNodesTemplate {
        chrome: state.chrome("Network Nodes", "nodes"),
        total_matched,
        nodes,
        page,
        total_pages,
        filter_q,
        filter_net,
    })
}

#[derive(Template)]
#[template(path = "map_node.html")]
struct MapNodeDetailTemplate {
    chrome: Chrome,
    node: NetworkNode,
    node_json: String,
    services_hex: String,
    first_seen_utc: String,
    last_success_utc: String,
}

pub async fn map_node_detail(State(state): State<AppState>, Path(key): Path<String>) -> Response {
    let snap = state.crawler_snap.load();
    let Some(node) = snap
        .nodes
        .iter()
        .find(|n| n.key == key || n.host == key)
        .cloned()
    else {
        return not_found(
            &state,
            "Node Not Found",
            format!("No reachable node matching {key:?} in the current crawl snapshot."),
        );
    };

    let node_json = json_for_html_script(&[&node]);
    render_html(&MapNodeDetailTemplate {
        chrome: state.chrome(format!("Node {}", node.key), "nodes"),
        services_hex: format!("{:x}", node.services),
        first_seen_utc: fmt_utc(node.first_seen),
        last_success_utc: fmt_utc(node.last_success),
        node,
        node_json,
    })
}

// ── Charts (/charts) ─────────────────────────────────────────────────────────

struct ChartCard {
    title: &'static str,
    color: &'static str,
    line_pts: String,
    area_pts: String,
    min_fmt: String,
    max_fmt: String,
    latest_fmt: String,
}

#[derive(Template)]
#[template(path = "charts.html")]
struct ChartsTemplate {
    chrome: Chrome,
    day_count: usize,
    charts: Vec<ChartCard>,
}

#[allow(clippy::cast_precision_loss)]
pub async fn charts_page(State(state): State<AppState>) -> Response {
    let store = Arc::clone(&state.store);
    let (daily, daily_mix, daily_swaps) = tokio::task::spawn_blocking(move || {
        let daily = store.list_daily_stats_arc().unwrap_or_default();
        let daily_mix = store.list_daily_mix_stats_arc().unwrap_or_default();
        let daily_swaps = store.list_daily_swap_stats_arc().unwrap_or_default();
        (daily, daily_mix, daily_swaps)
    })
    .await
    .unwrap_or_default();
    let day_count = daily.len();
    let mut charts = Vec::new();

    if !daily.is_empty() {
        let tx_vals: Vec<f64> = daily.iter().map(|(_, d)| d.tx_count as f64).collect();
        let blk_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| f64::from(d.block_count))
            .collect();
        let ticket_vals: Vec<f64> = daily.iter().map(|(_, d)| d.ticket_count as f64).collect();
        let issued_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.issued_atoms as f64) / 1e8)
            .collect();
        let staked_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.end_staked_atoms as f64) / 1e8)
            .collect();
        let treasury_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.end_treasury_balance_atoms as f64) / 1e8)
            .collect();

        let specs: [(&'static str, &'static str, Vec<f64>, bool); 6] = [
            ("Daily Transactions", "#2ed6a1", tx_vals, false),
            ("Blocks Mined / Day", "#5ba8ff", blk_vals, false),
            ("Daily Ticket Purchases", "#36c5e0", ticket_vals, false),
            ("Daily Issuance (DCR)", "#9b8cff", issued_vals, true),
            (
                "Staked Supply (Locked in Tickets, DCR)",
                "#2ed6a1",
                staked_vals,
                true,
            ),
            (
                "Decentralized Treasury Balance (DCR)",
                "#5ba8ff",
                treasury_vals,
                true,
            ),
        ];

        for (title, color, vals, is_dcr) in specs {
            let (line_pts, area_pts, min_v, max_v) = build_svg_series(&vals, 600.0, 220.0);
            let latest = vals.last().copied().unwrap_or(0.0);
            let fmt = |v: f64| {
                if is_dcr {
                    fmt_float(v, 2)
                } else {
                    fmt_int(v.max(0.0) as u64)
                }
            };
            charts.push(ChartCard {
                title,
                color,
                line_pts,
                area_pts,
                min_fmt: fmt(min_v),
                max_fmt: fmt(max_v),
                latest_fmt: fmt(latest),
            });
        }
    }

    if !daily_mix.is_empty() {
        let anon_vals: Vec<f64> = daily_mix
            .iter()
            .map(|(_, d)| (d.end_anonymity_set_atoms as f64) / 1e8)
            .collect();
        let mix_vol_vals: Vec<f64> = daily_mix
            .iter()
            .map(|(_, d)| (d.total_volume_atoms() as f64) / 1e8)
            .collect();

        for (title, color, vals) in [
            ("Anonymity Set (Mixed Supply, DCR)", "#2ed6a1", anon_vals),
            ("Daily Mixed Volume (DCR)", "#f2b450", mix_vol_vals),
        ] {
            let (line_pts, area_pts, min_v, max_v) = build_svg_series(&vals, 600.0, 220.0);
            let latest = vals.last().copied().unwrap_or(0.0);
            charts.push(ChartCard {
                title,
                color,
                line_pts,
                area_pts,
                min_fmt: fmt_float(min_v, 2),
                max_fmt: fmt_float(max_v, 2),
                latest_fmt: fmt_float(latest, 2),
            });
        }
    }

    if !daily_swaps.is_empty() {
        let swap_vol_vals: Vec<f64> = daily_swaps
            .iter()
            .map(|(_, d)| (d.redeem_atoms as f64) / 1e8)
            .collect();
        let (line_pts, area_pts, min_v, max_v) = build_svg_series(&swap_vol_vals, 600.0, 220.0);
        let latest = swap_vol_vals.last().copied().unwrap_or(0.0);
        charts.push(ChartCard {
            title: "Daily Atomic Swap Volume (DCR)",
            color: "#36c5e0",
            line_pts,
            area_pts,
            min_fmt: fmt_float(min_v, 2),
            max_fmt: fmt_float(max_v, 2),
            latest_fmt: fmt_float(latest, 2),
        });
    }

    render_html(&ChartsTemplate {
        chrome: state.chrome("Charts", "charts"),
        day_count,
        charts,
    })
}

// ── Rich List (/richlist) ────────────────────────────────────────────────────

struct RichAddressRow {
    rank: usize,
    address: String,
    kind_label: &'static str,
    balance_dcr: String,
    balance_usd: Option<String>,
    supply_pct: String,
    utxo_count: u64,
    tx_count: u64,
}

struct WealthBracketRow {
    label: String,
    address_count: u64,
    addr_pct: String,
    balance_dcr: String,
    supply_pct: String,
    bar_pct: String,
}

#[derive(Template)]
#[template(path = "richlist.html")]
struct RichlistTemplate {
    chrome: Chrome,
    funded_address_count: u64,
    live_utxo_count: u64,
    total_issued_dcr: String,
    top_combined_dcr: String,
    top_combined_pct: String,
    has_usd: bool,
    brackets: Vec<WealthBracketRow>,
    rows: Vec<RichAddressRow>,
}

#[allow(clippy::cast_precision_loss)]
pub async fn richlist_page(State(state): State<AppState>) -> Response {
    let store = Arc::clone(&state.store);
    let network = state.network;
    let (summary, rich_raw, dist_raw) = tokio::task::spawn_blocking(move || {
        let summary = store.chain_summary().unwrap_or_default();
        let rich = store.list_rich_addresses(100).unwrap_or_default();
        let dist = store.wealth_distribution_arc().unwrap_or_default();
        (summary, rich, dist)
    })
    .await
    .unwrap_or_default();

    let issued = summary.total_issued_atoms;
    let funded = summary.funded_address_count;
    let dcr_usd = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::dcr_usd_price);

    let top_combined_atoms: u64 = rich_raw
        .iter()
        .fold(0u64, |acc, (_, t)| acc.saturating_add(t.balance_atoms));
    let top_combined_pct = if issued > 0 {
        (top_combined_atoms as f64 / issued as f64) * 100.0
    } else {
        0.0
    };

    let rows: Vec<RichAddressRow> = rich_raw
        .into_iter()
        .enumerate()
        .map(|(i, (ak, totals))| {
            let pct = if issued > 0 {
                (totals.balance_atoms as f64 / issued as f64) * 100.0
            } else {
                0.0
            };
            RichAddressRow {
                rank: i + 1,
                address: ak.to_address_string(network).unwrap_or_default(),
                kind_label: ak.kind_label(),
                balance_dcr: fmt_dcr(totals.balance_atoms),
                balance_usd: dcr_usd.map(|u| fmt_atoms_usd(totals.balance_atoms, u)),
                supply_pct: fmt_float(pct, 2),
                utxo_count: totals.utxo_count,
                tx_count: totals.tx_count,
            }
        })
        .collect();

    let max_bracket_atoms = dist_raw.iter().map(|b| b.balance_atoms).max().unwrap_or(0);
    let brackets: Vec<WealthBracketRow> = dist_raw
        .iter()
        .map(|b| {
            let addr_pct = if funded > 0 {
                (b.address_count as f64 / funded as f64) * 100.0
            } else {
                0.0
            };
            let supply_pct = if issued > 0 {
                (b.balance_atoms as f64 / issued as f64) * 100.0
            } else {
                0.0
            };
            let rel_pct = if max_bracket_atoms > 0 {
                (b.balance_atoms as f64 / max_bracket_atoms as f64) * 100.0
            } else {
                0.0
            };
            WealthBracketRow {
                label: b.label.clone(),
                address_count: b.address_count,
                addr_pct: fmt_float(addr_pct, 1),
                balance_dcr: fmt_dcr_short(b.balance_atoms),
                supply_pct: fmt_float(supply_pct, 2),
                bar_pct: format!("{:.1}", rel_pct.clamp(0.0, 100.0)),
            }
        })
        .collect();

    render_html(&RichlistTemplate {
        chrome: state.chrome("Rich List", "richlist"),
        funded_address_count: funded,
        live_utxo_count: summary.live_utxo_count,
        total_issued_dcr: fmt_dcr_short(issued),
        top_combined_dcr: fmt_dcr_short(top_combined_atoms),
        top_combined_pct: fmt_float(top_combined_pct, 1),
        has_usd: dcr_usd.is_some(),
        brackets,
        rows,
    })
}

// ── Tools (/tools) ───────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "tools.html")]
struct ToolsTemplate {
    chrome: Chrome,
}

pub async fn tools_page(State(state): State<AppState>) -> Response {
    render_html(&ToolsTemplate {
        chrome: state.chrome("Tools", "tools"),
    })
}

// ── API Documentation (/api) ─────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "api.html")]
struct ApiDocsTemplate {
    chrome: Chrome,
    example_height: String,
    example_txid: String,
    example_address: String,
}

pub async fn api_docs_page(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    let store = Arc::clone(&state.store);
    let network = state.network;
    let (example_height, example_txid, example_address) =
        tokio::task::spawn_blocking(move || caches.api_docs_examples(&store, network))
            .await
            .unwrap_or_else(|_| ("best".to_string(), String::new(), String::new()));

    render_html(&ApiDocsTemplate {
        chrome: state.chrome("API", "api"),
        example_height,
        example_txid,
        example_address,
    })
}

// ── Universal Search (/search?q=...) ─────────────────────────────────────────

#[derive(Deserialize)]
pub struct SearchQuery {
    q: Option<String>,
}

pub async fn search(State(state): State<AppState>, Query(query): Query<SearchQuery>) -> Response {
    let q = query.q.unwrap_or_default().trim().to_string();
    if q.is_empty() {
        return Redirect::to("/").into_response();
    }

    // 1. Numeric block height first (before hash parsing).
    if let Ok(h) = q.parse::<u32>()
        && state.store.get_block_meta(h).ok().flatten().is_some()
    {
        return Redirect::to(&format!("/block/{h}")).into_response();
    }

    // 2. Exact 64-char hex: block hash or txid (confirmed or mempool).
    if let Some(hash) = parse_exact_hash(&q) {
        if state
            .store
            .get_block_by_hash(&hash)
            .ok()
            .flatten()
            .is_some()
        {
            return Redirect::to(&format!("/block/{hash}")).into_response();
        }
        if state.store.get_tx_loc(&hash).ok().flatten().is_some() || state.mempool.contains(&hash) {
            return Redirect::to(&format!("/tx/{hash}")).into_response();
        }
    }

    // 3. Decred address for the active network.
    if decode_address_v0(&q, state.network.params()).is_ok() {
        return Redirect::to(&format!("/address/{q}")).into_response();
    }

    // 4. Network node IP or endpoint.
    let snap = state.crawler_snap.load();
    if let Some(node) = snap.nodes.iter().find(|n| n.key == q || n.host == q) {
        return Redirect::to(&format!("/map/node/{}", encode_uri_component(&node.key)))
            .into_response();
    }

    not_found(
        &state,
        "No Match Found",
        format!("Could not find a block, transaction, address, or node matching {q:?}."),
    )
}

#[derive(Template)]
#[template(path = "not_found.html")]
struct NotFoundTemplate {
    chrome: Chrome,
    heading: String,
    message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::PublicAssets;

    #[test]
    fn tx_kind_badge_tables_round_trip_all_variants() {
        let all_kinds = [
            TxKind::Regular,
            TxKind::Coinbase,
            TxKind::Ticket,
            TxKind::Vote,
            TxKind::Revocation,
            TxKind::TreasuryBase,
            TxKind::TreasuryAdd,
            TxKind::TreasurySpend,
        ];
        let app_js = PublicAssets::get("js/app.js").expect("embedded public/js/app.js");
        let app_js_text = std::str::from_utf8(app_js.data.as_ref()).expect("utf8 app.js");

        for kind in all_kinds {
            // Exhaustive guard so adding a TxKind variant requires updating `all_kinds`.
            match kind {
                TxKind::Regular
                | TxKind::Coinbase
                | TxKind::Ticket
                | TxKind::Vote
                | TxKind::Revocation
                | TxKind::TreasuryBase
                | TxKind::TreasuryAdd
                | TxKind::TreasurySpend => {}
            }
            let api = kind.api_name();
            assert_eq!(TxKind::from_api_name(api), Some(kind));
            let expected_badge = tx_kind_badge_class(kind);
            assert_eq!(kind_badge_from_api_name(api), expected_badge);
            let js_entry = format!("  {api}: '{expected_badge}',");
            assert!(
                app_js_text.contains(&js_entry),
                "public/js/app.js KIND_BADGE_CLASS missing `{js_entry}`"
            );
        }

        assert_eq!(TxKind::from_api_name("treasury_base"), None);
        assert_eq!(kind_badge_from_api_name("treasury_base"), "badge");
    }
}
