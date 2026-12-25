//! Privacy-preserving Web-SPV binary endpoints, allowlisted Decred P2P SPV + StakeShuffle
//! WebSocket relay (`/ws/p2p`), and stateless CORS forwarders for `dcrtime` and Politeia.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Bytes;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use dcrdata_db::DcrNetwork;
use dcrdata_sync::{connect_best_full_node, discover_candidates};
use dcroxide_wire::{
    CurrencyNet, InvType, Message as WireMessage, MsgPong, read_message, write_message,
};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, warn};

use crate::api::{WsIpPermit, WsLimiter};
use crate::state::{AppState, parse_exact_hash};

/// Default raw headers returned per `/api/v1/spv/headers.bin` request.
const DEFAULT_SPV_HEADERS_COUNT: u32 = 2_000;
/// Maximum raw headers returned per `/api/v1/spv/headers.bin` request (`50,000` = `9.0 MiB` raw).
const MAX_SPV_HEADERS_COUNT: u32 = dcrdata_db::MAX_RAW_HEADERS_BATCH;
/// Maximum binary WebSocket frame size accepted on `/ws/p2p` (4 MiB).
const MAX_P2P_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Binary frames at or above this threshold are decoded on Tokio's blocking pool.
const BLOCKING_P2P_DECODE_THRESHOLD: usize = 64 * 1024;
/// Maximum inventory items allowed in a client-originated `getdata` frame on `/ws/p2p`.
const MAX_CLIENT_GETDATA_ITEMS: usize = 2_048;
/// Sustained client binary frames/sec allowed per `/ws/p2p` session.
const P2P_CLIENT_FRAMES_PER_SEC: f64 = 60.0;
/// Burst client binary frames allowed per `/ws/p2p` session.
const P2P_CLIENT_FRAMES_BURST: f64 = 180.0;
/// Sustained `getdata` inventory items/sec allowed per `/ws/p2p` session.
const P2P_CLIENT_GETDATA_PER_SEC: f64 = 8_192.0;
/// Burst `getdata` inventory items allowed per `/ws/p2p` session.
const P2P_CLIENT_GETDATA_BURST: f64 = 24_576.0;
/// TTL for fallback `discover_candidates` results when the crawler snapshot is empty.
const P2P_SEED_CACHE_TTL: Duration = Duration::from_secs(60);
/// Default idle timeout for `/ws/p2p` sessions (30 minutes, covering multiple StakeShuffle epochs).
pub(crate) const DEFAULT_P2P_WS_IDLE_TIMEOUT: Duration = Duration::from_mins(30);

/// Maximum `dcrtime` JSON request body forwarded (64 KiB).
pub(crate) const MAX_DCRTIME_REQ_BYTES: usize = 64 * 1024;
/// Maximum `dcrtime` JSON response body forwarded (2 MiB).
const MAX_DCRTIME_RESP_BYTES: usize = 2 * 1024 * 1024;
/// Maximum Politeia request body forwarded (256 KiB).
pub(crate) const MAX_POLITEIA_REQ_BYTES: usize = 256 * 1024;
/// Maximum Politeia response body forwarded (8 MiB).
const MAX_POLITEIA_RESP_BYTES: usize = 8 * 1024 * 1024;

type SeedCache = Arc<AsyncMutex<Option<(Instant, Vec<SocketAddr>)>>>;

/// Shared concurrency caps, peer rotation cursor, and fallback seed cache for SPV/proxy routes.
#[derive(Clone)]
pub struct SpvRelayState {
    peer_cursor: Arc<AtomicUsize>,
    cached_seeds: SeedCache,
    proxy_permits: Arc<Semaphore>,
    spv_headers_permits: Arc<Semaphore>,
}

impl SpvRelayState {
    pub(crate) fn new(max_concurrent_proxies: usize, max_concurrent_spv_headers: usize) -> Self {
        Self {
            peer_cursor: Arc::new(AtomicUsize::new(0)),
            cached_seeds: Arc::new(AsyncMutex::new(None)),
            proxy_permits: Arc::new(Semaphore::new(max_concurrent_proxies.max(1))),
            spv_headers_permits: Arc::new(Semaphore::new(max_concurrent_spv_headers.max(1))),
        }
    }
}

struct P2pClientBudget {
    frame_tokens: f64,
    getdata_tokens: f64,
    last_refill: Instant,
}

impl P2pClientBudget {
    fn new() -> Self {
        Self {
            frame_tokens: P2P_CLIENT_FRAMES_BURST,
            getdata_tokens: P2P_CLIENT_GETDATA_BURST,
            last_refill: Instant::now(),
        }
    }

    fn take(&mut self, msg: &WireMessage) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.frame_tokens =
            (self.frame_tokens + elapsed * P2P_CLIENT_FRAMES_PER_SEC).min(P2P_CLIENT_FRAMES_BURST);
        self.getdata_tokens = (self.getdata_tokens + elapsed * P2P_CLIENT_GETDATA_PER_SEC)
            .min(P2P_CLIENT_GETDATA_BURST);

        let gd_cost = match msg {
            WireMessage::GetData(gd) => {
                f64::from(u32::try_from(gd.inv_list.len()).unwrap_or(u32::MAX))
            }
            _ => 0.0,
        };
        if self.frame_tokens < 1.0 || self.getdata_tokens < gd_cost {
            return false;
        }
        self.frame_tokens -= 1.0;
        self.getdata_tokens -= gd_cost;
        true
    }
}

fn proxy_http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("dcrdata/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("valid reqwest TLS client")
    })
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

/// Query parameters for `GET /api/v1/spv/headers.bin`.
#[derive(Debug, Deserialize)]
pub struct SpvHeadersQuery {
    /// Starting block height (defaults to `0`).
    pub from: Option<u32>,
    /// Number of contiguous 180-byte headers requested (defaults to `2000`, capped at `50000`).
    pub count: Option<u32>,
}

/// `GET /api/v1/spv/headers.bin?from=<u32>&count=<u32>` — serves raw 180-byte wire headers
/// directly from the local `ChainStore` so Web-SPV clients verify PoW & checkpoints locally.
pub async fn spv_headers_bin(
    State(state): State<AppState>,
    Extension(relay_state): Extension<SpvRelayState>,
    Query(q): Query<SpvHeadersQuery>,
) -> Response {
    let Ok(_permit) = Arc::clone(&relay_state.spv_headers_permits).try_acquire_owned() else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent SPV header downloads",
        );
    };
    let from = q.from.unwrap_or(0);
    let count = q
        .count
        .unwrap_or(DEFAULT_SPV_HEADERS_COUNT)
        .clamp(1, MAX_SPV_HEADERS_COUNT);
    let store = state.store.clone();
    let tip_height = state.sync_status.load().indexed_height;

    let res = tokio::task::spawn_blocking(move || store.read_raw_headers_batch(from, count)).await;
    let bytes = match res {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            warn!("spv_headers_bin DB error at height {from}: {e}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "failed reading headers");
        }
        Err(_) => {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "header read task failed");
        }
    };

    let header_count = bytes.len() / 180;
    let cache_control = if header_count > 0
        && u64::from(from).saturating_add(header_count as u64)
            <= u64::from(tip_height.saturating_sub(64))
    {
        "public, max-age=3600"
    } else {
        "public, max-age=10"
    };
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CACHE_CONTROL, cache_control)
        .body(axum::body::Body::from(bytes))
        .expect("valid binary headers response");
    let hdrs = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&from.to_string()) {
        hdrs.insert("x-start-height", v);
    }
    if let Ok(v) = HeaderValue::from_str(&header_count.to_string()) {
        hdrs.insert("x-header-count", v);
    }
    if let Ok(v) = HeaderValue::from_str(&tip_height.to_string()) {
        hdrs.insert("x-tip-height", v);
    }
    resp
}

/// `GET /api/v1/spv/block/{id}` — serves raw consensus wire `MsgBlock` bytes by height or
/// 64-char block hash (optional `.bin` suffix accepted).
pub async fn spv_block_bin(State(state): State<AppState>, Path(raw_id): Path<String>) -> Response {
    let id = raw_id.strip_suffix(".bin").unwrap_or(&raw_id).trim();
    let store = state.store.clone();

    let res = if let Ok(height) = id.parse::<u32>() {
        tokio::task::spawn_blocking(move || store.read_raw_block_bytes(height)).await
    } else if let Some(hash) = parse_exact_hash(id) {
        tokio::task::spawn_blocking(move || store.read_raw_block_bytes_by_hash(&hash)).await
    } else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid block identifier (expected height or 64-char hex hash)",
        );
    };

    match res {
        Ok(Ok(Some(bytes))) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CACHE_CONTROL, "public, max-age=3600")
            .body(axum::body::Body::from(bytes))
            .expect("valid raw block response"),
        Ok(Ok(None)) => json_error(StatusCode::NOT_FOUND, "block not found"),
        Ok(Err(e)) => {
            warn!("spv_block_bin DB error for {id}: {e}");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "failed reading block")
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "block read task failed"),
    }
}

/// Returns `true` when `msg` is permitted from a Web-SPV / StakeShuffle browser client.
///
/// Bloom-filter commands (`filterload`, etc.), peer-control messages, and arbitrary
/// wire traffic are strictly excluded.
pub fn is_allowed_client_p2p_message(msg: &WireMessage) -> bool {
    match msg {
        WireMessage::GetHeaders(_)
        | WireMessage::GetCFilterV2(_)
        | WireMessage::GetCFsV2(_)
        | WireMessage::Tx(_)
        | WireMessage::MixPairReq(_)
        | WireMessage::MixKeyExchange(_)
        | WireMessage::MixCiphertexts(_)
        | WireMessage::MixSlotReserve(_)
        | WireMessage::MixFactoredPoly(_)
        | WireMessage::MixDCNet(_)
        | WireMessage::MixConfirm(_)
        | WireMessage::MixSecrets(_) => true,
        WireMessage::GetData(gd) => {
            gd.inv_list.len() <= MAX_CLIENT_GETDATA_ITEMS
                && gd
                    .inv_list
                    .iter()
                    .all(|iv| matches!(iv.inv_type, InvType::BLOCK | InvType::TX | InvType::MIX))
        }
        _ => false,
    }
}

/// Returns `true` when `msg` received from a Decred full node should be forwarded to the
/// browser Web-SPV / StakeShuffle client.
pub fn is_allowed_peer_p2p_message(msg: &WireMessage) -> bool {
    matches!(
        msg,
        WireMessage::Headers(_)
            | WireMessage::CFilterV2(_)
            | WireMessage::CFiltersV2(_)
            | WireMessage::Block(_)
            | WireMessage::Tx(_)
            | WireMessage::Inv(_)
            | WireMessage::NotFound(_)
            | WireMessage::Reject(_)
            | WireMessage::MixPairReq(_)
            | WireMessage::MixKeyExchange(_)
            | WireMessage::MixCiphertexts(_)
            | WireMessage::MixSlotReserve(_)
            | WireMessage::MixFactoredPoly(_)
            | WireMessage::MixDCNet(_)
            | WireMessage::MixConfirm(_)
            | WireMessage::MixSecrets(_)
    )
}

/// Decodes and validates a client-originated binary Decred P2P wire frame against the
/// SPV + StakeShuffle allowlist.
pub fn decode_and_validate_client_frame(
    frame: &[u8],
    pver: u32,
    net: CurrencyNet,
) -> Result<WireMessage, &'static str> {
    if frame.is_empty() || frame.len() > MAX_P2P_WS_FRAME_BYTES {
        return Err("invalid wire frame length");
    }
    let (msg, consumed) =
        read_message(frame, pver, net).map_err(|_| "malformed Decred wire frame")?;
    if consumed != frame.len() {
        return Err("trailing bytes in wire frame");
    }
    if !is_allowed_client_p2p_message(&msg) {
        return Err("wire command not permitted on /ws/p2p");
    }
    Ok(msg)
}

/// `GET /ws/p2p` — allowlisted Decred P2P WebSocket relay for privacy-preserving GCS v2
/// compact-filter SPV (`cfiltersv2`) and live P2P StakeShuffle mixing (`mix*`).
pub async fn ws_p2p_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Extension(ws_limiter): Extension<WsLimiter>,
    Extension(relay_state): Extension<SpvRelayState>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if *state.shutdown.borrow() {
        return (StatusCode::SERVICE_UNAVAILABLE, "server shutting down").into_response();
    }
    let client_ip = crate::ratelimit::client_ip_from_parts(
        &headers,
        connect_info.map(|Extension(ci)| ci.0),
        ws_limiter.trust_proxy(),
    );
    let Some(ip_permit) = ws_limiter.try_acquire_p2p_ip(client_ip) else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many active /ws/p2p relay connections from this IP",
        )
            .into_response();
    };
    let Some(permit) = ws_limiter.try_acquire_p2p_global() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many active /ws/p2p relay connections",
        )
            .into_response();
    };
    let send_timeout = ws_limiter.send_timeout();
    let ping_interval = ws_limiter.ping_interval();
    let idle_timeout = ws_limiter.p2p_idle_timeout();

    ws.max_frame_size(MAX_P2P_WS_FRAME_BYTES)
        .max_message_size(MAX_P2P_WS_FRAME_BYTES)
        .on_upgrade(move |socket| {
            handle_ws_p2p(
                socket,
                state,
                relay_state,
                permit,
                ip_permit,
                send_timeout,
                ping_interval,
                idle_timeout,
            )
        })
}

async fn send_ws_frame(socket: &mut WebSocket, msg: WsMessage, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn gather_p2p_candidates(state: &AppState, relay_state: &SpvRelayState) -> Vec<SocketAddr> {
    let mut eligible = Vec::new();
    let snap = state.crawler_snap.load();
    for node in &snap.nodes {
        if node.is_full_node
            && node.net_type != "onion"
            && let Ok(addr) = node.key.parse::<SocketAddr>()
            && !eligible.contains(&addr)
        {
            eligible.push(addr);
        }
    }
    if !eligible.is_empty() {
        let shift = relay_state.peer_cursor.fetch_add(1, Ordering::Relaxed) % eligible.len();
        eligible.rotate_left(shift);
        eligible.truncate(16);
        return eligible;
    }

    let mut cache = relay_state.cached_seeds.lock().await;
    if let Some((fetched_at, ref addrs)) = *cache
        && fetched_at.elapsed() < P2P_SEED_CACHE_TTL
        && !addrs.is_empty()
    {
        let mut rotated = addrs.clone();
        let shift = relay_state.peer_cursor.fetch_add(1, Ordering::Relaxed) % rotated.len();
        rotated.rotate_left(shift);
        return rotated;
    }
    let discovered = discover_candidates(state.network, &[], 16).await;
    if !discovered.is_empty() {
        *cache = Some((Instant::now(), discovered.clone()));
    }
    discovered
}

async fn wait_shutdown(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    while !*shutdown.borrow_and_update() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_ws_p2p(
    mut socket: WebSocket,
    state: AppState,
    relay_state: SpvRelayState,
    _permit: OwnedSemaphorePermit,
    _ip_permit: WsIpPermit,
    send_timeout: Duration,
    ping_interval: Duration,
    idle_timeout: Duration,
) {
    let mut shutdown = state.shutdown.clone();
    if *shutdown.borrow() {
        let _ = send_ws_frame(
            &mut socket,
            WsMessage::Close(None),
            Duration::from_millis(250),
        )
        .await;
        return;
    }
    let start_height = state.sync_status.load().indexed_height;
    let candidates = tokio::select! {
        biased;
        () = wait_shutdown(&mut shutdown) => {
            let _ = send_ws_frame(&mut socket, WsMessage::Close(None), Duration::from_millis(250)).await;
            return;
        }
        cands = gather_p2p_candidates(&state, &relay_state) => cands,
    };
    if candidates.is_empty() {
        let err = json!({ "type": "error", "error": "no reachable Decred P2P peers available" });
        let _ = send_ws_frame(
            &mut socket,
            WsMessage::Text(err.to_string().into()),
            send_timeout,
        )
        .await;
        let _ = send_ws_frame(
            &mut socket,
            WsMessage::Close(None),
            Duration::from_millis(250),
        )
        .await;
        return;
    }

    let connect_res = tokio::select! {
        biased;
        () = wait_shutdown(&mut shutdown) => {
            let _ = send_ws_frame(&mut socket, WsMessage::Close(None), Duration::from_millis(250)).await;
            return;
        }
        res = connect_best_full_node(
            &candidates,
            state.network,
            start_height,
            Duration::from_secs(10),
        ) => res,
    };
    let Ok((mut peer, info)) = connect_res else {
        let err =
            json!({ "type": "error", "error": "failed connecting to a Decred P2P full node" });
        let _ = send_ws_frame(
            &mut socket,
            WsMessage::Text(err.to_string().into()),
            send_timeout,
        )
        .await;
        let _ = send_ws_frame(
            &mut socket,
            WsMessage::Close(None),
            Duration::from_millis(250),
        )
        .await;
        return;
    };

    let pver = info.protocol_version;
    let net = state.network.currency_net();
    let ready = json!({
        "type": "ready",
        "network": state.network.id(),
        "pver": pver,
        "best_height": info.start_height,
    });
    if !send_ws_frame(
        &mut socket,
        WsMessage::Text(ready.to_string().into()),
        send_timeout,
    )
    .await
    {
        return;
    }

    let period = ping_interval.max(Duration::from_millis(10));
    let liveness_deadline = period.saturating_mul(2).saturating_add(send_timeout);
    let idle_timeout = idle_timeout.max(Duration::from_millis(10));
    let mut ws_ping = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ws_ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_ws_rx = tokio::time::Instant::now();
    let mut last_p2p_activity = last_ws_rx;
    let mut client_budget = P2pClientBudget::new();

    loop {
        if last_p2p_activity.elapsed() >= idle_timeout {
            debug!("closing idle /ws/p2p session");
            break;
        }

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep_until(last_p2p_activity + idle_timeout) => {
                debug!("closing idle /ws/p2p session");
                break;
            }
            _ = ws_ping.tick() => {
                if last_ws_rx.elapsed() > liveness_deadline || last_p2p_activity.elapsed() >= idle_timeout {
                    break;
                }
                if !send_ws_frame(&mut socket, WsMessage::Ping(Bytes::new()), send_timeout).await {
                    break;
                }
            }
            peer_msg = peer.recv_raw() => {
                match peer_msg {
                    Ok(WireMessage::Ping(p)) => {
                        // Answer P2P pings directly on the server so browser tab timer
                        // throttling never drops the peer mid-StakeShuffle epoch.
                        if peer.send(&WireMessage::Pong(MsgPong { nonce: p.nonce })).await.is_err() {
                            break;
                        }
                    }
                    Ok(msg) => {
                        if let Ok(true) = peer.answer_peer_query(&msg).await {
                            continue;
                        }
                        if !is_allowed_peer_p2p_message(&msg) {
                            continue;
                        }
                        match write_message(&msg, pver, net) {
                            Ok(raw) => {
                                if !send_ws_frame(&mut socket, WsMessage::Binary(Bytes::from(raw)), send_timeout).await {
                                    break;
                                }
                            }
                            Err(e) => {
                                debug!("failed serializing peer wire message {}: {e}", msg.command());
                            }
                        }
                    }
                    Err(e) => {
                        debug!("upstream P2P peer closed on /ws/p2p: {e}");
                        let err = json!({ "type": "error", "error": "upstream P2P peer disconnected" });
                        let _ = send_ws_frame(&mut socket, WsMessage::Text(err.to_string().into()), send_timeout).await;
                        break;
                    }
                }
            }
            ws_in = socket.recv() => {
                match ws_in {
                    Some(Ok(WsMessage::Binary(bytes))) => {
                        let now = tokio::time::Instant::now();
                        last_ws_rx = now;
                        last_p2p_activity = now;
                        let decoded = if bytes.len() >= BLOCKING_P2P_DECODE_THRESHOLD {
                            tokio::task::spawn_blocking(move || {
                                decode_and_validate_client_frame(&bytes, pver, net)
                            })
                            .await
                            .unwrap_or(Err("wire frame decode failed"))
                        } else {
                            decode_and_validate_client_frame(&bytes, pver, net)
                        };
                        match decoded {
                            Ok(msg) => {
                                if !client_budget.take(&msg) {
                                    let err = json!({ "type": "error", "error": "P2P relay rate limit exceeded" });
                                    let _ = send_ws_frame(&mut socket, WsMessage::Text(err.to_string().into()), send_timeout).await;
                                    break;
                                }
                                if let Err(e) = peer.send(&msg).await {
                                    debug!("failed forwarding client P2P frame: {e}");
                                    break;
                                }
                            }
                            Err(reason) => {
                                let err = json!({ "type": "error", "error": reason });
                                let _ = send_ws_frame(&mut socket, WsMessage::Text(err.to_string().into()), send_timeout).await;
                                break;
                            }
                        }
                    }
                    Some(Ok(WsMessage::Ping(p))) => {
                        last_ws_rx = tokio::time::Instant::now();
                        if !send_ws_frame(&mut socket, WsMessage::Pong(p), send_timeout).await {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Pong(_) | WsMessage::Text(_))) => {
                        last_ws_rx = tokio::time::Instant::now();
                    }
                    Some(Ok(WsMessage::Close(_)) | Err(_)) | None => {
                        break;
                    }
                }
            }
        }
    }

    let _ = send_ws_frame(
        &mut socket,
        WsMessage::Close(None),
        Duration::from_millis(250),
    )
    .await;
}

/// Optional network override query parameter for ecosystem CORS forwarders.
#[derive(Debug, Deserialize)]
pub struct NetworkQuery {
    /// Optional network selector (`main` or `test`). Defaults to the server's active network.
    pub network: Option<String>,
}

fn is_testnet_requested(q: &NetworkQuery, server_net: DcrNetwork) -> bool {
    match q.network.as_deref().map(str::trim) {
        Some("test" | "testnet" | "testnet3") => true,
        Some("main" | "mainnet") => false,
        _ => server_net == DcrNetwork::Testnet3,
    }
}

/// Validates and maps a `dcrtime` action (`"timestamp"` or `"verify"`) to its upstream URL.
pub fn resolve_dcrtime_upstream(action: &str, testnet: bool) -> Option<String> {
    let endpoint = match action {
        "timestamp" => "/v2/timestamp/batch",
        "verify" => "/v2/verify/batch",
        _ => return None,
    };
    let base = if testnet {
        "https://time-testnet.decred.org:59152"
    } else {
        "https://time.decred.org:49152"
    };
    Some(format!("{base}{endpoint}"))
}

/// `POST /api/v1/dcrtime/{action}` — stateless CORS forwarder for `dcrtime` v2 batch
/// timestamping and verification.
pub async fn dcrtime_proxy(
    State(state): State<AppState>,
    Extension(relay_state): Extension<SpvRelayState>,
    Path(action): Path<String>,
    Query(q): Query<NetworkQuery>,
    body: Bytes,
) -> Response {
    let testnet = is_testnet_requested(&q, state.network);
    let Some(upstream) = resolve_dcrtime_upstream(&action, testnet) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "unsupported dcrtime action (expected 'timestamp' or 'verify')",
        );
    };
    if body.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "dcrtime request body must not be empty",
        );
    }
    if body.len() > MAX_DCRTIME_REQ_BYTES {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "dcrtime request body exceeds size limit",
        );
    }

    let Ok(_permit) = Arc::clone(&relay_state.proxy_permits).try_acquire_owned() else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent upstream proxy requests",
        );
    };
    forward_json_request(Method::POST, &upstream, Some(body), MAX_DCRTIME_RESP_BYTES).await
}

/// Validates and maps a Politeia v1 subpath to its upstream URL, rejecting traversal or
/// non-API paths.
pub fn resolve_politeia_upstream(subpath: &str, testnet: bool) -> Option<String> {
    let trimmed = subpath.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return None;
    }
    if !(trimmed.starts_with("records/v1/") || trimmed.starts_with("ticketvote/v1/")) {
        return None;
    }
    let base = if testnet {
        "https://test-proposals.decred.org/api"
    } else {
        "https://proposals.decred.org/api"
    };
    Some(format!("{base}/{trimmed}"))
}

/// `GET|POST /api/v1/politeia/{*subpath}` — stateless CORS forwarder for Politeia v1
/// `records/v1/*` and `ticketvote/v1/*` endpoints.
pub async fn politeia_proxy(
    State(state): State<AppState>,
    Extension(relay_state): Extension<SpvRelayState>,
    method: Method,
    Path(subpath): Path<String>,
    Query(q): Query<NetworkQuery>,
    body: Bytes,
) -> Response {
    if !matches!(method, Method::GET | Method::POST) {
        return json_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "only GET and POST supported",
        );
    }
    let testnet = is_testnet_requested(&q, state.network);
    let Some(upstream) = resolve_politeia_upstream(&subpath, testnet) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid Politeia API path (expected records/v1/* or ticketvote/v1/*)",
        );
    };
    if body.len() > MAX_POLITEIA_REQ_BYTES {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Politeia request body exceeds limit",
        );
    }

    let Ok(_permit) = Arc::clone(&relay_state.proxy_permits).try_acquire_owned() else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent upstream proxy requests",
        );
    };
    let req_body = if method == Method::POST {
        Some(body)
    } else {
        None
    };
    forward_json_request(method, &upstream, req_body, MAX_POLITEIA_RESP_BYTES).await
}

async fn forward_json_request(
    method: Method,
    upstream: &str,
    body: Option<Bytes>,
    max_resp_bytes: usize,
) -> Response {
    let client = proxy_http_client();
    let mut req = match method {
        Method::GET => client.get(upstream),
        Method::POST => client.post(upstream),
        _ => return json_error(StatusCode::METHOD_NOT_ALLOWED, "unsupported method"),
    };
    if let Some(payload) = body {
        req = req
            .header(header::CONTENT_TYPE, "application/json")
            .body(payload);
    }

    let mut resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            debug!("upstream proxy error for {upstream}: {e}");
            return json_error(StatusCode::BAD_GATEWAY, "upstream service unreachable");
        }
    };

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|ct| ct.to_ascii_lowercase().starts_with("application/json"))
        .and_then(|ct| HeaderValue::from_str(ct).ok())
        .unwrap_or_else(|| HeaderValue::from_static("application/json; charset=utf-8"));
    let mut out = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if out.len().saturating_add(chunk.len()) > max_resp_bytes {
                    return json_error(
                        StatusCode::BAD_GATEWAY,
                        "upstream response exceeded size limit",
                    );
                }
                out.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                debug!("upstream body read error for {upstream}: {e}");
                return json_error(StatusCode::BAD_GATEWAY, "upstream response truncated");
            }
        }
    }

    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(out))
        .expect("valid proxy response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn forward_json_request_returns_bad_gateway_on_truncated_upstream_body() {
        let trunc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trunc_addr = trunc_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = trunc_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":",
                )
                .await;
            let _ = sock.shutdown().await;
        });

        let resp = forward_json_request(
            Method::GET,
            &format!("http://{trunc_addr}/records"),
            None,
            MAX_POLITEIA_RESP_BYTES,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "mid-stream upstream body error must return 502 Bad Gateway, not 200 OK with truncated JSON"
        );

        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = ok_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n\r\n",
                )
                .await;
            let _ = sock.shutdown().await;
        });

        let ok_resp = forward_json_request(
            Method::GET,
            &format!("http://{ok_addr}/records"),
            None,
            MAX_POLITEIA_RESP_BYTES,
        )
        .await;
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(ok_resp.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], b"{\"a\":1}");
    }
}
