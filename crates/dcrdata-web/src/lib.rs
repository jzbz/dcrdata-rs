//! Unified Axum web server for `dcrdata-rs` (Block Explorer + Network Map + API + WS).

pub mod api;
pub mod assets;
pub mod compat;
pub mod pages;
pub mod price;
pub mod ratelimit;
pub mod spv;
pub mod state;

use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, header};
use axum::routing::{get, post};
use axum::{Extension, Router, middleware};
use tower_http::compression::CompressionLayer;
use tower_http::set_header::SetResponseHeaderLayer;

pub use price::{
    DEFAULT_DCRDEX_URL, DEFAULT_PRICE_POLL_INTERVAL_SECS, MIN_PRICE_POLL_INTERVAL_SECS,
    PriceConfig, PriceService, PriceSnapshot, PriceSource, parse_price_sources,
};
pub use ratelimit::{RateLimitConfig, RateLimiter};
pub use state::{AppState, Chrome};

/// Route-scoped HTTP body ceiling for raw-transaction hex POST routes: 8 MiB hex
/// (`MAX_RAW_TX_BYTES * 2`) plus 64 KiB JSON/form envelope headroom so payloads up to
/// 4 MiB raw transaction bytes reach `decode_raw_tx_hex` (and slightly oversized hex
/// receives a structured JSON 413 error) while all other routes keep Axum's 2 MiB default.
const RAW_TX_ROUTE_BODY_LIMIT: usize = state::MAX_RAW_TX_BYTES * 2 + 64 * 1024;

/// Route-scoped HTTP body ceiling for `POST /api/v1/tools/verify-message` (64 KiB).
const VERIFY_MESSAGE_ROUTE_BODY_LIMIT: usize = 64 * 1024;

/// Builds the complete `dcrdata-rs` Axum [`Router`] with default rate limiting,
/// CSP/security headers, and gzip compression.
pub fn build_router(state: AppState) -> Router {
    build_router_with_config(state, RateLimitConfig::default())
}

/// Builds the complete `dcrdata-rs` Axum [`Router`] with explicit [`RateLimitConfig`].
pub fn build_router_with_config(state: AppState, rate_limit: RateLimitConfig) -> Router {
    let limiter = RateLimiter::new(rate_limit);
    let ws_limiter = api::WsLimiter::new(rate_limit.max_ws_connections, rate_limit.ws_send_timeout)
        .with_ping_interval(rate_limit.ws_ping_interval)
        .with_p2p_idle_timeout(rate_limit.p2p_ws_idle_timeout)
        .with_max_per_ip(rate_limit.max_ws_per_ip)
        .with_p2p_limits(
            rate_limit
                .max_p2p_ws_connections
                .min(rate_limit.max_ws_connections),
            rate_limit.max_p2p_ws_per_ip.min(rate_limit.max_ws_per_ip),
        )
        .with_trust_proxy(rate_limit.trust_proxy);
    let dl_limiter = pages::DownloadLimiter::new(rate_limit.max_concurrent_downloads);
    let decode_limiter = api::DecodeLimiter::new(rate_limit.max_concurrent_decodes);
    let web_caches = state::WebCaches::default();
    let spv_relay_state = spv::SpvRelayState::new(
        rate_limit.max_concurrent_proxies,
        rate_limit.max_concurrent_spv_headers,
    );
    Router::new()
        // Static assets embedded at compile time
        .route("/public/{*path}", get(assets::serve_asset))
        // HTML Explorer + Network Map routes
        .route("/", get(pages::dashboard))
        .route("/blocks", get(pages::blocks_list))
        .route("/block/{id}", get(pages::block_detail))
        .route("/mempool", get(pages::mempool_page))
        .route("/tx/{txid}", get(pages::tx_detail))
        .route("/address/{addr}", get(pages::address_page))
        .route("/download/address/{addr_csv}", get(pages::address_csv))
        .route("/staking", get(pages::staking_page))
        .route("/privacy", get(pages::privacy_page))
        .route("/swaps", get(pages::swaps_page))
        .route("/treasury", get(pages::treasury_page))
        .route("/governance", get(pages::governance_page))
        .route("/map", get(pages::map_page))
        .route("/map/nodes", get(pages::map_nodes_page))
        .route("/map/node/{key}", get(pages::map_node_detail))
        .route("/charts", get(pages::charts_page))
        .route("/richlist", get(pages::richlist_page))
        .route("/tools", get(pages::tools_page))
        .route("/api", get(pages::api_docs_page))
        .route("/search", get(pages::search))
        // REST JSON API (/api/v1)
        .route("/api/v1", get(api::api_index))
        .route("/api/v1/status", get(api::api_status))
        .route("/api/v1/price", get(api::api_price))
        .route("/api/v1/blocks", get(api::api_blocks))
        .route("/api/v1/block/{id}", get(api::api_block))
        .route("/api/v1/tx/{txid}", get(api::api_tx))
        .route("/api/v1/address/{addr}", get(api::api_address))
        .route("/api/v1/mempool", get(api::api_mempool))
        .route("/api/v1/staking", get(api::api_staking))
        .route("/api/v1/privacy", get(api::api_privacy))
        .route("/api/v1/swaps", get(api::api_swaps))
        .route("/api/v1/treasury", get(api::api_treasury))
        .route("/api/v1/agendas", get(api::api_agendas))
        .route("/api/v1/charts", get(api::api_charts))
        .route("/api/v1/richlist", get(api::api_richlist))
        .route("/api/v1/map/summary", get(api::api_map_summary))
        .route("/api/v1/map/nodes", get(api::api_map_nodes))
        .route(
            "/api/v1/tools/decode",
            post(api::api_tool_decode).layer(DefaultBodyLimit::max(RAW_TX_ROUTE_BODY_LIMIT)),
        )
        .route(
            "/api/v1/tools/broadcast",
            post(api::api_tool_broadcast).layer(DefaultBodyLimit::max(RAW_TX_ROUTE_BODY_LIMIT)),
        )
        .route(
            "/api/v1/tools/verify-message",
            post(api::api_tool_verify_message)
                .layer(DefaultBodyLimit::max(VERIFY_MESSAGE_ROUTE_BODY_LIMIT)),
        )
        // Web-SPV binary endpoints & stateless ecosystem CORS forwarders
        .route("/api/v1/spv/headers.bin", get(spv::spv_headers_bin))
        .route("/api/v1/spv/block/{id}", get(spv::spv_block_bin))
        .route(
            "/api/v1/dcrtime/{action}",
            post(spv::dcrtime_proxy).layer(DefaultBodyLimit::max(spv::MAX_DCRTIME_REQ_BYTES)),
        )
        .route(
            "/api/v1/politeia/{*subpath}",
            get(spv::politeia_proxy)
                .post(spv::politeia_proxy)
                .layer(DefaultBodyLimit::max(spv::MAX_POLITEIA_REQ_BYTES)),
        )
        // Go decred/dcrdata compatibility API (/api/*)
        .route("/api/block/best/height", get(compat::dcrdata_best_height))
        .route("/api/block/best/hash", get(compat::dcrdata_best_hash))
        .route(
            "/api/block/hash/{blockhash}/header",
            get(compat::dcrdata_block_header_by_hash),
        )
        .route(
            "/api/block/hash/{blockhash}/verbose",
            get(compat::dcrdata_block_verbose_by_hash),
        )
        .route(
            "/api/block/hash/{blockhash}/tx",
            get(compat::dcrdata_block_tx_by_hash),
        )
        .route("/api/block/{idx}/header", get(compat::dcrdata_block_header))
        .route(
            "/api/block/{idx}/verbose",
            get(compat::dcrdata_block_verbose),
        )
        .route("/api/block/{idx}/tx", get(compat::dcrdata_block_tx))
        .route("/api/tx/{txid}", get(compat::dcrdata_tx))
        .route("/api/supply", get(compat::dcrdata_supply))
        .route(
            "/api/supply/circulating",
            get(compat::dcrdata_supply_circulating),
        )
        .route("/api/exchangerate", get(compat::dcrdata_exchangerate))
        .route("/api/exchanges/codes", get(compat::dcrdata_exchange_codes))
        // BitPay Insight compatibility API (/insight/api/*)
        .route(
            "/insight/api/addr/{address}",
            get(compat::insight_addr_info),
        )
        .route(
            "/insight/api/addr/{address}/{command}",
            get(compat::insight_addr_command),
        )
        .route("/insight/api/tx/{txid}", get(compat::insight_tx))
        .route("/insight/api/rawtx/{txid}", get(compat::insight_rawtx))
        .route(
            "/insight/api/tx/send",
            post(compat::insight_tx_send).layer(DefaultBodyLimit::max(RAW_TX_ROUTE_BODY_LIMIT)),
        )
        .route(
            "/insight/api/utils/estimatefee",
            get(compat::insight_estimate_fee),
        )
        // Live WebSocket feeds
        .route("/ws", get(api::ws_handler))
        .route("/ws/p2p", get(spv::ws_p2p_handler))
        .layer(Extension(ws_limiter))
        .layer(Extension(dl_limiter))
        .layer(Extension(decode_limiter))
        .layer(Extension(web_caches))
        .layer(Extension(spv_relay_state))
        .with_state(state)
        .layer(middleware::from_fn_with_state(
            limiter,
            ratelimit::rate_limit_middleware,
        ))
        .layer(middleware::from_fn(compat::api_cors_middleware))
        .layer(CompressionLayer::new())
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'",
            ),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arc_swap::ArcSwap;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use base64::Engine as _;
    use dcrdata_crawler::{NetworkNode, NetworkSnapshot, NetworkSummary, RankedCount};
    use dcrdata_db::{ChainStore, DcrNetwork};
    use dcrdata_sync::{Mempool, SyncStatus, TxBroadcaster};
    use dcroxide_chainhash::{Hash, hash_b};
    use dcroxide_dcrec::secp256k1::{PrivateKey, ecdsa};
    use dcroxide_txscript::stdaddr::{hash160, new_address_pub_key_hash_ecdsa_secp256k1_v0};
    use dcroxide_txscript::{OP_CHECKSIG, OP_DATA_20, OP_DUP, OP_EQUALVERIFY, OP_HASH160};
    use dcroxide_wire::{
        BlockHeader, MsgBlock, MsgTx, NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX, OutPoint,
        TX_TREE_REGULAR, TxIn, TxOut, TxSerializeType, write_var_int,
    };
    use tempfile::tempdir;
    use tokio::sync::broadcast;
    use tower::ServiceExt;

    use super::*;

    fn test_state_with_shutdown(
        store: Arc<ChainStore>,
        network: DcrNetwork,
        snap: NetworkSnapshot,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> AppState {
        let (events_tx, _) = broadcast::channel(16);
        let tip = store
            .chain_summary()
            .ok()
            .and_then(|s| s.indexed_height)
            .unwrap_or(0);
        AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus {
                network: network.id().into(),
                header_height: tip,
                indexed_height: tip,
                ..Default::default()
            })),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(snap)),
            price: None,
            events_tx,
            shutdown,
            network,
        }
    }

    fn test_state(store: Arc<ChainStore>, network: DcrNetwork, snap: NetworkSnapshot) -> AppState {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        std::mem::forget(shutdown_tx);
        test_state_with_shutdown(store, network, snap, shutdown_rx)
    }

    #[tokio::test]
    async fn core_html_and_api_routes_respond_ok() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = &DcrNetwork::Mainnet.params().genesis_block;
        store.connect_blocks_batch(&[(0, genesis)]).unwrap();

        let app = build_router(test_state(
            store,
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        ));

        for path in [
            "/",
            "/blocks",
            "/block/0",
            "/mempool",
            "/staking",
            "/privacy",
            "/swaps",
            "/treasury",
            "/governance",
            "/map",
            "/map/nodes",
            "/charts",
            "/richlist",
            "/tools",
            "/api",
            "/api/v1",
            "/api/v1/status",
            "/api/v1/blocks",
            "/api/v1/block/0",
            "/api/v1/block/best",
            "/api/v1/mempool",
            "/api/v1/staking",
            "/api/v1/privacy",
            "/api/v1/swaps",
            "/api/v1/treasury",
            "/api/v1/agendas",
            "/api/v1/charts",
            "/api/v1/richlist",
            "/api/v1/map/summary",
            "/api/v1/map/nodes",
            "/public/css/main.css",
            "/public/fonts/space-grotesk-latin.woff2",
            "/public/fonts/jetbrains-mono-latin.woff2",
            "/public/js/worldmap.js",
            "/public/js/app.js",
            "/public/images/dcr.svg",
            "/public/images/og-card.png",
        ] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "route {path} failed");
        }

        // Verify OG metadata and title on dashboard.
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("<title>Decred Dashboard · data.dcr.pw</title>"));
        assert!(html.contains(
            r#"property="og:image" content="https://data.dcr.pw/public/images/og-card.png?v="#
        ));
        assert!(html.contains(r#"name="twitter:card" content="summary_large_image""#));
        assert!(html.contains(r#"href="https://docs.dcr.pw/""#));
        assert!(html.contains(r#"href="https://dcr.pw/""#));
        assert!(html.contains(r#"<span class="sub">Explorer &amp; Network Map</span>"#));
        assert!(html.contains(r#"<div class="row"><span>dcrdata-rs</span><span class="v">v"#));
        assert!(html.contains(
            r#"<link rel="preload" href="/public/fonts/space-grotesk-latin.woff2" as="font" type="font/woff2" crossorigin>"#
        ));
        assert!(html.contains(
            r#"<link rel="preload" href="/public/fonts/jetbrains-mono-latin.woff2" as="font" type="font/woff2" crossorigin>"#
        ));
        assert!(html.contains(r#"id="cmd-palette""#));
        assert!(html.contains("data-cmd-kbd"));
        assert!(html.contains(r#"<a href="/api">api</a>"#));
        assert!(!html.contains(r#"<a href="/api">API</a>"#));
        assert!(html.contains(r#"href="https://github.com/jzbz/dcrdata-rs""#));
        assert!(!html.contains(r#"href="https://github.com/jzbz/data.dcr.pw""#));

        // Verify rounded logo styling is embedded in main.css.
        let css_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/public/css/main.css")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let css = String::from_utf8(
            axum::body::to_bytes(css_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(css.contains("border-radius: 11px;"));
        assert!(css.contains("border-radius: 4px;"));

        // Short hex strings must never be parsed as left-padded hashes.
        for bad in ["/block/deadbeef", "/api/v1/block/deadbeef", "/tx/deadbeef"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(bad).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "route {bad}");
        }
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/tx/deadbeef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn map_and_node_pages_escape_script_tags_in_embedded_json() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let malicious_ua = "/dcrd:</script><script>alert(1)</script>/";
        let node = NetworkNode {
            key: "1.2.3.4:9108".to_string(),
            host: "1.2.3.4".to_string(),
            port: 9108,
            net_type: "ipv4".to_string(),
            user_agent: malicious_ua.to_string(),
            protocol_version: 12,
            services: 1,
            is_full_node: true,
            start_height: 950_000,
            latency_ms: 42,
            country_code: "US".to_string(),
            country_name: "A&B<Country>".to_string(),
            city: "Test".to_string(),
            lat: 39.0,
            lon: -77.0,
            asn: "AS1".to_string(),
            first_seen: 1_750_000_000,
            last_seen: 1_750_000_000,
            last_success: 1_750_000_000,
        };
        let snapshot = NetworkSnapshot {
            summary: NetworkSummary {
                total_reachable: 1,
                total_discovered: 1,
                full_node_count: 1,
                ipv4_count: 1,
                countries: vec![RankedCount {
                    value: "A&B<Country>".to_string(),
                    code: Some("US".to_string()),
                    count: 1,
                    abs_percent: 100,
                    rel_percent: 100,
                }],
                ..Default::default()
            },
            nodes: vec![node],
        };
        let app = build_router(test_state(store, DcrNetwork::Mainnet, snapshot));

        for uri in ["/map", "/map/node/1.2.3.4:9108"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let html = String::from_utf8(
                axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(
                !html.contains("</script><script>"),
                "unescaped </script><script> injection found on {uri}"
            );
            let marker = r#"<script id="world-map-data" type="application/json">"#;
            let start = html.find(marker).expect("world-map-data tag") + marker.len();
            let end = html[start..].find("</script>").expect("closing script") + start;
            let parsed: Vec<serde_json::Value> =
                serde_json::from_str(&html[start..end]).expect("valid JSON inside script tag");
            assert_eq!(parsed[0]["user_agent"].as_str(), Some(malicious_ua));
            assert_eq!(parsed[0]["country_name"].as_str(), Some("A&B<Country>"));
        }
    }

    #[tokio::test]
    async fn tools_decode_and_verify_message_round_trip() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let app = build_router(test_state(
            store,
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        ));

        // 1. Decode a valid Decred MsgTx.
        let tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x22; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: 99_990_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let raw_hex = hex::encode(tx.serialize());
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/decode")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"hex":"{raw_hex}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let decoded: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            decoded["txid"].as_str(),
            Some(tx.tx_hash().to_string().as_str())
        );

        // 2. Sign and verify a Decred signed message.
        let sk = PrivateKey::from_bytes(&[0x42; 32]).unwrap();
        let pk_hash = hash160(&sk.public_key().serialize_compressed());
        let addr =
            new_address_pub_key_hash_ecdsa_secp256k1_v0(&pk_hash, DcrNetwork::Mainnet.params())
                .unwrap()
                .encode();
        let message = "Decred pure Rust verification check";
        let mut preimage = Vec::new();
        let magic = "Decred Signed Message:\n";
        write_var_int(&mut preimage, magic.len() as u64);
        preimage.extend_from_slice(magic.as_bytes());
        write_var_int(&mut preimage, message.len() as u64);
        preimage.extend_from_slice(message.as_bytes());
        let digest = hash_b(&preimage);
        let sig = ecdsa::sign_compact(&sk, &digest, true);
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig);

        let payload = serde_json::json!({
            "address": addr,
            "signature": sig_b64,
            "message": message,
        });
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/verify-message")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let verified: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(verified["valid"].as_bool(), Some(true));
    }

    #[tokio::test]
    async fn download_csv_exports_history_and_enforces_rate_limit() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = &DcrNetwork::Mainnet.params().genesis_block;
        let hash20 = [0x44; 20];
        let alice =
            new_address_pub_key_hash_ecdsa_secp256k1_v0(&hash20, DcrNetwork::Mainnet.params())
                .unwrap()
                .encode();
        let mut p2pkh = vec![OP_DUP, OP_HASH160, OP_DATA_20];
        p2pkh.extend_from_slice(&hash20);
        p2pkh.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);

        let cb = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![1, 2, 3, 4],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let spend = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb.tx_hash(),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: 2_999_990_000,
                version: 0,
                pk_script: p2pkh,
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk1 = MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: genesis.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 0x0001,
                final_state: [0; 6],
                voters: 0,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 0,
                bits: 0x1d00_ffff,
                sbits: 200_000_000,
                height: 1,
                size: 0,
                timestamp: genesis.header.timestamp + 300,
                nonce: 1,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions: vec![cb, spend],
            stransactions: Vec::new(),
        };
        store
            .connect_blocks_batch(&[(0, genesis), (1, &blk1)])
            .unwrap();

        let app = build_router(test_state(
            store,
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        ));
        let uri = format!("/download/address/{alice}.csv");

        let resp1 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let csv = String::from_utf8(
            axum::body::to_bytes(resp1.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(csv.lines().count(), 3, "header + 2 tx rows expected: {csv}");

        let resp2 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);

        let resp3 = app
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp3.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn websocket_endpoint_enforces_max_concurrent_connections() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        async fn open_ws(addr: std::net::SocketAddr) -> (TcpStream, String) {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).await.unwrap();
            let status_line = String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            (stream, status_line)
        }

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let app = build_router_with_config(
            test_state(store, DcrNetwork::Mainnet, NetworkSnapshot::default()),
            RateLimitConfig {
                max_ws_connections: 2,
                ..RateLimitConfig::default()
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let (s1, line1) = open_ws(addr).await;
        assert!(line1.contains("101"), "expected 101, got {line1}");
        let (_s2, line2) = open_ws(addr).await;
        assert!(line2.contains("101"), "expected 101, got {line2}");
        let (_s3, line3) = open_ws(addr).await;
        assert!(line3.contains("503"), "expected 503, got {line3}");

        drop(s1);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let (_s4, line4) = open_ws(addr).await;
        assert!(
            line4.contains("101"),
            "expected 101 after release, got {line4}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn websocket_endpoint_rejects_oversized_client_frames() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let app = build_router(test_state(
            store,
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        // Read 101 Switching Protocols response + initial hello WS frame.
        let mut buf = vec![0u8; 4096];
        let mut read_str = String::new();
        while !read_str.contains("\"hello\"") {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF before hello frame");
            read_str.push_str(&String::from_utf8_lossy(&buf[..n]));
        }

        // Send an 8 KiB masked binary WebSocket frame (> 4 KiB cap) followed by a masked Ping.
        let payload_len: u16 = 8192;
        let mut frames = Vec::with_capacity(10 + usize::from(payload_len) + 10);
        frames.push(0x82); // FIN + Binary
        frames.push(0x80 | 0x7e); // MASK + 16-bit extended length (126)
        frames.extend_from_slice(&payload_len.to_be_bytes());
        frames.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // masking key
        frames.resize(frames.len() + usize::from(payload_len), 0x55);

        // Append a masked Ping frame (`0x89`) with 4-byte payload.
        frames.extend_from_slice(&[0x89, 0x84, 0x01, 0x02, 0x03, 0x04, 0x71, 0x6b, 0x6d, 0x63]);
        let _ = stream.write_all(&frames).await;

        // Read remaining server frames until EOF or timeout: server must close without replying Pong (0x8a).
        let mut reply = Vec::new();
        let mut saw_eof_or_err = false;
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(300), stream.read(&mut buf))
                .await
            {
                Ok(Ok(0) | Err(_)) => {
                    saw_eof_or_err = true;
                    break;
                }
                Err(_) => break,
                Ok(Ok(n)) => reply.extend_from_slice(&buf[..n]),
            }
        }
        server.abort();

        let first_opcode = reply.first().map(|b| b & 0x0f);
        assert_ne!(
            first_opcode,
            Some(0x0a),
            "server buffered oversized 8 KiB frame and answered subsequent Ping with Pong"
        );
        assert!(
            saw_eof_or_err || first_opcode == Some(0x08),
            "server must close oversized WS connection (EOF or Close opcode 0x08), got reply={reply:02x?}"
        );
    }

    #[tokio::test]
    async fn broadcast_endpoint_rejects_insane_and_coinbase_transactions() {
        use dcroxide_dcrec::secp256k1::PrivateKey;
        use dcroxide_txscript::SIG_HASH_ALL;
        use dcroxide_txscript::sign::{SignatureType, signature_script};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = &DcrNetwork::Mainnet.params().genesis_block;

        let priv_bytes = [0x42u8; 32];
        let pub_compressed = PrivateKey::from_bytes(&priv_bytes)
            .unwrap()
            .public_key()
            .serialize_compressed();
        let hash20 = hash160(&pub_compressed);
        let mut p2pkh = vec![OP_DUP, OP_HASH160, OP_DATA_20];
        p2pkh.extend_from_slice(&hash20);
        p2pkh.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);

        let cb1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![1, 2, 3, 4],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let fund_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1.tx_hash(),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: 200_000_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk1 = MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: genesis.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 0x0001,
                final_state: [0xaa; 6],
                voters: 5,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 40_960,
                bits: 0x1d00_ffff,
                sbits: 200_000_000,
                height: 1,
                size: 0,
                timestamp: genesis.header.timestamp + 300,
                nonce: 1,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions: vec![cb1.clone(), fund_tx.clone()],
            stransactions: Vec::new(),
        };
        store
            .connect_blocks_batch(&[(0, genesis), (1, &blk1)])
            .unwrap();

        let state = test_state(store, DcrNetwork::Mainnet, NetworkSnapshot::default());
        let broadcaster = Arc::clone(&state.broadcaster);
        let mempool = Arc::clone(&state.mempool);
        let app = build_router_with_config(
            state,
            RateLimitConfig {
                broadcast_burst: 10.0,
                ..RateLimitConfig::default()
            },
        );

        let post_tx = |tx: &MsgTx| {
            let app = app.clone();
            let raw_hex = hex::encode(tx.serialize());
            async move {
                app.oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/tools/broadcast")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(format!(r#"{{"hex":"{raw_hex}"}}"#)))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        };

        // 1. Empty-output transaction must be rejected with 400 Bad Request.
        let empty_out = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x11; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 100_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![0x51],
            }],
            tx_out: Vec::new(),
            lock_time: 0,
            expiry: 0,
        };
        let resp = post_tx(&empty_out).await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "empty-output tx must not be broadcast"
        );
        assert!(broadcaster.get_queued(&empty_out.tx_hash()).is_none());

        // 2. Coinbase transaction must be rejected with 400 Bad Request.
        let coinbase = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![1, 2, 3, 4],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let resp = post_tx(&coinbase).await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "coinbase tx must not be broadcast"
        );

        // 3. Missing UTXO must be rejected with 400 Bad Request.
        let missing_utxo_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x33; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: 99_990_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let resp = post_tx(&missing_utxo_tx).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(broadcaster.get_queued(&missing_utxo_tx.tx_hash()).is_none());

        // 4. Prefix-pinning attack (real unspent UTXO, dummy signature_script) must be rejected with 400.
        let mut valid_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: fund_tx.tx_hash(),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 200_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: 199_990_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let resp = post_tx(&valid_tx).await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "bogus witness must not pin txid in broadcaster or mempool"
        );
        assert!(broadcaster.get_queued(&valid_tx.tx_hash()).is_none());
        assert!(!mempool.contains(&valid_tx.tx_hash()));

        // 5. Properly signed regular transaction spending active UTXO succeeds and enters mempool immediately.
        let sig_script = signature_script(
            &valid_tx,
            0,
            &p2pkh,
            SIG_HASH_ALL,
            &priv_bytes,
            SignatureType::EcdsaSecp256k1,
            true,
        )
        .unwrap();
        valid_tx.tx_in[0].signature_script = sig_script;

        let resp = post_tx(&valid_tx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(broadcaster.get_queued(&valid_tx.tx_hash()).is_some());
        assert!(mempool.contains(&valid_tx.tx_hash()));
    }

    #[tokio::test]
    async fn download_csv_keeps_six_columns_for_amounts_over_one_thousand_dcr() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = &DcrNetwork::Mainnet.params().genesis_block;
        let priv_bytes = [0x55u8; 32];
        let pub_compressed = dcroxide_dcrec::secp256k1::PrivateKey::from_bytes(&priv_bytes)
            .unwrap()
            .public_key()
            .serialize_compressed();
        let hash20 = hash160(&pub_compressed);
        let alice =
            new_address_pub_key_hash_ecdsa_secp256k1_v0(&hash20, DcrNetwork::Mainnet.params())
                .unwrap()
                .encode();
        let mut p2pkh = vec![OP_DUP, OP_HASH160, OP_DATA_20];
        p2pkh.extend_from_slice(&hash20);
        p2pkh.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);

        let cb = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 150_000_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![1, 2, 3, 4],
            }],
            tx_out: vec![TxOut {
                value: 150_000_000_000, // 1,500.00000000 DCR
                version: 0,
                pk_script: p2pkh,
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk1 = MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: genesis.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 0x0001,
                final_state: [0; 6],
                voters: 0,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 0,
                bits: 0x1d00_ffff,
                sbits: 200_000_000,
                height: 1,
                size: 0,
                timestamp: genesis.header.timestamp + 300,
                nonce: 1,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions: vec![cb],
            stransactions: Vec::new(),
        };
        store
            .connect_blocks_batch(&[(0, genesis), (1, &blk1)])
            .unwrap();

        let app = build_router(test_state(
            store,
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        ));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/download/address/{alice}.csv"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let csv = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2, "expected header + 1 row: {csv}");
        for line in &lines {
            assert_eq!(
                line.split(',').count(),
                6,
                "CSV row split into != 6 columns due to unquoted comma: {line}"
            );
        }
        let cols: Vec<&str> = lines[1].split(',').collect();
        assert_eq!(cols[4], "150000000000");
        assert_eq!(cols[5], "+1500.00000000");
    }

    #[tokio::test]
    async fn disapproved_regular_tx_reports_unconfirmed_and_not_unspent() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = &DcrNetwork::Mainnet.params().genesis_block;

        let cb1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![1, 2, 3, 4],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let cb1_txid = cb1.tx_hash().to_string();
        let blk1 = MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: genesis.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 0x0001,
                final_state: [0; 6],
                voters: 0,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 0,
                bits: 0x1d00_ffff,
                sbits: 200_000_000,
                height: 1,
                size: 0,
                timestamp: genesis.header.timestamp + 300,
                nonce: 1,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions: vec![cb1],
            stransactions: Vec::new(),
        };
        let cb2 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 2_000_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![2, 2, 3, 4],
            }],
            tx_out: vec![TxOut {
                value: 2_000_000_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk2 = MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: blk1.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 0x0000, // Disapproves blk1's regular tree
                final_state: [0; 6],
                voters: 5,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 0,
                bits: 0x1d00_ffff,
                sbits: 200_000_000,
                height: 2,
                size: 0,
                timestamp: genesis.header.timestamp + 600,
                nonce: 2,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions: vec![cb2],
            stransactions: Vec::new(),
        };
        store
            .connect_blocks_batch(&[(0, genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let app = build_router(test_state(
            store,
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        ));

        let api_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/tx/{cb1_txid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(api_resp.status(), StatusCode::OK);
        let api_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(api_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(api_json["disapproved"].as_bool(), Some(true));
        assert_eq!(
            api_json["confirmed"].as_bool(),
            Some(false),
            "disapproved regular tx must not report confirmed=true"
        );

        let html_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/tx/{cb1_txid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_resp.status(), StatusCode::OK);
        let html = String::from_utf8(
            axum::body::to_bytes(html_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            !html.contains(">Unspent<"),
            "disapproved regular tx outputs must not render Unspent badges"
        );
        assert!(
            !html.contains(">conf<"),
            "disapproved regular tx must not display positive confirmation count"
        );
    }

    #[tokio::test]
    async fn ipv6_node_search_and_list_links_percent_encode_uri_components() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let v6_node = NetworkNode {
            key: "[2606:4700::1]:9108".to_string(),
            host: "2606:4700::1".to_string(),
            port: 9108,
            net_type: "ipv6".to_string(),
            user_agent: "/dcrd:2.1.7/".to_string(),
            protocol_version: 12,
            services: 1,
            is_full_node: true,
            start_height: 950_000,
            latency_ms: 18,
            country_code: "US".to_string(),
            country_name: "United States".to_string(),
            city: "San Francisco".to_string(),
            lat: 37.77,
            lon: -122.41,
            asn: "AS13335".to_string(),
            first_seen: 1_750_000_000,
            last_seen: 1_750_000_000,
            last_success: 1_750_000_000,
        };
        let snapshot = NetworkSnapshot {
            summary: NetworkSummary {
                total_reachable: 1,
                total_discovered: 1,
                full_node_count: 1,
                ipv6_count: 1,
                ..Default::default()
            },
            nodes: vec![v6_node],
        };
        let app = build_router(test_state(store, DcrNetwork::Mainnet, snapshot));

        // 1. `/search?q=2606:4700::1` Location header must parse as a valid RFC 3986 http::Uri
        //    and resolve to HTTP 200 on `/map/node/{key}`.
        let search_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/search?q=2606%3A4700%3A%3A1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(search_resp.status().is_redirection());
        let loc = search_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(loc, "/map/node/%5B2606%3A4700%3A%3A1%5D%3A9108");
        let parsed_uri: axum::http::Uri = loc
            .parse()
            .expect("search Location header for IPv6 node must be a valid RFC 3986 URI");
        let detail_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(parsed_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(detail_resp.status(), StatusCode::OK);

        // 2. `/map/nodes` HTML links must percent-encode `[` and `]` in node hrefs and `&` in filter_q.
        let list_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/map/nodes?q=%5B2606")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let html = String::from_utf8(
            axum::body::to_bytes(list_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            !html.contains(r#"href="/map/node/[2606:4700::1]:9108""#),
            "map_nodes.html emitted unencoded IPv6 brackets in href"
        );
        assert!(html.contains(r#"href="/map/node/%5B2606%3A4700%3A%3A1%5D%3A9108""#));

        let amp_resp = app
            .oneshot(
                Request::builder()
                    .uri("/map/nodes?q=foo%26bar")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(amp_resp.status(), StatusCode::OK);
        let amp_html = String::from_utf8(
            axum::body::to_bytes(amp_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            amp_html.contains("q=foo%26bar"),
            "map_nodes.html filter links must preserve percent-encoded '&' in filter_q"
        );
    }

    #[tokio::test]
    async fn dcrdata_and_insight_compat_endpoints_cors_and_disapproval() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = &DcrNetwork::Mainnet.params().genesis_block;

        let priv_bytes = [0x55u8; 32];
        let pub_compressed = dcroxide_dcrec::secp256k1::PrivateKey::from_bytes(&priv_bytes)
            .unwrap()
            .public_key()
            .serialize_compressed();
        let hash20 = hash160(&pub_compressed);
        let alice =
            new_address_pub_key_hash_ecdsa_secp256k1_v0(&hash20, DcrNetwork::Mainnet.params())
                .unwrap()
                .encode();
        let mut p2pkh = vec![OP_DUP, OP_HASH160, OP_DATA_20];
        p2pkh.extend_from_slice(&hash20);
        p2pkh.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);

        let cb1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![1, 2, 3, 4],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let spend1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1.tx_hash(),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: vec![0x51],
            }],
            tx_out: vec![
                TxOut {
                    value: 2_999_990_000,
                    version: 0,
                    pk_script: p2pkh.clone(),
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef],
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let blk1 = MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: genesis.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 0x0001,
                final_state: [0xaa; 6],
                voters: 5,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 40_960,
                bits: 0x1d00_ffff,
                sbits: 200_000_000,
                height: 1,
                size: 0,
                timestamp: genesis.header.timestamp + 300,
                nonce: 1,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions: vec![cb1.clone(), spend1.clone()],
            stransactions: Vec::new(),
        };
        let blk2_approve = MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: blk1.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 0x0001,
                final_state: [0xbb; 6],
                voters: 5,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 40_960,
                bits: 0x1d00_ffff,
                sbits: 200_000_000,
                height: 2,
                size: 0,
                timestamp: genesis.header.timestamp + 600,
                nonce: 2,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions: Vec::new(),
            stransactions: Vec::new(),
        };
        store
            .connect_blocks_batch(&[(0, genesis), (1, &blk1), (2, &blk2_approve)])
            .unwrap();

        let app = build_router(test_state(
            Arc::clone(&store),
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        ));

        // 1. CORS OPTIONS preflight on /insight/api/tx/send
        let preflight = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/insight/api/tx/send")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );

        // 2. Native Go dcrdata /api/block/best/height & /hash
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/block/best/height")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        let height_txt = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(height_txt, "2");

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/block/best/hash")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let hash_txt = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(hash_txt, blk2_approve.block_hash().to_string());

        // 3. /api/block/{idx}/header, /api/block/hash/{hash}/verbose, /api/block/hash/{hash}/tx
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/block/2/header")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let hdr: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(hdr["votebits"].as_u64(), Some(1));
        assert_eq!(
            hdr["previousblockhash"].as_str(),
            Some(blk1.block_hash().to_string().as_str())
        );

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/block/hash/{}/verbose", blk1.block_hash()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let verbose: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            verbose["nextblockhash"].as_str(),
            Some(blk2_approve.block_hash().to_string().as_str())
        );
        assert_eq!(verbose["tx"].as_array().map(Vec::len), Some(2));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/block/hash/{}/tx", blk1.block_hash()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let btx: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(btx["tx"].as_array().map(Vec::len), Some(2));
        assert_eq!(btx["stx"].as_array().map(Vec::len), Some(0));

        // 4. Native /api/tx/{txid} includes output script version and OP_RETURN asm
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/tx/{}", spend1.tx_hash()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let tx_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(tx_json["confirmations"].as_i64(), Some(2));
        assert_eq!(tx_json["tree"].as_i64(), Some(0));
        assert_eq!(tx_json["type"].as_str(), Some("regular"));
        assert_eq!(tx_json["vout"][0]["version"].as_u64(), Some(0));
        assert_eq!(tx_json["vout"][1]["version"].as_u64(), Some(0));
        assert_eq!(
            tx_json["vout"][1]["scriptPubKey"]["type"].as_str(),
            Some("nulldata")
        );
        assert_eq!(
            tx_json["vout"][1]["scriptPubKey"]["asm"].as_str(),
            Some("OP_RETURN deadbeef")
        );

        // Optional ?spends=true on /api/tx/{txid}
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/tx/{}?spends=true", cb1.tx_hash()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cb_spends: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cb_spends["vout"][0]["spend"]["hash"].as_str(),
            Some(spend1.tx_hash().to_string().as_str())
        );
        assert_eq!(cb_spends["vout"][0]["spend"]["vin_index"].as_u64(), Some(0));

        // 5. Insight /insight/api/addr/{address}, /{balance,utxo}, /tx, /rawtx, /estimatefee, /tx/send
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/insight/api/addr/{alice}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let addr_info: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(addr_info["balanceSat"].as_u64(), Some(2_999_990_000));
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/insight/api/addr/{alice}/balance"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bal: u64 = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bal, 2_999_990_000);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/insight/api/addr/{alice}/utxo"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let utxos: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(utxos.as_array().map(Vec::len), Some(1));
        assert_eq!(utxos[0]["satoshis"].as_u64(), Some(2_999_990_000));
        assert_eq!(utxos[0]["atoms"].as_u64(), Some(2_999_990_000));
        assert_eq!(utxos[0]["confirmations"].as_i64(), Some(2));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/insight/api/tx/{}", cb1.tx_hash()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cb_insight: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cb_insight["vout"][0]["spentTxId"].as_str(),
            Some(spend1.tx_hash().to_string().as_str())
        );
        assert_eq!(cb_insight["isCoinBase"].as_bool(), Some(true));
        assert_eq!(cb_insight["vout"][0]["value"].as_f64(), Some(30.0));
        assert_eq!(cb_insight["vout"][0]["spentIndex"].as_u64(), Some(0));
        assert_eq!(cb_insight["vout"][0]["spentHeight"].as_i64(), Some(1));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/insight/api/tx/{}", spend1.tx_hash()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let spend_insight: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(spend_insight["vout"][0]["value"].as_f64(), Some(29.9999));
        assert!(spend_insight["vout"][0]["spentTxId"].is_null());

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/insight/api/rawtx/{}", spend1.tx_hash()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let rawtx_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            rawtx_json["rawtx"].as_str(),
            Some(hex::encode(spend1.serialize()).as_str())
        );

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/insight/api/utils/estimatefee?nbBlocks=6")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let fee_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(fee_json["6"].as_f64(), Some(0.0001));

        // Broadcast via POST /insight/api/tx/send (signed spend of spend1's unspent output 0)
        let mut spend2 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: spend1.tx_hash(),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 2_999_990_000,
                block_height: 1,
                block_index: 1,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: 2_999_980_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        // Bogus witness must fail with 400 Bad Request
        let bogus_hex = hex::encode(spend2.serialize());
        let bogus_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/insight/api/tx/send")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"rawtx":"{bogus_hex}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bogus_resp.status(), StatusCode::BAD_REQUEST);

        spend2.tx_in[0].signature_script = dcroxide_txscript::sign::signature_script(
            &spend2,
            0,
            &p2pkh,
            dcroxide_txscript::SIG_HASH_ALL,
            &priv_bytes,
            dcroxide_txscript::sign::SignatureType::EcdsaSecp256k1,
            true,
        )
        .unwrap();
        let relay_hex = hex::encode(spend2.serialize());
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/insight/api/tx/send")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"rawtx":"{relay_hex}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let sent_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            sent_json["txid"].as_str(),
            Some(spend2.tx_hash().to_string().as_str())
        );

        // Read-after-write mempool check must return 200 OK with confirmations: 0 immediately
        let mp_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/insight/api/tx/{}", spend2.tx_hash()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mp_resp.status(), StatusCode::OK);
        let mp_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(mp_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(mp_json["confirmations"].as_i64(), Some(0));

        // 6. Stakeholder regular-tree disapproval (vote_bits = 0x0000 at child block)
        let dir2 = tempdir().unwrap();
        let store2 =
            Arc::new(ChainStore::open(dir2.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let blk2_disapprove = MsgBlock {
            header: BlockHeader {
                vote_bits: 0x0000,
                nonce: 3,
                ..blk2_approve.header
            },
            transactions: Vec::new(),
            stransactions: Vec::new(),
        };
        store2
            .connect_blocks_batch(&[(0, genesis), (1, &blk1), (2, &blk2_disapprove)])
            .unwrap();
        let app2 = build_router(test_state(
            store2,
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        ));

        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/block/hash/{}/verbose",
                        blk2_disapprove.block_hash()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let dis_verbose: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dis_verbose["votebits"].as_u64(), Some(0));

        // Disapproved regular tx (not in mempool) reports confirmations = -1, not 0 or >= 1.
        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/tx/{}", spend1.tx_hash()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let dis_tx: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dis_tx["confirmations"].as_i64(), Some(-1));

        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/insight/api/addr/{alice}/utxo"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let dis_utxos: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dis_utxos.as_array().map(Vec::len), Some(0));

        let resp = app2
            .oneshot(
                Request::builder()
                    .uri(format!("/insight/api/addr/{alice}/balance"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let dis_bal: u64 = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dis_bal, 0);
    }

    #[tokio::test]
    async fn websocket_endpoint_closes_cleanly_on_shutdown() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let app = build_router(test_state_with_shutdown(
            store,
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
            shutdown_rx.clone(),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stop_rx = shutdown_rx;
        let server_handle = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*stop_rx.borrow_and_update() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let hello_end = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "server closed before sending hello");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&buf[..hdr_end]);
                    assert!(
                        headers.starts_with("HTTP/1.1 101"),
                        "expected 101, got {headers}"
                    );
                    let ws = &buf[hdr_end + 4..];
                    if ws.len() >= 2 {
                        let len_byte = (ws[1] & 0x7f) as usize;
                        let (hdr_len, payload_len) = if len_byte < 126 {
                            (2, len_byte)
                        } else if len_byte == 126 && ws.len() >= 4 {
                            (4, u16::from_be_bytes([ws[2], ws[3]]) as usize)
                        } else {
                            continue;
                        };
                        if ws.len() >= hdr_len + payload_len {
                            let payload = &ws[hdr_len..hdr_len + payload_len];
                            let text = std::str::from_utf8(payload).unwrap();
                            assert!(
                                text.contains("\"hello\""),
                                "expected hello frame, got {text}"
                            );
                            return hdr_end + 4 + hdr_len + payload_len;
                        }
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for initial hello frame");

        // Trigger shutdown while the WebSocket client remains open and idle.
        shutdown_tx.send(true).unwrap();

        let server_res = tokio::time::timeout(Duration::from_secs(1), server_handle)
            .await
            .expect("axum::serve must finish graceful shutdown within 1s with an open /ws client")
            .expect("server task panicked");
        assert!(
            server_res.is_ok(),
            "axum::serve returned error: {server_res:?}"
        );

        let mut trailing = buf[hello_end..].to_vec();
        if trailing.is_empty() {
            let n = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut tmp))
                .await
                .expect("timed out waiting for close frame or EOF")
                .unwrap();
            trailing.extend_from_slice(&tmp[..n]);
        }
        assert!(
            trailing.is_empty() || (trailing[0] & 0x0f) == 0x08,
            "expected WebSocket Close frame (opcode 0x8) or EOF, got {trailing:02x?}"
        );
    }

    #[tokio::test]
    async fn websocket_endpoint_sends_periodic_ping_keepalive() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let app = build_router_with_config(
            test_state_with_shutdown(
                store,
                DcrNetwork::Mainnet,
                NetworkSnapshot::default(),
                shutdown_rx.clone(),
            ),
            RateLimitConfig {
                ws_ping_interval: Duration::from_millis(80),
                ..RateLimitConfig::default()
            },
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stop_rx = shutdown_rx;
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*stop_rx.borrow_and_update() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let hello_end = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "server closed before sending hello");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let ws = &buf[hdr_end + 4..];
                    if ws.len() >= 2 {
                        let len_byte = (ws[1] & 0x7f) as usize;
                        let (hdr_len, payload_len) = if len_byte < 126 {
                            (2, len_byte)
                        } else if len_byte == 126 && ws.len() >= 4 {
                            (4, u16::from_be_bytes([ws[2], ws[3]]) as usize)
                        } else {
                            continue;
                        };
                        if ws.len() >= hdr_len + payload_len {
                            let hello: serde_json::Value =
                                serde_json::from_slice(&ws[hdr_len..hdr_len + payload_len])
                                    .unwrap();
                            assert_eq!(hello["type"].as_str(), Some("hello"));
                            assert!(hello["indexed_height"].is_u64());
                            assert!(hello["header_height"].is_u64());
                            assert!(hello["syncing"].is_boolean());
                            return hdr_end + 4 + hdr_len + payload_len;
                        }
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for initial hello frame");

        let mut next_frame = buf[hello_end..].to_vec();
        if next_frame.len() < 2 {
            let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut tmp))
                .await
                .expect("timed out waiting for periodic WebSocket Ping keepalive")
                .unwrap();
            assert!(n > 0, "server closed before sending Ping frame");
            next_frame.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(
            next_frame[0] & 0x0f,
            0x09,
            "expected WebSocket Ping frame (opcode 0x9), got {next_frame:02x?}"
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), server_handle).await;
    }

    #[tokio::test]
    async fn websocket_enforces_per_ip_cap_and_closes_idle_no_pong_clients() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let app = build_router_with_config(
            test_state_with_shutdown(
                store,
                DcrNetwork::Mainnet,
                NetworkSnapshot::default(),
                shutdown_rx.clone(),
            ),
            RateLimitConfig {
                max_ws_per_ip: 1,
                ws_ping_interval: Duration::from_millis(40),
                ws_send_timeout: Duration::from_millis(40),
                ..RateLimitConfig::default()
            },
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stop_rx = shutdown_rx;
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*stop_rx.borrow_and_update() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        });

        let upgrade_req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );

        // First WS connection succeeds and holds the sole per-IP slot.
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(upgrade_req.as_bytes()).await.unwrap();
        let mut buf1 = [0u8; 512];
        let n1 = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf1))
            .await
            .unwrap()
            .unwrap();
        assert!(
            buf1[..n1].starts_with(b"HTTP/1.1 101"),
            "first /ws upgrade must succeed, got: {:?}",
            String::from_utf8_lossy(&buf1[..n1])
        );

        // Second concurrent WS connection from same IP must be rejected with 429.
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(upgrade_req.as_bytes()).await.unwrap();
        let mut buf2 = [0u8; 512];
        let n2 = tokio::time::timeout(Duration::from_secs(2), s2.read(&mut buf2))
            .await
            .unwrap()
            .unwrap();
        assert!(
            buf2[..n2].starts_with(b"HTTP/1.1 429"),
            "second /ws upgrade exceeding max_ws_per_ip must return 429, got: {:?}",
            String::from_utf8_lossy(&buf2[..n2])
        );

        // Ignoring server Pings on s1 must cause the server to close s1 after liveness deadline.
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            let mut tmp = [0u8; 256];
            loop {
                match s1.read(&mut tmp).await {
                    Ok(0) | Err(_) => return true,
                    Ok(_) => {}
                }
            }
        })
        .await
        .expect("idle WS client that never sends Pong must be closed by server");
        assert!(closed);

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), server_handle).await;
    }

    #[tokio::test]
    async fn raw_tx_decode_and_broadcast_enforce_pre_decode_size_cap_and_reject_double_spends() {
        use dcroxide_txscript::SIG_HASH_ALL;
        use dcroxide_txscript::sign::{SignatureType, signature_script};
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = &DcrNetwork::Mainnet.params().genesis_block;

        let priv_bytes = [0x44u8; 32];
        let pub_compressed = dcroxide_dcrec::secp256k1::PrivateKey::from_bytes(&priv_bytes)
            .unwrap()
            .public_key()
            .serialize_compressed();
        let hash20 = hash160(&pub_compressed);
        let mut p2pkh = vec![OP_DUP, OP_HASH160, OP_DATA_20];
        p2pkh.extend_from_slice(&hash20);
        p2pkh.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);

        let cb1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![0x01, 0x01, 0x02, 0x03],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let fund_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1.tx_hash(),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: 200_000_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk1 = MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: genesis.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 0x0001,
                final_state: [0; 6],
                voters: 5,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 40_960,
                bits: 0x1d00_ffff,
                sbits: 200_000_000,
                height: 1,
                size: 0,
                timestamp: genesis.header.timestamp + 300,
                nonce: 1,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions: vec![cb1, fund_tx.clone()],
            stransactions: Vec::new(),
        };
        store
            .connect_blocks_batch(&[(0, genesis), (1, &blk1)])
            .unwrap();

        // 1. Pre-decode hex size guard catches > 8 MiB non-hex payload as TooLarge before hex::decode.
        let oversized = "z".repeat(crate::state::MAX_RAW_TX_BYTES * 2 + 2);
        assert_eq!(
            crate::state::decode_raw_tx_hex(&oversized, false),
            Err(crate::state::RawTxDecodeError::TooLarge)
        );

        // 2. Conflicting double-spend submitted via `/api/v1/tools/broadcast` and `/insight/api/tx/send`
        //    must be rejected with 400 and must NOT be queued in `broadcaster`.
        let state = test_state(store, DcrNetwork::Mainnet, NetworkSnapshot::default());
        let broadcaster = Arc::clone(&state.broadcaster);
        let app = build_router_with_config(
            state,
            RateLimitConfig {
                broadcast_burst: 10.0,
                ..RateLimitConfig::default()
            },
        );

        let mut tx_a = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: fund_tx.tx_hash(),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 200_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 199_990_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        tx_a.tx_in[0].signature_script = signature_script(
            &tx_a,
            0,
            &p2pkh,
            SIG_HASH_ALL,
            &priv_bytes,
            SignatureType::EcdsaSecp256k1,
            true,
        )
        .unwrap();

        let mut tx_b = MsgTx {
            tx_out: vec![TxOut {
                value: 199_980_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            ..tx_a.clone()
        };
        tx_b.tx_in[0].signature_script = signature_script(
            &tx_b,
            0,
            &p2pkh,
            SIG_HASH_ALL,
            &priv_bytes,
            SignatureType::EcdsaSecp256k1,
            true,
        )
        .unwrap();

        let resp_a = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/broadcast")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "hex": hex::encode(tx_a.serialize()) }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_a.status(), StatusCode::OK);
        assert!(broadcaster.get_queued(&tx_a.tx_hash()).is_some());

        let resp_b = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/insight/api/tx/send")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "rawtx": hex::encode(tx_b.serialize()) }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_b.status(), StatusCode::BAD_REQUEST);
        assert!(
            broadcaster.get_queued(&tx_b.tx_hash()).is_none(),
            "conflicting double-spend must not be queued in broadcaster"
        );
    }

    #[tokio::test]
    async fn spv_headers_and_block_binary_endpoints_round_trip() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 32 * 1024 * 1024).unwrap());
        let genesis = DcrNetwork::Mainnet.params().genesis_block.clone();
        let genesis_hash = genesis.header.block_hash();
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();

        let app = build_router(test_state(
            Arc::clone(&store),
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        ));

        // 1. Fetch binary headers batch
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/spv/headers.bin?from=0&count=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        assert_eq!(
            resp.headers()
                .get("x-header-count")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let hdr_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(hdr_bytes.len(), 180);
        let (decoded_hdr, consumed) = BlockHeader::from_bytes(&hdr_bytes).unwrap();
        assert_eq!(consumed, 180);
        assert_eq!(decoded_hdr.block_hash(), genesis_hash);

        // 2. Fetch raw block by hash with .bin suffix
        let resp_blk = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/spv/block/{genesis_hash}.bin"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_blk.status(), StatusCode::OK);
        let blk_bytes = axum::body::to_bytes(resp_blk.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let (decoded_blk, _) = MsgBlock::from_bytes(&blk_bytes).unwrap();
        assert_eq!(decoded_blk.header.block_hash(), genesis_hash);

        // 3. Reject invalid dcrtime / politeia proxy paths and test CORS preflight
        let bad_dcrtime = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/dcrtime/evil")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_dcrtime.status(), StatusCode::BAD_REQUEST);

        let bad_pi = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/politeia/admin/secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_pi.status(), StatusCode::BAD_REQUEST);

        let preflight = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/spv/headers.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
    }

    #[test]
    fn ws_p2p_wire_frame_allowlist_and_proxy_validators() {
        use dcroxide_wire::{
            CurrencyNet, InvType, InvVect, Message as WireMessage, MsgGetCFsV2, MsgGetData,
            MsgMixPairReq, MsgVersion, PROTOCOL_VERSION, write_message,
        };

        let net = CurrencyNet::MAIN_NET;
        let pver = PROTOCOL_VERSION;

        let allowed_cf = write_message(
            &WireMessage::GetCFsV2(MsgGetCFsV2 {
                start_hash: Hash::ZERO,
                end_hash: Hash::ZERO,
            }),
            pver,
            net,
        )
        .unwrap();
        assert!(spv::decode_and_validate_client_frame(&allowed_cf, pver, net).is_ok());

        let allowed_mix = write_message(
            &WireMessage::MixPairReq(MsgMixPairReq {
                signature: [0u8; 64],
                identity: [0u8; 33],
                expiry: 1000,
                mix_amount: 1 << 20,
                script_class: "P2PKH-v0".to_string(),
                tx_version: 1,
                lock_time: 0,
                message_count: 1,
                input_value: 1 << 20,
                utxos: Vec::new(),
                change: None,
                flags: 0,
                pairing_flags: 0,
            }),
            pver,
            net,
        )
        .unwrap();
        assert!(spv::decode_and_validate_client_frame(&allowed_mix, pver, net).is_ok());

        let allowed_getdata = write_message(
            &WireMessage::GetData(MsgGetData {
                inv_list: vec![InvVect {
                    inv_type: InvType::MIX,
                    hash: Hash::ZERO,
                }],
            }),
            pver,
            net,
        )
        .unwrap();
        assert!(spv::decode_and_validate_client_frame(&allowed_getdata, pver, net).is_ok());

        // Reject forbidden wire commands (e.g. Version, GetAddr, FilteredBlock GetData)
        let denied_ver =
            write_message(&WireMessage::Version(MsgVersion::default()), pver, net).unwrap();
        assert!(spv::decode_and_validate_client_frame(&denied_ver, pver, net).is_err());

        let denied_filtered = write_message(
            &WireMessage::GetData(MsgGetData {
                inv_list: vec![InvVect {
                    inv_type: InvType::FILTERED_BLOCK,
                    hash: Hash::ZERO,
                }],
            }),
            pver,
            net,
        )
        .unwrap();
        assert!(spv::decode_and_validate_client_frame(&denied_filtered, pver, net).is_err());

        assert!(spv::decode_and_validate_client_frame(b"not-decred", pver, net).is_err());

        assert_eq!(
            spv::resolve_dcrtime_upstream("timestamp", false).as_deref(),
            Some("https://time.decred.org:49152/v2/timestamp/batch")
        );
        assert_eq!(
            spv::resolve_dcrtime_upstream("verify", true).as_deref(),
            Some("https://time-testnet.decred.org:59152/v2/verify/batch")
        );
        assert!(spv::resolve_dcrtime_upstream("other", false).is_none());

        assert_eq!(
            spv::resolve_politeia_upstream("records/v1/inventory", false).as_deref(),
            Some("https://proposals.decred.org/api/records/v1/inventory")
        );
        assert!(spv::resolve_politeia_upstream("records/v1/../../etc/passwd", false).is_none());
        assert!(spv::resolve_politeia_upstream("www/v1/login", false).is_none());
    }

    #[tokio::test]
    async fn ws_p2p_closes_silent_no_pong_and_pong_only_idle_clients() {
        use dcrdata_crawler::{NetworkNode, NetworkSummary};
        use dcroxide_wire::{
            MESSAGE_HEADER_SIZE, Message as WireMessage, MsgVersion, NetAddress, PROTOCOL_VERSION,
            ServiceFlag, read_message, read_message_header, write_message,
        };
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let p2p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2p_addr = p2p_listener.local_addr().unwrap();
        let net = DcrNetwork::Simnet.currency_net();
        let _mock_peer = tokio::spawn(async move {
            while let Ok((mut sock, _)) = p2p_listener.accept().await {
                tokio::spawn(async move {
                    let mut hdr_buf = [0u8; MESSAGE_HEADER_SIZE];
                    if sock.read_exact(&mut hdr_buf).await.is_err() {
                        return;
                    }
                    let Ok(hdr) = read_message_header(&hdr_buf, PROTOCOL_VERSION, net) else {
                        return;
                    };
                    let mut frame = vec![0u8; MESSAGE_HEADER_SIZE + hdr.payload_len as usize];
                    frame[..MESSAGE_HEADER_SIZE].copy_from_slice(&hdr_buf);
                    if hdr.payload_len > 0
                        && sock
                            .read_exact(&mut frame[MESSAGE_HEADER_SIZE..])
                            .await
                            .is_err()
                    {
                        return;
                    }
                    let Ok((WireMessage::Version(v), _)) =
                        read_message(&frame, PROTOCOL_VERSION, net)
                    else {
                        return;
                    };
                    let reply_ver = write_message(
                        &WireMessage::Version(MsgVersion {
                            protocol_version: PROTOCOL_VERSION as i32,
                            services: ServiceFlag::NODE_NETWORK,
                            timestamp: v.timestamp,
                            addr_you: NetAddress::default(),
                            addr_me: NetAddress::default(),
                            nonce: v.nonce.wrapping_add(1),
                            user_agent: "/dcrd:2.1.7/".into(),
                            last_block: 10,
                            disable_relay_tx: false,
                        }),
                        PROTOCOL_VERSION,
                        net,
                    )
                    .unwrap();
                    let reply_ack =
                        write_message(&WireMessage::VerAck, PROTOCOL_VERSION, net).unwrap();
                    let _ = sock.write_all(&reply_ver).await;
                    let _ = sock.write_all(&reply_ack).await;
                    let _ = sock.flush().await;
                    let mut sink = [0u8; 512];
                    while let Ok(n) = sock.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });

        let snap = NetworkSnapshot {
            summary: NetworkSummary {
                total_reachable: 1,
                total_discovered: 1,
                full_node_count: 1,
                ipv4_count: 1,
                ..NetworkSummary::default()
            },
            nodes: vec![NetworkNode {
                key: p2p_addr.to_string(),
                host: p2p_addr.ip().to_string(),
                port: p2p_addr.port(),
                net_type: "ipv4".into(),
                user_agent: "/dcrd:2.1.7/".into(),
                protocol_version: PROTOCOL_VERSION as i32,
                services: ServiceFlag::NODE_NETWORK.0,
                is_full_node: true,
                start_height: 10,
                latency_ms: 1,
                country_code: String::new(),
                country_name: String::new(),
                city: String::new(),
                lat: 0.0,
                lon: 0.0,
                asn: String::new(),
                first_seen: 1,
                last_seen: 1,
                last_success: 1,
            }],
        };

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let app = build_router_with_config(
            test_state_with_shutdown(store, DcrNetwork::Simnet, snap, shutdown_rx.clone()),
            RateLimitConfig {
                max_ws_per_ip: 1,
                ws_ping_interval: Duration::from_millis(40),
                ws_send_timeout: Duration::from_millis(40),
                p2p_ws_idle_timeout: Duration::from_millis(220),
                ..RateLimitConfig::default()
            },
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stop_rx = shutdown_rx;
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*stop_rx.borrow_and_update() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        });

        let upgrade_req = format!(
            "GET /ws/p2p HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );

        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(upgrade_req.as_bytes()).await.unwrap();
        let mut ready_buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut tmp = [0u8; 512];
            loop {
                let n = s1.read(&mut tmp).await.unwrap();
                assert!(n > 0, "server closed before sending /ws/p2p ready frame");
                ready_buf.extend_from_slice(&tmp[..n]);
                if String::from_utf8_lossy(&ready_buf).contains("\"ready\"") {
                    break;
                }
            }
        })
        .await
        .expect("timed out waiting for /ws/p2p ready frame");

        // 1. Silent client ignoring server Ping frames must be closed after liveness deadline (~120ms).
        let closed = tokio::time::timeout(Duration::from_millis(600), async {
            let mut tmp = [0u8; 256];
            loop {
                match s1.read(&mut tmp).await {
                    Ok(0) | Err(_) => return true,
                    Ok(_) => {}
                }
            }
        })
        .await
        .expect(
            "silent /ws/p2p client that ignores Ping frames must be closed within liveness deadline",
        );
        assert!(closed);
        drop(s1);
        tokio::time::sleep(Duration::from_millis(25)).await;

        // 2. Client that answers every server Ping with a masked RFC 6455 Pong (0x8a, 0x80, mask=0)
        //    but sends zero binary P2P frames must still be closed at p2p_ws_idle_timeout (~220ms),
        //    proving Pong keepalives no longer reset the P2P session idle timer.
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(upgrade_req.as_bytes()).await.unwrap();
        let mut ready2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut tmp = [0u8; 512];
            loop {
                let n = s2.read(&mut tmp).await.unwrap();
                assert!(n > 0, "second /ws/p2p upgrade must acquire freed IP slot");
                ready2.extend_from_slice(&tmp[..n]);
                if String::from_utf8_lossy(&ready2).contains("\"ready\"") {
                    break;
                }
            }
        })
        .await
        .expect("timed out waiting for second /ws/p2p ready frame");

        let pong_closed = tokio::time::timeout(Duration::from_millis(800), async {
            let mut tmp = [0u8; 256];
            loop {
                match s2.read(&mut tmp).await {
                    Ok(0) | Err(_) => return true,
                    Ok(n) => {
                        // Parse server WS frames sequentially (unmasked: 2-byte header for len < 126).
                        let mut pos = 0usize;
                        while pos + 2 <= n {
                            let opcode = tmp[pos] & 0x0f;
                            let plen = (tmp[pos + 1] & 0x7f) as usize;
                            if opcode == 0x09 {
                                // Empty masked client Pong frame (FIN|Pong = 0x8a, MASK|0 = 0x80, 4-byte zero mask)
                                let _ = s2.write_all(&[0x8a, 0x80, 0, 0, 0, 0]).await;
                            } else if opcode == 0x08 {
                                return true;
                            }
                            if plen >= 126 {
                                break;
                            }
                            pos += 2 + plen;
                        }
                    }
                }
            }
        })
        .await
        .expect("Pong-only /ws/p2p client sending no binary P2P frames must close at p2p_ws_idle_timeout");
        assert!(pong_closed);

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), server_handle).await;
    }

    #[tokio::test]
    async fn privacy_page_dashboard_and_api_render_mixing_stats() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Simnet, 16 * 1024 * 1024).unwrap());
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();

        let p2pkh = |h: [u8; 20]| {
            let mut s = vec![OP_DUP, OP_HASH160, OP_DATA_20];
            s.extend_from_slice(&h);
            s.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
            s
        };
        let alice = [0x91; 20];
        let bob = [0x92; 20];
        let carol = [0x93; 20];

        // Block 1: Coinbase creating three 20 DCR UTXOs (vout 1, 2, 3 after vout 0 height OP_RETURN).
        let make_cb_op_ret = |h: u32| {
            let mut s = vec![0x6a, 0x0c];
            s.extend_from_slice(&h.to_le_bytes());
            s.extend_from_slice(&[0u8; 8]);
            TxOut {
                value: 0,
                version: 0,
                pk_script: s,
            }
        };
        let mut cb1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 3,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 60_0000_0000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![1, 0, 0, 0],
            }],
            tx_out: vec![
                make_cb_op_ret(1),
                TxOut {
                    value: 20_0000_0000,
                    version: 0,
                    pk_script: p2pkh(alice),
                },
                TxOut {
                    value: 20_0000_0000,
                    version: 0,
                    pk_script: p2pkh(bob),
                },
                TxOut {
                    value: 20_0000_0000,
                    version: 0,
                    pk_script: p2pkh(carol),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let cb1_id = cb1.tx_hash();
        let blk1 = MsgBlock {
            header: BlockHeader {
                version: 9,
                prev_block: genesis.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 0x0001,
                final_state: [0; 6],
                voters: 0,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 100,
                bits: 0x207f_ffff,
                sbits: 5_0000_0000,
                height: 1,
                size: 0,
                timestamp: 1_700_000_000,
                nonce: 1,
                extra_data: [0; 32],
                stake_version: 11,
            },
            transactions: vec![cb1.clone()],
            stransactions: vec![],
        };

        // Block 2: CoinShuffle++ mix (4 x 2^30 = 42.94967296 DCR mixed + 2 change).
        let d30 = (1u64 << 30) as i64;
        let mix_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: [1u32, 2, 3]
                .into_iter()
                .map(|idx| TxIn {
                    previous_out_point: OutPoint {
                        hash: cb1_id,
                        index: idx,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 20_0000_0000,
                    block_height: 1,
                    block_index: 0,
                    signature_script: vec![0x51],
                })
                .collect(),
            tx_out: vec![
                TxOut {
                    value: d30,
                    version: 0,
                    pk_script: p2pkh(alice),
                },
                TxOut {
                    value: d30,
                    version: 0,
                    pk_script: p2pkh(bob),
                },
                TxOut {
                    value: d30,
                    version: 0,
                    pk_script: p2pkh(carol),
                },
                TxOut {
                    value: d30,
                    version: 0,
                    pk_script: p2pkh(alice),
                },
                TxOut {
                    value: 800_000_000,
                    version: 0,
                    pk_script: p2pkh(bob),
                },
                TxOut {
                    value: 905_022_704,
                    version: 0,
                    pk_script: p2pkh(carol),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let mix_txid = mix_tx.tx_hash();
        cb1.tx_in[0].signature_script = vec![2, 0, 0, 0];
        cb1.tx_out = vec![
            make_cb_op_ret(2),
            TxOut {
                value: 10_0001_0000,
                version: 0,
                pk_script: p2pkh(alice),
            },
        ];
        let blk2 = MsgBlock {
            header: BlockHeader {
                prev_block: blk1.block_hash(),
                height: 2,
                timestamp: 1_700_000_300,
                nonce: 2,
                ..blk1.header
            },
            transactions: vec![cb1, mix_tx],
            stransactions: vec![],
        };

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let app = build_router(test_state(
            store,
            DcrNetwork::Simnet,
            NetworkSnapshot::default(),
        ));

        // 1. Dashboard renders StakeShuffle summary panel and sidebar Privacy link.
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let dash_html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(dash_html.contains(r#"href="/privacy""#));
        assert!(dash_html.contains("StakeShuffle Privacy &amp; Mixing"));
        assert!(dash_html.contains("42.94"));

        // 2. /privacy renders KPIs, SVG charts, denomination table, and recent mix tx.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/privacy")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let priv_html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(priv_html.contains("Privacy &amp; StakeShuffle Mixing"));
        assert!(priv_html.contains("CoinShuffle++ Denomination Breakdown"));
        assert!(priv_html.contains("10.73741824"));
        assert!(priv_html.contains(&mix_txid.to_string()));
        assert!(priv_html.contains("Anonymity Set (Mixed Supply, DCR)"));

        // 3. /api/v1/privacy returns structured JSON with exact totals & 10 denominations.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/privacy")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let priv_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(priv_json["anonymity_set_atoms"], 4 * (1u64 << 30));
        assert_eq!(priv_json["mixed_utxo_count"], 4);
        assert_eq!(priv_json["total_mix_txs"], 1);
        assert_eq!(priv_json["denominations"].as_array().unwrap().len(), 10);
        assert_eq!(priv_json["recent_events"].as_array().unwrap().len(), 1);
        assert_eq!(priv_json["daily"].as_array().unwrap().len(), 1);

        // 4. /api/v1/status includes additive mixing fields.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let status_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(status_json["anonymity_set_atoms"], 4 * (1u64 << 30));
        assert_eq!(status_json["total_mix_txs"], 1);

        // 5. /tx/{mix_txid}, /api/v1/tx/{mix_txid}, /block/2, and /charts surface mixing metadata.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/tx/{mix_txid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let tx_html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(tx_html.contains("StakeShuffle Mixing Metadata"));
        assert!(tx_html.contains("CoinShuffle++"));
        assert!(tx_html.contains("badge-cyan\">Mixed<"));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/tx/{mix_txid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let tx_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(tx_json["mixing"]["kind"], "coinshuffle");
        assert_eq!(tx_json["mixing"]["mix_count"], 4);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/block/2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let blk_html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(blk_html.contains("CoinShuffle++"));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/charts")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let charts_html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(charts_html.contains("Anonymity Set (Mixed Supply, DCR)"));
        assert!(charts_html.contains("Daily Mixed Volume (DCR)"));
    }

    #[tokio::test]
    async fn raw_tx_post_routes_accept_over_1mib_tx_up_to_4mib_and_return_json_413() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Simnet, 64 * 1024 * 1024).unwrap());
        let app = build_router_with_config(
            test_state(store, DcrNetwork::Simnet, NetworkSnapshot::default()),
            RateLimitConfig {
                broadcast_burst: 10.0,
                ..RateLimitConfig::default()
            },
        );

        // 1. A valid 1.1 MiB serialized MsgTx (~2.2 MiB JSON body) exceeds Axum's 2 MiB default
        //    body cap but is well within MAX_RAW_TX_BYTES (4 MiB) and must decode with 200 OK.
        let large_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::from([0x11; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![0x51; 1_150_000],
            }],
            tx_out: vec![TxOut {
                value: 99_900_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let raw_bytes = large_tx.serialize();
        assert!(raw_bytes.len() > 1_100_000 && raw_bytes.len() < state::MAX_RAW_TX_BYTES);
        let decode_body = serde_json::to_vec(&serde_json::json!({
            "hex": hex::encode(&raw_bytes),
        }))
        .unwrap();
        assert!(
            decode_body.len() > 2 * 1024 * 1024,
            "JSON request body must exceed 2 MiB to test DefaultBodyLimit"
        );

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/decode")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(decode_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "POST /api/v1/tools/decode must accept >1 MiB raw tx (>2 MiB JSON hex)"
        );
        let decoded_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(decoded_json["size"], raw_bytes.len());

        // 2. Payloads just over 4 MiB raw tx (>8 MiB hex) on all three raw-tx POST routes must
        //    reach `decode_raw_tx_hex` and return structured JSON 413 responses.
        let over_4mib_hex = "00".repeat(state::MAX_RAW_TX_BYTES + 1);
        for (uri, field) in [
            ("/api/v1/tools/decode", "hex"),
            ("/api/v1/tools/broadcast", "hex"),
            ("/insight/api/tx/send", "rawtx"),
        ] {
            let payload = format!("{{\"{field}\":\"{over_4mib_hex}\"}}");
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE, "route {uri}");
            let err_json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .expect("413 from raw-tx handler must be structured JSON");
            assert_eq!(err_json["error"], "transaction exceeds 4 MiB safety limit");
        }

        // 3. `verify-message` enforces a dedicated 64 KiB body limit.
        let big_msg = "a".repeat(65 * 1024);
        let verify_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/verify-message")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "address": "Ssp7J7TUmi5iPhoQnWYNGQbeGhu6V3otJcS",
                            "signature": "AAAA",
                            "message": big_msg,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn tools_form_js_renders_plain_text_rate_limit_and_json_responses() {
        let app_js = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../public/js/app.js")
            .canonicalize()
            .unwrap();
        let script = r"
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';

let submitHandler = null;
const formEl = {
  addEventListener(ev, fn) {
    if (ev === 'submit') submitHandler = fn;
  },
};
const outEl = { hidden: true, textContent: '' };

globalThis.window = {};
globalThis.document = {
  querySelector: () => null,
  getElementById(id) {
    if (id === 'tool-broadcast-form') return formEl;
    if (id === 'tool-broadcast-out') return outEl;
    return null;
  },
};
globalThis.FormData = class {
  entries() {
    return [['hex', '00']];
  }
};

let nextResp = null;
globalThis.fetch = async () => nextResp;

await import(pathToFileURL(process.argv[1]).href);
assert.ok(submitHandler, 'wireJsonForm must attach submit handler to tool-broadcast-form');

// 1. Plain-text HTTP 429 from rate_limit_middleware must display status + message, not SyntaxError.
nextResp = new Response('rate limit exceeded', {
  status: 429,
  statusText: 'Too Many Requests',
  headers: { 'Content-Type': 'text/plain; charset=utf-8' },
});
await submitHandler({ preventDefault() {} });
assert.equal(outEl.textContent, 'HTTP 429: rate limit exceeded');

// 2. JSON responses (200 and 400) continue to pretty-print with 2-space indentation.
nextResp = new Response(JSON.stringify({ txid: 'abc123' }), {
  status: 200,
  headers: { 'Content-Type': 'application/json' },
});
await submitHandler({ preventDefault() {} });
assert.equal(outEl.textContent, JSON.stringify({ txid: 'abc123' }, null, 2));

// 3. Empty non-JSON error responses fall back to HTTP status + statusText.
nextResp = new Response('', {
  status: 502,
  statusText: 'Bad Gateway',
});
await submitHandler({ preventDefault() {} });
assert.equal(outEl.textContent, 'HTTP 502: Bad Gateway');
";
        let out = match std::process::Command::new("node")
            .args(["--input-type=module", "-e", script])
            .arg(&app_js)
            .output()
        {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => panic!("failed spawning node: {e}"),
        };
        assert!(
            out.status.success(),
            "public/js/app.js wireJsonForm test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn brand_title_autofit_scales_medium_and_wraps_very_long_titles() {
        let app_js = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../public/js/app.js")
            .canonicalize()
            .unwrap();
        let script = r"
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';

let resizeHandler = null;
let baseWidthAt17Px = 95; // e.g. 'data.dcr.pw'
const classes = new Set();
const attrs = new Map();
const brandEl = {
  textContent: 'data.dcr.pw',
  clientWidth: 158,
  style: { fontSize: '' },
  classList: {
    add(c) { classes.add(c); },
    remove(c) { classes.delete(c); },
    contains(c) { return classes.has(c); },
  },
  removeAttribute(k) { attrs.delete(k); },
  set title(v) { attrs.set('title', v); },
  get title() { return attrs.get('title') || ''; },
  get scrollWidth() {
    if (classes.has('is-wrapped')) return this.clientWidth;
    const px = this.style.fontSize ? parseFloat(this.style.fontSize) : 17;
    return Math.ceil((baseWidthAt17Px * px) / 17);
  },
};

globalThis.window = {
  addEventListener(ev, fn) {
    if (ev === 'resize') resizeHandler = fn;
  },
};
globalThis.document = {
  querySelector(sel) {
    if (sel === '.brand .name') return brandEl;
    return null;
  },
  getElementById: () => null,
};

await import(pathToFileURL(process.argv[1]).href);
assert.ok(resizeHandler, 'fitBrandName must listen for window resize');

// 1. Short title ('data.dcr.pw', 95px <= 158px) keeps default 17px without wrapping.
assert.equal(brandEl.style.fontSize, '');
assert.equal(classes.has('is-wrapped'), false);
assert.equal(brandEl.title, '');

// 2. Long hostname ('data.decredcommunity.org', 218px at 17px) scales down to 12px on 1 line.
brandEl.textContent = 'data.decredcommunity.org';
baseWidthAt17Px = 218;
resizeHandler();
assert.equal(brandEl.style.fontSize, '12px');
assert.equal(classes.has('is-wrapped'), false);
assert.ok(brandEl.scrollWidth <= brandEl.clientWidth);

// 3. Very long title (340px at 17px, <12px on 1 line) switches to 2-line wrap + tooltip.
brandEl.textContent = 'explorer.testnet.decredcommunity.org';
baseWidthAt17Px = 340;
resizeHandler();
assert.equal(brandEl.style.fontSize, '');
assert.equal(classes.has('is-wrapped'), true);
assert.equal(brandEl.title, 'explorer.testnet.decredcommunity.org');
";
        let out = match std::process::Command::new("node")
            .args(["--input-type=module", "-e", script])
            .arg(&app_js)
            .output()
        {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => panic!("failed spawning node: {e}"),
        };
        assert!(
            out.status.success(),
            "public/js/app.js fitBrandName test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[tokio::test]
    async fn csp_omits_unsafe_inline_theme_asset_serves_and_dcrtime_empty_body_returns_400() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap());
        let genesis = &DcrNetwork::Simnet.params().genesis_block;
        store.connect_blocks_batch(&[(0, genesis)]).unwrap();
        let app = build_router(test_state(
            store,
            DcrNetwork::Simnet,
            NetworkSnapshot::default(),
        ));

        let home = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(home.status(), StatusCode::OK);
        let csp = home
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(
            csp.contains("script-src 'self';"),
            "CSP script-src must omit 'unsafe-inline', got: {csp}"
        );
        let html = String::from_utf8(
            axum::body::to_bytes(home.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            html.contains("/public/js/theme.js?v="),
            "base.html must load external theme.js script"
        );
        let build_ver = env!("APP_BUILD_VERSION");
        let sha_suffix = build_ver
            .strip_prefix(concat!(env!("CARGO_PKG_VERSION"), "-"))
            .expect("APP_BUILD_VERSION must include -<short-sha> suffix inside git repo");
        assert!(
            sha_suffix.len() >= 7 && sha_suffix.bytes().all(|b| b.is_ascii_hexdigit()),
            "unexpected git sha suffix in APP_BUILD_VERSION: {build_ver}"
        );
        assert!(
            html.contains(&format!(
                r#"<span>dcrdata-rs</span><span class="v">v{build_ver}</span>"#
            )),
            "sidebar must display v{build_ver}"
        );

        let theme_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/public/js/theme.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(theme_resp.status(), StatusCode::OK);

        let empty_dcrtime = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/dcrtime/timestamp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            empty_dcrtime.status(),
            StatusCode::BAD_REQUEST,
            "empty dcrtime body must return 400 Bad Request, not 413"
        );
    }

    #[tokio::test]
    async fn tools_decode_verify_assets_and_caches_regression() {
        use dcrdata_crawler::{NetworkNode, NetworkSummary};
        use dcroxide_wire::{MsgTx, OutPoint, TxIn, TxOut, TxSerializeType};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap());
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();

        let snap1 = NetworkSnapshot {
            summary: NetworkSummary {
                total_reachable: 1,
                total_discovered: 1,
                ipv4_count: 1,
                ..Default::default()
            },
            nodes: vec![NetworkNode {
                key: "1.2.3.4:18555".into(),
                host: "1.2.3.4".into(),
                port: 18555,
                net_type: "ipv4".into(),
                user_agent: "/dcrd:2.1.0/".into(),
                protocol_version: 12,
                services: 1,
                is_full_node: true,
                start_height: 100,
                latency_ms: 15,
                country_code: "US".into(),
                country_name: "United States".into(),
                city: "NYC".into(),
                lat: 40.7,
                lon: -74.0,
                asn: "AS1".into(),
                first_seen: 1_750_000_000,
                last_seen: 1_750_000_000,
                last_success: 1_750_000_000,
            }],
        };
        let crawler_snap = Arc::new(ArcSwap::from_pointee(snap1));
        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::clone(&crawler_snap),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: DcrNetwork::Simnet,
        };
        let app = build_router(state);

        // 1. Static asset Cache-Control: immutable iff ?v= matches current hash.
        let unversioned = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/public/css/main.css")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            unversioned
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=604800")
        );
        let stale = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/public/css/main.css?v=deadbeef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            stale
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=604800")
        );
        let current_url = assets::asset_url("css/main.css");
        let matched = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&current_url)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            matched
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=31536000, immutable")
        );

        // 2. Map JSON cache serves current snapshot and invalidates on Arc swap.
        let nodes1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/map/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let parsed1: Vec<serde_json::Value> = serde_json::from_slice(
            &axum::body::to_bytes(nodes1.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(parsed1.len(), 1);
        crawler_snap.store(Arc::new(NetworkSnapshot::default()));
        let nodes2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/map/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let parsed2: Vec<serde_json::Value> = serde_json::from_slice(
            &axum::body::to_bytes(nodes2.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(parsed2.len(), 0);

        // 3. Oversized base64 signature rejected before base64::decode.
        let big_sig = "A".repeat(256);
        let sig_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/verify-message")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"address":"Ssp7J7TUmi5iPhoQnWYNGQbeGhu6V3otJcS","signature":"{big_sig}","message":"hi"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sig_resp.status(), StatusCode::BAD_REQUEST);

        // 4. Decode truncates outputs at MAX_DECODE_OUTPUTS (2,000) and enforces tools tier rate limit.
        let mut many_out = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: dcroxide_chainhash::Hash([0x11; 32]),
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: -1,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: (0..2_050)
                .map(|_| TxOut {
                    value: 1_000,
                    version: 0,
                    pk_script: Vec::new(),
                })
                .collect(),
            lock_time: 0,
            expiry: 0,
        };
        let many_out_hex = hex::encode(many_out.serialize());
        many_out.tx_out.clear();
        let dec_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/decode")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"hex":"{many_out_hex}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dec_resp.status(), StatusCode::OK);
        let dec_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(dec_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dec_json["vout_count"].as_u64(), Some(2_050));
        assert_eq!(dec_json["outputs_truncated"].as_bool(), Some(true));
        assert_eq!(
            dec_json["outputs"].as_array().map(Vec::len),
            Some(api::MAX_DECODE_OUTPUTS)
        );

        let mut saw_429 = false;
        for _ in 0..6 {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/tools/decode")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"hex":"00"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
                break;
            }
        }
        assert!(saw_429, "tools endpoints must enforce dedicated rate limit");
    }

    #[tokio::test]
    async fn price_endpoints_compat_ws_ui_and_stale_fallback_work_end_to_end() {
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // Validate CLI parsing helpers first.
        let srcs = parse_price_sources(&["kraken, dcrdex".into(), "mexc".into(), "kraken".into()])
            .unwrap();
        assert_eq!(
            srcs,
            vec![PriceSource::Kraken, PriceSource::Dcrdex, PriceSource::Mexc]
        );
        assert!(parse_price_sources(&["notanexchange".into()]).is_err());
        assert!(PriceConfig::validate_dcrdex_url("http://dex.decred.org/api/spots").is_err());
        assert!(PriceConfig::validate_dcrdex_url("https://dex.decred.org/api/spots").is_ok());

        // Start a local mock exchange HTTP server with a failure toggle and hit counter.
        let fail_all = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        let mock_router = {
            let f1 = Arc::clone(&fail_all);
            let h1 = Arc::clone(&hits);
            let f2 = Arc::clone(&fail_all);
            let h2 = Arc::clone(&hits);
            let f3 = Arc::clone(&fail_all);
            let h3 = Arc::clone(&hits);
            let f4 = Arc::clone(&fail_all);
            let h4 = Arc::clone(&hits);
            let f5 = Arc::clone(&fail_all);
            let h5 = Arc::clone(&hits);
            let f6 = Arc::clone(&fail_all);
            let h6 = Arc::clone(&hits);
            Router::new()
                .route(
                    "/kraken",
                    get(move || {
                        let f = Arc::clone(&f1);
                        let h = Arc::clone(&h1);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            (
                                StatusCode::OK,
                                r#"{"result":{"DCRUSD":{"a":["10.02","1","1"],"b":["9.98","1","1"],"c":["10.00","1"],"v":["1000","12000"],"o":"9.80"},"XXBTZUSD":{"a":["50010","1","1"],"b":["49990","1","1"],"c":["50000","1"]},"USDTZUSD":{"a":["1.0001","1","1"],"b":["0.9999","1","1"],"c":["1.0000","1"]}},"error":[]}"#,
                            )
                                .into_response()
                        }
                    }),
                )
                .route(
                    "/binance",
                    get(move || {
                        let f = Arc::clone(&f2);
                        let h = Arc::clone(&h2);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            let body = format!(
                                r#"{{"symbol":"DCRUSDT","priceChange":"0.20","lastPrice":"10.10","bidPrice":"10.09","askPrice":"10.11","volume":"16000","quoteVolume":"161600","closeTime":{now_ms}}}"#
                            );
                            (StatusCode::OK, body).into_response()
                        }
                    }),
                )
                .route(
                    "/mexc",
                    get(move || {
                        let f = Arc::clone(&f3);
                        let h = Arc::clone(&h3);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            let body = format!(
                                r#"{{"symbol":"DCRUSDT","priceChange":"0.15","lastPrice":"10.20","bidPrice":"10.18","askPrice":"10.22","volume":"8000","quoteVolume":"81600","closeTime":{now_ms}}}"#
                            );
                            (StatusCode::OK, body).into_response()
                        }
                    }),
                )
                .route(
                    "/dcrdex",
                    get(move || {
                        let f = Arc::clone(&f4);
                        let h = Arc::clone(&h4);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            let body = format!(
                                r#"[{{"stamp":{now_ms},"baseID":42,"quoteID":0,"rate":20100,"vol24":180000000000,"change24":0.01}}]"#
                            );
                            (StatusCode::OK, body).into_response()
                        }
                    }),
                )
                .route(
                    "/coinbase-btc",
                    get(move || {
                        let f = Arc::clone(&f5);
                        let h = Arc::clone(&h5);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            (
                                StatusCode::OK,
                                r#"{"data":{"currency":"BTC","rates":{"USD":"50000.0","EUR":"45000.0"}}}"#,
                            )
                                .into_response()
                        }
                    }),
                )
                .route(
                    "/coinbase-usdt",
                    get(move || {
                        let f = Arc::clone(&f6);
                        let h = Arc::clone(&h6);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            (
                                StatusCode::OK,
                                r#"{"data":{"currency":"USDT","rates":{"USD":"1.000"}}}"#,
                            )
                                .into_response()
                        }
                    }),
                )
        };

        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_handle = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_router).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());

        // 1. Disabled price feed returns 503 and omits price cards from dashboard.
        let disabled_state = test_state(
            Arc::clone(&store),
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        );
        let disabled_app = build_router(disabled_state);
        for uri in ["/api/v1/price", "/api/exchangerate", "/api/exchanges/codes"] {
            let r = disabled_app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "disabled {uri}"
            );
        }
        let dash_disabled = disabled_app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let dash_disabled_html = String::from_utf8(
            axum::body::to_bytes(dash_disabled.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!dash_disabled_html.contains("DCR / USD"));

        // 2. Enabled price feed before first fetch returns 503.
        let base = format!("http://{mock_addr}");
        let mut cfg = PriceConfig {
            sources: vec![
                PriceSource::Kraken,
                PriceSource::Binance,
                PriceSource::Mexc,
                PriceSource::Dcrdex,
                PriceSource::Coinbase,
            ],
            https_only: false,
            ..PriceConfig::default()
        };
        cfg.urls.kraken = format!("{base}/kraken");
        cfg.urls.binance = format!("{base}/binance");
        cfg.urls.mexc = format!("{base}/mexc");
        cfg.urls.dcrdex = format!("{base}/dcrdex");
        cfg.urls.coinbase_btc = format!("{base}/coinbase-btc");
        cfg.urls.coinbase_usdt = format!("{base}/coinbase-usdt");

        let mut state = test_state(
            Arc::clone(&store),
            DcrNetwork::Mainnet,
            NetworkSnapshot::default(),
        );
        let mut ws_rx = state.events_tx.subscribe();
        let (mut svc, price_snap) = PriceService::new(cfg).unwrap();
        svc = svc.with_events(state.events_tx.clone());
        state.price = Some(Arc::clone(&price_snap));
        let app = build_router(state);

        let cold_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/price")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cold_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "request must never fetch outbound"
        );

        // 3. Background fetch populates cache and emits LiveEvent::Price.
        let snap = svc.fetch_once().await;
        assert!(snap.has_data());
        let hits_after_fetch = hits.load(Ordering::Relaxed);
        assert!(hits_after_fetch >= 6);

        let ev = ws_rx
            .try_recv()
            .expect("expected LiveEvent::Price broadcast");
        let ev_json = serde_json::to_value(&ev).unwrap();
        assert_eq!(ev_json["type"].as_str(), Some("price"));
        assert!((ev_json["dcr_usd"].as_f64().unwrap() - 10.10).abs() < 1e-6);
        assert!((ev_json["dcr_btc"].as_f64().unwrap() - 0.000_201).abs() < 1e-9);

        // 4. Native /api/v1/price returns fresh cached data with zero outbound requests.
        let price_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/price")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(price_resp.status(), StatusCode::OK);
        assert_eq!(
            price_resp
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        assert_eq!(
            price_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=30")
        );
        let pj: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(price_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!((pj["dcr_usd"].as_f64().unwrap() - 10.10).abs() < 1e-6);
        assert!((pj["dcr_btc"].as_f64().unwrap() - 0.000_201).abs() < 1e-9);
        assert!((pj["btc_usd"].as_f64().unwrap() - 50_000.0).abs() < 1e-3);
        assert_eq!(pj["stale"].as_bool(), Some(false));
        assert_eq!(pj["pairs"]["dcr_btc"]["derived"].as_bool(), Some(false));

        // 5. Compat /api/exchangerate, ?code=EUR, unknown ?code, and /api/exchanges/codes.
        let xc_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/exchangerate")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(xc_resp.status(), StatusCode::OK);
        let xj: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(xc_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(xj["index"].as_str(), Some("USD"));
        assert!((xj["dcrPrice"].as_f64().unwrap() - 10.10).abs() < 1e-6);
        assert!((xj["btcPrice"].as_f64().unwrap() - 50_000.0).abs() < 1e-3);
        assert!(
            xj["exchanges"]["kraken"]["DCR-USD"]["price"]
                .as_f64()
                .is_some()
        );
        assert!(
            xj["exchanges"]["dcrdex"]["DCR-BTC"]["price"]
                .as_f64()
                .is_some()
        );

        let eur_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/exchangerate?code=EUR")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(eur_resp.status(), StatusCode::OK);
        let ej: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(eur_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ej["index"].as_str(), Some("EUR"));
        assert!((ej["dcrPrice"].as_f64().unwrap() - 9.09).abs() < 1e-6);
        assert!((ej["btcPrice"].as_f64().unwrap() - 45_000.0).abs() < 1e-3);
        assert!(ej.get("exchanges").is_none());

        let bad_code = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/exchangerate?code=NOPE")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_code.status(), StatusCode::NOT_FOUND);

        let codes_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/exchanges/codes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(codes_resp.status(), StatusCode::OK);
        let codes: Vec<String> = serde_json::from_slice(
            &axum::body::to_bytes(codes_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(codes, vec!["EUR".to_string(), "USD".to_string()]);

        // Confirm zero outbound requests were triggered by any HTTP endpoint call.
        assert_eq!(hits.load(Ordering::Relaxed), hits_after_fetch);

        // 6. Verify /api/v1 index, /api docs, and Dashboard HTML surface the price endpoints & values.
        let idx_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let idx_str = String::from_utf8(
            axum::body::to_bytes(idx_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(idx_str.contains("/api/v1/price"));
        assert!(idx_str.contains("/api/exchangerate"));
        assert!(idx_str.contains("/api/exchanges/codes"));

        let api_docs = app
            .clone()
            .oneshot(Request::builder().uri("/api").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let api_docs_html = String::from_utf8(
            axum::body::to_bytes(api_docs.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(api_docs_html.contains("/api/v1/price"));
        assert!(api_docs_html.contains("exchangerate"));

        let dash_live = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let dash_live_html = String::from_utf8(
            axum::body::to_bytes(dash_live.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(dash_live_html.contains("DCR / USD"));
        assert!(dash_live_html.contains("$10.10"));
        assert!(dash_live_html.contains("0.00020100"));

        // 7. Full outage retains cached rates with stale=true and Cache-Control: no-cache.
        fail_all.store(true, Ordering::Relaxed);
        let stale_snap = svc.fetch_once().await;
        assert!(stale_snap.is_stale());

        let stale_resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/price")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_resp.status(), StatusCode::OK);
        assert_eq!(
            stale_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        let sj: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(stale_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sj["stale"].as_bool(), Some(true));
        assert!((sj["dcr_usd"].as_f64().unwrap() - 10.10).abs() < 1e-6);

        mock_handle.abort();
    }

    #[tokio::test]
    async fn compat_supply_endpoints_match_status_and_handle_query_params() {
        use dcroxide_txscript::OP_RETURN;
        use dcroxide_wire::{
            BlockHeader, MsgBlock, MsgTx, NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX, OutPoint,
            TX_TREE_REGULAR, TxIn, TxOut, TxSerializeType,
        };

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        let app = build_router(AppState {
            store: Arc::clone(&store),
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: DcrNetwork::Mainnet,
        });

        // Empty store returns 503 on both supply routes.
        for uri in ["/api/supply", "/api/supply/circulating"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        }

        // Index genesis + block 1 (1,680,000 DCR coinbase) + block 2 (approves block 1).
        let genesis = DcrNetwork::Mainnet.params().genesis_block.clone();
        let make_cb = |height: u32, subsidy: i64| MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: dcroxide_chainhash::Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: subsidy,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: height.to_le_bytes().to_vec(),
            }],
            tx_out: vec![
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: vec![OP_RETURN],
                },
                TxOut {
                    value: subsidy,
                    version: 0,
                    pk_script: vec![
                        0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                        17, 18, 19, 20, 0x88, 0xac,
                    ],
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let make_blk = |prev: &MsgBlock, height: u32, cb: MsgTx| MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: prev.block_hash(),
                merkle_root: cb.tx_hash(),
                stake_root: dcroxide_chainhash::Hash::ZERO,
                vote_bits: 0x0001,
                final_state: [0; 6],
                voters: 0,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 0,
                bits: 0x1b01_ffff,
                sbits: 2_0000_0000,
                height,
                size: 200,
                timestamp: 1_454_954_400 + height * 300,
                nonce: height,
                extra_data: [0; 32],
                stake_version: 0,
            },
            transactions: vec![cb],
            stransactions: Vec::new(),
        };
        let blk1 = make_blk(&genesis, 1, make_cb(1, 168_000_000_000_000));
        let blk2 = make_blk(&blk1, 2, make_cb(2, 2_183_707_864));
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        // /api/supply returns exact approved supply (block 1's 1,680,000 DCR; block 2 awaits block 3)
        // and Mainnet's exact ultimate supply.
        let sup_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/supply")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sup_resp.status(), StatusCode::OK);
        let sup_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(sup_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sup_json["block_height"].as_u64(), Some(2));
        assert_eq!(
            sup_json["block_hash"].as_str(),
            Some(blk2.block_hash().to_string().as_str())
        );
        assert_eq!(sup_json["supply_mined"].as_u64(), Some(168_000_000_000_000));
        assert_eq!(
            sup_json["supply_ultimate"].as_u64(),
            Some(2_099_999_998_394_320)
        );

        // /api/v1/status agrees identically on total_issued_atoms.
        let st_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let st_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(st_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            st_json["total_issued_atoms"].as_u64(),
            Some(168_000_000_000_000)
        );

        // /api/supply/circulating returns atoms by default and exact 8-decimal DCR with ?dcr=true.
        for (uri, expected) in [
            ("/api/supply/circulating", "168000000000000"),
            ("/api/supply/circulating?dcr=false", "168000000000000"),
            ("/api/supply/circulating?dcr=0", "168000000000000"),
            ("/api/supply/circulating?dcr=true", "1680000.00000000"),
            ("/api/supply/circulating?dcr=1", "1680000.00000000"),
        ] {
            let r = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{uri}");
            assert_eq!(
                r.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/json")
            );
            let body = String::from_utf8(
                axum::body::to_bytes(r.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert_eq!(body, expected, "{uri}");
        }

        // Invalid boolean returns 400 Bad Request.
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/supply/circulating?dcr=notabool")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        // /api/v1 index and /api HTML docs expose both supply routes.
        let idx = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let idx_str = String::from_utf8(
            axum::body::to_bytes(idx.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(idx_str.contains("/api/supply"));
        assert!(idx_str.contains("/api/supply/circulating"));

        let docs = app
            .oneshot(Request::builder().uri("/api").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let docs_html = String::from_utf8(
            axum::body::to_bytes(docs.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(docs_html.contains("supply/circulating"));
    }

    #[tokio::test]
    async fn swaps_page_api_pagination_and_tx_annotations_work_end_to_end() {
        use dcroxide_chainhash::Hash;
        use dcroxide_txscript::stdaddr::hash160;
        use dcroxide_txscript::{
            OP_0, OP_1, OP_CHECKLOCKTIMEVERIFY, OP_CHECKSIG, OP_DATA_20, OP_DROP, OP_DUP, OP_ELSE,
            OP_ENDIF, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_IF, OP_RETURN, OP_SHA256, OP_SIZE,
            ScriptBuilder,
        };
        use dcroxide_wire::{
            BlockHeader, MsgBlock, MsgTx, NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX, OutPoint,
            TX_TREE_REGULAR, TxIn, TxOut, TxSerializeType,
        };

        let p2pkh = |h: [u8; 20]| {
            let mut s = vec![OP_DUP, OP_HASH160, OP_DATA_20];
            s.extend_from_slice(&h);
            s.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
            s
        };
        let p2sh_for = |redeem_script: &[u8]| {
            let h = hash160(redeem_script);
            let mut s = vec![OP_HASH160, OP_DATA_20];
            s.extend_from_slice(&h);
            s.push(OP_EQUAL);
            s
        };
        let make_contract = |sh: [u8; 32], rec: [u8; 20], refh: [u8; 20], lt: i64| {
            ScriptBuilder::new()
                .add_op(OP_IF)
                .add_op(OP_SIZE)
                .add_int64(32)
                .add_op(OP_EQUALVERIFY)
                .add_op(OP_SHA256)
                .add_data(&sh)
                .add_op(OP_EQUALVERIFY)
                .add_op(OP_DUP)
                .add_op(OP_HASH160)
                .add_data(&rec)
                .add_op(OP_ELSE)
                .add_int64(lt)
                .add_op(OP_CHECKLOCKTIMEVERIFY)
                .add_op(OP_DROP)
                .add_op(OP_DUP)
                .add_op(OP_HASH160)
                .add_data(&refh)
                .add_op(OP_ENDIF)
                .add_op(OP_EQUALVERIFY)
                .add_op(OP_CHECKSIG)
                .script()
                .unwrap()
        };
        let make_redeem_sig = |secret: &[u8], contract: &[u8]| {
            ScriptBuilder::new()
                .add_data(&[0x30u8; 72])
                .add_data(&[0x02u8; 33])
                .add_data(secret)
                .add_op(OP_1)
                .add_data(contract)
                .script()
                .unwrap()
        };
        let make_refund_sig = |contract: &[u8]| {
            ScriptBuilder::new()
                .add_data(&[0x30u8; 72])
                .add_data(&[0x02u8; 33])
                .add_op(OP_0)
                .add_data(contract)
                .script()
                .unwrap()
        };
        let make_cb = |height: u32, h20: [u8; 20], val: i64| {
            let mut op_ret = vec![OP_RETURN, 0x0c];
            op_ret.extend_from_slice(&height.to_le_bytes());
            op_ret.extend_from_slice(&[0u8; 8]);
            MsgTx {
                ser_type: TxSerializeType::Full,
                version: 3,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: val,
                    block_height: NULL_BLOCK_HEIGHT,
                    block_index: NULL_BLOCK_INDEX,
                    signature_script: height.to_le_bytes().to_vec(),
                }],
                tx_out: vec![
                    TxOut {
                        value: 0,
                        version: 0,
                        pk_script: op_ret,
                    },
                    TxOut {
                        value: val,
                        version: 0,
                        pk_script: p2pkh(h20),
                    },
                ],
                lock_time: 0,
                expiry: 0,
            }
        };

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), DcrNetwork::Simnet, 16 * 1024 * 1024).unwrap());
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let alice = [0x11; 20];
        let bob_priv = [0x42u8; 32];
        let bob_pub = dcroxide_dcrec::secp256k1::PrivateKey::from_bytes(&bob_priv)
            .unwrap()
            .public_key()
            .serialize_compressed();
        let bob = hash160(&bob_pub);
        let t1: u32 = 1_700_000_000;
        let t2: u32 = 1_700_000_300;
        let t3: u32 = 1_700_001_000;
        let t4: u32 = 1_700_086_400;

        let cb1 = make_cb(1, alice, 200_0000_0000);
        let cb1_id = cb1.tx_hash();
        let blk1 = MsgBlock {
            header: BlockHeader {
                prev_block: genesis.block_hash(),
                height: 1,
                timestamp: t1,
                vote_bits: 0x0001,
                ..genesis.header
            },
            transactions: vec![cb1],
            stransactions: vec![],
        };

        let sec_sell = [0xc1u8; 32];
        let sh_sell = [0xd1u8; 32];
        let contract_sell = make_contract(sh_sell, bob, alice, i64::from(t2) + 8 * 3_600);
        let sh_refund = [0xd2u8; 32];
        let contract_refund = make_contract(sh_refund, bob, alice, i64::from(t2) + 20 * 3_600);
        // Real SHA-256 (secret, secret_hash) pair so mempool consensus script execution verifies it.
        let sec_mp: [u8; 32] =
            hex::decode("86a1785f2d2eda4087585d8c02cb3d90f3bf1d56664d4f6a1830ddd3b28d347b")
                .unwrap()
                .try_into()
                .unwrap();
        let sh_mp: [u8; 32] =
            hex::decode("c2fa2b7aba2e7b21cb2be2c79d266f226debee8d44a497f47a0863c7c0308c67")
                .unwrap()
                .try_into()
                .unwrap();
        let contract_mp = make_contract(sh_mp, bob, alice, i64::from(t2) + 20 * 3_600);

        let fund_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_id,
                    index: 1,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 200_0000_0000,
                block_height: 1,
                block_index: 0,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![
                TxOut {
                    value: 40_0000_0000,
                    version: 0,
                    pk_script: p2sh_for(&contract_sell),
                },
                TxOut {
                    value: 20_0000_0000,
                    version: 0,
                    pk_script: p2sh_for(&contract_refund),
                },
                TxOut {
                    value: 15_0000_0000,
                    version: 0,
                    pk_script: p2sh_for(&contract_mp),
                },
                TxOut {
                    value: 124_9999_0000,
                    version: 0,
                    pk_script: p2pkh(alice),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let fund_txid = fund_tx.tx_hash();
        let blk2 = MsgBlock {
            header: BlockHeader {
                prev_block: blk1.block_hash(),
                height: 2,
                timestamp: t2,
                vote_bits: 0x0001,
                ..blk1.header
            },
            transactions: vec![make_cb(2, alice, 10_0000_0000), fund_tx],
            stransactions: vec![],
        };

        let redeem_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: fund_txid,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 40_0000_0000,
                block_height: 2,
                block_index: 1,
                signature_script: make_redeem_sig(&sec_sell, &contract_sell),
            }],
            tx_out: vec![TxOut {
                value: 39_9999_0000,
                version: 0,
                pk_script: p2pkh(bob),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let redeem_txid = redeem_tx.tx_hash();
        let blk3 = MsgBlock {
            header: BlockHeader {
                prev_block: blk2.block_hash(),
                height: 3,
                timestamp: t3,
                vote_bits: 0x0001,
                ..blk2.header
            },
            transactions: vec![make_cb(3, alice, 10_0000_0000), redeem_tx],
            stransactions: vec![],
        };

        let refund_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: fund_txid,
                    index: 1,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 20_0000_0000,
                block_height: 2,
                block_index: 1,
                signature_script: make_refund_sig(&contract_refund),
            }],
            tx_out: vec![TxOut {
                value: 19_9999_0000,
                version: 0,
                pk_script: p2pkh(alice),
            }],
            lock_time: t2 + 20 * 3_600,
            expiry: 0,
        };
        let refund_txid = refund_tx.tx_hash();
        let blk4 = MsgBlock {
            header: BlockHeader {
                prev_block: blk3.block_hash(),
                height: 4,
                timestamp: t4,
                vote_bits: 0x0001,
                ..blk3.header
            },
            transactions: vec![make_cb(4, alice, 10_0000_0000), refund_tx],
            stransactions: vec![],
        };

        store
            .connect_blocks_batch(&[
                (0, &genesis),
                (1, &blk1),
                (2, &blk2),
                (3, &blk3),
                (4, &blk4),
            ])
            .unwrap();

        let state = test_state(store, DcrNetwork::Simnet, NetworkSnapshot::default());

        // Insert a real consensus-signed unconfirmed mempool redeem tx spending contract_mp (vout 2, Buy).
        let mut mp_redeem_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: fund_txid,
                    index: 2,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 15_0000_0000,
                block_height: 2,
                block_index: 1,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 14_9999_0000,
                version: 0,
                pk_script: p2pkh(bob),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let mp_sig = dcroxide_txscript::sign::raw_tx_in_signature(
            &mp_redeem_tx,
            0,
            &contract_mp,
            dcroxide_txscript::SIG_HASH_ALL,
            &bob_priv,
            dcroxide_txscript::sign::SignatureType::EcdsaSecp256k1,
        )
        .unwrap();
        mp_redeem_tx.tx_in[0].signature_script = ScriptBuilder::new()
            .add_data(&mp_sig)
            .add_data(&bob_pub)
            .add_data(&sec_mp)
            .add_op(OP_1)
            .add_data(&contract_mp)
            .script()
            .unwrap();
        let mp_redeem_txid = mp_redeem_tx.tx_hash();
        assert!(state.mempool.insert(mp_redeem_tx, &state.store).is_some());

        let app = build_router(state);

        // 1. /api/v1/swaps returns summary, daily, and recent swap events.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/swaps")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let swaps_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(swaps_json["summary"]["total_redeem_count"], 1);
        assert_eq!(swaps_json["summary"]["total_redeem_atoms"], 40_0000_0000u64);
        assert_eq!(swaps_json["summary"]["total_refund_count"], 1);
        assert_eq!(swaps_json["summary"]["total_refund_atoms"], 20_0000_0000u64);
        assert_eq!(swaps_json["summary"]["total_sell_count"], 1);
        assert_eq!(swaps_json["summary"]["total_buy_count"], 0);
        assert_eq!(swaps_json["summary"]["first_swap_height"], 3);
        assert_eq!(swaps_json["summary"]["last_swap_height"], 4);
        assert_eq!(swaps_json["daily"].as_array().unwrap().len(), 2);
        let recent = swaps_json["recent"].as_array().unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0]["height"], 4);
        assert_eq!(recent[0]["status"], "refunded");
        assert_eq!(recent[0]["direction"], "buy");
        assert_eq!(recent[1]["height"], 3);
        assert_eq!(recent[1]["status"], "redeemed");
        assert_eq!(recent[1]["direction"], "sell");
        assert_eq!(recent[1]["txid"], redeem_txid.to_string());
        assert_eq!(recent[1]["contract_txid"], fund_txid.to_string());

        // 2. Pagination via ?from=3&limit=1.
        let paged = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/swaps?from=3&limit=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paged.status(), StatusCode::OK);
        let paged_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(paged.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let paged_recent = paged_json["recent"].as_array().unwrap();
        assert_eq!(paged_recent.len(), 1);
        assert_eq!(paged_recent[0]["height"], 3);

        // 3. /api/v1/status exposes additive swap totals.
        let st_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let st_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(st_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(st_json["swap_redeem_count"], 1);
        assert_eq!(st_json["swap_redeem_atoms"], 40_0000_0000u64);
        assert_eq!(st_json["swap_refund_count"], 1);

        // 4. /api/v1/tx/{txid} exposes swap annotations on contract, redeem, refund, and mempool txs.
        let tx_contract: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/api/v1/tx/{fund_txid}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let fund_swaps = tx_contract["swaps"].as_array().unwrap();
        assert_eq!(fund_swaps.len(), 2);
        assert_eq!(fund_swaps[0]["role"], "contract");
        assert_eq!(fund_swaps[0]["status"], "redeemed");
        assert_eq!(fund_swaps[0]["spend_txid"], redeem_txid.to_string());
        assert_eq!(fund_swaps[0]["secret"], hex::encode(sec_sell));
        assert_eq!(fund_swaps[1]["role"], "contract");
        assert_eq!(fund_swaps[1]["status"], "refunded");
        assert_eq!(fund_swaps[1]["spend_txid"], refund_txid.to_string());
        assert!(fund_swaps[1]["secret"].is_null());

        let tx_redeem: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/api/v1/tx/{redeem_txid}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(tx_redeem["swaps"][0]["role"], "redeem");
        assert_eq!(tx_redeem["swaps"][0]["direction"], "sell");
        assert_eq!(
            tx_redeem["swaps"][0]["contract_txid"],
            fund_txid.to_string()
        );
        assert_eq!(tx_redeem["swaps"][0]["secret"], hex::encode(sec_sell));

        let tx_mp: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/api/v1/tx/{mp_redeem_txid}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(tx_mp["confirmed"], false);
        assert_eq!(tx_mp["swaps"][0]["role"], "redeem");
        assert_eq!(tx_mp["swaps"][0]["direction"], "buy");
        assert_eq!(tx_mp["swaps"][0]["amount_atoms"], 15_0000_0000u64);

        // 5. /swaps HTML page, /swaps?from=3, and /tx/{txid} HTML panels render cleanly.
        let swaps_html = String::from_utf8(
            axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/swaps")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(swaps_html.contains("<h1>Atomic Swaps</h1>"));
        assert!(swaps_html.contains(r#"href="/swaps""#));
        assert!(swaps_html.contains("Daily Redeemed Volume (DCR)"));
        assert!(swaps_html.contains(&redeem_txid.to_string()));
        assert!(swaps_html.contains(&refund_txid.to_string()));

        let swaps_paged_html = String::from_utf8(
            axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/swaps?from=3")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(swaps_paged_html.contains("← Latest"));
        assert!(swaps_paged_html.contains(&redeem_txid.to_string()));
        assert!(!swaps_paged_html.contains(&refund_txid.to_string()));

        let tx_html = String::from_utf8(
            axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/tx/{redeem_txid}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(tx_html.contains("Atomic Swap Redemption"));
        assert!(tx_html.contains("Atomic Swap Metadata"));
        assert!(tx_html.contains(&hex::encode(sec_sell)));
        assert!(tx_html.contains(&fund_txid.to_string()));

        let api_docs_html = String::from_utf8(
            axum::body::to_bytes(
                app.clone()
                    .oneshot(Request::builder().uri("/api").body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(api_docs_html.contains("/api/v1/swaps"));
        assert!(api_docs_html.contains("/api/v1/richlist"));

        // 6. /richlist HTML and /api/v1/richlist JSON reflect live funded addresses and UTXOs.
        let rl_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/api/v1/richlist?limit=10")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(rl_json["funded_address_count"].as_u64().unwrap() >= 2);
        assert!(rl_json["live_utxo_count"].as_u64().unwrap() >= 2);
        assert_eq!(rl_json["distribution"].as_array().unwrap().len(), 7);
        assert!(rl_json["richlist"].as_array().unwrap().len() >= 2);

        let rl_html = String::from_utf8(
            axum::body::to_bytes(
                app.oneshot(
                    Request::builder()
                        .uri("/richlist")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(rl_html.contains("Rich List &amp; Wealth Distribution"));
        assert!(rl_html.contains("Balance Distribution"));
    }
}
