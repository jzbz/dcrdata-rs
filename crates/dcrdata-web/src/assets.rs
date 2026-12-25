//! Embedded static assets (`public/`) with BLAKE-256 content-hash cache busting.

use std::collections::HashMap;
use std::sync::OnceLock;

use axum::body::Body;
use axum::extract::{Path, Query};
use axum::http::{HeaderValue, Response, StatusCode, header};
use dcroxide_chainhash::hash_b;
use rust_embed::Embed;
use serde::Deserialize;

/// Embeds `/public` directly into the `dcrdata` binary.
#[derive(Embed)]
#[folder = "../../public"]
pub struct PublicAssets;

fn version_map() -> &'static HashMap<String, String> {
    static MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for path in PublicAssets::iter() {
            if let Some(file) = PublicAssets::get(path.as_ref()) {
                let hash = hash_b(file.data.as_ref());
                let short = hex::encode(&hash[..5]);
                m.insert(path.into_owned(), short);
            }
        }
        m
    })
}

/// Returns `/public/<path>?v=<hash[:10]>` for aggressive immutable browser caching.
pub fn asset_url(path: &str) -> String {
    let trimmed = path.trim_start_matches('/');
    match version_map().get(trimmed) {
        Some(v) => format!("/public/{trimmed}?v={v}"),
        None => format!("/public/{trimmed}"),
    }
}

#[derive(Deserialize)]
pub struct AssetQuery {
    v: Option<String>,
}

/// Axum handler serving embedded static assets from `/public/{*path}`.
///
/// Emits `immutable` caching only when the `?v=` query parameter matches the
/// embedded asset's current content hash; unversioned URLs (such as font files
/// loaded via CSS `@font-face`) or stale version parameters receive a 7-day
/// `Cache-Control` so upgrades are never pinned indefinitely.
pub async fn serve_asset(
    Path(path): Path<String>,
    Query(query): Query<AssetQuery>,
) -> Response<Body> {
    let trimmed = path.trim_start_matches('/');
    let Some(file) = PublicAssets::get(trimmed) else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("asset not found"))
            .expect("valid 404 response");
    };

    let cache_control = match (query.v.as_deref(), version_map().get(trimmed)) {
        (Some(req_v), Some(cur_v)) if req_v == cur_v => "public, max-age=31536000, immutable",
        _ => "public, max-age=604800",
    };

    let mime = mime_guess::from_path(trimmed).first_or_octet_stream();
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_str(mime.as_ref())
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
        )
        .header(
            header::CACHE_CONTROL,
            HeaderValue::from_static(cache_control),
        )
        .body(Body::from(file.data.into_owned()))
        .expect("valid asset response")
}
