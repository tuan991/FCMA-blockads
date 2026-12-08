use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Serialize;
use tower_http::trace::TraceLayer;
use tracing::{debug, info};

use crate::blocklist::{Blocklist, MatchResult};
use crate::cache::DnsCache;
use crate::config::BlockMode;
use crate::dns::{self, DnsError, MAX_DNS_MESSAGE_LEN};
use crate::stats::ServerStats;
use crate::upstream::UpstreamResolver;

pub const DNS_MESSAGE_CONTENT_TYPE: &str = "application/dns-message";

/// Shared application state injected into Axum handlers.
pub struct AppState {
    pub blocklist: Arc<Blocklist>,
    pub cache: Arc<DnsCache>,
    pub upstream: Arc<dyn UpstreamResolver>,
    pub stats: Arc<ServerStats>,
    pub block_mode: BlockMode,
    pub block_ttl: u32,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    rfc: &'static str,
    block_mode: BlockMode,
    blocked_domains: usize,
    allowed_domains: usize,
}

/// Build the Axum router implementing RFC 8484 DoH plus observability endpoints.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/health", get(health_handler))
        .route("/stats", get(stats_handler))
        .route("/dns-query", get(doh_get_handler).post(doh_post_handler))
        .layer(DefaultBodyLimit::max(MAX_DNS_MESSAGE_LEN + 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn index_handler(State(state): State<Arc<AppState>>) -> Html<String> {
    let snap = state.stats.snapshot(
        state.blocklist.blocked_count(),
        state.blocklist.allowed_count(),
        state.cache.len(),
    );

    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>FCMA DoH Server</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 720px; margin: 40px auto; padding: 0 20px; background: #0f172a; color: #e2e8f0; }}
    h1 {{ color: #38bdf8; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; margin: 16px 0; }}
    code {{ background: #020617; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }}
    .stat {{ background: #0f172a; padding: 12px; border-radius: 8px; border: 1px solid #334155; }}
    .stat .val {{ font-size: 1.5rem; font-weight: 700; color: #38bdf8; }}
    .stat .lbl {{ font-size: 0.85rem; color: #94a3b8; }}
  </style>
</head>
<body>
  <h1>FCMA RFC 8484 DNS-over-HTTPS Server</h1>
  <div class="card">
    <p><strong>DoH Endpoint:</strong> <code>/dns-query</code> (RFC 8484 GET &amp; POST)</p>
    <p><strong>Health:</strong> <code>GET /health</code> &nbsp;|&nbsp; <strong>Metrics:</strong> <code>GET /stats</code></p>
  </div>
  <div class="card">
    <div class="grid">
      <div class="stat"><div class="val">{}</div><div class="lbl">Total Queries</div></div>
      <div class="stat"><div class="val">{}</div><div class="lbl">Blocked (Ads/Trackers)</div></div>
      <div class="stat"><div class="val">{}</div><div class="lbl">Cache Hits</div></div>
      <div class="stat"><div class="val">{}</div><div class="lbl">Blocklist Rules</div></div>
    </div>
  </div>
</body>
</html>"#,
        snap.total_queries, snap.blocked_queries, snap.cache_hits, snap.blocked_domains_loaded
    ))
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "fcma-doh",
        rfc: "RFC 8484",
        block_mode: state.block_mode,
        blocked_domains: state.blocklist.blocked_count(),
        allowed_domains: state.blocklist.allowed_count(),
    })
}

async fn stats_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let snap = state.stats.snapshot(
        state.blocklist.blocked_count(),
        state.blocklist.allowed_count(),
        state.cache.len(),
    );
    Json(snap)
}

/// RFC 8484 §4.1 GET handler: `GET /dns-query?dns=<base64url-without-padding>`
async fn doh_get_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(dns_param) = params.get("dns") else {
        state.stats.invalid_queries.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::BAD_REQUEST,
            "missing required 'dns' query parameter",
        )
            .into_response();
    };

    if dns_param.is_empty() {
        state.stats.invalid_queries.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::BAD_REQUEST, "empty 'dns' query parameter").into_response();
    }

    let wire = match URL_SAFE_NO_PAD.decode(dns_param.as_bytes()) {
        Ok(bytes) => bytes,
        Err(_) => {
            state.stats.invalid_queries.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::BAD_REQUEST,
                "invalid base64url encoding in 'dns' query parameter",
            )
                .into_response();
        }
    };

    process_dns_query(state, &wire).await
}

/// RFC 8484 §4.1 POST handler: `POST /dns-query` with `Content-Type: application/dns-message`
async fn doh_post_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let valid_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(DNS_MESSAGE_CONTENT_TYPE)
        })
        .unwrap_or(false);

    if !valid_ct {
        state.stats.invalid_queries.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/dns-message",
        )
            .into_response();
    }

    if body.len() > MAX_DNS_MESSAGE_LEN {
        state.stats.invalid_queries.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::PAYLOAD_TOO_LARGE, "DNS message exceeds 64 KiB").into_response();
    }

    process_dns_query(state, &body).await
}

async fn process_dns_query(state: Arc<AppState>, wire_query: &[u8]) -> Response {
    state.stats.total_queries.fetch_add(1, Ordering::Relaxed);

    let parsed = match dns::parse_query(wire_query) {
        Ok(q) => q,
        Err(DnsError::MessageTooLarge) => {
            state.stats.invalid_queries.fetch_add(1, Ordering::Relaxed);
            return (StatusCode::PAYLOAD_TOO_LARGE, "DNS message too large").into_response();
        }
        Err(err) => {
            state.stats.invalid_queries.fetch_add(1, Ordering::Relaxed);
            return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
        }
    };

    // 1. Check ad & tracker blocklist (with allowlist precedence).
    match state.blocklist.check(&parsed.qname) {
        MatchResult::Blocked(matched_rule) => {
            state.stats.blocked_queries.fetch_add(1, Ordering::Relaxed);
            info!(
                domain = %parsed.qname,
                qtype = %parsed.qtype,
                rule = %matched_rule,
                mode = ?state.block_mode,
                "blocked ad/tracker DNS query"
            );
            match dns::build_blocked_response(&parsed.message, state.block_mode, state.block_ttl) {
                Ok(resp_wire) => return dns_http_response(resp_wire, state.block_ttl),
                Err(err) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response();
                }
            }
        }
        MatchResult::AllowedByRule(rule) => {
            debug!(domain = %parsed.qname, rule = %rule, "allowed by exception rule");
        }
        MatchResult::Pass => {}
    }

    // 2. Check TTL-aware in-memory cache.
    if let Some(hit) = state.cache.get(&parsed.cache_key, parsed.message.id()) {
        state.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
        debug!(
            domain = %parsed.qname,
            qtype = %parsed.qtype,
            ttl = hit.remaining_ttl,
            "DNS cache hit"
        );
        return dns_http_response(hit.wire_response, hit.remaining_ttl);
    }

    // 3. Forward unmodified DNS wire query to upstream resolver.
    state.stats.upstream_queries.fetch_add(1, Ordering::Relaxed);
    match state.upstream.resolve(wire_query).await {
        Ok(resp_wire) => {
            let cache_ttl = if let Some(min_ttl) = dns::extract_min_ttl(&resp_wire) {
                state
                    .cache
                    .insert(parsed.cache_key, resp_wire.clone(), min_ttl)
            } else {
                0
            };
            debug!(
                domain = %parsed.qname,
                qtype = %parsed.qtype,
                ttl = cache_ttl,
                "forwarded DNS query to upstream"
            );
            dns_http_response(resp_wire, cache_ttl)
        }
        Err(err) => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            (StatusCode::BAD_GATEWAY, err.to_string()).into_response()
        }
    }
}

fn dns_http_response(wire_bytes: Vec<u8>, max_age_secs: u32) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(DNS_MESSAGE_CONTENT_TYPE),
    );
    let cache_control = if max_age_secs > 0 {
        format!("max-age={max_age_secs}")
    } else {
        "no-store".to_string()
    };
    if let Ok(val) = HeaderValue::from_str(&cache_control) {
        headers.insert(header::CACHE_CONTROL, val);
    }

    (StatusCode::OK, headers, wire_bytes).into_response()
}
