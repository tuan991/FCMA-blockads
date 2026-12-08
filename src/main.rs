use std::path::Path;
use std::sync::Arc;

use clap::Parser;
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use fcma_doh::blocklist::Blocklist;
use fcma_doh::cache::DnsCache;
use fcma_doh::config::Config;
use fcma_doh::server::{build_router, AppState};
use fcma_doh::stats::ServerStats;
use fcma_doh::upstream::UdpUpstreamResolver;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = Config::parse();

    let mut blocklist = Blocklist::new();
    if cfg.blocklist.is_empty() {
        let default_path = Path::new("blocklist.txt");
        if default_path.exists() {
            blocklist.load_file(default_path)?;
            info!(
                path = %default_path.display(),
                blocked = blocklist.blocked_count(),
                allowed = blocklist.allowed_count(),
                "loaded default blocklist"
            );
        } else {
            warn!("no --blocklist specified and ./blocklist.txt not found; running with empty blocklist");
        }
    } else {
        for path in &cfg.blocklist {
            blocklist.load_file(path)?;
            info!(path = %path.display(), "loaded blocklist file");
        }
    }

    let state = Arc::new(AppState {
        blocklist: Arc::new(blocklist),
        cache: Arc::new(DnsCache::new(cfg.cache_capacity, cfg.min_ttl, cfg.max_ttl)),
        upstream: Arc::new(UdpUpstreamResolver::new(
            cfg.upstreams.clone(),
            cfg.upstream_timeout(),
        )),
        stats: Arc::new(ServerStats::default()),
        block_mode: cfg.block_mode,
        block_ttl: cfg.block_ttl,
    });

    info!(
        bind = %cfg.bind,
        upstreams = ?cfg.upstreams,
        block_mode = ?cfg.block_mode,
        blocked_domains = state.blocklist.blocked_count(),
        allowed_domains = state.blocklist.allowed_count(),
        "starting FCMA RFC 8484 DoH server"
    );

    let app = build_router(state);
    let listener = TcpListener::bind(cfg.bind).await?;

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    info!("server shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            warn!(error = %err, "failed to install Ctrl+C handler");
        }
    };

    ctrl_c.await;
    info!("received shutdown signal");
}
