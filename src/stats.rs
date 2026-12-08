use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

/// Lock-free runtime metrics for the DoH server.
#[derive(Debug, Default)]
pub struct ServerStats {
    pub total_queries: AtomicU64,
    pub blocked_queries: AtomicU64,
    pub cache_hits: AtomicU64,
    pub upstream_queries: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub invalid_queries: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub cache_hits: u64,
    pub upstream_queries: u64,
    pub upstream_errors: u64,
    pub invalid_queries: u64,
    pub blocked_domains_loaded: usize,
    pub allowed_domains_loaded: usize,
    pub cache_entries: usize,
}

impl ServerStats {
    pub fn snapshot(
        &self,
        blocked_domains_loaded: usize,
        allowed_domains_loaded: usize,
        cache_entries: usize,
    ) -> StatsSnapshot {
        StatsSnapshot {
            total_queries: self.total_queries.load(Ordering::Relaxed),
            blocked_queries: self.blocked_queries.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            upstream_queries: self.upstream_queries.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            invalid_queries: self.invalid_queries.load(Ordering::Relaxed),
            blocked_domains_loaded,
            allowed_domains_loaded,
            cache_entries,
        }
    }
}
