use std::time::{Duration, Instant};

use dashmap::DashMap;
use hickory_proto::rr::{DNSClass, RecordType};

/// Key identifying a single DNS question in the response cache.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub qname: String,
    pub qtype: RecordType,
    pub qclass: DNSClass,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    wire_response: Vec<u8>,
    expires_at: Instant,
}

/// Hit result returned from [`DnsCache::get`].
#[derive(Debug, Clone)]
pub struct CacheHit {
    pub wire_response: Vec<u8>,
    pub remaining_ttl: u32,
}

/// Concurrent, TTL-aware in-memory DNS response cache.
pub struct DnsCache {
    entries: DashMap<CacheKey, CacheEntry>,
    capacity: usize,
    min_ttl: u32,
    max_ttl: u32,
}

impl DnsCache {
    pub fn new(capacity: usize, min_ttl: u32, max_ttl: u32) -> Self {
        let clamped_max = max_ttl.max(min_ttl);
        Self {
            entries: DashMap::with_capacity(capacity.min(4096)),
            capacity,
            min_ttl,
            max_ttl: clamped_max,
        }
    }

    /// Look up a cached response and rewrite its DNS transaction ID to `request_id`.
    pub fn get(&self, key: &CacheKey, request_id: u16) -> Option<CacheHit> {
        if self.capacity == 0 {
            return None;
        }
        let now = Instant::now();
        let entry = self.entries.get(key)?;
        if entry.expires_at <= now {
            drop(entry);
            self.entries.remove(key);
            return None;
        }

        let remaining_ttl = entry
            .expires_at
            .saturating_duration_since(now)
            .as_secs()
            .min(u64::from(u32::MAX)) as u32;
        let mut wire = entry.wire_response.clone();
        if wire.len() >= 2 {
            let id_bytes = request_id.to_be_bytes();
            wire[0] = id_bytes[0];
            wire[1] = id_bytes[1];
        }

        Some(CacheHit {
            wire_response: wire,
            remaining_ttl: remaining_ttl.max(1),
        })
    }

    /// Store a DNS wire response with TTL clamped to `[min_ttl, max_ttl]`.
    /// Returns the effective TTL in seconds.
    pub fn insert(&self, key: CacheKey, wire_response: Vec<u8>, ttl_secs: u32) -> u32 {
        let effective_ttl = ttl_secs.clamp(self.min_ttl, self.max_ttl);
        if self.capacity == 0 || wire_response.len() < 12 {
            return effective_ttl;
        }

        if self.entries.len() >= self.capacity {
            self.evict_expired_or_trim();
        }

        let expires_at = Instant::now() + Duration::from_secs(u64::from(effective_ttl));
        self.entries.insert(
            key,
            CacheEntry {
                wire_response,
                expires_at,
            },
        );
        effective_ttl
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn evict_expired_or_trim(&self) {
        let now = Instant::now();
        self.entries.retain(|_, v| v.expires_at > now);

        // If still at or above capacity after removing expired entries,
        // drop a slice of entries to keep memory bounded.
        if self.entries.len() >= self.capacity {
            let to_remove = (self.capacity / 10).max(1);
            let keys: Vec<CacheKey> = self
                .entries
                .iter()
                .take(to_remove)
                .map(|r| r.key().clone())
                .collect();
            for k in keys {
                self.entries.remove(&k);
            }
        }
    }
}
