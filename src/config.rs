use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};

/// How blocked ad/tracker domains are answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlockMode {
    /// Return 0.0.0.0 for A, :: for AAAA, and empty NOERROR for other record types.
    ZeroIp,
    /// Return NXDOMAIN for blocked domains.
    Nxdomain,
}

/// CLI and environment configuration for the FCMA DoH server.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "fcma-doh",
    version,
    about = "RFC 8484 DNS-over-HTTPS (DoH) server with ad & tracker blocking"
)]
pub struct Config {
    /// Address and port to bind the HTTP/DoH server to.
    #[arg(long, env = "FCMA_DOH_BIND", default_value = "127.0.0.1:8053")]
    pub bind: SocketAddr,

    /// Comma-separated upstream DNS UDP servers (failover in order).
    #[arg(
        long,
        env = "FCMA_DOH_UPSTREAMS",
        value_delimiter = ',',
        default_values_t = vec![
            "1.1.1.1:53".parse::<SocketAddr>().expect("valid default upstream"),
            "8.8.8.8:53".parse::<SocketAddr>().expect("valid default upstream"),
            "9.9.9.9:53".parse::<SocketAddr>().expect("valid default upstream"),
        ]
    )]
    pub upstreams: Vec<SocketAddr>,

    /// Path(s) to blocklist files (plain domains, hosts format, or Adblock ||domain^).
    #[arg(long, env = "FCMA_DOH_BLOCKLIST", value_delimiter = ',')]
    pub blocklist: Vec<PathBuf>,

    /// Response mode when a domain matches the blocklist.
    #[arg(long, env = "FCMA_DOH_BLOCK_MODE", value_enum, default_value_t = BlockMode::ZeroIp)]
    pub block_mode: BlockMode,

    /// TTL (seconds) used in synthetic blocked DNS responses.
    #[arg(long, env = "FCMA_DOH_BLOCK_TTL", default_value_t = 300)]
    pub block_ttl: u32,

    /// Upstream UDP query timeout in milliseconds.
    #[arg(long, env = "FCMA_DOH_UPSTREAM_TIMEOUT_MS", default_value_t = 3000)]
    pub upstream_timeout_ms: u64,

    /// Maximum number of cached DNS responses.
    #[arg(long, env = "FCMA_DOH_CACHE_CAPACITY", default_value_t = 10_000)]
    pub cache_capacity: usize,

    /// Minimum cache TTL in seconds.
    #[arg(long, env = "FCMA_DOH_MIN_TTL", default_value_t = 30)]
    pub min_ttl: u32,

    /// Maximum cache TTL in seconds.
    #[arg(long, env = "FCMA_DOH_MAX_TTL", default_value_t = 3600)]
    pub max_ttl: u32,
}

impl Config {
    pub fn upstream_timeout(&self) -> Duration {
        Duration::from_millis(self.upstream_timeout_ms)
    }
}
