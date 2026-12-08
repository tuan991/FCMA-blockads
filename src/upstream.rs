use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::warn;

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("no upstream DNS servers configured")]
    NoUpstreams,
    #[error("all upstream DNS servers failed (last error: {0})")]
    AllFailed(String),
}

pub type UpstreamFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<u8>, UpstreamError>> + Send + 'a>>;

/// Abstraction for forwarding raw DNS wire queries to an upstream resolver.
pub trait UpstreamResolver: Send + Sync {
    fn resolve<'a>(&'a self, query_wire: &'a [u8]) -> UpstreamFuture<'a>;
}

/// UDP upstream DNS forwarder with sequential failover and timeout.
#[derive(Debug, Clone)]
pub struct UdpUpstreamResolver {
    upstreams: Vec<SocketAddr>,
    timeout_duration: Duration,
}

impl UdpUpstreamResolver {
    pub fn new(upstreams: Vec<SocketAddr>, timeout_duration: Duration) -> Self {
        Self {
            upstreams,
            timeout_duration,
        }
    }

    async fn query_single(&self, server: SocketAddr, query_wire: &[u8]) -> Result<Vec<u8>, String> {
        let bind_addr = match server.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };

        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| format!("bind failed: {e}"))?;
        socket
            .connect(server)
            .await
            .map_err(|e| format!("connect {server} failed: {e}"))?;
        socket
            .send(query_wire)
            .await
            .map_err(|e| format!("send to {server} failed: {e}"))?;

        let mut buf = vec![0u8; 4096];
        let n = timeout(self.timeout_duration, socket.recv(&mut buf))
            .await
            .map_err(|_| format!("timeout waiting for {server}"))?
            .map_err(|e| format!("recv from {server} failed: {e}"))?;

        if n < 12 {
            return Err(format!("truncated DNS response from {server} ({n} bytes)"));
        }

        // Validate DNS transaction ID matches query to guard against stale/spoofed packets.
        if query_wire.len() >= 2 && (buf[0] != query_wire[0] || buf[1] != query_wire[1]) {
            return Err(format!("mismatched DNS transaction ID from {server}"));
        }

        buf.truncate(n);
        Ok(buf)
    }
}

impl UpstreamResolver for UdpUpstreamResolver {
    fn resolve<'a>(&'a self, query_wire: &'a [u8]) -> UpstreamFuture<'a> {
        Box::pin(async move {
            if self.upstreams.is_empty() {
                return Err(UpstreamError::NoUpstreams);
            }

            let mut last_err = String::new();
            for &server in &self.upstreams {
                match self.query_single(server, query_wire).await {
                    Ok(resp) => return Ok(resp),
                    Err(err) => {
                        warn!(upstream = %server, error = %err, "upstream DNS query failed, trying next");
                        last_err = err;
                    }
                }
            }

            Err(UpstreamError::AllFailed(last_err))
        })
    }
}
