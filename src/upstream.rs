//! The upstream resolver abstraction and a UDP implementation.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::types::{RecordType, ResolveError, Response};
use crate::wire::{decode_response, encode_query};

/// A resolver the cache asks on a miss. Implementations must be thread safe.
pub trait Upstream: Send + Sync {
    /// Asks the upstream for `name` (normalised, lower case, without trailing dot).
    ///
    /// # Errors
    ///
    /// Returns a [`ResolveError`] when the upstream cannot answer.
    fn query(&self, name: &str, rtype: RecordType) -> Result<Response, ResolveError>;
}

impl<T: Upstream + ?Sized> Upstream for Arc<T> {
    fn query(&self, name: &str, rtype: RecordType) -> Result<Response, ResolveError> {
        (**self).query(name, rtype)
    }
}

/// An [`Upstream`] that sends real DNS messages over UDP to one resolver.
#[derive(Debug, Clone)]
pub struct UdpUpstream {
    addr: SocketAddr,
    timeout: Duration,
}

impl UdpUpstream {
    /// Creates an upstream for the resolver at `addr` with a 2 second timeout.
    #[must_use]
    pub const fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            timeout: Duration::from_secs(2),
        }
    }

    /// Sets the time to wait for the answer.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

fn next_id() -> u16 {
    let hash = RandomState::new().build_hasher().finish();
    u16::try_from(hash & 0xFFFF).unwrap_or(0)
}

fn io_error(err: &std::io::Error) -> ResolveError {
    match err.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => ResolveError::Timeout,
        kind => ResolveError::Upstream(format!("socket error: {kind}")),
    }
}

impl Upstream for UdpUpstream {
    fn query(&self, name: &str, rtype: RecordType) -> Result<Response, ResolveError> {
        let id = next_id();
        let packet = encode_query(id, name, rtype)?;
        let local = if self.addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let socket = UdpSocket::bind(SocketAddr::new(local, 0)).map_err(|e| io_error(&e))?;
        socket
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| io_error(&e))?;
        socket.connect(self.addr).map_err(|e| io_error(&e))?;
        socket.send(&packet).map_err(|e| io_error(&e))?;
        // One deadline for the whole query: a discarded reply does not restart the wait.
        let deadline = Instant::now() + self.timeout;
        let mut buf = [0u8; 4096];
        loop {
            let len = socket.recv(&mut buf).map_err(|e| io_error(&e))?;
            match decode_response(&buf[..len], id, name, rtype) {
                Err(ResolveError::IdMismatch) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(ResolveError::Timeout);
                    }
                    socket
                        .set_read_timeout(Some(remaining))
                        .map_err(|e| io_error(&e))?;
                }
                result => return result,
            }
        }
    }
}
