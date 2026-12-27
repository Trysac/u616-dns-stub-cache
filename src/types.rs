//! Shared data types of the cache.

use std::fmt;
use std::time::Duration;

/// A DNS record type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordType {
    /// IPv4 address (1).
    A,
    /// Name server (2).
    Ns,
    /// Canonical name (5).
    Cname,
    /// Start of authority (6).
    Soa,
    /// Pointer (12).
    Ptr,
    /// Mail exchange (15).
    Mx,
    /// Text (16).
    Txt,
    /// IPv6 address (28).
    Aaaa,
    /// Service locator (33).
    Srv,
    /// Any other type, by its numeric code.
    Other(u16),
}

impl RecordType {
    /// The numeric type code of the record type.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Other(code) => code,
        }
    }

    /// Maps a numeric code to a record type; unknown codes become [`RecordType::Other`].
    #[must_use]
    pub const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            other => Self::Other(other),
        }
    }
}

/// The response codes the cache understands; every other code is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rcode {
    /// The query succeeded (possibly with an empty answer).
    NoError,
    /// The name does not exist.
    NxDomain,
}

/// One resource record. `data` is the uncompressed wire form of the record data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The record type.
    pub rtype: RecordType,
    /// Time to live in seconds.
    pub ttl: u32,
    /// The record data in wire form (names are never compressed).
    pub data: Vec<u8>,
}

/// The TTL fields of an SOA record, used for negative caching (RFC 2308).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoaInfo {
    /// The TTL of the SOA record itself.
    pub ttl: u32,
    /// The `minimum` field of the SOA record data.
    pub minimum: u32,
}

/// What an [`Upstream`](crate::Upstream) returns for one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The response code.
    pub rcode: Rcode,
    /// The records of the answer section.
    pub records: Vec<Record>,
    /// The SOA of the authority section, when present.
    pub soa: Option<SoaInfo>,
}

/// What the cache returns to callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The response code.
    pub rcode: Rcode,
    /// The records, each with the remaining TTL.
    pub records: Vec<Record>,
    /// The remaining time to live in seconds.
    pub ttl: u32,
    /// True when an expired answer is served because the upstream failed.
    pub stale: bool,
}

/// Counters of cache activity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Lookups answered from a fresh entry.
    pub hits: u64,
    /// Lookups that needed the upstream (or joined a query in flight).
    pub misses: u64,
    /// Entries refreshed by `poll_prefetch`.
    pub prefetches: u64,
    /// Entries removed to respect the capacity.
    pub evictions: u64,
    /// Stale answers served.
    pub stale: u64,
}

/// Why a resolution failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolveError {
    /// The domain name is not valid.
    InvalidName,
    /// The upstream failed (socket or other transport problem).
    Upstream(String),
    /// The upstream answered with a response code other than `NoError` or `NXDOMAIN`.
    ServerFailure(u8),
    /// The answer is not a valid DNS message.
    Malformed(&'static str),
    /// The answer carries another message id than the query.
    IdMismatch,
    /// The upstream did not answer in time.
    Timeout,
}

impl ResolveError {
    /// A stable machine-readable code of the error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidName => "invalid_name",
            Self::Upstream(_) => "upstream_error",
            Self::ServerFailure(_) => "server_failure",
            Self::Malformed(_) => "malformed_message",
            Self::IdMismatch => "id_mismatch",
            Self::Timeout => "timeout",
        }
    }
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("invalid domain name"),
            Self::Upstream(msg) => {
                let short: String = msg.chars().take(200).collect();
                write!(f, "upstream failure: {short}")
            }
            Self::ServerFailure(code) => {
                write!(f, "upstream answered with response code {code}")
            }
            Self::Malformed(why) => write!(f, "malformed DNS message: {why}"),
            Self::IdMismatch => f.write_str("response id does not match the query"),
            Self::Timeout => f.write_str("upstream timed out"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// Configuration of a [`StubCache`](crate::StubCache).
#[derive(Debug, Clone, PartialEq)]
pub struct CacheConfig {
    /// Maximum number of entries (at least 1); least recently used entries are evicted.
    pub capacity: usize,
    /// Lower bound of the cache time in seconds.
    pub min_ttl: u32,
    /// Upper bound of the cache time in seconds.
    pub max_ttl: u32,
    /// Fraction of the TTL (0.0 disables prefetch); a hit in the last part of the TTL queues a refresh.
    pub prefetch_ratio: f64,
    /// How long past expiry an answer may be served when the upstream fails.
    pub serve_stale: Option<Duration>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            capacity: 1024,
            min_ttl: 0,
            max_ttl: 86_400,
            prefetch_ratio: 0.0,
            serve_stale: None,
        }
    }
}

impl CacheConfig {
    /// Sets the capacity.
    #[must_use]
    pub const fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// Sets the lower and upper bound of the cache time, in seconds.
    #[must_use]
    pub const fn with_ttl_bounds(mut self, min_ttl: u32, max_ttl: u32) -> Self {
        self.min_ttl = min_ttl;
        self.max_ttl = max_ttl;
        self
    }

    /// Sets the prefetch ratio.
    #[must_use]
    pub const fn with_prefetch_ratio(mut self, ratio: f64) -> Self {
        self.prefetch_ratio = ratio;
        self
    }

    /// Allows serving expired answers for `window` past expiry when the upstream fails (RFC 8767).
    #[must_use]
    pub const fn serve_stale(mut self, window: Duration) -> Self {
        self.serve_stale = Some(window);
        self
    }
}
