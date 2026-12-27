// The README is the crate documentation, so its usage examples run as doc tests.
#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

mod cache;
mod name;
mod types;
mod upstream;
mod wire;

pub use cache::{Clock, ManualClock, StubCache, SystemClock};
pub use types::{
    Answer, CacheConfig, Rcode, Record, RecordType, ResolveError, Response, SoaInfo, Stats,
};
pub use upstream::{UdpUpstream, Upstream};
