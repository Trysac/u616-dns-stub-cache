# trysac-dns-stub-cache

A DNS stub cache in front of an upstream resolver. It honours TTL, caches negative answers as RFC 2308
says, merges equal concurrent queries into one, refreshes popular names before they expire and can
serve stale answers when the upstream fails (RFC 8767). The crate name is `trysac-dns-stub-cache`;
the library is `dns_stub_cache`.

## Install

The package is not published yet, so install it from the repository:

```sh
cargo add --git https://github.com/Trysac/u616-dns-stub-cache trysac-dns-stub-cache
```

## Usage

The cache takes an `Upstream` and a `Clock`. `UdpUpstream` sends real DNS messages over UDP;
any other `Upstream` (a fake in tests, for instance) works too.

```rust
use dns_stub_cache::{CacheConfig, ManualClock, Rcode, Record, RecordType, ResolveError, Response, StubCache, Upstream};

struct Fixed;

impl Upstream for Fixed {
    fn query(&self, _name: &str, _rtype: RecordType) -> Result<Response, ResolveError> {
        Ok(Response {
            rcode: Rcode::NoError,
            records: vec![Record { rtype: RecordType::A, ttl: 300, data: vec![192, 0, 2, 1] }],
            soa: None,
        })
    }
}

let cache = StubCache::new(Fixed, ManualClock::default(), CacheConfig::default());
let first = cache.resolve("Example.COM.", RecordType::A).unwrap();
let second = cache.resolve("example.com", RecordType::A).unwrap();
assert_eq!(first.records, second.records);
assert_eq!(cache.stats().hits, 1);
```

With the UDP upstream (no packet is sent until a name is resolved):

```rust
use dns_stub_cache::{CacheConfig, RecordType, ResolveError, StubCache, SystemClock, UdpUpstream};

let addr = "127.0.0.1:5353".parse().unwrap();
let cache = StubCache::new(UdpUpstream::new(addr), SystemClock::new(), CacheConfig::default());
assert!(matches!(cache.resolve("bad..name", RecordType::A), Err(ResolveError::InvalidName)));
assert_eq!(cache.stats().misses, 0);
```

## Behaviour

- Names are case-insensitive and a trailing dot is ignored; a label longer than 63 bytes gives `ResolveError::InvalidName`.
- A positive answer is kept for the smallest record TTL, limited by `min_ttl` and `max_ttl`; the TTL returned is the time that remains.
- `NXDOMAIN` and empty answers are kept for the smaller of the SOA TTL and its `minimum`; without an SOA they are not cached.
- Concurrent callers that ask for the same missing key share one upstream query.
- With `prefetch_ratio` 0.1 a hit in the last 10 % of the TTL queues a refresh that `poll_prefetch()` performs once.
- `CacheConfig::serve_stale(Duration)` serves an expired answer marked `stale: true` only when the upstream fails.
- `capacity` bounds the entries with least-recently-used eviction; `stats()` returns `hits`, `misses`, `prefetches`, `evictions` and `stale`.

Out of scope: recursion, DNSSEC validation, DNS over HTTPS or TLS and listening for DNS clients.

## How to verify

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo run --locked --manifest-path scripts/check/Cargo.toml
```

The tests use no remote service: the UDP tests talk to a responder on `127.0.0.1`. No external
conformance suite was run.

## Licence

MIT.
