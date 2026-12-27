# Architecture

`dns_stub_cache` is a small library crate with five modules.

| Module | Role |
|---|---|
| `types` | Public data types: `RecordType`, `Rcode`, `Record`, `Response`, `Answer`, `Stats`, `CacheConfig`, `ResolveError`. |
| `name` | Validation and normalisation of domain names (lower case, no trailing dot, labels up to 63 bytes, names up to 253 bytes, input up to 512 bytes). |
| `wire` | RFC 1035 codec: query encoding, response decoding with compression pointers (at most 16 hops), SOA parsing. |
| `upstream` | The `Upstream` trait and `UdpUpstream`, one connected UDP socket per query, which checks id, QR bit and question. |
| `cache` | `StubCache`, the `Clock` trait, `SystemClock` and `ManualClock`. |

## Cache design

All state sits behind one `Mutex` (entries, in-flight queries, prefetch queue, counters). The mutex is never
held during an upstream call. A miss registers a `Flight` (a slot plus a condition variable); the first caller
becomes the leader and queries the upstream, later callers wait on the flight and receive the leader's result.
The entry and the removal of the flight happen under one lock, so a late caller sees the entry. A drop guard
releases followers with an error if the leader panics.

Entries record the store time and the cache TTL on the injected clock, so the remaining TTL is exact and tests
advance time with `ManualClock`. Each entry carries a use counter; eviction removes the entry with the lowest value
(least recently used). Stale answers are served with a TTL of 30 seconds as RFC 8767 suggests.

## Limits

Capacity (default 1024), name sizes, 16 compression hops, a 4096-byte receive buffer and a 2 second default timeout
bound memory and time. Errors carry stable codes through `ResolveError::code()`.
