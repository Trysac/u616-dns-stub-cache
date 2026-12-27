# Hand-written DNS codec and one-lock single-flight cache

Status: accepted (generated, pending human review)

## Context

The cache must encode and decode real DNS messages for UdpUpstream and merge equal concurrent queries. hickory-proto was allowed as a dependency, but only a small part of the DNS format is needed (one question, A/AAAA/NS/CNAME/PTR/MX/SOA/other records), and its 0.26 API surface could not be verified while writing.

## Decision

Implement a minimal RFC 1035 codec in src/wire.rs with strict bounds (16 compression hops, 253-byte names, bounds-checked reads) and do not depend on hickory-proto. The cache keeps all state behind one mutex that is never held during upstream calls, uses a per-key flight (slot plus condition variable) for single-flight, and takes time from an injected Clock.

## Consequences

The crate has no runtime dependencies and a small attack surface that unit and UDP tests cover. Only the listed record types are expanded; others are kept as raw data, so names compressed inside unknown record types are not expanded. A single mutex is simple and correct but limits scalability under extreme contention; sharding is possible later without changing the API.
