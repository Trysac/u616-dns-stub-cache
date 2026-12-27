# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add `StubCache`: a TTL-aware DNS stub cache with negative caching (RFC 2308), single-flight misses, prefetch, serve-stale (RFC 8767), LRU eviction, statistics and a `UdpUpstream` with a built-in DNS codec.
- Initial project structure from the factory utility template.
