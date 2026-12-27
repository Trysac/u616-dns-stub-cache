# dns-stub-cache

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/Trysac/u616-dns-stub-cache/actions/workflows/ci.yml/badge.svg)](https://github.com/Trysac/u616-dns-stub-cache/actions/workflows/ci.yml)

Caches DNS answers in front of an upstream resolver, honours TTL, merges equal queries and refreshes popular names before they expire

## Problem

Describe in two or three sentences the concrete problem this utility solves, who hits it, and what
they do today without it. Replace this paragraph when the first real feature lands.

## Install

```sh
cargo add trysac-dns-stub-cache --git https://github.com/Trysac/u616-dns-stub-cache
```

Requires Rust 1.88 or newer. No dependencies outside the standard library.

## Usage

```rust
use dns_stub_cache::{Error, normalize};

// normalize trims surrounding whitespace and lower-cases the text.
assert_eq!(normalize("  Hello World ").as_deref(), Ok("hello world"));

// Blank input is rejected explicitly instead of returning an empty string.
assert_eq!(dns_stub_cache::normalize("   "), Err(Error::Blank));
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md) and [decisions](docs/decisions/)
- [Testing](docs/TESTING.md) and [security](docs/SECURITY.md)
- [Project record](docs/PROJECT.md) and [stack](docs/STACK.md)
- [Changelog](CHANGELOG.md) and [contributing guide](CONTRIBUTING.md)

## How to verify

Run `make ci` from the repository root. It runs the same gate as the factory and CI, and it must pass before a pull request.

## License

[MIT](LICENSE) (c) 2026 Miguel Gomez
