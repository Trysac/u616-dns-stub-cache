//! Tests of the cache through the public API, with fakes of the upstream and the clock.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

// Its own import group: rustfmt sorts imports within a group, and the crate name varies per repository.
use dns_stub_cache::{
    CacheConfig, Clock, ManualClock, Rcode, Record, RecordType, ResolveError, Response, SoaInfo,
    StubCache, SystemClock, Upstream,
};

type Handler = Box<dyn Fn(&str, RecordType, usize) -> Result<Response, ResolveError> + Send + Sync>;

struct Fake {
    calls: Arc<AtomicUsize>,
    handler: Handler,
}

impl Upstream for Fake {
    fn query(&self, name: &str, rtype: RecordType) -> Result<Response, ResolveError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        (self.handler)(name, rtype, n)
    }
}

fn build(
    handler: impl Fn(&str, RecordType, usize) -> Result<Response, ResolveError> + Send + Sync + 'static,
    config: CacheConfig,
) -> (StubCache, ManualClock, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let fake = Fake {
        calls: Arc::clone(&calls),
        handler: Box::new(handler),
    };
    let clock = ManualClock::default();
    (StubCache::new(fake, clock.clone(), config), clock, calls)
}

fn positive(ttls: &[u32]) -> Response {
    Response {
        rcode: Rcode::NoError,
        records: ttls
            .iter()
            .map(|&ttl| Record {
                rtype: RecordType::A,
                ttl,
                data: vec![192, 0, 2, 1],
            })
            .collect(),
        soa: None,
    }
}

fn negative(rcode: Rcode, soa: Option<SoaInfo>) -> Response {
    Response {
        rcode,
        records: Vec::new(),
        soa,
    }
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn count(calls: &Arc<AtomicUsize>) -> usize {
    calls.load(Ordering::SeqCst)
}

#[test]
fn equal_names_share_one_entry() {
    let (cache, _clock, calls) = build(
        |name, _, _| {
            assert_eq!(name, "example.com");
            Ok(positive(&[300]))
        },
        CacheConfig::default(),
    );
    let first = cache.resolve("Example.COM.", RecordType::A).unwrap();
    let second = cache.resolve("example.com", RecordType::A).unwrap();
    assert_eq!(first.records, second.records);
    assert_eq!(count(&calls), 1);
    assert_eq!(cache.len(), 1);
    assert!(!cache.is_empty());
    cache.resolve("example.com", RecordType::Aaaa).unwrap();
    assert_eq!(count(&calls), 2);
}

#[test]
fn invalid_names_are_rejected() {
    let (cache, _clock, calls) = build(|_, _, _| Ok(positive(&[10])), CacheConfig::default());
    let long_label = format!("{}.example.com", "a".repeat(64));
    assert_eq!(
        cache.resolve(&long_label, RecordType::A),
        Err(ResolveError::InvalidName)
    );
    let ok_label = format!("{}.example.com", "a".repeat(63));
    assert!(cache.resolve(&ok_label, RecordType::A).is_ok());
    let too_long = format!("{}.com", "a.".repeat(130));
    for bad in [
        "",
        "a..b",
        "..",
        "caf\u{e9}.com",
        "a b.com",
        &too_long,
        &"x".repeat(600),
    ] {
        assert_eq!(
            cache.resolve(bad, RecordType::A),
            Err(ResolveError::InvalidName),
            "input {:?}",
            bad.chars().take(20).collect::<String>()
        );
    }
    assert_eq!(count(&calls), 1);
    assert!(cache.resolve(".", RecordType::Ns).is_ok());
}

#[test]
fn ttl_is_the_smallest_and_counts_down() {
    let (cache, clock, calls) = build(|_, _, _| Ok(positive(&[300, 60])), CacheConfig::default());
    let first = cache.resolve("a.example", RecordType::A).unwrap();
    assert_eq!(first.ttl, 60);
    assert!(first.records.iter().all(|r| r.ttl == 60));
    clock.advance(secs(20));
    let second = cache.resolve("a.example", RecordType::A).unwrap();
    assert_eq!(second.ttl, 40);
    assert_eq!(second.records[0].ttl, 40);
    assert!(!second.stale);
    assert_eq!(count(&calls), 1);
    clock.advance(secs(40));
    cache.resolve("a.example", RecordType::A).unwrap();
    assert_eq!(count(&calls), 2);
}

#[test]
fn ttl_is_limited_by_min_and_max() {
    let config = CacheConfig::default().with_ttl_bounds(30, 100);
    let (low, _c, _n) = build(|_, _, _| Ok(positive(&[5])), config.clone());
    assert_eq!(low.resolve("a.example", RecordType::A).unwrap().ttl, 30);
    let (high, _c, _n) = build(|_, _, _| Ok(positive(&[300])), config);
    assert_eq!(high.resolve("a.example", RecordType::A).unwrap().ttl, 100);
    let (zero, _c, calls) = build(
        |_, _, _| Ok(positive(&[0])),
        CacheConfig::default().with_ttl_bounds(0, 0),
    );
    zero.resolve("a.example", RecordType::A).unwrap();
    zero.resolve("a.example", RecordType::A).unwrap();
    assert_eq!(count(&calls), 2);
}

#[test]
fn nxdomain_uses_the_smaller_of_soa_ttl_and_minimum() {
    let soa = SoaInfo {
        ttl: 100,
        minimum: 30,
    };
    let (cache, clock, calls) = build(
        move |_, _, _| Ok(negative(Rcode::NxDomain, Some(soa))),
        CacheConfig::default(),
    );
    let first = cache.resolve("nope.example", RecordType::A).unwrap();
    assert_eq!(first.rcode, Rcode::NxDomain);
    assert_eq!(first.ttl, 30);
    assert_eq!(first.records, Vec::<Record>::new());
    clock.advance(secs(29));
    assert_eq!(cache.resolve("nope.example", RecordType::A).unwrap().ttl, 1);
    assert_eq!(count(&calls), 1);
    clock.advance(secs(2));
    cache.resolve("nope.example", RecordType::A).unwrap();
    assert_eq!(count(&calls), 2);

    let swapped = SoaInfo {
        ttl: 20,
        minimum: 300,
    };
    let (cache, _c, _n) = build(
        move |_, _, _| Ok(negative(Rcode::NxDomain, Some(swapped))),
        CacheConfig::default(),
    );
    assert_eq!(
        cache.resolve("nope.example", RecordType::A).unwrap().ttl,
        20
    );
}

#[test]
fn empty_answer_with_soa_is_cached_and_without_soa_is_not() {
    let soa = SoaInfo {
        ttl: 60,
        minimum: 60,
    };
    let (cache, _c, calls) = build(
        move |_, _, _| Ok(negative(Rcode::NoError, Some(soa))),
        CacheConfig::default(),
    );
    cache.resolve("empty.example", RecordType::Txt).unwrap();
    cache.resolve("empty.example", RecordType::Txt).unwrap();
    assert_eq!(count(&calls), 1);

    let (cache, _c, calls) = build(
        |_, _, _| Ok(negative(Rcode::NxDomain, None)),
        CacheConfig::default(),
    );
    let answer = cache.resolve("nope.example", RecordType::A).unwrap();
    assert_eq!(answer.ttl, 0);
    cache.resolve("nope.example", RecordType::A).unwrap();
    assert_eq!(count(&calls), 2);
    assert!(cache.is_empty());
}

struct Gate {
    calls: AtomicUsize,
    open: Mutex<bool>,
    cv: Condvar,
}

impl Upstream for Gate {
    fn query(&self, _name: &str, _rtype: RecordType) -> Result<Response, ResolveError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.cv.wait(open).unwrap();
        }
        Ok(positive(&[60]))
    }
}

#[test]
fn equal_misses_share_one_upstream_query() {
    let gate = Arc::new(Gate {
        calls: AtomicUsize::new(0),
        open: Mutex::new(false),
        cv: Condvar::new(),
    });
    let cache = Arc::new(StubCache::new(
        Arc::clone(&gate),
        ManualClock::default(),
        CacheConfig::default(),
    ));
    let handles: Vec<_> = (0..50)
        .map(|_| {
            let cache = Arc::clone(&cache);
            thread::spawn(move || cache.resolve("shared.example", RecordType::A))
        })
        .collect();
    for _ in 0..10_000 {
        if cache.stats().misses == 50 {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(cache.stats().misses, 50);
    *gate.open.lock().unwrap() = true;
    gate.cv.notify_all();
    for handle in handles {
        assert!(handle.join().unwrap().is_ok());
    }
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn prefetch_refreshes_once_after_a_late_hit() {
    let (cache, clock, calls) = build(
        |_, _, _| Ok(positive(&[100])),
        CacheConfig::default().with_prefetch_ratio(0.1),
    );
    cache.resolve("hot.example", RecordType::A).unwrap();
    clock.advance(secs(89));
    assert_eq!(cache.resolve("hot.example", RecordType::A).unwrap().ttl, 11);
    assert_eq!(cache.poll_prefetch(), 0);
    clock.advance(secs(2));
    let late = cache.resolve("hot.example", RecordType::A).unwrap();
    assert_eq!(late.ttl, 9);
    assert!(!late.stale);
    cache.resolve("hot.example", RecordType::A).unwrap();
    assert_eq!(count(&calls), 1);
    assert_eq!(cache.poll_prefetch(), 1);
    assert_eq!(count(&calls), 2);
    assert_eq!(cache.poll_prefetch(), 0);
    assert_eq!(cache.stats().prefetches, 1);
    assert_eq!(
        cache.resolve("hot.example", RecordType::A).unwrap().ttl,
        100
    );
}

#[test]
fn failed_prefetch_can_be_queued_again() {
    let (cache, clock, _calls) = build(
        |_, _, n| {
            if n == 1 {
                Err(ResolveError::Timeout)
            } else {
                Ok(positive(&[100]))
            }
        },
        CacheConfig::default().with_prefetch_ratio(0.1),
    );
    cache.resolve("hot.example", RecordType::A).unwrap();
    clock.advance(secs(95));
    cache.resolve("hot.example", RecordType::A).unwrap();
    assert_eq!(cache.poll_prefetch(), 0);
    cache.resolve("hot.example", RecordType::A).unwrap();
    assert_eq!(cache.poll_prefetch(), 1);
}

#[test]
fn serve_stale_only_when_the_upstream_fails() {
    let config = CacheConfig::default().serve_stale(Duration::from_secs(60));
    let (cache, clock, calls) = build(
        |_, _, n| {
            if n == 0 {
                Ok(positive(&[10]))
            } else {
                Err(ResolveError::Timeout)
            }
        },
        config,
    );
    cache.resolve("old.example", RecordType::A).unwrap();
    clock.advance(secs(20));
    let stale = cache.resolve("old.example", RecordType::A).unwrap();
    assert!(stale.stale);
    assert_eq!(stale.records[0].data, vec![192, 0, 2, 1]);
    assert_eq!(count(&calls), 2);
    assert_eq!(cache.stats().stale, 1);
    clock.advance(secs(100));
    assert_eq!(
        cache.resolve("old.example", RecordType::A),
        Err(ResolveError::Timeout)
    );
    assert_eq!(
        cache.resolve("never.example", RecordType::A),
        Err(ResolveError::Timeout)
    );
}

#[test]
fn fresh_answers_are_not_stale_and_errors_propagate_without_serve_stale() {
    let config = CacheConfig::default().serve_stale(Duration::from_secs(60));
    let (cache, _c, _n) = build(|_, _, _| Ok(positive(&[10])), config);
    assert!(!cache.resolve("ok.example", RecordType::A).unwrap().stale);

    let (cache, clock, _n) = build(
        |_, _, n| {
            if n == 0 {
                Ok(positive(&[10]))
            } else {
                Err(ResolveError::ServerFailure(2))
            }
        },
        CacheConfig::default(),
    );
    cache.resolve("ok.example", RecordType::A).unwrap();
    clock.advance(secs(11));
    assert_eq!(
        cache.resolve("ok.example", RecordType::A),
        Err(ResolveError::ServerFailure(2))
    );
}

#[test]
fn least_recently_used_entry_is_evicted() {
    let (cache, _c, calls) = build(
        |_, _, _| Ok(positive(&[600])),
        CacheConfig::default().with_capacity(2),
    );
    let ask = |name: &str| cache.resolve(name, RecordType::A).unwrap();
    ask("a.example");
    ask("b.example");
    ask("a.example");
    ask("c.example");
    assert_eq!(cache.stats().evictions, 1);
    ask("a.example");
    assert_eq!(count(&calls), 3);
    ask("b.example");
    assert_eq!(count(&calls), 4);
    let stats = cache.stats();
    assert_eq!((stats.hits, stats.misses, stats.evictions), (2, 4, 2));
    assert_eq!(cache.len(), 2);
}

#[test]
fn min_ttl_max_ttl_nxdomain_and_stale_true() {
    let config = CacheConfig::default().with_ttl_bounds(30, 100);
    assert_eq!((config.min_ttl, config.max_ttl), (30, 100));
    let (cache, _c, _n) = build(
        |_, _, _| Ok(negative(Rcode::NxDomain, None)),
        CacheConfig::default(),
    );
    let answer = cache.resolve("nx.example", RecordType::A).unwrap();
    assert_eq!(answer.rcode, Rcode::NxDomain); // NXDOMAIN
    let (cache, clock, _n) = build(
        |_, _, n| {
            if n == 0 {
                Ok(positive(&[10]))
            } else {
                Err(ResolveError::Timeout)
            }
        },
        CacheConfig::default().serve_stale(Duration::from_secs(60)),
    );
    cache.resolve("s.example", RecordType::A).unwrap();
    clock.advance(secs(20));
    let stale = cache.resolve("s.example", RecordType::A).unwrap();
    assert!(stale.stale, "stale: true");
}

#[test]
fn zero_capacity_is_raised_to_one() {
    let (cache, _c, _n) = build(
        |_, _, _| Ok(positive(&[600])),
        CacheConfig::default().with_capacity(0),
    );
    cache.resolve("a.example", RecordType::A).unwrap();
    cache.resolve("b.example", RecordType::A).unwrap();
    assert_eq!(cache.len(), 1);
}

#[test]
fn a_panicking_upstream_does_not_wedge_the_key() {
    let (cache, _c, calls) = build(
        |_, _, n| {
            assert!(n != 0, "upstream exploded");
            Ok(positive(&[60]))
        },
        CacheConfig::default(),
    );
    let crashed = catch_unwind(AssertUnwindSafe(|| {
        let _ = cache.resolve("boom.example", RecordType::A);
    }));
    assert!(crashed.is_err());
    assert!(cache.resolve("boom.example", RecordType::A).is_ok());
    assert_eq!(count(&calls), 2);
}

#[test]
fn small_types_behave() {
    for rtype in [
        RecordType::A,
        RecordType::Ns,
        RecordType::Cname,
        RecordType::Soa,
        RecordType::Ptr,
        RecordType::Mx,
        RecordType::Txt,
        RecordType::Aaaa,
        RecordType::Srv,
    ] {
        assert_eq!(RecordType::from_code(rtype.code()), rtype);
    }
    assert_eq!(RecordType::from_code(99), RecordType::Other(99));
    assert_eq!(RecordType::Other(99).code(), 99);

    let errors = [
        (ResolveError::InvalidName, "invalid_name"),
        (ResolveError::Upstream("x".repeat(500)), "upstream_error"),
        (ResolveError::ServerFailure(2), "server_failure"),
        (ResolveError::Malformed("why"), "malformed_message"),
        (ResolveError::IdMismatch, "id_mismatch"),
        (ResolveError::Timeout, "timeout"),
    ];
    for (err, code) in errors {
        assert_eq!(err.code(), code);
        assert!(err.to_string().len() < 260);
    }

    let config = CacheConfig::default();
    assert_eq!(config.capacity, 1024);
    assert_eq!(config.serve_stale, None);

    let system = SystemClock::default();
    let first = system.now();
    assert!(system.now() >= first);
    let manual = ManualClock::default();
    manual.set(secs(5));
    manual.advance(secs(1));
    assert_eq!(Arc::new(manual).now(), secs(6));
}
