//! Property test: the cache against a simple model made of a `Vec` of entries and a manual clock.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use proptest::prelude::*;

// Its own import group: rustfmt sorts imports within a group, and the crate name varies per repository.
use dns_stub_cache::{
    CacheConfig, ManualClock, Rcode, Record, RecordType, ResolveError, Response, StubCache,
    Upstream,
};

const TTL: u32 = 4;
const CAPACITY: usize = 2;

struct Counting {
    calls: Arc<AtomicUsize>,
}

impl Upstream for Counting {
    fn query(&self, _name: &str, _rtype: RecordType) -> Result<Response, ResolveError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Response {
            rcode: Rcode::NoError,
            records: vec![Record {
                rtype: RecordType::A,
                ttl: TTL,
                data: vec![192, 0, 2, 1],
            }],
            soa: None,
        })
    }
}

proptest! {
    #[test]
    fn cache_matches_the_model(ops in proptest::collection::vec((0u64..6, 0usize..4), 1..60)) {
        let calls = Arc::new(AtomicUsize::new(0));
        let clock = ManualClock::default();
        let cache = StubCache::new(
            Counting { calls: Arc::clone(&calls) },
            clock.clone(),
            CacheConfig::default().with_capacity(CAPACITY),
        );
        // Entries in least-recently-used order: (name index, expiry in seconds).
        let mut model: Vec<(usize, u64)> = Vec::new();
        let mut now = 0u64;
        let mut model_calls = 0usize;
        let (mut hits, mut misses, mut evictions) = (0u64, 0u64, 0u64);
        for (advance, idx) in ops {
            clock.advance(Duration::from_secs(advance));
            now += advance;
            let name = format!("n{idx}.example");
            let pos = model.iter().position(|e| e.0 == idx);
            let fresh = pos.filter(|&p| model[p].1 > now);
            let answer = cache.resolve(&name, RecordType::A).unwrap();
            if let Some(p) = fresh {
                let entry = model.remove(p);
                hits += 1;
                prop_assert_eq!(u64::from(answer.ttl), entry.1 - now);
                model.push(entry);
            } else {
                misses += 1;
                model_calls += 1;
                if let Some(p) = pos {
                    model.remove(p);
                }
                model.push((idx, now + u64::from(TTL)));
                if model.len() > CAPACITY {
                    model.remove(0);
                    evictions += 1;
                }
                prop_assert_eq!(answer.ttl, TTL);
            }
            prop_assert_eq!(calls.load(Ordering::SeqCst), model_calls);
            prop_assert_eq!(cache.len(), model.len());
        }
        let stats = cache.stats();
        prop_assert_eq!(stats.hits, hits);
        prop_assert_eq!(stats.misses, misses);
        prop_assert_eq!(stats.evictions, evictions);
    }
}
