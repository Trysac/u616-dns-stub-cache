//! The cache itself.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::name::normalize;
use crate::types::{Answer, CacheConfig, Rcode, Record, RecordType, ResolveError, Response, Stats};
use crate::upstream::Upstream;

/// TTL reported for stale answers (RFC 8767 suggests 30 seconds).
const STALE_TTL: u32 = 30;

type Key = (String, RecordType);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A monotonic time source; injected so tests control time.
pub trait Clock: Send + Sync {
    /// The time elapsed since an arbitrary fixed origin.
    fn now(&self) -> Duration;
}

impl<T: Clock + ?Sized> Clock for Arc<T> {
    fn now(&self) -> Duration {
        (**self).now()
    }
}

/// A [`Clock`] backed by [`Instant`].
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// Creates a clock whose origin is now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }
}

/// A manually advanced [`Clock`]; clones share the same time.
#[derive(Debug, Clone, Default)]
pub struct ManualClock {
    now: Arc<Mutex<Duration>>,
}

impl ManualClock {
    /// Moves the clock forward.
    pub fn advance(&self, by: Duration) {
        let mut now = lock(&self.now);
        *now = now.saturating_add(by);
    }

    /// Sets the clock to an absolute time.
    pub fn set(&self, to: Duration) {
        *lock(&self.now) = to;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Duration {
        *lock(&self.now)
    }
}

fn ceil_secs(d: Duration) -> u32 {
    u32::try_from(d.as_millis().div_ceil(1000)).unwrap_or(u32::MAX)
}

struct Entry {
    rcode: Rcode,
    records: Vec<Record>,
    stored: Duration,
    ttl: u32,
    last_used: u64,
    queued: bool,
}

impl Entry {
    fn expires(&self) -> Duration {
        self.stored + Duration::from_secs(u64::from(self.ttl))
    }

    fn remaining(&self, now: Duration) -> Duration {
        self.expires().saturating_sub(now)
    }

    fn answer(&self, now: Duration) -> Answer {
        let ttl = ceil_secs(self.remaining(now));
        Answer {
            rcode: self.rcode,
            records: with_ttl(&self.records, ttl),
            ttl,
            stale: false,
        }
    }
}

fn with_ttl(records: &[Record], ttl: u32) -> Vec<Record> {
    records
        .iter()
        .map(|r| Record {
            rtype: r.rtype,
            ttl,
            data: r.data.clone(),
        })
        .collect()
}

fn stale_answer(entry: &Entry) -> Answer {
    Answer {
        rcode: entry.rcode,
        records: with_ttl(&entry.records, STALE_TTL),
        ttl: STALE_TTL,
        stale: true,
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    inflight: HashMap<Key, Arc<Flight>>,
    prefetch: VecDeque<Key>,
    tick: u64,
    stats: Stats,
}

/// One upstream query in flight, shared by every caller asking the same key.
struct Flight {
    slot: Mutex<Option<Result<Answer, ResolveError>>>,
    cv: Condvar,
}

impl Flight {
    fn new() -> Self {
        Self {
            slot: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, result: Result<Answer, ResolveError>) {
        *lock(&self.slot) = Some(result);
        self.cv.notify_all();
    }

    fn wait(&self) -> Result<Answer, ResolveError> {
        let mut slot = lock(&self.slot);
        loop {
            if let Some(result) = slot.as_ref() {
                return result.clone();
            }
            slot = self.cv.wait(slot).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Releases the followers with an error when the leader unwinds before finishing.
struct Guard<'a> {
    state: &'a Mutex<State>,
    key: &'a Key,
    flight: &'a Arc<Flight>,
    finished: bool,
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            lock(self.state).inflight.remove(self.key);
            self.flight
                .complete(Err(ResolveError::Upstream("query aborted".to_string())));
        }
    }
}

enum Role {
    Lead(Arc<Flight>),
    Follow(Arc<Flight>),
}

/// A caching stub resolver in front of an [`Upstream`].
pub struct StubCache {
    upstream: Box<dyn Upstream>,
    clock: Box<dyn Clock>,
    config: CacheConfig,
    state: Mutex<State>,
}

impl StubCache {
    /// Creates a cache. A capacity of 0 is raised to 1.
    #[must_use]
    pub fn new(
        upstream: impl Upstream + 'static,
        clock: impl Clock + 'static,
        mut config: CacheConfig,
    ) -> Self {
        config.capacity = config.capacity.max(1);
        Self {
            upstream: Box::new(upstream),
            clock: Box::new(clock),
            config,
            state: Mutex::new(State::default()),
        }
    }

    /// Resolves `name`; names are case-insensitive and a trailing dot is ignored.
    /// Concurrent callers asking for the same missing key share one upstream query.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError::InvalidName`] for an invalid name and the upstream error
    /// when the upstream fails and no stale answer may be served.
    pub fn resolve(&self, name: &str, rtype: RecordType) -> Result<Answer, ResolveError> {
        let key: Key = (normalize(name)?, rtype);
        let role = {
            let mut st = lock(&self.state);
            let now = self.clock.now();
            if let Some(answer) = self.lookup(&mut st, &key, now) {
                return Ok(answer);
            }
            st.stats.misses += 1;
            if let Some(flight) = st.inflight.get(&key) {
                Role::Follow(Arc::clone(flight))
            } else {
                let flight = Arc::new(Flight::new());
                st.inflight.insert(key.clone(), Arc::clone(&flight));
                Role::Lead(flight)
            }
        };
        match role {
            Role::Follow(flight) => flight.wait(),
            Role::Lead(flight) => self.lead(&key, &flight),
        }
    }

    /// Refreshes the entries that were hit in the last part of their TTL and returns how many
    /// were refreshed. Call it from a worker thread or a timer.
    pub fn poll_prefetch(&self) -> usize {
        let keys: Vec<Key> = lock(&self.state).prefetch.drain(..).collect();
        let mut refreshed = 0;
        for key in keys {
            let fetched = self.upstream.query(&key.0, key.1);
            let mut st = lock(&self.state);
            if let Ok(resp) = fetched {
                let now = self.clock.now();
                self.store(&mut st, &key, &resp, now);
                st.stats.prefetches += 1;
                refreshed += 1;
            }
            if let Some(entry) = st.entries.get_mut(&key) {
                entry.queued = false;
            }
        }
        refreshed
    }

    /// A snapshot of the counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        lock(&self.state).stats
    }

    /// The number of entries currently stored (fresh or expired).
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.state).entries.len()
    }

    /// True when no entry is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lookup(&self, st: &mut State, key: &Key, now: Duration) -> Option<Answer> {
        st.tick += 1;
        let tick = st.tick;
        let entry = st.entries.get_mut(key)?;
        if now >= entry.expires() {
            return None;
        }
        entry.last_used = tick;
        let answer = entry.answer(now);
        let remaining = entry.remaining(now).as_secs_f64();
        let ratio = self.config.prefetch_ratio;
        let due = ratio > 0.0 && remaining <= ratio * f64::from(entry.ttl);
        let enqueue = due && !entry.queued;
        if enqueue {
            entry.queued = true;
            st.prefetch.push_back(key.clone());
        }
        st.stats.hits += 1;
        Some(answer)
    }

    fn lead(&self, key: &Key, flight: &Arc<Flight>) -> Result<Answer, ResolveError> {
        let mut guard = Guard {
            state: &self.state,
            key,
            flight,
            finished: false,
        };
        let fetched = self.upstream.query(&key.0, key.1);
        let result = self.finish_fetch(key, fetched);
        guard.finished = true;
        flight.complete(result.clone());
        result
    }

    fn finish_fetch(
        &self,
        key: &Key,
        fetched: Result<Response, ResolveError>,
    ) -> Result<Answer, ResolveError> {
        let mut st = lock(&self.state);
        st.inflight.remove(key);
        let now = self.clock.now();
        match fetched {
            Ok(resp) => Ok(self.store(&mut st, key, &resp, now)),
            Err(err) => {
                let stale = self.config.serve_stale.and_then(|window| {
                    st.entries
                        .get(key)
                        .filter(|e| now < e.expires().saturating_add(window))
                        .map(stale_answer)
                });
                match stale {
                    Some(answer) => {
                        st.stats.stale += 1;
                        Ok(answer)
                    }
                    None => Err(err),
                }
            }
        }
    }

    /// How long a response may be cached, in seconds (RFC 2308 for negative answers).
    fn cache_ttl(&self, resp: &Response) -> Option<u32> {
        let raw = if resp.rcode == Rcode::NoError && !resp.records.is_empty() {
            resp.records.iter().map(|r| r.ttl).min()
        } else {
            resp.soa.map(|soa| soa.ttl.min(soa.minimum))
        }?;
        Some(raw.max(self.config.min_ttl).min(self.config.max_ttl))
    }

    fn store(&self, st: &mut State, key: &Key, resp: &Response, now: Duration) -> Answer {
        let ttl = self.cache_ttl(resp).unwrap_or(0);
        let records = with_ttl(&resp.records, ttl);
        if ttl > 0 {
            st.tick += 1;
            let entry = Entry {
                rcode: resp.rcode,
                records: records.clone(),
                stored: now,
                ttl,
                last_used: st.tick,
                queued: false,
            };
            st.entries.insert(key.clone(), entry);
            self.evict(st);
        }
        Answer {
            rcode: resp.rcode,
            records,
            ttl,
            stale: false,
        }
    }

    fn evict(&self, st: &mut State) {
        while st.entries.len() > self.config.capacity {
            let victim = st
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    st.entries.remove(&k);
                    st.stats.evictions += 1;
                }
                None => break,
            }
        }
    }
}
