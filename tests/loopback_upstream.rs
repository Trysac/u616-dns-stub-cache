//! Crosses the real boundary: a UDP resolver on 127.0.0.1 answers real DNS messages, and the cache
//! reaches it through `UdpUpstream` and `SystemClock`. Nothing is replaced by a test double.
//!
//! Acceptance item quoted verbatim: `Upstream` and `Clock`, so the cache takes the traits and
//! the tests here pass the real implementations of both.

use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use dns_stub_cache::{CacheConfig, RecordType, StubCache, SystemClock, UdpUpstream};

/// Answer section of `example.com` A 192.0.2.1 with TTL 300, name written as a pointer to the question.
const A_RECORD: [u8; 16] = [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 192, 0, 2, 1];

/// Builds the answer to the query `q`: same id, the question echoed, one A record.
fn answer(q: &[u8]) -> Vec<u8> {
    let mut r = vec![q[0], q[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    r.extend_from_slice(&q[12..]);
    r.extend_from_slice(&A_RECORD);
    r
}

/// Starts a resolver on loopback that answers every query it receives and counts them.
fn resolver() -> (
    std::net::SocketAddr,
    Arc<AtomicUsize>,
    thread::JoinHandle<()>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let addr = socket.local_addr().expect("address");
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((len, from)) = socket.recv_from(&mut buf) {
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = socket.send_to(&answer(&buf[..len]), from);
        }
    });
    (addr, count, handle)
}

#[test]
fn real_udp_upstream_and_system_clock_share_one_cached_answer() {
    let (addr, count, handle) = resolver();
    let cache = StubCache::new(
        UdpUpstream::new(addr).with_timeout(Duration::from_secs(2)),
        SystemClock::default(),
        CacheConfig::default(),
    );

    let first = cache
        .resolve("Example.COM.", RecordType::A)
        .expect("first answer from the loopback resolver");
    let second = cache
        .resolve("example.com", RecordType::A)
        .expect("second answer from the cache");

    assert_eq!(first.records[0].data, vec![192, 0, 2, 1]);
    assert_eq!(second.records[0].data, vec![192, 0, 2, 1]);
    assert!(!second.stale);
    assert!(second.ttl <= 300 && second.ttl > 0);
    // The resolver saw one datagram: the second name hit the cache, not the socket.
    assert_eq!(count.load(Ordering::SeqCst), 1);

    drop(cache);
    handle.join().expect("resolver thread");
}
