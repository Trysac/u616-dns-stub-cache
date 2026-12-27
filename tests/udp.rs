//! Tests of the UDP upstream against a responder on 127.0.0.1.

use std::net::{SocketAddr, UdpSocket};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// Its own import group: rustfmt sorts imports within a group, and the crate name varies per repository.
use dns_stub_cache::{
    CacheConfig, ManualClock, Rcode, RecordType, ResolveError, StubCache, UdpUpstream, Upstream,
};

type Reply = fn(&[u8]) -> Vec<u8>;

/// Answers exactly one datagram with the reply built by `reply`.
fn responder(reply: Reply) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 512];
        if let Ok((len, from)) = socket.recv_from(&mut buf) {
            let answer = reply(&buf[..len]);
            let _ = socket.send_to(&answer, from);
        }
    });
    (addr, handle)
}

/// Header, the question of the query and `body`; the query is a header plus one question.
fn build(q: &[u8], flip_id: bool, rcode: u8, answers: u8, authority: u8, body: &[u8]) -> Vec<u8> {
    assert_eq!(q[4..6], [0, 1], "one question");
    assert_eq!(q[2] & 0x01, 1, "recursion desired");
    let mut r = vec![
        q[0],
        q[1],
        0x81,
        0x80 | rcode,
        0,
        1,
        0,
        answers,
        0,
        authority,
        0,
        0,
    ];
    if flip_id {
        r[0] ^= 0xFF;
    }
    r.extend_from_slice(&q[12..]);
    r.extend_from_slice(body);
    r
}

const A_RECORD: [u8; 16] = [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 192, 0, 2, 1];

fn good(q: &[u8]) -> Vec<u8> {
    assert_eq!(q[12], 7, "first label is example");
    build(q, false, 0, 1, 0, &A_RECORD)
}

fn other_id(q: &[u8]) -> Vec<u8> {
    build(q, true, 0, 1, 0, &A_RECORD)
}

fn nxdomain(q: &[u8]) -> Vec<u8> {
    let mut soa = vec![
        0xC0, 0x0C, 0, 6, 0, 1, 0, 0, 0, 60, 0, 24, 0xC0, 0x0C, 0xC0, 0x0C,
    ];
    soa.extend_from_slice(&[0; 16]);
    soa.extend_from_slice(&[0, 0, 0, 30]);
    build(q, false, 3, 0, 1, &soa)
}

fn servfail(q: &[u8]) -> Vec<u8> {
    build(q, false, 2, 0, 0, &[])
}

fn garbage(_q: &[u8]) -> Vec<u8> {
    vec![1, 2, 3]
}

fn other_question(q: &[u8]) -> Vec<u8> {
    let mut r = build(q, false, 0, 1, 0, &A_RECORD);
    r[13] ^= 1;
    r
}

fn not_a_response(q: &[u8]) -> Vec<u8> {
    let mut r = build(q, false, 0, 1, 0, &A_RECORD);
    r[2] = 0x01;
    r
}

fn query(reply: Reply) -> Result<dns_stub_cache::Response, ResolveError> {
    let (addr, handle) = responder(reply);
    let result = UdpUpstream::new(addr).query("example.com", RecordType::A);
    handle.join().unwrap();
    result
}

#[test]
fn decodes_a_real_answer() {
    let response = query(good).unwrap();
    assert_eq!(response.rcode, Rcode::NoError);
    assert_eq!(response.records.len(), 1);
    assert_eq!(response.records[0].ttl, 300);
    assert_eq!(response.records[0].data, vec![192, 0, 2, 1]);
    assert_eq!(response.soa, None);
}

/// Receives one query, then sends `replies` in order, `pace` apart, from the same socket.
fn scripted(replies: Vec<Reply>, pace: Duration) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 512];
        if let Ok((len, from)) = socket.recv_from(&mut buf) {
            let query = buf[..len].to_vec();
            for reply in replies {
                thread::sleep(pace);
                let _ = socket.send_to(&reply(&query), from);
            }
        }
    });
    (addr, handle)
}

#[test]
fn off_id_replies_are_discarded_until_the_valid_one() {
    let replies: Vec<Reply> = vec![other_id as Reply, other_id, good];
    let (addr, handle) = scripted(replies, Duration::from_millis(20));
    let upstream = UdpUpstream::new(addr).with_timeout(Duration::from_secs(2));
    let result = upstream.query("example.com", RecordType::A);
    handle.join().unwrap();
    let response = result.expect("the valid answer after the discarded ones");
    assert_eq!(response.records[0].data, vec![192, 0, 2, 1]);
    assert_eq!(response.records[0].ttl, 300);
}

#[test]
fn only_off_id_replies_time_out_without_extending_the_wait() {
    // Twenty off-id replies, 50 ms apart: about 1 s of traffic against a 300 ms timeout.
    let replies: Vec<Reply> = vec![other_id as Reply; 20];
    let (addr, handle) = scripted(replies, Duration::from_millis(50));
    let upstream = UdpUpstream::new(addr).with_timeout(Duration::from_millis(300));
    let started = Instant::now();
    let result = upstream.query("example.com", RecordType::A);
    let waited = started.elapsed();
    handle.join().unwrap();
    assert_eq!(result, Err(ResolveError::Timeout));
    assert!(
        waited < Duration::from_millis(900),
        "waited {waited:?}, the timeout is 300 ms"
    );
}

#[test]
fn decodes_nxdomain_with_soa() {
    let response = query(nxdomain).unwrap();
    assert_eq!(response.rcode, Rcode::NxDomain);
    let soa = response.soa.unwrap();
    assert_eq!((soa.ttl, soa.minimum), (60, 30));
}

#[test]
fn reports_server_failure_and_malformed_answers() {
    assert_eq!(query(servfail), Err(ResolveError::ServerFailure(2)));
    for reply in [garbage as Reply, other_question, not_a_response] {
        assert!(matches!(query(reply), Err(ResolveError::Malformed(_))));
    }
}

#[test]
fn times_out_when_nobody_answers() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream =
        UdpUpstream::new(silent.local_addr().unwrap()).with_timeout(Duration::from_millis(100));
    assert_eq!(
        upstream.query("example.com", RecordType::A),
        Err(ResolveError::Timeout)
    );
}

#[test]
fn invalid_names_fail_before_any_packet_is_sent() {
    let upstream = UdpUpstream::new("127.0.0.1:9".parse().unwrap());
    let name = format!("{}.example.com", "a".repeat(64));
    assert_eq!(
        upstream.query(&name, RecordType::A),
        Err(ResolveError::InvalidName)
    );
}

#[test]
fn a_zero_timeout_is_an_upstream_error() {
    let upstream = UdpUpstream::new("127.0.0.1:9".parse().unwrap()).with_timeout(Duration::ZERO);
    assert!(matches!(
        upstream.query("example.com", RecordType::A),
        Err(ResolveError::Upstream(_))
    ));
}

#[test]
fn the_cache_serves_the_second_lookup_without_a_packet() {
    let (addr, handle) = responder(good);
    let cache = StubCache::new(
        UdpUpstream::new(addr),
        ManualClock::default(),
        CacheConfig::default(),
    );
    let first = cache.resolve("Example.COM.", RecordType::A).unwrap();
    let second = cache.resolve("example.com", RecordType::A).unwrap();
    handle.join().unwrap();
    assert_eq!(first.ttl, 300);
    assert_eq!(second.records, first.records);
    assert_eq!(cache.stats().hits, 1);
}
