//! Minimal DNS message codec (RFC 1035) used by the UDP upstream.

use crate::types::{Rcode, Record, RecordType, ResolveError, Response, SoaInfo};

const MAX_POINTER_HOPS: usize = 16;
const MAX_NAME: usize = 253;

fn malformed<T>(why: &'static str) -> Result<T, ResolveError> {
    Err(ResolveError::Malformed(why))
}

/// Encodes a normalised dotted name (empty string is the root) in uncompressed wire form.
pub(crate) fn encode_name(name: &str) -> Result<Vec<u8>, ResolveError> {
    if name.len() > MAX_NAME {
        return Err(ResolveError::InvalidName);
    }
    let mut out = Vec::with_capacity(name.len() + 2);
    if !name.is_empty() {
        for label in name.split('.') {
            let len = u8::try_from(label.len()).map_err(|_| ResolveError::InvalidName)?;
            if len == 0 || len > 63 {
                return Err(ResolveError::InvalidName);
            }
            out.push(len);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    Ok(out)
}

/// Encodes a standard recursive query with one question of class IN.
pub(crate) fn encode_query(
    id: u16,
    name: &str,
    rtype: RecordType,
) -> Result<Vec<u8>, ResolveError> {
    let mut out = Vec::with_capacity(name.len() + 18);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&encode_name(name)?);
    out.extend_from_slice(&rtype.code().to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    Ok(out)
}

fn be16(msg: &[u8], pos: usize) -> Result<u16, ResolveError> {
    match msg.get(pos..pos + 2) {
        Some(&[a, b]) => Ok(u16::from_be_bytes([a, b])),
        _ => malformed("truncated message"),
    }
}

fn be32(msg: &[u8], pos: usize) -> Result<u32, ResolveError> {
    match msg.get(pos..pos + 4) {
        Some(&[a, b, c, d]) => Ok(u32::from_be_bytes([a, b, c, d])),
        _ => malformed("truncated message"),
    }
}

/// Reads a possibly compressed name; returns it lower-cased and the position after it.
fn read_name(msg: &[u8], start: usize) -> Result<(String, usize), ResolveError> {
    let mut name = String::new();
    let mut pos = start;
    let mut end = None;
    let mut hops = 0;
    loop {
        let Some(&len) = msg.get(pos) else {
            return malformed("truncated name");
        };
        let len = usize::from(len);
        if len == 0 {
            pos += 1;
            break;
        }
        match len & 0xC0 {
            0xC0 => {
                let Some(&low) = msg.get(pos + 1) else {
                    return malformed("truncated name");
                };
                if end.is_none() {
                    end = Some(pos + 2);
                }
                hops += 1;
                if hops > MAX_POINTER_HOPS {
                    return malformed("too many compression pointers");
                }
                pos = ((len & 0x3F) << 8) | usize::from(low);
                continue;
            }
            0 => {}
            _ => return malformed("bad label type"),
        }
        let Some(label) = msg.get(pos + 1..pos + 1 + len) else {
            return malformed("truncated label");
        };
        if !name.is_empty() {
            name.push('.');
        }
        if name.len() + len > MAX_NAME {
            return malformed("name too long");
        }
        for &b in label {
            if !b.is_ascii_graphic() || b == b'.' {
                return malformed("bad label byte");
            }
            name.push(char::from(b.to_ascii_lowercase()));
        }
        pos += 1 + len;
    }
    Ok((name, end.unwrap_or(pos)))
}

fn expand_rdata(
    msg: &[u8],
    rtype: RecordType,
    start: usize,
    end: usize,
) -> Result<Vec<u8>, ResolveError> {
    match rtype {
        RecordType::Ns | RecordType::Cname | RecordType::Ptr => {
            let (name, _) = read_name(msg, start)?;
            encode_name(&name).map_err(|_| ResolveError::Malformed("bad name in data"))
        }
        RecordType::Mx => {
            let Some(pref) = msg.get(start..start + 2) else {
                return malformed("short MX data");
            };
            let (name, _) = read_name(msg, start + 2)?;
            let mut out = pref.to_vec();
            out.extend(
                encode_name(&name).map_err(|_| ResolveError::Malformed("bad name in data"))?,
            );
            Ok(out)
        }
        _ => match msg.get(start..end) {
            Some(raw) => Ok(raw.to_vec()),
            None => malformed("truncated data"),
        },
    }
}

fn parse_soa(msg: &[u8], start: usize, end: usize, ttl: u32) -> Result<SoaInfo, ResolveError> {
    let (_, pos) = read_name(msg, start)?;
    let (_, pos) = read_name(msg, pos)?;
    if pos + 20 > end {
        return malformed("short SOA data");
    }
    Ok(SoaInfo {
        ttl,
        minimum: be32(msg, pos + 16)?,
    })
}

fn read_record(msg: &[u8], pos: usize) -> Result<(Record, Option<SoaInfo>, usize), ResolveError> {
    let (_, pos) = read_name(msg, pos)?;
    let rtype = RecordType::from_code(be16(msg, pos)?);
    let ttl = be32(msg, pos + 4)?;
    let len = usize::from(be16(msg, pos + 8)?);
    let start = pos + 10;
    let end = start + len;
    if end > msg.len() {
        return malformed("truncated record");
    }
    let data = expand_rdata(msg, rtype, start, end)?;
    let soa = if rtype == RecordType::Soa {
        Some(parse_soa(msg, start, end, ttl)?)
    } else {
        None
    };
    Ok((Record { rtype, ttl, data }, soa, end))
}

/// Decodes a response to the query `(id, name, rtype)`.
pub(crate) fn decode_response(
    msg: &[u8],
    id: u16,
    name: &str,
    rtype: RecordType,
) -> Result<Response, ResolveError> {
    if msg.len() < 12 {
        return malformed("short header");
    }
    if be16(msg, 0)? != id {
        return Err(ResolveError::IdMismatch);
    }
    let flags = be16(msg, 2)?;
    if flags & 0x8000 == 0 {
        return malformed("not a response");
    }
    if be16(msg, 4)? != 1 {
        return malformed("unexpected question count");
    }
    let (qname, mut pos) = read_name(msg, 12)?;
    if qname != name || be16(msg, pos)? != rtype.code() {
        return malformed("question mismatch");
    }
    pos += 4;
    let rcode = match flags & 0x000F {
        0 => Rcode::NoError,
        3 => Rcode::NxDomain,
        other => {
            return Err(ResolveError::ServerFailure(
                u8::try_from(other).unwrap_or(u8::MAX),
            ));
        }
    };
    let answers = be16(msg, 6)?;
    let authority = be16(msg, 8)?;
    let mut records = Vec::new();
    for _ in 0..answers {
        let (record, _, next) = read_record(msg, pos)?;
        records.push(record);
        pos = next;
    }
    let mut soa = None;
    for _ in 0..authority {
        let (_, found, next) = read_record(msg, pos)?;
        if soa.is_none() {
            soa = found;
        }
        pos = next;
    }
    Ok(Response {
        rcode,
        records,
        soa,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(qtype: u16, rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        m.extend_from_slice(&[3, b'w', b'w', b'w', 7]);
        m.extend_from_slice(b"example");
        m.push(3);
        m.extend_from_slice(b"com");
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&[0, 1]);
        m.extend_from_slice(&[0xC0, 0x0C]);
        m.extend_from_slice(&rtype.to_be_bytes());
        m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        m.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        m.extend_from_slice(rdata);
        m
    }

    #[test]
    fn decodes_compressed_cname() {
        let m = message(5, 5, &[4, b'r', b'e', b'a', b'l', 0xC0, 0x10]);
        let r = decode_response(&m, 0x1234, "www.example.com", RecordType::Cname).unwrap();
        assert_eq!(r.records[0].data, encode_name("real.example.com").unwrap());
        assert_eq!(r.records[0].ttl, 60);
    }

    #[test]
    fn decodes_mx_and_raw_data() {
        let m = message(15, 15, &[0, 10, 4, b'm', b'a', b'i', b'l', 0xC0, 0x10]);
        let r = decode_response(&m, 0x1234, "www.example.com", RecordType::Mx).unwrap();
        let mut want = vec![0, 10];
        want.extend(encode_name("mail.example.com").unwrap());
        assert_eq!(r.records[0].data, want);
        let m = message(1, 1, &[192, 0, 2, 1]);
        let r = decode_response(&m, 0x1234, "www.example.com", RecordType::A).unwrap();
        assert_eq!(r.records[0].data, vec![192, 0, 2, 1]);
    }

    #[test]
    fn rejects_bad_messages() {
        let m = message(1, 1, &[192, 0, 2, 1]);
        let name = "www.example.com";
        assert!(matches!(
            decode_response(&m[..5], 0x1234, name, RecordType::A),
            Err(ResolveError::Malformed(_))
        ));
        assert_eq!(
            decode_response(&m, 0x1235, name, RecordType::A),
            Err(ResolveError::IdMismatch)
        );
        assert!(matches!(
            decode_response(&m[..m.len() - 2], 0x1234, name, RecordType::A),
            Err(ResolveError::Malformed(_))
        ));
        assert!(matches!(
            decode_response(&m, 0x1234, "other.example.com", RecordType::A),
            Err(ResolveError::Malformed(_))
        ));
        let mut query_flag = m.clone();
        query_flag[2] = 0x01;
        assert!(matches!(
            decode_response(&query_flag, 0x1234, name, RecordType::A),
            Err(ResolveError::Malformed(_))
        ));
        let mut bad_mx = message(15, 15, &[0]);
        assert!(matches!(
            decode_response(&bad_mx, 0x1234, name, RecordType::Mx),
            Err(ResolveError::Malformed(_))
        ));
        bad_mx[3] = 0x82;
        assert_eq!(
            decode_response(&bad_mx, 0x1234, name, RecordType::Mx),
            Err(ResolveError::ServerFailure(2))
        );
    }

    #[test]
    fn name_reader_limits() {
        let looped = [0xC0, 0x00];
        assert!(read_name(&looped, 0).is_err());
        assert!(read_name(&[0x80], 0).is_err());
        assert!(read_name(&[5, b'a'], 0).is_err());
        assert!(read_name(&[0xC0], 0).is_err());
        assert!(read_name(&[1, b'.', 0], 0).is_err());
        assert_eq!(read_name(&[1, b'A', 0], 0).unwrap(), ("a".to_string(), 3));
    }

    #[test]
    fn encodes_queries() {
        let q = encode_query(0xABCD, "a.b", RecordType::Aaaa).unwrap();
        assert_eq!(&q[..2], &[0xAB, 0xCD]);
        assert_eq!(&q[12..], &[1, b'a', 1, b'b', 0, 0, 28, 0, 1]);
        assert_eq!(encode_name("").unwrap(), vec![0]);
        assert_eq!(encode_name(&"a".repeat(64)), Err(ResolveError::InvalidName));
        assert_eq!(encode_name("a..b"), Err(ResolveError::InvalidName));
        assert_eq!(
            encode_name(&"a.".repeat(200)),
            Err(ResolveError::InvalidName)
        );
    }
}
