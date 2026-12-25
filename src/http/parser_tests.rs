use std::collections::BTreeSet;

use http::Method;
use tokio::io::AsyncReadExt;

use super::body::{self, Framing as RawFraming};
use super::bridge::{self, Framing as BridgeFraming, H1Body};
use super::header_map::HeaderMap as _;
use super::http_parser::ParsedHttpData;
use super::line_reader::LineReader;
use super::message::{self, BodyFrame, ReceiveBody};
use crate::test_util::{checked, ReadStep, ScriptedIo};

const RAW_CHUNK_LINE: usize = 74;
const RAW_TRAILER_LINE: usize = 4096;
const FIELD_LIMIT: usize = 128;
const HEADER_LIMIT: usize = 65536;
const LINE_LIMIT: usize = 32768;
const RAW_HEAD_LINE: usize = 16384;
const NEXT: &[u8] = b"NEXT";
const NO_RULE: &str = "";
const AGREE_REJECT: &str = "agreed: reject";
const AGREE_SIZE: &str = "agreed: size lines of at most 256 bytes";
const AGREE_TLINE: &str = "agreed: trailer lines of at most 16 KiB";
const AGREE_TOTAL: &str = "agreed: use bridge trailer byte accounting";
const PROPOSE_REJECT: &str = "proposed: reject before forwarding or yielding the line";

type Fields = Vec<(String, Vec<u8>)>;

enum Raw {
    Accept,
    Reject(Vec<u8>),
    RejectBadTerminator,
}

struct Bridge {
    accepted: bool,
    body: Vec<u8>,
    trailers: Fields,
}

struct ChunkRow {
    name: String,
    input: Vec<u8>,
    suffix: &'static [u8],
    raw: Raw,
    bridge: Bridge,
    rule: &'static str,
}

fn raw_reject(forwarded: &[u8]) -> Raw {
    Raw::Reject(forwarded.to_vec())
}

fn body(data: &[u8]) -> Bridge {
    bridge_accept(data, Fields::new())
}

fn bridge_accept(data: &[u8], trailers: Fields) -> Bridge {
    Bridge {
        accepted: true,
        body: data.to_vec(),
        trailers,
    }
}

fn bridge_reject(data: &[u8]) -> Bridge {
    Bridge {
        accepted: false,
        ..body(data)
    }
}

fn row(
    name: impl Into<String>,
    input: &[u8],
    raw: Raw,
    bridge: Bridge,
    rule: &'static str,
) -> ChunkRow {
    ChunkRow {
        name: name.into(),
        input: input.to_vec(),
        suffix: NEXT,
        raw,
        bridge,
        rule,
    }
}

impl ChunkRow {
    fn alone(mut self) -> Self {
        self.suffix = b"";
        self
    }
}

fn canonical(mut fields: Fields) -> Fields {
    fields.sort_by(|left, right| left.0.cmp(&right.0));
    fields
}

fn fields(entries: &[(&str, &[u8])]) -> Fields {
    canonical(
        entries
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_vec()))
            .collect(),
    )
}

fn bridge_fields(headers: &http::HeaderMap) -> Fields {
    let mut fields = Fields::new();
    for name in headers.keys() {
        for value in headers.get_all(name) {
            fields.push((name.as_str().into(), value.as_bytes().to_vec()));
        }
    }
    canonical(fields)
}

fn field_lines(lengths: &[usize], byte: u8) -> (Vec<u8>, Fields) {
    let mut wire = Vec::new();
    let mut fields = Fields::new();
    for &length in lengths {
        let value = vec![byte; length - 5];
        wire.extend_from_slice(b"x: ");
        wire.extend_from_slice(&value);
        wire.extend_from_slice(b"\r\n");
        fields.push(("x".into(), value));
    }
    (wire, fields)
}

fn trailers(lengths: &[usize]) -> (Vec<u8>, Fields) {
    let (lines, fields) = field_lines(lengths, b'y');
    let mut wire = b"0\r\n".to_vec();
    wire.extend_from_slice(&lines);
    wire.extend_from_slice(b"\r\n");
    (wire, fields)
}

fn raw_prefix(lengths: &[usize]) -> Raw {
    let mut prefix = b"0\r\n".to_vec();
    prefix.extend_from_slice(&field_lines(lengths, b'y').0);
    raw_reject(&prefix)
}

fn size(label: &str, content: usize, raw_ok: bool, bridge_ok: bool) -> ChunkRow {
    let mut input = b"1;".to_vec();
    input.extend_from_slice(&vec![b'a'; content - 2]);
    input.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
    row(
        format!("size line {label}: {content} bytes before CRLF"),
        &input,
        if raw_ok { Raw::Accept } else { raw_reject(b"") },
        if bridge_ok {
            body(b"x")
        } else {
            bridge_reject(b"")
        },
        if raw_ok == bridge_ok {
            NO_RULE
        } else {
            AGREE_SIZE
        },
    )
}

fn trailer_line(label: &str, length: usize, raw_ok: bool, bridge_ok: bool) -> ChunkRow {
    let (input, fields) = trailers(&[length]);
    row(
        format!("trailer line {label}: {length} bytes including CRLF"),
        &input,
        if raw_ok {
            Raw::Accept
        } else {
            raw_reject(b"0\r\n")
        },
        if bridge_ok {
            bridge_accept(b"", fields)
        } else {
            bridge_reject(b"")
        },
        if raw_ok == bridge_ok {
            NO_RULE
        } else {
            AGREE_TLINE
        },
    )
}

fn field_count(label: &str, count: usize) -> ChunkRow {
    let (input, fields) = trailers(&vec![6; count]);
    let accepted = count <= FIELD_LIMIT;
    row(
        format!("trailer field count {label}: {count}"),
        &input,
        if accepted {
            Raw::Accept
        } else {
            raw_prefix(&vec![6; FIELD_LIMIT])
        },
        if accepted {
            bridge_accept(b"", fields)
        } else {
            bridge_reject(b"")
        },
        NO_RULE,
    )
}

#[rustfmt::skip]
fn total_row(label: &str, target: usize, raw_limit: bool) -> ChunkRow {
    let (kind, lengths, raw_ok, bridge_ok) = if raw_limit {
        let mut lengths = vec![RAW_TRAILER_LINE - 1; 16];
        lengths.push(target - 16 * (RAW_TRAILER_LINE - 1));
        ("raw trailer total", lengths, target <= HEADER_LIMIT, false)
    } else {
        let mut lengths = vec![4066; 15];
        lengths.push(target - 15 * (4066 + 30) - 30);
        ("bridge trailer total", lengths, true, target <= HEADER_LIMIT)
    };
    let (input, fields) = trailers(&lengths);
    row(
        format!("{kind} {label}: {target}"),
        &input,
        if raw_ok { Raw::Accept } else { raw_prefix(&lengths[..16]) },
        if bridge_ok { bridge_accept(b"", fields) } else { bridge_reject(b"") },
        if raw_ok == bridge_ok { NO_RULE } else { AGREE_TOTAL },
    )
}

#[rustfmt::skip]
fn chunk_rows() -> Vec<ChunkRow> {
    // Line limits include CRLF. Raw allows 74 bytes for sizes and 4096 for trailers. The bridge allows 32768 for either.
    // Raw allows a fixed 65536 trailer bytes and counts non-empty lines with CRLF.
    // The bridge allows max_header_list_size, 65536 by default, and counts each non-empty line without CRLF plus 32 bytes.
    // Both count at most 128 non-empty trailer fields, excluding the final empty line.
    let mut rows = vec![
        row("data, trailers, and read ahead", b"3\r\na\xffb\r\n0\r\nx-end: one\r\nx-end: two\r\n\r\n", Raw::Accept, bridge_accept(b"a\xffb", fields(&[("x-end", b"one"), ("x-end", b"two")])), NO_RULE),
        row("wrong chunk terminator", b"1\r\nx!!\r\n0\r\n\r\n", Raw::RejectBadTerminator, bridge_reject(b"x"), NO_RULE),
        row("size line ending in a bare LF", b"1;a\nx\r\n0\r\n\r\n", raw_reject(b""), bridge_reject(b""), NO_RULE),
        row("signed chunk size", b"+1\r\nx\r\n0\r\n\r\n", raw_reject(b""), bridge_reject(b""), NO_RULE),
        row("EOF inside chunk data", b"2\r\nx", raw_reject(b"2\r\nx"), bridge_reject(b"x"), NO_RULE).alone(),
        row("control byte in an extension", b"1;foo=\"\x01\"\r\nx\r\n0\r\n\r\n", raw_reject(b""), body(b"x"), AGREE_REJECT),
        row("empty extension name", b"1;=value\r\nx\r\n0\r\n\r\n", raw_reject(b""), body(b"x"), AGREE_REJECT),
        row("space before an extension", b"1 ;foo=bar\r\nx\r\n0\r\n\r\n", Raw::Accept, bridge_reject(b""), "agreed: accept RFC 9112 optional whitespace"),
        row("unterminated extension quote", b"1;foo=\"unterminated\r\nx\r\n0\r\n\r\n", raw_reject(b""), body(b"x"), PROPOSE_REJECT),
        row("text after an extension quote", b"1;foo=\"ok\"junk\r\nx\r\n0\r\n\r\n", raw_reject(b""), body(b"x"), PROPOSE_REJECT),
        row("nothing after extension equals", b"1;foo=\r\nx\r\n0\r\n\r\n", raw_reject(b""), body(b"x"), PROPOSE_REJECT),
        row("form feed around a trailer value", b"0\r\nx:\x0cvalue\x0c\r\n\r\n", raw_reject(b"0\r\n"), bridge_accept(b"", fields(&[("x", b"value")])), PROPOSE_REJECT),
        row("non-UTF8 trailer value", b"0\r\nx: \xff\r\n\r\n", raw_reject(b"0\r\n"), bridge_accept(b"", fields(&[("x", b"\xff")])), "agreed: accept opaque values"),
        row("quoted extension", b"1;foo=\"a;\\\"b\"\r\nx\r\n0\r\n\r\n", Raw::Accept, body(b"x"), NO_RULE),
        row("chunk size too large for its CRLF", b"fffffffffffffffe\r\nx", raw_reject(b"fffffffffffffffe\r\n"), bridge_reject(b"x"), PROPOSE_REJECT).alone(),
        row("tab before an extension", b"1\t;foo=bar\r\nx\r\n0\r\n\r\n", Raw::Accept, bridge_reject(b""), "agreed: accept RFC 9112 optional whitespace"),
        row("carriage return after a trailer value", b"0\r\nx: value\r\r\n\r\n", raw_reject(b"0\r\n"), bridge_accept(b"", fields(&[("x", b"value")])), PROPOSE_REJECT),
        size("finding 12", 104, false, true),
        trailer_line("finding 12", 5000, false, true),
    ];
    for name in ["Host", "Content-Length", "Transfer-Encoding", "Connection"] {
        rows.push(row(format!("trailer {name} rejected by both"), format!("0\r\n{name}: 1\r\n\r\n").as_bytes(), raw_reject(b"0\r\n"), bridge_reject(b""), NO_RULE));
    }
    for name in ["authorization", "content-type", "upgrade"] {
        rows.push(row(format!("agreed forbidden trailer {name}"), format!("0\r\n{name}: value\r\n\r\n").as_bytes(), Raw::Accept, bridge_reject(b""), AGREE_REJECT));
    }
    for name in ["te", "expect", "content-encoding", "keep-alive", "proxy-connection", "http2-settings", "trailer", "proxy-authorization", "content-range"] {
        let value = if name == "te" { "trailers" } else { "value" };
        rows.push(row(format!("proposed forbidden trailer {name}"), format!("0\r\n{name}: {value}\r\n\r\n").as_bytes(), Raw::Accept, bridge_reject(b""), PROPOSE_REJECT));
    }
    // The second chunk needs more than one bridge frame.
    let mut data = b"ab".to_vec();
    data.extend((0..30000).map(|i| (i % 251) as u8));
    let input = [b"2\r\nab\r\n7530\r\n".as_slice(), &data[2..], b"\r\n0\r\n\r\n"].concat();
    rows.push(row("two chunks", &input, Raw::Accept, body(&data), NO_RULE));
    for (label, length, raw, bridge) in [
        ("below raw", RAW_CHUNK_LINE - 3, true, true),
        ("at raw", RAW_CHUNK_LINE - 2, true, true),
        ("above raw", RAW_CHUNK_LINE - 1, false, true),
        ("below bridge", LINE_LIMIT - 3, false, true),
        ("at bridge", LINE_LIMIT - 2, false, true),
        ("above bridge", LINE_LIMIT - 1, false, false),
    ] { rows.push(size(label, length, raw, bridge)); }
    for (label, length, raw, bridge) in [
        ("below raw", RAW_TRAILER_LINE - 1, true, true),
        ("at raw", RAW_TRAILER_LINE, true, true),
        ("above raw", RAW_TRAILER_LINE + 1, false, true),
        ("below bridge", LINE_LIMIT - 1, false, true),
        ("at bridge", LINE_LIMIT, false, true),
        ("above bridge", LINE_LIMIT + 1, false, false),
    ] { rows.push(trailer_line(label, length, raw, bridge)); }
    for (label, count) in [
        ("below", FIELD_LIMIT - 1),
        ("at", FIELD_LIMIT),
        ("above", FIELD_LIMIT + 1),
    ] { rows.push(field_count(label, count)); }
    for (label, total) in [
        ("below", HEADER_LIMIT - 1),
        ("at", HEADER_LIMIT),
        ("above", HEADER_LIMIT + 1),
    ] { rows.push(total_row(label, total, true)); }
    for (label, total) in [
        ("below", HEADER_LIMIT - 1),
        ("at", HEADER_LIMIT),
        ("above", HEADER_LIMIT + 1),
    ] { rows.push(total_row(label, total, false)); }
    rows
}

fn around(positions: &mut BTreeSet<usize>, len: usize, at: usize) {
    for position in [at.saturating_sub(1), at, at + 1] {
        if position <= len {
            positions.insert(position);
        }
    }
}

fn split_positions(wire: &[u8]) -> BTreeSet<usize> {
    if wire.len() <= 512 {
        return (0..=wire.len()).collect();
    }
    let mut positions = BTreeSet::from([0, wire.len()]);
    let limits = [
        RAW_CHUNK_LINE,
        RAW_TRAILER_LINE,
        RAW_HEAD_LINE,
        LINE_LIMIT,
        HEADER_LIMIT,
    ];
    for limit in limits {
        around(&mut positions, wire.len(), limit);
    }
    let mut line_start = 0;
    for (index, byte) in wire.iter().enumerate() {
        if *byte != b'\n' {
            continue;
        }
        positions.insert(line_start);
        around(&mut positions, wire.len(), index);
        for limit in limits {
            if line_start + limit <= index + 2 {
                around(&mut positions, wire.len(), line_start + limit);
            }
        }
        line_start = index + 1;
    }
    positions
}

// None delivers every byte in its own read.
fn reads(wire: &[u8], split: Option<usize>) -> ScriptedIo {
    match split {
        Some(at) => ScriptedIo::split(wire, at),
        None => ScriptedIo::new(wire.iter().map(|byte| ReadStep::Data(vec![*byte]))),
    }
}

fn splits(wire: &[u8]) -> impl Iterator<Item = Option<usize>> + use<> {
    let bytewise = (wire.len() <= 512).then_some(None);
    split_positions(wire).into_iter().map(Some).chain(bytewise)
}

async fn check_raw(row: &ChunkRow, wire: &[u8], split: Option<usize>) {
    let mut io = reads(wire, split);
    let mut forwarded = Vec::new();
    let result = body::forward_body(
        &mut io,
        Some(&mut forwarded),
        LineReader::new(),
        RawFraming::Chunked,
    )
    .await;
    let context = format!("row {:?}, split {split:?}, rule: {}", row.name, row.rule);
    match (&row.raw, result) {
        (Raw::Accept, Ok(reader)) => {
            assert_eq!(&forwarded, &row.input, "{context}");
            let mut unread = reader.unparsed_data().to_vec();
            io.read_to_end(&mut unread).await.unwrap();
            assert_eq!(unread, row.suffix, "{context}");
        }
        (Raw::Reject(expected), Err(_)) => assert_eq!(&forwarded, expected, "{context}"),
        (Raw::RejectBadTerminator, Err(_)) => {
            // Raw validates the terminator before forwarding any data from the same read.
            let end = if matches!(split, None | Some(4)) {
                4
            } else {
                3
            };
            assert_eq!(forwarded, &wire[..end], "{context}");
        }
        (Raw::RejectBadTerminator, Ok(_)) => panic!("raw accepted {context}"),
        (Raw::Accept, Err(error)) => panic!("raw rejected {context}: {error}"),
        (Raw::Reject(_), Ok(_)) => panic!("raw accepted {context}"),
    }
}

async fn check_bridge(row: &ChunkRow, wire: &[u8], split: Option<usize>) {
    let mut source = H1Body::new(
        reads(wire, split),
        LineReader::new(),
        BridgeFraming::Chunked,
        HEADER_LIMIT,
    );
    let (mut data, mut trailers) = (Vec::new(), Fields::new());
    let accepted = loop {
        match source.next().await {
            Ok(Some(BodyFrame::Data(bytes))) => data.extend_from_slice(&bytes),
            Ok(Some(BodyFrame::Trailers(fields))) => trailers = bridge_fields(&fields),
            Ok(None) => break true,
            Err(_) => break false,
        }
    };
    let context = format!("row {:?}, split {split:?}, rule: {}", row.name, row.rule);
    assert_eq!(accepted, row.bridge.accepted, "{context}");
    assert_eq!(data, row.bridge.body, "{context}");
    assert_eq!(trailers, row.bridge.trailers, "{context}");
    if accepted {
        let mut unread = source.reader.unparsed_data().to_vec();
        source.io.read_to_end(&mut unread).await.unwrap();
        assert_eq!(unread, row.suffix, "{context}");
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Framing {
    Empty,
    Length(u64),
    Chunked,
    Eof,
}

type Head = (u16, Fields, Framing);

struct HeadRow {
    name: String,
    head: Vec<u8>,
    method: &'static str,
    raw: Option<Head>,
    bridge: Option<Head>,
}

fn head(status: u16, fields: Fields, framing: Framing) -> Option<Head> {
    Some((status, fields, framing))
}

fn head_row(
    name: impl Into<String>,
    head: &[u8],
    raw: Option<Head>,
    bridge: Option<Head>,
) -> HeadRow {
    HeadRow {
        name: name.into(),
        head: head.to_vec(),
        method: "GET",
        raw,
        bridge,
    }
}

fn same(name: &'static str, wire: &[u8], status: u16, fields: Fields, framing: Framing) -> HeadRow {
    head_row(
        name,
        wire,
        head(status, fields.clone(), framing.clone()),
        head(status, fields, framing),
    )
}

impl HeadRow {
    fn method(mut self, method: &'static str) -> Self {
        self.method = method;
        self
    }
}

fn response_with_lines(lengths: &[usize]) -> (Vec<u8>, Fields) {
    let (lines, fields) = field_lines(lengths, b'a');
    let mut wire = b"HTTP/1.1 200 OK\r\n".to_vec();
    wire.extend_from_slice(&lines);
    wire.extend_from_slice(b"\r\n");
    (wire, fields)
}

fn response_line(label: &str, length: usize, raw_ok: bool, bridge_ok: bool) -> HeadRow {
    let (wire, fields) = response_with_lines(&[length]);
    let expected = head(200, fields, Framing::Eof);
    head_row(
        format!("response line {label}: {length} bytes including CRLF"),
        &wire,
        if raw_ok { expected.clone() } else { None },
        if bridge_ok { expected } else { None },
    )
}

fn head_total(label: &str, target: usize, raw_limit: bool) -> HeadRow {
    let (kind, lengths, raw_ok, bridge_ok) = if raw_limit {
        let mut lengths = vec![RAW_HEAD_LINE + 2; 3];
        lengths.push(target - 19 - 3 * (RAW_HEAD_LINE + 2));
        ("raw head total", lengths, target <= 65536, false)
    } else {
        let mut lengths = vec![16354; 3];
        lengths.push(target - 3 * (16354 + 30) - 30);
        ("bridge field total", lengths, true, target <= HEADER_LIMIT)
    };
    let (wire, fields) = response_with_lines(&lengths);
    let expected = head(200, fields, Framing::Eof);
    head_row(
        format!("{kind} {label}: {target}"),
        &wire,
        if raw_ok { expected.clone() } else { None },
        if bridge_ok { expected } else { None },
    )
}

#[rustfmt::skip]
fn head_rows() -> Vec<HeadRow> {
    // Raw allows 16384 bytes per line excluding CRLF. The bridge allows 32768 including CRLF.
    // The raw 65536-byte limit includes the status line, all CRLFs and the final empty line.
    // The bridge limit is max_header_list_size, 65536 by default. It excludes the status line and CRLFs.
    // It adds 32 bytes per field. Both allow 128 fields.
    let mut rows = vec![
        same("content length", b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX-Test: value\r\n\r\n", 200, fields(&[("content-length", b"3"), ("x-test", b"value")]), Framing::Length(3)),
        same("zero content length", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 200, fields(&[("content-length", b"0")]), Framing::Empty),
        same("interim response", b"HTTP/1.1 103 Early Hints\r\n\r\n", 103, Fields::new(), Framing::Empty),
        head_row("interim gzip", b"HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: gzip\r\n\r\n", head(103, fields(&[("transfer-encoding", b"gzip")]), Framing::Empty), None),
        head_row("interim content length", b"HTTP/1.1 103 Early Hints\r\nContent-Length: 1\r\n\r\n", head(103, fields(&[("content-length", b"1")]), Framing::Empty), None),
        head_row("interim hop field", b"HTTP/1.1 103 Early Hints\r\nConnection: close\r\n\r\n", head(103, fields(&[("connection", b"close")]), Framing::Empty), head(103, Fields::new(), Framing::Empty)),
        same("chunked", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 200, fields(&[("transfer-encoding", b"chunked")]), Framing::Chunked),
        same("EOF response body", b"HTTP/1.1 200 OK\r\n\r\n", 200, Fields::new(), Framing::Eof),
        same("HEAD ignores content length", b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", 200, fields(&[("content-length", b"99")]), Framing::Empty).method("HEAD"),
        same("204 has no body", b"HTTP/1.1 204 No Content\r\n\r\n", 204, Fields::new(), Framing::Empty),
        same("304 has no body", b"HTTP/1.1 304 Not Modified\r\n\r\n", 304, Fields::new(), Framing::Empty),
        head_row("205 without a length", b"HTTP/1.1 205 Reset Content\r\n\r\n", head(205, Fields::new(), Framing::Eof), head(205, Fields::new(), Framing::Empty)),
        same("repeated fields", b"HTTP/1.1 200 OK\r\nSet-Cookie: a\r\nset-cookie: b\r\n\r\n", 200, fields(&[("set-cookie", b"a"), ("set-cookie", b"b")]), Framing::Eof),
        head_row("non-UTF8 reason", b"HTTP/1.1 200 \xff\r\n\r\n", None, head(200, Fields::new(), Framing::Eof)),
        head_row("non-UTF8 field value", b"HTTP/1.1 200 OK\r\nX-Test: \xff\r\n\r\n", None, head(200, fields(&[("x-test", b"\xff")]), Framing::Eof)),
        head_row("form feed around a field value", b"HTTP/1.1 200 OK\r\nX-Test:\x0cvalue\x0c\r\n\r\n", None, head(200, fields(&[("x-test", b"value")]), Framing::Eof)),
        head_row("gzip transfer coding", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", head(200, fields(&[("transfer-encoding", b"gzip")]), Framing::Eof), None),
        head_row("gzip and chunked", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", head(200, fields(&[("transfer-encoding", b"gzip, chunked")]), Framing::Chunked), None),
        same("HTTP/1.0", b"HTTP/1.0 200 OK\r\n\r\n", 200, Fields::new(), Framing::Eof),
        head_row("status line ending in a bare LF", b"HTTP/1.1 200 OK\nX-Test: value\r\n\r\n", None, None),
        head_row("unknown version", b"HTTP/2 200 OK\r\n\r\n", None, None),
        head_row("four-digit status", b"HTTP/1.1 0200 OK\r\n\r\n", None, None),
        head_row("control byte in the reason", b"HTTP/1.1 200 O\x01K\r\n\r\n", None, None),
        head_row("status above 599", b"HTTP/1.1 600 X\r\n\r\n", None, None),
        head_row("101 switching protocols", b"HTTP/1.1 101 Switching Protocols\r\n\r\n", head(101, Fields::new(), Framing::Empty), None),
        head_row("carriage return after a field value", b"HTTP/1.1 200 OK\r\nX-Test: value\r\r\n\r\n", None, head(200, fields(&[("x-test", b"value")]), Framing::Eof)),
        same("chunked in mixed case", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n", 200, fields(&[("transfer-encoding", b"Chunked")]), Framing::Chunked),
        head_row("content length and chunked", b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n", None, None),
        // Only the raw path checks the framing of final responses without a body.
        head_row("HEAD with content length and chunked", b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n", None, head(200, fields(&[("content-length", b"3"), ("transfer-encoding", b"chunked")]), Framing::Empty)).method("HEAD"),
        head_row("conflicting content lengths", b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n", None, None),
        head_row("two transfer codings in two fields", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", head(200, fields(&[("transfer-encoding", b"gzip"), ("transfer-encoding", b"chunked")]), Framing::Chunked), None),
        head_row("chunked twice", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", None, None),
        response_line("finding 12", 20000, false, true),
    ];
    for (label, length, raw, bridge) in [
        ("below raw", RAW_HEAD_LINE + 1, true, true),
        ("at raw", RAW_HEAD_LINE + 2, true, true),
        ("above raw", RAW_HEAD_LINE + 3, false, true),
        ("below bridge", LINE_LIMIT - 1, false, true),
        ("at bridge", LINE_LIMIT, false, true),
        ("above bridge", LINE_LIMIT + 1, false, false),
    ] { rows.push(response_line(label, length, raw, bridge)); }
    for count in [FIELD_LIMIT - 1, FIELD_LIMIT, FIELD_LIMIT + 1] {
        let (wire, fields) = response_with_lines(&vec![6; count]);
        let expected = if count <= FIELD_LIMIT { head(200, fields, Framing::Eof) } else { None };
        rows.push(head_row(format!("field count: {count}"), &wire, expected.clone(), expected));
    }
    for (label, total) in [("below", 65535), ("at", 65536), ("above", 65537)] { rows.push(head_total(label, total, true)); }
    for (label, total) in [
        ("below", HEADER_LIMIT - 1),
        ("at", HEADER_LIMIT),
        ("above", HEADER_LIMIT + 1),
    ] { rows.push(head_total(label, total, false)); }
    rows
}

async fn check_next(
    reader: LineReader,
    mut io: ScriptedIo,
    path: &str,
    row: &HeadRow,
    split: Option<usize>,
) {
    let mut unread = reader.unparsed_data().to_vec();
    io.read_to_end(&mut unread).await.unwrap();
    assert_eq!(unread, NEXT, "{path} {:?} at {split:?}", row.name);
}

async fn parse_raw_head(row: &HeadRow, wire: &[u8], split: Option<usize>) -> Option<Head> {
    let mut io = reads(wire, split);
    let data = ParsedHttpData::parse_response(&mut io, LineReader::new())
        .await
        .ok()?;
    let status = data.response_status().ok()?;
    let framing = match body::response_framing(data.headers(), row.method, status).ok()? {
        RawFraming::Empty => Framing::Empty,
        RawFraming::Length(length) => Framing::Length(length as u64),
        RawFraming::Chunked => Framing::Chunked,
        RawFraming::UntilEof => Framing::Eof,
    };
    let mut fields = Fields::new();
    for (name, value) in data.headers().fields() {
        fields.push((name.into(), value.as_bytes().to_vec()));
    }
    check_next(data.into_reader(), io, "raw", row, split).await;
    head(status, canonical(fields), framing)
}

// Final responses stop at the framing, so that the rows show the fields as parsed. Production also
// removes hop fields and validates the head.
async fn parse_bridge_head(row: &HeadRow, wire: &[u8], split: Option<usize>) -> Option<Head> {
    let mut io = reads(wire, split);
    let mut reader = LineReader::new();
    let mut response = bridge::read_response(&mut io, &mut reader, HEADER_LIMIT)
        .await
        .ok()?;
    let status = response.status();
    let empty = message::bodyless(&Method::from_bytes(row.method.as_bytes()).unwrap(), status);
    let framing = if status.is_informational() {
        bridge::framing(response.headers(), true).ok()?;
        message::strip_hop_headers(response.headers_mut(), false).ok()?;
        message::validate_response(&mut response, HEADER_LIMIT).ok()?;
        Framing::Empty
    } else if empty {
        Framing::Empty
    } else {
        match bridge::framing(response.headers(), true).ok()? {
            BridgeFraming::Empty => Framing::Empty,
            BridgeFraming::Length(length) => Framing::Length(length),
            BridgeFraming::Chunked => Framing::Chunked,
            BridgeFraming::Eof => Framing::Eof,
        }
    };
    let fields = bridge_fields(response.headers());
    check_next(reader, io, "bridge", row, split).await;
    head(status.as_u16(), fields, framing)
}

#[tokio::test]
async fn chunked_decoder_table_records_differences_limits_and_forwarded_prefixes() {
    for row in chunk_rows() {
        if row.rule.is_empty() {
            assert_eq!(
                matches!(&row.raw, Raw::Accept),
                row.bridge.accepted,
                "unclassified difference in {:?}",
                row.name
            );
        }
        let mut wire = row.input.clone();
        wire.extend_from_slice(row.suffix);
        checked(async {
            for split in splits(&wire) {
                check_raw(&row, &wire, split).await;
                check_bridge(&row, &wire, split).await;
            }
            // Local actions discard request bodies under the same limits.
            let mut io = reads(&wire, Some(0));
            let drained = body::forward_body(
                &mut io,
                None::<&mut Vec<u8>>,
                LineReader::new(),
                RawFraming::Chunked,
            )
            .await;
            assert_eq!(
                drained.is_ok(),
                matches!(row.raw, Raw::Accept),
                "drained {:?}",
                row.name
            );
            if let Ok(reader) = drained {
                let mut unread = reader.unparsed_data().to_vec();
                io.read_to_end(&mut unread).await.unwrap();
                assert_eq!(unread, row.suffix, "drained {:?}", row.name);
            }
        })
        .await;
    }
}

#[tokio::test]
async fn response_head_table_records_status_fields_and_production_framing() {
    for row in head_rows() {
        checked(async {
            let wire = [row.head.as_slice(), NEXT].concat();
            for split in splits(&wire) {
                assert_eq!(
                    parse_raw_head(&row, &wire, split).await,
                    row.raw,
                    "raw {:?} at {split:?}",
                    row.name
                );
                assert_eq!(
                    parse_bridge_head(&row, &wire, split).await,
                    row.bridge,
                    "bridge {:?} at {split:?}",
                    row.name
                );
            }
        })
        .await;
    }
}
