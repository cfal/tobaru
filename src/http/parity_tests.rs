use super::h2::tests::{
    action, collect, configured_frontend, forwarding::h1_frontend, h2_backend, runtime,
};
use crate::{
    http::target::TargetHttpPathData,
    test_util::{checked, listener, Files, Task},
};
use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use serde_json::json;
use std::future::poll_fn;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

struct Row {
    name: &'static str,
    action: serde_json::Value,
    request: &'static str,
    answer: &'static str,
    backend: &'static [&'static str],
    client: &'static [&'static str],
}

// Forwarding columns are H1→H1, H1→H2, H2→H1, H2→H2. Local columns are H1, H2.
// `required_key` makes the route need that x-key; other requests get the default answer "miss".
// Requests target /public/a.txt at example.test. The H1 and H2 prefixes mark
// parts for that protocol only. The >> separator precedes the next response.
// A space after the status code belongs to the wire when the reason is empty.
// The direct proxy retains the backend reason. The H1 bridge supplies the
// standard reason, chunks live streams and closes dedicated backend sockets.
// Hex escapes represent opaque bytes. Ascending bodies use i % 251, descending
// bodies use 250 - (i % 251).
fn rows(files: &Files) -> Vec<Row> {
    vec![
        Row {
            name: "GET with patches, ID, replacement path and repeated fields",
            action: json!({
                "replacement_path": "/internal/",
                "request_id_header_name": "x-id", "response_id_header_name": "x-id",
                "request_header_patch": {"remove_headers": ["x-remove"], "overwrite_headers": {"x-old": "new", "x-create": "created", "x-id": "patched"}, "default_headers": {"x-new": "yes", "x-keep": "unused"}},
                "response_header_patch": {"remove_headers": ["x-drop"], "overwrite_headers": {"x-set": "new", "x-create": "created", "x-id": "patched"}, "default_headers": {"x-added": "yes", "x-keep": "unused"}}
            }),
            request: "GET | cookie: a=1 | cookie: b=2 | x-old: old | x-remove: gone | x-id: fake | x-keep: original | x-list: 1 | x-list: 2 | H1 connection: x-private, x-secret | H1 x-private: hidden | H1 x-secret: hidden",
            answer: "200 Test | content-length: 2 | set-cookie: a=1 | set-cookie: b=2 | location: /internal/next | x-id: fake | x-keep: original | x-list: 1 | x-list: 2 | x-drop: gone | x-set: old | H1 connection: x-private, x-secret | H1 x-private: hidden | H1 x-secret: hidden | ok",
            // HTTP/1 shares an ID prefix per connection. HTTP/2 makes a new one per stream.
            // Only direct H1 retains nominated fields. Only H2 to H1 joins Cookie.
            backend: &[
                "GET /internal/a.txt HTTP/1.1 | connection: x-private, x-secret | cookie: a=1 | cookie: b=2 | host: example.test | x-create: created | x-id: <id> | x-keep: original | x-list: 1 | x-list: 2 | x-new: yes | x-old: new | x-private: hidden | x-secret: hidden | open",
                "GET http://example.test/internal/a.txt | cookie: a=1 | cookie: b=2 | host: example.test | x-create: created | x-id: <id> | x-keep: original | x-list: 1 | x-list: 2 | x-new: yes | x-old: new",
                "GET /internal/a.txt HTTP/1.1 | connection: close | cookie: a=1; b=2 | host: example.test | x-create: created | x-id: <id> | x-keep: original | x-list: 1 | x-list: 2 | x-new: yes | x-old: new | closed",
                "GET http://example.test/internal/a.txt | cookie: a=1 | cookie: b=2 | host: example.test | x-create: created | x-id: <id> | x-keep: original | x-list: 1 | x-list: 2 | x-new: yes | x-old: new",
            ],
            client: &[
                "HTTP/1.1 200 Test | connection: x-private, x-secret | content-length: 2 | location: /public/next | set-cookie: a=1 | set-cookie: b=2 | x-added: yes | x-create: created | x-id: <id> | x-keep: original | x-list: 1 | x-list: 2 | x-private: hidden | x-secret: hidden | x-set: new | ok | open",
                "HTTP/1.1 200 OK | connection: keep-alive | location: /public/next | set-cookie: a=1 | set-cookie: b=2 | transfer-encoding: chunked | x-added: yes | x-create: created | x-id: <id> | x-keep: original | x-list: 1 | x-list: 2 | x-set: new | ok | open",
                "200 | content-length: 2 | location: /public/next | set-cookie: a=1 | set-cookie: b=2 | x-added: yes | x-create: created | x-id: <id> | x-keep: original | x-list: 1 | x-list: 2 | x-set: new | ok",
                "200 | content-length: 2 | location: /public/next | set-cookie: a=1 | set-cookie: b=2 | x-added: yes | x-create: created | x-id: <id> | x-keep: original | x-list: 1 | x-list: 2 | x-set: new | ok",
            ],
        },
        Row {
            name: "right routing key",
            action: json!({"required_key": "right"}),
            request: "GET | x-key: right",
            answer: "200 OK | content-length: 2 | ok",
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | x-key: right | open",
                "GET http://example.test/public/a.txt | host: example.test | x-key: right",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | x-key: right | closed",
                "GET http://example.test/public/a.txt | host: example.test | x-key: right",
            ],
            client: &[
                "HTTP/1.1 200 OK | content-length: 2 | ok | open",
                "HTTP/1.1 200 OK | connection: keep-alive | transfer-encoding: chunked | ok | open",
                "200 | content-length: 2 | ok",
                "200 | content-length: 2 | ok",
            ],
        },
        Row {
            name: "wrong routing key",
            action: json!({"required_key": "right", "type": "close"}),
            request: "GET | x-key: wrong",
            answer: "",
            backend: &[],
            client: &[
                "HTTP/1.1 200 Fine | connection: close | transfer-encoding: chunked | miss | closed",
                "200 | content-length: 4 | miss",
            ],
        },
        Row {
            name: "missing routing key",
            action: json!({"required_key": "right", "type": "close"}),
            request: "GET",
            answer: "",
            backend: &[],
            client: &[
                "HTTP/1.1 200 Fine | connection: close | transfer-encoding: chunked | miss | closed",
                "200 | content-length: 4 | miss",
            ],
        },
        Row {
            name: "Redirect with query and fragment",
            action: json!({"replacement_path": "/internal/"}),
            request: "GET",
            answer: "302 Found | content-length: 2 | location: /internal/next?q=1#part | ok",
            backend: &[
                "GET /internal/a.txt HTTP/1.1 | host: example.test | open",
                "GET http://example.test/internal/a.txt | host: example.test",
                "GET /internal/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/internal/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 302 Found | content-length: 2 | location: /public/next?q=1#part | ok | open",
                "HTTP/1.1 302 Found | connection: keep-alive | location: /public/next?q=1#part | transfer-encoding: chunked | ok | open",
                "302 | content-length: 2 | location: /public/next?q=1#part | ok",
                "302 | content-length: 2 | location: /public/next?q=1#part | ok",
            ],
        },
        Row {
            name: "HEAD with representation length",
            action: json!({}),
            request: "HEAD",
            answer: "200 Test | content-length: 2",
            // HEAD keeps the length but sends no body or final chunk.
            backend: &[
                "HEAD /public/a.txt HTTP/1.1 | host: example.test | open",
                "HEAD http://example.test/public/a.txt | host: example.test",
                "HEAD /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "HEAD http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 200 Test | content-length: 2 | open",
                "HTTP/1.1 200 OK | connection: keep-alive | content-length: 2 | open",
                "200 | content-length: 2",
                "200 | content-length: 2",
            ],
        },
        Row {
            name: "POST with a length",
            action: json!({}),
            request: "POST | content-length: 2 | in",
            answer: "200 Test | content-length: 3 | out",
            // Each bridge replaces the length with chunks when writing a live H1 body.
            backend: &[
                "POST /public/a.txt HTTP/1.1 | content-length: 2 | host: example.test | in | open",
                "POST http://example.test/public/a.txt | content-length: 2 | host: example.test | in",
                "POST /public/a.txt HTTP/1.1 | connection: close | host: example.test | transfer-encoding: chunked | in | closed",
                "POST http://example.test/public/a.txt | content-length: 2 | host: example.test | in",
            ],
            client: &[
                "HTTP/1.1 200 Test | content-length: 3 | out | open",
                "HTTP/1.1 200 OK | connection: keep-alive | transfer-encoding: chunked | out | open",
                "200 | content-length: 3 | out",
                "200 | content-length: 3 | out",
            ],
        },
        Row {
            name: "POST with 100 and 103",
            action: json!({}),
            request: "POST | content-length: 2 | expect: 100-continue | in",
            answer: "100 Continue >> 103 Early Hints | link: </a> | H1 connection: content-length | H1 content-length: 5 >> 200 Test | content-length: 3 | out",
            // The upload waits for 100. H2 interim heads have no reason phrase.
            // Connection nominates content-length so bridges strip it before length checks.
            backend: &[
                "POST /public/a.txt HTTP/1.1 | content-length: 2 | expect: 100-continue | host: example.test | in | open",
                "POST http://example.test/public/a.txt | content-length: 2 | expect: 100-continue | host: example.test | in",
                "POST /public/a.txt HTTP/1.1 | connection: close | expect: 100-continue | host: example.test | transfer-encoding: chunked | in | closed",
                "POST http://example.test/public/a.txt | content-length: 2 | expect: 100-continue | host: example.test | in",
            ],
            client: &[
                "HTTP/1.1 100 Continue >> HTTP/1.1 103 Early Hints | connection: content-length | content-length: 5 | link: </a> >> HTTP/1.1 200 Test | content-length: 3 | out | open",
                "HTTP/1.1 100 Continue >> HTTP/1.1 103 Early Hints | link: </a> >> HTTP/1.1 200 OK | connection: keep-alive | transfer-encoding: chunked | out | open",
                "100 >> 103 | link: </a> >> 200 | content-length: 3 | out",
                "100 >> 103 | link: </a> >> 200 | content-length: 3 | out",
            ],
        },
        Row {
            name: "103 with zero content-length then 200",
            action: json!({}),
            request: "GET",
            answer: "103 Early Hints | content-length: 0 >> 200 Test | content-length: 2 | ok",
            // Only direct H1 forwards the zero length on an interim head.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | open",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 103 Early Hints | content-length: 0 >> HTTP/1.1 200 Test | content-length: 2 | ok | open",
                "closed",
                "closed",
                "closed",
            ],
        },
        Row {
            name: "POST over 64 KiB in both directions",
            action: json!({}),
            request: "POST | content-length: 65537 | <65537 ascending>",
            answer: "200 Test | content-length: 65537 | <65537 descending>",
            // The bridge streams past the initial H2 window and chunks on H1 output.
            backend: &[
                "POST /public/a.txt HTTP/1.1 | content-length: 65537 | host: example.test | <65537 ascending> | open",
                "POST http://example.test/public/a.txt | content-length: 65537 | host: example.test | <65537 ascending>",
                "POST /public/a.txt HTTP/1.1 | connection: close | host: example.test | transfer-encoding: chunked | <65537 ascending> | closed",
                "POST http://example.test/public/a.txt | content-length: 65537 | host: example.test | <65537 ascending>",
            ],
            client: &[
                "HTTP/1.1 200 Test | content-length: 65537 | <65537 descending> | open",
                "HTTP/1.1 200 OK | connection: keep-alive | transfer-encoding: chunked | <65537 descending> | open",
                "200 | content-length: 65537 | <65537 descending>",
                "200 | content-length: 65537 | <65537 descending>",
            ],
        },
        Row {
            name: "POST with trailers",
            action: json!({}),
            request: "POST | H1 transfer-encoding: chunked | in | trailer x-end: up",
            answer: "200 Test | H1 transfer-encoding: chunked | out | trailer x-end: down",
            // H2 uses trailing HEADERS instead of H1 chunks.
            backend: &[
                "POST /public/a.txt HTTP/1.1 | host: example.test | transfer-encoding: chunked | in | trailer x-end: up | open",
                "POST http://example.test/public/a.txt | host: example.test | in | trailer x-end: up",
                "POST /public/a.txt HTTP/1.1 | connection: close | host: example.test | transfer-encoding: chunked | in | trailer x-end: up | closed",
                "POST http://example.test/public/a.txt | host: example.test | in | trailer x-end: up",
            ],
            client: &[
                "HTTP/1.1 200 Test | transfer-encoding: chunked | out | trailer x-end: down | open",
                "HTTP/1.1 200 OK | connection: keep-alive | transfer-encoding: chunked | out | trailer x-end: down | open",
                "200 | out | trailer x-end: down",
                "200 | out | trailer x-end: down",
            ],
        },
        Row {
            name: "Response ending at EOF",
            action: json!({}),
            request: "GET",
            answer: "200 Test | ok | eof",
            // Only direct H1 passes EOF framing through. H2 ends the stream.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 200 Test | connection: close | ok | closed",
                "HTTP/1.1 200 OK | connection: keep-alive | transfer-encoding: chunked | ok | open",
                "200 | ok",
                "200 | ok",
            ],
        },
        Row {
            name: "Empty POST",
            action: json!({}),
            request: "POST | content-length: 0",
            answer: "200 Test | content-length: 0",
            // The bridge omits the zero length on an already finished H2 request.
            backend: &[
                "POST /public/a.txt HTTP/1.1 | content-length: 0 | host: example.test | open",
                "POST http://example.test/public/a.txt | content-length: 0 | host: example.test",
                "POST /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "POST http://example.test/public/a.txt | content-length: 0 | host: example.test",
            ],
            client: &[
                "HTTP/1.1 200 Test | content-length: 0 | open",
                "HTTP/1.1 200 OK | connection: keep-alive | content-length: 0 | open",
                "200 | content-length: 0",
                "200 | content-length: 0",
            ],
        },
        Row {
            name: "204 No Content",
            action: json!({}),
            request: "GET",
            answer: "204 Test",
            // The H1 bridge supplies the standard reason and advertises reuse.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | open",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 204 Test | open",
                "HTTP/1.1 204 No Content | connection: keep-alive | open",
                "204",
                "204",
            ],
        },
        Row {
            name: "204 with zero content-length",
            action: json!({}),
            request: "GET",
            answer: "204 Test | content-length: 0",
            // Only direct H1 keeps the zero length on 204.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | open",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 204 Test | content-length: 0 | open",
                "HTTP/1.1 204 No Content | connection: keep-alive | open",
                "204",
                "204",
            ],
        },
        Row {
            name: "204 with length nominated in Connection",
            action: json!({}),
            request: "GET",
            answer: "204 Test | content-length: 5 | H1 connection: content-length,",
            // Connection strips the nominated length before validation; H2
            // backends send no Connection field, so their length stays refused.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | open",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 204 Test | connection: content-length, | content-length: 5 | open",
                "closed",
                "204",
                "closed",
            ],
        },
        Row {
            name: "204 with non-zero content-length",
            action: json!({}),
            request: "GET",
            answer: "204 Test | content-length: 5",
            // Only direct H1 keeps a non-zero length on 204.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | open",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 204 Test | content-length: 5 | open",
                "closed",
                "closed",
                "closed",
            ],
        },
        Row {
            name: "Connection with an empty element",
            action: json!({}),
            request: "GET | H1 connection: close,",
            answer: "200 Test | content-length: 2 | H1 connection: close, | ok",
            // Only direct H1 retains Connection fields. Its close token still
            // closes both sockets even though the trailing comma is ignored.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | connection: close, | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 200 Test | connection: close | content-length: 2 | ok | closed",
                "HTTP/1.1 200 OK | connection: close | transfer-encoding: chunked | ok | closed",
                "200 | content-length: 2 | ok",
                "200 | content-length: 2 | ok",
            ],
        },
        Row {
            name: "205 Reset Content",
            action: json!({}),
            request: "GET",
            answer: "205 Test | content-length: 0",
            // The H1 bridge supplies the standard reason and advertises reuse.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | open",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 205 Test | content-length: 0 | open",
                "HTTP/1.1 205 Reset Content | connection: keep-alive | content-length: 0 | open",
                "205 | content-length: 0",
                "205 | content-length: 0",
            ],
        },
        Row {
            name: "205 with non-zero content-length",
            action: json!({}),
            request: "GET",
            answer: "205 Test | content-length: 5 | H2 12345 | eof",
            // H2 backends send five DATA bytes so our own check sees the length;
            // direct H1 forwards the head, then fails on the missing body at EOF.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 205 Test | content-length: 5 | closed",
                "closed",
                "closed",
                "closed",
            ],
        },
        Row {
            name: "205 ending at EOF",
            action: json!({}),
            request: "GET",
            answer: "205 Test | eof",
            // Direct H1 waits for EOF. The bridge treats 205 as bodyless.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 205 Test | connection: close | closed",
                "HTTP/1.1 205 Reset Content | connection: keep-alive | open",
                "205",
                "205",
            ],
        },
        Row {
            name: "304 Not Modified",
            action: json!({}),
            request: "GET",
            answer: "304 Test",
            // The H1 bridge supplies the standard reason and advertises reuse.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | open",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 304 Test | open",
                "HTTP/1.1 304 Not Modified | connection: keep-alive | open",
                "304",
                "304",
            ],
        },
        Row {
            name: "304 with representation length",
            action: json!({}),
            request: "GET",
            answer: "304 Test | content-length: 42",
            // The length describes the representation. No protocol sends those bytes.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | open",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "HTTP/1.1 304 Test | content-length: 42 | open",
                "HTTP/1.1 304 Not Modified | connection: keep-alive | content-length: 42 | open",
                "304 | content-length: 42",
                "304 | content-length: 42",
            ],
        },
        Row {
            name: "Non-UTF-8 request field",
            action: json!({}),
            request: "GET | x-byte: <ff>",
            answer: "200 Test | content-length: 2 | ok",
            // The H1 request parser requires UTF-8. H2 accepts opaque bytes.
            backend: &[
                "closed",
                "closed",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | x-byte: <ff> | closed",
                "GET http://example.test/public/a.txt | host: example.test | x-byte: <ff>",
            ],
            client: &[
                "closed",
                "closed",
                "200 | content-length: 2 | ok",
                "200 | content-length: 2 | ok",
            ],
        },
        Row {
            name: "Non-UTF-8 response field",
            action: json!({}),
            request: "GET",
            answer: "200 Test | content-length: 2 | x-byte: <ff> | ok",
            // Only the direct H1 response parser requires UTF-8.
            backend: &[
                "GET /public/a.txt HTTP/1.1 | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
                "GET /public/a.txt HTTP/1.1 | connection: close | host: example.test | closed",
                "GET http://example.test/public/a.txt | host: example.test",
            ],
            client: &[
                "closed",
                "HTTP/1.1 200 OK | connection: keep-alive | transfer-encoding: chunked | x-byte: <ff> | ok | open",
                "200 | content-length: 2 | x-byte: <ff> | ok",
                "200 | content-length: 2 | x-byte: <ff> | ok",
            ],
        },
        Row {
            name: "Message",
            action: json!({"type": "serve-message", "status_code": 200, "content": "hi"}),
            request: "GET",
            answer: "",
            // H1 messages close with chunk framing. H2 advertises the representation length.
            backend: &[],
            client: &[
                "HTTP/1.1 200  | connection: close | transfer-encoding: chunked | hi | closed",
                "200 | content-length: 2 | hi",
            ],
        },
        Row {
            name: "Custom message",
            action: json!({"type": "serve-message", "status_code": 200, "content": "hi", "status_message": "Fine"}),
            request: "GET",
            answer: "",
            // H1 messages close with chunk framing. H2 advertises the representation length.
            backend: &[],
            client: &[
                "HTTP/1.1 200 Fine | connection: close | transfer-encoding: chunked | hi | closed",
                "200 | content-length: 2 | hi",
            ],
        },
        Row {
            name: "HEAD message",
            action: json!({"type": "serve-message", "status_code": 200, "content": "hi"}),
            request: "HEAD",
            answer: "",
            // H1 messages close with chunk framing. H2 advertises the representation length.
            backend: &[],
            client: &[
                "HTTP/1.1 200  | connection: close | transfer-encoding: chunked | closed",
                "200 | content-length: 2",
            ],
        },
        Row {
            name: "Message 204",
            action: json!({"type": "serve-message", "status_code": 204}),
            request: "GET",
            answer: "",
            // H1 closes and only 205 carries a zero length. H2 ends on the head.
            backend: &[],
            client: &[
                "HTTP/1.1 204  | connection: close | closed",
                "204",
            ],
        },
        Row {
            name: "Message 205",
            action: json!({"type": "serve-message", "status_code": 205}),
            request: "GET",
            answer: "",
            // H1 closes and only 205 carries a zero length. H2 ends on the head.
            backend: &[],
            client: &[
                "HTTP/1.1 205  | connection: close | content-length: 0 | closed",
                "205",
            ],
        },
        Row {
            name: "Message 304",
            action: json!({"type": "serve-message", "status_code": 304}),
            request: "GET",
            answer: "",
            // H1 closes and only 205 carries a zero length. H2 ends on the head.
            backend: &[],
            client: &[
                "HTTP/1.1 304  | connection: close | closed",
                "304",
            ],
        },
        Row {
            name: "File after reading a body",
            action: json!({"type": "serve-directory", "path": files.0}),
            request: "GET | content-length: 2 | in",
            answer: "",
            // H1 drains the request and streams chunks. H2 uses the file size.
            backend: &[],
            client: &[
                "HTTP/1.1 200  | connection: keep-alive | content-type: text/plain | transfer-encoding: chunked | hi | open",
                "200 | content-length: 2 | content-type: text/plain | hi",
            ],
        },
        Row {
            name: "Configured file type",
            action: json!({"type": "serve-directory", "path": files.0, "response_headers": {"cOnTeNt-TyPe": "custom/type"}}),
            request: "GET",
            answer: "",
            // H1 drains the request and streams chunks. H2 uses the file size.
            backend: &[],
            client: &[
                "HTTP/1.1 200  | connection: keep-alive | content-type: custom/type | transfer-encoding: chunked | hi | open",
                "200 | content-length: 2 | content-type: custom/type | hi",
            ],
        },
        Row {
            name: "Missing file",
            action: json!({"type": "serve-directory", "path": files.0.join("absent")}),
            request: "GET",
            answer: "",
            // H1 frames an empty response for reuse. H2 ends on the head.
            backend: &[],
            client: &[
                "HTTP/1.1 404  | connection: keep-alive | content-length: 0 | open",
                "404",
            ],
        },
        Row {
            name: "Unsatisfied expectation",
            action: json!({"type": "serve-message", "status_code": 200, "content": "hi"}),
            request: "POST | expect: 100-continue",
            answer: "",
            // The H1 message action relies on EOF for the empty error.
            backend: &[],
            client: &[
                "HTTP/1.1 417 Expectation Failed | closed",
                "417",
            ],
        },
        Row {
            name: "File HEAD",
            action: json!({"type": "serve-directory", "path": files.0}),
            request: "HEAD",
            answer: "",
            backend: &[],
            // H1 retains chunk framing for HEAD. H2 supplies the file size.
            client: &["HTTP/1.1 200  | connection: keep-alive | content-type: text/plain | transfer-encoding: chunked | open", "200 | content-length: 2 | content-type: text/plain"],
        },
        Row {
            name: "File expectation",
            action: json!({"type": "serve-directory", "path": files.0}),
            request: "GET | expect: 100-continue",
            answer: "",
            backend: &[],
            // The file action explicitly frames the empty H1 error.
            client: &["HTTP/1.1 417 Expectation Failed | connection: close | content-length: 0 | closed", "417"],
        },
        Row {
            name: "Missing file with content",
            action: json!({"type": "serve-directory", "path": files.0.join("absent"), "not_found_content": "gone"}),
            request: "GET",
            answer: "",
            backend: &[],
            // H1 advertises reuse after the fixed-length 404.
            client: &["HTTP/1.1 404  | connection: keep-alive | content-length: 4 | content-type: text/plain | gone | open", "404 | content-length: 4 | content-type: text/plain | gone"],
        },
        Row {
            name: "Unsupported file method",
            action: json!({"type": "serve-directory", "path": files.0}),
            request: "POST",
            answer: "",
            // H1 explicitly closes. H2 ends the stream.
            backend: &[],
            client: &[
                "HTTP/1.1 501 Not Implemented | connection: close | content-length: 0 | closed",
                "501",
            ],
        },
    ]
}

#[derive(Default, Clone)]
struct Message {
    line: String,
    fields: HeaderMap,
    body: Vec<u8>,
    trailers: HeaderMap,
}

fn input(text: &str, h2: bool) -> Message {
    let mut parts = text.split(" | ");
    let mut message = Message {
        line: parts.next().unwrap().into(),
        ..Default::default()
    };
    for part in parts {
        let field = match part.strip_prefix("H1 ") {
            Some(_) if h2 => continue,
            Some(field) => field,
            None => match part.strip_prefix("H2 ") {
                Some(_) if !h2 => continue,
                Some(field) => field,
                None => part,
            },
        };
        if let Some((name, value)) = field.split_once(": ") {
            let (map, name) = match name.strip_prefix("trailer ") {
                Some(name) => (&mut message.trailers, name),
                None => (&mut message.fields, name),
            };
            let bytes = if value == "<ff>" {
                &b"\xff"[..]
            } else {
                value.as_bytes()
            };
            map.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_bytes(bytes).unwrap(),
            );
        } else if let Some(pattern) = field
            .strip_prefix('<')
            .and_then(|text| text.strip_suffix('>'))
        {
            let (count, direction) = pattern.split_once(' ').unwrap();
            message.body = pattern_bytes(count.parse().unwrap(), direction).collect();
        } else if field != "eof" {
            message.body = field.as_bytes().to_vec();
        }
    }
    message
}

fn pattern_bytes(count: usize, direction: &str) -> impl Iterator<Item = u8> {
    assert!(matches!(direction, "ascending" | "descending"));
    let ascending = direction == "ascending";
    (0..count).map(move |index| {
        let byte = (index % 251) as u8;
        if ascending {
            byte
        } else {
            250 - byte
        }
    })
}

fn bytes_text(bytes: &[u8]) -> String {
    if bytes.len() > 1024 {
        for direction in ["ascending", "descending"] {
            if pattern_bytes(bytes.len(), direction).eq(bytes.iter().copied()) {
                return format!("<{} {direction}>", bytes.len());
            }
        }
        return format!("{} bytes, first 16: {:?}", bytes.len(), &bytes[..16]);
    }
    let mut text = String::new();
    for (index, &byte) in bytes.iter().enumerate() {
        // Escapes a literal opening bracket before a hex escape or body pattern.
        let markup = byte == b'<' && bytes.get(index + 1).is_some_and(u8::is_ascii_hexdigit);
        if !markup && byte != b'|' && (byte.is_ascii_graphic() || byte == b' ') {
            text.push(char::from(byte));
        } else {
            text.push_str(&format!("<{byte:02x}>"));
        }
    }
    text
}

fn append_fields(text: &mut String, fields: &HeaderMap, prefix: &str) {
    let mut entries: Vec<_> = fields.iter().collect();
    entries.sort_by_key(|(name, _)| name.as_str());
    for (name, value) in entries {
        text.push_str(&format!(
            " | {prefix}{name}: {}",
            bytes_text(value.as_bytes())
        ));
    }
}

impl Message {
    fn text(&self) -> String {
        let mut text = self.line.clone();
        append_fields(&mut text, &self.fields, "");
        if !self.body.is_empty() {
            text.push_str(" | ");
            text.push_str(&bytes_text(&self.body));
        }
        append_fields(&mut text, &self.trailers, "trailer ");
        text
    }

    fn response(&mut self) -> Response<()> {
        let status = self
            .line
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let mut response = Response::builder().status(status).body(()).unwrap();
        *response.headers_mut() = std::mem::take(&mut self.fields);
        response
    }

    fn wire(&self, skip_body: bool) -> Vec<u8> {
        let mut out = format!("{}\r\n", self.line).into_bytes();
        put_fields(&mut out, &self.fields);
        if !skip_body {
            if self.fields.contains_key("transfer-encoding") {
                out.extend(format!("{:x}\r\n", self.body.len()).as_bytes());
                out.extend(&self.body);
                out.extend(b"\r\n0\r\n");
                put_fields(&mut out, &self.trailers);
            } else {
                out.extend(&self.body);
            }
        }
        out
    }

    fn send(self, mut stream: h2::SendStream<Bytes>) {
        stream
            .send_data(self.body.into(), self.trailers.is_empty())
            .unwrap();
        if !self.trailers.is_empty() {
            stream.send_trailers(self.trailers).unwrap();
        }
    }
}

fn put_fields(out: &mut Vec<u8>, map: &HeaderMap) {
    for (name, value) in map {
        out.extend(name.as_str().as_bytes());
        out.extend(b": ");
        out.extend(value.as_bytes());
        out.extend(b"\r\n");
    }
    out.extend(b"\r\n");
}

fn parse_fields(raw: &[u8]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for raw_line in raw.split_inclusive(|byte| *byte == b'\n') {
        let line = raw_line.strip_suffix(b"\r\n").expect("field without CRLF");
        if line.is_empty() {
            continue;
        }
        let colon = line.iter().position(|byte| *byte == b':').unwrap();
        let mut value = &line[colon + 1..];
        while matches!(value.first(), Some(b' ' | b'\t')) {
            value = &value[1..];
        }
        while matches!(value.last(), Some(b' ' | b'\t')) {
            value = &value[..value.len() - 1];
        }
        map.append(
            http::HeaderName::from_bytes(&line[..colon]).unwrap(),
            http::HeaderValue::from_bytes(value).unwrap(),
        );
    }
    map
}

async fn line(io: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut buf = vec![];
    while !buf.ends_with(b"\n") {
        buf.push(io.read_u8().await.unwrap());
    }
    assert!(buf.ends_with(b"\r\n"), "line without CRLF: {buf:?}");
    buf
}

async fn read(
    io: &mut (impl AsyncRead + Unpin),
    raw: Vec<u8>,
    response: bool,
    skip_body: bool,
) -> Message {
    let i = raw.iter().position(|b| *b == b'\r').unwrap();
    assert_eq!(&raw[i..i + 2], b"\r\n");
    let mut message = Message {
        line: String::from_utf8(raw[..i].to_vec()).unwrap(),
        fields: parse_fields(&raw[i + 2..]),
        ..Default::default()
    };
    if skip_body {
        return message;
    }
    if message.fields.contains_key("transfer-encoding") {
        loop {
            let size = line(io).await;
            let digits = size.strip_suffix(b"\r\n").unwrap();
            assert!(!digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit));
            let n = usize::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap();
            if n == 0 {
                let mut raw = vec![];
                loop {
                    let field = line(io).await;
                    if field.len() == 2 {
                        break;
                    }
                    raw.extend(field);
                }
                message.trailers = parse_fields(&raw);
                break;
            }
            let start = message.body.len();
            message.body.resize(start + n, 0);
            io.read_exact(&mut message.body[start..]).await.unwrap();
            assert_eq!(line(io).await, b"\r\n");
        }
    } else if let Some(n) = message.fields.get("content-length") {
        message.body.resize(n.to_str().unwrap().parse().unwrap(), 0);
        io.read_exact(&mut message.body).await.unwrap();
    } else if response {
        io.read_to_end(&mut message.body).await.unwrap();
    }
    message
}

async fn next_head(io: &mut (impl AsyncRead + Unpin), probe: bool) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    while !raw.ends_with(b"\r\n\r\n") {
        match io.read_u8().await {
            Ok(byte) => {
                if byte == b'\n' {
                    assert_eq!(raw.last(), Some(&b'\r'), "bare LF in {raw:?}");
                }
                raw.push(byte);
            }
            Err(error)
                if probe
                    && raw.is_empty()
                    && error.kind() == std::io::ErrorKind::ConnectionReset =>
            {
                return None
            }
            Err(error) if raw.is_empty() && error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return None
            }
            Err(error) => panic!("incomplete head {raw:?}: {error}"),
        }
        assert!(raw.len() < 65536);
    }
    Some(raw)
}

async fn backend(
    answer: &'static str,
    upstream_h2: bool,
    dedicated: bool,
    count: usize,
    observed: mpsc::UnboundedSender<Message>,
) -> (std::net::SocketAddr, Task<()>) {
    let mut script: Vec<_> = answer
        .split(" >> ")
        .map(|head| input(head, upstream_h2))
        .collect();
    let final_reply = script.pop().unwrap();
    // Interim responses after a 100 go out while the client sends the body. Otherwise
    // everything goes out at once, because the proxy closes after one that it refuses.
    let continues = script
        .first()
        .is_some_and(|head| head.line.starts_with("100 "));
    let late = script.split_off(if continues { script.len() } else { 0 });
    if upstream_h2 {
        let (address, _, task) = h2_backend(move |request, mut reply| {
            let observed = observed.clone();
            let (early, late) = (script.clone(), late.clone());
            let mut response = final_reply.clone();
            async move {
                for mut head in early {
                    reply.send_informational(head.response()).unwrap();
                }
                let (parts, body) = request.into_parts();
                let (body, trailers) = collect(body).await;
                observed
                    .send(Message {
                        line: format!("{} {}", parts.method, parts.uri),
                        fields: parts.headers,
                        body,
                        trailers,
                    })
                    .unwrap();
                for mut head in late {
                    reply.send_informational(head.response()).unwrap();
                }
                let end = response.body.is_empty() && response.trailers.is_empty();
                let stream = reply.send_response(response.response(), end).unwrap();
                if !end {
                    response.send(stream);
                }
            }
        })
        .await;
        return (address, task);
    }
    let (listener, address) = listener().await;
    let task = Task(tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        // Each H2 stream gets a fresh H1 socket. Direct H1 must reuse the first socket.
        for iteration in 0..count {
            if dedicated && iteration > 0 {
                (socket, _) = listener.accept().await.unwrap();
            }
            let Some(raw) = next_head(&mut socket, false).await else {
                return;
            };
            for head in &script {
                socket.write_all(b"HTTP/1.1 ").await.unwrap();
                socket.write_all(&head.wire(true)).await.unwrap();
            }
            observed
                .send(read(&mut socket, raw, false, false).await)
                .unwrap();
            let mut reply = Vec::new();
            for head in &late {
                reply.extend_from_slice(b"HTTP/1.1 ");
                reply.extend(head.wire(true));
            }
            reply.extend_from_slice(b"HTTP/1.1 ");
            reply.extend(final_reply.wire(false));
            socket.write_all(&reply).await.unwrap();
            if answer.ends_with(" | eof") {
                socket.shutdown().await.unwrap();
                if !dedicated {
                    return;
                }
            }
            if dedicated {
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            }
        }
    }));
    (address, task)
}

#[derive(Default)]
struct Reply {
    interim: Vec<String>,
    message: Option<Message>,
}

impl Reply {
    fn text(&self) -> String {
        let mut parts = self.interim.clone();
        parts.push(
            self.message
                .as_ref()
                .map_or_else(|| "closed".into(), Message::text),
        );
        parts.join(" >> ")
    }
}

async fn h1_request(socket: &mut tokio::net::UnixStream, request: &Message, probe: bool) -> Reply {
    let mut reply = Reply::default();
    let waiting = request.fields.contains_key("expect");
    if let Err(error) = socket.write_all(&request.wire(waiting)).await {
        assert!(
            probe
                && matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ),
            "{error}"
        );
        assert!(next_head(socket, true).await.is_none());
        return reply;
    }
    while let Some(raw) = next_head(socket, probe && reply.interim.is_empty()).await {
        let status = std::str::from_utf8(&raw[9..12])
            .unwrap()
            .parse::<u16>()
            .unwrap();
        // The bridge keeps H1 open after a 205 without a length. Stage 5 must fix that framing.
        let empty =
            request.line.starts_with("HEAD ") || matches!(status, 100..=199 | 204 | 205 | 304);
        let message = read(socket, raw, true, empty).await;
        if status >= 200 {
            reply.message = Some(message);
            break;
        }
        reply.interim.push(message.text());
        if status == 100 && waiting {
            socket.write_all(&request.body).await.unwrap();
        }
    }
    reply
}

async fn h2_request(mut sender: h2::client::SendRequest<Bytes>, mut request: Message) -> Reply {
    let mut reply = Reply::default();
    let mut head = Request::builder()
        .method(request.line.as_str())
        .uri("http://example.test/public/a.txt")
        .body(())
        .unwrap();
    *head.headers_mut() = std::mem::take(&mut request.fields);
    let waiting = head.headers().contains_key("expect");
    let end = !waiting && request.body.is_empty() && request.trailers.is_empty();
    let (mut response, stream) = sender.send_request(head, end).unwrap();
    let mut upload = Some((request, stream));
    if !end && !waiting {
        let (request, stream) = upload.take().unwrap();
        request.send(stream);
    }
    // Only the proxy's own INTERNAL_ERROR reset counts as a refusal. Local
    // protocol errors, GOAWAY and I/O errors must fail with the error shown.
    let is_proxy_reset = |error: &h2::Error| {
        error.is_reset() && error.is_remote() && error.reason() == Some(h2::Reason::INTERNAL_ERROR)
    };
    while let Some(info) = poll_fn(|cx| response.poll_informational(cx)).await {
        let info = match info {
            Ok(info) => info,
            Err(error) if is_proxy_reset(&error) => return reply,
            Err(error) => panic!("informational response error: {error}"),
        };
        let mut text = info.status().as_u16().to_string();
        append_fields(&mut text, info.headers(), "");
        reply.interim.push(text);
        if info.status() == 100 && waiting {
            let (request, stream) = upload.take().unwrap();
            request.send(stream);
        }
    }
    let response = match response.await {
        Ok(response) => response,
        Err(error) if is_proxy_reset(&error) => return reply,
        Err(error) => panic!("response error: {error}"),
    };
    let (parts, body) = response.into_parts();
    let (body, trailers) = collect(body).await;
    reply.message = Some(Message {
        line: parts.status.as_u16().to_string(),
        fields: parts.headers,
        body,
        trailers,
    });
    reply
}

fn check_id(
    action: &serde_json::Value,
    request: &mut Message,
    response: &mut Message,
    iteration: usize,
    prefix: &mut Option<String>,
) {
    for (setting, message) in [
        ("request_id_header_name", request),
        ("response_id_header_name", response),
    ] {
        let Some(name) = action[setting].as_str() else {
            continue;
        };
        let ids: Vec<_> = message.fields.get_all(name).iter().collect();
        assert_eq!(ids.len(), 1, "{}", message.text());
        let id = ids[0].to_str().unwrap();
        let random = id.split('#').next().unwrap();
        let value = u64::from_str_radix(random, 16).unwrap();
        assert_eq!(id, format!("{value:x}#{iteration}"));
        assert_eq!(prefix.get_or_insert_with(|| random.to_owned()), random);
        message.fields.insert(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            http::HeaderValue::from_static("<id>"),
        );
    }
}

async fn run(row: &Row, index: usize, client_h2: bool, upstream_h2: bool) -> Option<String> {
    let (observed, mut requests) = mpsc::unbounded_channel();
    let mut config = row.action.clone();
    let mut server = None;
    let repeat_id = row.action.get("request_id_header_name").is_some()
        || row.action.get("response_id_header_name").is_some();
    let count = if client_h2 && !repeat_id { 1 } else { 2 };
    if !row.backend.is_empty() {
        let (address, task) = backend(row.answer, upstream_h2, client_h2, count, observed).await;
        server = Some(task);
        config["type"] = json!("forward");
        config["location"] = json!(address.to_string());
        config["upstream_protocol"] = json!(if upstream_h2 { "http2" } else { "http1" });
    }
    let mut required_request_headers = std::collections::HashMap::new();
    let default = if let Some(key) = config.as_object_mut().unwrap().remove("required_key") {
        required_request_headers.insert(
            "x-key".into(),
            crate::config::HttpValueMatch::Single(key.as_str().unwrap().into()),
        );
        json!({"type":"serve-message", "status_code":200, "status_message":"Fine", "content":"miss"})
    } else {
        json!({"type":"close"})
    };
    let mut http = runtime(action(default), Default::default(), None);
    http.path_configs.insert(
        "/public/".into(),
        vec![TargetHttpPathData {
            required_request_headers,
            http_action: action(config),
        }],
    );
    let mut request = input(row.request, client_h2);
    let mut exchanges = Vec::new();
    let mut prefix = None;
    // Both scripted backends record the request before sending the final head.
    // Checks the first reply before bad framing can obscure it on the reuse probe.
    let mut record = |mut reply: Reply, iteration| {
        let mut received = requests.try_recv().ok();
        if let (Some(upload), Some(response)) = (&mut received, &mut reply.message) {
            let previous = if client_h2 { prefix.take() } else { None };
            check_id(&row.action, upload, response, iteration, &mut prefix);
            if let Some(previous) = previous {
                assert_ne!(prefix, Some(previous), "H2 streams shared an ID prefix");
            }
        }
        let client = reply.text();
        let expected = row.client[index];
        let payload = expected
            .strip_suffix(" | open")
            .or_else(|| expected.strip_suffix(" | closed"))
            .unwrap_or(expected);
        assert_eq!(client, payload, "client");
        exchanges.push((received.map(|message| message.text()), client));
    };
    if client_h2 {
        let (sender, driver, mut session) = configured_frontend(http).await;
        for stream in 0..count {
            record(
                h2_request(sender.clone().ready().await.unwrap(), request.clone()).await,
                1 + 2 * stream,
            );
        }
        drop(sender);
        drop(driver);
        let _ = (&mut session.0).await.unwrap();
        if !upstream_h2 {
            if let Some(task) = &mut server {
                (&mut task.0).await.unwrap();
            }
        }
    } else {
        request.line.push_str(" /public/a.txt HTTP/1.1");
        request
            .fields
            .insert("host", http::HeaderValue::from_static("example.test"));
        let (mut socket, mut session) = h1_frontend(http);
        let first = h1_request(&mut socket, &request, false).await;
        let rejected = if first.message.is_some() {
            record(first, 1);
            let second = h1_request(&mut socket, &request, true).await;
            if second.message.is_some() || !second.interim.is_empty() {
                record(second, 2);
            }
            None
        } else {
            Some(first)
        };
        // Protocol errors can close a socket intentionally. A panic must fail the row.
        drop(socket);
        let _ = (&mut session.0).await.unwrap();
        if let Some(reply) = rejected {
            record(reply, 1);
        }
        if !upstream_h2 && exchanges[0].0.is_some() {
            if let Some(task) = &mut server {
                (&mut task.0).await.unwrap();
            }
        }
    }
    assert!(requests.is_empty(), "unexpected extra backend request");
    let reuse = if !client_h2 && exchanges.len() == 2 {
        " | open"
    } else {
        " | closed"
    };
    for (received, mut client) in exchanges {
        if let Some(expected) = row.backend.get(index) {
            let mut text = received.unwrap_or_else(|| "closed".into());
            if !upstream_h2 && text != "closed" {
                text.push_str(reuse);
            }
            assert_eq!(text, *expected, "backend");
        }
        if !client_h2 && client != "closed" {
            client.push_str(reuse);
        }
        assert_eq!(client, row.client[index], "client");
    }
    prefix
}

#[tokio::test]
async fn parity() {
    let files = Files::new();
    std::fs::write(files.0.join("a.txt"), "hi").unwrap();
    let mut failures = Vec::new();
    for row in rows(&files) {
        let row = std::sync::Arc::new(row);
        let combinations: &[_] = if row.backend.is_empty() {
            &[(false, false, "H1 local"), (true, false, "H2 local")]
        } else {
            &[
                (false, false, "H1 to H1"),
                (false, true, "H1 to H2"),
                (true, false, "H2 to H1"),
                (true, true, "H2 to H2"),
            ]
        };
        for (index, &(client_h2, upstream_h2, label)) in combinations.iter().enumerate() {
            let test = row.clone();
            if let Err(error) = tokio::spawn(async move {
                checked(async {
                    let prefix = run(&test, index, client_h2, upstream_h2).await;
                    if !client_h2 && prefix.is_some() {
                        let next = run(&test, index, client_h2, upstream_h2).await;
                        assert_ne!(prefix, next, "H1 connections shared an ID prefix");
                    }
                })
                .await
            })
            .await
            {
                failures.push(format!(
                    "{} ({label}), expected backend {:?}, client {:?}, received {error}",
                    row.name,
                    row.backend.get(index),
                    row.client[index]
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
