---
title: HTTP/2 dependency
---

Tobaru pins [cfal/h2](https://github.com/cfal/h2/tree/tobaru-receive-validation-2026-12-30)
at `e6e6d41c48c9e6d76e23672dd99dfd09a5519730` in `Cargo.toml` and `Cargo.lock`.
The fork reports `h2 0.4.21`. It carries the five patches from
`7d85aa1034e661ea42ba67b115c41f9f4f914f64`, rebased from
[`4beb4842cf353b98e7238092e6e5685e98d97a65`](https://github.com/hyperium/h2/commit/4beb4842cf353b98e7238092e6e5685e98d97a65)
onto [`39a3c7c3fc511db2a402f9c93a4b1877c3cf8933`](https://github.com/hyperium/h2/commit/39a3c7c3fc511db2a402f9c93a4b1877c3cf8933),
the upstream development tip checked on 2026-12-30.

Since the previous pin, [0.4.21](https://github.com/hyperium/h2/releases/tag/v0.4.21)
allows one empty DATA frame between body records, evicts the oldest locally
reset stream first and changes the default reset limits. Tobaru keeps the
[per-connection caps](/http/http2/) at 64 on the frontend and 50 on the backend.
A sixth fork patch keeps a queued cancellation visible to the receiver until
the reset leaves the send queue. This prevents in-flight DATA from causing a
second reset when the retention queue fills.

Seven upstream commits follow the release. They preserve decoded size and
validation across CONTINUATION frames, bound queued informational responses,
stop charging the small-frame budget for discarded DATA, adjust header map
allocation, and discard pending pushes removed by GOAWAY. The other two
change an example and CI. The earlier flow-control, END_STREAM and GOAWAY
fixes remain included. Tobaru never automatically replays rejected requests.

The HPACK encoder protects values marked sensitive. Tobaru does not mark
forwarded or generated values sensitive, and the decoder discards incoming
never-indexed metadata. Forwarding still lacks end-to-end preservation of that
metadata.

The fork rejects pseudoheaders in trailers, oversized trailer sections, and
raw `:path` fragments. Trailer checks apply only while the receive side is still
streaming. Other states retain upstream's state validation, including connection
`GOAWAY(PROTOCOL_ERROR)` for unexpected HEADERS after request END_STREAM.
Valid exact-limit trailers are retained in full. One-byte-over sections are
rejected according to the configured receive policy. The shared decoder also
applies the inclusive boundary to initial headers and PUSH_PROMISE. Its larger
abuse thresholds remain unchanged. The fork retains upstream's MIT license and
regression tests for requests, responses, HPACK recovery and PUSH_PROMISE.
Upstream submissions [#987](https://github.com/hyperium/h2/pull/987),
[#988](https://github.com/hyperium/h2/pull/988), and
[#989](https://github.com/hyperium/h2/pull/989) remain open as of that check.
The latest non-yanked release, `0.4.21`, lacks these fixes. The fork also
resets oversized request headers with `PROTOCOL_ERROR` without sending 431,
preserving Tobaru's [unanswered stream policy](/http/http2/#unanswered-streams).

The shared decoder now counts discarded fields toward the abuse threshold
across fragments. Its `unstable` HEADERS and PUSH_PROMISE HPACK loaders take
an additional end-of-block argument. Tobaru uses the stable API and requires
no feature or configuration changes. The minimum Rust version remains 1.88.

Keep `tobaru-receive-validation-2026-12-30`, `tobaru-receive-validation-2026-12-25`,
`tobaru-receive-validation-2026-11-30`, `tobaru-receive-validation-2026-11-20`,
`tobaru-receive-validation-2026-10-31` and the original
`tobaru-receive-validation-tip` reachable while their revisions are pinned.
Do not rewrite or delete their only branch or tag.

The Git dependency deliberately has no registry-version fallback. This supports
source installs and release binaries, but blocks `cargo package` and
`cargo publish` rather than allowing Cargo to substitute an unpatched registry
release. Restore registry publishing only after a released dependency includes
equivalent fixes and passes the fork's receive-validation regressions, including
stream-state error ordering, plus Tobaru's raw-wire corpus, full suite, and HTTP/2
smoke test.
