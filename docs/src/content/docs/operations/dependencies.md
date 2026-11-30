---
title: HTTP/2 dependency
---

HTTP/2 receive validation uses our [h2 fork](https://github.com/cfal/h2/tree/tobaru-receive-validation-2026-11-30),
pinned to `70a5dc5a829938d9c613b52ca88ac94348e58cbe` in `Cargo.toml` and
`Cargo.lock`. The previous pin, `6d1f3d6e44aca39ce977feeb7f08fa686cd28e8f`,
was based on upstream `4beb4842cf353b98e7238092e6e5685e98d97a65`. All four fork
patches rebase unchanged onto [`8d9fbb8d4188ae3bc39f38b5a294d87f4e514f7e`](https://github.com/hyperium/h2/commit/8d9fbb8d4188ae3bc39f38b5a294d87f4e514f7e),
the upstream development tip checked on 2026-11-30.

Since the previous pin, [0.4.21](https://github.com/hyperium/h2/releases/tag/v0.4.21)
allows an empty DATA frame between body records and remembers the newest locally
reset streams when the retention queue fills. It also changes the default size
and lifetime of that queue. Tobaru's [HTTP/2 limits](/http/http2/) keep the
per-connection counts bounded on both sides. One unreleased commit,
[#1016](https://github.com/hyperium/h2/pull/1016), stops charging the buffering
budget for small nonempty DATA discarded rather than delivered. Buffered DATA
and excessive empty frames remain subject to their respective limits. The
earlier END_STREAM, GOAWAY, flow-control and sensitive-header HPACK fixes are
now part of the release; Tobaru does not automatically replay rejected requests.

The HPACK encoder fix protects values already marked sensitive, but Tobaru does
not mark forwarded or generated values sensitive. The upstream decoder still
discards incoming never-indexed metadata, so the encoder fix does not change Tobaru's
current output or establish end-to-end never-indexed preservation through
forwarding. That is an existing limitation, not a new regression.

The fork rejects pseudoheaders in trailers, oversized trailer sections, and
raw `:path` fragments. Trailer checks apply only while the receive side is still
streaming; other states retain upstream's state validation, including connection
`GOAWAY(PROTOCOL_ERROR)` for unexpected HEADERS after request END_STREAM.
Valid exact-limit trailers are retained in full; one-byte-over sections are
rejected according to the configured receive policy. The shared decoder also
applies the inclusive boundary to initial headers and PUSH_PROMISE; its larger
abuse thresholds remain unchanged. The fork retains upstream's MIT license and
expanded request/response, HPACK recovery, and PUSH_PROMISE regression tests.
Upstream submissions [#987](https://github.com/hyperium/h2/pull/987),
[#988](https://github.com/hyperium/h2/pull/988), and
[#989](https://github.com/hyperium/h2/pull/989) remain open as of that check.
The latest non-yanked release, `0.4.21`, does not contain these patches.
No public API, dependency feature, configuration, or Tobaru MSRV change is required.

Keep `tobaru-receive-validation-2026-11-30`, `tobaru-receive-validation-2026-11-20`,
`tobaru-receive-validation-2026-10-31`, and the original
`tobaru-receive-validation-tip` branch reachable while their revisions are pinned;
do not rewrite or delete their only branch or tag.

The Git dependency deliberately has no registry-version fallback. This supports
source installs and release binaries, but blocks `cargo package` and
`cargo publish` rather than allowing Cargo to substitute an unpatched registry
release. Restore registry publishing only after a released dependency includes
equivalent fixes and passes the fork's receive-validation regressions, including
stream-state error ordering, plus Tobaru's raw-wire corpus, full suite, and HTTP/2
smoke test.
