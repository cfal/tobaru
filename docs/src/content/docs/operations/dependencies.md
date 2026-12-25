---
title: HTTP/2 dependency
---

HTTP/2 receive validation uses our [h2 fork](https://github.com/cfal/h2/tree/tobaru-receive-validation-2026-12-25),
pinned to commit `7d85aa1034e661ea42ba67b115c41f9f4f914f64` in `Cargo.toml` and
`Cargo.lock`. It adds a fifth patch to the four carried by the previous pin
`6d1f3d6e44aca39ce977feeb7f08fa686cd28e8f`. Those four were rebased from
`d5f47a4fe3f400c94ed0d9e3cfc58f1e5e1a8721`, based on upstream
`e64c1662ebb14794fc19cbcbb5b5dd0f67925f27`, onto
[`4beb4842cf353b98e7238092e6e5685e98d97a65`](https://github.com/hyperium/h2/commit/4beb4842cf353b98e7238092e6e5685e98d97a65),
the upstream development tip checked on 2026-11-20, and retain their semantics,
including the inclusive header-list limit correction. The fifth patch resets a
request whose headers are too large with `PROTOCOL_ERROR` instead of answering
431, so that the library never answers a request that Tobaru leaves unanswered.

The fork reports `h2 0.4.20` and includes seven upstream commits beyond that
release. The five new commits fix released receive credit after a window shrink,
preserve a peer's non-success GOAWAY reason over later transport errors when
no streams remain,
avoid indexed HPACK encoding of sensitive fields matching a dynamic-table entry,
size header-map preallocation from recent field counts (capped at 64), and add an
upstream PR-description check. The earlier END_STREAM-preservation fix and
early-response cancellation regression coverage remain included. Active-stream
I/O errors are not hidden by GOAWAY, and Tobaru does not automatically replay
rejected requests.

The HPACK encoder fix protects values already marked sensitive, but Tobaru does
not mark forwarded or generated values sensitive. The upstream decoder still
discards incoming never-indexed metadata, so this update does not change Tobaru's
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
The subsequent [0.4.21 release](https://github.com/hyperium/h2/releases/tag/v0.4.21)
does not contain these five patches. The pinned fork predates that release's
reset-stream eviction fix, revised reset limits, and allowance for one empty
DATA frame after a nonempty frame. Tobaru sets its own reset limits for
inbound connections and uses the fork's defaults for outbound connections.

No stable public API, dependency feature, or Tobaru MSRV change is required.
The unsupported `unstable` feature's HEADERS/PUSH_PROMISE loaders gain a capacity
argument; Tobaru does not use those APIs.

Keep `tobaru-receive-validation-2026-12-25`,
`tobaru-receive-validation-2026-11-20`, `tobaru-receive-validation-2026-10-31`,
and the original `tobaru-receive-validation-tip` branch reachable while their
revisions are pinned; do not rewrite or delete their only branch or tag.

The Git dependency deliberately has no registry-version fallback. This supports
source installs and release binaries, but blocks `cargo package` and
`cargo publish` rather than allowing Cargo to substitute an unpatched registry
release. Restore registry publishing only after a released dependency includes
equivalent fixes and passes the fork's receive-validation regressions, including
stream-state error ordering, plus Tobaru's raw-wire corpus, full suite, and HTTP/2
smoke test.
