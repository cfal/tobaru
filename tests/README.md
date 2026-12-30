# Protocol Tests

The config-free static server has a standalone CLI suite:

```sh
CARGO_BUILD_JOBS=1 cargo build --locked
node tests/static_cli.mjs target/debug/tobaru
```

It checks argument errors, optional roots, configuration-file name compatibility,
GET/HEAD/index/MIME behavior and plain-text 404 bodies, cache headers (default, custom, and zero) over
HTTP/1.1 and HTTP/2, traversal and symlink containment, file edits without reload,
dry runs, non-loopback exposure warnings, and occupied-port failures. Listeners
use ephemeral ports and fixtures live beneath `$HOME/tmp`; children and fixtures
are cleaned up on success or failure. Default address and port are covered by
the Rust parser tests. Node 22 or newer is required; no npm dependencies are needed.
The optional binary argument defaults to `target/debug/tobaru`.

All seven Node scripts share `tests/smoke/lib.mjs`, which uses only Node's
built-in modules. The library creates fixtures beneath `$HOME/tmp`, tracks and
cleans up processes/listeners/sockets, captures complete logs, waits for output,
and applies each script's deadline to its waits. Synchronous calls keep their
own timeouts. It resolves the default binary relative to the repository, so the
scripts can run from any working directory.
Reservation listeners drop incoming connections and stay open until the binary
is launched. Closed backend ports stay occupied by a connected client socket
opened without `localAddress`. A startup bind collision permits one fresh-port
retry only before startup completes, only after exit code 1 with the listener's
bind error and no panic. Firewall tests keep their stub-only `PATH` in
`config_cli.mjs`; the library does not add command lookup rules.

The Rust suite includes deterministic protocol tests and local TCP, Unix, and
TLS session tests:

```sh
CARGO_BUILD_JOBS=1 cargo test --locked
```

The minimum supported Rust version is 1.88. CI tests both stable and 1.88; the
same check can be run locally without changing the default toolchain:

```sh
rustup toolchain install 1.88.0 --profile minimal
CARGO_BUILD_JOBS=1 cargo +1.88.0 test --locked
CARGO_BUILD_JOBS=1 cargo +1.88.0 build --locked
```

The CLI suites below use that debug build by default.

Configuration watcher tests cover atomic replacement, symlink retargeting, and
reusing recreated target directories. CI also runs these tests on native macOS
to exercise the FSEvents backend:

```sh
CARGO_BUILD_JOBS=1 cargo test --locked lifecycle::watch::tests::config_watches_
```

The CLI smoke test starts the actual binary with a temporary configuration and
uses Node's standard HTTP implementation as its peer. Node 22 or newer is
required; no npm packages are needed.

```sh
CARGO_BUILD_JOBS=1 cargo build --locked
node tests/http_smoke.mjs
node tests/http2_smoke.mjs
node tests/tcp_routing_smoke.mjs
node tests/udp_smoke.mjs
node tests/reverse_tunnel_smoke.mjs
```

Omitting the argument selects `target/debug/tobaru` relative to the repository
for every script. With a custom `CARGO_TARGET_DIR`, pass that directory's binary
explicitly.
Temporary listeners use ephemeral ports and localhost-only allowlists. Fixtures
are created beneath `$HOME/tmp` and removed on completion or failure. The test
has a 30-second deadline and cleans up its child process and sockets. It also
checks that invalid reloads retain the last-good configuration and repeated
atomic file replacements remain observable. After a successful reload, an
answered HTTP/2 session with no idle limit receives GOAWAY and a new session
serves the replacement content.
Listener-failure checks cover occupied ports and TCP accept failure under a
child-local file-descriptor limit. Bind failures must exit nonzero without
panicking; accept failures must leave the process running and recover after
file descriptors are released.

The HTTP/2 test compares missing, wrong and repeated routing keys, an unknown
path and a dead backend over plain and TLS HTTP/1 and plaintext HTTP/2. Each
failure produces an empty EOF on HTTP/1 or the same stream reset on HTTP/2.
Fresh HTTP/2 sessions also compare GOAWAY codes, last stream IDs and socket
endings. Each dead-backend probe must log its failed connection.
The HTTP/2 test additionally requires `openssl` for ephemeral certificates. Its
independent Node HTTP/2 peers cover opt-in plaintext H1/H2 detection, protocol
allowlists, derived and explicit TLS ALPN (including empty/null lists), competing
TLS targets selected by source IP/SNI/ALPN, optional-TLS read-ahead replay,
no-ALPN H1 fallback, rejection of invalid prefaces without fallback, H2-to-H1 and
H1-to-H2 translation, H2-to-H2 duplex progress, withheld Expect uploads, 100/103,
repeated cookies, request/response trailers, backend reuse, Unix prior knowledge,
outbound pins and CA verification failures, inbound and outbound mTLS, and rejection
of a backend that cannot negotiate H2. It does not measure Internet-scale throughput
or claim exhaustive RFC conformance.

The TLS H2 client checks that Tobaru negotiates P-384 when the client lists
X25519 first and P-384 second. The origin requires TLS 1.3 and P-384. It also
checks that a forwarded `OPTIONS *` retains its target and that a mixed-case
HTTPS scheme reaches the origin as `https`.

Trailer regressions cover inclusive configured limits in both receive directions:
the raw-wire Rust suite verifies exact-limit preservation, one-byte-over wire
resets, sibling reuse, and connection errors for HEADERS after END_STREAM. The
independent Node peers also exchange complete exact-limit request/response trailers.
The wire suite verifies that an indexed field in the final CONTINUATION of a
malformed trailer block remains usable by a sibling request. It also checks H1
upload bytes and trailers when empty H2 DATA frames separate body records.

Raw backend GOAWAY followed by a TCP reset is covered for H1 and H2 frontends:
completed responses survive shutdown, rejected requests fail without replay, and
no replacement backend connection is opened for the failed exchange.

The TCP routing smoke test also requires `openssl`. It checks the actual CLI's
configuration registration and routing: raw forwarding of unmatched TLS,
specific routes and competing catch-alls, source-IP/SNI/ALPN precedence,
absent SNI/ALPN, fallback across wildcard patterns, plaintext HTTP isolation,
immediate server-first raw overrides, configuration-order ties, and terminal
client-authentication failures. A dead backend must produce one warning naming
the client and, exactly once, the backend address for raw TCP, TLS passthrough,
HTTP/1 and HTTP/2. The Rust tests additionally exercise fragmented
and malformed ClientHellos, byte-exact replay after inspection timeouts, IPv6
precedence, and handshake/backend failures without fallback.
Raw replay coverage includes inspection-buffer exhaustion with unread trailing
records, not only rejection of oversized record-length fields. The CLI's
authentication-failure check counts raw backend TCP accepts, including connections
whose TLS handshake never completes. It also verifies that auto-migrated optional
TLS forwarding targets receive unmatched and malformed TLS at their raw backend.
The same client SNI ending in a hexadecimal-number label must fail a terminated
handshake but reach an independent TLS server on a passthrough route.

The UDP smoke starts the actual binary with a configuration targeting a closed
loopback port below 32768, sends packets while the target is closed, then starts
an echo socket and checks that replies continue after the error. It also checks
that listeners configured with port 0 announce their bound ports, that
`udp_max_associations: 1` answers one client while dropping a second, and that
`RUST_LOG=info` output contains no `ERROR` lines. It uses Node's built-in modules
only, has a 30-second deadline, and removes its child process and fixtures
beneath `$HOME/tmp`.

Configuration CLI checks also require `openssl`. Preflight cases use `--dry-run`
without binding listeners. They cover shortcut exposure diagnostics, CIDR
normalization, named groups, overlapping-prefix order, and duplicate-network errors
across raw TCP, TLS passthrough, TLS termination, and UDP. Firewall cases start
ephemeral listeners with stubbed `iptables` and `ip6tables` commands; they check
mapped IPv4 coverage without requiring privileges or changing real firewall rules:

```sh
node tests/config_cli.mjs
```

The reverse-tunnel smoke starts separate public and NAT-side processes, physical
TCP/Unix/HTTP origins, and a half-close-preserving TCP relay used to drop only the
control connection. It requires Node 22+ and OpenSSL, has a 120-second budget per attempt,
and removes its certificates/configs beneath `$HOME/tmp`. It retries once with fresh
fixtures if a child loses a startup port to another listener. It checks mTLS identity and
ALPN/version rejection, strict config validation, no speculative or replenished data
channels, demand bursts above the creation concurrency limit, raw
server-first data and half-close, TLS-terminated raw forwarding, H1/H2 forwarding and
reuse, origin TLS/pin failures, passthrough, Upgrade/read-ahead, control-loss isolation,
invalid/valid reloads, service intersection, agent-only startup, and process restart.
Invalid reloads cover both validation failures and listener collisions rejected during
preparation; existing streams must remain usable after each rejection.

Rust tests exercise framing, FIFO attachment assignment, counter conservation,
shared endpoint capacity across peers, full control-writer queues, authenticated
control-session replacement, cancellation during backpressured Open writes, and stale
generation fencing. Preparation tests retain permits across removal and re-addition
with lower limits and verify shared endpoint wiring. Independent pending/local-dial
limits, live-credit failure backoff, healthy heartbeats, and receive-deadline resets
also have direct tests. Deadline cases cover occupied data-dial slots, missing first
Open frames, backpressured first-Open writes, and the independent local-dial budget
for a late Open. Silent ingress is checked before and after TLS authentication;
endpoint and handshake admission pressure must preserve queued demand and recover
after capacity is released. Active-origin exhaustion must send OpenFailed Busy,
avoid another origin dial, and recover after the retained origin is released.
A stalled inner origin-TLS handshake must use the setup budget left after Ready,
not restart it. DNS ownership uses a real non-abortable blocking wrapper.

Smoke request waits are bounded; expected HTTP rejection requires a connection reset,
not the helper's timeout. Control-loss survival checks wait for disconnection before
reusing established streams. Reload closure checks finish before natural idle or
first-frame expiry could satisfy them.

The reverse-tunnel smoke also runs a separate hub with a child-local 64-FD limit.
Incomplete ordinary HTTP requests exhaust its descriptors before a connection to
the tunnel listener triggers a real `EMFILE`. Two exhaustion/recovery cycles hold
pressure beyond the one-second accept retry and must preserve an established
tunnel stream and the same ordinary HTTP keep-alive connection, both during
pressure and after release. Both listeners must recover and accept fresh traffic;
data channels are demand-only, so recovery requires a new authenticated
data channel. Only the child process's resource limit is changed.

Client-side accounting across generations is not inspected directly by the preparation
tests. CI runs the Rust tunnel tests on Linux and native ARM64 macOS; the Node smoke
suite runs on Linux. Builds for other targets do not establish runtime portability.

These local tests do not themselves establish NAT/firewall isolation or Internet-scale
performance. Before deployment, run the same pair in an isolated network namespace or
container with agent inbound traffic blocked and only outbound hub access allowed.
Do not change the host firewall to simulate this on a shared VM. Namespace creation
may be unavailable in restricted environments; report that verification gap explicitly.
