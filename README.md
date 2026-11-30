# tobaru

Port forwarding in Rust with TCP and UDP listeners, source-IP allowlists,
TLS SNI/ALPN routing, TLS termination, and HTTP/1 and HTTP/2 forwarding.
Targets can use TCP or UNIX sockets, round-robin backends, and optional outgoing
TLS. Configuration files are watched for reloads.

Documentation: [tobaru-rs.github.io](https://tobaru-rs.github.io/) for installation,
configuration reference, CLI usage, and complete examples.

[Native reverse tunnels](https://tobaru-rs.github.io/config/reverse-tunnels/) export
named TCP/Unix services from behind NAT through outbound mTLS connections, using
ordinary TCP and HTTP routes on the public hub.

The site currently documents **dev**, not a stable release. Its header links to
the exact source revision. Documentation source lives in [`docs/`](docs/README.md)
and is published by [tobaru-rs.github.io](https://github.com/tobaru-rs/tobaru-rs.github.io).

## Install

Download a binary from [GitHub Releases](https://github.com/cfal/tobaru/releases),
or build this checkout with Rust 1.88 or newer:

```sh
CARGO_BUILD_JOBS=1 cargo install --locked --path .
```

This builds against Tobaru's pinned fork of `h2 0.4.21`, including receive
validation fixes not in the crates.io release. The initial build needs
GitHub access. `cargo install tobaru` installs an older crates.io release, not
this development revision. See [dependency details](https://tobaru-rs.github.io/operations/dependencies/).

## Quick start

Serve the current directory without a config file:

```sh
tobaru static
# Use a different directory, port, and cache lifetime:
tobaru static -p 9000 -c 0 ./dist
```

The default address is `127.0.0.1:8080`; `-a 0.0.0.0` exposes the directory to
other hosts. Files, including dotfiles, are served without authentication or TLS.
Directories use `index.html`, with no generated listings. `-c` sets the
`Cache-Control` max-age in seconds (default: 3600). See the
[static server reference](https://tobaru-rs.github.io/operations/cli/#static-file-server).

Run the self-contained loopback example from this checkout:

```sh
tobaru --dry-run examples/first-config.yml
tobaru examples/first-config.yml
```

Then request `http://127.0.0.1:8080/`. See the
[first-configuration guide](https://tobaru-rs.github.io/start/first-config/),
[CLI reference](https://tobaru-rs.github.io/operations/cli/), and
[copyable example catalog](https://tobaru-rs.github.io/start/examples/). The
[tracked YAML files](examples/) are the source of those example pages.

For an existing service on port 9000:

```sh
tobaru 'tcp://127.0.0.1:8080?target=127.0.0.1:9000'
```

Use YAML for explicit allowlists, TLS, HTTP routes, and resource limits. Review
[target precedence](https://tobaru-rs.github.io/config/tcp/#target-evaluation-order)
and [deployment contracts](https://tobaru-rs.github.io/operations/limits/) before
exposing a listener. A broad raw target permits unmatched TLS; an allowlist on
another target does not deny that fallback access.

## Reference

- [Configuration model](https://tobaru-rs.github.io/start/configuration-model/) and [IP groups](https://tobaru-rs.github.io/config/ip-groups/)
- [Listeners](https://tobaru-rs.github.io/config/server/), [TCP](https://tobaru-rs.github.io/config/tcp/), and [UDP](https://tobaru-rs.github.io/config/udp/)
- [Incoming TLS](https://tobaru-rs.github.io/tls/server/) and [outgoing TLS](https://tobaru-rs.github.io/tls/client/)
- [HTTP routing](https://tobaru-rs.github.io/http/routing/), [actions](https://tobaru-rs.github.io/http/actions/), and [HTTP/2](https://tobaru-rs.github.io/http/http2/)
- [CLI and reload](https://tobaru-rs.github.io/operations/cli/), [limits](https://tobaru-rs.github.io/operations/limits/), and [upgrading](https://tobaru-rs.github.io/operations/upgrading/)
- [Tests](tests/README.md) and [documentation development](docs/README.md)

## License

[MIT](LICENSE)
