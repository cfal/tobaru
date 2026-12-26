---
title: Upgrading
---

## Configuration checks since 0.9.6

Run `tobaru --dry-run config.yml` with the new binary before upgrading.
Include all your files and repeat after fixing errors until the check passes.

### File structure and listeners

- Correct unknown keys and move misplaced settings to the indicated block.
  Keep TCP options on TCP listeners and UDP options on UDP listeners.
  Write each configuration object as a mapping with named fields.
- Replace numeric `transport` values from 0.9.6 with their names. Write
  `tcp` for `0` and `udp` for `1`. Remove custom YAML tags such as
  `!listener` from configuration entries.
- Combine repeated YAML or JSON keys, including aliases such as `location`
  and `locations`. Replace YAML merge keys (`<<`) with explicit settings.
- Write network backends as `host:port` with a nonempty host and a port
  made up of decimal digits. Remove spaces from hostnames and use brackets
  only around IPv6 addresses, as in `[::1]:80`. Version 0.9.6 accepted
  `:80`, `localhost:+80` and `a[b:80`. Supply the intended host and port,
  for example `localhost:80`.
- Keep only one of `address`, `path` and `tunnel` per location. Use separate
  entries in `locations` for multiple destinations.

### TLS and routing

- Make sure `server_tls.key` is the private key that matches the certificate
  in `server_tls.cert`. Version 0.9.6 could start with a mismatched pair.
  Tobaru now rejects the pair at startup.
- Supply both `client_tls.cert` and `client_tls.key`, or remove both. Use
  SHA-256 fingerprints with exactly 64 hexadecimal digits. Colons and spaces
  may separate the digits.
- Remove `cert` and `key` from passthrough TLS. Use raw forwarding for
  passthrough or terminate TLS before applying HTTP actions.
- Choose one protocol per target. Either `http_paths` or `default_http_action`
  implies HTTP unless `protocol` is explicit. Supply a default action for HTTP
  and move raw locations into a `forward` action. Remove HTTP fields from raw targets.
- HTTP/2 is opt-in. Include `http2` in `http_protocols` to advertise `h2`,
  or remove `h2` from ALPN. Remove the `http2` settings block unless a client
  or upstream connection uses HTTP/2.
- Start each `http_paths` key with `/`. Remove query strings, fragments,
  whitespace and control characters. Encode literal `?`, `#` and spaces as
  `%3F`, `%23` and `%20`. Remove whitespace and controls from `replacement_path`.

### HTTP responses and headers

- Use a final status code from 200 through 599 for `serve-message`.
  Remove control characters from `status_message` and header values.
- Use valid HTTP header names without spaces or colons. Keep one spelling
  of each name per header map, even when names differ only in case.
- Remove `Connection`, `Content-Length`, `Transfer-Encoding`, `Trailer` and
  `Upgrade` from local `response_headers`. Choose a dedicated ID header such
  as `X-Request-ID` instead of any of these names. For `serve-message` and
  `serve-directory`, also replace `Content-Type` as `response_id_header_name`.

## TLS key exchange

With [rustls 0.23.49](https://github.com/rustls/rustls/releases/tag/v/0.23.49),
Tobaru's first TLS 1.3 connection to a backend normally sends key shares for
X25519MLKEM768 and P-384. P-384 replaces X25519 as the initial classical
share. A P-384-only backend can now complete the handshake without a retry.
An X25519-only backend can require an extra round trip. Check middleboxes
that limit the size of the ClientHello.

When terminating TLS 1.3, Tobaru prefers a mutually supported hybrid group,
then P-384. Each handshake costs an extra round trip if the client omits
the preferred group's key share. For example, a client may advertise P-384
but send only an X25519 share. TLS 1.2 also prefers P-384 over X25519.
These preferences are not configurable.
Certificate verification, pins, and mTLS settings are unchanged. TLS
passthrough still forwards the client's own handshake unchanged.

## Logs

Review your log filters when upgrading. HTTP/1 and HTTP/2 request lines now
include the client address before the method, and unanswered requests include
the reason. Ordinary connection closes no longer produce
`ERROR ... finished with error` lines.

If you filter logs with `RUST_LOG`, update your filters for these messages.

| Message | Previous module | New module |
| --- | --- | --- |
| iptables messages | `tobaru::iptables_util` | `tobaru::firewall` |
| `Failed to set tcp_nodelay on target stream: ...` | `tobaru::tcp` | `tobaru::backend` |
| `Failed to set tcp_keepalive on target stream: ...` | `tobaru::tcp` | `tobaru::backend` |
| `HTTP target on ... has disabled http_timeouts: ...` | `tobaru::tcp` | `tobaru::http::target` |

## HTTP/2 interoperability

HTTP targets still default to HTTP/1. If your 0.9.6 configuration lists `h2`
in `server_tls.alpn_protocols`, enable it with `http_protocols: [http1, http2]`
or remove `h2` before upgrading. Otherwise configuration validation fails.
Explicit `[http1]` derives HTTP/1.1 ALPN when the TLS list is omitted.

Tobaru now accepts mixed-case `:scheme` values for HTTP and HTTPS and forwards
them in lowercase. Peers must send valid field names: a double quote in an
HTTP/2 field name is now rejected rather than forwarded. Configured UTF-8
field values are still forwarded byte-for-byte.

## Backend TLS and URL shortcuts

The [updated bundled trust store](https://github.com/rustls/webpki-roots/releases/tag/v/1.0.12)
removes six TLS trust anchors: Buypass Class 2 and Class 3, Certigna Root CA,
DigiCert Trusted Root G4, and QuoVadis Root CA 1 G3 and 3 G3. A backend whose
only valid chain ends at a removed root needs a chain to a retained root.
Keep certificate verification enabled; a configured pin does not override it.

Check backend TLS names with `--dry-run`. An invalid explicit name no longer
falls back to the network address, and an invalid address-derived name no
longer falls back to a placeholder. Configure a valid `client_tls.sni_hostname`
matching the certificate when the dial address is not the TLS identity.
The same DNS restriction applies to a reverse-tunnel agent's hub identity:
a final hexadecimal-number label such as `backend.0xff` is rejected.
`--dry-run` accepts such a name in an incoming `server_tls.sni_hostnames`
route. A client sending that name can match the route, but cannot complete
a TLS-termination handshake. TLS passthrough still forwards the original ClientHello.

For TCP/UDP URL shortcuts, use `?` before the target query; a backslash directly
after the bind port is no longer accepted.

## Static Server Command

`tobaru static` now starts a config-free static file server. The exact first
positional argument `static` is reserved for this command, even if a file with
that name exists. Change `tobaru static` to `tobaru ./static` in scripts that
previously loaded an extensionless configuration file named `static`.
Other configuration paths and TCP/UDP URL shortcuts are unchanged.

See [static server usage and exposure limits](/operations/cli/#static-file-server).

## Native Reverse Tunnels

`tunnel_server`, `tunnel_client`, and object-form `location.tunnel` are opt-in additions.
Existing non-tunnel configurations need no migration. See the [configuration reference](/config/reverse-tunnels/)
and public/client examples for certificate provisioning and named service authorization.
Client-only processes are supported; `--dry-run` performs no binds or outbound dials.

Earlier experimental tunnel builds used warm data connections and ALPN
`tobaru-reverse/1`. Data channels are now demand-only, using `tobaru-reverse/2`.
Update hub and agent together; there is no legacy protocol fallback. Remove
`peers.NAME.idle_connections`, including explicit zero values, before upgrading.
The removed field is rejected rather than silently ignored. Without traffic only
the control connection remains; every fresh backend requires outbound TCP/mTLS setup.
Existing HTTP backend reuse is unchanged.

Valid local reloads close all tunnel connections, including active streams, even when
the edit is unrelated to tunnels. Invalid reloads retain the running configuration.
Transient network/control loss instead preserves already established independent data
connections. Reconnect does not resume broken TCP streams or replay requests.

Before downgrading to a binary without tunnel support, remove tunnel roles and
references. Restore direct locations or a sidecar's loopback forward when continued
access is required. There is no persistent tunnel state to migrate.

## TCP Target Routing

TCP target selection now checks complete routing conditions before ranking
eligible targets by source-IP prefix length, TLS/SNI/ALPN specificity, and
configuration order. Passthrough no longer has implicit priority over termination.
Broader SNI patterns remain eligible when a narrower pattern fails its IP or ALPN
conditions. Equal IP prefixes across TCP targets are accepted and use the same
ranking rules; duplicate entries within one target's allowlist remain invalid.

Raw forwarding targets without `server_tls` are now genuine catch-alls. They can
receive unmatched TLS and malformed, incomplete, or oversized ClientHellos,
with all buffered bytes replayed unchanged. Previously, the presence of any
TLS route for a source IP could prevent its raw catch-all from receiving TLS.
Plaintext HTTP targets are not opaque TLS fallbacks. Selected TLS routes still
fail closed on handshake, client authentication, and backend connection errors.

Review configurations that depended on the old routing or implicit rejections:

- A broad raw target grants fallback access even when a specific TLS target's
  IP or ALPN condition fails. Remove or narrow fallback routes when that traffic
  must be rejected. The same consideration applies to broader TLS SNI patterns.
- Deprecated `server_tls.optional: true` expands into TLS and non-TLS targets
  with the same action and allowlist. For `location`/`locations` forwarding, the
  generated non-TLS target is now a raw fallback too: unmatched or malformed TLS
  reaches the backend unchanged, even if that backend expects plaintext. To
  reject it, remove `optional: true` and avoid an equivalent raw fallback; use a
  separate listener if plaintext access is also required. Generated plaintext
  HTTP targets still reject TLS-looking traffic rather than treating it as HTTP.
- More-specific IP prefixes now take priority across raw and TLS routes, and
  across TLS targets. Configuration order breaks ties rather than determining
  every match.
- IPv4/IPv6 split TCP listeners can change even without TLS. For IPv4 clients,
  `all`, `::/0`, and other IPv6 prefixes covering `::ffff:0:0/96` now tie with
  `0.0.0.0/0`; configuration order decides. Previously, `0.0.0.0/0` always won
  among non-TLS targets regardless of order. Put the IPv4-only target first to
  preserve a family split. This also applies to raw/HTTP competition, where
  plaintext can move from raw forwarding to HTTP handling. UDP is unchanged.
- Configurations relying on passthrough always winning over termination should
  use distinct conditions or put the intended winner first when conditions tie.
- A per-host passthrough rule used only to reach an existing raw catch-all can
  be removed when the raw target's allowlist already admits that source.

No new configuration fields or dependency changes are required. See
[target precedence](/config/tcp/#target-evaluation-order) and
[raw catch-all behavior](/config/tcp/#raw-catch-all) for the complete contract.

## eMudhra CA compromise (CVE-2026-111943)

Rebuild or upgrade existing binaries to receive the updated certificate validation
and bundled trust roots. Source builds must use the checked-in `Cargo.lock`
(`cargo build --release --locked`).

The updated `rustls-webpki` rejects the eight compromised intermediate public keys,
including cross-signed chains. The updated `webpki-roots` removes `emSign ECC Root
CA - G3`, `emSign Root CA - C1`, and `emSign ECC Root CA - C3`. Root removal alone
does not protect against cross-signed compromised intermediates.

Affected backends need certificates with an unaffected CA chain. Do not disable
certificate verification to restore connectivity.

Existing authentication exceptions remain unchanged. `verify: false` (including
`client_tls: "no-verify"`) bypasses server Web PKI chain validation;
`server_fingerprints` still constrain that mode when configured. With verification
enabled, server pins do not override a chain failure. A matching
`client_fingerprints` pin accepts a client even if `client_ca_certs` validation
fails.

See the [incident report](https://emudhra.we-have-a-problem.com/).

## Upgrading from 0.7.1 and lower

### Breaking changes

The config format has changed slightly, due to switching to serde to simplify config deserialization.
YAML is now also supported.

There are two breaking changes:

- For server configuration, a `transport` field needs to be specified with either value of `tcp` or `udp`.

- Previously when setting up multiple servers. `servers` and `ipGroups` were two keys in a JSON object. They are now parsed as a single array.
  For this to work, IP group definitions have also changed from a key-value mapping of group name to IP ranges to an array format with `group` and `ip_masks` fields.

  Before:

  ```js
  {
    "servers": [<server config 1>, <server config 2>, ...],
    "ipGroups": {
      "groupName": ["1.2.3.4", "2.3.4.5"],
      "groupName2": ["3.4.5.6", "5.6.7.8"]
    }
  }
  ```

  After (JSON):

  ```js
  [
    <server config 1>,
    <server config 2>,
    {
      "group": "groupName",
      "ip_masks": ["1.2.3.4", "2.3.4.5"],
    },
    {
      "group": "groupName2",
      "ip_masks": ["3.4.5.6", "5.6.7.8"]
    }
  ]
  ```

  After (YAML):

  ```yaml
  - <server config 1>
  - <server config 2>
  - group: groupName
    ip_masks:
    - 1.2.3.4
    - 2.3.4.5
  - group: groupName2
    ip_masks:
    - 3.4.5.6
    - 5.6.7.8
  ```

### Deprecations

- Server configuration field `bindAddress` has been renamed to `address`.
- TCP target configuration field `address` (or `addresses`) has been renamed to `location` (or `locations`) due to the addition of UNIX domain socket support.
- Target object configuration field `serverTls` has been renamed to `server_tls` for consistency with other snake-cased fields.

## Deprecated Fields

These fields are accepted with a deprecation warning and will be removed in a future version.

| Deprecated | Replacement |
|------------|-------------|
| `serverTls` | `server_tls` |
| `bindAddress` | `address` |
| `addresses` (TCP targets and HTTP forward actions) | `locations` |
| `optional` (in server_tls) | `true` auto-migrates to TLS and non-TLS targets; raw forwarding also accepts unmatched/malformed TLS. See [migration notes](/operations/upgrading/#tcp-target-routing). |
