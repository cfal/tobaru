---
title: Configuration model
---

A configuration file contains a YAML array of entries. Each entry can be:

- **Server Config** -- defines a listener with one or more forwarding targets
- **IP Group** -- defines a reusable named set of IP ranges
- **Tunnel Server** -- accepts authenticated outbound agents on a dedicated TLS port
- **Tunnel Client** -- exports named local services without requiring a listener

See [reverse tunnels](/config/reverse-tunnels/) for tunnel roles and routing.

```yaml
# Server config (has 'address')
- address: "0.0.0.0:443"
  transport: tcp
  targets:
    - location: backend:443
      allowlist: 0.0.0.0/0

# IP group (has 'group')
- group: internal
  ip_masks:
    - 192.168.0.0/16
    - 10.0.0.0/8
```

Tobaru combines the configuration files you pass on the command line.
An empty YAML document or one that parses as `null` contributes no entries.
For example, you can keep an empty file for optional listeners alongside
your main configuration.

Ordinary **Server Config** entries require `address` and `target` or `targets`.
Omitting `transport` selects `tcp`. If present, it must be `tcp` or `udp`. Each
target requires an `allowlist`. A TCP target chooses either raw forwarding through
`location`/`locations`, or HTTP handling with a required `default_http_action`
and optional `http_paths`. Do not combine raw and HTTP actions in one target.

Explicit `protocol: raw` or `protocol: http` selects the protocol. Otherwise,
either `default_http_action` or `http_paths` selects HTTP. HTTP requires
`default_http_action`. Put backend locations inside a `forward` action.
A raw target cannot contain HTTP settings.

Unknown, misplaced and repeated keys fail validation. Use only one spelling
of each setting, including aliases such as `target` and `targets`. Header names
are case-insensitive. Expand YAML merge keys (`<<`) before loading the file.

Relative certificate, key, UNIX socket, and static directory paths resolve from
the process working directory, not from the configuration file's directory.
Use absolute paths in service deployments. Validate all input files together:

```sh
tobaru --dry-run ip-groups.yaml servers.yaml
```

Reference pages use schema sketches and partial YAML fragments to describe
fields. These are not complete runnable files; use the [tracked examples](/start/examples/)
for complete configurations. YAML wildcard values beginning with `*` must be quoted.

## Supported Formats

- **YAML**: `.yml` or `.yaml` extension (recommended)
- **JSON**: `.json` extension, with optional `//` single-line comments
