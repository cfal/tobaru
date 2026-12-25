/// Validates and normalizes a hostname pattern string.
/// Strips a trailing dot (FQDN form) and rejects empty patterns,
/// control characters, and empty labels (consecutive dots).
pub fn normalize_hostname_pattern(pattern: &str) -> Result<String, String> {
    // Reject prefix-only patterns before trailing-dot strip masks the problem
    // (e.g. "*." -> "*").
    if pattern == "*." || pattern == "." {
        return Err("hostname pattern has empty domain suffix".into());
    }

    let pattern = pattern.strip_suffix('.').unwrap_or(pattern);

    if pattern.is_empty() {
        return Err("hostname pattern is empty".into());
    }
    if pattern == "*" {
        return Ok(pattern.to_string());
    }

    let suffix = pattern
        .strip_prefix("*.")
        .or_else(|| pattern.strip_prefix('.'))
        .unwrap_or(pattern);

    if suffix.is_empty() {
        return Err("hostname pattern has empty domain suffix".into());
    }
    if suffix.starts_with('.') || suffix.contains("..") {
        return Err("hostname pattern has empty labels (consecutive dots)".into());
    }
    if suffix.contains('*') {
        return Err("hostname pattern has wildcard in invalid position".into());
    }
    if suffix.bytes().any(|b| b.is_ascii_control()) {
        return Err("hostname pattern contains control characters".into());
    }

    Ok(pattern.to_string())
}

/// Validates a raw SNI hostname per RFC 6066 section 3.
/// Rejects trailing dots, control characters, non-ASCII bytes, empty labels,
/// and IP address literals.
pub fn validate_sni_hostname(hostname: &str) -> std::io::Result<()> {
    if hostname.is_empty() {
        return Err(std::io::Error::other("empty SNI hostname"));
    }
    if hostname.len() > 253 {
        return Err(std::io::Error::other("SNI hostname exceeds 253 bytes"));
    }
    if hostname.ends_with('.') {
        return Err(std::io::Error::other("SNI hostname has trailing dot"));
    }
    if hostname.starts_with('.') {
        return Err(std::io::Error::other("SNI hostname has leading dot"));
    }
    if hostname.contains("..") {
        return Err(std::io::Error::other("SNI hostname has empty label"));
    }
    if hostname.split('.').any(|label| label.len() > 63) {
        return Err(std::io::Error::other("SNI hostname label exceeds 63 bytes"));
    }
    // RFC 6066: SNI must be ASCII (IDN hostnames use punycode).
    if !hostname.is_ascii() {
        return Err(std::io::Error::other(
            "SNI hostname contains non-ASCII bytes",
        ));
    }
    if hostname.bytes().any(|b| b.is_ascii_control()) {
        return Err(std::io::Error::other(
            "SNI hostname contains control characters",
        ));
    }
    if hostname.parse::<std::net::IpAddr>().is_ok() {
        return Err(std::io::Error::other(
            "SNI hostname is an IP address literal",
        ));
    }
    if hostname.starts_with('[') {
        return Err(std::io::Error::other(
            "SNI hostname is a bracketed IP literal",
        ));
    }
    Ok(())
}

/// Strips the port suffix from a Host header value.
/// Handles bracketed IPv6 (e.g. "[::1]:8080" -> "[::1]").
pub fn strip_host_port(host: &str) -> std::io::Result<&str> {
    let (hostname, port) = if host.starts_with('[') {
        let end = host
            .find(']')
            .ok_or_else(|| std::io::Error::other("Unclosed IPv6 Host header"))?;
        host[1..end]
            .parse::<std::net::Ipv6Addr>()
            .map_err(std::io::Error::other)?;
        let suffix = &host[end + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            Some(
                suffix
                    .strip_prefix(':')
                    .ok_or_else(|| std::io::Error::other("Invalid IPv6 Host suffix"))?,
            )
        };
        (&host[..=end], port)
    } else {
        let (hostname, port) = host
            .split_once(':')
            .map_or((host, None), |(hostname, port)| (hostname, Some(port)));
        if hostname.contains(['[', ']']) {
            return Err(std::io::Error::other("Invalid Host header brackets"));
        }
        (hostname, port)
    };
    if let Some(port) = port {
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(std::io::Error::other("Invalid Host header port"));
        }
        if !port.is_empty() {
            port.parse::<u16>().map_err(std::io::Error::other)?;
        }
    }
    Ok(hostname)
}

/// Matches a hostname from an HTTP Host header against a domain pattern.
/// Comparison is ASCII case-insensitive per RFC 4343.
/// The caller must validate with `validate_host_header` before calling this.
///
/// Supported patterns:
///   `"example.com"`    -- exact match only
///   `"*.example.com"`  -- any subdomain, but not `example.com` itself
///   `".example.com"`   -- `example.com` and any subdomain
///   `"*"`              -- catch-all
pub fn matches_host_header(hostname: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        is_subdomain_of(hostname, suffix)
    } else if let Some(suffix) = pattern.strip_prefix('.') {
        hostname.eq_ignore_ascii_case(suffix) || is_subdomain_of(hostname, suffix)
    } else {
        hostname.eq_ignore_ascii_case(pattern)
    }
}

/// Validates an HTTP Host header hostname.
/// Rejects empty hostnames, hostnames exceeding DNS length limits (253 total,
/// 63 per label), trailing dots, leading dots, empty labels, non-ASCII bytes,
/// whitespace, or control characters.
pub fn validate_host_header(hostname: &str) -> std::io::Result<()> {
    if hostname.is_empty() {
        return Err(std::io::Error::other("empty Host header hostname"));
    }
    if hostname.len() > 253 {
        return Err(std::io::Error::other(
            "Host header hostname exceeds 253 bytes",
        ));
    }
    if hostname.ends_with('.') {
        return Err(std::io::Error::other(
            "Host header hostname has trailing dot",
        ));
    }
    if hostname.starts_with('.') {
        return Err(std::io::Error::other(
            "Host header hostname has leading dot",
        ));
    }
    if hostname.contains("..") {
        return Err(std::io::Error::other(
            "Host header hostname has empty label",
        ));
    }
    if hostname.split('.').any(|label| label.len() > 63) {
        return Err(std::io::Error::other(
            "Host header hostname label exceeds 63 bytes",
        ));
    }
    if !hostname.is_ascii() {
        return Err(std::io::Error::other(
            "Host header hostname contains non-ASCII bytes",
        ));
    }
    if hostname.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(std::io::Error::other(
            "Host header hostname contains control characters",
        ));
    }
    Ok(())
}

/// Returns true if `hostname` is a proper subdomain of `domain`
/// (i.e. has at least one additional label separated by a dot).
fn is_subdomain_of(hostname: &str, domain: &str) -> bool {
    hostname.len() > domain.len() + 1
        && hostname.as_bytes()[hostname.len() - domain.len() - 1] == b'.'
        && hostname[hostname.len() - domain.len()..].eq_ignore_ascii_case(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_no_failures(failures: &[String]) {
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }

    #[test]
    fn normalize_hostname_pattern_table() {
        #[rustfmt::skip]
        const CASES: &[(&str, Result<&str, &str>)] = &[
            ("example.com", Ok("example.com")),
            ("Example.COM", Ok("Example.COM")),
            ("*.example.com", Ok("*.example.com")),
            (".example.com", Ok(".example.com")),
            ("*", Ok("*")),
            ("localhost", Ok("localhost")),
            ("*.a", Ok("*.a")),
            (".a", Ok(".a")),
            // Callers handle IDN conversion, so non-ASCII labels are accepted.
            ("café.example.com", Ok("café.example.com")),
            ("a\u{85}.com", Ok("a\u{85}.com")),
            // Spaces are not treated as control characters here.
            ("example .com", Ok("example .com")),
            (" example.com", Ok(" example.com")),
            // Returns the pattern with one trailing dot removed.
            ("example.com.", Ok("example.com")),
            ("example.com..", Ok("example.com.")),
            ("*.example.com.", Ok("*.example.com")),
            (".example.com.", Ok(".example.com")),
            ("", Err("hostname pattern is empty")),
            // "." and "*." are rejected before trailing-dot stripping.
            (".", Err("hostname pattern has empty domain suffix")),
            ("*.", Err("hostname pattern has empty domain suffix")),
            // Stripping one trailing dot leaves a bare prefix or an empty domain.
            ("..", Err("hostname pattern has empty domain suffix")),
            ("*..", Err("hostname pattern has empty domain suffix")),
            ("example..com", Err("hostname pattern has empty labels (consecutive dots)")),
            ("*.example..com", Err("hostname pattern has empty labels (consecutive dots)")),
            (".example..com", Err("hostname pattern has empty labels (consecutive dots)")),
            ("*..example.com", Err("hostname pattern has empty labels (consecutive dots)")),
            ("..example.com", Err("hostname pattern has empty labels (consecutive dots)")),
            ("**", Err("hostname pattern has wildcard in invalid position")),
            ("**.example.com", Err("hostname pattern has wildcard in invalid position")),
            ("*.*", Err("hostname pattern has wildcard in invalid position")),
            ("*.*.example.com", Err("hostname pattern has wildcard in invalid position")),
            ("foo.*.com", Err("hostname pattern has wildcard in invalid position")),
            ("*.foo.*.com", Err("hostname pattern has wildcard in invalid position")),
            ("fo*o.example.com", Err("hostname pattern has wildcard in invalid position")),
            ("example\x00.com", Err("hostname pattern contains control characters")),
            ("example\x1f.com", Err("hostname pattern contains control characters")),
            ("example\x7f.com", Err("hostname pattern contains control characters")),
            ("example\t.com", Err("hostname pattern contains control characters")),
            ("example\r.com", Err("hostname pattern contains control characters")),
            ("example\n.com", Err("hostname pattern contains control characters")),
            // Empty-label checks precede wildcard checks, which precede control checks.
            ("*.a..*", Err("hostname pattern has empty labels (consecutive dots)")),
            ("a*\x00.com", Err("hostname pattern has wildcard in invalid position")),
        ];
        // Length is unrestricted here, so a 260-byte label is returned unchanged.
        let long = "a".repeat(260);
        let extra = [(long.as_str(), Ok(long.as_str()))];
        let mut failures = Vec::new();
        for (input, expected) in CASES.iter().copied().chain(extra) {
            let got = normalize_hostname_pattern(input);
            let expected = expected.map(str::to_owned).map_err(str::to_owned);
            if got != expected {
                failures.push(format!(
                    "normalize_hostname_pattern({input:?}): got {got:?}, expected {expected:?}"
                ));
            }
        }
        assert_no_failures(&failures);
    }

    // Rows hold (input, SNI error text, Host header error text); None means accepted.
    fn validation_cases() -> Vec<(String, Option<&'static str>, Option<&'static str>)> {
        #[rustfmt::skip]
        const CASES: &[(&str, Option<&str>, Option<&str>)] = &[
            // Valid DNS names of various shapes.
            ("example.com", None, None),
            ("sub.example.com", None, None),
            ("a.b.c.d.example.com", None, None),
            ("localhost", None, None),
            ("a", None, None),
            ("xn--n3h.example.com", None, None),
            ("EXAMPLE.COM", None, None),
            ("Example.Com", None, None),
            ("my-host.example.com", None, None),
            ("host123.example.com", None, None),
            ("123.example.com", None, None),
            ("1.2.3.4.example.com", None, None),
            ("example--host.com", None, None),
            ("a-b-c.example.com", None, None),
            ("_dmarc.example.com", None, None),
            // A colon passes both: strip_host_port runs before the Host check.
            ("example.com:443", None, None),

            // Host rejects space with its control-character message; SNI accepts space.
            (" example.com", None, Some("Host header hostname contains control characters")),
            ("example.com ", None, Some("Host header hostname contains control characters")),
            ("foo bar.com", None, Some("Host header hostname contains control characters")),

            // SNI rejects IP literals and any leading '[', which Host accepts.
            ("192.168.1.1", Some("SNI hostname is an IP address literal"), None),
            ("127.0.0.1", Some("SNI hostname is an IP address literal"), None),
            ("0.0.0.0", Some("SNI hostname is an IP address literal"), None),
            ("::1", Some("SNI hostname is an IP address literal"), None),
            ("[::1]", Some("SNI hostname is a bracketed IP literal"), None),
            ("[2001:db8::1]", Some("SNI hostname is a bracketed IP literal"), None),
            ("[", Some("SNI hostname is a bracketed IP literal"), None),
            ("[not-an-ip", Some("SNI hostname is a bracketed IP literal"), None),
            // Only a leading '[' is refused by SNI; '[' elsewhere is fine on both.
            ("a[b].com", None, None),

            // Single-rule failures shared by both validators.
            ("", Some("empty SNI hostname"), Some("empty Host header hostname")),
            ("example.com.", Some("SNI hostname has trailing dot"), Some("Host header hostname has trailing dot")),
            (".example.com", Some("SNI hostname has leading dot"), Some("Host header hostname has leading dot")),
            ("example..com", Some("SNI hostname has empty label"), Some("Host header hostname has empty label")),
            ("café.com", Some("SNI hostname contains non-ASCII bytes"), Some("Host header hostname contains non-ASCII bytes")),
            ("café.example.com", Some("SNI hostname contains non-ASCII bytes"), Some("Host header hostname contains non-ASCII bytes")),
            ("cafe\u{0301}.com", Some("SNI hostname contains non-ASCII bytes"), Some("Host header hostname contains non-ASCII bytes")),
            ("example\x00.com", Some("SNI hostname contains control characters"), Some("Host header hostname contains control characters")),
            ("example\x1f.com", Some("SNI hostname contains control characters"), Some("Host header hostname contains control characters")),
            ("example\x7f.com", Some("SNI hostname contains control characters"), Some("Host header hostname contains control characters")),
            ("example\t.com", Some("SNI hostname contains control characters"), Some("Host header hostname contains control characters")),
            ("example\n.com", Some("SNI hostname contains control characters"), Some("Host header hostname contains control characters")),
            ("example\r.com", Some("SNI hostname contains control characters"), Some("Host header hostname contains control characters")),
        ];

        let mut cases: Vec<(String, Option<&str>, Option<&str>)> = CASES
            .iter()
            .map(|&(input, sni, host)| (input.to_string(), sni, host))
            .collect();

        let l62 = "a".repeat(62);
        let l63 = "a".repeat(63);
        let l64 = "a".repeat(64);
        #[rustfmt::skip]
        cases.extend([
            // Accepts 253 total bytes and refuses 254 with every label at most 63 bytes.
            (format!("{l62}.{l62}.{l62}.{l62}.a"), None, None),
            (format!("{l62}.{l62}.{l62}.{l62}.ab"), Some("SNI hostname exceeds 253 bytes"), Some("Host header hostname exceeds 253 bytes")),
            // Total length counts bytes, not chars: four 62-byte labels plus ".é" are 254 bytes (253 chars).
            (format!("{l62}.{l62}.{l62}.{l62}.é"), Some("SNI hostname exceeds 253 bytes"), Some("Host header hostname exceeds 253 bytes")),
            // Accepts a 63-byte label and refuses a 64-byte one, in any label position.
            (format!("{l63}.example.com"), None, None),
            (format!("{l64}.example.com"), Some("SNI hostname label exceeds 63 bytes"), Some("Host header hostname label exceeds 63 bytes")),
            (format!("example.{l64}"), Some("SNI hostname label exceeds 63 bytes"), Some("Host header hostname label exceeds 63 bytes")),
            // Has four 63-byte labels plus ".a" (257 bytes total), so only total length fails.
            (format!("{l63}.{l63}.{l63}.{l63}.a"), Some("SNI hostname exceeds 253 bytes"), Some("Host header hostname exceeds 253 bytes")),
            // Adjacent check pairs where both rules fail: the earlier check's message wins.
            // Total-length precedes trailing-dot: 254 bytes with a trailing dot.
            (format!("{l62}.{l62}.{l62}.{l62}.a."), Some("SNI hostname exceeds 253 bytes"), Some("Host header hostname exceeds 253 bytes")),
            // Trailing-dot precedes leading-dot: "." fails both.
            (".".to_string(), Some("SNI hostname has trailing dot"), Some("Host header hostname has trailing dot")),
            // Leading-dot precedes empty-label: "..example.com" fails both.
            ("..example.com".to_string(), Some("SNI hostname has leading dot"), Some("Host header hostname has leading dot")),
            // Empty-label precedes label-length, whether the 64-byte label follows or precedes "..".
            (format!("example..{l64}"), Some("SNI hostname has empty label"), Some("Host header hostname has empty label")),
            (format!("{l64}..test"), Some("SNI hostname has empty label"), Some("Host header hostname has empty label")),
            // Label-length precedes non-ASCII: 32 two-byte characters form a 64-byte label.
            (format!("{}.com", "é".repeat(32)), Some("SNI hostname label exceeds 63 bytes"), Some("Host header hostname label exceeds 63 bytes")),
            // Non-ASCII precedes control characters regardless of where NUL sits.
            ("\u{00e9}\x00.com".to_string(), Some("SNI hostname contains non-ASCII bytes"), Some("Host header hostname contains non-ASCII bytes")),
            ("a\0é.com".to_string(), Some("SNI hostname contains non-ASCII bytes"), Some("Host header hostname contains non-ASCII bytes")),
            // Other adjacent pairs cannot both fail and are omitted: empty/over-length, SNI
            // control/IP and SNI IP/'[' (IpAddr parsing rejects control bytes and '[').

            // Side-specific checks run after shared ones: '[' on SNI, space on Host.
            ("[\0.com".to_string(), Some("SNI hostname contains control characters"), Some("Host header hostname contains control characters")),
            ("é .com".to_string(), Some("SNI hostname contains non-ASCII bytes"), Some("Host header hostname contains non-ASCII bytes")),
        ]);
        cases
    }

    #[test]
    fn validate_sni_hostname_table() {
        let mut failures = Vec::new();
        for (input, sni, _) in validation_cases() {
            let got = validate_sni_hostname(&input).err().map(|e| e.to_string());
            if got.as_deref() != sni {
                failures.push(format!(
                    "validate_sni_hostname({input:?}): got {got:?}, expected {sni:?}"
                ));
            }
        }
        assert_no_failures(&failures);
    }

    #[test]
    fn validate_host_header_table() {
        let mut failures = Vec::new();
        for (input, _, host) in validation_cases() {
            let got = validate_host_header(&input).err().map(|e| e.to_string());
            if got.as_deref() != host {
                failures.push(format!(
                    "validate_host_header({input:?}): got {got:?}, expected {host:?}"
                ));
            }
        }
        assert_no_failures(&failures);
    }

    #[test]
    fn strip_host_port_table() {
        #[rustfmt::skip]
        const CASES: &[(&str, Result<&str, &str>)] = &[
            ("example.com", Ok("example.com")),
            ("example.com:8080", Ok("example.com")),
            ("example.com:443", Ok("example.com")),
            ("example.com.:8080", Ok("example.com.")),
            ("192.168.1.1", Ok("192.168.1.1")),
            ("192.168.1.1:80", Ok("192.168.1.1")),
            ("[::1]", Ok("[::1]")),
            ("[::1]:8080", Ok("[::1]")),
            ("[2001:db8::1]:443", Ok("[2001:db8::1]")),
            // No hostname or no port is still accepted by port stripping alone.
            ("", Ok("")),
            (":8080", Ok("")),
            ("example.com:", Ok("example.com")),
            ("[::1]:", Ok("[::1]")),
            ("example.com:abc", Err("Invalid Host header port")),
            ("example.com: 80", Err("Invalid Host header port")),
            // The digit check rejects "+80", which u16 parsing alone would accept.
            ("example.com:+80", Err("Invalid Host header port")),
            // Without a leading '[', splitting at the first ':' leaves "]" or ":" in the port.
            ("::1", Err("Invalid Host header port")),
            ("::1]", Err("Invalid Host header port")),
            // A bracket before the first ':' fails the bracket check before any port check.
            ("foo]bar:80", Err("Invalid Host header brackets")),
            ("foo[bar:bad", Err("Invalid Host header brackets")),
            ("[::1]:bad", Err("Invalid Host header port")),
            ("[::1", Err("Unclosed IPv6 Host header")),
            // Port bounds are 0..=65535; u16 parse failures use std's text verbatim.
            ("host:0", Ok("host")),
            ("host:65535", Ok("host")),
            ("host:65536", Err("number too large to fit in target type")),
            // Bracketed content is parsed before suffix and port checks, using std's text.
            ("[bad]:443", Err("invalid IPv6 address syntax")),
            ("[bad]:bad", Err("invalid IPv6 address syntax")),
            ("[bad]extra", Err("invalid IPv6 address syntax")),
            ("[::1]extra:443", Err("Invalid IPv6 Host suffix")),
        ];
        let mut failures = Vec::new();
        for &(input, expected) in CASES {
            let got = strip_host_port(input)
                .map(str::to_owned)
                .map_err(|e| e.to_string());
            let expected = expected.map(str::to_owned).map_err(str::to_owned);
            if got != expected {
                failures.push(format!(
                    "strip_host_port({input:?}): got {got:?}, expected {expected:?}"
                ));
            }
        }
        assert_no_failures(&failures);
    }

    #[test]
    fn matches_host_header_table() {
        #[rustfmt::skip]
        const CASES: &[(&str, &str, bool)] = &[
            ("example.com", "example.com", true),
            ("other.com", "example.com", false),
            // Exact match requires the whole string, not a subdomain or a bare suffix.
            ("foo.example.com", "example.com", false),
            ("evilexample.com", "example.com", false),
            ("example.com.evil.com", "example.com", false),
            ("foo.example.com", "*.example.com", true),
            ("foo.example.com", "*.EXAMPLE.COM", true),
            ("a.b.c.example.com", "*.example.com", true),
            ("example.com", "*.example.com", false),
            // A leading dot in the name does not make it a proper subdomain.
            (".example.com", "*.example.com", false),
            ("fooexample.com", "*.example.com", false),
            ("other.net", "*.example.com", false),
            ("foo.example.net", "*.example.com", false),
            ("evilexample.com", "*.example.com", false),
            ("example.com", ".example.com", true),
            ("example.com", ".EXAMPLE.COM", true),
            ("foo.example.com", ".example.com", true),
            ("a.b.c.example.com", ".example.com", true),
            ("fooexample.com", ".example.com", false),
            ("evilexample.com", ".example.com", false),
            ("foo.example.net", ".example.com", false),
            ("anything.example.com", "*", true),
            ("localhost", "*", true),
            ("EXAMPLE.COM", "example.com", true),
            ("Example.Com", "example.com", true),
            ("example.com", "EXAMPLE.COM", true),
            ("FOO.EXAMPLE.COM", "*.example.com", true),
            ("Foo.Example.Com", "*.example.com", true),
            ("EXAMPLE.COM", ".example.com", true),
            ("FOO.EXAMPLE.COM", ".example.com", true),
            ("xn--e1afmapc.xn--p1ai", "xn--e1afmapc.xn--p1ai", true),
            // Neither "." nor "*." matches the bare name "example.com".
            ("example.com", ".", false),
            ("example.com", "*.", false),
            ("a.b.c", "*.b.c", true),
            ("x.y", "x.y", true),
            ("192.168.1.1", "192.168.1.1", true),
            ("192.168.1.1", "*.168.1.1", true),
            ("192.168.1.1", "*", true),
        ];
        let mut failures = Vec::new();
        for &(hostname, pattern, expected) in CASES {
            let got = matches_host_header(hostname, pattern);
            if got != expected {
                failures.push(format!(
                    "matches_host_header({hostname:?}, {pattern:?}): got {got}, expected {expected}"
                ));
            }
        }
        assert_no_failures(&failures);
    }
}
