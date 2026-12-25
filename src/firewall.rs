//! iptables firewall rule management.

use log::{debug, error, warn};
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{ExitStatus, Output};

use ip_network_table_deps_treebitmap::address::Address;
use tokio::process::Command;

use crate::config::IpMask;

const IPTABLES_PATH: &str = "iptables";
const IP6TABLES_PATH: &str = "ip6tables";

pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

async fn run(program: &str, args: &[&str]) -> std::io::Result<String> {
    let output = execute(program, args).await?;
    log_stderr(&output.stderr, output.status.success());

    if !output.status.success() {
        return Err(command_error(program, output.status));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn execute(program: &str, args: &[&str]) -> std::io::Result<Output> {
    debug!("Running {} with arguments: {:?}", program, args);
    Command::new(program).args(args).output().await
}

fn log_stderr(stderr: &[u8], success: bool) {
    if stderr.is_empty() {
        return;
    }
    let message = String::from_utf8_lossy(stderr);
    if success {
        warn!("iptables messages: {message}");
    } else {
        error!("iptables error messages: {message}");
    }
}

fn command_error(program: &str, status: ExitStatus) -> std::io::Error {
    std::io::Error::other(format!("{program} exited with {status}"))
}

fn create_comment(socket_addr: &SocketAddr) -> String {
    format!("tobaru-rs@{}", socket_addr)
}

fn format_ipv6(addr: &Ipv6Addr) -> String {
    // ToString seems to print things in ipv4 format when possible.
    addr.segments()
        .iter()
        .map(|segment| format!("{:x}", segment))
        .collect::<Vec<_>>()
        .join(":")
}

fn ipv4_mask(IpMask(addr, masklen): &IpMask) -> Option<(Ipv4Addr, u32)> {
    let network = addr.mask(*masklen);
    if *masklen <= 96 {
        // A broad IPv6 prefix either contains the entire mapped IPv4 block or none of it.
        let mapped = Ipv4Addr::UNSPECIFIED.to_ipv6_mapped();
        (network == mapped.mask(*masklen)).then_some((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        network.to_ipv4_mapped().map(|addr| (addr, masklen - 96))
    }
}

pub async fn configure_iptables(
    protocol: Protocol,
    socket_addr: SocketAddr,
    ip_masks: &[IpMask],
) -> std::io::Result<()> {
    let comment = create_comment(&socket_addr);
    let port_str = socket_addr.port().to_string();

    let mut ipv6_masks = vec![];
    let mut ipv4_masks = vec![];
    for mask @ IpMask(addr, masklen) in ip_masks {
        ipv6_masks.push(format!("{}/{}", format_ipv6(addr), masklen));
        if let Some((addr_v4, prefix)) = ipv4_mask(mask) {
            ipv4_masks.push(format!("{}/{}", addr_v4, prefix));
        }
    }

    // we need to chunk to avoid ArgumentListTooLong errors.
    for chunk in ipv6_masks.chunks(50) {
        run(
            IP6TABLES_PATH,
            &[
                "--wait",
                "10",
                "-A",
                "INPUT",
                "--protocol",
                protocol.as_str(),
                "--dport",
                &port_str,
                "-s",
                &chunk.join(","),
                "-j",
                "ACCEPT",
                "-m",
                "comment",
                "--comment",
                &comment,
            ],
        )
        .await?;
    }

    for chunk in ipv4_masks.chunks(50) {
        run(
            IPTABLES_PATH,
            &[
                "--wait",
                "10",
                "-A",
                "INPUT",
                "--protocol",
                protocol.as_str(),
                "--dport",
                &port_str,
                "-s",
                &chunk.join(","),
                "-j",
                "ACCEPT",
                "-m",
                "comment",
                "--comment",
                &comment,
            ],
        )
        .await?;
    }

    for program in &[IPTABLES_PATH, IP6TABLES_PATH] {
        run(
            program,
            &[
                "--wait",
                "5",
                "-A",
                "INPUT",
                "--protocol",
                protocol.as_str(),
                "--dport",
                &port_str,
                "-j",
                "DROP",
                "-m",
                "comment",
                "--comment",
                &comment,
            ],
        )
        .await?;
    }
    Ok(())
}

pub async fn clear_matching_iptables(addresses: &HashSet<SocketAddr>) -> std::io::Result<()> {
    if addresses.is_empty() {
        return Ok(());
    }
    let comments = addresses.iter().map(create_comment).collect();
    clear_iptables(Some(&comments)).await
}

pub async fn clear_all_iptables() -> std::io::Result<()> {
    clear_iptables(None).await
}

async fn clear_iptables(comments: Option<&HashSet<String>>) -> std::io::Result<()> {
    for program in &[IPTABLES_PATH, IP6TABLES_PATH] {
        // Deletion takes the first identical rule, even across repeated starts.
        let (drops, others): (Vec<_>, Vec<_>) = list_rules(program)
            .await?
            .into_iter()
            .filter(|rule| matches_comment(rule, comments))
            .partition(|rule| rule.windows(2).any(|pair| pair == ["-j", "DROP"]));
        for rule in drops.into_iter().chain(others) {
            delete_rule(program, &rule).await?;
        }
    }
    Ok(())
}

async fn list_rules(program: &str) -> std::io::Result<Vec<Vec<String>>> {
    parse_rules(
        program,
        &run(program, &["--wait", "5", "-S", "INPUT"]).await?,
    )
}

async fn delete_rule(program: &str, rule: &[String]) -> std::io::Result<()> {
    let mut args = vec!["--wait", "5", "-D", "INPUT"];
    args.extend(rule.iter().map(String::as_str));
    let output = execute(program, &args).await?;
    if output.status.success() {
        log_stderr(&output.stderr, true);
        return Ok(());
    }

    let still_present = match list_rules(program).await {
        Ok(rules) => rules.iter().any(|candidate| candidate == rule),
        Err(error) => {
            log_stderr(&output.stderr, false);
            return Err(error);
        }
    };
    if !still_present {
        return Ok(());
    }

    log_stderr(&output.stderr, false);
    Err(command_error(program, output.status))
}

fn parse_rules(program: &str, output: &str) -> std::io::Result<Vec<Vec<String>>> {
    let mut rules = Vec::new();
    let mut args: Vec<String> = Vec::new();
    let mut chars = output.chars().peekable();
    while chars.peek().is_some() || !args.is_empty() {
        let ch = chars.next().unwrap_or('\n');
        if ch == '\n' {
            if args
                .get(..2)
                .is_some_and(|prefix| prefix == ["-A", "INPUT"])
            {
                rules.push(args.split_off(2));
            }
            args.clear();
        } else if ch == '"'
            && !matches!(
                args.last().map(String::as_str),
                Some("-j" | "-g" | "-i" | "-o")
            )
        {
            let start = chars.clone();
            let invalid = || {
                let preview: String = std::iter::once(ch).chain(start.clone()).take(40).collect();
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "{program}: invalid quoted iptables argument: {}",
                        preview.escape_debug()
                    ),
                )
            };
            let mut value = String::new();
            loop {
                match chars.next().ok_or_else(invalid)? {
                    '"' => break,
                    '\\' => value.push(chars.next().ok_or_else(invalid)?),
                    c => value.push(c),
                }
            }
            if chars.peek().is_some_and(|c| !c.is_whitespace()) {
                return Err(invalid());
            }
            args.push(value);
        } else if !ch.is_whitespace() {
            let mut value = String::from(ch);
            while let Some(c) = chars.next_if(|c| !c.is_whitespace()) {
                value.push(c);
            }
            args.push(value);
        }
    }
    Ok(rules)
}

fn matches_comment(rule: &[String], expected: Option<&HashSet<String>>) -> bool {
    rule.windows(4).any(|args| {
        if args[0] != "-m" || args[1] != "comment" || args[2] != "--comment" {
            return false;
        }
        let comment = &args[3];
        match expected {
            Some(comments) => comments.contains(comment),
            None => {
                comment == "tobaru-rs"
                    || comment
                        .strip_prefix("tobaru-rs@")
                        .is_some_and(|address| address.parse::<SocketAddr>().is_ok())
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_firewall_masks_follow_mapped_prefix_coverage() {
        for (input, expected) in [
            ("all", Some("0.0.0.0/0")),
            ("::ffff:192.0.2.123/80", Some("0.0.0.0/0")),
            ("::ffff:192.0.2.123/81", Some("0.0.0.0/0")),
            ("::ffff:192.0.2.123/95", Some("0.0.0.0/0")),
            ("::ffff:192.0.2.123/96", Some("0.0.0.0/0")),
            ("::ffff:192.0.2.123/97", Some("128.0.0.0/1")),
            ("::ffff:192.0.2.123/122", Some("192.0.2.64/26")),
            ("192.0.2.123/26", Some("192.0.2.64/26")),
            ("192.0.2.123", Some("192.0.2.123/32")),
            ("2001:db8::1234/64", None),
            ("0:0:0:0:0:ff:c000:27b/88", None),
            ("::192.0.2.123/122", None),
            ("::1/128", None),
        ] {
            let mask = input.parse::<IpMask>().unwrap();
            let actual = ipv4_mask(&mask).map(|(addr, prefix)| format!("{addr}/{prefix}"));
            assert_eq!(actual.as_deref(), expected, "{input}");
        }
    }

    #[test]
    fn ipv4_firewall_membership_matches_routing_at_every_prefix_length() {
        for address in [
            "::ffff:192.0.2.123",
            "::192.0.2.123",
            "::1",
            "2001:db8::1234",
            "0:0:0:0:0:ff:c000:27b",
        ] {
            for prefix in 0..=128 {
                let input = format!("{address}/{prefix}");
                let mask = input.parse::<IpMask>().unwrap();
                let ipv6_bits = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                for peer in [
                    0,
                    1,
                    0x7fff_ffff,
                    0x8000_0000,
                    0xc000_0240,
                    0xc000_027b,
                    u32::MAX,
                ] {
                    let mapped = Ipv4Addr::from(peer).to_ipv6_mapped();
                    let expected = u128::from(mapped) & ipv6_bits == u128::from(mask.0);
                    let actual = ipv4_mask(&mask).is_some_and(|(network, prefix)| {
                        let ipv4_bits = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                        peer & ipv4_bits == u32::from(network)
                    });
                    assert_eq!(actual, expected, "{input}, peer {mapped}");
                }
            }
        }
    }

    #[test]
    fn cleanup_parses_listing() {
        let parse_rule = |line: &str| parse_rules("iptables", line).unwrap().pop();
        let rule = parse_rule(
            r#"-A INPUT -m comment --comment "tobaru-rs@[::]:8080" -m string --string "a\"b\\c\'d e" -j DROP"#,
        )
        .unwrap();
        assert_eq!(
            rule,
            [
                "-m",
                "comment",
                "--comment",
                "tobaru-rs@[::]:8080",
                "-m",
                "string",
                "--string",
                "a\"b\\c'd e",
                "-j",
                "DROP",
            ]
        );
        assert_eq!(
            parse_rule("-A INPUT -m comment --comment tobaru-rs -j DROP").unwrap(),
            ["-m", "comment", "--comment", "tobaru-rs", "-j", "DROP"]
        );
        assert_eq!(
            parse_rule("-A INPUT -j foreign-chain\\").unwrap(),
            ["-j", "foreign-chain\\"]
        );
        assert_eq!(parse_rule("-P INPUT ACCEPT"), None);
        assert_eq!(parse_rule("comment\" -j ACCEPT"), None);
        assert_eq!(parse_rule("-A INPUT2 -j DROP"), None);
        assert!(
            parse_rules(
                "iptables",
                r#"-A INPUT -m comment --comment "eth0 -j ACCEPT"#
            )
            .is_err()
        );
        assert!(parse_rules("iptables", r#"-A INPUT -m comment --comment "eth0"x"#).is_err());
    }

    #[test]
    fn cleanup_limits_malformed_argument_preview() {
        let input = format!("-A INPUT --comment \"{}tail", "é".repeat(39));
        let error = parse_rules("ip6tables", &input).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                r#"ip6tables: invalid quoted iptables argument: \"{}"#,
                "é".repeat(39)
            )
        );
    }

    #[test]
    fn cleanup_matches_complete_rule_ownership() {
        let rule = |comment: &str| {
            vec![
                "-j".to_string(),
                "DROP".to_string(),
                "-m".to_string(),
                "comment".to_string(),
                "--comment".to_string(),
                comment.to_string(),
            ]
        };
        let configured = HashSet::from(["tobaru-rs@127.0.0.1:8080".to_owned()]);
        for invalid in [
            "--comment tobaru-rs",
            "-m string --comment tobaru-rs",
            "-m comment -x --comment tobaru-rs",
        ] {
            let args = invalid
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert!(!matches_comment(&args, None));
        }
        let ipv4 = rule("tobaru-rs@127.0.0.1:8080");
        assert!(matches_comment(&ipv4, Some(&configured)));
        assert!(matches_comment(&ipv4, None));
        assert!(!matches_comment(
            &rule("tobaru-rs@127.0.0.1:80"),
            Some(&configured)
        ));
        let with_earlier_string = ["-m", "string", "--string", "--comment"]
            .into_iter()
            .map(str::to_string)
            .chain(ipv4.clone())
            .collect::<Vec<_>>();
        assert!(matches_comment(&with_earlier_string, None));
        assert!(matches_comment(&rule("tobaru-rs@[::]:8080"), None));
        assert!(matches_comment(&rule("tobaru-rs"), None));
        assert!(!matches_comment(&rule("tobaru-rs"), Some(&configured)));
        for comment in [
            "unrelated-tobaru-rs",
            "tobaru-rsx@127.0.0.1:8080",
            "tobaru-rs@",
            "tobaru-rs@localhost:8080",
            "tobaru-rs@127.0.0.1:8080-extra",
        ] {
            assert!(!matches_comment(&rule(comment), None), "{comment}");
        }
        assert!(!matches_comment(
            &[
                "--string".to_string(),
                "tobaru-rs@127.0.0.1:8080".to_string()
            ],
            None
        ));
    }

    #[tokio::test]
    async fn command_failures_are_errors_not_panics() {
        assert!(run("/does/not/exist", &[]).await.is_err());
        assert!(run("/bin/sh", &["-c", "exit 1"]).await.is_err());
        assert_eq!(run("/bin/sh", &["-c", "printf ok"]).await.unwrap(), "ok");
        assert_eq!(
            run("/bin/sh", &["-c", "printf '\\377'"]).await.unwrap(),
            "\u{fffd}"
        );
    }
}
