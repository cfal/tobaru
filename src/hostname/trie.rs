//! Domain name lookup trie.

use std::collections::HashMap;

struct DomainTrieNode<V> {
    children: HashMap<String, DomainTrieNode<V>>,
    wildcard_value: Option<V>,
    exact_value: Option<V>,
}

/// Derives Default manually to avoid requiring V: Default, since all fields
/// default to empty/None regardless of V.
impl<V> Default for DomainTrieNode<V> {
    fn default() -> Self {
        Self {
            children: HashMap::new(),
            wildcard_value: None,
            exact_value: None,
        }
    }
}

/// Label-level trie for matching hostnames against domain patterns.
pub struct DomainTrie<V> {
    root: DomainTrieNode<V>,
}

impl<V> Default for DomainTrie<V> {
    fn default() -> Self {
        Self {
            root: DomainTrieNode::default(),
        }
    }
}

impl<V> DomainTrie<V> {
    /// Returns a mutable reference to the value for a pattern, inserting
    /// `V::default()` if absent. Supports exact patterns, `*.` wildcards and
    /// `*`, but not `.`-shorthand patterns.
    pub fn entry_or_default(&mut self, pattern: &str) -> &mut V
    where
        V: Default,
    {
        if let Some(suffix) = pattern.strip_prefix("*.") {
            let node = self.walk_to_node(suffix);
            node.wildcard_value.get_or_insert_with(V::default)
        } else if pattern == "*" {
            self.root.wildcard_value.get_or_insert_with(V::default)
        } else if pattern.starts_with('.') {
            panic!("entry_or_default does not support dot-shorthand patterns");
        } else {
            let node = self.walk_to_node(pattern);
            node.exact_value.get_or_insert_with(V::default)
        }
    }

    /// Walks (or creates) trie nodes for the given hostname, splitting by label
    /// in reverse order (TLD first), and returns the final node.
    /// Labels are ASCII-lowercased so that lookup is case-insensitive.
    /// Strips a trailing dot (FQDN form) before splitting.
    fn walk_to_node(&mut self, hostname: &str) -> &mut DomainTrieNode<V> {
        let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
        let mut current = &mut self.root;
        for label in hostname.split('.').rev() {
            current = current
                .children
                .entry(label.to_ascii_lowercase())
                .or_default();
        }
        current
    }

    /// Visits all matching patterns from least to most specific. The rank is the
    /// number of matched labels: zero for `*`, suffix depth for a wildcard, and
    /// hostname depth for an exact match. Broader matches remain available when
    /// a caller rejects a more specific pattern's additional routing conditions.
    pub fn for_each_match<'a>(&'a self, hostname: &str, mut visit: impl FnMut(usize, &'a V)) {
        let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
        if hostname.is_empty() {
            return;
        }

        let lowered = hostname.to_ascii_lowercase();
        let label_count = lowered.split('.').count();
        let mut current = &self.root;
        if let Some(value) = &self.root.wildcard_value {
            visit(0, value);
        }

        for (i, label) in lowered.split('.').rev().enumerate() {
            let is_last = i == label_count - 1;
            match current.children.get(label) {
                Some(child) => {
                    current = child;
                    // Only record wildcards when more labels remain, since a wildcard
                    // on this node means "match any subdomain below here."
                    if !is_last {
                        if let Some(ref wv) = current.wildcard_value {
                            visit(i + 1, wv);
                        }
                    }
                }
                None => return,
            }
        }

        if let Some(value) = &current.exact_value {
            visit(label_count, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Table<'a> = &'a [(&'a [&'a str], &'a [(&'a str, &'a [(usize, usize)])])];

    fn check_tables(tables: Table<'_>) {
        for &(patterns, cases) in tables {
            let mut trie = DomainTrie::<Vec<usize>>::default();
            for (index, pattern) in patterns.iter().enumerate() {
                trie.entry_or_default(pattern).push(index);
            }
            for &(hostname, expected) in cases {
                let mut matches = Vec::new();
                trie.for_each_match(hostname, |rank, values| {
                    assert!(!values.is_empty(), "{patterns:?} {hostname}");
                    for &index in values {
                        matches.push((rank, index));
                    }
                });
                assert_eq!(matches, expected, "{patterns:?} {hostname}");
            }
        }
    }

    #[test]
    fn matches_patterns_in_specificity_order() {
        check_tables(&[
            (&[], &[("", &[]), (".", &[])]),
            (
                &["*"],
                &[
                    (".", &[]),
                    ("anything.com.", &[(0, 0)]),
                    ("anything.example.com", &[(0, 0)]),
                    ("localhost", &[(0, 0)]),
                ],
            ),
            (&["*.com"], &[("com", &[]), ("example.com", &[(1, 0)])]),
            (
                &["*.example.com"],
                &[
                    ("FOO.EXAMPLE.COM", &[(2, 0)]),
                    ("FOO.EXAMPLE.COM.", &[(2, 0)]),
                    ("Foo.Example.Com", &[(2, 0)]),
                    ("a.b.c.example.com", &[(2, 0)]),
                    ("bar.example.com", &[(2, 0)]),
                    ("example.com", &[]),
                    ("foo.example.com", &[(2, 0)]),
                    ("foo.example.com.", &[(2, 0)]),
                    ("foo.exampleX.com", &[]),
                    ("www.example.com", &[(2, 0)]),
                    ("x.y.z.example.com", &[(2, 0)]),
                ],
            ),
            (
                &["api.example.com"],
                &[("api.example.com", &[(3, 0)]), ("v1.api.example.com", &[])],
            ),
            (
                &["example.com"],
                &[
                    ("EXAMPLE.COM", &[(2, 0)]),
                    ("Example.Com", &[(2, 0)]),
                    ("example.com", &[(2, 0)]),
                    ("example.com.", &[(2, 0)]),
                    ("other.com", &[]),
                    ("sub.example.com", &[]),
                ],
            ),
            (
                &["localhost"],
                &[
                    ("LOCALHOST.", &[(1, 0)]),
                    ("localhost", &[(1, 0)]),
                    ("other", &[]),
                ],
            ),
            (
                &["*", "special.com"],
                &[("other.com", &[(0, 0)]), ("special.com", &[(0, 0), (2, 1)])],
            ),
            (
                &["*.example.com", "*.api.example.com"],
                &[
                    ("foo.example.com", &[(2, 0)]),
                    ("v1.api.example.com", &[(2, 0), (3, 1)]),
                ],
            ),
            (
                &["*.example.com", "api.example.com"],
                &[
                    ("api.example.com", &[(2, 0), (3, 1)]),
                    ("other.example.com", &[(2, 0)]),
                    ("v1.api.example.com", &[(2, 0)]),
                ],
            ),
            (
                &["example.com", "*.example.com"],
                &[("example.com", &[(2, 0)]), ("foo.example.com", &[(2, 1)])],
            ),
            (
                &["*.com", "*.example.com", "*.api.example.com"],
                &[
                    ("api.example.com", &[(1, 0), (2, 1)]),
                    ("foo.example.com", &[(1, 0), (2, 1)]),
                    ("random.com", &[(1, 0)]),
                    ("v1.api.example.com", &[(1, 0), (2, 1), (3, 2)]),
                ],
            ),
            (
                &[
                    "*.example.com",
                    "*.api.example.com",
                    "special.api.example.com",
                ],
                &[
                    ("foo.example.com", &[(2, 0)]),
                    ("other.api.example.com", &[(2, 0), (3, 1)]),
                    ("special.api.example.com", &[(2, 0), (3, 1), (4, 2)]),
                ],
            ),
            (
                &["a.example.com", "b.example.com", "other.net"],
                &[
                    ("a.example.com", &[(3, 0)]),
                    ("b.example.com", &[(3, 1)]),
                    ("other.net", &[(2, 2)]),
                ],
            ),
            (
                &[
                    "*",
                    "*.example.com",
                    "*.api.example.com",
                    "v1.api.example.com",
                    "api.example.com",
                ],
                &[
                    ("", &[]),
                    (".", &[]),
                    ("V1.API.EXAMPLE.COM.", &[(0, 0), (2, 1), (3, 2), (4, 3)]),
                    ("api.example.com", &[(0, 0), (2, 1), (3, 4)]),
                    ("example.com", &[(0, 0)]),
                    ("foo.exampleX.com", &[(0, 0)]),
                    ("v2.api.example.com", &[(0, 0), (2, 1), (3, 2)]),
                ],
            ),
        ]);
    }

    #[test]
    fn shares_and_normalizes_pattern_slots() {
        check_tables(&[
            (
                &["*.example.com."],
                &[
                    ("foo.example.com", &[(2, 0)]),
                    ("foo.example.com.", &[(2, 0)]),
                ],
            ),
            (
                &["example.com."],
                &[("example.com", &[(2, 0)]), ("example.com.", &[(2, 0)])],
            ),
            (&["*", "*"], &[("anything.com", &[(0, 0), (0, 1)])]),
            (
                &["*.Example.Com.", "*.example.com"],
                &[
                    ("BAR.EXAMPLE.COM.", &[(2, 0), (2, 1)]),
                    ("example.com", &[]),
                    ("foo.example.com", &[(2, 0), (2, 1)]),
                ],
            ),
            (
                &["*.example.com", "*.example.com"],
                &[("example.com", &[]), ("foo.example.com", &[(2, 0), (2, 1)])],
            ),
            (
                &["Example.Com", "example.com"],
                &[("EXAMPLE.COM", &[(2, 0), (2, 1)])],
            ),
            (
                &["example.com", "example.com"],
                &[("example.com", &[(2, 0), (2, 1)])],
            ),
            (
                &["example.com", "example.com."],
                &[("example.com", &[(2, 0), (2, 1)])],
            ),
        ]);
    }

    #[test]
    #[should_panic(expected = "entry_or_default does not support dot-shorthand")]
    fn entry_or_default_dot_shorthand_panics() {
        let mut trie = DomainTrie::<i32>::default();
        trie.entry_or_default(".example.com");
    }
}
