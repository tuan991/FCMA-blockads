use std::collections::HashSet;
use std::fs;
use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BlocklistError {
    #[error("failed to read blocklist file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Decision returned by [`Blocklist::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchResult {
    /// Allowed explicitly by an allowlist exception rule.
    AllowedByRule(String),
    /// Blocked because the domain or one of its parent domains is in the blocklist.
    Blocked(String),
    /// Not matched by any rule; should be forwarded to upstream DNS.
    Pass,
}

/// In-memory domain blocklist & allowlist with subdomain suffix matching.
#[derive(Debug, Default, Clone)]
pub struct Blocklist {
    blocked: HashSet<String>,
    allowed: HashSet<String>,
}

impl Blocklist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse rules from text content.
    ///
    /// Supported line formats:
    /// - Comments starting with `#`, `!`, or `//`
    /// - Plain domain: `ads.example.com`
    /// - Hosts format: `0.0.0.0 ads.example.com` or `127.0.0.1 ads.example.com`
    /// - Adblock DNS rule: `||ads.example.com^` (with optional `$...` modifiers)
    /// - Allowlist rule: `@@||safe.example.com^`
    pub fn parse_str(&mut self, content: &str) {
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with('!')
                || line.starts_with("//")
            {
                continue;
            }

            // Strip inline comments
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }

            // Allowlist Adblock rule: @@||example.com^
            if let Some(rest) = line.strip_prefix("@@") {
                if let Some(domain) = parse_adblock_or_plain(rest) {
                    self.allowed.insert(domain);
                }
                continue;
            }

            // Adblock block rule: ||example.com^
            if line.starts_with("||") {
                if let Some(domain) = parse_adblock_or_plain(line) {
                    self.blocked.insert(domain);
                }
                continue;
            }

            // Hosts file rule: 0.0.0.0 domain1 domain2
            let mut parts = line.split_whitespace();
            if let Some(first) = parts.next() {
                if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
                    for host in parts {
                        if let Some(domain) = normalize_domain(host) {
                            if !is_localhost_name(&domain) {
                                self.blocked.insert(domain);
                            }
                        }
                    }
                    continue;
                }

                // Plain domain on a single-token line
                if parts.next().is_none() {
                    if let Some(domain) = normalize_domain(first) {
                        if !is_localhost_name(&domain) {
                            self.blocked.insert(domain);
                        }
                    }
                }
            }
        }
    }

    /// Load and merge rules from a file on disk.
    pub fn load_file<P: AsRef<Path>>(&mut self, path: P) -> Result<(), BlocklistError> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).map_err(|source| BlocklistError::Io {
            path: path_ref.display().to_string(),
            source,
        })?;
        self.parse_str(&content);
        Ok(())
    }

    /// Number of unique blocked domains.
    pub fn blocked_count(&self) -> usize {
        self.blocked.len()
    }

    /// Number of unique allowlisted domains.
    pub fn allowed_count(&self) -> usize {
        self.allowed.len()
    }

    /// Check whether `domain` is allowed, blocked, or passed through.
    ///
    /// Allowlist rules take precedence over blocklist rules, walking from the
    /// exact domain up through parent labels.
    pub fn check(&self, domain: &str) -> MatchResult {
        let Some(norm) = normalize_domain(domain) else {
            return MatchResult::Pass;
        };

        // Check allowlist first across exact domain and all parent suffixes.
        for candidate in domain_suffixes(&norm) {
            if self.allowed.contains(candidate) {
                return MatchResult::AllowedByRule(candidate.to_string());
            }
        }

        // Check blocklist across exact domain and all parent suffixes.
        for candidate in domain_suffixes(&norm) {
            if self.blocked.contains(candidate) {
                return MatchResult::Blocked(candidate.to_string());
            }
        }

        MatchResult::Pass
    }
}

fn parse_adblock_or_plain(rule: &str) -> Option<String> {
    let trimmed = rule.trim().trim_start_matches("||");
    // Stop before Adblock separators (`^`, `$`, `/`)
    let host_part = trimmed.split(['^', '$', '/']).next().unwrap_or("").trim();
    // Skip wildcard rules we don't support with exact suffix matching
    if host_part.contains('*') {
        return None;
    }
    normalize_domain(host_part)
}

/// Normalize a domain name to lowercase without trailing dot, validating DNS label rules.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.len() > 253 {
        return None;
    }
    // Must contain at least one valid label and only DNS hostname characters.
    let mut has_label = false;
    for label in cleaned.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        has_label = true;
    }
    if has_label {
        Some(cleaned)
    } else {
        None
    }
}

fn is_localhost_name(domain: &str) -> bool {
    matches!(
        domain,
        "localhost" | "localhost.localdomain" | "local" | "broadcasthost" | "ip6-localhost"
    )
}

/// Yield `a.b.c`, `b.c`, `c` for `"a.b.c"`.
fn domain_suffixes(domain: &str) -> impl Iterator<Item = &str> {
    let mut current: Option<&str> = Some(domain);
    std::iter::from_fn(move || {
        let result = current?;
        current = result.find('.').map(|idx| &result[idx + 1..]);
        Some(result)
    })
}
