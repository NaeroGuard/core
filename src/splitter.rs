//! Rule splitting: separates raw AdGuard/uBlock-style filter rules into
//! a DNS bucket (pure domain blockers) and a browser bucket (cosmetic and
//! path/parameter-based network rules for Safari content blockers).

/// A normalized DNS-level rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRule {
    /// Normalized lowercase domain (at least two labels, no trailing dot).
    pub domain: String,
    /// `true` for exception rules (`@@||domain^`).
    pub exception: bool,
}

/// Result of splitting raw filter list text.
#[derive(Debug, Default, Clone)]
pub struct SplitResult {
    /// Pure domain rules, normalized.
    pub dns: Vec<DnsRule>,
    /// Cosmetic and path/parameter-based network rules (kept raw).
    pub browser: Vec<String>,
    /// Rules that could not be classified or are malformed.
    pub skipped: usize,
}

/// Split one chunk of filter-list text (may contain many lines) into `out`.
pub fn split_text(text: &str, out: &mut SplitResult) {
    for line in text.lines() {
        split_line(line, out);
    }
}

/// Split a single rule line into `out`.
pub fn split_line(line: &str, out: &mut SplitResult) {
    let rule = line.trim();
    if rule.is_empty() || rule.starts_with('!') {
        return;
    }
    // Adblock Plus style list header: [Adblock Plus 2.0]
    if rule.starts_with('[') && rule.ends_with(']') {
        return;
    }
    // Hosts-file format: "0.0.0.0 ads.example.com" (optionally more domains).
    if try_hosts(rule, out) {
        return;
    }

    let (rest, exception) = match rule.strip_prefix("@@") {
        Some(r) => (r, true),
        None => (rule, false),
    };

    // Cosmetic rules always belong to the browser bucket.
    if split_cosmetic(rest).is_some() {
        out.browser.push(rule.to_string());
        return;
    }
    // Stray '#' lines that are not cosmetic rules are junk.
    if rest.starts_with('#') {
        out.skipped += 1;
        return;
    }

    match dns_domain_of(rest) {
        DnsClass::Valid(domain) => {
            out.dns.push(DnsRule { domain, exception });
            return;
        }
        DnsClass::Invalid => {
            out.skipped += 1;
            return;
        }
        DnsClass::NotDns => {}
    }

    if looks_like_domain(rest) {
        // Bare hostname (no separators) — a DNS block rule.
        match normalize_domain(rest) {
            Some(domain) => out.dns.push(DnsRule { domain, exception }),
            None => out.skipped += 1,
        }
        return;
    }

    // Path/parameter-based network rule, unsupported syntax, …
    if is_network_pattern(rest) {
        out.browser.push(rule.to_string());
    } else {
        out.skipped += 1;
    }
}

/// Handle a hosts-file line. Returns `true` if the line was consumed.
fn try_hosts(line: &str, out: &mut SplitResult) -> bool {
    let mut tokens = line.split_whitespace();
    let first = match tokens.next() {
        Some(t) => t,
        None => return false,
    };
    if !looks_like_ip(first) || is_network_pattern(first) {
        return false;
    }
    let mut domains = Vec::new();
    let mut skipped = 0usize;
    for token in tokens {
        if token.starts_with('#') {
            break;
        }
        match normalize_domain(token) {
            Some(domain) => domains.push(domain),
            None => skipped += 1,
        }
    }
    if domains.is_empty() {
        return false;
    }
    for domain in domains {
        out.dns.push(DnsRule { domain, exception: false });
    }
    out.skipped += skipped;
    true
}

fn looks_like_ip(s: &str) -> bool {
    if s.contains('/') || s.contains('%') {
        return false;
    }
    if !s.contains('.') && !s.contains(':') {
        return false;
    }
    s.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')
}

/// Classification of a rule body (after stripping `@@`) for the DNS bucket.
enum DnsClass {
    /// Not a `||domain…` rule at all (path, options, bare host, …).
    NotDns,
    /// Looks like `||domain` but the domain itself is malformed.
    Invalid,
    /// A pure domain rule; carries the normalized domain.
    Valid(String),
}

/// If `rule` (without `@@`) is a pure `||domain^`-style DNS rule, classify it.
/// Path, wildcard and `$option` suffixes disqualify it (`NotDns`).
fn dns_domain_of(rule: &str) -> DnsClass {
    let Some(body) = rule.strip_prefix("||") else {
        return DnsClass::NotDns;
    };
    let end = body
        .find(['^', '/', '?', '*', '|', '$'])
        .unwrap_or(body.len());
    let (domain_part, suffix) = body.split_at(end);
    match suffix.chars().next() {
        None => {}
        Some('^') if suffix.len() == 1 => {}
        _ => return DnsClass::NotDns, // path, options, wildcards → browser bucket
    }
    match normalize_domain(domain_part) {
        Some(domain) => DnsClass::Valid(domain),
        None => DnsClass::Invalid,
    }
}

/// `true` if the bare rule looks like a hostname (at least two labels,
/// final label contains a letter — excludes IPv4-like strings).
fn looks_like_domain(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() || s.len() > 253 || !s.is_ascii() {
        return false;
    }
    let mut labels = 0usize;
    let mut last = "";
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last = label;
        labels += 1;
    }
    labels >= 2 && last.bytes().any(|b| b.is_ascii_alphabetic())
}

fn is_network_pattern(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '/' | '?' | '*' | '|' | '^' | '&' | '=' | '%'))
        || s.contains('$')
}

/// Lowercase, strip trailing dot, validate. Returns `None` for invalid domains.
fn normalize_domain(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() || !s.is_ascii() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let candidate = lower.strip_suffix('.').unwrap_or(&lower);
    if !looks_like_domain(candidate) {
        return None;
    }
    Some(candidate.to_string())
}

/// Find a cosmetic separator (`##`, `#@#`, `#?#`, …) in a rule.
/// Returns `(domain_part, separator, selector)`.
pub(crate) fn split_cosmetic(rule: &str) -> Option<(&str, &str, &str)> {
    let idx = rule.find('#')?;
    let after = &rule[idx..];
    // Longest separators first.
    const SEPS: [&str; 7] = ["#@$#", "#@?#", "#@#", "#%#", "#$#", "#?#", "##"];
    for sep in SEPS {
        if let Some(selector) = after.strip_prefix(sep) {
            return Some((&rule[..idx], sep, selector));
        }
    }
    None
}

/// Normalize a batch of raw rules (test helper / convenience).
pub fn split_rules<'a>(rules: impl IntoIterator<Item = &'a str>) -> SplitResult {
    let mut out = SplitResult::default();
    for rule in rules {
        split_line(rule, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns(text: &str) -> Vec<DnsRule> {
        split_rules(text.lines()).dns
    }

    fn browser(text: &str) -> Vec<String> {
        split_rules(text.lines()).browser
    }

    #[test]
    fn dns_block_rule() {
        let r = dns("||ads.example.com^");
        assert_eq!(
            r,
            vec![DnsRule {
                domain: "ads.example.com".into(),
                exception: false
            }]
        );
    }

    #[test]
    fn dns_exception_rule() {
        let r = dns("@@||whitelist.example.com^");
        assert_eq!(
            r,
            vec![DnsRule {
                domain: "whitelist.example.com".into(),
                exception: true
            }]
        );
    }

    #[test]
    fn dns_bare_domain_is_normalized() {
        let r = dns("TRACKER.Example.ORG.");
        assert_eq!(r[0].domain, "tracker.example.org");
        assert!(!r[0].exception);
    }

    #[test]
    fn dns_domain_without_caret() {
        let r = dns("||plain.example.com");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].domain, "plain.example.com");
    }

    #[test]
    fn path_rule_goes_to_browser() {
        let b = browser("||ads.example.com/banner/*");
        assert_eq!(b, vec!["||ads.example.com/banner/*".to_string()]);
    }

    #[test]
    fn option_rule_goes_to_browser() {
        let b = browser("||ads.example.com^$third-party");
        assert_eq!(b, vec!["||ads.example.com^$third-party".to_string()]);
    }

    #[test]
    fn cosmetic_rules_go_to_browser() {
        for rule in [
            "example.com##.ad-banner",
            "##.sponsored",
            "example.com#@#.ad-banner",
            "example.com#?#.widget",
        ] {
            assert_eq!(browser(rule), vec![rule.to_string()], "rule: {rule}");
        }
    }

    #[test]
    fn hosts_line_goes_to_dns() {
        let r = dns("0.0.0.0 malware.example.com");
        assert_eq!(
            r,
            vec![DnsRule {
                domain: "malware.example.com".into(),
                exception: false
            }]
        );
    }

    #[test]
    fn comments_and_headers_skipped() {
        let out = split_rules(["! a comment", "[Adblock Plus 2.0]", "", "   "]);
        assert_eq!(out.dns.len(), 0);
        assert_eq!(out.browser.len(), 0);
        assert_eq!(out.skipped, 0);
    }

    #[test]
    fn invalid_domains_skipped() {
        let out = split_rules(["||bad..domain^", "||-leading.example.com^", "singlelabel"]);
        assert_eq!(out.dns.len(), 0);
        assert_eq!(out.skipped, 3);
    }

    #[test]
    fn exception_cosmetic_keeps_at_prefix() {
        let b = browser("@@example.com##.ad-banner");
        assert_eq!(b, vec!["@@example.com##.ad-banner".to_string()]);
    }

    #[test]
    fn exception_path_rule_keeps_at_prefix() {
        let b = browser("@@||ads.example.com/banner/*");
        assert_eq!(b, vec!["@@||ads.example.com/banner/*".to_string()]);
    }

    #[test]
    fn query_param_rule_goes_to_browser() {
        let b = browser("||tracker.example.com/pixel?id=");
        assert_eq!(b.len(), 1);
    }

    #[test]
    fn fragment_in_path_is_not_cosmetic() {
        let out = split_rules(["example.com/path#section"]);
        assert_eq!(out.browser.len(), 1);
        assert_eq!(out.dns.len(), 0);
    }
}
