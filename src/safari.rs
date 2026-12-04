//! Converts the browser bucket into exactly six Safari Content Blocker JSON
//! files (`blocker_1.json` … `blocker_6.json`), split as evenly as possible
//! so no single extension exceeds Apple's per-extension rule limit.

use std::fs;
use std::path::Path;

use crate::splitter::split_cosmetic;
use crate::CoreError;

/// Apple requires the rules to be spread over six Content Blocker extensions.
pub(crate) const FILE_COUNT: usize = 6;

/// Outcome of a Safari compilation pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SafariStats {
    /// Rules written across all six files.
    pub written: usize,
    /// Browser-bucket rules that could not be expressed in Safari's format.
    pub skipped: usize,
}

/// Compile `browser_rules` into `output_dir/blocker_1.json` … `blocker_6.json`.
/// All six files are always written (empty arrays when there are no rules).
pub fn compile(browser_rules: &[String], output_dir: &Path) -> Result<SafariStats, CoreError> {
    compile_iter(browser_rules.iter().map(String::as_str), output_dir)
}

/// Iterating variant of [`compile`].
pub fn compile_iter<'a>(
    rules: impl IntoIterator<Item = &'a str>,
    output_dir: &Path,
) -> Result<SafariStats, CoreError> {
    let mut converted = Vec::new();
    let mut skipped = 0usize;
    for raw in rules {
        match convert(raw) {
            Some(json) => converted.push(json),
            None => skipped += 1,
        }
    }

    fs::create_dir_all(output_dir)?;
    let n = converted.len();
    let base = n / FILE_COUNT;
    let rem = n % FILE_COUNT;
    let mut idx = 0usize;
    for file_no in 1..=FILE_COUNT {
        let size = base + usize::from(file_no <= rem);
        let chunk = &converted[idx..idx + size];
        idx += size;
        let json = render_array(chunk);
        fs::write(output_dir.join(format!("blocker_{file_no}.json")), json)?;
    }

    Ok(SafariStats {
        written: n,
        skipped,
    })
}

fn render_array(rules: &[String]) -> String {
    if rules.is_empty() {
        return "[]\n".to_string();
    }
    let mut out = String::from("[\n");
    for (i, rule) in rules.iter().enumerate() {
        if i > 0 {
            out.push_str(",\n");
        }
        out.push_str(rule);
    }
    out.push_str("\n]\n");
    out
}

/// Convert one raw browser-bucket rule to a single Safari JSON rule object.
/// Returns `None` for rules Safari cannot express.
fn convert(raw: &str) -> Option<String> {
    let rule = raw.trim();
    if rule.is_empty() {
        return None;
    }
    let (rest, exception) = match rule.strip_prefix("@@") {
        Some(r) => (r, true),
        None => (rule, false),
    };
    if let Some((domain_part, sep, selector)) = split_cosmetic(rest) {
        return convert_cosmetic(domain_part, sep, selector);
    }
    convert_network(exception, rest)
}

fn convert_cosmetic(domain_part: &str, sep: &str, selector: &str) -> Option<String> {
    let action = match sep {
        "##" if !selector.is_empty() => format!(
            "{{\"type\":\"css-display-none\",\"selector\":{}}}",
            json_string(selector)
        ),
        // Cosmetic exceptions undo earlier element-hiding rules.
        "#@#" | "#@$#" => "{\"type\":\"ignore-previous-rules\"}".to_string(),
        // Extended CSS / CSS & JS injection (#?#, #$#, #%, #@?#) — unsupported.
        _ => return None,
    };
    let (if_domain, unless_domain) = parse_domain_list(domain_part);
    let trigger = render_trigger(".*", &if_domain, &unless_domain, &[], &[]);
    Some(format!(
        "{{\"trigger\":{trigger},\"action\":{action}}}"
    ))
}

fn convert_network(exception: bool, rule: &str) -> Option<String> {
    let (pattern, options) = match rule.split_once('$') {
        Some((p, o)) => (p, o),
        None => (rule, ""),
    };
    if pattern.is_empty() {
        return None;
    }

    let mut load_type: Vec<&str> = Vec::new();
    let mut resource_type: Vec<&str> = Vec::new();
    let mut if_domain: Vec<String> = Vec::new();
    let mut unless_domain: Vec<String> = Vec::new();

    for opt in options.split(',') {
        let opt = opt.trim();
        if opt.is_empty() {
            continue;
        }
        match opt {
            "third-party" | "3p" => push_unique(&mut load_type, "third-party"),
            "first-party" | "1p" => push_unique(&mut load_type, "first-party"),
            "script" => push_unique(&mut resource_type, "script"),
            "stylesheet" => push_unique(&mut resource_type, "style"),
            "image" => push_unique(&mut resource_type, "image"),
            "font" => push_unique(&mut resource_type, "font"),
            "media" => push_unique(&mut resource_type, "media"),
            "xmlhttprequest" => push_unique(&mut resource_type, "raw"),
            "document" | "doc" => push_unique(&mut resource_type, "document"),
            "popup" => push_unique(&mut resource_type, "popup"),
            other => {
                // Unsupported options ($important, $csp, $denyallow, …)
                // skip the rule rather than emit a wrong trigger.
                let value = other.strip_prefix("domain=")?;
                let (i, u) = parse_domain_option(value);
                if_domain.extend(i);
                unless_domain.extend(u);
            }
        }
    }

    let url_filter = pattern_to_regex(pattern);
    let action = if exception {
        "{\"type\":\"ignore-previous-rules\"}"
    } else {
        "{\"type\":\"block\"}"
    };

    let trigger = render_trigger(
        &url_filter,
        &if_domain,
        &unless_domain,
        &load_type,
        &resource_type,
    );
    Some(format!("{{\"trigger\":{trigger},\"action\":{action}}}"))
}

fn push_unique(v: &mut Vec<&'static str>, s: &'static str) {
    if !v.contains(&s) {
        v.push(s);
    }
}

/// Cosmetic domain lists are comma-separated; `$domain=` options are
/// `|`-separated and may be negated with `~`.
fn parse_domain_list(part: &str) -> (Vec<String>, Vec<String>) {
    let mut if_domain = Vec::new();
    let mut unless_domain = Vec::new();
    for entry in part.split(',') {
        push_domain_entry(entry, &mut if_domain, &mut unless_domain);
    }
    (if_domain, unless_domain)
}

fn parse_domain_option(value: &str) -> (Vec<String>, Vec<String>) {
    let mut if_domain = Vec::new();
    let mut unless_domain = Vec::new();
    for entry in value.split('|') {
        push_domain_entry(entry, &mut if_domain, &mut unless_domain);
    }
    (if_domain, unless_domain)
}

fn push_domain_entry(entry: &str, if_domain: &mut Vec<String>, unless_domain: &mut Vec<String>) {
    let entry = entry.trim();
    if entry.is_empty() {
        return;
    }
    match entry.strip_prefix('~') {
        Some(rest) => {
            let rest = rest.trim();
            if rest.is_empty() {
                return;
            }
            unless_domain.push(rest.to_string());
            unless_domain.push(format!("*.{rest}"));
        }
        None => {
            if_domain.push(entry.to_string());
            if_domain.push(format!("*.{entry}"));
        }
    }
}

fn render_trigger(
    url_filter: &str,
    if_domain: &[String],
    unless_domain: &[String],
    load_type: &[&str],
    resource_type: &[&str],
) -> String {
    let mut parts = vec![format!("\"url-filter\":{}", json_string(url_filter))];
    if !if_domain.is_empty() {
        parts.push(format!(
            "\"if-domain\":[{}]",
            join_strings(if_domain)
        ));
    }
    if !unless_domain.is_empty() {
        parts.push(format!(
            "\"unless-domain\":[{}]",
            join_strings(unless_domain)
        ));
    }
    if !load_type.is_empty() {
        parts.push(format!(
            "\"load-type\":[{}]",
            join_strs(load_type)
        ));
    }
    if !resource_type.is_empty() {
        parts.push(format!(
            "\"resource-type\":[{}]",
            join_strs(resource_type)
        ));
    }
    format!("{{{}}}", parts.join(","))
}

fn join_strings(items: &[String]) -> String {
    items
        .iter()
        .map(|s| json_string(s))
        .collect::<Vec<_>>()
        .join(",")
}

fn join_strs(items: &[&str]) -> String {
    items
        .iter()
        .map(|s| json_string(s))
        .collect::<Vec<_>>()
        .join(",")
}

/// Translate an AdGuard/uBlock URL pattern into a Safari `url-filter` regex.
///
/// `||` → scheme + subdomain wildcard, `*` → `.*`, `^` → separator class,
/// leading/trailing `|` → anchors; everything else is regex-escaped.
fn pattern_to_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() * 2);
    let mut rest = pattern;
    if let Some(r) = rest.strip_prefix("||") {
        out.push_str("^https?://([^/]+\\.)?");
        rest = r;
    } else if let Some(r) = rest.strip_prefix('|') {
        out.push('^');
        rest = r;
    }
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => out.push_str(".*"),
            '^' => out.push_str("(?:[^A-Za-z0-9_.%-]|$)"),
            '|' if chars.peek().is_none() => out.push('$'),
            '\\' | '.' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '$' | '|' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    out
}

/// Minimal JSON string escaping (the core avoids a serde dependency).
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn compile_rules(rules: &[&str], dir: &Path) -> SafariStats {
        let owned: Vec<String> = rules.iter().map(|s| s.to_string()).collect();
        compile(&owned, dir).expect("safari compile")
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "naeroguard-safari-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn read_rules(dir: &Path, n: usize) -> Vec<serde_json::Value> {
        let mut all = Vec::new();
        for i in 1..=n {
            let text = fs::read_to_string(dir.join(format!("blocker_{i}.json"))).expect("read");
            let v: serde_json::Value = serde_json::from_str(&text).expect("valid json");
            assert!(v.is_array(), "blocker_{i}.json must be a JSON array");
            all.extend(v.as_array().unwrap().iter().cloned());
        }
        all
    }

    #[test]
    fn writes_exactly_six_files() {
        let dir = temp_dir("six");
        compile_rules(&["example.com##.ad-banner"], &dir);
        for i in 1..=6 {
            assert!(dir.join(format!("blocker_{i}.json")).exists());
        }
        assert!(!dir.join("blocker_7.json").exists());
        assert!(!dir.join("dns_rules.bin").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_input_still_writes_six_empty_arrays() {
        let dir = temp_dir("empty");
        let stats = compile_rules(&[], &dir);
        assert_eq!(stats.written, 0);
        for i in 1..=6 {
            let text = fs::read_to_string(dir.join(format!("blocker_{i}.json"))).unwrap();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v.as_array().unwrap().len(), 0);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cosmetic_hide_with_domain() {
        let dir = temp_dir("cosmetic");
        compile_rules(&["example.com##.ad-banner"], &dir);
        let rules = read_rules(&dir, 6);
        assert_eq!(rules.len(), 1);
        let r = &rules[0];
        assert_eq!(r["action"]["type"], "css-display-none");
        assert_eq!(r["action"]["selector"], ".ad-banner");
        assert_eq!(r["trigger"]["url-filter"], ".*");
        let if_domain = r["trigger"]["if-domain"].as_array().unwrap();
        assert!(if_domain.iter().any(|d| d == "example.com"));
        assert!(if_domain.iter().any(|d| d == "*.example.com"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn global_cosmetic_hide() {
        let dir = temp_dir("global");
        compile_rules(&["##.sponsored"], &dir);
        let rules = read_rules(&dir, 6);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["action"]["selector"], ".sponsored");
        assert!(rules[0]["trigger"].get("if-domain").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cosmetic_exception_becomes_ignore() {
        let dir = temp_dir("cosmetic-ex");
        compile_rules(&["example.com#@#.ad-banner"], &dir);
        let rules = read_rules(&dir, 6);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["action"]["type"], "ignore-previous-rules");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsupported_cosmetic_separators_skipped() {
        let dir = temp_dir("unsupported");
        let stats = compile_rules(
            &[
                "example.com#?#.widget",
                "example.com#$#.style",
                "example.com#%#.script",
                "example.com##.kept",
            ],
            &dir,
        );
        assert_eq!(stats.written, 1);
        assert_eq!(stats.skipped, 3);
        let rules = read_rules(&dir, 6);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["action"]["selector"], ".kept");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_path_rule_becomes_block() {
        let dir = temp_dir("network");
        compile_rules(&["||ads.example.com/banner/*"], &dir);
        let rules = read_rules(&dir, 6);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["action"]["type"], "block");
        assert_eq!(
            rules[0]["trigger"]["url-filter"],
            r#"^https?://([^/]+\.)?ads\.example\.com/banner/.*"#
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_exception_becomes_ignore() {
        let dir = temp_dir("network-ex");
        compile_rules(&["@@||ads.example.com/banner/*"], &dir);
        let rules = read_rules(&dir, 6);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["action"]["type"], "ignore-previous-rules");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn options_map_to_trigger_fields() {
        let dir = temp_dir("options");
        compile_rules(&["||ads.example.com^$script,third-party"], &dir);
        let rules = read_rules(&dir, 6);
        assert_eq!(rules.len(), 1);
        let load = rules[0]["trigger"]["load-type"].as_array().unwrap();
        assert_eq!(load, &vec![serde_json::json!("third-party")]);
        let res = rules[0]["trigger"]["resource-type"].as_array().unwrap();
        assert_eq!(res, &vec![serde_json::json!("script")]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn domain_option_splits_into_if_and_unless() {
        let dir = temp_dir("domain-opt");
        compile_rules(&["||ads.example.com^$domain=foo.com|~bar.com"], &dir);
        let rules = read_rules(&dir, 6);
        assert_eq!(rules.len(), 1);
        let if_d = rules[0]["trigger"]["if-domain"].as_array().unwrap();
        let unless_d = rules[0]["trigger"]["unless-domain"].as_array().unwrap();
        assert!(if_d.iter().any(|d| d == "foo.com"));
        assert!(if_d.iter().any(|d| d == "*.foo.com"));
        assert!(unless_d.iter().any(|d| d == "bar.com"));
        assert!(unless_d.iter().any(|d| d == "*.bar.com"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsupported_option_skips_rule() {
        let dir = temp_dir("bad-option");
        let stats = compile_rules(
            &["||example.com^$important", "||example.com/banner/*"],
            &dir,
        );
        assert_eq!(stats.written, 1);
        assert_eq!(stats.skipped, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn seven_rules_split_evenly_across_six_files() {
        let dir = temp_dir("split7");
        let rules: Vec<String> = (0..7).map(|i| format!("##.ad-{i}")).collect();
        let stats = compile(&rules, &dir).unwrap();
        assert_eq!(stats.written, 7);
        let mut sizes = Vec::new();
        for i in 1..=6 {
            let text = fs::read_to_string(dir.join(format!("blocker_{i}.json"))).unwrap();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            sizes.push(v.as_array().unwrap().len());
        }
        assert_eq!(sizes, vec![2, 1, 1, 1, 1, 1]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn selector_with_quotes_is_escaped() {
        let dir = temp_dir("escape");
        compile_rules(&[r#"example.com##div[data-x="y"]"#], &dir);
        let rules = read_rules(&dir, 6);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["action"]["selector"], r#"div[data-x="y"]"#);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pattern_anchor_and_caret() {
        assert_eq!(
            pattern_to_regex("|https://example.com/path|"),
            r#"^https://example\.com/path$"#
        );
        assert_eq!(
            pattern_to_regex("||example.com^"),
            r#"^https?://([^/]+\.)?example\.com(?:[^A-Za-z0-9_.%-]|$)"#
        );
        assert_eq!(pattern_to_regex("*ads*"), ".*ads.*");
    }
}
