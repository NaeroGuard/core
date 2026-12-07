//! Converts split rules into Chrome/Firefox `declarativeNetRequest` JSON.
//!
//! DNS bucket rules map to `requestDomains` conditions; path/parameter
//! browser rules map to `urlFilter` conditions. Cosmetic rules are not
//! expressible in DNR and are skipped.
//!
//! Output is a single JSON array (`dnr_rules.json`) suitable for
//! `chrome.declarativeNetRequest.updateDynamicRules` or packaging as a
//! static ruleset. Rule IDs are assigned sequentially from 1.

use std::fs;
use std::path::Path;

use crate::splitter::{split_cosmetic, DnsRule};
use crate::CoreError;

/// Rules packed per static ruleset (Chrome allows 30k per ruleset).
pub const MAX_RULES_PER_RULESET: usize = 25_000;

/// Resource types a DNS-level block/allow must cover.
const ALL_RESOURCE_TYPES: &[&str] = &[
    "main_frame",
    "sub_frame",
    "stylesheet",
    "script",
    "image",
    "font",
    "object",
    "xmlhttprequest",
    "ping",
    "csp_report",
    "media",
    "websocket",
    "webtransport",
    "webbundle",
    "other",
];

/// Priority: allow > block so exceptions win; session whitelist sits higher.
const PRIORITY_BLOCK: u32 = 1;
const PRIORITY_ALLOW: u32 = 2;

/// Outcome of a DNR compilation pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DnrStats {
    /// Rules written across all rulesets / the single JSON file.
    pub written: usize,
    /// Rules that could not be expressed in DNR (cosmetic, bad syntax).
    pub skipped: usize,
    /// Number of rulesets written (chunked files `dnr_rules_1.json` …).
    pub rulesets: usize,
}

/// One browser-bucket network rule expressed as a DNR-style `urlFilter`,
/// for consumers that cannot use DNR (Firefox MV2 `webRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlRule {
    /// ABP-style URL pattern (see [`pattern_to_url_filter`]).
    pub url_filter: String,
    /// `true` for exception rules (`@@…`) — allow wins over block.
    pub exception: bool,
}

/// Compile DNS + browser rules into chunked static rulesets
/// `output_dir/dnr_rules_1.json` … `dnr_rules_N.json`, each holding at most
/// [`MAX_RULES_PER_RULESET`] rules (Chrome allows 30k per static ruleset;
/// we stay below that so a ruleset always loads).
///
/// For backward compatibility `output_dir/dnr_rules.json` is also written
/// and always contains exactly the first chunk. Consumers that need the
/// full set must read all `dnr_rules_*.json` files in order.
///
/// Also returns the stats. Rule IDs are sequential across chunks (1..=written).
pub fn compile(
    dns: &[DnsRule],
    browser: &[String],
    output_dir: &Path,
) -> Result<DnrStats, CoreError> {
    let (objects, skipped) = render_objects(dns, browser)?;
    fs::create_dir_all(output_dir)?;
    let rulesets = objects.chunks(MAX_RULES_PER_RULESET).count().max(1);
    for (i, chunk) in objects.chunks(MAX_RULES_PER_RULESET).enumerate() {
        let json = if chunk.is_empty() {
            "[]".to_string()
        } else {
            format!("[{}]", chunk.join(","))
        };
        fs::write(output_dir.join(format!("dnr_rules_{}.json", i + 1)), &json)?;
        // Keep the legacy single file pointing at the first chunk.
        if i == 0 {
            fs::write(output_dir.join("dnr_rules.json"), &json)?;
        }
    }
    // Empty input still yields one (empty) ruleset, as before.
    if objects.is_empty() {
        fs::write(output_dir.join("dnr_rules_1.json"), "[]")?;
        fs::write(output_dir.join("dnr_rules.json"), "[]")?;
    }
    Ok(DnrStats {
        written: objects.len(),
        skipped,
        rulesets,
    })
}

/// Render DNS + browser rules to a JSON array string (no trailing newline).
pub fn render(dns: &[DnsRule], browser: &[String]) -> Result<(String, DnrStats), CoreError> {
    let (objects, skipped) = render_objects(dns, browser)?;
    let json = if objects.is_empty() {
        "[]".to_string()
    } else {
        format!("[{}]", objects.join(","))
    };
    let stats = DnrStats {
        written: objects.len(),
        skipped,
        rulesets: 1,
    };
    Ok((json, stats))
}

/// Extract the non-cosmetic browser-bucket network rules as `urlFilter`
/// rules, for consumers without DNR (Firefox MV2 `webRequest`). Cosmetic
/// rules are skipped (no network equivalent); `$options` are dropped —
/// the pattern alone decides the match, exceptions win over blocks.
pub fn url_filter_rules(browser: &[String]) -> Vec<UrlRule> {
    let mut out = Vec::new();
    for raw in browser {
        let rule = raw.trim();
        if rule.is_empty() {
            continue;
        }
        let (rest, exception) = match rule.strip_prefix("@@") {
            Some(r) => (r, true),
            None => (rule, false),
        };
        if split_cosmetic(rest).is_some() {
            continue;
        }
        let pattern = match rest.split_once('$') {
            Some((p, _)) => p,
            None => rest,
        };
        if let Some(filter) = pattern_to_url_filter(pattern) {
            out.push(UrlRule {
                url_filter: filter,
                exception,
            });
        }
    }
    out
}

/// Render DNS + browser rules to individual DNR rule-object strings
/// (IDs sequential from 1). Shared by [`render`] and [`compile`].
fn render_objects(dns: &[DnsRule], browser: &[String]) -> Result<(Vec<String>, usize), CoreError> {
    let mut objects: Vec<String> = Vec::new();
    let mut skipped = 0usize;
    let mut next_id: u32 = 1;

    for rule in dns {
        let domain = rule.domain.trim_end_matches('.').to_ascii_lowercase();
        if domain.split('.').any(|l| l.is_empty()) {
            skipped += 1;
            continue;
        }
        let (action, priority) = if rule.exception {
            ("allow", PRIORITY_ALLOW)
        } else {
            ("block", PRIORITY_BLOCK)
        };
        let id = next_id;
        next_id = next_id.saturating_add(1);
        let domain_json = json_string(&domain);
        let res_json = join_resource_types(ALL_RESOURCE_TYPES);
        objects.push(format!(
            "{{\"id\":{id},\"priority\":{priority},\"action\":{{\"type\":\"{action}\"}},\
             \"condition\":{{\"requestDomains\":[{domain_json}],\"resourceTypes\":[{res_json}]}}}}"
        ));
    }

    for raw in browser {
        match convert_browser(raw, &mut next_id) {
            Some(obj) => objects.push(obj),
            None => skipped += 1,
        }
    }

    Ok((objects, skipped))
}

/// Convert one raw browser-bucket rule to a DNR rule object.
fn convert_browser(raw: &str, next_id: &mut u32) -> Option<String> {
    let rule = raw.trim();
    if rule.is_empty() {
        return None;
    }
    let (rest, exception) = match rule.strip_prefix("@@") {
        Some(r) => (r, true),
        None => (rule, false),
    };
    // Cosmetic rules have no DNR equivalent.
    if split_cosmetic(rest).is_some() {
        return None;
    }

    let (pattern, options) = match rest.split_once('$') {
        Some((p, o)) => (p, o),
        None => (rest, ""),
    };
    if pattern.is_empty() {
        return None;
    }

    let mut resource_types: Vec<String> = Vec::new();
    let mut if_domains: Vec<String> = Vec::new();
    let mut third_party: Option<bool> = None;

    for opt in options.split(',') {
        let opt = opt.trim();
        if opt.is_empty() {
            continue;
        }
        match opt {
            "third-party" | "3p" => third_party = Some(true),
            "first-party" | "1p" => third_party = Some(false),
            "script" => push_unique(&mut resource_types, "script"),
            "stylesheet" => push_unique(&mut resource_types, "stylesheet"),
            "image" => push_unique(&mut resource_types, "image"),
            "font" => push_unique(&mut resource_types, "font"),
            "media" => push_unique(&mut resource_types, "media"),
            "xmlhttprequest" => push_unique(&mut resource_types, "xmlhttprequest"),
            "document" | "doc" => push_unique(&mut resource_types, "main_frame"),
            "subdocument" | "frame" => push_unique(&mut resource_types, "sub_frame"),
            "websocket" => push_unique(&mut resource_types, "websocket"),
            "ping" => push_unique(&mut resource_types, "ping"),
            "popup" => push_unique(&mut resource_types, "sub_frame"),
            "other" => push_unique(&mut resource_types, "other"),
            other => {
                let value = other.strip_prefix("domain=")?;
                for entry in value.split('|') {
                    let entry = entry.trim();
                    if entry.is_empty() {
                        continue;
                    }
                    // Negated domains are not expressible as a simple
                    // requestDomains list — drop the option, keep the rule.
                    if let Some(pos) = entry.strip_prefix('~') {
                        let _ = pos;
                        continue;
                    }
                    if_domains.push(entry.to_ascii_lowercase());
                }
            }
        }
    }

    if resource_types.is_empty() {
        resource_types.extend(ALL_RESOURCE_TYPES.iter().map(|s| s.to_string()));
    }

    let url_filter = pattern_to_url_filter(pattern)?;
    let action = if exception { "allow" } else { "block" };
    let priority = if exception {
        PRIORITY_ALLOW
    } else {
        PRIORITY_BLOCK
    };

    let mut cond = format!(r#""urlFilter":{}"#, json_string(&url_filter));
    if !if_domains.is_empty() {
        let list = if_domains
            .iter()
            .map(|d| json_string(d))
            .collect::<Vec<_>>()
            .join(",");
        cond.push_str(&format!(r#","initiatorDomains":[{list}]"#));
    }
    if let Some(tp) = third_party {
        // DNR: `domainType` third_party / first_party.
        let dt = if tp { "third_party" } else { "first_party" };
        cond.push_str(&format!(r#","domainType":"{dt}""#));
    }
    let res = resource_types
        .iter()
        .map(|r| json_string(r))
        .collect::<Vec<_>>()
        .join(",");
    cond.push_str(&format!(r#","resourceTypes":[{res}]"#));

    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    Some(format!(
        r#"{{"id":{id},"priority":{priority},"action":{{"type":"{action}"}},"condition":{{{cond}}}}}"#
    ))
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    let owned = s.to_string();
    if !v.contains(&owned) {
        v.push(owned);
    }
}

fn join_resource_types(types: &[&str]) -> String {
    types
        .iter()
        .map(|t| json_string(t))
        .collect::<Vec<_>>()
        .join(",")
}

/// Translate an AdGuard/uBlock URL pattern into a DNR `urlFilter`.
///
/// DNR's `urlFilter` is ABP-like: `||` hostname anchor, `|` ends,
/// `*` wildcard, `^` separator. We keep those and escape nothing else
/// (DNR treats the rest literally). Returns `None` for empty patterns.
fn pattern_to_url_filter(pattern: &str) -> Option<String> {
    let p = pattern.trim();
    if p.is_empty() {
        return None;
    }
    // DNR does not support a lone trailing `|` the way ABP does for
    // "end of URL" when combined poorly — pass through as-is; Chrome
    // documents full ABP-style anchors.
    Some(p.to_string())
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

    fn dns(domain: &str, exception: bool) -> DnsRule {
        DnsRule {
            domain: domain.to_string(),
            exception,
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "naeroguard-dnr-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn dns_block_rule_uses_request_domains() {
        let (json, stats) = render(&[dns("ads.example.com", false)], &[]).unwrap();
        assert_eq!(stats.written, 1);
        assert_eq!(stats.skipped, 0);
        assert!(json.contains(r#""type":"block""#));
        assert!(json.contains(r#""requestDomains":["ads.example.com"]"#));
        assert!(json.contains(r#""priority":1"#));
    }

    #[test]
    fn dns_exception_becomes_allow_with_higher_priority() {
        let (json, _) = render(
            &[dns("ads.example.com", false), dns("ok.ads.example.com", true)],
            &[],
        )
        .unwrap();
        assert!(json.contains(r#""type":"allow""#));
        assert!(json.contains(r#""priority":2"#));
        assert!(json.contains(r#""requestDomains":["ok.ads.example.com"]"#));
    }

    #[test]
    fn empty_ruleset_is_empty_array() {
        let dir = temp_dir("empty");
        let stats = compile(&[], &[], &dir).unwrap();
        assert_eq!(stats.written, 0);
        let text = fs::read_to_string(dir.join("dnr_rules.json")).unwrap();
        assert_eq!(text, "[]");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cosmetic_rules_are_skipped() {
        let (json, stats) = render(&[], &["example.com##.ad-banner".into()]).unwrap();
        assert_eq!(stats.written, 0);
        assert_eq!(stats.skipped, 1);
        assert_eq!(json, "[]");
    }

    #[test]
    fn network_path_rule_becomes_url_filter_block() {
        let (json, stats) = render(&[], &["||ads.example.com/banner/*".into()]).unwrap();
        assert_eq!(stats.written, 1);
        assert!(json.contains(r#""urlFilter":"||ads.example.com/banner/*""#));
        assert!(json.contains(r#""type":"block""#));
    }

    #[test]
    fn network_exception_becomes_allow() {
        let (json, _) = render(&[], &["@@||ads.example.com/banner/*".into()]).unwrap();
        assert!(json.contains(r#""type":"allow""#));
        assert!(json.contains(r#""priority":2"#));
    }

    #[test]
    fn script_option_maps_resource_types() {
        let (json, _) = render(&[], &["||ads.example.com^$script".into()]).unwrap();
        assert!(json.contains(r#""resourceTypes":["script"]"#));
        assert!(!json.contains(r#""resourceTypes":["main_frame"]"#));
    }

    #[test]
    fn domain_option_maps_initiator_domains() {
        let (json, _) = render(
            &[],
            &["||ads.example.com^$domain=foo.com".into()],
        )
        .unwrap();
        assert!(json.contains(r#""initiatorDomains":["foo.com"]"#));
    }

    #[test]
    fn rule_ids_are_sequential() {
        let (json, stats) = render(
            &[dns("a.example.com", false), dns("b.example.com", false)],
            &[],
        )
        .unwrap();
        assert_eq!(stats.written, 2);
        assert!(json.contains(r#""id":1"#));
        assert!(json.contains(r#""id":2"#));
    }

    #[test]
    fn compile_writes_dnr_rules_json() {
        let dir = temp_dir("write");
        let stats = compile(&[dns("ads.example.com", false)], &[], &dir).unwrap();
        assert_eq!(stats.written, 1);
        assert_eq!(stats.rulesets, 1);
        let text = fs::read_to_string(dir.join("dnr_rules.json")).unwrap();
        assert!(text.starts_with('['));
        assert!(text.contains("ads.example.com"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compile_chunks_large_rulesets() {
        let dir = temp_dir("chunk");
        let rules: Vec<DnsRule> = (0..MAX_RULES_PER_RULESET + 1)
            .map(|i| dns(&format!("d{i}.example.com"), false))
            .collect();
        let stats = compile(&rules, &[], &dir).unwrap();
        assert_eq!(stats.written, MAX_RULES_PER_RULESET + 1);
        assert_eq!(stats.rulesets, 2);
        let first = fs::read_to_string(dir.join("dnr_rules_1.json")).unwrap();
        let second = fs::read_to_string(dir.join("dnr_rules_2.json")).unwrap();
        // IDs stay sequential across chunks; chunk 1 is full, chunk 2 has 1 rule.
        assert!(first.contains(r#""id":25000"#));
        assert!(!first.contains(r#""id":25001"#));
        assert!(second.contains(r#""id":25001"#));
        assert!(second.contains("d25000.example.com"));
        // Legacy single file == first chunk.
        let legacy = fs::read_to_string(dir.join("dnr_rules.json")).unwrap();
        assert_eq!(legacy, first);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn url_filter_rules_skip_cosmetics_and_keep_exceptions() {
        let rules = url_filter_rules(&[
            "||ads.example.com/banner/*".into(),
            "@@||ok.example.com/banner/*".into(),
            "example.com##.ad-banner".into(),
            "||tracker.example.com^$third-party".into(),
        ]);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].url_filter, "||ads.example.com/banner/*");
        assert!(!rules[0].exception);
        assert!(rules[1].exception);
        assert_eq!(rules[2].url_filter, "||tracker.example.com^");
        assert!(!rules[2].exception);
    }

    #[test]
    fn all_dns_resource_types_covered() {
        let (json, _) = render(&[dns("ads.example.com", false)], &[]).unwrap();
        for t in ALL_RESOURCE_TYPES {
            assert!(json.contains(&format!("\"{t}\"")), "missing {t}");
        }
    }
}
