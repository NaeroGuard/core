//! NaeroGuard core: splits AdGuard/uBlock-style filter lists, compiles the
//! DNS bucket into a compact binary trie, matches domains via mmap, and
//! emits Safari Content Blocker JSON (`blocker_1.json` … `blocker_6.json`),
//! Chrome/Firefox DNR JSON (`dnr_rules.json`), and a Firefox MV2 domain
//! list (`firefox_domains.json`).

pub mod compiler;
pub mod dnr;
pub mod matcher;
pub mod safari;
pub mod splitter;

pub use dnr::DnrStats;
pub use matcher::Matcher;
pub use safari::SafariStats;
pub use splitter::{split_line, split_rules, split_text, DnsRule, SplitResult};

use std::ffi::CStr;
use std::fs;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

/// Errors surfaced by the core library.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid data: {0}")]
    Format(String),
}

/// Summary of a [`compile_all`] run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CompileStats {
    /// Normalized DNS rules compiled into `dns_rules.bin`.
    pub dns_rules: usize,
    /// Cosmetic / path rules handed to the Safari compiler.
    pub browser_rules: usize,
    /// Lines the splitter could not classify (or malformed domains).
    pub skipped: usize,
    /// Rules written across the six Safari JSON files.
    pub safari_written: usize,
    /// Browser-bucket rules the Safari compiler had to drop.
    pub safari_skipped: usize,
    /// Rules written to `dnr_rules.json` (Chrome/Firefox DNR).
    pub dnr_written: usize,
    /// Browser-bucket rules DNR could not express (mostly cosmetic).
    pub dnr_skipped: usize,
    /// Static DNR rulesets written (`dnr_rules_1.json` …).
    pub dnr_rulesets: usize,
    /// Domains written to `firefox_domains.json` (block + allow).
    pub firefox_domains: usize,
    /// `urlFilter` rules written to `firefox_domains.json`.
    pub firefox_url_rules: usize,
}

/// Compile raw filter lists plus custom rules into `output_dir`:
/// `dns_rules.bin`, `blocker_1.json` … `blocker_6.json`, `dnr_rules.json`,
/// and `firefox_domains.json`.
pub fn compile_all(
    raw_lists: &[String],
    custom_rules: &[String],
    output_dir: &Path,
) -> Result<CompileStats, CoreError> {
    let mut split = SplitResult::default();
    for list in raw_lists {
        splitter::split_text(list, &mut split);
    }
    for list in custom_rules {
        splitter::split_text(list, &mut split);
    }

    fs::create_dir_all(output_dir)?;

    let binary = compiler::compile(&split.dns)?;
    fs::write(output_dir.join("dns_rules.bin"), &binary)?;

    let safari_stats = safari::compile(&split.browser, output_dir)?;
    let dnr_stats = dnr::compile(&split.dns, &split.browser, output_dir)?;
    let (firefox_domains, firefox_url_rules) =
        write_firefox_domains(&split.dns, &split.browser, output_dir)?;

    let stats = CompileStats {
        dns_rules: split.dns.len(),
        browser_rules: split.browser.len(),
        skipped: split.skipped,
        safari_written: safari_stats.written,
        safari_skipped: safari_stats.skipped,
        dnr_written: dnr_stats.written,
        dnr_skipped: dnr_stats.skipped,
        dnr_rulesets: dnr_stats.rulesets,
        firefox_domains,
        firefox_url_rules,
    };
    write_rules_version(&stats, output_dir)?;
    Ok(stats)
}

/// Write `rules_version.json` so extensions and the app can show which
/// rule set is active and when it was generated. `version` is the Unix
/// timestamp (seconds) of the compile; consumers compare it to decide
/// whether a newer export is available.
fn write_rules_version(stats: &CompileStats, output_dir: &Path) -> Result<(), CoreError> {
    let version = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let json = format!(
        "{{\"version\":{version},\"dnsRules\":{},\"dnrWritten\":{},\"dnrRulesets\":{},\"firefoxDomains\":{},\"firefoxUrlRules\":{},\"safariWritten\":{}}}",
        stats.dns_rules,
        stats.dnr_written,
        stats.dnr_rulesets,
        stats.firefox_domains,
        stats.firefox_url_rules,
        stats.safari_written,
    );
    fs::write(output_dir.join("rules_version.json"), json)?;
    Ok(())
}

/// Write `firefox_domains.json`:
/// `{ "block": [...], "allow": [...], "urlRules": [{ "urlFilter": …, "exception": bool }] }`.
/// Used by the Firefox MV2 `webRequest` blocker (no shared web repo).
/// Domain rules cover pure `||domain^` blocks; `urlRules` cover the
/// path/parameter network rules the domain list cannot express.
/// Returns `(domains, url_rules)`.
fn write_firefox_domains(
    dns: &[DnsRule],
    browser: &[String],
    output_dir: &Path,
) -> Result<(usize, usize), CoreError> {
    let mut block: Vec<String> = Vec::new();
    let mut allow: Vec<String> = Vec::new();
    for rule in dns {
        let domain = rule.domain.trim_end_matches('.').to_ascii_lowercase();
        if domain.split('.').any(|l| l.is_empty()) {
            continue;
        }
        if rule.exception {
            allow.push(domain);
        } else {
            block.push(domain);
        }
    }
    // Dedup while preserving order (splitter may repeat across lists).
    block.sort();
    block.dedup();
    allow.sort();
    allow.dedup();

    let url_rules = dnr::url_filter_rules(browser);

    let mut json = String::from("{\"block\":[");
    for (i, d) in block.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&escape_json_string(d));
    }
    json.push_str("],\"allow\":[");
    for (i, d) in allow.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&escape_json_string(d));
    }
    json.push_str("],\"urlRules\":[");
    for (i, r) in url_rules.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str("{\"urlFilter\":");
        json.push_str(&escape_json_string(&r.url_filter));
        json.push_str(",\"exception\":");
        json.push_str(if r.exception { "true" } else { "false" });
        json.push('}');
    }
    json.push_str("]}");
    fs::write(output_dir.join("firefox_domains.json"), json)?;
    Ok((block.len() + allow.len(), url_rules.len()))
}

fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ── C ABI (for the Apple / Android system extensions) ──────────────────

/// Opaque matcher handle for C consumers. Never constructed by value —
/// only `Box`-allocated behind a pointer by [`ng_matcher_load`].
#[repr(C)]
pub struct DnsMatcher {
    _opaque: u8,
}

/// Open a `dns_rules.bin` image and return an opaque handle.
///
/// Returns `NULL` on failure (missing file, bad format, invalid UTF-8 path).
/// Free with [`ng_matcher_free`].
///
/// # Safety
///
/// `bin_path` must be a valid, NUL-terminated C string (or NULL).
#[no_mangle]
pub unsafe extern "C" fn ng_matcher_load(bin_path: *const c_char) -> *mut DnsMatcher {
    if bin_path.is_null() {
        return std::ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let path = CStr::from_ptr(bin_path).to_str().ok()?;
        let matcher = Matcher::open(path).ok()?;
        Some(Box::into_raw(Box::new(matcher)) as *mut DnsMatcher)
    }));
    match result {
        Ok(Some(ptr)) => ptr,
        _ => std::ptr::null_mut(),
    }
}

/// Check `domain` against the loaded rule set.
///
/// Returns `true` when a block rule applies (allow/exception rules win).
/// Returns `false` for NULL handles, invalid UTF-8, or panics.
///
/// # Safety
///
/// `matcher` must be a handle returned by [`ng_matcher_load`] (or NULL), and
/// `domain` must be a valid, NUL-terminated C string (or NULL). The handle
/// must not be freed while this call is in flight.
#[no_mangle]
pub unsafe extern "C" fn ng_matcher_check(matcher: *const DnsMatcher, domain: *const c_char) -> bool {
    if matcher.is_null() || domain.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let domain = match CStr::from_ptr(domain).to_str() {
            Ok(s) => s,
            Err(_) => return false,
        };
        let matcher = &*(matcher as *const Matcher);
        matcher.check_domain(domain).is_some()
    }))
    .unwrap_or(false)
}

/// Free a handle returned by [`ng_matcher_load`]. NULL is a no-op.
///
/// # Safety
///
/// `matcher` must be a handle previously returned by [`ng_matcher_load`] and
/// not yet freed (or NULL). Passing any other pointer is undefined behavior.
#[no_mangle]
pub unsafe extern "C" fn ng_matcher_free(matcher: *mut DnsMatcher) {
    if matcher.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(matcher as *mut Matcher));
    }));
}
