//! NaeroGuard core: splits AdGuard/uBlock-style filter lists, compiles the
//! DNS bucket into a compact binary trie, matches domains via mmap, and
//! emits Safari Content Blocker JSON (`blocker_1.json` … `blocker_6.json`).

pub mod compiler;
pub mod matcher;
pub mod safari;
pub mod splitter;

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
}

/// Compile raw filter lists plus custom rules into `output_dir`:
/// `dns_rules.bin` and `blocker_1.json` … `blocker_6.json`.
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

    Ok(CompileStats {
        dns_rules: split.dns.len(),
        browser_rules: split.browser.len(),
        skipped: split.skipped,
        safari_written: safari_stats.written,
        safari_skipped: safari_stats.skipped,
    })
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
