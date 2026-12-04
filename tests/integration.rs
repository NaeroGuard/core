//! End-to-end test: filter text → compile_all → dns_rules.bin + 6 Safari files.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use naeroguard_core::{compile_all, Matcher};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "naeroguard-e2e-{}-{}-{}",
        std::process::id(),
        tag,
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn cleanup(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn compile_all_end_to_end() {
    let raw = "\
! a comment
[AdGuard Base 2.0]
||ads.example.com^
@@||allowed.ads.example.com^
0.0.0.0 malware.example.org
||bad..domain^
example.com##.ad-banner
||tracker.example.com/pixel?id=
";
    let custom = vec!["||custom.example.net^".to_string()];
    let dir = temp_dir("e2e");

    let stats = compile_all(&[raw.to_string()], &custom, &dir).expect("compile_all");

    assert_eq!(stats.dns_rules, 4); // ads, allowed(allow), malware, custom
    assert_eq!(stats.browser_rules, 2); // cosmetic + path rule
    assert_eq!(stats.skipped, 1); // ||bad..domain^
    assert_eq!(stats.safari_written, 2);
    assert_eq!(stats.safari_skipped, 0);

    // dns_rules.bin
    let bin = fs::read(dir.join("dns_rules.bin")).expect("dns_rules.bin");
    assert_eq!(&bin[0..4], b"NGB1");

    let m = Matcher::from_bytes(bin).expect("matcher load");
    assert_eq!(
        m.check_domain("ads.example.com").as_deref(),
        Some("ads.example.com")
    );
    assert_eq!(
        m.check_domain("sub.ads.example.com").as_deref(),
        Some("ads.example.com")
    );
    assert_eq!(m.check_domain("allowed.ads.example.com"), None);
    assert_eq!(
        m.check_domain("malware.example.org").as_deref(),
        Some("malware.example.org")
    );
    assert_eq!(
        m.check_domain("custom.example.net").as_deref(),
        Some("custom.example.net")
    );
    assert_eq!(m.check_domain("safe.example.com"), None);
    assert_eq!(
        m.check_domain("SUB.ADS.EXAMPLE.COM").as_deref(),
        Some("ads.example.com")
    );

    // Six valid Safari JSON arrays whose total rule count matches.
    let mut total = 0usize;
    for i in 1..=6 {
        let text = fs::read_to_string(dir.join(format!("blocker_{i}.json"))).expect("json");
        let v: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        total += v.as_array().expect("array").len();
    }
    assert_eq!(total, stats.safari_written);

    // DNR rules for Chromium MV3.
    let dnr_text = fs::read_to_string(dir.join("dnr_rules.json")).expect("dnr_rules.json");
    let dnr: serde_json::Value = serde_json::from_str(&dnr_text).expect("valid dnr json");
    assert!(dnr.is_array());
    assert_eq!(dnr.as_array().unwrap().len(), stats.dnr_written);
    // 4 DNS (block/allow) + 1 path rule (cosmetic skipped).
    assert_eq!(stats.dnr_written, 5);
    assert_eq!(stats.dnr_skipped, 1);

    // Firefox MV2 domain lists.
    let ff_text = fs::read_to_string(dir.join("firefox_domains.json")).expect("firefox_domains");
    let ff: serde_json::Value = serde_json::from_str(&ff_text).expect("valid ff json");
    let block = ff["block"].as_array().unwrap();
    let allow = ff["allow"].as_array().unwrap();
    assert_eq!(block.len(), 3); // ads, malware, custom
    assert_eq!(allow.len(), 1); // allowed.ads.example.com
    assert_eq!(stats.firefox_domains, 4);

    cleanup(&dir);
}

#[test]
fn compile_all_is_idempotent() {
    let raw = "||ads.example.com^\nexample.com##.ad\n".to_string();
    let dir = temp_dir("idempotent");
    let a = compile_all(std::slice::from_ref(&raw), &[], &dir).unwrap();
    let b = compile_all(&[raw], &[], &dir).unwrap();
    assert_eq!(a, b);
    cleanup(&dir);
}

#[test]
fn matcher_open_reads_from_disk() {
    let raw = "||ads.example.com^\n".to_string();
    let dir = temp_dir("open");
    compile_all(&[raw], &[], &dir).unwrap();
    let m = Matcher::open(dir.join("dns_rules.bin")).expect("open");
    assert!(m.check_domain("ads.example.com").is_some());
    assert_eq!(m.check_domain("example.org"), None);
    cleanup(&dir);
}

#[test]
fn ffi_load_check_free_roundtrip() {
    use std::ffi::CString;

    let raw = "||ads.example.com^\n".to_string();
    let dir = temp_dir("ffi");
    compile_all(&[raw], &[], &dir).unwrap();

    let path = CString::new(dir.join("dns_rules.bin").to_str().unwrap()).unwrap();
    unsafe {
        let handle = naeroguard_core::ng_matcher_load(path.as_ptr());
        assert!(!handle.is_null());

        let blocked = CString::new("sub.ads.example.com").unwrap();
        let safe = CString::new("safe.example.org").unwrap();
        assert!(naeroguard_core::ng_matcher_check(handle, blocked.as_ptr()));
        assert!(!naeroguard_core::ng_matcher_check(handle, safe.as_ptr()));

        // NULL / invalid inputs are safe.
        assert!(!naeroguard_core::ng_matcher_check(
            std::ptr::null(),
            blocked.as_ptr()
        ));
        assert!(!naeroguard_core::ng_matcher_check(
            handle,
            std::ptr::null()
        ));
        assert!(naeroguard_core::ng_matcher_load(std::ptr::null()).is_null());

        naeroguard_core::ng_matcher_free(handle);
        naeroguard_core::ng_matcher_free(std::ptr::null_mut());
    }

    // Bad path → NULL.
    let missing = CString::new("/nonexistent/naeroguard/dns_rules.bin").unwrap();
    unsafe {
        assert!(naeroguard_core::ng_matcher_load(missing.as_ptr()).is_null());
    }

    cleanup(&dir);
}
