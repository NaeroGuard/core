//! Export `dnr_rules.json` (+ optional firefox_domains) for web extensions.
//!
//! Usage: cargo run --example export_web -- <output_dir> [list_file ...]
//! With no list files, uses a built-in demo list.

use naeroguard_core::compile_all;
use std::env;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: export_web <output_dir> [list_file ...]");
        std::process::exit(2);
    }
    let out = PathBuf::from(&args[0]);
    let mut lists: Vec<String> = Vec::new();
    if args.len() == 1 {
        lists.push(
            "||ads.example.com^\n@@||allowed.ads.example.com^\n0.0.0.0 malware.example.org\nexample.com##.ad-banner\n||tracker.example.com/pixel?id=\n"
                .to_string(),
        );
    } else {
        for f in &args[1..] {
            lists.push(std::fs::read_to_string(f).expect("read list"));
        }
    }
    let stats = compile_all(&lists, &[], &out).expect("compile_all");
    println!(
        "wrote {} -> dns={} safari={} dnr={} (rulesets={}, skipped dnr={}) firefox={} (urlRules={})",
        out.display(),
        stats.dns_rules,
        stats.safari_written,
        stats.dnr_written,
        stats.dnr_rulesets,
        stats.dnr_skipped,
        stats.firefox_domains,
        stats.firefox_url_rules
    );
}
