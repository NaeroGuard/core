//! Zero-copy reader for the compiled binary trie (`dns_rules.bin`).
//!
//! The file is memory-mapped (`memmap2`) and walked in place — no heap copy
//! of the rule set is ever made, which keeps the iOS NetworkExtension well
//! under its 15 MB RAM budget.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fs::File;
use std::path::Path;

use memmap2::Mmap;

use crate::compiler::{
    EDGE_SIZE, FLAG_ALLOW, FLAG_BLOCK, HEADER_SIZE, MAGIC, NODE_SIZE, VERSION,
};
use crate::CoreError;

enum Backing {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl Backing {
    fn bytes(&self) -> &[u8] {
        match self {
            Backing::Mmap(m) => m,
            Backing::Owned(v) => v,
        }
    }
}

/// Memory-mapped DNS matcher over a `dns_rules.bin` image.
pub struct Matcher {
    data: Backing,
    nodes_off: usize,
    edges_off: usize,
    pool_off: usize,
    node_count: u32,
    edge_count: u32,
    pool_len: u32,
}

impl Matcher {
    /// Open and validate a binary image from disk (mmap'd read-only).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let file = File::open(path)?;
        // SAFETY: the mapping is read-only; all accesses are bounds-checked
        // against the validated layout before use.
        let mmap = unsafe { Mmap::map(&file)? };
        Self::from_backing(Backing::Mmap(mmap))
    }

    /// Load a binary image from an in-memory buffer (tests / small files).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, CoreError> {
        Self::from_backing(Backing::Owned(bytes))
    }

    fn from_backing(data: Backing) -> Result<Self, CoreError> {
        let bytes = data.bytes();
        let header = bytes
            .get(..HEADER_SIZE)
            .ok_or_else(|| CoreError::Format("file too small".into()))?;
        if header[0..4] != MAGIC {
            return Err(CoreError::Format("bad magic".into()));
        }
        let version = read_u32(header, 4)?;
        if version != VERSION {
            return Err(CoreError::Format(format!("unsupported version {version}")));
        }
        let node_count = read_u32(header, 8)?;
        let edge_count = read_u32(header, 12)?;
        let pool_len = read_u32(header, 16)?;
        if node_count == 0 {
            return Err(CoreError::Format("missing root node".into()));
        }

        let nodes_bytes = (node_count as usize)
            .checked_mul(NODE_SIZE)
            .ok_or_else(overflow)?;
        let edges_bytes = (edge_count as usize)
            .checked_mul(EDGE_SIZE)
            .ok_or_else(overflow)?;
        let nodes_off = HEADER_SIZE;
        let edges_off = nodes_off
            .checked_add(nodes_bytes)
            .ok_or_else(overflow)?;
        let pool_off = edges_off
            .checked_add(edges_bytes)
            .ok_or_else(overflow)?;
        let end = pool_off
            .checked_add(pool_len as usize)
            .ok_or_else(overflow)?;
        if end != bytes.len() {
            return Err(CoreError::Format(format!(
                "length mismatch: expected {end}, got {}",
                bytes.len()
            )));
        }

        let matcher = Matcher {
            data,
            nodes_off,
            edges_off,
            pool_off,
            node_count,
            edge_count,
            pool_len,
        };
        matcher.validate()?;
        Ok(matcher)
    }

    /// Check every node/edge index and label range (called once at load).
    fn validate(&self) -> Result<(), CoreError> {
        let bytes = self.data.bytes();
        for i in 0..self.node_count as usize {
            let n_off = self.nodes_off + i * NODE_SIZE;
            let start = read_u32(bytes, n_off)?;
            let count = read_u32(bytes, n_off + 4)?;
            let sum = start.checked_add(count).ok_or_else(overflow)?;
            if sum > self.edge_count {
                return Err(CoreError::Format(format!("node {i} edge range out of bounds")));
            }
            for e in start..sum {
                let e_off = self.edges_off + e as usize * EDGE_SIZE;
                let label_off = read_u32(bytes, e_off)? as usize;
                let label_len = read_u32(bytes, e_off + 4)? as usize;
                let child = read_u32(bytes, e_off + 8)?;
                if child >= self.node_count {
                    return Err(CoreError::Format(format!("edge {e} child out of bounds")));
                }
                let end = label_off.checked_add(label_len).ok_or_else(overflow)?;
                if end > self.pool_len as usize {
                    return Err(CoreError::Format(format!("edge {e} label out of bounds")));
                }
            }
        }
        Ok(())
    }

    /// Look up `domain` (case-insensitive, optional trailing dot).
    ///
    /// Returns `Some(matched_rule_domain)` when a block rule applies: the
    /// shortest suffix that matched (e.g. query `sub.ads.example.com` against
    /// rule `ads.example.com` yields `"ads.example.com"`). An allow/exception
    /// rule anywhere on the walked path suppresses the match, deeper
    /// exceptions win over shallower blocks.
    pub fn check_domain(&self, domain: &str) -> Option<String> {
        let trimmed = domain.trim_end_matches('.');
        if trimmed.is_empty() || !trimmed.is_ascii() {
            return None;
        }
        let lower = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            Cow::Borrowed(trimmed)
        };

        let mut node = 0u32;
        let mut matched: Option<String> = None;
        let mut walked: Vec<&str> = Vec::new();

        for label in lower.split('.').rev() {
            if label.is_empty() {
                return None;
            }
            let (start, count) = self.node_edges(node)?;
            let mut lo = start;
            let mut hi = start + count;
            let mut found = None;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let (label_off, label_len, child) = self.edge_at(mid)?;
                let pool = self.pool_slice(label_off, label_len)?;
                match label.as_bytes().cmp(pool) {
                    Ordering::Less => hi = mid,
                    Ordering::Greater => lo = mid + 1,
                    Ordering::Equal => {
                        found = Some(child);
                        break;
                    }
                }
            }
            let child = match found {
                Some(c) => c,
                // No further edge: the query diverges from every rule. Any
                // block suffix already walked still applies.
                None => break,
            };
            walked.push(label);
            node = child;
            let flags = self.node_flags(node)?;
            if flags & FLAG_ALLOW != 0 {
                return None;
            }
            if flags & FLAG_BLOCK != 0 && matched.is_none() {
                matched = Some(walked.iter().rev().copied().collect::<Vec<_>>().join("."));
            }
        }
        matched
    }

    fn node_edges(&self, node: u32) -> Option<(u32, u32)> {
        let bytes = self.data.bytes();
        let off = self.nodes_off + node as usize * NODE_SIZE;
        let start = read_u32(bytes, off).ok()?;
        let count = read_u32(bytes, off + 4).ok()?;
        Some((start, count))
    }

    fn node_flags(&self, node: u32) -> Option<u32> {
        let bytes = self.data.bytes();
        let off = self.nodes_off + node as usize * NODE_SIZE;
        read_u32(bytes, off + 8).ok()
    }

    fn edge_at(&self, idx: u32) -> Option<(u32, u32, u32)> {
        let bytes = self.data.bytes();
        let off = self.edges_off + idx as usize * EDGE_SIZE;
        let label_off = read_u32(bytes, off).ok()?;
        let label_len = read_u32(bytes, off + 4).ok()?;
        let child = read_u32(bytes, off + 8).ok()?;
        Some((label_off, label_len, child))
    }

    fn pool_slice(&self, off: u32, len: u32) -> Option<&[u8]> {
        let bytes = self.data.bytes();
        let start = self.pool_off + off as usize;
        bytes.get(start..start + len as usize)
    }
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, CoreError> {
    let s = bytes
        .get(off..off + 4)
        .ok_or_else(|| CoreError::Format("truncated read".into()))?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(s);
    Ok(u32::from_le_bytes(arr))
}

fn overflow() -> CoreError {
    CoreError::Format("size overflow".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile;
    use crate::splitter::DnsRule;

    fn rule(domain: &str, exception: bool) -> DnsRule {
        DnsRule {
            domain: domain.to_string(),
            exception,
        }
    }

    fn matcher(rules: &[DnsRule]) -> Matcher {
        Matcher::from_bytes(compile(rules).expect("compile")).expect("load")
    }

    #[test]
    fn blocks_exact_domain() {
        let m = matcher(&[rule("ads.example.com", false)]);
        assert_eq!(
            m.check_domain("ads.example.com").as_deref(),
            Some("ads.example.com")
        );
    }

    #[test]
    fn blocks_subdomains_of_rule() {
        let m = matcher(&[rule("ads.example.com", false)]);
        assert_eq!(
            m.check_domain("sub.ads.example.com").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            m.check_domain("a.b.ads.example.com").as_deref(),
            Some("ads.example.com")
        );
    }

    #[test]
    fn parent_of_rule_not_blocked() {
        let m = matcher(&[rule("ads.example.com", false)]);
        assert_eq!(m.check_domain("example.com"), None);
        assert_eq!(m.check_domain("com"), None);
    }

    #[test]
    fn unrelated_domain_not_blocked() {
        let m = matcher(&[rule("ads.example.com", false)]);
        assert_eq!(m.check_domain("safe.example.org"), None);
        assert_eq!(m.check_domain("badads.example.com"), None);
    }

    #[test]
    fn case_insensitive_and_trailing_dot() {
        let m = matcher(&[rule("ads.example.com", false)]);
        assert_eq!(
            m.check_domain("SUB.ADS.Example.COM.").as_deref(),
            Some("ads.example.com")
        );
    }

    #[test]
    fn exception_suppresses_block_on_path() {
        let m = matcher(&[
            rule("ads.example.com", false),
            rule("allowed.ads.example.com", true),
        ]);
        assert_eq!(m.check_domain("allowed.ads.example.com"), None);
        assert_eq!(m.check_domain("x.allowed.ads.example.com"), None);
        // Sibling queries still blocked.
        assert_eq!(
            m.check_domain("other.ads.example.com").as_deref(),
            Some("ads.example.com")
        );
    }

    #[test]
    fn shallow_exception_covers_deeper_block() {
        let m = matcher(&[rule("example.com", true), rule("ads.example.com", false)]);
        assert_eq!(m.check_domain("ads.example.com"), None);
        assert_eq!(m.check_domain("example.com"), None);
        assert_eq!(m.check_domain("other.example.org"), None);
    }

    #[test]
    fn allow_wins_when_both_flags_on_same_node() {
        let m = matcher(&[rule("example.com", false), rule("example.com", true)]);
        assert_eq!(m.check_domain("example.com"), None);
    }

    #[test]
    fn empty_and_invalid_queries() {
        let m = matcher(&[rule("ads.example.com", false)]);
        assert_eq!(m.check_domain(""), None);
        assert_eq!(m.check_domain("."), None);
        assert_eq!(m.check_domain("ads..example.com"), None);
        assert_eq!(m.check_domain(".ads.example.com"), None);
        assert_eq!(m.check_domain("exämple.com"), None);
    }

    #[test]
    fn binary_search_across_many_siblings() {
        let domains: Vec<String> = (0..50)
            .map(|i| format!("host{i:02}.example.com"))
            .collect();
        let rules: Vec<DnsRule> = domains
            .iter()
            .map(|d| rule(d, false))
            .collect();
        let m = matcher(&rules);
        for d in &domains {
            assert_eq!(m.check_domain(d).as_deref(), Some(d.as_str()), "query {d}");
        }
        assert_eq!(m.check_domain("host50.example.com"), None);
        assert_eq!(m.check_domain("host000.example.com"), None);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = compile(&[rule("a.example.com", false)]).unwrap();
        bytes[0] = b'X';
        assert!(Matcher::from_bytes(bytes).is_err());
    }

    #[test]
    fn rejects_truncated_file() {
        let bytes = compile(&[rule("a.example.com", false)]).unwrap();
        let truncated = bytes[..bytes.len() - 3].to_vec();
        assert!(Matcher::from_bytes(truncated).is_err());
        assert!(Matcher::from_bytes(vec![0u8; 4]).is_err());
    }

    #[test]
    fn rejects_bad_version() {
        let mut bytes = compile(&[rule("a.example.com", false)]).unwrap();
        bytes[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(Matcher::from_bytes(bytes).is_err());
    }

    #[test]
    fn rejects_corrupt_child_index() {
        let mut bytes = compile(&[rule("a.example.com", false)]).unwrap();
        // Corrupt the child pointer of the first edge (edge table follows nodes).
        let node_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let child_off = HEADER_SIZE + node_count * NODE_SIZE + 8;
        bytes[child_off..child_off + 4].copy_from_slice(&9999u32.to_le_bytes());
        assert!(Matcher::from_bytes(bytes).is_err());
    }

    #[test]
    fn rejects_empty_ruleset_image_only_if_header_broken() {
        // A valid empty ruleset (root only) loads fine and matches nothing.
        let m = Matcher::from_bytes(compile(&[]).unwrap()).unwrap();
        assert_eq!(m.check_domain("example.com"), None);
    }
}
