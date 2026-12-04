//! Compiles the DNS bucket into a compact, flat binary trie (`dns_rules.bin`).
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! header  (24 bytes): magic "NGB1" | u32 version | u32 node_count
//!                     | u32 edge_count | u32 pool_len | u32 reserved
//! nodes   (16 bytes each): u32 edge_start | u32 edge_count | u32 flags | u32 pad
//! edges   (12 bytes each): u32 label_off | u32 label_len | u32 child
//!                         (sorted by label bytes within each node)
//! pool: concatenated label bytes
//! ```
//!
//! Domains are stored with labels in reverse order (TLD first), so a lookup
//! walks `com → example → ads` for `ads.example.com`.

use std::collections::{BTreeMap, HashMap};

use crate::splitter::DnsRule;
use crate::CoreError;

pub(crate) const MAGIC: [u8; 4] = *b"NGB1";
pub(crate) const VERSION: u32 = 1;
pub(crate) const HEADER_SIZE: usize = 24;
pub(crate) const NODE_SIZE: usize = 16;
pub(crate) const EDGE_SIZE: usize = 12;

pub(crate) const FLAG_BLOCK: u32 = 1;
pub(crate) const FLAG_ALLOW: u32 = 2;

struct BuildNode {
    /// Sorted by label (BTreeMap) so serialized edges are binary-searchable.
    children: BTreeMap<String, usize>,
    flags: u32,
}

/// Compile DNS rules into the flat binary trie representation.
pub fn compile(rules: &[DnsRule]) -> Result<Vec<u8>, CoreError> {
    let mut nodes = vec![BuildNode {
        children: BTreeMap::new(),
        flags: 0,
    }];

    for rule in rules {
        let domain = rule.domain.trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = domain.split('.').collect();
        if labels.iter().any(|l| l.is_empty()) {
            return Err(CoreError::Format(format!(
                "invalid domain in rule: {:?}",
                rule.domain
            )));
        }
        let mut cur = 0usize;
        for label in labels.into_iter().rev() {
            let next = if let Some(&idx) = nodes[cur].children.get(label) {
                idx
            } else {
                nodes.push(BuildNode {
                    children: BTreeMap::new(),
                    flags: 0,
                });
                let idx = nodes.len() - 1;
                nodes[cur].children.insert(label.to_string(), idx);
                idx
            };
            cur = next;
        }
        nodes[cur].flags |= if rule.exception {
            FLAG_ALLOW
        } else {
            FLAG_BLOCK
        };
    }

    serialize(&nodes)
}

fn serialize(nodes: &[BuildNode]) -> Result<Vec<u8>, CoreError> {
    let node_count = u32_len(nodes.len())?;
    let mut edge_start = Vec::with_capacity(nodes.len());
    let mut edge_counts = Vec::with_capacity(nodes.len());
    let mut edges: Vec<(u32, u32, u32)> = Vec::new(); // (label_off, label_len, child)
    let mut pool: Vec<u8> = Vec::new();
    let mut pool_map: HashMap<String, u32> = HashMap::new();

    for node in nodes {
        edge_start.push(u32_len(edges.len())?);
        edge_counts.push(u32_len(node.children.len())?);
        for (label, &child) in &node.children {
            let label_off = match pool_map.get(label) {
                Some(&off) => off,
                None => {
                    let off = u32_len(pool.len())?;
                    pool.extend_from_slice(label.as_bytes());
                    pool_map.insert(label.clone(), off);
                    off
                }
            };
            edges.push((label_off, u32_len(label.len())?, u32_len(child)?));
        }
    }

    let edge_count = u32_len(edges.len())?;
    let pool_len = u32_len(pool.len())?;

    let nodes_bytes = nodes
        .len()
        .checked_mul(NODE_SIZE)
        .ok_or_else(|| CoreError::Format("node table overflows address space".into()))?;
    let edges_bytes = edges
        .len()
        .checked_mul(EDGE_SIZE)
        .ok_or_else(|| CoreError::Format("edge table overflows address space".into()))?;
    let total = HEADER_SIZE
        .checked_add(nodes_bytes)
        .and_then(|t| t.checked_add(edges_bytes))
        .and_then(|t| t.checked_add(pool.len()))
        .ok_or_else(|| CoreError::Format("binary image overflows address space".into()))?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&node_count.to_le_bytes());
    out.extend_from_slice(&edge_count.to_le_bytes());
    out.extend_from_slice(&pool_len.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved

    for (i, node) in nodes.iter().enumerate() {
        out.extend_from_slice(&edge_start[i].to_le_bytes());
        out.extend_from_slice(&edge_counts[i].to_le_bytes());
        out.extend_from_slice(&node.flags.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // pad
    }

    for (label_off, label_len, child) in &edges {
        out.extend_from_slice(&label_off.to_le_bytes());
        out.extend_from_slice(&label_len.to_le_bytes());
        out.extend_from_slice(&child.to_le_bytes());
    }

    out.extend_from_slice(&pool);
    Ok(out)
}

fn u32_len(n: usize) -> Result<u32, CoreError> {
    u32::try_from(n).map_err(|_| CoreError::Format("value exceeds u32 capacity".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(domain: &str, exception: bool) -> DnsRule {
        DnsRule {
            domain: domain.to_string(),
            exception,
        }
    }

    #[test]
    fn compiles_and_has_magic() {
        let bytes = compile(&[rule("ads.example.com", false)]).unwrap();
        assert_eq!(&bytes[0..4], &MAGIC);
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        assert_eq!(version, VERSION);
        let node_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        // root + com + example + ads
        assert_eq!(node_count, 4);
    }

    #[test]
    fn shared_prefixes_share_nodes() {
        let a = compile(&[rule("a.example.com", false)]).unwrap();
        let b = compile(&[
            rule("a.example.com", false),
            rule("b.example.com", false),
        ])
        .unwrap();
        // Only one extra leaf node for `b`.
        let nodes = |bytes: &[u8]| u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        assert_eq!(nodes(&b) - nodes(&a), 1);
    }

    #[test]
    fn empty_ruleset_still_has_root() {
        let bytes = compile(&[]).unwrap();
        let node_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        assert_eq!(node_count, 1);
    }

    #[test]
    fn block_and_allow_flags_on_same_domain() {
        let bytes = compile(&[rule("example.com", false), rule("example.com", true)]).unwrap();
        // root + com + example
        let node_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let last_node = HEADER_SIZE + (node_count - 1) * NODE_SIZE;
        let flags = u32::from_le_bytes(bytes[last_node + 8..last_node + 12].try_into().unwrap());
        assert_eq!(flags, FLAG_BLOCK | FLAG_ALLOW);
    }
}
