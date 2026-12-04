//! Finds pointer chains from static addresses to a target by searching backwards from it.

use std::collections::HashSet;

use crate::error::Result;
use crate::scan::{Scope, read_region};
use crate::{Expr, Process, module_offset};

#[derive(Clone, Debug)]
pub struct PtrScanOptions {
    /// Most pointers to follow.
    pub depth: usize,
    /// Largest offset after each pointer.
    pub max_offset: usize,
    /// Where pointers may be stored. Statics live in writable `.data`/`.bss`.
    pub scope: Scope,
    pub limit: usize,
}

impl Default for PtrScanOptions {
    fn default() -> Self {
        PtrScanOptions {
            depth: 4,
            max_offset: 0x1000,
            scope: Scope::Writable,
            limit: 10_000,
        }
    }
}

/// `[addr] + off` is the parent's address. The target has no parent.
struct Node {
    addr: usize,
    off: usize,
    parent: Option<usize>,
}

impl Process {
    /// Chains from module-relative statics to `target`, shortest first. Each level is one pass over memory that keeps only pointers landing near the frontier, so memory use follows the search, not the number of pointers in the target.
    pub fn pointer_scan(&self, target: usize, opts: &PtrScanOptions) -> Result<Vec<Expr>> {
        let mods = self.modules()?;
        let regions = self.scope_regions(&opts.scope)?;
        let size = self.ptr_size;
        let mut nodes = vec![Node {
            addr: target,
            off: 0,
            parent: None,
        }];
        let mut frontier = vec![0];
        let mut seen = HashSet::from([target]);
        let mut paths = Vec::new();
        for _ in 0..opts.depth {
            if frontier.is_empty() {
                break;
            }
            // sorted so each pointer finds the frontier addresses it reaches by binary search
            let mut keys: Vec<(usize, usize)> =
                frontier.iter().map(|&n| (nodes[n].addr, n)).collect();
            keys.sort_unstable();
            let (lowest, highest) = (keys[0].0, keys[keys.len() - 1].0);
            let hits = self.par_regions(&regions, |r| {
                let mut hits = Vec::new();
                read_region(self, r.start, r.end, |base, buf| {
                    for (i, b) in buf.chunks_exact(size).enumerate() {
                        let v = match size {
                            4 => u32::from_ne_bytes(b.try_into().unwrap()) as usize,
                            _ => u64::from_ne_bytes(b.try_into().unwrap()) as usize,
                        };
                        let reach = v.saturating_add(opts.max_offset);
                        if v > highest || reach < lowest {
                            continue;
                        }
                        let lo = keys.partition_point(|&(a, _)| a < v);
                        let hi = keys.partition_point(|&(a, _)| a <= reach);
                        hits.extend(
                            keys[lo..hi]
                                .iter()
                                .map(|&(a, n)| (base + i * size, a - v, n)),
                        );
                    }
                    Ok(())
                })?;
                Ok(hits)
            })?;
            let mut next = Vec::new();
            for (loc, off, parent) in hits {
                // already reached by a shorter path
                if !seen.insert(loc) {
                    continue;
                }
                nodes.push(Node {
                    addr: loc,
                    off,
                    parent: Some(parent),
                });
                let id = nodes.len() - 1;
                match module_offset(&mods, loc) {
                    Some((md, off)) => {
                        paths.push(chain(&nodes, id, md.name(), off));
                        if paths.len() >= opts.limit {
                            return Ok(paths);
                        }
                    }
                    None => next.push(id),
                }
            }
            frontier = next;
        }
        Ok(paths)
    }
}

fn chain(nodes: &[Node], id: usize, module: String, off: usize) -> Expr {
    let mut offsets = Vec::new();
    let mut n = Some(id);
    while let Some(i) = n {
        if nodes[i].parent.is_none() {
            break;
        }
        offsets.push(nodes[i].off);
        n = nodes[i].parent;
    }
    let start = Expr::Add(Box::new(Expr::Module(module)), Box::new(Expr::Num(off)));
    Expr::chain(start, &offsets)
}
