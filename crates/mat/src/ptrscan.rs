//! Pointer scanning: find chains `[[module+a]+b]+c` that lead from a static address to a target.
//!
//! One pass over memory records every pointer that points into readable memory, sorted by value.
//! A breadth-first search then walks backwards from the target: at each level, every pointer
//! whose value is at most `max_offset` below a frontier address is a way to reach it. A pointer
//! stored inside a module image is a static root and ends a path; others become the next
//! frontier.

use std::collections::HashSet;

use crate::error::Result;
use crate::scan::{Scope, read_region};
use crate::{Expr, Process, module_offset};

#[derive(Clone, Debug)]
pub struct PtrScanOptions {
    /// Most pointers to follow from the static root to the target.
    pub depth: usize,
    /// Largest offset added after each pointer.
    pub max_offset: usize,
    /// Where pointers may be stored (writable memory by default: statics live in `.data`/`.bss`).
    pub scope: Scope,
    /// Stop after this many paths.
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

/// A step of the search: `[addr] + off` is the parent's address. The root (the target) has no
/// parent.
struct Node {
    addr: usize,
    off: usize,
    parent: Option<usize>,
}

impl Process {
    /// Every pointer-aligned pointer in `scope` whose value lies in readable memory, as
    /// (value, location) sorted by value.
    pub(crate) fn pointer_map(&self, scope: &Scope) -> Result<Vec<(usize, usize)>> {
        let mut readable: Vec<(usize, usize)> = self
            .readable_regions()?
            .iter()
            .map(|r| (r.start, r.end))
            .collect();
        readable.sort_unstable();
        let points_into_memory = |v: usize| {
            let i = readable.partition_point(|&(start, _)| start <= v);
            i > 0 && v < readable[i - 1].1
        };
        let size = self.ptr_size;
        let regions = self.scope_regions(scope)?;
        let mut map = self.par_regions(&regions, |r| {
            let mut hits = Vec::new();
            read_region(self, r.start, r.end, |base, buf| {
                for (i, b) in buf.chunks_exact(size).enumerate() {
                    let v = match size {
                        4 => u32::from_ne_bytes(b.try_into().unwrap()) as usize,
                        _ => u64::from_ne_bytes(b.try_into().unwrap()) as usize,
                    };
                    if points_into_memory(v) {
                        hits.push((v, base + i * size));
                    }
                }
                Ok(())
            })?;
            Ok(hits)
        })?;
        map.sort_unstable();
        Ok(map)
    }

    /// Pointer chains from a module-relative static address to `target`, shortest first.
    pub fn pointer_scan(&self, target: usize, opts: &PtrScanOptions) -> Result<Vec<Expr>> {
        let map = self.pointer_map(&opts.scope)?;
        let mods = self.modules()?;
        let mut nodes = vec![Node {
            addr: target,
            off: 0,
            parent: None,
        }];
        let mut frontier = vec![0];
        let mut seen = HashSet::from([target]);
        let mut paths = Vec::new();
        for _ in 0..opts.depth {
            let mut next = Vec::new();
            for &n in &frontier {
                let addr = nodes[n].addr;
                let lo = map.partition_point(|&(v, _)| v < addr.saturating_sub(opts.max_offset));
                let hi = map.partition_point(|&(v, _)| v <= addr);
                for &(value, loc) in &map[lo..hi] {
                    // a location already reached by a shorter path only adds longer copies of it
                    if !seen.insert(loc) {
                        continue;
                    }
                    nodes.push(Node {
                        addr: loc,
                        off: addr - value,
                        parent: Some(n),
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
            }
            frontier = next;
        }
        Ok(paths)
    }
}

/// `[[module+off]+o1]+o2…` for the static root `nodes[id]`.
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
