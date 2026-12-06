//! Finds pointer chains from static addresses to a target by searching backwards from it.

use std::collections::HashSet;

use std::sync::Arc;

use crate::error::{Error, Result};
use crate::progress::{self, Progress};
use crate::scan::{Scope, read_region, region_bytes};
use crate::{Expr, PAGE, Process, decode_ptr, module_offset};

/// Settings for [`Process::pointer_scan`].
#[derive(Clone, Debug)]
pub struct PtrScanOptions {
    /// Most pointers to follow.
    pub depth: usize,
    /// Largest offset after each pointer.
    pub max_offset: usize,
    /// Where pointers may be stored.
    ///
    /// Statics live in writable `.data` and `.bss`.
    pub scope: Scope,
    /// Most chains to return.
    pub limit: usize,
    /// Counts bytes read and lets another thread cancel, which keeps the chains found so far.
    pub progress: Option<Arc<Progress>>,
}

impl Default for PtrScanOptions {
    fn default() -> Self {
        // Four levels and one page of offset find most chains while the search stays fast.
        PtrScanOptions {
            depth: 4,
            max_offset: PAGE,
            scope: Scope::Writable,
            // More chains than this are too many to verify by hand.
            limit: 10_000,
            progress: None,
        }
    }
}

/// A location on a path to the target.
///
/// `[addr] + off` is the parent's address, and the target has no parent.
struct Node {
    addr: usize,
    off: usize,
    parent: Option<usize>,
}

impl Process {
    /// Returns chains from module-relative statics to `target`, shortest first.
    ///
    /// Each level is one pass over memory that keeps only pointers landing near the frontier.
    /// Memory use therefore follows the search, not the number of pointers in the target.
    /// A cancelled scan returns the chains found so far.
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the process is out of reach, or [`Error::NoModule`] for a missing scope module.
    pub fn pointer_scan(&self, target: usize, opts: &PtrScanOptions) -> Result<Vec<Expr>> {
        let mut paths = Vec::new();
        match self.pointer_scan_into(target, opts, &mut paths) {
            Ok(()) | Err(Error::Cancelled) => Ok(paths),
            Err(e) => Err(e),
        }
    }

    fn pointer_scan_into(
        &self,
        target: usize,
        opts: &PtrScanOptions,
        paths: &mut Vec<Expr>,
    ) -> Result<()> {
        let progress = opts.progress.as_deref();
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
        progress::start(progress, region_bytes(&regions).saturating_mul(opts.depth));
        for _ in 0..opts.depth {
            if frontier.is_empty() {
                break;
            }
            // Sorted so each pointer finds the frontier addresses it reaches by binary search.
            let mut keys: Vec<(usize, usize)> =
                frontier.iter().map(|&n| (nodes[n].addr, n)).collect();
            keys.sort_unstable();
            let (lowest, highest) = (keys[0].0, keys[keys.len() - 1].0);
            let hits = self.par_regions(&regions, |r| {
                let mut hits = Vec::new();
                read_region(self, r.start, r.end, progress, |base, buf| {
                    for (i, b) in buf.chunks_exact(size).enumerate() {
                        let v = decode_ptr(b);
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
                // A shorter path already reached it.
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
                        paths.push(chain(&nodes, id, md.name().into_owned(), off));
                        if paths.len() >= opts.limit {
                            progress::finish(progress);
                            return Ok(());
                        }
                    }
                    None => next.push(id),
                }
            }
            frontier = next;
        }
        progress::finish(progress);
        Ok(())
    }
}

/// Builds the chain from the static at `module+off` down the parents of node `id`.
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
