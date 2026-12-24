//! Finds pointer chains from static addresses to a target by searching backwards from it.

use std::collections::HashSet;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use crate::error::{Error, Result};
use crate::progress::{self, Progress};
use crate::scan::{Scope, exceeds, read_region, region_bytes};
use crate::{Expr, Module, PAGE, Process, Region, decode_ptr, module_offset};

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
    /// Most pointers to hold in memory before failing with [`Error::TooManyPointers`].
    pub max_pointers: usize,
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
            // Ten million pointers with their nodes stay under a gigabyte.
            max_pointers: 10_000_000,
            progress: None,
        }
    }
}

/// A pointer from a location to `off` bytes before node `parent`.
#[derive(Clone, Copy)]
struct Link {
    off: usize,
    parent: usize,
}

/// A location on a path to the target.
struct Node {
    addr: usize,
    /// Its links in [`Graph::links`], nearest offset first, and none for the target.
    links: Range<usize>,
}

/// Every location found so far and how each leads to the target.
///
/// A link always leads to a node one level closer, so no path loops.
struct Graph {
    nodes: Vec<Node>,
    links: Vec<Link>,
    seen: HashSet<usize>,
}

impl Graph {
    fn new(target: usize) -> Self {
        Graph {
            nodes: vec![Node {
                addr: target,
                links: 0..0,
            }],
            links: Vec::new(),
            seen: HashSet::from([target]),
        }
    }

    /// Adds one level of pointers, sorted by location, and returns its new nodes.
    ///
    /// A location a shorter path reached is left out, but every equally short path to one is kept.
    fn add_level(&mut self, found: Vec<(usize, Link)>) -> Range<usize> {
        let first = self.nodes.len();
        for (addr, link) in found {
            let end = self.links.len();
            match self.nodes[first..].last_mut() {
                Some(node) if node.addr == addr => node.links.end = end + 1,
                _ if self.seen.insert(addr) => self.nodes.push(Node {
                    addr,
                    links: end..end + 1,
                }),
                _ => continue,
            }
            self.links.push(link);
        }
        first..self.nodes.len()
    }

    /// Returns the offsets of every path from node `start` to the target.
    fn paths(&self, start: usize) -> Paths<'_> {
        Paths {
            graph: self,
            start,
            picks: Some(Vec::new()),
        }
    }
}

/// Iterates over the paths from one node to the target, nearest offsets first.
struct Paths<'a> {
    graph: &'a Graph,
    start: usize,
    /// Which link the next path takes at each step, the first where unset, or `None` when done.
    picks: Option<Vec<usize>>,
}

impl Iterator for Paths<'_> {
    type Item = Vec<usize>;

    fn next(&mut self) -> Option<Vec<usize>> {
        let picks = self.picks.as_mut()?;
        let (mut offsets, mut last_choice) = (Vec::new(), None);
        let mut links = self.graph.nodes[self.start].links.clone();
        while !links.is_empty() {
            let step = offsets.len();
            let pick = picks.get(step).copied().unwrap_or(0);
            if pick + 1 < links.len() {
                last_choice = Some((step, pick + 1));
            }
            let link = self.graph.links[links.start + pick];
            offsets.push(link.off);
            links = self.graph.nodes[link.parent].links.clone();
        }
        match last_choice {
            // The steps after the changed one start over at their first link.
            Some((step, pick)) => {
                picks.resize(step, 0);
                picks.push(pick);
            }
            None => self.picks = None,
        }
        Some(offsets)
    }
}

impl Process {
    /// Returns chains from module-relative statics to `target`, shortest first.
    ///
    /// Each level is one pass over memory that keeps only pointers landing near the frontier.
    /// Memory use therefore follows the search, not the number of pointers in the target.
    /// Among equally long chains, each static's nearest one comes first, then the others.
    /// A cancelled scan returns the chains found so far.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooManyPointers`] when a level finds more than `opts.max_pointers`, a fatal error when the process is out of reach, or [`Error::NoModule`] for a missing scope module.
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
        // The last level can only end in a static, so the heap is not read for it.
        let images: Vec<Region> = (regions.iter())
            .filter(|r| mods.iter().any(|md| r.start < md.end && md.base < r.end))
            .cloned()
            .collect();
        let mut graph = Graph::new(target);
        let mut frontier = vec![0];
        let found = AtomicUsize::new(0);
        let heap_passes = region_bytes(&regions).saturating_mul(opts.depth.saturating_sub(1));
        progress::start(progress, heap_passes.saturating_add(region_bytes(&images)));
        for level in 1..=opts.depth {
            if frontier.is_empty() {
                break;
            }
            // Sorted so each pointer finds the frontier addresses it reaches by binary search.
            let mut keys: Vec<(usize, usize)> =
                (frontier.iter().map(|&n| (graph.nodes[n].addr, n))).collect();
            keys.sort_unstable();
            let is_last = level == opts.depth;
            let search = Level {
                keys: &keys,
                statics: is_last.then_some(mods.as_slice()),
                found: &found,
                level,
            };
            let hits = self.pointers_to(&search, if is_last { &images } else { &regions }, opts)?;
            let (statics, heap): (Vec<usize>, Vec<usize>) = (graph.add_level(hits))
                .partition(|&n| module_offset(&mods, graph.nodes[n].addr).is_some());
            if add_chains(&graph, &statics, &mods, opts.limit, paths) {
                break;
            }
            frontier = heap;
        }
        progress::finish(progress);
        Ok(())
    }

    /// Returns every pointer in `regions` that reaches one of the level's keys, sorted by location.
    fn pointers_to(
        &self,
        search: &Level<'_>,
        regions: &[Region],
        opts: &PtrScanOptions,
    ) -> Result<Vec<(usize, Link)>> {
        let (size, keys) = (self.ptr_size, search.keys);
        let (lowest, highest) = (keys[0].0, keys[keys.len() - 1].0);
        self.par_regions(regions, |r| {
            let mut hits = Vec::new();
            read_region(
                self,
                r.start,
                r.end,
                opts.progress.as_deref(),
                |base, buf| {
                    for (i, b) in buf.chunks_exact(size).enumerate() {
                        let v = decode_ptr(b);
                        let reach = v.saturating_add(opts.max_offset);
                        if v > highest || reach < lowest {
                            continue;
                        }
                        let lo = keys.partition_point(|&(a, _)| a < v);
                        let hi = keys.partition_point(|&(a, _)| a <= reach);
                        let at = base + i * size;
                        let skip = |mods| module_offset(mods, at).is_none();
                        if lo == hi || search.statics.is_some_and(skip) {
                            continue;
                        }
                        if exceeds(search.found, hi - lo, opts.max_pointers) {
                            return Err(Error::TooManyPointers {
                                limit: opts.max_pointers,
                                level: search.level,
                            });
                        }
                        hits.extend(keys[lo..hi].iter().map(|&(a, parent)| {
                            let off = a - v;
                            (at, Link { off, parent })
                        }));
                    }
                    Ok(())
                },
            )?;
            Ok(hits)
        })
    }
}

/// What one pass over memory looks for.
struct Level<'a> {
    /// The frontier's (address, node) pairs, sorted.
    keys: &'a [(usize, usize)],
    /// The modules a pointer must be stored in, when only statics count.
    statics: Option<&'a [Module]>,
    /// Pointers kept so far by the whole scan.
    found: &'a AtomicUsize,
    /// How many pointers the paths of this level follow.
    level: usize,
}

/// Appends the chains that start at `statics` and returns whether `paths` reached `limit`.
///
/// Each static's nearest chain comes first, so many paths through one static don't crowd out the rest.
fn add_chains(
    graph: &Graph,
    statics: &[usize],
    mods: &[Module],
    limit: usize,
    paths: &mut Vec<Expr>,
) -> bool {
    let nearest = (statics.iter()).flat_map(|&n| graph.paths(n).take(1).map(move |o| (n, o)));
    let others = (statics.iter()).flat_map(|&n| graph.paths(n).skip(1).map(move |o| (n, o)));
    for (n, offsets) in nearest.chain(others) {
        if let Some((md, off)) = module_offset(mods, graph.nodes[n].addr) {
            let module = Expr::Module(md.name().into_owned());
            let start = Expr::Add(Box::new(module), Box::new(Expr::Num(off)));
            paths.push(Expr::chain(start, &offsets));
            if paths.len() >= limit {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(off: usize, parent: usize) -> Link {
        Link { off, parent }
    }

    #[test]
    fn keeps_every_equally_short_path_and_no_longer_one() {
        let mut graph = Graph::new(0x3020);
        // Two fields of one struct point at the target's object.
        let fields = graph.add_level(vec![(0x2008, link(0x20, 0)), (0x2010, link(0x20, 0))]);
        assert_eq!(fields, 1..3);
        // A static reaches both fields, and the first field is found again by a longer path.
        let found = vec![
            (0x100, link(0x8, 1)),
            (0x100, link(0x10, 2)),
            (0x2008, link(0, 1)),
        ];
        let statics = graph.add_level(found);
        assert_eq!(statics, 3..4);
        let paths: Vec<_> = graph.paths(3).collect();
        assert_eq!(paths, [[0x8, 0x20], [0x10, 0x20]]);
    }

    #[test]
    fn chains_of_other_statics_come_before_a_statics_second_chain() {
        let mut graph = Graph::new(0x3000);
        let found = vec![
            (0x100, link(0, 0)),
            (0x100, link(0x8, 0)),
            (0x108, link(0x10, 0)),
        ];
        let statics: Vec<usize> = graph.add_level(found).collect();
        let mods = [Module {
            path: "/x/app".into(),
            base: 0,
            end: 0x1000,
        }];
        let mut paths = Vec::new();
        assert!(!add_chains(&graph, &statics, &mods, 10, &mut paths));
        let texts: Vec<String> = paths.iter().map(Expr::to_string).collect();
        assert_eq!(
            texts,
            ["[app+0x100]+0x0", "[app+0x108]+0x10", "[app+0x100]+0x8"]
        );
        paths.clear();
        assert!(add_chains(&graph, &statics, &mods, 2, &mut paths));
        assert_eq!(paths.len(), 2);
    }
}
