//! Finds pointer chains from static addresses to a target by searching backwards from it.

use std::collections::HashSet;
use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::expr::MAX_DEPTH;
use crate::pieces::{Piece, on_all_cores};
use crate::progress::tick;
use crate::search::{plan, search_pieces, size_of_all};
use crate::{Addr, Error, Expr, Map, Memory, PAGE, Progress, Region, Result, Scope, SearchOptions};

/// Chains built before they are checked in the other runs, few enough to hold and to cancel between.
const CHAINS_AT_ONCE: usize = 1 << 16;
/// Chains one thread checks before it takes more.
const CHAINS_PER_THREAD: usize = 256;

/// A search for the pointer chains that lead from a module or a static field to an address.
///
/// Chains that also hold in another run of the program rarely lead to the target by chance.
///
/// ```no_run
/// # use mat::{Addr, ChainSearch, Dump, Process};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let game = Process::find("app")?;
/// let old = Dump::open("old.bin")?;
/// let mut search = ChainSearch::new(Addr::new(0x7f20)).also(&old, Addr::new(0x7e20));
/// search.depth = 5;
/// for chain in search.run(&game)? {
///     println!("{chain}");
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct ChainSearch<'a> {
    /// The address the chains lead to.
    pub target: Addr,
    /// Other runs of the program the chains must hold in.
    pub also: Vec<Also<'a>>,
    /// The most pointers to follow, of which more than 499 count as that many, since no address can be longer.
    pub depth: usize,
    /// The largest offset after each pointer.
    pub max_offset: u64,
    /// Where pointers may be stored.
    ///
    /// Statics live in writable `.data` and `.bss`.
    pub scope: Scope,
    /// The most chains to return.
    pub limit: usize,
    /// The most pointers to hold in memory before the search fails with [`Error::TooManyPointers`].
    pub max_pointers: usize,
    /// Counts the bytes read and lets another thread cancel, which keeps the chains found so far.
    pub progress: Option<&'a Progress>,
}

/// Another run of a program, and where the same target lies in it.
#[derive(Clone, Copy)]
pub struct Also<'a> {
    /// The other run, live or from a dump.
    pub mem: &'a dyn Memory,
    /// The target's address there.
    pub target: Addr,
}

impl fmt::Debug for Also<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Also")
            .field("run", self.mem.run())
            .field("target", &self.target)
            .finish()
    }
}

impl<'a> ChainSearch<'a> {
    /// Looks for chains to `target` with settings that find most of them quickly.
    pub fn new(target: impl Into<Addr>) -> Self {
        // Four levels and one page of offset find most chains while the search stays fast.
        ChainSearch {
            target: target.into(),
            also: Vec::new(),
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

    /// Keeps only chains that also lead to `target` in `mem`, another run of the program.
    #[must_use]
    pub fn also(mut self, mem: &'a dyn Memory, target: impl Into<Addr>) -> Self {
        let target = target.into();
        self.also.push(Also { mem, target });
        self
    }

    /// Returns the chains from statics in modules, and from static fields of Mono and .NET programs, in `mem` to the target, shortest first.
    ///
    /// Each level is one pass over memory that keeps only pointers landing near the frontier.
    /// Memory use therefore follows the search, not the number of pointers in the target.
    /// Among equally long chains, those from static fields come before those from modules, and each static's nearest one before its others.
    /// A cancelled search returns the chains found so far.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooManyPointers`] when the levels find more than `max_pointers`, a fatal error when `mem` or another run is out of reach, or [`Error::NoModule`] for a missing scope module.
    pub fn run(&self, mem: &impl Memory) -> Result<Vec<Expr>> {
        let mut chains = Vec::new();
        match self.run_into(mem, &mut chains) {
            Ok(()) | Err(Error::Cancelled) => Ok(chains),
            Err(e) => Err(e),
        }
    }

    fn run_into(&self, mem: &impl Memory, chains: &mut Vec<Expr>) -> Result<()> {
        let depth = self.depth.min(MAX_DEPTH);
        let map = mem.map()?;
        let roots = Roots::of(mem, &map)?;
        let with_map = (self.also.iter()).map(|other| Ok((other, Map::of(&other.mem)?)));
        let others: Vec<(&Also<'_>, Map)> = with_map.collect::<Result<_>>()?;
        let regions = map.in_scope(&self.scope)?;
        // The last level can only end in a static, so the heap is not read for it.
        let images = roots.regions(&regions);
        // Null pointers lead nowhere, so memory of zeros needs no read.
        let size = mem.width().bytes();
        let everywhere = plan(mem, &regions, size, false)?;
        let images = plan(mem, &images, size, false)?;
        if let Some(p) = self.progress {
            let passes = depth.saturating_sub(1) as u64;
            let before = size_of_all(&everywhere).saturating_mul(passes);
            p.start(before.saturating_add(size_of_all(&images)));
        }
        let mut graph = Graph::new(self.target);
        let mut frontier = vec![0];
        let found = AtomicUsize::new(0);
        for level in 1..=depth {
            if frontier.is_empty() {
                break;
            }
            // Sorted so each pointer finds the frontier addresses it reaches by binary search.
            let mut keys: Vec<(Addr, usize)> =
                (frontier.iter().map(|&n| (graph.nodes[n].addr, n))).collect();
            keys.sort_unstable();
            let is_last = level == depth;
            let search = Level {
                keys: &keys,
                statics: is_last.then_some(&roots),
                found: &found,
                level,
            };
            let work = if is_last { &images } else { &everywhere };
            let hits = self.pointers_to(mem, &search, work)?;
            let (mut statics, heap): (Vec<usize>, Vec<usize>) =
                (graph.add_level(hits)).partition(|&n| roots.contains(graph.nodes[n].addr));
            // A name from the source says more than an offset, and holds for longer.
            statics.sort_by_key(|&n| roots.field(graph.nodes[n].addr).is_none());
            self.add_chains(chains_from(&graph, &statics, &roots), &others, chains)?;
            if chains.len() >= self.limit {
                break;
            }
            frontier = heap;
        }
        if let Some(p) = self.progress {
            p.finish();
        }
        Ok(())
    }

    /// Returns every pointer in `work` that reaches one of the level's keys, sorted by location.
    fn pointers_to(
        &self,
        mem: &impl Memory,
        search: &Level<'_>,
        work: &[Piece],
    ) -> Result<Vec<(Addr, Link)>> {
        let (width, size, keys) = (mem.width(), mem.width().bytes(), search.keys);
        let (lowest, highest) = (keys[0].0, keys[keys.len() - 1].0);
        let opts = SearchOptions {
            limit: self.max_pointers - search.found.load(Ordering::Relaxed),
            progress: self.progress,
            ..Default::default()
        };
        let hits = search_pieces(mem, work, &opts, size, |at, bytes, hits| {
            for (i, slot) in bytes.chunks_exact(size).enumerate() {
                let to = width.decode(slot);
                let reach = to.saturating_add(self.max_offset);
                if to > highest || reach < lowest || to == Addr::default() {
                    continue;
                }
                let lo = keys.partition_point(|&(a, _)| a < to);
                let hi = keys.partition_point(|&(a, _)| a <= reach);
                let at = at + (i * size) as u64;
                if lo == hi || search.statics.is_some_and(|roots| !roots.contains(at)) {
                    continue;
                }
                // Past the limit the search fails anyway, so nothing more is kept.
                if search.found.fetch_add(hi - lo, Ordering::Relaxed) > self.max_pointers {
                    return;
                }
                hits.extend(keys[lo..hi].iter().map(|&(a, parent)| {
                    let off = a - to;
                    (at, Link { off, parent })
                }));
            }
        });
        hits.map_err(|e| match e {
            Error::TooMany { .. } => Error::TooManyPointers {
                limit: self.max_pointers,
                level: search.level,
            },
            e => e,
        })
    }

    /// Appends the `found` chains that hold in every other run to `chains`, up to the limit.
    fn add_chains(
        &self,
        mut found: impl Iterator<Item = Expr>,
        others: &[(&Also<'_>, Map)],
        chains: &mut Vec<Expr>,
    ) -> Result<()> {
        while chains.len() < self.limit {
            let mut some: Vec<Expr> = found.by_ref().take(CHAINS_AT_ONCE).collect();
            if some.is_empty() {
                break;
            }
            for (other, map) in others {
                some = leading_to(&other.mem, map, &some, other.target)?;
            }
            chains.append(&mut some);
            chains.truncate(self.limit);
            tick(self.progress, 0)?;
        }
        Ok(())
    }
}

/// Returns the `chains` that lead to `target` in `mem` now, in their order.
///
/// A chain with a missing module or name or an unreadable pointer leads nowhere.
///
/// # Errors
///
/// Returns a fatal error when `mem` is out of reach, which says nothing about the chains.
pub fn verify_chains(mem: &impl Memory, chains: &[Expr], target: Addr) -> Result<Vec<Expr>> {
    leading_to(mem, &mem.map()?, chains, target)
}

/// Returns the `chains` that lead to `target` in `mem`, with the modules in `map`.
fn leading_to(mem: &impl Memory, map: &Map, chains: &[Expr], target: Addr) -> Result<Vec<Expr>> {
    let parts: Vec<&[Expr]> = chains.chunks(CHAINS_PER_THREAD).collect();
    let kept = on_all_cores(
        &parts,
        || (),
        |(), part| {
            let mut kept = Vec::new();
            for chain in *part {
                match chain.resolve(mem, map) {
                    Ok(to) if to.at == target => kept.push(chain.clone()),
                    Ok(_)
                    | Err(
                        Error::Unreadable { .. }
                        | Error::Overflow(_)
                        | Error::NoModule(_)
                        | Error::NoSymbol { .. }
                        | Error::NoObject(_)
                        | Error::AmbiguousModule { .. },
                    ) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(kept)
        },
    )?;
    Ok(kept.concat())
}

/// Where a chain can start, because it has a name that survives a restart.
struct Roots<'m> {
    map: &'m Map,
    /// The static fields of a Mono or .NET program that hold references, by address.
    fields: Vec<(Addr, Expr)>,
}

impl<'m> Roots<'m> {
    fn of(mem: &impl Memory, map: &'m Map) -> Result<Self> {
        let managed = match map.managed(mem) {
            Err(Error::Invalid(e)) => {
                tracing::warn!("no chains from static fields: {e}");
                None
            }
            managed => managed?,
        };
        let found = managed.as_ref().map(|m| m.roots(mem)).transpose()?;
        let start = |(at, assembly, name): (Addr, &str, String)| {
            let module = assembly.to_owned();
            (at, Expr::Symbol { module, name })
        };
        let fields = found.into_iter().flatten().map(start).collect();
        Ok(Roots { map, fields })
    }

    fn contains(&self, at: Addr) -> bool {
        self.map.locate(at).is_some() || self.field(at).is_some()
    }

    /// Returns the name of the static field at `at`.
    fn field(&self, at: Addr) -> Option<&Expr> {
        let i = self.fields.binary_search_by_key(&at, |(at, _)| *at).ok()?;
        Some(&self.fields[i].1)
    }

    /// Returns the expression that leads to the static at `at`.
    fn name(&self, at: Addr) -> Option<Expr> {
        if let Some(field) = self.field(at) {
            return Some(field.clone());
        }
        let (md, off) = self.map.locate(at)?;
        let module = Expr::Module(md.name().into_owned());
        Some(Expr::Add(Box::new(module), Box::new(Expr::Num(off))))
    }

    /// Returns those of `regions` that hold statics, cut to their pages for static fields.
    fn regions(&self, regions: &[Region]) -> Vec<Region> {
        let in_module = |r: &Region| {
            let mut mods = self.map.modules().iter();
            mods.any(|md| r.start < md.end && md.base < r.end)
        };
        let mut found = Vec::new();
        for r in regions {
            if in_module(r) {
                found.push(r.clone());
                continue;
            }
            let first = self.fields.partition_point(|(at, _)| *at < r.start);
            let fields = self.fields[first..]
                .iter()
                .take_while(|(at, _)| *at < r.end);
            let mut pages: Vec<Addr> = fields.map(|(at, _)| at.page().max(r.start)).collect();
            pages.dedup();
            found.extend(pages.into_iter().map(|start| Region {
                start,
                end: (start.page() + PAGE).min(r.end),
                ..r.clone()
            }));
        }
        found
    }
}

/// What one pass over memory looks for.
struct Level<'a> {
    /// The frontier's (address, node) pairs, sorted.
    keys: &'a [(Addr, usize)],
    /// Where a pointer must be stored, when only statics count.
    statics: Option<&'a Roots<'a>>,
    /// Pointers kept so far by the whole search.
    found: &'a AtomicUsize,
    /// How many pointers the paths of this level follow.
    level: usize,
}

/// A pointer from a location to `off` bytes before node `parent`.
#[derive(Clone, Copy)]
struct Link {
    off: u64,
    parent: usize,
}

/// A location on a path to the target.
struct Node {
    addr: Addr,
    /// Its links in [`Graph::links`], nearest offset first, and none for the target.
    links: Range<usize>,
}

/// Every location found so far and how each leads to the target.
///
/// A link always leads to a node one level closer, so no path loops.
struct Graph {
    nodes: Vec<Node>,
    links: Vec<Link>,
    seen: HashSet<Addr>,
}

impl Graph {
    fn new(target: Addr) -> Self {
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
    fn add_level(&mut self, found: Vec<(Addr, Link)>) -> Range<usize> {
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
    type Item = Vec<u64>;

    fn next(&mut self) -> Option<Vec<u64>> {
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

/// Returns the chains that start at `statics`.
///
/// Each static's nearest chain comes first, so many paths through one static don't crowd out the rest.
fn chains_from<'g>(
    graph: &'g Graph,
    statics: &'g [usize],
    roots: &'g Roots<'_>,
) -> impl Iterator<Item = Expr> + 'g {
    let nearest = (statics.iter()).flat_map(|&n| graph.paths(n).take(1).map(move |o| (n, o)));
    let others = (statics.iter()).flat_map(|&n| graph.paths(n).skip(1).map(move |o| (n, o)));
    nearest.chain(others).filter_map(|(n, offsets)| {
        let start = roots.name(graph.nodes[n].addr)?;
        Some(Expr::chain(start, &offsets))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Fixture;
    use crate::store::tests::temp_file;
    use crate::{Backing, Dump, Width};

    fn link(off: u64, parent: usize) -> Link {
        Link { off, parent }
    }

    #[test]
    fn keeps_every_equally_short_path_and_no_longer_one() {
        let mut graph = Graph::new(Addr::new(0x3020));
        let at = Addr::new;
        // Two fields of one struct point at the target's object.
        let fields = vec![(at(0x2008), link(0x20, 0)), (at(0x2010), link(0x20, 0))];
        assert_eq!(graph.add_level(fields), 1..3);
        // A static reaches both fields, and the first field is found again by a longer path.
        let found = vec![
            (at(0x100), link(0x8, 1)),
            (at(0x100), link(0x10, 2)),
            (at(0x2008), link(0, 1)),
        ];
        assert_eq!(graph.add_level(found), 3..4);
        let paths: Vec<_> = graph.paths(3).collect();
        assert_eq!(paths, [[0x8, 0x20], [0x10, 0x20]]);
    }

    /// Returns a run of a program with a module of two pages at `base` and these pointers in memory.
    ///
    /// Its heap is one page at `heap`.
    fn program(base: u64, heap: u64, width: Width, pointers: &[(u64, u64)]) -> Fixture {
        let mut elf = vec![0; 0x2000];
        elf[..4].copy_from_slice(b"\x7fELF");
        let mut mem = Fixture::new()
            .region(base, &elf, "rw-", Backing::File("/x/app".into()))
            .data(heap, &[0; 0x1000])
            .width_of(width);
        for (at, to) in pointers {
            mem.put(*at, &to.to_le_bytes()[..width.bytes()]);
        }
        mem
    }

    fn texts(found: Result<Vec<Expr>>) -> Vec<String> {
        found.unwrap().iter().map(Expr::to_string).collect()
    }

    /// Returns a search for chains whose offsets stay below 0x100.
    fn near<'a>(target: u64) -> ChainSearch<'a> {
        ChainSearch {
            max_offset: 0xff,
            ..ChainSearch::new(Addr::new(target))
        }
    }

    #[test]
    fn chains_are_found_shortest_first_and_each_statics_nearest_before_its_others() {
        for width in [Width::W32, Width::W64] {
            // Two fields of a block reach the object, which two statics point at as well.
            let pointers = [
                (0x2_1000, 0x10_0800),
                (0x2_1008, 0x10_0100),
                (0x2_1010, 0x10_07f0),
                (0x10_0110, 0x10_0800),
                (0x10_0118, 0x10_0800),
            ];
            let mem = program(0x2_0000, 0x10_0000, width, &pointers);
            let all = [
                "[app+0x1000]+0x20",
                "[app+0x1010]+0x30",
                "[[app+0x1008]+0x10]+0x20",
                "[[app+0x1008]+0x18]+0x20",
            ];
            let mut search = near(0x10_0820);
            assert_eq!(texts(search.run(&mem)), all);
            search.limit = 3;
            assert_eq!(texts(search.run(&mem)), all[..3]);
            search.depth = 1;
            assert_eq!(texts(search.run(&mem)), all[..2]);
        }
    }

    #[test]
    fn a_statics_second_chain_comes_after_the_other_statics() {
        let pointers = [
            (0x2_1000, 0x10_0100),
            (0x2_1008, 0x10_0100),
            (0x10_0110, 0x10_0800),
            (0x10_0118, 0x10_0800),
        ];
        let mem = program(0x2_0000, 0x10_0000, Width::W64, &pointers);
        let all = [
            "[[app+0x1000]+0x10]+0x0",
            "[[app+0x1008]+0x10]+0x0",
            "[[app+0x1000]+0x18]+0x0",
            "[[app+0x1008]+0x18]+0x0",
        ];
        assert_eq!(texts(near(0x10_0800).run(&mem)), all);
    }

    #[test]
    fn chains_are_no_longer_than_an_address_can_be_written() {
        // Each slot of the heap points at the next one, so there is one chain of each length.
        let slots = 510u64;
        let heap = |i: u64| 0x10_0000 + i * 8;
        let mut pointers: Vec<(u64, u64)> = (0..slots).map(|i| (heap(i), heap(i + 1))).collect();
        pointers.push((0x2_1000, heap(0)));
        let mem = program(0x2_0000, 0x10_0000, Width::W64, &pointers);
        let search = |target| ChainSearch {
            max_offset: 0,
            depth: usize::MAX,
            ..ChainSearch::new(Addr::new(target))
        };
        let longest = texts(search(heap(MAX_DEPTH as u64 - 1)).run(&mem));
        assert_eq!(longest.len(), 1);
        assert!(Expr::parse(&longest[0]).is_ok(), "{}", longest[0]);
        assert!(texts(search(heap(MAX_DEPTH as u64)).run(&mem)).is_empty());
    }

    #[test]
    fn only_chains_that_hold_in_every_run_are_kept() {
        let now = [
            (0x2_1000, 0x10_0800),
            (0x2_1008, 0x10_0800),
            (0x2_1010, 0x10_0100),
            (0x10_0110, 0x10_0800),
        ];
        // Everything moved, the first static points elsewhere and the second is null.
        let before = [
            (0x5_1000, 0x30_0400),
            (0x5_1010, 0x30_0200),
            (0x30_0210, 0x30_0900),
        ];
        let now = program(0x2_0000, 0x10_0000, Width::W64, &now);
        let old = program(0x5_0000, 0x30_0000, Width::W64, &before);
        let file = temp_file("chains-also");
        Dump::write(&old, file.try_clone().unwrap(), &Scope::Writable, None).unwrap();
        let old = Dump::read_from(file).unwrap();
        assert_eq!(near(0x10_0820).run(&now).unwrap().len(), 3);
        let mut search = near(0x10_0820).also(&old, Addr::new(0x30_0920));
        let kept = ["[[app+0x1010]+0x10]+0x20"];
        assert_eq!(texts(search.run(&now)), kept);
        // The limit counts the chains that are kept, not those that were tried.
        search.limit = 1;
        assert_eq!(texts(search.run(&now)), kept);
        // A run without the module has none of the chains.
        let other = Fixture::new().data(0x30_0000, &[0; 8]);
        let nowhere = search.also(&other, Addr::new(0x30_0000));
        assert!(nowhere.run(&now).unwrap().is_empty());
    }

    #[test]
    fn only_chains_that_lead_to_the_target_are_verified() {
        let mem = program(0x2_0000, 0x10_0000, Width::W64, &[(0x2_1000, 0x10_0800)]);
        let parse = |s: &str| Expr::parse(s).unwrap();
        let chains = [
            "[app+0x1000]+0x20",
            "[app+0x1000]+0x28",
            "[0x10]+0x20",
            "gone+0x20",
            "0xffffffffffffffff+0x20",
        ];
        let kept = verify_chains(&mem, &chains.map(parse), Addr::new(0x10_0820));
        assert_eq!(texts(kept), chains[..1]);
    }

    #[test]
    fn a_search_fails_past_its_pointer_limit_and_a_cancelled_one_keeps_what_it_has() {
        let pointers = [(0x10_0110, 0x10_0800), (0x2_1008, 0x10_0100)];
        let mem = program(0x2_0000, 0x10_0000, Width::W64, &pointers);
        let mut search = near(0x10_0800);
        for (limit, level) in [(0, 1), (1, 2)] {
            search.max_pointers = limit;
            let failed = search.run(&mem).unwrap_err();
            let expected = Error::TooManyPointers { limit, level };
            assert_eq!(failed.to_string(), expected.to_string());
        }
        search.max_pointers = 2;
        assert_eq!(search.run(&mem).unwrap().len(), 1);
        let progress = Progress::default();
        search.progress = Some(&progress);
        search.run(&mem).unwrap();
        assert!(progress.total() > 0 && progress.done() == progress.total());
        progress.cancel();
        assert!(search.run(&mem).unwrap().is_empty());
    }
}
