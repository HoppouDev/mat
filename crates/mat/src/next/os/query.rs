//! The two read-only `/proc` queries that hard rule 3 allows, each with a fallback for kernels without it.

use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::fd::AsRawFd;

use nix::errno::Errno;

use crate::next::{Addr, Backing, PAGE, Region};

/// `struct procmap_query` of `linux/fs.h`.
#[expect(unreachable_pub, reason = "the function `nix` makes for it is public")]
#[repr(C)]
#[derive(Default)]
pub struct ProcmapQuery {
    size: u64,
    query_flags: u64,
    query_addr: u64,
    vma_start: u64,
    vma_end: u64,
    vma_flags: u64,
    vma_page_size: u64,
    vma_offset: u64,
    inode: u64,
    dev_major: u32,
    dev_minor: u32,
    vma_name_size: u32,
    build_id_size: u32,
    vma_name_addr: u64,
    build_id_addr: u64,
}

const VMA_READABLE: u64 = 0x1;
const VMA_WRITABLE: u64 = 0x2;
const VMA_EXECUTABLE: u64 = 0x4;
const VMA_SHARED: u64 = 0x8;
/// Asks for the next mapping when none covers the address.
const COVERING_OR_NEXT: u64 = 0x10;

/// `struct pm_scan_arg` of `linux/fs.h`.
#[expect(unreachable_pub, reason = "the function `nix` makes for it is public")]
#[repr(C)]
#[derive(Default)]
pub struct ScanArg {
    size: u64,
    /// Always zero, because the only useful flag write-protects the target's pages.
    flags: u64,
    start: u64,
    end: u64,
    walk_end: u64,
    vec: u64,
    vec_len: u64,
    max_pages: u64,
    category_inverted: u64,
    category_mask: u64,
    category_anyof_mask: u64,
    return_mask: u64,
}

/// `struct page_region` of `linux/fs.h`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PageRegion {
    start: u64,
    end: u64,
    categories: u64,
}

const PAGE_IS_PRESENT: u64 = 1 << 3;
const PAGE_IS_SWAPPED: u64 = 1 << 4;
/// The shared page of zeros, which a read of an untouched page maps.
const PAGE_IS_PFNZERO: u64 = 1 << 5;
/// Ranges one scan call returns.
const RANGES: usize = 512;

nix::ioctl_readwrite!(procmap_query, b'f', 17, ProcmapQuery);
nix::ioctl_readwrite!(pagemap_scan, b'f', 16, ScanArg);

/// Returns the regions of `maps` overlapping `range`, without names, or `None` when the kernel lacks the query.
pub(crate) fn regions_in(maps: &File, range: &Range<Addr>) -> io::Result<Option<Vec<Region>>> {
    let (mut found, mut at) = (Vec::new(), range.start);
    while at < range.end {
        let mut q = ProcmapQuery {
            size: size_of::<ProcmapQuery>() as u64,
            query_flags: COVERING_OR_NEXT,
            query_addr: at.get(),
            ..Default::default()
        };
        // SAFETY: The file is open and `q` is valid for the reads and writes its size field allows, with no buffers attached.
        match unsafe { procmap_query(maps.as_raw_fd(), &mut q) } {
            Ok(_) => {}
            // Nothing is mapped at or above the address.
            Err(Errno::ENOENT) => break,
            Err(Errno::ENOTTY | Errno::EINVAL) => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let (start, end) = (Addr::new(q.vma_start), Addr::new(q.vma_end));
        if start >= range.end || end <= at {
            break;
        }
        found.push(Region {
            start,
            end,
            readable: q.vma_flags & VMA_READABLE != 0,
            writable: q.vma_flags & VMA_WRITABLE != 0,
            executable: q.vma_flags & VMA_EXECUTABLE != 0,
            shared: q.vma_flags & VMA_SHARED != 0,
            backing: Backing::Other,
            name: String::new(),
        });
        at = end;
    }
    Ok(Some(found))
}

/// Returns the parts of `range` with pages that hold anything, or `None` when the kernel can't tell.
pub(crate) fn touched(pagemap: &File, range: &Range<Addr>) -> io::Result<Option<Vec<Range<Addr>>>> {
    let mut found: Vec<Range<Addr>> = Vec::new();
    let mut start = range.start.page();
    let end = range.end.saturating_add(PAGE - 1).page();
    let mut pages = [PageRegion::default(); RANGES];
    while start < end {
        let mut arg = ScanArg {
            size: size_of::<ScanArg>() as u64,
            start: start.get(),
            end: end.get(),
            vec: pages.as_mut_ptr().expose_provenance() as u64,
            vec_len: RANGES as u64,
            // Pages that are present or swapped, but not the shared page of zeros.
            category_inverted: PAGE_IS_PFNZERO,
            category_mask: PAGE_IS_PFNZERO,
            category_anyof_mask: PAGE_IS_PRESENT | PAGE_IS_SWAPPED,
            return_mask: PAGE_IS_PRESENT | PAGE_IS_SWAPPED,
            ..Default::default()
        };
        // SAFETY: The file is open, `arg` is valid for its size, and `vec` points at `vec_len` entries that outlive the call.
        let filled = match unsafe { pagemap_scan(pagemap.as_raw_fd(), &mut arg) } {
            Ok(n) => n as usize,
            Err(Errno::ENOTTY | Errno::EINVAL) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        for p in &pages[..filled.min(RANGES)] {
            let next = Addr::new(p.start)..Addr::new(p.end);
            match found.last_mut() {
                Some(last) if last.end == next.start => last.end = next.end,
                _ => found.push(next),
            }
        }
        let walked = Addr::new(arg.walk_end);
        if walked <= start {
            return Ok(None);
        }
        start = walked;
    }
    Ok(Some(found))
}
