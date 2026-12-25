//! Tests that need the operating system, which touch only this process's own memory (hard rules).

use std::fs::File;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::Pid;

// Non-zero init lands in .data, zero init in .bss.
static PTR_DATA: AtomicUsize = AtomicUsize::new(1);
static PTR_BSS: AtomicUsize = AtomicUsize::new(0);

fn me() -> Process {
    Process::open(Pid::current().unwrap()).unwrap()
}

fn exe_name() -> String {
    let exe = std::env::current_exe().unwrap();
    exe.file_name().unwrap().to_str().unwrap().to_owned()
}

#[test]
#[cfg(target_os = "linux")]
fn mapped_data_file_is_not_a_module() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap, munmap};
    use std::num::NonZeroUsize;
    let path = std::env::temp_dir().join(format!("mat-test-{}.dat", std::process::id()));
    std::fs::write(&path, [0x42u8; 4096]).unwrap();
    let file = File::open(&path).unwrap();
    let len = NonZeroUsize::new(4096).unwrap();
    // Mapped twice.
    let maps: Vec<_> = (0..2)
        .map(|_| {
            // SAFETY: A new private read-only mapping that no Rust reference points into.
            unsafe {
                mmap(
                    None,
                    len,
                    ProtFlags::PROT_READ,
                    MapFlags::MAP_PRIVATE,
                    &file,
                    0,
                )
                .unwrap()
            }
        })
        .collect();
    let map = me().map().unwrap();
    for p in maps {
        // SAFETY: This test created it and nothing uses it afterwards.
        unsafe { munmap(p, 4096).unwrap() };
    }
    std::fs::remove_file(&path).unwrap();
    assert!(map.modules().iter().all(|md| md.path != path));
    // The test binary itself is still a module.
    assert!(map.module(&exe_name()).is_ok());
}

#[test]
#[cfg(target_os = "linux")]
fn mapping_a_library_as_data_does_not_move_its_module() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap};
    use std::num::NonZeroUsize;
    let p = me();
    let map = p.map().unwrap();
    let library = map.modules().iter().find(|md| {
        let is_library = md.name().contains(".so") && md.path.exists();
        is_library && !md.name().starts_with("ld")
    });
    let library = library.expect("the test binary links libc");
    let file = File::open(&library.path).unwrap();
    let len = NonZeroUsize::new(file.metadata().unwrap().len() as usize).unwrap();
    // Below the loaded library, where the lowest mapping used to count.
    let below = NonZeroUsize::new((library.base.get() - (1 << 32)) as usize);
    let (prot, flags) = (ProtFlags::PROT_READ, MapFlags::MAP_PRIVATE);
    // SAFETY: A new private read-only mapping that no Rust reference points into.
    let copy = unsafe { mmap(below, len, prot, flags, &file, 0).unwrap() }.as_ptr() as usize;
    let now = p.map().unwrap();
    unmap_pages(copy, len.get());
    assert!(Addr::from(copy) < library.base);
    assert_eq!(now.module(&library.name()).unwrap(), library);
    assert_eq!(now.locate(copy.into()), None);
}

#[test]
#[cfg(target_os = "linux")]
fn anonymous_mapping_after_a_module_is_not_part_of_it() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous, munmap};
    use std::num::NonZeroUsize;
    let page = NonZeroUsize::new(4096).unwrap();
    // Like a heap arena right after a library.
    let map = me().map().unwrap();
    let (path, p) = (map.modules().iter())
        .find_map(|md| {
            let at = NonZeroUsize::new(md.end.get() as usize)?;
            let flags = MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE;
            // SAFETY: A new mapping in this process that no Rust reference points into.
            let p = unsafe { mmap_anonymous(Some(at), page, ProtFlags::PROT_READ, flags) };
            Some((&md.path, p.ok()?))
        })
        .expect("some module should have a free page after it");
    let addr = p.as_ptr() as usize;
    let label = me().map().unwrap().label(addr.into());
    // SAFETY: This test created it and nothing uses it afterwards.
    unsafe { munmap(p, 4096).unwrap() };
    assert_eq!(
        label,
        None,
        "{addr:#x} after {} was labelled",
        path.display()
    );
}

// Written as users write it, with `mat::bytemuck`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, bytemuck::Pod, bytemuck::Zeroable)]
#[bytemuck(crate = "crate::bytemuck")]
struct Record {
    pos: [f32; 3],
    count: i32,
    id: u64,
}

#[test]
fn read_and_write_structs_and_plain_types() {
    let p = me();
    let rec = Box::new(Record {
        pos: [1454.416, -18.48, -12735.97],
        count: 100,
        id: 7,
    });
    let addr = &*rec as *const Record as usize;
    assert_eq!(p.read::<Record>(addr).unwrap(), *rec);

    let new = Record {
        pos: [1.0, 2.0, 3.0],
        count: -5,
        id: u64::MAX,
    };
    p.write(addr, &new).unwrap();
    // SAFETY: The pointer comes from a live Box this test owns.
    assert_eq!(unsafe { std::ptr::read_volatile(&*rec) }, new);

    // Unaligned, as a Record one byte into a byte buffer.
    let buf = Box::new([0u8; 32]);
    let at = buf.as_ptr() as usize + 1;
    p.write(at, &new).unwrap();
    assert_eq!(p.read::<Record>(at).unwrap(), new);

    // Other plain types share the same two functions.
    p.write(at, &-12345i16).unwrap();
    assert_eq!(p.read::<i16>(at).unwrap(), -12345);
    p.write(at, &0xdead_beef_cafe_f00du64).unwrap();
    assert_eq!(p.read::<u64>(at).unwrap(), 0xdead_beef_cafe_f00d);
    p.write(at, &std::f64::consts::PI).unwrap();
    assert_eq!(p.read::<f64>(at).unwrap(), std::f64::consts::PI);
    p.write(at, b"mat!").unwrap();
    assert_eq!(&p.read::<[u8; 4]>(at).unwrap(), b"mat!");

    let err = p.read::<Record>(0x10u64).unwrap_err();
    assert!(matches!(err, Error::Unreadable { got: 0, .. }), "{err}");
    assert!(!err.is_fatal());
}

#[test]
fn reads_too_large_for_memory_are_errors() {
    let p = me();
    for len in [usize::MAX, 1 << 62] {
        let err = p.read_bytes(0x1000u64, len).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{err}");
        assert!(p.read_holes(0x1000u64, len).is_err());
        assert!(p.read_vec::<u64>(0x1000u64, len).is_err());
    }
    // The end of the address space is just not readable.
    let end = p.read_holes(Addr::MAX - 8, 16).unwrap();
    assert!(end.readable.is_empty());
}

#[test]
fn write_changes_one_value_in_place() {
    let p = me();
    let pos = Box::new([-12161.199f32, 512.5, 64.0]);
    let addr = pos.as_ptr() as usize;
    p.write(addr + 4, &1000.25f32).unwrap();
    // SAFETY: The pointer comes from a live Box this test owns.
    let after: [f32; 3] = unsafe { std::ptr::read_volatile(&*pos) };
    // Only y changed.
    assert_eq!(after, [-12161.199, 1000.25, 64.0]);
    assert_eq!(p.read::<f32>(addr + 4).unwrap(), 1000.25);
}

/// Maps two RW pages, makes the second read-only and returns the base.
#[cfg(target_os = "linux")]
fn rw_then_ro_pages() -> usize {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous, mprotect};
    let two = std::num::NonZeroUsize::new(8192).unwrap();
    let rw = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let p = unsafe { mmap_anonymous(None, two, rw, MapFlags::MAP_PRIVATE).unwrap() };
    // SAFETY: The second page lies inside the two-page mapping above.
    let second = unsafe { p.byte_add(4096) };
    // SAFETY: The pages belong to this test's own mapping and hold no Rust data.
    unsafe { mprotect(second, 4096, ProtFlags::PROT_READ).unwrap() };
    p.as_ptr() as usize
}

#[cfg(target_os = "linux")]
fn unmap_pages(base: usize, len: usize) {
    let p = std::ptr::NonNull::new(base as *mut std::ffi::c_void).unwrap();
    // SAFETY: This test created it and nothing uses it afterwards.
    unsafe { nix::sys::mman::munmap(p, len).unwrap() };
}

/// Maps three RW pages in this process and returns the base.
#[cfg(target_os = "linux")]
fn three_pages() -> usize {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous};
    let len = std::num::NonZeroUsize::new(3 * 4096).unwrap();
    let rw = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let p = unsafe { mmap_anonymous(None, len, rw, MapFlags::MAP_PRIVATE).unwrap() };
    p.as_ptr() as usize
}

/// Makes one page of [`three_pages`] unreadable.
#[cfg(target_os = "linux")]
fn hide_page(page: usize) {
    use nix::sys::mman::{ProtFlags, mprotect};
    let p = std::ptr::NonNull::new(page as *mut std::ffi::c_void).unwrap();
    // SAFETY: The page belongs to this test's own mapping and holds no Rust data.
    unsafe { mprotect(p, 4096, ProtFlags::PROT_NONE).unwrap() };
}

#[cfg(windows)]
fn rw_then_ro_pages() -> usize {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READONLY, PAGE_READWRITE, VirtualAlloc, VirtualProtect,
    };
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let p = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            8192,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    assert!(!p.is_null());
    let mut old = 0;
    // SAFETY: The second page lies inside the two-page allocation above.
    let second = unsafe { p.byte_add(4096) };
    assert_ne!(
        // SAFETY: The pages belong to this test's own mapping and hold no Rust data.
        unsafe { VirtualProtect(second, 4096, PAGE_READONLY, &mut old) },
        0
    );
    p as usize
}

#[cfg(windows)]
fn three_pages() -> usize {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let p = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            3 * 4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    assert!(!p.is_null());
    p as usize
}

/// Makes one page of [`three_pages`] unreadable.
#[cfg(windows)]
fn hide_page(page: usize) {
    use windows_sys::Win32::System::Memory::{MEM_DECOMMIT, VirtualFree};
    // SAFETY: This test created it and nothing uses it afterwards.
    let freed = unsafe { VirtualFree(page as *mut _, 4096, MEM_DECOMMIT) };
    assert_ne!(freed, 0);
}

#[cfg(windows)]
fn unmap_pages(base: usize, _len: usize) {
    use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
    // SAFETY: This test created it and nothing uses it afterwards.
    assert_ne!(unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) }, 0);
}

#[test]
fn write_refuses_read_only_and_unmapped_memory_without_partial_writes() {
    let p = me();
    let base = rw_then_ro_pages();
    // A write spanning both pages must not touch the first page.
    let err = p.write_bytes(base + 4094, &[1, 2, 3, 4]).unwrap_err();
    assert!(matches!(err, Error::NotWritable { .. }), "{err}");
    assert_eq!(p.read_bytes(base + 4094, 2).unwrap(), [0, 0]);
    assert!(p.write_bytes(base + 4096, &[1]).is_err());
    assert_eq!(p.read_bytes(base + 4096, 1).unwrap(), [0]);

    unmap_pages(base, 8192);
    // Not `base`, because other tests' threads may map it once freed.
    let err = p.write_bytes(0x10u64, &[1]).unwrap_err();
    assert!(
        matches!(err, Error::NotMapped { at } if at == Addr::new(0x10)),
        "{err}"
    );
}

#[test]
#[cfg(windows)]
fn guard_pages_are_not_writable() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_GUARD, PAGE_READWRITE, VirtualAlloc,
    };
    let p = me();
    let prot = PAGE_READWRITE | PAGE_GUARD;
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let page = unsafe { VirtualAlloc(std::ptr::null(), 4096, MEM_COMMIT | MEM_RESERVE, prot) };
    assert!(!page.is_null());
    let err = p.write_bytes(page as usize, &[1]).unwrap_err();
    assert!(matches!(err, Error::NotWritable { .. }), "{err}");
    let regions = p.regions().unwrap();
    let at = Addr::from(page as usize);
    assert!(regions.iter().all(|r| r.start != at || !r.readable));
    unmap_pages(page as usize, 4096);
}

#[test]
#[cfg(windows)]
fn data_view_of_the_exe_is_not_part_of_its_module() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_READ, MapViewOfFile, PAGE_READONLY, UnmapViewOfFile,
    };
    let exe = std::env::current_exe().unwrap();
    let file = File::open(&exe).unwrap();
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let map = unsafe {
        CreateFileMappingW(
            file.as_raw_handle(),
            std::ptr::null(),
            PAGE_READONLY,
            0,
            0,
            std::ptr::null(),
        )
    };
    assert!(!map.is_null());
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let view = unsafe { MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0) };
    let at = view.Value as usize;
    let now = me().map().unwrap();
    // SAFETY: This test created it and nothing uses it afterwards.
    unsafe { UnmapViewOfFile(view) };
    // SAFETY: This test created it and nothing uses it afterwards.
    unsafe { CloseHandle(map) };
    assert_ne!(at, 0);
    assert_eq!(now.label(at.into()), None, "data view at {at:#x} labelled");
    // A read-only view of a file mapping reaches the file, so it counts as shared.
    let r = now.region_at(at.into()).unwrap();
    assert!(r.shared && !r.writable);
    let mut files = now.regions().iter().filter(|r| r.backing.path().is_some());
    assert!(files.all(|r| !r.shared));
}

#[test]
#[cfg(target_os = "linux")]
fn names_that_are_not_utf8_neither_hide_nor_block_a_process() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap};
    use std::os::unix::ffi::OsStrExt;
    let p = me();
    let comm = std::fs::read("/proc/self/comm").unwrap();
    // The kernel keeps 15 bytes, which cuts the eighth of these two-byte letters in half.
    std::fs::write("/proc/self/comm", "\u{e9}".repeat(8)).unwrap();
    let (cut, all) = (p.info(), Process::list().unwrap());
    std::fs::write("/proc/self/comm", comm).unwrap();
    let whole_letters = "\u{e9}".repeat(7);
    assert!(cut.unwrap().name.starts_with(&whole_letters));
    assert!(all.iter().any(|q| q.pid == p.pid()));

    let name = format!("mat-latin-{}-", std::process::id());
    let name = [name.as_bytes(), b"\xe9.dat"].concat();
    let path = std::env::temp_dir().join(std::ffi::OsStr::from_bytes(&name));
    std::fs::write(&path, [0x42u8; 4096]).unwrap();
    let file = File::open(&path).unwrap();
    let page = std::num::NonZeroUsize::new(4096).unwrap();
    let (prot, flags) = (ProtFlags::PROT_READ, MapFlags::MAP_PRIVATE);
    // SAFETY: A new private read-only mapping that no Rust reference points into.
    let at = unsafe { mmap(None, page, prot, flags, &file, 0).unwrap() }.as_ptr() as usize;
    let regions = p.regions();
    unmap_pages(at, 4096);
    std::fs::remove_file(&path).unwrap();
    let regions = regions.unwrap();
    let r = regions.iter().find(|r| r.start == Addr::from(at)).unwrap();
    assert!(r.name.ends_with("-\u{fffd}.dat"), "{}", r.name);
}

#[test]
#[cfg(target_os = "linux")]
fn an_exited_process_is_not_listed_before_its_parent_collects_it() {
    use nix::sys::wait::{Id, WaitPidFlag, waitid};
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = Pid::new(child.id() as i32).unwrap();
    // Waits for the exit and leaves the child uncollected.
    let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT;
    waitid(Id::Pid(nix::unistd::Pid::from_raw(pid.as_raw())), flags).unwrap();
    let (all, info) = (Process::list(), os::process_info(pid));
    child.wait().unwrap();
    assert!(all.unwrap().iter().all(|p| p.pid != pid));
    assert!(matches!(info, Err(Error::Gone { .. })), "{info:?}");
}

#[test]
fn find_by_name_skips_this_process_and_reports_misses() {
    assert!(matches!(
        Process::find("no-such-process-name"),
        Err(Error::NoProcess(_))
    ));
    // `find` never returns the caller.
    assert!(matches!(
        Process::find(&exe_name()),
        Err(Error::NoProcess(_))
    ));
    let me = Pid::current().unwrap();
    let all = Process::list().unwrap();
    let mine = all.iter().find(|p| p.pid == me).unwrap();
    assert_eq!(mine.exe.as_deref(), Some(exe_name().as_str()));
    assert!(mine.is_named(&exe_name()) && !mine.is_named("no-such-process-name"));
    assert!(self::me().info().unwrap().is_named(&exe_name()));
}

#[test]
#[cfg(target_os = "linux")]
fn a_deleted_file_keeps_its_name() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap};
    let path = std::env::temp_dir().join(format!("mat-deleted-{}.dat", std::process::id()));
    std::fs::write(&path, [0x42u8; 4096]).unwrap();
    let file = File::open(&path).unwrap();
    let page = std::num::NonZeroUsize::new(4096).unwrap();
    let (prot, flags) = (ProtFlags::PROT_READ, MapFlags::MAP_PRIVATE);
    // SAFETY: A new private read-only mapping that no Rust reference points into.
    let at = unsafe { mmap(None, page, prot, flags, &file, 0).unwrap() }.as_ptr() as usize;
    // As a rebuild or an update does while the program runs.
    std::fs::remove_file(&path).unwrap();
    let regions = me().regions().unwrap();
    unmap_pages(at, 4096);
    let r = regions.iter().find(|r| r.start == Addr::from(at)).unwrap();
    assert_eq!(r.backing.path(), Some(path.as_path()));
    assert!(r.name.ends_with(" (deleted)"), "{}", r.name);
}

/// Maps one anonymous page in this process with `prot` and `flags` and returns its base.
#[cfg(target_os = "linux")]
fn one_page(prot: nix::sys::mman::ProtFlags, flags: nix::sys::mman::MapFlags) -> usize {
    let page = std::num::NonZeroUsize::new(4096).unwrap();
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let p = unsafe { nix::sys::mman::mmap_anonymous(None, page, prot, flags).unwrap() };
    p.as_ptr() as usize
}

/// Maps one private read-only page in this process and returns its base.
#[cfg(target_os = "linux")]
fn read_only_page() -> usize {
    use nix::sys::mman::{MapFlags, ProtFlags};
    one_page(ProtFlags::PROT_READ, MapFlags::MAP_PRIVATE)
}

#[test]
#[cfg(target_os = "linux")]
fn patches_read_only_memory() {
    let p = me();
    let base = read_only_page();
    p.patch_bytes(base + 8, &[1, 2, 3, 4]).unwrap();
    assert_eq!(p.read_bytes(base + 6, 8).unwrap(), [0, 0, 1, 2, 3, 4, 0, 0]);
    // SAFETY: The page belongs to this test and stays mapped until the unmap below.
    let seen = unsafe { std::ptr::read_volatile((base + 8) as *const [u8; 4]) };
    assert_eq!(seen, [1, 2, 3, 4]);
    // The kernel forces the write without changing the page's protection.
    let regions = p.regions().unwrap();
    let r = regions
        .iter()
        .find(|r| (r.start..r.end).contains(&Addr::from(base)))
        .unwrap();
    assert!(r.readable && !r.writable && !r.shared);
    unmap_pages(base, 4096);
}

#[test]
#[cfg(target_os = "linux")]
fn write_bytes_still_refuses_read_only_memory() {
    let p = me();
    let base = read_only_page();
    let err = p.write_bytes(base, &[1]).unwrap_err();
    assert!(matches!(err, Error::NotWritable { .. }), "{err}");
    assert_eq!(p.read_bytes(base, 1).unwrap(), [0]);
    unmap_pages(base, 4096);
}

#[test]
#[cfg(target_os = "linux")]
fn refuses_shared_mappings() {
    use nix::sys::mman::{MapFlags, ProtFlags};
    let p = me();
    let base = one_page(ProtFlags::PROT_READ, MapFlags::MAP_SHARED);
    let err = p.patch_bytes(base, &[1]).unwrap_err();
    assert!(
        matches!(err, Error::Shared { start, .. } if start == Addr::from(base)),
        "{err}"
    );
    assert_eq!(p.read_bytes(base, 1).unwrap(), [0]);
    unmap_pages(base, 4096);
}

#[test]
#[cfg(target_os = "linux")]
fn refuses_inaccessible_memory() {
    use nix::sys::mman::{MapFlags, ProtFlags};
    let p = me();
    let base = one_page(ProtFlags::PROT_NONE, MapFlags::MAP_PRIVATE);
    let err = p.patch_bytes(base, &[1]).unwrap_err();
    assert!(
        matches!(err, Error::Inaccessible { start, .. } if start == Addr::from(base)),
        "{err}"
    );
    unmap_pages(base, 4096);
}

#[test]
fn refuses_unmapped_memory() {
    let p = me();
    // A low address that is never mapped, since a freed page could be mapped again by another test's thread.
    let err = p.patch_bytes(0x10u64, &[1, 2]).unwrap_err();
    assert!(
        matches!(err, Error::NotMapped { at } if at == Addr::new(0x10)),
        "{err}"
    );
}

#[test]
fn statics_lie_in_the_module_of_their_program() {
    let map = me().map().unwrap();
    for stat in [&PTR_DATA, &PTR_BSS] {
        let at = Addr::from(stat.as_ptr() as usize);
        let (md, offset) = map.locate(at).unwrap();
        assert_eq!(md.name(), exe_name());
        assert!(md.is_loaded && md.width == Some(Width::HOST));
        assert_eq!(map.module(&exe_name()).unwrap().base + offset, at);
        assert!(map.region_at(at).is_some_and(|r| r.writable));
    }
}

#[test]
fn many_reads_go_around_a_page_that_was_freed() {
    let p = me();
    let base = three_pages();
    for (page, byte) in [(0, 1u8), (2, 3)] {
        p.write_bytes(base + page * 4096, &[byte; 4096]).unwrap();
    }
    hide_page(base + 4096);
    // Older Wine reads its own freed pages, which leaves no hole to test.
    if p.read::<u8>(base + 4096).is_ok() {
        eprintln!("middle page still readable here, skipping");
        unmap_pages(base, 3 * 4096);
        return;
    }
    // More reads than one system call takes, some in the hole and some running into it.
    let offsets: Vec<usize> = (0..3 * 4096 - 8).step_by(6).collect();
    let mut bytes = vec![0u8; offsets.len() * 8];
    let mut reads: Vec<ReadAt<'_>> = (offsets.iter().zip(bytes.as_chunks_mut::<8>().0))
        .map(|(o, into)| ReadAt::new(Addr::from(base + o), into))
        .collect();
    p.read_many(&mut reads).unwrap();
    for (o, r) in offsets.iter().zip(&reads) {
        let expected = match o {
            ..4096 => (4096 - o).min(8),
            4096..8192 => 0,
            _ => 8,
        };
        assert_eq!(r.done, expected, "at offset {o}");
        let byte = if *o < 4096 { 1 } else { 3 };
        assert!(r.into[..r.done].iter().all(|b| *b == byte));
    }
    let holes = p.read_holes(base, 3 * 4096).unwrap();
    assert_eq!(holes.readable, [0..4096, 8192..12288]);
    unmap_pages(base, 3 * 4096);
}

#[test]
fn this_run_is_running_and_known_by_its_start() {
    let p = me();
    assert!(p.is_running() && p.run().started.is_some());
    assert!(p.run().is_same(me().run()));
    assert!(
        p.run()
            .program
            .as_ref()
            .is_some_and(|f| f.ends_with(&exe_name()))
    );
    assert!(p.info().unwrap().is_named(&exe_name()));
}

#[test]
#[cfg(target_os = "linux")]
fn a_process_that_exited_is_not_running() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let p = Process::open(Pid::new(child.id() as i32).unwrap()).unwrap();
    let before = p.is_running();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(before && !p.is_running());
}

#[test]
#[cfg(target_os = "linux")]
fn only_touched_pages_count_as_touched() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous};
    let p = me();
    let len = 64 * 4096;
    let rw = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;
    let size = std::num::NonZeroUsize::new(len).unwrap();
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let at = unsafe { mmap_anonymous(None, size, rw, MapFlags::MAP_PRIVATE).unwrap() };
    let base = at.as_ptr() as usize;
    for page in [3, 4, 40] {
        p.write(base + page * 4096, &1u8).unwrap();
    }
    // Reading an untouched page maps the shared page of zeros, which still holds nothing.
    assert_eq!(p.read::<u8>(base + 10 * 4096).unwrap(), 0);
    let range = Addr::from(base)..Addr::from(base + len);
    let touched = p.touched(range).unwrap();
    unmap_pages(base, len);
    // Linux before 6.7 can't tell.
    let Some(touched) = touched else { return };
    let page = |n: usize| Addr::from(base + n * 4096);
    assert_eq!(touched, [page(3)..page(5), page(40)..page(41)]);
}

#[test]
#[cfg(target_os = "linux")]
fn one_mapping_is_looked_up_as_the_whole_list_has_it() {
    let p = me();
    let base = rw_then_ro_pages();
    let range = Addr::from(base + 8)..Addr::from(base + 4100);
    let found = os::regions_in(p.pid(), &range).unwrap();
    let listed = p.map().unwrap();
    // Only the pages of this test, because other tests' threads map memory next to them.
    for page in [base, base + 4096].map(Addr::from) {
        let one = found.iter().find(|r| r.contains(page)).unwrap();
        let same = listed.region_at(page).unwrap();
        assert_eq!((one.perms(), one.shared), (same.perms(), same.shared));
    }
    assert!(
        found
            .iter()
            .all(|r| r.start < range.end && range.start < r.end)
    );
    unmap_pages(base, 8192);
    assert!(
        os::regions_in(p.pid(), &(Addr::new(0x10)..Addr::new(0x20)))
            .unwrap()
            .is_empty()
    );
}

static PTR_ONE: AtomicUsize = AtomicUsize::new(1);
static PTR_TWO: AtomicUsize = AtomicUsize::new(1);

#[test]
fn chains_from_statics_of_this_program_are_found() {
    let p = me();
    let obj = Box::new([0u8; 0x40]);
    let to_obj = || AtomicUsize::new(obj.as_ptr() as usize);
    let target = Addr::from(obj.as_ptr() as usize + 0x20);
    // One static points at the object, and the other at a block with two pointers to it.
    PTR_ONE.store(obj.as_ptr() as usize, Ordering::SeqCst);
    let block = Box::new([AtomicUsize::new(0), to_obj(), to_obj()]);
    PTR_TWO.store(block.as_ptr() as usize, Ordering::SeqCst);
    let search = ChainSearch {
        depth: 2,
        max_offset: 0x100,
        limit: usize::MAX,
        ..ChainSearch::new(target)
    };
    let found = search.run(&p).unwrap();
    let map = p.map().unwrap();
    let start = |s: &AtomicUsize| -> Expr {
        let label = map.label(Addr::from(s.as_ptr() as usize)).unwrap();
        label.parse().unwrap()
    };
    // Only this test's chains, because parallel tests may change memory other chains go through.
    let mine = [
        Expr::chain(start(&PTR_ONE), &[0x20]),
        Expr::chain(start(&PTR_TWO), &[size_of::<usize>() as u64, 0x20]),
        Expr::chain(start(&PTR_TWO), &[2 * size_of::<usize>() as u64, 0x20]),
    ];
    for chain in &mine {
        assert!(
            found.contains(chain),
            "{chain} not in {} chains",
            found.len()
        );
    }
    assert_eq!(verify_chains(&p, &mine, target).unwrap(), mine);
    let depth = |e: &Expr| e.to_string().matches('[').count();
    assert!(found.is_sorted_by_key(depth));
    std::hint::black_box((&obj, &block));
}

#[test]
#[cfg(target_os = "linux")]
fn a_patch_is_applied_whole_or_not_at_all_and_undone() {
    let p = me();
    let (base, other) = (read_only_page(), read_only_page());
    let patch = Patch::new().replace(base + 4, &[0; 4], &[1, 0, 2, 3]);
    let patch = patch.unwrap().replace(other, &[0], &[9]).unwrap();
    let held = || (p.read::<u64>(base).unwrap(), p.read::<u8>(other).unwrap());
    patch.apply(&p).unwrap();
    assert_eq!(held(), (0x0302_0001_0000_0000, 9));
    assert!(matches!(patch.apply(&p), Err(Error::Mismatch { .. })));
    patch.undo(&p).unwrap();
    assert_eq!(held(), (0, 0));
    // The second part does not hold what is expected, so the first is left alone.
    let wrong = patch.replace(other + 1, &[7], &[8]).unwrap();
    let refused = wrong.apply(&p).unwrap_err();
    assert!(matches!(refused, Error::Mismatch { at } if at == Addr::from(other + 1)));
    assert_eq!(held(), (0, 0));
    for page in [base, other] {
        unmap_pages(page, 4096);
    }
}

#[test]
#[cfg(target_os = "linux")]
fn a_patch_that_fails_halfway_is_taken_back() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous};
    let p = me();
    let base = read_only_page();
    let page = std::num::NonZeroUsize::new(4096).unwrap();
    let (prot, flags) = (ProtFlags::PROT_READ, MapFlags::MAP_SHARED);
    // SAFETY: A new mapping in this process that no Rust reference points into.
    let shared = unsafe { mmap_anonymous(None, page, prot, flags).unwrap() };
    let shared = shared.as_ptr() as usize;
    let patch = Patch::new().replace(base, &[0], &[1]).unwrap();
    // A shared mapping can be read but must never be patched.
    let patch = patch.replace(shared, &[0], &[1]).unwrap();
    assert!(matches!(patch.apply(&p), Err(Error::Shared { .. })));
    assert_eq!(p.read::<u8>(base).unwrap(), 0);
    unmap_pages(base, 4096);
    unmap_pages(shared, 4096);
}

#[test]
#[cfg(target_os = "linux")]
fn symbols_of_the_c_library_are_where_it_runs_them() {
    let p = me();
    let map = p.map().unwrap();
    let expr: Expr = "libc.so.6!getpid".parse().unwrap();
    // A statically linked C library exports nothing.
    if map.module("libc.so.6").is_err() {
        return;
    }
    let at = expr.resolve(&p, &map).unwrap().at;
    assert_eq!(at, Addr::from(nix::libc::getpid as *const () as usize));
}

#[test]
#[cfg(windows)]
fn symbols_of_a_system_module_are_in_its_code() {
    let p = me();
    let map = p.map().unwrap();
    let expr: Expr = "kernel32.dll!GetProcAddress".parse().unwrap();
    let at = expr.resolve(&p, &map).unwrap().at;
    assert!(map.region_at(at).unwrap().executable);
    assert_eq!(
        map.locate(at).unwrap().0.name().to_lowercase(),
        "kernel32.dll"
    );
}

#[cfg(feature = "disasm")]
static CODE_TARGET: AtomicUsize = AtomicUsize::new(0);

/// Reaches `CODE_TARGET` through a RIP-relative operand on x86-64, with a number that no other function has.
#[cfg(feature = "disasm")]
#[inline(never)]
fn read_code_target() -> usize {
    CODE_TARGET.load(Ordering::Relaxed) ^ 0x5a7e_c0de
}

#[test]
#[cfg(feature = "disasm")]
fn signatures_find_a_static_again_through_its_code() {
    let p = me();
    assert_eq!(read_code_target(), 0x5a7e_c0de);
    let data = Addr::from(CODE_TARGET.as_ptr() as usize);
    let func = Addr::from(read_code_target as *const () as usize);
    let insns = disassemble(&p, func, 32).unwrap();
    assert_eq!(insns[0].at, func);
    assert!(insns.iter().any(|i| i.target == Some(data)), "{insns:#?}");

    let map = p.map().unwrap();
    let module = map.locate(data).unwrap().0;
    let refs = code_refs(&p, &map, module, data, None).unwrap();
    let mut inside = refs.iter().filter(|r| r.insn - func < 0x100);
    assert!(inside.any(|r| matches!(r.resolve, Resolve::Rip { .. })));

    let found = signatures(&p, &map, module, data, None).unwrap();
    assert!(!found.is_empty() && found.len() <= 3);
    let opts = SearchOptions {
        scope: Scope::Module(module.name().into_owned()),
        ..Default::default()
    };
    for s in &found {
        assert_eq!(find(&p, &s.pattern, &opts).unwrap(), [s.anchor]);
        assert_eq!(s.resolve.follow(&p, s.anchor).unwrap(), data);
    }
    let code = signatures(&p, &map, module, func, None).unwrap();
    assert_eq!((code[0].anchor, code[0].resolve), (func, Resolve::Here));
}
