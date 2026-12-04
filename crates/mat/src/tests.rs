//! Tests read and write this test process's own memory only (see the hard rules).

use std::fs::File;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use super::*;

static MARKER: [u8; 16] = *b"mat-dump-marker!";

fn me() -> Process {
    Process::open(std::process::id() as i32).unwrap()
}

#[test]
fn own_pointer_width_and_start_time_are_detected() {
    assert_eq!(me().ptr_size(), size_of::<usize>());
    assert!(me().with_ptr_size(3).is_err());
    // the same run gives the same start time; Windows can't tell yet (rule-gated)
    assert_eq!(me().start_time(), me().start_time());
    #[cfg(target_os = "linux")]
    assert!(me().start_time().is_some_and(|t| t > 0));
}

#[test]
fn dump_round_trips_own_memory() {
    let path = std::env::temp_dir().join(format!("mat-test-{}.bin", std::process::id()));
    let mut file = File::create(&path).unwrap();
    let total = me().dump(&mut file).unwrap();
    drop(file);
    let data = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();

    let want = MARKER.as_ptr() as usize;
    let (mut pos, mut sum, mut found) = (0, 0, false);
    while pos < data.len() {
        let start = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
        let body = &data[pos + 16..pos + 16 + len];
        if (start..start + len).contains(&want) {
            assert_eq!(&body[want - start..want - start + 16], &MARKER);
            let file_offset = (pos + 16 + want - start) as u64;
            let mut cur = std::io::Cursor::new(&data);
            assert_eq!(offset_to_addr(&mut cur, file_offset).unwrap(), want as u64);
            assert!(offset_to_addr(&mut cur, pos as u64).is_err()); // header byte
            found = true;
        }
        sum += len;
        pos += 16 + len;
    }
    assert_eq!(pos, data.len());
    let mut cur = std::io::Cursor::new(&data);
    assert!(offset_to_addr(&mut cur, data.len() as u64).is_err()); // past end
    assert_eq!(sum, total);
    assert!(found);
}

fn f(v: f32) -> Value {
    Value::F32(v)
}

#[test]
fn scan_and_filter_track_a_changing_value() {
    let p = me();
    let opts = ScanOptions::default();
    let mut v = Box::new(4242.4242f32);
    let addr = &*v as *const f32 as usize;

    let near = Cond::Range {
        min: f(4242.42),
        max: f(4242.43),
    };
    let hits = p.scan(ValueType::F32, &near, &opts).unwrap();
    assert!(hits.iter().any(|&(a, _)| a == addr));

    unsafe { std::ptr::write_volatile(&mut *v, 5000.5) };
    // unreadable candidates (first and mid-batch) are dropped, the rest still read
    let mixed = vec![
        (0x10, f(0.0)),
        (addr, f(0.0)),
        (0x20, f(0.0)),
        (addr, f(0.0)),
    ];
    let both = p.filter(mixed, &Cond::Changed).unwrap();
    assert_eq!(both, vec![(addr, f(5000.5)); 2]);
    let empty = Cond::Range {
        min: f(2.0),
        max: f(1.0),
    };
    assert!(p.scan(ValueType::F32, &empty, &opts).is_err());
    assert!(p.scan(ValueType::F32, &Cond::Changed, &opts).is_err()); // needs a snapshot
    assert!(
        p.filter(vec![(addr, f(0.0))], &Cond::Eq(Value::I32(1)))
            .is_err()
    );

    let kept = p.filter(hits, &Cond::Increased).unwrap();
    assert!(kept.contains(&(addr, f(5000.5))));
    let kept = p.filter(kept, &Cond::Delta(f(0.0))).unwrap();
    assert!(kept.contains(&(addr, f(5000.5))));
    let changed = p.filter(kept, &Cond::Changed).unwrap();
    assert!(changed.iter().all(|&(a, _)| a != addr));
}

#[test]
fn every_value_type_is_found_aligned_and_unaligned() {
    let p = me();
    for ty in ValueType::ALL {
        // a distinctive value of each type, written once aligned and once one byte off
        let int = (0x75 + ty.size()).to_string();
        let v = ty
            .parse(if ty.is_float() { "-1234.5" } else { &int })
            .unwrap();
        let mut buf = Box::new([0u8; 32]);
        let bytes = v.to_bytes();
        buf[8..8 + ty.size()].copy_from_slice(&bytes);
        buf[17..17 + ty.size()].copy_from_slice(&bytes);
        let (aligned, odd) = (buf.as_ptr() as usize + 8, buf.as_ptr() as usize + 17);
        let found = |align| {
            let opts = ScanOptions {
                align,
                ..Default::default()
            };
            p.scan(ty, &Cond::Eq(v), &opts).unwrap()
        };
        let hits = found(None);
        assert!(hits.contains(&(aligned, v)), "{ty}");
        if ty.size() > 1 {
            assert!(
                !hits.iter().any(|&(a, _)| a == odd),
                "{ty} unaligned hit with default alignment"
            );
        }
        // unaligned scans read every byte offset; two types cover the window overlap logic
        if matches!(ty, ValueType::F32 | ValueType::I64) {
            assert!(found(Some(1)).contains(&(odd, v)), "{ty}");
        }
        std::hint::black_box(&mut buf);
    }
}

#[test]
fn snapshot_filters_an_unknown_value() {
    let p = me();
    let dir = std::env::temp_dir();
    let id = std::process::id();
    let paths: Vec<_> = (0..3)
        .map(|i| dir.join(format!("mat-snap-{id}-{i}.bin")))
        .collect();
    let mut v = Box::new(0x5eed_1234u32);
    let addr = &*v as *const u32 as usize;
    let (ty, opts) = (ValueType::U32, ScanOptions::default());

    p.snapshot(&opts, &mut File::create(&paths[0]).unwrap())
        .unwrap();
    let mut prev = File::open(&paths[0]).unwrap();
    assert!(snapshot_len(&mut prev, ty, None).unwrap() > 1000);
    unsafe { std::ptr::write_volatile(&mut *v, 0x5eed_1239) };
    let mut out = File::create(&paths[1]).unwrap();
    let kept = p
        .filter_snapshot(ty, None, &Cond::Increased, &mut prev, &mut out)
        .unwrap();
    drop(out);
    let mut next = File::open(&paths[1]).unwrap();
    assert_eq!(snapshot_len(&mut next, ty, None).unwrap(), kept);
    let cands = snapshot_cands(&mut next, ty, None).unwrap();
    assert!(cands.contains(&(addr, Value::U32(0x5eed_1239))));

    // a second round narrows by the exact change
    let mut out = File::create(&paths[2]).unwrap();
    unsafe { std::ptr::write_volatile(&mut *v, 0x5eed_1230) };
    p.filter_snapshot(ty, None, &Cond::Delta(Value::U32(0)), &mut next, &mut out)
        .unwrap();
    let delta = Cond::Decreased;
    let mut last = File::open(&paths[2]).unwrap();
    let still = p
        .filter(snapshot_cands(&mut last, ty, None).unwrap(), &delta)
        .unwrap();
    for path in &paths {
        std::fs::remove_file(path).unwrap();
    }
    assert!(still.iter().all(|&(a, _)| a != addr)); // it changed, so Delta(0) dropped it
    let cands2 = p.filter(cands, &delta).unwrap();
    assert!(cands2.contains(&(addr, Value::U32(0x5eed_1230))));
}

#[test]
fn patterns_and_signatures_are_found_in_own_memory() {
    let p = me();
    let needle = Box::new(*b"mat-pattern-\x01\x02-needle");
    let at = needle.as_ptr() as usize;
    let pat = Pattern::parse_hex("6D 61 74 2D 70 61 ?? ?? 65 72 6E").unwrap();
    let hits = p.find_pattern(&pat, &ScanOptions::default()).unwrap();
    assert!(hits.contains(&at));
    assert!(
        p.find_pattern(&Pattern::bytes(b"needle"), &ScanOptions::default())
            .unwrap()
            .contains(&(at + 15))
    );

    // MARKER lives in the test binary's read-only data
    let exe = exe_name();
    let sig = p.find_signature(&exe, &Pattern::bytes(&MARKER)).unwrap();
    assert!(sig.contains(&(MARKER.as_ptr() as usize)));
    assert!(p.find_signature("no-such-module", &pat).is_err());

    // a hand-built `lea rax, [rip + disp]` (48 8D 05 <disp32>, 7 bytes) in the binary's own
    // .data, so it is always within 2 GiB of MARKER
    static INSN: [AtomicU8; 7] = [const { AtomicU8::new(0) }; 7];
    let base = INSN.as_ptr() as usize;
    let disp = i32::try_from(MARKER.as_ptr() as isize - (base as isize + 7)).unwrap();
    for (b, v) in INSN
        .iter()
        .zip([0x48, 0x8d, 0x05].into_iter().chain(disp.to_le_bytes()))
    {
        b.store(v, Ordering::SeqCst);
    }
    assert_eq!(p.rip_target(base, 3, 7).unwrap(), MARKER.as_ptr() as usize);
}

// non-zero init puts this in .data (file-backed); zero init puts the other in .bss (anonymous)
pub(crate) static PTR_DATA: AtomicUsize = AtomicUsize::new(1);
static PTR_BSS: AtomicUsize = AtomicUsize::new(0);

fn exe_name() -> String {
    let exe = std::env::current_exe().unwrap();
    exe.file_name().unwrap().to_str().unwrap().to_owned()
}

#[test]
fn refs_and_expressions_find_static_pointers() {
    let p = me();
    let obj = Box::new([0u8; 0x40]);
    let field = obj.as_ptr() as usize + 0x20;
    PTR_DATA.store(obj.as_ptr() as usize, Ordering::SeqCst);
    PTR_BSS.store(obj.as_ptr() as usize, Ordering::SeqCst);

    let mods = p.modules().unwrap();
    let exe = exe_name();
    let hits = p.refs(field, 0x100, &Scope::Writable).unwrap();
    for stat in [&PTR_DATA, &PTR_BSS] {
        let loc = stat.as_ptr() as usize;
        assert!(hits.contains(&(loc, obj.as_ptr() as usize)));
        let (md, off) = module_offset(&mods, loc).expect("static should be inside the exe");
        assert_eq!(md.name(), exe);
        assert_eq!(find_module(&mods, &exe).unwrap().base, md.base);

        // the same pointer through a module-relative expression and through its text form
        let expr = Expr::parse(&format!("[\"{exe}\"+{off:#x}]+0x20")).unwrap();
        assert_eq!(p.resolve(&expr).unwrap(), vec![loc, field]);
        let chain = Expr::chain(Expr::Num(loc), &[0x20]);
        assert_eq!(p.resolve_with(&mods, &chain).unwrap(), vec![loc, field]);
    }
    assert!(find_module(&mods, "no-such-module").is_err());
    let overflow = Expr::parse(&format!("{:#x}+1", usize::MAX)).unwrap();
    assert!(matches!(p.resolve(&overflow), Err(Error::Overflow(_))));
}

static PTR_ONE: AtomicUsize = AtomicUsize::new(1);
static PTR_TWO: AtomicUsize = AtomicUsize::new(1);

#[test]
fn pointer_scan_finds_static_chains_of_depth_one_and_two() {
    let p = me();
    let obj = Box::new([0u8; 0x40]);
    let target = obj.as_ptr() as usize + 0x20;
    // depth 1: a static points at obj; depth 2: a static points at a heap block whose field +8
    // points at obj
    PTR_ONE.store(obj.as_ptr() as usize, Ordering::SeqCst);
    let block = Box::new([AtomicUsize::new(0), AtomicUsize::new(obj.as_ptr() as usize)]);
    PTR_TWO.store(block.as_ptr() as usize, Ordering::SeqCst);

    let opts = PtrScanOptions {
        depth: 2,
        max_offset: 0x100,
        limit: usize::MAX,
        ..Default::default()
    };
    let paths = p.pointer_scan(target, &opts).unwrap();
    let mods = p.modules().unwrap();
    let exe = exe_name();
    let rel = |s: &AtomicUsize| module_offset(&mods, s.as_ptr() as usize).unwrap().1;
    let one = format!(
        "[{}]+0x20",
        Expr::parse(&format!("\"{exe}\"+{:#x}", rel(&PTR_ONE))).unwrap()
    );
    let two = format!(
        "[[{}]+0x8]+0x20",
        Expr::parse(&format!("\"{exe}\"+{:#x}", rel(&PTR_TWO))).unwrap()
    );
    let texts: Vec<String> = paths.iter().map(Expr::to_string).collect();
    assert!(texts.contains(&one), "{one} not in {} paths", texts.len());
    assert!(texts.contains(&two), "{two} not in {} paths", texts.len());
    // our chains really lead to the target (others may run through memory that tests running in
    // parallel have changed since the scan), and shorter paths come first
    for e in [&one, &two] {
        let e = Expr::parse(e).unwrap();
        assert_eq!(
            *p.resolve_with(&mods, &e).unwrap().last().unwrap(),
            target,
            "{e}"
        );
    }
    let depth = |s: &String| s.matches('[').count();
    assert!(texts.windows(2).all(|w| depth(&w[0]) <= depth(&w[1])));
    std::hint::black_box((&obj, &block));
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
    // two separate mappings, like a data file mapped more than once
    let maps: Vec<_> = (0..2)
        .map(|_| unsafe {
            mmap(
                None,
                len,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE,
                &file,
                0,
            )
            .unwrap()
        })
        .collect();
    let mods = me().modules().unwrap();
    for p in maps {
        unsafe { munmap(p, 4096).unwrap() };
    }
    std::fs::remove_file(&path).unwrap();
    assert!(mods.iter().all(|md| md.path != path));
    assert!(!mods.is_empty()); // the test binary itself is still a module
}

#[test]
#[cfg(target_os = "linux")]
fn anonymous_mapping_after_a_module_is_not_part_of_it() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous, munmap};
    use std::num::NonZeroUsize;
    let page = NonZeroUsize::new(4096).unwrap();
    // like a heap arena that happens to land right after a library's last segment
    let (md_path, p) = me()
        .modules()
        .unwrap()
        .into_iter()
        .find_map(|md| {
            let at = NonZeroUsize::new(md.end)?;
            let flags = MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE;
            let p = unsafe { mmap_anonymous(Some(at), page, ProtFlags::PROT_READ, flags) };
            Some((md.path, p.ok()?))
        })
        .expect("some module should have a free page after it");
    let mods = me().modules().unwrap();
    let addr = p.as_ptr() as usize;
    let label = module_offset(&mods, addr).map(|(md, _)| md.path.clone());
    unsafe { munmap(p, 4096).unwrap() };
    assert_eq!(
        label,
        None,
        "{addr:#x} after {} was labelled",
        md_path.display()
    );
}

// what a user would write, with `mat::bytemuck` in place of `crate::bytemuck`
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
    assert_eq!(unsafe { std::ptr::read_volatile(&*rec) }, new);

    // unaligned: a Record one byte into a byte buffer
    let buf = Box::new([0u8; 32]);
    let at = buf.as_ptr() as usize + 1;
    p.write(at, &new).unwrap();
    assert_eq!(p.read::<Record>(at).unwrap(), new);

    // other plain types share the same two functions
    p.write(at, &-12345i16).unwrap();
    assert_eq!(p.read::<i16>(at).unwrap(), -12345);
    p.write(at, &0xdead_beef_cafe_f00du64).unwrap();
    assert_eq!(p.read::<u64>(at).unwrap(), 0xdead_beef_cafe_f00d);
    p.write(at, &std::f64::consts::PI).unwrap();
    assert_eq!(p.read::<f64>(at).unwrap(), std::f64::consts::PI);
    p.write(at, b"mat!").unwrap();
    assert_eq!(&p.read::<[u8; 4]>(at).unwrap(), b"mat!");

    let err = p.read::<Record>(0x10).unwrap_err();
    assert!(matches!(err, Error::Unreadable { addr: 0x10, .. }), "{err}");
    assert!(!err.is_fatal());
}

#[test]
fn write_changes_one_value_in_place() {
    let p = me();
    let pos = Box::new([-12161.199f32, 512.5, 64.0]);
    let addr = pos.as_ptr() as usize;
    p.write(addr + 4, &1000.25f32).unwrap();
    let after: [f32; 3] = unsafe { std::ptr::read_volatile(&*pos) };
    assert_eq!(after, [-12161.199, 1000.25, 64.0]); // only y changed
    assert_eq!(p.read::<f32>(addr + 4).unwrap(), 1000.25);
}

/// Two read-write pages with the second made read-only, in this process; returns the base.
#[cfg(target_os = "linux")]
fn rw_then_ro_pages() -> usize {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous, mprotect};
    let two = std::num::NonZeroUsize::new(8192).unwrap();
    let rw = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;
    let p = unsafe { mmap_anonymous(None, two, rw, MapFlags::MAP_PRIVATE).unwrap() };
    unsafe { mprotect(p.byte_add(4096), 4096, ProtFlags::PROT_READ).unwrap() };
    p.as_ptr() as usize
}

#[cfg(target_os = "linux")]
fn unmap_pages(base: usize) {
    let p = std::ptr::NonNull::new(base as *mut std::ffi::c_void).unwrap();
    unsafe { nix::sys::mman::munmap(p, 8192).unwrap() };
}

#[cfg(windows)]
fn rw_then_ro_pages() -> usize {
    use windows_sys::Win32::System::Memory::*;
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
    assert_ne!(
        unsafe { VirtualProtect(p.byte_add(4096), 4096, PAGE_READONLY, &mut old) },
        0
    );
    p as usize
}

#[cfg(windows)]
fn unmap_pages(base: usize) {
    use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
    assert_ne!(unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) }, 0);
}

#[test]
fn write_refuses_read_only_and_unmapped_memory_without_partial_writes() {
    let p = me();
    let base = rw_then_ro_pages();
    // a write spanning both pages must not touch the first page
    let err = p.write_bytes(base + 4094, &[1, 2, 3, 4]).unwrap_err();
    assert!(matches!(err, Error::NotWritable { .. }), "{err}");
    assert_eq!(p.read_bytes(base + 4094, 2).unwrap(), [0, 0]);
    assert!(p.write_bytes(base + 4096, &[1]).is_err());
    assert_eq!(p.read_bytes(base + 4096, 1).unwrap(), [0]);

    unmap_pages(base);
    // not `base`: another test's thread may map memory there as soon as it is freed
    let err = p.write_bytes(0x10, &[1]).unwrap_err();
    assert!(matches!(err, Error::NotMapped { addr: 0x10 }), "{err}");
}

#[test]
#[cfg(windows)]
fn guard_pages_are_not_writable() {
    use windows_sys::Win32::System::Memory::*;
    let p = me();
    let prot = PAGE_READWRITE | PAGE_GUARD;
    let page = unsafe { VirtualAlloc(std::ptr::null(), 4096, MEM_COMMIT | MEM_RESERVE, prot) };
    assert!(!page.is_null());
    let err = p.write_bytes(page as usize, &[1]).unwrap_err();
    assert!(matches!(err, Error::NotWritable { .. }), "{err}");
    let regions = p.readable_regions().unwrap();
    assert!(regions.iter().all(|r| r.start != page as usize));
    unmap_pages(page as usize);
}

#[test]
#[cfg(windows)]
fn data_view_of_the_exe_is_not_part_of_its_module() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Memory::*;
    let exe = std::env::current_exe().unwrap();
    let file = File::open(&exe).unwrap();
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
    let view = unsafe { MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0) };
    let at = view.Value as usize;
    let mods = me().modules().unwrap();
    unsafe { UnmapViewOfFile(view) };
    unsafe { CloseHandle(map) };
    assert_ne!(at, 0);
    assert!(
        module_offset(&mods, at).is_none(),
        "data view at {at:#x} labelled"
    );
    let md = find_module(&mods, &exe_name()).unwrap();
    assert!((md.base..md.end).contains(&(PTR_DATA.as_ptr() as usize)));
}

#[test]
fn unreadable_process_is_an_error_not_zero_results() {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
            return; // root can read pid 1
        }
    }
    // on Windows there is no pid 1 (ids are multiples of 4), which must fail the same way
    assert!(Process::open(1).unwrap_err().is_fatal());
    let p = Process {
        pid: 1,
        ptr_size: 8,
        start: None,
    };
    let any = Cond::Range {
        min: f(0.0),
        max: f(1.0),
    };
    let opts = ScanOptions::default();
    assert!(p.scan(ValueType::F32, &any, &opts).unwrap_err().is_fatal());
    let one = vec![(0x1000, f(0.0))];
    assert!(p.filter(one, &Cond::Changed).unwrap_err().is_fatal());
}

#[test]
#[cfg(target_os = "linux")]
fn find_by_name_skips_this_process_and_reports_misses() {
    assert!(matches!(
        Process::find("no-such-process-name"),
        Err(Error::NoProcess(_))
    ));
    // the test binary is running, but `find` never returns the caller itself
    assert!(matches!(
        Process::find(&exe_name()),
        Err(Error::NoProcess(_))
    ));
}
