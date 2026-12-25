//! Tests touch only this process's own memory (hard rules).

use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicUsize, Ordering};

use super::*;

static MARKER: [u8; 16] = *b"mat-dump-marker!";

fn me() -> Process {
    Process::open(Pid::current().unwrap()).unwrap()
}

#[test]
fn own_pointer_width_and_start_time_are_detected() {
    assert_eq!(me().ptr_size(), size_of::<usize>());
    assert!(me().with_ptr_size(3).is_err());
    // Windows can't tell yet, because its hard rules gate the call.
    assert_eq!(me().start_time(), me().start_time());
    #[cfg(target_os = "linux")]
    assert!(me().start_time().is_some_and(|t| t > 0));
    let p = me();
    assert!(p.is_run_started_at(p.start_time()));
    // Platforms without start times can't tell runs apart.
    assert!(p.is_run_started_at(None));
    assert!(p.is_same_run());
    #[cfg(target_os = "linux")]
    {
        let later = p.start_time().map(|t| t + 1);
        assert!(!p.is_run_started_at(later));
        assert!(!Process { start: later, ..p }.is_same_run());
    }
}

#[test]
fn another_program_with_the_same_pid_is_another_run() {
    let p = me();
    assert!(p.program.is_some());
    assert!(p.is_same_run_as(&me()));
    let run = |start, program: &str| Process {
        start,
        program: Some(program.into()),
        ..me()
    };
    // Windows can't tell when a process started.
    let unknown = run(None, "/x/app.exe");
    assert!(unknown.is_same_run_as(&run(None, "/x/app.exe")));
    assert!(!unknown.is_same_run_as(&run(None, "/x/other.exe")));
    assert!(!run(Some(1), "/x/app").is_same_run_as(&run(Some(2), "/x/app")));
    // A program can replace itself and stays the same process.
    assert!(run(Some(1), "/x/sh").is_same_run_as(&run(Some(1), "/x/app")));
}

#[test]
fn dump_round_trips_own_memory() {
    let path = std::env::temp_dir().join(format!("mat-test-{}.bin", std::process::id()));
    let mut file = File::create(&path).unwrap();
    let all = ScanOptions {
        scope: Scope::All,
        ..Default::default()
    };
    let total = me().dump(&all, &mut file).unwrap();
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
            // Inside a record header.
            assert!(offset_to_addr(&mut cur, pos as u64).is_err());
            found = true;
        }
        sum += len;
        pos += 16 + len;
    }
    assert_eq!(pos, data.len());
    let mut cur = std::io::Cursor::new(&data);
    // Past the end.
    assert!(offset_to_addr(&mut cur, data.len() as u64).is_err());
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

    // SAFETY: The pointer comes from a live Box this test owns.
    unsafe { std::ptr::write_volatile(&mut *v, 5000.5) };
    // Unreadable candidates (first and mid-batch) are dropped.
    let mixed = vec![
        (0x10, f(0.0)),
        (addr, f(0.0)),
        (0x20, f(0.0)),
        (addr, f(0.0)),
    ];
    let both = p.filter(ValueType::F32, &mixed, &Cond::Changed).unwrap();
    assert_eq!(both, vec![(addr, f(5000.5)); 2]);
    let empty = Cond::Range {
        min: f(2.0),
        max: f(1.0),
    };
    assert!(p.scan(ValueType::F32, &empty, &opts).is_err());
    // It needs a snapshot.
    assert!(p.scan(ValueType::F32, &Cond::Changed, &opts).is_err());
    assert!(
        p.filter(ValueType::F32, &[(addr, f(0.0))], &Cond::Eq(Value::I32(1)))
            .is_err()
    );

    // A step of three would shift the candidates at each piece of a region.
    let odd = ScanOptions {
        align: Some(3),
        ..Default::default()
    };
    assert!(p.scan(ValueType::F32, &near, &odd).is_err());

    // Conditions and types are checked even with no candidates left.
    let backwards = Cond::Range {
        min: f(5.0),
        max: f(1.0),
    };
    assert!(p.filter(ValueType::F32, &[], &backwards).is_err());
    assert!(
        p.filter(ValueType::I32, &[(addr, f(1.0))], &Cond::Changed)
            .is_err()
    );
    let kept = p.filter(ValueType::F32, &hits, &Cond::Increased).unwrap();
    assert!(kept.contains(&(addr, f(5000.5))));
    let kept = p
        .filter(ValueType::F32, &kept, &Cond::Delta(f(0.0)))
        .unwrap();
    assert!(kept.contains(&(addr, f(5000.5))));
    let changed = p.filter(ValueType::F32, &kept, &Cond::Changed).unwrap();
    assert!(changed.iter().all(|&(a, _)| a != addr));
}

#[test]
fn every_value_type_is_found_aligned_and_unaligned() {
    let p = me();
    for ty in ValueType::ALL {
        // Written once aligned and once one byte off.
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
        // Two types cover the unaligned window overlap.
        if matches!(ty, ValueType::F32 | ValueType::I64) {
            assert!(found(Some(1)).contains(&(odd, v)), "{ty}");
        }
        std::hint::black_box(&mut buf);
    }
}

#[test]
fn read_values_mark_unreadable_addresses() {
    let p = me();
    // Never mapped, unlike a freed page another test thread could map again.
    let gone = 0x10;
    let marker = MARKER.as_ptr() as usize;
    let vals = p
        .read_values(&[marker, gone, marker + 4], ValueType::U32)
        .unwrap();
    let word = |b: &[u8]| Some(Value::U32(u32::from_ne_bytes(b.try_into().unwrap())));
    assert_eq!(vals, [word(&MARKER[..4]), None, word(&MARKER[4..8])]);
}

#[test]
fn resolve_cached_loads_and_reloads_modules() {
    let p = me();
    let at = MARKER.as_ptr() as usize;
    let all = p.modules().unwrap();
    let (md, off) = module_offset(&all, at).unwrap();
    let expr = Expr::Add(
        Box::new(Expr::Module(md.name().into_owned())),
        Box::new(Expr::Num(off)),
    );
    let mut mods = Vec::new();
    assert_eq!(p.resolve_cached(&mut mods, &expr).unwrap().addr, at);
    assert!(!mods.is_empty());
    // A list from before the module was loaded is refreshed.
    let mut stale: Vec<Module> = all.iter().filter(|m| m.path != md.path).cloned().collect();
    assert_eq!(p.resolve_cached(&mut stale, &expr).unwrap().addr, at);
    assert_eq!(stale.len(), all.len());
}

#[test]
#[cfg(target_pointer_width = "64")]
fn inspect_guesses_pointers_floats_ints_and_text() {
    #[repr(C)]
    struct Sample {
        ptr: usize,
        floats: [f32; 2],
        ints: [i32; 2],
        text: [u8; 8],
    }
    let sample = Box::new(Sample {
        ptr: MARKER.as_ptr() as usize,
        floats: [1.5, 2.0],
        ints: [7, -1],
        text: *b"abcdef\0\0",
    });
    let at = &*sample as *const Sample as usize;
    let (bytes, guesses) = me().inspect(at, size_of::<Sample>()).unwrap();
    assert_eq!(bytes.len(), size_of::<Sample>());
    let expected = [
        Guess::Pointer(sample.ptr),
        Guess::Floats,
        Guess::Ints,
        Guess::Text,
    ];
    assert_eq!(guesses, expected);
    assert_eq!(me().inspect(0x10, 8).unwrap().1, [Guess::Unreadable]);
    std::hint::black_box(&sample);
}

#[cfg(feature = "disasm")]
static CODE_TARGET: AtomicU32 = AtomicU32::new(0);

/// Reaches `CODE_TARGET` through a RIP-relative operand on x86-64.
#[cfg(feature = "disasm")]
#[inline(never)]
fn read_code_target() -> u32 {
    CODE_TARGET.load(Ordering::Relaxed)
}

#[test]
#[cfg(feature = "disasm")]
fn disassembly_names_the_static_a_function_reads() {
    let p = me();
    assert_eq!(read_code_target(), 0);
    let start = read_code_target as *const () as usize;
    let (bytes, insns) = p.disassemble(start, 32).unwrap();
    assert!(!insns.is_empty() && insns.iter().all(|i| i.len > 0 && !i.text.is_empty()));
    assert_eq!(insns[0].addr, start);
    assert_eq!(bytes.len(), insns.iter().map(|i| i.len).sum::<usize>());
    let stat = CODE_TARGET.as_ptr() as usize;
    assert!(insns.iter().any(|i| i.target == Some(stat)), "{insns:#?}");
}

/// The modules other than `md`.
#[cfg(feature = "disasm")]
fn all_but(mods: &[Module], md: &Module) -> Vec<Module> {
    mods.iter().filter(|m| m.path != md.path).cloned().collect()
}

/// The pattern `mask` makes from the first instruction in `code`.
#[cfg(feature = "disasm")]
fn masked(bitness: u32, code: &[u8], mods: &[Module]) -> String {
    use iced_x86::{Decoder, DecoderOptions};
    let mut d = Decoder::with_ip(bitness, code, 0x1000, DecoderOptions::NONE);
    let insn = d.decode();
    let co = d.get_constant_offsets(&insn);
    Pattern(signature::mask(&insn, co, &code[..insn.len()], mods)).to_string()
}

#[test]
#[cfg(feature = "disasm")]
fn signatures_wildcard_displacements_branches_and_addresses() {
    let none: &[Module] = &[];
    // The instructions are mov rax, [rip+0x12345678], call rel32, jmp rel8, mov eax, [rcx+0x48] and cmp eax, 5.
    assert_eq!(
        masked(64, b"\x48\x8b\x05\x78\x56\x34\x12", none),
        "48 8B 05 ?? ?? ?? ??"
    );
    assert_eq!(masked(64, b"\xe8\x10\x00\x00\x00", none), "E8 ?? ?? ?? ??");
    assert_eq!(masked(64, b"\xeb\x05", none), "EB ??");
    assert_eq!(masked(64, b"\x8b\x41\x48", none), "8B 41 ??");
    assert_eq!(masked(64, b"\x83\xf8\x05", none), "83 F8 05");
    // In 32-bit code, mov eax, [0x401000] is wildcarded, and push 0x401000 only when it points into a module.
    assert_eq!(masked(32, b"\xa1\x00\x10\x40\x00", none), "A1 ?? ?? ?? ??");
    assert_eq!(masked(32, b"\x68\x00\x10\x40\x00", none), "68 00 10 40 00");
    let image = [Module {
        path: "/x/app.exe".into(),
        base: 0x40_0000,
        end: 0x50_0000,
    }];
    assert_eq!(
        masked(32, b"\x68\x00\x10\x40\x00", &image),
        "68 ?? ?? ?? ??"
    );
}

#[test]
#[cfg(feature = "disasm")]
fn signatures_find_a_static_again_through_its_code() {
    let p = me();
    assert_eq!(read_code_target(), 0);
    let stat = CODE_TARGET.as_ptr() as usize;
    let mods = p.modules().unwrap();
    let md = module_offset(&mods, stat).unwrap().0;
    let refs = p.code_refs(md, stat, None).unwrap();
    let func = read_code_target as *const () as usize;
    let inside = refs.iter().find(|r| (func..func + 0x100).contains(&r.insn));
    let r = inside.unwrap_or_else(|| panic!("no reference in read_code_target: {refs:#x?}"));
    assert!(matches!(r.resolve, Resolve::Rip { .. }));

    let pattern = p.make_signature(md, r.insn, REF_SIG_LEN).unwrap();
    assert_eq!(p.find_signature(&md.name(), &pattern).unwrap(), [r.insn]);
    assert_eq!(p.resolve_match(r.insn, r.resolve).unwrap(), stat);

    let sigs = p.signatures(md, stat, None).unwrap();
    assert!(!sigs.is_empty() && sigs.len() <= 3);
    for s in &sigs {
        assert_eq!(
            p.find_signature(&md.name(), &s.pattern).unwrap(),
            [s.anchor]
        );
        assert_eq!(p.resolve_match(s.anchor, s.resolve).unwrap(), stat);
    }
    let elsewhere = all_but(&mods, md);
    let err = p
        .make_signature(&elsewhere[0], func, CODE_SIG_LEN)
        .unwrap_err();
    assert!(err.to_string().contains("is not inside"), "{err}");
    // Offsets from a caller can't overflow the match address.
    let past = Resolve::Abs { field: 8 };
    assert!(matches!(
        p.resolve_match(usize::MAX, past),
        Err(Error::Overflow(_))
    ));
    assert!(matches!(
        p.rip_target(usize::MAX, 8, 1),
        Err(Error::Overflow(_))
    ));
    let code = p.signatures(md, func, None).unwrap();
    assert_eq!((code[0].anchor, code[0].resolve), (func, Resolve::Here));
}

static TWICE: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

#[test]
fn progress_counts_cancels_and_hits_are_capped() {
    let p = me();
    let value = 0x7a11_e5c3;
    TWICE.iter().for_each(|a| a.store(value, Ordering::SeqCst));
    let (ty, cond) = (ValueType::U32, Cond::Eq(Value::U32(value)));
    let progress = Arc::new(Progress::default());
    let opts = ScanOptions {
        progress: Some(Arc::clone(&progress)),
        ..Default::default()
    };
    assert!(p.scan(ty, &cond, &opts).unwrap().len() >= 2);
    assert!(progress.total() > 0);
    assert_eq!(progress.done(), progress.total());

    let capped = ScanOptions {
        limit: 1,
        ..Default::default()
    };
    let err = p.scan(ty, &cond, &capped).unwrap_err();
    assert!(matches!(err, Error::TooMany { limit: 1 }), "{err}");

    progress.cancel();
    let err = p.scan(ty, &cond, &opts).unwrap_err();
    assert!(matches!(err, Error::Cancelled), "{err}");
    let path = std::env::temp_dir().join(format!("mat-cancel-{}.bin", std::process::id()));
    let err = p
        .dump(&opts, &mut File::create(&path).unwrap())
        .unwrap_err();
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(err, Error::Cancelled), "{err}");
    // A cancelled pointer scan keeps what it found instead of failing.
    let ptr = PtrScanOptions {
        progress: Some(Arc::clone(&progress)),
        ..Default::default()
    };
    assert!(p.pointer_scan(TWICE.as_ptr() as usize, &ptr).is_ok());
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

    p.dump(&opts, &mut File::create(&paths[0]).unwrap())
        .unwrap();
    let mut prev = File::open(&paths[0]).unwrap();
    assert!(snapshot_len(&mut prev, ty, None).unwrap() > 1000);
    // SAFETY: The pointer comes from a live Box this test owns.
    unsafe { std::ptr::write_volatile(&mut *v, 0x5eed_1239) };
    let mut out = File::create(&paths[1]).unwrap();
    let kept = p
        .filter_snapshot(ty, &opts, &Cond::Increased, &mut prev, &mut out)
        .unwrap();
    drop(out);
    let mut next = File::open(&paths[1]).unwrap();
    assert_eq!(snapshot_len(&mut next, ty, None).unwrap(), kept);
    let cands = snapshot_cands(&mut next, ty, None).unwrap();
    assert!(cands.contains(&(addr, Value::U32(0x5eed_1239))));

    let mut out = File::create(&paths[2]).unwrap();
    // SAFETY: The pointer comes from a live Box this test owns.
    unsafe { std::ptr::write_volatile(&mut *v, 0x5eed_1230) };
    p.filter_snapshot(ty, &opts, &Cond::Delta(Value::U32(0)), &mut next, &mut out)
        .unwrap();
    let delta = Cond::Decreased;
    let mut last = File::open(&paths[2]).unwrap();
    let still = p
        .filter(ty, &snapshot_cands(&mut last, ty, None).unwrap(), &delta)
        .unwrap();
    for path in &paths {
        std::fs::remove_file(path).unwrap();
    }
    // `Delta(0)` dropped it.
    assert!(still.iter().all(|&(a, _)| a != addr));
    let cands2 = p.filter(ty, &cands, &delta).unwrap();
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

    // An alignment above the page size counts from address zero, not from the region.
    let big = vec![0x5au8; 1 << 16];
    let by_address = ScanOptions {
        align: Some(0x4000),
        ..Default::default()
    };
    let hits = p
        .find_pattern(&Pattern::bytes(&[0x5a; 64]), &by_address)
        .unwrap();
    assert!(hits.len() >= 3 && hits.iter().all(|a| a % 0x4000 == 0));
    std::hint::black_box(&big);

    // MARKER lives in the test binary's read-only data.
    let exe = exe_name();
    let sig = p.find_signature(&exe, &Pattern::bytes(&MARKER)).unwrap();
    assert!(sig.contains(&(MARKER.as_ptr() as usize)));
    assert!(p.find_signature("no-such-module", &pat).is_err());
    let empty = p.find_pattern(&Pattern::bytes(b""), &ScanOptions::default());
    assert!(matches!(empty, Err(Error::Invalid(_))));

    // A `lea rax, [rip + disp]` in .data is always within 2 GiB of MARKER.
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

// Non-zero init lands in .data, zero init in .bss.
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
    let hits = p.refs(field, 0x100, &ScanOptions::default()).unwrap();
    for stat in [&PTR_DATA, &PTR_BSS] {
        let loc = stat.as_ptr() as usize;
        assert!(hits.contains(&(loc, obj.as_ptr() as usize)));
        let (md, off) = module_offset(&mods, loc).expect("static should be inside the exe");
        assert_eq!(md.name(), exe);
        assert_eq!(find_module(&mods, &exe).unwrap().base, md.base);

        let expr = Expr::parse(&format!("[\"{exe}\"+{off:#x}]+0x20")).unwrap();
        let want = Resolved {
            reads: vec![loc],
            addr: field,
        };
        assert_eq!(p.resolve(&expr).unwrap(), want);
        let chain = Expr::chain(Expr::Num(loc), &[0x20]);
        assert_eq!(p.resolve_with(&mods, &chain).unwrap(), want);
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
    // Depth 1 is static -> obj, and depth 2 is static -> block, block+8 -> obj.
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
    // Only our chains, because parallel tests may change memory other chains go through.
    for e in [&one, &two] {
        let e = Expr::parse(e).unwrap();
        assert_eq!(p.resolve_with(&mods, &e).unwrap().addr, target, "{e}");
    }
    let depth = |s: &String| s.matches('[').count();
    assert!(texts.windows(2).all(|w| depth(&w[0]) <= depth(&w[1])));
    std::hint::black_box((&obj, &block));
}

static PTR_FORK: AtomicUsize = AtomicUsize::new(1);

#[test]
fn pointer_scan_finds_both_fields_that_reach_the_target() {
    let p = me();
    let obj = Box::new([0u8; 0x40]);
    let target = obj.as_ptr() as usize + 0x20;
    // Both fields of the block point at the object, so two equally long chains exist.
    let to_obj = || AtomicUsize::new(obj.as_ptr() as usize);
    let block = Box::new([AtomicUsize::new(0), to_obj(), to_obj()]);
    PTR_FORK.store(block.as_ptr() as usize, Ordering::SeqCst);
    let opts = PtrScanOptions {
        depth: 2,
        max_offset: 0x100,
        limit: usize::MAX,
        ..Default::default()
    };
    let paths = p.pointer_scan(target, &opts).unwrap();
    let mods = p.modules().unwrap();
    let (md, off) = module_offset(&mods, PTR_FORK.as_ptr() as usize).unwrap();
    let texts: Vec<String> = paths.iter().map(Expr::to_string).collect();
    for field in [8, 16] {
        let root = Expr::parse(&format!("\"{}\"+{off:#x}", md.name())).unwrap();
        let chain = format!("[[{root}]+{field:#x}]+0x20");
        assert!(texts.contains(&chain), "{chain} not in {texts:#?}");
    }
    std::hint::black_box((&obj, &block));
}

#[test]
fn pointer_scan_fails_past_its_pointer_limit() {
    let p = me();
    let obj = Box::new([0u8; 0x40]);
    PTR_LIMITED.store(obj.as_ptr() as usize, Ordering::SeqCst);
    let opts = PtrScanOptions {
        max_pointers: 0,
        ..Default::default()
    };
    let err = p.pointer_scan(obj.as_ptr() as usize, &opts).unwrap_err();
    let expected = matches!(err, Error::TooManyPointers { limit: 0, level: 1 });
    assert!(expected, "{err}");
    std::hint::black_box(&obj);
}

static PTR_LIMITED: AtomicUsize = AtomicUsize::new(1);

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
    let mods = me().modules().unwrap();
    for p in maps {
        // SAFETY: This test created it and nothing uses it afterwards.
        unsafe { munmap(p, 4096).unwrap() };
    }
    std::fs::remove_file(&path).unwrap();
    assert!(mods.iter().all(|md| md.path != path));
    // The test binary itself is still a module.
    assert!(!mods.is_empty());
}

/// Bytes the image of [`pe_file`] spans once loaded.
const PE_IMAGE_LEN: usize = 0x8000;
/// The magic of a PE image with 4-byte pointers.
const PE32: u16 = 0x10b;
/// The magic of a PE image with 8-byte pointers.
const PE64: u16 = 0x20b;

/// The headers of a PE file two pages long, with one code section that is loaded at 0x1000.
///
/// Its machine type is i386, which any-CPU programs keep when they run as 64-bit ones, and `magic` gives its pointer width.
fn pe_file(magic: u16) -> Vec<u8> {
    let mut b = vec![0u8; 0x200];
    let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    let word = |v: usize| (v as u32).to_le_bytes();
    put(0, b"MZ");
    put(0x3c, &word(0x80));
    put(0x80, b"PE\0\0");
    put(0x84, &[0x4c, 0x01]);
    // One section, and an optional header of 0xf0 bytes before the section table.
    put(0x86, &[1, 0]);
    put(0x94, &[0xf0, 0]);
    put(0x98, &magic.to_le_bytes());
    put(0xd0, &word(PE_IMAGE_LEN));
    let section = 0x80 + 0x18 + 0xf0;
    // Its address once loaded, its length and offset in the file, and the flag for code.
    for (at, v) in [(12, 0x1000), (16, 0x1c00), (20, 0x400), (36, 0x2000_0000)] {
        put(section + at, &word(v));
    }
    b
}

#[test]
fn a_module_is_where_its_image_is_loaded_and_not_where_its_file_is_mapped() {
    let p = me();
    let (first, second) = (three_pages(), three_pages());
    let (copy, image) = (first.min(second), first.max(second));
    // The loaded image repeats the header where its code section starts, as managed runtimes map it.
    for at in [copy, image, image + 0x1000] {
        p.write_bytes(at, &pe_file(PE64)).unwrap();
    }
    let path = PathBuf::from("/x/module.dll");
    let part = |start, end, executable| Region {
        executable,
        path: Some(path.clone()),
        ..Region {
            start,
            end,
            ..three_page_region(start)
        }
    };
    let as_data = part(copy, copy + 0x2000, false);
    let loaded = [
        part(image, image + 0x1000, false),
        part(image + 0x1000, image + 0x3000, true),
    ];
    let found = |regions: &[Region]| -> Vec<_> {
        let mods = p.modules_in(regions).unwrap();
        mods.iter().map(|md| (md.base, md.end)).collect()
    };
    let whole = [(image, image + PE_IMAGE_LEN)];
    assert_eq!(found(&loaded), whole);
    assert_eq!(
        found(&[std::slice::from_ref(&as_data), &loaded].concat()),
        whole
    );
    // Wine and managed runtimes also load code into memory without a file.
    let mut anonymous = loaded;
    anonymous[1].path = None;
    assert_eq!(found(&anonymous), whole);
    // A file that is only mapped as data must not cover the memory after it.
    assert_eq!(found(&[as_data]), [(copy, copy + 0x2000)]);
    unmap_pages(first, 3 * 4096);
    unmap_pages(second, 3 * 4096);
}

#[test]
fn pointers_are_as_wide_as_in_the_program_that_runs() {
    let p = me();
    let base = three_pages();
    let part = |start, end, executable| Region {
        executable,
        path: Some("/x/program.exe".into()),
        ..Region {
            start,
            end,
            ..three_page_region(start)
        }
    };
    let loaded = [
        part(base, base + 0x1000, false),
        part(base + 0x1000, base + 0x3000, true),
    ];
    let width_in = |regions: &[Region]| p.main_image(regions).unwrap().unwrap().1.ptr_size;
    // The machine type is the same for both, so it can't tell them apart.
    for (magic, width) in [(PE32, 4), (PE64, 8)] {
        p.write_bytes(base, &pe_file(magic)).unwrap();
        assert_eq!(width_in(&loaded), Some(width));
    }
    // Only a data copy of a 32-bit program, so this process's own program counts.
    p.write_bytes(base, &pe_file(PE32)).unwrap();
    let mut regions = vec![part(base, base + 0x2000, false)];
    regions.extend(p.regions().unwrap());
    assert_eq!(width_in(&regions), Some(size_of::<usize>()));
    unmap_pages(base, 3 * 4096);
}

#[test]
#[cfg(target_os = "linux")]
fn mapping_a_library_as_data_does_not_move_its_module() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap};
    use std::num::NonZeroUsize;
    let p = me();
    let library = p.modules().unwrap().into_iter().find(|md| {
        let is_library = md.name().contains(".so") && md.path.exists();
        is_library && !md.name().starts_with("ld")
    });
    let library = library.expect("the test binary links libc");
    let file = File::open(&library.path).unwrap();
    let len = NonZeroUsize::new(file.metadata().unwrap().len() as usize).unwrap();
    // Below the loaded library, where the lowest mapping used to count.
    let below = NonZeroUsize::new((library.base - (1 << 32)) & !(PAGE - 1));
    let (prot, flags) = (ProtFlags::PROT_READ, MapFlags::MAP_PRIVATE);
    // SAFETY: A new private read-only mapping that no Rust reference points into.
    let copy = unsafe { mmap(below, len, prot, flags, &file, 0).unwrap() }.as_ptr() as usize;
    let mods = p.modules().unwrap();
    unmap_pages(copy, len.get());
    assert!(copy < library.base);
    assert_eq!(*find_module(&mods, &library.name()).unwrap(), library);
    assert_eq!(module_offset(&mods, copy), None);
}

#[test]
#[cfg(target_os = "linux")]
fn anonymous_mapping_after_a_module_is_not_part_of_it() {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous, munmap};
    use std::num::NonZeroUsize;
    let page = NonZeroUsize::new(4096).unwrap();
    // Like a heap arena right after a library.
    let (md_path, p) = me()
        .modules()
        .unwrap()
        .into_iter()
        .find_map(|md| {
            let at = NonZeroUsize::new(md.end)?;
            let flags = MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE;
            // SAFETY: A new mapping in this process that no Rust reference points into.
            let p = unsafe { mmap_anonymous(Some(at), page, ProtFlags::PROT_READ, flags) };
            Some((md.path, p.ok()?))
        })
        .expect("some module should have a free page after it");
    let mods = me().modules().unwrap();
    let addr = p.as_ptr() as usize;
    let label = module_offset(&mods, addr).map(|(md, _)| md.path.clone());
    // SAFETY: This test created it and nothing uses it afterwards.
    unsafe { munmap(p, 4096).unwrap() };
    assert_eq!(
        label,
        None,
        "{addr:#x} after {} was labelled",
        md_path.display()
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

    let err = p.read::<Record>(0x10).unwrap_err();
    assert!(matches!(err, Error::Unreadable { addr: 0x10, .. }), "{err}");
    assert!(!err.is_fatal());
}

#[test]
fn reads_too_large_for_memory_are_errors() {
    let p = me();
    for len in [usize::MAX, 1 << 62] {
        let err = p.read_bytes(0x1000, len).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{err}");
        assert!(p.read_runs(0x1000, len).is_err());
        assert!(p.read_array(0x1000, ValueType::U64, len).is_err());
    }
    let err = p.read_runs(usize::MAX - 8, 16).unwrap_err();
    assert!(matches!(err, Error::Overflow(_)), "{err}");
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
    let err = p.write_bytes(0x10, &[1]).unwrap_err();
    assert!(matches!(err, Error::NotMapped { addr: 0x10 }), "{err}");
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
    let regions = p.readable_regions().unwrap();
    assert!(regions.iter().all(|r| r.start != page as usize));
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
    let mods = me().modules().unwrap();
    let regions = me().regions().unwrap();
    // SAFETY: This test created it and nothing uses it afterwards.
    unsafe { UnmapViewOfFile(view) };
    // SAFETY: This test created it and nothing uses it afterwards.
    unsafe { CloseHandle(map) };
    assert_ne!(at, 0);
    assert!(
        module_offset(&mods, at).is_none(),
        "data view at {at:#x} labelled"
    );
    // A read-only view of a file mapping reaches the file, so it counts as shared.
    let r = regions.iter().find(|r| r.start == at).unwrap();
    assert!(r.shared && !r.writable);
    assert!(regions.iter().all(|r| r.path.is_none() || !r.shared));
    let md = find_module(&mods, &exe_name()).unwrap();
    assert!((md.base..md.end).contains(&(PTR_DATA.as_ptr() as usize)));
}

/// The region of [`three_pages`] at `base`, as listed before any page was hidden.
fn three_page_region(base: usize) -> Region {
    Region {
        start: base,
        end: base + 3 * 4096,
        readable: true,
        writable: true,
        executable: false,
        shared: false,
        path: None,
        name: String::new(),
    }
}

#[test]
fn a_region_that_lost_its_first_page_is_still_searched() {
    let p = me();
    let base = three_pages();
    let mut r = three_page_region(base);
    let needle = Pattern::bytes(b"behind the freed page");
    p.write_bytes(base + 4096 + 8, b"behind the freed page")
        .unwrap();
    hide_page(base);
    // Older Wine reads its own freed pages, which leaves no hole to test.
    if p.read_bytes(base, 1).is_ok() {
        eprintln!("first page still readable here, skipping");
        unmap_pages(base, 3 * 4096);
        return;
    }
    let find = |r: &Region| {
        let regions = std::slice::from_ref(r);
        p.find_in(&needle, regions, &ScanOptions::default())
            .unwrap()
    };
    assert_eq!(find(&r), [base + 4096 + 8]);
    let read = |r: &Region| scan::read_region(&p, r, None, |_, _| Ok(()));
    assert_eq!(read(&r).unwrap(), 8192);
    // A device mapping can be large and unreadable as a whole, so it is given up at once.
    r.path = Some("/dev/device".into());
    assert!(matches!(read(&r), Err(Error::Unreadable { .. })));
    unmap_pages(base, 3 * 4096);
}

#[test]
fn reads_continue_past_a_hole_in_a_region() {
    let p = me();
    let base = three_pages();
    let r = three_page_region(base);
    let dir = std::env::temp_dir().join(format!("mat-hole-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (before, after, dump) = (dir.join("before"), dir.join("after"), dir.join("dump"));
    // The hole appears after the snapshot, like a page freed while a scan runs.
    p.dump_regions(
        std::slice::from_ref(&r),
        &mut File::create(&before).unwrap(),
        None,
    )
    .unwrap();
    hide_page(base + 4096);
    // Older Wine reads its own freed pages, which leaves no hole to test.
    if p.read_bytes(base + 4096, 1).is_ok() {
        eprintln!("middle page still readable here, skipping");
        unmap_pages(base, 3 * 4096);
        std::fs::remove_dir_all(&dir).unwrap();
        return;
    }

    let mut runs = Vec::new();
    let n = scan::read_region(&p, &r, None, |a, b| {
        runs.push((a, b.len()));
        Ok(())
    })
    .unwrap();
    assert_eq!((runs, n), (vec![(base, 4096), (base + 8192, 4096)], 8192));
    let (bytes, runs) = p.read_runs(base, 3 * 4096).unwrap();
    assert_eq!(
        (bytes.len(), runs),
        (3 * 4096, vec![(0, 4096), (8192, 3 * 4096)])
    );

    let total = p
        .dump_regions(
            std::slice::from_ref(&r),
            &mut File::create(&dump).unwrap(),
            None,
        )
        .unwrap();
    let mut f = File::open(&dump).unwrap();
    assert_eq!(total, 8192);
    assert_eq!(offset_to_addr(&mut f, 16).unwrap(), base as u64);
    assert_eq!(
        offset_to_addr(&mut f, 16 + 4096 + 16).unwrap(),
        (base + 8192) as u64
    );

    let ty = ValueType::U32;
    let mut out = File::create(&after).unwrap();
    let kept = p
        .filter_snapshot(
            ty,
            &ScanOptions::default(),
            &Cond::Unchanged,
            &mut File::open(&before).unwrap(),
            &mut out,
        )
        .unwrap();
    // Every slot outside the hole.
    assert_eq!(kept, 2 * 4096 / 4);
    unmap_pages(base, 3 * 4096);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn snapshots_of_scattered_values_narrow_like_a_list() {
    let p = me();
    let dir = std::env::temp_dir().join(format!("mat-scattered-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str| dir.join(name);
    // Some values are a few bytes apart and others several pages.
    let mut values = vec![0u8; 3 << 20];
    let base = values.as_ptr() as usize;
    // The first read of the region below ends here, so the value at `boundary - 2` straddles it.
    let boundary = scan::CHUNK - base % PAGE;
    let marks = [
        0,
        6,
        13,
        0x1003,
        0x9001,
        boundary - 2,
        1 << 20,
        (3 << 20) - 4,
    ];
    for at in marks {
        values[at..at + 4].copy_from_slice(&0x7e57_ab1eu32.to_ne_bytes());
    }
    let ty = ValueType::U32;
    let mine = |found: Vec<Cand>| -> Vec<usize> {
        let range = base..base + (3 << 20);
        let inside = found.iter().filter(|(a, _)| range.contains(a));
        inside.map(|(a, _)| a - base).collect()
    };
    let opts = ScanOptions {
        align: Some(1),
        ..Default::default()
    };
    let region = p.regions().unwrap().into_iter();
    let mut region: Vec<Region> = region
        .filter(|r| (r.start..r.end).contains(&base))
        .collect();
    region[0].start = base / PAGE * PAGE;
    p.dump_regions(&region, &mut File::create(file("all")).unwrap(), None)
        .unwrap();
    let narrow = |cond: &Cond, from: &str, to: &str| {
        let mut input = File::open(file(from)).unwrap();
        let mut out = File::create(file(to)).unwrap();
        p.filter_snapshot(ty, &opts, cond, &mut input, &mut out)
            .unwrap();
        let mut kept = File::open(file(to)).unwrap();
        mine(snapshot_cands(&mut kept, ty, Some(1)).unwrap())
    };
    let wanted = Cond::Eq(Value::U32(0x7e57_ab1e));
    assert_eq!(narrow(&wanted, "all", "some"), marks);
    // SAFETY: The byte belongs to a live buffer this test owns.
    unsafe { std::ptr::write_volatile(&mut values[0x1003], 0) };
    let left: Vec<usize> = marks.into_iter().filter(|&m| m != 0x1003).collect();
    assert_eq!(narrow(&Cond::Unchanged, "some", "fewer"), left);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn unreadable_process_is_an_error_not_zero_results() {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
            // Root can read pid 1.
            return;
        }
    }
    // Windows has no pid 1.
    let init = Pid::new(1).unwrap();
    assert!(Process::open(init).unwrap_err().is_fatal());
    let p = Process {
        pid: init,
        ptr_size: 8,
        start: None,
        program: None,
    };
    let any = Cond::Range {
        min: f(0.0),
        max: f(1.0),
    };
    let opts = ScanOptions::default();
    assert!(p.scan(ValueType::F32, &any, &opts).unwrap_err().is_fatal());
    let one = [(0x1000, f(0.0))];
    assert!(
        p.filter(ValueType::F32, &one, &Cond::Changed)
            .unwrap_err()
            .is_fatal()
    );
    let chain = [Expr::chain(Expr::Num(0x1000), &[0x10])];
    assert!(p.verify_chains(&chain, 0x10).unwrap_err().is_fatal());
}

#[test]
fn only_chains_that_lead_to_the_target_are_kept() {
    let p = me();
    let pointer = Box::new(0x1000usize);
    let start = || Expr::Num(&*pointer as *const usize as usize);
    let chains = [
        Expr::chain(start(), &[0x10]),
        Expr::chain(start(), &[0x20]),
        Expr::chain(Expr::Num(0x10), &[0x10]),
        Expr::Add(
            Box::new(Expr::Module("no-such-module".into())),
            Box::new(Expr::Num(0x1010)),
        ),
    ];
    assert_eq!(p.verify_chains(&chains, 0x1010).unwrap(), chains[..1]);
}

#[test]
fn a_snapshot_with_a_bad_alignment_writes_nothing() {
    let path = std::env::temp_dir().join(format!("mat-align-{}.bin", std::process::id()));
    let mut file = File::create(&path).unwrap();
    let opts = ScanOptions {
        align: Some(3),
        ..Default::default()
    };
    let err = me().snapshot(ValueType::U32, &opts, &mut file).unwrap_err();
    let len = file.metadata().unwrap().len();
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(err, Error::Invalid(_)), "{err}");
    assert_eq!(len, 0);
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
    let (cut, all) = (p.info(), processes().unwrap());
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
    let r = regions.iter().find(|r| r.start == at).unwrap();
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
    let (all, info) = (processes(), sys::process_info(pid));
    child.wait().unwrap();
    assert!(all.unwrap().iter().all(|p| p.pid != pid));
    assert!(matches!(info, Err(Error::Gone { .. })), "{info:?}");
}

#[test]
#[cfg(target_os = "linux")]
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
    let all = processes().unwrap();
    let mine = all.iter().find(|p| p.pid == me).unwrap();
    assert_eq!(mine.exe.as_deref(), Some(exe_name().as_str()));
    assert!(mine.is_named(&exe_name()) && !mine.is_named("no-such-process-name"));
    assert!(self::me().info().unwrap().is_named(&exe_name()));
}

#[test]
fn labels_module_addresses() {
    let mods = [Module {
        path: "/x/module.dll".into(),
        base: 0x1000,
        end: 0x9000,
    }];
    assert_eq!(
        module_label(&mods, 0x1040).as_deref(),
        Some("module.dll+0x40")
    );
    assert_eq!(module_label(&mods, 0x9000), None);
    // Every label can be used as an address again.
    for name in ["module.dll", "my module.dll", "app-1", "0x10"] {
        let mods = [Module {
            path: format!("/x/{name}").into(),
            base: 0x1000,
            end: 0x9000,
        }];
        let label = module_label(&mods, 0x1040).unwrap();
        let at = me().resolve_with(&mods, &label.parse().unwrap());
        assert_eq!(at.unwrap().addr, 0x1040, "{label}");
    }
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
    let r = regions.iter().find(|r| r.start == at).unwrap();
    assert_eq!(r.path.as_ref(), Some(&path));
    assert!(r.name.ends_with(" (deleted)"), "{}", r.name);
}

#[test]
fn describes_slots_by_their_guess() {
    let mods = [Module {
        path: "/x/module.dll".into(),
        base: 0x1000,
        end: 0x9000,
    }];
    let floats = [1.5f32.to_ne_bytes(), 2f32.to_ne_bytes()].concat();
    assert_eq!(Guess::Floats.describe(&floats, &mods), "f32 1.5, 2");
    assert_eq!(Guess::Ints.describe(&floats[..4], &mods), "i32 1069547520");
    assert_eq!(Guess::Text.describe(b"abc\0", &mods), "\"abc\"");
    let ptr = 0x1010u64.to_ne_bytes();
    let to = Guess::Pointer(0x1010);
    assert_eq!(to.describe(&ptr, &mods), "-> module.dll+0x10");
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
        .find(|r| (r.start..r.end).contains(&base))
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
        matches!(err, Error::Shared { start, .. } if start == base),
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
        matches!(err, Error::Inaccessible { start, .. } if start == base),
        "{err}"
    );
    unmap_pages(base, 4096);
}

#[test]
fn refuses_unmapped_memory() {
    let p = me();
    // A low address that is never mapped, since a freed page could be mapped again by another test's thread.
    let err = p.patch_bytes(0x10, &[1, 2]).unwrap_err();
    assert!(matches!(err, Error::NotMapped { addr: 0x10 }), "{err}");
}

#[test]
fn only_writes_inside_one_page_skip_the_region_check() {
    assert!(within_one_page(0x1000, 1));
    assert!(within_one_page(0x1000, PAGE));
    assert!(within_one_page(0x1ffc, 4));
    assert!(!within_one_page(0x1ffc, 5));
    assert!(!within_one_page(0x1000, PAGE + 1));
    assert!(!within_one_page(0x1000, 0));
    assert!(!within_one_page(usize::MAX, 2));
    assert!(within_one_page(usize::MAX, 1));
}
