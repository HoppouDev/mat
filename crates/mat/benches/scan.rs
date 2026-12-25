//! Benchmarks for scans over one large region, run with `cargo bench -p mat --bench scan`.

use std::fs::File;
use std::path::PathBuf;

use mat::{Cond, Pattern, Pid, Process, ScanOptions, Value, ValueType};

/// Bytes in the benchmark's buffer, enough that the rest of this process does not matter.
const LEN: usize = 256 << 20;
/// A number the buffer never holds, so a scan reads everything and keeps nothing.
const ABSENT: u32 = 0xf1f2_f3f4;

fn main() {
    divan::main();
}

/// Opens this process, the only target a benchmark may touch.
fn me() -> Process {
    let pid = Pid::current().expect("this process's pid fits a Pid");
    Process::open(pid).expect("a process can always open itself")
}

/// Returns a buffer of numbers with no pattern, all below 2^31.
fn numbers() -> Vec<u32> {
    // The multiplier of a common linear congruential generator.
    let next = |x: &u32| Some(x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223));
    let all = std::iter::successors(Some(1u32), next);
    all.map(|x| x >> 1).take(LEN / size_of::<u32>()).collect()
}

/// Finds one exact number at its natural alignment.
#[divan::bench(sample_count = 5, sample_size = 1)]
fn exact_u32(bencher: divan::Bencher<'_, '_>) {
    let (p, values) = (me(), numbers());
    let cond = Cond::Eq(Value::U32(ABSENT));
    bencher.bench_local(|| p.scan(ValueType::U32, &cond, &ScanOptions::default()));
    divan::black_box(&values);
}

/// Finds a float at every byte.
#[divan::bench(sample_count = 3, sample_size = 1)]
fn unaligned_f32(bencher: divan::Bencher<'_, '_>) {
    let (p, values) = (me(), numbers());
    let opts = ScanOptions {
        align: Some(1),
        ..Default::default()
    };
    let cond = Cond::Eq(Value::F32(-123.456));
    bencher.bench_local(|| p.scan(ValueType::F32, &cond, &opts));
    divan::black_box(&values);
}

/// Finds a byte pattern with a wildcard.
#[divan::bench(sample_count = 5, sample_size = 1)]
fn byte_pattern(bencher: divan::Bencher<'_, '_>) {
    let (p, values) = (me(), numbers());
    let pattern: Pattern = "F4 F3 ?? F1 F0 EF".parse().expect("the pattern is valid");
    bencher.bench_local(|| p.find_pattern(&pattern, &ScanOptions::default()));
    divan::black_box(&values);
}

/// Narrows an unknown value to those that changed, when none did.
#[divan::bench(sample_count = 3, sample_size = 1)]
fn changed(bencher: divan::Bencher<'_, '_>) {
    let (p, values) = (me(), numbers());
    let dir: PathBuf = std::env::temp_dir().join(format!("mat-bench-scan-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the temp dir is writable");
    let create = |name: &str| File::create(dir.join(name)).expect("the temp dir is writable");
    let opts = ScanOptions::default();
    p.snapshot(ValueType::U32, &opts, &mut create("all"))
        .expect("this process stays readable");
    bencher.bench_local(|| {
        let mut input = File::open(dir.join("all")).expect("the snapshot was written");
        p.filter_snapshot(
            ValueType::U32,
            &opts,
            &Cond::Changed,
            &mut input,
            &mut create("kept"),
        )
        .expect("this process stays readable")
    });
    divan::black_box(&values);
    // A leftover temp dir does not affect the result.
    let _ = std::fs::remove_dir_all(&dir);
}
