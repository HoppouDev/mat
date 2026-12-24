//! Benchmarks for narrowing an unknown-value scan, run with `cargo bench -p mat --bench filter`.

use std::fs::File;
use std::path::PathBuf;

use mat::{Cond, Pid, Process, ScanOptions, Value, ValueType};

/// Values in the benchmark's buffer, 64 MiB of them.
const VALUES: usize = 16 << 20;
/// Every how many values one changes, so the kept ones end up in runs of one.
const STRIDE: usize = 16;

fn main() {
    divan::main();
}

/// A snapshot of this process, the only target a benchmark may touch.
struct Bench {
    p: Process,
    dir: PathBuf,
}

impl Bench {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mat-bench-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("the temp dir is writable");
        let pid = Pid::current().expect("this process's pid fits a Pid");
        let p = Process::open(pid).expect("a process can always open itself");
        Bench { p, dir }
    }

    /// Creates the file `name` for writing.
    fn create(&self, name: &str) -> File {
        File::create(self.dir.join(name)).expect("the temp dir is writable")
    }

    /// Narrows the snapshot `from` into `to` and returns how many values were kept.
    fn filter(&self, cond: &Cond, from: &str, to: &str) -> u64 {
        let mut input = File::open(self.dir.join(from)).expect("the snapshot was written");
        let opts = ScanOptions::default();
        self.p
            .filter_snapshot(
                ValueType::U32,
                &opts,
                cond,
                &mut input,
                &mut self.create(to),
            )
            .expect("this process stays readable")
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        // A leftover temp dir does not affect the result.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Compares every value with its snapshot, which keeps nearly all of them in long runs.
#[divan::bench(sample_count = 5, sample_size = 1)]
fn unchanged_values(bencher: divan::Bencher<'_, '_>) {
    let values = vec![7u32; VALUES];
    let b = Bench::new("unchanged");
    b.p.dump(&ScanOptions::default(), &mut b.create("all"))
        .expect("this process stays readable");
    bencher.bench_local(|| b.filter(&Cond::Unchanged, "all", "kept"));
    divan::black_box(&values);
}

/// Narrows a snapshot of single scattered values, as after a few filters.
#[divan::bench(sample_count = 5, sample_size = 1)]
fn scattered_values(bencher: divan::Bencher<'_, '_>) {
    let mut values = vec![7u32; VALUES];
    let b = Bench::new("scattered");
    for v in values.iter_mut().step_by(STRIDE) {
        *v = 9;
    }
    b.p.dump(&ScanOptions::default(), &mut b.create("all"))
        .expect("this process stays readable");
    b.filter(&Cond::Eq(Value::U32(9)), "all", "scattered");
    bencher.bench_local(|| b.filter(&Cond::Unchanged, "scattered", "kept"));
    divan::black_box(&values);
}
