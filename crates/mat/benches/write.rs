//! Benchmarks for writing into a process, run with `cargo bench -p mat`.

use mat::{Pid, Process};

/// Bytes per page, as the library checks them.
const PAGE: usize = 0x1000;

fn main() {
    divan::main();
}

/// Opens this process, the only target a benchmark may touch.
fn me() -> Process {
    let pid = Pid::current().expect("this process's pid fits a Pid");
    Process::open(pid).expect("a process can always open itself")
}

/// Writes four bytes within one page, which skips the region check on Linux.
#[divan::bench]
fn write_within_one_page(bencher: divan::Bencher<'_, '_>) {
    let p = me();
    let value = Box::new(0u32);
    let addr = std::ptr::from_ref(&*value) as usize;
    bencher.bench_local(|| p.write(addr, &7u32).expect("the box is writable"));
}

/// Writes eight bytes across a page boundary, which still checks the regions first.
#[divan::bench]
fn write_across_pages(bencher: divan::Bencher<'_, '_>) {
    let p = me();
    let buf = vec![0u8; 2 * PAGE];
    let boundary = (buf.as_ptr() as usize / PAGE + 1) * PAGE;
    bencher.bench_local(|| {
        p.write_bytes(boundary - 4, &[7; 8])
            .expect("the buffer is writable");
    });
}

/// Writes across a page boundary through the new interface, which looks up only the mappings it needs.
#[divan::bench]
fn next_write_across_pages(bencher: divan::Bencher<'_, '_>) {
    let pid = Pid::current().expect("this process's pid fits a Pid");
    let p = mat::next::Process::open(pid).expect("a process can always open itself");
    let buf = vec![0u8; 2 * PAGE];
    let boundary = (buf.as_ptr() as usize / PAGE + 1) * PAGE;
    bencher.bench_local(|| {
        p.write_bytes(boundary - 4, &[7; 8])
            .expect("the buffer is writable");
    });
}
