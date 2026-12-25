//! Reads a `#[repr(C)]` struct from another process through an address expression.
//!
//! Run it with `cargo run --example read_struct -- <pid> '[module.dll+0x1234]+0x10'`.

use mat::bytemuck::{Pod, Zeroable};
use mat::{Expr, Memory, Pid, Process};

/// A struct in the target.
///
/// It must match the target's layout exactly, padding included.
#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[bytemuck(crate = "mat::bytemuck")]
struct Entity {
    position: [f32; 3],
    flags: u32,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: read_struct <pid> <address expression>";
    let pid: Pid = args.next().ok_or(usage)?.parse()?;
    let expr: Expr = args.next().ok_or(usage)?.parse()?;

    let p = Process::open(pid)?;
    let at = expr.resolve(&p, &p.map()?)?.at;
    let e: Entity = p.read(at)?;
    println!("{at}: {e:?}");
    Ok(())
}
