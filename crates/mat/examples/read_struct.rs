//! Reads a `#[repr(C)]` struct from another process through an address expression.
//!
//! `cargo run --example read_struct -- <pid> '[module.dll+0x1234]+0x10'`

use mat::bytemuck::{Pod, Zeroable};
use mat::{Expr, Process};

/// Lay the fields out exactly as the target does; the derive rejects padding.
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
    let pid: i32 = args.next().ok_or(usage)?.parse()?;
    let expr: Expr = args.next().ok_or(usage)?.parse()?;

    let p = Process::open(pid)?;
    // resolve once, then read; re-resolve if the object can move
    let addr = *p.resolve(&expr)?.last().unwrap();
    let e: Entity = p.read(addr)?;
    println!("{addr:#x}: {e:?}");
    Ok(())
}
