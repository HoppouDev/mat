//! Keeps writing one value to another process, re-resolving the address each time, until Ctrl-C.
//! Writing is a library-only feature: the `mat` CLI never writes (see the hard rules).
//!
//! `cargo run --example freeze -- <pid> '[module.dll+0x1234]+0x10' f32 100`

use std::time::Duration;

use mat::{Expr, Process, ValueType};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: freeze <pid> <address expression> <type> <value>";
    let pid: i32 = args.next().ok_or(usage)?.parse()?;
    let expr: Expr = args.next().ok_or(usage)?.parse()?;
    let ty: ValueType = args.next().ok_or(usage)?.parse()?;
    let value = ty.parse(&args.next().ok_or(usage)?)?;

    let p = Process::open(pid)?;
    let mods = p.modules()?;
    loop {
        // the write is refused unless the target already has the whole value mapped writable
        match p.resolve_with(&mods, &expr) {
            Ok(path) => p.write_bytes(*path.last().unwrap(), &value.to_bytes())?,
            Err(e) if e.is_fatal() => return Err(e.into()),
            Err(e) => eprintln!("not resolvable right now: {e}"),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
