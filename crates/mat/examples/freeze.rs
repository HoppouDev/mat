//! Writes a value every 50 ms until Ctrl-C.
//!
//! Run it with `cargo run --example freeze -- <pid> '[module.dll+0x1234]+0x10' f32 100`.

use std::time::Duration;

use mat::{Expr, Pid, Process, ValueType};

/// How often the value is written again.
// Fast enough that the target rarely acts on its own value, slow enough to cost no CPU.
const EVERY: Duration = Duration::from_millis(50);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: freeze <pid> <address expression> <type> <value>";
    let pid: Pid = args.next().ok_or(usage)?.parse()?;
    let expr: Expr = args.next().ok_or(usage)?.parse()?;
    let ty: ValueType = args.next().ok_or(usage)?.parse()?;
    let value = ty.parse(&args.next().ok_or(usage)?)?;

    let p = Process::open(pid)?;
    let mods = p.modules()?;
    loop {
        if !p.is_same_run() {
            return Err("the process ended and another one has its pid".into());
        }
        match p.resolve_with(&mods, &expr) {
            Ok(r) => p.write_bytes(r.addr, &value.to_bytes())?,
            Err(e) if e.is_fatal() => return Err(e.into()),
            Err(e) => eprintln!("not resolvable right now: {e}"),
        }
        std::thread::sleep(EVERY);
    }
}
