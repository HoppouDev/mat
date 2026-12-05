//! Printing results as text or as JSON.

use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

#[cfg(test)]
use mat::{Guess, Module, module_label};
use mat::{Progress, Region, Value};
use serde_json::{Value as Json, json};

use crate::session::Session;

/// Candidates or chains printed after a command.
pub const SHOW: usize = 20;

pub fn hex(addr: usize) -> String {
    format!("{addr:#x}")
}

pub fn perms(r: &Region) -> String {
    let flag = |on, c| if on { c } else { '-' };
    [
        flag(r.readable, 'r'),
        flag(r.writable, 'w'),
        flag(r.executable, 'x'),
    ]
    .into_iter()
    .collect()
}

/// Whether byte `i` lies in one of the readable `runs`.
pub fn readable(runs: &[(usize, usize)], i: usize) -> bool {
    runs.iter().any(|&(from, to)| (from..to).contains(&i))
}

/// Prints `??` for bytes outside the readable `runs`.
pub fn hexdump(base: usize, data: &[u8], runs: &[(usize, usize)]) {
    for (row, chunk) in data.chunks(16).enumerate() {
        let at = |i| row * 16 + i;
        let hex: Vec<String> = (chunk.iter().enumerate())
            .map(|(i, b)| match readable(runs, at(i)) {
                true => format!("{b:02x}"),
                false => "??".into(),
            })
            .collect();
        let ascii: String = (chunk.iter().enumerate())
            .map(|(i, &b)| match (readable(runs, at(i)), b) {
                (false, _) => '?',
                (true, b) if b.is_ascii_graphic() || b == b' ' => b as char,
                _ => '.',
            })
            .collect();
        println!("{:#014x}  {:<47}  {ascii}", base + row * 16, hex.join(" "));
    }
}

pub fn joined(vals: &[Value]) -> String {
    let vals: Vec<String> = vals.iter().map(Value::to_string).collect();
    vals.join("  ")
}

/// A JSON number where it fits, else a string (NaN, inf).
pub fn value_json(v: &Value) -> Json {
    serde_json::from_str(&v.to_string()).unwrap_or_else(|_| json!(v.to_string()))
}

pub fn print_json(v: &Json) {
    println!("{}", serde_json::to_string_pretty(v).unwrap());
}

/// Runs `f` with a progress that is logged to stderr each second until `f` returns.
pub fn with_progress<T>(f: impl FnOnce(Arc<Progress>) -> T) -> T {
    let progress = Arc::new(Progress::default());
    let (done, finished) = channel::<()>();
    std::thread::scope(|s| {
        let shown = &progress;
        s.spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = finished.recv_timeout(Duration::from_secs(1))
            {
                let (done, total) = (shown.done(), shown.total());
                if let Some(pct) = (done * 100).checked_div(total) {
                    tracing::info!("{pct}%");
                }
            }
        });
        let out = f(Arc::clone(&progress));
        drop(done);
        out
    })
}

/// Prints the session's count and first candidates.
pub fn report(s: &Session, path: &Path, json: bool) -> anyhow::Result<()> {
    let count = s.len()?;
    let shown = &s.cands[..s.cands.len().min(SHOW)];
    if json {
        let cands: Vec<Json> = shown
            .iter()
            .map(|(a, v)| json!({"address": hex(*a), "value": value_json(v)}))
            .collect();
        print_json(&json!({
            "pid": s.pid, "type": s.ty.name(), "count": count,
            "snapshot": s.snapshot.is_some(), "candidates": cands,
        }));
    } else {
        if s.cands.len() <= SHOW {
            for (addr, v) in shown {
                println!("{addr:#014x} {v}");
            }
        }
        let kind = if s.snapshot.is_some() {
            "snapshot slots"
        } else {
            "candidates"
        };
        tracing::info!("{count} {} {kind} in {}", s.ty, path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn values_become_json_numbers_where_they_can() {
        assert_eq!(value_json(&Value::I64(-5)), json!(-5));
        assert_eq!(value_json(&Value::U64(u64::MAX)), json!(u64::MAX));
        assert_eq!(value_json(&Value::F32(1.5)), json!(1.5));
        assert_eq!(value_json(&Value::F32(f32::NAN)), json!("NaN"));
    }
}
