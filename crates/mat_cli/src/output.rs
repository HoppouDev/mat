//! Printing results as text or as JSON.

use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use mat::{Progress, Value};
use serde_json::{Value as Json, json};

use crate::commands::Format;
use crate::session::Session;

/// Candidates or chains printed after a command, as many as fit on one screen.
pub(crate) const SHOW: usize = 20;

/// How often a long operation logs its progress.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// Bytes per hex-dump row.
const ROW: usize = 16;

/// Formats an address as `0x` hex.
pub(crate) fn hex(addr: usize) -> String {
    format!("{addr:#x}")
}

/// Returns whether byte `i` lies in one of the readable `runs`.
pub(crate) fn readable(runs: &[(usize, usize)], i: usize) -> bool {
    runs.iter().any(|&(from, to)| (from..to).contains(&i))
}

/// Prints `??` for bytes outside the readable `runs`.
pub(crate) fn hexdump(base: usize, data: &[u8], runs: &[(usize, usize)]) {
    for (row, chunk) in data.chunks(ROW).enumerate() {
        let at = |i| row * ROW + i;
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
        // A full row of hex is 16 bytes of two digits with spaces between them.
        println!("{:#014x}  {:<47}  {ascii}", base + row * ROW, hex.join(" "));
    }
}

/// Joins values with two spaces.
pub(crate) fn joined(vals: &[Value]) -> String {
    let vals: Vec<String> = vals.iter().map(Value::to_string).collect();
    vals.join("  ")
}

/// Returns a JSON number where it fits, else a string such as `NaN` or `inf`.
pub(crate) fn value_json(v: &Value) -> Json {
    serde_json::from_str(&v.to_string()).unwrap_or_else(|_| json!(v.to_string()))
}

/// Prints `v` as indented JSON.
pub(crate) fn print_json(v: &Json) {
    println!("{v:#}");
}

/// Runs `f` with a progress that is logged to stderr each second until `f` returns.
pub(crate) fn with_progress<T>(f: impl FnOnce(Arc<Progress>) -> T) -> T {
    let progress = Arc::new(Progress::default());
    let (done, finished) = channel::<()>();
    std::thread::scope(|s| {
        let shown = &progress;
        s.spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = finished.recv_timeout(PROGRESS_EVERY) {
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
pub(crate) fn report(s: &Session, path: &Path, format: Format) -> anyhow::Result<()> {
    let count = s.len()?;
    let shown = &s.cands[..s.cands.len().min(SHOW)];
    if format == Format::Json {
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
    fn values_become_json_numbers_where_they_can() {
        assert_eq!(value_json(&Value::I64(-5)), json!(-5));
        assert_eq!(value_json(&Value::U64(u64::MAX)), json!(u64::MAX));
        assert_eq!(value_json(&Value::F32(1.5)), json!(1.5));
        assert_eq!(value_json(&Value::F32(f32::NAN)), json!("NaN"));
    }
}
