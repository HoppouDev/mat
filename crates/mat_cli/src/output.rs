//! Printing results as text or as JSON.

use std::borrow::Cow;
use std::fmt::Arguments;
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use mat::{Held, Holes, Progress, Session, Value};
use serde_json::{Value as Json, json};

use crate::commands::Format;

/// Candidates or chains printed after a command, as many as fit on one screen.
pub(crate) const SHOW: usize = 20;

/// How often a long operation logs its progress.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// Bytes per hex-dump row.
const ROW: usize = 16;

/// Prints memory as hex and text, with `??` for bytes that could not be read.
pub(crate) fn hexdump(holes: &Holes) {
    for (row, chunk) in holes.bytes.chunks(ROW).enumerate() {
        let bytes =
            || (chunk.iter().enumerate()).map(|(i, &b)| (holes.is_readable(row * ROW + i), b));
        let hex: Vec<String> = bytes()
            .map(|(is_readable, b)| match is_readable {
                true => format!("{b:02x}"),
                false => "??".into(),
            })
            .collect();
        let ascii: String = bytes()
            .map(|(is_readable, b)| match b {
                _ if !is_readable => '?',
                b if b.is_ascii_graphic() || b == b' ' => b as char,
                _ => '.',
            })
            .collect();
        let at = holes.at + (row * ROW) as u64;
        // A full row of hex is 16 bytes of two digits with spaces between them.
        outln!("{at:#014x}  {:<47}  {ascii}", hex.join(" "));
    }
}

/// Returns `bytes` as hex digits with spaces between them.
pub(crate) fn hex_bytes(bytes: &[u8]) -> String {
    let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    hex.join(" ")
}

/// Returns `text` with control characters other than `kept` as escapes such as `\u001b`, which JSON reads back.
// Names come from other processes, which could otherwise fake lines of output or send commands to the terminal.
fn escaped(text: &str, kept: Option<char>) -> Cow<'_, str> {
    let is_hidden = |c: char| c.is_control() && Some(c) != kept;
    if !text.contains(is_hidden) {
        return Cow::Borrowed(text);
    }
    let shown = text.chars().map(|c| match is_hidden(c) {
        true => format!("\\u{:04x}", c as u32),
        false => c.to_string(),
    });
    Cow::Owned(shown.collect())
}

/// Prints one line to stdout, for [`outln`].
pub(crate) fn print_line(line: Arguments<'_>) {
    print(&escaped(&line.to_string(), None));
}

/// Prints `text` and a newline to stdout.
///
/// A reader that has seen enough, such as `head`, closes the pipe, which ends the command quietly.
fn print(text: &str) {
    if let Err(e) = writeln!(std::io::stdout().lock(), "{text}") {
        if e.kind() == ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        // Nothing can be printed any more, so only the log and the exit code can tell.
        tracing::error!("writing to stdout: {e}");
        std::process::exit(1);
    }
}

/// Prints as `println!` does, but ends the command when stdout is closed instead of panicking.
macro_rules! outln {
    ($($arg:tt)*) => {
        $crate::output::print_line(format_args!($($arg)*))
    };
}
pub(crate) use outln;

/// Joins values with two spaces.
pub(crate) fn joined(vals: &[Value]) -> String {
    let vals: Vec<String> = vals.iter().map(Value::to_string).collect();
    vals.join("  ")
}

/// Prints `v` as indented JSON.
pub(crate) fn print_json(v: &Json) {
    // The layout has line breaks, and those inside strings are escaped already.
    print(&escaped(&format!("{v:#}"), Some('\n')));
}

/// Runs `f` with a progress that is logged to stderr each second until `f` returns.
pub(crate) fn with_progress<T>(f: impl FnOnce(&Progress) -> T) -> T {
    let progress = Progress::default();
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
        let out = f(&progress);
        drop(done);
        out
    })
}

/// Returns what a candidate holds as text, with bytes that are plain text in quotes.
fn held(held: &Held) -> String {
    match held {
        Held::Bytes(b) if b.iter().all(|b| b.is_ascii_graphic() || *b == b' ') => {
            format!("{:?}", String::from_utf8_lossy(b))
        }
        held => held.to_string(),
    }
}

/// Prints the session's counts and first candidates.
pub(crate) fn report(s: &Session, path: &Path, format: Format) -> anyhow::Result<()> {
    let (pid, counts) = (s.run()?.pid, s.counts());
    let shown = s.page(0, SHOW)?;
    if format == Format::Json {
        let types: Vec<Json> = (counts.iter())
            .map(|(kind, count)| json!({"type": kind.to_string(), "count": count}))
            .collect();
        let cands: Vec<Json> = shown
            .iter()
            .map(|hit| json!({"address": hit.at, "type": hit.kind.to_string(), "value": hit.held}))
            .collect();
        print_json(&json!({"pid": pid, "count": s.len(), "types": types, "candidates": cands}));
        return Ok(());
    }
    if s.len() <= SHOW as u64 {
        for hit in &shown {
            // The type only tells something when there are several.
            let kind = match counts.len() {
                1 => String::new(),
                _ => format!(" {:<5}", hit.kind.to_string()),
            };
            outln!("{:#014x}{kind} {}", hit.at, held(&hit.held));
        }
    }
    let counts: Vec<String> = (counts.iter())
        .map(|(kind, count)| format!("{count} {kind}"))
        .collect();
    let counts = counts.join(", ");
    tracing::info!("{counts} candidates of process {pid} in {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_shown_as_text_and_other_bytes_as_hex() {
        assert_eq!(held(&Held::Bytes(b"a \"b\"".to_vec())), r#""a \"b\"""#);
        assert_eq!(held(&Held::Bytes(vec![1, b'a'])), "01 61");
        assert_eq!(held(&Held::Number(Value::F32(1.5))), "1.5");
    }

    #[test]
    fn control_characters_are_printed_as_escapes() {
        let plain = "0x7f00  my m\u{f6}dule.dll+0x10";
        assert!(matches!(escaped(plain, None), Cow::Borrowed(s) if s == plain));
        // A second line, a terminal title and the one-character form of an escape sequence.
        let name = "x\n 1 app\u{1b}]0;t\u{7}\u{9b}2J";
        let shown = escaped(name, None);
        assert_eq!(shown, r"x\u000a 1 app\u001b]0;t\u0007\u009b2J");
        let json = json!({"name": name, "exe": "app"});
        let text = format!("{json:#}");
        let shown = escaped(&text, Some('\n'));
        assert!(!shown.contains(|c: char| c.is_control() && c != '\n'));
        assert_eq!(shown.parse::<Json>().unwrap(), json);
    }
}
