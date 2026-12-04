# AGENTS.md: `mat_cli`

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply; in particular this crate is read-only (rule 1): no subcommand, flag, or code path here may modify a target process.

## Scope

A thin wrapper that builds the `mat` binary.
It only parses arguments (clap derive), parses `module+0xoff` and `0x…` numbers, reads and writes the candidates file, and formats output.
Anything that touches the target process goes through the [`mat` library](../mat/AGENTS.md).

| Subcommand | What it does |
| --- | --- |
| `mat maps <pid>` | List the readable regions (`/proc/<pid>/maps`, or `VirtualQueryEx` on Windows) |
| `mat read <pid> <addr> <len>` | Hex-dump `len` bytes at `addr` (decimal or `0x…`) |
| `mat dump <pid> [-o file]` | Write every readable region to one file (default `dump.bin`) |
| `mat offset <file> <offset>` | Translate a byte offset in a dump file to the process address |
| `mat scan <pid> eq\|range\|unknown …` | Start a session: values of `-t` type (default `f32`) that match, or a snapshot for an unknown value |
| `mat filter <cond>` | Narrow the session: `eq`, `range`, `changed`, `unchanged`, `increased`, `decreased`, `delta <d>` |
| `mat undo` | Step the session back to before the last `scan` or `filter` (five steps are kept) |
| `mat status` | Show the session's process, type and candidate count |
| `mat find <pid> <pattern>` | Find hex bytes with `??` wildcards, or text with `--text`/`--utf16` |
| `mat sig <pid> <module> <pattern>` | Find a code signature in a module; `--rip <off>,<len>` resolves a RIP-relative operand |
| `mat watch <pid> <addr>` | Print `-n` f32s at `addr` whenever they change |
| `mat refs <pid> <addr>` | List pointers into `[addr - max-offset, addr]` (`--max-offset`, default `0x1000`); ones inside a module print as `module+offset` and sort first |
| `mat chain <pid> <start> [offsets…]` | Start at an address expression; for each offset read the pointer there and add the offset; print `-n` f32s at the result |

Scans cover writable memory by default; `--all-regions` adds read-only memory and `--module <name>` limits a scan to one module.
`--align 1` finds values that are not aligned to their size; `--tolerance` turns `eq` on floats into a range.

## Session file

`scan` writes the session file (`-c`, default `cands.txt`) and `filter` rewrites it, so `increased`/`decreased`/`delta` compare against the previous step.
Its first line is a header, `# mat 2 pid=<pid> type=<type>` plus optional `start=`, `align=` and `snapshot=`; then one `<hex addr> <value>` line per candidate.
`start=` is the process's start time; `filter` refuses a process whose start time differs, because the pid was reused by a new process (Linux only for now: Windows needs `GetProcessTimes`, which its hard rules do not allow yet).
Before each `scan` or `filter` the old session moves to `<file>.1` … `<file>.5` for `mat undo`; a snapshot is deleted once no session in that history uses it.
Files without the header (from older versions) are refused with a message to rescan.
`scan … unknown` saves a snapshot (`<file>.snap-<n>`, in the dump format) instead of a list; each `filter` narrows the snapshot until at most 100 000 candidates are left, then lists them in the session file.
The session is written to `<file>.tmp` and renamed over the old one, so a failed write keeps the previous candidates.
A permission error, an exited process, or an empty range aborts `scan`/`filter` before the file is written.
Addresses that became unreadable (freed memory) are dropped silently.

## Binary

The binary is named `mat` (`[[bin]]` in `Cargo.toml`) so existing commands and `setcap`'d installs keep working.
Rebuilding replaces `target/debug/mat` and drops any `setcap` capability on it.
