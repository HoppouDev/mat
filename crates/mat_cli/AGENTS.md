# AGENTS.md: `mat_cli`

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply; in particular this crate is read-only (rule 1): no subcommand, flag, or code path here may modify a target process.

## Scope

A thin wrapper that builds the `mat` binary.
It only parses arguments (clap derive), parses `module+0xoff` and `0x…` numbers, reads and writes the candidates file, and formats output.
Anything that touches the target process goes through the [`mat` library](../mat/AGENTS.md).

| Subcommand                   | What it does                                                         |
| ---------------------------- | -------------------------------------------------------------------- |
| `mat maps <pid>`             | List the readable regions (`/proc/<pid>/maps`, or `VirtualQueryEx` on Windows) |
| `mat read <pid> <addr> <len>`| Hex-dump `len` bytes at `addr` (decimal or `0x…`)                     |
| `mat dump <pid> [-o file]`   | Write every readable region to one file (default `dump.bin`)          |
| `mat offset <file> <offset>` | Translate a byte offset in a dump file to the process address        |
| `mat scan <pid> <min> <max>` | Save every 4-byte-aligned f32 in `[min, max]` as candidates (`-c`, default `cands.txt`) |
| `mat filter <pid> <cond>`    | Re-read candidates, keep those matching `range <min> <max>`, `changed`, `unchanged`, `increased` or `decreased` |
| `mat watch <pid> <addr>`     | Print `-n` f32s at `addr` whenever they change |
| `mat refs <pid> <addr>` | List pointers into `[addr - max-offset, addr]` (`--max-offset`, default `0x1000`); ones inside a module print as `module+offset` and sort first |
| `mat chain <pid> <start> [offsets…]` | Start at `module+0xoff` or an address; for each offset read the pointer there and add the offset; print `-n` f32s at the result |

In `module+0xoff` the offset follows the last `+`, so module names such as `libstdc++.so.6` work.

## Candidates file

`scan` and `filter` share a text file with one `<hex addr> <f32 value>` line per candidate; `filter` rewrites it with each value updated, so `increased`/`decreased` compare against the previous step.
The file is written to `<file>.tmp` and renamed over the old one, so a failed write keeps the previous candidates.
A permission error, an exited process, or an empty range (`min > max`) aborts `scan`/`filter` before the file is written.
Addresses that became unreadable (freed memory) are dropped silently.

## Binary

The binary is named `mat` (`[[bin]]` in `Cargo.toml`) so existing commands and `setcap`'d installs keep working.
Rebuilding replaces `target/debug/mat` and drops any `setcap` capability on it.
