# AGENTS.md: `mat_cli`

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply, and rule 1 most directly: only the `write` subcommand may modify a target process, and only through `Process::write_bytes`.

## Scope

The crate is a thin wrapper that builds the `mat` binary.
It only parses arguments (clap derive, one `Args` struct per subcommand), reads and writes the session file and saved pointer chains, formats output (text, or JSON with `--json`), and passes `mat write` values to `Process::write_bytes`.
Anything that touches the target process goes through the [`mat` library](../mat/AGENTS.md).

`<target>` is a pid or a process name.
Linux matches the command name, the executable's file name and `argv[0]`'s file name, and a name that matches several processes is an error listing their pids.
A process that has exited does not count, even while its parent has not collected it yet.
Finding a process by name is Linux-only for now: Windows needs `CreateToolhelp32Snapshot`, which its hard rules do not allow yet.
Wherever an address is taken, it is an address expression such as `0x7f00`, `module.dll+0x10` or `[[module.dll+0x10]+0x8]+0x48`.

| Subcommand | What it does |
| --- | --- |
| `mat maps <target>` | List the readable regions with `rwx` permissions |
| `mat modules <target>` | List loaded modules with base address and size |
| `mat ps [name]` | List processes (pid, name, command line), or only those `name` matches as a `<target>` would (Linux only for now) |
| `mat read <target> <addr>` | Hex-dump `-n` bytes (default 64) with `??` for unreadable ones, or print `-n` values of `--type` |
| `mat inspect <target> <addr>` | Guess what each pointer-sized slot of `-n` bytes (default `0x100`) holds: a pointer (`-> module+offset`), floats, integers or text |
| `mat disasm <target> <addr>` | Disassemble `-n` x86 instructions (default 20) with their bytes, labelling branch and data targets as `module+offset` |
| `mat write <target> <addr> <value>` | Write one value of `--type` (default `f32`) and print the old and new value, refused unless the whole value is already mapped writable |
| `mat dump <target> [-o file]` | Write every readable region to one file (default `dump.bin`) |
| `mat offset <file> <offset>` | Translate a byte offset in a dump file to the process address |
| `mat scan <target> eq\|range\|unknown …` | Start a session: values of `-t` type (default `f32`) that match, or a snapshot for an unknown value |
| `mat filter <cond>` | Narrow the session: `eq`, `ne`, `gt`, `lt`, `range`, `changed`, `unchanged`, `increased`, `decreased`, `delta <d>` |
| `mat undo` | Step the session back to before the last `scan` or `filter` (five steps are kept) |
| `mat status` | Show the session's process, type and candidate count |
| `mat find <target> <pattern>` | Find hex bytes with `??` wildcards, or text with `--text`/`--utf16` |
| `mat sig <target> <module> <pattern>` | Find a code signature in a module, where `--rip <off>,<len>` resolves a RIP-relative operand, `--abs <off>` an absolute address (32-bit code) |
| `mat makesig <target> <addr>` | Print verified signatures, as ready `mat sig` commands, for a code address or for a static through the code in its module (`--module` for another) that names it |
| `mat watch <target> <addr>...` | Print `-n` values of `--type` (default one `f32`) at each address every `--interval-ms` (default 100) whenever any change, re-resolving pointers each time and reloading modules every 2 seconds and when one is missing, with one JSON line per change under `--json` |
| `mat refs <target> <addr>` | List pointers into `[addr - max-offset, addr]` (`--max-offset`, default `0x1000`), where ones inside a module print as `module+offset` and sort first |
| `mat ptrscan <target> <addr>` | Find pointer chains from static addresses to `addr` (`--depth`, default 4, and `--max-offset`, default `0x1000`) and save them to `-o` (default `paths.txt`), or with `--verify` keep only saved chains that still lead to `addr`, such as after a restart |
| `mat resolve <target> <addr>` | Print each pointer an expression follows, then `-n` values of `--type` at the result |
| `mat completions <shell>` | Print a shell completion script |

`--json` (any position) prints results as JSON on stdout, and logs always go to stderr.
Results are printed through `output.rs`, which escapes control characters, because names come from other processes and a terminal obeys the sequences in them.
`--ptr-size 4|8` overrides the detected pointer width.
Scans cover writable memory by default, `--all-regions` adds read-only memory and `--module <name>` limits a scan to one module.
`--align 1` finds values that are not aligned to their size, and `--tolerance` turns `eq` on floats into a range.
`scan`, `filter`, `dump`, `find`, `refs` and `ptrscan` log their progress to stderr each second when they run longer than that.
A first scan stops at 10 000 000 hits with a message to use `unknown` and `filter` instead.

## Session file

`scan` writes the session file (`-c`, default `cands.txt`) and `filter` rewrites it, so `increased`/`decreased`/`delta` compare against the previous step.
Its first line is a header, `# mat 2 pid=<pid> type=<type>` plus optional `start=`, `align=` and `snapshot=`, which comes last because its file name can hold spaces.
Then comes one `<hex addr> <value>` line per candidate.
A NaN is written as its bits in `0x` hex, because `changed` and `unchanged` compare bits.
`start=` is the process's start time, and `filter` refuses a process whose start time differs, because the pid was reused by a new process (Linux only for now: Windows needs `GetProcessTimes`, which its hard rules do not allow yet).
Before each `scan` or `filter` the old session moves to `<file>.1` … `<file>.5` for `mat undo`, and a snapshot is deleted once no session in that history uses it.
Files without the header (from older versions) are refused with a message to rescan.
`scan … unknown` saves a snapshot (`<file>.snap-<n>`, in the dump format) instead of a list.
Any other name in `snapshot=` is refused, because a session file may come from someone else and snapshots get deleted.
Each `filter` narrows the snapshot until at most 100 000 candidates are left, then lists them in the session file.
The session is written to `<file>.tmp` before the old one moves into the history, so a failed write keeps the previous candidates, and an unfinished snapshot is deleted.
A permission error, an exited process, or an empty range aborts `scan`/`filter` before the file is written.
Addresses that became unreadable (freed memory) are dropped silently.
Dumps, snapshots and sessions hold the target's memory, so `files.rs` creates them with mode 600 on Unix, and refuses a temporary file that is already there and can't be removed.
Every output file is written as `<file>.tmp` and renamed over the old one, so a wrong target or a failed dump keeps it, and a link keeps pointing at its file.
A device such as `/dev/null` or a pipe is written in place, because a rename would replace it, so a session there has no history and can't start from a snapshot.

## Binary

The binary is named `mat` (`[[bin]]` in `Cargo.toml`) so existing commands and `setcap`'d installs keep working.
Rebuilding replaces `target/debug/mat` and drops any `setcap` capability on it.
