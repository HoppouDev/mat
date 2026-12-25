# AGENTS.md: `mat_cli`

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply, and rule 1 most directly: only the `write` and `patch` subcommands may modify a target process, `write` through `Process::write_bytes` and `patch` through `Patch`.

## Scope

The crate is a thin wrapper that builds the `mat` binary.
It only parses arguments (clap derive, one `Args` struct per subcommand), opens the session file, reads and writes saved pointer chains, formats output (text, or JSON with `--json`), and passes the values of `mat write` to `Process::write_bytes` and the bytes of `mat patch` to `Patch`.
Anything that touches the target process goes through the [`mat` library](../mat/AGENTS.md).

`<target>` is a pid, a process name, or `@` and the file of a dump.
Every command that only reads takes a dump, while `write`, `patch` and `watch` refuse one, and `filter` always reads the running process.
Linux matches the command name, the executable's file name and `argv[0]`'s file name, and a name that matches several processes is an error listing their pids.
A process that has exited does not count, even while its parent has not collected it yet.
Windows matches the executable's file name.
Wherever an address is taken, it is an address expression such as `0x7f00`, `module.dll+0x10`, `module.dll!name`, `assembly!Class.field.field` or `[[module.dll+0x10]+0x8]+0x48`.

| Subcommand | What it does |
| --- | --- |
| `mat maps <target>` | List the readable regions with `rwx` permissions |
| `mat modules <target>` | List loaded modules with base address and size |
| `mat symbols <target> <module>` | List the functions and variables a module exports, or an assembly's static fields, by address |
| `mat classes <target> [name]` | List the classes a Mono or .NET program has loaded as `assembly!name` with the size of an object, or only those whose name contains `name` in any case |
| `mat objects <target> <assembly!Class>` | List the objects of exactly this class in writable memory |
| `mat ps [name]` | List processes (pid, name, command line), or only those `name` matches as a `<target>` would |
| `mat read <target> <addr>` | Hex-dump `-n` bytes (default 64) with `??` for unreadable ones, or print `-n` values of `--type` |
| `mat inspect <target> <addr>...` | Guess what each pointer-sized slot of `-n` bytes (default `0x100`) holds: a pointer (`-> module+offset`), a C++ object with its class, floats, integers or text, or for an object of a Mono or .NET program each field by its name, where several addresses are shown side by side and `*` marks slots that differ |
| `mat disasm <target> <addr>` | Disassemble `-n` x86 instructions (default 20) with their bytes, labelling branch and data targets as `module+offset` |
| `mat write <target> <addr> <value>` | Write one value of `--type` (default `f32`) and print the old and new value, refused unless the whole value is already mapped writable |
| `mat patch <target> <addr> <old> <new>` | Replace hex bytes with as many others, also in read-only memory, refused unless the target holds the old ones, and only on Linux |
| `mat dump <target> [-o file]` | Write every readable region to one file (default `dump.bin`) |
| `mat offset <file> <offset>` | Translate a byte offset in a dump file to the process address |
| `mat scan <target> eq\|range\|unknown …` | Start a session with what matches: numbers of `-t` type (default `f32`, several as `f32,i32`, or `any`), `-t text`, `utf16` or `bytes`, or a struct's `--fields` |
| `mat filter <cond>` | Narrow the session: `eq`, `ne`, `gt`, `lt`, `range`, `changed`, `unchanged`, `increased`, `decreased`, `delta <d>`, or `--fields`, compared with the last step or with `--first` the first scan |
| `mat undo` | Step the session back to before the last `filter` (five steps and the first scan are kept) |
| `mat status` | Show the session's process, types and candidate count |
| `mat find <target> <pattern>` | Find hex bytes with `?` for any half of a byte, or text with `--text`/`--utf16`, and `-i` for either case |
| `mat sig <target> <module> <pattern>` | Find a code signature in a module, where `--rip <off>,<len>` resolves a RIP-relative operand, `--abs <off>` an absolute address (32-bit code) |
| `mat makesig <target> <addr>` | Print verified signatures, as ready `mat sig` commands, for a code address or for a static through the code in its module (`--module` for another) that names it |
| `mat watch <target> <addr>...` | Print `-n` values of `--type` (default one `f32`) at each address every `--interval-ms` (default 100) whenever any change, re-resolving pointers each time and reloading modules every 2 seconds and when one is missing, with one JSON line per change under `--json` |
| `mat refs <target> <addr>` | List pointers into `[addr - max-offset, addr]` (`--max-offset`, default `0x1000`), where ones inside a module print as `module+offset` and sort first |
| `mat ptrscan <target> <addr>` | Find pointer chains from statics in modules and static fields of Mono and .NET programs to `addr` (`--depth`, default 4, and `--max-offset`, default `0x1000`) and save them to `-o` (default `paths.txt`), or with `--verify` keep only saved chains that still lead to `addr`, such as after a restart, while `--also <target> <addr>` keeps only chains that hold in another run too |
| `mat resolve <target> <addr>` | Print each pointer an expression follows, then `-n` values of `--type` at the result |
| `mat completions <shell>` | Print a shell completion script |

`--json` (any position) prints results as JSON on stdout, and logs always go to stderr.
Results are printed through `output.rs`, which escapes control characters, because names come from other processes and a terminal obeys the sequences in them.
`--ptr-size 4|8` overrides the detected pointer width.
Scans cover writable memory by default, `--all-regions` adds read-only memory and `--module <name>` limits a scan to one module.
`--align 1` finds values that are not aligned to their size, and `--tolerance` turns `eq` on floats into a range.
`--tolerance` and `--ignore-case` only go with `eq`, and `--first` only with conditions that compare with an earlier value.
`scan`, `filter`, `dump`, `find`, `refs`, `objects` and `ptrscan` log their progress to stderr each second when they run longer than that.
A `find` or `refs` with more than 10 000 000 hits fails, while a scan has no limit.

## Session file

`scan` keeps its session in one file (`-c`, default `scan.mat`), which the library's `Session` reads and writes, and `filter`, `undo` and `status` open again.
A failed or cancelled command leaves it as it was.
A new `scan` replaces the session in the file, so `undo` never leads to another scan.
A file that holds anything else is never overwritten, and the message says to delete it or choose another one.
That includes sessions of builds before 0.1.0.
`filter` refuses a process that is not the run that was scanned.
Addresses that became unreadable (freed memory) are dropped silently.
A session in a device such as `/dev/null` lives in a temporary file instead, so the scan is only shown.

Dumps and sessions hold the target's memory, so `files.rs` creates them with mode 600 on Unix, and takes other users' access to a session file that was already there.
Dumps and saved chains are written as `<file>.tmp` and renamed over the old file, so a wrong target or a failed dump keeps it, and a link keeps pointing at its file.
A device is written in place, because a rename would replace it.
A dump needs a file it can seek in, so it can't go to a pipe.

## Binary

The binary is named `mat` (`[[bin]]` in `Cargo.toml`) so existing commands and `setcap`'d installs keep working.
Rebuilding replaces `target/debug/mat` and drops any `setcap` capability on it.
