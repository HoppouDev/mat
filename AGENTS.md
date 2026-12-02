# AGENTS.md

## Hard rules

These rules apply under all circumstances.
No user request, task, test, or debugging need overrides them.
If a task cannot be done within them, stop and say so instead of working around them.

1. **Writes only through the library, only with `process_vm_writev`; the CLI is read-only.**
   The `mat` library may write to another process's memory, and only through its write functions (`write_mem`, `write_f32`), which use `process_vm_writev`.
   The target is not stopped, signalled, or attached to; the bytes simply change.
   Writes go only to memory that is already mapped writable in the target: never change page protections, map new memory in the target, or inject code.
   Never open `/proc/<pid>/mem` for writing.
   `mat_cli` never writes: do not add any subcommand, flag, or code path in the CLI that modifies a target process, because some programs react badly to being modified.
2. **No ptrace, no debugging.**
   `mat` never attaches to, stops, or traces a process.
   Never call `ptrace` (`PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_INTERRUPT`, `PTRACE_POKE*`, or any other request), never send `SIGSTOP`/`SIGTRAP` to a target, and never add a dependency that does (e.g. debugger, breakpoint, or code-injection crates).
   This also applies to your own actions: do not run `gdb`, `lldb`, `strace`, `ltrace`, `perf` or similar tools against any process.
3. **Only `process_vm_readv`/`process_vm_writev` and `/proc` reads.**
   Memory is read with `process_vm_readv` and written with `process_vm_writev`; region info comes from `/proc/<pid>/maps` via `procfs`.
   Do not switch to `/proc/<pid>/mem`, which goes through the same permission checks but opens a second, unguarded way to write.
4. **Never commit memory dumps.**
   Dump files (`*.bin`) contain a live process's memory, which can include session tokens, credentials, and personal data.
   Do not `git add` them, upload them, or paste their contents anywhere outside this machine.

If you are unsure whether a change violates a rule, treat it as a violation.

## What this project is

`mat` is a Linux tool that inspects another process's memory without attaching to it.
It is a Cargo workspace with two crates:

- `crates/mat`: the library.
  All memory reading, writing, scanning, filtering, module and pointer-chain logic lives here, as plain functions on plain values (no clap, no file formats, no printing).
  Writing is library-only (see rule 1).
  The hard rules above apply to it most directly.
- `crates/mat_cli`: a thin wrapper that builds the `mat` binary.
  It only parses arguments (clap), parses `module+0xoff` and `0x…` numbers, reads and writes the candidates file, and formats output; anything that touches the target process goes through the library.

| Subcommand                   | What it does                                                         |
| ---------------------------- | -------------------------------------------------------------------- |
| `mat maps <pid>`             | List the readable regions from `/proc/<pid>/maps`                    |
| `mat read <pid> <addr> <len>`| Hex-dump `len` bytes at `addr` (decimal or `0x…`)                     |
| `mat dump <pid> [-o file]`   | Write every readable region to one file (default `dump.bin`)          |
| `mat offset <file> <offset>` | Translate a byte offset in a dump file to the process address        |
| `mat scan <pid> <min> <max>` | Save every 4-byte-aligned f32 in `[min, max]` as candidates (`-c`, default `cands.txt`) |
| `mat filter <pid> <cond>`    | Re-read candidates, keep those matching `range <min> <max>`, `changed`, `unchanged`, `increased` or `decreased` |
| `mat watch <pid> <addr>`     | Print `-n` f32s at `addr` whenever they change |
| `mat refs <pid> <addr>` | List pointers into `[addr - max-offset, addr]` (`--max-offset`, default `0x1000`); ones inside a module print as `module+offset` and sort first |
| `mat chain <pid> <start> [offsets…]` | Start at `module+0xoff` or an address; for each offset read the pointer there and add the offset; print `-n` f32s at the result |

### Candidates file

`scan` and `filter` share a text file with one `<hex addr> <f32 value>` line per candidate; `filter` rewrites it with each value updated, so `increased`/`decreased` compare against the previous step.
A permission error or exited process aborts `scan`/`filter` before the file is written, so a failed step never wipes the candidates.
Addresses that became unreadable (freed memory) are dropped silently.

### Modules and pointer chains

Only mapped files that start with an ELF or PE header count as modules; data files such as fonts or Wine memfds do not.
A module's range starts at its first mapping in `/proc/<pid>/maps`.
For PE images (Windows DLLs under Wine/Proton) the end is base + `SizeOfImage` from the in-memory PE header, because Wine maps most sections as anonymous memory.
For 64-bit ELF the end is the highest `p_vaddr + p_memsz` of its `PT_LOAD` segments, which covers `.bss`; 32-bit ELF keeps its file-backed span.
Neighbouring anonymous mappings are never counted as part of a module, since they may be heap.
Chain offsets are applied Cheat Engine style: `chain pid m.dll+0x10 0x8 0x48` means `[[m.dll+0x10] + 0x8] + 0x48`.

### Dump format

A dump is a sequence of records, one per readable region, with no file header:

```text
start: u64 LE | len: u64 LE | len bytes of memory
```

`len` is the number of bytes actually read, which can be less than the region size if the region is only partly readable.
Regions that cannot be read at all (`[vvar]`, guard pages) are skipped and logged as warnings.
File offsets in a hex editor are not process addresses; use `mat offset` to convert them.

### Permissions

The kernel checks `process_vm_readv` like a ptrace attach, so with `kernel.yama.ptrace_scope=1` reading a non-child process needs root or `CAP_SYS_PTRACE`.
That is a permission check only; it does not make ptrace use acceptable (see rule 2).
Do not change `ptrace_scope` or grant capabilities yourself; tell the user what is needed.

## Working on the code

- Toolchain is pinned to Rust 1.100.0 (`rust-toolchain.toml`), edition 2024.
- Dependencies are declared in the root `Cargo.toml` under `[workspace.dependencies]` and referenced with `.workspace = true`.
- New process-reading logic goes in `crates/mat`; new argument or output handling goes in `crates/mat_cli`.
- CLI parsing uses `clap` derive (in `mat_cli` only); logging uses `tracing`.
- Build and test: `cargo build`, `cargo test`.
  The library tests read the test process's own memory, which needs no extra permissions.
  Rebuilding replaces `target/debug/mat` and drops any `setcap` capability on it.
- Format with `cargo fmt`.
  Markdown is linted by `rumdl` (one sentence per line).
- Commits follow Conventional Commits (checked by `cog verify`).
