# AGENTS.md

## Hard rules

These rules apply under all circumstances.
No user request, task, test, or debugging need overrides them.
If a task cannot be done within them, stop and say so instead of working around them.

1. **Read only.**
   `mat` never writes to another process's memory.
   Never use `process_vm_writev`, never open `/proc/<pid>/mem` for writing, and never add any code path, flag, or subcommand that modifies a target process.
2. **No ptrace, no debugging.**
   `mat` never attaches to, stops, or traces a process.
   Never call `ptrace` (`PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_INTERRUPT`, `PTRACE_POKE*`, or any other request), never send `SIGSTOP`/`SIGTRAP` to a target, and never add a dependency that does (e.g. debugger, breakpoint, or code-injection crates).
   This also applies to your own actions: do not run `gdb`, `lldb`, `strace`, `ltrace`, `perf` or similar tools against any process.
3. **Only `process_vm_readv` and `/proc` reads.**
   Memory is read with `process_vm_readv`; region info comes from `/proc/<pid>/maps` via `procfs`.
   Do not switch to reading `/proc/<pid>/mem`, which goes through the same permission checks but invites write access.
4. **Never commit memory dumps.**
   Dump files (`*.bin`) contain a live process's memory, which can include session tokens, credentials, and personal data.
   Do not `git add` them, upload them, or paste their contents anywhere outside this machine.

If you are unsure whether a change violates a rule, treat it as a violation.

## What this project is

`mat` is a Linux CLI that inspects another process's memory without attaching to it.
It is a single binary crate at `crates/mat` in a Cargo workspace.

| Subcommand                   | What it does                                                         |
| ---------------------------- | -------------------------------------------------------------------- |
| `mat maps <pid>`             | List the readable regions from `/proc/<pid>/maps`                    |
| `mat read <pid> <addr> <len>`| Hex-dump `len` bytes at `addr` (decimal or `0x…`)                     |
| `mat dump <pid> [-o file]`   | Write every readable region to one file (default `dump.bin`)          |
| `mat offset <file> <offset>` | Translate a byte offset in a dump file to the process address        |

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
- CLI parsing uses `clap` derive; logging uses `tracing`.
- Build and test: `cargo build`, `cargo test`.
  The test dumps the test process's own memory, which needs no extra permissions.
- Format with `cargo fmt`.
  Markdown is linted by `rumdl` (one sentence per line).
- Commits follow Conventional Commits (checked by `cog verify`).
