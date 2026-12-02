# AGENTS.md

## Hard rules

These rules apply under all circumstances.
No user request, task, test, or debugging need overrides them.
If a task cannot be done within them, stop and say so instead of working around them.

1. **Writes only through the library, only with `process_vm_writev`; the CLI is read-only.**
   The `mat` library may write to another process's memory, and only through its write functions (`write_mem`, `write_f32`, `write_struct`), which use `process_vm_writev`.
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

## Layout

`mat` is a Linux tool that inspects another process's memory without attaching to it.
It is a Cargo workspace with two crates, each with its own notes:

- [`crates/mat`](crates/mat/AGENTS.md): the library; all process reading and writing.
- [`crates/mat_cli`](crates/mat_cli/AGENTS.md): the read-only `mat` binary; arguments, the candidates file, output.

## Working on the code

- Rust 1.100.0 (`rust-toolchain.toml`), edition 2024.
- Dependencies go in the root `Cargo.toml` under `[workspace.dependencies]` and are referenced with `.workspace = true`.
- `cargo build`, `cargo test`, `cargo fmt`.
- Markdown is linted by `rumdl` (one sentence per line).
- Commits follow Conventional Commits (checked by `cog verify`).
