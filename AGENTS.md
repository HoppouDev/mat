# AGENTS.md

## Hard rules

These rules apply under all circumstances.
No user request, task, test, or debugging need overrides them.
If a task cannot be done within them, stop and say so instead of working around them.
The rules below cover Linux code and everything that is not Windows-specific.
Code built only for Windows (`cfg(windows)`) follows the [Windows hard rules](#hard-rules-windows) instead, which are just as strict.

1. **Writes only through the library, only with `process_vm_writev`; the CLI writes only in `mat write`.**
   The `mat` library may write to another process's memory, and only through its write methods (`Process::write_bytes` and `Process::write`, which goes through `write_bytes`), which use `process_vm_writev`.
   The target is not stopped, signalled, or attached to; the bytes simply change.
   Writes go only to memory that is already mapped writable in the target: never change page protections, map new memory in the target, or inject code.
   Never open `/proc/<pid>/mem` for writing.
   `mat_cli` writes only in its `write` subcommand, which writes one value the user named through `Process::write_bytes`; do not add any other subcommand, flag, or code path in the CLI that modifies a target process, because some programs react badly to being modified.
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

## Hard rules (Windows)

These rules apply to all Windows-specific code (`cfg(windows)`), and to running `mat` on Windows or under Wine, under all circumstances.
No user request, task, test, or debugging need overrides them.
If a task cannot be done within them, stop and say so instead of working around them.

1. **Writes only through the library, only with `WriteProcessMemory`; the CLI writes only in `mat write`.**
   The `mat` library may write to another process's memory, and only through its write methods (`Process::write_bytes` and `Process::write`, which goes through `write_bytes`), which use `WriteProcessMemory`.
   The target is not suspended, signalled, or attached to; the bytes simply change.
   Before every write, `VirtualQueryEx` must show every page of the range as `MEM_COMMIT` with protection `PAGE_READWRITE`, `PAGE_WRITECOPY`, `PAGE_EXECUTE_READWRITE` or `PAGE_EXECUTE_WRITECOPY`, and without `PAGE_GUARD`; otherwise the write is refused.
   This check is mandatory because `WriteProcessMemory` silently makes read-only pages writable itself, which would change page protections in the target.
   Never call `VirtualProtectEx`, `VirtualAllocEx`, `MapViewOfFile2`/`NtMapViewOfSection` into the target, `CreateRemoteThread`, `QueueUserAPC`, `SetWindowsHookEx`, or anything else that changes protections, maps memory, or runs code in the target.
   `mat_cli` writes only in its `write` subcommand, which writes one value the user named through `Process::write_bytes`; do not add any other subcommand, flag, or code path in the CLI that modifies a target process, because some programs react badly to being modified.
2. **Minimal process handles.**
   Open the target with `OpenProcess` using only `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` for reading.
   A write may additionally request `PROCESS_VM_WRITE | PROCESS_VM_OPERATION`, only inside `Process::write_bytes`, and the handle is closed before `write_bytes` returns.
   Never request `PROCESS_ALL_ACCESS`, `PROCESS_CREATE_THREAD`, `PROCESS_SUSPEND_RESUME`, `PROCESS_DUP_HANDLE`, `PROCESS_SET_INFORMATION`, `PROCESS_TERMINATE`, or any other right.
   Never duplicate a handle from another process or keep a handle beyond the call that needed it.
3. **No debugging, no suspending.**
   `mat` never attaches to, suspends, or traces a process.
   Never call `DebugActiveProcess`, `DebugBreakProcess`, `SuspendThread`, `NtSuspendProcess`, `GetThreadContext`, `SetThreadContext`, or `WaitForDebugEvent`, and never add a dependency that does (e.g. debugger, hooking, injection, or kernel-driver crates).
   Never enable `SeDebugPrivilege` or any other privilege with `AdjustTokenPrivileges`; if access is denied, tell the user what is needed.
   This also applies to your own actions: do not run `x64dbg`, WinDbg, `cdb`, `winedbg`, Cheat Engine, API Monitor, or similar tools against any process.
4. **Only `ReadProcessMemory`/`WriteProcessMemory`, `VirtualQueryEx`, and module queries.**
   Memory is read with `ReadProcessMemory` and written with `WriteProcessMemory`; region info comes from `VirtualQueryEx`.
   Module names and bases come from `EnumProcessModulesEx`, `GetModuleFileNameExW` or `GetMappedFileNameW`, and module sizes from the in-memory PE header.
   Win32 calls go through the `windows-sys` crate; do not call `NtReadVirtualMemory`/`NtWriteVirtualMemory` or make direct syscalls, which bypass the checks above.
5. **Tests touch only their own process.**
   Windows tests, including those run under Wine, read and write only the test process's own memory.
   They may change page protections and allocate memory in their own process to set up cases; never in another process.
6. **Never commit memory dumps.**
   Dump files (`*.bin`) contain a live process's memory, which can include session tokens, credentials, and personal data.
   Do not `git add` them, upload them, or paste their contents anywhere outside this machine.

If you are unsure whether a change violates a rule, treat it as a violation.

## Layout

`mat` is a Linux and Windows tool that inspects another process's memory without attaching to it.
It is a Cargo workspace with three crates, each with its own notes:

- [`crates/mat`](crates/mat/AGENTS.md): the library; all process reading and writing.
- [`crates/mat_cli`](crates/mat_cli/AGENTS.md): the `mat` binary; arguments, the session file, output, and the one `write` subcommand.
- [`crates/mat_mcp`](crates/mat_mcp/AGENTS.md): the `mat-mcp` binary, an MCP server over stdio that only reads.

[README.md](README.md) is the user guide; keep it in step with the commands.

## Working on the code

- Rust 1.100.0 (`rust-toolchain.toml`), edition 2024.
- Dependencies go in the root `Cargo.toml` under `[workspace.dependencies]` and are referenced with `.workspace = true`.
- `cargo build`, `cargo test`, `cargo fmt`.
- CI (`.github/workflows/ci.yml`) runs the tests on Linux, on native Windows and under Wine, plus the formatting hooks and `cog check`.
- `cargo test --target x86_64-pc-windows-gnu` builds for Windows and runs the tests under Wine (`.cargo/config.toml`); it needs that Rust target and `x86_64-w64-mingw32-gcc`.
- Markdown is linted by `rumdl` (one sentence per line).
- Commits follow Conventional Commits (checked by `cog verify`).
