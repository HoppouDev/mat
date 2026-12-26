# AGENTS.md

## Hard rules

These rules apply under all circumstances.
No user request, task, test, or debugging need overrides them.
If a task cannot be done within them, stop and say so instead of working around them.
The rules below cover Linux code and everything that is not Windows-specific.
Code built only for Windows (`cfg(windows)`) follows the [Windows hard rules](#hard-rules-windows) instead, which are just as strict.

1. **Writes only through the library's write methods, and only in the commands and tools named here.**
   The `mat` library may write to another process's memory, and only through its write methods.
   `Process::write_bytes` and `Process::write`, which goes through `write_bytes`, use `process_vm_writev` and write only to memory that is already mapped writable in the target.
   `Process::patch_bytes` writes through `/proc/<pid>/mem` and may also write to read-only memory, but only in private mappings, where the kernel gives the target its own copy of each page written.
   `patch_bytes` refuses shared mappings, because a write there could reach a file or another process.
   The target is not stopped, signalled, or attached to, and only the bytes change.
   Never change page protections, map new memory in the target, or inject code.
   Never open `/proc/<pid>/mem` for writing anywhere but `patch_bytes`, which opens it write-only and closes it before returning.
   `mat_cli` writes only in its `write` subcommand, which writes one value the user named through `Process::write_bytes`, and in its `patch` subcommand, which replaces bytes the user named through `Patch`.
   `mat_mcp` writes only in its `write_value` and `patch_memory` tools, which do the same with what the client named.
   `mat_c` writes only in its functions `mat_write` and `mat_patch`, which do the same with what the C program passed.
   `Patch` goes through `patch_bytes`, after checking that the target holds the old bytes.
   Do not add any other subcommand, tool, flag, or code path in the CLI, the server or the C interface that modifies a target process, because some programs react badly to being modified.
2. **No ptrace, no debugging.**
   `mat` never attaches to, stops, or traces a process.
   Never call `ptrace` (`PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_INTERRUPT`, `PTRACE_POKE*`, or any other request), never send `SIGSTOP`/`SIGTRAP` to a target, and never add a dependency that does, such as a debugger, breakpoint, or code-injection crate.
   This also applies to your own actions: do not run `gdb`, `lldb`, `strace`, `ltrace`, `perf` or similar tools against any process.
3. **Only `process_vm_readv`/`process_vm_writev`, `/proc` reads and two read-only queries, and `/proc/<pid>/mem` writes in `patch_bytes`.**
   Memory is read with `process_vm_readv` and written with `process_vm_writev`, except that `patch_bytes` writes through `/proc/<pid>/mem`.
   Region info comes from `/proc/<pid>/maps` via `procfs`.
   One mapping may also be looked up with the `PROCMAP_QUERY` ioctl on `/proc/<pid>/maps`, and the pages the target has touched with the `PAGEMAP_SCAN` ioctl on `/proc/<pid>/pagemap`.
   Both files are opened read-only and closed before the call returns, and no other ioctl is allowed.
   `PAGEMAP_SCAN` never gets the flag `PM_SCAN_WP_MATCHING`, because it write-protects the target's pages.
   Never write `/proc/<pid>/clear_refs`, because it changes the target's page tables.
   Never read through `/proc/<pid>/mem`, and never move another read or write onto it, because it is a second way into the target that only `patch_bytes` guards.
4. **Never commit memory dumps.**
   Dump and session files (`*.bin`, `*.mat`) contain a live process's memory, which can include session tokens, credentials, and personal data.
   Do not `git add` them, upload them, or paste their contents anywhere outside this machine.

If you are unsure whether a change violates a rule, treat it as a violation.

## Hard rules (Windows)

These rules apply to all Windows-specific code (`cfg(windows)`), and to running `mat` on Windows or under Wine, under all circumstances.
No user request, task, test, or debugging need overrides them.
If a task cannot be done within them, stop and say so instead of working around them.

1. **Writes only through the library, only with `WriteProcessMemory`, and only in the commands and tools named here.**
   The `mat` library may write to another process's memory, and only through its write methods (`Process::write_bytes` and `Process::write`, which goes through `write_bytes`), which use `WriteProcessMemory`.
   The target is not suspended, signalled, or attached to, and only the bytes change.
   Before every write, `VirtualQueryEx` must show every page of the range as `MEM_COMMIT` with protection `PAGE_READWRITE`, `PAGE_WRITECOPY`, `PAGE_EXECUTE_READWRITE` or `PAGE_EXECUTE_WRITECOPY`, and without `PAGE_GUARD`, or else the write is refused.
   This check is mandatory because `WriteProcessMemory` silently makes read-only pages writable itself, which would change page protections in the target.
   Never call `VirtualProtectEx`, `VirtualAllocEx`, `MapViewOfFile2`/`NtMapViewOfSection` into the target, `CreateRemoteThread`, `QueueUserAPC`, `SetWindowsHookEx`, or anything else that changes protections, maps memory, or runs code in the target.
   `mat_cli` writes only in its `write` subcommand, and `mat_mcp` only in its `write_value` tool, which each write one value the user or the client named through `Process::write_bytes`.
   `mat_c` writes only in its function `mat_write`, which writes the bytes the C program passed the same way.
   `mat patch`, `patch_memory` and `mat_patch` always fail on Windows, because `Process::patch_bytes` is not supported there.
   Do not add any other subcommand, tool, flag, or code path in the CLI, the server or the C interface that modifies a target process, because some programs react badly to being modified.
2. **Minimal process handles.**
   Open the target with `OpenProcess` using only `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` for reading.
   A write may additionally request `PROCESS_VM_WRITE | PROCESS_VM_OPERATION`, only inside `Process::write_bytes`, and the handle is closed before `write_bytes` returns.
   Never request `PROCESS_ALL_ACCESS`, `PROCESS_CREATE_THREAD`, `PROCESS_SUSPEND_RESUME`, `PROCESS_DUP_HANDLE`, `PROCESS_SET_INFORMATION`, `PROCESS_TERMINATE`, or any other right.
   Never duplicate a handle from another process or keep a handle beyond the call that needed it.
3. **No debugging, no suspending.**
   `mat` never attaches to, suspends, or traces a process.
   Never call `DebugActiveProcess`, `DebugBreakProcess`, `SuspendThread`, `NtSuspendProcess`, `GetThreadContext`, `SetThreadContext`, or `WaitForDebugEvent`, and never add a dependency that does, such as a debugger, hooking, injection, or kernel-driver crate.
   Never enable `SeDebugPrivilege` or any other privilege with `AdjustTokenPrivileges`.
   If access is denied, tell the user what is needed.
   This also applies to your own actions: do not run `x64dbg`, WinDbg, `cdb`, `winedbg`, Cheat Engine, API Monitor, or similar tools against any process.
4. **Only `ReadProcessMemory`/`WriteProcessMemory`, `VirtualQueryEx`, and module, name and start time queries.**
   Memory is read with `ReadProcessMemory` and written with `WriteProcessMemory`.
   Region info comes from `VirtualQueryEx`.
   Module names and bases come from `EnumProcessModulesEx`, `GetModuleFileNameExW` or `GetMappedFileNameW`, and module sizes from the in-memory PE header.
   Process names come from `CreateToolhelp32Snapshot` with only the flag `TH32CS_SNAPPROCESS`, and its handle is closed before the call returns.
   Start times come from `GetProcessTimes` on the handle opened for reading.
   Win32 calls go through the `windows-sys` crate.
   Do not call `NtReadVirtualMemory`/`NtWriteVirtualMemory` or make direct syscalls, which bypass the checks above.
5. **Tests touch only their own process.**
   Windows tests, including those run under Wine, read and write only the test process's own memory.
   They may change page protections and allocate memory in their own process to set up cases, but never in another process.
6. **Never commit memory dumps.**
   Dump and session files (`*.bin`, `*.mat`) contain a live process's memory, which can include session tokens, credentials, and personal data.
   Do not `git add` them, upload them, or paste their contents anywhere outside this machine.

If you are unsure whether a change violates a rule, treat it as a violation.

## Layout

`mat` is a Linux and Windows tool that inspects another process's memory without attaching to it.
It is a Cargo workspace with four crates, each with its own notes:

- [`crates/mat`](crates/mat/AGENTS.md): the library, with all process reading and writing, dumps and scan sessions.
- [`crates/mat_cli`](crates/mat_cli/AGENTS.md): the `mat` binary, with arguments, output, and the `write` and `patch` subcommands.
- [`crates/mat_mcp`](crates/mat_mcp/AGENTS.md): the `mat-mcp` binary, an MCP server over stdio, with the `write_value` and `patch_memory` tools.
- [`crates/mat_c`](crates/mat_c/AGENTS.md): the C interface of the library, as a shared and a static library with a header.

[README.md](README.md) is the user guide, kept in step with the commands, and `CHANGELOG.md` is generated from the commit messages, so nobody edits it by hand.

## Working on the code

- Code, comments and docs follow [STYLE.md](STYLE.md), and its Enforcement section lists the checks CI runs.
- Rust 1.100.0 (`rust-toolchain.toml`), edition 2024.
- CI (`.github/workflows/ci.yml`) runs those checks and the tests on Linux, the tests on native Windows and under Wine, plus the formatting hooks and `cog check`.
- `cargo test --target x86_64-pc-windows-gnu` builds for Windows and runs the tests under Wine (`.cargo/config.toml`).
  It needs that Rust target and `x86_64-w64-mingw32-gcc`.
- Commits follow Conventional Commits, checked by `cog verify`.
- To release, change the version in `Cargo.toml`, stage it and commit.
  A `prek` hook then writes `CHANGELOG.md` with `cog` and adds it to the commit, which gets the version as its tag, such as `git tag 1.2.3`.
  Do not run `cog bump` after that, because it would add the same section again.
