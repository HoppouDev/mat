# AGENTS.md: `mat` library

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply here most directly: this crate is the only code that touches another process.

## Scope

All memory reading, writing, scanning, filtering, module and pointer-chain logic lives here, as plain functions on plain values.
No clap, no file formats other than the dump, no printing; log with `tracing`.
The platform calls live in `src/linux.rs` and `src/windows.rs`, which provide the same few functions (`regions`, `read`, `read_batch`, `write`, `is_fatal`); everything else in `lib.rs` is shared.
Writing happens only in `write_mem`, `write_f32` and `write_struct`, all of which go through `write_mem`; it checks `/proc/<pid>/maps` (or `VirtualQueryEx` on Windows) so that the whole range is already mapped writable before calling `process_vm_writev` (or `WriteProcessMemory`).
On Windows that check is what keeps `WriteProcessMemory` from changing page protections itself.

## Typed reads and writes

`read_struct::<T>` and `write_struct` handle any `bytemuck` plain-data type: integers, floats, arrays of them, and `#[repr(C)]` structs with `#[derive(Pod, Zeroable)]`.
The derive rejects padding and fields that are not valid for every byte pattern, which is what makes reading arbitrary target bytes into `T` sound; do not bypass it with `unsafe impl Pod`.
`mat` re-exports `bytemuck`, so users can derive with `#[bytemuck(crate = "mat::bytemuck")]` instead of adding their own dependency.
Reads need not be aligned and fail unless all `size_of::<T>()` bytes are readable.

## Errors

`EPERM` and `ESRCH` on Linux, `ERROR_ACCESS_DENIED` and `ERROR_INVALID_PARAMETER` on Windows (no permission, or no such process) are fatal: `dump`, `scan`, `refs` and `filter` return an error instead of a partial result.
Other read errors mean one region or address is unreadable; that region is skipped (`dump` logs a warning) and that candidate is dropped.
An error from writing the dump file aborts the dump.

## Modules and pointer chains

Only mapped files that start with an ELF or PE header count as modules; data files such as fonts or Wine memfds do not.
A module's range starts at its first mapping in `/proc/<pid>/maps` (on Windows, its first region whose `GetMappedFileNameW` name it has).
For PE images (Windows DLLs under Wine/Proton) the end is base + `SizeOfImage` from the in-memory PE header, because Wine maps most sections as anonymous memory.
For 64-bit ELF the end is the highest `p_vaddr + p_memsz` of its `PT_LOAD` segments, which covers `.bss`; 32-bit ELF keeps its file-backed span.
Neighbouring anonymous mappings are never counted as part of a module, since they may be heap.
Chain offsets are applied Cheat Engine style: `[[m.dll+0x10] + 0x8] + 0x48` for start `m.dll+0x10` and offsets `0x8 0x48`.
An offset that overflows the pointer is an error.

## Dump format

A dump is a sequence of records, one per readable region, with no file header:

```text
start: u64 LE | len: u64 LE | len bytes of memory
```

`len` is the number of bytes actually read, which can be less than the region size if the region is only partly readable.
Regions that cannot be read at all (`[vvar]`, guard pages) are skipped and logged as warnings.
File offsets in a hex editor are not process addresses; `offset_to_addr` converts them.

## Permissions

The kernel checks `process_vm_readv` like a ptrace attach, so with `kernel.yama.ptrace_scope=1` reading a non-child process needs root or `CAP_SYS_PTRACE`.
That is a permission check only; it does not make ptrace use acceptable (see rule 2).
Do not change `ptrace_scope` or grant capabilities yourself; tell the user what is needed.
On Windows, a process of another user or a higher integrity level gives `ERROR_ACCESS_DENIED`; never enable `SeDebugPrivilege` to get around it.

## Tests

The tests read and write the test process's own memory, which needs no extra permissions, on Linux and under Wine alike.
They may change page protections and map memory in their own process to set up cases; never in another process.
