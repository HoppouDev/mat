# AGENTS.md: `mat` library

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply here most directly: this crate is the only code that touches another process.

## Scope

All memory reading, writing, scanning, filtering, module and pointer-chain logic lives here, as plain functions on plain values.
It has no clap, no file formats other than the dump and no printing, and it logs with `tracing`.
Everything goes through a `Process` value (`Process::open(pid)` or `Process::find(name)`), which holds only plain values (pid, pointer width, start time, the program's file) and no OS handle between calls.
`is_same_run_as` compares two of them by pid and start time, or by the program's file on Windows, where the hard rules allow no start time yet.
A `Pid` is always positive, `Pid::current` is this process's own, and `Pid::from_target` reads a target given as text, which is a pid when it is a number and a process name otherwise.
The platform calls live in `src/linux.rs` and `src/windows.rs`, which provide the same few functions (`regions`, `regions_in`, `read`, `read_batch`, `write`, `patch`, `fatal`, `start_time`, `exe_name`, `processes`).
`linux.rs` converts the names it reads from `/proc` lossily, because a file or process name can hold any bytes and the kernel cuts a long process name even inside a letter.
Everything else is shared: `lib.rs` (`Process`, regions, modules), `expr.rs` (address expressions), `value.rs` (value types and conditions), `scan.rs`, `pattern.rs`, `snapshot.rs` (unknown-value scans), `ptrscan.rs`, `dump.rs`, `progress.rs`, `procs.rs` (process list and `find`), `inspect.rs` (slot guesses), `disasm.rs` (x86 decoding), `signature.rs` (signature generation), `image.rs` (ELF/PE headers) and `error.rs`.
Writing happens only in `Process::write_bytes`, `Process::write`, which goes through `write_bytes`, and `Process::patch_bytes`.
`write_bytes` checks `/proc/<pid>/maps` (or `VirtualQueryEx` on Windows) so that the whole range is already mapped writable before calling `process_vm_writev` (or `WriteProcessMemory`).
On Linux a write within one page skips that check, because `process_vm_writev` never forces a write into a page that is not writable and one page cannot be half-written, and the check then runs only to explain a failure.
The `write` benchmark in `benches/` measures that path at about 140 ns against about 10 µs with the check.
On Windows that check is what keeps `WriteProcessMemory` from changing page protections itself.
`patch_bytes` is Linux only and also writes into read-only memory, through `/proc/<pid>/mem`, which it opens write-only and closes before returning.
It first checks `/proc/<pid>/maps` the same way and refuses a gap, a shared mapping (`Error::Shared`) or a guard page (`Error::Inaccessible`), so it writes only into private mappings, where the kernel gives the target its own copy of each page.
On Windows it returns `Error::Unsupported`, since the Windows hard rules allow no such write.
`Region::shared` comes from the `s` or `p` in `/proc/<pid>/maps`, and on Windows it marks a `MEM_MAPPED` view that is not copy-on-write.

## Typed reads and writes

`Process::read::<T>` and `Process::write` handle any `bytemuck` plain-data type: integers, floats, arrays of them, and `#[repr(C)]` structs with `#[derive(Pod, Zeroable)]`.
The derive rejects padding and fields that are not valid for every byte pattern, which is what makes reading arbitrary target bytes into `T` sound.
Do not bypass it with `unsafe impl Pod`.
`mat` re-exports `bytemuck`, so users can derive with `#[bytemuck(crate = "mat::bytemuck")]` instead of adding their own dependency.
Reads need not be aligned and fail unless all `size_of::<T>()` bytes are readable.
`Process::read_value` and `Process::read_array` read values of a `ValueType` and fail unless every byte is readable.
`Process::read_values` reads one value at each of many addresses (one syscall per 1024 on Linux) and gives `None` where an address is unreadable, so a table of addresses refreshes cheaply.
`filter` is built on it and borrows its candidates.
`Process::read_runs` reads a range around unreadable pages and returns the readable runs with it, for views that show holes.

## Output helpers

`hex` formats an address as `0x` hex, and `module_label` as `module+0x10`, with the name quoted where an expression needs it, so every label works as an address.
The optional `serde` feature implements `Serialize` for `Pid`, as a number, and for `Value`, as a number where it fits and as a string such as `NaN` otherwise.
The CLI and the MCP server use these instead of their own copies.

## Errors

Parsers return `mat::ParseError`, and everything else returns `mat::Error`, which wraps a `ParseError` in `Error::Parse`.
The CLI and the MCP server wrap both in `anyhow`.
`Error::Denied` and `Error::Gone` (`EPERM`/`ESRCH` on Linux, `ERROR_ACCESS_DENIED`/`ERROR_INVALID_PARAMETER` on Windows) are fatal (`Error::is_fatal`): `dump`, `scan`, `refs`, `filter` and `modules` return them instead of a partial result.
`Process::open` needs only the region list, so it succeeds where reading is denied and `mat maps` still works there.
`Error::Unreadable` means one region or address is unreadable.
That region is skipped, with a warning from `dump`, and that candidate is dropped.
An error from writing the dump file aborts the dump.
`Error::Cancelled` means a `Progress` was cancelled, and `Error::TooMany` means a scan, pattern search or `refs` found more than `ScanOptions::limit` hits.

## Scanning

`scan` and `filter` work on typed values (`ValueType`: `i8`–`i64`, `u8`–`u64`, `f32`, `f64`, native byte order) and `Cond`s.
`Eq`, `Range`, `Ne`, `Gt` and `Lt` compare with a given value and can start a scan, and the others compare with the previous value.
`ScanOptions` picks the `Scope` (writable regions by default, all readable regions, or one module's image) and the alignment (the value's size by default).
Scans and pattern searches run one region per thread and return hits in address order.
Reads overlap by the value or pattern length, so nothing straddling a 1 MiB read is missed.
Pages freed or protected since the regions were listed are read around, even a region's first one, and only a mapped file or device whose first page is unreadable is skipped whole.
An unknown-value scan starts with `Process::snapshot`, a dump over the scan's scope that checks the alignment first, and narrows with `filter_snapshot`, which writes only the runs of slots that still match, so millions of candidates stay compact.
`find_pattern` and `find_signature` take a `Pattern` (hex bytes with `??` wildcards, exact bytes, or UTF-16 text).
`rip_target` follows an x86-64 RIP-relative operand.
`parse_number` parses the decimal or `0x` hex numbers that expressions and front ends take.

## Progress and limits

`ScanOptions::progress` and `PtrScanOptions::progress` take an `Arc<Progress>`: long operations count the bytes they read per 1 MiB chunk and stop with `Error::Cancelled` at the next chunk once `Progress::cancel` is called, from any thread.
A cancelled `pointer_scan` returns the chains found so far instead.
Callers that list snapshot candidates one by one do so once at most `SNAPSHOT_LIST_MAX` are left.
`ScanOptions::limit` (10 000 000 by default) caps the hits of `scan`, `find_pattern` and `refs`, so a broad first scan fails instead of running out of memory.

## Disassembly

`disasm.rs` decodes x86 and x86-64 with `iced-x86`, behind the default-on `disasm` cargo feature.
Other host architectures get `Error::Unsupported`.
Only its `decoder` and `intel` features are enabled: never enable its encoder, block encoder or `code_asm` features, because mat never assembles code (hard rule 1 forbids injecting it).
`MAX_INSN_LEN` is the longest x86 instruction in bytes.
`Process::disassemble` returns the bytes and one `Insn` per instruction, whose `target` is the branch target or the memory address it names, for callers to label with `module_offset`.

## Signatures

`signature.rs` follows common signature-maker practice.
`make_signature` decodes whole instructions from an anchor and appends each until the pattern matches only once in the module image (the scope `find_signature` scans), within 100 bytes for code and 250 at a reference.
One pass over the module finds the matches of the first 5 bytes, then each longer pattern re-checks only those matches with batched reads.
Displacements (RIP-relative, struct offsets, absolute addresses) and near-branch offsets become wildcards, from iced's `get_constant_offsets`, which must be called right after each decode.
Immediates stay exact unless they point into a loaded module, since base relocation changes absolute addresses.
Growth stops at `int3` padding, but without function bounds a signature can still run past a `ret` into the next function.
`code_refs` finds references to a static by a linear sweep of the module's executable regions, which can misread data placed in code, so `signatures` checks every signature it returns with `find_signature` and `resolve_match`.

## Pointer scanning

`Process::pointer_scan` searches backwards from the target with one pass over memory per level, keeping only the pointers whose value is at most `max_offset` below a frontier address, so memory use follows the search rather than the number of pointers in the target.
A pointer stored inside a module image is a static root and ends a path.
A location already reached by a shorter path is not expanded again, which keeps the search from exploding, but every equally short path is kept.
The last level reads only module images, since nothing stored elsewhere can start a chain.
`PtrScanOptions::max_pointers` (10 000 000 by default) caps the pointers held in memory, and a search past it fails with `Error::TooManyPointers`, which names the level.
Results are `Expr` chains, shortest first, and among equally long ones each static's nearest chain comes before the others.
After a restart `verify_chains` keeps the chains that still lead to an address, and fails when the process is out of reach instead of calling every chain wrong.
Every resolve returns a `Resolved` with the addresses it read pointers from and the final address.
Long-running readers use `resolve_cached`, which loads the module list on first use and reloads it once when a module is missing, so a module loaded later is found.

## Modules and pointer chains

Only mapped files that start with an ELF or PE header count as modules, and data files such as fonts or Wine memfds do not.
A module starts at the region that begins with its header.
A program may also map an image's file as data, as managed runtimes, debuggers and backtraces do, so `image.rs` tells the two apart: a loaded image has executable memory where its header puts a code section, and one without code is not in memory as one region that covers the whole file.
Each path gives one module, the loaded image if there is one.
A file deleted or replaced while it is mapped, such as by a rebuild, keeps its name, without the `(deleted)` that Linux adds in `/proc/<pid>/maps`.
For PE images, such as Windows DLLs under Wine, the end is base + `SizeOfImage` from the in-memory PE header, because Wine maps most sections as anonymous memory.
For ELF the end is the highest `p_vaddr + p_memsz` of its `PT_LOAD` segments, which covers `.bss`.
A file that is only mapped as data ends where that mapping does.
Neighbouring anonymous mappings are never counted as part of a module, since they may be heap.
Addresses are `Expr` values: numbers, module names, `+`/`-`, and `[x]` to read the pointer at `x`, so `[[m.dll+0x10]+0x8]+0x48` is a pointer chain (`Expr::chain` builds one from a start and offsets).
A `+` or `-` ends a module name only when a number or `[` follows it, so names such as `libstdc++.so.6` work.
Names with spaces are quoted.
Pointers are read as wide as the target's (`Process::ptr_size`), so 32-bit programs under Wine work.
The width comes from the optional header's magic of a loaded `.exe`, because the PE machine type also says i386 for managed any-CPU programs that run as 64-bit ones, else from the ELF class of `/proc/<pid>/exe`.
An `.exe` that a runtime such as Mono only maps as data does not count.
Arithmetic that overflows is an error.

## Dump format

A dump is a sequence of records, one per readable run of memory, with no file header:

```text
start: u64 LE | len: u64 LE | len bytes of memory
```

A region with unreadable pages in it (freed or protected after the regions were listed) is read around page by page and becomes one record per readable run.
Regions that cannot be read at all (`[vvar]`, guard pages) are skipped and logged as warnings.
File offsets in a hex editor are not process addresses, and `offset_to_addr` converts them.

## Permissions

The kernel checks `process_vm_readv` like a ptrace attach, so with `kernel.yama.ptrace_scope=1` reading a non-child process needs root or `CAP_SYS_PTRACE`.
That is a permission check only, and it does not make ptrace use acceptable (see rule 2).
Do not change `ptrace_scope` or grant capabilities yourself, but tell the user what is needed.
On Windows, a process of another user or a higher integrity level gives `ERROR_ACCESS_DENIED`, and `SeDebugPrivilege` is never enabled to get around it.

## Tests

The tests read and write the test process's own memory, which needs no extra permissions, on Linux and under Wine alike.
They may change page protections and map memory in their own process to set up cases, but never in another process.
