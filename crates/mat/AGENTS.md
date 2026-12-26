# AGENTS.md: `mat` library

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply here most directly: this crate is the only code that touches another process.

## Scope

All memory reading, writing, scanning, filtering, module and pointer-chain logic lives here.
It has no clap and no printing, its only file format is the one for dumps and sessions, and it logs with `tracing`.
What both front ends need belongs here too, such as `Target` (a process or a dump) and `ScanType` (a scan's type as users write it).

| Files in `src` | What they hold |
| --- | --- |
| `memory.rs`, `batch.rs`, `addr.rs` | The reading interface, many reads at once, addresses and typed pointers |
| `process.rs`, `os/`, `pid.rs`, `procs.rs` | A running process, the only code that writes to one, and the platform calls |
| `map.rs`, `image.rs`, `symbols.rs` | Regions and modules, ELF and PE headers, exported names |
| `dump.rs`, `store.rs`, `private.rs`, `target.rs` | Dumps, the file they share with sessions, and a target of either kind |
| `scan/` | The scan engine, sessions and what they look for |
| `pieces.rs`, `search.rs`, `pattern.rs`, `fields.rs` | Splitting work over all cores, searches, and what they match |
| `expr.rs`, `resolver.rs`, `watch.rs`, `chains.rs` | Address expressions, resolving them for long, changes, and pointer chains |
| `managed/` | Classes, fields and objects of Mono and .NET programs |
| `code/`, `patch.rs` | Disassembly, code references, signatures, and changes to code |
| `types.rs`, `value.rs` | Slot guesses and C++ class names, and number types with their conditions |

## Reading

Everything that only reads takes `&impl Memory`, so it works on a `Process`, a `Dump` and the test fixture alike.
`Memory` has four required methods (`read_many`, `regions`, `width`, `run`), and `touched` where the platform can tell which pages were ever used.
It is object safe, and `&dyn Memory` implements it too.
Every read is exact or an `Error::Unreadable` with how much was there, and only `read_holes` returns memory with gaps.
Reads need not be aligned.
Typed reads take any `bytemuck` plain-data type, such as a `#[repr(C)]` struct with `#[derive(Pod, Zeroable)]`.
The derive rejects padding and fields that are not valid for every byte pattern, which is what makes reading arbitrary target bytes into `T` sound.
Do not bypass it with `unsafe impl Pod`, except for `Ptr32` and `Ptr64`, which are plain integers that the derive can't cover.
`mat` re-exports `bytemuck`, so users can derive with `#[bytemuck(crate = "mat::bytemuck")]` instead of adding their own dependency.
`Addr` is 64 bits wide on every host, so a 32-bit build can read a dump of a 64-bit program.

## Processes

A `Process` holds only plain values (its `Run` and pointer width) and no OS handle between calls.
A `Run` is the pid, start time and program, and tells a reused pid apart.
Sessions and dumps store it.
The platform calls live in `os/linux.rs` (with its two ioctls in `os/query.rs`) and `os/windows.rs`, which provide the same functions.
`os/linux.rs` converts the names it reads from `/proc` lossily, because a file or process name can hold any bytes and the kernel cuts a long process name even inside a letter.
The pointer width comes from the optional header's magic of a loaded `.exe`, because the PE machine type also says i386 for managed any-CPU programs that run as 64-bit ones, else from the ELF class of the main program.
An `.exe` that a runtime such as Mono only maps as data does not count.

## Writing

Writing happens only in `Process::write_bytes`, `Process::write`, which goes through it, and `Process::patch_bytes`.
A `Dump` has no write methods, and nothing that takes a `Memory` can write.
`write_bytes` checks `/proc/<pid>/maps` (or `VirtualQueryEx` on Windows) so that the whole range is already mapped writable before calling `process_vm_writev` (or `WriteProcessMemory`).
On Linux a write within one page skips that check, because `process_vm_writev` never forces a write into a page that is not writable and one page cannot be half-written, and the check then runs only to explain a failure.
On Windows that check is what keeps `WriteProcessMemory` from changing page protections itself.
`patch_bytes` is Linux only and also writes into read-only memory, through `/proc/<pid>/mem`, which it opens write-only and closes before returning.
It first checks the regions the same way and refuses a gap, a shared mapping (`Error::Shared`) or a guard page (`Error::Inaccessible`), so it writes only into private mappings, where the kernel gives the target its own copy of each page.
On Windows it returns `Error::Unsupported`, since the Windows hard rules allow no such write.
`Patch` checks every old byte before it changes any, writes only the bytes that differ through `patch_bytes`, takes them back when a later write fails, and can be undone.

## Errors

Parsers return `ParseError`, and everything else returns `Error`, which wraps it in `Error::Parse`.
`Error::Denied`, `Error::Gone` and `Error::OtherRun` are fatal (`Error::is_fatal`), so everything returns them instead of a partial result.
`Error::Unreadable` concerns one address, so a scan skips that memory and drops such a candidate.
`Error::Cancelled` means a `Progress` was cancelled, which only `ChainSearch::run` turns into the chains found so far.

## Scanning

A `Session` is a first scan and the filters after it, in one file.
A `Query` says what the first scan looks for: every value of some types, numbers that meet a condition, bytes or text, or the fields of a struct.
A `Condition` is either of them while its values are still text, which is how every front end takes them.
A `Test` says what a filter keeps, compared with the last step or the first scan (`Against`).
A kind of candidate that a test does not fit, such as integers for 1.5, is dropped while another one is left.
Regions are cut into pieces of 1 MiB (`pieces.rs`) that all threads take from one queue.
`scan/kernel.rs` has one generic loop for each number type and condition, written so the compiler vectorises it.
Private memory that no file backs and the target never touched is known to be zeros and is not read.
File mappings and shared memory are always read, because an untouched page there can hold data.
Each piece of candidates is stored as zeros, a full copy, a bitmap with a copy, or a short list, whichever is smallest, so there is no limit on their number.
The session keeps the first scan, the current step and five more, and reuses the space of those it drops.
A call that fails or is cancelled changes nothing.
`Session::temporary` uses a file that is gone with the session, even when the program is killed.
`find`, `find_fields` and `refs` return every match at once and fail with `Error::TooMany` past `SearchOptions::limit`, 10 000 000 by default.

## Pointer chains

`ChainSearch` searches backwards from the target with one pass over memory per level, keeping only the pointers whose value is at most `max_offset` below a frontier address, so memory use follows the search rather than the number of pointers in the target.
A pointer stored inside a module image, or in a static field of a Mono or .NET program, is a static root and ends a path.
A location already reached by a shorter path is not expanded again, which keeps the search from exploding, but every equally short path is kept.
The last level reads only module images and the pages of static fields, since nothing stored elsewhere can start a chain.
Null pointers lead nowhere, and the pages to read are chosen once at the start.
`max_pointers` (10 000 000 by default) caps the pointers held in memory, and a search past it fails with `Error::TooManyPointers`, which names the level.
Results are `Expr` chains, shortest first, and among equally long ones those from static fields come first, and each static's nearest chain comes before its others.
`also` names other runs, live or dumped, and only chains that lead to the target there too are kept and counted.
`verify_chains` keeps the chains that still lead to an address, such as after a restart.

## Addresses

An `Expr` has numbers, module names, `module!symbol`, `assembly!Class.field`, `+`/`-`, and `[x]` to read the pointer at `x`, so `[[m.dll+0x10]+0x8]+0x48` is a pointer chain (`Expr::chain` builds one from a start and offsets).
A `+` or `-` ends a name only when a number or `[` follows it, so names such as `libstdc++.so.6` work.
Names with spaces are quoted, and every expression prints so that it parses again.
Arithmetic that overflows is an error.
`Resolver` keeps the map for programs that resolve for long, and loads it again after two seconds or when a module is missing.

## Modules

A `Map` holds the regions and modules of one moment.
Only mapped files that start with an ELF or PE header count as modules, and data files such as fonts or Wine memfds do not.
A program may also map an image's file as data, as managed runtimes, debuggers and backtraces do, so `image.rs` tells the two apart: a loaded image has executable memory where its header puts a code section, and one without code is not in memory as one region that covers the whole file.
Each path gives one module, the loaded image if there is one.
A file deleted or replaced while it is mapped, such as by a rebuild, keeps its name, without the `(deleted)` that Linux adds in `/proc/<pid>/maps`.
For PE images, such as Windows DLLs under Wine, the end is base + `SizeOfImage` from the in-memory PE header, because Wine maps most sections as anonymous memory.
For ELF the end is the highest `p_vaddr + p_memsz` of its `PT_LOAD` segments, which covers `.bss`.
Neighbouring anonymous mappings are never counted as part of a module, since they may be heap.
`symbols` reads the PE export directory, or the ELF dynamic symbol table, whose length only its hash tables tell.
It leaves out forwarded exports, imports, thread-local variables and old versions of a symbol.
An indirect function of glibc, such as `memcpy`, has the address of its resolver.
For an assembly it lists the static fields instead.

## Mono and .NET

`managed/` reads the runtime's own data about classes, and `Managed` hides which of the two runtimes it is.
`Map` looks for it once, when something first asks, in modules named like a runtime and in the main program, which can contain it.
Assemblies need no mapped module, so names in expressions and `symbols` try a module's exports first and then the assemblies.

`mono.rs` takes the layout from the code of the runtime's accessors, such as `mono_class_get_image`, which `accessor.rs` decodes without following jumps, so it needs no table for each version.
Members without an accessor lie at a fixed distance from one that has, counted in pointers.
What differs between versions is measured on `System.Object` and `System.String`, and a runtime where that fails is refused.
Mono needs the `disasm` feature.

`net.rs` takes it from the JSON description that .NET 9 and later export (`descriptor.rs`), and names and types from the assemblies' metadata (`metadata.rs`).
.NET 9 describes less, so its gaps are filled by the distance to a neighbour, and its list of assemblies is searched for.
A description whose contracts have another version than 1 is refused, because its rules may differ.

`object.rs` lists what an object holds, with structs flattened to names such as `pos.x`.
`objects` searches for the pointer that each object of a class starts with, which also lies in the runtime's data about the class, in code and on stacks.
It leaves out the regions that hold those, unless a static field leads to an object there, and keeps only what refers to nothing but objects.
In .NET, where objects follow each other without gaps, the next one must fit too.

Everything read from the target can be damaged or change meanwhile: bound each list, length and depth, and check that parts point back at each other.
`Error::NoObject` means that a name is right but leads nowhere yet, such as past a null reference.
The tests build one small program for each runtime and width (`managed/fixture.rs`), and every check runs on all of them.

## Structs and classes

`inspect` guesses what each pointer-sized slot holds, at one address or several side by side.
For objects of one Mono or .NET class it has a row for each field instead, with its name and its known type.
`class_name` follows an object's first pointer to the type information before its class's virtual functions, in the layout of Microsoft's compiler or that of GCC and Clang.
Each pointer on the way must lie in a module and the name must be a class's, so that chance hits are rare.
Names of templates stay mangled, since undecorating them would need another dependency.

## Code

`code/` decodes x86 and x86-64 with `iced-x86`, behind the default-on `disasm` cargo feature.
Other host architectures get `Error::Unsupported`.
Only its `decoder` and `intel` features are enabled: never enable its encoder, block encoder or `code_asm` features, because mat never assembles code (hard rule 1 forbids injecting it).
`make_signature` decodes whole instructions from an anchor and appends each until the pattern matches only once in the module image, within 100 bytes for code and 250 at a reference.
One pass over the module finds the matches of the first 5 bytes, then each longer pattern re-checks only those matches.
Displacements and near-branch offsets become wildcards, from iced's `get_constant_offsets`, which must be called right after each decode.
Immediates stay exact unless they point into a loaded module, since base relocation changes absolute addresses.
Growth stops at `int3` padding, but without function bounds a signature can still run past a `ret` into the next function.
`code_refs` finds references to a static by a linear sweep of the module's executable regions, which can misread data placed in code, so `signatures` checks every signature it returns.
Position-independent 32-bit ELF code reaches statics through a register, so no instruction names them there.

## File format

Dumps and sessions share one container (`store.rs`): a header, blocks of data, and an index that names the live blocks.
New data goes into unused space, and the header is written last, so an interrupted write keeps the old state and an unfinished dump is refused.
A dump keeps the run, the pointer width and all regions, so modules, labels and disassembly work offline.
It saves whole pages, and pages the target never touched take no space.
The magic number holds the format's version, and files of another version are refused.
Raise it with any change to the format.
File offsets in a hex editor are not process addresses, and `Dump::address_of` converts them.

## Permissions

The kernel checks `process_vm_readv` like a ptrace attach, so with `kernel.yama.ptrace_scope=1` reading a non-child process needs root or `CAP_SYS_PTRACE`.
That is a permission check only, and it does not make ptrace use acceptable (see rule 2).
Do not change `ptrace_scope` or grant capabilities yourself, but tell the user what is needed.
On Windows, a process of another user or a higher integrity level gives `ERROR_ACCESS_DENIED`, and `SeDebugPrivilege` is never enabled to get around it.

## Tests

Most tests read a made-up target (`fixture.rs`), next to the code they test.
Those in `live.rs` need the operating system, and read and write the test process's own memory, which needs no extra permissions, on Linux and under Wine alike.
They may change page protections and map memory in their own process to set up cases, but never in another process.
The scan engine is compared with a plain loop for every type, condition and alignment.
Run plain `cargo test` and not only a runner that gives each test its own process, because that hides races between tests.
