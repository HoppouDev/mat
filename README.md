# Mat (Memory Access Toolkit)

Mat reads another process's memory without attaching to it.
It finds values, follows pointer chains and turns them into module-relative addresses that survive a restart.
Everything that reads works on a running process and on a saved dump of one.
Mat supports Linux and Windows, including Windows programs under Wine.

Only `mat write`, `mat patch`, two tools of the [MCP server](#mcp-server) and two functions of the [C interface](#from-c-and-other-languages) modify a target, which is never stopped.
`write` only goes to memory the target already has mapped writable, while `patch` also replaces bytes in read-only memory, such as code.

> [!CAUTION]
> Anti-cheat software may detect `mat` and programs built on its library.
> Avoid using it on protected programs, because even a fully sandboxed one can still be detected.
> Use this program and library at your own discretion, because it comes with no warranty and its authors are not liable for what you do with it.

## Build

```bash
git clone https://github.com/HoppouDev/mat
cd mat
cargo build --release
```

The binary is `target/release/mat`.
Shell completions: `mat completions bash` (or `zsh`, `fish`, `elvish`, `powershell`).

## Permissions

On Linux the kernel checks a memory read like a ptrace attach, so with `kernel.yama.ptrace_scope=1` reading a process that is not your child needs root or `CAP_SYS_PTRACE`, as the [Yama documentation](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) and [process_vm_readv(2)](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html) describe:

```bash
chmod 700 target/release/mat
sudo setcap cap_sys_ptrace=ep target/release/mat
```

Rebuilding replaces the binary and drops both.

> [!CAUTION]
> With the capability set, everyone who can run the file can read and write the memory of any process on the machine, including those of root.
> `chmod 700` keeps it to its owner, so set it first, and don't put such a file where others can run it.

On Windows, processes of another user or a higher integrity level need `mat` to run elevated.

## Finding a value

A target is a pid, a process name, or `@` and the file of a dump (see [Dumps](#dumps)).
Start a session with the value you can see, then narrow it as the value changes:

```bash
mat scan app eq 100            # f32 by default, or -t i32, u8, f64, ...
mat filter eq 95               # after the value changed in the program
mat filter decreased
mat filter gt 0                # also ne, lt, range, changed, delta and more
mat status                     # how many candidates are left
mat undo                       # step back if a filter went wrong
```

For a value you can't see, keep every value first and compare later:

```bash
mat scan app -t i32 unknown
mat filter changed
mat filter delta -1
mat filter unchanged --first   # compare with the first scan instead of the last step
```

When you don't know the type, or look for something else than a number:

```bash
mat scan app -t any eq 100                          # every number type at once, or -t f32,i32
mat scan app -t text -i eq "player one"             # also -t utf16, and -t bytes for hex with ? wildcards
mat scan app --fields "i32:100 *8 f32:0..1 u8:*"    # a struct by its fields, where *8 skips 8 bytes
mat filter eq "player two"                          # text scans are narrowed like numbers
```

The session is one file, `scan.mat` (`-c` to choose another).
It keeps the first scan and the last five filters for `undo`, and there is no limit on the number of candidates.
A new `scan` replaces the session, and long scans log their progress to stderr each second.
A session refuses to continue if the process restarted and its pid was reused.

## Making the address stable

A value's address usually changes on every run.
Find a pointer chain from a static address to it, then keep the chains that still work after a restart:

```bash
mat ptrscan app 0x7f12345678 --depth 4    # saves chains to paths.txt
# restart the program, find the value again, then:
mat ptrscan app 0x7f87654321 --verify     # keeps only chains that still lead there
mat watch app '[[module.dll+0x1234]+0x10]+0x48' -n 3
mat watch app '[module.dll+0x1234]+0x10' '[module.dll+0x1234]+0x14' -t i32   # several at once
```

If you saved a dump before the restart, `--also` checks both runs in one search, which leaves out most chains that only fit by chance:

```bash
mat ptrscan app 0x7f87654321 --also @old.bin 0x7f12345678
```

Address expressions work everywhere an address is taken: `0x7f00`, `module.dll+0x10`, `libc.so.6!environ` for a symbol the module exports, and `[x]` to read the pointer at `x`.
A module name with spaces needs double quotes, as in `mat read app '"my module.dll"+0x10'`.
`mat resolve app '<expr>'` prints each pointer the expression follows.

## Unity, Mono and .NET

Programs that run on Mono, such as most Unity games, or on .NET 9 and later, keep their objects outside every module.
There the names in the program's source lead to a value, and they survive a restart without a pointer chain:

```bash
mat classes app Player                                       # loaded classes whose name contains Player
mat symbols app Assembly-CSharp                              # the static fields of an assembly
mat watch app 'Assembly-CSharp!World.player.health' -t i32
mat inspect app '[Assembly-CSharp!World.player]'             # the object's fields by name
mat objects app 'Assembly-CSharp!Game.Player'                # every object of a class
mat ptrscan app 0x7f12345678                                 # may print [Assembly-CSharp!World.player]+0x20
```

```text
+0x0000          -> 0x7f3a10c0 (vtable of Game.Player)
+0x0010  name    -> 0x7f3b2080 "Alice"
+0x0018  next    null
+0x0020  health  i32 100
+0x0024  pos.x   f32 12.5
```

- `assembly!Class.field` is the address of a static field, also of one that a base class declares, as in `Singleton<World>`.
- Each further `.name` is a field of the object or struct before it, and also finds a property such as `Health { get; set; }`.
- `assembly!Class` alone is what every object of the class starts with.
- Namespaces are part of the name, as in `Game.World`, nested classes are written `Outer+Inner`, and `.dll` is optional.
- A module's own symbol wins if both have the name.

.NET and most versions of Mono move objects when they collect garbage, so an address can be out of date a moment later, while names are followed anew each time.
Unity does not move them.
A collection during `ptrscan` can hide a chain, and running it again helps.
`objects` lists only objects of exactly that class, and also ones the program no longer uses, until their memory is used again.

Mat supports every Mono from Unity 5 on, and Wine's and the desktop one except on 32-bit Linux.
It does not support Unity's IL2CPP, .NET Framework, .NET 8 and earlier, native AOT, and single files built with .NET 9.
In .NET, fields that are generic structs, such as `int?`, show as raw numbers.
A class has no static fields in memory before the program first uses it, and those marked `[ThreadStatic]` are left out.

## Dumps

`mat dump` saves every readable region, and `@` in front of the file makes it a target:

```bash
mat dump app -o old.bin
mat modules @old.bin
mat inspect @old.bin '[module.dll+0x1234]'
```

Pages the program never touched take no space.
Only `write`, `patch` and `watch` need the running process, and `filter` always reads it.

## Code signatures

Code signatures survive rebuilds of the target better than offsets.
`mat makesig` makes them for a chain's static root from the code that uses it, and prints the `mat sig` command that finds the static again:

```bash
mat makesig app module.dll+0x1234         # a static: signatures at the code that names it
mat sig app module.dll "48 8B 05 ?? ?? ?? ?? 48 85 C0" --rip 3,7
mat disasm app module.dll+0x5678 -n 10    # read the code around a reference
```

Signatures wildcard displacements, branch offsets and addresses, and grow one instruction at a time until they match only once in the module (at most 100 bytes for code, 250 at a reference).
Every printed signature was checked to match once and lead back to the address.
32-bit code names statics by absolute address, and some 64-bit code does too, so its signatures use `--abs <offset>` instead of `--rip`.

## Other commands

| Command | Use |
| --- | --- |
| `mat maps <target>` | Readable regions with permissions |
| `mat modules <target>` | Loaded modules with base and size |
| `mat symbols <target> <module>` | Functions and variables the module exports, or the static fields of a Mono or .NET assembly |
| `mat classes <target> [name]` | Classes that a Mono or .NET program has loaded, or only those whose name contains `name` |
| `mat objects <target> <assembly!Class>` | Objects of a class in such a program |
| `mat ps [name]` | Processes with their command lines, or only those `name` matches |
| `mat read <target> <addr>` | Hex dump (`??` where unreadable), or values with `-t` |
| `mat inspect <target> <addr>...` | Each pointer-sized slot as its likely pointer, C++ object, floats, integers or text, or an object's fields by name (see [Unity, Mono and .NET](#unity-mono-and-net)), with several addresses side by side and `*` where they differ |
| `mat disasm <target> <addr>` | x86 instructions with branch and data targets labelled |
| `mat write <target> <addr> <value>` | Write one value of `-t` type (default `f32`) |
| `mat patch <target> <addr> <old> <new>` | Replace hex bytes, also in code, if the target holds the old ones (Linux only) |
| `mat find <target> <pattern>` | Byte patterns with `?` for any half of a byte, or `--text`/`--utf16`, with `-i` for either case |
| `mat refs <target> <addr>` | Pointers into the bytes before `addr` |
| `mat dump <target>` | Every readable region to one file, which `@file` reads (see [Dumps](#dumps)) |
| `mat offset <file> <offset>` | Hex-editor offset in a dump to a process address |

`--json` prints results as JSON and logs go to stderr.

> [!CAUTION]
> Dump and session files contain the target's memory, which can include credentials.
> On Linux `mat` creates them readable only by you, so files made with `sudo mat` belong to root.

## Library

Add it to your `Cargo.toml` from this repository:

```toml
[dependencies]
mat = { git = "https://github.com/HoppouDev/mat" }
```

```rust,no_run
use mat::{Expr, Memory, Process, Resolver};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = Resolver::new(Process::find("app")?);
    let expr: Expr = "[module.dll+0x1234]+0x10".parse()?;
    let at = app.resolve(&expr)?.at;
    let value: f32 = app.mem().read(at)?;
    println!("{value}");
    // Refused unless the target already has it mapped writable.
    app.mem().write(at, &100.0f32)?;
    Ok(())
}
```

Everything that reads takes a `Memory`, which is a `Process`, a `Dump`, or your own type.
A read gives all of a value or an error, and only `read_holes` returns memory with gaps.
A `Dump` has no way to write, so the compiler keeps writes to running processes.

To decode a C struct, mirror its layout and derive `Pod` from `mat::bytemuck`:

```rust,no_run
use mat::bytemuck::{Pod, Zeroable};
use mat::{Memory, Process, Ptr64};

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
#[bytemuck(crate = "mat::bytemuck")]
struct Entity {
    pos: [f32; 3],
    // A C bool.
    alive: u8,
    // Padding the C compiler adds must be spelled out.
    _pad: [u8; 3],
    // `Ptr32` in 32-bit targets, which `width()` tells.
    next: Ptr64<Entity>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p = Process::open("4242".parse()?)?;
    let first: Entity = p.read(0x7f00_0000_1000u64)?;
    let second: Entity = p.read(first.next)?;
    println!("{:?} {}", second.pos, second.alive);
    Ok(())
}
```

Use integers for `bool` and enums, since they aren't valid for every byte pattern, such as in the example `crates/mat/examples/read_struct.rs`.

| To do this | Use |
| --- | --- |
| Read values of different types in one system call | `Memory::batch` |
| Read something the target keeps changing | `Memory::read_stable` |
| See when a value changes | `Watch` |
| Scan and narrow down | `Session` |
| Find patterns, struct fields or pointers once | `find`, `find_fields`, `refs` |
| Find pointer chains | `ChainSearch` |
| Name the class of a C++ object | `class_name` |
| List the classes of a Mono or .NET program, or the objects of one | `classes`, `objects` |
| Make a signature for code | `signatures` |
| Change code and change it back | `Patch` |

`Patch` works on Linux, where it also writes into read-only memory such as a module's code, through `/proc/<pid>/mem`.
It checks all the old bytes before it changes any and can be undone.
The kernel gives the target its own copy of each page written, so the module's file stays untouched, and shared mappings are refused.
The target keeps running meanwhile, so patch whole instructions.
`mat patch app module.dll+0x5678 "74 05" "90 90"` does the same from the command line, and swapping the two undoes it.

### From C and other languages

`crates/mat_c` has the whole library behind a C interface, as a shared and a static library with the header [`mat.h`](crates/mat_c/include/mat.h):

```bash
cargo build --release -p mat_c
cc -Icrates/mat_c/include crates/mat_c/examples/value.c target/release/libmat_c.so -o value
```

```c
#include "mat.h"

MatTarget *app = NULL;
uint64_t at = 0;
int32_t health = 500;
if (mat_find_process("app", &app) != MAT_OK
    || mat_resolve(app, "[module.dll+0x1234]+0x10", &at) != MAT_OK
    || mat_write(app, at, &health, sizeof health) != MAT_OK) {
    fprintf(stderr, "%s\n", mat_last_error());
}
mat_target_free(app);
```

- A function that can fail returns `MAT_OK` or an error, and `mat_last_error()` says what went wrong.
- What a function gives out is freed with the function of its name that ends in `_free`.
- Null, or a struct of zeros, stands for the defaults of every option.
- The functions have no macros or inline code, so other languages can load the shared library, as [`scan.py`](crates/mat_c/examples/scan.py) does from Python.
- They may change between versions until 1.0, and `mat_version()` tells which one is loaded.

| Platform | Shared library | Static library, and what else to link |
| --- | --- | --- |
| Linux | `libmat_c.so` | `libmat_c.a`, `-lpthread -ldl -lm` |
| Windows with MinGW | `mat_c.dll`, `libmat_c.dll.a` | `libmat_c.a`, `-lws2_32 -luserenv -lntdll -lbcrypt` |
| Windows with MSVC | `mat_c.dll`, `mat_c.dll.lib` | `mat_c.lib`, and what `cargo rustc -p mat_c --lib --crate-type staticlib -- --print native-static-libs` lists |

### From a GUI

`Process` is a cheap `Clone + Send + Sync` value, so run long operations on a worker thread and share an `Arc<Progress>` that the UI polls and cancels:

```rust,no_run
use std::sync::Arc;

use mat::{Cond, Process, Progress, Query, ScanOptions, Session, Value};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p = Process::open("4242".parse()?)?;
    let progress = Arc::new(Progress::default());
    let shared = Arc::clone(&progress);
    let worker = std::thread::spawn(move || {
        let mut session = Session::temporary()?;
        let query = Query::Numbers(vec![Cond::Eq(Value::I32(100))]);
        let opts = ScanOptions {
            progress: Some(&shared),
            ..Default::default()
        };
        session.start(&p, &query, &opts).map(|()| session)
    });
    // Each frame shows progress.done() of progress.total(), and progress.cancel() stops the scan.
    println!("{} of {} bytes", progress.done(), progress.total());
    let session = worker.join().expect("the scan thread does not panic")?;
    println!("{} candidates", session.len());
    Ok(())
}
```

- Show a page of candidates with `session.page(offset, limit)` and refresh it with `session.now(&p, &hits)`, which gives `None` where an address is unreadable.
- Draw hex views from `p.read_holes(at, len)`, which also tells which bytes are readable.
- `Process::list()` lists processes for a picker.
- Check `p.is_running()` before a write when the `Process` was opened long ago, because the pid can belong to a new process by then.
- A GUI binary needs the same `chmod` and `setcap` as `mat` (see [Permissions](#permissions)).

## MCP server

`mat-mcp` lets an MCP client, such as an AI agent, use mat's reads, scans, pointer scans, disassembly, signatures and writes: `list_processes`, `list_modules`, `list_symbols`, `list_classes`, `list_regions`, `read_memory`, `read_values`, `resolve`, `inspect`, `scan_start`, `scan_filter`, `scan_undo`, `scan_results`, `find`, `find_refs`, `find_objects`, `pointer_scan`, `pointer_verify`, `disassemble`, `find_code_refs`, `make_signature`, `write_value` and `patch_memory`.
`write_value` changes one value in writable memory, and `patch_memory` replaces bytes also in code (Linux only).

```bash
cargo build --release
chmod 700 target/release/mat-mcp
sudo setcap cap_sys_ptrace=ep target/release/mat-mcp
```

Add it to your client as a stdio server, for example `{"command": "/path/to/mat/target/release/mat-mcp"}`.
The client can then read and change every process that you can.
To limit it, name the programs with `"args": ["--allow", "app"]`, and the server refuses every other process and doesn't list it.
Repeat `--allow` for more of them, each a process name, the pid of a running process, or `@` and the file of a dump.
Dumps always have to be named, so pass `--allow-any` as well to reach a dump and every process.
A name is what the process calls itself, so allow only names you trust.
It speaks [MCP](https://modelcontextprotocol.io/specification) 2026-07-28 and also serves 2025-11-25 clients.
Check that it can read a target when your client starts it, because a sandbox that sets no_new_privs drops file capabilities.
A scan for an unknown value keeps up to seven copies of the target's writable memory in `/var/tmp`, or in `TMPDIR` if you set it, until the server exits or a new scan starts.

> [!CAUTION]
> Everything a tool returns goes to the model provider.
> A call returns at most 4 KiB of target memory and there is no dump tool, but that memory can still hold secrets, so name the programs with `--allow` unless you would share the memory of all of them.
> A write or patch takes effect at once and can crash the program or lose its data, and nothing but your client asks you first.
> With the capability set, the client can also read and change the processes of root and other users, and so can everyone who can run the file, which `chmod 700` prevents (see [Permissions](#permissions)).

## Development

See [AGENTS.md](AGENTS.md) for the rules every change follows and the layout, and [STYLE.md](STYLE.md) for how code, comments and docs are written.
`cargo test` runs on Linux and on Windows.
On Linux, `cargo test --target x86_64-pc-windows-gnu` runs the Windows build under Wine.
It needs that Rust target and `x86_64-w64-mingw32-gcc`.
