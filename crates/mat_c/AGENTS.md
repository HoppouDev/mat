# AGENTS.md: `mat_c`

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply.
Rule 1 lets this crate write to a target only in `mat_write`, through `Process::write_bytes`, and in `mat_patch`, through `Patch`.
Do not add another function that writes until the user has extended rule 1 to it.

## Scope

The crate is the C interface of the [`mat` library](../mat/AGENTS.md), built as `libmat_c.so` and `libmat_c.a`, or `mat_c.dll` with its import library.
It only turns arguments and results into what C can hold, and anything that touches a target goes through the library.
What is generic in Rust (`Batch`, `Watch`, `read_stable`, implementing `Memory`) is left out, because C does it in a line of its own.

| Files | What they hold |
| --- | --- |
| `src/give.rs` | Every helper that takes a raw pointer, and how results are handed over |
| `src/status.rs` | The status for each `mat::Error`, and the last error of a thread |
| `src/target.rs`, `src/map.rs` | Processes, dumps, reads, writes, addresses, regions, modules and symbols |
| `src/scan.rs`, `src/search.rs` | Sessions, progress, where to look, patterns, references, chains and dumps |
| `src/types.rs`, `src/code.rs` | `inspect`, classes and objects, disassembly and signatures |
| `include/mat.h` | The header, which `scripts/header.sh` generates and nobody edits |

## Rules

- A function that can fail returns `MatStatus` and runs in `attempt`, which keeps the message for `mat_last_error`.
- A pointer to one thing is an `Option` of a reference or a box, so null is `None` and needs no unsafe code.
  Texts and arrays go through `give.rs`, which refuses null and lengths that no memory holds.
- An argument that picks something is an `i32`, never a Rust enum, because C can pass any number and an unknown one would be undefined behaviour.
- All zeros and null stand for the defaults in every options struct, so a new field has to mean nothing when it is zero.
- A list is a `MatList<T>`, whose `MatOwner` keeps its items and texts, and each kind has a function that frees it.
- Names stay clear of C++ keywords, such as `new` and `class`.
- A panic is a bug and ends the program, which `extern "C"` does by itself.
- cbindgen does not expand macros, so each exported function is written out.

## Tests

`scripts/test-bindings.sh` builds `tests/test.c` as C and as C++, links it to both libraries and runs it, and then runs the Python example.
With `x86_64-pc-windows-gnu` it does the same for Windows, under Wine on Linux.
`test.c` only opens its own process, and passes null for every pointer of every function, so add a new function there.
`cargo +nightly miri test -p mat_c` checks how results are handed over and that all of them are freed.
Run `scripts/header.sh` after a change to an exported item, because CI fails when the header is out of date.
