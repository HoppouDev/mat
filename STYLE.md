# Style guide

This file sets the style for Rust code, comments and docs in this repository.
A rule that ends in a lint name is enforced in CI, and the rest are checked in review.
Every code example here compiles, and this file follows its own Docs rules.

## Code

- Keep code simple and modular: one module per concern, small functions that each do one job.
  `clippy::too_many_lines`
- In a hot path, speed may beat simplicity when a benchmark shows the gain.
- Shared logic lives in one place that every caller uses, never copied between crates or modules.
- Logic used more than once becomes a reusable helper function, named for what it does.
- Code that only looks alike but changes for different reasons stays separate.
- Name modules, types and helpers for what they do, never `utils`, `misc`, `Manager` or `Service`.
- Items start private and widen to `pub(crate)` or `pub` only when a caller needs it.
  `unreachable_pub`
- Import items by name instead of with `*`, except from a `prelude` or `use super::*` in tests.
  `clippy::wildcard_imports`
- A magic value becomes a named constant with a comment saying why it has that value.
- Format with `cargo fmt` and keep its default settings.

## Ownership and borrowing

- Avoid cloning: borrow first, move second, clone last.
- Take `&T`, `&mut T`, `&[T]` and `&str`, not `&Vec<T>`, `&String` or `&Box<T>`.
  `clippy::ptr_arg` `clippy::borrowed_box`
- Take a parameter by value only when the function keeps it, so the caller decides whether to move or clone.
  `clippy::needless_pass_by_value`
- Return `Cow` when a value is usually borrowed and only sometimes built.
- Move out of a `&mut` with `std::mem::take`, `std::mem::replace` or `Option::take` instead of cloning.
  `clippy::mem_replace_with_default`
- Let threads borrow with `std::thread::scope`, and share with `Arc` only when data must outlive the scope.
- Write `Arc::clone(&x)` and `Rc::clone(&x)`, so a count bump reads differently from a deep copy.
  `clippy::clone_on_ref_ptr`
- Small plain values derive `Copy` and are passed by value.
  `clippy::trivially_copy_pass_by_ref`
- Clone only when two owners need separate copies, never to quiet the borrow checker.
  `clippy::redundant_clone`

```rust
// Bad: borrows the name, then clones it to keep it.
fn add_name(names: &mut Vec<String>, name: &String) {
    names.push(name.clone());
}
```

```rust
// Good: takes the name by value, so the caller moves it or clones it.
fn add_name(names: &mut Vec<String>, name: String) {
    names.push(name);
}
```

```rust
// Bad: copies every line, then empties the original.
fn take_lines(buffer: &mut Vec<String>) -> Vec<String> {
    let lines = buffer.clone();
    buffer.clear();
    lines
}
```

```rust
// Good: moves the lines out and leaves an empty Vec behind.
fn take_lines(buffer: &mut Vec<String>) -> Vec<String> {
    std::mem::take(buffer)
}
```

## Errors and panics

- Return `Result` for failures a caller can handle, and pass them up with `?`.
- Panic only for bugs, meaning a broken invariant the program cannot recover from.
- Never use `catch_unwind` for control flow, because a panic means stop.
- Libraries return error types that implement `std::error::Error`, `Send` and `Sync`, with the boilerplate derived by `thiserror`.
- Each failure domain gets its own error type instead of one crate-wide enum.
- Binaries may use `anyhow::Error` and add context with `.context(...)` at each layer.
- Never use `()` as an error type, because it implements neither `Error` nor `Display`.
- Error messages are concise and lowercase with no trailing punctuation, such as `invalid header length`.
- Prefer `expect` to `unwrap`, with a message saying why it should succeed, such as `.expect("port should be validated by Config::load")`.
  `clippy::unwrap_used`
- Tests may `unwrap` and `expect` freely.

```rust
// Bad: panics on bad input, so callers cannot recover.
fn read_port(text: &str) -> u16 {
    text.trim().parse().unwrap()
}
```

```rust
// Good: returns the parse error, so the caller decides what to do.
fn read_port(text: &str) -> Result<u16, std::num::ParseIntError> {
    text.trim().parse()
}
```

## Types and names

- Casing follows RFC 430: `UpperCamelCase` for types and traits, `snake_case` for functions and modules, `SCREAMING_SNAKE_CASE` for constants.
  `nonstandard_style`
- Conversions start with `as_` when free, `to_` when expensive and `into_` when they consume `self`.
  `clippy::wrong_self_convention`
- Getters drop the `get_` prefix: `fn len(&self)`, not `fn get_len(&self)`.
- Iterator methods are named `iter`, `iter_mut` and `into_iter`.
- A name does not repeat its module: `config::Error`, not `config::ConfigError`.
  `clippy::module_name_repetitions`
- Distinct meanings get distinct types, such as `UserId(u64)` or `Meters(f64)`.
- Time spans are `Duration` and paths are `Path` or `PathBuf`, never bare integers or strings.
- An argument that picks a behavior is an enum, not a `bool` or an `Option`.
  `clippy::fn_params_excessive_bools`
- Constructors validate their input and fields stay private, so an invalid value cannot exist.
- Public types implement `Debug`, plus `Clone`, `PartialEq`, `Eq`, `Hash` and `Default` where they make sense.
  `missing_debug_implementations`
- A type with many optional settings gets a builder instead of a long constructor.
  `clippy::too_many_arguments`

```rust
// Bad: at the call site, retry(3, 500, true) says nothing.
fn retry(attempts: u32, delay_ms: u64, jitter: bool) {}
```

```rust
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
enum Jitter {
    On,
    Off,
}

// Good: retry(3, Duration::from_millis(500), Jitter::On) reads on its own.
fn retry(attempts: u32, delay: Duration, jitter: Jitter) {}
```

## unsafe

- `unsafe` is allowed but discouraged, and only for a hot path where a benchmark shows the gain or for FFI.
  The one exception is `unsafe impl Pod` for `Ptr32` and `Ptr64` in `crates/mat/src/addr.rs`, because the derive can't cover a pointer to its own struct.
- Prefer a well-tested crate that already wraps the unsafe code.
- Never use `unsafe` to shorten safe code, skip a `Send` bound or stretch a lifetime.
- A crate with no unsafe code declares `#![forbid(unsafe_code)]`.
  `unsafe_code`
- Every `unsafe` block has a `// SAFETY:` comment, one line when possible, saying why each requirement holds there.
  `clippy::undocumented_unsafe_blocks`
- One unsafe operation per block, in the smallest scope that works.
  `clippy::multiple_unsafe_ops_per_block`
- Every `unsafe fn` and `unsafe trait` has a `# Safety` doc section listing what callers must uphold.
  `clippy::missing_safety_doc`
- Inside an `unsafe fn`, each unsafe operation still gets its own `unsafe` block.
  `unsafe_op_in_unsafe_fn`
- Mark a function `unsafe` only when misuse can cause undefined behavior.
- A safe function must never cause undefined behavior, whatever its caller passes.
- Tests that reach unsafe code also pass under Miri with `cargo +nightly miri test`.

```rust
// Bad: safe to call, yet undefined behavior when `index` is out of bounds.
fn byte_at(bytes: &[u8], index: usize) -> u8 {
    unsafe { *bytes.get_unchecked(index) }
}
```

```rust
/// Returns the byte at `index` without a bounds check.
///
/// # Safety
///
/// `index` must be less than `bytes.len()`.
unsafe fn byte_at(bytes: &[u8], index: usize) -> u8 {
    // SAFETY: The caller guarantees `index < bytes.len()`.
    unsafe { *bytes.get_unchecked(index) }
}
```

## Performance

- Measure first: a benchmark shows the gain and a profiler such as `perf` or `samply` shows where the time goes.
- Benchmarks live in `benches/` and use `criterion` or `divan`, since the built-in `#[bench]` needs nightly.
- Keep the benchmark that justified a speedup, and put its before and after numbers in the pull request.
- Iterate instead of indexing in loops, so the compiler can drop bounds checks.
  `clippy::needless_range_loop`
- Reach for `get_unchecked` only after iteration and slicing fail to remove a bounds check.
- Reserve capacity with `with_capacity` or `reserve` when the final size is known.
- Reuse one buffer across loop passes, since `clear()` keeps its capacity.
- Use `clone_from` instead of `a = b.clone()` when `a` already owns an allocation.
  `clippy::assigning_clones`
- Append to a `String` with `write!` instead of `push_str(&format!(...))`.
  `clippy::format_push_string`

## Dependencies

- Where the standard library or a crate can replace hand-written code, use it, in that order.
- Pick crates that are maintained, widely used, permissively licensed and light on dependencies of their own.
- Declare each version once in `[workspace.dependencies]`, and let members inherit it with `workspace = true`.
- Turn off default features a crate does not need with `default-features = false`.
- Features only add behavior, so any combination of them builds and works.
- Remove a dependency in the same change that stops using it.
- Commit `Cargo.lock`, the Cargo team's suggested starting point for every package.
- CI runs `cargo deny check` for advisories, licenses, banned crates and duplicate versions.
- New crates use the latest edition, and `rust-version` in `Cargo.toml` records the minimum supported Rust.

## Tests

- Unit tests sit beside the code in a `#[cfg(test)] mod tests`, and integration tests call the public API from `tests/`.
- Examples in doc comments are doctests, so `cargo test` keeps them compiling and correct.
- A test name states the behavior it checks, such as `rejects_empty_header`, with no `test_` prefix.
  `clippy::redundant_test_prefix`
- Tests check behavior and properties, never a copy of the code's own constants.
- Every bug fix lands with a test that fails without the fix.

```rust
const BLOCK_SIZES: [usize; 4] = [512, 1024, 2048, 4096];

#[test]
fn block_sizes() {
    // Bad: repeats the constant, so it passes by construction.
    assert_eq!(BLOCK_SIZES, [512, 1024, 2048, 4096]);
}
```

```rust
const BLOCK_SIZES: [usize; 4] = [512, 1024, 2048, 4096];

#[test]
fn block_sizes_are_ascending_powers_of_two() {
    // Good: checks the property the values exist to provide.
    assert!(BLOCK_SIZES.iter().all(|size| size.is_power_of_two()));
    assert!(BLOCK_SIZES.is_sorted());
}
```

## Comments (//, ///, //!)

- A `//` comment is one line that says why, because the code already shows what.
- Comments are sentences: a capital letter first and a full stop last.
- No em dashes, no semicolons, no filler such as "basically", "simply", "just", "note that" or "this function".
- Comments describe the code as it is now, because its history lives in version control.
- Delete dead code instead of commenting it out.
- A `TODO` names its issue, such as `// TODO(#123): Retry once the API returns rate limits.`
- `///` opens with a one-line summary in the third person, such as `Returns the parsed header.`
- After the summary, add `# Examples`, `# Errors`, `# Panics` or `# Safety` sections only when they apply.
  `clippy::missing_errors_doc` `clippy::missing_panics_doc`
- Doc paragraphs end with punctuation.
  `clippy::doc_paragraphs_missing_punctuation`
- Every public item has a doc comment.
  `missing_docs`
- `//!` opens each crate and module with what it is for, and appears nowhere else.
- Link items with intra-doc links such as ``[`Config`]``, so a rename breaks the doc build instead of the docs.
  `rustdoc::broken_intra_doc_links`

```rust
/// This function basically just checks the name; it returns true if it is OK.
pub fn is_valid_name(name: &str) -> bool {
    // Check that it is not empty and every char is alphanumeric or a hyphen.
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}
```

```rust
/// Returns whether `name` is a valid package name.
pub fn is_valid_name(name: &str) -> bool {
    // Hyphens are allowed because package names on disk use kebab case.
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}
```

## Docs (README, notes, guides, plans)

- Prose follows the Comments punctuation rule: no em dashes, no semicolons, no filler, while code blocks are exempt.
- One sentence per line, so a diff shows exactly which sentence changed.
- The first sentence of a doc or section states its point.
- Docs describe the code as it is now, not the path that led there.
- Examples use neutral placeholders, never real product or program names.
- Placeholder hosts and addresses come from reserved ranges: `example.com` or `.test` for names, `192.0.2.0/24` for IPv4 and `2001:db8::/32` for IPv6.
- Docs change in the same commit as the code they describe.
- Code in docs runs as tests, and a README joins the doctests through a `#[cfg(doctest)]` item.
- Facts are researched and checked against their source, never assumed, and the doc links that source.

```rust
#[doc = include_str!("../README.md")]
#[cfg(doctest)]
pub struct ReadmeDoctests;
```

## Enforcement

CI runs these checks on every pull request, and any warning fails the build.

- Lints are declared once in the workspace `Cargo.toml`, and each crate opts in with `[lints] workspace = true`.
- Lints that are on by default, such as `clippy::ptr_arg`, need no entry.
- CI passes `-D warnings` on the command line instead of `#![deny(warnings)]` in source, so a new compiler release cannot break a local build.
- An exception uses `#[expect(lint, reason = "...")]`, which warns once it is no longer needed, never a bare `#[allow]`.
  `clippy::allow_attributes` `clippy::allow_attributes_without_reason`
- `rust-toolchain.toml` pins one stable release, Rust 1.93 or later, so every machine runs the same lints.
- `cargo deny check` reads `deny.toml`, which `cargo deny init` creates.
- Crates with unsafe code also run `cargo +nightly miri test`.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo deny check
sh scripts/check-punctuation.sh
sh scripts/header.sh --check
sh scripts/test-bindings.sh
```

The workspace `Cargo.toml` turns on every lint this guide names that is off by default.

```toml
[workspace.lints.rust]
missing_docs = "warn"
missing_debug_implementations = "warn"
unreachable_pub = "warn"
unsafe_op_in_unsafe_fn = "warn"

[workspace.lints.clippy]
# Code
too_many_lines = "warn"
wildcard_imports = "warn"
# Ownership and borrowing
needless_pass_by_value = "warn"
trivially_copy_pass_by_ref = "warn"
clone_on_ref_ptr = "warn"
redundant_clone = "warn"
# Errors and panics
unwrap_used = "warn"
# Types and names
module_name_repetitions = "warn"
fn_params_excessive_bools = "warn"
# unsafe
undocumented_unsafe_blocks = "warn"
multiple_unsafe_ops_per_block = "warn"
# Performance
assigning_clones = "warn"
format_push_string = "warn"
# Tests
redundant_test_prefix = "warn"
# Comments
missing_errors_doc = "warn"
missing_panics_doc = "warn"
doc_paragraphs_missing_punctuation = "warn"
# Lint exceptions
allow_attributes = "warn"
allow_attributes_without_reason = "warn"
```

Each member crate inherits it.

```toml
[lints]
workspace = true
```

`clippy.toml` at the workspace root lets tests unwrap.

```toml
allow-unwrap-in-tests = true
```

`scripts/check-punctuation.sh` catches em dashes in comments and Markdown, and semicolons in `//` comments.

```sh
#!/bin/sh
# Fails when a comment or a Markdown file breaks the punctuation rule.
em_dash=$(printf '\342\200\224')
status=0
if git grep -nE "//.*$em_dash" -- '*.rs'; then status=1; fi
if git grep -n "$em_dash" -- '*.md'; then status=1; fi
if git grep -nE '^[[:space:]]*//([^/!].*)?;' -- '*.rs'; then status=1; fi
exit "$status"
```

## Changing this guide

- Propose a rule change in a pull request, with the source that backs it.
- A new or removed lint changes this file and the workspace `Cargo.toml` in the same commit.
- A rule that tooling can check names its lint at the end of the line.

## Sources

Each rule was checked against these sources, and the lint config and examples were built with Rust 1.93 and 1.97.

| Source | Backs |
| --- | --- |
| [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/checklist.html) | Names, conversions, caller-controlled ownership, newtypes, enum arguments, error types, doc sections |
| [Rust Style Guide](https://doc.rust-lang.org/style-guide) | rustfmt defaults, comments as sentences, inner doc comments |
| [Pragmatic Rust Guidelines](https://microsoft.github.io/rust-guidelines) | Reasons for unsafe, `#[expect]` over `#[allow]`, magic values, short names, error types per domain, hot paths, tautological tests, docs about the end state |
| [Google Rust style guide](https://chromium.googlesource.com/external/github.com/google/styleguide/+/HEAD/rustguide.md) | Borrowing over cloning, `expect` over `unwrap`, panics for bugs, `SAFETY` comments |
| [Rust Design Patterns](https://rust-unofficial.github.io/patterns/) | Borrowed argument types, `mem::take`, cloning to quiet the borrow checker, `#![deny(warnings)]` |
| [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | Benchmark tools, profilers, bounds checks, buffer reuse, capacity |
| [The Book: Rc](https://doc.rust-lang.org/book/ch15-04-rc.html) | `Rc::clone(&x)` for cheap clones |
| [The Book: Test Organization](https://doc.rust-lang.org/stable/book/ch11-03-test-organization.html) | Unit and integration test layout |
| [std::error::Error](https://doc.rust-lang.org/std/error/trait.Error.html) | Error message style |
| [Result::expect](https://doc.rust-lang.org/std/result/enum.Result.html#method.expect) | `expect` message style |
| [Safety comments policy](https://std-dev-guide.rust-lang.org/policy/safety-comments.html) | `SAFETY` comments, `# Safety` sections, `unsafe_op_in_unsafe_fn` |
| [RFC 505](https://rust-lang.github.io/rfcs/0505-api-comment-conventions.html) | Doc summary lines, third person, punctuation |
| [rustdoc: Documentation tests](https://doc.rust-lang.org/rustdoc/write-documentation/documentation-tests.html) | README doctests |
| [Reference: diagnostic attributes](https://doc.rust-lang.org/nightly/reference/attributes/diagnostics.html) | `#[expect]` and unfulfilled expectations |
| [Cargo: Workspaces](https://doc.rust-lang.org/cargo/reference/workspaces.html) | Workspace dependencies and lints |
| [Cargo: Features](https://doc.rust-lang.org/cargo/reference/features.html) | Additive features |
| [Committing lockfiles](https://blog.rust-lang.org/2023/08/29/committing-lockfiles/) | `Cargo.lock` in version control |
| [thiserror](https://docs.rs/thiserror) and [anyhow](https://docs.rs/anyhow) | Library and binary error types |
| [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) | Advisory, license, ban and source checks |
| [Miri](https://github.com/rust-lang/miri) | Running tests under Miri |
| [Clippy lint list](https://clippy.rust-lang.org/master/index.html) | Lint names and groups |
| [Semantic Line Breaks](https://github.com/sembr/specification) | One sentence per line |
| [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606), [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737), [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849) | Reserved names and addresses for docs |
