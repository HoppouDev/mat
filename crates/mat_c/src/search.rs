//! Searches that return every match at once, pointer chains, and saving a dump.

use std::ffi::c_char;
use std::mem::MaybeUninit;
use std::path::PathBuf;

use mat::{
    Addr, Also, Case, ChainSearch, Dump, Encoding, Error, Expr, Fields, Pattern, Result,
    open_private,
};

use crate::give::{MatAddrs, MatList, MatOwner, MatTexts, addrs, given, items, text, texts};
use crate::scan::{MatSearch, options};
use crate::status::{MatStatus, attempt};
use crate::target::MatTarget;

/// Finds hex bytes such as `48 8B ?? B?`, where `?` stands for any half of a byte.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_find(
    target: Option<&MatTarget>,
    pattern: *const c_char,
    search: Option<&MatSearch<'_>>,
    out: Option<&mut MaybeUninit<Box<MatAddrs>>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        // SAFETY: C passes a text or null.
        let pattern = Pattern::parse_hex(unsafe { text(pattern, "pattern") }?)?;
        // SAFETY: C passes texts or nulls.
        let options = unsafe { options(search) }?;
        out.write(addrs(mat::find(&target.mem, &pattern, &options)?));
        Ok(())
    })
}

/// Finds a text, stored as UTF-16 or else as UTF-8, and with `ignore_case` in either case.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_find_text(
    target: Option<&MatTarget>,
    wanted: *const c_char,
    is_utf16: bool,
    ignore_case: bool,
    search: Option<&MatSearch<'_>>,
    out: Option<&mut MaybeUninit<Box<MatAddrs>>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        // SAFETY: C passes a text or null.
        let wanted = unsafe { text(wanted, "wanted") }?;
        let encoding = if is_utf16 {
            Encoding::Utf16
        } else {
            Encoding::Utf8
        };
        let case = if ignore_case {
            Case::Ignore
        } else {
            Case::Exact
        };
        let pattern = Pattern::text(wanted, encoding, case);
        let pattern = pattern.ok_or_else(|| Error::Invalid("the text is empty".into()))?;
        // SAFETY: C passes texts or nulls.
        let options = unsafe { options(search) }?;
        out.write(addrs(mat::find(&target.mem, &pattern, &options)?));
        Ok(())
    })
}

/// Finds structs by their fields, such as `i32:5 *8 f32:1..2 u8:*`, where `*8` skips eight bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_find_fields(
    target: Option<&MatTarget>,
    fields: *const c_char,
    search: Option<&MatSearch<'_>>,
    out: Option<&mut MaybeUninit<Box<MatAddrs>>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        // SAFETY: C passes a text or null.
        let fields = Fields::parse(unsafe { text(fields, "fields") }?)?;
        // SAFETY: C passes texts or nulls.
        let options = unsafe { options(search) }?;
        out.write(addrs(mat::find_fields(&target.mem, &fields, &options)?));
        Ok(())
    })
}

/// A pointer in memory.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatPointer {
    /// Where it is stored.
    pub at: u64,
    /// Where it leads.
    pub to: u64,
}

/// Pointers in memory.
pub type MatPointers = MatList<MatPointer>;

/// Finds the pointers to `at` or up to `max_offset` bytes before it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_refs(
    target: Option<&MatTarget>,
    at: u64,
    max_offset: u64,
    search: Option<&MatSearch<'_>>,
    out: Option<&mut MaybeUninit<Box<MatPointers>>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        // SAFETY: C passes texts or nulls.
        let options = unsafe { options(search) }?;
        let found = mat::refs(&target.mem, Addr::new(at), max_offset, &options)?;
        let pointer = |(at, to): (Addr, Addr)| MatPointer {
            at: at.get(),
            to: to.get(),
        };
        let found = found.into_iter().map(pointer).collect();
        out.write(MatList::new(found, MatOwner::default()));
        Ok(())
    })
}

/// Frees a list of pointers.
#[unsafe(no_mangle)]
pub extern "C" fn mat_pointers_free(list: Option<Box<MatPointers>>) {
    drop(list);
}

/// Another run of a program, and where the same thing is there.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatAlso<'a> {
    /// The other run, live or a dump.
    pub target: Option<&'a MatTarget>,
    /// The address there.
    pub at: u64,
}

/// How to search for pointer chains, of which null and all zeros stand for the defaults.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatChainSearch<'a> {
    /// The most pointers to follow, at most 499, or 0 for 4.
    pub depth: usize,
    /// The largest offset after each pointer, or 0 for 0x1000.
    pub max_offset: u64,
    /// The most chains to return, or 0 for 10000.
    pub limit: usize,
    /// The most pointers to hold in memory before the call fails with `MAT_TOO_MANY`, or 0 for ten million.
    pub max_pointers: usize,
    /// Other runs in which the chains must hold too, or null.
    pub also: *const MatAlso<'a>,
    /// How many other runs there are.
    pub also_len: usize,
}

/// Finds the pointer chains that lead to `at` from modules and static fields, as expressions, shortest first.
///
/// `search` says where pointers may be stored, and its limit and alignment do not apply.
/// A cancelled search returns the chains found so far.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_chains(
    target: Option<&MatTarget>,
    at: u64,
    chains: Option<&MatChainSearch<'_>>,
    search: Option<&MatSearch<'_>>,
    out: Option<&mut MaybeUninit<Box<MatTexts>>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        // SAFETY: C passes texts or nulls.
        let options = unsafe { options(search) }?;
        let mut wanted = ChainSearch::new(at);
        (wanted.scope, wanted.progress) = (options.scope, options.progress);
        if let Some(chains) = chains {
            let or = |given, default| if given == 0 { default } else { given };
            wanted.depth = or(chains.depth, wanted.depth);
            wanted.limit = or(chains.limit, wanted.limit);
            wanted.max_pointers = or(chains.max_pointers, wanted.max_pointers);
            if chains.max_offset != 0 {
                wanted.max_offset = chains.max_offset;
            }
            // SAFETY: C passes `also_len` other runs or null.
            for also in unsafe { items(chains.also, chains.also_len, "also") }? {
                let mem = &given(also.target, "the target of another run")?.mem;
                wanted.also.push(Also {
                    mem,
                    target: Addr::new(also.at),
                });
            }
        }
        let found = wanted.run(&target.mem)?;
        out.write(texts(found.iter().map(Expr::to_string)));
        Ok(())
    })
}

/// Keeps those of `count` chains that lead to `at` now, such as after a restart.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_verify_chains(
    target: Option<&MatTarget>,
    chains: *const *const c_char,
    count: usize,
    at: u64,
    out: Option<&mut MaybeUninit<Box<MatTexts>>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        // SAFETY: C passes `count` texts or null.
        let chains = unsafe { items(chains, count, "chains") }?;
        // SAFETY: Each is a text or null.
        let parse = |&chain| Ok(Expr::parse(unsafe { text(chain, "a chain") }?)?);
        let chains = chains.iter().map(parse).collect::<Result<Vec<_>>>()?;
        let kept = mat::verify_chains(&target.mem, &chains, Addr::new(at))?;
        out.write(texts(kept.iter().map(Expr::to_string)));
        Ok(())
    })
}

/// Saves the target's memory to the file `path`, which only the user can read, and puts the bytes saved into `saved`, which may be null.
///
/// Without a `search` it saves writable memory, so ask for `MAT_SCOPE_ALL` to read code from the dump too.
/// A file that was there is only replaced once the new one is complete.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_dump_write(
    target: Option<&MatTarget>,
    path: *const c_char,
    search: Option<&MatSearch<'_>>,
    saved: Option<&mut MaybeUninit<u64>>,
) -> MatStatus {
    attempt(|| {
        let target = given(target, "target")?;
        // SAFETY: C passes a text or null.
        let path = unsafe { text(path, "path") }?;
        // SAFETY: C passes texts or nulls.
        let options = unsafe { options(search) }?;
        if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
            // Renaming a file over a device would replace it for every program on the machine.
            return Err(Error::Invalid(format!("{path} is no file")));
        }
        let unfinished = PathBuf::from(format!("{path}.tmp"));
        // One that a killed program left is in the way.
        let _ = std::fs::remove_file(&unfinished);
        let write = || -> Result<u64> {
            let file = open_private(&unfinished)?;
            let bytes = Dump::write(&target.mem, file, &options.scope, options.progress)?;
            std::fs::rename(&unfinished, path)?;
            Ok(bytes)
        };
        let written = write();
        if written.is_err() {
            // The failure itself matters more than a leftover file.
            let _ = std::fs::remove_file(&unfinished);
        }
        let bytes = written?;
        if let Some(saved) = saved {
            saved.write(bytes);
        }
        Ok(())
    })
}

/// Returns the address whose byte is at `offset` in a dump's file, as a hex editor shows it.
#[unsafe(no_mangle)]
pub extern "C" fn mat_dump_address_of(
    dump: Option<&MatTarget>,
    offset: u64,
    out: Option<&mut MaybeUninit<u64>>,
) -> MatStatus {
    attempt(|| {
        let (dump, out) = (given(dump, "dump")?, given(out, "out")?);
        let dump = (dump.dump()).ok_or(Error::Unsupported("a file offset in a process"))?;
        let at = dump.address_of(offset);
        let none = || Error::Invalid(format!("offset {offset:#x} holds no memory"));
        out.write(at.ok_or_else(none)?.get());
        Ok(())
    })
}
