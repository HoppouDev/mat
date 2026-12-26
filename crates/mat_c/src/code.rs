//! x86 code: disassembly, the code that names an address, and signatures.

use std::ffi::c_char;
use std::mem::MaybeUninit;

use mat::{Addr, CODE_SIG_LEN, Error, Module, Resolve, Result};

use crate::give::{MatList, MatOwner, give_text, given, maybe_text};
use crate::map::MatMap;
use crate::scan::MatProgress;
use crate::status::{MatStatus, attempt};
use crate::target::MatTarget;

/// One instruction.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatInsn {
    /// Where it is.
    pub at: u64,
    /// Its bytes.
    pub bytes: *const u8,
    /// How many bytes it has.
    pub size: usize,
    /// The instruction in Intel syntax.
    pub text: *const c_char,
    /// Whether it names an address.
    pub has_target: bool,
    /// The address a branch goes to or the memory it names.
    pub target: u64,
}

/// Instructions in a row.
pub type MatInsns = MatList<MatInsn>;

/// Reads up to `count` instructions at `at`, and stops at bytes that are unreadable or no instruction.
#[unsafe(no_mangle)]
pub extern "C" fn mat_disassemble(
    target: Option<&MatTarget>,
    at: u64,
    count: usize,
    out: Option<&mut MaybeUninit<Box<MatInsns>>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        let mut owner = MatOwner::default();
        let insn = |i: mat::Insn| MatInsn {
            at: i.at.get(),
            size: i.bytes.len(),
            text: owner.text(&i.text),
            has_target: i.target.is_some(),
            target: i.target.map_or(0, Addr::get),
            bytes: owner.keep(i.bytes),
        };
        let all = mat::disassemble(&target.mem, Addr::new(at), count)?;
        let all = all.into_iter().map(insn).collect();
        out.write(MatList::new(all, owner));
        Ok(())
    })
}

/// Frees a list of instructions.
#[unsafe(no_mangle)]
pub extern "C" fn mat_insns_free(list: Option<Box<MatInsns>>) {
    drop(list);
}

/// The match itself is the address.
pub const MAT_AT_MATCH: i32 = 0;
/// The instruction names the address relative to its own end.
pub const MAT_AT_RELATIVE: i32 = 1;
/// The instruction holds the address itself.
pub const MAT_AT_ABSOLUTE: i32 = 2;

/// How the place where a signature matches leads to the address it is for.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatFollow {
    /// One of the `MAT_AT_` values.
    pub kind: i32,
    /// The offset in the instruction of the distance or address.
    pub field: u64,
    /// The instruction's length, for `MAT_AT_RELATIVE`.
    pub len: u64,
}

impl From<Resolve> for MatFollow {
    fn from(how: Resolve) -> Self {
        let (kind, field, len) = match how {
            Resolve::Here => (MAT_AT_MATCH, 0, 0),
            Resolve::Rip { field, len } => (MAT_AT_RELATIVE, field, len),
            Resolve::Abs { field } => (MAT_AT_ABSOLUTE, field, 0),
        };
        MatFollow { kind, field, len }
    }
}

/// Returns the address that a match at `at` leads to.
#[unsafe(no_mangle)]
pub extern "C" fn mat_follow(
    target: Option<&MatTarget>,
    how: Option<&MatFollow>,
    at: u64,
    out: Option<&mut MaybeUninit<u64>>,
) -> MatStatus {
    attempt(|| {
        let (target, how) = (given(target, "target")?, given(how, "how")?);
        let out = given(out, "out")?;
        let (field, len) = (how.field, how.len);
        let how = match how.kind {
            MAT_AT_MATCH => Resolve::Here,
            MAT_AT_RELATIVE => Resolve::Rip { field, len },
            MAT_AT_ABSOLUTE => Resolve::Abs { field },
            other => return Err(Error::Invalid(format!("{other} is no way to follow"))),
        };
        out.write(how.follow(&target.mem, Addr::new(at))?.get());
        Ok(())
    })
}

/// Returns the module called `name`, or for null the one that holds `at`.
///
/// # Safety
///
/// `name` is null or as for [`crate::give::text`].
unsafe fn module(map: &MatMap, name: *const c_char, at: Addr) -> Result<&Module> {
    // SAFETY: The caller vouches for it.
    if let Some(name) = unsafe { maybe_text(name, "module") }? {
        return map.map.module(name);
    }
    let found = map.map.locate(at).map(|(module, _)| module);
    found.ok_or_else(|| Error::Invalid(format!("{at} is in no module, so name one")))
}

/// An instruction that names an address.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatCodeRef {
    /// Where the instruction is.
    pub at: u64,
    /// How it leads to the address.
    pub how: MatFollow,
}

/// Instructions that name an address.
pub type MatCodeRefs = MatList<MatCodeRef>;

/// Finds the code in `module` that names `at`, where null stands for the module that holds `at`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_code_refs(
    target: Option<&MatTarget>,
    map: Option<&MatMap>,
    module_name: *const c_char,
    at: u64,
    progress: Option<&MatProgress>,
    out: Option<&mut MaybeUninit<Box<MatCodeRefs>>>,
) -> MatStatus {
    attempt(|| {
        let (target, map) = (given(target, "target")?, given(map, "map")?);
        let (out, at) = (given(out, "out")?, Addr::new(at));
        // SAFETY: C passes a text or null.
        let module = unsafe { module(map, module_name, at) }?;
        let progress = progress.map(|p| &p.0);
        let found = mat::code_refs(&target.mem, &map.map, module, at, progress)?;
        let found = found.into_iter().map(|r| MatCodeRef {
            at: r.insn.get(),
            how: r.resolve.into(),
        });
        let found = found.collect();
        out.write(MatList::new(found, MatOwner::default()));
        Ok(())
    })
}

/// Frees a list of code references.
#[unsafe(no_mangle)]
pub extern "C" fn mat_code_refs_free(list: Option<Box<MatCodeRefs>>) {
    drop(list);
}

/// Returns the shortest pattern at `at` that matches only there in its module, for `mat_find`, which `mat_text_free` frees.
///
/// It has at most `max_len` bytes, or 0 for 100.
#[unsafe(no_mangle)]
pub extern "C" fn mat_make_signature(
    target: Option<&MatTarget>,
    map: Option<&MatMap>,
    at: u64,
    max_len: usize,
    out: Option<&mut MaybeUninit<*mut c_char>>,
) -> MatStatus {
    attempt(|| {
        let (target, map) = (given(target, "target")?, given(map, "map")?);
        let (out, at) = (given(out, "out")?, Addr::new(at));
        // SAFETY: Null is allowed.
        let module = unsafe { module(map, std::ptr::null(), at) }?;
        let max_len = if max_len == 0 { CODE_SIG_LEN } else { max_len };
        let made = mat::make_signature(&target.mem, &map.map, module, at, max_len)?;
        give_text(out, &made.to_string());
        Ok(())
    })
}

/// A pattern that matches once in its module and leads back to an address.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatSignature {
    /// The hex bytes to search for with `mat_find`.
    pub pattern: *const c_char,
    /// Where it matches.
    pub at: u64,
    /// How a match leads to the address, for `mat_follow`.
    pub how: MatFollow,
}

/// Signatures of one address.
pub type MatSignatures = MatList<MatSignature>;

/// Makes signatures for `at`, shortest first: one for code, and for data those of the code in `module` that names it.
///
/// A null `module_name` stands for the module that holds `at`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_signatures(
    target: Option<&MatTarget>,
    map: Option<&MatMap>,
    module_name: *const c_char,
    at: u64,
    progress: Option<&MatProgress>,
    out: Option<&mut MaybeUninit<Box<MatSignatures>>>,
) -> MatStatus {
    attempt(|| {
        let (target, map) = (given(target, "target")?, given(map, "map")?);
        let (out, at) = (given(out, "out")?, Addr::new(at));
        // SAFETY: C passes a text or null.
        let module = unsafe { module(map, module_name, at) }?;
        let progress = progress.map(|p| &p.0);
        let mut owner = MatOwner::default();
        let signature = |s: mat::Signature| MatSignature {
            pattern: owner.text(&s.pattern.to_string()),
            at: s.anchor.get(),
            how: s.resolve.into(),
        };
        let found = mat::signatures(&target.mem, &map.map, module, at, progress)?;
        let found = found.into_iter().map(signature).collect();
        out.write(MatList::new(found, owner));
        Ok(())
    })
}

/// Frees a list of signatures.
#[unsafe(no_mangle)]
pub extern "C" fn mat_signatures_free(list: Option<Box<MatSignatures>>) {
    drop(list);
}
