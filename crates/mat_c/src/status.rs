//! How functions report failure.

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char};

use mat::Error;

/// How a call ended, `MAT_OK` or one of the errors.
pub type MatStatus = i32;

/// It worked.
pub const MAT_OK: MatStatus = 0;
/// A bad argument, such as a null pointer, an unknown choice or an empty range.
pub const MAT_INVALID: MatStatus = 1;
/// Text that does not parse.
pub const MAT_PARSE: MatStatus = 2;
/// The system refused access to the whole process.
pub const MAT_DENIED: MatStatus = 3;
/// The process exited.
pub const MAT_GONE: MatStatus = 4;
/// Another process has the pid by now.
pub const MAT_OTHER_RUN: MatStatus = 5;
/// Some of the bytes could not be read.
pub const MAT_UNREADABLE: MatStatus = 6;
/// A write would touch memory that is not mapped writable, or that no write may reach.
pub const MAT_NOT_WRITABLE: MatStatus = 7;
/// The target unmapped memory while it was written, so only some of it was.
pub const MAT_SHORT_WRITE: MatStatus = 8;
/// The target does not hold the bytes a patch expects.
pub const MAT_MISMATCH: MatStatus = 9;
/// Address arithmetic left the address space.
pub const MAT_OVERFLOW: MatStatus = 10;
/// No process, module, symbol, class or signature is what was asked for.
pub const MAT_NOT_FOUND: MatStatus = 11;
/// Several processes or modules have the name.
pub const MAT_AMBIGUOUS: MatStatus = 12;
/// A name in a Mono or .NET program leads nowhere at the moment, such as past a null reference.
pub const MAT_NO_OBJECT: MatStatus = 13;
/// More results than the limit.
pub const MAT_TOO_MANY: MatStatus = 14;
/// A file that is no dump or session of this version.
pub const MAT_BAD_FILE: MatStatus = 15;
/// Something this platform or kind of target does not offer.
pub const MAT_UNSUPPORTED: MatStatus = 16;
/// The progress was cancelled.
pub const MAT_CANCELLED: MatStatus = 17;
/// A local file could not be read or written.
pub const MAT_IO: MatStatus = 18;
/// An error that this version of the header does not name.
pub const MAT_OTHER: MatStatus = 19;

thread_local! {
    static LAST: RefCell<CString> = RefCell::default();
}

/// Returns the status for `e`.
fn status(e: &Error) -> MatStatus {
    match e {
        Error::Invalid(_) => MAT_INVALID,
        Error::Parse(_) => MAT_PARSE,
        Error::Denied { .. } => MAT_DENIED,
        Error::Gone { .. } => MAT_GONE,
        Error::OtherRun { .. } => MAT_OTHER_RUN,
        Error::Unreadable { .. } => MAT_UNREADABLE,
        Error::NotWritable { .. }
        | Error::NotMapped { .. }
        | Error::Shared { .. }
        | Error::Inaccessible { .. } => MAT_NOT_WRITABLE,
        Error::ShortWrite { .. } => MAT_SHORT_WRITE,
        Error::Mismatch { .. } => MAT_MISMATCH,
        Error::Overflow(_) => MAT_OVERFLOW,
        Error::NoModule(_)
        | Error::NoSymbol { .. }
        | Error::NoProcess(_)
        | Error::NotUnique { .. } => MAT_NOT_FOUND,
        Error::AmbiguousModule { .. } | Error::AmbiguousProcess { .. } => MAT_AMBIGUOUS,
        Error::NoObject(_) => MAT_NO_OBJECT,
        Error::TooMany { .. } | Error::TooManyPointers { .. } => MAT_TOO_MANY,
        Error::BadFile(_) => MAT_BAD_FILE,
        Error::Unsupported(_) => MAT_UNSUPPORTED,
        Error::Cancelled => MAT_CANCELLED,
        Error::Io(_) => MAT_IO,
        _ => MAT_OTHER,
    }
}

/// Runs `f`, and keeps its error for [`mat_last_error`].
pub(crate) fn attempt(f: impl FnOnce() -> mat::Result<()>) -> MatStatus {
    let Err(e) = f() else {
        return MAT_OK;
    };
    LAST.set(crate::give::c_text(&e.to_string()));
    status(&e)
}

/// Returns what went wrong in the last call that failed on this thread, or an empty text.
///
/// It stays valid until another call fails on this thread.
#[unsafe(no_mangle)]
pub extern "C" fn mat_last_error() -> *const c_char {
    LAST.with_borrow(|last| last.as_ptr())
}

/// Returns the version of the library, such as `0.1.0`.
#[unsafe(no_mangle)]
pub extern "C" fn mat_version() -> *const c_char {
    const VERSION: &CStr =
        match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
            Ok(version) => version,
            Err(_) => panic!("a version has no NUL"),
        };
    VERSION.as_ptr()
}
