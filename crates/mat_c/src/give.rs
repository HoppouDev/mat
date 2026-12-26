//! Takes arguments from C and hands results back.

use std::any::Any;
use std::ffi::{CStr, CString, c_char, c_void};
use std::mem::MaybeUninit;

use mat::{Error, Result};

/// What a list and its texts are stored in.
#[derive(Debug, Default)]
pub struct MatOwner {
    kept: Vec<Box<dyn Any>>,
}

impl MatOwner {
    /// Keeps `items` and returns where the first one is.
    pub(crate) fn keep<T: 'static>(&mut self, items: Vec<T>) -> *const T {
        // The items stay where they are when the vector itself moves.
        let first = items.as_ptr();
        self.kept.push(Box::new(items));
        first
    }

    /// Keeps `text`, up to its first NUL if it has one.
    pub(crate) fn text(&mut self, text: &str) -> *const c_char {
        self.keep(c_text(text).into_bytes_with_nul()).cast()
    }

    /// Keeps `text`, or returns null when there is none.
    pub(crate) fn maybe(&mut self, text: Option<&str>) -> *const c_char {
        text.map_or(std::ptr::null(), |text| self.text(text))
    }
}

/// Results in a row, which are valid until the list is freed.
#[derive(Debug)]
#[repr(C)]
pub struct MatList<T> {
    /// The first of them.
    pub items: *const T,
    /// How many there are.
    pub len: usize,
    /// The library's own, which must stay as it is.
    pub owner: Option<Box<MatOwner>>,
}

impl<T: 'static> MatList<T> {
    pub(crate) fn new(items: Vec<T>, mut owner: MatOwner) -> Box<Self> {
        let len = items.len();
        Box::new(MatList {
            items: owner.keep(items),
            len,
            owner: Some(Box::new(owner)),
        })
    }
}

/// Addresses.
pub type MatAddrs = MatList<u64>;
/// Texts.
pub type MatTexts = MatList<MatText>;

/// One text of a list.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatText {
    /// The text.
    pub text: *const c_char,
}

/// Returns the texts as a list.
pub(crate) fn texts(all: impl IntoIterator<Item = String>) -> Box<MatTexts> {
    let mut owner = MatOwner::default();
    let items = all.into_iter();
    let items = items
        .map(|text| MatText {
            text: owner.text(&text),
        })
        .collect();
    MatList::new(items, owner)
}

/// Returns the addresses as a list.
pub(crate) fn addrs(all: Vec<mat::Addr>) -> Box<MatAddrs> {
    let items = all.into_iter().map(mat::Addr::get).collect();
    MatList::new(items, MatOwner::default())
}

/// Returns `text` as C has it, up to its first NUL.
pub(crate) fn c_text(text: &str) -> CString {
    let end = text.find('\0').unwrap_or(text.len());
    CString::new(&text[..end]).unwrap_or_default()
}

fn missing(what: &str) -> Error {
    Error::Invalid(format!("{what} is null"))
}

/// Returns the argument called `what`, or an error when it is null.
pub(crate) fn given<T>(argument: Option<T>, what: &str) -> Result<T> {
    argument.ok_or_else(|| missing(what))
}

/// Returns the text at `text`.
///
/// # Safety
///
/// `text` is null or leads to a text that ends in a NUL and stays as it is for `'a`.
pub(crate) unsafe fn text<'a>(text: *const c_char, what: &str) -> Result<&'a str> {
    if text.is_null() {
        return Err(missing(what));
    }
    // SAFETY: It is not null, and the caller vouches for the rest.
    let text = unsafe { CStr::from_ptr(text) };
    let text = text.to_str();
    text.map_err(|_| Error::Invalid(format!("{what} is not UTF-8")))
}

/// Returns the text at `text`, or `None` when it is null.
///
/// # Safety
///
/// As for [`text`].
pub(crate) unsafe fn maybe_text<'a>(at: *const c_char, what: &str) -> Result<Option<&'a str>> {
    if at.is_null() {
        return Ok(None);
    }
    // SAFETY: The caller vouches for it.
    unsafe { text(at, what) }.map(Some)
}

/// Fails for null, and for more items than any memory holds.
fn check<T>(first: *const T, len: usize, what: &str) -> Result<()> {
    if first.is_null() {
        return Err(missing(what));
    }
    let bytes = len.checked_mul(size_of::<T>());
    match bytes.is_some_and(|bytes| isize::try_from(bytes).is_ok()) {
        true => Ok(()),
        false => Err(Error::Invalid(format!("{what} can't have {len} items"))),
    }
}

/// Returns the `len` items at `first`, which may be null when there are none.
///
/// # Safety
///
/// `first` leads to `len` items that stay as they are for `'a`, unless it is null or `len` is zero.
pub(crate) unsafe fn items<'a, T>(first: *const T, len: usize, what: &str) -> Result<&'a [T]> {
    if len == 0 {
        return Ok(&[]);
    }
    check(first, len, what)?;
    // SAFETY: It is not null and not too long, and the caller vouches for the rest.
    Ok(unsafe { std::slice::from_raw_parts(first, len) })
}

/// Returns the `len` items at `first` to change.
///
/// # Safety
///
/// As for [`items`], and nothing else uses them for `'a`.
pub(crate) unsafe fn items_mut<'a, T>(
    first: *mut T,
    len: usize,
    what: &str,
) -> Result<&'a mut [T]> {
    if len == 0 {
        return Ok(&mut []);
    }
    check(first, len, what)?;
    // SAFETY: It is not null and not too long, and the caller vouches for the rest.
    Ok(unsafe { std::slice::from_raw_parts_mut(first, len) })
}

/// Returns the `len` bytes at `first` to fill, as zeros.
///
/// # Safety
///
/// `first` leads to `len` bytes that nothing else uses for `'a`, unless it is null or `len` is zero.
pub(crate) unsafe fn buffer<'a>(
    first: *mut c_void,
    len: usize,
    what: &str,
) -> Result<&'a mut [u8]> {
    let first = first.cast::<u8>();
    if len > 0 {
        check(first, len, what)?;
        // C may pass memory that was never written, which Rust must not see.
        // SAFETY: It is not null and not too long, and the caller vouches for the rest.
        unsafe { first.write_bytes(0, len) };
    }
    // SAFETY: The caller vouches for it, and it is written now.
    unsafe { items_mut(first, len, what) }
}

/// Hands `text` over to C, which frees it with [`mat_text_free`].
pub(crate) fn give_text(out: &mut MaybeUninit<*mut c_char>, text: &str) {
    out.write(c_text(text).into_raw());
}

/// Frees a text that a function returned on its own.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_text_free(text: *mut c_char) {
    if !text.is_null() {
        // SAFETY: It comes from `give_text`, and the caller gives it back once.
        drop(unsafe { CString::from_raw(text) });
    }
}

/// Frees a list of addresses.
#[unsafe(no_mangle)]
pub extern "C" fn mat_addrs_free(list: Option<Box<MatAddrs>>) {
    drop(list);
}

/// Frees a list of texts.
#[unsafe(no_mangle)]
pub extern "C" fn mat_texts_free(list: Option<Box<MatTexts>>) {
    drop(list);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_and_texts_are_handed_over_and_freed() {
        let list = texts(["first".to_owned(), "cut\0here".to_owned()]);
        // SAFETY: The list owns them.
        let all = unsafe { items(list.items, list.len, "items") }.unwrap();
        // SAFETY: So are these.
        let read = all.iter().map(|t| unsafe { text(t.text, "text") }.unwrap());
        assert_eq!(read.collect::<Vec<_>>(), ["first", "cut"]);
        mat_texts_free(Some(list));
        mat_texts_free(None);
        mat_addrs_free(Some(addrs(vec![mat::Addr::new(5)])));
        let mut out = MaybeUninit::uninit();
        give_text(&mut out, "alone");
        // SAFETY: It was just written.
        let alone = unsafe { out.assume_init() };
        // SAFETY: It is freed once.
        unsafe { mat_text_free(alone) };
        // SAFETY: Null is allowed.
        unsafe { mat_text_free(std::ptr::null_mut()) };
    }

    #[test]
    fn null_and_nonsense_are_errors() {
        // SAFETY: Null is allowed.
        assert!(unsafe { text(std::ptr::null(), "text") }.is_err());
        // SAFETY: It ends in a NUL.
        assert!(unsafe { text(c"\xff".as_ptr(), "text") }.is_err());
        // SAFETY: Null is allowed.
        assert!(unsafe { items::<u64>(std::ptr::null(), 3, "items") }.is_err());
        // SAFETY: Null is allowed when there are none.
        assert!(unsafe { items::<u64>(std::ptr::null(), 0, "items") }.is_ok());
        let one = [1u64];
        // SAFETY: So many are refused before anything is read.
        assert!(unsafe { items(one.as_ptr(), usize::MAX, "items") }.is_err());
        let mut bytes = [MaybeUninit::<u8>::uninit(); 4];
        // SAFETY: It is four bytes long.
        let zeros = unsafe { buffer(bytes.as_mut_ptr().cast(), 4, "into") }.unwrap();
        assert_eq!(zeros, [0; 4]);
    }
}
