//! Scans for values, and what every long call takes: where to look and its progress.

use std::ffi::c_char;
use std::mem::MaybeUninit;

use mat::{
    Against, Case, Condition, Error, Held, Kind, Progress, Result, ScanOptions, ScanType, Scope,
    SearchOptions, Session, ValueType, open_private,
};

use crate::give::{MatList, MatOwner, given, maybe_text, text};
use crate::status::{MatStatus, attempt};
use crate::target::MatTarget;

/// Counts the bytes that a long call has done, and lets another thread cancel it.
#[derive(Debug, Default)]
pub struct MatProgress(pub(crate) Progress);

/// Makes a progress for one call at a time.
#[unsafe(no_mangle)]
pub extern "C" fn mat_progress_new() -> Box<MatProgress> {
    Box::default()
}

/// Frees a progress.
#[unsafe(no_mangle)]
pub extern "C" fn mat_progress_free(progress: Option<Box<MatProgress>>) {
    drop(progress);
}

/// Returns the bytes done so far.
#[unsafe(no_mangle)]
pub extern "C" fn mat_progress_done(progress: Option<&MatProgress>) -> u64 {
    progress.map_or(0, |p| p.0.done())
}

/// Returns the bytes to do, which is 0 until the call has measured its work.
#[unsafe(no_mangle)]
pub extern "C" fn mat_progress_total(progress: Option<&MatProgress>) -> u64 {
    progress.map_or(0, |p| p.0.total())
}

/// Asks the running call to stop soon, which then fails with `MAT_CANCELLED`, and so does every later one.
#[unsafe(no_mangle)]
pub extern "C" fn mat_progress_cancel(progress: Option<&MatProgress>) {
    if let Some(p) = progress {
        p.0.cancel();
    }
}

/// Look in writable regions, where live values are.
pub const MAT_SCOPE_WRITABLE: i32 = 0;
/// Look in every readable region.
pub const MAT_SCOPE_ALL: i32 = 1;
/// Look in the image of one module.
pub const MAT_SCOPE_MODULE: i32 = 2;
/// Look in a range of addresses.
pub const MAT_SCOPE_RANGE: i32 = 3;

/// Where and how to look, of which null and all zeros stand for the defaults.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatSearch<'a> {
    /// One of the `MAT_SCOPE_` values.
    pub scope: i32,
    /// The module's name for `MAT_SCOPE_MODULE`.
    pub module: *const c_char,
    /// The first address for `MAT_SCOPE_RANGE`.
    pub start: u64,
    /// The address one past the last for `MAT_SCOPE_RANGE`.
    pub end: u64,
    /// Only addresses that are a multiple of this, or 0 for what a compiler would choose.
    pub align: usize,
    /// The most results before the call fails with `MAT_TOO_MANY`, or 0 for ten million. Scans have no limit.
    pub limit: usize,
    /// Counts the work and can cancel it, or null.
    pub progress: Option<&'a MatProgress>,
}

const DEFAULTS: MatSearch<'_> = MatSearch {
    scope: MAT_SCOPE_WRITABLE,
    module: std::ptr::null(),
    start: 0,
    end: 0,
    align: 0,
    limit: 0,
    progress: None,
};

/// Returns the options that `search` asks for.
///
/// # Safety
///
/// Its texts are null or as for [`text`].
pub(crate) unsafe fn options<'a>(search: Option<&MatSearch<'a>>) -> Result<SearchOptions<'a>> {
    let search = search.unwrap_or(&DEFAULTS);
    let scope = match search.scope {
        MAT_SCOPE_WRITABLE => Scope::Writable,
        MAT_SCOPE_ALL => Scope::All,
        MAT_SCOPE_MODULE => {
            // SAFETY: The caller vouches for it.
            Scope::Module(unsafe { text(search.module, "module") }?.to_owned())
        }
        MAT_SCOPE_RANGE if search.start < search.end => {
            Scope::Range(search.start.into()..search.end.into())
        }
        MAT_SCOPE_RANGE => return Err(Error::Invalid("the range to search is empty".into())),
        other => return Err(Error::Invalid(format!("{other} is no scope"))),
    };
    let default = SearchOptions::default();
    Ok(SearchOptions {
        scope,
        align: (search.align != 0).then_some(search.align as u64),
        limit: if search.limit == 0 {
            default.limit
        } else {
            search.limit
        },
        progress: search.progress.map(|p| &p.0),
    })
}

/// What a scan or filter looks for, of which zeros and nulls ask for nothing.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatCondition {
    /// `eq` or `range`, `unknown` for a first scan, and for a filter also `ne`, `gt`, `lt`, `changed`, `unchanged`, `increased`, `decreased` or `delta`.
    ///
    /// Null when there are `fields`.
    pub name: *const c_char,
    /// The value, or the lowest one of a range, such as `100`, `1.5` or `0x10`.
    pub value: *const c_char,
    /// The highest value of a range.
    pub max: *const c_char,
    /// For a scan the type, such as `f32`, `i32,f32`, `any`, `text`, `utf16` or `bytes`, where null stands for `f32`.
    ///
    /// For a filter how the value of a scan for text or bytes is written, where null stands for `text`.
    pub type_name: *const c_char,
    /// The fields of a struct instead of a condition, such as `i32:5 *8 f32:1..2`.
    pub fields: *const c_char,
    /// For `eq`, how far a float may be off.
    pub tolerance: f64,
    /// For `eq`, whether letters of text match in either case.
    pub ignore_case: bool,
    /// Whether a filter compares with the first scan instead of the last step.
    pub first: bool,
}

/// A condition as the library takes it.
struct Wanted<'a> {
    condition: Condition<'a>,
    ty: ScanType,
    case: Case,
}

impl<'a> Wanted<'a> {
    /// Reads what C wrote, where `default` is the type of a null one.
    ///
    /// # Safety
    ///
    /// Its texts are null or as for [`text`].
    unsafe fn read(from: &MatCondition, default: &str) -> Result<Self> {
        // SAFETY: The caller vouches for it.
        let ty = unsafe { maybe_text(from.type_name, "type_name") }?;
        // SAFETY: The caller vouches for it.
        let fields = unsafe { maybe_text(from.fields, "fields") }?;
        // SAFETY: The caller vouches for it.
        let name = unsafe { maybe_text(from.name, "name") }?;
        // SAFETY: The caller vouches for it.
        let value = || unsafe { text(from.value, "value") }.map(Into::into);
        // SAFETY: The caller vouches for it.
        let max = || unsafe { text(from.max, "max") }.map(Into::into);
        if name != Some("eq") && (from.tolerance != 0.0 || from.ignore_case) {
            let e = "tolerance and ignore_case only apply to eq";
            return Err(Error::Invalid(e.into()));
        }
        let tolerance = (from.tolerance != 0.0).then_some(from.tolerance);
        let condition = match (name, fields) {
            (None, Some(fields)) => Condition::Fields(fields.parse()?),
            (Some(_), Some(_)) => {
                return Err(Error::Invalid("fields stand in for a condition".into()));
            }
            (Some("unknown"), None) => Condition::Unknown,
            (Some("eq"), None) => Condition::Eq(value()?, tolerance),
            (Some("range"), None) => Condition::Range(value()?, max()?),
            (Some("ne"), None) => Condition::Ne(value()?),
            (Some("gt"), None) => Condition::Gt(value()?),
            (Some("lt"), None) => Condition::Lt(value()?),
            (Some("delta"), None) => Condition::Delta(value()?),
            (Some("changed"), None) => Condition::Changed,
            (Some("unchanged"), None) => Condition::Unchanged,
            (Some("increased"), None) => Condition::Increased,
            (Some("decreased"), None) => Condition::Decreased,
            (Some(other), None) => {
                return Err(Error::Invalid(format!("{other} is no condition")));
            }
            (None, None) => return Err(Error::Invalid("name is null".into())),
        };
        if from.first && !condition.compares() {
            let e = "first only applies to conditions that compare with an earlier value";
            return Err(Error::Invalid(e.into()));
        }
        Ok(Wanted {
            condition,
            ty: ty.unwrap_or(default).parse()?,
            case: if from.ignore_case {
                Case::Ignore
            } else {
                Case::Exact
            },
        })
    }
}

/// A scan and the filters after it, with the candidates at each step.
#[derive(Debug)]
pub struct MatSession(Session);

/// Opens the session in the file `path`, or starts one there that only the user can read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_session_open(
    path: *const c_char,
    out: Option<&mut MaybeUninit<Box<MatSession>>>,
) -> MatStatus {
    attempt(|| {
        let out = given(out, "out")?;
        // SAFETY: C passes a text or null.
        let path = unsafe { text(path, "path") }?;
        out.write(Box::new(MatSession(Session::open(open_private(path)?)?)));
        Ok(())
    })
}

/// Starts a session in a file that is gone with it.
#[unsafe(no_mangle)]
pub extern "C" fn mat_session_temporary(
    out: Option<&mut MaybeUninit<Box<MatSession>>>,
) -> MatStatus {
    attempt(|| {
        let out = given(out, "out")?;
        out.write(Box::new(MatSession(Session::temporary()?)));
        Ok(())
    })
}

/// Closes a session, whose file stays unless it is temporary.
#[unsafe(no_mangle)]
pub extern "C" fn mat_session_free(session: Option<Box<MatSession>>) {
    drop(session);
}

/// Replaces the session's scan with a new one, and keeps the old one when it fails.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_scan_start(
    session: Option<&mut MatSession>,
    target: Option<&MatTarget>,
    condition: Option<&MatCondition>,
    search: Option<&MatSearch<'_>>,
) -> MatStatus {
    attempt(|| {
        let (session, target) = (given(session, "session")?, given(target, "target")?);
        // SAFETY: C passes texts or nulls.
        let wanted = unsafe { Wanted::read(given(condition, "condition")?, "f32") }?;
        // SAFETY: C passes texts or nulls.
        let options = unsafe { options(search) }?;
        let query = wanted.condition.query(&wanted.ty, wanted.case)?;
        let options = ScanOptions {
            scope: options.scope,
            align: search.map(|s| s.align).filter(|&align| align != 0),
            progress: options.progress,
        };
        session.0.start(&target.mem, &query, &options)
    })
}

/// Keeps the candidates that meet the condition now, and changes nothing when it fails.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_scan_filter(
    session: Option<&mut MatSession>,
    target: Option<&MatTarget>,
    condition: Option<&MatCondition>,
    progress: Option<&MatProgress>,
) -> MatStatus {
    attempt(|| {
        let (session, target) = (given(session, "session")?, given(target, "target")?);
        let condition = given(condition, "condition")?;
        // SAFETY: C passes texts or nulls.
        let wanted = unsafe { Wanted::read(condition, "text") }?;
        let against = if condition.first {
            Against::First
        } else {
            Against::Last
        };
        let test = |kind| wanted.condition.test(kind, &wanted.ty, wanted.case);
        session
            .0
            .filter(&target.mem, against, test, progress.map(|p| &p.0))
    })
}

/// Goes back to before the last filter.
#[unsafe(no_mangle)]
pub extern "C" fn mat_scan_undo(session: Option<&mut MatSession>) -> MatStatus {
    attempt(|| given(session, "session")?.0.undo())
}

/// Returns the number of candidates.
#[unsafe(no_mangle)]
pub extern "C" fn mat_scan_count(session: Option<&MatSession>) -> u64 {
    session.map_or(0, |s| s.0.len())
}

/// Bytes, such as a text or a struct.
pub const MAT_BYTES: i32 = 0;
/// A signed 8-bit integer.
pub const MAT_I8: i32 = 1;
/// A signed 16-bit integer.
pub const MAT_I16: i32 = 2;
/// A signed 32-bit integer.
pub const MAT_I32: i32 = 3;
/// A signed 64-bit integer.
pub const MAT_I64: i32 = 4;
/// An unsigned 8-bit integer.
pub const MAT_U8: i32 = 5;
/// An unsigned 16-bit integer.
pub const MAT_U16: i32 = 6;
/// An unsigned 32-bit integer.
pub const MAT_U32: i32 = 7;
/// An unsigned 64-bit integer.
pub const MAT_U64: i32 = 8;
/// A 32-bit float.
pub const MAT_F32: i32 = 9;
/// A 64-bit float.
pub const MAT_F64: i32 = 10;

/// Returns the number that C knows `ty` by.
pub(crate) fn type_of(ty: ValueType) -> i32 {
    match ty {
        ValueType::I8 => MAT_I8,
        ValueType::I16 => MAT_I16,
        ValueType::I32 => MAT_I32,
        ValueType::I64 => MAT_I64,
        ValueType::U8 => MAT_U8,
        ValueType::U16 => MAT_U16,
        ValueType::U32 => MAT_U32,
        ValueType::U64 => MAT_U64,
        ValueType::F32 => MAT_F32,
        ValueType::F64 => MAT_F64,
    }
}

/// A candidate of a scan.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatHit {
    /// Where it is.
    pub at: u64,
    /// `MAT_BYTES` or the type of the number, such as `MAT_F32`.
    pub value_type: i32,
    /// How many bytes it has.
    pub size: usize,
    /// Its bytes at the last step.
    pub held: *const u8,
    /// Its bytes now, or null when they are unreadable or no target was given.
    pub now: *const u8,
}

/// Candidates of a scan.
pub type MatHits = MatList<MatHit>;

/// Lists up to `limit` candidates after the first `offset`, by type and then by address.
///
/// With a `target`, which may be null, it also reads what they hold now.
#[unsafe(no_mangle)]
pub extern "C" fn mat_scan_page(
    session: Option<&MatSession>,
    target: Option<&MatTarget>,
    offset: u64,
    limit: usize,
    out: Option<&mut MaybeUninit<Box<MatHits>>>,
) -> MatStatus {
    attempt(|| {
        let (session, out) = (given(session, "session")?, given(out, "out")?);
        let hits = session.0.page(offset, limit)?;
        let now = match target {
            Some(target) => session.0.now(&target.mem, &hits)?,
            None => vec![None; hits.len()],
        };
        let mut owner = MatOwner::default();
        let bytes = |held| match held {
            Held::Number(value) => value.to_bytes(),
            Held::Bytes(bytes) => bytes,
        };
        let hits = hits.into_iter().zip(now).map(|(hit, now)| MatHit {
            at: hit.at.get(),
            value_type: match hit.kind {
                Kind::Number(ty) => type_of(ty),
                Kind::Bytes(_) => MAT_BYTES,
            },
            size: hit.kind.size(),
            held: owner.keep(bytes(hit.held)),
            now: now.map_or(std::ptr::null(), |now| owner.keep(bytes(now))),
        });
        let hits = hits.collect();
        out.write(MatList::new(hits, owner));
        Ok(())
    })
}

/// Frees a list of candidates.
#[unsafe(no_mangle)]
pub extern "C" fn mat_hits_free(list: Option<Box<MatHits>>) {
    drop(list);
}
