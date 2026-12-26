//! What memory holds: slots and fields, and the classes of objects.

use std::ffi::c_char;
use std::mem::MaybeUninit;

use mat::{Addr, Cell, Guess};

use crate::give::{MatAddrs, MatList, MatOwner, addrs, give_text, given, items, text};
use crate::map::MatMap;
use crate::scan::{MatSearch, options, type_of};
use crate::status::{MatStatus, attempt};
use crate::target::MatTarget;

/// It could not be read.
pub const MAT_CELL_UNREADABLE: i32 = 0;
/// A pointer to memory without a known class, in `to`.
pub const MAT_CELL_POINTER: i32 = 1;
/// A pointer to an object, in `to`, with its class in `name`.
pub const MAT_CELL_OBJECT: i32 = 2;
/// The pointer that an object starts with, in `to`, with the class in `name`.
pub const MAT_CELL_VTABLE: i32 = 3;
/// ASCII text in the slot itself.
pub const MAT_CELL_TEXT: i32 = 4;
/// One or two 32-bit floats.
pub const MAT_CELL_FLOATS: i32 = 5;
/// Anything else, best read as integers.
pub const MAT_CELL_INTS: i32 = 6;
/// A number of the type in `value_type`.
pub const MAT_CELL_NUMBER: i32 = 7;
/// A boolean of one byte.
pub const MAT_CELL_BOOL: i32 = 8;
/// UTF-16 text in the slot itself.
pub const MAT_CELL_UTF16: i32 = 9;
/// A null reference or pointer.
pub const MAT_CELL_NULL: i32 = 10;
/// A pointer to a string of a Mono or .NET program, in `to`, with its text in `name`.
pub const MAT_CELL_STRING: i32 = 11;

/// What one slot of memory holds.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatCell {
    /// Where it is.
    pub at: u64,
    /// Its bytes, which are zeros when it is unreadable.
    pub bytes: *const u8,
    /// How many bytes it has.
    pub size: usize,
    /// One of the `MAT_CELL_` values.
    pub kind: i32,
    /// The type of a `MAT_CELL_NUMBER`, such as `MAT_F32`, and else 0.
    pub value_type: i32,
    /// Where a pointer leads, and else 0.
    pub to: u64,
    /// A class or the text of a string, and else null.
    pub name: *const c_char,
    /// All of this in words, such as `-> module.dll+0x10` or `f32 1.5`.
    pub text: *const c_char,
}

/// The slots at one offset from each address that is compared.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatRow {
    /// The distance from the address.
    pub offset: u64,
    /// The field's name in a Mono or .NET program, such as `pos.x`, and else null.
    pub name: *const c_char,
    /// Whether every slot holds the same bytes.
    pub is_same: bool,
    /// One slot for each address, in their order.
    pub cells: *const MatCell,
}

/// Slots of memory by their offset.
pub type MatRows = MatList<MatRow>;

fn cell(cell: &Cell, map: &MatMap, owner: &mut MatOwner) -> MatCell {
    let (kind, to, name) = match &cell.guess {
        Guess::Unreadable => (MAT_CELL_UNREADABLE, None, None),
        Guess::Pointer(to) => (MAT_CELL_POINTER, Some(to), None),
        Guess::Object { at, class } => (MAT_CELL_OBJECT, Some(at), Some(class)),
        Guess::Vtable { at, class } => (MAT_CELL_VTABLE, Some(at), Some(class)),
        Guess::Text => (MAT_CELL_TEXT, None, None),
        Guess::Floats => (MAT_CELL_FLOATS, None, None),
        Guess::Ints => (MAT_CELL_INTS, None, None),
        Guess::Number(_) => (MAT_CELL_NUMBER, None, None),
        Guess::Bool => (MAT_CELL_BOOL, None, None),
        Guess::Utf16 => (MAT_CELL_UTF16, None, None),
        Guess::Null => (MAT_CELL_NULL, None, None),
        Guess::String { at, text } => (MAT_CELL_STRING, Some(at), Some(text)),
    };
    MatCell {
        at: cell.at.get(),
        bytes: owner.keep(cell.bytes.clone()),
        size: cell.bytes.len(),
        kind,
        value_type: match cell.guess {
            Guess::Number(ty) => type_of(ty),
            _ => 0,
        },
        to: to.map_or(0, |to| to.get()),
        name: owner.maybe(name.map(String::as_str)),
        text: owner.text(&cell.describe(&map.map)),
    }
}

/// Tells or guesses what the `len` bytes at each of `count` addresses hold, which are compared side by side.
///
/// For objects of one class in a Mono or .NET program there is a row for each field, and for others one for each pointer-sized slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_inspect(
    target: Option<&MatTarget>,
    map: Option<&MatMap>,
    at: *const u64,
    count: usize,
    len: usize,
    out: Option<&mut MaybeUninit<Box<MatRows>>>,
) -> MatStatus {
    attempt(|| {
        let (target, map) = (given(target, "target")?, given(map, "map")?);
        let out = given(out, "out")?;
        // SAFETY: C passes `count` addresses or null.
        let at = unsafe { items(at, count, "at") }?;
        let at: Vec<Addr> = at.iter().copied().map(Addr::new).collect();
        let rows = mat::inspect(&target.mem, &map.map, &at, len)?;
        let mut owner = MatOwner::default();
        let row = |row: &mat::Row| {
            let cells = row.cells.iter().map(|c| cell(c, map, &mut owner)).collect();
            MatRow {
                offset: row.offset,
                name: owner.maybe(row.name.as_deref()),
                is_same: row.is_same(),
                cells: owner.keep(cells),
            }
        };
        let rows = rows.iter().map(row).collect();
        out.write(MatList::new(rows, owner));
        Ok(())
    })
}

/// Frees a list of rows.
#[unsafe(no_mangle)]
pub extern "C" fn mat_rows_free(list: Option<Box<MatRows>>) {
    drop(list);
}

/// Returns the name of the C++ class of the object at `at`, which `mat_text_free` frees, or null when it is no object with virtual functions.
#[unsafe(no_mangle)]
pub extern "C" fn mat_class_name(
    target: Option<&MatTarget>,
    map: Option<&MatMap>,
    at: u64,
    out: Option<&mut MaybeUninit<*mut c_char>>,
) -> MatStatus {
    attempt(|| {
        let (target, map) = (given(target, "target")?, given(map, "map")?);
        let out = given(out, "out")?;
        match mat::class_name(&target.mem, &map.map, Addr::new(at))? {
            Some(name) => give_text(out, &name),
            None => {
                out.write(std::ptr::null_mut());
            }
        }
        Ok(())
    })
}

/// A class that a Mono or .NET program has loaded.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatClass {
    /// The assembly that declares it, without `.dll`.
    pub assembly: *const c_char,
    /// Its name with the namespace and outer classes, such as `Game.Outer+Inner`.
    pub name: *const c_char,
    /// The bytes one object takes, or 0 while the runtime has not worked it out.
    pub size: u64,
}

/// Classes of a Mono or .NET program.
pub type MatClasses = MatList<MatClass>;

/// Lists the classes that a Mono or .NET program has loaded, of which other programs have none.
#[unsafe(no_mangle)]
pub extern "C" fn mat_classes(
    target: Option<&MatTarget>,
    map: Option<&MatMap>,
    out: Option<&mut MaybeUninit<Box<MatClasses>>>,
) -> MatStatus {
    attempt(|| {
        let (target, map) = (given(target, "target")?, given(map, "map")?);
        let out = given(out, "out")?;
        let mut owner = MatOwner::default();
        let class = |c: &mat::Class| MatClass {
            assembly: owner.text(&c.assembly),
            name: owner.text(&c.name),
            size: c.size,
        };
        let all = mat::classes(&target.mem, &map.map)?;
        let all = all.iter().map(class).collect();
        out.write(MatList::new(all, owner));
        Ok(())
    })
}

/// Frees a list of classes.
#[unsafe(no_mangle)]
pub extern "C" fn mat_classes_free(list: Option<Box<MatClasses>>) {
    drop(list);
}

/// Finds the objects of exactly the class `name` of `assembly` in a Mono or .NET program.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_objects(
    target: Option<&MatTarget>,
    map: Option<&MatMap>,
    assembly: *const c_char,
    name: *const c_char,
    search: Option<&MatSearch<'_>>,
    out: Option<&mut MaybeUninit<Box<MatAddrs>>>,
) -> MatStatus {
    attempt(|| {
        let (target, map) = (given(target, "target")?, given(map, "map")?);
        let out = given(out, "out")?;
        // SAFETY: C passes a text or null.
        let assembly = unsafe { text(assembly, "assembly") }?;
        // SAFETY: C passes a text or null.
        let name = unsafe { text(name, "name") }?;
        // SAFETY: C passes texts or nulls.
        let options = unsafe { options(search) }?;
        let found = mat::objects(&target.mem, &map.map, assembly, name, &options)?;
        out.write(addrs(found));
        Ok(())
    })
}
