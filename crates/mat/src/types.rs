//! Guesses what memory holds, for exploring structs: the kind of each slot and the C++ classes of objects.

use std::ops::Range;

use crate::managed::{Kind, Managed, Target};
use crate::{Addr, Error, Holes, Map, Memory, Result, ValueType, Width};

/// The longest class name read.
// Names of nested templates grow far longer, and nobody reads those.
const NAME_MAX: usize = 1024;

/// What a pointer-sized slot most likely holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Guess {
    /// Some byte of the slot could not be read.
    Unreadable,
    /// A pointer into a readable region.
    Pointer(Addr),
    /// A pointer to an object of a C++ class with virtual functions, or of a class of a Mono or .NET program.
    Object {
        /// Where the object is.
        at: Addr,
        /// The class's name, as [`class_name`] or [`crate::classes`] gives it.
        class: String,
    },
    /// The pointer to its class's virtual functions or other data that an object starts with.
    Vtable {
        /// Where the table is.
        at: Addr,
        /// The class's name, as [`class_name`] or [`crate::classes`] gives it.
        class: String,
    },
    /// Printable ASCII, possibly ending in NULs.
    Text,
    /// Each 4-byte half is a plausible f32.
    Floats,
    /// Anything else, best read as integers.
    Ints,
    /// A number of a known type.
    Number(ValueType),
    /// A boolean of one byte.
    Bool,
    /// UTF-16 text in the slot itself.
    Utf16,
    /// A null reference or pointer.
    Null,
    /// A pointer to a string of a Mono or .NET program.
    String {
        /// Where the string is.
        at: Addr,
        /// Its text, which ends in `...` after 64 characters.
        text: String,
    },
}

/// One slot of memory, as large as a pointer or the field it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    /// Where it is.
    pub at: Addr,
    /// Its bytes, which are zeros when it is unreadable.
    pub bytes: Vec<u8>,
    /// What it most likely holds.
    pub guess: Guess,
}

impl Cell {
    /// Describes the slot as its guess reads it, such as `-> module.dll+0x10` or `f32 1.5, 2`.
    pub fn describe(&self, map: &Map) -> String {
        let place = |at: Addr| map.label(at).unwrap_or_else(|| at.to_string());
        let halves = |f: fn([u8; 4]) -> String| {
            let halves = self.bytes.as_chunks::<4>().0.iter();
            halves.map(|&b| f(b)).collect::<Vec<_>>().join(", ")
        };
        match &self.guess {
            Guess::Unreadable => "unreadable".into(),
            Guess::Pointer(to) => format!("-> {}", place(*to)),
            Guess::Object { at, class } => format!("-> {} ({class})", place(*at)),
            Guess::Vtable { at, class } => format!("-> {} (vtable of {class})", place(*at)),
            Guess::Text => {
                let text = String::from_utf8_lossy(&self.bytes);
                format!("{:?}", text.trim_end_matches('\0'))
            }
            Guess::Floats => format!("f32 {}", halves(|b| f32::from_le_bytes(b).to_string())),
            Guess::Ints if !self.bytes.len().is_multiple_of(4) => {
                let bytes: Vec<String> = self.bytes.iter().map(u8::to_string).collect();
                format!("u8 {}", bytes.join(", "))
            }
            Guess::Ints => format!("i32 {}", halves(|b| i32::from_le_bytes(b).to_string())),
            Guess::Number(ty) => format!("{ty} {}", ty.decode(&self.bytes)),
            Guess::Bool => format!("bool {}", self.bytes != [0]),
            Guess::Utf16 => {
                let units = self.bytes.as_chunks::<2>().0.iter();
                let units: Vec<u16> = units.map(|&b| u16::from_le_bytes(b)).collect();
                format!("{:?}", String::from_utf16_lossy(&units))
            }
            Guess::Null => "null".into(),
            Guess::String { at, text } => format!("-> {} {text:?}", place(*at)),
        }
    }
}

/// The slots at one offset from each address that is compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// The field's name in the source, such as `pos.x`, or `[2]` for an item of an array.
    ///
    /// Only objects of Mono and .NET programs have names.
    pub name: Option<String>,
    /// The distance from the start.
    pub offset: u64,
    /// One slot for each address, in their order.
    pub cells: Vec<Cell>,
}

impl Row {
    /// Returns whether every slot holds the same bytes, which is always so for one address.
    pub fn is_same(&self) -> bool {
        let [first, rest @ ..] = self.cells.as_slice() else {
            return true;
        };
        let is_unreadable = |c: &Cell| c.guess == Guess::Unreadable;
        rest.iter()
            .all(|c| c.bytes == first.bytes && is_unreadable(c) == is_unreadable(first))
    }
}

/// Tells or guesses what the `len` bytes at each address hold.
///
/// For objects of one class in a Mono or .NET program there is a row for each field, and for others one for each whole pointer-sized slot.
/// Several addresses of the same kind of object show side by side which fields differ.
///
/// # Errors
///
/// Returns [`Error::Invalid`] for more bytes than fit in memory, or a fatal error when the target is out of reach.
pub fn inspect(mem: &impl Memory, map: &Map, at: &[Addr], len: usize) -> Result<Vec<Row>> {
    let size = mem.width().bytes();
    let read = |&at: &Addr| mem.read_holes(at, len);
    let read = at.iter().map(read).collect::<Result<Vec<_>>>()?;
    if let Some(rows) = fields(mem, map, at, &read)? {
        return Ok(rows);
    }
    (0..len / size)
        .map(|i| {
            row(&read, None, i * size..(i + 1) * size, |slot| {
                guess(mem, map, slot)
            })
        })
        .collect()
}

/// Returns the row with the bytes in the range `slot` of each of `read`, as `guess` tells what they hold.
fn row(
    read: &[Holes],
    name: Option<String>,
    slot: Range<usize>,
    guess: impl Fn(&[u8]) -> Result<Guess>,
) -> Result<Row> {
    let cell = |holes: &Holes| {
        let bytes = holes.bytes[slot.clone()].to_vec();
        let guess = match holes.are_readable(&slot) {
            true => guess(&bytes)?,
            false => Guess::Unreadable,
        };
        let at = holes.at + slot.start as u64;
        Ok(Cell { at, bytes, guess })
    };
    Ok(Row {
        name,
        offset: slot.start as u64,
        cells: read.iter().map(cell).collect::<Result<_>>()?,
    })
}

/// Returns a row for each field in the bytes that were `read` at `at`, or `None` unless these are objects of one class.
fn fields(mem: &impl Memory, map: &Map, at: &[Addr], read: &[Holes]) -> Result<Option<Vec<Row>>> {
    let managed = match map.managed(mem) {
        // Without its runtime a program is explored like a native one.
        Err(Error::Invalid(_)) | Ok(None) => return Ok(None),
        Err(e) => return Err(e),
        Ok(Some(managed)) => managed,
    };
    let len = read.first().map_or(0, |holes| holes.bytes.len());
    let Some((class, slots)) = managed.values(mem, at, len as u64)? else {
        return Ok(None);
    };
    let (size, mut rows) = (mem.width().bytes(), Vec::new());
    if size <= len {
        let start = |slot: &[u8]| {
            Ok(Guess::Vtable {
                at: mem.width().decode(slot),
                class: class.clone(),
            })
        };
        rows.push(row(read, None, 0..size, start)?);
    }
    for slot in slots {
        let range = slot.offset as usize..(slot.offset + slot.size) as usize;
        let typed = |bytes: &[u8]| typed(mem, &managed, slot.kind, bytes);
        rows.push(row(read, Some(slot.name), range, typed)?);
    }
    Ok(Some(rows))
}

/// Tells what a field of this `kind` holds.
fn typed(mem: &impl Memory, managed: &Managed, kind: Kind, slot: &[u8]) -> Result<Guess> {
    Ok(match kind {
        Kind::Number(ty) => Guess::Number(ty),
        Kind::Bool => Guess::Bool,
        Kind::Char => Guess::Utf16,
        Kind::Struct(_) | Kind::Unknown => Guess::Ints,
        Kind::Pointer | Kind::Reference => match mem.width().decode(slot) {
            at if at == Addr::default() => Guess::Null,
            at if kind == Kind::Pointer => Guess::Pointer(at),
            at => match managed.target(mem, at)? {
                Some(Target::Text(text)) => Guess::String { at, text },
                Some(Target::Object(class)) => Guess::Object { at, class },
                None => Guess::Pointer(at),
            },
        },
    })
}

/// Guesses what `slot` holds.
fn guess(mem: &impl Memory, map: &Map, slot: &[u8]) -> Result<Guess> {
    let at = mem.width().decode(slot);
    if map.region_at(at).is_some_and(|r| r.readable) {
        return Ok(if let Some(class) = class_of(mem, map, at)? {
            Guess::Vtable { at, class }
        } else if let Some(class) = class_name(mem, map, at)? {
            Guess::Object { at, class }
        } else {
            Guess::Pointer(at)
        });
    }
    let floats = || {
        slot.as_chunks::<4>()
            .0
            .iter()
            .map(|&b| f32::from_le_bytes(b))
    };
    Ok(if is_text(slot) {
        Guess::Text
    } else if floats().all(plausible) && floats().any(|x| x != 0.0) {
        Guess::Floats
    } else {
        Guess::Ints
    })
}

/// Returns whether printable ASCII fills at least half the slot, then only NULs.
fn is_text(slot: &[u8]) -> bool {
    let n = (slot.iter())
        .take_while(|b| b.is_ascii_graphic() || **b == b' ')
        .count();
    n * 2 >= slot.len() && slot[n..].iter().all(|&b| b == 0)
}

/// Returns whether `x` is zero or a normal float of everyday size.
// The bits of most integers and pointers read as tiny or huge floats, while real-world quantities rarely leave this range.
fn plausible(x: f32) -> bool {
    const EVERYDAY: std::ops::RangeInclusive<f32> = 1e-3..=1e7;
    x == 0.0 || (x.is_normal() && EVERYDAY.contains(&x.abs()))
}

/// Returns the name of the C++ class of the object at `object`, or `None` when it is no object with virtual functions.
///
/// The compiler stores the name beside the class's virtual functions, unless the program was built without type information.
/// It is written as in the source, such as `ns::Enemy`, but names of templates stay as the compiler mangled them.
///
/// # Errors
///
/// Returns a fatal error when the target is out of reach.
pub fn class_name(mem: &impl Memory, map: &Map, object: Addr) -> Result<Option<String>> {
    match present(mem.read_ptr(object))? {
        Some(vtable) => class_of(mem, map, vtable),
        None => Ok(None),
    }
}

/// Returns the name of the class whose virtual functions are listed at `vtable`.
fn class_of(mem: &impl Memory, map: &Map, vtable: Addr) -> Result<Option<String>> {
    if map.locate(vtable).is_none() {
        return Ok(None);
    }
    // Both layouts keep a pointer to the type information right before the table.
    let before = vtable - mem.width().bytes() as u64;
    let info = present(mem.read_ptr(before))?;
    let Some(info) = info.filter(|&info| map.locate(info).is_some()) else {
        return Ok(None);
    };
    Ok(match msvc_class(mem, map, info)? {
        Some(name) => Some(name),
        None => itanium_class(mem, map, info)?,
    })
}

/// Returns the name behind the "complete object locator" at `locator`, which Microsoft's compiler writes.
fn msvc_class(mem: &impl Memory, map: &Map, locator: Addr) -> Result<Option<String>> {
    // The fields are a signature, two offsets, the type, the class hierarchy, and on 64-bit targets the locator itself.
    let descriptor = match mem.width() {
        Width::W32 => match present(mem.read::<[u32; 5]>(locator))? {
            Some([0, _, _, descriptor, _]) => Addr::new(descriptor.into()),
            _ => return Ok(None),
        },
        Width::W64 => match present(mem.read::<[u32; 6]>(locator))? {
            // All of them count from the start of the module, so the last one tells where that is.
            Some([1, _, _, descriptor, _, itself])
                if (map.locate(locator)).is_some_and(|(_, offset)| offset == u64::from(itself)) =>
            {
                locator - u64::from(itself) + u64::from(descriptor)
            }
            _ => return Ok(None),
        },
    };
    // The name follows two pointers.
    let name = descriptor + 2 * mem.width().bytes() as u64;
    let name = present(mem.read_text(name, NAME_MAX))?;
    Ok(name.and_then(|name| msvc_name(&name)))
}

/// Returns the name behind the `std::type_info` at `info`, as GCC and Clang lay it out.
fn itanium_class(mem: &impl Memory, map: &Map, info: Addr) -> Result<Option<String>> {
    let size = mem.width().bytes() as u64;
    let (own_table, name) = (mem.read_ptr(info), mem.read_ptr(info + size));
    let (Some(own_table), Some(name)) = (present(own_table)?, present(name)?) else {
        return Ok(None);
    };
    if map.locate(own_table).is_none() || map.locate(name).is_none() {
        return Ok(None);
    }
    let name = present(mem.read_text(name, NAME_MAX))?;
    // A star marks a name that is only compared by its address.
    Ok(name.and_then(|name| itanium_name(name.trim_start_matches('*'))))
}

/// Turns a read of something that may not be there into an option.
pub(crate) fn present<T>(read: Result<T>) -> Result<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(Error::Unreadable { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

fn is_identifier(s: &str) -> bool {
    let starts = |c: char| c.is_ascii_alphabetic() || c == '_';
    s.starts_with(starts) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Reads a name such as `.?AVEnemy@ns@@`, or gives `None` when it is no name of a class.
fn msvc_name(text: &str) -> Option<String> {
    let name = (text.strip_prefix(".?AV")).or_else(|| text.strip_prefix(".?AU"))?;
    let name = name.strip_suffix("@@")?;
    if !name.chars().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    // The innermost name comes first.
    let parts: Vec<&str> = name.rsplit('@').collect();
    Some(match parts.iter().all(|p| is_identifier(p)) {
        true => parts.join("::"),
        false => text.to_owned(),
    })
}

/// Reads a name such as `N2ns5EnemyE`, or gives `None` when it is no name of a class.
fn itanium_name(text: &str) -> Option<String> {
    let nested = text.strip_prefix('N').and_then(|t| t.strip_suffix('E'));
    // Classes inside a function start with a Z and its name.
    let mut rest = nested.unwrap_or_else(|| text.trim_start_matches(['N', 'Z']));
    let mut parts = Vec::new();
    if let Some(after) = rest.strip_prefix("St") {
        parts.push("std");
        rest = after;
    }
    let mut is_named = false;
    while let Some((part, after)) = source_name(rest) {
        is_named = true;
        parts.push(match part {
            "_GLOBAL__N_1" => "(anonymous namespace)",
            part => part,
        });
        rest = after;
    }
    let is_mangled = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if !is_named || !rest.chars().all(is_mangled) {
        return None;
    }
    let is_plain = rest.is_empty() && (nested.is_some() || !text.starts_with(['N', 'Z']));
    Some(match is_plain {
        true => parts.join("::"),
        false => text.to_owned(),
    })
}

/// Splits a length and a name of that length off the start of `s`.
fn source_name(s: &str) -> Option<(&str, &str)> {
    let digits = s.find(|c: char| !c.is_ascii_digit())?;
    let len: usize = s[..digits].parse().ok()?;
    let (name, rest) = s[digits..].split_at_checked(len)?;
    is_identifier(name).then_some((name, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Backing;
    use crate::fixture::{Fixture, pe_file};

    #[test]
    fn class_names_read_as_in_the_source_unless_they_are_templates() {
        for (mangled, expected) in [
            (".?AVEnemy@@", Some("Enemy")),
            (".?AUEnemy@game@ns@@", Some("ns::game::Enemy")),
            (".?AV?$List@H@@", Some(".?AV?$List@H@@")),
            (".?AVEnemy@?A0x1234@@", Some(".?AVEnemy@?A0x1234@@")),
            (".?AW4Color@@", None),
            (".?AVEnemy", None),
            (".?AVa b@@", None),
            ("Enemy", None),
        ] {
            assert_eq!(msvc_name(mangled).as_deref(), expected, "{mangled}");
        }
        for (mangled, expected) in [
            ("5Enemy", Some("Enemy")),
            ("N2ns4game5EnemyE", Some("ns::game::Enemy")),
            ("St9exception", Some("std::exception")),
            ("NSt6locale5facetE", Some("std::locale::facet")),
            (
                "N12_GLOBAL__N_15EnemyE",
                Some("(anonymous namespace)::Enemy"),
            ),
            ("4ListIiE", Some("4ListIiE")),
            ("Z4mainE5Enemy", Some("Z4mainE5Enemy")),
            ("i", None),
            ("Enemy", None),
            ("9Enemy", None),
            ("5Enemy is here", None),
            ("", None),
        ] {
            assert_eq!(itanium_name(mangled).as_deref(), expected, "{mangled}");
        }
    }

    /// A program with a module at 0x20000 and an object at 0x100000 whose virtual functions are at 0x23010.
    fn program(width: Width) -> Fixture {
        let file = Backing::File("/x/app.exe".into());
        let mut mem = Fixture::new()
            .region(0x2_0000, &pe_file(width), "r--", file)
            .region(0x2_1000, &[0; 0x7000], "r-x", Backing::Private)
            .data(0x10_0000, &[0; 0x1000])
            .width_of(width);
        put_pointer(&mut mem, 0x10_0000, 0x2_3010);
        put_pointer(&mut mem, 0x2_3010 - width.bytes() as u64, 0x2_4000);
        mem
    }

    fn put_pointer(mem: &mut Fixture, at: u64, to: u64) {
        let size = mem.width().bytes();
        mem.put(at, &to.to_le_bytes()[..size]);
    }

    fn class(mem: &Fixture) -> Option<String> {
        let map = mem.map().unwrap();
        class_name(mem, &map, Addr::new(0x10_0000)).unwrap()
    }

    /// Adds type information as Microsoft's compiler writes it, and as GCC does.
    fn add_msvc(mem: &mut Fixture) {
        let fields: &[u32] = match mem.width() {
            Width::W32 => &[0, 0, 0, 0x2_5000, 0],
            Width::W64 => &[1, 0, 0, 0x5000, 0, 0x4000],
        };
        let bytes: Vec<u8> = fields.iter().flat_map(|f| f.to_le_bytes()).collect();
        mem.put(0x2_4000, &bytes);
        mem.put(0x2_5000 + 2 * mem.width().bytes() as u64, b".?AVEnemy@@\0");
    }

    #[test]
    fn both_compilers_layouts_give_the_class_of_an_object() {
        for width in [Width::W32, Width::W64] {
            let mut msvc = program(width);
            assert_eq!(class(&msvc), None);
            add_msvc(&mut msvc);
            assert_eq!(class(&msvc).as_deref(), Some("Enemy"));
            let mut gcc = program(width);
            put_pointer(&mut gcc, 0x2_4000, 0x2_6000);
            put_pointer(&mut gcc, 0x2_4000 + width.bytes() as u64, 0x2_5000);
            gcc.put(0x2_5000, b"5Enemy\0");
            assert_eq!(class(&gcc).as_deref(), Some("Enemy"));
            // A pointer that leads out of the module is no type information.
            put_pointer(&mut gcc, 0x2_4000, 0x10_0000);
            assert_eq!(class(&gcc), None);
        }
    }

    #[test]
    fn slots_are_guessed_and_compared_side_by_side() {
        let mut mem = program(Width::W64);
        add_msvc(&mut mem);
        let floats = [1.5f32.to_le_bytes(), 2f32.to_le_bytes()].concat();
        // Two objects that differ in their numbers and in what they point at.
        for (object, number, to) in [(0x10_0000, 7, 0x2_1010), (0x10_0100, 8, 0x10_0000)] {
            put_pointer(&mut mem, object, 0x2_3010);
            mem.put(object + 0x8, &floats);
            put_pointer(&mut mem, object + 0x10, number);
            mem.put(object + 0x18, b"abcdef");
            put_pointer(&mut mem, object + 0x20, to);
        }
        let map = mem.map().unwrap();
        let both = [Addr::new(0x10_0000), Addr::new(0x10_0100)];
        let rows = inspect(&mem, &map, &both, 0x2c).unwrap();
        let shown: Vec<_> = rows.iter().map(|r| r.cells[0].describe(&map)).collect();
        let expected = [
            "-> app.exe+0x3010 (vtable of Enemy)",
            "f32 1.5, 2",
            "i32 7, 0",
            "\"abcdef\"",
            "-> app.exe+0x1010",
        ];
        assert_eq!(shown, expected);
        assert_eq!(rows[4].cells[1].describe(&map), "-> 0x100000 (Enemy)");
        let same: Vec<_> = rows.iter().map(Row::is_same).collect();
        assert_eq!(same, [true, true, false, true, false]);
        // A slot half outside its page is unreadable, and so differs from one of zeros.
        let edge = [Addr::new(0x10_0ffc), Addr::new(0x10_0800)];
        let rows = inspect(&mem, &map, &edge, 8).unwrap();
        assert_eq!(rows[0].cells[0].guess, Guess::Unreadable);
        assert!(!rows[0].is_same());
    }
}
