//! Reads names and types from the metadata of a .NET assembly, as ECMA-335 II.22 to II.24 define it.

use std::ops::Range;

use super::DEPTH_MAX;
use crate::image::{self, HEADER_LEN, part, u16_at, u32_at};
use crate::{Addr, Memory, Result, Width};

/// The most bytes of metadata that are read, several times what the largest assemblies have.
const LEN_MAX: u64 = 1 << 28;
/// The directory of a PE file that leads to the metadata.
const CLI_DIRECTORY: usize = 14;
/// Offset of the data directories in the optional header, for 32-bit and 64-bit images.
const DIRECTORIES: [usize; 2] = [0x60, 0x70];
/// Bytes of a section header.
const SECTION_LEN: usize = 40;

/// The numbers of the tables that are read.
const TYPE_DEF: usize = 0x02;
const FIELD: usize = 0x04;
const ASSEMBLY: usize = 0x20;
const NESTED_CLASS: usize = 0x29;
/// How many tables there are.
const TABLES: usize = 0x2d;

/// A field that is a constant, which takes no memory.
const LITERAL: u64 = 0x40;

/// What a column holds, which decides how many bytes it takes.
#[derive(Clone, Copy)]
enum Column {
    Two,
    Four,
    Text,
    Guid,
    Blob,
    /// The number of a row in this table.
    Row(usize),
    /// The number of a row in one of these tables, and some bits that tell which.
    RowIn(u32, &'static [usize]),
}

const TYPE: Column = Column::RowIn(2, &[TYPE_DEF, 0x01, 0x1b]);
const FILE: Column = Column::RowIn(2, &[0x26, 0x23, 0x27]);

/// Returns the columns of a table, for those up to the last one that is read.
fn columns(table: usize) -> &'static [Column] {
    use Column::{Blob, Four, Guid, Row, RowIn, Text, Two};
    match table {
        0x00 => &[Two, Text, Guid, Guid, Guid],
        0x01 => &[RowIn(2, &[0x00, 0x1a, 0x23, 0x01]), Text, Text],
        TYPE_DEF => &[Four, Text, Text, TYPE, Row(FIELD), Row(0x06)],
        0x03 => &[Row(FIELD)],
        FIELD => &[Two, Text, Blob],
        0x05 => &[Row(0x06)],
        0x06 => &[Four, Two, Two, Text, Blob, Row(0x08)],
        0x07 => &[Row(0x08)],
        0x08 => &[Two, Two, Text],
        0x09 => &[Row(TYPE_DEF), TYPE],
        0x0a => &[RowIn(3, &[TYPE_DEF, 0x01, 0x1a, 0x06, 0x1b]), Text, Blob],
        0x0b => &[Two, RowIn(2, &[FIELD, 0x08, 0x17]), Blob],
        0x0c => &[
            RowIn(
                5,
                &[
                    0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a,
                    0x1b, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b,
                ],
            ),
            RowIn(3, &[0x06, 0x0a]),
            Blob,
        ],
        0x0d => &[RowIn(1, &[FIELD, 0x08]), Blob],
        0x0e => &[Two, RowIn(2, &[TYPE_DEF, 0x06, ASSEMBLY]), Blob],
        0x0f => &[Two, Four, Row(TYPE_DEF)],
        0x10 | 0x1d => &[Four, Row(FIELD)],
        0x11 | 0x1b => &[Blob],
        0x12 => &[Row(TYPE_DEF), Row(0x14)],
        0x13 => &[Row(0x14)],
        0x14 => &[Two, Text, TYPE],
        0x15 => &[Row(TYPE_DEF), Row(0x17)],
        0x16 => &[Row(0x17)],
        0x17 => &[Two, Text, Blob],
        0x18 => &[Two, Row(0x06), RowIn(1, &[0x14, 0x17])],
        0x19 => &[
            Row(TYPE_DEF),
            RowIn(1, &[0x06, 0x0a]),
            RowIn(1, &[0x06, 0x0a]),
        ],
        0x1a => &[Text],
        0x1c => &[Two, RowIn(1, &[FIELD, 0x06]), Text, Row(0x1a)],
        0x1e => &[Four, Four],
        0x1f | 0x21 => &[Four],
        ASSEMBLY => &[Four, Two, Two, Two, Two, Four, Blob, Text, Text],
        0x22 => &[Four, Four, Four],
        0x23 => &[Two, Two, Two, Two, Four, Blob, Text, Text, Blob],
        0x24 => &[Four, Row(0x23)],
        0x25 => &[Four, Four, Four, Row(0x23)],
        0x26 => &[Four, Text, Blob],
        0x27 => &[Four, Four, Text, Text, FILE],
        0x28 => &[Four, Four, Text, FILE],
        NESTED_CLASS => &[Row(TYPE_DEF), Row(TYPE_DEF)],
        _ => &[],
    }
}

/// Where a table is in the metadata.
#[derive(Clone, Copy, Debug, Default)]
struct Table {
    at: usize,
    rows: usize,
    /// Bytes of one row.
    size: usize,
}

/// The metadata of one assembly.
#[derive(Debug)]
pub(super) struct Metadata {
    bytes: Vec<u8>,
    tables: [Table; TABLES],
    texts: Range<usize>,
    blobs: Range<usize>,
    /// Whether numbers into the texts, the GUIDs and the blobs take four bytes.
    wide: [bool; 3],
    /// The class each class is nested in, or zero.
    outer: Vec<u32>,
}

/// What a field's signature says about its type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StructType {
    /// A struct with this row in the assembly's own classes.
    Own(u32),
    /// A struct with this row among the classes it uses of others.
    Other(u32),
}

impl Metadata {
    /// Reads the metadata of the PE image at `base`, or gives `None` when it has none that makes sense.
    pub(super) fn read(mem: &impl Memory, base: Addr) -> Result<Option<Self>> {
        let Some((at, len)) = locate(mem, base)? else {
            return Ok(None);
        };
        Ok(part(mem, at, len)?.and_then(Metadata::parse))
    }

    fn parse(bytes: Vec<u8>) -> Option<Self> {
        let number = |at: usize, len: usize| Some(little_endian(bytes.get(at..at + len)?));
        // The version's text comes before the list of streams, each with an offset, a length and a name.
        let mut at = 16 + number(12, 4)?;
        let count = number(at + 2, 2)?;
        at += 4;
        let (mut tables, mut texts, mut blobs) = (None, 0..0, 0..0);
        for _ in 0..count {
            let (start, len) = (number(at, 4)?, number(at + 4, 4)?);
            let name = bytes.get(at + 8..)?;
            let name = &name[..name.iter().take(32).position(|&b| b == 0)?];
            let end = start.checked_add(len)?.min(bytes.len());
            let range = start.min(end)..end;
            match name {
                b"#~" | b"#-" => tables = Some(start),
                b"#Strings" => texts = range,
                b"#Blob" => blobs = range,
                _ => {}
            }
            at += 8 + (name.len() + 1).next_multiple_of(4);
        }
        let at = tables?;
        let sizes = number(at + 6, 1)?;
        let present = u64::try_from(number(at + 8, 8)?).ok()?;
        let mut metadata = Metadata {
            tables: [Table::default(); TABLES],
            texts,
            blobs,
            wide: [sizes & 1 != 0, sizes & 2 != 0, sizes & 4 != 0],
            outer: Vec::new(),
            bytes: Vec::new(),
        };
        let mut next = at + 24;
        for table in (0..64).filter(|t| present >> t & 1 != 0) {
            if let Some(table) = metadata.tables.get_mut(table) {
                table.rows = number(next, 4)?;
            }
            next += 4;
        }
        // A flag says that one more number follows.
        next += if sizes & 0x40 != 0 { 4 } else { 0 };
        for i in 0..=NESTED_CLASS {
            let size = columns(i).iter().map(|&c| metadata.size_of(c)).sum();
            let table = &mut metadata.tables[i];
            (table.at, table.size) = (next, size);
            next = next.checked_add(table.rows.checked_mul(size)?)?;
        }
        if next > bytes.len() {
            return None;
        }
        metadata.bytes = bytes;
        metadata.outer = vec![0; metadata.tables[TYPE_DEF].rows + 1];
        for row in 1..=metadata.tables[NESTED_CLASS].rows {
            let inner = metadata.cell(NESTED_CLASS, row, 0)?;
            let outer = metadata.cell(NESTED_CLASS, row, 1)?;
            *metadata.outer.get_mut(inner)? = outer as u32;
        }
        Some(metadata)
    }

    /// Returns how many bytes a column takes.
    fn size_of(&self, column: Column) -> usize {
        let number = |is_wide| if is_wide { 4 } else { 2 };
        match column {
            Column::Two => 2,
            Column::Four => 4,
            Column::Text => number(self.wide[0]),
            Column::Guid => number(self.wide[1]),
            Column::Blob => number(self.wide[2]),
            Column::Row(table) => number(self.tables[table].rows > 0xffff),
            Column::RowIn(bits, tables) => {
                let most = tables.iter().map(|&t| self.tables[t].rows).max();
                number(most.unwrap_or(0) > 0xffff >> bits)
            }
        }
    }

    /// Returns what the column `column` of a table's `row` holds, counting rows from one.
    fn cell(&self, table: usize, row: usize, column: usize) -> Option<usize> {
        let t = self.tables[table];
        if row == 0 || row > t.rows {
            return None;
        }
        let columns = columns(table);
        let before: usize = columns[..column].iter().map(|&c| self.size_of(c)).sum();
        let at = t.at + (row - 1) * t.size + before;
        let cell = self.bytes.get(at..at + self.size_of(columns[column]))?;
        Some(little_endian(cell))
    }

    fn text(&self, table: usize, row: usize, column: usize) -> Option<String> {
        let texts = &self.bytes[self.texts.clone()];
        let text = texts.get(self.cell(table, row, column)?..)?;
        let end = text.iter().take(super::NAME_MAX).position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&text[..end]).into_owned())
    }

    /// Returns the assembly's name.
    pub(super) fn assembly(&self) -> Option<String> {
        self.text(ASSEMBLY, 1, 7)
    }

    /// Returns the name of the class at `row`, with its namespace and the classes it is nested in.
    pub(super) fn class_name(&self, row: usize) -> Option<String> {
        let (mut name, mut row) = (self.text(TYPE_DEF, row, 1)?, row);
        for _ in 0..DEPTH_MAX {
            match self.outer.get(row)? {
                0 => break,
                &outer => row = outer as usize,
            }
            name = format!("{}+{name}", self.text(TYPE_DEF, row, 1)?);
        }
        Some(match self.text(TYPE_DEF, row, 2)?.as_str() {
            "" => name,
            space => format!("{space}.{name}"),
        })
    }

    /// Returns how many fields of the class at `row` take memory.
    pub(super) fn field_count(&self, row: usize) -> Option<usize> {
        let first = self.cell(TYPE_DEF, row, 4)?;
        let rows = self.tables[FIELD].rows;
        let end = self.cell(TYPE_DEF, row + 1, 4).unwrap_or(rows + 1);
        let takes_memory = |&f: &usize| {
            self.cell(FIELD, f, 0)
                .is_some_and(|a| a as u64 & LITERAL == 0)
        };
        Some((first..end.min(rows + 1)).filter(takes_memory).count())
    }

    /// Returns the name of the field at `row`.
    pub(super) fn field_name(&self, row: usize) -> Option<String> {
        self.text(FIELD, row, 1)
    }

    /// Returns which struct the field at `row` holds, unless it is a generic one.
    pub(super) fn field_struct(&self, row: usize) -> Option<StructType> {
        let blob = self.bytes[self.blobs.clone()].get(self.cell(FIELD, row, 2)?..)?;
        let mut rest = blob;
        let _len = compressed(&mut rest)?;
        // The first byte says that it belongs to a field.
        let (0x06, after) = (*rest.first()?, rest.get(1..)?) else {
            return None;
        };
        rest = after;
        loop {
            let code = compressed(&mut rest)?;
            match code {
                // Modifiers such as `volatile` come first, each with a type.
                0x1f | 0x20 => {
                    compressed(&mut rest)?;
                }
                0x11 => break,
                _ => return None,
            }
        }
        let token = compressed(&mut rest)?;
        match token & 3 {
            0 => Some(StructType::Own(token >> 2)),
            1 => Some(StructType::Other(token >> 2)),
            _ => None,
        }
    }
}

/// Returns the number in the at most eight bytes `b`.
fn little_endian(b: &[u8]) -> usize {
    let number = b.iter().rev().fold(0u64, |n, &b| n << 8 | u64::from(b));
    // A number too large for this host is out of any range too.
    usize::try_from(number).unwrap_or(usize::MAX)
}

/// Takes a number off the start of `rest`, whose first bits tell how many bytes it has.
fn compressed(rest: &mut &[u8]) -> Option<u32> {
    let first = u32::from(*rest.first()?);
    let (len, first) = match first {
        0x00..0x80 => (1, first),
        0x80..0xc0 => (2, first & 0x3f),
        0xc0..0xe0 => (4, first & 0x1f),
        _ => return None,
    };
    let more = rest.get(1..len)?;
    let number = more.iter().fold(first, |n, &b| n << 8 | u32::from(b));
    *rest = &rest[len..];
    Some(number)
}

/// Returns where the metadata of the PE image at `base` is, and its length.
fn locate(mem: &impl Memory, base: Addr) -> Result<Option<(Addr, usize)>> {
    let Some(dos) = part(mem, base, HEADER_LEN)? else {
        return Ok(None);
    };
    let Some((at, nt)) = image::pe_header(mem, base, &dos)? else {
        return Ok(None);
    };
    let directories = match image::pe_width(&nt) {
        Some(Width::W32) => DIRECTORIES[0],
        Some(Width::W64) => DIRECTORIES[1],
        None => return Ok(None),
    };
    let optional = at + 24;
    let directory = optional + (directories + CLI_DIRECTORY * 8) as u64;
    let Some(directory) = part(mem, directory, 8)? else {
        return Ok(None);
    };
    let sections = u16_at(&nt, 6) as usize * SECTION_LEN;
    let sections = part(mem, optional + u16_at(&nt, 20), sections)?.unwrap_or_default();
    // The file is in memory either as it is loaded or as it is on disk, where sections are elsewhere.
    let loaded = |rva: u64| Some(rva);
    let on_disk = |rva: u64| {
        let mut sections = sections.as_chunks::<SECTION_LEN>().0.iter();
        let holds = |s: &&[u8; SECTION_LEN]| {
            let start = u32_at(*s, 12);
            (start..start + u32_at(*s, 16).max(u32_at(*s, 8))).contains(&rva)
        };
        sections
            .find(holds)
            .map(|s| rva - u32_at(s, 12) + u32_at(s, 20))
    };
    let ways: [&dyn Fn(u64) -> Option<u64>; 2] = [&loaded, &on_disk];
    for place in ways {
        // It starts with its own length, and holds the metadata's address and length.
        let Some(at) = place(u32_at(&directory, 0)) else {
            continue;
        };
        let Some(header) = part(mem, base + at, 16)?.filter(|h| u32_at(h, 0) == 0x48) else {
            continue;
        };
        let (at, len) = (u32_at(&header, 8), u32_at(&header, 12));
        let Some(at) = place(at).filter(|_| len <= LEN_MAX) else {
            continue;
        };
        if part(mem, base + at, 4)?.as_deref() == Some(b"BSJB") {
            return Ok(Some((base + at, len as usize)));
        }
    }
    Ok(None)
}
