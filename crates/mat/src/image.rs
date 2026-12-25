//! ELF and PE headers read from memory, for module sizes, pointer widths and telling loaded images from copies of their files.

use crate::error::Result;
use crate::{PAGE, Process, Region};

/// Bytes read where a file is mapped, as many as a DOS header and a 64-bit ELF header have.
const HEADER_LEN: usize = 0x40;
/// Offset of `e_lfanew`, the PE header's offset, in the DOS header.
const E_LFANEW: usize = 0x3c;
/// Bytes of the PE signature, file header and optional header up to `SizeOfImage`.
const PE_HEADER_LEN: usize = 0x54;
/// Offset of `Machine` in the PE header.
const PE_MACHINE: usize = 4;
/// Offset of `NumberOfSections` in the PE header.
const PE_SECTIONS: usize = 6;
/// Offset of `SizeOfOptionalHeader` in the PE header.
const PE_OPTIONAL_LEN: usize = 0x14;
/// Offset of the optional header in the PE header, with the section table right after it.
const PE_OPTIONAL: usize = 0x18;
/// Offset of `SizeOfImage`, which is the same in PE32 and PE32+.
const PE_SIZE_OF_IMAGE: usize = 0x50;
/// Bytes of a section table entry.
const SECTION_LEN: usize = 40;
/// The section flag `IMAGE_SCN_MEM_EXECUTE`.
const SECTION_EXECUTE: usize = 0x2000_0000;
/// Offset of `EI_CLASS`, which is 1 for 32-bit and 2 for 64-bit images.
const EI_CLASS: usize = 4;
/// Offset of `EI_DATA`, which is 1 for little-endian images.
const EI_DATA: usize = 5;
/// Offset of `e_type` in the ELF header.
const E_TYPE: usize = 0x10;
/// The ELF types the OS loads, `ET_EXEC` and `ET_DYN`, unlike object files and core dumps.
const LOADED_TYPES: [usize; 2] = [2, 3];
/// The program header type of a loaded segment.
const PT_LOAD: usize = 1;
/// The program header flag of a segment that holds code.
const PF_X: usize = 1;

/// Where an ELF class keeps the fields of its headers.
struct ElfFields {
    /// Reads a field as wide as an address.
    word: fn(&[u8], usize) -> usize,
    /// Offsets in the ELF header.
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    /// Bytes of a program header.
    entry: usize,
    /// Offsets in a program header.
    flags: usize,
    offset: usize,
    vaddr: usize,
    filesz: usize,
    memsz: usize,
}

const ELF32: ElfFields = ElfFields {
    word: u32_at,
    phoff: 0x1c,
    phentsize: 0x2a,
    phnum: 0x2c,
    entry: 0x20,
    flags: 0x18,
    offset: 4,
    vaddr: 8,
    filesz: 0x10,
    memsz: 0x14,
};

const ELF64: ElfFields = ElfFields {
    word: u64_at,
    phoff: 0x20,
    phentsize: 0x36,
    phnum: 0x38,
    entry: 0x38,
    flags: 4,
    offset: 8,
    vaddr: 0x10,
    filesz: 0x20,
    memsz: 0x28,
};

/// An image found by its header.
pub(crate) struct Image {
    /// The address one past it.
    pub end: usize,
    /// Whether it is loaded to run, and not its file mapped as data.
    pub is_loaded: bool,
}

/// What a header says about its image.
#[derive(Debug, PartialEq, Eq)]
struct Layout {
    /// Bytes from the base to the end once loaded, including `.bss`.
    size: usize,
    /// Where each part with code starts, counted from the base once loaded.
    code: Vec<usize>,
    /// Bytes of the file that the header describes.
    file_len: usize,
}

/// Returns the `N` little-endian bytes at `o`.
fn le<const N: usize>(b: &[u8], o: usize) -> [u8; N] {
    *b[o..]
        .first_chunk()
        .expect("callers check the header length before reading a field")
}

fn u16_at(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes(le(b, o)).into()
}

fn u32_at(b: &[u8], o: usize) -> usize {
    u32::from_le_bytes(le(b, o)) as usize
}

fn u64_at(b: &[u8], o: usize) -> usize {
    u64::from_le_bytes(le(b, o)) as usize
}

/// Turns an unreadable header into `None`, but passes on that the whole process is out of reach.
fn if_readable(read: Result<Vec<u8>>) -> Result<Option<Vec<u8>>> {
    match read {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.is_fatal() => Err(e),
        Err(_) => Ok(None),
    }
}

/// Returns the header of the file mapped at `base`, if all of it can be read.
fn header(p: &Process, base: usize) -> Result<Option<Vec<u8>>> {
    Ok(if_readable(p.read_bytes(base, HEADER_LEN))?.filter(|h| h.len() == HEADER_LEN))
}

/// Returns the address of the PE header behind the DOS header `dos` at `base`, and its bytes.
fn pe_header(p: &Process, base: usize, dos: &[u8]) -> Result<Option<(usize, Vec<u8>)>> {
    let at = base.checked_add(u32_at(dos, E_LFANEW));
    let Some(at) = at.filter(|_| dos.starts_with(b"MZ")) else {
        return Ok(None);
    };
    Ok(if_readable(p.read_bytes(at, PE_HEADER_LEN))?
        .filter(|nt| nt.len() == PE_HEADER_LEN && nt.starts_with(b"PE\0\0"))
        .map(|nt| (at, nt)))
}

/// Returns the pointer width of the PE image at `base`, from its machine type.
pub(crate) fn pe_ptr_size(p: &Process, base: usize) -> Result<Option<usize>> {
    let Some(dos) = header(p, base)? else {
        return Ok(None);
    };
    Ok(
        pe_header(p, base, &dos)?.and_then(|(_, nt)| match u16_at(&nt, PE_MACHINE) {
            // The machine types of i386 and ARMv7.
            0x14c | 0x1c4 => Some(4),
            // The machine types of x86-64 and ARM64.
            0x8664 | 0xaa64 => Some(8),
            _ => None,
        }),
    )
}

/// Returns the pointer width of the little-endian ELF image at `base`, from its class.
pub(crate) fn elf_ptr_size(p: &Process, base: usize) -> Result<Option<usize>> {
    let eh = header(p, base)?.filter(|eh| eh.starts_with(b"\x7fELF") && eh[EI_DATA] == 1);
    Ok(eh.and_then(|eh| match eh[EI_CLASS] {
        1 => Some(4),
        2 => Some(8),
        _ => None,
    }))
}

/// Returns the ELF or PE image whose header `r` starts with, if any, out of a process's `regions`.
pub(crate) fn at(p: &Process, regions: &[Region], r: &Region) -> Result<Option<Image>> {
    let base = r.start;
    let Some(head) = header(p, base)? else {
        return Ok(None);
    };
    let layout = if head.starts_with(b"\x7fELF") {
        elf_layout(p, base, &head)?
    } else if let Some((at, nt)) = pe_header(p, base, &head)? {
        Some(pe_layout(p, at, &nt)?)
    } else {
        return Ok(None);
    };
    Ok(Some(match layout.filter(|l| is_loaded(l, regions, r)) {
        Some(l) => Image {
            end: base.saturating_add(l.size),
            is_loaded: true,
        },
        None => Image {
            end: r.end,
            is_loaded: false,
        },
    }))
}

/// Returns whether the image at the start of `r` is laid out to run, and not as its file is.
fn is_loaded(l: &Layout, regions: &[Region], r: &Region) -> bool {
    if l.code.is_empty() {
        // Only a copy of the file has all of it in one region.
        return r.end - r.start < l.file_len;
    }
    // Wine and managed runtimes load code into memory that no file backs.
    let is_own = |x: &Region| x.path.is_none() || x.path == r.path;
    let mut runs = regions.iter().filter(|x| x.executable && is_own(x));
    runs.any(|x| {
        let has = |&at: &usize| (x.start..x.end).contains(&r.start.saturating_add(at));
        l.code.iter().any(has)
    })
}

/// Returns the layout of the PE image whose header `nt` is at `at`.
fn pe_layout(p: &Process, at: usize, nt: &[u8]) -> Result<Layout> {
    let len = u16_at(nt, PE_SECTIONS) * SECTION_LEN;
    let table = at.saturating_add(PE_OPTIONAL + u16_at(nt, PE_OPTIONAL_LEN));
    let table = if_readable(p.read_bytes(table, len))?.unwrap_or_default();
    let sections = || (table.as_chunks::<SECTION_LEN>().0.iter()).map(|s| s.as_slice());
    // An entry has `VirtualAddress` at 12, `SizeOfRawData` at 16, `PointerToRawData` at 20 and the flags at 36.
    let code = sections().filter(|s| u32_at(s, 36) & SECTION_EXECUTE != 0);
    let file_ends = sections().map(|s| u32_at(s, 20).saturating_add(u32_at(s, 16)));
    Ok(Layout {
        size: u32_at(nt, PE_SIZE_OF_IMAGE),
        code: code.map(|s| u32_at(s, 12)).collect(),
        // Without a readable table nothing speaks against a loaded image.
        file_len: file_ends.max().unwrap_or(usize::MAX),
    })
}

/// Returns the layout of the little-endian ELF image with the header `eh` at `base`, or `None` for one the OS can't load.
fn elf_layout(p: &Process, base: usize, eh: &[u8]) -> Result<Option<Layout>> {
    let f = match eh[EI_CLASS] {
        1 => ELF32,
        2 => ELF64,
        _ => return Ok(None),
    };
    let (entry, count) = (u16_at(eh, f.phentsize), u16_at(eh, f.phnum));
    let is_valid = eh[EI_DATA] == 1 && LOADED_TYPES.contains(&u16_at(eh, E_TYPE));
    let table = base.checked_add((f.word)(eh, f.phoff));
    let Some(table) = table.filter(|_| is_valid && entry >= f.entry) else {
        return Ok(None);
    };
    let headers = if_readable(p.read_bytes(table, entry * count))?;
    Ok(headers.and_then(|ph| loaded_segments(&ph, entry, &f)))
}

/// Returns the layout that the program headers `ph`, of `entry` bytes each, describe.
fn loaded_segments(ph: &[u8], entry: usize, f: &ElfFields) -> Option<Layout> {
    let loads = || (ph.chunks_exact(entry)).filter(|h| u32_at(h, 0) == PT_LOAD);
    let word = |h, at| (f.word)(h, at);
    // The lowest segment sits at the base, which gives the load bias.
    let first = loads().map(|h| word(h, f.vaddr)).min()? & !(PAGE - 1);
    let start = |h| word(h, f.vaddr) - first;
    let ends = loads().map(|h| start(h).saturating_add(word(h, f.memsz)));
    let code = loads().filter(|h| u32_at(h, f.flags) & PF_X != 0);
    let file_ends = loads().map(|h| word(h, f.offset).saturating_add(word(h, f.filesz)));
    Some(Layout {
        size: ends.max()?.checked_next_multiple_of(PAGE)?,
        code: code.map(start).collect(),
        file_len: file_ends.max()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, Pid};

    #[test]
    fn a_process_out_of_reach_is_not_an_image_without_a_header() {
        let pid = Pid::new(42).unwrap();
        assert!(matches!(
            if_readable(Err(Error::Denied { pid })),
            Err(Error::Denied { .. })
        ));
        assert!(matches!(
            if_readable(Err(Error::Gone { pid })),
            Err(Error::Gone { .. })
        ));
        let hole = Error::Unreadable {
            addr: 0x10,
            source: std::io::Error::other("bad address"),
        };
        assert!(matches!(if_readable(Err(hole)), Ok(None)));
        assert_eq!(if_readable(Ok(vec![1])).unwrap(), Some(vec![1]));
    }

    /// A program header with the given type, flags, file range and memory range.
    fn segment(f: &ElfFields, [kind, flags, offset, filesz, vaddr, memsz]: [usize; 6]) -> Vec<u8> {
        let mut h = vec![0; f.entry];
        let wide = if f.entry == ELF64.entry { 8 } else { 4 };
        let mut put = |at: usize, len, v: usize| {
            h[at..at + len].copy_from_slice(&(v as u64).to_le_bytes()[..len]);
        };
        put(0, 4, kind);
        put(f.flags, 4, flags);
        for (at, v) in [
            (f.offset, offset),
            (f.filesz, filesz),
            (f.vaddr, vaddr),
            (f.memsz, memsz),
        ] {
            put(at, wide, v);
        }
        h
    }

    #[test]
    fn both_elf_classes_give_the_loaded_size_with_bss() {
        for f in [ELF32, ELF64] {
            let segments = [
                // Headers, code, a note that is not loaded, and data with a .bss after it.
                segment(&f, [PT_LOAD, 4, 0, 0x500, 0x40_0000, 0x500]),
                segment(&f, [PT_LOAD, 4 | PF_X, 0x1000, 0x800, 0x40_1000, 0x800]),
                segment(&f, [4, 4, 0x300, 0x9000, 0x90_0000, 0x9000]),
                segment(&f, [PT_LOAD, 6, 0x1800, 0x100, 0x40_2800, 0x5000]),
            ];
            let expected = Layout {
                size: 0x8000,
                code: vec![0x1000],
                file_len: 0x1900,
            };
            let found = loaded_segments(&segments.concat(), f.entry, &f);
            assert_eq!(found, Some(expected));
            assert_eq!(loaded_segments(&[], f.entry, &f), None);
        }
    }
}
