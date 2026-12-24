//! ELF and PE headers read from a loaded image, for module sizes and pointer widths.

use crate::error::Result;
use crate::{PAGE, Process};

/// Bytes of a DOS header, which ends with the offset of the PE header.
const DOS_HEADER_LEN: usize = 0x40;
/// Offset of `e_lfanew`, the PE header's offset, in the DOS header.
const E_LFANEW: usize = 0x3c;
/// Bytes of the PE signature, file header and optional header up to `SizeOfImage`.
const PE_HEADER_LEN: usize = 0x54;
/// Offset of `Machine` in the PE header.
const PE_MACHINE: usize = 4;
/// Offset of `SizeOfImage`, which is the same in PE32 and PE32+.
const PE_SIZE_OF_IMAGE: usize = 0x50;
/// Bytes of a 64-bit ELF header.
const ELF64_HEADER_LEN: usize = 0x40;
/// Bytes of a 32-bit ELF header, the shortest a valid one can be.
const ELF32_HEADER_LEN: usize = 0x34;
/// Offset of `EI_CLASS`, which is 1 for 32-bit and 2 for 64-bit images.
const EI_CLASS: usize = 4;
/// Offset of `EI_DATA`, which is 1 for little-endian images.
const EI_DATA: usize = 5;
/// Bytes of a 64-bit ELF program header.
const ELF64_PHDR_LEN: usize = 0x38;
/// The program header type of a loaded segment.
const PT_LOAD: usize = 1;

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

/// Returns the PE header of the image at `base`, if it has one.
fn pe_nt(p: &Process, base: usize) -> Result<Option<Vec<u8>>> {
    let dos = if_readable(p.read_bytes(base, DOS_HEADER_LEN))?
        .filter(|dos| dos.len() == DOS_HEADER_LEN && &dos[..2] == b"MZ");
    let Some(at) = dos.and_then(|dos| base.checked_add(u32_at(&dos, E_LFANEW))) else {
        return Ok(None);
    };
    Ok(if_readable(p.read_bytes(at, PE_HEADER_LEN))?
        .filter(|nt| nt.len() == PE_HEADER_LEN && &nt[..4] == b"PE\0\0"))
}

/// Returns the size of the PE image at `base`.
pub(crate) fn pe_image_size(p: &Process, base: usize) -> Result<Option<usize>> {
    Ok(pe_nt(p, base)?.map(|nt| u32_at(&nt, PE_SIZE_OF_IMAGE)))
}

/// Returns the pointer width of the PE image at `base`, from its machine type.
pub(crate) fn pe_ptr_size(p: &Process, base: usize) -> Result<Option<usize>> {
    Ok(
        pe_nt(p, base)?.and_then(|nt| match u16_at(&nt, PE_MACHINE) {
            // The machine types of i386 and ARMv7.
            0x14c | 0x1c4 => Some(4),
            // The machine types of x86-64 and ARM64.
            0x8664 | 0xaa64 => Some(8),
            _ => None,
        }),
    )
}

/// Returns the header of the little-endian ELF image at `base`.
fn elf_header(p: &Process, base: usize) -> Result<Option<Vec<u8>>> {
    Ok(if_readable(p.read_bytes(base, ELF64_HEADER_LEN))?
        .filter(|eh| eh.len() >= ELF32_HEADER_LEN && &eh[..4] == b"\x7fELF" && eh[EI_DATA] == 1))
}

/// Returns whether an ELF image starts at `base`.
pub(crate) fn is_elf(p: &Process, base: usize) -> Result<bool> {
    Ok(if_readable(p.read_bytes(base, 4))?.is_some_and(|h| h == b"\x7fELF"))
}

/// Returns the pointer width of the ELF image at `base`, from its class.
pub(crate) fn elf_ptr_size(p: &Process, base: usize) -> Result<Option<usize>> {
    Ok(elf_header(p, base)?.and_then(|eh| match eh[EI_CLASS] {
        1 => Some(4),
        2 => Some(8),
        _ => None,
    }))
}

/// Returns the end of a 64-bit ELF image at `base`, including `.bss`.
pub(crate) fn elf_image_end(p: &Process, base: usize) -> Result<Option<usize>> {
    // shortcut: 32-bit images keep their file-backed span, add the 32-bit layout when a 32-bit target needs .bss covered.
    let Some(eh) =
        elf_header(p, base)?.filter(|eh| eh[EI_CLASS] == 2 && eh.len() == ELF64_HEADER_LEN)
    else {
        return Ok(None);
    };
    let (phoff, phentsize, phnum) = (u64_at(&eh, 0x20), u16_at(&eh, 0x36), u16_at(&eh, 0x38));
    let table = base.checked_add(phoff);
    let Some(table) = table.filter(|_| phentsize >= ELF64_PHDR_LEN && phnum != 0) else {
        return Ok(None);
    };
    let headers = if_readable(p.read_bytes(table, phentsize * phnum))?;
    Ok(headers.and_then(|ph| loaded_end(&ph, phentsize, base)))
}

/// Returns the end of the segments that the program headers `ph` load at `base`.
fn loaded_end(ph: &[u8], phentsize: usize, base: usize) -> Option<usize> {
    // Each entry gives `p_type`, `p_vaddr` and `p_memsz`.
    let loads: Vec<(usize, usize)> = ph
        .chunks_exact(phentsize)
        .filter(|h| u32_at(h, 0) == PT_LOAD)
        .map(|h| (u64_at(h, 0x10), u64_at(h, 0x28)))
        .collect();
    // The lowest segment sits at `base`, which gives the load bias.
    let first = loads.iter().map(|&(vaddr, _)| vaddr).min()? & !(PAGE - 1);
    let last = loads.iter().map(|&(vaddr, memsz)| vaddr + memsz).max()?;
    Some(base + (last - first).next_multiple_of(PAGE))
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
}
