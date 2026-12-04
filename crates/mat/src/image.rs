//! Reading ELF and PE headers from the target's memory to size modules and find pointer width.

use crate::Process;

fn u16_at(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) as usize
}
fn u32_at(b: &[u8], o: usize) -> usize {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as usize
}
fn u64_at(b: &[u8], o: usize) -> usize {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) as usize
}

/// The PE NT header at `base` (Windows modules, native or under Wine/Proton), if there is one.
fn pe_nt(p: &Process, base: usize) -> Option<Vec<u8>> {
    let dos = p.read_bytes(base, 0x40).ok()?;
    if dos.len() < 0x40 || &dos[..2] != b"MZ" {
        return None;
    }
    let nt = p
        .read_bytes(base.checked_add(u32_at(&dos, 0x3c))?, 0x54)
        .ok()?;
    (nt.len() == 0x54 && &nt[..4] == b"PE\0\0").then_some(nt)
}

/// SizeOfImage of a PE image at `base`.
pub fn pe_image_size(p: &Process, base: usize) -> Option<usize> {
    // OptionalHeader starts at +0x18; SizeOfImage is at +0x38 in both PE32 and PE32+
    Some(u32_at(&pe_nt(p, base)?, 0x50))
}

/// Pointer size of a PE image at `base`, from its machine type.
pub fn pe_ptr_size(p: &Process, base: usize) -> Option<usize> {
    match u16_at(&pe_nt(p, base)?, 4) {
        0x14c | 0x1c4 => Some(4),   // i386, ARMv7
        0x8664 | 0xaa64 => Some(8), // x86-64, ARM64
        _ => None,
    }
}

fn elf_header(p: &Process, base: usize) -> Option<Vec<u8>> {
    let eh = p.read_bytes(base, 0x40).ok()?;
    (eh.len() >= 0x34 && &eh[..4] == b"\x7fELF" && eh[5] == 1).then_some(eh)
}

pub fn is_elf(p: &Process, base: usize) -> bool {
    p.read_bytes(base, 4).is_ok_and(|h| h == b"\x7fELF")
}

/// Pointer size of a little-endian ELF image at `base`, from its class.
pub fn elf_ptr_size(p: &Process, base: usize) -> Option<usize> {
    match elf_header(p, base)?[4] {
        1 => Some(4),
        2 => Some(8),
        _ => None,
    }
}

/// End of a 64-bit ELF image loaded at `base`: the highest `p_vaddr + p_memsz` over its PT_LOAD
/// segments, which includes `.bss`. `None` if there is no readable 64-bit ELF header there.
pub fn elf_image_end(p: &Process, base: usize) -> Option<usize> {
    let eh = elf_header(p, base)?;
    // shortcut: only ELFCLASS64; 32-bit images keep their file-backed span, add the 32-bit
    // program header layout when a 32-bit Linux target needs .bss covered
    if eh[4] != 2 || eh.len() < 0x40 {
        return None;
    }
    let (phoff, phentsize, phnum) = (u64_at(&eh, 0x20), u16_at(&eh, 0x36), u16_at(&eh, 0x38));
    if phentsize < 0x38 || phnum == 0 {
        return None;
    }
    let ph = p
        .read_bytes(base.checked_add(phoff)?, phentsize * phnum)
        .ok()?;
    let loads: Vec<(usize, usize)> = ph
        .chunks_exact(phentsize)
        .filter(|h| u32_at(h, 0) == 1) // PT_LOAD
        .map(|h| (u64_at(h, 0x10), u64_at(h, 0x28))) // p_vaddr, p_memsz
        .collect();
    // the lowest segment is mapped at `base` (page-aligned), which gives the load bias
    let first = loads.iter().map(|&(vaddr, _)| vaddr).min()? & !0xfff;
    let last = loads.iter().map(|&(vaddr, memsz)| vaddr + memsz).max()?;
    Some(base + (last - first).next_multiple_of(0x1000))
}
