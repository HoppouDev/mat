//! Finds the instructions that name an address.

use iced_x86::{ConstantOffsets, Decoder, DecoderOptions, Instruction, OpKind};

use super::disasm::{MAX_INSN_LEN, absolute_address, bitness};
use crate::Progress;
use crate::next::pieces::PIECE;
use crate::next::{Addr, Error, Holes, Map, Memory, Module, Region, Result, Width, tick};

/// How a signature's match leads to the address it was made for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolve {
    /// The match is the address.
    Here,
    /// The RIP-relative displacement at match + `field`, counted from match + `len` (`mat sig --rip field,len`).
    Rip {
        /// Offset of the displacement in the instruction.
        field: u64,
        /// The instruction's length.
        len: u64,
    },
    /// The absolute address stored at match + `field` (`mat sig --abs field`).
    Abs {
        /// Offset of the address in the instruction.
        field: u64,
    },
}

impl Resolve {
    /// Returns the address that a match at `at` leads to.
    ///
    /// # Errors
    ///
    /// Returns a read error or [`Error::Overflow`].
    pub fn follow(self, mem: &impl Memory, at: Addr) -> Result<Addr> {
        let past = |offset: u64| {
            at.checked_add(offset)
                .ok_or_else(|| Error::Overflow(format!("{at} + {offset:#x}")))
        };
        match self {
            Resolve::Here => Ok(at),
            Resolve::Rip { field, len } => {
                let distance: i32 = mem.read(past(field)?)?;
                let to = past(len)?.get().checked_add_signed(distance.into());
                to.map(Addr::new)
                    .ok_or_else(|| Error::Overflow(format!("{at} + {len:#x} + {distance}")))
            }
            Resolve::Abs { field } => mem.read_ptr(past(field)?),
        }
    }
}

/// An instruction that names an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeRef {
    /// The instruction's address.
    pub insn: Addr,
    /// How the instruction's bytes lead to the address.
    pub resolve: Resolve,
}

/// Returns the instructions in `module`'s executable regions that name `target`.
///
/// The sweep is linear, so data placed in code can hide or fake a reference.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] on a host that is not x86, [`Error::Cancelled`] or a fatal error.
pub fn code_refs(
    mem: &impl Memory,
    map: &Map,
    module: &Module,
    target: Addr,
    progress: Option<&Progress>,
) -> Result<Vec<CodeRef>> {
    refs_in(mem, &map.regions_of(module), target, progress)
}

/// Sweeps as [`code_refs`] does over a module's regions the caller already has.
pub(crate) fn refs_in(
    mem: &impl Memory,
    regions: &[Region],
    target: Addr,
    progress: Option<&Progress>,
) -> Result<Vec<CodeRef>> {
    let bitness = bitness(mem)?;
    let code: Vec<&Region> = regions.iter().filter(|r| r.executable).collect();
    if let Some(p) = progress {
        p.start(code.iter().map(|r| r.size()).sum());
    }
    let (mut found, mut insn) = (Vec::new(), Instruction::default());
    let mut read = Holes::new();
    for r in code {
        let (mut at, mut next) = (r.start, r.start);
        while at < r.end {
            let size = (r.end - at).min(PIECE);
            // The last instruction of a piece may end in the one after it.
            let len = (size + MAX_INSN_LEN as u64 - 1).min(r.end - at);
            read.refill(mem, at, len as usize)?;
            for run in &read.readable {
                // Instructions continue across pieces, and a hole restarts them at the next readable byte.
                next = next.max(at + run.start as u64);
                let skip = (next - at) as usize;
                let starts = run.end.min(size as usize);
                if skip >= starts {
                    continue;
                }
                let bytes = &read.bytes[skip..run.end];
                let mut decoder =
                    Decoder::with_ip(bitness, bytes, next.get(), DecoderOptions::NONE);
                while skip + decoder.position() < starts && decoder.can_decode() {
                    let before = decoder.position();
                    decoder.decode_out(&mut insn);
                    if decoder.position() == before {
                        break;
                    }
                    if !insn.is_invalid() {
                        let co = decoder.get_constant_offsets(&insn);
                        found.extend(reference(&insn, co, target, mem.width()));
                    }
                }
                next = next + decoder.position() as u64;
            }
            tick(progress, size)?;
            at = at + size;
        }
    }
    if let Some(p) = progress {
        p.finish();
    }
    Ok(found)
}

/// Returns the reference to `target` that `insn` makes, if any.
fn reference(
    insn: &Instruction,
    co: ConstantOffsets,
    target: Addr,
    width: Width,
) -> Option<CodeRef> {
    let at = |resolve| CodeRef {
        insn: Addr::new(insn.ip()),
        resolve,
    };
    if width == Width::W64 && insn.is_ip_rel_memory_operand() {
        let rip = insn.ip_rel_memory_address() == target.get() && co.has_displacement();
        return rip.then(|| {
            at(Resolve::Rip {
                field: co.displacement_offset() as u64,
                len: insn.len() as u64,
            })
        });
    }
    // Only a field as wide as a pointer holds a whole address, which `Resolve::follow` reads back.
    let abs = |field: usize| {
        at(Resolve::Abs {
            field: field as u64,
        })
    };
    if absolute_address(insn) == Some(target) && co.displacement_size() == width.bytes() {
        return Some(abs(co.displacement_offset()));
    }
    let imm = (0..insn.op_count()).any(|i| {
        matches!(insn.op_kind(i), OpKind::Immediate32 | OpKind::Immediate64)
            && insn.immediate(i) == target.get()
    });
    (imm && co.immediate_size() == width.bytes()).then(|| abs(co.immediate_offset()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next::Backing;
    use crate::next::fixture::Fixture;

    /// How the first instruction in `code` leads to `target`.
    fn leads_to(width: Width, code: &[u8], target: u64) -> Option<Resolve> {
        let bitness = width.bytes() as u32 * 8;
        let mut d = Decoder::with_ip(bitness, code, 0x1000, DecoderOptions::NONE);
        let insn = d.decode();
        let co = d.get_constant_offsets(&insn);
        reference(&insn, co, Addr::new(target), width).map(|r| r.resolve)
    }

    #[test]
    fn code_names_addresses_relative_and_whole() {
        let (narrow, wide) = (Width::W32, Width::W64);
        let abs = |field| Some(Resolve::Abs { field });
        // The instructions are mov rax, [rip+0x10], mov rax, 0x1122334455667788 and mov eax, [0x1122334455667788].
        let rip = Resolve::Rip { field: 3, len: 7 };
        let load = b"\x48\x8b\x05\x10\x00\x00\x00";
        assert_eq!(leads_to(wide, load, 0x1017), Some(rip));
        assert_eq!(leads_to(wide, load, 0x1018), None);
        let far = 0x1122_3344_5566_7788;
        let imm = b"\x48\xb8\x88\x77\x66\x55\x44\x33\x22\x11";
        assert_eq!(leads_to(wide, imm, far), abs(2));
        let moffs = b"\xa1\x88\x77\x66\x55\x44\x33\x22\x11";
        assert_eq!(leads_to(wide, moffs, far), abs(1));
        // A 4-byte field in 64-bit code, as in mov eax, 0x401000, is no whole pointer.
        let short = b"\xb8\x00\x10\x40\x00";
        assert_eq!(leads_to(wide, short, 0x40_1000), None);
        // In 32-bit code the same bytes name the address, and so do mov eax, [0x401000] and mov ecx, [0x401000].
        assert_eq!(leads_to(narrow, short, 0x40_1000), abs(1));
        let moffs = b"\xa1\x00\x10\x40\x00";
        assert_eq!(leads_to(narrow, moffs, 0x40_1000), abs(1));
        let modrm = b"\x8b\x0d\x00\x10\x40\x00";
        assert_eq!(leads_to(narrow, modrm, 0x40_1000), abs(2));
    }

    #[test]
    fn a_sweep_continues_across_pieces_and_after_holes() {
        let base = 0x10_0000;
        let mut mem = Fixture::new();
        // Everything but the loads is nop.
        mem = mem.region(
            base,
            &vec![0x90; PIECE as usize + 0x3000],
            "r-x",
            Backing::Private,
        );
        let target = base + 0x500;
        let hole = base + PIECE + 0x1000;
        // One load reaches from the first piece into the second, and one starts right after a hole.
        let loads = [base + 0x10, base + PIECE - 3, hole + 0x1000];
        for at in loads {
            let distance = target.wrapping_sub(at + 7) as u32;
            let load = [b"\x48\x8b\x05", &distance.to_le_bytes()[..]].concat();
            mem.put(at, &load);
        }
        mem.lose(hole);
        let regions = mem.regions().unwrap();
        let found = refs_in(&mem, &regions, Addr::new(target), None).unwrap();
        let at: Vec<u64> = found.iter().map(|r| r.insn.get()).collect();
        assert_eq!(at, loads);
        for r in found {
            assert_eq!(r.resolve.follow(&mem, r.insn).unwrap().get(), target);
        }
        // Offsets from a caller can't overflow the match address.
        let past = [Resolve::Abs { field: 8 }, Resolve::Rip { field: 8, len: 1 }];
        for how in past {
            let led = how.follow(&mem, Addr::MAX);
            assert!(matches!(led, Err(Error::Overflow(_))));
        }
    }
}
