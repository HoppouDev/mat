//! Disassembly of x86 and x86-64 code.
//!
//! Only the decoder is used, because mat never assembles code (hard rule 1).

use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, OpKind, Register};

use crate::next::{Addr, Error, Memory, Result, Width};

/// The longest x86 instruction in bytes.
pub const MAX_INSN_LEN: usize = 15;

/// One decoded instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insn {
    /// The instruction's address.
    pub at: Addr,
    /// The instruction's bytes.
    pub bytes: Vec<u8>,
    /// Intel syntax.
    pub text: String,
    /// The near-branch target or the memory address the instruction names.
    pub target: Option<Addr>,
}

/// Returns 32 or 64 for a target whose code can be decoded here.
pub(crate) fn bitness(mem: &impl Memory) -> Result<u32> {
    if !cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
        return Err(Error::Unsupported("disassembly on this architecture"));
    }
    Ok(match mem.width() {
        Width::W32 => 32,
        Width::W64 => 64,
    })
}

/// Returns up to `len` bytes at `at`, as many as are readable without a gap.
pub(crate) fn readable_from(mem: &impl Memory, at: Addr, len: usize) -> Result<Vec<u8>> {
    let mut read = mem.read_holes(at, len)?;
    let first = read.readable.first().filter(|run| run.start == 0);
    read.bytes.truncate(first.map_or(0, |run| run.end));
    Ok(read.bytes)
}

/// Returns up to `count` instructions at `at`.
///
/// Decoding stops at an unreadable byte or an invalid instruction.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] on a host that is not x86, [`Error::Invalid`] for more code than fits in memory, or a fatal error when the target is out of reach.
pub fn disassemble(mem: &impl Memory, at: Addr, count: usize) -> Result<Vec<Insn>> {
    let bitness = bitness(mem)?;
    let bytes = readable_from(mem, at, count.saturating_mul(MAX_INSN_LEN))?;
    let mut decoder = Decoder::with_ip(bitness, &bytes, at.get(), DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let (mut insn, mut found) = (Instruction::default(), Vec::new());
    while found.len() < count && decoder.can_decode() {
        let start = decoder.position();
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        let mut text = String::new();
        formatter.format(&insn, &mut text);
        found.push(Insn {
            at: Addr::new(insn.ip()),
            bytes: bytes[start..decoder.position()].to_vec(),
            text,
            target: target(&insn),
        });
    }
    Ok(found)
}

/// Returns whether the first operand of `insn` is a near branch's target.
pub(crate) fn is_near_branch(insn: &Instruction) -> bool {
    matches!(
        insn.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
}

/// Returns the branch target or memory address `insn` names, if any.
fn target(insn: &Instruction) -> Option<Addr> {
    if is_near_branch(insn) {
        return Some(Addr::new(insn.near_branch_target()));
    }
    if insn.is_ip_rel_memory_operand() {
        return Some(Addr::new(insn.ip_rel_memory_address()));
    }
    absolute_address(insn)
}

/// Returns the address of a memory operand with no base or index register, outside fs and gs.
///
/// 32-bit code reaches statics this way.
pub(crate) fn absolute_address(insn: &Instruction) -> Option<Addr> {
    let memory = (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory);
    let plain = insn.memory_base() == Register::None
        && insn.memory_index() == Register::None
        && !matches!(insn.memory_segment(), Register::FS | Register::GS);
    (memory && plain).then(|| Addr::new(insn.memory_displacement64()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next::Backing;
    use crate::next::fixture::Fixture;

    #[test]
    fn code_is_decoded_up_to_what_is_unreadable_or_no_instruction() {
        // The instructions are call +0x10, mov eax, [rip+0x20], ret and one that does not exist.
        let code = b"\xe8\x10\x00\x00\x00\x8b\x05\x20\x00\x00\x00\xc3\x06";
        let mem = Fixture::new().region(0x1000, code, "r-x", Backing::Private);
        let insns = disassemble(&mem, Addr::new(0x1000), 10).unwrap();
        let found: Vec<_> = (insns.iter())
            .map(|i| (i.at.get(), i.bytes.len(), i.target.map(Addr::get)))
            .collect();
        let expected = [
            (0x1000, 5, Some(0x1015)),
            (0x1005, 6, Some(0x102b)),
            (0x100b, 1, None),
        ];
        assert_eq!(found, expected);
        assert_eq!(
            (insns[2].text.as_str(), &*insns[2].bytes),
            ("ret", &b"\xc3"[..])
        );
        assert_eq!(disassemble(&mem, Addr::new(0x1000), 1).unwrap(), insns[..1]);
        assert!(disassemble(&mem, Addr::new(0x9000), 5).unwrap().is_empty());
        // The same bytes name an absolute address in 32-bit code.
        let narrow = mem.width_of(Width::W32);
        let insns = disassemble(&narrow, Addr::new(0x1005), 1).unwrap();
        assert_eq!(insns[0].target, Some(Addr::new(0x20)));
    }
}
