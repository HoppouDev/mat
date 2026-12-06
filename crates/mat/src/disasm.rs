//! Disassembly of x86 and x86-64 code.
//!
//! Only the decoder is used, because mat never assembles code (hard rule 1).

use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, OpKind, Register};

use crate::Process;
use crate::error::{Error, Result};

/// The longest x86 instruction in bytes.
pub const MAX_INSN_LEN: usize = 15;

/// One decoded instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insn {
    /// The instruction's address.
    pub addr: usize,
    /// The instruction's length in bytes.
    pub len: usize,
    /// Intel syntax.
    pub text: String,
    /// The near-branch target or the memory address the instruction names.
    pub target: Option<usize>,
}

impl Process {
    /// Returns 32 or 64 for x86 targets.
    ///
    /// Other host architectures can't be decoded.
    pub(crate) fn bitness(&self) -> Result<u32> {
        if !cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
            return Err(Error::Unsupported("disassembly on this architecture"));
        }
        Ok(self.ptr_size as u32 * 8)
    }

    /// Returns up to `count` instructions at `addr` and their bytes.
    ///
    /// Decoding stops at an unreadable byte or an invalid instruction.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] on a host that is not x86, or a fatal error when the process is out of reach.
    pub fn disassemble(&self, addr: usize, count: usize) -> Result<(Vec<u8>, Vec<Insn>)> {
        let bitness = self.bitness()?;
        let (mut bytes, runs) = self.read_runs(addr, count.saturating_mul(MAX_INSN_LEN))?;
        bytes.truncate(runs.first().filter(|r| r.0 == 0).map_or(0, |r| r.1));
        let mut decoder = Decoder::with_ip(bitness, &bytes, addr as u64, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        let (mut insn, mut out, mut end) = (Instruction::default(), Vec::new(), 0);
        while out.len() < count && decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                break;
            }
            let mut text = String::new();
            formatter.format(&insn, &mut text);
            end = decoder.position();
            out.push(Insn {
                addr: insn.ip() as usize,
                len: insn.len(),
                text,
                target: target(&insn),
            });
        }
        bytes.truncate(end);
        Ok((bytes, out))
    }
}

/// Returns the branch target or memory address `insn` names, if any.
pub(crate) fn target(insn: &Instruction) -> Option<usize> {
    if matches!(
        insn.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    ) {
        return Some(insn.near_branch_target() as usize);
    }
    if insn.is_ip_rel_memory_operand() {
        return Some(insn.ip_rel_memory_address() as usize);
    }
    absolute_address(insn)
}

/// Returns the address of a memory operand with no base or index register, outside fs and gs.
///
/// 32-bit code reaches statics this way.
pub(crate) fn absolute_address(insn: &Instruction) -> Option<usize> {
    let memory = (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory);
    let plain = insn.memory_base() == Register::None
        && insn.memory_index() == Register::None
        && !matches!(insn.memory_segment(), Register::FS | Register::GS);
    (memory && plain).then(|| insn.memory_displacement64() as usize)
}
