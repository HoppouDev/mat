//! Unique code signatures, as common signature makers build them.
//!
//! A signature grows one whole instruction at a time, with address-bearing bytes wildcarded.

use iced_x86::{Code, ConstantOffsets, Decoder, DecoderOptions, Instruction, OpKind};

use crate::disasm::{MAX_INSN_LEN, absolute_address};
use crate::error::{Error, Result};
use crate::pattern::fits;
use crate::progress::{self, Progress};
use crate::scan::{ScanOptions, read_windows};
use crate::{Module, Pattern, Process, Region};

/// Longest signature for a code address, the usual signature-maker default.
pub const CODE_SIG_LEN: usize = 100;
/// Longest signature at a reference to a data address, the usual signature-maker default.
pub const REF_SIG_LEN: usize = 250;
/// Patterns shorter than this rarely match once, so they are not searched for.
const MIN_SEARCH: usize = 5;
/// References tried for a data address.
const MAX_REFS: usize = 10;
/// Signatures returned for a data address.
const KEEP: usize = 3;

/// How a signature's match leads to the address it was made for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolve {
    /// The match is the address.
    Here,
    /// The RIP-relative displacement at match + `field`, counted from match + `len` (`mat sig --rip field,len`).
    Rip {
        /// Offset of the displacement in the instruction.
        field: usize,
        /// The instruction's length.
        len: usize,
    },
    /// The absolute address stored at match + `field` (`mat sig --abs field`).
    Abs {
        /// Offset of the address in the instruction.
        field: usize,
    },
}

/// A verified signature.
///
/// Its pattern matches only at `anchor` in its module and `resolve` leads back to the address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// The bytes to search for.
    pub pattern: Pattern,
    /// Where the pattern matches.
    pub anchor: usize,
    /// How a match leads to the address.
    pub resolve: Resolve,
}

/// An instruction that names an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeRef {
    /// The instruction's address.
    pub insn: usize,
    /// How the instruction's bytes lead to the address.
    pub resolve: Resolve,
}

impl Process {
    /// Returns the address a signature match at `at` leads to.
    ///
    /// # Errors
    ///
    /// Returns a read error or [`Error::Overflow`].
    pub fn resolve_match(&self, at: usize, how: Resolve) -> Result<usize> {
        match how {
            Resolve::Here => Ok(at),
            Resolve::Rip { field, len } => self.rip_target(at, field, len),
            Resolve::Abs { field } => self.read_ptr(
                at.checked_add(field)
                    .ok_or_else(|| Error::Overflow(format!("{at:#x} + {field:#x}")))?,
            ),
        }
    }

    /// Returns the instructions in `module`'s executable regions that name `target`.
    ///
    /// The sweep is linear, so data placed in code can hide or fake a reference.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] on a host that is not x86, [`Error::Cancelled`] or a fatal error.
    pub fn code_refs(
        &self,
        module: &Module,
        target: usize,
        progress: Option<&Progress>,
    ) -> Result<Vec<CodeRef>> {
        self.sweep(&self.module_regions(module)?, target, progress)
    }

    /// Sweeps as [`Process::code_refs`] does over a module's regions the caller already has.
    fn sweep(
        &self,
        regions: &[Region],
        target: usize,
        progress: Option<&Progress>,
    ) -> Result<Vec<CodeRef>> {
        let bitness = self.bitness()?;
        let regions: Vec<&Region> = regions.iter().filter(|r| r.executable).collect();
        progress::start(progress, regions.iter().map(|r| r.end - r.start).sum());
        let (mut refs, mut insn) = (Vec::new(), Instruction::default());
        for r in regions {
            let mut next = r.start;
            let swept = read_windows(self, r, MAX_INSN_LEN - 1, progress, |base, buf, starts| {
                // Instructions continue across pieces, and a hole restarts them at the next readable byte.
                next = next.max(base);
                let skip = next - base;
                if skip >= starts {
                    return Ok(());
                }
                let mut decoder =
                    Decoder::with_ip(bitness, &buf[skip..], next as u64, DecoderOptions::NONE);
                while skip + decoder.position() < starts && decoder.can_decode() {
                    let before = decoder.position();
                    decoder.decode_out(&mut insn);
                    if decoder.position() == before {
                        break;
                    }
                    if !insn.is_invalid() {
                        let co = decoder.get_constant_offsets(&insn);
                        refs.extend(reference(&insn, co, target, bitness));
                    }
                }
                next += decoder.position();
                Ok(())
            });
            match swept {
                Err(Error::Unreadable { .. }) => {}
                r => r?,
            }
        }
        progress::finish(progress);
        Ok(refs)
    }

    /// Returns the shortest whole-instruction pattern from `anchor` that matches only there in `module`.
    ///
    /// The pattern is at most `max_len` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotUnique`] when no pattern that short is unique, [`Error::Invalid`] for an anchor outside `module`, or a fatal error.
    pub fn make_signature(
        &self,
        module: &Module,
        anchor: usize,
        max_len: usize,
    ) -> Result<Pattern> {
        let mods = self.modules()?;
        self.grow(
            module,
            &mods,
            &self.module_regions(module)?,
            anchor,
            max_len,
        )
    }

    /// Grows a signature as [`Process::make_signature`] does, with the module list and the module's regions loaded once by the caller.
    fn grow(
        &self,
        module: &Module,
        mods: &[Module],
        regions: &[Region],
        anchor: usize,
        max_len: usize,
    ) -> Result<Pattern> {
        let bitness = self.bitness()?;
        if !(module.base..module.end).contains(&anchor) {
            return Err(Error::Invalid(format!(
                "{anchor:#x} is not inside {}",
                module.name()
            )));
        }
        let (mut bytes, runs) = self.read_runs(anchor, max_len + MAX_INSN_LEN)?;
        bytes.truncate(runs.first().filter(|r| r.0 == 0).map_or(0, |r| r.1));
        let opts = ScanOptions {
            align: Some(1),
            ..Default::default()
        };
        let mut decoder = Decoder::with_ip(bitness, &bytes, anchor as u64, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        let mut pattern = Pattern(Vec::new());
        let mut matches: Option<Vec<usize>> = None;
        while decoder.can_decode() {
            let at = decoder.position();
            decoder.decode_out(&mut insn);
            // An int3 is padding, and the bytes after it belong to another function.
            let end = at + insn.len();
            if insn.is_invalid() || insn.code() == Code::Int3 || end > max_len {
                break;
            }
            let co = decoder.get_constant_offsets(&insn);
            pattern.0.extend(mask(&insn, co, &bytes[at..end], mods));
            if pattern.len() < MIN_SEARCH {
                continue;
            }
            // One pass over the module, then only the earlier matches are checked again.
            let found = match matches.take() {
                None => self.find_in(&pattern, regions, &opts)?,
                Some(prev) => self.narrow(prev, &pattern.0[..end], at)?,
            };
            if found == [anchor] {
                return Ok(pattern);
            }
            if !found.contains(&anchor) {
                return Err(Error::Invalid(format!(
                    "{anchor:#x} changed while its signature was made"
                )));
            }
            matches = Some(found);
        }
        Err(Error::NotUnique {
            addr: anchor,
            max_len,
        })
    }

    /// Returns the matches whose bytes from `from` on still fit `mask[from..]`.
    fn narrow(&self, matches: Vec<usize>, mask: &[Option<u8>], from: usize) -> Result<Vec<usize>> {
        let addrs: Vec<usize> = matches.iter().map(|m| m + from).collect();
        let mut keep = vec![false; matches.len()];
        self.read_each(&addrs, mask.len() - from, |i, b| {
            keep[i] = b.is_some_and(|b| fits(&mask[from..], b));
        })?;
        Ok((matches.into_iter().zip(keep))
            .filter_map(|(m, k)| k.then_some(m))
            .collect())
    }

    /// Returns verified signatures for `addr`, shortest first.
    ///
    /// Code gets one signature at `addr`, and data gets signatures at its references in `module`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotUnique`] when no signature verifies, [`Error::Invalid`] when no code names `addr`, [`Error::Cancelled`] or a fatal error.
    pub fn signatures(
        &self,
        module: &Module,
        addr: usize,
        progress: Option<&Progress>,
    ) -> Result<Vec<Signature>> {
        // Loaded once and shared by the sweep, every signature and the checks.
        let mods = self.modules()?;
        let regions = self.module_regions(module)?;
        let code = (regions.iter())
            .find(|r| (r.start..r.end).contains(&addr))
            .is_some_and(|r| r.executable);
        let mut sigs = Vec::new();
        if code {
            let pattern = self.grow(module, &mods, &regions, addr, CODE_SIG_LEN)?;
            sigs.push(Signature {
                pattern,
                anchor: addr,
                resolve: Resolve::Here,
            });
        } else {
            let refs = self.sweep(&regions, addr, progress)?;
            if refs.is_empty() {
                return Err(Error::Invalid(format!(
                    "no code in {} names {addr:#x}",
                    module.name()
                )));
            }
            for r in refs.iter().take(MAX_REFS) {
                match self.grow(module, &mods, &regions, r.insn, REF_SIG_LEN) {
                    Ok(pattern) => sigs.push(Signature {
                        pattern,
                        anchor: r.insn,
                        resolve: r.resolve,
                    }),
                    Err(Error::NotUnique { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
            sigs.sort_by_key(|s| s.pattern.len());
            sigs.truncate(KEEP);
        }
        let exact = ScanOptions {
            align: Some(1),
            ..Default::default()
        };
        let mut verified = Vec::new();
        for s in sigs {
            let only_anchor = self.find_in(&s.pattern, &regions, &exact)? == [s.anchor];
            // One unreadable anchor drops only its own signature.
            let leads_back = match self.resolve_match(s.anchor, s.resolve) {
                Ok(to) => to == addr,
                Err(e) if e.is_fatal() => return Err(e),
                Err(_) => false,
            };
            if only_anchor && leads_back {
                verified.push(s);
            }
        }
        if verified.is_empty() {
            return Err(Error::NotUnique {
                addr,
                max_len: if code { CODE_SIG_LEN } else { REF_SIG_LEN },
            });
        }
        Ok(verified)
    }
}

/// Returns the reference to `target` that `insn` makes, if any.
fn reference(
    insn: &Instruction,
    co: ConstantOffsets,
    target: usize,
    bitness: u32,
) -> Option<CodeRef> {
    let at = |resolve| CodeRef {
        insn: insn.ip() as usize,
        resolve,
    };
    if bitness == 64 && insn.is_ip_rel_memory_operand() {
        let rip = insn.ip_rel_memory_address() as usize == target && co.has_displacement();
        return rip.then(|| {
            at(Resolve::Rip {
                field: co.displacement_offset(),
                len: insn.len(),
            })
        });
    }
    // Only a field as wide as a pointer holds a whole address, which `resolve_match` reads back.
    let width = bitness as usize / 8;
    let abs = |field| at(Resolve::Abs { field });
    if absolute_address(insn) == Some(target) && co.displacement_size() == width {
        return Some(abs(co.displacement_offset()));
    }
    let imm = (0..insn.op_count()).any(|i| {
        matches!(insn.op_kind(i), OpKind::Immediate32 | OpKind::Immediate64)
            && insn.immediate(i) as usize == target
    });
    (imm && co.immediate_size() == width).then(|| abs(co.immediate_offset()))
}

/// Returns the `bytes` of one instruction with its address-bearing bytes as wildcards.
///
/// Those are its displacement, its branch offset and any immediate that points into a module.
pub(crate) fn mask(
    insn: &Instruction,
    co: ConstantOffsets,
    bytes: &[u8],
    mods: &[Module],
) -> Vec<Option<u8>> {
    let mut out: Vec<Option<u8>> = bytes.iter().map(|&b| Some(b)).collect();
    if co.has_displacement() {
        let off = co.displacement_offset();
        out[off..off + co.displacement_size()].fill(None);
    }
    if co.has_immediate() {
        let (off, size) = (co.immediate_offset(), co.immediate_size());
        let branch = matches!(
            insn.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        );
        // An absolute address changes when base relocation loads the module elsewhere.
        let mut value = [0u8; 8];
        value[..size].copy_from_slice(&bytes[off..off + size]);
        let value = u64::from_le_bytes(value) as usize;
        let address = size >= 4 && mods.iter().any(|m| (m.base..m.end).contains(&value));
        if branch || address {
            out[off..off + size].fill(None);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How the first instruction in `code` leads to `target`.
    fn leads_to(bitness: u32, code: &[u8], target: usize) -> Option<Resolve> {
        let mut d = Decoder::with_ip(bitness, code, 0x1000, DecoderOptions::NONE);
        let insn = d.decode();
        let co = d.get_constant_offsets(&insn);
        reference(&insn, co, target, bitness).map(|r| r.resolve)
    }

    #[test]
    fn code_names_addresses_relative_and_whole() {
        // The instructions are mov rax, [rip+0x10], mov rax, 0x1122334455667788 and mov eax, [0x1122334455667788].
        let rip = Resolve::Rip { field: 3, len: 7 };
        let load = b"\x48\x8b\x05\x10\x00\x00\x00";
        assert_eq!(leads_to(64, load, 0x1017), Some(rip));
        assert_eq!(leads_to(64, load, 0x1018), None);
        #[cfg(target_pointer_width = "64")]
        {
            let far = 0x1122_3344_5566_7788;
            let imm = b"\x48\xb8\x88\x77\x66\x55\x44\x33\x22\x11";
            assert_eq!(leads_to(64, imm, far), Some(Resolve::Abs { field: 2 }));
            let moffs = b"\xa1\x88\x77\x66\x55\x44\x33\x22\x11";
            assert_eq!(leads_to(64, moffs, far), Some(Resolve::Abs { field: 1 }));
        }
        // A 4-byte field in 64-bit code, as in mov eax, 0x401000, is no whole pointer.
        let short = b"\xb8\x00\x10\x40\x00";
        assert_eq!(leads_to(64, short, 0x40_1000), None);
        // In 32-bit code the same bytes name the address, and so do mov eax, [0x401000] and mov ecx, [0x401000].
        assert_eq!(
            leads_to(32, short, 0x40_1000),
            Some(Resolve::Abs { field: 1 })
        );
        let moffs = b"\xa1\x00\x10\x40\x00";
        assert_eq!(
            leads_to(32, moffs, 0x40_1000),
            Some(Resolve::Abs { field: 1 })
        );
        let modrm = b"\x8b\x0d\x00\x10\x40\x00";
        assert_eq!(
            leads_to(32, modrm, 0x40_1000),
            Some(Resolve::Abs { field: 2 })
        );
    }
}
