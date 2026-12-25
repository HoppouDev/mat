//! Unique code signatures, as common signature makers build them.
//!
//! A signature grows one whole instruction at a time, with address-bearing bytes wildcarded.

use iced_x86::{Code, ConstantOffsets, Decoder, DecoderOptions, Instruction};

use super::disasm::{MAX_INSN_LEN, bitness, is_near_branch, readable_from};
use super::refs::{Resolve, refs_in};
use crate::Progress;
use crate::next::search::find_in;
use crate::next::{
    Addr, Error, Map, Memory, Module, Pattern, ReadAt, Region, Result, SearchOptions,
};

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
/// Matches checked again in one go, so millions of them don't need a buffer each at once.
const NARROW_AT_ONCE: usize = 1 << 16;

/// A verified signature.
///
/// Its pattern matches only at `anchor` in its module and `resolve` leads back to the address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// The bytes to search for.
    pub pattern: Pattern,
    /// Where the pattern matches.
    pub anchor: Addr,
    /// How a match leads to the address.
    pub resolve: Resolve,
}

/// Returns the shortest whole-instruction pattern from `anchor` that matches only there in `module`.
///
/// The pattern is at most `max_len` bytes.
///
/// # Errors
///
/// Returns [`Error::NotUnique`] when no pattern that short is unique, [`Error::Invalid`] for an anchor outside `module`, or a fatal error.
pub fn make_signature(
    mem: &impl Memory,
    map: &Map,
    module: &Module,
    anchor: Addr,
    max_len: usize,
) -> Result<Pattern> {
    if !module.contains(anchor) {
        let name = module.name();
        return Err(Error::Invalid(format!("{anchor} is not inside {name}")));
    }
    grow(mem, map, &map.regions_of(module), anchor, max_len)
}

/// Grows a signature as [`make_signature`] does, in a module's regions the caller already has.
fn grow(
    mem: &impl Memory,
    map: &Map,
    regions: &[Region],
    anchor: Addr,
    max_len: usize,
) -> Result<Pattern> {
    let bitness = bitness(mem)?;
    let bytes = readable_from(mem, anchor, max_len.saturating_add(MAX_INSN_LEN))?;
    let mut decoder = Decoder::with_ip(bitness, &bytes, anchor.get(), DecoderOptions::NONE);
    let mut insn = Instruction::default();
    let mut masked = Vec::new();
    let mut matches: Option<Vec<Addr>> = None;
    while decoder.can_decode() {
        let start = decoder.position();
        decoder.decode_out(&mut insn);
        // An int3 is padding, and the bytes after it belong to another function.
        let end = start + insn.len();
        if insn.is_invalid() || insn.code() == Code::Int3 || end > max_len {
            break;
        }
        let co = decoder.get_constant_offsets(&insn);
        masked.extend(mask(&insn, co, &bytes[start..end], map));
        if masked.len() < MIN_SEARCH {
            continue;
        }
        let Some(pattern) = Pattern::masked(masked.clone()) else {
            continue;
        };
        // One pass over the module, then only the earlier matches are checked again.
        let found = match matches.take() {
            None => find_in(mem, regions, &pattern, &SearchOptions::default())?,
            Some(before) => match Pattern::masked(masked[start..].to_vec()) {
                Some(added) => narrow(mem, &before, &added, start)?,
                None => before,
            },
        };
        if found == [anchor] {
            return Ok(pattern);
        }
        if !found.contains(&anchor) {
            return Err(Error::Invalid(format!(
                "{anchor} changed while its signature was made"
            )));
        }
        matches = Some(found);
    }
    Err(Error::NotUnique {
        at: anchor,
        max_len,
    })
}

/// Returns the matches that `added` fits too, `from` bytes after each.
fn narrow(mem: &impl Memory, matches: &[Addr], added: &Pattern, from: usize) -> Result<Vec<Addr>> {
    let mut kept = Vec::new();
    for part in matches.chunks(NARROW_AT_ONCE) {
        let mut bytes = vec![0; part.len() * added.len()];
        let into = bytes.chunks_exact_mut(added.len());
        let mut reads: Vec<ReadAt<'_>> = (part.iter().zip(into))
            .map(|(at, into)| ReadAt::new(*at + from as u64, into))
            .collect();
        mem.read_many(&mut reads)?;
        let fits = |r: &ReadAt<'_>| r.whole().is_ok() && added.matches(r.into);
        kept.extend((part.iter().zip(&reads)).filter_map(|(at, r)| fits(r).then_some(*at)));
    }
    Ok(kept)
}

/// Returns verified signatures for `at`, shortest first.
///
/// Code gets one signature at `at`, and data gets signatures at its references in `module`.
///
/// # Errors
///
/// Returns [`Error::NotUnique`] when no signature verifies, [`Error::Invalid`] when no code names `at`, [`Error::Cancelled`] or a fatal error.
pub fn signatures(
    mem: &impl Memory,
    map: &Map,
    module: &Module,
    at: Addr,
    progress: Option<&Progress>,
) -> Result<Vec<Signature>> {
    let regions = map.regions_of(module);
    let is_code = (regions.iter()).any(|r| r.contains(at) && r.executable);
    let mut found = Vec::new();
    if is_code {
        found.push(Signature {
            pattern: grow(mem, map, &regions, at, CODE_SIG_LEN)?,
            anchor: at,
            resolve: Resolve::Here,
        });
    } else {
        let refs = refs_in(mem, &regions, at, progress)?;
        if refs.is_empty() {
            let name = module.name();
            return Err(Error::Invalid(format!("no code in {name} names {at}")));
        }
        for r in refs.iter().take(MAX_REFS) {
            match grow(mem, map, &regions, r.insn, REF_SIG_LEN) {
                Ok(pattern) => found.push(Signature {
                    pattern,
                    anchor: r.insn,
                    resolve: r.resolve,
                }),
                Err(Error::NotUnique { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        found.sort_by_key(|s| s.pattern.len());
        found.truncate(KEEP);
    }
    let mut verified = Vec::new();
    for s in found {
        let matches = find_in(mem, &regions, &s.pattern, &SearchOptions::default())?;
        // One unreadable anchor drops only its own signature.
        let leads_back = match s.resolve.follow(mem, s.anchor) {
            Ok(to) => to == at,
            Err(Error::Unreadable { .. } | Error::Overflow(_)) => false,
            Err(e) => return Err(e),
        };
        if matches == [s.anchor] && leads_back {
            verified.push(s);
        }
    }
    if verified.is_empty() {
        let max_len = if is_code { CODE_SIG_LEN } else { REF_SIG_LEN };
        return Err(Error::NotUnique { at, max_len });
    }
    Ok(verified)
}

/// Returns the `bytes` of one instruction with the bits of each that count.
///
/// Those that hold an address don't: its displacement, its branch offset and any immediate that points into a module.
fn mask(insn: &Instruction, co: ConstantOffsets, bytes: &[u8], map: &Map) -> Vec<(u8, u8)> {
    let mut masked: Vec<(u8, u8)> = bytes.iter().map(|&b| (b, u8::MAX)).collect();
    if co.has_displacement() {
        let at = co.displacement_offset();
        masked[at..at + co.displacement_size()].fill((0, 0));
    }
    if co.has_immediate() {
        let (at, size) = (co.immediate_offset(), co.immediate_size());
        // An absolute address changes when base relocation loads the module elsewhere.
        let mut value = [0; 8];
        value[..size].copy_from_slice(&bytes[at..at + size]);
        let value = Addr::new(u64::from_le_bytes(value));
        let is_address = size >= 4 && map.locate(value).is_some();
        if is_near_branch(insn) || is_address {
            masked[at..at + size].fill((0, 0));
        }
    }
    masked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next::fixture::{Fixture, pe_file};
    use crate::next::{Backing, Width};

    /// The pattern `mask` makes from the first instruction in `code`.
    fn masked(bitness: u32, code: &[u8], map: &Map) -> String {
        let mut d = Decoder::with_ip(bitness, code, 0x1000, DecoderOptions::NONE);
        let insn = d.decode();
        let co = d.get_constant_offsets(&insn);
        let masked = mask(&insn, co, &code[..insn.len()], map);
        Pattern::masked(masked).unwrap().to_string()
    }

    /// A program whose code at 0x21000 is `code`.
    fn program(code: &[u8]) -> Fixture {
        let file = Backing::File("/x/app.exe".into());
        Fixture::new()
            .region(0x2_0000, &pe_file(Width::W64), "r--", file)
            .region(0x2_1000, code, "r-x", Backing::Private)
    }

    #[test]
    fn displacements_branches_and_addresses_are_left_out() {
        let none = Map::default();
        // The instructions are mov rax, [rip+0x12345678], call rel32, jmp rel8, mov eax, [rcx+0x48] and cmp eax, 5.
        for (code, expected) in [
            (&b"\x48\x8b\x05\x78\x56\x34\x12"[..], "48 8B 05 ?? ?? ?? ??"),
            (b"\xe8\x10\x00\x00\x00", "E8 ?? ?? ?? ??"),
            (b"\xeb\x05", "EB ??"),
            (b"\x8b\x41\x48", "8B 41 ??"),
            (b"\x83\xf8\x05", "83 F8 05"),
        ] {
            assert_eq!(masked(64, code, &none), expected);
        }
        // In 32-bit code, mov eax, [0x21000] is left out, and push 0x21000 only when it points into a module.
        let (load, push) = (b"\xa1\x00\x10\x02\x00", b"\x68\x00\x10\x02\x00");
        assert_eq!(masked(32, load, &none), "A1 ?? ?? ?? ??");
        assert_eq!(masked(32, push, &none), "68 00 10 02 00");
        let image = program(&[0x90]).map().unwrap();
        assert_eq!(masked(32, push, &image), "68 ?? ?? ?? ??");
    }

    #[test]
    fn a_signature_grows_until_it_matches_once() {
        // Two functions that load from the same place and differ only in what they compare with.
        let function = |at: u64, with: u8| {
            let distance = 0x2_5000u64.wrapping_sub(at + 7) as u32;
            let load = [b"\x48\x8b\x05", &distance.to_le_bytes()[..]].concat();
            [&load[..], &[0x83, 0xf8, with, 0xc3, 0xcc]].concat()
        };
        let mut mem = program(&[0xcc; 0x1000]);
        let (first, second) = (0x2_1010, 0x2_1040);
        mem.put(first, &function(first, 1));
        mem.put(second, &function(second, 2));
        let map = mem.map().unwrap();
        let module = map.module("app.exe").unwrap();
        let one = make_signature(&mem, &map, module, Addr::new(second), CODE_SIG_LEN);
        let unique = "48 8B 05 ?? ?? ?? ?? 83 F8 02";
        assert_eq!(one.unwrap().to_string(), unique);
        // Data is found again through the code that names it.
        let data = Addr::new(0x2_5000);
        let found = signatures(&mem, &map, module, data, None).unwrap();
        let anchors: Vec<u64> = found.iter().map(|s| s.anchor.get()).collect();
        assert_eq!(anchors, [first, second]);
        assert_eq!(found[1].resolve, Resolve::Rip { field: 3, len: 7 });
        let unnamed = signatures(&mem, &map, module, Addr::new(0x2_5008), None);
        assert!(unnamed.unwrap_err().to_string().contains("names"));
        // The same function twice has no signature.
        mem.put(first, &function(first, 2));
        let twice = make_signature(&mem, &map, module, Addr::new(second), CODE_SIG_LEN);
        assert!(matches!(twice, Err(Error::NotUnique { .. })));
        let outside = make_signature(&mem, &map, module, Addr::new(0x10), CODE_SIG_LEN);
        assert!(outside.unwrap_err().to_string().contains("is not inside"));
    }
}
