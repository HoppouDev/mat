//! Guesses what each pointer-sized slot of memory holds, for exploring structs.

use crate::error::Result;
use crate::{Module, Process, Region, decode_ptr, module_label};

/// What a pointer-sized slot most likely holds.
///
/// Callers decode the slot from the bytes [`Process::inspect`] returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guess {
    /// Some byte of the slot could not be read.
    Unreadable,
    /// A pointer into a readable region.
    Pointer(usize),
    /// Printable ASCII, possibly ending in NULs.
    Text,
    /// Each 4-byte half is a plausible f32.
    Floats,
    /// Anything else, best read as integers.
    Ints,
}

impl Guess {
    /// Describes `slot` as this guess reads it, such as `-> module.dll+0x10` or `f32 1.5, 2`.
    pub fn describe(self, slot: &[u8], mods: &[Module]) -> String {
        let halves = |f: fn([u8; 4]) -> String| {
            let parts: Vec<String> = slot.as_chunks::<4>().0.iter().map(|&b| f(b)).collect();
            parts.join(", ")
        };
        match self {
            Guess::Unreadable => "unreadable".into(),
            Guess::Pointer(to) => match module_label(mods, to) {
                Some(label) => format!("-> {label}"),
                None => format!("-> {to:#x}"),
            },
            Guess::Text => format!("{:?}", String::from_utf8_lossy(slot).trim_end_matches('\0')),
            Guess::Floats => format!("f32 {}", halves(|b| f32::from_ne_bytes(b).to_string())),
            Guess::Ints => format!("i32 {}", halves(|b| i32::from_ne_bytes(b).to_string())),
        }
    }
}

impl Process {
    /// Returns the bytes at `addr` and one guess per whole pointer-sized slot in them.
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the process is out of reach.
    pub fn inspect(&self, addr: usize, len: usize) -> Result<(Vec<u8>, Vec<Guess>)> {
        let (bytes, runs) = self.read_runs(addr, len)?;
        let regions = self.readable_regions()?;
        let size = self.ptr_size;
        let guesses = (bytes.chunks_exact(size).enumerate())
            .map(|(i, slot)| {
                let off = i * size;
                match runs.iter().any(|&(a, b)| a <= off && off + size <= b) {
                    true => guess(slot, &regions),
                    false => Guess::Unreadable,
                }
            })
            .collect();
        Ok((bytes, guesses))
    }
}

/// Guesses what `slot` holds.
///
/// `regions` must be sorted by address, as the platforms list them.
fn guess(slot: &[u8], regions: &[Region]) -> Guess {
    let v = decode_ptr(slot);
    let i = regions.partition_point(|r| r.end <= v);
    if regions.get(i).is_some_and(|r| r.start <= v) {
        return Guess::Pointer(v);
    }
    if is_text(slot) {
        return Guess::Text;
    }
    let halves = || {
        slot.as_chunks::<4>()
            .0
            .iter()
            .map(|&b| f32::from_ne_bytes(b))
    };
    if halves().all(plausible) && halves().any(|x| x != 0.0) {
        return Guess::Floats;
    }
    Guess::Ints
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
