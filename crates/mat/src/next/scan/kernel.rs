//! The loops that test memory, one for each number type and condition, written so the compiler vectorises them.

use bytemuck::Pod;

use super::bits::Bits;
use crate::{Cond, Value, ValueType};

/// Values tested at once.
// It is the number of bits in a word of the result, and a few cache lines of input.
const LANES: usize = 64;

/// A number as the target stores it.
trait Number: Pod + PartialOrd {
    /// Returns the value's number, which has this type because the condition was validated for it.
    fn of(v: Value) -> Self;
    /// Returns whether `new` is `old` plus `delta`, with the tolerance of [`Cond::Delta`].
    fn is_moved(new: Self, old: Self, delta: Self) -> bool;
}

macro_rules! integer {
    ($($ty:ident $variant:ident),*) => {$(
        impl Number for $ty {
            fn of(v: Value) -> Self {
                match v {
                    Value::$variant(v) => v,
                    _ => unreachable!("the condition was validated for the type"),
                }
            }
            fn is_moved(new: Self, old: Self, delta: Self) -> bool {
                new.wrapping_sub(old) == delta
            }
        }
    )*};
}

macro_rules! float {
    ($($ty:ident $variant:ident),*) => {$(
        impl Number for $ty {
            fn of(v: Value) -> Self {
                match v {
                    Value::$variant(v) => v,
                    _ => unreachable!("the condition was validated for the type"),
                }
            }
            fn is_moved(new: Self, old: Self, delta: Self) -> bool {
                Cond::Delta(Value::$variant(delta)).matches(Some(Value::$variant(old)), Value::$variant(new))
            }
        }
    )*};
}

integer!(i8 I8, i16 I16, i32 I32, i64 I64, u8 U8, u16 U16, u32 U32, u64 U64);
float!(f32 F32, f64 F64);

/// Memory to test, and what it held before.
#[derive(Clone, Copy)]
pub(crate) struct Images<'a> {
    pub new: &'a [u8],
    /// As long as `new`, and `new` itself where nothing is compared with it.
    pub old: &'a [u8],
    /// Bytes from one slot to the next, which divides the value's size.
    pub align: usize,
}

/// Sets the bit of every slot whose value meets `cond`, which must be valid for `ty`.
pub(crate) fn mark(ty: ValueType, cond: &Cond, images: Images<'_>, out: &mut Bits) {
    // These two compare bits, so the numbers' meaning does not matter.
    if let Cond::Changed | Cond::Unchanged = cond {
        let is_same = matches!(cond, Cond::Unchanged);
        return match ty.size() {
            1 => each::<u8>(images, out, |n, o| (n == o) == is_same),
            2 => each::<u16>(images, out, |n, o| (n == o) == is_same),
            4 => each::<u32>(images, out, |n, o| (n == o) == is_same),
            _ => each::<u64>(images, out, |n, o| (n == o) == is_same),
        };
    }
    match ty {
        ValueType::I8 => test::<i8>(cond, images, out),
        ValueType::I16 => test::<i16>(cond, images, out),
        ValueType::I32 => test::<i32>(cond, images, out),
        ValueType::I64 => test::<i64>(cond, images, out),
        ValueType::U8 => test::<u8>(cond, images, out),
        ValueType::U16 => test::<u16>(cond, images, out),
        ValueType::U32 => test::<u32>(cond, images, out),
        ValueType::U64 => test::<u64>(cond, images, out),
        ValueType::F32 => test::<f32>(cond, images, out),
        ValueType::F64 => test::<f64>(cond, images, out),
    }
}

/// Picks the loop for `cond`.
fn test<T: Number>(cond: &Cond, images: Images<'_>, out: &mut Bits) {
    match *cond {
        Cond::Eq(v) => {
            let v = T::of(v);
            each::<T>(images, out, |n, _| n == v);
        }
        Cond::Ne(v) => {
            let v = T::of(v);
            each::<T>(images, out, |n, _| n != v);
        }
        Cond::Gt(v) => {
            let v = T::of(v);
            each::<T>(images, out, |n, _| n > v);
        }
        Cond::Lt(v) => {
            let v = T::of(v);
            each::<T>(images, out, |n, _| n < v);
        }
        Cond::Range { min, max } => {
            let (min, max) = (T::of(min), T::of(max));
            each::<T>(images, out, |n, _| (n >= min) & (n <= max));
        }
        Cond::Increased => each::<T>(images, out, |n, o| n > o),
        Cond::Decreased => each::<T>(images, out, |n, o| n < o),
        Cond::Delta(d) => {
            let d = T::of(d);
            each::<T>(images, out, |n, o| T::is_moved(n, o, d));
        }
        Cond::Changed | Cond::Unchanged => unreachable!("compared as bits by the caller"),
    }
}

/// Calls `hit` for each value and sets the bits of the slots where it is true.
fn each<T: Pod>(images: Images<'_>, out: &mut Bits, hit: impl Fn(T, T) -> bool + Copy) {
    let Images { new, old, align } = images;
    let size = size_of::<T>();
    let stride = size / align;
    // Slots closer than a value apart are tested as several rows of values, each shifted a little.
    for (row, shift) in (0..size).step_by(align).enumerate() {
        let (Some(new), Some(old)) = (new.get(shift..), old.get(shift..)) else {
            break;
        };
        let block = LANES * size;
        let blocks = new.chunks_exact(block).zip(old.chunks_exact(block));
        let whole = blocks.len();
        for (b, (new, old)) in blocks.enumerate() {
            let marks = marks::<T>(new, old, hit);
            if marks != 0 {
                out.put(row, stride, b * LANES, marks);
            }
        }
        let rest = whole * block;
        let rest = new[rest..]
            .chunks_exact(size)
            .zip(old[rest..].chunks_exact(size));
        for (i, (n, o)) in rest.enumerate() {
            if hit(
                bytemuck::pod_read_unaligned(n),
                bytemuck::pod_read_unaligned(o),
            ) {
                out.put(row, stride, whole * LANES + i, 1);
            }
        }
    }
}

/// Tests [`LANES`] values and returns one bit for each.
fn marks<T: Pod>(new: &[u8], old: &[u8], hit: impl Fn(T, T) -> bool) -> u64 {
    let size = size_of::<T>();
    let mut is_hit = [0u8; LANES];
    let pairs = new.chunks_exact(size).zip(old.chunks_exact(size));
    for (mark, (n, o)) in is_hit.iter_mut().zip(pairs) {
        *mark = hit(
            bytemuck::pod_read_unaligned(n),
            bytemuck::pod_read_unaligned(o),
        )
        .into();
    }
    if is_hit.iter().fold(0, |any, mark| any | mark) == 0 {
        return 0;
    }
    // Each multiplication gathers the lowest bits of eight bytes in the highest byte.
    let eight = |b: &[u8; 8]| u64::from_le_bytes(*b).wrapping_mul(0x0102_0408_1020_4080) >> 56;
    let bytes = is_hit.as_chunks::<8>().0.iter().map(eight);
    bytes
        .enumerate()
        .fold(0, |all, (i, byte)| all | byte << (i * 8))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Numbers with no pattern, but with many repeats, zeros and special floats.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed;
        let mut next = || {
            // The shifts of the xorshift64 generator.
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let special = [
            0,
            1.5f32.to_bits(),
            f32::NAN.to_bits(),
            1 << 31,
            7,
            u32::MAX,
        ];
        let words = std::iter::repeat_with(|| match next() % 3 {
            0 => next() as u32,
            1 => special[(next() % special.len() as u64) as usize],
            _ => (next() % 9) as u32,
        });
        let words = words.take(len.div_ceil(4));
        let mut bytes: Vec<u8> = words.flat_map(u32::to_le_bytes).collect();
        bytes.truncate(len);
        bytes
    }

    #[test]
    fn every_loop_agrees_with_the_condition_it_stands_for() {
        // Longer than two blocks of the widest type, and no multiple of one.
        let (new, mut old) = (noise(1, 1201), noise(2, 1201));
        old[300..700].copy_from_slice(&new[300..700]);
        for ty in ValueType::ALL {
            let value = |s: &str| ty.parse(s).unwrap();
            let (one, seven) = (value("1"), value("7"));
            let conds = [
                Cond::Eq(seven),
                Cond::Ne(seven),
                Cond::Gt(one),
                Cond::Lt(seven),
                Cond::Range {
                    min: one,
                    max: seven,
                },
                Cond::Changed,
                Cond::Unchanged,
                Cond::Increased,
                Cond::Decreased,
                Cond::Delta(one),
            ];
            for align in [1, 2, 4, 8].into_iter().filter(|a| *a <= ty.size()) {
                let slots = (new.len() - ty.size()) / align + 1;
                for cond in conds {
                    let mut marked = Bits::none(slots);
                    let images = Images {
                        new: &new,
                        old: &old,
                        align,
                    };
                    mark(ty, &cond, images, &mut marked);
                    for slot in 0..slots {
                        let at = slot * align;
                        let (n, o) = (ty.decode(&new[at..]), ty.decode(&old[at..]));
                        let expected = cond.matches(Some(o), n);
                        assert_eq!(
                            marked.has(slot),
                            expected,
                            "{ty} {cond:?} by {align}: {o} {n}"
                        );
                    }
                }
            }
        }
    }
}
