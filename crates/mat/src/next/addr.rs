//! Addresses in a target, and typed pointers for structs read from it.

use std::fmt;
use std::marker::PhantomData;
use std::ops::{Add, Sub};

use bytemuck::{Pod, Zeroable};

use super::PAGE;

/// An address in a target's memory.
///
/// It is 64 bits wide on every host, so a 32-bit build can read a dump of a 64-bit program.
/// `+` and `-` wrap around, because an address read from memory can be anything.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Addr(u64);

impl Addr {
    /// The highest address.
    pub const MAX: Addr = Addr(u64::MAX);

    /// Wraps the raw address `raw`.
    pub const fn new(raw: u64) -> Self {
        Addr(raw)
    }

    /// Returns where `value` lies in this process.
    pub fn of<T: ?Sized>(value: &T) -> Self {
        Addr(std::ptr::from_ref(value).addr() as u64)
    }

    /// Returns the raw address.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns the address `offset` bytes higher, or `None` past the end of the address space.
    pub fn checked_add(self, offset: u64) -> Option<Self> {
        self.0.checked_add(offset).map(Addr)
    }

    /// Returns the address `offset` bytes higher, or the highest one.
    pub fn saturating_add(self, offset: u64) -> Self {
        Addr(self.0.saturating_add(offset))
    }

    /// Returns the start of the page that holds this address.
    pub(crate) fn page(self) -> Self {
        Addr(self.0 & !(PAGE - 1))
    }
}

impl Add<u64> for Addr {
    type Output = Addr;
    fn add(self, offset: u64) -> Addr {
        Addr(self.0.wrapping_add(offset))
    }
}

impl Sub<u64> for Addr {
    type Output = Addr;
    fn sub(self, offset: u64) -> Addr {
        Addr(self.0.wrapping_sub(offset))
    }
}

/// The distance in bytes from a lower address to this one.
impl Sub for Addr {
    type Output = u64;
    fn sub(self, lower: Addr) -> u64 {
        self.0.wrapping_sub(lower.0)
    }
}

impl From<u64> for Addr {
    fn from(raw: u64) -> Self {
        Addr(raw)
    }
}

/// An address in this process, such as a pointer cast to a number.
impl From<usize> for Addr {
    fn from(raw: usize) -> Self {
        Addr(raw as u64)
    }
}

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl fmt::Debug for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

/// Formats the raw address, for columns such as `{:#014x}`.
impl fmt::LowerHex for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

/// Serializes as `0x` hex text, because JSON readers round large numbers.
#[cfg(feature = "serde")]
impl serde::Serialize for Addr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// How wide a target's pointers are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Width {
    /// 4-byte pointers.
    W32,
    /// 8-byte pointers.
    W64,
}

impl Width {
    /// The width of this process's own pointers.
    pub const HOST: Width = match size_of::<usize>() {
        4 => Width::W32,
        _ => Width::W64,
    };

    /// Returns the width of `bytes` bytes, which must be 4 or 8.
    pub fn from_bytes(bytes: usize) -> Option<Self> {
        match bytes {
            4 => Some(Width::W32),
            8 => Some(Width::W64),
            _ => None,
        }
    }

    /// Returns the width in bytes.
    pub fn bytes(self) -> usize {
        match self {
            Width::W32 => 4,
            Width::W64 => 8,
        }
    }

    /// Decodes a pointer from a slot of this width, in little-endian order.
    ///
    /// # Panics
    ///
    /// Panics if `slot` is shorter than [`Width::bytes`].
    pub fn decode(self, slot: &[u8]) -> Addr {
        match self {
            Width::W32 => Addr(bytemuck::pod_read_unaligned::<u32>(&slot[..4]).into()),
            Width::W64 => Addr(bytemuck::pod_read_unaligned(&slot[..8])),
        }
    }
}

/// Defines a pointer to a `T` as a target of one width stores it.
macro_rules! pointer {
    ($name:ident, $raw:ty, $doc:literal) => {
        #[doc = $doc]
        ///
        /// Use it for the pointer fields of `#[repr(C)]` structs, and pass it to a read as the address.
        #[repr(transparent)]
        pub struct $name<T = ()>($raw, PhantomData<fn() -> T>);

        // SAFETY: It is a transparent integer, for which all zeros is valid, whatever `T` is.
        unsafe impl<T> Zeroable for $name<T> {}
        // SAFETY: It is a transparent integer without padding, for which every bit pattern is valid.
        unsafe impl<T: 'static> Pod for $name<T> {}

        impl<T> $name<T> {
            /// Wraps the raw address `raw`.
            pub const fn new(raw: $raw) -> Self {
                $name(raw, PhantomData)
            }

            /// Returns the raw address.
            pub const fn get(self) -> $raw {
                self.0
            }

            /// Returns whether the pointer is null.
            pub const fn is_null(self) -> bool {
                self.0 == 0
            }
        }

        // Derives would ask for the same traits of `T`.
        impl<T> Clone for $name<T> {
            fn clone(&self) -> Self {
                *self
            }
        }

        impl<T> Copy for $name<T> {}

        impl<T> PartialEq for $name<T> {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl<T> Eq for $name<T> {}

        impl<T> fmt::Debug for $name<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{:#x}", self.0)
            }
        }

        impl<T> From<$name<T>> for Addr {
            fn from(p: $name<T>) -> Addr {
                Addr(p.0.into())
            }
        }
    };
}

pointer!(Ptr32, u32, "A pointer to a `T` in a 32-bit target.");
pointer!(Ptr64, u64, "A pointer to a `T` in a 64-bit target.");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_wrap_and_print_as_hex() {
        assert_eq!(Addr::new(0x10) + 0x20, Addr::new(0x30));
        assert_eq!(Addr::MAX + 2, Addr::new(1));
        assert_eq!(Addr::MAX.checked_add(1), None);
        assert_eq!(Addr::new(0x30) - Addr::new(0x10), 0x20);
        assert_eq!(Addr::new(0x1fff).page(), Addr::new(0x1000));
        assert_eq!(Addr::new(0x7f00).to_string(), "0x7f00");
        assert_eq!(format!("{:#014x}", Addr::new(0x7f00)), "0x000000007f00");
    }

    #[test]
    fn structs_can_point_at_their_own_type() {
        #[repr(C)]
        #[derive(Clone, Copy, Pod, Zeroable)]
        #[bytemuck(crate = "crate::bytemuck")]
        struct Node {
            next: Ptr64<Node>,
            narrow: Ptr32<Node>,
            value: u32,
        }
        let bytes: Vec<u8> = (0..16).collect();
        let node: Node = bytemuck::pod_read_unaligned(&bytes);
        assert_eq!(Addr::from(node.next), Width::W64.decode(&bytes));
        assert_eq!(Addr::from(node.narrow), Width::W32.decode(&bytes[8..]));
        assert!(!node.next.is_null() && node.value != 0);
    }
}
