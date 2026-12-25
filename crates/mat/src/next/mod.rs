//! The library's next interface, built beside the old one until both front ends use it.

mod addr;
mod batch;
mod error;
mod expr;
#[cfg(test)]
mod fixture;
mod image;
#[cfg(test)]
mod live;
mod map;
mod memory;
mod process;

#[cfg(target_os = "linux")]
#[path = "os/linux.rs"]
mod os;
#[cfg(windows)]
#[path = "os/windows.rs"]
mod os;

pub use addr::{Addr, Ptr32, Ptr64, Width};
pub use batch::{Batch, Results, Slot};
pub use error::{Error, Result};
pub use expr::{Expr, Resolved, parse_number};
pub use map::{Backing, Map, Module, Region};
pub use memory::{Holes, Memory, ReadAt};
pub use process::{Process, Run};

/// The smallest unit memory is mapped and protected in, on every supported platform.
pub(crate) const PAGE: u64 = 0x1000;
