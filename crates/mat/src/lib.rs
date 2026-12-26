//! Reads and writes another process's memory without attaching to it.
//!
//! Everything that reads takes a [`Memory`], which is a running [`Process`] or a saved [`Dump`].
//! Read values and structs directly, scan with a [`Session`], and follow pointers with [`Expr`].
//! Writes only go to a [`Process`], and only to memory it already has mapped writable, except for [`Patch`] and [`Process::patch_bytes`].

mod addr;
mod batch;
mod chains;
#[cfg(feature = "disasm")]
mod code;
mod dump;
mod error;
mod expr;
mod fields;
#[cfg(test)]
mod fixture;
mod image;
#[cfg(test)]
mod live;
mod managed;
mod map;
mod memory;
mod patch;
mod pattern;
mod pid;
mod pieces;
mod private;
mod process;
mod procs;
mod progress;
mod resolver;
mod scan;
mod search;
mod store;
mod symbols;
mod target;
mod types;
mod value;
mod watch;

#[cfg(target_os = "linux")]
#[path = "os/linux.rs"]
mod os;
#[cfg(windows)]
#[path = "os/windows.rs"]
mod os;

/// Runs the README's Rust examples as doctests.
#[doc = include_str!("../../../README.md")]
#[cfg(doctest)]
pub struct ReadmeDoctests;

/// Re-exported for deriving `Pod` with `#[bytemuck(crate = "mat::bytemuck")]`.
pub use bytemuck;

pub use addr::{Addr, Ptr32, Ptr64, Width};
pub use batch::{Batch, Results, Slot};
pub use chains::{Also, ChainSearch, verify_chains};
#[cfg(feature = "disasm")]
pub use code::{
    CODE_SIG_LEN, CodeRef, Insn, MAX_INSN_LEN, REF_SIG_LEN, Resolve, Signature, code_refs,
    disassemble, make_signature, signatures,
};
pub use dump::Dump;
pub use error::{Error, ParseError, Result};
pub use expr::{Expr, Resolved, parse_number};
pub use fields::Fields;
pub use managed::{Class, classes, objects};
pub use map::{Backing, Map, Module, Region, Scope};
pub use memory::{Holes, Memory, ReadAt};
pub use patch::Patch;
pub use pattern::{Case, Encoding, Pattern};
pub use pid::Pid;
pub use private::open_private;
pub use process::{Process, Run};
pub use procs::ProcessInfo;
pub use progress::Progress;
pub use resolver::Resolver;
pub use scan::{Against, Condition, Held, Hit, Kind, Query, ScanOptions, ScanType, Session, Test};
pub use search::{SearchOptions, find, find_fields, refs};
pub use symbols::{Symbol, symbols};
pub use target::Target;
pub use types::{Cell, Guess, Row, class_name, inspect};
pub use value::{Cond, Value, ValueType};
pub use watch::{Change, Watch};

/// The smallest unit memory is mapped and protected in, on every supported platform.
pub(crate) const PAGE: u64 = 0x1000;
