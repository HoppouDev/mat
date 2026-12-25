//! The library's next interface, built beside the old one until both front ends use it.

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
mod map;
mod memory;
mod patch;
mod pattern;
mod pieces;
mod process;
mod resolver;
mod scan;
mod search;
mod store;
mod symbols;
mod types;
mod watch;

#[cfg(target_os = "linux")]
#[path = "os/linux.rs"]
mod os;
#[cfg(windows)]
#[path = "os/windows.rs"]
mod os;

pub use addr::{Addr, Ptr32, Ptr64, Width};
pub use batch::{Batch, Results, Slot};
pub use chains::{Also, ChainSearch, verify_chains};
#[cfg(feature = "disasm")]
pub use code::{
    CODE_SIG_LEN, CodeRef, Insn, MAX_INSN_LEN, REF_SIG_LEN, Resolve, Signature, code_refs,
    disassemble, make_signature, signatures,
};
pub use dump::Dump;
pub use error::{Error, Result};
pub use expr::{Expr, Resolved, parse_number};
pub use fields::Fields;
pub use map::{Backing, Map, Module, Region, Scope};
pub use memory::{Holes, Memory, ReadAt};
pub use patch::Patch;
pub use pattern::{Case, Encoding, Pattern};
pub use process::{Process, Run};
pub use resolver::Resolver;
pub use scan::{Against, Held, Hit, Kind, Query, ScanOptions, Session, Test};
pub use search::{SearchOptions, find, find_fields, refs};
pub use symbols::{Symbol, symbols};
pub use types::{Cell, Guess, Row, class_name, inspect};
pub use watch::{Change, Watch};

/// The smallest unit memory is mapped and protected in, on every supported platform.
pub(crate) const PAGE: u64 = 0x1000;

/// Counts `n` more bytes on an optional progress, failing once it was cancelled.
pub(crate) fn tick(progress: Option<&crate::Progress>, n: u64) -> Result<()> {
    match progress {
        Some(p) => p.add(n).map_err(|_| Error::Cancelled),
        None => Ok(()),
    }
}
