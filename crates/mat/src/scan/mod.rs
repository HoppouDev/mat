//! Scans for values: a session finds candidates once and narrows them down step by step.

mod bits;
mod chunk;
mod kernel;
mod session;
mod step;
mod temporary;
mod types;

pub use session::{Hit, Session};
pub use step::{Against, Held, Kind, Query, ScanOptions, Test};
pub use types::ScanType;
