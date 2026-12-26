//! The C interface of the `mat` library, whose header is `include/mat.h`.
//!
//! Pointers that may be null are `Option`s of references or boxes, which C sees as plain pointers.
//! Every other pointer is checked for null in [`give`] before it is used.

#![expect(
    clippy::missing_safety_doc,
    reason = "the header opens with the rules for the pointers of every function"
)]
#![expect(
    clippy::module_name_repetitions,
    reason = "C has no modules, so every name starts with the library's"
)]

pub mod code;
pub mod give;
pub mod map;
pub mod scan;
pub mod search;
pub mod status;
pub mod target;
pub mod types;
