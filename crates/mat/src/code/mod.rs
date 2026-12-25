//! Reading x86 code: disassembly, the code that names an address, and signatures.

mod disasm;
mod refs;
mod signature;

pub use disasm::{Insn, MAX_INSN_LEN, disassemble};
pub(crate) use disasm::{absolute_address, bitness, readable_from};
pub use refs::{CodeRef, Resolve, code_refs};
pub use signature::{CODE_SIG_LEN, REF_SIG_LEN, Signature, make_signature, signatures};
