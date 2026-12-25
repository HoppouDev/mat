//! Reads the description of its own structs that .NET 9 and later export for debuggers.

use serde_json::Value;

use crate::image::{part, u32_at};
use crate::{Addr, Memory, Result};

/// The name of the export.
pub(super) const EXPORT: &str = "DotNetRuntimeContractDescriptor";
/// The longest description that is read, many times what .NET 11 has.
const JSON_MAX: u64 = 1 << 24;
/// The most globals that are described by a pointer.
const GLOBALS_MAX: u64 = 1 << 16;

/// Offsets of a runtime's structs, by their names.
#[derive(Debug)]
pub(super) struct Descriptor {
    json: Value,
    /// The addresses that the globals refer to.
    globals: Vec<Addr>,
}

impl Descriptor {
    /// Reads the description at `at`, or gives `None` when it is none.
    pub(super) fn read(mem: &impl Memory, at: Addr) -> Result<Option<Self>> {
        let p = mem.width().bytes();
        // A magic number, flags, the text's length and address, and the number and address of the globals.
        let Some(head) = part(mem, at, 24 + 2 * p)? else {
            return Ok(None);
        };
        let (len, count) = (u32_at(&head, 12), u32_at(&head, 16 + p));
        if !head.starts_with(b"DNCCDAC\0") || len > JSON_MAX || count > GLOBALS_MAX {
            return Ok(None);
        }
        let text = mem.read_bytes(mem.width().decode(&head[16..]), len as usize)?;
        let globals = mem.width().decode(&head[24 + p..]);
        let globals = mem.read_bytes(globals, count as usize * p)?;
        let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
        let json = serde_json::from_slice(&text[..end]).ok();
        Ok(json.map(|json| Descriptor {
            json,
            globals: (globals.chunks_exact(p))
                .map(|g| mem.width().decode(g))
                .collect(),
        }))
    }

    /// Returns whether the rules that go with some of the structs are the ones known here.
    pub(super) fn has_contracts(&self, names: &[&str]) -> bool {
        // They are numbers up to .NET 10 and text such as `c1` since then.
        let is_known = |v: &Value| v.as_u64() == Some(1) || v.as_str() == Some("c1");
        let contracts = &self.json["contracts"];
        names.iter().all(|&name| is_known(&contracts[name]))
    }

    /// Returns the offset of `field` in the struct `ty`.
    pub(super) fn offset(&self, ty: &str, field: &str) -> Option<u64> {
        let field = &self.json["types"][ty][field];
        // Some come with the name of their type.
        field.as_u64().or_else(|| field[0].as_u64())
    }

    /// Returns the address of the global `name`.
    pub(super) fn global(&self, name: &str) -> Option<Addr> {
        let index = self.json["globals"][name][0][0].as_u64()?;
        let at = *self.globals.get(usize::try_from(index).ok()?)?;
        (at != Addr::default()).then_some(at)
    }
}
