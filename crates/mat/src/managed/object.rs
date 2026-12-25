//! What an object holds: its fields with those of its structs, the text of a string, and the items of an array.

use super::{DEPTH_MAX, Field, Kind, Managed, Place, Runtime, on};
use crate::types::present;
use crate::{Addr, Memory, Result, ValueType};

/// The most values listed for one object.
const VALUES_MAX: usize = 4096;
/// The most characters of a string that are read, enough to recognise it.
const TEXT_MAX: u64 = 64;
/// The most bytes shown of a value whose type can't be told.
const UNKNOWN_MAX: u64 = 16;

/// How an array keeps its items.
pub(super) struct Items {
    pub kind: Kind,
    /// Bytes from one item to the next.
    pub stride: u64,
    /// Where the number of items is, counted from the object.
    pub len_at: u64,
    /// Where the first item is, counted from the object.
    pub start: u64,
}

/// One value inside an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    /// Its name as the source would write it, such as `pos.x` or `[2]`.
    pub name: String,
    /// The distance from the object.
    pub offset: u64,
    pub size: u64,
    pub kind: Kind,
}

/// What a reference leads to.
pub(crate) enum Target {
    /// A string and its start.
    Text(String),
    /// An object of the class with this name.
    Object(String),
}

impl Managed {
    /// Returns the class's name and the values in the first `len` bytes of the objects at `at`, by their offset.
    ///
    /// Returns `None` unless all of them are objects of the same class.
    pub(crate) fn values(
        &self,
        mem: &impl Memory,
        at: &[Addr],
        len: u64,
    ) -> Result<Option<(String, Vec<Slot>)>> {
        let Some(&first) = at.first() else {
            return Ok(None);
        };
        let Some(class) = self.class_of(mem, first)? else {
            return Ok(None);
        };
        for &other in at {
            if self.class_of(mem, other)? != Some(class) {
                return Ok(None);
            }
        }
        let mut found = Values {
            slots: Vec::new(),
            pointer: mem.width().bytes() as u64,
        };
        if on!(self, r => r.is_string(mem, class))? {
            let start = self.header(mem);
            found.push("length", start, Kind::Number(ValueType::I32));
            // Several strings are compared as far as the shortest one goes.
            let count = shortest(mem, at, start)?.min(TEXT_MAX);
            let fits = len.saturating_sub(start + 4) / 2;
            found.push("text", start + 4, Kind::Char);
            found.slots[1].size = 2 * count.min(fits);
        } else if let Some(items) = on!(self, r => r.items(mem, class))? {
            found.push("length", items.len_at, Kind::Number(ValueType::I32));
            // Several arrays are compared as far as the shortest one goes.
            for i in 0..shortest(mem, at, items.len_at)? {
                let offset = items.start + i * items.stride;
                if items.stride == 0 || offset >= len || found.slots.len() >= VALUES_MAX {
                    break;
                }
                self.expand(mem, &format!("[{i}]"), items.kind, offset, &mut found, 0)?;
            }
        } else {
            let start = self.header(mem);
            for field in self.instance_fields(mem, class)? {
                if let Place::Object(offset) = field.place {
                    self.expand(mem, &field.name, field.kind, start + offset, &mut found, 0)?;
                }
            }
        }
        let end = present(on!(self, r => r.size(mem, class)))?.unwrap_or(0);
        let mut slots = found.sized(end);
        slots.retain(|slot| slot.size > 0 && slot.offset + slot.size <= len);
        Ok(Some((self.class_name(mem, class)?, slots)))
    }

    /// Returns what the reference to `at` leads to, or `None` when no object is there.
    pub(crate) fn target(&self, mem: &impl Memory, at: Addr) -> Result<Option<Target>> {
        let Some(class) = self.class_of(mem, at)? else {
            return Ok(None);
        };
        if !on!(self, r => r.is_string(mem, class))? {
            return self
                .class_name(mem, class)
                .map(|name| Some(Target::Object(name)));
        }
        let start = at + self.header(mem);
        let read = || {
            let count = u64::from(mem.read::<u32>(start)?);
            let units = mem.read_vec::<u16>(start + 4, count.min(TEXT_MAX) as usize)?;
            let mut text = String::from_utf16_lossy(&units);
            if count > TEXT_MAX {
                text.push_str("...");
            }
            Ok(Target::Text(text))
        };
        present(read())
    }

    /// Returns the name of `class`, where an array is named after its items.
    fn class_name(&self, mem: &impl Memory, class: Addr) -> Result<String> {
        Ok(present(on!(self, r => r.name(mem, class)))?.unwrap_or_default())
    }

    /// Returns the fields of an object of `class`, those of its base classes first.
    fn instance_fields(&self, mem: &impl Memory, class: Addr) -> Result<Vec<Field>> {
        let (mut found, mut next) = (Vec::new(), Some(class));
        for _ in 0..DEPTH_MAX {
            let Some(class) = next else { break };
            let fields = present(on!(self, r => r.fields(mem, class)))?.unwrap_or_default();
            let own = fields
                .into_iter()
                .filter(|f| matches!(f.place, Place::Object(_)));
            found.splice(..0, own);
            next = present(self.parent(mem, class))?.flatten();
        }
        Ok(found)
    }

    /// Adds the value called `name` to `found`, and for a struct each of its fields.
    fn expand(
        &self,
        mem: &impl Memory,
        name: &str,
        kind: Kind,
        offset: u64,
        found: &mut Values,
        depth: usize,
    ) -> Result<()> {
        if found.slots.len() >= VALUES_MAX {
            return Ok(());
        }
        let Kind::Struct(class) = kind else {
            found.push(name, offset, kind);
            return Ok(());
        };
        let fields = match depth < DEPTH_MAX {
            true => self.instance_fields(mem, class)?,
            false => Vec::new(),
        };
        if fields.is_empty() {
            found.push(name, offset, Kind::Unknown);
        }
        for field in &fields {
            // An enum is a struct around its number.
            let name = match field.name.as_str() {
                "value__" => name.to_owned(),
                inner => format!("{name}.{inner}"),
            };
            if let Place::Object(inner) = field.place {
                self.expand(mem, &name, field.kind, offset + inner, found, depth + 1)?;
            }
        }
        Ok(())
    }
}

/// The values of an object, as far as they are found.
struct Values {
    slots: Vec<Slot>,
    /// The size of a pointer.
    pointer: u64,
}

impl Values {
    fn push(&mut self, name: &str, offset: u64, kind: Kind) {
        let size = match kind {
            Kind::Number(ty) => ty.size() as u64,
            Kind::Bool => 1,
            Kind::Char => 2,
            Kind::Pointer | Kind::Reference => self.pointer,
            Kind::Struct(_) | Kind::Unknown => 0,
        };
        self.slots.push(Slot {
            name: name.to_owned(),
            offset,
            size,
            kind,
        });
    }

    /// Returns the values by their offset, where unknown ones reach up to the next one or `end`.
    fn sized(mut self, end: u64) -> Vec<Slot> {
        self.slots.sort_by_key(|slot| slot.offset);
        let mut next = end;
        for slot in self.slots.iter_mut().rev() {
            if slot.kind == Kind::Unknown {
                slot.size = next.saturating_sub(slot.offset).min(UNKNOWN_MAX);
            }
            next = slot.offset;
        }
        self.slots
    }
}

/// Returns the smallest of the lengths that the objects at `at` keep at `offset`.
fn shortest(mem: &impl Memory, at: &[Addr], offset: u64) -> Result<u64> {
    let mut least = u64::from(u32::MAX);
    for &at in at {
        let len = present(mem.read::<u32>(at + offset))?;
        least = least.min(len.unwrap_or(0).into());
    }
    Ok(least)
}
