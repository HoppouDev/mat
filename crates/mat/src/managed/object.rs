//! What an object holds: its fields with those of its structs, the text of a string, and the items of an array.

use std::collections::HashSet;

use super::{DEPTH_MAX, Field, Kind, Managed, Place, Runtime, on};
use crate::pieces::on_all_cores;
use crate::search::refs;
use crate::symbols::no_symbol;
use crate::types::present;
use crate::{Addr, Error, Map, Memory, Region, Result, SearchOptions, ValueType};

/// The most values listed for one object.
const VALUES_MAX: usize = 4096;
/// The most characters of a string that are read, enough to recognise it.
const TEXT_MAX: u64 = 64;
/// The most bytes shown of a value whose type can't be told.
const UNKNOWN_MAX: u64 = 16;

/// Objects that one thread checks before it takes more.
const OBJECTS_PER_THREAD: usize = 1024;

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

/// Whether an object is where something starts like one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Trust {
    No,
    /// Nothing speaks against it.
    Maybe,
    Yes,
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
        let mut found = Values::new(mem);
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

    /// Returns the address and name of each reference in the value called `name` at `at`, which may be a struct.
    pub(super) fn references(
        &self,
        mem: &impl Memory,
        name: &str,
        kind: Kind,
        at: Addr,
    ) -> Result<Vec<(Addr, String)>> {
        let mut found = Values::new(mem);
        self.expand(mem, name, kind, at.get(), &mut found, 0)?;
        let references = (found.slots.into_iter()).filter(|slot| slot.kind == Kind::Reference);
        Ok(references.map(|s| (Addr::new(s.offset), s.name)).collect())
    }

    /// Returns the objects of the class `name` of `assembly` in the memory that `opts` asks for.
    fn objects(
        &self,
        mem: &impl Memory,
        map: &Map,
        assembly: &str,
        name: &str,
        opts: &SearchOptions<'_>,
    ) -> Result<Vec<Addr>> {
        let Some((class, _, None)) = self.split(mem, assembly, name)? else {
            return Err(match self.has(assembly) {
                true => no_symbol(assembly, name),
                false => Error::NoModule(assembly.to_owned()),
            });
        };
        let Some(start) = on!(self, r => r.start_of(mem, class))? else {
            let e = format!("the program has not used {name} yet");
            return Err(Error::NoObject(e));
        };
        let mut found = Values::new(mem);
        for field in self.instance_fields(mem, class)? {
            if let Place::Object(offset) = field.place {
                let offset = self.header(mem) + offset;
                self.expand(mem, "", field.kind, offset, &mut found, 0)?;
            }
        }
        let is_reference = |slot: &&Slot| slot.kind == Kind::Reference;
        let references: Vec<u64> = (found.slots.iter().filter(is_reference))
            .map(|slot| slot.offset)
            .collect();
        let elsewhere = self.regions_without_objects(mem, map)?;
        let may_hold = |at: &Addr| {
            let region = map.region_at(*at);
            region.is_some_and(|r| !elsewhere.contains(&r.start))
        };
        let hits: Vec<Addr> = (refs(mem, start, 0, opts)?.into_iter())
            .map(|(at, _)| at)
            .filter(may_hold)
            .collect();
        let parts: Vec<&[Addr]> = hits.chunks(OBJECTS_PER_THREAD).collect();
        // Many objects share a class, so the ones that were checked are kept.
        let kept = on_all_cores(&parts, HashSet::new, |known, part| {
            let mut kept = Vec::new();
            for &at in *part {
                let trust = present(on!(self, r => r.trust(mem, at)))?.unwrap_or(Trust::No);
                if trust != Trust::No && self.refers_to_objects(mem, at, &references, known)? {
                    kept.push((at, trust));
                }
            }
            Ok(kept)
        })?
        .concat();
        // What could be an object is one where others certainly are.
        let region_of = |at: Addr| map.region_at(at).map(|r| r.start);
        let sure = kept.iter().filter(|(_, trust)| *trust == Trust::Yes);
        let mut sure: HashSet<_> = sure.map(|(at, _)| region_of(*at)).collect();
        sure.extend(self.known_objects(mem)?.into_iter().map(region_of));
        let kept = kept.into_iter().map(|(at, _)| at);
        Ok(kept.filter(|at| sure.contains(&region_of(*at))).collect())
    }

    /// Returns the objects that static fields refer to.
    fn known_objects(&self, mem: &impl Memory) -> Result<Vec<Addr>> {
        let mut found = Vec::new();
        for (at, ..) in self.roots(mem)? {
            let object = present(mem.read_ptr(at))?.unwrap_or_default();
            if self.class_of(mem, object)?.is_some() {
                found.push(object);
            }
        }
        Ok(found)
    }

    /// Returns the starts of the regions where a pointer to a class belongs to no object.
    ///
    /// The runtime's own data about classes is full of them, as are stacks and code.
    fn regions_without_objects(&self, mem: &impl Memory, map: &Map) -> Result<HashSet<Addr>> {
        let region_of = |at: Addr| map.region_at(at).map(|r| r.start);
        let is_other = |r: &&Region| r.executable || r.shared || r.name.starts_with('[');
        let mut found: HashSet<Addr> = (map.regions().iter().filter(is_other))
            .map(|r| r.start)
            .collect();
        for assembly in &self.assemblies {
            found.extend(region_of(assembly.at));
            for &class in self.classes_of(mem, assembly)?.values() {
                let data = present(on!(self, r => r.data_of(mem, class)))?;
                found.extend(data.into_iter().flatten().filter_map(region_of));
            }
        }
        // Neighbouring regions can count as one, so one that is known to hold objects stays.
        for object in self.known_objects(mem)? {
            if let Some(region) = region_of(object) {
                found.remove(&region);
            }
        }
        Ok(found)
    }

    /// Returns whether each reference in the object at `at` is null or leads to an object.
    fn refers_to_objects(
        &self,
        mem: &impl Memory,
        at: Addr,
        references: &[u64],
        known: &mut HashSet<Addr>,
    ) -> Result<bool> {
        for &offset in references {
            let Some(to) = present(mem.read_ptr(at + offset))? else {
                return Ok(false);
            };
            if to == Addr::default() {
                continue;
            }
            let Some(start) = present(mem.read_ptr(to))? else {
                return Ok(false);
            };
            if !known.contains(&start) {
                if self.class_of(mem, to)?.is_none() {
                    return Ok(false);
                }
                known.insert(start);
            }
        }
        Ok(true)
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

/// Returns the objects of a class that a Mono or .NET program has in memory, by address.
///
/// Objects of classes that derive from it don't count.
/// Those that the program no longer uses are listed until its garbage collector reuses their memory.
///
/// # Errors
///
/// Returns [`Error::NoModule`] or [`Error::NoSymbol`] unless `assembly` is loaded and has the class, [`Error::NoObject`] while the program has not used it, [`Error::Invalid`] when the program's runtime can't be read, [`Error::TooMany`], [`Error::Cancelled`], or a fatal error when the target is out of reach.
pub fn objects(
    mem: &impl Memory,
    map: &Map,
    assembly: &str,
    class: &str,
    opts: &SearchOptions<'_>,
) -> Result<Vec<Addr>> {
    match map.managed(mem)? {
        Some(managed) => managed.objects(mem, map, assembly, class, opts),
        None => Err(Error::NoModule(assembly.to_owned())),
    }
}

/// The values of an object, as far as they are found.
struct Values {
    slots: Vec<Slot>,
    /// The size of a pointer.
    pointer: u64,
}

impl Values {
    fn new(mem: &impl Memory) -> Self {
        Values {
            slots: Vec::new(),
            pointer: mem.width().bytes() as u64,
        }
    }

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
