//! Reads the classes of .NET 9 and later, with the layout of its structs from the runtime's own description.
//!
//! The description grew with each version, so what .NET 9 leaves out is told by its distance to a neighbour.
//! `p` stands for the size of a pointer.

use std::collections::HashMap;

use super::descriptor::Descriptor;
use super::metadata::{Metadata, StructType};
use super::object::{Items, Trust};
use super::{DEPTH_MAX, Field, Kind, Place, source_name};
use crate::image::{part, u32_at};
use crate::{Addr, Memory, Result};

/// The parts of the description that must follow the rules used here.
const CONTRACTS: [&str; 4] = ["EcmaMetadata", "Loader", "Object", "RuntimeTypeSystem"];
/// The most assemblies a list may have before it counts as damaged.
const ASSEMBLIES_MAX: u64 = 1 << 14;
/// The most rows a table of classes may have before it counts as damaged.
const ROWS_MAX: u64 = 1 << 24;
/// Bytes of an application domain that are searched for its assemblies, more than any version has before them.
const DOMAIN_LEN: usize = 0x800;
/// How many assemblies each part of the list has room for, which marks the list where nothing names it.
const LIST_BLOCK: u64 = 5;
/// Bytes of a field's description.
const FIELD_LEN: usize = 16;

/// Bits of a field's description: its row, and what kind of static field it is.
const FIELD_ROW: u64 = 0x00ff_ffff;
const STATIC: u64 = 1 << 24;
const THREAD_STATIC: u64 = 1 << 25;
const IN_IMAGE: u64 = 1 << 26;
/// The bits of its offset, of which the highest values have a special meaning.
const FIELD_OFFSET: u64 = (1 << 27) - 1;
const FIELD_OFFSET_MAX: u64 = 0x7ff_ff00;
/// Bits of a class's first flags: whether its objects have items, their size, and which of two kinds of arrays it is.
const HAS_ITEMS: u32 = 1 << 31;
const ITEM_SIZE: u32 = 0xffff;
const KIND: u32 = 0x000e_0000;
const ARRAY: u32 = 0x0008_0000;
const LIST: u32 = 0x000a_0000;
/// The element code of a struct.
const STRUCT: u8 = 0x11;
/// The bit of a class's second flags that says it has static fields.
const HAS_STATICS: u64 = 0x2;

/// The layout of a .NET runtime, as offsets into its structs.
#[derive(Debug)]
struct Layout {
    /// The size of a pointer.
    p: u64,
    /// The first flags, which hold the size of an array's items.
    items: u64,
    base_size: u64,
    flags: u64,
    /// The class's shared part, or the class that has it.
    shared: u64,
    module: u64,
    parent: u64,
    /// The data that changes while the program runs, which static data comes before.
    auxiliary: u64,
    /// The classes a generic class is made for, or that of an array's items.
    arguments: u64,
    /// The class that a shared part belongs to.
    shared_class: u64,
    /// The element code of the class.
    element: u64,
    fields: u64,
    module_assembly: u64,
    module_image: u64,
    own_classes: u64,
    other_classes: u64,
}

impl Layout {
    fn of(d: &Descriptor, p: u64) -> Option<Self> {
        let class = |field| d.offset("MethodTable", field);
        let module = |field| d.offset("Module", field);
        let shared_class = d.offset("EEClass", "MethodTable")?;
        Some(Layout {
            p,
            items: class("MTFlags")?,
            base_size: class("BaseSize")?,
            flags: class("MTFlags2")?,
            shared: class("EEClassOrCanonMT")?,
            module: class("Module")?,
            parent: class("ParentMethodTable")?,
            auxiliary: class("AuxiliaryData").or_else(|| Some(class("Module")? + p))?,
            arguments: class("PerInstInfo")?,
            shared_class,
            element: d.offset("EEClass", "InternalCorElementType")?,
            fields: d
                .offset("EEClass", "FieldDescList")
                .unwrap_or(shared_class + p),
            module_assembly: module("Assembly")?,
            module_image: module("Base")?,
            own_classes: module("TypeDefToMethodTableMap")?,
            other_classes: module("TypeRefToMethodTableMap")?,
        })
    }
}

/// A .NET runtime and the metadata of its loaded modules.
#[derive(Debug)]
pub(super) struct Net {
    layout: Layout,
    modules: HashMap<Addr, Metadata>,
    /// The class of strings.
    string: Addr,
    /// The class of what the garbage collector fills gaps with.
    gap: Addr,
}

impl Net {
    /// Reads the layout from the description at `at`, or gives `None` unless all of it is known.
    pub(super) fn find(mem: &impl Memory, at: Addr) -> Result<Option<Self>> {
        let Some(d) = Descriptor::read(mem, at)?.filter(|d| d.has_contracts(&CONTRACTS)) else {
            return Ok(None);
        };
        let Some(layout) = Layout::of(&d, mem.width().bytes() as u64) else {
            return Ok(None);
        };
        let (Some(domain), Some(object), Some(string), Some(gap)) = (
            d.global("AppDomain"),
            d.global("ObjectMethodTable"),
            d.global("StringMethodTable"),
            d.global("FreeObjectMethodTable"),
        ) else {
            return Ok(None);
        };
        let mut net = Net {
            layout,
            modules: HashMap::new(),
            string: mem.read_ptr(string)?,
            gap: mem.read_ptr(gap)?,
        };
        for module in net.loaded(mem, &d, mem.read_ptr(domain)?)? {
            let base = mem.read_ptr(module + net.layout.module_image)?;
            if let Some(metadata) = Metadata::read(mem, base)? {
                net.modules.insert(module, metadata);
            }
        }
        // Everything has to fit together before one class has the name it must have.
        let name = net.name(mem, mem.read_ptr(object)?)?;
        Ok((name == "System.Object").then_some(net))
    }

    /// Returns the modules of the assemblies in the application domain at `domain`.
    fn loaded(&self, mem: &impl Memory, d: &Descriptor, domain: Addr) -> Result<Vec<Addr>> {
        let p = self.layout.p;
        let module = d.offset("Assembly", "Module").unwrap_or(2 * p);
        let list = |name| d.offset("AppDomain", name);
        if let Some(at) = list("AssemblyList") {
            return self.listed(mem, domain + at, module, false);
        }
        if let Some(at) = list("DomainAssemblyList") {
            return self.listed(mem, domain + at, module, true);
        }
        // .NET 9 does not say where the list is, but nothing else leads to modules that point back.
        let start = part(mem, domain, DOMAIN_LEN)?.unwrap_or_default();
        for i in 0..start.len() / p as usize {
            let count = u32_at(&start, i * p as usize);
            if (1..ASSEMBLIES_MAX).contains(&count) {
                let at = domain + i as u64 * p;
                let found = super::present(self.listed(mem, at, module, true))?;
                if let Some(found) = found.filter(|found| !found.is_empty()) {
                    return Ok(found);
                }
            }
        }
        Ok(Vec::new())
    }

    /// Returns the modules of the assemblies in the list at `at`, and none when it is no such list.
    ///
    /// Up to .NET 10 its items lead to the assemblies, and later they are the assemblies.
    fn listed(
        &self,
        mem: &impl Memory,
        at: Addr,
        module: u64,
        is_behind: bool,
    ) -> Result<Vec<Addr>> {
        let p = self.layout.p;
        let count = u64::from(mem.read::<u32>(at)?);
        let mut block = at + p;
        let (mut found, mut seen) = (Vec::new(), 0);
        while seen < count && count <= ASSEMBLIES_MAX && block != Addr::default() {
            let len = u64::from(mem.read::<u32>(block + p)?);
            if seen == 0 && len != LIST_BLOCK || len == 0 || len > ASSEMBLIES_MAX {
                break;
            }
            let items = len.min(count - seen);
            for i in 0..items {
                let mut assembly = mem.read_ptr(block + (2 + i) * p)?;
                if assembly == Addr::default() {
                    continue;
                }
                if is_behind {
                    assembly = mem.read_ptr(assembly)?;
                }
                let module = mem.read_ptr(assembly + module)?;
                // One that is still loading has none yet.
                let owner = super::present(mem.read_ptr(module + self.layout.module_assembly))?;
                if owner == Some(assembly) {
                    found.push(module);
                }
            }
            seen += items;
            block = mem.read_ptr(block)?;
        }
        Ok(found)
    }

    /// Returns the name and the module of each loaded assembly.
    #[expect(clippy::unnecessary_wraps, reason = "the other runtime can fail here")]
    pub(super) fn assemblies(&self, _: &impl Memory) -> Result<Vec<(String, Addr)>> {
        let named = |(&at, m): (&Addr, &Metadata)| Some((m.assembly()?, at));
        Ok(self.modules.iter().filter_map(named).collect())
    }

    /// Returns the loaded classes that `module` declares.
    pub(super) fn classes(&self, mem: &impl Memory, module: Addr) -> Result<Vec<Addr>> {
        let mut found = Vec::new();
        self.each_block(
            mem,
            module + self.layout.own_classes,
            |start, count, mask| {
                let Some(slots) = part(mem, start, (count * self.layout.p) as usize)? else {
                    return Ok(true);
                };
                for slot in slots.chunks_exact(self.layout.p as usize) {
                    let class = Addr::new(mem.width().decode(slot).get() & mask);
                    if class != Addr::default() {
                        found.push(class);
                    }
                }
                Ok(true)
            },
        )?;
        Ok(found)
    }

    /// Returns the class in the row `row` of the table at `table`.
    fn class_at(&self, mem: &impl Memory, table: Addr, row: u64) -> Result<Option<Addr>> {
        let (mut left, mut found) = (row, None);
        self.each_block(mem, table, |start, count, mask| {
            if left >= count {
                left -= count;
                return Ok(true);
            }
            let class = mem.read_ptr(start + left * self.layout.p)?.get() & mask;
            found = (class != 0).then_some(Addr::new(class));
            Ok(false)
        })?;
        Ok(found)
    }

    /// Calls `f` with the address, length and address bits of each part of the table at `at`, until it returns `false`.
    fn each_block(
        &self,
        mem: &impl Memory,
        at: Addr,
        mut f: impl FnMut(Addr, u64, u64) -> Result<bool>,
    ) -> Result<()> {
        let p = self.layout.p;
        let (mut at, mut rows) = (at, 0);
        // An empty table has a part without rows, so the parts are counted too.
        for _ in 0..ASSEMBLIES_MAX {
            let count = u64::from(mem.read::<u32>(at + 2 * p)?);
            rows += count;
            // The lowest bits of a slot are flags.
            let mask = !mem.read_ptr(at + 3 * p)?.get();
            if rows > ROWS_MAX || !f(mem.read_ptr(at + p)?, count, mask)? {
                break;
            }
            at = mem.read_ptr(at)?;
            if at == Addr::default() {
                break;
            }
        }
        Ok(())
    }

    /// Returns the class that `class` shares its description with, and where that is.
    fn shared(&self, mem: &impl Memory, class: Addr) -> Result<(Addr, Addr)> {
        let mut owner = class;
        let mut shared = mem.read_ptr(class + self.layout.shared)?.get();
        // The lowest bit marks one that uses the description of another.
        if shared & 1 != 0 {
            owner = Addr::new(shared & !1);
            shared = mem.read_ptr(owner + self.layout.shared)?.get();
        }
        Ok((owner, Addr::new(shared)))
    }

    /// Returns the metadata of the module that declares `class`, and the class's row there.
    fn declared(&self, mem: &impl Memory, class: Addr) -> Result<Option<(Addr, &Metadata, usize)>> {
        let module = mem.read_ptr(class + self.layout.module)?;
        let row = mem.read::<u32>(class + self.layout.flags)? >> 8;
        let metadata = self.modules.get(&module);
        Ok(metadata.map(|m| (module, m, row as usize)))
    }

    /// Returns the name with the namespace and the outer classes.
    pub(super) fn name(&self, mem: &impl Memory, class: Addr) -> Result<String> {
        let (mut class, mut arrays) = (class, 0);
        // An array has no name of its own.
        while let Some(item) = self.item_of(mem, class)?.filter(|_| arrays < DEPTH_MAX) {
            class = item;
            arrays += 1;
        }
        let declared = self.declared(mem, class)?;
        let name = declared.and_then(|(_, m, row)| m.class_name(row));
        Ok(name.unwrap_or_default() + &"[]".repeat(arrays))
    }

    /// Returns the class of the items of an array of `class`, or `None` when that is no class of arrays.
    fn item_of(&self, mem: &impl Memory, class: Addr) -> Result<Option<Addr>> {
        let flags = mem.read::<u32>(class + self.layout.items)?;
        let is_array = flags & HAS_ITEMS != 0 && [ARRAY, LIST].contains(&(flags & KIND));
        Ok(match is_array {
            true => Some(mem.read_ptr(class + self.layout.arguments)?),
            false => None,
        })
    }

    /// Returns where the runtime keeps its data about `class`.
    pub(super) fn data_of(&self, mem: &impl Memory, class: Addr) -> Result<[Addr; 2]> {
        Ok([class, self.shared(mem, class)?.1])
    }

    /// Returns whether an object is at `at`, which starts like one.
    pub(super) fn trust(&self, mem: &impl Memory, at: Addr) -> Result<Trust> {
        let p = self.layout.p;
        // The lock before it takes four bytes, and the four before that are unused in 64-bit programs.
        if p == 8 && mem.read::<u32>(at.get().wrapping_sub(p))? != 0 {
            return Ok(Trust::No);
        }
        let class = Addr::new(mem.read_ptr(at)?.get() & !7);
        let mut size = self.size(mem, class)? + p;
        let flags = mem.read::<u32>(class + self.layout.items)?;
        if flags & HAS_ITEMS != 0 {
            size += u64::from(mem.read::<u32>(at + p)?) * u64::from(flags & ITEM_SIZE);
        }
        // Objects follow each other without gaps, except where new ones will go, which is zeros.
        let next = at + size.next_multiple_of(p);
        let Some(start) = super::present(mem.read_ptr(next))? else {
            return Ok(Trust::Maybe);
        };
        if start == Addr::default() {
            return Ok(Trust::Maybe);
        }
        if start.get() & !7 == self.gap.get() {
            return Ok(Trust::Yes);
        }
        Ok(match super::present(self.class_of(mem, next))?.flatten() {
            Some(_) => Trust::Yes,
            None => Trust::No,
        })
    }

    /// Returns whether the objects of `class` are strings.
    #[expect(clippy::unnecessary_wraps, reason = "the other runtime can fail here")]
    pub(super) fn is_string(&self, _: &impl Memory, class: Addr) -> Result<bool> {
        Ok(class == self.string)
    }

    /// Returns how the arrays of `class` keep their items, or `None` when it is no class of arrays.
    pub(super) fn items(&self, mem: &impl Memory, class: Addr) -> Result<Option<Items>> {
        let Some(item) = self.item_of(mem, class)? else {
            return Ok(None);
        };
        let stride = mem.read::<u32>(class + self.layout.items)? & ITEM_SIZE;
        // Pointers and such have a description of another form, which the second bit marks.
        let kind = if item.get() & 2 != 0 {
            Kind::Unknown
        } else {
            let (_, shared) = self.shared(mem, item)?;
            match mem.read::<u8>(shared + self.layout.element)? {
                STRUCT => Kind::Struct(item),
                code => Kind::of_element(code, mem.width()),
            }
        };
        Ok(Some(Items {
            kind,
            stride: stride.into(),
            len_at: self.layout.p,
            start: self.size(mem, class)?,
        }))
    }

    pub(super) fn parent(&self, mem: &impl Memory, class: Addr) -> Result<Option<Addr>> {
        let parent = mem.read_ptr(class + self.layout.parent)?;
        Ok((parent != Addr::default()).then_some(parent))
    }

    pub(super) fn size(&self, mem: &impl Memory, class: Addr) -> Result<u64> {
        // The runtime counts the lock before the object too.
        let size = u64::from(mem.read::<u32>(class + self.layout.base_size)?);
        Ok(size.saturating_sub(self.layout.p))
    }

    /// Returns the pointers before an object's first field: its class.
    pub(super) fn header(&self) -> u64 {
        1
    }

    /// Returns what the objects of `class` start with, which is the class itself.
    #[expect(clippy::unnecessary_wraps, reason = "the other runtime can fail here")]
    pub(super) fn start_of(&self, _: &impl Memory, class: Addr) -> Result<Option<Addr>> {
        Ok(Some(class))
    }

    /// Returns the class of the object at `object`, when its parts point at each other.
    pub(super) fn class_of(&self, mem: &impl Memory, object: Addr) -> Result<Option<Addr>> {
        // The garbage collector marks objects in the lowest bits.
        let class = Addr::new(mem.read_ptr(object)?.get() & !7);
        let (owner, shared) = self.shared(mem, class)?;
        let is_class = mem.read_ptr(shared + self.layout.shared_class)? == owner
            && self.declared(mem, class)?.is_some();
        Ok(is_class.then_some(class))
    }

    /// Returns the fields that `class` itself declares, without constants and those of each thread.
    pub(super) fn fields(&self, mem: &impl Memory, class: Addr) -> Result<Vec<Field>> {
        let Some((module, metadata, row)) = self.declared(mem, class)? else {
            return Ok(Vec::new());
        };
        let (owner, shared) = self.shared(mem, class)?;
        let count = metadata.field_count(row).unwrap_or(0);
        let start = mem.read_ptr(shared + self.layout.fields)?;
        if count == 0 || start == Addr::default() {
            return Ok(Vec::new());
        }
        let bases = self.static_data(mem, class)?;
        let all = mem.read_bytes(start, count * FIELD_LEN)?;
        let mut found = Vec::new();
        for field in all.as_chunks::<FIELD_LEN>().0 {
            if mem.width().decode(field) != owner {
                break;
            }
            let at = self.layout.p as usize;
            let (what, place) = (u32_at(field, at), u32_at(field, at + 4));
            let row = (what & FIELD_ROW) as usize;
            let (offset, code) = (place & FIELD_OFFSET, (place >> 27) as u8);
            if what & (THREAD_STATIC | IN_IMAGE) != 0 || offset > FIELD_OFFSET_MAX {
                continue;
            }
            let kind = match code {
                STRUCT => match metadata.field_struct(row) {
                    Some(ty) => self.struct_kind(mem, module, ty)?,
                    None => Kind::Unknown,
                },
                code => Kind::of_element(code, mem.width()),
            };
            let place = match what & STATIC {
                0 => Place::Object(offset),
                _ => Place::Static(self.static_field(mem, bases, code, offset)?),
            };
            let Some(name) = metadata.field_name(row) else {
                continue;
            };
            found.push(Field {
                name: source_name(&name).to_owned(),
                kind,
                place,
            });
        }
        Ok(found)
    }

    /// Returns the kind of a field that holds the struct `ty`, as `module` names it.
    fn struct_kind(&self, mem: &impl Memory, module: Addr, ty: StructType) -> Result<Kind> {
        let (table, row) = match ty {
            StructType::Own(row) => (self.layout.own_classes, row),
            StructType::Other(row) => (self.layout.other_classes, row),
        };
        let class = self.class_at(mem, module + table, row.into())?;
        Ok(class.map_or(Kind::Unknown, Kind::Struct))
    }

    /// Returns where the static fields of `class` start, first those the garbage collector follows.
    fn static_data(&self, mem: &impl Memory, class: Addr) -> Result<[Addr; 2]> {
        let flags = u64::from(mem.read::<u32>(class + self.layout.flags)?);
        if flags & HAS_STATICS == 0 {
            return Ok([Addr::default(); 2]);
        }
        let end = mem.read_ptr(class + self.layout.auxiliary)?.get();
        // Three pointers come right before the data: both starts, and the class itself.
        let base = |i: u64| {
            let at = end.wrapping_sub(i * self.layout.p);
            Ok::<_, crate::Error>(mem.read_ptr(at)?.get() & !1)
        };
        Ok([Addr::new(base(3)?), Addr::new(base(2)?)])
    }

    /// Returns where a static field is, once the program has used its class.
    fn static_field(
        &self,
        mem: &impl Memory,
        [objects, numbers]: [Addr; 2],
        code: u8,
        offset: u64,
    ) -> Result<Option<Addr>> {
        let base = match code {
            STRUCT | 0x12 => objects,
            _ => numbers,
        };
        if base == Addr::default() {
            return Ok(None);
        }
        if code != STRUCT {
            return Ok(Some(base + offset));
        }
        // A struct is kept in an object of its own.
        let object = mem.read_ptr(base + offset)?;
        Ok((object != Addr::default()).then(|| object + self.header() * self.layout.p))
    }
}
