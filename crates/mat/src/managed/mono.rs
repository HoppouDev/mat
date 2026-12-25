//! Reads the classes of a Mono runtime, with the layout of its structs taken from its own accessors.
//!
//! Members that have no accessor lie at the same distance from one that has, in every version so far.
//! `p` stands for the size of a pointer.

use std::collections::HashMap;

use super::accessor::{Argument, Function};
use super::object::{Items, Trust};
use super::{DEPTH_MAX, Field, Kind, NAME_MAX, Place, source_name};
use crate::image::{part, u16_at, u32_at};
use crate::{Addr, Memory, Module, Result, Width};

/// The functions whose code tells the layout.
pub(super) const EXPORTS: [&str; 8] = [
    "mono_assembly_foreach",
    "mono_class_get_image",
    "mono_class_get_type",
    "mono_class_num_fields",
    "mono_get_corlib",
    "mono_image_get_assembly",
    "mono_image_get_name",
    "mono_vtable_get_static_field_data",
];
/// The most assemblies a list may have before it counts as damaged.
const ASSEMBLIES_MAX: usize = 1 << 14;
/// The most classes one image may have before its table counts as damaged.
const CLASSES_MAX: u64 = 1 << 20;
/// The most fields one class may have.
const FIELDS_MAX: u64 = 1 << 16;
/// The most domains a class is looked up in.
const DOMAINS_MAX: u64 = 1 << 10;
/// The kind of a class made from a generic one, such as `List<int>`.
const GENERIC_INSTANCE: u8 = 3;

/// The type of strings.
const STRING: u8 = 0x0e;

/// Bits of a field's attributes.
const STATIC: u64 = 0x10;
const LITERAL: u64 = 0x40;

/// Where a class's static fields are.
#[derive(Clone, Copy, Debug)]
enum Statics {
    /// Behind a pointer at this offset in the vtable.
    Behind(u64),
    /// Behind the last item of the vtable, by the offsets of its length in the class and of its first item.
    Last(u64, u64),
}

/// The layout of a Mono runtime, as offsets into its structs.
#[derive(Debug)]
pub(super) struct Mono {
    /// The size of a pointer.
    p: u64,
    /// The global with the list of assemblies.
    assemblies: Addr,
    /// The image of an assembly.
    assembly_image: u64,
    /// The name of an image's assembly.
    image_name: u64,
    /// The table of an image's classes.
    class_cache: u64,
    /// The next class in the same bucket of that table.
    next_class: u64,
    /// The image of a class, which its names and its relatives surround.
    class_image: u64,
    /// The type of a class, which its fields come before.
    class_type: u64,
    field_count: u64,
    /// Whether only some kinds of classes have the number of their fields, as in newer versions.
    is_by_kind: bool,
    /// The vtables of a class.
    runtime_info: u64,
    statics: Statics,
}

impl Mono {
    /// Reads the layout from the code of `exports`, or gives `None` unless all of it fits.
    pub(super) fn find(
        mem: &impl Memory,
        module: &Module,
        exports: &HashMap<&'static str, Addr>,
    ) -> Result<Option<Self>> {
        let is_elf = mem.read::<[u8; 4]>(module.base)? == *b"\x7fELF";
        let argument = match (mem.width(), is_elf) {
            (Width::W32, _) => Argument::Stack,
            (Width::W64, true) => Argument::Rdi,
            (Width::W64, false) => Argument::Rcx,
        };
        let function = |name: &str| match exports.get(name) {
            Some(&at) => Function::read(mem, at, argument),
            None => Ok(Function::default()),
        };
        let member = |name| Ok::<_, crate::Error>(function(name)?.member());
        let p = mem.width().bytes() as u64;
        let (Some(image_assembly), Some(image_name), Some(class_image), Some(class_type)) = (
            member("mono_image_get_assembly")?,
            member("mono_image_get_name")?,
            member("mono_class_get_image")?,
            function("mono_class_get_type")?.member_address(),
        ) else {
            return Ok(None);
        };
        let Some(corlib) = function("mono_get_corlib")?.global(mem)? else {
            return Ok(None);
        };
        let of_vtable = function("mono_vtable_get_static_field_data")?;
        let statics = match (of_vtable.item(), of_vtable.member()) {
            (Some((len, table)), _) => Statics::Last(len, table),
            (None, Some(at)) => Statics::Behind(at),
            (None, None) => return Ok(None),
        };
        let class_cache = image_assembly + 2 * p;
        let next = mem.read_ptr(corlib + class_cache + 2 * p)?;
        let Some(next_class) = Function::read(mem, next, argument)?.member_address() else {
            return Ok(None);
        };
        let assembly = mem.read_ptr(corlib + image_assembly)?;
        let Some(assembly_image) = find_word(mem, assembly, 64, corlib)? else {
            return Ok(None);
        };
        let mut mono = Mono {
            p,
            assemblies: Addr::default(),
            assembly_image,
            image_name,
            class_cache,
            next_class,
            class_image,
            class_type,
            field_count: 0,
            is_by_kind: false,
            runtime_info: 0,
            statics,
        };
        let foreach = function("mono_assembly_foreach")?;
        for &global in foreach.globals() {
            let listed = super::present(mono.listed(mem, global))?;
            if listed.is_some_and(|all| all.contains(&assembly)) {
                mono.assemblies = global;
                break;
            }
        }
        if mono.assemblies == Addr::default()
            || !mono.learn(mem, corlib, member("mono_class_num_fields")?)?
        {
            return Ok(None);
        }
        Ok(Some(mono))
    }

    /// Looks for the offsets that no accessor tells, on two classes that every program uses.
    ///
    /// Older versions have the number of fields at `counted`.
    fn learn(&mut self, mem: &impl Memory, corlib: Addr, counted: Option<u64>) -> Result<bool> {
        let (mut object, mut string) = (None, None);
        for class in self.classes(mem, corlib)? {
            match super::present(self.name(mem, class))?.as_deref() {
                Some("System.Object") => object = Some(class),
                Some("System.String") => string = Some(class),
                _ => {}
            }
        }
        let (Some(object), Some(string)) = (object, string) else {
            return Ok(false);
        };
        let mut has_vtables = false;
        for i in 2..=10 {
            self.runtime_info = self.class_type + i * self.p;
            has_vtables = super::present(self.start_of(mem, object))?
                .flatten()
                .is_some();
            if has_vtables {
                break;
            }
        }
        // The fields of a class follow each other, and each names the class.
        let start = mem.read_ptr(string + self.class_type - 4 * self.p)?;
        let mut count = 0;
        while count < FIELDS_MAX && mem.read_ptr(start + (4 * count + 2) * self.p)? == string {
            count += 1;
        }
        let newer = [self.next_class - self.p, self.next_class - 8];
        for at in newer.into_iter().chain(counted) {
            if count > 0 && u64::from(mem.read::<u32>(string + at)?) == count {
                self.field_count = at;
                self.is_by_kind = newer.contains(&at);
                return Ok(has_vtables);
            }
        }
        Ok(false)
    }

    /// Returns the assemblies in the list that `global` points at.
    fn listed(&self, mem: &impl Memory, global: Addr) -> Result<Vec<Addr>> {
        let (mut found, mut at) = (Vec::new(), mem.read_ptr(global)?);
        while at != Addr::default() && found.len() < ASSEMBLIES_MAX {
            found.push(mem.read_ptr(at)?);
            at = mem.read_ptr(at + self.p)?;
        }
        Ok(found)
    }

    /// Returns the name and the image of each loaded assembly.
    pub(super) fn assemblies(&self, mem: &impl Memory) -> Result<Vec<(String, Addr)>> {
        let mut found = Vec::new();
        for assembly in self.listed(mem, self.assemblies)? {
            let image = super::present(mem.read_ptr(assembly + self.assembly_image))?;
            let Some(image) = image.filter(|&image| image != Addr::default()) else {
                continue;
            };
            let name = mem.read_ptr(image + self.image_name);
            let name = name.and_then(|name| mem.read_text(name, NAME_MAX));
            if let Some(name) = super::present(name)? {
                found.push((name, image));
            }
        }
        Ok(found)
    }

    /// Returns the classes in the table of `image`.
    pub(super) fn classes(&self, mem: &impl Memory, image: Addr) -> Result<Vec<Addr>> {
        let table = image + self.class_cache;
        let counts = mem.read_bytes(table + 3 * self.p, 8)?;
        let (buckets, count) = (u32_at(&counts, 0), u32_at(&counts, 4));
        if buckets > CLASSES_MAX || count > CLASSES_MAX {
            return Ok(Vec::new());
        }
        let start = mem.read_ptr(table + (3 * self.p + 8).next_multiple_of(self.p))?;
        let buckets = mem.read_bytes(start, (buckets * self.p) as usize)?;
        let mut found = Vec::new();
        for bucket in buckets.chunks_exact(self.p as usize) {
            let mut class = mem.width().decode(bucket);
            // The program may add some while they are read, but a damaged list could go on forever.
            while class != Addr::default() && found.len() as u64 <= 2 * count {
                found.push(class);
                class = super::present(mem.read_ptr(class + self.next_class))?.unwrap_or_default();
            }
        }
        Ok(found)
    }

    /// Returns the pointer `slots` pointers after a class's image, or before it when negative.
    fn near_image(&self, mem: &impl Memory, class: Addr, slots: i64) -> Result<Addr> {
        let at = class.get().wrapping_add(self.class_image);
        mem.read_ptr(at.wrapping_add_signed(slots * self.p as i64))
    }

    /// Returns the name with the namespace and the outer classes.
    pub(super) fn name(&self, mem: &impl Memory, class: Addr) -> Result<String> {
        let (mut name, mut class) = (String::new(), class);
        for _ in 0..DEPTH_MAX {
            let own = mem.read_text(self.near_image(mem, class, 1)?, NAME_MAX)?;
            name = match name.as_str() {
                "" => own,
                inner => format!("{own}+{inner}"),
            };
            let outer = self.near_image(mem, class, -1)?;
            if outer == Addr::default() {
                break;
            }
            class = outer;
        }
        let space = mem.read_text(self.near_image(mem, class, 2)?, NAME_MAX)?;
        Ok(match space.as_str() {
            "" => name,
            space => format!("{space}.{name}"),
        })
    }

    pub(super) fn parent(&self, mem: &impl Memory, class: Addr) -> Result<Option<Addr>> {
        let parent = self.near_image(mem, class, -2)?;
        Ok((parent != Addr::default()).then_some(parent))
    }

    pub(super) fn size(&self, mem: &impl Memory, class: Addr) -> Result<u64> {
        Ok(mem.read::<u32>(class + 3 * self.p + 4)?.into())
    }

    /// Returns where the runtime keeps its data about `class`.
    pub(super) fn data_of(&self, mem: &impl Memory, class: Addr) -> Result<[Addr; 2]> {
        Ok([class, self.start_of(mem, class)?.unwrap_or(class)])
    }

    /// Returns whether an object is at `at`, which starts like one.
    ///
    /// Mono keeps objects apart from everything else, so where it is says enough.
    #[expect(clippy::unnecessary_wraps, reason = "the other runtime can fail here")]
    pub(super) fn trust(&self, _: &impl Memory, _: Addr) -> Result<Trust> {
        Ok(Trust::Yes)
    }

    /// Returns whether the objects of `class` are strings.
    pub(super) fn is_string(&self, mem: &impl Memory, class: Addr) -> Result<bool> {
        Ok(mem.read::<u8>(class + self.class_type + self.p + 2)? == STRING)
    }

    /// Returns how the arrays of `class` keep their items, or `None` when it is no class of arrays.
    pub(super) fn items(&self, mem: &impl Memory, class: Addr) -> Result<Option<Items>> {
        let dimensions = mem.read::<u8>(class + 3 * self.p + 2)?;
        if dimensions == 0 {
            return Ok(None);
        }
        let item = mem.read_ptr(class)?;
        let ty = item + self.class_type;
        let code = mem.read::<u8>(ty + self.p + 2)?;
        let kind = self.kind(mem, code, mem.read_ptr(ty)?)?;
        let stride = match kind {
            Kind::Pointer | Kind::Reference => self.p,
            _ => self.size(mem, item)?.saturating_sub(self.header() * self.p),
        };
        Ok(Some(Items {
            kind,
            stride,
            len_at: 3 * self.p,
            start: 4 * self.p,
        }))
    }

    /// Returns the pointers before an object's first field: its vtable and its lock.
    pub(super) fn header(&self) -> u64 {
        2
    }

    /// Returns the newest vtable of `class`, which its objects start with.
    ///
    /// Unity runs the program in a second domain, and each has a vtable of its own.
    pub(super) fn start_of(&self, mem: &impl Memory, class: Addr) -> Result<Option<Addr>> {
        Ok(self.vtables(mem, class)?.last().copied())
    }

    /// Returns the vtables of `class`, one for each domain that uses it.
    fn vtables(&self, mem: &impl Memory, class: Addr) -> Result<Vec<Addr>> {
        let info = mem.read_ptr(class + self.runtime_info)?;
        if info == Addr::default() {
            return Ok(Vec::new());
        }
        let last = u64::from(mem.read::<u16>(info)?).min(DOMAINS_MAX);
        let slots = mem.read_bytes(info + self.p, ((last + 1) * self.p) as usize)?;
        let mut found = Vec::new();
        for slot in slots.chunks_exact(self.p as usize) {
            let vtable = mem.width().decode(slot);
            if vtable != Addr::default() && super::present(mem.read_ptr(vtable))? == Some(class) {
                found.push(vtable);
            }
        }
        Ok(found)
    }

    /// Returns the class of the object at `object`, when its vtable is one of that class.
    pub(super) fn class_of(&self, mem: &impl Memory, object: Addr) -> Result<Option<Addr>> {
        // The garbage collector marks objects in the lowest bits.
        let vtable = Addr::new(mem.read_ptr(object)?.get() & !7);
        let class = mem.read_ptr(vtable)?;
        Ok(self.vtables(mem, class)?.contains(&vtable).then_some(class))
    }

    /// Returns the fields that `class` itself declares, without constants and those of each thread.
    pub(super) fn fields(&self, mem: &impl Memory, class: Addr) -> Result<Vec<Field>> {
        let count = self.field_count(mem, class)?.min(FIELDS_MAX);
        let start = mem.read_ptr(class + self.class_type - 4 * self.p)?;
        if count == 0 || start == Addr::default() {
            return Ok(Vec::new());
        }
        let size = 4 * self.p as usize;
        let all = mem.read_bytes(start, count as usize * size)?;
        // Most classes have no static fields, so their place is only looked up for the first one.
        let mut statics = None;
        let mut found = Vec::new();
        for field in all.chunks_exact(size) {
            let word = |i: usize| mem.width().decode(&field[i * size / 4..]);
            let (ty, name, owner, offset) =
                (word(0), word(1), word(2), u32_at(field, 3 * size / 4));
            if owner != class {
                break;
            }
            let flags = mem.read_bytes(ty + self.p, 3)?;
            let (attributes, code) = (u16_at(&flags, 0), flags[2]);
            // A field of each thread has no offset.
            if attributes & LITERAL != 0 || offset == u64::from(u32::MAX) {
                continue;
            }
            let place = if attributes & STATIC == 0 {
                Place::Object(offset.saturating_sub(self.header() * self.p))
            } else {
                let data = match statics {
                    Some(data) => data,
                    None => *statics.insert(self.static_data(mem, class)?),
                };
                Place::Static(data.map(|data| data + offset))
            };
            found.push(Field {
                name: source_name(&mem.read_text(name, NAME_MAX)?).to_owned(),
                kind: self.kind(mem, code, mem.read_ptr(ty)?)?,
                place,
            });
        }
        Ok(found)
    }

    /// Returns how many fields `class` declares.
    fn field_count(&self, mem: &impl Memory, class: Addr) -> Result<u64> {
        let mut class = class;
        if self.is_by_kind {
            match mem.read::<u8>(class + 3 * self.p + 3)? {
                1 | 2 => {}
                GENERIC_INSTANCE => {
                    // Only the generic class itself has the number, and this one a pointer in place of the flags before it.
                    let generic = mem.read_ptr(class + self.field_count - 16)?;
                    class = mem.read_ptr(generic)?;
                }
                _ => return Ok(0),
            }
        }
        Ok(mem.read::<u32>(class + self.field_count)?.into())
    }

    /// Returns where the static fields of `class` start, once the program has used it.
    fn static_data(&self, mem: &impl Memory, class: Addr) -> Result<Option<Addr>> {
        let Some(vtable) = self.start_of(mem, class)? else {
            return Ok(None);
        };
        let at = match self.statics {
            Statics::Behind(at) => vtable + at,
            Statics::Last(len, table) => {
                let len = u64::from(mem.read::<u32>(class + len)?);
                vtable + table + len * self.p
            }
        };
        let data = mem.read_ptr(at)?;
        Ok((data != Addr::default()).then_some(data))
    }

    /// Returns what a type with this `code` and `data` holds.
    fn kind(&self, mem: &impl Memory, code: u8, data: Addr) -> Result<Kind> {
        Ok(match code {
            0x11 => Kind::Struct(data),
            // A generic class or struct, by its type and the class made from it.
            0x15 => {
                let generic = mem.read_ptr(data)?;
                let made = mem.read_ptr(data + 4 * self.p)?;
                match mem.read::<u8>(generic + self.class_type + self.p + 2)? {
                    0x11 if made != Addr::default() => Kind::Struct(made),
                    0x11 => Kind::Unknown,
                    _ => Kind::Reference,
                }
            }
            code => Kind::of_element(code, mem.width()),
        })
    }
}

/// Returns the offset of the first of `count` pointers at `at` that is `wanted`.
fn find_word(mem: &impl Memory, at: Addr, count: usize, wanted: Addr) -> Result<Option<u64>> {
    let size = mem.width().bytes();
    let Some(words) = part(mem, at, count * size)? else {
        return Ok(None);
    };
    let found = (words.chunks_exact(size)).position(|w| mem.width().decode(w) == wanted);
    Ok(found.map(|i| (i * size) as u64))
}
