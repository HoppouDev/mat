//! Made-up programs for tests: the same classes and objects as Mono and .NET lay them out.

use crate::fixture::{Fixture, pe_file};
use crate::{Backing, Width};

/// Where the runtime's module is loaded.
const MODULE: u64 = 0x1000_0000;
/// Where the runtime keeps its own data.
const DATA: u64 = 0x2000_0000;
/// Where the objects are.
pub(crate) const HEAP: u64 = 0x5000_0000;

const LITERAL: u16 = 0x50;
const STATIC: u16 = 0x10;
/// An attribute that stands for a field of each thread, which neither runtime marks as such.
const THREAD: u16 = 0x8010;

/// What a field holds.
#[derive(Clone, Copy)]
enum Type {
    /// A number, by its element code.
    Plain(u8),
    Text,
    Object(usize),
    Struct(usize),
    Numbers,
}

struct ClassDef {
    space: &'static str,
    name: &'static str,
    is_struct: bool,
    /// The class it derives from.
    parent: Option<usize>,
    outer: Option<usize>,
    /// The generic class it is made from.
    generic: Option<usize>,
    fields: &'static [(&'static str, Type, u16)],
}

const PLAIN: ClassDef = ClassDef {
    space: "Game",
    name: "",
    is_struct: false,
    parent: Some(0),
    outer: None,
    generic: None,
    fields: &[],
};
const I32: Type = Type::Plain(0x08);
const F32: Type = Type::Plain(0x0c);

const STRING: usize = 1;
const VEC: usize = 2;
const INT: usize = 3;
/// The classes before this one belong to the core library.
const OWN: usize = 4;
const MODE: usize = 4;
const ENTITY: usize = 5;
const PLAYER: usize = 6;
const NESTED: usize = 7;
const GENERIC: usize = 8;
const MADE: usize = 9;
const WORLD: usize = 10;
/// Not used by the program yet.
const UNUSED: usize = 11;
const NUMBERS: usize = 12;

const CLASSES: [ClassDef; 13] = [
    ClassDef {
        space: "System",
        name: "Object",
        parent: None,
        ..PLAIN
    },
    ClassDef {
        space: "System",
        name: "String",
        fields: &[("length", I32, 0), ("first", Type::Plain(0x03), 0)],
        ..PLAIN
    },
    ClassDef {
        space: "System",
        name: "Vec",
        is_struct: true,
        fields: &[("x", F32, 0), ("y", F32, 0)],
        ..PLAIN
    },
    ClassDef {
        space: "System",
        name: "Int32",
        is_struct: true,
        fields: &[("m_value", I32, 0)],
        ..PLAIN
    },
    ClassDef {
        name: "Mode",
        is_struct: true,
        fields: &[
            ("value__", Type::Plain(0x05), 0),
            ("Busy", Type::Struct(MODE), LITERAL),
        ],
        ..PLAIN
    },
    ClassDef {
        name: "Entity",
        fields: &[
            ("name", Type::Text, 0),
            ("next", Type::Object(ENTITY), 0),
            ("health", I32, 0),
            ("pos", Type::Struct(VEC), 0),
            ("mode", Type::Struct(MODE), 0),
            ("alive", Type::Plain(0x02), 0),
            ("letter", Type::Plain(0x03), 0),
            ("items", Type::Numbers, 0),
        ],
        ..PLAIN
    },
    ClassDef {
        name: "Player",
        parent: Some(ENTITY),
        fields: &[("<Auto>k__BackingField", I32, 0)],
        ..PLAIN
    },
    ClassDef {
        space: "",
        name: "Nested",
        outer: Some(PLAYER),
        fields: &[("depth", I32, STATIC)],
        ..PLAIN
    },
    ClassDef {
        name: "Singleton`1",
        fields: &[
            ("Instance", Type::Object(WORLD), STATIC),
            ("uses", I32, STATIC),
        ],
        ..PLAIN
    },
    ClassDef {
        generic: Some(GENERIC),
        ..PLAIN
    },
    ClassDef {
        name: "World",
        parent: Some(MADE),
        fields: &[
            ("player", Type::Object(PLAYER), STATIC),
            ("counter", I32, STATIC),
            ("Skipped", I32, LITERAL),
            ("origin", Type::Struct(VEC), STATIC),
            ("nobody", Type::Object(ENTITY), STATIC),
            ("perThread", I32, THREAD),
        ],
        ..PLAIN
    },
    ClassDef {
        name: "Unused",
        fields: &[("never", I32, STATIC)],
        ..PLAIN
    },
    ClassDef {
        space: "System",
        name: "Int32[]",
        ..PLAIN
    },
];

/// Returns the class itself, or the generic one it is made from.
fn def(class: usize) -> &'static ClassDef {
    &CLASSES[CLASSES[class].generic.unwrap_or(class)]
}

/// Returns the element code of a class.
fn element(class: usize) -> u8 {
    match class {
        STRING => 0x0e,
        INT => 0x08,
        NUMBERS => 0x1d,
        class if def(class).is_struct => 0x11,
        _ => 0x12,
    }
}

/// Which runtime a program runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Version {
    /// Mono as in Unity before 2017.
    OldMono,
    Mono,
    Net9,
    Net11,
}

impl Version {
    pub(crate) fn is_net(self) -> bool {
        matches!(self, Version::Net9 | Version::Net11)
    }
}

/// A made-up program and where some of its objects are.
pub(crate) struct Program {
    pub mem: Fixture,
    pub version: Version,
    pub p: u64,
    pub alice: u64,
    pub bob: u64,
    pub world: u64,
    /// The address of each class.
    classes: Vec<u64>,
    /// What the objects of each class start with.
    pub starts: Vec<u64>,
    /// Where each class keeps static fields, first those that are objects.
    statics: Vec<[u64; 2]>,
    next_data: u64,
    next_object: u64,
}

/// Returns every kind of program in 32 and 64 bits.
pub(crate) fn programs() -> impl Iterator<Item = Program> {
    let versions = [
        Version::OldMono,
        Version::Mono,
        Version::Net9,
        Version::Net11,
    ];
    let widths = [Width::W32, Width::W64];
    versions
        .into_iter()
        .flat_map(move |v| widths.map(|w| program(v, w)))
}

pub(crate) fn program(version: Version, width: Width) -> Program {
    let file = match version.is_net() {
        true => Backing::File("/x/coreclr.dll".into()),
        false => Backing::File("/x/mono.dll".into()),
    };
    let mem = Fixture::new()
        .region(MODULE, &pe_file(width), "r--", file)
        .region(MODULE + 0x1000, &[0; 0x7000], "r-x", Backing::Private)
        .data(DATA, &[0; 0x1_0000])
        .data(HEAP, &[0; 0x1000])
        .width_of(width);
    let mut p = Program {
        mem,
        version,
        p: width.bytes() as u64,
        alice: 0,
        bob: 0,
        world: 0,
        classes: Vec::new(),
        starts: Vec::new(),
        statics: Vec::new(),
        next_data: DATA + 0x10,
        next_object: HEAP + 0x10,
    };
    match version.is_net() {
        true => p.net(),
        false => p.mono(),
    }
    p.objects();
    p
}

impl Program {
    fn alloc(&mut self, len: u64) -> u64 {
        let at = self.next_data;
        self.next_data += len.next_multiple_of(16);
        at
    }

    pub(crate) fn ptr(&mut self, at: u64, value: u64) {
        let p = self.p as usize;
        self.mem.put(at, &value.to_le_bytes()[..p]);
    }

    pub(crate) fn int(&mut self, at: u64, value: u32) {
        self.mem.put(at, &value.to_le_bytes());
    }

    fn text(&mut self, text: &str) -> u64 {
        let at = self.alloc(text.len() as u64 + 1);
        self.mem.put(at, text.as_bytes());
        at
    }

    /// Returns the size of a value of this type.
    fn size_of(&self, ty: Type) -> u64 {
        match ty {
            Type::Plain(0x02 | 0x05) => 1,
            Type::Plain(0x03) => 2,
            Type::Plain(_) => 4,
            Type::Struct(VEC) => 8,
            Type::Struct(_) => 1,
            _ => self.p,
        }
    }

    /// Returns the offsets of the fields of `class` from the first one, and their end.
    ///
    /// Static fields have offsets of their own, which leave room for every kind.
    fn offsets(&self, class: usize) -> (Vec<u64>, u64) {
        let mut end = def(class).parent.map_or(0, |parent| self.offsets(parent).1);
        let offsets = def(class).fields.iter().enumerate();
        let offsets = offsets.map(|(i, &(_, ty, attributes))| {
            if attributes != 0 {
                return i as u64 * 8;
            }
            let size = self.size_of(ty);
            end = end.next_multiple_of(size.min(self.p)) + size;
            end - size
        });
        (offsets.collect(), end)
    }

    /// Returns the bytes before an object's first field.
    pub(crate) fn header(&self) -> u64 {
        self.p * if self.version.is_net() { 1 } else { 2 }
    }

    /// Returns where a field of an object of `class` is, counted from the object.
    fn offset(&self, class: usize, field: &str) -> u64 {
        let mut class = class;
        loop {
            if let Some(i) = def(class).fields.iter().position(|f| f.0 == field) {
                return self.header() + self.offsets(class).0[i];
            }
            class = def(class).parent.expect("some class has the field");
        }
    }

    /// Returns where a static field is.
    pub(crate) fn fixed(&self, class: usize, field: &str) -> u64 {
        let i = def(class).fields.iter().position(|f| f.0 == field);
        let i = i.expect("the class has the field");
        let is_number = matches!(def(class).fields[i].1, Type::Plain(_));
        self.statics[class][usize::from(is_number)] + i as u64 * 8
    }

    pub(crate) fn player(&self) -> u64 {
        self.fixed(WORLD, "player")
    }

    pub(crate) fn player_start(&self) -> u64 {
        self.starts[PLAYER]
    }

    /// Adds an object of the class `Entity`.
    pub(crate) fn add_entity(&mut self) -> u64 {
        self.entity(ENTITY, "One more", 1)
    }

    /// Returns what each object of the class `Entity` starts with.
    pub(crate) fn entity_start(&self) -> u64 {
        self.starts[ENTITY]
    }

    pub(crate) fn health(&self, entity: u64) -> u64 {
        entity + self.offset(ENTITY, "health")
    }

    pub(crate) fn field(&self, entity: u64, field: &str) -> u64 {
        entity + self.offset(PLAYER, field)
    }

    /// Adds an object of `class` with `len` bytes after its header.
    fn object(&mut self, class: usize, len: u64) -> u64 {
        let at = self.next_object;
        // .NET keeps a lock before each object and leaves no gaps.
        self.next_object += match self.version.is_net() {
            true => (2 * self.p + len).next_multiple_of(self.p),
            false => (self.header() + len).next_multiple_of(16),
        };
        self.ptr(at, self.starts[class]);
        at
    }

    pub(crate) fn string(&mut self, text: &str) -> u64 {
        let units: Vec<u16> = text.encode_utf16().collect();
        let at = self.object(STRING, 6 + 2 * units.len() as u64);
        let start = at + self.header();
        self.int(start, units.len() as u32);
        let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
        self.mem.put(start + 4, &bytes);
        at
    }

    pub(crate) fn numbers(&mut self, items: &[u32]) -> u64 {
        let at = self.object(NUMBERS, 2 * self.p + 4 * items.len() as u64);
        // Mono has the bounds of arrays with several dimensions first.
        let len = at + self.header() + if self.version.is_net() { 0 } else { self.p };
        self.int(len, items.len() as u32);
        for (i, item) in (0..).zip(items) {
            self.int(len + self.p + 4 * i, *item);
        }
        at
    }

    pub(crate) fn entity(&mut self, class: usize, name: &str, health: u32) -> u64 {
        let len = self.offsets(class).1;
        let at = self.object(class, len);
        let name = self.string(name);
        self.ptr(self.field(at, "name"), name);
        self.int(self.health(at), health);
        at
    }

    /// Fills the heap and the static fields.
    fn objects(&mut self) {
        self.bob = self.entity(ENTITY, "Bob", 50);
        self.alice = self.entity(PLAYER, "Alice", 100);
        self.world = self.object(WORLD, 0);
        let (alice, items) = (self.alice, self.numbers(&[10, 20, 30]));
        self.ptr(self.field(alice, "next"), self.bob);
        self.int(self.field(alice, "pos"), 12.5f32.to_bits());
        self.int(self.field(alice, "pos") + 4, (-3f32).to_bits());
        self.mem.put(self.field(alice, "mode"), &[5]);
        self.mem.put(self.field(alice, "alive"), &[1]);
        self.mem.put(self.field(alice, "letter"), b"Q\0");
        self.ptr(self.field(alice, "items"), items);
        self.int(alice + self.offset(PLAYER, "<Auto>k__BackingField"), 31);
        self.ptr(self.player(), alice);
        self.int(self.fixed(WORLD, "counter"), 1_234_567);
        let mut origin = self.fixed(WORLD, "origin");
        if self.version.is_net() {
            // A struct is kept in an object of its own.
            let boxed = self.object(VEC, 8);
            self.ptr(origin, boxed);
            origin = boxed + self.header();
        }
        self.int(origin, 1.5f32.to_bits());
        self.int(origin + 4, 2f32.to_bits());
        self.ptr(self.fixed(MADE, "Instance"), self.world);
        self.int(self.fixed(MADE, "uses"), 42);
        self.int(self.fixed(NESTED, "depth"), 77);
    }

    /// Makes the module export `names`, at the address of each.
    fn export(&mut self, names: &[(&str, u64)]) {
        let directory = MODULE
            + match self.p {
                4 => 0xf4,
                _ => 0x104,
            };
        let (at, count) = (0x4000, names.len() as u32);
        for (i, value) in [(0, 1), (4, at), (8, 0x2000)] {
            self.int(directory + i, value);
        }
        let table = MODULE + u64::from(at);
        let lists = [at + 0x100, at + 0x200, at + 0x300];
        for (i, value) in [
            (0x14, count),
            (0x18, count),
            (0x1c, lists[0]),
            (0x20, lists[1]),
        ] {
            self.int(table + i, value);
        }
        self.int(table + 0x24, lists[2]);
        let mut name_at = at + 0x400;
        for (i, (name, function)) in (0..).zip(names) {
            self.int(table + 0x100 + 4 * i, (function - MODULE) as u32);
            self.int(table + 0x200 + 4 * i, name_at);
            self.mem
                .put(table + 0x300 + 2 * i, &(i as u16).to_le_bytes());
            self.mem.put(MODULE + u64::from(name_at), name.as_bytes());
            name_at += name.len() as u32 + 1;
        }
    }
}

/// Mono's structs, at offsets that differ from those of real builds.
impl Program {
    /// Adds the machine code of a function that returns `argument + offset`, or what is stored there.
    fn accessor(&mut self, at: u64, offset: u32, is_load: bool) -> u64 {
        let code: &[u8] = match (self.p, is_load) {
            (4, true) => b"\x8b\x44\x24\x04\x8b\x80",
            (4, false) => b"\x8b\x44\x24\x04\x05",
            (_, true) => b"\x48\x8b\x81",
            (_, false) => b"\x48\x8d\x81",
        };
        self.mem.put(at, code);
        self.int(at + code.len() as u64, offset);
        self.mem.put(at + code.len() as u64 + 4, b"\xc3");
        at
    }

    /// Adds the machine code of a function that returns the global at `global`.
    fn global(&mut self, at: u64, global: u64) -> u64 {
        let (code, value): (&[u8], _) = match self.p {
            4 => (b"\xa1", global),
            _ => (b"\x48\x8b\x05", global.wrapping_sub(at + 7)),
        };
        self.mem.put(at, code);
        self.int(at + code.len() as u64, value as u32);
        self.mem.put(at + code.len() as u64 + 4, b"\xc3");
        at
    }

    fn mono(&mut self) {
        let (p, is_old) = (self.p, self.version == Version::OldMono);
        // Where a class has its image, its type and what follows them, and an image its name and its assembly.
        let (image, ty) = (8 * p, 18 * p);
        let info = ty + if is_old { 6 } else { 3 } * p;
        let len_of_vtable = image + 3 * p + 4;
        let end = ty + 8 * p;
        let (name, assembly) = (3 * p, 8 * p);
        let first_item = 9 * p;
        let next = match (is_old, p) {
            (true, _) => end,
            (_, 4) => end + 20,
            _ => end + 24,
        };
        let count = if is_old { ty - 5 * p } else { end + 16 };

        let at = |i: u64| MODULE + 0x1000 + i * 0x40;
        let (corlib, assemblies) = (self.alloc(p), self.alloc(p));
        let next_value = self.accessor(at(0), next as u32, false);
        let mut exports = vec![
            (
                "mono_image_get_name",
                self.accessor(at(1), name as u32, true),
            ),
            (
                "mono_image_get_assembly",
                self.accessor(at(2), assembly as u32, true),
            ),
            (
                "mono_class_get_image",
                self.accessor(at(3), image as u32, true),
            ),
            (
                "mono_class_get_type",
                self.accessor(at(4), ty as u32, false),
            ),
            ("mono_get_corlib", self.global(at(5), corlib)),
            ("mono_assembly_foreach", self.global(at(6), assemblies)),
        ];
        let data = at(7);
        if is_old {
            let fields = self.accessor(at(8), count as u32, true);
            exports.push(("mono_class_num_fields", fields));
            self.accessor(data, 3 * p as u32, true);
        } else {
            // The class, the length of its vtable, and the item after its end.
            let (class, item): (&[u8], &[u8]) = match p {
                4 => (b"\x8b\x4c\x24\x04\x8b\x01\x8b\x40", b"\x8b\x44\x81"),
                _ => (b"\x48\x8b\x01\x48\x63\x40", b"\x48\x8b\x44\xc1"),
            };
            let mut code = class.to_vec();
            code.push(len_of_vtable as u8);
            code.extend(item);
            code.extend([first_item as u8, 0xc3]);
            self.mem.put(data, &code);
        }
        exports.push(("mono_vtable_get_static_field_data", data));
        self.export(&exports);

        self.classes = (0..CLASSES.len()).map(|_| self.alloc(next + p)).collect();
        // The newest assembly comes first in the list.
        for (file, classes) in [("corlib", 0..OWN), ("Assembly-Game", OWN..CLASSES.len())] {
            let (img, asm, link) = (self.alloc(16 * p), self.alloc(16 * p), self.alloc(2 * p));
            let text = self.text(file);
            self.ptr(img + name, text);
            self.ptr(img + assembly, asm);
            self.ptr(asm + 5 * p, img);
            self.ptr(link, asm);
            if classes.start == 0 {
                self.ptr(corlib, img);
            } else {
                let rest = self.mem_ptr(assemblies);
                self.ptr(link + p, rest);
            }
            self.ptr(assemblies, link);
            // A table with two buckets.
            let (table, buckets) = (img + assembly + 2 * p, self.alloc(2 * p));
            self.ptr(table + 2 * p, next_value);
            self.int(table + 3 * p, 2);
            self.int(table + 3 * p + 4, classes.len() as u32);
            self.ptr(table + (3 * p + 8).next_multiple_of(p), buckets);
            for class in classes {
                let at = self.classes[class];
                self.ptr(at + image, img);
                if class != MADE && class != NUMBERS {
                    let bucket = buckets + class as u64 % 2 * p;
                    let first = self.mem_ptr(bucket);
                    self.ptr(at + next, first);
                    self.ptr(bucket, at);
                }
            }
        }
        for class in 0..CLASSES.len() {
            self.mono_class(class, image, ty, info, len_of_vtable, first_item);
            let (at, fields) = (self.classes[class], def(class).fields.len() as u32);
            if is_old {
                self.int(at + count, fields);
            } else if class == MADE {
                let generic = self.alloc(p);
                self.ptr(generic, self.classes[GENERIC]);
                self.ptr(at + end, generic);
            } else {
                self.int(at + count, fields);
            }
        }
    }

    fn mem_ptr(&self, at: u64) -> u64 {
        use crate::Memory;
        self.mem
            .read_ptr(at)
            .expect("the runtime's data is readable")
            .get()
    }

    fn mono_class(&mut self, class: usize, image: u64, ty: u64, info: u64, len: u64, first: u64) {
        let (p, at, d) = (self.p, self.classes[class], def(class));
        let kind = match class {
            GENERIC => 2,
            MADE => 3,
            NUMBERS => 5,
            _ => 1,
        };
        self.mem
            .put(at + 3 * p + 2, &[u8::from(class == NUMBERS), kind]);
        let size = self.header() + self.offsets(class).1;
        self.int(at + 3 * p + 4, size as u32);
        let (name, space) = (self.text(d.name), self.text(d.space));
        self.ptr(at + image + p, name);
        self.ptr(at + image + 2 * p, space);
        if let Some(parent) = d.parent {
            self.ptr(at + image - 2 * p, self.classes[parent]);
        }
        if let Some(outer) = d.outer {
            self.ptr(at + image - p, self.classes[outer]);
        }
        if class == NUMBERS {
            self.ptr(at, self.classes[INT]);
        }
        let code = element(class);
        self.mem.put(at + ty + p + 2, &[code]);
        self.ptr(at + ty, at);
        self.int(at + len, 3);

        let data = self.alloc(0x40);
        self.statics.push([data, data]);
        let vtable = self.alloc(first + 4 * p);
        self.starts.push(vtable);
        self.ptr(vtable, at);
        let data_at = match self.version {
            Version::OldMono => vtable + 3 * p,
            _ => vtable + first + 3 * p,
        };
        self.ptr(data_at, data);
        if class != UNUSED && class != GENERIC {
            // No vtable in the first domain, and one in the second.
            let domains = self.alloc(3 * p);
            self.mem.put(domains, &[1, 0]);
            self.ptr(domains + 2 * p, vtable);
            self.ptr(at + info, domains);
        }

        let fields = self.alloc(4 * p * d.fields.len() as u64);
        self.ptr(at + ty - 4 * p, fields);
        let offsets = self.offsets(class).0;
        for (i, &(name, ty, attributes)) in d.fields.iter().enumerate() {
            let at = fields + 4 * p * i as u64;
            let offset = match attributes {
                0 => self.header() + offsets[i],
                THREAD => u64::from(u32::MAX),
                _ => offsets[i],
            };
            let name = self.text(name);
            let ty = self.mono_type(ty, attributes);
            for (i, word) in (0..).zip([ty, name, self.classes[class]]) {
                self.ptr(at + i * p, word);
            }
            self.int(at + 3 * p, offset as u32);
        }
    }

    fn mono_type(&mut self, ty: Type, attributes: u16) -> u64 {
        let at = self.alloc(2 * self.p);
        let (code, data) = match ty {
            Type::Plain(code) => (code, 0),
            Type::Text => (0x0e, 0),
            Type::Numbers => (0x1d, self.classes[NUMBERS]),
            Type::Struct(class) => (0x11, self.classes[class]),
            // Only the class made from the generic one has no name of its own in the source.
            Type::Object(class) => (0x12, self.classes[class]),
        };
        self.ptr(at, data);
        self.mem.put(at + self.p, &attributes.to_le_bytes());
        self.mem.put(at + self.p + 2, &[code]);
        at
    }
}

/// .NET's structs, at offsets of their own where the description names them.
impl Program {
    fn net(&mut self) {
        let p = self.p;
        let is_new = self.version == Version::Net11;
        let [domain, object, text, gap] = [(); 4].map(|()| self.alloc(p));
        let globals = self.alloc(5 * p);
        for (i, global) in (1..).zip([domain, object, text, gap]) {
            self.ptr(globals + i * p, global);
        }
        let json = self.description();
        let descriptor = MODULE + 0x3000;
        self.mem.put(descriptor, b"DNCCDAC\0");
        self.int(descriptor + 12, json.len() as u32);
        let json = self.text(&json);
        self.ptr(descriptor + 16, json);
        self.int(descriptor + 16 + p, 5);
        self.ptr(descriptor + 24 + p, globals);
        self.export(&[
            ("other", MODULE + 0x1000),
            ("DotNetRuntimeContractDescriptor", descriptor),
        ]);

        let start = self.alloc(0x100);
        self.ptr(domain, start);
        // The list of assemblies has room for five, of which one is empty while it loads.
        let list = start + 0x40;
        self.int(list, 3);
        self.int(list + 2 * p, 5);
        self.classes = (0..CLASSES.len()).map(|_| self.alloc(12 * p)).collect();
        self.starts.clone_from(&self.classes);
        self.ptr(object, self.classes[0]);
        self.ptr(text, self.classes[STRING]);
        let gap_class = self.alloc(12 * p);
        self.ptr(gap, gap_class);
        let mut modules = Vec::new();
        for (i, name, classes) in [(0, "corlib", 0..OWN), (2, "Assembly-Game", OWN..NUMBERS)] {
            let (assembly, module) = (self.alloc(4 * p), self.alloc(24 * p));
            modules.push(module);
            self.ptr(assembly + 2 * p, module);
            self.ptr(module + 4 * p, assembly);
            let image = self.image(name, &classes);
            self.ptr(module + 5 * p, image);
            let mut item = assembly;
            if !is_new {
                item = self.alloc(p);
                self.ptr(item, assembly);
            }
            self.ptr(list + (3 + i) * p, item);
            // Two parts of a table of classes, by their rows, of which there is none with number zero.
            let rows: Vec<u64> = std::iter::once(0)
                .chain(classes.map(|c| match c {
                    MADE => 0,
                    UNUSED => 0,
                    c => self.classes[c] | 1,
                }))
                .collect();
            let (first, second) = rows.split_at(3);
            let own = module + 12 * p;
            self.lookup(own, first);
            let more = self.alloc(4 * p);
            self.lookup(more, second);
            self.ptr(own, more);
            // The core library's struct is the first class that the program takes from another assembly.
            let vec = self.classes[VEC];
            self.lookup(module + 8 * p, &[0, vec]);
        }
        for class in 0..CLASSES.len() {
            self.net_class(class, modules[usize::from(class >= OWN)]);
        }
    }

    fn lookup(&mut self, at: u64, rows: &[u64]) {
        let slots = self.alloc(self.p * rows.len() as u64);
        for (i, &row) in (0..).zip(rows) {
            self.ptr(slots + i * self.p, row);
        }
        self.ptr(at + self.p, slots);
        self.int(at + 2 * self.p, rows.len() as u32);
        self.ptr(at + 3 * self.p, 7);
    }

    /// Returns the row of a class or its generic one in its assembly's metadata.
    fn row(class: usize) -> usize {
        let class = CLASSES[class].generic.unwrap_or(class);
        class + 1 - if class < OWN { 0 } else { OWN }
    }

    fn net_class(&mut self, class: usize, module: u64) {
        let (p, at, d) = (self.p, self.classes[class], def(class));
        // Arrays of numbers have items of four bytes.
        let flags = if class == NUMBERS { 0x8008_0004 } else { 0 };
        self.int(at, flags);
        // The size covers the lock before an object, its class and the length of an array.
        let more = if class == NUMBERS { p } else { 0 };
        self.int(at + 4, (2 * p + self.offsets(class).1 + more) as u32);
        let row = if class == NUMBERS {
            0
        } else {
            Self::row(class)
        };
        // The generic class itself has no static fields, only those made from it.
        let has_statics = if class == GENERIC { 0 } else { 2 };
        self.int(at + 8, (row as u32) << 8 | has_statics);
        if let Some(parent) = d.parent {
            self.ptr(at + 16, self.classes[parent]);
        }
        self.ptr(at + 16 + p, module);
        let shared = self.alloc(6 * p);
        self.ptr(at + 16 + 3 * p, shared);
        self.ptr(shared + 2 * p, at);
        self.mem.put(shared + 4 * p, &[element(class)]);
        if class == NUMBERS {
            self.ptr(at + 16 + 4 * p, self.classes[INT]);
        }

        let (objects, numbers) = (self.alloc(0x40), self.alloc(0x40));
        self.statics.push([objects, numbers]);
        // The class has not been initialised, as the lowest bit of the first one says.
        let changing = self.alloc(4 * p) + 3 * p;
        for (i, word) in (0..).zip([objects | 1, numbers, at]) {
            self.ptr(changing - 3 * p + i * p, word);
        }
        self.ptr(at + 16 + 2 * p, changing);

        let own = def(class);
        let fields = self.alloc(16 * own.fields.len() as u64);
        self.ptr(shared + 3 * p, fields);
        let offsets = self.offsets(class).0;
        let first = Self::first_field(class);
        let mut next = fields;
        for (i, &(_, ty, attributes)) in own.fields.iter().enumerate() {
            let kind = match attributes {
                LITERAL => continue,
                STATIC => 1 << 24,
                THREAD => 3 << 24,
                _ => 0,
            };
            let code = match ty {
                Type::Plain(code) => code,
                // An enum counts as the number it is stored as.
                Type::Struct(MODE) => 0x05,
                Type::Struct(_) => 0x11,
                _ => 0x12,
            };
            self.ptr(next, at);
            self.int(next + p, (first + i) as u32 | kind);
            self.int(next + p + 4, offsets[i] as u32 | u32::from(code) << 27);
            next += 16;
        }
    }

    /// Returns the row of the first field of `class` in its assembly's metadata.
    fn first_field(class: usize) -> usize {
        let class = CLASSES[class].generic.unwrap_or(class);
        let start = if class < OWN { 0 } else { OWN };
        let before = CLASSES[start..class].iter().map(|c| match c.generic {
            Some(_) => 0,
            None => c.fields.len(),
        });
        1 + before.sum::<usize>()
    }

    /// Returns what the runtime says about its structs, which is less in .NET 9.
    fn description(&self) -> String {
        let p = self.p;
        let (at, second) = (16, 16 + 4 * p);
        let is_new = self.version == Version::Net11;
        let element = 4 * p;
        let (contract, more) = match is_new {
            false => ("1", String::new()),
            true => (
                "\"c1\"",
                format!(
                    r#","AppDomain":{{"AssemblyList":64}},"Assembly":{{"Module":{}}},
                    "MethodTableAuxiliaryData":{{"Flags":0}}"#,
                    2 * p
                ),
            ),
        };
        let (class, shared) = match is_new {
            false => (String::new(), String::new()),
            true => (
                format!(r#","AuxiliaryData":{}"#, at + 2 * p),
                format!(r#","FieldDescList":{}"#, 3 * p),
            ),
        };
        format!(
            r#"{{"version":0,"contracts":{{"EcmaMetadata":{contract},"Loader":{contract},"Object":{contract},"RuntimeTypeSystem":{contract}}},
            "types":{{"MethodTable":{{"MTFlags":0,"BaseSize":[4,"uint32"],"MTFlags2":8,"ParentMethodTable":{at},"Module":{},"EEClassOrCanonMT":{},"PerInstInfo":{second}{class}}},
            "EEClass":{{"MethodTable":{},"InternalCorElementType":{element}{shared}}},
            "String":{{"m_StringLength":{p},"m_FirstChar":{}}},
            "Module":{{"Assembly":{},"Base":{},"TypeRefToMethodTableMap":{},"TypeDefToMethodTableMap":{}}}{more}}},
            "globals":{{"AppDomain":[[1],"pointer"],"ObjectMethodTable":[[2],"pointer"],"StringMethodTable":[[3],"pointer"],"FreeObjectMethodTable":[[4],"pointer"]}}}}"#,
            at + p,
            at + 3 * p,
            2 * p,
            p + 4,
            4 * p,
            5 * p,
            8 * p,
            12 * p
        )
    }

    /// Adds the file of an assembly, as on disk for .NET 9 and as loaded for .NET 11.
    fn image(&mut self, name: &str, classes: &std::ops::Range<usize>) -> u64 {
        let metadata = metadata(name, classes);
        let at = self.alloc(0x2000);
        self.mem.put(at, &pe_file(Width::W64));
        // The section starts at 0x1000 once loaded and at 0x400 on disk.
        let section = match self.version {
            Version::Net9 => at + 0x400,
            _ => at + 0x1000,
        };
        self.int(at + 0x98 + 0x70 + 14 * 8, 0x1000);
        for (i, value) in [(0, 0x48), (8, 0x1100), (12, metadata.len() as u32)] {
            self.int(section + i, value);
        }
        self.mem.put(section + 0x100, &metadata);
        at
    }
}

/// Returns an assembly's metadata, as ECMA-335 lays it out.
fn metadata(name: &str, classes: &std::ops::Range<usize>) -> Vec<u8> {
    let (mut texts, mut blobs) = (vec![0u8], vec![0u8]);
    let mut text = |s: &str| {
        let at = texts.len() as u16;
        texts.extend(s.bytes().chain([0]));
        at
    };
    let (mut types, mut fields, mut nested) = (Vec::new(), Vec::new(), Vec::new());
    let mut field_count = 1u16;
    let empty = ClassDef {
        name: "",
        space: "",
        ..PLAIN
    };
    let classes: Vec<&ClassDef> = classes.clone().map(|c| &CLASSES[c]).collect();
    for (row, class) in (1u16..).zip(classes) {
        let class = if class.generic.is_some() {
            &empty
        } else {
            class
        };
        let row_of = |i: usize| Program::row(i) as u16;
        types.extend([
            0u16,
            0,
            text(class.name),
            text(class.space),
            0,
            field_count,
            1,
        ]);
        if let Some(outer) = class.outer {
            nested.extend([row, row_of(outer)]);
        }
        for &(name, ty, attributes) in class.fields {
            let signature: &[u8] = match ty {
                // The struct of the other assembly comes with a modifier.
                Type::Struct(VEC) => &[5, 0x06, 0x1f, 0x05, 0x11, 0x05],
                _ => &[2, 0x06, 0x08],
            };
            fields.extend([attributes & 0xff, text(name), blobs.len() as u16]);
            blobs.extend(signature);
            field_count += 1;
        }
    }
    let assembly = [0u16, 0, 1, 0, 0, 0, 0, 0, 0, text(name), 0];
    let reference = [0u16, text("Vec"), text("System")];
    // The number of rows of each table, and then the rows.
    let tables: [(u64, usize, &[u16]); 5] = [
        (0x01, 3, &reference),
        (0x02, 7, &types),
        (0x04, 3, &fields),
        (0x20, 11, &assembly),
        (0x29, 2, &nested),
    ];
    let mut stream = vec![0u8; 8];
    let present: u64 = tables.iter().map(|t| 1 << t.0).sum();
    stream.extend([present, 0].iter().flat_map(|v| v.to_le_bytes()));
    for (_, width, rows) in tables {
        stream.extend(((rows.len() / width) as u32).to_le_bytes());
    }
    for (_, _, rows) in tables {
        stream.extend(rows.iter().flat_map(|v| v.to_le_bytes()));
    }
    let mut all = b"BSJB\x01\0\x01\0\0\0\0\0\x04\0\0\0v4\0\0\0\0\x03\0".to_vec();
    let mut at = all.len() + 12 + 20 + 16;
    let streams = [
        ("#~\0\0", stream),
        ("#Strings\0\0\0\0", texts),
        ("#Blob\0\0\0", blobs),
    ];
    for (name, bytes) in &streams {
        all.extend((at as u32).to_le_bytes());
        all.extend((bytes.len() as u32).to_le_bytes());
        all.extend(name.as_bytes());
        at += bytes.len();
    }
    assert_eq!(all.len(), 24 + 12 + 20 + 16);
    for (_, bytes) in &streams {
        all.extend(bytes);
    }
    all
}
