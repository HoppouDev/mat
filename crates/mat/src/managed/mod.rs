//! Classes, fields and objects of programs that run on Mono or .NET, by the names in their source.
//!
//! Each runtime tells how it lays out its own data, Mono by the code of its accessors and .NET by a description it exports.

#[cfg(feature = "disasm")]
mod accessor;
mod descriptor;
#[cfg(all(test, feature = "disasm"))]
pub(crate) mod fixture;
mod metadata;
#[cfg(feature = "disasm")]
mod mono;
mod net;
mod object;

use std::collections::HashMap;
use std::sync::OnceLock;

pub(crate) use object::Target;
pub use object::objects;

use crate::symbols::each_export;
use crate::types::present;
use crate::{Addr, Error, Map, Memory, Module, Result, ValueType, Width};

/// The longest name of a class, field or assembly that is read.
const NAME_MAX: usize = 1024;
/// How deep classes, base classes and structs may be nested before the data counts as damaged.
const DEPTH_MAX: usize = 32;
/// The .NET runtime's file names, with that of .NET Framework last.
const NET_RUNTIMES: [&str; 3] = ["libcoreclr.so", "coreclr.dll", "clr.dll"];

/// What a field holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Number(ValueType),
    Bool,
    /// One UTF-16 unit.
    Char,
    /// A pointer to something that is no object.
    Pointer,
    /// A pointer to an object, or null.
    Reference,
    /// The fields of the struct or enum with this class.
    Struct(Addr),
    Unknown,
}

impl Kind {
    /// Returns the kind that ECMA-335 gives this number, except for structs, which need their class.
    fn of_element(code: u8, width: Width) -> Self {
        use ValueType as V;
        let native = |narrow, wide| match width {
            Width::W32 => narrow,
            Width::W64 => wide,
        };
        Kind::Number(match code {
            0x02 => return Kind::Bool,
            0x03 => return Kind::Char,
            0x04 => V::I8,
            0x05 => V::U8,
            0x06 => V::I16,
            0x07 => V::U16,
            0x08 => V::I32,
            0x09 => V::U32,
            0x0a => V::I64,
            0x0b => V::U64,
            0x0c => V::F32,
            0x0d => V::F64,
            0x18 => native(V::I32, V::I64),
            0x19 => native(V::U32, V::U64),
            0x0f | 0x1b => return Kind::Pointer,
            // A string, a class, two kinds of arrays, and any object.
            0x0e | 0x12 | 0x14 | 0x1c | 0x1d => return Kind::Reference,
            _ => return Kind::Unknown,
        })
    }
}

/// Where a field is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// At this distance from the first field of an object or struct.
    Object(u64),
    /// Here, once the program has used the class.
    Static(Option<Addr>),
}

/// One field of a class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Field {
    pub name: String,
    pub kind: Kind,
    pub place: Place,
}

/// A class or struct that a managed program has loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Class {
    /// The assembly that declares it, without `.dll`.
    pub assembly: String,
    /// Its name with the namespace, and with the class it is nested in, such as `Game.Outer+Inner`.
    pub name: String,
    /// The bytes one object takes from its address on, without the items of an array or the text of a string.
    ///
    /// It is zero while the runtime has not worked it out, as Mono does when it first needs it.
    pub size: u64,
}

/// An assembly and the classes it has loaded.
#[derive(Debug)]
struct Assembly {
    name: String,
    /// The runtime's own data about it.
    at: Addr,
    classes: OnceLock<HashMap<String, Addr>>,
}

/// The runtime of a target and the assemblies it had loaded when it was found.
#[derive(Debug)]
pub(crate) struct Managed {
    runtime: Runtime,
    assemblies: Vec<Assembly>,
}

#[derive(Debug)]
enum Runtime {
    #[cfg(feature = "disasm")]
    Mono(mono::Mono),
    Net(net::Net),
}

/// Calls the same function of whichever runtime there is.
macro_rules! on {
    ($managed:expr, $runtime:ident => $call:expr) => {
        match &$managed.runtime {
            #[cfg(feature = "disasm")]
            Runtime::Mono($runtime) => $call,
            Runtime::Net($runtime) => $call,
        }
    };
}

use on;

/// The modules that may hold a runtime: those named like one, and the main program, which can contain it.
fn candidates<'m>(mem: &impl Memory, map: &'m Map) -> Vec<&'m Module> {
    let program = mem.run().program.as_deref();
    let is_one = |md: &&Module| {
        let name = md.name().to_ascii_lowercase();
        name.contains("mono")
            || NET_RUNTIMES.contains(&name.as_str())
            || program.is_some_and(|p| md.path.to_str() == Some(p))
    };
    map.modules().iter().filter(is_one).collect()
}

/// Returns the exports of `module` that are in `wanted`.
fn exports_of(
    mem: &impl Memory,
    module: &Module,
    wanted: &[&'static str],
) -> Result<HashMap<&'static str, Addr>> {
    let mut found = HashMap::new();
    each_export(mem, module, |name, at| {
        if let Some(name) = wanted.iter().find(|w| w.as_bytes() == name) {
            found.entry(*name).or_insert(at);
        }
    })?;
    Ok(found)
}

impl Managed {
    /// Looks for a runtime among the modules in `map`.
    ///
    /// Returns [`Error::Invalid`] when there is one that can't be read.
    pub(crate) fn find(mem: &impl Memory, map: &Map) -> Result<Option<Self>> {
        for md in candidates(mem, map) {
            let Some(runtime) = runtime_in(mem, md)? else {
                continue;
            };
            let mut found = Managed {
                runtime,
                assemblies: Vec::new(),
            };
            let named = |(name, at)| Assembly {
                name,
                at,
                classes: OnceLock::new(),
            };
            found.assemblies = on!(found, r => r.assemblies(mem))?
                .into_iter()
                .map(named)
                .collect();
            return Ok(Some(found));
        }
        Ok(None)
    }

    /// Returns every loaded class, by assembly and name.
    pub(crate) fn classes(&self, mem: &impl Memory) -> Result<Vec<Class>> {
        let mut found = Vec::new();
        for assembly in &self.assemblies {
            for (name, &class) in self.classes_of(mem, assembly)? {
                found.push(Class {
                    assembly: assembly.name.clone(),
                    name: name.clone(),
                    size: present(on!(self, r => r.size(mem, class)))?.unwrap_or(0),
                });
            }
        }
        found.sort_by(|a, b| (&a.assembly, &a.name).cmp(&(&b.assembly, &b.name)));
        Ok(found)
    }

    /// Returns the static fields that the classes of `assembly` have in memory, or `None` when it isn't loaded.
    ///
    /// Those of a generic base class belong to the class that derives from it, since no other name leads to them.
    pub(crate) fn statics(
        &self,
        mem: &impl Memory,
        assembly: &str,
    ) -> Result<Option<Vec<(String, Field)>>> {
        let assembly = self.assembly(assembly);
        assembly.map(|a| self.statics_of(mem, a)).transpose()
    }

    fn statics_of(&self, mem: &impl Memory, assembly: &Assembly) -> Result<Vec<(String, Field)>> {
        let mut found = Vec::new();
        for (name, &class) in self.classes_of(mem, assembly)? {
            let mut next = Some(class);
            for _ in 0..DEPTH_MAX {
                let Some(class) = next else { break };
                let fields = present(on!(self, r => r.fields(mem, class)))?.unwrap_or_default();
                let statics = fields
                    .into_iter()
                    .filter(|f| matches!(f.place, Place::Static(Some(_))));
                found.extend(statics.map(|f| (format!("{name}.{}", f.name), f)));
                next = present(self.parent(mem, class))?.flatten();
                let base = match next {
                    Some(base) => present(on!(self, r => r.name(mem, base)))?,
                    None => None,
                };
                if !base.is_some_and(|base| base.contains('`')) {
                    break;
                }
            }
        }
        Ok(found)
    }

    /// Returns the address, assembly and name of every static field that holds a reference, by address.
    pub(crate) fn roots(&self, mem: &impl Memory) -> Result<Vec<(Addr, &str, String)>> {
        let mut found = Vec::new();
        for assembly in &self.assemblies {
            for (name, field) in self.statics_of(mem, assembly)? {
                let Place::Static(Some(at)) = field.place else {
                    continue;
                };
                let inside = self.references(mem, &name, field.kind, at)?;
                found.extend(
                    inside
                        .into_iter()
                        .map(|(at, n)| (at, assembly.name.as_str(), n)),
                );
            }
        }
        found.sort_unstable();
        Ok(found)
    }

    /// Follows `path`, a class and maybe fields, to an address, and adds each pointer it reads to `reads`.
    ///
    /// Returns `None` when `assembly` isn't loaded or has nothing with this name.
    pub(crate) fn follow(
        &self,
        mem: &impl Memory,
        assembly: &str,
        path: &str,
        reads: &mut Vec<Addr>,
    ) -> Result<Option<Addr>> {
        let Some((class, name, fields)) = self.split(mem, assembly, path)? else {
            return Ok(None);
        };
        let Some(fields) = fields else {
            let start = on!(self, r => r.start_of(mem, class))?;
            let unused = || Error::NoObject(format!("the program has not used {name} yet"));
            return start.ok_or_else(unused).map(Some);
        };
        let (mut class, mut base, mut at) = (class, None, Addr::default());
        let mut done = name.len();
        let mut parts = fields.split('.').peekable();
        while let Some(part) = parts.next() {
            let Some(field) = self.field(mem, class, part, base.is_none())? else {
                return Ok(None);
            };
            done += 1 + part.len();
            let so_far = &path[..done];
            at = match (field.place, base) {
                (Place::Object(offset), Some(base)) => base + offset,
                (Place::Static(Some(at)), _) => at,
                _ => {
                    let e = format!("the program has not used the class of {so_far} yet");
                    return Err(Error::NoObject(e));
                }
            };
            if parts.peek().is_none() {
                break;
            }
            (class, base) = match field.kind {
                Kind::Struct(class) => (class, Some(at)),
                Kind::Reference => {
                    reads.push(at);
                    let object = mem.read_ptr(at)?;
                    if object == Addr::default() {
                        return Err(Error::NoObject(format!("{so_far} is null")));
                    }
                    let class = self.class_of(mem, object)?;
                    let gone = || Error::NoObject(format!("{so_far} leads to no object"));
                    (class.ok_or_else(gone)?, Some(object + self.header(mem)))
                }
                _ => return Ok(None),
            };
        }
        Ok(Some(at))
    }

    /// Returns whether an assembly with this name is loaded.
    pub(crate) fn has(&self, assembly: &str) -> bool {
        self.assembly(assembly).is_some()
    }

    /// Splits `path` into the class with the longest name that it starts with, and the fields after it.
    fn split<'p>(
        &self,
        mem: &impl Memory,
        assembly: &str,
        path: &'p str,
    ) -> Result<Option<(Addr, &'p str, Option<&'p str>)>> {
        let Some(assembly) = self.assembly(assembly) else {
            return Ok(None);
        };
        let classes = self.classes_of(mem, assembly)?;
        let mut name = path;
        loop {
            if let Some(&class) = classes.get(name) {
                let fields = path[name.len()..].strip_prefix('.');
                return Ok(Some((class, name, fields)));
            }
            let Some((shorter, _)) = name.rsplit_once('.') else {
                return Ok(None);
            };
            name = shorter;
        }
    }

    /// Returns the loaded assembly with this name, ignoring case and `.dll` or `.exe`.
    fn assembly(&self, name: &str) -> Option<&Assembly> {
        let is_named = |a: &&Assembly| {
            let rest = name.get(a.name.len()..);
            let is_file = |rest: &str| {
                [".dll", ".exe"]
                    .iter()
                    .any(|e| rest.eq_ignore_ascii_case(e))
            };
            name.get(..a.name.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(&a.name))
                && rest.is_some_and(|rest| rest.is_empty() || is_file(rest))
        };
        self.assemblies.iter().find(is_named)
    }

    /// Returns the names of an assembly's loaded classes and where each is, which is read once.
    fn classes_of<'a>(
        &self,
        mem: &impl Memory,
        assembly: &'a Assembly,
    ) -> Result<&'a HashMap<String, Addr>> {
        if let Some(classes) = assembly.classes.get() {
            return Ok(classes);
        }
        let mut found = HashMap::new();
        for class in on!(self, r => r.classes(mem, assembly.at))? {
            if let Some(name) = present(on!(self, r => r.name(mem, class)))? {
                found.insert(name, class);
            }
        }
        Ok(assembly.classes.get_or_init(|| found))
    }

    /// Returns the field `name` of `class` or of the classes it derives from.
    fn field(
        &self,
        mem: &impl Memory,
        class: Addr,
        name: &str,
        is_static: bool,
    ) -> Result<Option<Field>> {
        let mut next = Some(class);
        for _ in 0..DEPTH_MAX {
            let Some(class) = next else { break };
            let is_it =
                |f: &Field| f.name == name && matches!(f.place, Place::Static(_)) == is_static;
            if let Some(field) = on!(self, r => r.fields(mem, class))?
                .into_iter()
                .find(is_it)
            {
                return Ok(Some(field));
            }
            next = self.parent(mem, class)?;
        }
        Ok(None)
    }

    fn parent(&self, mem: &impl Memory, class: Addr) -> Result<Option<Addr>> {
        on!(self, r => r.parent(mem, class))
    }

    /// Returns the class of the object at `object`, or `None` when there is no object.
    fn class_of(&self, mem: &impl Memory, object: Addr) -> Result<Option<Addr>> {
        on!(self, r => present(r.class_of(mem, object))).map(Option::flatten)
    }

    /// Returns how far an object's first field is from its start.
    fn header(&self, mem: &impl Memory) -> u64 {
        on!(self, r => r.header()) * mem.width().bytes() as u64
    }
}

/// Returns the runtime in `md`, if it has one.
fn runtime_in(mem: &impl Memory, md: &Module) -> Result<Option<Runtime>> {
    let unknown = |what: &str| {
        let e = format!(
            "the {what} runtime in {} can't be read, because it has not started or is of an unknown version",
            md.name()
        );
        Error::Invalid(e)
    };
    #[cfg(feature = "disasm")]
    {
        let exports = exports_of(mem, md, &mono::EXPORTS)?;
        if !exports.is_empty() {
            let found = present(mono::Mono::find(mem, md, &exports))?.flatten();
            return found
                .map(|m| Some(Runtime::Mono(m)))
                .ok_or_else(|| unknown("Mono"));
        }
    }
    if let Some(&at) = exports_of(mem, md, &[descriptor::EXPORT])?.get(descriptor::EXPORT) {
        let found = present(net::Net::find(mem, at))?.flatten();
        return found
            .map(|n| Some(Runtime::Net(n)))
            .ok_or_else(|| unknown(".NET"));
    }
    if NET_RUNTIMES
        .iter()
        .any(|n| md.name().eq_ignore_ascii_case(n))
    {
        let e = format!("{} is older than .NET 9, which mat can't read", md.name());
        return Err(Error::Invalid(e));
    }
    Ok(None)
}

/// Returns a field's name as the source has it, also for the field that the compiler adds for a property.
fn source_name(name: &str) -> &str {
    name.strip_prefix('<')
        .and_then(|n| n.strip_suffix(">k__BackingField"))
        .unwrap_or(name)
}

/// Returns every class that a Mono or .NET program has loaded, by assembly and name.
///
/// A program that uses neither has none.
///
/// # Errors
///
/// Returns [`Error::Invalid`] when its runtime can't be read, or a fatal error when the target is out of reach.
pub fn classes(mem: &impl Memory, map: &Map) -> Result<Vec<Class>> {
    match map.managed(mem)? {
        Some(managed) => managed.classes(mem),
        None => Ok(Vec::new()),
    }
}

#[cfg(all(test, feature = "disasm"))]
mod tests {
    use super::fixture::{HEAP, Program, Version, program, programs};
    use super::*;
    use crate::fixture::pe_file;
    use crate::{Backing, ChainSearch, Expr, SearchOptions, inspect, symbols, verify_chains};

    fn resolve(p: &Program, address: &str) -> Result<crate::Resolved> {
        address.parse::<Expr>()?.resolve(&p.mem, &p.mem.map()?)
    }

    fn label(p: &Program) -> String {
        format!("{:?} with pointers of {} bytes", p.version, p.p)
    }

    #[test]
    fn classes_are_listed_with_their_assembly() {
        for p in programs() {
            let found = classes(&p.mem, &p.mem.map().unwrap()).unwrap();
            let names: Vec<String> = (found.iter())
                .map(|c| format!("{}!{}", c.assembly, c.name))
                .collect();
            let mut expected = vec![
                "Assembly-Game!Game.Entity",
                "Assembly-Game!Game.Mode",
                "Assembly-Game!Game.Player",
                "Assembly-Game!Game.Player+Nested",
                "Assembly-Game!Game.Singleton`1",
                "Assembly-Game!Game.Unused",
                "Assembly-Game!Game.World",
                "corlib!System.Int32",
                "corlib!System.Object",
                "corlib!System.String",
                "corlib!System.Vec",
            ];
            // .NET only knows the classes that the program has used.
            expected.retain(|n| !p.version.is_net() || !n.contains("Unused"));
            assert_eq!(names, expected, "{}", label(&p));
            let size = found.iter().find(|c| c.name == "Game.Player").unwrap().size;
            assert!(size >= 36, "{}: {size}", label(&p));
        }
    }

    #[test]
    fn names_lead_to_static_fields_and_through_objects() {
        for p in programs() {
            let at = |path: &str| resolve(&p, &format!("Assembly-Game!Game.{path}"));
            let static_player = p.player();
            let expected = [
                ("World.player", static_player, vec![]),
                (
                    "World.player.health",
                    p.health(p.alice),
                    vec![static_player],
                ),
                (
                    "World.player.next.health",
                    p.health(p.bob),
                    vec![static_player, p.field(p.alice, "next")],
                ),
                (
                    "World.player.pos.y",
                    p.field(p.alice, "pos") + 4,
                    vec![static_player],
                ),
                (
                    "World.player.Auto",
                    p.field(p.alice, "<Auto>k__BackingField"),
                    vec![static_player],
                ),
                ("Player", p.player_start(), vec![]),
            ];
            for (path, address, reads) in expected {
                let found = at(path).unwrap_or_else(|e| panic!("{}: {path}: {e}", label(&p)));
                assert_eq!(found.at, Addr::new(address), "{}: {path}", label(&p));
                let reads: Vec<Addr> = reads.into_iter().map(Addr::new).collect();
                assert_eq!(found.reads, reads, "{}: {path}", label(&p));
            }
            let value = |path: &str| p.mem.read::<u32>(at(path).unwrap().at).unwrap();
            assert_eq!(value("World.counter"), 1_234_567);
            assert_eq!(value("World.origin.x"), 1.5f32.to_bits());
            assert_eq!(value("Player+Nested.depth"), 77);
            // The generic base class has its own static fields for each class it is made for.
            assert_eq!(value("World.uses"), 42);
            assert_eq!(
                p.mem.read_ptr(at("World.Instance").unwrap().at).unwrap(),
                Addr::new(p.world)
            );
        }
    }

    #[test]
    fn assemblies_are_found_by_name_or_file_in_any_case() {
        let p = program(Version::Mono, Width::W64);
        for name in [
            "Assembly-Game",
            "assembly-game",
            "Assembly-Game.dll",
            "ASSEMBLY-GAME.EXE",
        ] {
            let found = resolve(&p, &format!("{name}!Game.World.player"));
            assert_eq!(found.unwrap().at, Addr::new(p.player()), "{name}");
        }
        for name in [
            "Assembly",
            "Assembly-Game.txt",
            "Assembly-Gamer",
            "Ässembly-Game",
        ] {
            let error = resolve(&p, &format!("{name}!Game.World.player")).unwrap_err();
            assert!(matches!(error, Error::NoModule(_)), "{name}: {error}");
        }
    }

    #[test]
    fn a_name_that_leads_nowhere_says_why() {
        for p in programs() {
            let error = |path: &str| {
                let found = resolve(&p, &format!("Assembly-Game!Game.{path}"));
                match found.unwrap_err() {
                    Error::NoObject(e) => e,
                    Error::NoSymbol { name, .. } => format!("no {name}"),
                    e => panic!("{}: {path}: {e}", label(&p)),
                }
            };
            assert_eq!(error("World.nobody.health"), "Game.World.nobody is null");
            for missing in [
                "Worlds",
                "World.nothing",
                "World.Skipped",
                "World.perThread",
                "World.counter.x",
                "World.player.counter",
                "Player.health",
                "World.",
            ] {
                assert_eq!(
                    error(missing),
                    format!("no Game.{missing}"),
                    "{}",
                    label(&p)
                );
            }
            let expected = match p.version.is_net() {
                true => "no Game.Unused.never",
                false => "the program has not used the class of Game.Unused.never yet",
            };
            assert_eq!(error("Unused.never"), expected);
        }
        // A reference to something that is no object, as when the garbage collector has just moved it.
        let mut p = program(Version::Net11, Width::W64);
        let player = p.player();
        p.ptr(player, HEAP + 8);
        let error = resolve(&p, "Assembly-Game!Game.World.player.health").unwrap_err();
        assert_eq!(error.to_string(), "Game.World.player leads to no object");
    }

    #[test]
    fn the_symbols_of_an_assembly_are_its_static_fields() {
        for p in programs() {
            let map = p.mem.map().unwrap();
            let found = symbols(&p.mem, &map, "assembly-game").unwrap();
            let mut names: Vec<&str> = found.iter().map(|s| s.name.as_str()).collect();
            names.sort_unstable();
            let expected = [
                "Game.Player+Nested.depth",
                "Game.World.Instance",
                "Game.World.counter",
                "Game.World.nobody",
                "Game.World.origin",
                "Game.World.player",
                "Game.World.uses",
            ];
            assert_eq!(names, expected, "{}", label(&p));
            for s in &found {
                let at = resolve(&p, &format!("Assembly-Game!{}", s.name))
                    .unwrap()
                    .at;
                assert_eq!(at, s.at, "{}: {}", label(&p), s.name);
            }
            // The module of the runtime itself still lists its functions.
            let native = map.modules()[0].name().into_owned();
            assert!(symbols(&p.mem, &map, &native).unwrap().len() > 1);
            assert!(matches!(
                symbols(&p.mem, &map, "other"),
                Err(Error::NoModule(_))
            ));
        }
    }

    /// Returns each row's name and what its first slot holds, with addresses left out.
    fn rows(p: &Program, at: &[u64], len: usize) -> Vec<(String, String)> {
        let map = p.mem.map().expect("the fixture is readable");
        let at: Vec<Addr> = at.iter().copied().map(Addr::new).collect();
        let rows = inspect(&p.mem, &map, &at, len).expect("the fixture is readable");
        let shown = |r: crate::Row| {
            let text = r.cells[0].describe(&map);
            let words = text.split(' ').filter(|w| !w.starts_with("0x"));
            (
                r.name.unwrap_or_default(),
                words.collect::<Vec<_>>().join(" "),
            )
        };
        rows.into_iter().map(shown).collect()
    }

    #[test]
    fn an_object_is_shown_by_its_fields() {
        for mut p in programs() {
            let mut found = rows(&p, &[p.alice], 0x100);
            let start = found.remove(0);
            assert_eq!(start.1, "-> (vtable of Game.Player)", "{}", label(&p));
            found.sort();
            let expected = [
                ("Auto", "i32 31"),
                ("alive", "bool true"),
                ("health", "i32 100"),
                ("items", "-> (System.Int32[])"),
                ("letter", "\"Q\""),
                ("mode", "u8 5"),
                ("name", "-> \"Alice\""),
                ("next", "-> (Game.Entity)"),
                ("pos.x", "f32 12.5"),
                ("pos.y", "f32 -3"),
            ];
            let expected = expected.map(|(name, value)| (name.to_owned(), value.to_owned()));
            assert_eq!(found, expected, "{}", label(&p));
            // Only whole fields within the length are shown.
            let header = p.header() as usize + 1;
            assert_eq!(rows(&p, &[p.alice], header).len(), 1);
            assert_eq!(rows(&p, &[p.bob], 0x100)[2].1, "null");
            // Objects of different classes have no fields in common to compare by, and other memory has none.
            assert_eq!(rows(&p, &[p.alice, p.bob], 0x20)[0].0, "");
            assert!(
                rows(&p, &[p.alice + p.p], 0x20)
                    .iter()
                    .all(|r| r.0.is_empty())
            );
            // A reference is not trusted to lead to an object.
            let next = p.field(p.alice, "next");
            p.ptr(next, HEAP + 4);
            let found = rows(&p, &[p.alice], 0x100);
            assert_eq!(found.iter().find(|r| r.0 == "next").unwrap().1, "->");
        }
    }

    #[test]
    fn strings_and_arrays_show_what_they_hold() {
        for mut p in programs() {
            let own = |found: Vec<(String, String)>| {
                let own = found.into_iter().skip(1);
                own.map(|(name, value)| format!("{name} {value}"))
                    .collect::<Vec<_>>()
            };
            let long = p.string(&"0123456789".repeat(10));
            let found = own(rows(&p, &[long], 0x100));
            let expected = format!("text {:?}", &"0123456789".repeat(7)[..64]);
            assert_eq!(found, ["length i32 100", &expected], "{}", label(&p));
            let empty = p.string("");
            assert_eq!(own(rows(&p, &[empty], 0x100)), ["length i32 0"]);
            // Two are compared as far as the shorter one goes.
            let (many, few) = (p.numbers(&[7, 8, 9]), p.numbers(&[1, 2]));
            let found = own(rows(&p, &[many, few], 0x100));
            assert_eq!(
                found,
                ["length i32 3", "[0] i32 7", "[1] i32 8"],
                "{}",
                label(&p)
            );
            // A length that makes no sense reads no further than asked.
            let len = few + p.header() + if p.version.is_net() { 0 } else { p.p };
            p.int(len, u32::MAX);
            assert!(rows(&p, &[few], 0x40).len() <= 16);
        }
    }

    #[test]
    fn the_objects_of_a_class_are_found_and_nothing_else() {
        for mut p in programs() {
            let mut expected = vec![p.bob, p.add_entity(), p.add_entity()];
            let start = p.entity_start();
            // The runtime's data holds the same pointer, and so may an object with other things behind it.
            p.ptr(0x2000_f000, start);
            let fake = HEAP + 0xf00;
            p.ptr(fake, start);
            p.ptr(fake + p.p * 2, 3);
            p.ptr(fake + p.p, 3);
            // Stacks and code lie in regions of their own.
            let start = &start.to_le_bytes()[..p.p as usize];
            p.mem = std::mem::replace(&mut p.mem, crate::fixture::Fixture::new()).region(
                0x6000_0000,
                start,
                "rwx",
                Backing::Private,
            );
            let map = p.mem.map().unwrap();
            let opts = SearchOptions::default();
            let find = |assembly, class| objects(&p.mem, &map, assembly, class, &opts);
            let found = find("Assembly-Game", "Game.Entity").unwrap();
            expected.sort_unstable();
            let expected: Vec<Addr> = expected.into_iter().map(Addr::new).collect();
            assert_eq!(found, expected, "{}", label(&p));
            // Those of classes that derive from it have their own.
            let found = find("assembly-game.dll", "Game.Player").unwrap();
            assert_eq!(found, [Addr::new(p.alice)], "{}", label(&p));
            assert!(matches!(
                find("other", "Game.Player"),
                Err(Error::NoModule(_))
            ));
            for missing in ["Game.Nothing", "Game.World.player"] {
                let error = find("Assembly-Game", missing).unwrap_err();
                assert!(
                    matches!(error, Error::NoSymbol { .. }),
                    "{missing}: {error}"
                );
            }
        }
        // Without a runtime there are no assemblies.
        let native = crate::fixture::Fixture::new().data(0x1000, &[1]);
        let map = native.map().unwrap();
        let error = objects(&native, &map, "app", "Player", &SearchOptions::default());
        assert!(matches!(error, Err(Error::NoModule(_))));
        assert!(classes(&native, &map).unwrap().is_empty());
    }

    #[test]
    fn chains_start_at_static_fields_by_name() {
        for p in programs() {
            let target = Addr::new(p.health(p.bob));
            let mut search = ChainSearch::new(target);
            (search.max_offset, search.depth) = (0x80, 2);
            let found = search.run(&p.mem).unwrap();
            let next = p.field(p.alice, "next") - p.alice;
            let health = p.health(p.bob) - p.bob;
            let expected = format!("[[Assembly-Game!Game.World.player]+{next:#x}]+{health:#x}");
            let texts: Vec<String> = found.iter().map(Expr::to_string).collect();
            assert!(texts.contains(&expected), "{}: {texts:?}", label(&p));
            // Only the last pass may leave out memory, and a chain found on the way is the same.
            search.depth = 3;
            assert!(
                search
                    .run(&p.mem)
                    .unwrap()
                    .iter()
                    .any(|c| c.to_string() == expected)
            );
            // They hold in another run, and one whose names lead nowhere there is dropped.
            let other = program(p.version, p.mem.width());
            let kept = search.also(&other.mem, target).run(&p.mem).unwrap();
            assert!(kept.iter().any(|c| c.to_string() == expected));
            let gone = [
                "Assembly-Game!Game.World.nobody.next",
                "Assembly-Game!Game.Gone.player",
                "Gone!Game.World.player",
                &expected,
            ];
            let gone = gone.map(|c| c.parse::<Expr>().unwrap());
            let kept = verify_chains(&p.mem, &gone, target).unwrap();
            assert_eq!(kept, gone[3..], "{}", label(&p));
        }
    }

    #[test]
    fn a_runtime_that_cannot_be_read_is_an_error_only_for_managed_names() {
        let mut p = program(Version::Net11, Width::W64);
        // A contract of another version may follow other rules.
        let json = p.mem.read_bytes(0x2000_0000u64, 0x1_0000).unwrap();
        let at = json.windows(4).position(|w| w == b"\"c1\"").unwrap() as u64;
        p.mem.put(0x2000_0000 + at, b"\"c2\"");
        let map = p.mem.map().unwrap();
        let error = classes(&p.mem, &map).unwrap_err().to_string();
        assert!(
            error.starts_with("the .NET runtime in coreclr.dll can't be read"),
            "{error}"
        );
        assert!(resolve(&p, "coreclr.dll!other").is_ok());
        let missing = resolve(&p, "coreclr.dll!missing").unwrap_err();
        assert!(matches!(missing, Error::NoSymbol { .. }), "{missing}");
        assert!(matches!(
            resolve(&p, "app!Game.World"),
            Err(Error::Invalid(_))
        ));
        // Up to .NET 8 the runtime describes nothing.
        let old = crate::fixture::Fixture::new()
            .region(
                0x1_0000,
                &pe_file(Width::W64),
                "r--",
                Backing::File("/x/coreclr.dll".into()),
            )
            .region(0x1_1000, &[0; 0x7000], "r-x", Backing::Private);
        let error = classes(&old, &old.map().unwrap()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "coreclr.dll is older than .NET 9, which mat can't read"
        );
    }

    #[test]
    fn damaged_data_gives_errors_and_never_hangs_or_panics() {
        // Bytes all over the runtime's data are wrong once each.
        let damage = |mut p: Program| {
            for i in (0..0x4000u64).step_by(11) {
                let at = 0x2000_0010 + i;
                let was = p.mem.read_bytes(at, 1).unwrap();
                p.mem.put(at, &[was[0] ^ (1 << (i % 8)) ^ 0x10]);
                let map = p.mem.map().unwrap();
                let _ = classes(&p.mem, &map);
                let _ = symbols(&p.mem, &map, "Assembly-Game");
                let _ = resolve(&p, "Assembly-Game!Game.World.player.next.pos.x");
                let _ = inspect(&p.mem, &map, &[Addr::new(p.alice)], 0x100);
                // This starts threads, so it runs for fewer of them.
                if i % 5 == 0 {
                    let opts = SearchOptions::default();
                    let _ = objects(&p.mem, &map, "Assembly-Game", "Game.Entity", &opts);
                }
                p.mem.put(at, &was);
            }
        };
        std::thread::scope(|s| {
            for p in programs() {
                s.spawn(move || damage(p));
            }
        });
    }
}
