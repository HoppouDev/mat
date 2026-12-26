//! What a target has mapped at one moment.

use std::ffi::c_char;
use std::mem::MaybeUninit;

use mat::{Addr, Map, Memory};

use crate::give::{MatList, MatOwner, give_text, given, text};
use crate::status::{MatStatus, attempt};
use crate::target::MatTarget;

/// One mapped region.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatRegion {
    /// The first address.
    pub start: u64,
    /// The address one past the last.
    pub end: u64,
    /// Whether it can be read.
    pub readable: bool,
    /// Whether it can be written.
    pub writable: bool,
    /// Whether it can run code.
    pub executable: bool,
    /// Whether writes reach other processes or a file too.
    pub shared: bool,
    /// The mapped file or a name such as `[heap]`, as the system lists it.
    pub name: *const c_char,
}

/// One program or library file in memory.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatModule {
    /// The file's name.
    pub name: *const c_char,
    /// The file with its folder.
    pub path: *const c_char,
    /// Where it starts.
    pub base: u64,
    /// The address one past its end.
    pub end: u64,
    /// Whether it is loaded to run, and not its file mapped as data.
    pub is_loaded: bool,
}

/// The regions and modules a target had at one moment.
///
/// It does not follow the target, so make a new one after modules were loaded.
#[derive(Debug)]
pub struct MatMap {
    pub(crate) map: Map,
    regions: Vec<MatRegion>,
    modules: Vec<MatModule>,
    /// Holds the texts of the regions and modules.
    _owner: MatOwner,
}

impl MatMap {
    fn new(map: Map) -> Self {
        let mut owner = MatOwner::default();
        let region = |r: &mat::Region| MatRegion {
            start: r.start.get(),
            end: r.end.get(),
            readable: r.readable,
            writable: r.writable,
            executable: r.executable,
            shared: r.shared,
            name: owner.text(&r.name),
        };
        let regions = map.regions().iter().map(region).collect();
        let module = |m: &mat::Module| MatModule {
            name: owner.text(&m.name()),
            path: owner.text(&m.path.to_string_lossy()),
            base: m.base.get(),
            end: m.end.get(),
            is_loaded: m.is_loaded,
        };
        let modules = map.modules().iter().map(module).collect();
        MatMap {
            map,
            regions,
            modules,
            _owner: owner,
        }
    }

    /// Returns what C sees of `module`.
    fn shown(&self, module: &mat::Module) -> *const MatModule {
        let found = self.modules.iter().find(|m| m.base == module.base.get());
        found.map_or(std::ptr::null(), std::ptr::from_ref)
    }
}

/// Reads the regions and modules of a target.
#[unsafe(no_mangle)]
pub extern "C" fn mat_map_new(
    target: Option<&MatTarget>,
    out: Option<&mut MaybeUninit<Box<MatMap>>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        out.write(Box::new(MatMap::new(target.mem.map()?)));
        Ok(())
    })
}

/// Frees a map, and with it the regions and modules it gave out.
#[unsafe(no_mangle)]
pub extern "C" fn mat_map_free(map: Option<Box<MatMap>>) {
    drop(map);
}

/// Returns the first of the map's regions, by address, and puts their number into `len`.
///
/// They belong to the map.
#[unsafe(no_mangle)]
pub extern "C" fn mat_map_regions(
    map: Option<&MatMap>,
    len: Option<&mut MaybeUninit<usize>>,
) -> *const MatRegion {
    let regions = map.map_or(&[][..], |map| &map.regions);
    if let Some(len) = len {
        len.write(regions.len());
    }
    regions.as_ptr()
}

/// Returns the first of the map's modules, by address, and puts their number into `len`.
///
/// They belong to the map.
#[unsafe(no_mangle)]
pub extern "C" fn mat_map_modules(
    map: Option<&MatMap>,
    len: Option<&mut MaybeUninit<usize>>,
) -> *const MatModule {
    let modules = map.map_or(&[][..], |map| &map.modules);
    if let Some(len) = len {
        len.write(modules.len());
    }
    modules.as_ptr()
}

/// Returns the one module called `name`, ignoring case, which belongs to the map.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_map_module(
    map: Option<&MatMap>,
    name: *const c_char,
    out: Option<&mut MaybeUninit<*const MatModule>>,
) -> MatStatus {
    attempt(|| {
        let (map, out) = (given(map, "map")?, given(out, "out")?);
        // SAFETY: C passes a text or null.
        let name = unsafe { text(name, "name") }?;
        out.write(map.shown(map.map.module(name)?));
        Ok(())
    })
}

/// Returns the module that holds `at`, which belongs to the map, or null when none does.
#[unsafe(no_mangle)]
pub extern "C" fn mat_map_module_at(map: Option<&MatMap>, at: u64) -> *const MatModule {
    let found = map.and_then(|m| Some(m.shown(m.map.locate(Addr::new(at))?.0)));
    found.unwrap_or(std::ptr::null())
}

/// Returns the region that holds `at`, which belongs to the map, or null when none does.
#[unsafe(no_mangle)]
pub extern "C" fn mat_map_region_at(map: Option<&MatMap>, at: u64) -> *const MatRegion {
    let holds = |r: &&MatRegion| (r.start..r.end).contains(&at);
    let found = map.and_then(|m| m.regions.iter().find(holds));
    found.map_or(std::ptr::null(), std::ptr::from_ref)
}

/// Returns `at` as `module.dll+0x10`, or as a plain number outside every module, which `mat_text_free` frees.
#[unsafe(no_mangle)]
pub extern "C" fn mat_map_label(
    map: Option<&MatMap>,
    at: u64,
    out: Option<&mut MaybeUninit<*mut c_char>>,
) -> MatStatus {
    attempt(|| {
        let (map, out) = (given(map, "map")?, given(out, "out")?);
        let at = Addr::new(at);
        give_text(out, &map.map.label(at).unwrap_or_else(|| at.to_string()));
        Ok(())
    })
}

/// A function or variable that a module exports, or a static field of an assembly.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatSymbol {
    /// The name as the file has it, which is mangled for C++.
    pub name: *const c_char,
    /// Where it is.
    pub at: u64,
}

/// Symbols.
pub type MatSymbols = MatList<MatSymbol>;

/// Lists what the module `name` exports, or the static fields of the Mono or .NET assembly `name`, by address.
///
/// An expression can name them as `module.dll!name`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_symbols(
    target: Option<&MatTarget>,
    map: Option<&MatMap>,
    name: *const c_char,
    out: Option<&mut MaybeUninit<Box<MatSymbols>>>,
) -> MatStatus {
    attempt(|| {
        let (target, map) = (given(target, "target")?, given(map, "map")?);
        let out = given(out, "out")?;
        // SAFETY: C passes a text or null.
        let name = unsafe { text(name, "name") }?;
        let mut owner = MatOwner::default();
        let symbol = |s: &mat::Symbol| MatSymbol {
            name: owner.text(&s.name),
            at: s.at.get(),
        };
        let all = mat::symbols(&target.mem, &map.map, name)?;
        let all = all.iter().map(symbol).collect();
        out.write(MatList::new(all, owner));
        Ok(())
    })
}

/// Frees a list of symbols.
#[unsafe(no_mangle)]
pub extern "C" fn mat_symbols_free(list: Option<Box<MatSymbols>>) {
    drop(list);
}
