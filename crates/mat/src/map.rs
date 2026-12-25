//! What a target has mapped at one moment: its regions and its modules.

use std::borrow::Cow;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use crate::managed::Managed;
use crate::{Addr, Error, Expr, Memory, Result, Width, image};

/// What backs a region's pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backing {
    /// Private memory without a file, such as a heap or a stack, which starts as zeros.
    Private,
    /// A mapped file or device, by the name it had when it was mapped.
    File(PathBuf),
    /// Anything else, such as shared memory or pages of the kernel.
    Other,
}

impl Backing {
    /// Returns the mapped file, if there is one.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Backing::File(path) => Some(path),
            Backing::Private | Backing::Other => None,
        }
    }
}

/// One mapped region.
///
/// Guard pages count as neither readable nor writable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    /// The first address.
    pub start: Addr,
    /// The address one past the last.
    pub end: Addr,
    /// Whether the pages can be read.
    pub readable: bool,
    /// Whether the pages can be written.
    pub writable: bool,
    /// Whether the pages can run code.
    pub executable: bool,
    /// Whether the mapping is shared with other processes or a file, so writes reach them too.
    pub shared: bool,
    /// What backs the pages.
    pub backing: Backing,
    /// The mapped file or a name such as `[heap]`, as the system lists it.
    pub name: String,
}

impl Region {
    /// Returns the region's size in bytes.
    pub fn size(&self) -> u64 {
        self.end - self.start
    }

    /// Returns whether `at` lies in the region.
    pub fn contains(&self, at: Addr) -> bool {
        (self.start..self.end).contains(&at)
    }

    /// Returns the permissions as `rwx`, with `-` for each one missing.
    pub fn perms(&self) -> String {
        let flag = |on, c| if on { c } else { '-' };
        [
            flag(self.readable, 'r'),
            flag(self.writable, 'w'),
            flag(self.executable, 'x'),
        ]
        .into_iter()
        .collect()
    }
}

/// An ELF or PE image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    /// The mapped file.
    pub path: PathBuf,
    /// The address of its header, which offsets count from.
    pub base: Addr,
    /// The address one past its image, sized from its own header, or past the mapping of a file that is only mapped as data.
    pub end: Addr,
    /// How wide its pointers are, if its header tells.
    pub width: Option<Width>,
    /// Whether it is loaded to run, and not its file mapped as data.
    pub is_loaded: bool,
}

impl Module {
    /// Returns the file name, borrowed from the path unless it isn't valid UTF-8.
    pub fn name(&self) -> Cow<'_, str> {
        match self.path.to_string_lossy() {
            Cow::Borrowed(s) => Cow::Borrowed(base_name(s)),
            Cow::Owned(s) => Cow::Owned(base_name(&s).to_owned()),
        }
    }

    /// Returns the image's size in bytes.
    pub fn size(&self) -> u64 {
        self.end - self.base
    }

    /// Returns whether `at` lies in the image.
    pub fn contains(&self, at: Addr) -> bool {
        (self.base..self.end).contains(&at)
    }
}

/// Returns the last component of a path in either separator style.
// Both styles count because Windows paths show up under Wine.
pub(crate) fn base_name(s: &str) -> &str {
    s.rsplit(['/', '\\']).next().unwrap_or_default()
}

/// The regions and modules a target had at one moment.
///
/// It does not follow the target, so take a new one after modules were loaded.
#[derive(Clone, Debug, Default)]
pub struct Map {
    regions: Vec<Region>,
    modules: Vec<Module>,
    /// The Mono or .NET runtime, once something asked for it.
    managed: OnceLock<Option<Arc<Managed>>>,
}

impl Map {
    /// Reads the map of `mem`, with modules sized from their own headers.
    pub(crate) fn of(mem: &impl Memory) -> Result<Self> {
        let regions = mem.regions()?;
        let modules = find_modules(mem, &regions)?;
        Ok(Map {
            regions,
            modules,
            managed: OnceLock::new(),
        })
    }

    /// Returns the runtime of a Mono or .NET program, which is looked for once.
    ///
    /// Returns [`Error::Invalid`] when it can't be read, and looks again the next time.
    pub(crate) fn managed(&self, mem: &impl Memory) -> Result<Option<Arc<Managed>>> {
        if let Some(managed) = self.managed.get() {
            return Ok(managed.clone());
        }
        let found = Managed::find(mem, self)?.map(Arc::new);
        Ok(self.managed.get_or_init(|| found).clone())
    }

    /// Returns every region, by address.
    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    /// Returns every module, by address.
    ///
    /// A file that is loaded and also mapped as data counts once, where it is loaded.
    pub fn modules(&self) -> &[Module] {
        &self.modules
    }

    /// Returns the region that holds `at`.
    pub fn region_at(&self, at: Addr) -> Option<&Region> {
        let next = self.regions.partition_point(|r| r.end <= at);
        self.regions.get(next).filter(|r| r.contains(at))
    }

    /// Returns the one module named `name`, ignoring case.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoModule`] or [`Error::AmbiguousModule`] unless exactly one module has that name.
    pub fn module(&self, name: &str) -> Result<&Module> {
        let named = |md: &&Module| md.name().eq_ignore_ascii_case(name);
        let matching: Vec<&Module> = self.modules.iter().filter(named).collect();
        match matching.as_slice() {
            [md] => Ok(md),
            [] => Err(Error::NoModule(name.to_owned())),
            _ => Err(Error::AmbiguousModule {
                name: name.to_owned(),
                count: matching.len(),
            }),
        }
    }

    /// Returns the module that holds `at`, and the offset into it.
    pub fn locate(&self, at: Addr) -> Option<(&Module, u64)> {
        let md = self.modules.iter().find(|md| md.contains(at))?;
        Some((md, at - md.base))
    }

    /// Returns `at` as `module.dll+0x10` when it lies in a module.
    ///
    /// The label is an [`Expr`], so a name such as `my module.dll` is quoted.
    pub fn label(&self, at: Addr) -> Option<String> {
        let (md, offset) = self.locate(at)?;
        Some(format!(
            "{}+{offset:#x}",
            Expr::Module(md.name().into_owned())
        ))
    }

    /// Returns the readable regions, clipped to `md`'s image.
    pub fn regions_of(&self, md: &Module) -> Vec<Region> {
        self.clipped(&(md.base..md.end))
    }
}

/// Which memory a scan, search or dump reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// Writable regions, where live values are.
    #[default]
    Writable,
    /// Every readable region.
    All,
    /// The image of the module with this name.
    Module(String),
    /// The addresses in this range.
    Range(Range<Addr>),
}

impl Map {
    /// Returns the readable regions in `scope`, clipped to it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoModule`] or [`Error::AmbiguousModule`] unless exactly one module has the scope's name.
    pub fn in_scope(&self, scope: &Scope) -> Result<Vec<Region>> {
        let readable = self.regions.iter().filter(|r| r.readable);
        Ok(match scope {
            Scope::Writable => readable.filter(|r| r.writable).cloned().collect(),
            Scope::All => readable.cloned().collect(),
            Scope::Module(name) => self.regions_of(self.module(name)?),
            Scope::Range(range) => self.clipped(range),
        })
    }

    /// Returns the readable regions, clipped to `range`.
    fn clipped(&self, range: &Range<Addr>) -> Vec<Region> {
        let inside = |r: &&Region| r.readable && r.start < range.end && range.start < r.end;
        let clip = |r: &Region| Region {
            start: r.start.max(range.start),
            end: r.end.min(range.end),
            ..r.clone()
        };
        self.regions.iter().filter(inside).map(clip).collect()
    }
}

/// Returns the images in `regions`, one for each file.
fn find_modules(mem: &impl Memory, regions: &[Region]) -> Result<Vec<Module>> {
    let mut found: Vec<Module> = Vec::new();
    for r in regions {
        let Some(path) = r.backing.path() else {
            continue;
        };
        let known = found.iter_mut().find(|md| md.path == path);
        // Managed runtimes map the header a second time inside the loaded image.
        if known.as_ref().is_some_and(|md| md.is_loaded) {
            continue;
        }
        let Some(image) = image::at(mem, regions, r)? else {
            continue;
        };
        let md = Module {
            path: path.to_owned(),
            base: r.start,
            end: image.end,
            width: image.width,
            is_loaded: image.is_loaded,
        };
        match known {
            Some(copy) if md.is_loaded => *copy = md,
            Some(_) => {}
            None => found.push(md),
        }
    }
    found.sort_by_key(|md| md.base);
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{Fixture, pe_file};

    fn dll() -> Backing {
        Backing::File("/x/my module.dll".into())
    }

    /// A target with a DLL loaded at 0x20000, whose code no file backs, as under Wine.
    fn loaded() -> Fixture {
        Fixture::new()
            .region(0x2_0000, &pe_file(Width::W64), "r--", dll())
            .region(0x2_1000, &[0x90; 0x2000], "r-x", Backing::Private)
    }

    #[test]
    fn a_module_is_where_its_image_is_loaded_and_not_where_its_file_is_mapped() {
        let range = |mem: Fixture| -> Vec<_> {
            let map = mem.map().unwrap();
            let mods = map.modules().iter();
            mods.map(|md| (md.base.get(), md.end.get(), md.is_loaded))
                .collect()
        };
        let whole = [(0x2_0000, 0x2_8000, true)];
        assert_eq!(range(loaded()), whole);
        // Managed runtimes map the header a second time where the code starts.
        let mut twice = loaded();
        twice.put(0x2_1000, &pe_file(Width::W64));
        assert_eq!(range(twice), whole);
        let mut file = pe_file(Width::W64);
        file.resize(0x2000, 0);
        let with_copy = loaded().region(0x1_0000, &file, "r--", dll());
        assert_eq!(range(with_copy), whole);
        // A file that is only mapped as data must not cover the memory after it.
        let copy = Fixture::new().region(0x1_0000, &file, "r--", dll());
        assert_eq!(range(copy), [(0x1_0000, 0x1_2000, false)]);
    }

    #[test]
    fn addresses_are_labelled_with_names_that_parse_again() {
        let mem = loaded().data(0x5000, &[1]);
        let map = mem.map().unwrap();
        let label = map.label(Addr::new(0x2_1040)).unwrap();
        assert_eq!(label, "\"my module.dll\"+0x1040");
        let expr: Expr = label.parse().unwrap();
        assert_eq!(expr.resolve(&mem, &map).unwrap().at, Addr::new(0x2_1040));
        assert_eq!(map.label(Addr::new(0x5000)), None);
        assert_eq!(map.label(Addr::new(0x2_8000)), None);
        assert_eq!(
            map.module("MY module.dll").unwrap().base,
            Addr::new(0x2_0000)
        );
        assert!(matches!(map.module("other.dll"), Err(Error::NoModule(_))));
    }

    #[test]
    fn regions_are_found_by_address_and_clipped_to_a_module() {
        let mem = loaded().region(0x2_7000, &[1; 0x3000], "rw-", Backing::Private);
        let map = mem.map().unwrap();
        let start = |at| map.region_at(Addr::new(at)).map(|r| r.start.get());
        assert_eq!(start(0x2_1fff), Some(0x2_1000));
        assert_eq!(start(0x2_3000), None);
        assert_eq!(start(0), None);
        let inside = map.regions_of(&map.modules()[0]);
        let ends: Vec<_> = inside.iter().map(|r| r.end.get()).collect();
        assert_eq!(ends, [0x2_1000, 0x2_3000, 0x2_8000]);
        assert_eq!(inside[1].perms(), "r-x");
        let count = |scope: &Scope| map.in_scope(scope).unwrap().len();
        assert_eq!((count(&Scope::Writable), count(&Scope::All)), (1, 3));
        assert_eq!(count(&Scope::Module("my module.dll".into())), 3);
        let range = Addr::new(0x2_0ff0)..Addr::new(0x2_1010);
        let part = map.in_scope(&Scope::Range(range)).unwrap();
        assert_eq!((part[0].size(), part[1].size()), (0x10, 0x10));
        assert!(map.in_scope(&Scope::Module("no.dll".into())).is_err());
    }

    #[test]
    fn an_images_width_comes_from_its_header() {
        for width in [Width::W32, Width::W64] {
            let mem = Fixture::new()
                .region(0x2_0000, &pe_file(width), "r--", dll())
                .region(0x2_1000, &[0x90], "r-x", dll());
            assert_eq!(mem.map().unwrap().modules()[0].width, Some(width));
        }
    }
}
