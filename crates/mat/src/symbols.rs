//! Names that a loaded image exports, read from its tables in memory.

use crate::image::{self, ElfFields, part, u16_at, u32_at};
use crate::managed::Place;
use crate::{Addr, Error, Map, Memory, Module, Result, Width};

/// Offset of the count of data directories in the PE header, for 32-bit and 64-bit images.
///
/// The export directory is the first one, right after it.
const PE_DIRECTORIES: [usize; 2] = [0x74, 0x84];
/// Bytes of the PE export directory's header.
const PE_EXPORTS_LEN: usize = 40;
/// The longest symbol name read on its own, more than compilers let one be.
const NAME_MAX: usize = 4096;
/// The program header type of the dynamic section.
const PT_DYNAMIC: u64 = 2;
/// The program header type of a loaded segment.
const PT_LOAD: u64 = 1;
/// The section numbers from here on have a special meaning, such as an absolute value.
const SHN_LORESERVE: u64 = 0xff00;
/// The bit that marks an old version of a symbol, which new programs are not linked to.
const VERSYM_HIDDEN: u64 = 0x8000;

/// A function or variable that a module exports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    /// The name as the file has it, which is mangled for C++.
    pub name: String,
    /// Where it is.
    ///
    /// For an indirect function, such as `memcpy` in glibc, it is the function that picks the real one.
    pub at: Addr,
}

/// Returns the functions and variables that the module `name` exports, or the static fields of the assembly `name`, by address.
///
/// Those a Windows module forwards to another one are left out.
/// An assembly is one that a Mono or .NET program has loaded, and only fields of classes it has used are in memory.
///
/// # Errors
///
/// Returns [`Error::NoModule`] or [`Error::AmbiguousModule`] unless there is exactly one, [`Error::Invalid`] when the program's runtime can't be read, or a fatal error when the target is out of reach.
pub fn symbols(mem: &impl Memory, map: &Map, name: &str) -> Result<Vec<Symbol>> {
    let mut found = Vec::new();
    let module = map.module(name);
    if let Ok(module) = &module {
        each_export(mem, module, |name, at| {
            let name = String::from_utf8_lossy(name).into_owned();
            found.push(Symbol { name, at });
        })?;
    }
    let managed = match map.managed(mem) {
        // A native module does not care about the runtime.
        Err(Error::Invalid(_)) if !found.is_empty() => None,
        managed => managed?,
    };
    let fields = match &managed {
        Some(managed) => managed.statics(mem, name)?,
        None => None,
    };
    // A name that is neither a module nor an assembly gives the error about the module.
    if fields.is_none() {
        module?;
    }
    found.extend(fields.into_iter().flatten().filter_map(|(name, field)| {
        let Place::Static(Some(at)) = field.place else {
            return None;
        };
        Some(Symbol { name, at })
    }));
    found.sort_by(|a, b| (a.at, &a.name).cmp(&(b.at, &b.name)));
    Ok(found)
}

/// Returns where the symbol `name` of a module is, or what `name` leads to in an assembly.
///
/// Each pointer that is read on the way is added to `reads`.
pub(crate) fn find_symbol(
    mem: &impl Memory,
    map: &Map,
    module: &str,
    name: &str,
    reads: &mut Vec<Addr>,
) -> Result<Addr> {
    let loaded = map.module(module);
    let (mut found, mut has_exports) = (None, false);
    if let Ok(module) = &loaded {
        each_export(mem, module, |n, at| {
            has_exports = true;
            if n == name.as_bytes() {
                found.get_or_insert(at);
            }
        })?;
    }
    if let Some(at) = found {
        return Ok(at);
    }
    let managed = match map.managed(mem) {
        // A native module does not care about the runtime.
        Err(Error::Invalid(_)) if has_exports => None,
        managed => managed?,
    };
    if let Some(managed) = managed {
        if let Some(at) = managed.follow(mem, module, name, reads)? {
            return Ok(at);
        }
        if managed.has(module) {
            return Err(no_symbol(module, name));
        }
    }
    let module = loaded?.name().into_owned();
    Err(no_symbol(&module, name))
}

pub(crate) fn no_symbol(module: &str, name: &str) -> Error {
    Error::NoSymbol {
        module: module.to_owned(),
        name: name.to_owned(),
    }
}

/// Calls `found` with the name and address of each export of `module`, and with none when its tables make no sense.
pub(crate) fn each_export(
    mem: &impl Memory,
    module: &Module,
    mut found: impl FnMut(&[u8], Addr),
) -> Result<()> {
    if !module.is_loaded {
        return Ok(());
    }
    let Some(head) = part(mem, module.base, image::HEADER_LEN)? else {
        return Ok(());
    };
    let read = if head.starts_with(b"\x7fELF") {
        elf_exports(mem, module, &head, &mut found)?
    } else {
        pe_exports(mem, module, &head, &mut found)?
    };
    if read.is_none() {
        tracing::debug!("{} has no readable export table", module.name());
    }
    Ok(())
}

/// Returns `count` items of `size` bytes at `at`, or `None` unless all are readable and fit in `module`.
fn table(
    mem: &impl Memory,
    module: &Module,
    at: Addr,
    count: u64,
    size: usize,
) -> Result<Option<Vec<u8>>> {
    let len = count.saturating_mul(size as u64);
    // A count from a damaged header could ask for any amount of memory.
    if len > module.size() {
        return Ok(None);
    }
    part(mem, at, len as usize)
}

/// Returns the text in `b` at `at` up to its NUL.
fn text_at(b: &[u8], at: usize) -> Option<&[u8]> {
    let rest = b.get(at..)?;
    let len = rest.iter().position(|&c| c == 0)?;
    Some(&rest[..len])
}

/// Unwraps a table inside a function that gives `Ok(None)` where one is missing.
macro_rules! some {
    ($table:expr) => {
        match $table {
            Some(found) => found,
            None => return Ok(None),
        }
    };
}

/// Reads the export directory of a PE image whose DOS header is `dos`.
fn pe_exports(
    mem: &impl Memory,
    module: &Module,
    dos: &[u8],
    found: &mut impl FnMut(&[u8], Addr),
) -> Result<Option<()>> {
    let (header, nt) = some!(image::pe_header(mem, module.base, dos)?);
    let directories = match some!(image::pe_width(&nt)) {
        Width::W32 => PE_DIRECTORIES[0],
        Width::W64 => PE_DIRECTORIES[1],
    };
    let first = some!(part(mem, header + directories as u64, 12)?);
    let (count, start, len) = (u32_at(&first, 0), u32_at(&first, 4), u32_at(&first, 8));
    if count == 0 || start == 0 || len < PE_EXPORTS_LEN as u64 {
        return Ok(None);
    }
    let base = module.base;
    let exports = some!(table(mem, module, base + start, len, 1)?);
    let functions = (u32_at(&exports, 0x1c), u32_at(&exports, 0x14));
    let names = (u32_at(&exports, 0x20), u32_at(&exports, 0x18));
    let functions = some!(table(mem, module, base + functions.0, functions.1, 4)?);
    let ordinals = base + u32_at(&exports, 0x24);
    let ordinals = some!(table(mem, module, ordinals, names.1, 2)?);
    let names = some!(table(mem, module, base + names.0, names.1, 4)?);
    for (name, ordinal) in names
        .as_chunks::<4>()
        .0
        .iter()
        .zip(ordinals.as_chunks::<2>().0)
    {
        let function = u16_at(ordinal, 0) as usize * 4;
        let Some(function) = functions.get(function..function + 4) else {
            continue;
        };
        let function = u32_at(function, 0);
        // An address inside the directory is the text that names the function in another module.
        if function == 0 || (start..start + len).contains(&function) {
            continue;
        }
        let name = u32_at(name, 0);
        let inside = name.checked_sub(start);
        match inside.and_then(|at| text_at(&exports, at as usize)) {
            Some(name) => found(name, base + function),
            None => match mem.read_text(base + name, NAME_MAX) {
                Ok(name) => found(name.as_bytes(), base + function),
                Err(Error::Unreadable { .. }) => {}
                Err(e) => return Err(e),
            },
        }
    }
    Ok(Some(()))
}

/// What the dynamic section of an ELF image says.
struct Dynamic<'m> {
    module: &'m Module,
    /// What addresses in the file are relative to.
    bias: Addr,
    width: usize,
    fields: ElfFields,
    /// Pairs of a tag and a value.
    entries: Vec<u8>,
}

impl Dynamic<'_> {
    /// Returns the value of the first entry with `tag`.
    fn value(&self, tag: u64) -> Option<u64> {
        let word = |b, at| (self.fields.word)(b, at);
        let mut entries = self.entries.chunks_exact(2 * self.width);
        let entry = entries.find(|e| word(e, 0) == tag)?;
        Some(word(entry, self.width))
    }

    /// Returns the address that the entry with `tag` holds.
    fn addr(&self, tag: u64) -> Option<Addr> {
        let value = self.value(tag)?;
        // The loader of glibc replaces some of them with the final address and other loaders none.
        let is_final = self.module.contains(Addr::new(value));
        Some(match is_final {
            true => Addr::new(value),
            false => self.bias + value,
        })
    }
}

/// Reads the dynamic symbol table of the ELF image with the header `eh`.
fn elf_exports(
    mem: &impl Memory,
    module: &Module,
    eh: &[u8],
    found: &mut impl FnMut(&[u8], Addr),
) -> Result<Option<()>> {
    /// The tags of the dynamic section's entries.
    const STRTAB: u64 = 5;
    const SYMTAB: u64 = 6;
    const STRSZ: u64 = 10;
    const VERSYM: u64 = 0x6fff_fff0;
    let (headers, entry, fields) = some!(image::elf_headers(mem, module.base, eh)?);
    let of_kind = |kind| (headers.chunks_exact(entry)).filter(move |h| u32_at(h, 0) == kind);
    let word = fields.word;
    let first = of_kind(PT_LOAD).map(|h| Addr::new(word(h, fields.vaddr)).page());
    let bias = Addr::new(module.base - some!(first.min()));
    let dynamic = some!(of_kind(PT_DYNAMIC).next());
    let (at, len) = (word(dynamic, fields.vaddr), word(dynamic, fields.memsz));
    let width = some!(image::elf_width(eh)).bytes();
    let dynamic = Dynamic {
        module,
        bias,
        width,
        entries: some!(table(mem, module, bias + at, len, 1)?),
        fields,
    };
    let count = some!(symbol_count(mem, &dynamic)?);
    // A 64-bit symbol has other offsets for its type, section and value.
    let (size, info, section, value) = match width {
        4 => (16, 12, 14, 4),
        _ => (24, 4, 6, 8),
    };
    let symbols = some!(dynamic.addr(SYMTAB));
    let symbols = some!(table(mem, module, symbols, count, size)?);
    let (names, len) = (some!(dynamic.addr(STRTAB)), some!(dynamic.value(STRSZ)));
    let names = some!(table(mem, module, names, len, 1)?);
    let versions = match dynamic.addr(VERSYM) {
        Some(at) => table(mem, module, at, count, 2)?,
        None => None,
    };
    for (i, symbol) in symbols.chunks_exact(size).enumerate() {
        let version = versions.as_ref().map_or(0, |v| u16_at(v, i * 2));
        let section = u16_at(symbol, section);
        let is_here = section != 0 && section < SHN_LORESERVE;
        // The kinds are nothing special, data, function and indirect function, but not local ones.
        let (kind, binding) = (symbol[info] & 0xf, symbol[info] >> 4);
        let is_named = matches!(kind, 0..=2 | 10) && binding != 0;
        if !is_here || !is_named || version & VERSYM_HIDDEN != 0 {
            continue;
        }
        if let Some(name) = text_at(&names, u32_at(symbol, 0) as usize) {
            found(name, bias + (dynamic.fields.word)(symbol, value));
        }
    }
    Ok(Some(()))
}

/// Returns how many symbols an ELF image has, which only its hash tables tell.
fn symbol_count(mem: &impl Memory, dynamic: &Dynamic<'_>) -> Result<Option<u64>> {
    /// The tags of the old and the new hash table.
    const HASH: u64 = 4;
    const GNU_HASH: u64 = 0x6fff_fef5;
    let module = dynamic.module;
    if let Some(at) = dynamic.addr(HASH) {
        // Its second number is the length of its chains, one for each symbol.
        return Ok(part(mem, at, 8)?.map(|head| u32_at(&head, 4)));
    }
    let at = some!(dynamic.addr(GNU_HASH));
    let head = some!(part(mem, at, 16)?);
    let (buckets, first, bloom) = (u32_at(&head, 0), u32_at(&head, 4), u32_at(&head, 8));
    let buckets_at = at + 16 + bloom * dynamic.width as u64;
    let table = some!(table(mem, module, buckets_at, buckets, 4)?);
    let last = table.as_chunks::<4>().0.iter().map(|b| u32_at(b, 0)).max();
    let Some(mut last) = last.filter(|&last| last >= first) else {
        return Ok(Some(first));
    };
    // The chain of the last bucket ends at the last symbol, whose hash has its lowest bit set.
    let chains = buckets_at + buckets * 4;
    while last * 4 < module.size() {
        let hash = some!(part(mem, chains + (last - first) * 4, 4)?);
        last += 1;
        if hash[0] & 1 == 1 {
            return Ok(Some(last));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Backing;
    use crate::fixture::{Fixture, pe_file};

    const BASE: u64 = 0x2_0000;

    fn put_words(mem: &mut Fixture, at: u64, words: &[u32]) {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        mem.put(BASE + at, &bytes);
    }

    fn names(mem: &Fixture) -> Vec<(String, u64)> {
        let map = mem.map().unwrap();
        let found = symbols(mem, &map, &map.modules()[0].name()).unwrap();
        let offset = |s: Symbol| (s.name, s.at - Addr::new(BASE));
        found.into_iter().map(offset).collect()
    }

    #[test]
    fn a_dll_lists_what_it_exports_itself() {
        for (width, directories) in [(Width::W32, 0x74), (Width::W64, 0x84)] {
            let file = Backing::File("/x/module.dll".into());
            let mut mem = Fixture::new()
                .region(BASE, &pe_file(width), "r--", file)
                .region(BASE + 0x1000, &[0; 0x7000], "r-x", Backing::Private);
            assert!(names(&mem).is_empty());
            // The directory is at 0x2000 and spans 0x100 bytes.
            put_words(&mut mem, 0x80 + directories, &[16, 0x2000, 0x100]);
            put_words(&mut mem, 0x2014, &[3, 3, 0x2030, 0x2040, 0x2050]);
            // The second function is the text that names one of another module.
            put_words(&mut mem, 0x2030, &[0x1234, 0x2080, 0x1500]);
            // The third name lies outside the directory.
            put_words(&mut mem, 0x2040, &[0x2060, 0x2068, 0x3000]);
            mem.put(BASE + 0x2050, &[2, 0, 1, 0, 0, 0]);
            mem.put(BASE + 0x2060, b"first\0");
            mem.put(BASE + 0x2068, b"other\0");
            mem.put(BASE + 0x2080, b"other.dll.other\0");
            mem.put(BASE + 0x3000, b"last\0");
            let expected = [("last".to_owned(), 0x1234), ("first".to_owned(), 0x1500)];
            assert_eq!(names(&mem), expected);
            // Counts that make no sense are no reason to read or allocate anything.
            put_words(&mut mem, 0x2014, &[u32::MAX, u32::MAX]);
            assert!(names(&mem).is_empty());
        }
    }

    /// A 32-bit library linked at 0x10000 with one page of tables and one of code.
    fn library() -> Fixture {
        let file = || Backing::File("/x/libapp.so".into());
        let mut head = vec![0; 0x1000];
        head[..6].copy_from_slice(b"\x7fELF\x01\x01");
        let mut mem = Fixture::new().region(BASE, &head, "r--", file()).region(
            BASE + 0x1000,
            &[0; 0x1000],
            "r-x",
            file(),
        );
        // A shared object with three program headers of 0x20 bytes at 0x40.
        put_words(&mut mem, 0x10, &[3]);
        put_words(&mut mem, 0x1c, &[0x40]);
        put_words(&mut mem, 0x28, &[0x20_0000, 3]);
        let load = |at: u32, flags| [1, at, 0x1_0000 + at, 0, 0x1000, 0x1000, flags, 0x1000];
        put_words(&mut mem, 0x40, &load(0, 4));
        put_words(&mut mem, 0x60, &load(0x1000, 5));
        put_words(&mut mem, 0x80, &[2, 0x100, 0x1_0100, 0, 0x30, 0x30, 4, 4]);
        // Its tables, of which the loader has already replaced the address of the names.
        let tables = [4, 0x1_0140, 5, BASE as u32 + 0x180, 6, 0x1_0200, 10, 0x40];
        put_words(&mut mem, 0x100, &tables);
        put_words(&mut mem, 0x120, &[0x6fff_fff0, 0x1_01c0]);
        put_words(&mut mem, 0x140, &[1, 7]);
        mem.put(BASE + 0x180, b"\0run\0count\0old\0local\0away\0tls\0");
        mem.put(BASE + 0x1c0, &[0, 0, 2, 0, 2, 0, 2, 0x80, 0, 0, 0, 0, 2]);
        // Each has a name, a value, a size, and then its type, binding and section.
        let symbols: [(u32, u32, u32); 6] = [
            (1, 0x1_1010, 0x1_0012),
            (5, 0x1_1800, 0x1_0011),
            (11, 0x1_1020, 0x1_0012),
            (15, 0x1_1030, 0x1_0002),
            (21, 0, 0x12),
            (26, 0x8, 0x1_0016),
        ];
        for (i, (name, value, kind)) in (1..).zip(symbols) {
            put_words(&mut mem, 0x200 + i * 16, &[name, value, 0, kind]);
        }
        mem
    }

    #[test]
    fn a_library_lists_its_newest_functions_and_variables() {
        let mem = library();
        let expected = [("run".to_owned(), 0x1010), ("count".to_owned(), 0x1800)];
        assert_eq!(names(&mem), expected);
        let map = mem.map().unwrap();
        let find = |name| find_symbol(&mem, &map, "libapp.so", name, &mut Vec::new());
        let run = find("run").unwrap();
        assert_eq!(run, Addr::new(BASE + 0x1010));
        let missing = find("old").unwrap_err();
        assert_eq!(missing.to_string(), "no symbol old in libapp.so");
    }

    #[test]
    fn the_new_hash_table_counts_the_symbols_too() {
        let mut mem = library();
        put_words(&mut mem, 0x100, &[0x6fff_fef5, 0x1_0140]);
        // Two buckets, the number of the first symbol in it, one word of the filter, and the chains, which start at the first symbol.
        let hashes = [2, 1, 1, 0, 0, 1, 3, 0, 1, 2, 4, 6, 9];
        put_words(&mut mem, 0x140, &hashes);
        assert_eq!(names(&mem).len(), 2);
        // Without its last symbols the table still has both.
        put_words(&mut mem, 0x140, &[2, 1, 1, 0, 0, 1, 2, 0, 1]);
        assert_eq!(names(&mem).len(), 2);
    }
}
