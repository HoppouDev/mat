//! The file that dumps and sessions share: blocks of data and one index that names the live ones.
//!
//! A change writes new blocks into unused space, then the new index, and last the header that points at it.
//! A write that stops half way therefore leaves the state before it.

use std::fs::File;
use std::io;
use std::ops::Range;
use std::sync::{Mutex, PoisonError};

use super::{Error, Result};

/// The start of every file, with the format's version.
const MAGIC: [u8; 8] = *b"MATMEM02";
/// Bytes kept for the header.
const HEADER_LEN: u64 = 32;
/// Bytes of an index that can't be genuine.
// A session of a very large program has a few hundred thousand blocks of about 50 bytes.
const INDEX_MOST: u64 = 1 << 32;

/// What a file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Content {
    Dump = 1,
    #[cfg_attr(not(test), expect(dead_code, reason = "scan sessions are added next"))]
    Session = 2,
}

impl Content {
    /// Names the content as an error message does.
    fn name(self) -> &'static str {
        match self {
            Content::Dump => "dump",
            Content::Session => "scan session",
        }
    }
}

/// An open file with the space that is in use.
#[derive(Debug)]
pub(crate) struct Store {
    file: File,
    content: Content,
    /// The parts in use, sorted and apart from each other.
    used: Mutex<Vec<Range<u64>>>,
    /// Where the current index is.
    index: Range<u64>,
}

impl Store {
    /// Starts an empty store in `file`, which loses what it held.
    pub(crate) fn create(file: File, content: Content) -> Result<Self> {
        file.set_len(0)?;
        let mut store = Store {
            file,
            content,
            used: Mutex::new(std::iter::once(0..HEADER_LEN).collect()),
            index: 0..0,
        };
        store.write_header()?;
        Ok(store)
    }

    /// Opens the store in `file` and returns it with its index.
    ///
    /// The caller names the live blocks with [`Store::keep`] before it writes.
    pub(crate) fn open(file: File, content: Content) -> Result<(Self, Vec<u8>)> {
        let mut header = [0; HEADER_LEN as usize];
        let read = read_at(&file, &mut header, 0);
        let word = |i: usize| {
            let bytes = header[i * 8..][..8].try_into();
            u64::from_le_bytes(bytes.expect("the slice has eight bytes"))
        };
        if read.is_err() || header[..8] != MAGIC || word(1) != content as u64 {
            let name = content.name();
            return Err(Error::BadFile(format!(
                "not a {name} of this version of mat, so make it again"
            )));
        }
        let index = word(2)..word(2).saturating_add(word(3));
        let len = file.metadata()?.len();
        if index.start < HEADER_LEN || index.end > len || index.end - index.start > INDEX_MOST {
            let name = content.name();
            return Err(Error::BadFile(format!("the {name} was never finished")));
        }
        let mut bytes = vec![0; (index.end - index.start) as usize];
        read_at(&file, &mut bytes, index.start)?;
        let store = Store {
            file,
            content,
            used: Mutex::new(Vec::new()),
            index,
        };
        Ok((store, bytes))
    }

    /// Frees all space but the index and `blocks`, once no index names the rest any more.
    #[cfg_attr(not(test), expect(dead_code, reason = "scan sessions are added next"))]
    pub(crate) fn keep(&mut self, blocks: impl IntoIterator<Item = Range<u64>>) {
        let mut used = vec![0..HEADER_LEN, self.index.clone()];
        used.extend(blocks);
        used.retain(|r| !r.is_empty());
        used.sort_by_key(|r| r.start);
        *self.used.get_mut().unwrap_or_else(PoisonError::into_inner) = used;
    }

    /// Writes a block into unused space and returns where it is, from any thread.
    pub(crate) fn put(&self, bytes: &[u8]) -> Result<Range<u64>> {
        let block = self.reserve(bytes.len() as u64);
        write_at(&self.file, bytes, block.start)?;
        Ok(block)
    }

    /// Takes the first gap of `len` bytes, or space at the end.
    fn reserve(&self, len: u64) -> Range<u64> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let gap = (used.windows(2)).position(|w| w[1].start.saturating_sub(w[0].end) >= len);
        let at = gap.unwrap_or(used.len() - 1);
        let block = used[at].end..used[at].end + len;
        // Joined with the part before it, so a new file stays one part.
        used[at].end = block.end;
        block
    }

    /// Reads a block that [`Store::put`] wrote.
    #[cfg_attr(not(test), expect(dead_code, reason = "scan sessions are added next"))]
    pub(crate) fn get(&self, block: &Range<u64>) -> Result<Vec<u8>> {
        let len = block.end.saturating_sub(block.start);
        if block.end > self.file.metadata()?.len() {
            return Err(Error::BadFile("the file is cut short".into()));
        }
        let mut bytes = super::memory::zeroed(len as usize)?;
        read_at(&self.file, &mut bytes, block.start)?;
        Ok(bytes)
    }

    /// Fills `into` from the byte `at` of the file.
    pub(crate) fn read(&self, into: &mut [u8], at: u64) -> Result<()> {
        Ok(read_at(&self.file, into, at)?)
    }

    /// Makes `index` the current one, which makes every block it names live.
    pub(crate) fn commit(&mut self, index: &[u8]) -> Result<()> {
        self.index = self.put(index)?;
        self.write_header()
    }

    fn write_header(&mut self) -> Result<()> {
        let mut header = MAGIC.to_vec();
        let len = self.index.end - self.index.start;
        for word in [self.content as u64, self.index.start, len] {
            header.extend(word.to_le_bytes());
        }
        Ok(write_at(&self.file, &header, 0)?)
    }
}

/// Fills `into` from the byte `at` of `file`.
#[cfg(unix)]
fn read_at(file: &File, into: &mut [u8], at: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, into, at)
}

/// Writes all of `bytes` at the byte `at` of `file`.
#[cfg(unix)]
fn write_at(file: &File, bytes: &[u8], at: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, bytes, at)
}

/// Fills `into` from the byte `at` of `file`.
#[cfg(windows)]
fn read_at(file: &File, mut into: &mut [u8], mut at: u64) -> io::Result<()> {
    while !into.is_empty() {
        let n = std::os::windows::fs::FileExt::seek_read(file, into, at)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        (into, at) = (&mut into[n..], at + n as u64);
    }
    Ok(())
}

/// Writes all of `bytes` at the byte `at` of `file`.
#[cfg(windows)]
fn write_at(file: &File, mut bytes: &[u8], mut at: u64) -> io::Result<()> {
    while !bytes.is_empty() {
        let n = std::os::windows::fs::FileExt::seek_write(file, bytes, at)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        (bytes, at) = (&bytes[n..], at + n as u64);
    }
    Ok(())
}

/// Builds an index out of numbers and texts.
#[derive(Default)]
pub(crate) struct Encoder(pub(crate) Vec<u8>);

impl Encoder {
    pub(crate) fn num(&mut self, n: u64) {
        self.0.extend(n.to_le_bytes());
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.num(b.len() as u64);
        self.0.extend(b);
    }

    pub(crate) fn text(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    /// Adds a number that may be missing.
    pub(crate) fn maybe(&mut self, n: Option<u64>) {
        self.num(n.is_some().into());
        self.num(n.unwrap_or(0));
    }
}

/// Reads back what an [`Encoder`] built, in the same order.
pub(crate) struct Decoder<'a>(pub(crate) &'a [u8]);

impl Decoder<'_> {
    pub(crate) fn num(&mut self) -> Result<u64> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(
            bytes.try_into().expect("eight bytes were taken"),
        ))
    }

    pub(crate) fn bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.num()?;
        Ok(self.take(len)?.to_vec())
    }

    pub(crate) fn text(&mut self) -> Result<String> {
        let bytes = self.bytes()?;
        String::from_utf8(bytes).map_err(|_| damaged())
    }

    pub(crate) fn maybe(&mut self) -> Result<Option<u64>> {
        let (is_some, n) = (self.num()?, self.num()?);
        Ok((is_some != 0).then_some(n))
    }

    /// Reads as many items as the number before them says.
    pub(crate) fn list<T>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<Vec<T>> {
        let count = self.num()?;
        // Grown one by one, because a damaged count could ask for more than fits in memory.
        (0..count).map(|_| item(self)).collect()
    }

    fn take(&mut self, len: u64) -> Result<&[u8]> {
        let split = usize::try_from(len)
            .ok()
            .and_then(|len| self.0.split_at_checked(len));
        let (taken, rest) = split.ok_or_else(damaged)?;
        self.0 = rest;
        Ok(taken)
    }
}

/// Returns the error for an index that contradicts itself.
pub(crate) fn damaged() -> Error {
    Error::BadFile("the file is damaged".into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An empty file that is gone from its folder where the platform allows it.
    pub(crate) fn temp_file(name: &str) -> File {
        let path = std::env::temp_dir().join(format!("mat-{name}-{}", std::process::id()));
        let mut opts = File::options();
        let file = opts
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path);
        #[cfg(unix)]
        std::fs::remove_file(&path).unwrap();
        file.unwrap()
    }

    #[test]
    fn a_change_that_never_finished_leaves_the_state_before_it() {
        let file = temp_file("store-crash");
        let mut store = Store::create(file.try_clone().unwrap(), Content::Dump).unwrap();
        assert!(Store::open(file.try_clone().unwrap(), Content::Dump).is_err());
        let first = store.put(b"first").unwrap();
        store.commit(b"one").unwrap();
        store.put(b"second, never named by an index").unwrap();
        let (again, index) = Store::open(file.try_clone().unwrap(), Content::Dump).unwrap();
        assert_eq!(
            (index.as_slice(), again.get(&first).unwrap().as_slice()),
            (&b"one"[..], &b"first"[..])
        );
        let err = Store::open(file, Content::Session).unwrap_err();
        assert!(err.to_string().contains("scan session"), "{err}");
    }

    #[test]
    fn space_that_no_index_names_is_used_again() {
        let mut store = Store::create(temp_file("store-reuse"), Content::Session).unwrap();
        let blocks: Vec<_> = (0..3u8).map(|i| store.put(&[i; 100]).unwrap()).collect();
        store.commit(b"index").unwrap();
        store.keep([blocks[0].clone(), blocks[2].clone()]);
        let small = store.put(&[9; 60]).unwrap();
        assert_eq!(small.start, blocks[1].start);
        let large = store.put(&[8; 60]).unwrap();
        assert!(
            large.start >= blocks[2].end,
            "60 bytes don't fit into the 40 left"
        );
        assert_eq!(store.get(&blocks[0]).unwrap(), [0; 100]);
        assert_eq!(store.get(&blocks[2]).unwrap(), [2; 100]);
        assert_eq!(store.get(&small).unwrap(), [9; 60]);
    }

    #[test]
    fn an_index_reads_back_and_a_damaged_one_is_an_error() {
        let mut e = Encoder::default();
        e.num(7);
        e.text("name");
        e.maybe(None);
        e.maybe(Some(3));
        let mut d = Decoder(&e.0);
        assert_eq!((d.num().unwrap(), d.text().unwrap()), (7, "name".into()));
        assert_eq!((d.maybe().unwrap(), d.maybe().unwrap()), (None, Some(3)));
        assert!(d.num().is_err());
        // A length far past the end must not be believed.
        let huge = u64::MAX.to_le_bytes();
        assert!(Decoder(&huge).bytes().is_err());
        assert!(Decoder(&huge).list(|d| d.num()).is_err());
    }
}
