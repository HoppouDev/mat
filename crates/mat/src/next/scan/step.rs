//! One step of a session: the first scan or a filter, run over all pieces on every core.

use std::fmt;
use std::ops::Range;

use super::bits::Bits;
use super::chunk::{Chunk, Shape};
use super::kernel::{self, Images};
use crate::next::pieces::{Piece, on_all_cores, pieces};
use crate::next::search::each_fields;
use crate::next::store::Store;
use crate::next::{
    Addr, Backing, Error, Fields, Holes, Memory, Pattern, ReadAt, Region, Result, Scope, tick,
};
use crate::{Cond, Progress, Value, ValueType};

/// What a first scan looks for.
#[derive(Clone, Debug)]
pub enum Query {
    /// Every value of these types, to compare later ones with.
    Unknown(Vec<ValueType>),
    /// Values that meet one of these conditions, each for its own type.
    Numbers(Vec<Cond>),
    /// Bytes or text.
    Bytes(Pattern),
    /// Fields of a struct.
    Fields(Fields),
}

/// What a filter keeps.
#[derive(Clone, Debug)]
pub enum Test {
    /// Values that meet a condition, of which only `Changed` and `Unchanged` fit bytes and fields.
    Number(Cond),
    /// Bytes or text that match now.
    Bytes(Pattern),
    /// Fields that match now.
    Fields(Fields),
}

/// Which earlier value a filter compares the current one with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Against {
    /// The value at the last step.
    #[default]
    Last,
    /// The value at the first scan.
    First,
}

/// What each candidate of a scan holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A number of this type.
    Number(ValueType),
    /// This many bytes.
    Bytes(usize),
}

impl Kind {
    /// Returns the size in bytes.
    pub fn size(self) -> usize {
        match self {
            Kind::Number(ty) => ty.size(),
            Kind::Bytes(len) => len,
        }
    }

    /// Decodes what a candidate holds.
    pub(crate) fn decode(self, bytes: &[u8]) -> Held {
        match self {
            Kind::Number(ty) => Held::Number(ty.decode(bytes)),
            Kind::Bytes(_) => Held::Bytes(bytes.to_vec()),
        }
    }
}

/// The type's name, such as `f32`, or `bytes`.
impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Kind::Number(ty) => ty.fmt(f),
            Kind::Bytes(_) => f.write_str("bytes"),
        }
    }
}

/// What a candidate held at one moment.
#[derive(Clone, Debug, PartialEq)]
pub enum Held {
    /// A number.
    Number(Value),
    /// Bytes, such as a text.
    Bytes(Vec<u8>),
}

/// The number, or the bytes as hex.
impl fmt::Display for Held {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Held::Number(v) => v.fmt(f),
            Held::Bytes(b) => {
                let hex: Vec<String> = b.iter().map(|b| format!("{b:02X}")).collect();
                f.write_str(&hex.join(" "))
            }
        }
    }
}

/// Numbers serialize as [`Value`] does, and bytes as their hex text.
#[cfg(feature = "serde")]
impl serde::Serialize for Held {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Held::Number(v) => v.serialize(s),
            Held::Bytes(_) => s.collect_str(self),
        }
    }
}

/// Where and how a first scan looks.
#[derive(Clone, Debug, Default)]
pub struct ScanOptions<'p> {
    /// The memory to scan.
    pub scope: Scope,
    /// Bytes between candidates, or what a compiler would choose when `None`.
    pub align: Option<usize>,
    /// Counts the bytes scanned and lets another thread cancel.
    pub progress: Option<&'p Progress>,
}

/// The candidates of one kind.
#[derive(Clone, Debug)]
pub(crate) struct Track {
    pub kind: Kind,
    pub shape: Shape,
    pub chunks: Vec<Chunk>,
}

impl Track {
    pub(crate) fn count(&self) -> u64 {
        self.chunks.iter().map(|c| c.count).sum()
    }
}

/// How a first scan picks the candidates of one kind.
enum Pick<'q> {
    Every,
    Number(&'q Cond),
    Bytes(&'q Pattern),
    Fields(&'q Fields),
}

impl Pick<'_> {
    /// Sets the bit of each slot in `image`, which starts at `at`, that is a candidate.
    fn mark(&self, kind: Kind, shape: Shape, at: Addr, image: &[u8], kept: &mut Bits) {
        let align = shape.align;
        let mut hit = |i: usize| {
            if i.is_multiple_of(align) {
                kept.set(i / align);
            }
        };
        match (self, kind) {
            (Pick::Every, _) => *kept = Bits::all(kept.len()),
            (Pick::Number(cond), Kind::Number(ty)) => {
                let (new, old) = (image, image);
                kernel::mark(ty, cond, Images { new, old, align }, kept);
            }
            (Pick::Bytes(pattern), _) => pattern.searcher().each(image, hit),
            (Pick::Fields(fields), _) => each_fields(fields, at, image, 1, &mut hit),
            (Pick::Number(_), Kind::Bytes(_)) => unreachable!("numbers have a number type"),
        }
    }
}

/// Returns the type that `cond` tests, or an error unless it can start a scan.
fn type_of(cond: &Cond) -> Result<ValueType> {
    let ty = match cond {
        Cond::Eq(v) | Cond::Ne(v) | Cond::Gt(v) | Cond::Lt(v) | Cond::Range { min: v, .. } => {
            v.ty()
        }
        _ => {
            return Err(Error::Invalid(
                "a first scan needs a value or a range, or looks for an unknown value".into(),
            ));
        }
    };
    cond.validate(ty)?;
    Ok(ty)
}

/// Returns the kinds of candidates that `query` finds, and how it picks each.
fn picks<'q>(query: &'q Query, align: Option<usize>) -> Result<Vec<(Kind, Shape, Pick<'q>)>> {
    let found: Vec<(Kind, usize, Pick<'q>)> = match query {
        Query::Unknown(types) => (types.iter())
            .map(|ty| (Kind::Number(*ty), ty.size(), Pick::Every))
            .collect(),
        Query::Numbers(conds) => (conds.iter())
            .map(|cond| {
                let ty = type_of(cond)?;
                Ok((Kind::Number(ty), ty.size(), Pick::Number(cond)))
            })
            .collect::<Result<_>>()?,
        Query::Bytes(p) => vec![(Kind::Bytes(p.len()), 1, Pick::Bytes(p))],
        Query::Fields(f) => vec![(Kind::Bytes(f.len()), f.align(), Pick::Fields(f))],
    };
    let largest = found.iter().map(|(_, natural, _)| *natural).max();
    let Some(largest) = largest else {
        return Err(Error::Invalid("a scan needs at least one type".into()));
    };
    let is_number = matches!(query, Query::Unknown(_) | Query::Numbers(_));
    // Another step would not divide a page, so candidates would shift at each piece of a region.
    let most = if is_number { largest } else { 4096 };
    if let Some(align) = align.filter(|a| !a.is_power_of_two() || *a > most) {
        return Err(Error::Invalid(format!(
            "alignment must be a power of two up to {most}, not {align}"
        )));
    }
    let shaped = found.into_iter().map(|(kind, natural, pick)| {
        let size = kind.size();
        let align = align.unwrap_or(natural);
        // Several types share one alignment, and none needs more than its own size.
        let align = if is_number { align.min(size) } else { align };
        (kind, Shape { size, align }, pick)
    });
    Ok(shaped.collect())
}

/// Runs a first scan and stores its candidates.
pub(crate) fn first(
    mem: &impl Memory,
    store: &Store,
    query: &Query,
    opts: &ScanOptions<'_>,
) -> Result<Vec<Track>> {
    let picks = picks(query, opts.align)?;
    let regions = mem.map()?.in_scope(&opts.scope)?;
    let tail = picks
        .iter()
        .map(|(_, shape, _)| shape.tail())
        .max()
        .unwrap_or(0);
    let step = picks
        .iter()
        .map(|(_, shape, _)| shape.align)
        .max()
        .unwrap_or(1) as u64;
    let mut work = Vec::new();
    for r in &regions {
        // A scope can start anywhere, but candidates lie at multiples of the alignment.
        let start = r.start.get().next_multiple_of(step).min(r.end.get());
        let start = Addr::new(start);
        work.extend(pieces(mem, &Region { start, ..r.clone() }, tail)?);
    }
    if let Some(p) = opts.progress {
        p.start(work.iter().map(|p| p.range.end - p.range.start).sum());
    }
    let found = on_all_cores(&work, Holes::new, |read, piece| {
        let len = piece.range.end - piece.range.start;
        let found = scan_piece(mem, store, &picks, read, piece)?;
        tick(opts.progress, len)?;
        Ok(found)
    })?;
    let mut tracks: Vec<Track> = (picks.iter())
        .map(|&(kind, shape, _)| Track {
            kind,
            shape,
            chunks: Vec::new(),
        })
        .collect();
    for (track, chunk) in found.into_iter().flatten() {
        tracks[track].chunks.push(chunk);
    }
    Ok(tracks)
}

/// Returns the candidates in one piece, each with the number of its pick.
fn scan_piece(
    mem: &impl Memory,
    store: &Store,
    picks: &[(Kind, Shape, Pick<'_>)],
    read: &mut Holes,
    piece: &Piece,
) -> Result<Vec<(usize, Chunk)>> {
    let (at, len) = (piece.range.start, piece.range.end - piece.range.start);
    let mut found = Vec::new();
    if piece.is_zero {
        for (i, (kind, shape, pick)) in picks.iter().enumerate() {
            let mut kept = Bits::none(1);
            pick.mark(
                *kind,
                *shape,
                Addr::default(),
                &vec![0; shape.size],
                &mut kept,
            );
            if kept.count() == 1 {
                found.push((i, Chunk::zeros(&piece.range, *shape)));
            }
        }
        return Ok(found);
    }
    let slots = |shape: Shape| shape.slots(len) as usize;
    let span = picks
        .iter()
        .map(|(_, shape, _)| shape.span(slots(*shape)))
        .max();
    read.refill(mem, at, span.unwrap_or(0))?;
    if read.readable.is_empty() {
        return Ok(found);
    }
    for (i, (kind, shape, pick)) in picks.iter().enumerate() {
        let mut kept = Bits::none(slots(*shape));
        let image = &read.bytes[..shape.span(kept.len())];
        pick.mark(*kind, *shape, at, image, &mut kept);
        drop_holes(&mut kept, read, *shape);
        let chunk = Chunk::store(store, *shape, (at, len), &kept, image)?;
        found.extend(chunk.map(|c| (i, c)));
    }
    Ok(found)
}

/// Drops the slots that reach into a page that could not be read.
fn drop_holes(kept: &mut Bits, read: &Holes, shape: Shape) {
    let mut from = 0;
    let ends = read.readable.iter().map(|r| (r.start, r.end));
    for (start, end) in ends.chain([(read.bytes.len(), 0)]) {
        if from < start {
            // The first slot that ends past the hole's start, up to the last that starts before its end.
            let first = (from + 1).saturating_sub(shape.size).div_ceil(shape.align);
            kept.clear(first..start.div_ceil(shape.align));
        }
        from = end;
    }
}

/// Memory one thread keeps from piece to piece.
struct Buffers {
    /// What the target holds now.
    read: Holes,
    /// What the candidates held before.
    old: Vec<u8>,
}

impl Buffers {
    fn new() -> Self {
        Buffers {
            read: Holes::new(),
            old: Vec::new(),
        }
    }
}

/// Candidates to test again, with what they held before.
enum Work<'c> {
    /// Candidates the step before stored.
    Stored(&'c Chunk),
    /// Zeros that were touched since.
    Touched(Range<Addr>),
    /// Zeros that are still untouched.
    Zeros(Range<Addr>),
}

/// Narrows `track` to the candidates that pass `test` and stores them.
///
/// `first` is the same track at the first scan when values are compared with that one.
pub(crate) fn filter(
    mem: &impl Memory,
    store: &Store,
    track: &Track,
    first: Option<&Track>,
    test: &Test,
    progress: Option<&Progress>,
) -> Result<Track> {
    check(track.kind, test)?;
    let shape = track.shape;
    let regions = match track.chunks.iter().any(Chunk::is_zeros) {
        true => mem.regions()?,
        false => Vec::new(),
    };
    let mut work = Vec::new();
    for chunk in &track.chunks {
        if chunk.is_zeros() {
            work.extend(split_zeros(mem, &regions, chunk, shape)?);
        } else {
            work.push(Work::Stored(chunk));
        }
    }
    let found = on_all_cores(&work, Buffers::new, |buffers, work| {
        let len = match work {
            Work::Stored(chunk) => chunk.len,
            Work::Touched(range) | Work::Zeros(range) => range.end - range.start,
        };
        let kept = filter_one(mem, store, track, first, test, buffers, work)?;
        tick(progress, len)?;
        Ok(kept)
    })?;
    Ok(Track {
        kind: track.kind,
        shape,
        chunks: found.into_iter().flatten().collect(),
    })
}

/// Fails unless candidates of `kind` can be tested with `test`.
fn check(kind: Kind, test: &Test) -> Result<()> {
    let long_enough = |len: usize| match kind {
        Kind::Bytes(size) if len <= size => Ok(()),
        _ => Err(Error::Invalid(format!(
            "{len} bytes can't be compared with candidates of {} bytes",
            kind.size()
        ))),
    };
    match (kind, test) {
        (Kind::Number(ty), Test::Number(cond)) => Ok(cond.validate(ty)?),
        (Kind::Bytes(_), Test::Number(Cond::Changed | Cond::Unchanged)) => Ok(()),
        (Kind::Bytes(_), Test::Number(_)) => Err(Error::Invalid(
            "bytes can only be compared as changed or unchanged, or with other bytes".into(),
        )),
        (_, Test::Bytes(pattern)) => long_enough(pattern.len()),
        (_, Test::Fields(fields)) => long_enough(fields.len()),
    }
}

/// Splits a chunk of zeros by what was touched or unmapped since.
fn split_zeros<'c>(
    mem: &impl Memory,
    regions: &[Region],
    chunk: &Chunk,
    shape: Shape,
) -> Result<Vec<Work<'c>>> {
    let (start, end) = (chunk.at, chunk.at + chunk.len);
    let mut found = Vec::new();
    let next = regions.partition_point(|r| r.end <= start);
    for r in regions[next..].iter().take_while(|r| r.start < end) {
        let part = Region {
            start: r.start.max(start),
            end: r.end.min(end),
            ..r.clone()
        };
        // Other memory mapped there since can hold anything, untouched or not.
        let is_same = r.readable && r.backing == Backing::Private && !r.shared;
        if !r.readable {
            continue;
        }
        for piece in pieces(mem, &part, shape.tail())? {
            found.push(match piece.is_zero && is_same {
                true => Work::Zeros(piece.range),
                false => Work::Touched(piece.range),
            });
        }
    }
    Ok(found)
}

fn filter_one(
    mem: &impl Memory,
    store: &Store,
    track: &Track,
    first: Option<&Track>,
    test: &Test,
    Buffers { read, old }: &mut Buffers,
    work: &Work<'_>,
) -> Result<Option<Chunk>> {
    let (kind, shape) = (track.kind, track.shape);
    let (at, len, mut kept) = match work {
        Work::Zeros(range) => {
            let zeros = vec![0; shape.size];
            let passes = passes(kind, test, &zeros, &zeros);
            return Ok(passes.then(|| Chunk::zeros(range, shape)));
        }
        Work::Touched(range) => {
            let len = range.end - range.start;
            let slots = shape.slots(len) as usize;
            old.clear();
            old.resize(shape.span(slots), 0);
            (range.start, len, Bits::all(slots))
        }
        Work::Stored(chunk) => {
            let kept = chunk.load(store, shape, old)?;
            (chunk.at, chunk.len, kept)
        }
    };
    if let Some(first) = first {
        fill_image(store, first, at, old)?;
    }
    let is_sparse = matches!(work, Work::Stored(chunk) if chunk.is_sparse());
    if is_sparse {
        let new = read_slots(mem, shape, at, &mut kept, old.len())?;
        test_slots(kind, shape, test, &new, old, &mut kept);
        return Chunk::store(store, shape, (at, len), &kept, &new);
    }
    read.refill(mem, at, old.len())?;
    drop_holes(&mut kept, read, shape);
    match (kind, test) {
        (Kind::Number(ty), Test::Number(cond)) => {
            let images = Images {
                new: &read.bytes,
                old,
                align: shape.align,
            };
            let mut hits = Bits::none(kept.len());
            // Most pieces don't change between two steps, which comparing them whole settles at once.
            match (cond, read.bytes == *old) {
                (Cond::Changed, true) => {}
                (Cond::Unchanged, true) => hits = Bits::all(kept.len()),
                _ => kernel::mark(ty, cond, images, &mut hits),
            }
            kept.and(&hits);
        }
        _ => test_slots(kind, shape, test, &read.bytes, old, &mut kept),
    }
    Chunk::store(store, shape, (at, len), &kept, &read.bytes)
}

/// Reads only the slots in `kept` and returns them in an image of `span` bytes, dropping those that are unreadable.
fn read_slots(
    mem: &impl Memory,
    shape: Shape,
    at: Addr,
    kept: &mut Bits,
    span: usize,
) -> Result<Vec<u8>> {
    let slots: Vec<usize> = kept.iter().collect();
    let mut bytes = vec![0; slots.len() * shape.size];
    let mut reads: Vec<ReadAt<'_>> = (slots.iter().zip(bytes.chunks_exact_mut(shape.size)))
        .map(|(slot, into)| ReadAt::new(at + (slot * shape.align) as u64, into))
        .collect();
    mem.read_many(&mut reads)?;
    let whole: Vec<bool> = reads.iter().map(|r| r.whole().is_ok()).collect();
    let mut image = vec![0; span];
    for ((slot, held), is_whole) in slots.iter().zip(bytes.chunks_exact(shape.size)).zip(whole) {
        if is_whole {
            image[shape.bytes(*slot)].copy_from_slice(held);
        } else {
            kept.clear(*slot..slot + 1);
        }
    }
    Ok(image)
}

/// Drops the slots in `kept` that fail `test`, one by one.
fn test_slots(kind: Kind, shape: Shape, test: &Test, new: &[u8], old: &[u8], kept: &mut Bits) {
    let failed: Vec<usize> = (kept.iter())
        .filter(|&slot| {
            let bytes = shape.bytes(slot);
            !passes(kind, test, &new[bytes.clone()], &old[bytes])
        })
        .collect();
    for slot in failed {
        kept.clear(slot..slot + 1);
    }
}

/// Returns whether one candidate passes `test`.
fn passes(kind: Kind, test: &Test, new: &[u8], old: &[u8]) -> bool {
    match (kind, test) {
        (Kind::Number(ty), Test::Number(cond)) => {
            cond.matches(Some(ty.decode(old)), ty.decode(new))
        }
        (_, Test::Number(cond)) => (new == old) == matches!(cond, Cond::Unchanged),
        (_, Test::Bytes(pattern)) => pattern.matches(new),
        (_, Test::Fields(fields)) => fields.matches(new),
    }
}

/// Fills `image` with the memory at `at` as `track` holds it, and with zeros where it has no candidate.
fn fill_image(store: &Store, track: &Track, at: Addr, image: &mut Vec<u8>) -> Result<()> {
    let (shape, len) = (track.shape, image.len());
    let next = track.chunks.partition_point(|c| c.at + c.len <= at);
    // The pieces of a scan and its filters are the same, unless one was untouched at first.
    let is_same = |c: &&Chunk| c.at == at && shape.span(shape.slots(c.len) as usize) == len;
    if let Some(chunk) = track.chunks.get(next).filter(is_same) {
        chunk.load(store, shape, image)?;
        return Ok(());
    }
    image.fill(0);
    let mut bytes = Vec::new();
    for chunk in track.chunks[next..]
        .iter()
        .take_while(|c| c.at < at + len as u64)
    {
        // The image is zeros already, and such a chunk can be far too long to be written out.
        if chunk.is_zeros() {
            continue;
        }
        let kept = chunk.load(store, shape, &mut bytes)?;
        for slot in kept.iter() {
            let from = shape.bytes(slot);
            let to = (chunk.at + from.start as u64).get().checked_sub(at.get());
            let to = to.and_then(|to| usize::try_from(to).ok());
            if let Some(into) = to.and_then(|to| image.get_mut(to..to + shape.size)) {
                into.copy_from_slice(&bytes[from]);
            }
        }
    }
    Ok(())
}
