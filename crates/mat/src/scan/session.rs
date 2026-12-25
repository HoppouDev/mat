//! A scan that is narrowed down step by step, kept in one file.

use std::fs::File;

use super::chunk::{Chunk, Shape};
use super::step::{self, Against, Held, Kind, Query, ScanOptions, Test, Track};
use super::temporary;
use crate::dump::{decode_target, encode_target};
use crate::store::{Content, Decoder, Encoder, Store, damaged};
use crate::{Addr, Error, Memory, Progress, ReadAt, Result, Run, Width};

/// Filters kept for undo besides the first scan and the current step.
// Five cover a typical run of changed, decreased, unchanged, decreased, equal.
const HISTORY: usize = 5;

/// A scan and the filters after it, with the candidates and their values at each step.
///
/// It keeps the first scan and the last steps for undo, and a call that fails or is cancelled changes nothing.
#[derive(Debug)]
pub struct Session {
    store: Store,
    /// The scanned run and its pointer width, once there is a scan.
    target: Option<(Run, Width)>,
    /// The first scan, then the later steps.
    steps: Vec<Vec<Track>>,
}

/// A candidate.
#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    /// Where it is.
    pub at: Addr,
    /// What kind of value it is.
    pub kind: Kind,
    /// What it held at the last step.
    pub held: Held,
}

impl Session {
    /// Opens the session in `file`, which must be open for reading and writing, or starts one when the file is empty.
    ///
    /// The file holds the target's memory, so create it readable only by the user.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BadFile`] when the file holds something else, or [`Error::Io`].
    pub fn open(file: File) -> Result<Self> {
        if file.metadata()?.len() == 0 {
            let mut session = Session {
                store: Store::create(file, Content::Session)?,
                target: None,
                steps: Vec::new(),
            };
            session.commit()?;
            return Ok(session);
        }
        let (store, index) = Store::open(file, Content::Session)?;
        let mut d = Decoder(&index);
        let target = match d.num()? {
            0 => None,
            _ => Some(decode_target(&mut d)?),
        };
        let steps = d.list(|d| d.list(decode_track))?;
        let mut session = Session {
            store,
            target,
            steps,
        };
        session.free();
        Ok(session)
    }

    /// Starts a session in a file that only this session can use and that is gone with it.
    ///
    /// On Unix it is in `/var/tmp`, or in `TMPDIR` if that is set, because it can grow as large as the target's memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when no folder takes the file.
    pub fn temporary() -> Result<Self> {
        Session::open(temporary::file()?)
    }

    /// Replaces the scan with a new one, and keeps the old one when it fails.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a condition or alignment that makes no sense, [`Error::NoModule`] for a missing scope module, [`Error::Cancelled`], [`Error::Io`] when the file can't be written, or a fatal error.
    pub fn start(
        &mut self,
        mem: &impl Memory,
        query: &Query,
        opts: &ScanOptions<'_>,
    ) -> Result<()> {
        let tracks = step::first(mem, &self.store, query, opts);
        let tracks = tracks.and_then(|tracks| finished(tracks, opts.progress));
        let old = (self.target.take(), std::mem::take(&mut self.steps));
        let started = tracks.and_then(|tracks| {
            self.target = Some((mem.run().clone(), mem.width()));
            self.steps = vec![tracks];
            self.commit()
        });
        if started.is_err() {
            (self.target, self.steps) = old;
            self.free();
        }
        started
    }

    /// Keeps the candidates that pass the test `test` returns for their kind.
    ///
    /// A kind that the test does not fit is dropped while another one is left, so a value such as 1.5 can narrow a scan of floats and integers.
    /// `test` returns [`Error::Parse`] or [`Error::Invalid`] for such a kind.
    /// Candidates that became unreadable are dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OtherRun`] when `mem` is not the run that was scanned, and otherwise fails as [`Session::start`] does.
    pub fn filter(
        &mut self,
        mem: &impl Memory,
        against: Against,
        test: impl Fn(Kind) -> Result<Test>,
        progress: Option<&Progress>,
    ) -> Result<()> {
        let run = &self.target()?.0;
        if !run.is_same(mem.run()) {
            return Err(Error::OtherRun { pid: run.pid });
        }
        let filtered = self.narrowed(mem, against, test, progress);
        let filtered = filtered.and_then(|tracks| finished(tracks, progress));
        let old = self.steps.clone();
        let done = filtered.and_then(|tracks| {
            self.steps.push(tracks);
            if self.steps.len() > HISTORY + 2 {
                // The first scan stays, because values can be compared with it.
                self.steps.remove(1);
            }
            self.commit()
        });
        if done.is_err() {
            self.steps = old;
            self.free();
        }
        done
    }

    /// Returns the candidates of each kind that pass their test.
    fn narrowed(
        &self,
        mem: &impl Memory,
        against: Against,
        test: impl Fn(Kind) -> Result<Test>,
        progress: Option<&Progress>,
    ) -> Result<Vec<Track>> {
        let (first, last) = (&self.steps[0], self.last()?);
        if let Some(p) = progress {
            p.start(last.iter().flat_map(|t| &t.chunks).map(|c| c.len).sum());
        }
        let (mut kept, mut unfit) = (Vec::new(), None);
        for track in last {
            let fitting =
                test(track.kind).and_then(|test| step::check(track.kind, &test).map(|()| test));
            let test = match fitting {
                Ok(test) => test,
                Err(e @ (Error::Parse(_) | Error::Invalid(_))) => {
                    unfit = Some(e);
                    continue;
                }
                Err(e) => return Err(e),
            };
            let first = first.iter().find(|f| f.kind == track.kind);
            let first = first.filter(|_| against == Against::First);
            kept.push(step::filter(
                mem,
                &self.store,
                track,
                first,
                &test,
                progress,
            )?);
        }
        if let (true, Some(e)) = (kept.is_empty(), unfit) {
            return Err(e);
        }
        Ok(kept)
    }

    /// Steps back to before the last filter, and at the end of the history to the first scan.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when there is nothing to undo, or [`Error::Io`].
    pub fn undo(&mut self) -> Result<()> {
        if self.steps.len() < 2 {
            return Err(Error::Invalid("nothing to undo".into()));
        }
        let undone = self.steps.pop();
        let done = self.commit();
        if done.is_err() {
            self.steps.extend(undone);
        }
        done
    }

    /// Returns which run was scanned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] before the first scan.
    pub fn run(&self) -> Result<&Run> {
        Ok(&self.target()?.0)
    }

    /// Returns the kinds of candidates that are left, each with their number.
    pub fn counts(&self) -> Vec<(Kind, u64)> {
        let tracks = self.steps.last().into_iter().flatten();
        tracks.map(|t| (t.kind, t.count())).collect()
    }

    /// Returns the number of candidates.
    #[expect(
        clippy::len_without_is_empty,
        reason = "a scan without candidates is still a scan"
    )]
    pub fn len(&self) -> u64 {
        self.counts().iter().map(|(_, count)| count).sum()
    }

    /// Returns up to `limit` candidates after the first `offset`, by kind and then by address.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] before the first scan, or an error when the file can't be read.
    pub fn page(&self, offset: u64, limit: usize) -> Result<Vec<Hit>> {
        self.page_of(self.last()?, offset, limit)
    }

    fn page_of(&self, tracks: &[Track], mut offset: u64, limit: usize) -> Result<Vec<Hit>> {
        let mut hits = Vec::new();
        for track in tracks {
            for chunk in &track.chunks {
                if hits.len() >= limit {
                    return Ok(hits);
                }
                if offset >= chunk.count {
                    offset -= chunk.count;
                    continue;
                }
                let left = limit - hits.len();
                self.hits(track, chunk, offset, left, &mut hits)?;
                offset = 0;
            }
        }
        Ok(hits)
    }

    /// Adds up to `limit` candidates of `chunk` after the first `skip`.
    fn hits(
        &self,
        track: &Track,
        chunk: &Chunk,
        skip: u64,
        limit: usize,
        hits: &mut Vec<Hit>,
    ) -> Result<()> {
        let (kind, shape) = (track.kind, track.shape);
        let hit = |slot: u64, bytes: &[u8]| Hit {
            at: chunk.at + slot * shape.align as u64,
            kind,
            held: kind.decode(bytes),
        };
        if chunk.is_zeros() {
            // Such a chunk can be far too long to be written out.
            let zeros = vec![0; shape.size];
            let slots = (skip..chunk.count).take(limit);
            hits.extend(slots.map(|slot| hit(slot, &zeros)));
            return Ok(());
        }
        let mut image = Vec::new();
        let kept = chunk.load(&self.store, shape, &mut image)?;
        let slots = kept.iter().skip(skip as usize).take(limit);
        hits.extend(slots.map(|slot| hit(slot as u64, &image[shape.bytes(slot)])));
        Ok(())
    }

    /// Returns what each of `hits` holds in `mem` now, or `None` where it is unreadable.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OtherRun`] when `mem` is not the run that was scanned, or a fatal error.
    pub fn now(&self, mem: &impl Memory, hits: &[Hit]) -> Result<Vec<Option<Held>>> {
        let run = &self.target()?.0;
        if !run.is_same(mem.run()) {
            return Err(Error::OtherRun { pid: run.pid });
        }
        let mut buffers: Vec<Vec<u8>> = hits.iter().map(|h| vec![0; h.kind.size()]).collect();
        let mut reads: Vec<ReadAt<'_>> = (hits.iter().zip(&mut buffers))
            .map(|(h, into)| ReadAt::new(h.at, into))
            .collect();
        mem.read_many(&mut reads)?;
        let held = |(h, r): (&Hit, &ReadAt<'_>)| r.whole().is_ok().then(|| h.kind.decode(r.into));
        Ok(hits.iter().zip(&reads).map(held).collect())
    }

    fn target(&self) -> Result<&(Run, Width)> {
        let none = || Error::Invalid("there is no scan yet".into());
        self.target.as_ref().ok_or_else(none)
    }

    fn last(&self) -> Result<&[Track]> {
        self.target()?;
        self.steps.last().map(Vec::as_slice).ok_or_else(damaged)
    }

    /// Writes the index, which makes the steps as they are now the ones in the file.
    fn commit(&mut self) -> Result<()> {
        let mut e = Encoder::default();
        e.num(self.target.is_some().into());
        if let Some((run, width)) = &self.target {
            encode_target(&mut e, run, *width);
        }
        e.num(self.steps.len() as u64);
        for tracks in &self.steps {
            e.num(tracks.len() as u64);
            for track in tracks {
                encode_track(&mut e, track);
            }
        }
        self.store.commit(&e.0)?;
        self.free();
        Ok(())
    }

    /// Makes the space of steps that are gone free again.
    fn free(&mut self) {
        let chunks = self.steps.iter().flatten().flat_map(|t| &t.chunks);
        self.store.keep(chunks.map(|c| c.block.clone()));
    }
}

/// Marks the work as done, or fails when it was cancelled at the last moment.
fn finished(tracks: Vec<Track>, progress: Option<&Progress>) -> Result<Vec<Track>> {
    if let Some(p) = progress {
        if p.is_cancelled() {
            return Err(Error::Cancelled);
        }
        p.finish();
    }
    Ok(tracks)
}

fn encode_track(e: &mut Encoder, track: &Track) {
    match track.kind {
        Kind::Number(ty) => e.text(ty.name()),
        Kind::Bytes(len) => {
            e.text("bytes");
            e.num(len as u64);
        }
    }
    e.num(track.shape.align as u64);
    e.num(track.chunks.len() as u64);
    for chunk in &track.chunks {
        chunk.encode(e);
    }
}

fn decode_track(d: &mut Decoder<'_>) -> Result<Track> {
    let kind = match d.text()?.as_str() {
        "bytes" => Kind::Bytes(d.num()? as usize),
        name => Kind::Number(name.parse().map_err(|_| damaged())?),
    };
    let align = d.num()? as usize;
    // Half the address space leaves room to add a few sizes without overflow.
    let fits = |n: usize| n > 0 && n < 1 << 30;
    if !fits(align) || !fits(kind.size()) {
        return Err(damaged());
    }
    let size = kind.size();
    Ok(Track {
        kind,
        shape: Shape { size, align },
        chunks: d.list(Chunk::decode)?,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::fixture::Fixture;
    use crate::store::tests::temp_file;
    use crate::{Cond, Pattern, Scope, Value, ValueType};

    /// The start of memory that is filled, that is never touched at first, and of a second filled part.
    const FILLED: u64 = 0x10_0000;
    const UNTOUCHED: u64 = 0x40_0000;
    const UNTOUCHED_LEN: u64 = 0x2_4000;

    /// Small numbers, so that every condition keeps some and drops some.
    fn noise(seed: u32, len: usize) -> Vec<u8> {
        let next = |x: &u32| Some(x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223));
        let numbers = std::iter::successors(Some(seed), next).map(|x| (x >> 24) as u8 % 5);
        numbers.take(len).collect()
    }

    fn target() -> Fixture {
        Fixture::new()
            .data(FILLED, &noise(1, 0x3000))
            .data(FILLED + 0x3000, &noise(2, 0x1000))
            .untouched(UNTOUCHED, UNTOUCHED_LEN)
    }

    fn session(name: &str) -> Session {
        Session::open(temp_file(name)).unwrap()
    }

    /// What a plain loop over every address finds, to compare the engine with.
    struct Plain {
        ty: ValueType,
        first: BTreeMap<u64, Value>,
        last: BTreeMap<u64, Value>,
    }

    impl Plain {
        fn start(mem: &Fixture, ty: ValueType, align: usize, cond: Option<&Cond>) -> Self {
            let parts = [(FILLED, 0x4000), (UNTOUCHED, UNTOUCHED_LEN)];
            let all = parts
                .into_iter()
                .flat_map(|(at, len)| (at..at + len).step_by(align));
            let held = all.filter_map(|at| {
                let bytes = mem.read_bytes(Addr::new(at), ty.size()).ok()?;
                Some((at, ty.decode(&bytes)))
            });
            let first = held.filter(|(_, v)| cond.is_none_or(|c| c.matches(None, *v)));
            let first: BTreeMap<_, _> = first.collect();
            let last = first.clone();
            Plain { ty, first, last }
        }

        fn filter(&mut self, mem: &Fixture, against: Against, cond: &Cond) {
            let old = std::mem::take(&mut self.last);
            self.last = (old.into_iter())
                .filter_map(|(at, last)| {
                    let bytes = mem.read_bytes(Addr::new(at), self.ty.size()).ok()?;
                    let now = self.ty.decode(&bytes);
                    let before = match against {
                        Against::Last => last,
                        Against::First => self.first[&at],
                    };
                    cond.matches(Some(before), now).then_some((at, now))
                })
                .collect();
        }

        /// Fails unless the session holds the same candidates with the same values.
        fn check(&self, s: &Session, context: &str) {
            assert_eq!(s.len(), self.last.len() as u64, "{context}");
            let hits = s.page(0, usize::MAX).unwrap();
            for (hit, (at, value)) in hits.iter().zip(&self.last) {
                assert_eq!(hit.at.get(), *at, "{context}");
                let Held::Number(held) = hit.held else {
                    panic!("not a number")
                };
                assert_eq!(held.to_bytes(), value.to_bytes(), "{context} at {at:#x}");
            }
        }
    }

    /// Changes some values, touches a page for the first time and frees another.
    fn go_on(mem: &mut Fixture, round: u32) {
        let changes = noise(round + 7, 0x40);
        for i in 0..0x40 {
            let at = FILLED + (u64::from(round) * 977 + i * 193) % 0x4000;
            mem.put(at, &changes[i as usize..][..1]);
        }
        mem.put(
            UNTOUCHED + 0x1_4ffe + u64::from(round) * 0x2000,
            &[3, 4, 1, 2],
        );
        if round == 2 {
            mem.lose(FILLED + 0x1000);
        }
    }

    /// Runs every condition on `ty` against the plain loop.
    fn compare_with_plain_loop(ty: ValueType) {
        let v = |s: &str| ty.parse(s).unwrap();
        let some = [
            Cond::Changed,
            Cond::Unchanged,
            Cond::Increased,
            Cond::Decreased,
            Cond::Ne(v("0")),
            Cond::Delta(v("1")),
        ];
        for align in [1, ty.size()] {
            for (n, cond) in some.into_iter().enumerate() {
                let context = format!("{ty} by {align}, then {cond:?}");
                let mut mem = target();
                let mut s = session(&format!("plain-{ty}-{align}-{n}"));
                let align_to = Some(align);
                let opts = ScanOptions {
                    align: align_to,
                    ..Default::default()
                };
                s.start(&mem, &Query::Unknown(vec![ty]), &opts).unwrap();
                let mut plain = Plain::start(&mem, ty, align, None);
                plain.check(&s, &context);
                for round in 0..4 {
                    go_on(&mut mem, round);
                    // The condition in question first, then others on what is left.
                    let cond = if round == 0 {
                        cond
                    } else {
                        some[(n + round as usize) % 6]
                    };
                    let against = if round % 2 == 1 {
                        Against::First
                    } else {
                        Against::Last
                    };
                    let test = |_| Ok(Test::Number(cond));
                    s.filter(&mem, against, test, None).unwrap();
                    plain.filter(&mem, against, &cond);
                    plain.check(
                        &s,
                        &format!("{context}, round {round} {cond:?} {against:?}"),
                    );
                }
            }
        }
    }

    #[test]
    fn a_session_finds_what_a_plain_loop_finds_for_bytes() {
        compare_with_plain_loop(ValueType::U8);
    }

    #[test]
    fn a_session_finds_what_a_plain_loop_finds_for_short_integers() {
        compare_with_plain_loop(ValueType::I16);
    }

    #[test]
    fn a_session_finds_what_a_plain_loop_finds_for_integers() {
        compare_with_plain_loop(ValueType::U32);
    }

    #[test]
    fn a_session_finds_what_a_plain_loop_finds_for_floats() {
        compare_with_plain_loop(ValueType::F32);
    }

    #[test]
    fn a_session_finds_what_a_plain_loop_finds_for_long_integers() {
        compare_with_plain_loop(ValueType::U64);
    }

    #[test]
    fn a_first_scan_finds_what_a_plain_loop_finds() {
        let mem = target();
        for ty in [
            ValueType::I8,
            ValueType::U16,
            ValueType::I32,
            ValueType::F64,
        ] {
            let v = |s: &str| ty.parse(s).unwrap();
            for cond in [
                Cond::Eq(v("0")),
                Cond::Eq(v("3")),
                Cond::Gt(v("2")),
                Cond::Range {
                    min: v("0"),
                    max: v("100"),
                },
            ] {
                for align in [1, ty.size()] {
                    let mut s = session(&format!("first-{ty}"));
                    let opts = ScanOptions {
                        align: Some(align),
                        ..Default::default()
                    };
                    s.start(&mem, &Query::Numbers(vec![cond]), &opts).unwrap();
                    let plain = Plain::start(&mem, ty, align, Some(&cond));
                    plain.check(&s, &format!("{ty} {cond:?} by {align}"));
                }
            }
        }
    }

    #[test]
    fn steps_survive_reopening_and_undo_leads_back_to_the_first_scan() {
        let (mut mem, file) = (target(), temp_file("reopen"));
        let open = || Session::open(file.try_clone().unwrap()).unwrap();
        assert!(open().page(0, 1).is_err() && open().undo().is_err());
        let all = Query::Unknown(vec![ValueType::U8]);
        open().start(&mem, &all, &ScanOptions::default()).unwrap();
        let mut counts = vec![open().len()];
        for round in 0..8 {
            go_on(&mut mem, round);
            let keep = |_| Ok(Test::Number(Cond::Unchanged));
            open().filter(&mem, Against::Last, keep, None).unwrap();
            counts.push(open().len());
        }
        assert!(counts.windows(2).all(|w| w[1] < w[0]), "{counts:?}");
        // The current step, five before it and the first scan.
        for step in [7, 6, 5, 4, 3, 0] {
            open().undo().unwrap();
            assert_eq!(open().len(), counts[step], "back to step {step}");
        }
        assert!(open().undo().is_err());
        let size = file.metadata().unwrap().len();
        assert!(size < 0x1_0000, "{size} bytes for 16 KiB of values");
    }

    #[test]
    fn several_types_are_scanned_at_once() {
        let mut mem = Fixture::new().data(FILLED, &[0xee; 0x1000]);
        mem.put(FILLED + 0x10, &100i32.to_le_bytes());
        mem.put(FILLED + 0x20, &100f32.to_le_bytes());
        mem.put(FILLED + 0x30, &100f64.to_le_bytes());
        let mut s = session("several");
        let types = [ValueType::I32, ValueType::F32, ValueType::F64];
        let conds = types.map(|ty| Cond::Eq(ty.parse("100").unwrap()));
        s.start(&mem, &Query::Numbers(conds.into()), &ScanOptions::default())
            .unwrap();
        let expected = types.map(|ty| (Kind::Number(ty), 1));
        assert_eq!(s.counts(), expected);
        assert_eq!(s.page(1, 1).unwrap()[0].at.get(), FILLED + 0x20);
        mem.put(FILLED + 0x20, &99.5f32.to_le_bytes());
        // A kind the new value does not fit is dropped.
        let test = |kind| match kind {
            Kind::Number(ty) => Ok(Test::Number(Cond::Eq(ty.parse("99.5")?))),
            Kind::Bytes(_) => unreachable!("only numbers were scanned"),
        };
        s.filter(&mem, Against::Last, test, None).unwrap();
        let left = s.page(0, 9).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].held, Held::Number(Value::F32(99.5)));
        assert_eq!(
            s.now(&mem, &left).unwrap(),
            [Some(Held::Number(Value::F32(99.5)))]
        );
    }

    #[test]
    fn text_and_fields_are_narrowed_like_numbers() {
        let mut mem = Fixture::new().data(FILLED, &[0; 0x2000]);
        for at in [0x101, 0xffe, 0x1800] {
            mem.put(FILLED + at, b"Alice");
        }
        let mut s = session("text");
        let alice = Query::Bytes(Pattern::bytes(b"Alice").unwrap());
        s.start(&mem, &alice, &ScanOptions::default()).unwrap();
        assert_eq!(s.counts(), [(Kind::Bytes(5), 3)]);
        mem.put(FILLED + 0xffe, b"Bob");
        let bob = || Ok(Test::Bytes(Pattern::bytes(b"Bob").unwrap()));
        s.filter(&mem, Against::Last, |_| bob(), None).unwrap();
        let hit = &s.page(0, 9).unwrap()[0];
        assert_eq!(
            (hit.at.get(), hit.held.to_string()),
            (FILLED + 0xffe, "42 6F 62 63 65".into())
        );
        let less = |_| Ok(Test::Number(Cond::Decreased));
        assert!(matches!(
            s.filter(&mem, Against::Last, less, None),
            Err(Error::Invalid(_))
        ));
        let same = |_| Ok(Test::Number(Cond::Unchanged));
        s.filter(&mem, Against::Last, same, None).unwrap();
        assert_eq!(s.len(), 1);

        mem.put(
            FILLED + 0x40,
            &[7i32.to_le_bytes(), 9i32.to_le_bytes()].concat(),
        );
        let fields = Query::Fields("i32:7 i32:8..10".parse().unwrap());
        s.start(&mem, &fields, &ScanOptions::default()).unwrap();
        assert_eq!(s.page(0, 9).unwrap()[0].at.get(), FILLED + 0x40);
    }

    #[test]
    fn a_failed_or_cancelled_call_changes_nothing() {
        let mem = target();
        let mut s = session("failed");
        let three = Query::Numbers(vec![Cond::Eq(Value::U8(3))]);
        s.start(&mem, &three, &ScanOptions::default()).unwrap();
        let before = s.page(0, usize::MAX).unwrap();
        let cancelled = Progress::default();
        cancelled.cancel();
        let all = Query::Unknown(vec![ValueType::U32]);
        let opts = ScanOptions {
            progress: Some(&cancelled),
            ..Default::default()
        };
        assert!(matches!(s.start(&mem, &all, &opts), Err(Error::Cancelled)));
        let odd = ScanOptions {
            align: Some(3),
            ..Default::default()
        };
        assert!(matches!(s.start(&mem, &all, &odd), Err(Error::Invalid(_))));
        let wide = ScanOptions {
            align: Some(8),
            ..Default::default()
        };
        assert!(s.start(&mem, &all, &wide).is_err());
        let gone = Scope::Module("no.dll".into());
        let gone = ScanOptions {
            scope: gone,
            ..Default::default()
        };
        assert!(s.start(&mem, &all, &gone).is_err());
        let changed = Query::Numbers(vec![Cond::Changed]);
        assert!(s.start(&mem, &changed, &ScanOptions::default()).is_err());
        let same = |_| Ok(Test::Number(Cond::Unchanged));
        assert!(
            s.filter(&mem, Against::Last, same, Some(&cancelled))
                .is_err()
        );
        let wrong = |_| Ok(Test::Number(Cond::Eq(Value::F32(1.0))));
        assert!(s.filter(&mem, Against::Last, wrong, None).is_err());
        let other = target().started(2);
        let refused = s.filter(&other, Against::Last, same, None);
        assert!(matches!(refused, Err(Error::OtherRun { .. })));
        assert!(s.now(&other, &before).is_err());
        assert_eq!(s.page(0, usize::MAX).unwrap(), before);
        assert!(s.undo().is_err());
    }

    #[test]
    fn a_file_that_is_no_session_is_refused_and_a_damaged_one_does_not_panic() {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = temp_file("foreign");
        file.write_all(b"# mat 2 pid=1 type=f32").unwrap();
        let err = Session::open(file).unwrap_err();
        assert!(err.to_string().contains("this version"), "{err}");
        for at in (32..2000).step_by(41) {
            let mut file = temp_file("damaged");
            let mut s = Session::open(file.try_clone().unwrap()).unwrap();
            let some = Query::Numbers(vec![Cond::Eq(Value::U8(3))]);
            s.start(&target(), &some, &ScanOptions::default()).unwrap();
            drop(s);
            file.seek(SeekFrom::Start(at)).unwrap();
            file.write_all(&[0xff, 0xff]).unwrap();
            if let Ok(mut s) = Session::open(file) {
                let _ = s.page(0, 100);
                let same = |_| Ok(Test::Number(Cond::Unchanged));
                let _ = s.filter(&target(), Against::First, same, None);
            }
        }
    }
}
