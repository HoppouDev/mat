//! How the candidates in one piece of memory are kept, in whichever form is smallest.

use std::ops::Range;

use super::bits::Bits;
use crate::next::store::{Decoder, Encoder, Store, damaged};
use crate::next::{Addr, Result};

/// The distance between slots and the size of what each holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shape {
    pub size: usize,
    pub align: usize,
}

impl Shape {
    /// Returns how many slots start in `len` bytes.
    pub(crate) fn slots(self, len: u64) -> u64 {
        len.div_ceil(self.align as u64)
    }

    /// Returns how many bytes `slots` slots reach over.
    pub(crate) fn span(self, slots: usize) -> usize {
        slots
            .checked_sub(1)
            .map_or(0, |last| last * self.align + self.size)
    }

    /// Returns how far a slot reaches past the piece it starts in.
    pub(crate) fn tail(self) -> u64 {
        self.size.saturating_sub(self.align) as u64
    }

    /// Returns the bytes of `slot`, counted from the first one.
    pub(crate) fn bytes(self, slot: usize) -> Range<usize> {
        slot * self.align..slot * self.align + self.size
    }
}

/// The form a chunk's candidates are stored in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// Every slot, all of them zeros in memory that was never touched, which takes no space.
    Zeros,
    /// Every slot, as the memory they lie in.
    Full,
    /// One bit for each slot, then the memory they lie in.
    Marked,
    /// The number and the bytes of each slot.
    Few,
}

/// Candidates that lie close together.
#[derive(Clone, Debug)]
pub(crate) struct Chunk {
    /// The first slot.
    pub at: Addr,
    /// The bytes that slots start in.
    pub len: u64,
    /// How many slots are candidates.
    pub count: u64,
    form: Form,
    /// Where the file has the candidates.
    pub block: Range<u64>,
}

/// Bytes a slot's number takes in [`Form::Few`].
const NUMBER_LEN: usize = 4;

impl Chunk {
    /// Returns a chunk of zeros, none of which is stored.
    pub(crate) fn zeros(range: &Range<Addr>, shape: Shape) -> Self {
        let len = range.end - range.start;
        Chunk {
            at: range.start,
            len,
            count: shape.slots(len),
            form: Form::Zeros,
            block: 0..0,
        }
    }

    /// Returns whether it stands for memory that was never touched.
    pub(crate) fn is_zeros(&self) -> bool {
        self.form == Form::Zeros
    }

    /// Returns whether it has so few candidates that reading them one by one is faster.
    pub(crate) fn is_sparse(&self) -> bool {
        // One system call covers this many reads.
        self.form == Form::Few && self.count <= 1024
    }

    /// Stores the slots in `kept` with their bytes in `image`, or gives `None` when there are none.
    pub(crate) fn store(
        store: &Store,
        shape: Shape,
        (at, len): (Addr, u64),
        kept: &Bits,
        image: &[u8],
    ) -> Result<Option<Self>> {
        let count = kept.count();
        if count == 0 {
            return Ok(None);
        }
        let few = count * (NUMBER_LEN + shape.size);
        let marked = kept.len().div_ceil(8) + image.len();
        let (form, block) = if count == kept.len() && image.len() <= few {
            (Form::Full, store.put(image)?)
        } else if marked < few {
            (
                Form::Marked,
                store.put(&[&kept.to_bytes(), image].concat())?,
            )
        } else {
            let mut bytes = Vec::with_capacity(few);
            for slot in kept.iter() {
                bytes.extend((slot as u32).to_le_bytes());
                bytes.extend(&image[shape.bytes(slot)]);
            }
            (Form::Few, store.put(&bytes)?)
        };
        Ok(Some(Chunk {
            at,
            len,
            count: count as u64,
            form,
            block,
        }))
    }

    /// Returns which slots are candidates, and fills `image` with the memory they lie in as far as it is known.
    ///
    /// The caller passes the same buffer again and again, because allocating one for each chunk costs more than reading it.
    pub(crate) fn load(&self, store: &Store, shape: Shape, image: &mut Vec<u8>) -> Result<Bits> {
        let slots = shape.slots(self.len) as usize;
        image.resize(shape.span(slots), 0);
        let (marks, stored) = (
            slots.div_ceil(8),
            self.block.end.saturating_sub(self.block.start),
        );
        match self.form {
            Form::Zeros => {
                image.fill(0);
                Ok(Bits::all(slots))
            }
            Form::Full if stored == image.len() as u64 => {
                store.read(image, self.block.start)?;
                Ok(Bits::all(slots))
            }
            Form::Marked if stored == (marks + image.len()) as u64 => {
                let split = self.block.start + marks as u64;
                store.read(image, split)?;
                let marks = store.get(&(self.block.start..split))?;
                Ok(Bits::from_bytes(&marks, slots))
            }
            Form::Few => {
                image.fill(0);
                let mut kept = Bits::none(slots);
                for item in store
                    .get(&self.block)?
                    .chunks_exact(NUMBER_LEN + shape.size)
                {
                    let (number, bytes) = item.split_at(NUMBER_LEN);
                    let number = number.try_into().expect("the number was split off whole");
                    let slot = u32::from_le_bytes(number) as usize;
                    let into = image.get_mut(shape.bytes(slot)).ok_or_else(damaged)?;
                    into.copy_from_slice(bytes);
                    kept.set(slot);
                }
                Ok(kept)
            }
            Form::Full | Form::Marked => Err(damaged()),
        }
    }

    pub(crate) fn encode(&self, e: &mut Encoder) {
        let form = match self.form {
            Form::Zeros => 0,
            Form::Full => 1,
            Form::Marked => 2,
            Form::Few => 3,
        };
        for n in [
            self.at.get(),
            self.len,
            self.count,
            form,
            self.block.start,
            self.block.end,
        ] {
            e.num(n);
        }
    }

    pub(crate) fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        let chunk = Chunk {
            at: Addr::new(d.num()?),
            len: d.num()?,
            count: d.num()?,
            form: match d.num()? {
                0 => Form::Zeros,
                1 => Form::Full,
                2 => Form::Marked,
                3 => Form::Few,
                _ => return Err(damaged()),
            },
            block: d.num()?..d.num()?,
        };
        // Only zeros can be longer than what is read at once.
        let is_short = chunk.is_zeros() || chunk.len <= crate::next::pieces::PIECE;
        let fits = chunk.at.checked_add(chunk.len).is_some();
        (is_short && fits).then_some(chunk).ok_or_else(damaged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next::store::{Content, tests::temp_file};

    #[test]
    fn candidates_read_back_from_whichever_form_is_smallest() {
        let store = Store::create(temp_file("chunk"), Content::Session).unwrap();
        for shape in [Shape { size: 4, align: 4 }, Shape { size: 4, align: 1 }] {
            let slots = 4096 / shape.align;
            let image: Vec<u8> = (0..shape.span(slots)).map(|i| (i % 251) as u8).collect();
            let is_kept = |form: Form, slot: usize| match form {
                Form::Marked => !slot.is_multiple_of(3),
                Form::Few => slot.is_multiple_of(900),
                Form::Full | Form::Zeros => true,
            };
            for form in [Form::Full, Form::Marked, Form::Few] {
                let mut kept = Bits::none(slots);
                (0..slots)
                    .filter(|s| is_kept(form, *s))
                    .for_each(|s| kept.set(s));
                let place = (Addr::new(0x1000), 4096);
                let chunk = Chunk::store(&store, shape, place, &kept, &image)
                    .unwrap()
                    .unwrap();
                assert_eq!((chunk.form, chunk.count), (form, kept.count() as u64));
                let mut e = Encoder::default();
                chunk.encode(&mut e);
                let chunk = Chunk::decode(&mut Decoder(&e.0)).unwrap();
                let mut known = vec![0xff; 9];
                let back = chunk.load(&store, shape, &mut known).unwrap();
                assert_eq!(back, kept);
                assert!(
                    kept.iter()
                        .all(|s| known[shape.bytes(s)] == image[shape.bytes(s)])
                );
            }
        }
    }
}
