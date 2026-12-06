//! Progress of a long operation, shared with whoever shows it or cancels it.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::error::{Error, Result};

/// Counts bytes done out of a total, plus a cancel flag.
///
/// Share it through an `Arc` and poll it from any thread.
#[derive(Debug, Default)]
pub struct Progress {
    done: AtomicU64,
    total: AtomicU64,
    cancelled: AtomicBool,
}

impl Progress {
    /// Returns the bytes done so far.
    pub fn done(&self) -> u64 {
        self.done.load(Ordering::Relaxed)
    }

    /// Returns the bytes to do, which is zero until the operation has measured its work.
    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    /// Asks the running operation to stop at its next chunk.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    /// Returns whether [`Progress::cancel`] was called.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// Resets the count for an operation of `total` bytes.
    pub(crate) fn start(&self, total: u64) {
        self.done.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }

    /// Counts `n` more bytes, failing once cancelled.
    pub(crate) fn add(&self, n: u64) -> Result<()> {
        if self.is_cancelled() {
            return Err(Error::Cancelled);
        }
        self.done.fetch_add(n, Ordering::Relaxed);
        Ok(())
    }

    /// Marks the work as all done, for operations that end early.
    pub(crate) fn finish(&self) {
        self.done.store(self.total(), Ordering::Relaxed);
    }
}

/// Calls [`Progress::add`] on an optional progress.
pub(crate) fn tick(p: Option<&Progress>, n: usize) -> Result<()> {
    p.map_or(Ok(()), |p| p.add(n as u64))
}

/// Calls [`Progress::finish`] on an optional progress.
pub(crate) fn finish(p: Option<&Progress>) {
    if let Some(p) = p {
        p.finish();
    }
}

/// Calls [`Progress::start`] on an optional progress.
pub(crate) fn start(p: Option<&Progress>, total: usize) {
    if let Some(p) = p {
        p.start(total as u64);
    }
}
