//! A target that is either running or saved, for programs whose user picks one.

use std::ops::Range;

use crate::{Addr, Dump, Memory, Process, ReadAt, Region, Result, Run, Width};

/// A running process or a dump of one.
#[derive(Debug)]
pub enum Target {
    /// A running process.
    Live(Process),
    /// A saved dump.
    Saved(Dump),
}

impl Target {
    /// Returns the process, or `None` for a dump, which has nothing to write to or wait for.
    pub fn live(&self) -> Option<&Process> {
        match self {
            Target::Live(process) => Some(process),
            Target::Saved(_) => None,
        }
    }

    fn any(&self) -> &dyn Memory {
        match self {
            Target::Live(process) => process,
            Target::Saved(dump) => dump,
        }
    }
}

impl Memory for Target {
    fn read_many(&self, reads: &mut [ReadAt<'_>]) -> Result<()> {
        self.any().read_many(reads)
    }
    fn regions(&self) -> Result<Vec<Region>> {
        self.any().regions()
    }
    fn width(&self) -> Width {
        self.any().width()
    }
    fn run(&self) -> &Run {
        self.any().run()
    }
    fn touched(&self, range: Range<Addr>) -> Result<Option<Vec<Range<Addr>>>> {
        self.any().touched(range)
    }
}
