//! Resolves expressions again and again without listing the modules each time.

use std::time::{Duration, Instant};

use super::{Error, Expr, Map, Memory, Resolved, Result};

/// How long a map is trusted.
// A module that moves gives wrong addresses for at most this long, and a new map costs a few reads per module.
const RELOAD_AFTER: Duration = Duration::from_secs(2);

/// A target with its map, for programs that read the same expressions for long.
///
/// The map is loaded when an expression first names a module, and again after two seconds or when a module is missing.
#[derive(Clone, Debug)]
pub struct Resolver<M> {
    mem: M,
    /// The map and when it was loaded.
    map: Option<(Map, Instant)>,
}

impl<M: Memory> Resolver<M> {
    /// Resolves expressions in `mem`, which can be a target or a reference to one.
    pub fn new(mem: M) -> Self {
        Resolver { mem, map: None }
    }

    /// Returns the target.
    pub fn mem(&self) -> &M {
        &self.mem
    }

    /// Follows `expr` to where it leads now.
    ///
    /// # Errors
    ///
    /// Fails as [`Expr::resolve`] does, with [`Error::NoModule`] only when a new map lacks the module too.
    pub fn resolve(&mut self, expr: &Expr) -> Result<Resolved> {
        if !expr.uses_modules() {
            return expr.resolve(&self.mem, &Map::default());
        }
        if let Some((map, loaded)) = &self.map
            && loaded.elapsed() < RELOAD_AFTER
        {
            match expr.resolve(&self.mem, map) {
                Err(Error::NoModule(_)) => {}
                found => return found,
            }
        }
        let (map, _) = self.map.insert((self.mem.map()?, Instant::now()));
        expr.resolve(&self.mem, map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next::fixture::Fixture;
    use crate::next::{Addr, Backing};

    fn with_module(base: u64) -> Fixture {
        let elf = [b"\x7fELF".as_slice(), &[0; 60]].concat();
        Fixture::new().region(base, &elf, "rw-", Backing::File("/x/app".into()))
    }

    #[test]
    fn the_map_is_loaded_again_when_it_is_old_or_lacks_a_module() {
        let expr: Expr = "app+0x10".parse().unwrap();
        let mut resolver = Resolver::new(Fixture::new());
        assert!(matches!(resolver.resolve(&expr), Err(Error::NoModule(_))));
        resolver.mem = with_module(0x2_0000);
        let first = Addr::new(0x2_0010);
        assert_eq!(resolver.resolve(&expr).unwrap().at, first);
        // A map that was just loaded is trusted, even though the module moved.
        resolver.mem = with_module(0x5_0000);
        assert_eq!(resolver.resolve(&expr).unwrap().at, first);
        let (_, loaded) = resolver.map.as_mut().unwrap();
        *loaded = loaded.checked_sub(RELOAD_AFTER).unwrap();
        assert_eq!(resolver.resolve(&expr).unwrap().at, Addr::new(0x5_0010));
    }

    #[test]
    fn plain_addresses_need_no_map() {
        let mut resolver = Resolver::new(with_module(0x2_0000));
        let expr: Expr = "0x20000+8".parse().unwrap();
        assert_eq!(resolver.resolve(&expr).unwrap().at, Addr::new(0x2_0008));
        assert!(resolver.map.is_none());
    }
}
