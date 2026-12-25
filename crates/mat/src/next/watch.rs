//! Tells when the value an expression leads to changes.

use bytemuck::Pod;

use super::{Expr, Memory, Resolver, Result};

/// A value that is read again and again to see whether it changed.
///
/// ```no_run
/// # use mat::next::{Process, Resolver, Watch};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut game = Resolver::new(Process::find("app")?);
/// let mut health = Watch::<i32>::new("[module.dll+0x10]+0x48".parse()?);
/// loop {
///     if let Some(change) = health.poll(&mut game)? {
///         println!("{:?} -> {}", change.old, change.new);
///     }
///     std::thread::sleep(std::time::Duration::from_millis(100));
/// }
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Watch<T> {
    expr: Expr,
    last: Option<T>,
}

/// A new value and the one before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change<T> {
    /// The value before, or `None` for the first one read.
    pub old: Option<T>,
    /// The value now.
    pub new: T,
}

impl<T: Pod> Watch<T> {
    /// Watches the `T` at `expr`.
    pub fn new(expr: Expr) -> Self {
        Watch { expr, last: None }
    }

    /// Reads the value and returns it if it differs from the last one read, which the first one always does.
    ///
    /// The bytes are compared, so a `NaN` that stays the same is no change.
    ///
    /// # Errors
    ///
    /// Fails as [`Resolver::resolve`] and [`Memory::read`] do, and the next call then compares with the last value that was read.
    pub fn poll(&mut self, target: &mut Resolver<impl Memory>) -> Result<Option<Change<T>>> {
        let at = target.resolve(&self.expr)?.at;
        let new: T = target.mem().read(at)?;
        let is_same = |old: &T| bytemuck::bytes_of(old) == bytemuck::bytes_of(&new);
        if self.last.as_ref().is_some_and(is_same) {
            return Ok(None);
        }
        let old = self.last.replace(new);
        Ok(Some(Change { old, new }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next::fixture::Fixture;

    #[test]
    fn a_change_gives_the_old_and_the_new_value() {
        let mut mem = Fixture::new().data(0x1000, &0x2000u64.to_le_bytes());
        mem = mem.data(0x2000, &f32::NAN.to_le_bytes());
        let mut watch = Watch::<f32>::new("[0x1000]+0".parse().unwrap());
        let mut poll = |mem: &Fixture| watch.poll(&mut Resolver::new(mem));
        let first = poll(&mem).unwrap().unwrap();
        assert!(first.old.is_none() && first.new.is_nan());
        assert!(poll(&mem).unwrap().is_none());
        mem.put(0x2000, &1f32.to_le_bytes());
        assert_eq!(poll(&mem).unwrap().unwrap().new, 1.0);
        // The pointer leads nowhere for a while, and then to another value.
        mem.put(0x1000, &0x9000u64.to_le_bytes());
        assert!(poll(&mem).is_err());
        mem.put(0x1000, &0x2004u64.to_le_bytes());
        let (old, new) = (Some(1.0), 0.0);
        assert_eq!(poll(&mem).unwrap(), Some(Change { old, new }));
    }
}
