//! Address expressions like `[[module.dll+0x10]+0x8]+0x48`.
//!
//! `[x]` reads the pointer at `x`.
//! A `+` or `-` ends a module name only before a number or `[`, so `libstdc++.so.6` works.
//! `module.dll!name` is a symbol the module exports.
//! Names with spaces are quoted.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use crate::symbols::find_symbol;
use crate::{Addr, Error, Map, Memory, ParseError, Result};

/// The most `[`, `+` and `-` one expression may have.
// Parsing and evaluating recurse for each, and this many use a small part of a thread's 2 MiB stack.
const MAX_STEPS: usize = 1000;
/// The most pointers of a chain that can still be written as an expression.
// Each takes a `[` and a `+`, and a start inside a module one more `+`.
pub(crate) const MAX_DEPTH: usize = (MAX_STEPS - 1) / 2;

/// An address, possibly reached through pointers and module bases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// A plain address or offset.
    Num(u64),
    /// Base of the module with this file name, ignoring case.
    Module(String),
    /// A symbol that a module exports.
    Symbol {
        /// The module's file name, ignoring case.
        module: String,
        /// The symbol's name.
        name: String,
    },
    /// The pointer stored at an address.
    Deref(Box<Expr>),
    /// The sum of two expressions.
    Add(Box<Expr>, Box<Expr>),
    /// The difference of two expressions.
    Sub(Box<Expr>, Box<Expr>),
}

impl Expr {
    /// Parses an expression such as `[[module.dll+0x10]+0x8]+0x48`.
    ///
    /// # Errors
    ///
    /// Returns a [`ParseError`] that names the first problem in `s`.
    pub fn parse(s: &str) -> Result<Self, ParseError> {
        let err = |reason: &str| ParseError::new(s, reason);
        let b = s.as_bytes();
        if b.iter().filter(|c| b"[+-".contains(c)).count() > MAX_STEPS {
            return Err(ParseError::new(
                &format!("{}...", s.chars().take(20).collect::<String>()),
                format!("more than {MAX_STEPS} pointers and offsets"),
            ));
        }
        let mut pos = 0;
        let e = expr(b, &mut pos).map_err(err)?;
        skip_ws(b, &mut pos);
        if pos != b.len() {
            return Err(err(&format!("unexpected {:?}", &s[pos..])));
        }
        Ok(e)
    }

    /// Builds `[[start]+o1]+o2` from `start` and offsets.
    pub fn chain(start: Expr, offsets: &[u64]) -> Self {
        offsets.iter().fold(start, |e, &off| {
            Expr::Add(Box::new(Expr::Deref(Box::new(e))), Box::new(Expr::Num(off)))
        })
    }

    /// Returns whether evaluating needs the module list.
    pub fn uses_modules(&self) -> bool {
        match self {
            Expr::Num(_) => false,
            Expr::Module(_) | Expr::Symbol { .. } => true,
            Expr::Deref(e) => e.uses_modules(),
            Expr::Add(a, b) | Expr::Sub(a, b) => a.uses_modules() || b.uses_modules(),
        }
    }

    /// Follows the expression in `mem`, with the modules in `map`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoModule`], [`Error::NoSymbol`], [`Error::Overflow`] or a read error when a step fails.
    pub fn resolve(&self, mem: &impl Memory, map: &Map) -> Result<Resolved> {
        let mut reads = Vec::new();
        let at = self.eval(mem, map, &mut reads)?;
        Ok(Resolved { reads, at })
    }

    /// Pushes every dereferenced address onto `path` and returns the final one.
    fn eval(&self, mem: &impl Memory, map: &Map, path: &mut Vec<Addr>) -> Result<Addr> {
        let mut both = |a: &Expr, b: &Expr| -> Result<(Addr, Addr)> {
            Ok((a.eval(mem, map, path)?, b.eval(mem, map, path)?))
        };
        Ok(match self {
            Expr::Num(n) => Addr::new(*n),
            Expr::Module(name) => map.module(name)?.base,
            Expr::Symbol { module, name } => find_symbol(mem, map, module, name, path)?,
            Expr::Deref(e) => {
                let at = e.eval(mem, map, path)?;
                path.push(at);
                mem.read_ptr(at)?
            }
            Expr::Add(a, b) => {
                let (x, y) = both(a, b)?;
                x.checked_add(y.get())
                    .ok_or_else(|| Error::Overflow(format!("{x} + {y}")))?
            }
            Expr::Sub(a, b) => {
                let (x, y) = both(a, b)?;
                (x >= y)
                    .then(|| Addr::new(x - y))
                    .ok_or_else(|| Error::Overflow(format!("{x} - {y}")))?
            }
        })
    }
}

/// Where an [`Expr`] led.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// Every address a `[x]` read a pointer from, in order.
    pub reads: Vec<Addr>,
    /// The final address.
    pub at: Addr,
}

impl From<Addr> for Expr {
    fn from(at: Addr) -> Self {
        Expr::Num(at.get())
    }
}

impl FromStr for Expr {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        Expr::parse(s)
    }
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Expr::Num(n) => write!(f, "{n:#x}"),
            Expr::Module(name) => f.write_str(&quoted(name)),
            Expr::Symbol { module, name } => write!(f, "{}!{}", quoted(module), quoted(name)),
            Expr::Deref(e) => write!(f, "[{e}]"),
            Expr::Add(a, b) => write!(f, "{a}+{b}"),
            Expr::Sub(a, b) => write!(f, "{a}-{b}"),
        }
    }
}

/// Returns `name` as an expression spells it, in quotes unless it reads as a name without them.
fn quoted(name: &str) -> Cow<'_, str> {
    match Expr::parse(name) {
        Ok(Expr::Module(plain)) if plain == name => Cow::Borrowed(name),
        _ => Cow::Owned(format!("\"{name}\"")),
    }
}

/// Parses a decimal or `0x` hex number, with `_` between digits allowed.
///
/// # Errors
///
/// Returns a [`ParseError`] for anything else.
pub fn parse_number(s: &str) -> Result<u64, ParseError> {
    number_at(s.as_bytes(), 0)
        .filter(|&(_, end)| end == s.len())
        .map(|(n, _)| n)
        .ok_or_else(|| ParseError::new(s, "expected a decimal or 0x hex number"))
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while b.get(*pos).is_some_and(u8::is_ascii_whitespace) {
        *pos += 1;
    }
}

fn expr(b: &[u8], pos: &mut usize) -> std::result::Result<Expr, &'static str> {
    let mut e = term(b, pos)?;
    loop {
        skip_ws(b, pos);
        let op = match b.get(*pos) {
            Some(&c @ (b'+' | b'-')) => c,
            _ => return Ok(e),
        };
        *pos += 1;
        let rhs = Box::new(term(b, pos)?);
        e = if op == b'+' {
            Expr::Add(Box::new(e), rhs)
        } else {
            Expr::Sub(Box::new(e), rhs)
        };
    }
}

fn term(b: &[u8], pos: &mut usize) -> std::result::Result<Expr, &'static str> {
    skip_ws(b, pos);
    match b.get(*pos) {
        None => Err("expected an address, module or [pointer]"),
        Some(b'[') => {
            *pos += 1;
            let e = expr(b, pos)?;
            skip_ws(b, pos);
            if b.get(*pos) != Some(&b']') {
                return Err("missing ]");
            }
            *pos += 1;
            Ok(Expr::Deref(Box::new(e)))
        }
        Some(b'"') => symbol_or_module(b, pos),
        Some(_) => {
            if let Some((n, end)) = number_at(b, *pos) {
                *pos = end;
                return Ok(Expr::Num(n));
            }
            if matches!(b.get(*pos..*pos + 2), Some(b"0x" | b"0X")) {
                return Err("bad hex number");
            }
            symbol_or_module(b, pos)
        }
    }
}

/// Parses a module's name, and the symbol's after a `!`.
fn symbol_or_module(b: &[u8], pos: &mut usize) -> std::result::Result<Expr, &'static str> {
    let module = name(b, pos)?;
    if b.get(*pos) != Some(&b'!') {
        return Ok(Expr::Module(module));
    }
    *pos += 1;
    let name = name(b, pos).map_err(|_| "expected a symbol after !")?;
    Ok(Expr::Symbol { module, name })
}

/// Parses one name, in quotes or up to what ends it.
fn name(b: &[u8], pos: &mut usize) -> std::result::Result<String, &'static str> {
    if b.get(*pos) == Some(&b'"') {
        let start = *pos + 1;
        let len = (b[start..].iter().position(|&c| c == b'"')).ok_or("missing closing quote")?;
        *pos = start + len + 1;
        return Ok(utf8(&b[start..start + len]));
    }
    let start = *pos;
    while let Some(&c) = b.get(*pos) {
        let ends_name = match c {
            b'[' | b']' | b'"' | b'!' => true,
            c if c.is_ascii_whitespace() => true,
            b'+' | b'-' => {
                let mut k = *pos + 1;
                skip_ws(b, &mut k);
                b.get(k) == Some(&b'[') || number_at(b, k).is_some()
            }
            _ => false,
        };
        if ends_name {
            break;
        }
        *pos += 1;
    }
    if *pos == start {
        return Err("expected an address, module or [pointer]");
    }
    Ok(utf8(&b[start..*pos]))
}

fn utf8(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Returns the number at `i` that ends at a token boundary, with its end.
fn number_at(b: &[u8], i: usize) -> Option<(u64, usize)> {
    let (radix, digits) = match b.get(i..i + 2) {
        Some(b"0x" | b"0X") => (16, i + 2),
        _ => (10, i),
    };
    let mut end = digits;
    while b
        .get(end)
        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
    {
        end += 1;
    }
    let boundary = b
        .get(end)
        .is_none_or(|&c| matches!(c, b'+' | b'-' | b']') || c.is_ascii_whitespace());
    if end == digits || !boundary {
        return None;
    }
    let text = std::str::from_utf8(&b[digits..end]).ok()?.replace('_', "");
    Some((u64::from_str_radix(&text, radix).ok()?, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> Box<Expr> {
        Box::new(Expr::Module(s.into()))
    }
    fn n(v: u64) -> Box<Expr> {
        Box::new(Expr::Num(v))
    }

    #[test]
    fn parses_numbers_modules_and_chains() {
        assert_eq!(Expr::parse("0x31c").unwrap(), Expr::Num(0x31c));
        assert_eq!(Expr::parse("796").unwrap(), Expr::Num(796));
        assert_eq!(
            Expr::parse("libstdc++.so.6+0x40").unwrap(),
            Expr::Add(m("libstdc++.so.6"), n(0x40))
        );
        assert_eq!(
            Expr::parse("lib-1.2.so + 16").unwrap(),
            Expr::Add(m("lib-1.2.so"), n(16))
        );
        assert_eq!(
            Expr::parse("7z.dll").unwrap(),
            Expr::Module("7z.dll".into())
        );
        let chain = Expr::parse("[[module.dll+0x10]+0x8]+0x48").unwrap();
        assert_eq!(
            chain,
            Expr::chain(Expr::Add(m("module.dll"), n(0x10)), &[0x8, 0x48])
        );
        assert_eq!(chain.to_string(), "[[module.dll+0x10]+0x8]+0x48");
        let quoted = Expr::parse("\"my module.dll\"-0x8").unwrap();
        assert_eq!(quoted, Expr::Sub(m("my module.dll"), n(8)));
        assert_eq!(Expr::parse(&quoted.to_string()).unwrap(), quoted);
        for bad in [
            "",
            "0x",
            "0xzz",
            "[0x10",
            "0x10+",
            "a+[",
            "0x10 0x20",
            "\"open",
        ] {
            assert!(Expr::parse(bad).is_err(), "{bad:?} parsed");
        }
        // Either shape would overflow the stack if it nested without a limit.
        let nested = |n: usize| "[".repeat(n) + "0x10" + &"]".repeat(n);
        let summed = |n: usize| "0x10".to_owned() + &"+1".repeat(n);
        for long in [nested(1_000_000), summed(1_000_000)] {
            let err = Expr::parse(&long).unwrap_err().to_string();
            assert!(err.len() < 200 && err.contains("more than"), "{err}");
        }
        for fits in [nested(MAX_STEPS), summed(MAX_STEPS)] {
            let e = Expr::parse(&fits).unwrap();
            assert_eq!(Expr::parse(&e.to_string()).unwrap(), e);
        }
        assert!(!Expr::parse("[0x10]+8").unwrap().uses_modules());
        assert_eq!(parse_number("0x31c").unwrap(), 0x31c);
        assert_eq!(parse_number("1_000").unwrap(), 1000);
        for bad in ["", "0x", "12a", "-1", "0x10+1"] {
            assert!(parse_number(bad).is_err(), "{bad:?} parsed");
        }
    }

    #[test]
    fn symbols_follow_their_module() {
        let symbol = |module: &str, name: &str| Expr::Symbol {
            module: module.into(),
            name: name.into(),
        };
        for (text, expected) in [
            ("libc.so.6!malloc", symbol("libc.so.6", "malloc")),
            (
                "\"my module.dll\"!?run@@YAXXZ",
                symbol("my module.dll", "?run@@YAXXZ"),
            ),
            ("app!\"operator new\"", symbol("app", "operator new")),
            ("app!\"12\"", symbol("app", "12")),
            ("\"a!b\"", Expr::Module("a!b".into())),
        ] {
            let parsed = Expr::parse(text).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), text);
            assert!(parsed.uses_modules());
        }
        let sum = Expr::parse("[libc.so.6!environ+0x10]").unwrap();
        assert_eq!(sum.to_string(), "[libc.so.6!environ+0x10]");
        for bad in ["app!", "!name", "app!+1", "app!a!b", "app!\"open"] {
            assert!(Expr::parse(bad).is_err(), "{bad:?} parsed");
        }
    }

    #[test]
    fn expressions_follow_pointers_and_modules() {
        use crate::{Backing, fixture::Fixture};
        let mut mem = Fixture::new().data(0x5000, &0x6000u64.to_le_bytes());
        mem = mem.data(0x6000, &[0; 8]);
        let elf = [b"\x7fELF".as_slice(), &[0; 60]].concat();
        mem = mem.region(0x4000, &elf, "r--", Backing::File("/x/my app".into()));
        let map = mem.map().unwrap();
        let at = |s: &str| Expr::parse(s).unwrap().resolve(&mem, &map);
        let to = at("[\"my app\"+0x1000]+0x10").unwrap();
        assert_eq!(to.at, Addr::new(0x6010));
        assert_eq!(to.reads, [Addr::new(0x5000)]);
        assert!(matches!(at("no.dll"), Err(Error::NoModule(_))));
        assert!(matches!(at("[0x9000]"), Err(Error::Unreadable { .. })));
        assert!(matches!(at("0x10-0x20"), Err(Error::Overflow(_))));
        assert!(matches!(
            at("0xffffffffffffffff+1"),
            Err(Error::Overflow(_))
        ));
    }
}
