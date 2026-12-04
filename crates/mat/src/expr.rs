//! Address expressions: `0x7f00`, `module.dll+0x10`, `[[module.dll+0x10]+0x8]+0x48`.
//!
//! `[x]` reads the pointer at `x` (as wide as the target's pointers), so a pointer chain is a
//! nested expression. Module names may contain `+` and `-` (`libstdc++.so.6`): a `+`/`-` only ends
//! a name when a number or `[` follows it. Quote names with spaces: `"my module.dll"+0x10`.

use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};
use crate::{Module, Process, find_module};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    Num(usize),
    /// The base address of the loaded module with this file name (case-insensitive).
    Module(String),
    /// The pointer stored at the inner address.
    Deref(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
}

impl Expr {
    pub fn parse(s: &str) -> Result<Self> {
        let err = |reason: &str| Error::Parse {
            input: s.to_owned(),
            reason: reason.to_owned(),
        };
        let b = s.as_bytes();
        let mut pos = 0;
        let e = expr(b, &mut pos).map_err(err)?;
        skip_ws(b, &mut pos);
        if pos != b.len() {
            return Err(err(&format!("unexpected {:?}", &s[pos..])));
        }
        Ok(e)
    }

    /// `start` followed by pointer offsets: `[[start]+o1]+o2`, the classic pointer-chain form.
    pub fn chain(start: Expr, offsets: &[usize]) -> Self {
        offsets.iter().fold(start, |e, &off| {
            Expr::Add(Box::new(Expr::Deref(Box::new(e))), Box::new(Expr::Num(off)))
        })
    }

    /// Whether resolving needs the target's module list.
    pub fn uses_modules(&self) -> bool {
        match self {
            Expr::Num(_) => false,
            Expr::Module(_) => true,
            Expr::Deref(e) => e.uses_modules(),
            Expr::Add(a, b) | Expr::Sub(a, b) => a.uses_modules() || b.uses_modules(),
        }
    }

    /// Evaluates against `p`, pushing every address that is dereferenced onto `path`.
    pub(crate) fn eval(
        &self,
        p: &Process,
        mods: &[Module],
        path: &mut Vec<usize>,
    ) -> Result<usize> {
        Ok(match self {
            Expr::Num(n) => *n,
            Expr::Module(name) => find_module(mods, name)?.base,
            Expr::Deref(e) => {
                let addr = e.eval(p, mods, path)?;
                path.push(addr);
                p.read_ptr(addr)?
            }
            Expr::Add(a, b) => {
                let (x, y) = (a.eval(p, mods, path)?, b.eval(p, mods, path)?);
                x.checked_add(y)
                    .ok_or_else(|| Error::Overflow(format!("{x:#x} + {y:#x}")))?
            }
            Expr::Sub(a, b) => {
                let (x, y) = (a.eval(p, mods, path)?, b.eval(p, mods, path)?);
                x.checked_sub(y)
                    .ok_or_else(|| Error::Overflow(format!("{x:#x} - {y:#x}")))?
            }
        })
    }
}

impl FromStr for Expr {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Expr::parse(s)
    }
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Expr::Num(n) => write!(f, "{n:#x}"),
            Expr::Module(name) => {
                if Expr::parse(name).ok().as_ref() == Some(self) {
                    f.write_str(name)
                } else {
                    write!(f, "\"{name}\"")
                }
            }
            Expr::Deref(e) => write!(f, "[{e}]"),
            Expr::Add(a, b) => write!(f, "{a}+{b}"),
            Expr::Sub(a, b) => write!(f, "{a}-{b}"),
        }
    }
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
        Some(b'"') => {
            let start = *pos + 1;
            let len = b[start..]
                .iter()
                .position(|&c| c == b'"')
                .ok_or("missing closing quote")?;
            *pos = start + len + 1;
            Ok(Expr::Module(utf8(&b[start..start + len])))
        }
        Some(_) => {
            if let Some((n, end)) = number_at(b, *pos) {
                *pos = end;
                return Ok(Expr::Num(n));
            }
            if matches!(b.get(*pos..*pos + 2), Some(b"0x" | b"0X")) {
                return Err("bad hex number");
            }
            let start = *pos;
            while let Some(&c) = b.get(*pos) {
                let ends_name = match c {
                    b'[' | b']' | b'"' => true,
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
            Ok(Expr::Module(utf8(&b[start..*pos])))
        }
    }
}

fn utf8(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// A decimal or `0x` hex number starting at `i` that ends at a token boundary, and that end.
fn number_at(b: &[u8], i: usize) -> Option<(usize, usize)> {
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
    Some((usize::from_str_radix(&text, radix).ok()?, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> Box<Expr> {
        Box::new(Expr::Module(s.into()))
    }
    fn n(v: usize) -> Box<Expr> {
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
        assert!(!Expr::parse("[0x10]+8").unwrap().uses_modules());
    }
}
