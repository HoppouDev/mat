//! The command-line arguments and how their values are parsed.

use std::path::PathBuf;
use std::str::FromStr;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use mat::{Cond, Expr, Pattern, ScanOptions, Scope, ValueType};

#[derive(Parser)]
#[command(name = "mat", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
    /// Print results as JSON
    #[arg(long, global = true)]
    pub json: bool,
    /// Pointer size of the target in bytes (4 or 8), instead of detecting it
    #[arg(long, global = true)]
    pub ptr_size: Option<usize>,
}

/// A pid or a process name.
#[derive(Clone, Debug, PartialEq)]
pub enum Target {
    Pid(i32),
    Name(String),
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Pid(pid) => write!(f, "{pid}"),
            Target::Name(name) => f.write_str(&shell_word(name)),
        }
    }
}

/// `s` quoted for a shell when it has spaces or quotes.
pub fn shell_word(s: &str) -> String {
    match s.contains(|c: char| c.is_whitespace() || c == '\'' || c == '"') {
        true => format!("'{}'", s.replace('\'', r"'\''")),
        false => s.to_owned(),
    }
}

impl FromStr for Target {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(s.parse()
            .map_or_else(|_| Target::Name(s.to_owned()), Target::Pid))
    }
}

#[derive(Subcommand)]
pub enum Cmd {
    /// List readable regions with permissions
    Maps { target: Target },
    /// List loaded modules
    Modules { target: Target },
    /// List processes, or only those a target name matches
    Ps { name: Option<String> },
    /// Hex-dump bytes at an address, or print values with --type
    Read {
        target: Target,
        addr: Expr,
        /// Bytes to dump (default 64), or values with --type (default 1)
        #[arg(short = 'n', long)]
        count: Option<usize>,
        #[arg(short, long)]
        r#type: Option<ValueType>,
    },
    /// Guess what each pointer-sized slot at an address holds, to explore a struct
    Inspect {
        target: Target,
        addr: Expr,
        /// Bytes to inspect
        #[arg(short = 'n', long, default_value = "0x100", value_parser = parse_num)]
        len: usize,
    },
    /// Disassemble x86 instructions at an address
    Disasm {
        target: Target,
        addr: Expr,
        /// Instructions to show
        #[arg(short = 'n', long, default_value_t = 20)]
        count: usize,
    },
    /// Write one value at an address (only to memory already mapped writable)
    Write {
        target: Target,
        addr: Expr,
        #[arg(allow_negative_numbers = true)]
        value: String,
        #[arg(short, long, default_value = "f32")]
        r#type: ValueType,
    },
    /// Dump every readable region to one file
    Dump {
        target: Target,
        #[arg(short, long, default_value = "dump.bin")]
        out: PathBuf,
    },
    /// Convert a byte offset in a dump file to the process address
    Offset {
        file: PathBuf,
        #[arg(value_parser = parse_num)]
        offset: usize,
    },
    /// Start a session with the matching values, or a snapshot for an unknown value
    Scan {
        target: Target,
        #[command(subcommand)]
        cond: ScanCond,
        #[command(flatten)]
        args: ScanArgs,
        /// Value type: i8..i64, u8..u64, f32, f64
        #[arg(short, long, default_value = "f32", global = true)]
        r#type: ValueType,
        #[arg(short, long, default_value = "cands.txt", global = true)]
        cands: PathBuf,
    },
    /// Keep the session's candidates that match a condition
    Filter {
        #[command(subcommand)]
        cond: FilterCond,
        /// Match floats within this distance for `eq`
        #[arg(long, global = true)]
        tolerance: Option<f64>,
        #[arg(short, long, default_value = "cands.txt", global = true)]
        cands: PathBuf,
    },
    /// Undo the last scan or filter
    Undo {
        #[arg(short, long, default_value = "cands.txt")]
        cands: PathBuf,
    },
    /// Show the session's process, type and candidate count
    Status {
        #[arg(short, long, default_value = "cands.txt")]
        cands: PathBuf,
    },
    /// Find a byte pattern such as `48 8B ?? 05`, or text
    Find {
        target: Target,
        /// Hex bytes with ?? wildcards, or text with --text/--utf16
        pattern: String,
        /// Search for the UTF-8 text `pattern`
        #[arg(long, conflicts_with = "utf16")]
        text: bool,
        /// Search for the UTF-16 text `pattern`
        #[arg(long)]
        utf16: bool,
        #[command(flatten)]
        args: ScanArgs,
    },
    /// Find a code signature in a module
    Sig {
        target: Target,
        module: String,
        /// Hex bytes with ?? wildcards
        pattern: Pattern,
        /// Also resolve a RIP-relative operand: <displacement offset>,<instruction length>
        #[arg(long, value_parser = parse_rip)]
        rip: Option<(usize, usize)>,
        /// Also resolve the absolute address stored at this offset (32-bit code)
        #[arg(long, value_parser = parse_num, conflicts_with = "rip")]
        abs: Option<usize>,
    },
    /// Make verified signatures for a code address, or for a static through the code that uses it
    Makesig {
        target: Target,
        addr: Expr,
        /// Module whose code to search (default: the module containing addr)
        #[arg(long)]
        module: Option<String>,
    },
    /// Print values at addresses whenever they change, re-resolving pointers (Ctrl-C to stop)
    Watch {
        target: Target,
        #[arg(required = true)]
        addr: Vec<Expr>,
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        #[arg(short, long, default_value = "f32")]
        r#type: ValueType,
        #[arg(long, default_value_t = 100)]
        interval_ms: u64,
    },
    /// Find pointers to [addr - max-offset, addr], static ones first
    Refs {
        target: Target,
        addr: Expr,
        #[arg(long, default_value = "0x1000", value_parser = parse_num)]
        max_offset: usize,
        /// Also look in read-only memory
        #[arg(long)]
        all_regions: bool,
    },
    /// Find pointer chains from statics to <addr> and save them, or re-check them with --verify
    Ptrscan {
        target: Target,
        addr: Expr,
        /// Most pointers to follow
        #[arg(long, default_value_t = 4)]
        depth: usize,
        #[arg(long, default_value = "0x1000", value_parser = parse_num)]
        max_offset: usize,
        /// Stop after this many chains
        #[arg(long, default_value_t = 10_000)]
        limit: usize,
        /// Also follow pointers stored in read-only memory
        #[arg(long)]
        all_regions: bool,
        #[arg(short, long, default_value = "paths.txt")]
        out: PathBuf,
        /// Re-check the chains in <out> instead of scanning
        #[arg(long)]
        verify: bool,
    },
    /// Print each pointer an address expression follows, then the values at the result
    Resolve {
        target: Target,
        addr: Expr,
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        #[arg(short, long, default_value = "f32")]
        r#type: ValueType,
    },
    /// Print a shell completion script
    Completions { shell: clap_complete::Shell },
}

#[derive(Args, Clone)]
pub struct ScanArgs {
    /// Scan every readable region, not only writable ones
    #[arg(long, conflicts_with = "module")]
    pub all_regions: bool,
    /// Scan only inside this module's image
    #[arg(long)]
    pub module: Option<String>,
    /// Bytes between candidates (default: the value size, 1 for unaligned values)
    #[arg(long)]
    pub align: Option<usize>,
    /// Match floats within this distance for `eq`
    #[arg(long)]
    pub tolerance: Option<f64>,
}

impl ScanArgs {
    pub fn options(&self) -> ScanOptions {
        let scope = match (&self.module, self.all_regions) {
            (Some(m), _) => Scope::Module(m.clone()),
            (None, true) => Scope::All,
            (None, false) => Scope::Writable,
        };
        ScanOptions {
            scope,
            align: self.align,
            ..Default::default()
        }
    }
}

#[derive(Subcommand, Clone)]
pub enum ScanCond {
    /// Value equals <value>
    Eq {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value is in [min, max]
    Range {
        #[arg(allow_negative_numbers = true)]
        min: String,
        #[arg(allow_negative_numbers = true)]
        max: String,
    },
    /// Value not known yet: snapshot memory, then narrow with changed/increased/...
    Unknown,
}

#[derive(Subcommand, Clone)]
pub enum FilterCond {
    /// Value now equals <value>
    Eq {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value is now in [min, max]
    Range {
        #[arg(allow_negative_numbers = true)]
        min: String,
        #[arg(allow_negative_numbers = true)]
        max: String,
    },
    /// Value is now not <value>
    Ne {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value is now larger than <value>
    Gt {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value is now smaller than <value>
    Lt {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value differs from the last scan/filter
    Changed,
    /// Value is the same as the last scan/filter
    Unchanged,
    /// Value is larger than at the last scan/filter
    Increased,
    /// Value is smaller than at the last scan/filter
    Decreased,
    /// Value changed by exactly <delta> (negative for a decrease) since the last scan/filter
    Delta {
        #[arg(allow_negative_numbers = true)]
        delta: String,
    },
}

pub fn eq_cond(ty: ValueType, value: &str, tolerance: Option<f64>) -> anyhow::Result<Cond> {
    let v = ty.parse(value)?;
    Ok(match tolerance {
        None => Cond::Eq(v),
        Some(_) if !ty.is_float() => bail!("--tolerance only applies to f32 and f64"),
        Some(t) => {
            let x: f64 = value.parse()?;
            Cond::Range {
                min: ty.parse(&(x - t).to_string())?,
                max: ty.parse(&(x + t).to_string())?,
            }
        }
    })
}

impl FilterCond {
    pub fn to_cond(&self, ty: ValueType, tolerance: Option<f64>) -> anyhow::Result<Cond> {
        Ok(match self {
            FilterCond::Eq { value } => eq_cond(ty, value, tolerance)?,
            FilterCond::Range { min, max } => Cond::Range {
                min: ty.parse(min)?,
                max: ty.parse(max)?,
            },
            FilterCond::Ne { value } => Cond::Ne(ty.parse(value)?),
            FilterCond::Gt { value } => Cond::Gt(ty.parse(value)?),
            FilterCond::Lt { value } => Cond::Lt(ty.parse(value)?),
            FilterCond::Changed => Cond::Changed,
            FilterCond::Unchanged => Cond::Unchanged,
            FilterCond::Increased => Cond::Increased,
            FilterCond::Decreased => Cond::Decreased,
            FilterCond::Delta { delta } => {
                let d = ty.parse(delta).ok().or_else(|| {
                    // a negative delta wraps for unsigned types, as subtraction does
                    let neg: i128 = delta.parse().ok()?;
                    let bits = (neg as u64) & (u64::MAX >> (64 - 8 * ty.size()));
                    ty.parse(&bits.to_string()).ok()
                });
                Cond::Delta(d.with_context(|| format!("bad {ty} delta {delta}"))?)
            }
        })
    }
}

pub fn parse_num(s: &str) -> Result<usize, std::num::ParseIntError> {
    match s.strip_prefix("0x") {
        Some(hex) => usize::from_str_radix(hex, 16),
        None => s.parse(),
    }
}

fn parse_rip(s: &str) -> anyhow::Result<(usize, usize)> {
    let (off, len) = s.split_once(',').context("expected <offset>,<length>")?;
    Ok((parse_num(off)?, parse_num(len)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use mat::Value;

    #[test]
    fn command_line_definition_is_valid() {
        Cli::command().debug_assert();
        let scan = Cli::try_parse_from(["mat", "scan", "1", "-t", "i32", "range", "-5", "5"]);
        assert!(scan.is_ok());
        assert!(Cli::try_parse_from(["mat", "scan", "1", "-t", "f16", "unknown"]).is_err());
        let read = Cli::try_parse_from(["mat", "read", "app", "[module.dll+0x10]+8", "-t", "u64"]);
        let Cmd::Read { target, addr, .. } = read.unwrap().cmd else {
            panic!("not a read");
        };
        assert_eq!(target, Target::Name("app".into()));
        assert_eq!(addr.to_string(), "[module.dll+0x10]+0x8");
        assert!(Cli::try_parse_from(["mat", "read", "1", "[0x10"]).is_err());
        let write = Cli::try_parse_from(["mat", "write", "app", "0x10", "-5", "-t", "i32"]);
        assert!(matches!(write.unwrap().cmd, Cmd::Write { value, .. } if value == "-5"));
        assert_eq!("4242".parse::<Target>().unwrap(), Target::Pid(4242));
        assert_eq!(Target::Name("my app".into()).to_string(), "'my app'");
        let sig = Cli::try_parse_from(["mat", "sig", "1", "m.dll", "8B 05", "--abs", "2"]);
        assert!(matches!(sig.unwrap().cmd, Cmd::Sig { abs: Some(2), .. }));
        let both = [
            "mat", "sig", "1", "m.dll", "8B", "--abs", "2", "--rip", "2,6",
        ];
        assert!(Cli::try_parse_from(both).is_err());
        let watch = Cli::try_parse_from(["mat", "watch", "app", "0x10", "[0x20]+8", "-t", "i32"]);
        assert!(matches!(watch.unwrap().cmd, Cmd::Watch { addr, .. } if addr.len() == 2));
        assert!(Cli::try_parse_from(["mat", "watch", "app"]).is_err());
    }

    #[test]
    fn parses_numbers() {
        assert_eq!(parse_num("0x31c").unwrap(), 0x31c);
        assert_eq!(parse_num("796").unwrap(), 796);
        assert!(parse_num("0x").is_err());
        assert_eq!(parse_rip("3,7").unwrap(), (3, 7));
    }

    #[test]
    fn conditions_parse_per_type() {
        let ty = ValueType::F32;
        let near = eq_cond(ty, "10", Some(0.5)).unwrap();
        assert!(near.matches(None, Value::F32(10.4)));
        assert!(!near.matches(None, Value::F32(10.6)));
        assert!(eq_cond(ValueType::I32, "10", Some(1.0)).is_err());
        let down = FilterCond::Delta { delta: "-1".into() };
        let d = down.to_cond(ValueType::U8, None).unwrap();
        assert!(d.matches(Some(Value::U8(5)), Value::U8(4)));
        let d = down.to_cond(ValueType::I32, None).unwrap();
        assert!(d.matches(Some(Value::I32(5)), Value::I32(4)));
        let below = FilterCond::Lt { value: "-3".into() };
        let lt = below.to_cond(ValueType::I32, None).unwrap();
        assert!(lt.matches(None, Value::I32(-4)) && !lt.matches(None, Value::I32(-3)));
    }
}
