//! The command-line arguments and how their values are parsed.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use mat::{
    Cond, Expr, ParseError, Pattern, Pid, Resolve, ScanOptions, Scope, ValueType, parse_number,
};

/// The default session file.
const CANDS: &str = "cands.txt";

/// The whole command line.
#[derive(Parser)]
#[command(name = "mat", version, about)]
pub(crate) struct Cli {
    /// The subcommand to run.
    #[command(subcommand)]
    pub cmd: Cmd,
    /// Prints results as JSON.
    #[arg(long, global = true)]
    pub json: bool,
    /// Pointer size of the target in bytes (4 or 8), instead of detecting it.
    #[arg(long, global = true)]
    pub ptr_size: Option<usize>,
}

/// A pid or a process name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Pid(Pid),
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

/// Returns `s` quoted for a shell unless every character is known to be plain.
// Process and module names come from the target, so an unquoted `$(...)` could run something when pasted.
pub(crate) fn shell_word(s: &str) -> String {
    let is_plain = |c: char| c.is_alphanumeric() || "_-+./:@%,=".contains(c);
    match !s.is_empty() && s.chars().all(is_plain) {
        true => s.to_owned(),
        false => format!("'{}'", s.replace('\'', r"'\''")),
    }
}

impl FromStr for Target {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        Ok(match Pid::from_target(s)? {
            Some(pid) => Target::Pid(pid),
            None => Target::Name(s.to_owned()),
        })
    }
}

/// The subcommands.
#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Lists readable regions with permissions.
    Maps(TargetArgs),
    /// Lists loaded modules.
    Modules(TargetArgs),
    /// Lists processes, or only those a target name matches.
    Ps(PsArgs),
    /// Hex-dumps bytes at an address, or prints values with --type.
    Read(ReadArgs),
    /// Guesses what each pointer-sized slot at an address holds, to explore a struct.
    Inspect(InspectArgs),
    /// Disassembles x86 instructions at an address.
    Disasm(DisasmArgs),
    /// Writes one value at an address, only to memory already mapped writable.
    Write(WriteArgs),
    /// Dumps every readable region to one file.
    Dump(DumpArgs),
    /// Converts a byte offset in a dump file to the process address.
    Offset(OffsetArgs),
    /// Starts a session with the matching values, or a snapshot for an unknown value.
    Scan(ScanCmd),
    /// Keeps the session's candidates that match a condition.
    Filter(FilterCmd),
    /// Undoes the last scan or filter.
    Undo(SessionArgs),
    /// Shows the session's process, type and candidate count.
    Status(SessionArgs),
    /// Finds a byte pattern such as `48 8B ?? 05`, or text.
    Find(FindArgs),
    /// Finds a code signature in a module.
    Sig(SigArgs),
    /// Makes verified signatures for a code address, or for a static through the code that uses it.
    Makesig(MakesigArgs),
    /// Prints values at addresses whenever they change, re-resolving pointers, until Ctrl-C.
    Watch(WatchArgs),
    /// Finds pointers to [addr - max-offset, addr], static ones first.
    Refs(RefsArgs),
    /// Finds pointer chains from statics to <addr> and saves them, or re-checks them with --verify.
    Ptrscan(PtrscanArgs),
    /// Prints each pointer an address expression follows, then the values at the result.
    Resolve(ResolveArgs),
    /// Prints a shell completion script.
    Completions(CompletionsArgs),
}

/// Arguments of commands that only need a target.
#[derive(Args)]
pub(crate) struct TargetArgs {
    pub target: Target,
}

/// Arguments of `mat ps`.
#[derive(Args)]
pub(crate) struct PsArgs {
    pub name: Option<String>,
}

/// Arguments of `mat read`.
#[derive(Args)]
pub(crate) struct ReadArgs {
    pub target: Target,
    pub addr: Expr,
    /// Bytes to dump (default 64), or values with --type (default 1).
    #[arg(short = 'n', long, value_parser = parse_number)]
    pub count: Option<usize>,
    #[arg(short, long)]
    pub r#type: Option<ValueType>,
}

/// Arguments of `mat inspect`.
#[derive(Args)]
pub(crate) struct InspectArgs {
    pub target: Target,
    pub addr: Expr,
    /// Bytes to inspect.
    #[arg(short = 'n', long, default_value = "0x100", value_parser = parse_number)]
    pub len: usize,
}

/// Arguments of `mat disasm`.
#[derive(Args)]
pub(crate) struct DisasmArgs {
    pub target: Target,
    pub addr: Expr,
    /// Instructions to show.
    #[arg(short = 'n', long, default_value_t = 20)]
    pub count: usize,
}

/// Arguments of `mat write`.
#[derive(Args)]
pub(crate) struct WriteArgs {
    pub target: Target,
    pub addr: Expr,
    #[arg(allow_negative_numbers = true)]
    pub value: String,
    #[arg(short, long, default_value = "f32")]
    pub r#type: ValueType,
}

/// Arguments of `mat dump`.
#[derive(Args)]
pub(crate) struct DumpArgs {
    pub target: Target,
    #[arg(short, long, default_value = "dump.bin")]
    pub out: PathBuf,
}

/// Arguments of `mat offset`.
#[derive(Args)]
pub(crate) struct OffsetArgs {
    pub file: PathBuf,
    #[arg(value_parser = parse_number)]
    pub offset: usize,
}

/// Arguments of `mat scan`.
#[derive(Args)]
pub(crate) struct ScanCmd {
    pub target: Target,
    #[command(subcommand)]
    pub cond: ScanCond,
    #[command(flatten)]
    pub args: ScanArgs,
    /// Value type: i8..i64, u8..u64, f32, f64.
    #[arg(short, long, default_value = "f32", global = true)]
    pub r#type: ValueType,
    #[arg(short, long, default_value = CANDS, global = true)]
    pub cands: PathBuf,
}

/// Arguments of `mat filter`.
#[derive(Args)]
pub(crate) struct FilterCmd {
    #[command(subcommand)]
    pub cond: FilterCond,
    /// Match floats within this distance for `eq`.
    #[arg(long, global = true)]
    pub tolerance: Option<f64>,
    #[arg(short, long, default_value = CANDS, global = true)]
    pub cands: PathBuf,
}

/// Arguments of commands that only need the session file.
#[derive(Args)]
pub(crate) struct SessionArgs {
    #[arg(short, long, default_value = CANDS)]
    pub cands: PathBuf,
}

/// Arguments of `mat find`.
#[derive(Args)]
pub(crate) struct FindArgs {
    pub target: Target,
    /// Hex bytes with ?? wildcards, or text with --text/--utf16.
    pub pattern: String,
    /// Search for the UTF-8 text `pattern`.
    #[arg(long, conflicts_with = "utf16")]
    pub text: bool,
    /// Search for the UTF-16 text `pattern`.
    #[arg(long)]
    pub utf16: bool,
    #[command(flatten)]
    pub args: ScanArgs,
}

impl FindArgs {
    /// Builds the pattern the flags ask for.
    pub(crate) fn pattern(&self) -> Result<Pattern, ParseError> {
        Ok(match (self.text, self.utf16) {
            (true, _) => Pattern::bytes(self.pattern.as_bytes()),
            (_, true) => Pattern::utf16(&self.pattern),
            _ => self.pattern.parse()?,
        })
    }
}

/// Arguments of `mat sig`.
#[derive(Args)]
pub(crate) struct SigArgs {
    pub target: Target,
    pub module: String,
    /// Hex bytes with ?? wildcards.
    pub pattern: Pattern,
    /// Also resolve a RIP-relative operand: <displacement offset>,<instruction length>.
    #[arg(long, value_parser = parse_rip)]
    pub rip: Option<(usize, usize)>,
    /// Also resolve the absolute address stored at this offset, as wide as a pointer.
    #[arg(long, value_parser = parse_number, conflicts_with = "rip")]
    pub abs: Option<usize>,
}

impl SigArgs {
    /// Returns how a match leads to the address the flags ask for.
    pub(crate) fn resolve(&self) -> Resolve {
        match (self.rip, self.abs) {
            (Some((field, len)), _) => Resolve::Rip { field, len },
            (_, Some(field)) => Resolve::Abs { field },
            _ => Resolve::Here,
        }
    }
}

/// Arguments of `mat makesig`.
#[derive(Args)]
pub(crate) struct MakesigArgs {
    pub target: Target,
    pub addr: Expr,
    /// Module whose code to search (default: the module containing addr).
    #[arg(long)]
    pub module: Option<String>,
}

/// Arguments of `mat watch`.
#[derive(Args)]
pub(crate) struct WatchArgs {
    pub target: Target,
    #[arg(required = true)]
    pub addr: Vec<Expr>,
    #[arg(short = 'n', long, default_value_t = 1)]
    pub count: usize,
    #[arg(short, long, default_value = "f32")]
    pub r#type: ValueType,
    /// Milliseconds between reads.
    #[arg(long = "interval-ms", default_value = "100", value_parser = parse_millis)]
    pub interval: Duration,
}

/// Arguments of `mat refs`.
#[derive(Args)]
pub(crate) struct RefsArgs {
    pub target: Target,
    pub addr: Expr,
    #[arg(long, default_value = "0x1000", value_parser = parse_number)]
    pub max_offset: usize,
    #[command(flatten)]
    pub regions: RegionArgs,
}

/// Arguments of `mat ptrscan`.
#[derive(Args)]
pub(crate) struct PtrscanArgs {
    pub target: Target,
    pub addr: Expr,
    /// Most pointers to follow.
    #[arg(long, default_value_t = 4)]
    pub depth: usize,
    #[arg(long, default_value = "0x1000", value_parser = parse_number)]
    pub max_offset: usize,
    /// Stop after this many chains.
    #[arg(long, default_value_t = 10_000)]
    pub limit: usize,
    #[command(flatten)]
    pub regions: RegionArgs,
    #[arg(short, long, default_value = "paths.txt")]
    pub out: PathBuf,
    /// Re-check the chains in <out> instead of scanning.
    #[arg(long)]
    pub verify: bool,
}

/// Arguments of `mat resolve`.
#[derive(Args)]
pub(crate) struct ResolveArgs {
    pub target: Target,
    pub addr: Expr,
    #[arg(short = 'n', long, default_value_t = 1)]
    pub count: usize,
    #[arg(short, long, default_value = "f32")]
    pub r#type: ValueType,
}

/// Arguments of `mat completions`.
#[derive(Args)]
pub(crate) struct CompletionsArgs {
    pub shell: clap_complete::Shell,
}

/// Which regions a pointer search reads.
#[derive(Args, Clone)]
pub(crate) struct RegionArgs {
    /// Also look in read-only memory.
    #[arg(long)]
    pub all_regions: bool,
}

impl RegionArgs {
    /// Returns the scope the flag asks for.
    pub(crate) fn scope(&self) -> Scope {
        if self.all_regions {
            Scope::All
        } else {
            Scope::Writable
        }
    }
}

/// Where and how a scan or search looks.
#[derive(Args, Clone)]
pub(crate) struct ScanArgs {
    /// Scan every readable region, not only writable ones.
    #[arg(long, conflicts_with = "module")]
    pub all_regions: bool,
    /// Scan only inside this module's image.
    #[arg(long)]
    pub module: Option<String>,
    /// Bytes between candidates (default: the value size, 1 for unaligned values).
    #[arg(long)]
    pub align: Option<usize>,
    /// Match floats within this distance for `eq`.
    #[arg(long)]
    pub tolerance: Option<f64>,
}

impl ScanArgs {
    /// Returns the scan options the flags ask for.
    pub(crate) fn options(&self) -> ScanOptions {
        let scope = match &self.module {
            Some(m) => Scope::Module(m.clone()),
            None => RegionArgs {
                all_regions: self.all_regions,
            }
            .scope(),
        };
        ScanOptions {
            scope,
            align: self.align,
            ..Default::default()
        }
    }
}

/// The condition of a first scan.
#[derive(Subcommand, Clone)]
pub(crate) enum ScanCond {
    /// Value equals <value>.
    Eq {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value is in [min, max].
    Range {
        #[arg(allow_negative_numbers = true)]
        min: String,
        #[arg(allow_negative_numbers = true)]
        max: String,
    },
    /// Value not known yet: snapshot memory, then narrow with changed/increased/...
    Unknown,
}

impl ScanCond {
    /// Builds the condition for `ty`, or `None` for an unknown value.
    pub(crate) fn to_cond(
        &self,
        ty: ValueType,
        tolerance: Option<f64>,
    ) -> anyhow::Result<Option<Cond>> {
        check_tolerance(tolerance, matches!(self, ScanCond::Eq { .. }))?;
        Ok(match self {
            ScanCond::Eq { value } => Some(Cond::near(ty, value, tolerance)?),
            ScanCond::Range { min, max } => Some(Cond::Range {
                min: ty.parse(min)?,
                max: ty.parse(max)?,
            }),
            ScanCond::Unknown => None,
        })
    }
}

/// The condition of a filter.
#[derive(Subcommand, Clone)]
pub(crate) enum FilterCond {
    /// Value now equals <value>.
    Eq {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value is now in [min, max].
    Range {
        #[arg(allow_negative_numbers = true)]
        min: String,
        #[arg(allow_negative_numbers = true)]
        max: String,
    },
    /// Value is now not <value>.
    Ne {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value is now larger than <value>.
    Gt {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value is now smaller than <value>.
    Lt {
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
    /// Value differs from the last scan/filter.
    Changed,
    /// Value is the same as the last scan/filter.
    Unchanged,
    /// Value is larger than at the last scan/filter.
    Increased,
    /// Value is smaller than at the last scan/filter.
    Decreased,
    /// Value changed by exactly <delta> (negative for a decrease) since the last scan/filter.
    Delta {
        #[arg(allow_negative_numbers = true)]
        delta: String,
    },
}

impl FilterCond {
    /// Builds the condition for `ty`.
    pub(crate) fn to_cond(&self, ty: ValueType, tolerance: Option<f64>) -> anyhow::Result<Cond> {
        check_tolerance(tolerance, matches!(self, FilterCond::Eq { .. }))?;
        Ok(match self {
            FilterCond::Eq { value } => Cond::near(ty, value, tolerance)?,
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
            FilterCond::Delta { delta } => Cond::Delta(
                ty.parse_wrapping(delta)
                    .with_context(|| format!("bad {ty} delta {delta}"))?,
            ),
        })
    }
}

/// Fails when a tolerance was given to a condition that would ignore it.
fn check_tolerance(tolerance: Option<f64>, is_eq: bool) -> anyhow::Result<()> {
    if tolerance.is_some() && !is_eq {
        bail!("--tolerance only applies to eq");
    }
    Ok(())
}

/// Parses `<offset>,<length>`.
fn parse_rip(s: &str) -> anyhow::Result<(usize, usize)> {
    let (off, len) = s.split_once(',').context("expected <offset>,<length>")?;
    Ok((parse_number(off)?, parse_number(len)?))
}

/// Parses a number of milliseconds.
fn parse_millis(s: &str) -> Result<Duration, ParseError> {
    Ok(Duration::from_millis(parse_number(s)? as u64))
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
        let Cmd::Read(read) = read.unwrap().cmd else {
            panic!("not a read");
        };
        assert_eq!(read.target, Target::Name("app".into()));
        assert_eq!(read.addr.to_string(), "[module.dll+0x10]+0x8");
        let read = Cli::try_parse_from(["mat", "read", "app", "0x10", "-n", "0x100"]);
        assert!(matches!(read.unwrap().cmd, Cmd::Read(r) if r.count == Some(0x100)));
        assert!(Cli::try_parse_from(["mat", "read", "1", "[0x10"]).is_err());
        let write = Cli::try_parse_from(["mat", "write", "app", "0x10", "-5", "-t", "i32"]);
        assert!(matches!(write.unwrap().cmd, Cmd::Write(w) if w.value == "-5"));
        assert_eq!(
            "4242".parse::<Target>().unwrap(),
            Target::Pid(Pid::new(4242).unwrap())
        );
        assert!("0".parse::<Target>().is_err());
        assert!(Cli::try_parse_from(["mat", "maps", "0"]).is_err());
        assert_eq!(Target::Name("my app".into()).to_string(), "'my app'");
        let sig = Cli::try_parse_from(["mat", "sig", "1", "m.dll", "8B 05", "--abs", "2"]);
        let Cmd::Sig(sig) = sig.unwrap().cmd else {
            panic!("not a sig");
        };
        assert_eq!(sig.resolve(), Resolve::Abs { field: 2 });
        let both = [
            "mat", "sig", "1", "m.dll", "8B", "--abs", "2", "--rip", "2,6",
        ];
        assert!(Cli::try_parse_from(both).is_err());
        let watch = Cli::try_parse_from(["mat", "watch", "app", "0x10", "[0x20]+8", "-t", "i32"]);
        let Cmd::Watch(watch) = watch.unwrap().cmd else {
            panic!("not a watch");
        };
        assert_eq!(watch.addr.len(), 2);
        assert_eq!(watch.interval, Duration::from_millis(100));
        assert!(Cli::try_parse_from(["mat", "watch", "app"]).is_err());
    }

    #[test]
    fn names_a_shell_would_read_are_quoted() {
        for plain in ["app", "libstdc++.so.6", "ld-linux-x86-64.so.2"] {
            assert_eq!(shell_word(plain), plain);
        }
        assert_eq!(shell_word("app(1).exe"), "'app(1).exe'");
        assert_eq!(shell_word("$(id)"), "'$(id)'");
        assert_eq!(shell_word("a;b"), "'a;b'");
        assert_eq!(shell_word("it's"), r"'it'\''s'");
        assert_eq!(shell_word(""), "''");
    }

    #[test]
    fn parses_rip_operands() {
        assert_eq!(parse_rip("3,0x7").unwrap(), (3, 7));
        assert!(parse_rip("3").is_err());
    }

    #[test]
    fn conditions_parse_per_type() {
        let ty = ValueType::F32;
        let near = ScanCond::Eq { value: "10".into() };
        let near = near.to_cond(ty, Some(0.5)).unwrap().unwrap();
        assert!(near.matches(None, Value::F32(10.4)));
        assert!(!near.matches(None, Value::F32(10.6)));
        assert!(ScanCond::Unknown.to_cond(ty, None).unwrap().is_none());
        assert!(ScanCond::Unknown.to_cond(ty, Some(0.5)).is_err());
        assert!(FilterCond::Changed.to_cond(ty, Some(0.5)).is_err());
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
