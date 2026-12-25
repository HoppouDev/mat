//! The command-line arguments and how their values are parsed.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use mat::{
    Against, Case, Cond, Encoding, Error, Expr, Fields, Kind, ParseError, Pattern, Pid, Query,
    Resolve, ScanType, Scope, Test, ValueType, Width, parse_number,
};

/// The default session file.
const SESSION: &str = "scan.mat";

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
    #[arg(long = "ptr-size", value_name = "BYTES", global = true, value_parser = parse_width)]
    pub width: Option<Width>,
}

/// A pid, a process name, or `@` and the file of a dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Pid(Pid),
    Name(String),
    Dump(PathBuf),
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Pid(pid) => write!(f, "{pid}"),
            Target::Name(name) => f.write_str(&shell_word(name)),
            Target::Dump(file) => f.write_str(&shell_word(&format!("@{}", file.display()))),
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
        if let Some(file) = s.strip_prefix('@') {
            return Ok(Target::Dump(file.into()));
        }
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
    /// Lists the functions and variables a module exports, or an assembly's static fields, for addresses such as `module.dll!name`.
    Symbols(SymbolsArgs),
    /// Lists the classes a Mono or .NET program has loaded, or only those whose name contains some text.
    Classes(ClassesArgs),
    /// Lists the objects of one class in a Mono or .NET program.
    Objects(ObjectsArgs),
    /// Lists processes, or only those a target name matches.
    Ps(PsArgs),
    /// Hex-dumps bytes at an address, or prints values with --type.
    Read(ReadArgs),
    /// Guesses what each pointer-sized slot at an address holds, to explore a struct, or compares several.
    Inspect(InspectArgs),
    /// Disassembles x86 instructions at an address.
    Disasm(DisasmArgs),
    /// Writes one value at an address, only to memory already mapped writable.
    Write(WriteArgs),
    /// Replaces bytes at an address, also in read-only memory such as code, if it holds the old ones (Linux only).
    Patch(PatchArgs),
    /// Dumps every readable region to one file, which `@file` then reads like the process.
    Dump(DumpArgs),
    /// Converts a byte offset in a dump file to the process address.
    Offset(OffsetArgs),
    /// Starts a session with the matching values, or with all of them for an unknown one.
    Scan(ScanCmd),
    /// Keeps the session's candidates that match a condition.
    Filter(FilterCmd),
    /// Undoes the last filter.
    Undo(SessionArgs),
    /// Shows the session's process, types and candidate count.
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

/// Arguments of `mat symbols`.
#[derive(Args)]
pub(crate) struct SymbolsArgs {
    pub target: Target,
    pub module: String,
}

/// Arguments of `mat classes`.
#[derive(Args)]
pub(crate) struct ClassesArgs {
    pub target: Target,
    pub name: Option<String>,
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
    #[arg(short = 'n', long, value_parser = parse_count)]
    pub count: Option<usize>,
    #[arg(short, long)]
    pub r#type: Option<ValueType>,
}

/// Arguments of `mat inspect`.
#[derive(Args)]
pub(crate) struct InspectArgs {
    pub target: Target,
    /// One address, or several to compare side by side.
    #[arg(required = true)]
    pub addr: Vec<Expr>,
    /// Bytes to inspect.
    #[arg(short = 'n', long, default_value = "0x100", value_parser = parse_count)]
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

/// Arguments of `mat patch`.
#[derive(Args)]
pub(crate) struct PatchArgs {
    pub target: Target,
    pub addr: Expr,
    /// The hex bytes that must be there, such as `74 05`.
    pub old: String,
    /// As many hex bytes to put there.
    pub new: String,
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
    pub offset: u64,
}

/// Arguments of `mat scan`.
#[derive(Args)]
pub(crate) struct ScanCmd {
    pub target: Target,
    #[command(subcommand)]
    pub cond: Option<ScanCond>,
    #[command(flatten)]
    pub place: PlaceArgs,
    #[command(flatten)]
    pub value: ValueArgs,
    /// Value type: i8..i64, u8..u64, f32, f64, several such as f32,i32, any, text, utf16 or bytes.
    #[arg(short, long, default_value = "f32", global = true)]
    pub r#type: ScanType,
    #[arg(short, long, default_value = SESSION, global = true)]
    pub cands: PathBuf,
}

impl ScanCmd {
    /// Builds what the arguments ask to look for.
    pub(crate) fn query(&self) -> anyhow::Result<Query> {
        let is_eq = matches!(self.cond, Some(ScanCond::Eq { .. }));
        self.value.check(is_eq)?;
        let ty = &self.r#type;
        Ok(match (&self.cond, &self.value.fields) {
            (None, Some(fields)) => Query::Fields(fields.clone()),
            (Some(ScanCond::Eq { value }), None) => match ty.pattern(value, self.value.case())? {
                Some(pattern) => Query::Bytes(pattern),
                None => ty.numbers(|ty| Cond::near(ty, value, self.value.tolerance))?,
            },
            (Some(ScanCond::Range { min, max }), None) => ty.numbers(|ty| range(ty, min, max))?,
            (Some(ScanCond::Unknown), None) => ty.unknown()?,
            (None, None) => bail!("a scan needs eq, range, unknown or --fields"),
            (Some(_), Some(_)) => bail!("--fields can't be combined with another condition"),
        })
    }
}

/// Arguments of `mat filter`.
#[derive(Args)]
pub(crate) struct FilterCmd {
    #[command(subcommand)]
    pub cond: Option<FilterCond>,
    #[command(flatten)]
    pub value: ValueArgs,
    /// How the value of `eq` is written when the scan was for text or bytes: text, utf16 or bytes.
    #[arg(short, long, default_value = "text", global = true)]
    pub r#type: ScanType,
    /// Compare with the first scan instead of the last step.
    #[arg(long, global = true)]
    pub first: bool,
    #[arg(short, long, default_value = SESSION, global = true)]
    pub cands: PathBuf,
}

impl FilterCmd {
    /// Fails for arguments that would be ignored.
    pub(crate) fn check(&self) -> anyhow::Result<()> {
        self.value
            .check(matches!(self.cond, Some(FilterCond::Eq { .. })))?;
        if self.first && !self.cond.as_ref().is_some_and(FilterCond::compares) {
            bail!("--first only applies to changed, unchanged, increased, decreased and delta");
        }
        match (&self.cond, &self.value.fields) {
            (None, None) => bail!("a filter needs a condition or --fields"),
            (Some(_), Some(_)) => bail!("--fields can't be combined with another condition"),
            _ => Ok(()),
        }
    }

    /// Returns which earlier value the condition compares with.
    pub(crate) fn against(&self) -> Against {
        if self.first {
            Against::First
        } else {
            Against::Last
        }
    }

    /// Builds the test for candidates of `kind`.
    pub(crate) fn test(&self, kind: Kind) -> mat::Result<Test> {
        let Some(cond) = &self.cond else {
            let fields = self.value.fields.clone();
            let none = || Error::Invalid("a filter needs a condition".into());
            return fields.map(Test::Fields).ok_or_else(none);
        };
        match (kind, cond) {
            (Kind::Number(ty), _) => Ok(Test::Number(cond.to_cond(ty, self.value.tolerance)?)),
            (Kind::Bytes(_), FilterCond::Changed) => Ok(Test::Number(Cond::Changed)),
            (Kind::Bytes(_), FilterCond::Unchanged) => Ok(Test::Number(Cond::Unchanged)),
            (Kind::Bytes(_), FilterCond::Eq { value }) => {
                let pattern = self.r#type.pattern(value, self.value.case())?;
                let wrong = || Error::Invalid(format!("the scan was not for {}", self.r#type));
                pattern.map(Test::Bytes).ok_or_else(wrong)
            }
            _ => Err(Error::Invalid(
                "text, bytes and fields can only be filtered with eq, changed, unchanged or --fields"
                    .into(),
            )),
        }
    }
}

/// How the values of a condition are matched.
#[derive(Args, Clone)]
pub(crate) struct ValueArgs {
    /// Match floats within this distance for `eq`.
    #[arg(long, global = true)]
    pub tolerance: Option<f64>,
    /// Match text in upper and lower case.
    #[arg(short, long, global = true)]
    pub ignore_case: bool,
    /// Match a struct by its fields instead, such as "i32:5 *8 f32:1..2", where *8 skips 8 bytes.
    #[arg(long, global = true)]
    pub fields: Option<Fields>,
}

impl ValueArgs {
    fn case(&self) -> Case {
        case(self.ignore_case)
    }

    /// Fails for settings that only `eq` uses when it is another condition.
    fn check(&self, is_eq: bool) -> anyhow::Result<()> {
        if self.tolerance.is_some() && !is_eq {
            bail!("--tolerance only applies to eq");
        }
        if self.ignore_case && !is_eq {
            bail!("--ignore-case only applies to eq");
        }
        Ok(())
    }
}

/// Arguments of commands that only need the session file.
#[derive(Args)]
pub(crate) struct SessionArgs {
    #[arg(short, long, default_value = SESSION)]
    pub cands: PathBuf,
}

/// Arguments of `mat find`.
#[derive(Args)]
pub(crate) struct FindArgs {
    pub target: Target,
    /// Hex bytes with ? for any half of a byte, or text with --text/--utf16.
    pub pattern: String,
    /// Search for the UTF-8 text `pattern`.
    #[arg(long, conflicts_with = "utf16")]
    pub text: bool,
    /// Search for the UTF-16 text `pattern`.
    #[arg(long)]
    pub utf16: bool,
    /// Match text in upper and lower case.
    #[arg(short, long)]
    pub ignore_case: bool,
    #[command(flatten)]
    pub place: PlaceArgs,
}

impl FindArgs {
    /// Builds the pattern the flags ask for.
    pub(crate) fn pattern(&self) -> anyhow::Result<Pattern> {
        let encoding = match (self.text, self.utf16) {
            (true, _) => Encoding::Utf8,
            (_, true) => Encoding::Utf16,
            _ if self.ignore_case => bail!("--ignore-case only applies to --text and --utf16"),
            _ => return Ok(self.pattern.parse()?),
        };
        let pattern = Pattern::text(&self.pattern, encoding, case(self.ignore_case));
        pattern.context("the text to find is empty")
    }
}

/// Arguments of `mat sig`.
#[derive(Args)]
pub(crate) struct SigArgs {
    pub target: Target,
    pub module: String,
    /// Hex bytes with ? for any half of a byte.
    pub pattern: Pattern,
    /// Also resolve a RIP-relative operand: <displacement offset>,<instruction length>.
    #[arg(long, value_parser = parse_rip)]
    pub rip: Option<(u64, u64)>,
    /// Also resolve the absolute address stored at this offset, as wide as a pointer.
    #[arg(long, value_parser = parse_number, conflicts_with = "rip")]
    pub abs: Option<u64>,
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
    pub max_offset: u64,
    #[command(flatten)]
    pub regions: RegionArgs,
}

/// Arguments of `mat objects`.
#[derive(Args)]
pub(crate) struct ObjectsArgs {
    pub target: Target,
    /// The class as `assembly!Class`.
    #[arg(value_parser = class_name)]
    pub class: ClassName,
}

/// A class of a Mono or .NET program.
#[derive(Clone)]
pub(crate) struct ClassName {
    pub assembly: String,
    pub name: String,
}

/// Parses `assembly!Class`, with quotes around names that have spaces.
fn class_name(s: &str) -> anyhow::Result<ClassName> {
    match s.parse()? {
        Expr::Symbol { module, name } => Ok(ClassName {
            assembly: module,
            name,
        }),
        _ => bail!("expected a class such as Assembly-CSharp!Game.Player"),
    }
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
    pub max_offset: u64,
    /// Stop after this many chains.
    #[arg(long, default_value_t = 10_000)]
    pub limit: usize,
    #[command(flatten)]
    pub regions: RegionArgs,
    #[arg(short, long, default_value = "paths.txt")]
    pub out: PathBuf,
    /// Keep only chains that also lead to ADDR in TARGET, another run of the program such as @old.bin.
    #[arg(long, num_args = 2, value_names = ["TARGET", "ADDR"], conflicts_with = "verify")]
    pub also: Vec<String>,
    /// Re-check the chains in <out> instead of scanning.
    #[arg(long)]
    pub verify: bool,
}

impl PtrscanArgs {
    /// Returns the other runs that `--also` names, each with where the address is there.
    pub(crate) fn others(&self) -> anyhow::Result<Vec<(Target, Expr)>> {
        let pairs = self.also.as_chunks::<2>().0.iter();
        pairs
            .map(|[target, addr]| Ok((target.parse()?, addr.parse()?)))
            .collect()
    }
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

/// Where a scan or search looks.
#[derive(Args, Clone)]
pub(crate) struct PlaceArgs {
    /// Look in every readable region, not only writable ones.
    #[arg(long, conflicts_with = "module")]
    pub all_regions: bool,
    /// Look only inside this module's image.
    #[arg(long)]
    pub module: Option<String>,
    /// Bytes between candidates (default: the value size, 1 for text, bytes and unaligned values).
    #[arg(long)]
    pub align: Option<usize>,
}

impl PlaceArgs {
    /// Returns the scope the flags ask for.
    pub(crate) fn scope(&self) -> Scope {
        match &self.module {
            Some(m) => Scope::Module(m.clone()),
            None => RegionArgs {
                all_regions: self.all_regions,
            }
            .scope(),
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
    /// Value not known yet: keep them all, then narrow with changed/increased/...
    Unknown,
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
    /// Returns whether the condition compares with an earlier value.
    fn compares(&self) -> bool {
        matches!(
            self,
            FilterCond::Changed
                | FilterCond::Unchanged
                | FilterCond::Increased
                | FilterCond::Decreased
                | FilterCond::Delta { .. }
        )
    }

    /// Builds the condition for `ty`.
    fn to_cond(&self, ty: ValueType, tolerance: Option<f64>) -> mat::Result<Cond> {
        Ok(match self {
            FilterCond::Eq { value } => Cond::near(ty, value, tolerance)?,
            FilterCond::Range { min, max } => range(ty, min, max)?,
            FilterCond::Ne { value } => Cond::Ne(ty.parse(value)?),
            FilterCond::Gt { value } => Cond::Gt(ty.parse(value)?),
            FilterCond::Lt { value } => Cond::Lt(ty.parse(value)?),
            FilterCond::Changed => Cond::Changed,
            FilterCond::Unchanged => Cond::Unchanged,
            FilterCond::Increased => Cond::Increased,
            FilterCond::Decreased => Cond::Decreased,
            FilterCond::Delta { delta } => Cond::Delta(ty.parse_wrapping(delta)?),
        })
    }
}

/// Builds the condition for a value of `ty` from `min` to `max`.
fn range(ty: ValueType, min: &str, max: &str) -> mat::Result<Cond> {
    Ok(Cond::Range {
        min: ty.parse(min)?,
        max: ty.parse(max)?,
    })
}

/// Returns how letters are compared.
fn case(ignore: bool) -> Case {
    if ignore { Case::Ignore } else { Case::Exact }
}

/// Parses `<offset>,<length>`.
fn parse_rip(s: &str) -> anyhow::Result<(u64, u64)> {
    let (off, len) = s.split_once(',').context("expected <offset>,<length>")?;
    Ok((parse_number(off)?, parse_number(len)?))
}

/// Parses a decimal or `0x` hex count.
fn parse_count(s: &str) -> anyhow::Result<usize> {
    Ok(parse_number(s)?.try_into()?)
}

/// Parses a pointer size in bytes.
fn parse_width(s: &str) -> anyhow::Result<Width> {
    let bytes = s.parse().ok().and_then(Width::from_bytes);
    bytes.context("the pointer size is 4 or 8")
}

/// Parses a number of milliseconds.
fn parse_millis(s: &str) -> Result<Duration, ParseError> {
    Ok(Duration::from_millis(parse_number(s)?))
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
        let dump: Target = "@my dump.bin".parse().unwrap();
        assert_eq!(dump, Target::Dump("my dump.bin".into()));
        assert_eq!(dump.to_string(), "'@my dump.bin'");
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
        let also = ["--also", "@old.bin", "[0x10]+8", "--also", "4242", "0x20"];
        let args = ["mat", "ptrscan", "app", "0x10"].into_iter().chain(also);
        let Cmd::Ptrscan(chains) = Cli::try_parse_from(args).unwrap().cmd else {
            panic!("not a ptrscan");
        };
        let others = chains.others().unwrap();
        assert_eq!(others[0].0, Target::Dump("old.bin".into()));
        assert_eq!(others[1].1.to_string(), "0x20");
        for (size, is_valid) in [("4", true), ("8", true), ("2", false)] {
            let args = ["mat", "--ptr-size", size, "maps", "1"];
            assert_eq!(Cli::try_parse_from(args).is_ok(), is_valid);
        }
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

    /// The test that `mat filter` with `args` makes for `kind`.
    fn filter(args: &[&str], kind: Kind) -> anyhow::Result<Test> {
        let args = ["mat", "filter"].iter().chain(args);
        let Cmd::Filter(a) = Cli::try_parse_from(args)?.cmd else {
            panic!("not a filter");
        };
        a.check()?;
        Ok(a.test(kind)?)
    }

    fn scan(args: &[&str]) -> anyhow::Result<Query> {
        let args = ["mat", "scan", "app"].iter().chain(args);
        let Cmd::Scan(a) = Cli::try_parse_from(args)?.cmd else {
            panic!("not a scan");
        };
        a.query()
    }

    #[test]
    fn scans_look_for_what_the_flags_say() {
        let Query::Numbers(near) = scan(&["eq", "10", "--tolerance", "0.5"]).unwrap() else {
            panic!("not a scan for numbers");
        };
        assert!(
            near[0].matches(None, Value::F32(10.4)) && !near[0].matches(None, Value::F32(10.6))
        );
        let several = scan(&["-t", "f32,i32", "range", "-5", "5"]).unwrap();
        assert!(matches!(several, Query::Numbers(conds) if conds.len() == 2));
        assert!(
            matches!(scan(&["-t", "any", "unknown"]).unwrap(), Query::Unknown(all) if all.len() == 6)
        );
        let text = scan(&["-t", "text", "-i", "eq", "Name"]).unwrap();
        assert!(matches!(text, Query::Bytes(p) if p.matches(b"nAME")));
        let fields = scan(&["--fields", "i32:5 *8 f32:1..2"]).unwrap();
        assert!(matches!(fields, Query::Fields(f) if f.len() == 16));
        for wrong in [
            &[][..],
            &["unknown", "--tolerance", "1"],
            &["unknown", "--fields", "i32:5"],
            &["-t", "text", "unknown"],
            &["-i", "eq", "5", "-t", "i32,bytes"],
        ] {
            assert!(scan(wrong).is_err(), "{wrong:?} was accepted");
        }
    }

    #[test]
    fn filters_test_each_kind_with_its_own_value() {
        let number = |args: &[&str], ty| match filter(args, Kind::Number(ty)).unwrap() {
            Test::Number(cond) => cond,
            test => panic!("{test:?} does not test a number"),
        };
        let down = number(&["delta", "-1"], ValueType::U8);
        assert!(down.matches(Some(Value::U8(5)), Value::U8(4)));
        let down = number(&["delta", "-1"], ValueType::I32);
        assert!(down.matches(Some(Value::I32(5)), Value::I32(4)));
        let below = number(&["lt", "-3"], ValueType::I32);
        assert!(below.matches(None, Value::I32(-4)) && !below.matches(None, Value::I32(-3)));
        let text = filter(&["eq", "Bob"], Kind::Bytes(5)).unwrap();
        assert!(matches!(text, Test::Bytes(p) if p.matches(b"Bob")));
        let bytes = filter(&["-t", "bytes", "eq", "42 ??"], Kind::Bytes(5)).unwrap();
        assert!(matches!(bytes, Test::Bytes(p) if p.len() == 2));
        assert!(filter(&["changed", "--first"], Kind::Bytes(5)).is_ok());
        for wrong in [
            &["gt", "5"][..],
            &["-t", "f32", "eq", "5"],
            &["eq", "5", "--first"],
            &["changed", "--tolerance", "1"],
            &["changed", "-i"],
            &[],
        ] {
            assert!(
                filter(wrong, Kind::Bytes(5)).is_err(),
                "{wrong:?} was accepted"
            );
        }
    }
}
