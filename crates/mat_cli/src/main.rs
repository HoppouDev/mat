//! `mat` command line: argument parsing, the session file, and output formatting around the `mat`
//! library, which does the memory reading. Read-only: nothing here writes to a target.

use std::fs::File;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use mat::{Cand, Cond, Expr, Module, Pattern, Process, ScanOptions, Scope, ValueType};

mod session;
use session::{Session, new_snapshot_path, push_history, with_suffix};

/// Above this many candidates an unknown-value scan stays a snapshot instead of a list.
const LIST_LIMIT: u64 = 100_000;

#[derive(Parser)]
#[command(name = "mat", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List readable memory regions
    Maps { pid: i32 },
    /// Hex-dump <len> bytes at <addr> (0x... hex accepted)
    Read {
        pid: i32,
        #[arg(value_parser = parse_num)]
        addr: usize,
        #[arg(value_parser = parse_num)]
        len: usize,
    },
    /// Dump every readable region to one file of records: start u64 LE, len u64 LE, len bytes
    Dump {
        pid: i32,
        #[arg(short, long, default_value = "dump.bin")]
        out: PathBuf,
    },
    /// Translate a byte offset in a dump file (e.g. from a hex editor) to the process address
    Offset {
        file: PathBuf,
        #[arg(value_parser = parse_num)]
        offset: usize,
    },
    /// Start a session: find every value of a type that matches, or snapshot for an unknown value
    Scan {
        pid: i32,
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
    /// Re-read the session's candidates and keep those matching a condition
    Filter {
        #[command(subcommand)]
        cond: FilterCond,
        /// Match floats within this distance for `eq`
        #[arg(long, global = true)]
        tolerance: Option<f64>,
        #[arg(short, long, default_value = "cands.txt", global = true)]
        cands: PathBuf,
    },
    /// Step the session back to before the last scan or filter
    Undo {
        #[arg(short, long, default_value = "cands.txt")]
        cands: PathBuf,
    },
    /// Show the session: process, value type and how many candidates are left
    Status {
        #[arg(short, long, default_value = "cands.txt")]
        cands: PathBuf,
    },
    /// Find a byte pattern (`48 8B ?? 05`) or text in memory
    Find {
        pid: i32,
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
    /// Find a code signature inside a module; print matches as module+offset
    Sig {
        pid: i32,
        module: String,
        /// Hex bytes with ?? wildcards
        pattern: Pattern,
        /// Also resolve a RIP-relative operand: <displacement offset>,<instruction length>
        #[arg(long, value_parser = parse_rip)]
        rip: Option<(usize, usize)>,
    },
    /// Print <count> f32s at <addr> whenever they change (Ctrl-C to stop)
    Watch {
        pid: i32,
        #[arg(value_parser = parse_num)]
        addr: usize,
        #[arg(short = 'n', long, default_value_t = 3)]
        count: usize,
        #[arg(long, default_value_t = 100)]
        interval_ms: u64,
    },
    /// Find pointers to [addr - max-offset, addr]; ones inside a module (static) are listed first
    Refs {
        pid: i32,
        #[arg(value_parser = parse_num)]
        addr: usize,
        #[arg(long, default_value = "0x1000", value_parser = parse_num)]
        max_offset: usize,
        /// Also look in read-only memory
        #[arg(long)]
        all_regions: bool,
    },
    /// Follow a pointer chain: start at <start> (module+0xoff or an address), then for each offset
    /// read the pointer there and add the offset; prints <count> f32s at the result
    Chain {
        pid: i32,
        start: Expr,
        #[arg(value_parser = parse_num)]
        offsets: Vec<usize>,
        #[arg(short = 'n', long, default_value_t = 3)]
        count: usize,
    },
}

/// Where and how densely to scan.
#[derive(Args, Clone)]
struct ScanArgs {
    /// Scan every readable region, not only writable ones
    #[arg(long, conflicts_with = "module")]
    all_regions: bool,
    /// Scan only inside this module's image
    #[arg(long)]
    module: Option<String>,
    /// Bytes between candidate addresses (default: the value's size; 1 finds unaligned values)
    #[arg(long)]
    align: Option<usize>,
    /// Match floats within this distance for `eq`
    #[arg(long)]
    tolerance: Option<f64>,
}

impl ScanArgs {
    fn options(&self) -> ScanOptions {
        let scope = match (&self.module, self.all_regions) {
            (Some(m), _) => Scope::Module(m.clone()),
            (None, true) => Scope::All,
            (None, false) => Scope::Writable,
        };
        ScanOptions {
            scope,
            align: self.align,
        }
    }
}

#[derive(Subcommand, Clone)]
enum ScanCond {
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
enum FilterCond {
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

/// `eq` with a float tolerance becomes a range.
fn eq_cond(ty: ValueType, value: &str, tolerance: Option<f64>) -> anyhow::Result<Cond> {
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
    fn to_cond(&self, ty: ValueType, tolerance: Option<f64>) -> anyhow::Result<Cond> {
        Ok(match self {
            FilterCond::Eq { value } => eq_cond(ty, value, tolerance)?,
            FilterCond::Range { min, max } => Cond::Range {
                min: ty.parse(min)?,
                max: ty.parse(max)?,
            },
            FilterCond::Changed => Cond::Changed,
            FilterCond::Unchanged => Cond::Unchanged,
            FilterCond::Increased => Cond::Increased,
            FilterCond::Decreased => Cond::Decreased,
            FilterCond::Delta { delta } => {
                let d = ty.parse(delta).ok().or_else(|| {
                    // a negative delta for an unsigned type wraps, as the subtraction would
                    let neg: i128 = delta.parse().ok()?;
                    let bits = (neg as u64) & (u64::MAX >> (64 - 8 * ty.size()));
                    ty.parse(&bits.to_string()).ok()
                });
                Cond::Delta(d.with_context(|| format!("bad {ty} delta {delta}"))?)
            }
        })
    }
}

/// Decimal or `0x` hex.
fn parse_num(s: &str) -> Result<usize, std::num::ParseIntError> {
    match s.strip_prefix("0x") {
        Some(hex) => usize::from_str_radix(hex, 16),
        None => s.parse(),
    }
}

fn parse_rip(s: &str) -> anyhow::Result<(usize, usize)> {
    let (off, len) = s.split_once(',').context("expected <offset>,<length>")?;
    Ok((parse_num(off)?, parse_num(len)?))
}

/// `module+0xoff` label for an address inside a module image.
fn module_label(mods: &[Module], addr: usize) -> Option<String> {
    let (md, off) = mat::module_offset(mods, addr)?;
    Some(format!("{}+{off:#x}", md.name()))
}

fn hexdump(base: usize, data: &[u8]) {
    for (i, chunk) in data.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!("{:#014x}  {:<47}  {ascii}", base + i * 16, hex.join(" "));
    }
}

/// Formats raw bytes as space-separated f32s.
fn floats(buf: &[u8]) -> String {
    let vals: Vec<String> = buf
        .chunks_exact(4)
        .map(|b| f32::from_ne_bytes(b.try_into().unwrap()).to_string())
        .collect();
    vals.join("  ")
}

fn print_cands(cands: &[Cand]) {
    if cands.len() <= 20 {
        for (addr, v) in cands {
            println!("{addr:#014x} {v}");
        }
    }
}

fn scan(
    p: &Process,
    cond: &ScanCond,
    args: &ScanArgs,
    ty: ValueType,
    path: &Path,
) -> anyhow::Result<()> {
    let opts = args.options();
    let mut s = Session {
        pid: p.pid(),
        start: p.start_time(),
        ty,
        align: args.align,
        snapshot: None,
        cands: Vec::new(),
    };
    let cond = match cond {
        ScanCond::Eq { value } => eq_cond(ty, value, args.tolerance)?,
        ScanCond::Range { min, max } => Cond::Range {
            min: ty.parse(min)?,
            max: ty.parse(max)?,
        },
        ScanCond::Unknown => {
            let snap = new_snapshot_path(path);
            let mut file =
                File::create(&snap).with_context(|| format!("creating {}", snap.display()))?;
            p.snapshot(&opts, &mut file)?;
            s.snapshot = Some(snap);
            push_history(path)?;
            s.save(path)?;
            tracing::info!("{} {ty} slots saved in {}", s.len()?, path.display());
            return Ok(());
        }
    };
    s.cands = p.scan(ty, &cond, &opts)?;
    push_history(path)?;
    s.save(path)?;
    print_cands(&s.cands);
    tracing::info!("{} candidates saved to {}", s.cands.len(), path.display());
    Ok(())
}

fn filter(cond: &FilterCond, tolerance: Option<f64>, path: &Path) -> anyhow::Result<()> {
    let mut s = Session::load(path)?;
    let p = Process::open(s.pid)?;
    s.check_same_run(p.start_time())?;
    let cond = cond.to_cond(s.ty, tolerance)?;
    match s.snapshot.clone() {
        None => s.cands = p.filter(std::mem::take(&mut s.cands), &cond)?,
        Some(snap) => {
            let next = with_suffix(&snap, ".tmp");
            let mut input =
                File::open(&snap).with_context(|| format!("opening {}", snap.display()))?;
            let mut out =
                File::create(&next).with_context(|| format!("creating {}", next.display()))?;
            let kept = p.filter_snapshot(s.ty, s.align, &cond, &mut input, &mut out)?;
            drop(out);
            // the old snapshot stays: the previous session in the history still uses it
            if kept <= LIST_LIMIT {
                s.cands = mat::snapshot_cands(&mut File::open(&next)?, s.ty, s.align)?;
                s.snapshot = None;
                std::fs::remove_file(&next)?;
            } else {
                let renamed = new_snapshot_path(path);
                std::fs::rename(&next, &renamed)?;
                s.snapshot = Some(renamed);
                push_history(path)?;
                s.save(path)?;
                tracing::info!("{kept} {} slots left in the snapshot", s.ty);
                return Ok(());
            }
        }
    }
    push_history(path)?;
    s.save(path)?;
    print_cands(&s.cands);
    tracing::info!("{} candidates saved to {}", s.cands.len(), path.display());
    Ok(())
}

fn watch(p: &Process, addr: usize, count: usize, interval_ms: u64) -> anyhow::Result<()> {
    let mut last = Vec::new();
    loop {
        let buf = p.read_bytes(addr, count * 4)?;
        if buf.len() < count * 4 {
            bail!(
                "{addr:#x}: only {} of {} bytes readable",
                buf.len(),
                count * 4
            );
        }
        // compare bytes, not floats, so a NaN doesn't count as a change every tick
        if buf != last {
            println!("{}", floats(&buf));
            last = buf;
        }
        std::thread::sleep(std::time::Duration::from_millis(interval_ms));
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().compact().without_time().init();

    match Cli::parse().cmd {
        Cmd::Maps { pid } => {
            for m in Process::open(pid)?.readable_regions()? {
                let (start, end) = (m.start, m.end);
                println!("{start:#014x}-{end:#014x} {:>8} {}", end - start, m.name);
            }
        }
        Cmd::Read { pid, addr, len } => hexdump(addr, &Process::open(pid)?.read_bytes(addr, len)?),
        Cmd::Dump { pid, out } => {
            let mut file =
                File::create(&out).with_context(|| format!("creating {}", out.display()))?;
            let total = Process::open(pid)?.dump(&mut file)?;
            tracing::info!("dumped {total} bytes to {}", out.display());
        }
        Cmd::Offset { file, offset } => {
            let mut f = File::open(&file).with_context(|| format!("opening {}", file.display()))?;
            println!("{:#x}", mat::offset_to_addr(&mut f, offset as u64)?);
        }
        Cmd::Scan {
            pid,
            cond,
            args,
            r#type,
            cands,
        } => scan(&Process::open(pid)?, &cond, &args, r#type, &cands)?,
        Cmd::Filter {
            cond,
            tolerance,
            cands,
        } => filter(&cond, tolerance, &cands)?,
        Cmd::Undo { cands } => {
            session::undo(&cands)?;
            let s = Session::load(&cands)?;
            print_cands(&s.cands);
            tracing::info!("back to {} candidates", s.len()?);
        }
        Cmd::Status { cands } => {
            let s = Session::load(&cands)?;
            let kind = if s.snapshot.is_some() {
                "snapshot slots"
            } else {
                "candidates"
            };
            println!("process {}, type {}: {} {kind}", s.pid, s.ty, s.len()?);
            print_cands(&s.cands);
        }
        Cmd::Find {
            pid,
            pattern,
            text,
            utf16,
            args,
        } => {
            let pattern = match (text, utf16) {
                (true, _) => Pattern::bytes(pattern.as_bytes()),
                (_, true) => Pattern::utf16(&pattern),
                _ => pattern.parse()?,
            };
            let p = Process::open(pid)?;
            let mods = p.modules()?;
            let hits = p.find_pattern(&pattern, &args.options())?;
            for addr in &hits {
                let label = module_label(&mods, *addr).unwrap_or_default();
                println!("{addr:#014x}  {label}");
            }
            tracing::info!("{} matches", hits.len());
        }
        Cmd::Sig {
            pid,
            module,
            pattern,
            rip,
        } => {
            let p = Process::open(pid)?;
            let mods = p.modules()?;
            let hits = p.find_signature(&module, &pattern)?;
            for &addr in &hits {
                let label = module_label(&mods, addr).unwrap_or_default();
                match rip {
                    Some((off, len)) => {
                        let target = p.rip_target(addr, off, len)?;
                        let tl = module_label(&mods, target).unwrap_or_default();
                        println!("{label}  {addr:#014x} -> {target:#014x}  {tl}");
                    }
                    None => println!("{label}  {addr:#014x}"),
                }
            }
            if hits.len() != 1 {
                tracing::warn!("{} matches; a signature should match once", hits.len());
            }
        }
        Cmd::Watch {
            pid,
            addr,
            count,
            interval_ms,
        } => watch(&Process::open(pid)?, addr, count, interval_ms)?,
        Cmd::Refs {
            pid,
            addr,
            max_offset,
            all_regions,
        } => {
            let p = Process::open(pid)?;
            let mods = p.modules()?;
            let scope = if all_regions {
                Scope::All
            } else {
                Scope::Writable
            };
            let mut hits: Vec<_> = p
                .refs(addr, max_offset, &scope)?
                .into_iter()
                .map(|(loc, ptr)| (module_label(&mods, loc), loc, ptr))
                .collect();
            hits.sort_by_key(|(m, loc, _)| (m.is_none(), *loc));
            for (m, loc, ptr) in &hits {
                let m = m.as_deref().unwrap_or("");
                println!("{loc:#014x} -> {ptr:#014x} +{:#x}  {m}", addr - ptr);
            }
            let statics = hits.iter().filter(|(m, ..)| m.is_some()).count();
            tracing::info!("{} pointers ({statics} static)", hits.len());
        }
        Cmd::Chain {
            pid,
            start,
            offsets,
            count,
        } => {
            let p = Process::open(pid)?;
            let path = p.resolve(&Expr::chain(start, &offsets))?;
            for (i, a) in path.iter().enumerate() {
                println!("{}{a:#014x}", if i == 0 { "" } else { "-> " });
            }
            let addr = *path.last().unwrap();
            println!("{}", floats(&p.read_bytes(addr, count * 4)?));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mat::Value;

    #[test]
    fn parses_numbers_and_labels_module_addresses() {
        assert_eq!(parse_num("0x31c").unwrap(), 0x31c);
        assert_eq!(parse_num("796").unwrap(), 796);
        assert!(parse_num("0x").is_err());
        assert_eq!(parse_rip("3,7").unwrap(), (3, 7));
        let mods = [Module {
            path: "/x/module.dll".into(),
            base: 0x1000,
            end: 0x9000,
        }];
        assert_eq!(
            module_label(&mods, 0x1040).as_deref(),
            Some("module.dll+0x40")
        );
        assert_eq!(module_label(&mods, 0x9000), None);
    }

    #[test]
    fn command_line_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let scan = Cli::try_parse_from(["mat", "scan", "1", "-t", "i32", "range", "-5", "5"]);
        assert!(scan.is_ok());
        assert!(Cli::try_parse_from(["mat", "scan", "1", "-t", "f16", "unknown"]).is_err());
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
    }
}
