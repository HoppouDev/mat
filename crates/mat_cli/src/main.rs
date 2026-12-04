//! `mat` command line: argument parsing, the session file, and output formatting around the `mat`
//! library, which does the memory reading. Only `mat write` changes a target (hard rule 1).

use std::fs::File;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, bail};
use clap::{Args, CommandFactory, Parser, Subcommand};
use mat::{
    Cond, Expr, Module, Pattern, Process, PtrScanOptions, Region, ScanOptions, Scope, Value,
    ValueType,
};
use serde_json::{Value as Json, json};

mod session;
use session::{Session, new_snapshot_path, push_history, with_suffix};

/// Above this many candidates an unknown-value scan stays a snapshot instead of a list.
const LIST_LIMIT: u64 = 100_000;
/// At most this many candidates are printed after a scan or filter.
const SHOW: usize = 20;

#[derive(Parser)]
#[command(name = "mat", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Print results as JSON
    #[arg(long, global = true)]
    json: bool,
    /// Treat the target's pointers as this many bytes (4 or 8) instead of detecting it
    #[arg(long, global = true)]
    ptr_size: Option<usize>,
}

/// A process id, or a process name (Linux: the command, executable or argv[0] file name).
#[derive(Clone, Debug, PartialEq)]
enum Target {
    Pid(i32),
    Name(String),
}

impl FromStr for Target {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(s.parse()
            .map_or_else(|_| Target::Name(s.to_owned()), Target::Pid))
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// List readable memory regions with their permissions
    Maps { target: Target },
    /// List loaded modules (executables and libraries) with their address ranges
    Modules { target: Target },
    /// Hex-dump bytes at an address expression, or print typed values with --type
    Read {
        target: Target,
        addr: Expr,
        /// Bytes to dump (default 64), or values to print with --type (default 1)
        #[arg(short = 'n', long)]
        count: Option<usize>,
        #[arg(short, long)]
        r#type: Option<ValueType>,
    },
    /// Write one value at an address expression; refused unless the target already has it
    /// mapped writable
    Write {
        target: Target,
        addr: Expr,
        #[arg(allow_negative_numbers = true)]
        value: String,
        #[arg(short, long, default_value = "f32")]
        r#type: ValueType,
    },
    /// Dump every readable region to one file of records: start u64 LE, len u64 LE, len bytes
    Dump {
        target: Target,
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
    /// Find a code signature inside a module; print matches as module+offset
    Sig {
        target: Target,
        module: String,
        /// Hex bytes with ?? wildcards
        pattern: Pattern,
        /// Also resolve a RIP-relative operand: <displacement offset>,<instruction length>
        #[arg(long, value_parser = parse_rip)]
        rip: Option<(usize, usize)>,
    },
    /// Print values at an address expression whenever they change, re-resolving pointers each
    /// time (Ctrl-C to stop)
    Watch {
        target: Target,
        addr: Expr,
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        #[arg(short, long, default_value = "f32")]
        r#type: ValueType,
        #[arg(long, default_value_t = 100)]
        interval_ms: u64,
    },
    /// Find pointers to [addr - max-offset, addr]; ones inside a module (static) are listed first
    Refs {
        target: Target,
        addr: Expr,
        #[arg(long, default_value = "0x1000", value_parser = parse_num)]
        max_offset: usize,
        /// Also look in read-only memory
        #[arg(long)]
        all_regions: bool,
    },
    /// Find pointer chains from static addresses to <addr> and save them, one per line; with
    /// --verify, keep only the saved chains that still lead to <addr> (e.g. after a restart)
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
    /// Evaluate an address expression such as `[[module.dll+0x10]+0x8]+0x48`: print each pointer
    /// it follows and the values at the result
    Resolve {
        target: Target,
        addr: Expr,
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        #[arg(short, long, default_value = "f32")]
        r#type: ValueType,
    },
    /// Print a shell completion script (bash, zsh, fish, elvish, powershell)
    Completions { shell: clap_complete::Shell },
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

fn hex(addr: usize) -> String {
    format!("{addr:#x}")
}

fn perms(r: &Region) -> String {
    let flag = |on, c| if on { c } else { '-' };
    [
        flag(r.readable, 'r'),
        flag(r.writable, 'w'),
        flag(r.executable, 'x'),
    ]
    .into_iter()
    .collect()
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

/// `count` values of type `ty` at `addr`; errors unless all are readable.
fn read_values(
    p: &Process,
    addr: usize,
    ty: ValueType,
    count: usize,
) -> anyhow::Result<Vec<Value>> {
    let want = ty.size() * count;
    let buf = p.read_bytes(addr, want)?;
    if buf.len() < want {
        bail!("{addr:#x}: only {} of {want} bytes readable", buf.len());
    }
    Ok(buf.chunks_exact(ty.size()).map(|b| ty.decode(b)).collect())
}

fn joined(vals: &[Value]) -> String {
    let vals: Vec<String> = vals.iter().map(Value::to_string).collect();
    vals.join("  ")
}

/// JSON number for integers that fit, string otherwise; floats as numbers unless NaN/inf.
fn value_json(v: &Value) -> Json {
    serde_json::from_str(&v.to_string()).unwrap_or_else(|_| json!(v.to_string()))
}

fn print_json(v: &Json) {
    println!("{}", serde_json::to_string_pretty(v).unwrap());
}

/// What a scan, filter or undo left: the first few candidates and the count.
fn report(s: &Session, path: &Path, json: bool) -> anyhow::Result<()> {
    let count = s.len()?;
    let shown = &s.cands[..s.cands.len().min(SHOW)];
    if json {
        let cands: Vec<Json> = shown
            .iter()
            .map(|(a, v)| json!({"address": hex(*a), "value": value_json(v)}))
            .collect();
        print_json(&json!({
            "pid": s.pid, "type": s.ty.name(), "count": count,
            "snapshot": s.snapshot.is_some(), "candidates": cands,
        }));
    } else {
        if s.cands.len() <= SHOW {
            for (addr, v) in shown {
                println!("{addr:#014x} {v}");
            }
        }
        let kind = if s.snapshot.is_some() {
            "snapshot slots"
        } else {
            "candidates"
        };
        tracing::info!("{count} {} {kind} in {}", s.ty, path.display());
    }
    Ok(())
}

/// Shared options every command that opens a target needs.
struct Ctx {
    json: bool,
    ptr_size: Option<usize>,
}

impl Ctx {
    fn open(&self, t: &Target) -> anyhow::Result<Process> {
        let p = match t {
            Target::Pid(pid) => Process::open(*pid)?,
            Target::Name(name) => Process::find(name)?,
        };
        Ok(match self.ptr_size {
            Some(n) => p.with_ptr_size(n)?,
            None => p,
        })
    }

    fn open_pid(&self, pid: i32) -> anyhow::Result<Process> {
        self.open(&Target::Pid(pid))
    }
}

fn scan(
    ctx: &Ctx,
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
        ScanCond::Eq { value } => Some(eq_cond(ty, value, args.tolerance)?),
        ScanCond::Range { min, max } => Some(Cond::Range {
            min: ty.parse(min)?,
            max: ty.parse(max)?,
        }),
        ScanCond::Unknown => None,
    };
    match cond {
        Some(cond) => s.cands = p.scan(ty, &cond, &opts)?,
        None => {
            let snap = new_snapshot_path(path);
            let mut file =
                File::create(&snap).with_context(|| format!("creating {}", snap.display()))?;
            p.snapshot(&opts, &mut file)?;
            s.snapshot = Some(snap);
        }
    }
    push_history(path)?;
    s.save(path)?;
    report(&s, path, ctx.json)
}

fn filter(ctx: &Ctx, cond: &FilterCond, tolerance: Option<f64>, path: &Path) -> anyhow::Result<()> {
    let mut s = Session::load(path)?;
    let p = ctx.open_pid(s.pid)?;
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
            }
        }
    }
    push_history(path)?;
    s.save(path)?;
    report(&s, path, ctx.json)
}

/// Prints the values whenever they (or whether the expression resolves) change. A pointer that
/// is briefly null or freed is reported and retried; a lost process ends the watch.
fn watch(
    p: &Process,
    expr: &Expr,
    ty: ValueType,
    count: usize,
    interval_ms: u64,
) -> anyhow::Result<()> {
    let mods = if expr.uses_modules() {
        p.modules()?
    } else {
        Vec::new()
    };
    let mut last = String::new();
    loop {
        let line = match p
            .resolve_with(&mods, expr)
            .map_err(anyhow::Error::from)
            .and_then(|path| read_values(p, *path.last().unwrap(), ty, count))
        {
            Ok(vals) => joined(&vals),
            Err(e) => match e.downcast_ref::<mat::Error>() {
                Some(m) if m.is_fatal() => return Err(e),
                _ => format!("({e})"),
            },
        };
        // compare the printed text, not floats, so a NaN doesn't count as a change every tick
        if line != last {
            println!("{line}");
            last = line;
        }
        std::thread::sleep(std::time::Duration::from_millis(interval_ms));
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .compact()
        .without_time()
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let ctx = Ctx {
        json: cli.json,
        ptr_size: cli.ptr_size,
    };
    match cli.cmd {
        Cmd::Maps { target } => {
            let regions = ctx.open(&target)?.readable_regions()?;
            if ctx.json {
                let rows: Vec<Json> = regions
                    .iter()
                    .map(|r| {
                        json!({"start": hex(r.start), "end": hex(r.end), "size": r.end - r.start,
                               "perms": perms(r), "name": r.name})
                    })
                    .collect();
                print_json(&json!(rows));
            }
            for r in regions.iter().filter(|_| !ctx.json) {
                let size = r.end - r.start;
                println!(
                    "{:#014x}-{:#014x} {} {size:>10} {}",
                    r.start,
                    r.end,
                    perms(r),
                    r.name
                );
            }
        }
        Cmd::Modules { target } => {
            let mods = ctx.open(&target)?.modules()?;
            if ctx.json {
                let rows: Vec<Json> = mods
                    .iter()
                    .map(|m| {
                        json!({"name": m.name(), "base": hex(m.base), "end": hex(m.end),
                               "size": m.end - m.base, "path": m.path})
                    })
                    .collect();
                print_json(&json!(rows));
            }
            for m in mods.iter().filter(|_| !ctx.json) {
                let size = m.end - m.base;
                println!("{:#014x} {size:>10} {}", m.base, m.name());
            }
        }
        Cmd::Read {
            target,
            addr,
            count,
            r#type,
        } => {
            let p = ctx.open(&target)?;
            let at = *p.resolve(&addr)?.last().unwrap();
            match r#type {
                Some(ty) => {
                    let vals = read_values(&p, at, ty, count.unwrap_or(1))?;
                    if ctx.json {
                        let vals: Vec<Json> = vals.iter().map(value_json).collect();
                        print_json(&json!({"address": hex(at), "type": ty.name(), "values": vals}));
                    } else {
                        println!("{}", joined(&vals));
                    }
                }
                None => {
                    let bytes = p.read_bytes(at, count.unwrap_or(64))?;
                    if ctx.json {
                        print_json(&json!({"address": hex(at), "bytes": bytes}));
                    } else {
                        hexdump(at, &bytes);
                    }
                }
            }
        }
        Cmd::Write {
            target,
            addr,
            value,
            r#type,
        } => {
            let p = ctx.open(&target)?;
            let at = *p.resolve(&addr)?.last().unwrap();
            let new = r#type.parse(&value)?;
            let old = read_values(&p, at, r#type, 1)?[0];
            p.write_bytes(at, &new.to_bytes())?;
            if ctx.json {
                print_json(
                    &json!({"address": hex(at), "old": value_json(&old), "new": value_json(&new)}),
                );
            } else {
                println!("{at:#014x} {old} -> {new}");
            }
        }
        Cmd::Dump { target, out } => {
            let mut file =
                File::create(&out).with_context(|| format!("creating {}", out.display()))?;
            let total = ctx.open(&target)?.dump(&mut file)?;
            tracing::info!("dumped {total} bytes to {}", out.display());
        }
        Cmd::Offset { file, offset } => {
            let mut f = File::open(&file).with_context(|| format!("opening {}", file.display()))?;
            println!("{:#x}", mat::offset_to_addr(&mut f, offset as u64)?);
        }
        Cmd::Scan {
            target,
            cond,
            args,
            r#type,
            cands,
        } => scan(&ctx, &ctx.open(&target)?, &cond, &args, r#type, &cands)?,
        Cmd::Filter {
            cond,
            tolerance,
            cands,
        } => filter(&ctx, &cond, tolerance, &cands)?,
        Cmd::Undo { cands } => {
            session::undo(&cands)?;
            report(&Session::load(&cands)?, &cands, ctx.json)?;
        }
        Cmd::Status { cands } => report(&Session::load(&cands)?, &cands, ctx.json)?,
        Cmd::Find {
            target,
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
            let p = ctx.open(&target)?;
            let mods = p.modules()?;
            let hits = p.find_pattern(&pattern, &args.options())?;
            let label = |a| module_label(&mods, a);
            if ctx.json {
                let rows: Vec<Json> = hits
                    .iter()
                    .map(|&a| json!({"address": hex(a), "module": label(a)}))
                    .collect();
                print_json(&json!(rows));
            } else {
                for &a in &hits {
                    println!("{a:#014x}  {}", label(a).unwrap_or_default());
                }
                tracing::info!("{} matches", hits.len());
            }
        }
        Cmd::Sig {
            target,
            module,
            pattern,
            rip,
        } => {
            let p = ctx.open(&target)?;
            let mods = p.modules()?;
            let hits = p.find_signature(&module, &pattern)?;
            let mut rows = Vec::new();
            for &addr in &hits {
                let target = rip
                    .map(|(off, len)| p.rip_target(addr, off, len))
                    .transpose()?;
                rows.push((addr, target));
            }
            if ctx.json {
                let rows: Vec<Json> = rows
                    .iter()
                    .map(|&(a, t)| {
                        json!({"address": hex(a), "module": module_label(&mods, a),
                               "target": t.map(hex), "target_module": t.and_then(|t| module_label(&mods, t))})
                    })
                    .collect();
                print_json(&json!(rows));
            } else {
                for &(addr, target) in &rows {
                    let label = module_label(&mods, addr).unwrap_or_default();
                    match target {
                        Some(t) => {
                            let tl = module_label(&mods, t).unwrap_or_default();
                            println!("{label}  {addr:#014x} -> {t:#014x}  {tl}");
                        }
                        None => println!("{label}  {addr:#014x}"),
                    }
                }
            }
            if hits.len() != 1 {
                tracing::warn!("{} matches; a signature should match once", hits.len());
            }
        }
        Cmd::Watch {
            target,
            addr,
            count,
            r#type,
            interval_ms,
        } => watch(&ctx.open(&target)?, &addr, r#type, count, interval_ms)?,
        Cmd::Refs {
            target,
            addr,
            max_offset,
            all_regions,
        } => {
            let p = ctx.open(&target)?;
            let addr = *p.resolve(&addr)?.last().unwrap();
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
            if ctx.json {
                let rows: Vec<Json> = hits
                    .iter()
                    .map(|(m, loc, ptr)| {
                        json!({"location": hex(*loc), "pointer": hex(*ptr),
                               "offset": hex(addr - ptr), "module": m})
                    })
                    .collect();
                print_json(&json!(rows));
            } else {
                for (m, loc, ptr) in &hits {
                    let m = m.as_deref().unwrap_or("");
                    println!("{loc:#014x} -> {ptr:#014x} +{:#x}  {m}", addr - ptr);
                }
                let statics = hits.iter().filter(|(m, ..)| m.is_some()).count();
                tracing::info!("{} pointers ({statics} static)", hits.len());
            }
        }
        Cmd::Ptrscan {
            target,
            addr,
            depth,
            max_offset,
            limit,
            all_regions,
            out,
            verify,
        } => {
            let p = ctx.open(&target)?;
            let addr = *p.resolve(&addr)?.last().unwrap();
            let paths = if verify {
                let mods = p.modules()?;
                let text = std::fs::read_to_string(&out)
                    .with_context(|| format!("reading {}", out.display()))?;
                let saved = text
                    .lines()
                    .map(Expr::parse)
                    .collect::<Result<Vec<_>, _>>()?;
                let before = saved.len();
                let kept: Vec<Expr> = saved
                    .into_iter()
                    .filter(|e| {
                        p.resolve_with(&mods, e)
                            .is_ok_and(|path| path.last() == Some(&addr))
                    })
                    .collect();
                tracing::info!("{} of {before} chains still lead to {addr:#x}", kept.len());
                kept
            } else {
                let opts = PtrScanOptions {
                    depth,
                    max_offset,
                    limit,
                    scope: if all_regions {
                        Scope::All
                    } else {
                        Scope::Writable
                    },
                };
                let paths = p.pointer_scan(addr, &opts)?;
                tracing::info!("{} chains to {addr:#x}", paths.len());
                paths
            };
            let lines: Vec<String> = paths.iter().map(Expr::to_string).collect();
            let tmp = with_suffix(&out, ".tmp");
            std::fs::write(
                &tmp,
                lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
            )
            .with_context(|| format!("writing {}", tmp.display()))?;
            std::fs::rename(&tmp, &out).with_context(|| format!("replacing {}", out.display()))?;
            if ctx.json {
                print_json(
                    &json!({"count": lines.len(), "file": out, "chains": &lines[..lines.len().min(SHOW)]}),
                );
            } else {
                for l in lines.iter().take(SHOW) {
                    println!("{l}");
                }
                tracing::info!("saved to {}", out.display());
            }
        }
        Cmd::Resolve {
            target,
            addr,
            count,
            r#type,
        } => {
            let p = ctx.open(&target)?;
            let path = p.resolve(&addr)?;
            let at = *path.last().unwrap();
            let vals = read_values(&p, at, r#type, count)?;
            if ctx.json {
                let vals: Vec<Json> = vals.iter().map(value_json).collect();
                let path: Vec<String> = path.iter().map(|&a| hex(a)).collect();
                print_json(&json!({"path": path, "address": hex(at), "values": vals}));
            } else {
                for (i, a) in path.iter().enumerate() {
                    println!("{}{a:#014x}", if i == 0 { "" } else { "-> " });
                }
                println!("{}", joined(&vals));
            }
        }
        Cmd::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "mat", &mut std::io::stdout());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }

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

    #[test]
    fn values_become_json_numbers_where_they_can() {
        assert_eq!(value_json(&Value::I64(-5)), json!(-5));
        assert_eq!(value_json(&Value::U64(u64::MAX)), json!(u64::MAX));
        assert_eq!(value_json(&Value::F32(1.5)), json!(1.5));
        assert_eq!(value_json(&Value::F32(f32::NAN)), json!("NaN"));
    }
}
