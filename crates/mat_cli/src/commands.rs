//! One function per subcommand. Only `write` changes a target (hard rule 1).

use std::fs::File;
use std::path::Path;

use anyhow::{Context, bail};
use clap::CommandFactory;
use mat::{
    Cond, Expr, Guess, Pattern, Process, PtrScanOptions, Resolve, ScanOptions, Scope, Value,
    ValueType,
};
use serde_json::{Value as Json, json};

use crate::args::{Cli, FilterCond, ScanArgs, ScanCond, Target, eq_cond, shell_word};
use crate::output::{
    SHOW, describe, hex, hexdump, joined, module_label, perms, print_json, readable, report,
    value_json, with_progress,
};
use crate::session::{self, Session, new_snapshot_path, push_history, with_suffix};

/// More candidates than this stay in the snapshot.
const LIST_LIMIT: u64 = 100_000;

pub struct Ctx {
    pub json: bool,
    pub ptr_size: Option<usize>,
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

/// `count` consecutive values of `ty` at `addr`.
fn read_array(p: &Process, addr: usize, ty: ValueType, count: usize) -> anyhow::Result<Vec<Value>> {
    let want = ty.size() * count;
    let buf = p.read_bytes(addr, want)?;
    if buf.len() < want {
        bail!("{addr:#x}: only {} of {want} bytes readable", buf.len());
    }
    Ok(buf.chunks_exact(ty.size()).map(|b| ty.decode(b)).collect())
}

pub fn maps(ctx: &Ctx, target: &Target) -> anyhow::Result<()> {
    let regions = ctx.open(target)?.readable_regions()?;
    if ctx.json {
        let rows: Vec<Json> = regions
            .iter()
            .map(|r| {
                json!({"start": hex(r.start), "end": hex(r.end), "size": r.end - r.start,
                       "perms": perms(r), "name": r.name})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for r in &regions {
        let size = r.end - r.start;
        println!(
            "{:#014x}-{:#014x} {} {size:>10} {}",
            r.start,
            r.end,
            perms(r),
            r.name
        );
    }
    Ok(())
}

pub fn modules(ctx: &Ctx, target: &Target) -> anyhow::Result<()> {
    let mods = ctx.open(target)?.modules()?;
    if ctx.json {
        let rows: Vec<Json> = mods
            .iter()
            .map(|m| {
                json!({"name": m.name(), "base": hex(m.base), "end": hex(m.end),
                       "size": m.end - m.base, "path": m.path})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for m in &mods {
        let size = m.end - m.base;
        println!("{:#014x} {size:>10} {}", m.base, m.name());
    }
    Ok(())
}

pub fn ps(ctx: &Ctx, name: Option<&str>) -> anyhow::Result<()> {
    let all = mat::processes()?;
    let shown = all.iter().filter(|p| name.is_none_or(|n| p.is_named(n)));
    if ctx.json {
        let rows: Vec<Json> = shown
            .map(|p| json!({"pid": p.pid, "name": p.name, "exe": p.exe, "cmdline": p.cmdline}))
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for p in shown {
        println!("{:>7}  {:<16} {}", p.pid, p.name, p.cmdline.join(" "));
    }
    Ok(())
}

pub fn read(
    ctx: &Ctx,
    target: &Target,
    addr: &Expr,
    count: Option<usize>,
    ty: Option<ValueType>,
) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let at = *p.resolve(addr)?.last().unwrap();
    match ty {
        Some(ty) => {
            let vals = read_array(&p, at, ty, count.unwrap_or(1))?;
            if ctx.json {
                let vals: Vec<Json> = vals.iter().map(value_json).collect();
                print_json(&json!({"address": hex(at), "type": ty.name(), "values": vals}));
            } else {
                println!("{}", joined(&vals));
            }
        }
        None => {
            let len = count.unwrap_or(64);
            let (bytes, runs) = p.read_runs(at, len)?;
            if runs.is_empty() {
                bail!("{at:#x}: none of the {len} bytes are readable");
            }
            if ctx.json {
                let bytes: Vec<Json> = (bytes.iter().enumerate())
                    .map(|(i, &b)| {
                        if readable(&runs, i) {
                            json!(b)
                        } else {
                            Json::Null
                        }
                    })
                    .collect();
                print_json(&json!({"address": hex(at), "bytes": bytes}));
            } else {
                hexdump(at, &bytes, &runs);
            }
        }
    }
    Ok(())
}

pub fn inspect(ctx: &Ctx, target: &Target, addr: &Expr, len: usize) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let at = *p.resolve(addr)?.last().unwrap();
    let mods = p.modules()?;
    let (bytes, guesses) = p.inspect(at, len)?;
    let size = p.ptr_size();
    let rows = guesses.iter().enumerate().map(|(i, &g)| {
        let slot = &bytes[i * size..(i + 1) * size];
        let hex: Vec<String> = match g {
            Guess::Unreadable => vec!["??".into(); size],
            _ => slot.iter().map(|b| format!("{b:02x}")).collect(),
        };
        (i * size, hex.join(" "), describe(g, slot, &mods))
    });
    if ctx.json {
        let rows: Vec<Json> = rows
            .map(|(off, hex, what)| json!({"offset": off, "bytes": hex, "guess": what}))
            .collect();
        print_json(&json!({"address": hex(at), "slots": rows}));
        return Ok(());
    }
    for (off, hex, what) in rows {
        println!("+{off:#06x}  {hex}  {what}");
    }
    Ok(())
}

pub fn disasm(ctx: &Ctx, target: &Target, addr: &Expr, count: usize) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let at = *p.resolve(addr)?.last().unwrap();
    let mods = p.modules()?;
    let (bytes, insns) = p.disassemble(at, count)?;
    if insns.is_empty() {
        bail!("{at:#x}: no instruction decodes here");
    }
    let rows = insns.iter().map(|i| {
        let off = i.addr - at;
        let code: Vec<String> = (bytes[off..off + i.len].iter())
            .map(|b| format!("{b:02x}"))
            .collect();
        let label = i
            .target
            .map(|t| module_label(&mods, t).unwrap_or_else(|| hex(t)));
        (i, code.join(" "), label)
    });
    if ctx.json {
        let rows: Vec<Json> = rows
            .map(|(i, bytes, label)| {
                json!({"address": hex(i.addr), "bytes": bytes, "text": i.text,
                       "target": i.target.map(hex), "target_label": label})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for (i, bytes, label) in rows {
        let label = label.map(|l| format!("  ; {l}")).unwrap_or_default();
        println!("{:#014x}  {bytes:<29} {}{label}", i.addr, i.text);
    }
    Ok(())
}

pub fn write(
    ctx: &Ctx,
    target: &Target,
    addr: &Expr,
    value: &str,
    ty: ValueType,
) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let at = *p.resolve(addr)?.last().unwrap();
    let new = ty.parse(value)?;
    let old = read_array(&p, at, ty, 1)?[0];
    p.write_bytes(at, &new.to_bytes())?;
    if ctx.json {
        print_json(&json!({"address": hex(at), "old": value_json(&old), "new": value_json(&new)}));
    } else {
        println!("{at:#014x} {old} -> {new}");
    }
    Ok(())
}

pub fn dump(ctx: &Ctx, target: &Target, out: &Path) -> anyhow::Result<()> {
    let mut file = File::create(out).with_context(|| format!("creating {}", out.display()))?;
    let p = ctx.open(target)?;
    let total = with_progress(|progress| {
        let opts = ScanOptions {
            scope: Scope::All,
            progress: Some(progress),
            ..Default::default()
        };
        p.dump(&opts, &mut file)
    })?;
    tracing::info!("dumped {total} bytes to {}", out.display());
    Ok(())
}

pub fn offset(file: &Path, offset: usize) -> anyhow::Result<()> {
    let mut f = File::open(file).with_context(|| format!("opening {}", file.display()))?;
    println!("{:#x}", mat::offset_to_addr(&mut f, offset as u64)?);
    Ok(())
}

pub fn scan(
    ctx: &Ctx,
    target: &Target,
    cond: &ScanCond,
    args: &ScanArgs,
    ty: ValueType,
    path: &Path,
) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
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
    with_progress(|progress| -> anyhow::Result<()> {
        let mut opts = args.options();
        opts.progress = Some(progress);
        match cond {
            Some(cond) => s.cands = p.scan(ty, &cond, &opts)?,
            None => {
                let snap = new_snapshot_path(path);
                let mut file =
                    File::create(&snap).with_context(|| format!("creating {}", snap.display()))?;
                p.dump(&opts, &mut file)?;
                s.snapshot = Some(snap);
            }
        }
        Ok(())
    })?;
    push_history(path)?;
    s.save(path)?;
    report(&s, path, ctx.json)
}

pub fn filter(
    ctx: &Ctx,
    cond: &FilterCond,
    tolerance: Option<f64>,
    path: &Path,
) -> anyhow::Result<()> {
    let mut s = Session::load(path)?;
    let p = ctx.open_pid(s.pid)?;
    s.check_same_run(p.start_time())?;
    let cond = cond.to_cond(s.ty, tolerance)?;
    match s.snapshot.clone() {
        None => s.cands = p.filter(s.ty, &s.cands, &cond)?,
        Some(snap) => {
            let next = with_suffix(&snap, ".tmp");
            let mut input =
                File::open(&snap).with_context(|| format!("opening {}", snap.display()))?;
            let mut out =
                File::create(&next).with_context(|| format!("creating {}", next.display()))?;
            let kept = with_progress(|progress| {
                let opts = ScanOptions {
                    align: s.align,
                    progress: Some(progress),
                    ..Default::default()
                };
                p.filter_snapshot(s.ty, &opts, &cond, &mut input, &mut out)
            })?;
            drop(out);
            // the history still uses the old snapshot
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

pub fn undo(ctx: &Ctx, path: &Path) -> anyhow::Result<()> {
    session::undo(path)?;
    report(&Session::load(path)?, path, ctx.json)
}

pub fn status(ctx: &Ctx, path: &Path) -> anyhow::Result<()> {
    report(&Session::load(path)?, path, ctx.json)
}

pub fn find(
    ctx: &Ctx,
    target: &Target,
    pattern: &str,
    text: bool,
    utf16: bool,
    args: &ScanArgs,
) -> anyhow::Result<()> {
    let pattern = match (text, utf16) {
        (true, _) => Pattern::bytes(pattern.as_bytes()),
        (_, true) => Pattern::utf16(pattern),
        _ => pattern.parse()?,
    };
    let p = ctx.open(target)?;
    let mods = p.modules()?;
    let hits = with_progress(|progress| {
        let mut opts = args.options();
        opts.progress = Some(progress);
        p.find_pattern(&pattern, &opts)
    })?;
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
    Ok(())
}

pub fn sig(
    ctx: &Ctx,
    target: &Target,
    module: &str,
    pattern: &Pattern,
    how: Resolve,
) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let mods = p.modules()?;
    let hits = p.find_signature(module, pattern)?;
    let mut rows = Vec::new();
    for &addr in &hits {
        let to = match how {
            Resolve::Here => None,
            how => Some(p.resolve_match(addr, how)?),
        };
        rows.push((addr, to));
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
        for &(addr, to) in &rows {
            let label = module_label(&mods, addr).unwrap_or_default();
            match to {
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
    Ok(())
}

/// Prints verified signatures with the `mat sig` command that finds the address again.
pub fn makesig(
    ctx: &Ctx,
    target: &Target,
    addr: &Expr,
    module: Option<&str>,
) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let at = *p.resolve(addr)?.last().unwrap();
    let mods = p.modules()?;
    let md = match module {
        Some(name) => mat::find_module(&mods, name)?,
        None => mat::module_offset(&mods, at)
            .map(|(md, _)| md)
            .with_context(|| format!("{at:#x} is not inside a module, so pass --module"))?,
    };
    let sigs = with_progress(|progress| p.signatures(md, at, Some(&progress)))?;
    let name = shell_word(&md.name());
    let rows = sigs.iter().map(|s| {
        let flag = match s.resolve {
            Resolve::Here => String::new(),
            Resolve::Rip { field, len } => format!(" --rip {field},{len}"),
            Resolve::Abs { field } => format!(" --abs {field}"),
        };
        let command = format!("mat sig {target} {name} \"{}\"{flag}", s.pattern);
        (s, command)
    });
    if ctx.json {
        let rows: Vec<Json> = rows
            .map(|(s, command)| {
                json!({"anchor": hex(s.anchor), "anchor_module": module_label(&mods, s.anchor),
                       "pattern": s.pattern.to_string(), "command": command})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for (s, command) in rows {
        let label = module_label(&mods, s.anchor).unwrap_or_else(|| hex(s.anchor));
        println!("{label}  {}\n  {command}", s.pattern);
    }
    Ok(())
}

/// Prints the values at every address when any changes. Unresolvable pointers are reported and retried.
pub fn watch(
    ctx: &Ctx,
    target: &Target,
    exprs: &[Expr],
    ty: ValueType,
    count: usize,
    interval_ms: u64,
) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let mut mods = Vec::new();
    let mut last = Vec::new();
    loop {
        let mut cells = Vec::with_capacity(exprs.len());
        for e in exprs {
            let read = p
                .resolve_cached(&mut mods, e)
                .map_err(anyhow::Error::from)
                .and_then(|path| read_array(&p, *path.last().unwrap(), ty, count));
            cells.push(match read {
                Ok(vals) => Ok(vals),
                Err(err) => match err.downcast_ref::<mat::Error>() {
                    Some(m) if m.is_fatal() => return Err(err),
                    _ => Err(err.to_string()),
                },
            });
        }
        // compare text so NaN doesn't count as a change
        let text: Vec<String> = (cells.iter())
            .map(|c| match c {
                Ok(vals) => joined(vals),
                Err(e) => format!("({e})"),
            })
            .collect();
        if text != last {
            if ctx.json {
                let rows: Vec<Json> = (exprs.iter().zip(&cells))
                    .map(|(e, c)| match c {
                        Ok(vals) => json!({"address": e.to_string(),
                                           "values": vals.iter().map(value_json).collect::<Vec<_>>()}),
                        Err(err) => json!({"address": e.to_string(), "error": err}),
                    })
                    .collect();
                println!("{}", json!(rows));
            } else {
                println!("{}", text.join("  |  "));
            }
            last = text;
        }
        std::thread::sleep(std::time::Duration::from_millis(interval_ms));
    }
}

pub fn refs(
    ctx: &Ctx,
    target: &Target,
    addr: &Expr,
    max_offset: usize,
    all_regions: bool,
) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let addr = *p.resolve(addr)?.last().unwrap();
    let mods = p.modules()?;
    let found = with_progress(|progress| {
        let opts = ScanOptions {
            scope: if all_regions {
                Scope::All
            } else {
                Scope::Writable
            },
            progress: Some(progress),
            ..Default::default()
        };
        p.refs(addr, max_offset, &opts)
    })?;
    let mut hits: Vec<_> = found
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
    Ok(())
}

pub struct PtrscanArgs<'a> {
    pub depth: usize,
    pub max_offset: usize,
    pub limit: usize,
    pub all_regions: bool,
    pub out: &'a Path,
    pub verify: bool,
}

pub fn ptrscan(ctx: &Ctx, target: &Target, addr: &Expr, a: &PtrscanArgs) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let addr = *p.resolve(addr)?.last().unwrap();
    let out = a.out;
    let paths = if a.verify {
        let mods = p.modules()?;
        let text =
            std::fs::read_to_string(out).with_context(|| format!("reading {}", out.display()))?;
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
        if kept.is_empty() {
            bail!(
                "none of the {before} chains lead to {addr:#x}, {} left unchanged",
                out.display()
            );
        }
        tracing::info!("{} of {before} chains still lead to {addr:#x}", kept.len());
        kept
    } else {
        let paths = with_progress(|progress| {
            let opts = PtrScanOptions {
                depth: a.depth,
                max_offset: a.max_offset,
                limit: a.limit,
                scope: if a.all_regions {
                    Scope::All
                } else {
                    Scope::Writable
                },
                progress: Some(progress),
            };
            p.pointer_scan(addr, &opts)
        })?;
        tracing::info!("{} chains to {addr:#x}", paths.len());
        paths
    };
    let lines: Vec<String> = paths.iter().map(Expr::to_string).collect();
    let tmp = with_suffix(out, ".tmp");
    std::fs::write(
        &tmp,
        lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
    )
    .with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, out).with_context(|| format!("replacing {}", out.display()))?;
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
    Ok(())
}

pub fn resolve(
    ctx: &Ctx,
    target: &Target,
    addr: &Expr,
    count: usize,
    ty: ValueType,
) -> anyhow::Result<()> {
    let p = ctx.open(target)?;
    let path = p.resolve(addr)?;
    let at = *path.last().unwrap();
    let vals = read_array(&p, at, ty, count)?;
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
    Ok(())
}

pub fn completions(shell: clap_complete::Shell) {
    clap_complete::generate(shell, &mut Cli::command(), "mat", &mut std::io::stdout());
}
