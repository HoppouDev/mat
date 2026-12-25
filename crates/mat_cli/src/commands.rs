//! One function per subcommand.
//!
//! Only `write` changes a target (hard rule 1).

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use clap::CommandFactory;
use mat::{
    Expr, Guess, Pid, Process, PtrScanOptions, Resolve, SNAPSHOT_LIST_MAX, ScanOptions, Scope, hex,
    module_label,
};
use serde_json::{Value as Json, json};

use crate::args::{
    Cli, CompletionsArgs, DisasmArgs, DumpArgs, FilterCmd, FindArgs, InspectArgs, MakesigArgs,
    OffsetArgs, PsArgs, PtrscanArgs, ReadArgs, RefsArgs, ResolveArgs, ScanCmd, SessionArgs,
    SigArgs, Target, TargetArgs, WatchArgs, WriteArgs, shell_word,
};
use crate::files::{Readers, follow_link, is_device, replace, write_beside};
use crate::output::{SHOW, hexdump, joined, outln, print_json, readable, report, with_progress};
use crate::session::{self, Session, new_snapshot_path};

/// How results are printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    Json,
}

/// Settings every command shares.
pub(crate) struct Ctx {
    pub format: Format,
    pub ptr_size: Option<usize>,
}

impl Ctx {
    /// Returns whether results are printed as JSON.
    fn json(&self) -> bool {
        self.format == Format::Json
    }

    /// Opens the target, with the pointer size overridden when asked.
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

    /// Opens the process with `pid`.
    fn open_pid(&self, pid: Pid) -> anyhow::Result<Process> {
        self.open(&Target::Pid(pid))
    }
}

/// Lists the readable regions.
pub(crate) fn maps(ctx: &Ctx, a: &TargetArgs) -> anyhow::Result<()> {
    let regions = ctx.open(&a.target)?.readable_regions()?;
    if ctx.json() {
        let rows: Vec<Json> = regions
            .iter()
            .map(|r| {
                json!({"start": hex(r.start), "end": hex(r.end), "size": r.end - r.start,
                       "perms": r.perms(), "name": r.name})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for r in &regions {
        let size = r.end - r.start;
        outln!(
            "{:#014x}-{:#014x} {} {size:>10} {}",
            r.start,
            r.end,
            r.perms(),
            r.name
        );
    }
    Ok(())
}

/// Lists the loaded modules.
pub(crate) fn modules(ctx: &Ctx, a: &TargetArgs) -> anyhow::Result<()> {
    let mods = ctx.open(&a.target)?.modules()?;
    if ctx.json() {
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
        outln!("{:#014x} {size:>10} {}", m.base, m.name());
    }
    Ok(())
}

/// Lists processes, or those `a.name` matches.
pub(crate) fn ps(ctx: &Ctx, a: &PsArgs) -> anyhow::Result<()> {
    let all = mat::processes()?;
    let shown = (all.iter()).filter(|p| a.name.as_deref().is_none_or(|n| p.is_named(n)));
    if ctx.json() {
        let rows: Vec<Json> = shown
            .map(|p| json!({"pid": p.pid, "name": p.name, "exe": p.exe, "cmdline": p.cmdline}))
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for p in shown {
        outln!("{:>7}  {:<16} {}", p.pid, p.name, p.cmdline.join(" "));
    }
    Ok(())
}

/// Hex-dumps bytes, or prints values of a type.
pub(crate) fn read(ctx: &Ctx, a: &ReadArgs) -> anyhow::Result<()> {
    /// Bytes dumped when no count is given.
    const DEFAULT_LEN: usize = 64;
    let p = ctx.open(&a.target)?;
    let at = p.resolve(&a.addr)?.addr;
    match a.r#type {
        Some(ty) => {
            let vals = p.read_array(at, ty, a.count.unwrap_or(1))?;
            if ctx.json() {
                print_json(&json!({"address": hex(at), "type": ty.name(), "values": vals}));
            } else {
                outln!("{}", joined(&vals));
            }
        }
        None => {
            let len = a.count.unwrap_or(DEFAULT_LEN);
            let (bytes, runs) = p.read_runs(at, len)?;
            if runs.is_empty() {
                bail!("{at:#x}: none of the {len} bytes are readable");
            }
            if ctx.json() {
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

/// Guesses what each slot holds.
pub(crate) fn inspect(ctx: &Ctx, a: &InspectArgs) -> anyhow::Result<()> {
    let p = ctx.open(&a.target)?;
    let at = p.resolve(&a.addr)?.addr;
    let mods = p.modules()?;
    let (bytes, guesses) = p.inspect(at, a.len)?;
    let size = p.ptr_size();
    let rows = guesses.iter().enumerate().map(|(i, &g)| {
        let slot = &bytes[i * size..(i + 1) * size];
        let hex: Vec<String> = match g {
            Guess::Unreadable => vec!["??".into(); size],
            _ => slot.iter().map(|b| format!("{b:02x}")).collect(),
        };
        (i * size, hex.join(" "), g.describe(slot, &mods))
    });
    if ctx.json() {
        let rows: Vec<Json> = rows
            .map(|(off, hex, what)| json!({"offset": off, "bytes": hex, "guess": what}))
            .collect();
        print_json(&json!({"address": hex(at), "slots": rows}));
        return Ok(());
    }
    for (off, hex, what) in rows {
        outln!("+{off:#06x}  {hex}  {what}");
    }
    Ok(())
}

/// Disassembles instructions.
pub(crate) fn disasm(ctx: &Ctx, a: &DisasmArgs) -> anyhow::Result<()> {
    let p = ctx.open(&a.target)?;
    let at = p.resolve(&a.addr)?.addr;
    let mods = p.modules()?;
    let (bytes, insns) = p.disassemble(at, a.count)?;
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
    if ctx.json() {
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
        outln!("{:#014x}  {bytes:<29} {}{label}", i.addr, i.text);
    }
    Ok(())
}

/// Writes one value, the only command that changes a target.
pub(crate) fn write(ctx: &Ctx, a: &WriteArgs) -> anyhow::Result<()> {
    let ty = a.r#type;
    let p = ctx.open(&a.target)?;
    let at = p.resolve(&a.addr)?.addr;
    let new = ty.parse(&a.value)?;
    let old = p.read_value(at, ty)?;
    p.write_bytes(at, &new.to_bytes())?;
    if ctx.json() {
        print_json(&json!({"address": hex(at), "old": old, "new": new}));
    } else {
        outln!("{at:#014x} {old} -> {new}");
    }
    Ok(())
}

/// Dumps every readable region.
pub(crate) fn dump(ctx: &Ctx, a: &DumpArgs) -> anyhow::Result<()> {
    let out = &a.out;
    let p = ctx.open(&a.target)?;
    let total = replace(out, Readers::User, |file| {
        with_progress(|progress| {
            let opts = ScanOptions {
                scope: Scope::All,
                progress: Some(progress),
                ..Default::default()
            };
            Ok(p.dump(&opts, file)?)
        })
    })?;
    tracing::info!("dumped {total} bytes to {}", out.display());
    Ok(())
}

/// Converts a dump file offset to an address.
pub(crate) fn offset(a: &OffsetArgs) -> anyhow::Result<()> {
    let file = &a.file;
    let mut f = File::open(file).with_context(|| format!("opening {}", file.display()))?;
    outln!("{:#x}", mat::offset_to_addr(&mut f, a.offset as u64)?);
    Ok(())
}

/// Starts a session.
pub(crate) fn scan(ctx: &Ctx, a: &ScanCmd) -> anyhow::Result<()> {
    let (ty, path) = (a.r#type, &follow_link(&a.cands));
    let p = ctx.open(&a.target)?;
    let mut s = Session {
        pid: p.pid(),
        start: p.start_time(),
        ty,
        align: a.args.align,
        snapshot: None,
        cands: Vec::new(),
    };
    let cond = a.cond.to_cond(ty, a.args.tolerance)?;
    if cond.is_none() && is_device(path) {
        bail!(
            "a snapshot needs a session file to go with, and {} is none",
            path.display()
        );
    }
    with_progress(|progress| -> anyhow::Result<()> {
        let mut opts = a.args.options();
        opts.progress = Some(progress);
        match cond {
            Some(cond) => s.cands = p.scan(ty, &cond, &opts)?,
            None => {
                let snap = new_snapshot_path(path);
                let dump = |file: &mut File| Ok(p.snapshot(ty, &opts, file)?);
                let (written, _) = write_beside(&snap, Readers::User, dump)?;
                std::fs::rename(&written, &snap)?;
                s.snapshot = Some(snap);
            }
        }
        Ok(())
    })?;
    s.save(path)?;
    report(&s, path, ctx.format)
}

/// Narrows the session.
pub(crate) fn filter(ctx: &Ctx, a: &FilterCmd) -> anyhow::Result<()> {
    let path = &follow_link(&a.cands);
    let mut s = Session::load(path)?;
    let p = ctx.open_pid(s.pid)?;
    s.check_same_run(&p)?;
    let cond = a.cond.to_cond(s.ty, a.tolerance)?;
    match s.snapshot.take() {
        None => s.cands = p.filter(s.ty, &s.cands, &cond)?,
        Some(snap) => {
            let mut input =
                File::open(&snap).with_context(|| format!("opening {}", snap.display()))?;
            let (next, kept) = write_beside(&snap, Readers::User, |out| {
                with_progress(|progress| {
                    let opts = ScanOptions {
                        align: s.align,
                        progress: Some(progress),
                        ..Default::default()
                    };
                    Ok(p.filter_snapshot(s.ty, &opts, &cond, &mut input, out)?)
                })
            })?;
            // The history still uses the old snapshot, so it stays.
            if kept <= SNAPSHOT_LIST_MAX {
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
    s.save(path)?;
    report(&s, path, ctx.format)
}

/// Steps the session back.
pub(crate) fn undo(ctx: &Ctx, a: &SessionArgs) -> anyhow::Result<()> {
    let path = &follow_link(&a.cands);
    session::undo(path)?;
    report(&Session::load(path)?, path, ctx.format)
}

/// Shows the session.
pub(crate) fn status(ctx: &Ctx, a: &SessionArgs) -> anyhow::Result<()> {
    report(&Session::load(&a.cands)?, &a.cands, ctx.format)
}

/// Finds a pattern.
pub(crate) fn find(ctx: &Ctx, a: &FindArgs) -> anyhow::Result<()> {
    let pattern = a.pattern()?;
    let p = ctx.open(&a.target)?;
    let mods = p.modules()?;
    let hits = with_progress(|progress| {
        let mut opts = a.args.options();
        opts.progress = Some(progress);
        p.find_pattern(&pattern, &opts)
    })?;
    let label = |a| module_label(&mods, a);
    if ctx.json() {
        let rows: Vec<Json> = hits
            .iter()
            .map(|&a| json!({"address": hex(a), "module": label(a)}))
            .collect();
        print_json(&json!(rows));
    } else {
        for &a in &hits {
            outln!("{a:#014x}  {}", label(a).unwrap_or_default());
        }
        tracing::info!("{} matches", hits.len());
    }
    Ok(())
}

/// Finds a code signature.
pub(crate) fn sig(ctx: &Ctx, a: &SigArgs) -> anyhow::Result<()> {
    let how = a.resolve();
    let p = ctx.open(&a.target)?;
    let mods = p.modules()?;
    let hits = p.find_signature(&a.module, &a.pattern)?;
    let mut rows = Vec::new();
    for &addr in &hits {
        let to = match how {
            Resolve::Here => None,
            how => Some(p.resolve_match(addr, how)?),
        };
        rows.push((addr, to));
    }
    if ctx.json() {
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
                    outln!("{label}  {addr:#014x} -> {t:#014x}  {tl}");
                }
                None => outln!("{label}  {addr:#014x}"),
            }
        }
    }
    if hits.len() != 1 {
        tracing::warn!("{} matches, but a signature should match once", hits.len());
    }
    Ok(())
}

/// Prints verified signatures with the `mat sig` command that finds the address again.
pub(crate) fn makesig(ctx: &Ctx, a: &MakesigArgs) -> anyhow::Result<()> {
    let target = &a.target;
    let p = ctx.open(target)?;
    let at = p.resolve(&a.addr)?.addr;
    let mods = p.modules()?;
    let md = match a.module.as_deref() {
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
    if ctx.json() {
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
        outln!("{label}  {}", s.pattern);
        outln!("  {command}");
    }
    Ok(())
}

/// How long `watch` trusts a module list.
// A module that moves shows wrong values for at most this long, and loading the list costs a few reads per module.
const RELOAD_MODULES: Duration = Duration::from_secs(2);

/// Prints the values at every address when any changes.
///
/// Unresolvable pointers are reported and retried.
pub(crate) fn watch(ctx: &Ctx, a: &WatchArgs) -> anyhow::Result<()> {
    let (exprs, ty, count) = (&a.addr, a.r#type, a.count);
    let p = ctx.open(&a.target)?;
    let mut mods = Vec::new();
    let mut loaded = Instant::now();
    let mut last = Vec::new();
    loop {
        if !p.is_same_run() {
            bail!("process {} ended and a new process has its pid", p.pid());
        }
        // An empty list is loaded again, which finds a module that moved.
        if loaded.elapsed() >= RELOAD_MODULES {
            mods.clear();
            loaded = Instant::now();
        }
        let mut cells = Vec::with_capacity(exprs.len());
        for e in exprs {
            let read = p
                .resolve_cached(&mut mods, e)
                .and_then(|r| p.read_array(r.addr, ty, count));
            cells.push(match read {
                Ok(vals) => Ok(vals),
                Err(err) if err.is_fatal() => return Err(err.into()),
                Err(err) => Err(err.to_string()),
            });
        }
        // Comparing text means NaN doesn't count as a change.
        let text: Vec<String> = (cells.iter())
            .map(|c| match c {
                Ok(vals) => joined(vals),
                Err(e) => format!("({e})"),
            })
            .collect();
        if text != last {
            if ctx.json() {
                let rows: Vec<Json> = (exprs.iter().zip(&cells))
                    .map(|(e, c)| match c {
                        Ok(vals) => json!({"address": e.to_string(),
                                           "values": vals}),
                        Err(err) => json!({"address": e.to_string(), "error": err}),
                    })
                    .collect();
                outln!("{}", json!(rows));
            } else {
                outln!("{}", text.join("  |  "));
            }
            last = text;
        }
        std::thread::sleep(a.interval);
    }
}

/// Finds pointers into a range.
pub(crate) fn refs(ctx: &Ctx, a: &RefsArgs) -> anyhow::Result<()> {
    let p = ctx.open(&a.target)?;
    let addr = p.resolve(&a.addr)?.addr;
    let mods = p.modules()?;
    let found = with_progress(|progress| {
        let opts = ScanOptions {
            scope: a.regions.scope(),
            progress: Some(progress),
            ..Default::default()
        };
        p.refs(addr, a.max_offset, &opts)
    })?;
    let mut hits: Vec<_> = found
        .into_iter()
        .map(|(loc, ptr)| (module_label(&mods, loc), loc, ptr))
        .collect();
    hits.sort_by_key(|(m, loc, _)| (m.is_none(), *loc));
    if ctx.json() {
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
            outln!("{loc:#014x} -> {ptr:#014x} +{:#x}  {m}", addr - ptr);
        }
        let statics = hits.iter().filter(|(m, ..)| m.is_some()).count();
        tracing::info!("{} pointers ({statics} static)", hits.len());
    }
    Ok(())
}

/// Finds pointer chains to an address, or re-checks saved ones.
pub(crate) fn ptrscan(ctx: &Ctx, a: &PtrscanArgs) -> anyhow::Result<()> {
    let p = ctx.open(&a.target)?;
    let addr = p.resolve(&a.addr)?.addr;
    let out = a.out.as_path();
    let paths = if a.verify {
        verify_chains(&p, addr, out)?
    } else {
        let paths = with_progress(|progress| {
            let opts = PtrScanOptions {
                depth: a.depth,
                max_offset: a.max_offset,
                limit: a.limit,
                scope: a.regions.scope(),
                progress: Some(progress),
                ..Default::default()
            };
            p.pointer_scan(addr, &opts)
        })?;
        tracing::info!("{} chains to {addr:#x}", paths.len());
        paths
    };
    save_chains(ctx, &paths, out)
}

/// Returns the chains saved in `out` that still lead to `addr`.
fn verify_chains(p: &Process, addr: usize, out: &Path) -> anyhow::Result<Vec<Expr>> {
    let text =
        std::fs::read_to_string(out).with_context(|| format!("reading {}", out.display()))?;
    let saved = text
        .lines()
        .map(Expr::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let before = saved.len();
    let kept = p.verify_chains(&saved, addr)?;
    if kept.is_empty() {
        bail!(
            "none of the {before} chains lead to {addr:#x}, {} left unchanged",
            out.display()
        );
    }
    tracing::info!("{} of {before} chains still lead to {addr:#x}", kept.len());
    Ok(kept)
}

/// Saves `paths` to `out`, one per line, and prints the first ones.
fn save_chains(ctx: &Ctx, paths: &[Expr], out: &Path) -> anyhow::Result<()> {
    let lines: Vec<String> = paths.iter().map(Expr::to_string).collect();
    let text: String = lines.iter().flat_map(|l| [l.as_str(), "\n"]).collect();
    // Chains hold offsets and no memory, so others may read them.
    replace(out, Readers::Anyone, |file| {
        Ok(file.write_all(text.as_bytes())?)
    })?;
    if ctx.json() {
        print_json(
            &json!({"count": lines.len(), "file": out, "chains": &lines[..lines.len().min(SHOW)]}),
        );
    } else {
        for l in lines.iter().take(SHOW) {
            outln!("{l}");
        }
        tracing::info!("saved to {}", out.display());
    }
    Ok(())
}

/// Prints the pointers an expression follows and the values at its result.
pub(crate) fn resolve(ctx: &Ctx, a: &ResolveArgs) -> anyhow::Result<()> {
    let p = ctx.open(&a.target)?;
    let resolved = p.resolve(&a.addr)?;
    let at = resolved.addr;
    let path: Vec<usize> = resolved.reads.into_iter().chain([at]).collect();
    let vals = p.read_array(at, a.r#type, a.count)?;
    if ctx.json() {
        let path: Vec<String> = path.iter().map(|&a| hex(a)).collect();
        print_json(&json!({"path": path, "address": hex(at), "values": vals}));
    } else {
        for (i, a) in path.iter().enumerate() {
            outln!("{}{a:#014x}", if i == 0 { "" } else { "-> " });
        }
        outln!("{}", joined(&vals));
    }
    Ok(())
}

/// Prints a shell completion script.
pub(crate) fn completions(a: &CompletionsArgs) {
    clap_complete::generate(a.shell, &mut Cli::command(), "mat", &mut std::io::stdout());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::Cmd;
    use clap::Parser;

    /// Settings for a command run without flags.
    const PLAIN: Ctx = Ctx {
        format: Format::Text,
        ptr_size: None,
    };

    #[test]
    fn a_scan_with_a_bad_alignment_keeps_the_old_session() {
        let me = std::process::id().to_string();
        let dir = std::env::temp_dir().join(format!("mat-cli-align-{me}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cands.txt");
        std::fs::write(&path, "the session before").unwrap();
        let cands = path.to_str().unwrap();
        let args = ["mat", "scan", &me, "--align", "3", "-c", cands, "unknown"];
        let Cmd::Scan(a) = Cli::try_parse_from(args).unwrap().cmd else {
            panic!("not a scan");
        };
        let err = scan(&PLAIN, &a).unwrap_err();
        let (left, files) = (std::fs::read(&path), std::fs::read_dir(&dir).unwrap());
        let files = files.count();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(err.to_string().contains("alignment"), "{err}");
        assert_eq!(
            (left.unwrap().as_slice(), files),
            (&b"the session before"[..], 1)
        );
    }

    #[test]
    #[cfg(unix)]
    fn chains_can_go_to_a_device() {
        let link = std::env::temp_dir().join(format!("mat-cli-chains-{}", std::process::id()));
        // A link, because only root could show what happens to the device itself.
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        let saved = save_chains(&PLAIN, &[], &link);
        let is_link = link.is_symlink();
        std::fs::remove_file(&link).unwrap();
        saved.unwrap();
        assert!(is_link);
    }
}
