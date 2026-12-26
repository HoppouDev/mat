//! One function per subcommand.
//!
//! Only `write` changes a target (hard rule 1).

use std::fs::File;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail};
use clap::CommandFactory;
use mat::{
    Addr, Cell, ChainSearch, Dump, Expr, Guess, Memory, Patch, Process, Resolve, Resolver, Row,
    ScanOptions, Scope, SearchOptions, Session, Width, open_private,
};
use serde_json::{Value as Json, json};

use crate::args::{
    ClassesArgs, Cli, CompletionsArgs, DisasmArgs, DumpArgs, FilterCmd, FindArgs, InspectArgs,
    MakesigArgs, ObjectsArgs, OffsetArgs, PatchArgs, PsArgs, PtrscanArgs, ReadArgs, RefsArgs,
    ResolveArgs, ScanCmd, SessionArgs, SigArgs, SymbolsArgs, Target, TargetArgs, WatchArgs,
    WriteArgs, shell_word,
};
use crate::files::{Readers, is_device, replace};
use crate::output::{SHOW, hex_bytes, hexdump, joined, outln, print_json, report, with_progress};

/// How results are printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    Json,
}

/// Settings every command shares.
pub(crate) struct Ctx {
    pub format: Format,
    pub width: Option<Width>,
}

impl Ctx {
    /// Returns whether results are printed as JSON.
    fn json(&self) -> bool {
        self.format == Format::Json
    }

    /// Opens the target, with the pointer size overridden when asked.
    fn open(&self, t: &Target) -> anyhow::Result<mat::Target> {
        let process = match t {
            Target::Pid(pid) => Process::open(*pid)?,
            Target::Name(name) => Process::find(name)?,
            Target::Dump(_) if self.width.is_some() => {
                bail!("--ptr-size does not apply to a dump, which knows its own")
            }
            Target::Dump(file) => {
                let dump = Dump::open(file);
                let dump = dump.with_context(|| format!("opening {}", file.display()))?;
                return Ok(mat::Target::Saved(dump));
            }
        };
        Ok(mat::Target::Live(self.sized(process)))
    }

    /// Opens a target that must be running, for what a dump can't do.
    fn open_live(&self, t: &Target) -> anyhow::Result<Process> {
        match self.open(t)? {
            mat::Target::Live(process) => Ok(process),
            mat::Target::Saved(_) => bail!("{t} is a dump, and this needs a running process"),
        }
    }

    /// Returns `process` with the pointer size overridden when asked.
    fn sized(&self, process: Process) -> Process {
        match self.width {
            Some(width) => process.with_width(width),
            None => process,
        }
    }
}

/// Lists the readable regions.
pub(crate) fn maps(ctx: &Ctx, a: &TargetArgs) -> anyhow::Result<()> {
    let regions = ctx.open(&a.target)?.regions()?;
    let readable = regions.iter().filter(|r| r.readable);
    if ctx.json() {
        let rows: Vec<Json> = readable
            .map(|r| {
                json!({"start": r.start, "end": r.end, "size": r.size(),
                       "perms": r.perms(), "name": r.name})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for r in readable {
        let (start, end) = (r.start, r.end);
        outln!(
            "{start:#014x}-{end:#014x} {} {:>10} {}",
            r.perms(),
            r.size(),
            r.name
        );
    }
    Ok(())
}

/// Lists the loaded modules.
pub(crate) fn modules(ctx: &Ctx, a: &TargetArgs) -> anyhow::Result<()> {
    let map = ctx.open(&a.target)?.map()?;
    if ctx.json() {
        let rows: Vec<Json> = (map.modules().iter())
            .map(|m| {
                json!({"name": m.name(), "base": m.base, "end": m.end,
                       "size": m.size(), "path": m.path})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for m in map.modules() {
        outln!("{:#014x} {:>10} {}", m.base, m.size(), m.name());
    }
    Ok(())
}

/// Lists what a module exports.
pub(crate) fn symbols(ctx: &Ctx, a: &SymbolsArgs) -> anyhow::Result<()> {
    let target = ctx.open(&a.target)?;
    let map = target.map()?;
    let found = mat::symbols(&target, &map, &a.module)?;
    if ctx.json() {
        let rows: Vec<Json> = (found.iter())
            .map(|s| json!({"address": s.at, "name": s.name}))
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for s in &found {
        outln!("{:#014x}  {}", s.at, s.name);
    }
    tracing::info!("{} symbols", found.len());
    Ok(())
}

/// Lists the classes that a Mono or .NET program has loaded.
pub(crate) fn classes(ctx: &Ctx, a: &ClassesArgs) -> anyhow::Result<()> {
    let target = ctx.open(&a.target)?;
    let mut found = mat::classes(&target, &target.map()?)?;
    let part = a.name.as_deref().unwrap_or_default().to_lowercase();
    found.retain(|c| c.name.to_lowercase().contains(&part));
    if ctx.json() {
        let rows: Vec<Json> = (found.iter())
            .map(|c| json!({"assembly": c.assembly, "name": c.name, "size": c.size}))
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for c in &found {
        outln!("{:>8}  {}!{}", c.size, c.assembly, c.name);
    }
    tracing::info!("{} classes", found.len());
    Ok(())
}

/// Lists processes, or those `a.name` matches.
pub(crate) fn ps(ctx: &Ctx, a: &PsArgs) -> anyhow::Result<()> {
    let all = Process::list()?;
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
    let target = ctx.open(&a.target)?;
    let at = Resolver::new(&target).resolve(&a.addr)?.at;
    if let Some(ty) = a.r#type {
        let values = target.read_values(at, ty, a.count.unwrap_or(1))?;
        if ctx.json() {
            print_json(&json!({"address": at, "type": ty.name(), "values": values}));
        } else {
            outln!("{}", joined(&values));
        }
        return Ok(());
    }
    let len = a.count.unwrap_or(DEFAULT_LEN);
    let holes = target.read_holes(at, len)?;
    if holes.readable.is_empty() {
        bail!("{at}: none of the {len} bytes are readable");
    }
    if ctx.json() {
        let byte = |(i, &b): (usize, &u8)| holes.is_readable(i).then_some(b);
        let bytes: Vec<Option<u8>> = holes.bytes.iter().enumerate().map(byte).collect();
        print_json(&json!({"address": at, "bytes": bytes}));
    } else {
        hexdump(&holes);
    }
    Ok(())
}

/// Guesses what each slot holds, for one address or several side by side.
pub(crate) fn inspect(ctx: &Ctx, a: &InspectArgs) -> anyhow::Result<()> {
    let target = ctx.open(&a.target)?;
    let map = target.map()?;
    let resolved = |e: &Expr| Ok(e.resolve(&target, &map)?.at);
    let at: Vec<Addr> = a.addr.iter().map(resolved).collect::<mat::Result<_>>()?;
    let rows = mat::inspect(&target, &map, &at, a.len)?;
    let bytes = |c: &Cell| match c.guess {
        Guess::Unreadable => vec!["??"; c.bytes.len()].join(" "),
        _ => hex_bytes(&c.bytes),
    };
    if ctx.json() {
        let rows: Vec<Json> = (rows.iter())
            .map(|row| {
                let slot = |c: &Cell| json!({"bytes": bytes(c), "guess": c.describe(&map)});
                let slots: Vec<Json> = row.cells.iter().map(slot).collect();
                json!({"offset": row.offset, "name": row.name, "same": row.is_same(), "slots": slots})
            })
            .collect();
        print_json(&json!({"addresses": at, "rows": rows}));
        return Ok(());
    }
    // Fields have names, which say more than their bytes do.
    let names = rows.iter().filter_map(|row| row.name.as_deref());
    let width = names.map(|name| name.chars().count()).max();
    let name = |row: &Row| match width {
        Some(width) => format!("{:<width$}  ", row.name.as_deref().unwrap_or_default()),
        None => String::new(),
    };
    if let [_] = at.as_slice() {
        for row in &rows {
            let cell = &row.cells[0];
            let first = match width {
                Some(_) => name(row),
                None => format!("{}  ", bytes(cell)),
            };
            outln!("+{:#06x}  {first}{}", row.offset, cell.describe(&map));
        }
        return Ok(());
    }
    let shown: Vec<Vec<String>> = (rows.iter())
        .map(|row| row.cells.iter().map(|c| c.describe(&map)).collect())
        .collect();
    let widths: Vec<usize> = (at.iter().enumerate())
        .map(|(i, at)| {
            let cells = shown.iter().map(|cells| cells[i].chars().count());
            cells.chain([at.to_string().len()]).max().unwrap_or(0)
        })
        .collect();
    let line = |cells: &mut dyn Iterator<Item = String>| {
        let cells = cells
            .zip(&widths)
            .map(|(cell, width)| format!("{cell:<width$}"));
        cells.collect::<Vec<_>>().join("  ").trim_end().to_owned()
    };
    let blank = " ".repeat(width.map_or(0, |width| width + 2));
    outln!(
        "           {blank}{}",
        line(&mut at.iter().map(Addr::to_string))
    );
    for (row, cells) in rows.iter().zip(&shown) {
        // The mark shows which fields tell the objects apart.
        let mark = if row.is_same() { ' ' } else { '*' };
        outln!(
            "+{:#06x} {mark}  {}{}",
            row.offset,
            name(row),
            line(&mut cells.iter().cloned())
        );
    }
    Ok(())
}

/// Disassembles instructions.
pub(crate) fn disasm(ctx: &Ctx, a: &DisasmArgs) -> anyhow::Result<()> {
    let target = ctx.open(&a.target)?;
    let map = target.map()?;
    let at = a.addr.resolve(&target, &map)?.at;
    let insns = mat::disassemble(&target, at, a.count)?;
    if insns.is_empty() {
        bail!("{at}: no instruction decodes here");
    }
    let label = |to: Addr| map.label(to).unwrap_or_else(|| to.to_string());
    if ctx.json() {
        let rows: Vec<Json> = (insns.iter())
            .map(|i| {
                json!({"address": i.at, "bytes": hex_bytes(&i.bytes), "text": i.text,
                       "target": i.target, "target_label": i.target.map(label)})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for i in &insns {
        let label = i.target.map(|to| format!("  ; {}", label(to)));
        let bytes = hex_bytes(&i.bytes);
        outln!(
            "{:#014x}  {bytes:<29} {}{}",
            i.at,
            i.text,
            label.unwrap_or_default()
        );
    }
    Ok(())
}

/// Writes one value, the only command that changes a target.
pub(crate) fn write(ctx: &Ctx, a: &WriteArgs) -> anyhow::Result<()> {
    let ty = a.r#type;
    let p = ctx.open_live(&a.target)?;
    let at = Resolver::new(&p).resolve(&a.addr)?.at;
    let new = ty.parse(&a.value)?;
    let old = p.read_values(at, ty, 1)?[0];
    p.write_bytes(at, &new.to_bytes())?;
    if ctx.json() {
        print_json(&json!({"address": at, "old": old, "new": new}));
    } else {
        outln!("{at:#014x} {old} -> {new}");
    }
    Ok(())
}

/// Replaces bytes, also in read-only memory.
pub(crate) fn patch(ctx: &Ctx, a: &PatchArgs) -> anyhow::Result<()> {
    let p = ctx.open_live(&a.target)?;
    let at = Resolver::new(&p).resolve(&a.addr)?.at;
    Patch::new().replace_hex(at, &a.old, &a.new)?.apply(&p)?;
    if ctx.json() {
        print_json(&json!({"address": at, "old": a.old, "new": a.new}));
    } else {
        outln!("{at:#014x} {} -> {}", a.old, a.new);
    }
    Ok(())
}

/// Dumps every readable region.
pub(crate) fn dump(ctx: &Ctx, a: &DumpArgs) -> anyhow::Result<()> {
    let out = &a.out;
    let target = ctx.open(&a.target)?;
    let total = replace(out, Readers::User, |file| {
        let file = file.try_clone()?;
        with_progress(|progress| Ok(Dump::write(&target, file, &Scope::All, Some(progress))?))
    })?;
    tracing::info!("dumped {total} bytes to {}", out.display());
    Ok(())
}

/// Converts a dump file offset to an address.
pub(crate) fn offset(a: &OffsetArgs) -> anyhow::Result<()> {
    let file = a.file.display();
    let dump = Dump::open(&a.file).with_context(|| format!("opening {file}"))?;
    let at = dump.address_of(a.offset);
    let at = at.with_context(|| format!("offset {:#x} of {file} holds no memory", a.offset))?;
    outln!("{at}");
    Ok(())
}

/// Starts a session.
pub(crate) fn scan(ctx: &Ctx, a: &ScanCmd) -> anyhow::Result<()> {
    let query = a.query()?;
    let target = ctx.open(&a.target)?;
    let path = &a.cands;
    // A device such as `/dev/null` keeps nothing, so the scan is only shown.
    let mut session = match is_device(path) {
        true => Session::temporary()?,
        false => Session::open(
            open_private(path).with_context(|| format!("opening {}", path.display()))?,
        )
        .with_context(|| {
            let path = path.display();
            format!("{path} is in the way, so delete it or choose another file with -c")
        })?,
    };
    with_progress(|progress| {
        let opts = ScanOptions {
            scope: a.place.scope(),
            align: a.place.align,
            progress: Some(progress),
        };
        session.start(&target, &query, &opts)
    })?;
    report(&session, path, ctx.format)
}

/// Opens the session that `scan` left at `path`.
fn load(path: &Path, opts: &mut std::fs::OpenOptions) -> anyhow::Result<Session> {
    let reading = || format!("reading {}", path.display());
    let file: File = opts.open(path).with_context(reading)?;
    Session::open(file).with_context(reading)
}

/// Opens the session at `path` to change it.
fn load_to_change(path: &Path) -> anyhow::Result<Session> {
    load(path, File::options().read(true).write(true))
}

/// Narrows the session.
pub(crate) fn filter(ctx: &Ctx, a: &FilterCmd) -> anyhow::Result<()> {
    let cond = a.condition()?;
    let mut session = load_to_change(&a.cands)?;
    let p = ctx.sized(Process::open(session.run()?.pid)?);
    with_progress(|progress| {
        session.filter(
            &p,
            a.against(),
            |kind| cond.test(kind, &a.r#type, a.value.case()),
            Some(progress),
        )
    })?;
    report(&session, &a.cands, ctx.format)
}

/// Steps the session back.
pub(crate) fn undo(ctx: &Ctx, a: &SessionArgs) -> anyhow::Result<()> {
    let mut session = load_to_change(&a.cands)?;
    session.undo()?;
    report(&session, &a.cands, ctx.format)
}

/// Shows the session.
pub(crate) fn status(ctx: &Ctx, a: &SessionArgs) -> anyhow::Result<()> {
    let session = load(&a.cands, File::options().read(true))?;
    report(&session, &a.cands, ctx.format)
}

/// Finds a pattern.
pub(crate) fn find(ctx: &Ctx, a: &FindArgs) -> anyhow::Result<()> {
    let pattern = a.pattern()?;
    let target = ctx.open(&a.target)?;
    let hits = with_progress(|progress| {
        let opts = SearchOptions {
            scope: a.place.scope(),
            align: a.place.align.map(|align| align as u64),
            progress: Some(progress),
            ..Default::default()
        };
        mat::find(&target, &pattern, &opts)
    })?;
    let map = target.map()?;
    if ctx.json() {
        let rows: Vec<Json> = hits
            .iter()
            .map(|&at| json!({"address": at, "module": map.label(at)}))
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for &at in &hits {
        outln!("{at:#014x}  {}", map.label(at).unwrap_or_default());
    }
    tracing::info!("{} matches", hits.len());
    Ok(())
}

/// Finds a code signature.
pub(crate) fn sig(ctx: &Ctx, a: &SigArgs) -> anyhow::Result<()> {
    let how = a.resolve();
    let target = ctx.open(&a.target)?;
    let opts = SearchOptions {
        scope: Scope::Module(a.module.clone()),
        ..Default::default()
    };
    let hits = mat::find(&target, &a.pattern, &opts)?;
    let led = |&at: &Addr| match how {
        Resolve::Here => Ok((at, None)),
        how => Ok((at, Some(how.follow(&target, at)?))),
    };
    let rows: Vec<(Addr, Option<Addr>)> = hits.iter().map(led).collect::<mat::Result<_>>()?;
    let map = target.map()?;
    if ctx.json() {
        let rows: Vec<Json> = (rows.iter())
            .map(|&(at, to)| {
                json!({"address": at, "module": map.label(at),
                       "target": to, "target_module": to.and_then(|to| map.label(to))})
            })
            .collect();
        print_json(&json!(rows));
    } else {
        for &(at, to) in &rows {
            let label = |at| map.label(at).unwrap_or_default();
            match to {
                Some(to) => outln!("{}  {at:#014x} -> {to:#014x}  {}", label(at), label(to)),
                None => outln!("{}  {at:#014x}", label(at)),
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
    let target = ctx.open(&a.target)?;
    let map = target.map()?;
    let at = a.addr.resolve(&target, &map)?.at;
    let module = match a.module.as_deref() {
        Some(name) => map.module(name)?,
        None => {
            let found = map.locate(at).map(|(module, _)| module);
            found.with_context(|| format!("{at} is not inside a module, so pass --module"))?
        }
    };
    let found = with_progress(|p| mat::signatures(&target, &map, module, at, Some(p)))?;
    let name = shell_word(&module.name());
    let rows = found.iter().map(|s| {
        let flag = match s.resolve {
            Resolve::Here => String::new(),
            Resolve::Rip { field, len } => format!(" --rip {field},{len}"),
            Resolve::Abs { field } => format!(" --abs {field}"),
        };
        let command = format!("mat sig {} {name} \"{}\"{flag}", a.target, s.pattern);
        (s, command)
    });
    if ctx.json() {
        let rows: Vec<Json> = rows
            .map(|(s, command)| {
                json!({"anchor": s.anchor, "anchor_module": map.label(s.anchor),
                       "pattern": s.pattern.to_string(), "command": command})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for (s, command) in rows {
        let label = map.label(s.anchor);
        outln!(
            "{}  {}",
            label.unwrap_or_else(|| s.anchor.to_string()),
            s.pattern
        );
        outln!("  {command}");
    }
    Ok(())
}

/// Prints the values at every address when any changes.
///
/// Unresolvable pointers are reported and retried.
pub(crate) fn watch(ctx: &Ctx, a: &WatchArgs) -> anyhow::Result<()> {
    let (exprs, ty, count) = (&a.addr, a.r#type, a.count);
    let mut target = Resolver::new(ctx.open_live(&a.target)?);
    let mut last = Vec::new();
    loop {
        if !target.mem().is_running() {
            bail!("process {} ended", target.mem().pid());
        }
        let mut cells = Vec::with_capacity(exprs.len());
        for e in exprs {
            let at = target.resolve(e).map(|to| to.at);
            cells.push(
                match at.and_then(|at| target.mem().read_values(at, ty, count)) {
                    Ok(values) => Ok(values),
                    Err(err) if err.is_fatal() => return Err(err.into()),
                    Err(err) => Err(err.to_string()),
                },
            );
        }
        // Comparing text means NaN doesn't count as a change.
        let text: Vec<String> = (cells.iter())
            .map(|c| match c {
                Ok(values) => joined(values),
                Err(e) => format!("({e})"),
            })
            .collect();
        if text != last {
            if ctx.json() {
                let rows: Vec<Json> = (exprs.iter().zip(&cells))
                    .map(|(e, c)| match c {
                        Ok(values) => json!({"address": e.to_string(), "values": values}),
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
    let target = ctx.open(&a.target)?;
    let map = target.map()?;
    let at = a.addr.resolve(&target, &map)?.at;
    let found = with_progress(|progress| {
        let opts = SearchOptions {
            scope: a.regions.scope(),
            progress: Some(progress),
            ..Default::default()
        };
        mat::refs(&target, at, a.max_offset, &opts)
    })?;
    let mut hits: Vec<_> = (found.into_iter())
        .map(|(from, to)| (map.label(from), from, to))
        .collect();
    hits.sort_by_key(|(label, from, _)| (label.is_none(), *from));
    if ctx.json() {
        let rows: Vec<Json> = (hits.iter())
            .map(|(label, from, to)| {
                json!({"location": from, "pointer": to,
                       "offset": Addr::new(at - *to), "module": label})
            })
            .collect();
        print_json(&json!(rows));
        return Ok(());
    }
    for (label, from, to) in &hits {
        let label = label.as_deref().unwrap_or("");
        outln!("{from:#014x} -> {to:#014x} +{:#x}  {label}", at - *to);
    }
    let statics = hits.iter().filter(|(label, ..)| label.is_some()).count();
    tracing::info!("{} pointers ({statics} static)", hits.len());
    Ok(())
}

/// Lists the objects of a class.
pub(crate) fn objects(ctx: &Ctx, a: &ObjectsArgs) -> anyhow::Result<()> {
    let target = ctx.open(&a.target)?;
    let map = target.map()?;
    let found = with_progress(|progress| {
        let opts = SearchOptions {
            progress: Some(progress),
            ..Default::default()
        };
        mat::objects(&target, &map, &a.class.assembly, &a.class.name, &opts)
    })?;
    if ctx.json() {
        print_json(&json!(found));
        return Ok(());
    }
    for at in &found {
        outln!("{at:#014x}");
    }
    tracing::info!("{} objects", found.len());
    Ok(())
}

/// Finds pointer chains to an address, or re-checks saved ones.
pub(crate) fn ptrscan(ctx: &Ctx, a: &PtrscanArgs) -> anyhow::Result<()> {
    let target = ctx.open(&a.target)?;
    let at = Resolver::new(&target).resolve(&a.addr)?.at;
    if a.verify {
        return save_chains(ctx, &verify_chains(&target, at, &a.out)?, &a.out);
    }
    let mut others = Vec::new();
    for (other, addr) in a.others()? {
        let other = ctx.open(&other)?;
        let at = Resolver::new(&other).resolve(&addr)?.at;
        others.push((other, at));
    }
    let chains = with_progress(|progress| {
        let search = ChainSearch {
            depth: a.depth,
            max_offset: a.max_offset,
            limit: a.limit,
            scope: a.regions.scope(),
            progress: Some(progress),
            ..ChainSearch::new(at)
        };
        let search = (others.iter()).fold(search, |search, (other, at)| search.also(other, *at));
        search.run(&target)
    })?;
    tracing::info!("{} chains to {at}", chains.len());
    save_chains(ctx, &chains, &a.out)
}

/// Returns the chains saved in `out` that still lead to `at`.
fn verify_chains(mem: &impl Memory, at: Addr, out: &Path) -> anyhow::Result<Vec<Expr>> {
    let text =
        std::fs::read_to_string(out).with_context(|| format!("reading {}", out.display()))?;
    let saved = text
        .lines()
        .map(Expr::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let before = saved.len();
    let kept = mat::verify_chains(mem, &saved, at)?;
    if kept.is_empty() {
        bail!(
            "none of the {before} chains lead to {at}, {} left unchanged",
            out.display()
        );
    }
    tracing::info!("{} of {before} chains still lead to {at}", kept.len());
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
    let target = ctx.open(&a.target)?;
    let resolved = Resolver::new(&target).resolve(&a.addr)?;
    let at = resolved.at;
    let path: Vec<Addr> = resolved.reads.into_iter().chain([at]).collect();
    let values = target.read_values(at, a.r#type, a.count)?;
    if ctx.json() {
        print_json(&json!({"path": path, "address": at, "values": values}));
        return Ok(());
    }
    for (i, at) in path.iter().enumerate() {
        outln!("{}{at:#014x}", if i == 0 { "" } else { "-> " });
    }
    outln!("{}", joined(&values));
    Ok(())
}

/// Prints a shell completion script.
pub(crate) fn completions(a: &CompletionsArgs) {
    clap_complete::generate(a.shell, &mut Cli::command(), "mat", &mut std::io::stdout());
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use clap::Parser;

    /// Settings for a command run without flags.
    const PLAIN: Ctx = Ctx {
        format: Format::Text,
        width: None,
    };

    /// Runs `mat` with `args` on this process.
    fn run(args: &[&str]) -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(["mat"].iter().chain(args))?;
        crate::run(&PLAIN, &cli.cmd)
    }

    /// A folder of its own for one test.
    fn folder(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("mat-cli-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    static PATCHED: AtomicU32 = AtomicU32::new(u32::from_le_bytes([1, 2, 3, 4]));

    #[test]
    fn a_patch_replaces_the_old_bytes_and_nothing_else() {
        let at = format!("{:#x}", PATCHED.as_ptr() as usize);
        let me = std::process::id().to_string();
        let held = || PATCHED.load(Ordering::SeqCst).to_le_bytes();
        let patched = run(&["patch", &me, &at, "02 02", "09 09"]);
        // Windows has no such write, and there the old bytes are checked first as well.
        assert!(patched.is_err() && held() == [1, 2, 3, 4]);
        let patched = run(&["patch", &me, &at, "01 02", "09 08"]);
        if cfg!(target_os = "linux") {
            patched.unwrap();
            assert_eq!(held(), [9, 8, 3, 4]);
            run(&["patch", &me, &at, "09 08", "01 02"]).unwrap();
        }
        assert_eq!(held(), [1, 2, 3, 4]);
    }

    static SCANNED: AtomicU32 = AtomicU32::new(0x3a7c_91d5);

    #[test]
    fn a_session_is_narrowed_undone_and_kept_when_a_scan_fails() {
        let dir = folder("session");
        let path = dir.join("scan.mat");
        let (file, me) = (path.to_str().unwrap(), std::process::id().to_string());
        let len = || load_to_change(&path).unwrap().len();
        let value = SCANNED.load(Ordering::SeqCst);
        let scan = ["scan", &me, "-t", "any", "-c", file, "eq"];
        run(&[&scan[..], &[&value.to_string()]].concat()).unwrap();
        let first = len();
        assert!(first > 0);
        // An alignment that does not divide a page is refused.
        assert!(run(&["scan", &me, "--align", "3", "-c", file, "unknown"]).is_err());
        assert_eq!(len(), first);
        SCANNED.store(value - 1, Ordering::SeqCst);
        run(&["filter", "-c", file, "decreased", "--first"]).unwrap();
        let hits = load_to_change(&path).unwrap().page(0, 100).unwrap();
        let at = Addr::from(SCANNED.as_ptr() as usize);
        assert!(hits.iter().any(|hit| hit.at == at));
        run(&["status", "-c", file]).unwrap();
        run(&["undo", "-c", file]).unwrap();
        assert_eq!(len(), first);
        assert!(run(&["undo", "-c", file]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_is_no_session_is_left_alone() {
        let dir = folder("foreign");
        let path = dir.join("notes.txt");
        std::fs::write(&path, "my notes").unwrap();
        let (file, me) = (path.to_str().unwrap(), std::process::id().to_string());
        let refused = run(&["scan", &me, "-c", file, "eq", "1"]).unwrap_err();
        let left = std::fs::read(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(refused.to_string().contains("in the way"), "{refused}");
        assert_eq!(left, b"my notes");
    }

    #[test]
    fn a_dump_is_read_like_the_process_but_not_written() {
        let dir = folder("dump");
        let path = dir.join("dump.bin");
        let (file, me) = (path.to_str().unwrap(), std::process::id().to_string());
        // The page with the value is enough, and a dump of everything here takes long.
        let p = Process::open(me.parse().unwrap()).unwrap();
        let at = Addr::from(SCANNED.as_ptr() as usize);
        let page = Scope::Range(at..at + 4);
        Dump::write(&p, File::create_new(&path).unwrap(), &page, None).unwrap();
        let (dump, at) = (format!("@{file}"), at.to_string());
        run(&["read", &dump, &at, "-t", "u32"]).unwrap();
        run(&["modules", &dump]).unwrap();
        run(&["inspect", &dump, &at, &at, "-n", "8"]).unwrap();
        for changing in [
            vec!["write", &dump, &at, "1"],
            vec!["watch", &dump, &at, &at],
            vec!["patch", &dump, &at, "00", "01"],
        ] {
            let refused = run(&changing).unwrap_err().to_string();
            assert!(refused.contains("needs a running process"), "{refused}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn a_scan_that_goes_to_a_device_is_only_shown() {
        let dir = folder("device");
        // A link, because only root could show what happens to the device itself.
        let path = dir.join("scan.mat");
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        let (file, me) = (path.to_str().unwrap(), std::process::id().to_string());
        let scanned = run(&["scan", &me, "-c", file, "eq", "12345.678"]);
        let (is_link, files) = (path.is_symlink(), std::fs::read_dir(&dir).unwrap().count());
        std::fs::remove_dir_all(&dir).unwrap();
        scanned.unwrap();
        assert!(is_link && files == 1);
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
