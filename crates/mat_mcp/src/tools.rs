//! The MCP tools: one schema and one handler per tool. None of them writes to a target.

use std::sync::Arc;

use anyhow::{Context, bail};
use mat::{
    Cond, Expr, Guess, Process, Progress, ScanOptions, Scope, Value, ValueType, module_label,
};

use crate::search::{Search, Step};
use serde_json::{Value as Json, json};

/// Most target memory one call returns, in bytes.
pub const READ_CAP: usize = 4096;
const PAGE_DEFAULT: usize = 50;
const PAGE_MAX: usize = 1000;

/// State kept between calls.
#[derive(Default)]
pub struct Tools {
    search: Search,
}

/// Every tool's definition, in a fixed order.
pub fn list() -> Vec<Json> {
    vec![
        tool(
            "list_processes",
            "List running processes (pid, name, exe), optionally only those a name matches as a target would.",
            json!({"name": {"type": "string", "description": "Process name to match"}, "offset": offset(), "limit": limit()}),
            &[],
        ),
        tool(
            "list_modules",
            "List the modules loaded in a process with base address and size, plus its pointer size.",
            json!({"target": target(), "offset": offset(), "limit": limit()}),
            &["target"],
        ),
        tool(
            "list_regions",
            "List a process's readable memory regions with permissions and mapped file.",
            json!({"target": target(), "writable_only": {"type": "boolean"}, "offset": offset(), "limit": limit()}),
            &["target"],
        ),
        tool(
            "read_memory",
            "Hex-dump bytes at an address, with ?? for unreadable bytes.",
            json!({"target": target(), "address": addr(), "length": bytes(256)}),
            &["target", "address"],
        ),
        tool(
            "read_values",
            "Read typed values at one or more addresses.",
            json!({"target": target(), "addresses": {"type": "array", "items": addr()}, "type": kind(),
                   "count": {"type": "integer", "description": "Consecutive values at each address, default 1"}}),
            &["target", "addresses"],
        ),
        tool(
            "resolve",
            "Evaluate an address expression and list every pointer it follows.",
            json!({"target": target(), "address": addr()}),
            &["target", "address"],
        ),
        tool(
            "inspect",
            "Guess what each pointer-sized slot at an address holds (pointer, floats, integers or text), to explore a struct.",
            json!({"target": target(), "address": addr(), "length": bytes(256)}),
            &["target", "address"],
        ),
        tool(
            "scan_start",
            "Start a scan of a process for values of a type: eq or range for a value you can see, unknown to snapshot memory for one you can't. Replaces the current scan.",
            json!({"target": target(), "type": kind(),
                   "condition": {"type": "string", "enum": ["eq", "range", "unknown"]},
                   "value": value(), "min": value(), "max": value(),
                   "tolerance": {"type": "number", "description": "Match floats within this distance for eq"},
                   "scope": {"type": "string", "enum": ["writable", "all"], "description": "Regions to scan, default writable"},
                   "module": {"type": "string", "description": "Scan only this module's image"},
                   "align": {"type": "integer", "description": "Bytes between candidates, default the value size"}}),
            &["target", "condition"],
        ),
        tool(
            "scan_filter",
            "Keep the scan's candidates that match a condition now. ne, gt and lt compare with value, changed, unchanged, increased, decreased and delta with the last step.",
            json!({"condition": {"type": "string", "enum": ["eq", "ne", "gt", "lt", "range", "changed", "unchanged", "increased", "decreased", "delta"]},
                   "value": value(), "min": value(), "max": value(),
                   "tolerance": {"type": "number", "description": "Match floats within this distance for eq"}}),
            &["condition"],
        ),
        tool(
            "scan_undo",
            "Step the scan back to before its last filter (five steps are kept).",
            json!({}),
            &[],
        ),
        tool(
            "scan_results",
            "A page of the scan's candidates with their saved and current values, or only the count while the scan is still a snapshot.",
            json!({"offset": offset(), "limit": limit()}),
            &[],
        ),
    ]
}

/// Whether a tool named `name` exists.
pub fn exists(name: &str) -> bool {
    list().iter().any(|t| t["name"] == name)
}

fn tool(name: &str, description: &str, props: Json, required: &[&str]) -> Json {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": props, "required": required},
        "annotations": {"readOnlyHint": true, "openWorldHint": false},
    })
}

fn target() -> Json {
    json!({"type": "string", "description": "Process id or process name"})
}

fn addr() -> Json {
    json!({"type": "string", "description": "Address expression: 0x7f00, module.dll+0x10, [x] reads the pointer at x"})
}

fn kind() -> Json {
    json!({"type": "string", "enum": ValueType::ALL.map(ValueType::name), "description": "Value type, default f32"})
}

fn value() -> Json {
    json!({"type": ["number", "string"], "description": "A number, or a string for hex (0x10) or exact 64-bit values"})
}

fn offset() -> Json {
    json!({"type": "integer", "description": "Entries to skip, default 0"})
}

fn limit() -> Json {
    json!({"type": "integer", "description": "Entries to return, default 50, at most 1000"})
}

fn bytes(default: usize) -> Json {
    json!({"type": "integer", "description": format!("Bytes, default {default}, at most {READ_CAP}")})
}

impl Tools {
    /// Runs tool `name`. Long operations count into `progress`, which a client can cancel.
    pub fn call(
        &mut self,
        name: &str,
        args: &Json,
        progress: &Arc<Progress>,
    ) -> anyhow::Result<Json> {
        match name {
            "list_processes" => list_processes(args),
            "list_modules" => list_modules(args),
            "list_regions" => list_regions(args),
            "read_memory" => read_memory(args),
            "read_values" => read_values(args),
            "resolve" => resolve(args),
            "inspect" => inspect(args),
            "scan_start" => {
                let p = open(args)?;
                let ty = value_type(args)?;
                let opts = ScanOptions {
                    scope: match (args["module"].as_str(), args["scope"].as_str()) {
                        (Some(m), _) => Scope::Module(m.to_owned()),
                        (None, Some("all")) => Scope::All,
                        _ => Scope::Writable,
                    },
                    align: args["align"].as_u64().map(|a| a as usize),
                    progress: Some(Arc::clone(progress)),
                    ..Default::default()
                };
                let cond = condition(args, ty, true)?;
                step_json(self.search.start(&p, ty, cond, &opts)?)
            }
            "scan_filter" => {
                let ty = self.search.current()?.ty;
                let cond = condition(args, ty, false)?.context("a filter needs a condition")?;
                step_json(self.search.filter(&cond, progress)?)
            }
            "scan_undo" => step_json(self.search.undo()?),
            "scan_results" => scan_results(self.search.current()?, args),
            _ => bail!("no tool {name}"),
        }
    }
}

fn text<'a>(args: &'a Json, key: &str) -> anyhow::Result<&'a str> {
    args[key]
        .as_str()
        .with_context(|| format!("`{key}` must be a string"))
}

/// A non-negative integer, as a JSON number or a decimal or 0x string.
fn number(args: &Json, key: &str, default: usize) -> anyhow::Result<usize> {
    let bad = || format!("`{key}` must be a non-negative integer");
    match &args[key] {
        Json::Null => Ok(default),
        Json::Number(n) => Ok(n.as_u64().with_context(bad)? as usize),
        Json::String(s) => Ok(match s.strip_prefix("0x") {
            Some(h) => usize::from_str_radix(h, 16),
            None => s.parse(),
        }
        .with_context(bad)?),
        _ => bail!(bad()),
    }
}

fn open(args: &Json) -> anyhow::Result<Process> {
    let target = text(args, "target")?;
    Ok(match target.parse::<i32>() {
        Ok(pid) => Process::open(pid)?,
        Err(_) => Process::find(target)?,
    })
}

fn expr(s: &str) -> anyhow::Result<Expr> {
    Ok(Expr::parse(s)?)
}

/// The address `args[key]` resolves to.
fn address(p: &Process, args: &Json, key: &str) -> anyhow::Result<usize> {
    Ok(*p.resolve(&expr(text(args, key)?)?)?.last().unwrap())
}

fn value_type(args: &Json) -> anyhow::Result<ValueType> {
    match &args["type"] {
        Json::Null => Ok(ValueType::F32),
        t => Ok(t.as_str().context("`type` must be a string")?.parse()?),
    }
}

/// `offset` and `limit`, with the limit capped.
fn page(args: &Json) -> anyhow::Result<(usize, usize)> {
    let limit = number(args, "limit", PAGE_DEFAULT)?;
    if limit > PAGE_MAX {
        bail!("`limit` is at most {PAGE_MAX}");
    }
    Ok((number(args, "offset", 0)?, limit))
}

/// Fails when a call would return more than [`READ_CAP`] bytes of target memory.
fn capped(bytes: usize) -> anyhow::Result<()> {
    if bytes > READ_CAP {
        bail!(
            "a call returns at most {READ_CAP} bytes of target memory, not {bytes}; ask for less"
        );
    }
    Ok(())
}

pub fn hex(a: usize) -> String {
    format!("{a:#x}")
}

/// A JSON number where it fits, else a string (NaN, inf).
pub fn value_json(v: &Value) -> Json {
    serde_json::from_str(&v.to_string()).unwrap_or_else(|_| json!(v.to_string()))
}

/// Fails on errors that mean the whole process is out of reach.
fn fatal(e: anyhow::Error) -> anyhow::Result<String> {
    match e.downcast_ref::<mat::Error>() {
        Some(m) if m.is_fatal() => Err(e),
        _ => Ok(format!("{e:#}")),
    }
}

fn list_processes(args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let name = args["name"].as_str();
    let all = mat::processes()?;
    let matched: Vec<_> = all
        .iter()
        .filter(|p| name.is_none_or(|n| p.is_named(n)))
        .collect();
    // command lines are left out, because they can hold secrets
    let rows: Vec<Json> = (matched.iter().skip(offset).take(limit))
        .map(|p| json!({"pid": p.pid, "name": p.name, "exe": p.exe}))
        .collect();
    Ok(json!({"total": matched.len(), "processes": rows}))
}

fn list_modules(args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let p = open(args)?;
    let mods = p.modules()?;
    let rows: Vec<Json> = (mods.iter().skip(offset).take(limit))
        .map(|m| json!({"name": m.name(), "base": hex(m.base), "size": m.end - m.base, "path": m.path}))
        .collect();
    Ok(json!({"ptr_size": p.ptr_size(), "total": mods.len(), "modules": rows}))
}

fn list_regions(args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let writable = args["writable_only"].as_bool().unwrap_or(false);
    let regions: Vec<_> = (open(args)?.readable_regions()?.into_iter())
        .filter(|r| !writable || r.writable)
        .collect();
    let flag = |on, c| if on { c } else { '-' };
    let rows: Vec<Json> = (regions.iter().skip(offset).take(limit))
        .map(|r| {
            let perms: String = [flag(r.readable, 'r'), flag(r.writable, 'w'), flag(r.executable, 'x')]
                .into_iter()
                .collect();
            json!({"start": hex(r.start), "end": hex(r.end), "size": r.end - r.start, "perms": perms, "name": r.name})
        })
        .collect();
    Ok(json!({"total": regions.len(), "regions": rows}))
}

fn read_memory(args: &Json) -> anyhow::Result<Json> {
    let len = number(args, "length", 256)?;
    capped(len)?;
    let p = open(args)?;
    let at = address(&p, args, "address")?;
    let (bytes, runs) = p.read_runs(at, len)?;
    let readable = |i: usize| runs.iter().any(|&(a, b)| (a..b).contains(&i));
    let rows: Vec<String> = (bytes.chunks(16).enumerate())
        .map(|(row, chunk)| {
            let cells: Vec<String> = (chunk.iter().enumerate())
                .map(|(i, b)| match readable(row * 16 + i) {
                    true => format!("{b:02x}"),
                    false => "??".into(),
                })
                .collect();
            format!("{:#x}  {}", at + row * 16, cells.join(" "))
        })
        .collect();
    Ok(json!({"address": hex(at), "rows": rows}))
}

fn read_values(args: &Json) -> anyhow::Result<Json> {
    let ty = value_type(args)?;
    let count = number(args, "count", 1)?.max(1);
    let exprs: Vec<&str> = (args["addresses"].as_array())
        .context("`addresses` must be an array of address expressions")?
        .iter()
        .map(|a| a.as_str().context("each address must be a string"))
        .collect::<anyhow::Result<_>>()?;
    capped(exprs.len() * count * ty.size())?;
    let p = open(args)?;
    let mut mods = Vec::new();
    let mut rows = Vec::with_capacity(exprs.len());
    for e in &exprs {
        let read = expr(e)
            .and_then(|x| Ok(*p.resolve_cached(&mut mods, &x)?.last().unwrap()))
            .and_then(|at| {
                let want = count * ty.size();
                let bytes = p.read_bytes(at, want)?;
                if bytes.len() < want {
                    bail!("{at:#x}: only {} of {want} bytes readable", bytes.len());
                }
                let vals: Vec<Json> = (bytes.chunks_exact(ty.size()))
                    .map(|b| value_json(&ty.decode(b)))
                    .collect();
                Ok(json!({"address": e, "at": hex(at), "values": vals}))
            });
        rows.push(match read {
            Ok(row) => row,
            Err(err) => json!({"address": e, "error": fatal(err)?}),
        });
    }
    Ok(json!({"type": ty.name(), "results": rows}))
}

fn resolve(args: &Json) -> anyhow::Result<Json> {
    let p = open(args)?;
    let path = p.resolve(&expr(text(args, "address")?)?)?;
    let at = *path.last().unwrap();
    let mods = p.modules()?;
    let path: Vec<String> = path.iter().map(|&a| hex(a)).collect();
    Ok(json!({"path": path, "address": hex(at), "label": module_label(&mods, at)}))
}

fn inspect(args: &Json) -> anyhow::Result<Json> {
    let len = number(args, "length", 256)?;
    capped(len)?;
    let p = open(args)?;
    let at = address(&p, args, "address")?;
    let mods = p.modules()?;
    let (bytes, guesses) = p.inspect(at, len)?;
    let size = p.ptr_size();
    let slots: Vec<Json> = (guesses.iter().enumerate())
        .map(|(i, &g)| {
            let slot = &bytes[i * size..(i + 1) * size];
            let cells: Vec<String> = match g {
                Guess::Unreadable => vec!["??".into(); size],
                _ => slot.iter().map(|b| format!("{b:02x}")).collect(),
            };
            json!({"offset": i * size, "bytes": cells.join(" "), "guess": g.describe(slot, &mods)})
        })
        .collect();
    Ok(json!({"address": hex(at), "slots": slots}))
}

/// A value argument as text for [`ValueType::parse`].
fn value_text(args: &Json, key: &str) -> anyhow::Result<String> {
    match &args[key] {
        Json::Number(n) => Ok(n.to_string()),
        Json::String(s) => Ok(s.clone()),
        _ => bail!("`{key}` must be a number or a string"),
    }
}

/// The condition in `args`. A first scan takes eq, range or unknown (`None`), a filter any other.
fn condition(args: &Json, ty: ValueType, first: bool) -> anyhow::Result<Option<Cond>> {
    let name = text(args, "condition")?;
    let v = |key| -> anyhow::Result<Value> { Ok(ty.parse(&value_text(args, key)?)?) };
    let tolerance = args["tolerance"].as_f64();
    Ok(Some(match name {
        "eq" => Cond::near(ty, &value_text(args, "value")?, tolerance)?,
        "range" => Cond::Range {
            min: v("min")?,
            max: v("max")?,
        },
        "unknown" if first => return Ok(None),
        "ne" if !first => Cond::Ne(v("value")?),
        "gt" if !first => Cond::Gt(v("value")?),
        "lt" if !first => Cond::Lt(v("value")?),
        "changed" if !first => Cond::Changed,
        "unchanged" if !first => Cond::Unchanged,
        "increased" if !first => Cond::Increased,
        "decreased" if !first => Cond::Decreased,
        "delta" if !first => Cond::Delta(ty.parse_wrapping(&value_text(args, "value")?)?),
        _ => bail!(
            "{name} is not a condition for {}",
            if first { "scan_start" } else { "scan_filter" }
        ),
    }))
}

/// A scan step: its count and first candidates.
fn step_json(s: &Step) -> anyhow::Result<Json> {
    let shown: Vec<Json> = (s.cands.iter().take(PAGE_DEFAULT))
        .map(|(a, v)| json!({"address": hex(*a), "value": value_json(v)}))
        .collect();
    Ok(
        json!({"pid": s.pid, "type": s.ty.name(), "count": s.count()?,
              "snapshot": s.is_snapshot(), "candidates": shown}),
    )
}

fn scan_results(s: &Step, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    if s.is_snapshot() {
        return Ok(json!({"count": s.count()?, "snapshot": true, "candidates": []}));
    }
    let rows = &s.cands[offset.min(s.cands.len())..(offset + limit).min(s.cands.len())];
    capped(rows.len() * s.ty.size() * 2)?;
    let addrs: Vec<usize> = rows.iter().map(|&(a, _)| a).collect();
    let now = Process::open(s.pid)?.read_values(&addrs, s.ty)?;
    let rows: Vec<Json> = (rows.iter().zip(now))
        .map(|(&(a, saved), now)| {
            json!({"address": hex(a), "saved": value_json(&saved), "now": now.as_ref().map(value_json)})
        })
        .collect();
    Ok(json!({"count": s.cands.len(), "snapshot": false, "candidates": rows}))
}
