//! The MCP tools, with one schema and one handler per tool.
//!
//! None of them writes to a target.

use std::borrow::Cow;
use std::sync::Arc;

use anyhow::{Context, bail};
use mat::{
    Cond, Expr, Guess, MAX_INSN_LEN, Module, Pattern, Process, Progress, PtrScanOptions, Resolve,
    ScanOptions, Scope, Value, ValueType, hex, module_label, parse_number,
};
use serde_json::{Value as Json, json};

use crate::allow::Allow;
use crate::search::{Search, Step};

/// Most target memory one call returns, in bytes.
// One page is enough to explore a struct while keeping a model's context small.
pub(crate) const READ_CAP: usize = 4096;
/// Entries a list returns when no limit is given.
const PAGE_DEFAULT: usize = 50;
/// Most entries a list returns.
const PAGE_MAX: usize = 1000;
/// Bytes per row of `read_memory`.
const ROW: usize = 16;
/// The default range `find_refs` looks below an address.
// One page covers the fields of most structs.
const REFS_MAX_OFFSET: usize = 0x1000;
/// The default instruction count of `disassemble`.
const DISASM_COUNT: usize = 20;
/// The default length of `read_memory` and `inspect`.
const READ_DEFAULT: usize = 256;

/// Which tool a condition is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// `scan_start`, which takes eq, range or unknown.
    Start,
    /// `scan_filter`, which takes every condition but unknown.
    Filter,
}

/// State kept between calls.
pub(crate) struct Tools {
    allow: Allow,
    search: Search,
    /// Chains from the last pointer_scan, for pointer_verify.
    chains: Vec<Expr>,
}

/// Returns every tool's definition, in a fixed order.
pub(crate) fn list() -> Vec<Json> {
    [read_tools(), scan_tools(), pointer_tools(), code_tools()].concat()
}

/// Returns the tools that list and read memory.
fn read_tools() -> Vec<Json> {
    vec![
        tool(
            "list_processes",
            "List the running processes the user allowed you to read (pid, name, exe), optionally only those a name matches as a target would.",
            &json!({"name": {"type": "string", "description": "Process name to match"}, "offset": offset(), "limit": limit()}),
            &[],
        ),
        tool(
            "list_modules",
            "List the modules loaded in a process with base address and size, plus its pointer size.",
            &json!({"target": target(), "offset": offset(), "limit": limit()}),
            &["target"],
        ),
        tool(
            "list_regions",
            "List a process's readable memory regions with permissions and mapped file.",
            &json!({"target": target(), "writable_only": {"type": "boolean"}, "offset": offset(), "limit": limit()}),
            &["target"],
        ),
        tool(
            "read_memory",
            "Hex-dump bytes at an address, with ?? for unreadable bytes.",
            &json!({"target": target(), "address": addr(), "length": bytes(READ_DEFAULT)}),
            &["target", "address"],
        ),
        tool(
            "read_values",
            "Read typed values at one or more addresses.",
            &json!({"target": target(), "addresses": {"type": "array", "items": addr()}, "type": kind(),
                   "count": {"type": "integer", "description": "Consecutive values at each address, default 1"}}),
            &["target", "addresses"],
        ),
        tool(
            "resolve",
            "Evaluate an address expression and list every pointer it follows.",
            &json!({"target": target(), "address": addr()}),
            &["target", "address"],
        ),
        tool(
            "inspect",
            "Guess what each pointer-sized slot at an address holds (pointer, floats, integers or text), to explore a struct.",
            &json!({"target": target(), "address": addr(), "length": bytes(READ_DEFAULT)}),
            &["target", "address"],
        ),
    ]
}

/// Returns the tools that scan for values.
fn scan_tools() -> Vec<Json> {
    vec![
        tool(
            "scan_start",
            "Start a scan of a process for values of a type: eq or range for a value you can see, unknown to snapshot memory for one you can't. Replaces the current scan.",
            &json!({"target": target(), "type": kind(),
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
            &json!({"condition": {"type": "string", "enum": ["eq", "ne", "gt", "lt", "range", "changed", "unchanged", "increased", "decreased", "delta"]},
                   "value": value(), "min": value(), "max": value(),
                   "tolerance": {"type": "number", "description": "Match floats within this distance for eq"}}),
            &["condition"],
        ),
        tool(
            "scan_undo",
            "Step the scan back to before its last filter (five steps are kept).",
            &json!({}),
            &[],
        ),
        tool(
            "scan_results",
            "A page of the scan's candidates with their saved and current values, or only the count while the scan is still a snapshot.",
            &json!({"offset": offset(), "limit": limit()}),
            &[],
        ),
        tool(
            "find",
            "Find a byte pattern (hex with ?? wildcards), UTF-8 or UTF-16 text in a process. With a module it is a code signature, and rip or abs resolve the address each match leads to.",
            &json!({"target": target(), "pattern": {"type": "string"},
                   "kind": {"type": "string", "enum": ["hex", "text", "utf16"], "description": "Default hex"},
                   "module": {"type": "string", "description": "Search only this module's image"},
                   "scope": scope(), "align": {"type": "integer"},
                   "rip": {"type": "array", "items": {"type": "integer"}, "description": "[displacement offset, instruction length] of a RIP-relative operand"},
                   "abs": {"type": "integer", "description": "Offset of an absolute address, as wide as a pointer"},
                   "offset": offset(), "limit": limit()}),
            &["target", "pattern"],
        ),
    ]
}

/// Returns the tools that follow pointers.
fn pointer_tools() -> Vec<Json> {
    vec![
        tool(
            "find_refs",
            "Find pointers to the bytes up to max_offset before an address, static ones (inside a module) first.",
            &json!({"target": target(), "address": addr(), "max_offset": {"type": "integer", "description": "Default 0x1000"},
                   "scope": scope(), "offset": offset(), "limit": limit()}),
            &["target", "address"],
        ),
        tool(
            "pointer_scan",
            "Find pointer chains from static addresses to an address. Keeps every chain for pointer_verify and returns a page of them, shortest first.",
            &json!({"target": target(), "address": addr(),
                   "depth": {"type": "integer", "description": "Most pointers to follow, default 4"},
                   "max_offset": {"type": "integer", "description": "Largest offset after each pointer, default 0x1000"},
                   "max_chains": {"type": "integer", "description": "Stop after this many chains, default 10000"},
                   "scope": scope(), "offset": offset(), "limit": limit()}),
            &["target", "address"],
        ),
        tool(
            "pointer_verify",
            "Keep only the chains that still lead to an address, for example after restarting the program and finding the value again. Checks the chains kept from pointer_scan, or the given ones. When none leads there, the kept chains stay as they were.",
            &json!({"target": target(), "address": addr(),
                   "chains": {"type": "array", "items": addr()}, "offset": offset(), "limit": limit()}),
            &["target", "address"],
        ),
    ]
}

/// Returns the tools that read code.
fn code_tools() -> Vec<Json> {
    vec![
        tool(
            "disassemble",
            "Disassemble x86 instructions at an address, with branch and data targets labelled module+offset.",
            &json!({"target": target(), "address": addr(),
                   "count": {"type": "integer", "description": "Instructions, default 20, at most 273 (4096 bytes)"}}),
            &["target", "address"],
        ),
        tool(
            "find_code_refs",
            "Find the instructions in a module's code that name an address, such as a pointer chain's static root, with the rip or abs field that holds it.",
            &json!({"target": target(), "address": addr(),
                   "module": {"type": "string", "description": "Module whose code to search, default the module containing the address"},
                   "offset": offset(), "limit": limit()}),
            &["target", "address"],
        ),
        tool(
            "make_signature",
            "Make verified code signatures: one at a code address, or for a static up to three at the code that names it. Each comes with the module and the rip or abs to pass to find so the address is found again after a rebuild.",
            &json!({"target": target(), "address": addr(),
                   "module": {"type": "string", "description": "Module whose code to search, default the module containing the address"}}),
            &["target", "address"],
        ),
    ]
}

/// Builds one read-only tool definition.
fn tool(name: &str, description: &str, props: &Json, required: &[&str]) -> Json {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": props, "required": required},
        "annotations": {"readOnlyHint": true, "openWorldHint": false},
    })
}

/// Returns the schema of a target argument.
fn target() -> Json {
    json!({"type": "string", "description": "Process id or process name, of a process the user allowed"})
}

/// Returns the schema of an address argument.
fn addr() -> Json {
    json!({"type": "string", "description": "Address expression: 0x7f00, module.dll+0x10, \"my module.dll\"+0x10 for a name with spaces, [x] reads the pointer at x"})
}

/// Returns the schema of a value type argument.
fn kind() -> Json {
    json!({"type": "string", "enum": ValueType::ALL.map(ValueType::name), "description": "Value type, default f32"})
}

/// Returns the schema of a value argument.
fn value() -> Json {
    json!({"type": ["number", "string"], "description": "A number, or a string for hex (0x10) or exact 64-bit values"})
}

/// Returns the schema of a scope argument.
fn scope() -> Json {
    json!({"type": "string", "enum": ["writable", "all"], "description": "Regions to search, default writable"})
}

/// Returns the schema of a list's offset argument.
fn offset() -> Json {
    json!({"type": "integer", "description": "Entries to skip, default 0"})
}

/// Returns the schema of a list's limit argument.
fn limit() -> Json {
    json!({"type": "integer", "description": "Entries to return, default 50, at most 1000"})
}

/// Returns the schema of a length argument.
fn bytes(default: usize) -> Json {
    json!({"type": "integer", "description": format!("Bytes, default {default}, at most {READ_CAP}")})
}

impl Tools {
    /// Starts without a scan, for a client that may read what `allow` names.
    pub(crate) fn new(allow: Allow) -> Self {
        Tools {
            allow,
            search: Search::default(),
            chains: Vec::new(),
        }
    }

    /// Runs tool `name`, or gives `None` when there is no such tool.
    ///
    /// Long operations count into `progress`, which a client can cancel.
    pub(crate) fn call(
        &mut self,
        name: &str,
        args: &Json,
        progress: &Arc<Progress>,
    ) -> Option<anyhow::Result<Json>> {
        let allow = &self.allow;
        Some(match name {
            "list_processes" => list_processes(allow, args),
            "list_modules" => list_modules(allow, args),
            "list_regions" => list_regions(allow, args),
            "read_memory" => read_memory(allow, args),
            "read_values" => read_values(allow, args),
            "resolve" => resolve(allow, args),
            "inspect" => inspect(allow, args),
            "scan_start" => self.scan_start(args, progress),
            "scan_filter" => self.scan_filter(args, progress),
            "scan_undo" => self.search.undo().and_then(step_json),
            "scan_results" => (self.search.current()).and_then(|s| scan_results(s, args)),
            "find" => find(allow, args, progress),
            "find_refs" => find_refs(allow, args, progress),
            "pointer_scan" => self.pointer_scan(args, progress),
            "pointer_verify" => self.pointer_verify(args, progress),
            "disassemble" => disassemble(allow, args),
            "find_code_refs" => find_code_refs(allow, args, progress),
            "make_signature" => make_signature(allow, args, progress),
            #[cfg(test)]
            "panic" => panic!("a bug in a tool"),
            _ => return None,
        })
    }

    fn scan_start(&mut self, args: &Json, progress: &Arc<Progress>) -> anyhow::Result<Json> {
        let p = open(&self.allow, args)?;
        let ty = value_type(args)?;
        let opts = ScanOptions {
            scope: scope_of(args)?,
            align: optional_number(args, "align")?,
            progress: Some(Arc::clone(progress)),
            ..Default::default()
        };
        let cond = condition(args, ty, Stage::Start)?;
        step_json(self.search.start(&p, ty, cond, &opts)?)
    }

    fn scan_filter(&mut self, args: &Json, progress: &Arc<Progress>) -> anyhow::Result<Json> {
        let ty = self.search.current()?.ty;
        let cond = condition(args, ty, Stage::Filter)?.context("a filter needs a condition")?;
        step_json(self.search.filter(&cond, progress)?)
    }

    fn pointer_scan(&mut self, args: &Json, progress: &Arc<Progress>) -> anyhow::Result<Json> {
        let p = open(&self.allow, args)?;
        let at = address(&p, args, "address")?;
        let defaults = PtrScanOptions::default();
        let opts = PtrScanOptions {
            depth: number(args, "depth", defaults.depth)?,
            max_offset: number(args, "max_offset", defaults.max_offset)?,
            limit: number(args, "max_chains", defaults.limit)?,
            scope: scope_of(args)?,
            progress: Some(Arc::clone(progress)),
            ..defaults
        };
        let found = p.pointer_scan(at, &opts)?;
        let reply = chains_json(&found, found.len(), args);
        // The client never sees a cancelled scan's reply, so its partial chains don't replace the last ones.
        if !progress.is_cancelled() {
            self.chains = found;
        }
        reply
    }

    fn pointer_verify(&mut self, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
        let p = open(&self.allow, args)?;
        let at = address(&p, args, "address")?;
        let given = optional_texts(args, "chains")?
            .map(|given| given.into_iter().map(expr).collect::<Result<Vec<_>, _>>());
        let given = given.transpose()?;
        let chains = given.as_deref().unwrap_or(&self.chains);
        let kept = p.verify_chains(chains, at)?;
        let reply = chains_json(&kept, chains.len(), args);
        // One wrong address must not cost the chains of a long scan, and a cancelled call has no reply that tells.
        if !kept.is_empty() && !progress.is_cancelled() {
            self.chains = kept;
        }
        reply
    }
}

/// Returns the argument `key` as `read` gives it, or `None` when it is absent, and fails when it is not `what`.
// Taking a wrong type for an absent option would answer another question than the client asked.
fn optional<'a, T>(
    args: &'a Json,
    key: &str,
    what: &str,
    read: impl Fn(&'a Json) -> Option<T>,
) -> anyhow::Result<Option<T>> {
    match &args[key] {
        Json::Null => Ok(None),
        v => match read(v) {
            Some(v) => Ok(Some(v)),
            None => bail!("`{key}` must be {what}"),
        },
    }
}

/// Returns the string argument `key`, if given.
fn optional_text<'a>(args: &'a Json, key: &str) -> anyhow::Result<Option<&'a str>> {
    optional(args, key, "a string", Json::as_str)
}

/// Returns the string argument `key`.
fn text<'a>(args: &'a Json, key: &str) -> anyhow::Result<&'a str> {
    optional_text(args, key)?.with_context(|| format!("`{key}` must be a string"))
}

/// Returns the argument `key`, an array of strings, if given.
fn optional_texts<'a>(args: &'a Json, key: &str) -> anyhow::Result<Option<Vec<&'a str>>> {
    let texts = |v: &'a Json| v.as_array()?.iter().map(Json::as_str).collect();
    optional(args, key, "an array of strings", texts)
}

/// Returns a non-negative integer, given as a JSON number or a decimal or 0x string.
fn integer(v: &Json) -> Option<usize> {
    match v {
        Json::Number(n) => n.as_u64().map(|n| n as usize),
        Json::String(s) => parse_number(s).ok(),
        _ => None,
    }
}

/// Returns the [`integer`] argument `key`, if given.
fn optional_number(args: &Json, key: &str) -> anyhow::Result<Option<usize>> {
    optional(args, key, "a non-negative integer", integer)
}

/// Returns the [`integer`] argument `key`, or `default` when it is absent.
fn number(args: &Json, key: &str, default: usize) -> anyhow::Result<usize> {
    Ok(optional_number(args, key)?.unwrap_or(default))
}

/// Opens the process the `target` argument names, if the user allowed it.
fn open(allow: &Allow, args: &Json) -> anyhow::Result<Process> {
    allow.open(text(args, "target")?)
}

/// Parses an address expression.
fn expr(s: &str) -> anyhow::Result<Expr> {
    Ok(Expr::parse(s)?)
}

/// Returns the address `args[key]` resolves to.
fn address(p: &Process, args: &Json, key: &str) -> anyhow::Result<usize> {
    Ok(p.resolve(&expr(text(args, key)?)?)?.addr)
}

/// Returns the `type` argument, `f32` by default.
fn value_type(args: &Json) -> anyhow::Result<ValueType> {
    Ok(match optional_text(args, "type")? {
        Some(ty) => ty.parse()?,
        None => ValueType::F32,
    })
}

/// Returns the `offset` and `limit` arguments, with the limit capped.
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
            "a call returns at most {READ_CAP} bytes of target memory, not {bytes}, so ask for less"
        );
    }
    Ok(())
}

/// Fails on errors that mean the whole process is out of reach, and returns the others as text.
fn fatal(e: anyhow::Error) -> anyhow::Result<String> {
    match e.downcast_ref::<mat::Error>() {
        Some(m) if m.is_fatal() => Err(e),
        _ => Ok(format!("{e:#}")),
    }
}

/// Lists processes.
fn list_processes(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let name = optional_text(args, "name")?;
    let all = mat::processes()?;
    let matched: Vec<_> = all
        .iter()
        .filter(|p| allow.lists(p) && name.is_none_or(|n| p.is_named(n)))
        .collect();
    // Command lines are left out, because they can hold secrets.
    let rows: Vec<Json> = (matched.iter().skip(offset).take(limit))
        .map(|p| json!({"pid": p.pid, "name": p.name, "exe": p.exe}))
        .collect();
    Ok(json!({"total": matched.len(), "processes": rows}))
}

/// Lists modules.
fn list_modules(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let p = open(allow, args)?;
    let mods = p.modules()?;
    let rows: Vec<Json> = (mods.iter().skip(offset).take(limit))
        .map(|m| json!({"name": m.name(), "base": hex(m.base), "size": m.end - m.base, "path": m.path}))
        .collect();
    Ok(json!({"ptr_size": p.ptr_size(), "total": mods.len(), "modules": rows}))
}

/// Lists readable regions.
fn list_regions(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let writable = optional(args, "writable_only", "true or false", Json::as_bool)?;
    let writable = writable.unwrap_or(false);
    let regions: Vec<_> = (open(allow, args)?.readable_regions()?.into_iter())
        .filter(|r| !writable || r.writable)
        .collect();
    let rows: Vec<Json> = (regions.iter().skip(offset).take(limit))
        .map(|r| {
            json!({"start": hex(r.start), "end": hex(r.end), "size": r.end - r.start, "perms": r.perms(), "name": r.name})
        })
        .collect();
    Ok(json!({"total": regions.len(), "regions": rows}))
}

/// Hex-dumps memory.
fn read_memory(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let len = number(args, "length", READ_DEFAULT)?;
    capped(len)?;
    let p = open(allow, args)?;
    let at = address(&p, args, "address")?;
    let (bytes, runs) = p.read_runs(at, len)?;
    let readable = |i: usize| runs.iter().any(|&(a, b)| (a..b).contains(&i));
    let rows: Vec<String> = (bytes.chunks(ROW).enumerate())
        .map(|(row, chunk)| {
            let cells: Vec<String> = (chunk.iter().enumerate())
                .map(|(i, b)| match readable(row * ROW + i) {
                    true => format!("{b:02x}"),
                    false => "??".into(),
                })
                .collect();
            format!("{:#x}  {}", at + row * ROW, cells.join(" "))
        })
        .collect();
    Ok(json!({"address": hex(at), "rows": rows}))
}

/// Reads typed values at several addresses.
fn read_values(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let ty = value_type(args)?;
    let count = number(args, "count", 1)?.max(1);
    let exprs = optional_texts(args, "addresses")?
        .context("`addresses` must be an array of address expressions")?;
    let want = count.saturating_mul(ty.size());
    capped(exprs.len().saturating_mul(want))?;
    let p = open(allow, args)?;
    let mut mods = Vec::new();
    let mut rows = Vec::with_capacity(exprs.len());
    for e in &exprs {
        let read = expr(e)
            .and_then(|x| Ok(p.resolve_cached(&mut mods, &x)?.addr))
            .and_then(|at| {
                let vals = p.read_array(at, ty, count)?;
                Ok(json!({"address": e, "at": hex(at), "values": vals}))
            });
        rows.push(match read {
            Ok(row) => row,
            Err(err) => json!({"address": e, "error": fatal(err)?}),
        });
    }
    Ok(json!({"type": ty.name(), "results": rows}))
}

/// Evaluates an address expression.
fn resolve(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let p = open(allow, args)?;
    let resolved = p.resolve(&expr(text(args, "address")?)?)?;
    let at = resolved.addr;
    let mods = p.modules()?;
    let path: Vec<String> = resolved
        .reads
        .iter()
        .chain([&at])
        .map(|&a| hex(a))
        .collect();
    Ok(json!({"path": path, "address": hex(at), "label": module_label(&mods, at)}))
}

/// Guesses what each slot holds.
fn inspect(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let len = number(args, "length", READ_DEFAULT)?;
    capped(len)?;
    let p = open(allow, args)?;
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

/// Returns a value argument as text for [`ValueType::parse`].
fn value_text<'a>(args: &'a Json, key: &str) -> anyhow::Result<Cow<'a, str>> {
    match &args[key] {
        Json::Number(n) => Ok(Cow::Owned(n.to_string())),
        Json::String(s) => Ok(Cow::Borrowed(s)),
        _ => bail!("`{key}` must be a number or a string"),
    }
}

/// Returns the condition in `args`, or `None` for an unknown value.
fn condition(args: &Json, ty: ValueType, stage: Stage) -> anyhow::Result<Option<Cond>> {
    let first = stage == Stage::Start;
    let name = text(args, "condition")?;
    let v = |key| -> anyhow::Result<Value> { Ok(ty.parse(&value_text(args, key)?)?) };
    let number = |v: &Json| v.as_f64().or_else(|| v.as_str()?.parse().ok());
    let tolerance = optional(args, "tolerance", "a number", number)?;
    if tolerance.is_some() && name != "eq" {
        bail!("`tolerance` only applies to eq");
    }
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

/// Returns a scan step's count and first candidates.
fn step_json(s: &Step) -> anyhow::Result<Json> {
    let shown: Vec<Json> = (s.cands.iter().take(PAGE_DEFAULT))
        .map(|(a, v)| json!({"address": hex(*a), "value": v}))
        .collect();
    Ok(
        json!({"pid": s.process.pid(), "type": s.ty.name(), "count": s.count()?,
              "snapshot": s.is_snapshot(), "candidates": shown}),
    )
}

/// Returns a page of candidates with their saved and current values.
fn scan_results(s: &Step, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    if s.is_snapshot() {
        return Ok(json!({"count": s.count()?, "snapshot": true, "candidates": []}));
    }
    let end = offset.saturating_add(limit).min(s.cands.len());
    let rows = &s.cands[offset.min(end)..end];
    // Each candidate returns its saved and its current value.
    capped(rows.len() * s.ty.size() * 2)?;
    let addrs: Vec<usize> = rows.iter().map(|&(a, _)| a).collect();
    let now = s.open()?.read_values(&addrs, s.ty)?;
    let rows: Vec<Json> = (rows.iter().zip(now))
        .map(|(&(a, saved), now)| json!({"address": hex(a), "saved": saved, "now": now}))
        .collect();
    Ok(json!({"count": s.cands.len(), "snapshot": false, "candidates": rows}))
}

/// Returns the scope the `module` and `scope` arguments ask for.
fn scope_of(args: &Json) -> anyhow::Result<Scope> {
    let scope = match optional_text(args, "scope")? {
        None | Some("writable") => Scope::Writable,
        Some("all") => Scope::All,
        Some(s) => bail!("`scope` must be writable or all, not {s}"),
    };
    let module = optional_text(args, "module")?;
    Ok(module.map_or(scope, |m| Scope::Module(m.to_owned())))
}

/// Returns a page of `chains`, out of `before` checked or found.
fn chains_json(chains: &[Expr], before: usize, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let shown: Vec<String> = chains
        .iter()
        .skip(offset)
        .take(limit)
        .map(Expr::to_string)
        .collect();
    Ok(json!({"checked": before, "total": chains.len(), "chains": shown}))
}

/// Finds a pattern, and resolves each match for a signature.
fn find(allow: &Allow, args: &Json, progress: &Arc<Progress>) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let text_arg = text(args, "pattern")?;
    let pattern = match optional_text(args, "kind")?.unwrap_or("hex") {
        "hex" => text_arg.parse()?,
        "text" => Pattern::bytes(text_arg.as_bytes()),
        "utf16" => Pattern::utf16(text_arg),
        k => bail!("`kind` must be hex, text or utf16, not {k}"),
    };
    let rip = |v: &Json| match v.as_array()?.as_slice() {
        [field, len] => Some(Resolve::Rip {
            field: integer(field)?,
            len: integer(len)?,
        }),
        _ => None,
    };
    let rip = optional(
        args,
        "rip",
        "[displacement offset, instruction length]",
        rip,
    )?;
    let how = match (rip, optional_number(args, "abs")?) {
        (Some(_), Some(_)) => bail!("`rip` and `abs` can't both apply"),
        (Some(rip), None) => rip,
        (None, Some(field)) => Resolve::Abs { field },
        (None, None) => Resolve::Here,
    };
    let p = open(allow, args)?;
    let opts = ScanOptions {
        scope: scope_of(args)?,
        align: optional_number(args, "align")?,
        progress: Some(Arc::clone(progress)),
        ..Default::default()
    };
    let hits = p.find_pattern(&pattern, &opts)?;
    let mods = p.modules()?;
    let mut rows = Vec::new();
    for &a in hits.iter().skip(offset).take(limit) {
        let mut row = json!({"address": hex(a), "label": module_label(&mods, a)});
        if how != Resolve::Here {
            let to = p.resolve_match(a, how)?;
            row["target"] = json!(hex(to));
            row["target_label"] = json!(module_label(&mods, to));
        }
        rows.push(row);
    }
    Ok(json!({"total": hits.len(), "matches": rows}))
}

/// Finds pointers into a range.
fn find_refs(allow: &Allow, args: &Json, progress: &Arc<Progress>) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let p = open(allow, args)?;
    let at = address(&p, args, "address")?;
    let opts = ScanOptions {
        scope: scope_of(args)?,
        progress: Some(Arc::clone(progress)),
        ..Default::default()
    };
    let mods = p.modules()?;
    let max = number(args, "max_offset", REFS_MAX_OFFSET)?;
    let mut hits: Vec<_> = (p.refs(at, max, &opts)?.into_iter())
        .map(|(loc, ptr)| (module_label(&mods, loc), loc, ptr))
        .collect();
    hits.sort_by_key(|(m, loc, _)| (m.is_none(), *loc));
    let rows: Vec<Json> = (hits.iter().skip(offset).take(limit))
        .map(|(m, loc, ptr)| {
            json!({"location": hex(*loc), "label": m, "pointer": hex(*ptr), "offset": hex(at - ptr)})
        })
        .collect();
    Ok(json!({"total": hits.len(), "refs": rows}))
}

/// Returns the module named in `args`, else the one containing `at`.
fn module_for<'a>(mods: &'a [Module], at: usize, args: &Json) -> anyhow::Result<&'a Module> {
    match optional_text(args, "module")? {
        Some(name) => Ok(mat::find_module(mods, name)?),
        None => Ok(mat::module_offset(mods, at)
            .with_context(|| format!("{at:#x} is not inside a module, so pass module"))?
            .0),
    }
}

/// Returns how `find` resolves a signature's match, as its arguments.
fn resolve_args(how: Resolve) -> Json {
    match how {
        Resolve::Here => json!({}),
        Resolve::Rip { field, len } => json!({"rip": [field, len]}),
        Resolve::Abs { field } => json!({"abs": field}),
    }
}

/// Disassembles instructions.
fn disassemble(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let count = number(args, "count", DISASM_COUNT)?;
    capped(count.saturating_mul(MAX_INSN_LEN))?;
    let p = open(allow, args)?;
    let at = address(&p, args, "address")?;
    let mods = p.modules()?;
    let (bytes, insns) = p.disassemble(at, count)?;
    let rows: Vec<Json> = (insns.iter())
        .map(|i| {
            let off = i.addr - at;
            let code: Vec<String> = bytes[off..off + i.len].iter().map(|b| format!("{b:02x}")).collect();
            let label = i.target.map(|t| module_label(&mods, t).unwrap_or_else(|| hex(t)));
            json!({"address": hex(i.addr), "bytes": code.join(" "), "text": i.text, "target": label})
        })
        .collect();
    Ok(json!({"address": hex(at), "label": module_label(&mods, at), "instructions": rows}))
}

/// Finds the code that names an address.
fn find_code_refs(allow: &Allow, args: &Json, progress: &Arc<Progress>) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let p = open(allow, args)?;
    let at = address(&p, args, "address")?;
    let mods = p.modules()?;
    let md = module_for(&mods, at, args)?;
    let refs = p.code_refs(md, at, Some(progress))?;
    let rows: Vec<Json> = (refs.iter().skip(offset).take(limit))
        .map(|r| {
            let mut row = json!({"instruction": hex(r.insn), "label": module_label(&mods, r.insn)});
            row["resolve"] = resolve_args(r.resolve);
            row
        })
        .collect();
    Ok(json!({"module": md.name(), "total": refs.len(), "refs": rows}))
}

/// Makes verified signatures for an address.
fn make_signature(allow: &Allow, args: &Json, progress: &Arc<Progress>) -> anyhow::Result<Json> {
    let p = open(allow, args)?;
    let at = address(&p, args, "address")?;
    let mods = p.modules()?;
    let md = module_for(&mods, at, args)?;
    let sigs = p.signatures(md, at, Some(progress))?;
    let rows: Vec<Json> = (sigs.iter())
        .map(|s| {
            json!({"pattern": s.pattern.to_string(), "anchor": hex(s.anchor),
                   "anchor_label": module_label(&mods, s.anchor), "find": resolve_args(s.resolve)})
        })
        .collect();
    Ok(json!({"module": md.name(), "address": hex(at), "signatures": rows}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn a_cancelled_pointer_scan_keeps_the_last_chains() {
        let me = std::process::id().to_string();
        let allow = Allow::from_args(["--allow".to_owned(), me.clone()]).unwrap();
        let mut tools = Tools::new(allow);
        tools.chains = vec![expr("0x10").unwrap()];
        let progress = Arc::new(Progress::default());
        progress.cancel();
        let args = json!({"target": me, "address": "0x1000"});
        let scanned = tools.call("pointer_scan", &args, &progress).unwrap();
        assert!(scanned.is_ok(), "{scanned:?}");
        assert_eq!(tools.chains, [expr("0x10").unwrap()]);
    }

    static KEPT: AtomicU32 = AtomicU32::new(0x3a7c_91d5);

    /// Tools that may read this process, and its pid as a target.
    fn own_tools() -> (Tools, String) {
        let me = std::process::id().to_string();
        let allow = Allow::from_args(["--allow".to_owned(), me.clone()]).unwrap();
        (Tools::new(allow), me)
    }

    #[test]
    fn chains_survive_a_wrong_address_and_a_cancel() {
        let (mut tools, me) = own_tools();
        let at = hex(KEPT.as_ptr() as usize);
        let chains = [expr(&at).unwrap(), expr("0x10").unwrap()];
        tools.chains = chains.to_vec();
        let (run, cancelled) = (Arc::default(), Arc::new(Progress::default()));
        cancelled.cancel();
        let mut verify = |address: &str, progress: &Arc<Progress>| {
            let args = json!({"target": me, "address": address});
            let reply = tools.call("pointer_verify", &args, progress).unwrap();
            (reply.unwrap()["total"].clone(), tools.chains.clone())
        };
        assert_eq!(verify("0x20", &run), (json!(0), chains.to_vec()));
        assert_eq!(verify(&at, &cancelled).1, chains);
        assert_eq!(verify(&at, &run), (json!(1), chains[..1].to_vec()));
    }

    #[test]
    fn a_scan_survives_a_bad_alignment_and_a_cancelled_filter() {
        let (mut tools, me) = own_tools();
        let value = KEPT.load(Ordering::Relaxed);
        let (run, cancelled) = (Arc::default(), Arc::new(Progress::default()));
        cancelled.cancel();
        let start = json!({"target": me, "type": "u32", "condition": "eq", "value": value});
        let first = tools.call("scan_start", &start, &run).unwrap().unwrap();
        let unknown = json!({"target": me, "type": "u32", "condition": "unknown", "align": 3});
        assert!(tools.call("scan_start", &unknown, &run).unwrap().is_err());
        let same = json!({"condition": "unchanged"});
        let filtered = tools.call("scan_filter", &same, &cancelled).unwrap();
        assert!(filtered.is_err());
        let now = tools.search.current().unwrap();
        assert_eq!(json!(now.cands.len()), first["count"]);
        assert!(
            tools.search.undo().is_err(),
            "the cancelled filter left a step"
        );
    }

    #[test]
    fn an_option_of_the_wrong_type_or_value_is_refused() {
        let (mut tools, me) = own_tools();
        let at = hex(KEPT.as_ptr() as usize);
        let wrong = [
            ("scan_start", "align", json!([1])),
            ("scan_start", "align", json!("one")),
            ("scan_start", "tolerance", json!("wide")),
            ("scan_start", "scope", json!("everything")),
            ("scan_start", "module", json!(5)),
            ("scan_start", "type", json!(5)),
            ("find", "kind", json!(1)),
            ("find", "align", json!(1.5)),
            ("find", "rip", json!("3,7")),
            ("find", "rip", json!([3])),
            ("find", "abs", json!(-1)),
            ("find_refs", "scope", json!(true)),
            ("find_code_refs", "module", json!(["app"])),
            ("list_processes", "name", json!(5)),
            ("list_regions", "writable_only", json!("yes")),
            ("pointer_verify", "chains", json!("0x10")),
            ("read_values", "addresses", json!([16])),
        ];
        for (tool, key, value) in wrong {
            let mut args = json!({"target": me, "address": at, "condition": "eq", "value": 1, "pattern": "00"});
            args[key] = value.clone();
            let err = tools.call(tool, &args, &Arc::default()).unwrap();
            let err = err.unwrap_err().to_string();
            assert!(err.contains(&format!("`{key}`")), "{tool} {value}: {err}");
        }
        // Some clients send every number as text.
        let args = json!({"align": "1", "count": "0x10", "limit": null});
        assert_eq!(optional_number(&args, "align").unwrap(), Some(1));
        assert_eq!(number(&args, "count", 5).unwrap(), 16);
        assert_eq!(number(&args, "limit", 5).unwrap(), 5);
    }
}
