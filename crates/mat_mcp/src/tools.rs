//! The MCP tools, with one schema and one handler per tool.
//!
//! Only `write_value` and `patch_memory` write to a target.

use std::borrow::Cow;

use anyhow::{Context, bail};
use mat::{
    Addr, Against, Case, Cell, ChainSearch, Cond, Encoding, Error, Expr, Fields, Guess, Kind,
    MAX_INSN_LEN, Map, Memory, Module, Patch, Pattern, Process, Progress, Query, Resolve, Resolver,
    ScanOptions, ScanType, Scope, SearchOptions, Session, Target, Test, ValueType, parse_number,
};
use serde_json::{Value as Json, json};

use crate::allow::Allow;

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
const REFS_MAX_OFFSET: u64 = 0x1000;
/// The default instruction count of `disassemble`.
const DISASM_COUNT: usize = 20;
/// The default length of `read_memory` and `inspect`.
const READ_DEFAULT: usize = 256;

/// Most candidates a scan may have for its reply to list the first of them.
// More of them say nothing yet and would only fill a model's context.
const LIST_MOST: u64 = 1000;

/// The current scan, in a file that is gone with it.
struct Scan {
    session: Session,
    /// The dump that was scanned, or `None` for a process.
    dump: Option<String>,
}

/// State kept between calls.
pub(crate) struct Tools {
    allow: Allow,
    scan: Option<Scan>,
    /// Chains from the last pointer_scan, for pointer_verify.
    chains: Vec<Expr>,
}

/// Returns every tool's definition, in a fixed order.
pub(crate) fn list() -> Vec<Json> {
    [
        read_tools(),
        scan_tools(),
        pointer_tools(),
        code_tools(),
        write_tools(),
    ]
    .concat()
}

/// Returns the tools that list and read memory.
fn read_tools() -> Vec<Json> {
    vec![
        tool(
            "list_processes",
            "List the running processes the user allowed you to read (pid, name, exe), optionally only those a name matches as a target would, and the dumps.",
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
            "list_symbols",
            "List the functions and variables a module exports, or the static fields of a Mono or .NET assembly such as Assembly-CSharp, by address. An address expression can use them as module.dll!name.",
            &json!({"target": target(), "module": {"type": "string", "description": "The module's file name or the assembly's name"},
                   "name": {"type": "string", "description": "Only names that contain this"}, "offset": offset(), "limit": limit()}),
            &["target", "module"],
        ),
        tool(
            "list_classes",
            "List the classes a Mono (such as Unity) or .NET 9 or later program has loaded, with their assembly and the size of an object.",
            &json!({"target": target(), "name": {"type": "string", "description": "Only names that contain this, in any case"}, "offset": offset(), "limit": limit()}),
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
            &json!({"target": target(), "addresses": {"type": "array", "items": addr()},
                   "type": {"type": "string", "enum": ValueType::ALL.map(ValueType::name), "description": "Value type, default f32"},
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
            "Show the fields of an object of a Mono or .NET program by name, or guess what each pointer-sized slot at an address holds (pointer, C++ object, floats, integers or text), to explore a struct. Several addresses are compared side by side, where same tells whether all hold the same bytes.",
            &json!({"target": target(), "address": addr(), "addresses": {"type": "array", "items": addr(), "description": "Several addresses to compare, instead of address"},
                   "length": {"type": "integer", "description": format!("Bytes at each address, default {READ_DEFAULT}, at most {READ_CAP} in all")}}),
            &["target"],
        ),
    ]
}

/// Returns the tools that scan for values.
fn scan_tools() -> Vec<Json> {
    vec![
        tool(
            "scan_start",
            "Start a scan for values: eq or range for what you can see, unknown to keep every value and narrow it with scan_filter, or fields for a struct. Replaces the current scan. The candidates are listed once there are few.",
            &json!({"target": target(), "type": scan_kind("What to look for, default f32"),
                   "condition": {"type": "string", "enum": ["eq", "range", "unknown"], "description": "Needed unless fields is given"},
                   "value": value(), "min": value(), "max": value(), "fields": fields(),
                   "tolerance": tolerance(), "ignore_case": ignore_case(),
                   "scope": {"type": "string", "enum": ["writable", "all"], "description": "Regions to scan, default writable"},
                   "module": {"type": "string", "description": "Scan only this module's image"},
                   "align": {"type": "integer", "description": "Bytes between candidates, default the value size, or 1 for text and bytes"}}),
            &["target"],
        ),
        tool(
            "scan_filter",
            "Keep the scan's candidates that match a condition now. ne, gt and lt compare with value, changed, unchanged, increased, decreased and delta with the last step or the first scan. Text, bytes and fields only take eq, changed, unchanged or fields.",
            &json!({"condition": {"type": "string", "enum": ["eq", "ne", "gt", "lt", "range", "changed", "unchanged", "increased", "decreased", "delta"], "description": "Needed unless fields is given"},
                   "value": value(), "min": value(), "max": value(), "fields": fields(),
                   "against": {"type": "string", "enum": ["last", "first"], "description": "Compare with the last step or the first scan, default last"},
                   "type": {"type": "string", "enum": ["text", "utf16", "bytes"], "description": "How value is written for eq when the scan was for text or bytes, default text"},
                   "tolerance": tolerance(), "ignore_case": ignore_case()}),
            &[],
        ),
        tool(
            "scan_undo",
            "Step the scan back to before its last filter. Five steps and the first scan are kept.",
            &json!({}),
            &[],
        ),
        tool(
            "scan_results",
            "A page of the scan's candidates with their saved and current values.",
            &json!({"offset": offset(), "limit": limit()}),
            &[],
        ),
        tool(
            "find",
            "Find a byte pattern (hex with ? for any half of a byte), UTF-8 or UTF-16 text in a process. With a module it is a code signature, and rip or abs resolve the address each match leads to.",
            &json!({"target": target(), "pattern": {"type": "string"},
                   "kind": {"type": "string", "enum": ["hex", "text", "utf16"], "description": "Default hex"},
                   "ignore_case": ignore_case(),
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
            "find_objects",
            "Find the objects of exactly one class of a Mono or .NET program, which inspect shows by their fields.",
            &json!({"target": target(), "assembly": {"type": "string", "description": "The assembly's name, such as Assembly-CSharp"},
                   "class": {"type": "string", "description": "The class's name with its namespace, as list_classes gives it"},
                   "offset": offset(), "limit": limit()}),
            &["target", "assembly", "class"],
        ),
        tool(
            "pointer_scan",
            "Find pointer chains from static addresses to an address. Keeps every chain for pointer_verify and returns a page of them, shortest first.",
            &json!({"target": target(), "address": addr(),
                   "depth": {"type": "integer", "description": "Most pointers to follow, default 4"},
                   "max_offset": {"type": "integer", "description": "Largest offset after each pointer, default 0x1000"},
                   "also": {"type": "array", "description": "Other runs of the program, such as an allowed dump. Only chains that lead to the address given there too are kept",
                            "items": {"type": "object", "properties": {"target": target(), "address": addr()}, "required": ["target", "address"]}},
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

/// Returns the tools that change a process.
fn write_tools() -> Vec<Json> {
    let mut tools = vec![
        tool(
            "write_value",
            "Write one value into a running program, only where it has the memory mapped writable, and return the old and new value. Changes the program at once.",
            &json!({"target": target(), "address": addr(), "value": value(),
                   "type": {"type": "string", "enum": ValueType::ALL.map(ValueType::name), "description": "Value type, default f32"}}),
            &["target", "address", "value"],
        ),
        tool(
            "patch_memory",
            "Replace bytes in a running program, also in read-only memory such as code, but only if it holds the old bytes. Call it with old and new swapped to undo it. The program keeps running meanwhile, so replace whole instructions. Linux only.",
            &json!({"target": target(), "address": addr(),
                   "old": {"type": "string", "description": "Hex bytes that must be there, such as 74 05"},
                   "new": {"type": "string", "description": "As many hex bytes to put there"}}),
            &["target", "address", "old", "new"],
        ),
    ];
    for tool in &mut tools {
        tool["annotations"] =
            json!({"readOnlyHint": false, "destructiveHint": true, "openWorldHint": false});
    }
    tools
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
    json!({"type": "string", "description": "Process id, process name, or @file for a dump, which the user must have named"})
}

/// Returns the schema of an address argument.
fn addr() -> Json {
    json!({"type": "string", "description": "Address expression: 0x7f00, module.dll+0x10, \"my module.dll\"+0x10 for a name with spaces, module.dll!name for an exported symbol, [x] reads the pointer at x"})
}

/// Returns the schema of what a scan looks for.
fn scan_kind(what: &str) -> Json {
    json!({"type": "string", "description": format!("{what}: i8..i64, u8..u64, f32, f64, several such as f32,i32, any for every number type, or text, utf16 or bytes (hex with ? wildcards), which need eq")})
}

/// Returns the schema of a struct's fields.
fn fields() -> Json {
    json!({"type": "string", "description": "Fields of a struct instead of a condition, such as i32:5 *8 f32:1..2, where *8 skips 8 bytes and u8:* any value"})
}

/// Returns the schema of a tolerance argument.
fn tolerance() -> Json {
    json!({"type": "number", "description": "Match floats within this distance for eq"})
}

/// Returns the schema of a flag for text.
fn ignore_case() -> Json {
    json!({"type": "boolean", "description": "Match text in upper and lower case"})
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
    /// Starts without a scan, for a client that may reach what `allow` names.
    pub(crate) fn new(allow: Allow) -> Self {
        Tools {
            allow,
            scan: None,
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
        progress: &Progress,
    ) -> Option<anyhow::Result<Json>> {
        let allow = &self.allow;
        Some(match name {
            "list_processes" => list_processes(allow, args),
            "list_modules" => list_modules(allow, args),
            "list_symbols" => list_symbols(allow, args),
            "list_classes" => list_classes(allow, args),
            "list_regions" => list_regions(allow, args),
            "read_memory" => read_memory(allow, args),
            "read_values" => read_values(allow, args),
            "resolve" => resolve(allow, args),
            "inspect" => inspect(allow, args),
            "scan_start" => self.scan_start(args, progress),
            "scan_filter" => self.scan_filter(args, progress),
            "scan_undo" => self.scan_undo(),
            "scan_results" => self.scan_results(args),
            "find" => find(allow, args, progress),
            "find_refs" => find_refs(allow, args, progress),
            "find_objects" => find_objects(allow, args, progress),
            "pointer_scan" => self.pointer_scan(args, progress),
            "pointer_verify" => self.pointer_verify(args, progress),
            "disassemble" => disassemble(allow, args),
            "find_code_refs" => find_code_refs(allow, args, progress),
            "make_signature" => make_signature(allow, args, progress),
            "write_value" => write_value(allow, args),
            "patch_memory" => patch_memory(allow, args),
            #[cfg(test)]
            "panic" => panic!("a bug in a tool"),
            _ => return None,
        })
    }

    fn scan_start(&mut self, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
        let name = text(args, "target")?;
        let target = self.allow.open(name)?;
        let query = query(args)?;
        let opts = ScanOptions {
            scope: scope_of(args)?,
            align: optional_number(args, "align")?,
            progress: Some(progress),
        };
        let scan = match &mut self.scan {
            Some(scan) => scan,
            none => none.insert(Scan {
                session: Session::temporary()?,
                dump: None,
            }),
        };
        scan.session.start(&target, &query, &opts)?;
        scan.dump = target.live().is_none().then(|| name.to_owned());
        step_json(&scan.session)
    }

    /// Returns the scan and the target it was made of, as that is now.
    fn scanned(&mut self) -> anyhow::Result<(&mut Session, Target)> {
        let none = "no scan yet, so start one with scan_start";
        let scan = self.scan.as_mut().context(none)?;
        let run = scan.session.run().context(none)?;
        let target = match &scan.dump {
            Some(dump) => self.allow.open(dump)?,
            // The session refuses another run that got the pid, so what the user allowed stays allowed.
            None => Target::Live(Process::open(run.pid)?),
        };
        Ok((&mut scan.session, target))
    }

    fn scan_filter(&mut self, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
        let against = match optional_text(args, "against")? {
            None | Some("last") => Against::Last,
            Some("first") => Against::First,
            Some(s) => bail!("`against` must be last or first, not {s}"),
        };
        let written = match optional_text(args, "type")? {
            Some(ty) => ty.parse()?,
            None => ScanType::Text(Encoding::Utf8),
        };
        let case = case(args)?;
        let wanted = match given_fields(args)? {
            Some(fields) => Wanted::Fields(fields),
            None => Wanted::read(args, Stage::Filter)?,
        };
        if against == Against::First && !matches!(wanted, Wanted::Earlier(_) | Wanted::Delta(_)) {
            bail!("`against` only applies to conditions that compare with an earlier value");
        }
        let test = |kind| match (kind, &wanted) {
            (_, Wanted::Fields(fields)) => Ok(Test::Fields(fields.clone())),
            (Kind::Bytes(_), Wanted::Eq(value, _)) => {
                let wrong = || Error::Invalid(format!("the scan was not for {written}"));
                let pattern = written.pattern(value, case)?;
                pattern.map(Test::Bytes).ok_or_else(wrong)
            }
            (Kind::Bytes(_), Wanted::Earlier(cond)) => Ok(Test::Number(*cond)),
            (Kind::Bytes(_), _) => Err(Error::Invalid(
                "text, bytes and fields can only be filtered with eq, changed, unchanged or fields"
                    .into(),
            )),
            (Kind::Number(ty), wanted) => Ok(Test::Number(wanted.cond(ty)?)),
        };
        let (session, target) = self.scanned()?;
        session.filter(&target, against, test, Some(progress))?;
        step_json(session)
    }

    fn scan_undo(&mut self) -> anyhow::Result<Json> {
        let scan = self.scan.as_mut().context("nothing to undo")?;
        scan.session.undo()?;
        step_json(&scan.session)
    }

    /// Returns a page of candidates with their saved and current values.
    fn scan_results(&mut self, args: &Json) -> anyhow::Result<Json> {
        let (offset, limit) = page(args)?;
        let (session, target) = self.scanned()?;
        let rows = session.page(offset as u64, limit)?;
        // Each candidate returns its saved and its current value.
        capped(rows.iter().map(|hit| hit.kind.size() * 2).sum())?;
        let now = session.now(&target, &rows)?;
        let rows: Vec<Json> = (rows.iter().zip(now))
            .map(|(hit, now)| {
                json!({"address": hit.at, "type": hit.kind.to_string(), "saved": hit.held, "now": now})
            })
            .collect();
        Ok(json!({"count": session.len(), "candidates": rows}))
    }

    fn pointer_scan(&mut self, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
        let target = open(&self.allow, args)?;
        let at = address(&target, args)?;
        let runs = |v: &Json| v.as_array().cloned();
        let runs = optional(args, "also", "an array of targets with an address", runs)?;
        let mut others = Vec::new();
        for run in runs.iter().flatten() {
            let other = open(&self.allow, run)?;
            let at = address(&other, run)?;
            others.push((other, at));
        }
        let mut search = ChainSearch::new(at);
        search.depth = number(args, "depth", search.depth)?;
        search.max_offset = number(args, "max_offset", search.max_offset)?;
        search.limit = number(args, "max_chains", search.limit)?;
        search.scope = scope_of(args)?;
        search.progress = Some(progress);
        for (other, at) in &others {
            search = search.also(other, *at);
        }
        let found = search.run(&target)?;
        let reply = chains_json(&found, found.len(), args);
        // The client never sees a cancelled scan's reply, so its partial chains don't replace the last ones.
        if !progress.is_cancelled() {
            self.chains = found;
        }
        reply
    }

    fn pointer_verify(&mut self, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
        let target = open(&self.allow, args)?;
        let at = address(&target, args)?;
        let given = optional_texts(args, "chains")?
            .map(|given| given.into_iter().map(expr).collect::<Result<Vec<_>, _>>());
        let given = given.transpose()?;
        let chains = given.as_deref().unwrap_or(&self.chains);
        let kept = mat::verify_chains(&target, chains, at)?;
        let reply = chains_json(&kept, chains.len(), args);
        // One wrong address must not cost the chains of a long scan, and a cancelled call has no reply that tells.
        if !kept.is_empty() && !progress.is_cancelled() {
            self.chains = kept;
        }
        reply
    }
}

/// Which tool a condition is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// `scan_start`, which takes eq, range or unknown.
    Start,
    /// `scan_filter`, which takes every condition but unknown.
    Filter,
}

/// A condition as the client wrote it, before the type of its values is known.
enum Wanted<'a> {
    Unknown,
    /// A value and how far a float may be from it.
    Eq(Cow<'a, str>, Option<f64>),
    Range(Cow<'a, str>, Cow<'a, str>),
    Ne(Cow<'a, str>),
    Gt(Cow<'a, str>),
    Lt(Cow<'a, str>),
    Delta(Cow<'a, str>),
    /// A comparison with an earlier value that needs nothing else.
    Earlier(Cond),
    Fields(Fields),
}

impl<'a> Wanted<'a> {
    /// Reads the condition in `args`.
    fn read(args: &'a Json, stage: Stage) -> anyhow::Result<Self> {
        let first = stage == Stage::Start;
        let name = text(args, "condition")?;
        let number = |v: &Json| v.as_f64().or_else(|| v.as_str()?.parse().ok());
        let tolerance = optional(args, "tolerance", "a number", number)?;
        if tolerance.is_some() && name != "eq" {
            bail!("`tolerance` only applies to eq");
        }
        let value = || value_text(args, "value");
        Ok(match name {
            "eq" => Wanted::Eq(value()?, tolerance),
            "range" => Wanted::Range(value_text(args, "min")?, value_text(args, "max")?),
            "unknown" if first => Wanted::Unknown,
            "ne" if !first => Wanted::Ne(value()?),
            "gt" if !first => Wanted::Gt(value()?),
            "lt" if !first => Wanted::Lt(value()?),
            "changed" if !first => Wanted::Earlier(Cond::Changed),
            "unchanged" if !first => Wanted::Earlier(Cond::Unchanged),
            "increased" if !first => Wanted::Earlier(Cond::Increased),
            "decreased" if !first => Wanted::Earlier(Cond::Decreased),
            "delta" if !first => Wanted::Delta(value()?),
            _ => bail!(
                "{name} is not a condition for {}",
                if first { "scan_start" } else { "scan_filter" }
            ),
        })
    }

    /// Returns the condition for values of `ty`.
    fn cond(&self, ty: ValueType) -> mat::Result<Cond> {
        Ok(match self {
            Wanted::Eq(value, tolerance) => Cond::near(ty, value, *tolerance)?,
            Wanted::Range(min, max) => Cond::Range {
                min: ty.parse(min)?,
                max: ty.parse(max)?,
            },
            Wanted::Ne(value) => Cond::Ne(ty.parse(value)?),
            Wanted::Gt(value) => Cond::Gt(ty.parse(value)?),
            Wanted::Lt(value) => Cond::Lt(ty.parse(value)?),
            Wanted::Delta(value) => Cond::Delta(ty.parse_wrapping(value)?),
            Wanted::Earlier(cond) => *cond,
            Wanted::Unknown | Wanted::Fields(_) => {
                return Err(Error::Invalid("this is no condition for a number".into()));
            }
        })
    }
}

/// Returns what `scan_start` is asked to look for.
fn query(args: &Json) -> anyhow::Result<Query> {
    if let Some(fields) = given_fields(args)? {
        return Ok(Query::Fields(fields));
    }
    let ty: ScanType = optional_text(args, "type")?.unwrap_or("f32").parse()?;
    let case = case(args)?;
    let wanted = Wanted::read(args, Stage::Start)?;
    if let Wanted::Eq(value, _) = &wanted
        && let Some(pattern) = ty.pattern(value, case)?
    {
        return Ok(Query::Bytes(pattern));
    }
    Ok(match wanted {
        Wanted::Unknown => ty.unknown()?,
        wanted => ty.numbers(|ty| wanted.cond(ty))?,
    })
}

/// Returns the `fields` argument, which stands in for a condition.
fn given_fields(args: &Json) -> anyhow::Result<Option<Fields>> {
    let fields = optional_text(args, "fields")?.map(str::parse).transpose()?;
    if fields.is_some() && !args["condition"].is_null() {
        bail!("`fields` stands in for a condition, so only one of them applies");
    }
    Ok(fields)
}

/// Returns whether the `ignore_case` argument asks for letters in either case.
fn case(args: &Json) -> anyhow::Result<Case> {
    let ignore = optional(args, "ignore_case", "true or false", Json::as_bool)?;
    Ok(match ignore {
        Some(true) => Case::Ignore,
        _ => Case::Exact,
    })
}

/// Returns a scan's counts, and its first candidates once there are few.
fn step_json(session: &Session) -> anyhow::Result<Json> {
    let mut left = READ_CAP;
    let shown = match session.len() {
        ..=LIST_MOST => session.page(0, PAGE_DEFAULT)?,
        _ => Vec::new(),
    };
    let shown: Vec<Json> = (shown.iter())
        .take_while(|hit| {
            let fits = hit.kind.size() <= left;
            left = left.saturating_sub(hit.kind.size());
            fits
        })
        .map(|hit| json!({"address": hit.at, "type": hit.kind.to_string(), "value": hit.held}))
        .collect();
    let types: Vec<Json> = (session.counts().iter())
        .map(|(kind, count)| json!({"type": kind.to_string(), "count": count}))
        .collect();
    let (pid, count) = (session.run()?.pid, session.len());
    Ok(json!({"pid": pid, "count": count, "types": types, "candidates": shown}))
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
fn integer(v: &Json) -> Option<u64> {
    match v {
        Json::Number(n) => n.as_u64(),
        Json::String(s) => parse_number(s).ok(),
        _ => None,
    }
}

/// Returns the [`integer`] argument `key`, if given.
fn optional_number<T: TryFrom<u64>>(args: &Json, key: &str) -> anyhow::Result<Option<T>> {
    let fitting = |v: &Json| integer(v)?.try_into().ok();
    optional(args, key, "a non-negative integer", fitting)
}

/// Returns the [`integer`] argument `key`, or `default` when it is absent.
fn number<T: TryFrom<u64>>(args: &Json, key: &str, default: T) -> anyhow::Result<T> {
    Ok(optional_number(args, key)?.unwrap_or(default))
}

/// Opens what the `target` argument names, if the user allowed it.
fn open(allow: &Allow, args: &Json) -> anyhow::Result<Target> {
    allow.open(text(args, "target")?)
}

/// Parses an address expression.
fn expr(s: &str) -> anyhow::Result<Expr> {
    Ok(Expr::parse(s)?)
}

/// Returns the address the `address` argument leads to.
fn address(target: &Target, args: &Json) -> anyhow::Result<Addr> {
    let expr = expr(text(args, "address")?)?;
    Ok(Resolver::new(target).resolve(&expr)?.at)
}

/// Opens the `target` argument and returns it with its map and where the `address` argument leads.
fn located(allow: &Allow, args: &Json) -> anyhow::Result<(Target, Map, Addr)> {
    let target = open(allow, args)?;
    let map = target.map()?;
    let at = expr(text(args, "address")?)?.resolve(&target, &map)?.at;
    Ok((target, map, at))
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
    match e.downcast_ref::<Error>() {
        Some(m) if m.is_fatal() => Err(e),
        _ => Ok(format!("{e:#}")),
    }
}

/// Returns `bytes` as hex digits with spaces between them.
fn hex_bytes(bytes: &[u8]) -> String {
    let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    hex.join(" ")
}

/// Lists processes.
fn list_processes(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let name = optional_text(args, "name")?;
    let all = Process::list()?;
    let matched: Vec<_> = all
        .iter()
        .filter(|p| allow.lists(p) && name.is_none_or(|n| p.is_named(n)))
        .collect();
    // Command lines are left out, because they can hold secrets.
    let rows: Vec<Json> = (matched.iter().skip(offset).take(limit))
        .map(|p| json!({"pid": p.pid, "name": p.name, "exe": p.exe}))
        .collect();
    let dumps: Vec<String> = allow.dumps().map(|file| format!("@{file}")).collect();
    Ok(json!({"total": matched.len(), "processes": rows, "dumps": dumps}))
}

/// Lists modules.
fn list_modules(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let target = open(allow, args)?;
    let map = target.map()?;
    let rows: Vec<Json> = (map.modules().iter().skip(offset).take(limit))
        .map(|m| json!({"name": m.name(), "base": m.base, "size": m.size(), "path": m.path}))
        .collect();
    let (ptr_size, total) = (target.width().bytes(), map.modules().len());
    Ok(json!({"ptr_size": ptr_size, "total": total, "modules": rows}))
}

/// Lists what a module exports or the static fields of an assembly.
fn list_symbols(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let part = optional_text(args, "name")?.unwrap_or_default();
    let target = open(allow, args)?;
    let map = target.map()?;
    let module = text(args, "module")?;
    let mut found = mat::symbols(&target, &map, module)?;
    found.retain(|s| s.name.contains(part));
    let rows: Vec<Json> = (found.iter().skip(offset).take(limit))
        .map(|s| json!({"address": s.at, "name": s.name}))
        .collect();
    Ok(json!({"module": module, "total": found.len(), "symbols": rows}))
}

/// Lists the classes of a Mono or .NET program.
fn list_classes(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let part = optional_text(args, "name")?
        .unwrap_or_default()
        .to_lowercase();
    let target = open(allow, args)?;
    let mut found = mat::classes(&target, &target.map()?)?;
    found.retain(|c| c.name.to_lowercase().contains(&part));
    let rows: Vec<Json> = (found.iter().skip(offset).take(limit))
        .map(|c| json!({"assembly": c.assembly, "name": c.name, "size": c.size}))
        .collect();
    Ok(json!({"total": found.len(), "classes": rows}))
}

/// Lists readable regions.
fn list_regions(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let writable = optional(args, "writable_only", "true or false", Json::as_bool)?;
    let writable = writable.unwrap_or(false);
    let regions: Vec<_> = (open(allow, args)?.regions()?.into_iter())
        .filter(|r| r.readable && (!writable || r.writable))
        .collect();
    let rows: Vec<Json> = (regions.iter().skip(offset).take(limit))
        .map(|r| {
            json!({"start": r.start, "end": r.end, "size": r.size(), "perms": r.perms(), "name": r.name})
        })
        .collect();
    Ok(json!({"total": regions.len(), "regions": rows}))
}

/// Hex-dumps memory.
fn read_memory(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let len = number(args, "length", READ_DEFAULT)?;
    capped(len)?;
    let target = open(allow, args)?;
    let at = address(&target, args)?;
    let holes = target.read_holes(at, len)?;
    let rows: Vec<String> = (holes.bytes.chunks(ROW).enumerate())
        .map(|(row, chunk)| {
            let cells: Vec<String> = (chunk.iter().enumerate())
                .map(|(i, b)| match holes.is_readable(row * ROW + i) {
                    true => format!("{b:02x}"),
                    false => "??".into(),
                })
                .collect();
            format!("{}  {}", at + (row * ROW) as u64, cells.join(" "))
        })
        .collect();
    Ok(json!({"address": at, "rows": rows}))
}

/// Reads typed values at several addresses.
fn read_values(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let ty = match optional_text(args, "type")? {
        Some(ty) => ty.parse()?,
        None => ValueType::F32,
    };
    let count = number(args, "count", 1)?.max(1);
    let exprs = optional_texts(args, "addresses")?
        .context("`addresses` must be an array of address expressions")?;
    let want = ty.size().saturating_mul(count);
    capped(exprs.len().saturating_mul(want))?;
    let mut target = Resolver::new(open(allow, args)?);
    let mut rows = Vec::with_capacity(exprs.len());
    for e in &exprs {
        let read = expr(e).and_then(|x| {
            let at = target.resolve(&x)?.at;
            let values = target.mem().read_values(at, ty, count)?;
            Ok(json!({"address": e, "at": at, "values": values}))
        });
        rows.push(match read {
            Ok(row) => row,
            Err(err) => json!({"address": e, "error": fatal(err)?}),
        });
    }
    Ok(json!({"type": ty.name(), "results": rows}))
}

/// Opens the `target` argument for a write and returns where the `address` argument leads.
fn writable(allow: &Allow, args: &Json) -> anyhow::Result<(Process, Addr)> {
    let target = open(allow, args)?;
    let at = address(&target, args)?;
    let live = target
        .live()
        .context("a dump can't be changed, only a running process")?;
    Ok((live.clone(), at))
}

/// Writes one value.
fn write_value(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let ty = match optional_text(args, "type")? {
        Some(ty) => ty.parse()?,
        None => ValueType::F32,
    };
    let new = ty.parse(&value_text(args, "value")?)?;
    let (process, at) = writable(allow, args)?;
    let old = process.read_values(at, ty, 1)?[0];
    process.write_bytes(at, &new.to_bytes())?;
    Ok(json!({"address": at, "type": ty.name(), "old": old, "new": new}))
}

/// Replaces bytes, also in read-only memory.
fn patch_memory(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let (old, new) = (text(args, "old")?, text(args, "new")?);
    let (process, at) = writable(allow, args)?;
    Patch::new().replace_hex(at, old, new)?.apply(&process)?;
    Ok(json!({"address": at, "old": old, "new": new}))
}

/// Evaluates an address expression.
fn resolve(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let target = open(allow, args)?;
    let map = target.map()?;
    let led = expr(text(args, "address")?)?.resolve(&target, &map)?;
    let path: Vec<Addr> = led.reads.into_iter().chain([led.at]).collect();
    Ok(json!({"path": path, "address": led.at, "label": map.label(led.at)}))
}

/// Guesses what each slot holds, for one address or several side by side.
fn inspect(allow: &Allow, args: &Json) -> anyhow::Result<Json> {
    let len = number(args, "length", READ_DEFAULT)?;
    let exprs = match optional_texts(args, "addresses")? {
        Some(exprs) if args["address"].is_null() => exprs,
        Some(_) => bail!("`address` and `addresses` can't both apply"),
        None => vec![text(args, "address")?],
    };
    capped(exprs.len().saturating_mul(len))?;
    let target = open(allow, args)?;
    let map = target.map()?;
    let led = |e: &&str| Ok(expr(e)?.resolve(&target, &map)?.at);
    let at: Vec<Addr> = exprs.iter().map(led).collect::<anyhow::Result<_>>()?;
    let slot = |c: &Cell| {
        let bytes = match c.guess {
            Guess::Unreadable => vec!["??"; c.bytes.len()].join(" "),
            _ => hex_bytes(&c.bytes),
        };
        json!({"bytes": bytes, "guess": c.describe(&map)})
    };
    let rows = mat::inspect(&target, &map, &at, len)?;
    // The text of strings comes from elsewhere, so it is not part of the bytes asked for.
    let texts = rows
        .iter()
        .flat_map(|row| &row.cells)
        .map(|c| match &c.guess {
            Guess::String { text, .. } => 2 * text.encode_utf16().count(),
            _ => 0,
        });
    capped(at.len() * len + texts.sum::<usize>())?;
    let rows: Vec<Json> = (rows.iter())
        .map(|row| {
            let slots: Vec<Json> = row.cells.iter().map(slot).collect();
            json!({"offset": row.offset, "name": row.name, "same": row.is_same(), "slots": slots})
        })
        .collect();
    Ok(json!({"addresses": at, "rows": rows}))
}

/// Returns a value argument as text for [`ValueType::parse`].
fn value_text<'a>(args: &'a Json, key: &str) -> anyhow::Result<Cow<'a, str>> {
    match &args[key] {
        Json::Number(n) => Ok(Cow::Owned(n.to_string())),
        Json::String(s) => Ok(Cow::Borrowed(s)),
        _ => bail!("`{key}` must be a number or a string"),
    }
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

/// Returns the pattern `find` is asked for.
fn pattern(args: &Json) -> anyhow::Result<Pattern> {
    let (text, case) = (text(args, "pattern")?, case(args)?);
    let encoding = match optional_text(args, "kind")?.unwrap_or("hex") {
        "hex" if case == Case::Ignore => bail!("`ignore_case` only applies to text and utf16"),
        "hex" => return Ok(text.parse()?),
        "text" => Encoding::Utf8,
        "utf16" => Encoding::Utf16,
        k => bail!("`kind` must be hex, text or utf16, not {k}"),
    };
    Pattern::text(text, encoding, case).context("`pattern` is empty")
}

/// Returns how `find` is asked to resolve a match.
fn resolve_of(args: &Json) -> anyhow::Result<Resolve> {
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
    Ok(match (rip, optional_number(args, "abs")?) {
        (Some(_), Some(_)) => bail!("`rip` and `abs` can't both apply"),
        (Some(rip), None) => rip,
        (None, Some(field)) => Resolve::Abs { field },
        (None, None) => Resolve::Here,
    })
}

/// Finds a pattern, and resolves each match for a signature.
fn find(allow: &Allow, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let (pattern, how) = (pattern(args)?, resolve_of(args)?);
    let target = open(allow, args)?;
    let opts = SearchOptions {
        scope: scope_of(args)?,
        align: optional_number(args, "align")?,
        progress: Some(progress),
        ..Default::default()
    };
    let hits = mat::find(&target, &pattern, &opts)?;
    let map = target.map()?;
    let mut rows = Vec::new();
    for &at in hits.iter().skip(offset).take(limit) {
        let mut row = json!({"address": at, "label": map.label(at)});
        if how != Resolve::Here {
            let to = how.follow(&target, at)?;
            row["target"] = json!(to);
            row["target_label"] = json!(map.label(to));
        }
        rows.push(row);
    }
    Ok(json!({"total": hits.len(), "matches": rows}))
}

/// Finds pointers into a range.
fn find_refs(allow: &Allow, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let (target, map, at) = located(allow, args)?;
    let opts = SearchOptions {
        scope: scope_of(args)?,
        progress: Some(progress),
        ..Default::default()
    };
    let max = number(args, "max_offset", REFS_MAX_OFFSET)?;
    let mut hits: Vec<_> = (mat::refs(&target, at, max, &opts)?.into_iter())
        .map(|(from, to)| (map.label(from), from, to))
        .collect();
    hits.sort_by_key(|(label, from, _)| (label.is_none(), *from));
    let rows: Vec<Json> = (hits.iter().skip(offset).take(limit))
        .map(|(label, from, to)| {
            json!({"location": from, "label": label, "pointer": to, "offset": Addr::new(at - *to)})
        })
        .collect();
    Ok(json!({"total": hits.len(), "refs": rows}))
}

/// Finds the objects of a class.
fn find_objects(allow: &Allow, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let (assembly, class) = (text(args, "assembly")?, text(args, "class")?);
    let target = open(allow, args)?;
    let opts = SearchOptions {
        progress: Some(progress),
        ..Default::default()
    };
    let found = mat::objects(&target, &target.map()?, assembly, class, &opts)?;
    let shown: Vec<Addr> = found.iter().copied().skip(offset).take(limit).collect();
    Ok(json!({"total": found.len(), "objects": shown}))
}

/// Returns the module named in `args`, else the one containing `at`.
fn module_for<'a>(map: &'a Map, at: Addr, args: &Json) -> anyhow::Result<&'a Module> {
    if let Some(name) = optional_text(args, "module")? {
        return Ok(map.module(name)?);
    }
    let found = map.locate(at).map(|(module, _)| module);
    found.with_context(|| format!("{at} is not inside a module, so pass module"))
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
    let (target, map, at) = located(allow, args)?;
    let label = |to: Addr| map.label(to).unwrap_or_else(|| to.to_string());
    let rows: Vec<Json> = (mat::disassemble(&target, at, count)?.iter())
        .map(|i| {
            json!({"address": i.at, "bytes": hex_bytes(&i.bytes), "text": i.text, "target": i.target.map(label)})
        })
        .collect();
    Ok(json!({"address": at, "label": map.label(at), "instructions": rows}))
}

/// Finds the code that names an address.
fn find_code_refs(allow: &Allow, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
    let (offset, limit) = page(args)?;
    let (target, map, at) = located(allow, args)?;
    let module = module_for(&map, at, args)?;
    let refs = mat::code_refs(&target, &map, module, at, Some(progress))?;
    let rows: Vec<Json> = (refs.iter().skip(offset).take(limit))
        .map(|r| {
            json!({"instruction": r.insn, "label": map.label(r.insn), "resolve": resolve_args(r.resolve)})
        })
        .collect();
    Ok(json!({"module": module.name(), "total": refs.len(), "refs": rows}))
}

/// Makes verified signatures for an address.
fn make_signature(allow: &Allow, args: &Json, progress: &Progress) -> anyhow::Result<Json> {
    let (target, map, at) = located(allow, args)?;
    let module = module_for(&map, at, args)?;
    let found = mat::signatures(&target, &map, module, at, Some(progress))?;
    let rows: Vec<Json> = (found.iter())
        .map(|s| {
            json!({"pattern": s.pattern.to_string(), "anchor": s.anchor,
                   "anchor_label": map.label(s.anchor), "find": resolve_args(s.resolve)})
        })
        .collect();
    Ok(json!({"module": module.name(), "address": at, "signatures": rows}))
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
        let progress = Progress::default();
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
        let at = Addr::from(KEPT.as_ptr() as usize).to_string();
        let chains = [expr(&at).unwrap(), expr("0x10").unwrap()];
        tools.chains = chains.to_vec();
        let (run, cancelled) = (Progress::default(), Progress::default());
        cancelled.cancel();
        let mut verify = |address: &str, progress: &Progress| {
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
        let (run, cancelled) = (Progress::default(), Progress::default());
        cancelled.cancel();
        let start = json!({"target": me, "type": "u32", "condition": "eq", "value": value});
        let first = tools.call("scan_start", &start, &run).unwrap().unwrap();
        let unknown = json!({"target": me, "type": "u32", "condition": "unknown", "align": 3});
        assert!(tools.call("scan_start", &unknown, &run).unwrap().is_err());
        let same = json!({"condition": "unchanged"});
        let filtered = tools.call("scan_filter", &same, &cancelled).unwrap();
        assert!(filtered.is_err());
        let undone = tools.call("scan_undo", &json!({}), &run).unwrap();
        assert!(undone.is_err(), "the cancelled filter left a step");
        let left = tools.scan.unwrap().session.len();
        assert_eq!(json!(left), first["count"]);
    }

    #[test]
    fn a_scan_of_a_dump_is_filtered_in_the_dump_and_not_in_the_process() {
        let path = std::env::temp_dir().join(format!("mat-mcp-scan-{}.bin", std::process::id()));
        let me = Process::open(mat::Pid::current().unwrap()).unwrap();
        let at = Addr::from(KEPT.as_ptr() as usize);
        let file = std::fs::File::create_new(&path).unwrap();
        mat::Dump::write(&me, file, &Scope::Range(at..at + 4), None).unwrap();
        let dump = format!("@{}", path.display());
        // Only the dump is allowed, so the process it came from must stay out of reach.
        let allow = Allow::from_args(["--allow".to_owned(), dump.clone()]).unwrap();
        let mut tools = Tools::new(allow);
        let mut ok = |name: &str, args: Json| {
            let reply = tools.call(name, &args, &Progress::default()).unwrap();
            reply.map_err(|e| format!("{e:#}"))
        };
        let start = json!({"target": dump, "type": "u32", "condition": "unknown"});
        assert!(ok("scan_start", start).unwrap()["count"].as_u64().unwrap() > 0);
        assert_eq!(
            ok("list_processes", json!({})).unwrap()["dumps"],
            json!([dump])
        );
        std::fs::remove_file(&path).unwrap();
        let gone = ok("scan_filter", json!({"condition": "unchanged"})).unwrap_err();
        assert!(gone.contains("opening"), "{gone}");
    }

    #[test]
    fn an_option_of_the_wrong_type_or_value_is_refused() {
        let (mut tools, me) = own_tools();
        let at = Addr::from(KEPT.as_ptr() as usize).to_string();
        let wrong = [
            ("scan_start", "align", json!([1])),
            ("scan_start", "align", json!("one")),
            ("scan_start", "tolerance", json!("wide")),
            ("scan_start", "scope", json!("everything")),
            ("scan_start", "module", json!(5)),
            ("scan_start", "type", json!(5)),
            ("scan_start", "ignore_case", json!("yes")),
            ("scan_start", "fields", json!(["i32:5"])),
            ("pointer_scan", "also", json!("@old.bin")),
            ("inspect", "addresses", json!("0x10")),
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
            let err = tools.call(tool, &args, &Progress::default()).unwrap();
            let err = err.unwrap_err().to_string();
            assert!(err.contains(&format!("`{key}`")), "{tool} {value}: {err}");
        }
        // Some clients send every number as text.
        let args = json!({"align": "1", "count": "0x10", "limit": null});
        assert_eq!(optional_number(&args, "align").unwrap(), Some(1usize));
        assert_eq!(number(&args, "count", 5).unwrap(), 16);
        assert_eq!(number(&args, "limit", 5).unwrap(), 5);
    }
}
