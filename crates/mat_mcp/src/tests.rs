//! Tests drive the server with JSON-RPC lines and touch only this process's own memory (hard rules).

use std::io::Cursor;
use std::sync::atomic::{AtomicU32, Ordering};

use mat::Memory;
use serde_json::{Value as Json, json};

use crate::allow::Allow;
use crate::rpc::{self, MODERN};

/// Replies to `requests`, in order.
pub(crate) fn run(requests: &[Json]) -> Vec<Json> {
    let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
    let out = rpc::serve(Cursor::new(input), Vec::new(), only_me()).unwrap();
    let text = String::from_utf8(out).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// A 2026-07-28 request.
pub(crate) fn req(id: u64, method: &str, mut params: Json) -> Json {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

/// A modern tools/call.
pub(crate) fn call(id: u64, name: &str, mut args: Json) -> Json {
    if args.get("target").is_none() && args.is_object() {
        args["target"] = json!(me());
    }
    req(id, "tools/call", json!({"name": name, "arguments": args}))
}

/// What a server allowed to read only this process is started with.
fn only_me() -> Allow {
    Allow::from_args(["--allow".to_owned(), me()]).unwrap()
}

pub(crate) fn me() -> String {
    std::process::id().to_string()
}

/// The JSON a tool call returned, and whether it was an error.
pub(crate) fn output(reply: &Json) -> (Json, bool) {
    let result = &reply["result"];
    let text = result["content"][0]["text"].as_str().unwrap();
    let is_error = result["isError"].as_bool().unwrap();
    (serde_json::from_str(text).unwrap_or(json!(text)), is_error)
}

#[test]
fn speaks_both_protocol_eras() {
    let bare = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
    let mut old = req(3, "tools/list", json!({}));
    old["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("1999-01-01");
    let replies = run(&[
        req(1, "server/discover", json!({})),
        bare.clone(),
        old,
        req(4, "no/such", json!({})),
        call(5, "no_such_tool", json!({})),
        req(6, "tools/list", json!({})),
    ]);
    let discover = &replies[0]["result"];
    assert_eq!(discover["supportedVersions"], json!([MODERN]));
    assert_eq!(discover["resultType"], "complete");
    assert_eq!(discover["cacheScope"], "public");
    assert!(
        discover["instructions"]
            .as_str()
            .unwrap()
            .contains("pointer_scan")
    );
    assert_eq!(replies[1]["error"]["code"], -32602);
    assert_eq!(replies[2]["error"]["code"], -32022);
    assert_eq!(replies[2]["error"]["data"]["requested"], "1999-01-01");
    assert_eq!(replies[3]["error"]["code"], -32601);
    assert_eq!(replies[4]["error"]["code"], -32602);
    let tools = replies[5]["result"]["tools"].as_array().unwrap();
    for t in tools {
        assert_eq!(t["inputSchema"]["type"], "object", "{t}");
        let writes = ["write_value", "patch_memory"].contains(&t["name"].as_str().unwrap());
        assert_eq!(t["annotations"]["readOnlyHint"], !writes, "{t}");
        assert!(t["description"].as_str().is_some_and(|d| !d.is_empty()));
    }
    assert!(replies[5]["result"]["ttlMs"].as_u64().is_some());

    // A 2025-11-25 client handshakes, then sends requests without `_meta`.
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}});
    let done = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let ping = json!({"jsonrpc": "2.0", "id": 3, "method": "ping"});
    let replies = run(&[init, done, bare, ping]);
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-11-25");
    assert!(replies[1]["result"]["tools"].as_array().is_some());
    assert!(replies[1]["result"].get("resultType").is_none());
    assert_eq!(replies[2]["result"], json!({}));
}

static WORD: AtomicU32 = AtomicU32::new(0x1234_5678);

#[test]
fn reads_own_memory_within_the_cap() {
    let word = format!("{:#x}", WORD.as_ptr() as usize);
    assert_eq!(WORD.load(Ordering::Relaxed), 0x1234_5678);
    let replies = run(&[
        call(1, "list_modules", json!({"limit": 1000})),
        call(
            2,
            "read_values",
            json!({"addresses": [word, "0x10"], "type": "u32"}),
        ),
        call(3, "read_memory", json!({"address": word, "length": 4})),
        call(4, "read_memory", json!({"address": word, "length": 5000})),
        call(5, "resolve", json!({"address": word})),
        call(6, "inspect", json!({"address": word, "length": 16})),
        call(
            7,
            "inspect",
            json!({"addresses": [word, word], "length": 16}),
        ),
    ]);
    let (mods, err) = output(&replies[0]);
    assert!(!err && mods["total"].as_u64().unwrap() > 0, "{mods}");
    let (vals, _) = output(&replies[1]);
    assert_eq!(vals["results"][0]["values"], json!([0x1234_5678]));
    assert!(vals["results"][1]["error"].is_string());
    let (mem, _) = output(&replies[2]);
    assert!(mem["rows"][0].as_str().unwrap().ends_with("78 56 34 12"));
    let (cap, err) = output(&replies[3]);
    assert!(err && cap.as_str().unwrap().contains("4096"), "{cap}");
    let (path, _) = output(&replies[4]);
    assert_eq!(path["address"], word);
    let (slots, err) = output(&replies[5]);
    assert!(
        !err && slots["rows"].as_array().unwrap().len() == 2,
        "{slots}"
    );
    let (both, _) = output(&replies[6]);
    assert_eq!(both["rows"][0]["same"], true, "{both}");
    assert_eq!(both["rows"][0]["slots"].as_array().unwrap().len(), 2);
}

/// A server fed one request at a time, so memory can change between calls.
pub(crate) struct Live {
    input: Option<std::io::PipeWriter>,
    output: std::io::BufReader<std::io::PipeReader>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl Live {
    pub(crate) fn start() -> Self {
        let (in_r, in_w) = std::io::pipe().unwrap();
        let (out_r, out_w) = std::io::pipe().unwrap();
        let server = std::thread::spawn(move || {
            rpc::serve(std::io::BufReader::new(in_r), out_w, only_me()).unwrap();
        });
        Live {
            input: Some(in_w),
            output: std::io::BufReader::new(out_r),
            server: Some(server),
        }
    }

    /// Sends a call and returns what the tool returned, failing on a tool error.
    pub(crate) fn ok(&mut self, name: &str, args: Json) -> Json {
        let (out, is_error) = self.call(name, args);
        assert!(!is_error, "{name}: {out}");
        out
    }

    /// Sends a call and returns what the tool returned, and whether it was an error.
    pub(crate) fn call(&mut self, name: &str, args: Json) -> (Json, bool) {
        use std::io::{BufRead, Write};
        writeln!(self.input.as_mut().unwrap(), "{}", call(1, name, args)).unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        output(&serde_json::from_str(&line).unwrap())
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        // Closing stdin ends the server.
        self.input.take();
        self.server.take().unwrap().join().unwrap();
    }
}

static SCANNED: AtomicU32 = AtomicU32::new(0);

/// The scan's current candidate at `at`, paging through all of them.
fn row(s: &mut Live, at: &str) -> Option<Json> {
    for offset in (0..).step_by(500) {
        let page = s.ok("scan_results", json!({"offset": offset, "limit": 500}));
        let rows = page["candidates"].as_array().unwrap();
        if let Some(r) = rows.iter().find(|c| c["address"] == at) {
            return Some(r.clone());
        }
        if rows.len() < 500 {
            return None;
        }
    }
    unreachable!()
}

fn listed(s: &mut Live, at: &str) -> bool {
    row(s, at).is_some()
}

#[test]
fn scans_filter_and_undo_in_own_memory() {
    let at = format!("{:#x}", SCANNED.as_ptr() as usize);
    let mut s = Live::start();
    SCANNED.store(0x5ca1_ab1e, Ordering::SeqCst);
    let first = s.ok(
        "scan_start",
        json!({"type": "u32", "condition": "eq", "value": 0x5ca1_ab1e}),
    );
    assert!(
        first["count"].as_u64().unwrap() >= 1 && listed(&mut s, &at),
        "{first}"
    );
    SCANNED.store(0x5ca1_ab1f, Ordering::SeqCst);
    let up = s.ok("scan_filter", json!({"condition": "increased"}));
    assert!(listed(&mut s, &at), "{up}");
    let eq = s.ok(
        "scan_filter",
        json!({"condition": "eq", "value": "0x5ca1ab1f"}),
    );
    assert!(listed(&mut s, &at), "{eq}");
    assert_eq!(s.ok("scan_undo", json!({}))["count"], up["count"]);
    assert_eq!(row(&mut s, &at).unwrap()["now"], json!(0x5ca1_ab1f));

    let ignored = json!({"condition": "changed", "tolerance": 0.5});
    assert!(s.call("scan_filter", ignored).1);

    let many = s.ok("scan_start", json!({"type": "u32", "condition": "unknown"}));
    assert!(many["count"].as_u64().unwrap() > 1000, "{many}");
    // So many candidates say nothing yet, so they are only counted.
    assert_eq!(many["candidates"], json!([]));
    // The new scan replaced the old one, so there is nothing to undo.
    let (undone, is_error) = s.call("scan_undo", json!({}));
    assert!(is_error, "{undone}");
    SCANNED.store(0x5ca1_ab20, Ordering::SeqCst);
    s.ok("scan_filter", json!({"condition": "changed"}));
    let found = s.ok(
        "scan_filter",
        json!({"condition": "eq", "value": 0x5ca1_ab20}),
    );
    assert!(listed(&mut s, &at), "{found}");
    // It went back to what it was at the first scan.
    SCANNED.store(0x5ca1_ab1f, Ordering::SeqCst);
    let back = json!({"condition": "unchanged", "against": "first"});
    let found = s.ok("scan_filter", back);
    assert!(listed(&mut s, &at), "{found}");
    let wrong = json!({"condition": "eq", "value": 1, "against": "first"});
    assert!(s.call("scan_filter", wrong).1);
}

#[test]
fn a_process_the_user_did_not_allow_is_refused() {
    // Pid 1 is never this process, and the call is refused before anything of it is returned.
    let replies = run(&[
        call(1, "read_memory", json!({"target": "1", "address": "0x10"})),
        req(2, "tools/call", json!({"name": "list_processes"})),
    ]);
    assert!(output(&replies[0]).1, "{}", replies[0]);
    let (list, _) = output(&replies[1]);
    assert_eq!(list["total"], 1, "{list}");
    assert_eq!(list["processes"][0]["pid"].to_string(), me());
}

#[test]
fn a_panic_answers_the_call_and_ends_the_server() {
    use std::io::{BufRead, Write};
    let (in_r, mut in_w) = std::io::pipe().unwrap();
    let (out_r, out_w) = std::io::pipe().unwrap();
    let server = std::thread::spawn(move || {
        let served = rpc::serve(std::io::BufReader::new(in_r), out_w, only_me());
        served.is_ok()
    });
    writeln!(in_w, "{}", call(7, "panic", json!({}))).unwrap();
    // The input stays open, as a client waiting for its reply keeps it.
    let mut line = String::new();
    std::io::BufReader::new(out_r).read_line(&mut line).unwrap();
    let reply: Json = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["error"]["code"], -32603, "{reply}");
    assert!(server.join().is_err());
    drop(in_w);
}

static NEEDLE: [u8; 16] = *b"mat-mcp-needle!!";
static ROOT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[test]
fn finds_text_pointers_and_chains() {
    let obj = Box::new([0u64; 8]);
    ROOT.store(obj.as_ptr() as usize, Ordering::SeqCst);
    let field = format!("{:#x}", obj.as_ptr() as usize + 0x10);
    let needle = format!("{:#x}", NEEDLE.as_ptr() as usize);
    let mut s = Live::start();

    let found = s.ok(
        "find",
        json!({"pattern": "mat-mcp-needle!!", "kind": "text", "scope": "all"}),
    );
    let at: Vec<&Json> = found["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["address"])
        .collect();
    assert!(at.contains(&&json!(needle)), "{found}");

    let refs = s.ok("find_refs", json!({"address": field, "max_offset": 0x100}));
    let root = format!("{:#x}", ROOT.as_ptr() as usize);
    assert!(
        refs["refs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["location"] == root),
        "{refs}"
    );

    let chains = s.ok(
        "pointer_scan",
        json!({"address": field, "depth": 1, "max_offset": 0x100}),
    );
    let all = chains["chains"].as_array().unwrap();
    assert!(
        all.iter().any(|c| c.as_str().unwrap().ends_with("]+0x10")),
        "{chains}"
    );
    let kept = s.ok("pointer_verify", json!({"address": field}));
    assert!(kept["total"].as_u64().unwrap() >= 1, "{kept}");
    // A chain that leads elsewhere is dropped.
    let none = s.ok(
        "pointer_verify",
        json!({"address": field, "chains": ["0x10"]}),
    );
    assert_eq!(none["total"], 0);
    std::hint::black_box(&obj);
}

static CODE_DATA: AtomicU32 = AtomicU32::new(7);

/// Names `CODE_DATA` in its code, through a RIP-relative operand on x86-64.
#[inline(never)]
fn read_code_data() -> u32 {
    CODE_DATA.load(Ordering::Relaxed)
}

#[test]
fn disassembles_and_signs_own_code() {
    assert_eq!(read_code_data(), 7);
    let stat = CODE_DATA.as_ptr() as usize;
    let func = format!("{:#x}", read_code_data as *const () as usize);
    let me = mat::Process::open(mat::Pid::current().unwrap()).unwrap();
    let label = me.map().unwrap().label(mat::Addr::from(stat)).unwrap();
    let mut s = Live::start();

    let code = s.ok("disassemble", json!({"address": func, "count": 32}));
    let insns = code["instructions"].as_array().unwrap();
    assert!(insns.iter().any(|i| i["target"] == label), "{code}");

    let at = format!("{stat:#x}");
    let refs = s.ok("find_code_refs", json!({"address": at}));
    assert!(
        refs["refs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["resolve"]["rip"].is_array()),
        "{refs}"
    );

    let made = s.ok("make_signature", json!({"address": at}));
    let sig = &made["signatures"][0];
    let mut find = json!({"module": made["module"], "pattern": sig["pattern"]});
    find["rip"] = sig["find"]["rip"].clone();
    let found = s.ok("find", find);
    assert_eq!(found["total"], 1, "{found}");
    assert_eq!(found["matches"][0]["target"], at);
}

static MANY: [AtomicU32; 64] = [const { AtomicU32::new(0) }; 64];

#[test]
fn huge_numbers_fail_the_call_not_the_server() {
    let at = format!("{:#x}", WORD.as_ptr() as usize);
    let replies = run(&[
        call(
            1,
            "disassemble",
            json!({"address": at, "count": 1_229_782_938_247_303_442u64}),
        ),
        call(2, "list_modules", json!({})),
        call(
            3,
            "read_values",
            json!({"addresses": [at], "type": "u32", "count": 1u64 << 62}),
        ),
        call(
            4,
            "pointer_scan",
            json!({"address": at, "depth": 1u64 << 62, "max_offset": 0}),
        ),
    ]);
    let (err, is_error) = output(&replies[0]);
    assert!(is_error && err.as_str().unwrap().contains("4096"), "{err}");
    assert!(!output(&replies[1]).1);
    assert!(output(&replies[2]).1);
    // Other tests change the pointers it follows, so it may find too many of them, which is an answer too.
    let (chains, is_error) = output(&replies[3]);
    assert!(
        !is_error || chains.to_string().contains("pointers by level"),
        "{chains}"
    );

    // A scan with more candidates than one page, then an offset at the very end of usize.
    MANY.iter()
        .for_each(|a| a.store(0x6d61_6e79, Ordering::SeqCst));
    let mut s = Live::start();
    let many = s.ok(
        "scan_start",
        json!({"type": "u32", "condition": "eq", "value": 0x6d61_6e79}),
    );
    assert!(many["count"].as_u64().unwrap() > 49, "{many}");
    let past = s.ok("scan_results", json!({"offset": u64::MAX}));
    assert_eq!(past["candidates"], json!([]));
}

static TEXT: std::sync::Mutex<[u8; 24]> = std::sync::Mutex::new(*b"..MAT-mcp Player One....");

#[test]
fn text_and_fields_are_scanned_and_filtered() {
    let at = TEXT.lock().unwrap().as_ptr() as usize + 2;
    let at = format!("{at:#x}");
    let mut s = Live::start();
    let text = json!({"type": "text", "condition": "eq", "value": "mat-MCP player one", "ignore_case": true});
    let found = s.ok("scan_start", text);
    assert_eq!(found["types"][0]["type"], "bytes", "{found}");
    assert!(listed(&mut s, &at), "{found}");
    TEXT.lock().unwrap()[2..5].copy_from_slice(b"Bob");
    s.ok("scan_filter", json!({"condition": "eq", "value": "Bob"}));
    assert!(listed(&mut s, &at));
    let (refused, is_error) = s.call("scan_filter", json!({"condition": "increased"}));
    assert!(is_error, "{refused}");
    let fields = json!({"fields": "u8:66 *1 u8:98", "align": 1});
    let found = s.ok("scan_start", fields);
    assert!(found["count"].as_u64().unwrap() >= 1, "{found}");
}

#[test]
fn symbols_are_listed_and_can_be_addresses() {
    let mut s = Live::start();
    let mods = s.ok("list_modules", json!({"limit": 1000}));
    let names = mods["modules"].as_array().unwrap().iter();
    let mut names = names.map(|m| m["name"].as_str().unwrap().to_owned());
    // Any module that both systems have under some name.
    let libc = names.find(|n| n.starts_with("libc.so") || n.eq_ignore_ascii_case("ntdll.dll"));
    let Some(libc) = libc else { return };
    let found = s.ok(
        "list_symbols",
        json!({"module": libc, "name": "memcpy", "limit": 1}),
    );
    let symbol = &found["symbols"][0];
    let expr = format!("{libc}!{}", symbol["name"].as_str().unwrap());
    let led = s.ok("resolve", json!({"address": expr}));
    assert_eq!(led["address"], symbol["address"], "{found}");
}

#[test]
fn a_program_without_a_runtime_has_no_classes_or_objects() {
    let mut s = Live::start();
    let found = s.ok("list_classes", json!({}));
    assert_eq!(found, json!({"total": 0, "classes": []}));
    let args = json!({"assembly": "Assembly-CSharp", "class": "Game.Player"});
    let (refused, is_error) = s.call("find_objects", args);
    assert!(
        is_error && refused.to_string().contains("no module named"),
        "{refused}"
    );
}

static WRITTEN: AtomicU32 = AtomicU32::new(u32::from_le_bytes([1, 2, 3, 4]));

#[test]
fn values_and_bytes_are_written() {
    let mut s = Live::start();
    let at = format!("{:#x}", WRITTEN.as_ptr() as usize);
    let held = || WRITTEN.load(Ordering::SeqCst).to_le_bytes();
    let wrote = s.ok(
        "write_value",
        json!({"address": at, "type": "u8", "value": 9}),
    );
    assert_eq!((&wrote["old"], &wrote["new"]), (&json!(1), &json!(9)));
    assert_eq!(held(), [9, 2, 3, 4]);
    let (refused, is_error) = s.call(
        "write_value",
        json!({"address": at, "type": "u8", "value": 256}),
    );
    assert!(is_error, "{refused}");
    let (refused, is_error) = s.call("write_value", json!({"address": "0x10", "value": 1}));
    assert!(is_error, "{refused}");
    // Nothing changes unless the old bytes are there.
    let (refused, is_error) = s.call(
        "patch_memory",
        json!({"address": at, "old": "01 02", "new": "05 06"}),
    );
    assert!(is_error && held() == [9, 2, 3, 4], "{refused}");
    if cfg!(target_os = "linux") {
        s.ok(
            "patch_memory",
            json!({"address": at, "old": "09 02", "new": "05 06"}),
        );
        assert_eq!(held(), [5, 6, 3, 4]);
    }
    // A process the user did not allow is refused before anything is written.
    let (refused, is_error) = s.call(
        "write_value",
        json!({"target": "1", "address": at, "value": 1}),
    );
    assert!(
        is_error && refused.to_string().contains("--allow"),
        "{refused}"
    );
}
