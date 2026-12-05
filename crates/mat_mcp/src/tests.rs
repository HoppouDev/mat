//! Tests drive the server with JSON-RPC lines and touch only this process's own memory (hard rules).

use std::io::Cursor;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value as Json, json};

use crate::rpc::{self, MODERN};

/// Replies to `requests`, in order.
pub fn run(requests: &[Json]) -> Vec<Json> {
    let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
    let out = rpc::serve(Cursor::new(input), Vec::new()).unwrap();
    let text = String::from_utf8(out).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// A 2026-07-28 request.
pub fn req(id: u64, method: &str, mut params: Json) -> Json {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

/// A modern tools/call.
pub fn call(id: u64, name: &str, mut args: Json) -> Json {
    if args.get("target").is_none() && args.is_object() {
        args["target"] = json!(me());
    }
    req(id, "tools/call", json!({"name": name, "arguments": args}))
}

pub fn me() -> String {
    std::process::id().to_string()
}

/// The JSON a tool call returned, and whether it was an error.
pub fn output(reply: &Json) -> (Json, bool) {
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
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{t}");
        assert!(t["description"].as_str().is_some_and(|d| !d.is_empty()));
    }
    assert!(replies[5]["result"]["ttlMs"].as_u64().is_some());

    // a 2025-11-25 client handshakes, then sends requests without _meta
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
        !err && slots["slots"].as_array().unwrap().len() == 2,
        "{slots}"
    );
}
