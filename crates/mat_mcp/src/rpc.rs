//! MCP over stdio, with one JSON-RPC message per line.
//!
//! It serves 2026-07-28 clients statelessly and 2025-11-25 clients after `initialize`.

use std::io::{BufRead, Write};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use mat::Progress;
use serde_json::{Value as Json, json};

use crate::allow::Allow;
use crate::tools::{self, Tools};

/// The stateless revision, with per-request `_meta` and `server/discover`.
pub(crate) const MODERN: &str = "2026-07-28";
/// The last revision with an `initialize` handshake.
pub(crate) const LEGACY: &str = "2025-11-25";
/// The `_meta` key of a request's protocol version.
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
/// The `_meta` key of a request's client capabilities.
const CAPS_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
/// The `_meta` key of a result's server info.
const INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";

/// JSON-RPC's code for a line that is not JSON.
const PARSE_ERROR: i64 = -32700;
/// JSON-RPC's code for an unknown method.
const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC's code for a failure inside the server.
const INTERNAL_ERROR: i64 = -32603;
/// JSON-RPC's code for bad parameters.
const INVALID_PARAMS: i64 = -32602;
/// MCP's code for a protocol version this server does not speak.
const UNSUPPORTED_VERSION: i64 = -32022;

/// How long clients may cache the tool list, one hour in milliseconds.
// The tool list only changes with a new binary and holds no user data.
const LIST_TTL_MS: u64 = 3_600_000;
/// The shortest gap between progress notifications.
// Twice a second is smooth for a person and cheap for the client.
const PROGRESS_EVERY: Duration = Duration::from_millis(500);

/// The server's guide for clients, sent with `initialize` and `server/discover`.
const INSTRUCTIONS: &str = "Reads and changes another process's memory. Addresses are expressions: 0x7f00, module.dll+0x10, module.dll!name for an exported symbol, assembly!Class.field.field for a value in a Mono (such as Unity) or .NET 9 program, and [x] reads the pointer at x, as in [[module.dll+0x10]+0x8]+0x48. To find a value: scan_start with eq and the value you see, change it in the program, then scan_filter (eq, changed, decreased, ...) until few candidates remain. In a Mono or .NET program list_classes finds a class by part of its name, list_symbols lists an assembly's static fields, find_objects the objects of a class, and inspect shows an object's fields by name, and such names survive restarts. inspect shows what the memory around an address holds, and compares several objects of the same kind. pointer_scan the address for chains from a static, and after restarting the program find the value again and pointer_verify. A dump the user allowed is a target such as @old.bin, and pointer_scan with also keeps only chains that hold there too. make_signature on a chain's static root gives code signatures that survive rebuilds, and find with module, pattern and rip or abs resolves the static again. write_value changes a value and patch_memory replaces bytes, also in code. Both change the running program at once and can crash it, so use them only when the user wants something changed. Every call returns at most 4096 bytes of target memory.";

/// A JSON-RPC error reply.
struct RpcError {
    code: i64,
    message: String,
    data: Option<Json>,
}

impl RpcError {
    /// Builds an error without data.
    fn new(code: i64, message: impl Into<String>) -> Self {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }
}

/// The requests not answered yet, so a cancel read by the input thread can reach them.
#[derive(Default)]
struct Calls {
    queued: Vec<Json>,
    running: Option<(Json, Arc<Progress>)>,
}

impl Calls {
    /// Takes `id` off the queue and returns its progress, or `None` when it was cancelled while it waited.
    fn start(&mut self, id: &Json) -> Option<Arc<Progress>> {
        self.unqueue(id)?;
        let progress = Arc::new(Progress::default());
        self.running = Some((id.clone(), Arc::clone(&progress)));
        Some(progress)
    }

    /// Cancels the request `id`, whether it runs or waits.
    fn cancel(&mut self, id: &Json) {
        match &self.running {
            Some((current, progress)) if current == id => progress.cancel(),
            // A cancel that comes after the reply finds nothing, which the spec allows.
            _ => _ = self.unqueue(id),
        }
    }

    /// Removes `id` from the queue, or gives `None` when it is not there.
    fn unqueue(&mut self, id: &Json) -> Option<Json> {
        let at = self.queued.iter().position(|q| q == id)?;
        Some(self.queued.remove(at))
    }
}

/// Locks `m`, ignoring poison.
// A panic while a call runs ends the server, and until then only its last reply is written.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Serves `input` until it closes and returns `out`, for a client that may read what `allow` names.
///
/// Calls run one at a time, in order.
/// A panic in a call answers that call with an error and then reaches the caller, so the server stops.
pub(crate) fn serve<R: BufRead + Send + 'static, W: Write + Send + 'static>(
    input: R,
    out: W,
    allow: Allow,
) -> anyhow::Result<W> {
    // Shared with a thread that outlives a panic here, since nothing can interrupt its wait for input.
    let out = Arc::new(Mutex::new(out));
    let calls = Arc::new(Mutex::new(Calls::default()));
    let (send, requests) = channel();
    let reader = {
        let (out, calls) = (Arc::clone(&out), Arc::clone(&calls));
        std::thread::spawn(move || read(input, &out, &calls, &send))
    };
    let mut server = Server {
        out: &out,
        calls: &calls,
        legacy: false,
        tools: Tools::new(allow),
    };
    for req in requests {
        server.handle(&req);
    }
    drop(server);
    match reader.join() {
        Ok(read) => read?,
        Err(panic) => std::panic::resume_unwind(panic),
    }
    let out = Arc::into_inner(out).expect("the reader has ended and the server is dropped");
    Ok(out.into_inner().unwrap_or_else(PoisonError::into_inner))
}

/// Passes requests from `input` to `send` and handles cancels, until either end closes.
fn read<W: Write>(
    input: impl BufRead,
    out: &Mutex<W>,
    calls: &Mutex<Calls>,
    send: &Sender<Json>,
) -> anyhow::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Json>(&line) {
            Err(e) => write(
                out,
                &failure(&Json::Null, RpcError::new(PARSE_ERROR, e.to_string())),
            ),
            Ok(msg) if msg["method"] == "notifications/cancelled" => {
                lock(calls).cancel(&msg["params"]["requestId"]);
            }
            Ok(msg) => {
                // Notifications such as notifications/initialized need no reply.
                if let Some(id) = msg.get("id") {
                    lock(calls).queued.push(id.clone());
                    send.send(msg)?;
                }
            }
        }
    }
    Ok(())
}

/// Writes one message as one line.
fn write<W: Write>(out: &Mutex<W>, msg: &Json) {
    let mut out = lock(out);
    if let Err(e) = writeln!(out, "{msg}").and_then(|()| out.flush()) {
        tracing::warn!("writing a reply failed: {e}");
    }
}

/// Builds the error reply to `id`.
fn failure(id: &Json, e: RpcError) -> Json {
    let mut error = json!({"code": e.code, "message": e.message});
    if let Some(data) = e.data {
        error["data"] = data;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": error})
}

/// Returns this server's name and version.
fn server_info() -> Json {
    json!({"name": "mat-mcp", "version": env!("CARGO_PKG_VERSION")})
}

/// Returns whether a request is modern, from its `_meta`.
///
/// Legacy requests only count after `initialize`.
fn era(params: &Json, legacy: bool) -> Result<bool, RpcError> {
    let meta = &params["_meta"];
    match meta.get(VERSION_KEY).and_then(Json::as_str) {
        Some(MODERN) if meta.get(CAPS_KEY).is_some() => Ok(true),
        Some(MODERN) => Err(RpcError::new(
            INVALID_PARAMS,
            format!("_meta needs {CAPS_KEY}"),
        )),
        Some(v) => Err(RpcError {
            code: UNSUPPORTED_VERSION,
            message: "Unsupported protocol version".into(),
            data: Some(json!({"supported": [MODERN], "requested": v})),
        }),
        None if legacy => Ok(false),
        None => Err(RpcError::new(
            INVALID_PARAMS,
            format!("_meta needs {VERSION_KEY}, or send initialize first"),
        )),
    }
}

/// Adds the fields every 2026-07-28 result carries.
fn stamp(result: &mut Json) {
    result["resultType"] = json!("complete");
    result["_meta"] = json!({INFO_KEY: server_info()});
}

/// Adds the caching fields of 2026-07-28 list and discover results.
fn cacheable(result: &mut Json) {
    result["ttlMs"] = json!(LIST_TTL_MS);
    result["cacheScope"] = json!("public");
}

/// Answers a request with an error when a panic ends the server before its reply.
struct Unanswered<'a, W: Write> {
    out: &'a Mutex<W>,
    id: &'a Json,
}

impl<W: Write> Drop for Unanswered<'_, W> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let e = RpcError::new(INTERNAL_ERROR, "the server failed and stops, see its log");
            write(self.out, &failure(self.id, e));
        }
    }
}

/// The state between requests.
struct Server<'a, W> {
    out: &'a Mutex<W>,
    calls: &'a Mutex<Calls>,
    legacy: bool,
    tools: Tools,
}

impl<W: Write + Send> Server<'_, W> {
    /// Answers one request.
    fn handle(&mut self, req: &Json) {
        let id = &req["id"];
        // The spec asks for no reply to a cancelled call.
        let Some(progress) = lock(self.calls).start(id) else {
            return;
        };
        let _unanswered = Unanswered { out: self.out, id };
        let method = req["method"].as_str().unwrap_or_default();
        match self.dispatch(method, &req["params"], &progress) {
            Some(Ok(result)) => write(
                self.out,
                &json!({"jsonrpc": "2.0", "id": id, "result": result}),
            ),
            Some(Err(e)) => write(self.out, &failure(id, e)),
            None => {}
        }
        lock(self.calls).running = None;
    }

    /// Returns the reply to a request, or `None` for a cancelled call.
    fn dispatch(
        &mut self,
        method: &str,
        params: &Json,
        progress: &Arc<Progress>,
    ) -> Option<Result<Json, RpcError>> {
        match method {
            "initialize" => {
                self.legacy = true;
                return Some(Ok(json!({
                    "protocolVersion": LEGACY,
                    "capabilities": {"tools": {}},
                    "serverInfo": server_info(),
                    "instructions": INSTRUCTIONS,
                })));
            }
            "ping" if self.legacy => return Some(Ok(json!({}))),
            _ => {}
        }
        let modern = match era(params, self.legacy) {
            Ok(m) => m,
            Err(e) => return Some(Err(e)),
        };
        let mut result = match method {
            "server/discover" if modern => {
                let mut r = json!({
                    "supportedVersions": [MODERN],
                    "capabilities": {"tools": {}},
                    "instructions": INSTRUCTIONS,
                });
                cacheable(&mut r);
                r
            }
            "tools/list" => {
                let mut r = json!({"tools": tools::list()});
                if modern {
                    cacheable(&mut r);
                }
                r
            }
            "tools/call" => match self.call(params, progress) {
                Some(Ok(r)) => r,
                other => return other,
            },
            _ => {
                let e = RpcError::new(METHOD_NOT_FOUND, format!("no method {method}"));
                return Some(Err(e));
            }
        };
        if modern {
            stamp(&mut result);
        }
        Some(Ok(result))
    }

    /// Runs a tool call.
    fn call(&mut self, params: &Json, progress: &Arc<Progress>) -> Option<Result<Json, RpcError>> {
        let name = params["name"].as_str().unwrap_or_default();
        let args = match &params["arguments"] {
            Json::Null => &json!({}),
            a => a,
        };
        let token = params["_meta"].get("progressToken").cloned();
        let tools = &mut self.tools;
        let outcome = with_ticker(self.out, token, progress, || {
            tools.call(name, args, progress)
        });
        let Some(outcome) = outcome else {
            let e = RpcError::new(INVALID_PARAMS, format!("no tool {name}"));
            return Some(Err(e));
        };
        // The spec asks for no reply to a cancelled call.
        if progress.is_cancelled() {
            return None;
        }
        let (text, is_error) = match outcome {
            Ok(v) => (v.to_string(), false),
            Err(e) => (format!("{e:#}"), true),
        };
        Some(Ok(
            json!({"content": [{"type": "text", "text": text}], "isError": is_error}),
        ))
    }
}

/// Runs `f`, sending `notifications/progress` for `token` while `progress` grows.
fn with_ticker<W: Write + Send, T>(
    out: &Mutex<W>,
    token: Option<Json>,
    progress: &Progress,
    f: impl FnOnce() -> T,
) -> T {
    let Some(token) = token else { return f() };
    let (stop, stopped) = channel::<()>();
    std::thread::scope(|s| {
        s.spawn(move || {
            let mut last = 0;
            while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(PROGRESS_EVERY) {
                let done = progress.done();
                if done > last {
                    last = done;
                    let params = json!({"progressToken": token, "progress": done, "total": progress.total()});
                    write(out, &json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": params}));
                }
            }
        });
        let result = f();
        drop(stop);
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancels_reach_running_and_waiting_calls() {
        let (first, second, third) = (json!(1), json!("two"), json!(3));
        let mut calls = Calls {
            queued: vec![first.clone(), second.clone(), third.clone()],
            running: None,
        };
        let running = calls.start(&first).unwrap();
        calls.cancel(&second);
        assert!(!running.is_cancelled());
        calls.cancel(&first);
        assert!(running.is_cancelled());
        assert!(calls.start(&second).is_none());
        // A cancel for a call that was answered changes nothing.
        calls.cancel(&json!(99));
        assert!(calls.start(&third).is_some_and(|p| !p.is_cancelled()));
    }
}
