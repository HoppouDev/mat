# AGENTS.md: `mat_mcp`

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply.
`mat_mcp` never writes to a target: hard rule 1 allows writes only through the library's write methods, and in the CLI only in `mat write`, so it does not cover this crate.
Do not add a write tool until the user has extended rule 1 to `mat_mcp`.

## Scope

The `mat-mcp` binary is an MCP server over stdio for the [`mat` library](../mat/AGENTS.md).
`main.rs` sets up logging, `allow.rs` holds which processes the user allowed, `rpc.rs` speaks the protocol, `tools.rs` holds one schema and one handler function per tool and `search.rs` keeps the scan between calls.
Anything that touches the target process goes through the library.

## Protocol

Messages are JSON-RPC 2.0, one per line with no embedded newlines.
Stdout carries only MCP messages and logs go to stderr.
The server exits when stdin closes.
It serves two protocol eras, as the 2026-07-28 spec allows:

- 2026-07-28 (stateless): every request carries `_meta["io.modelcontextprotocol/protocolVersion"]` and `_meta["io.modelcontextprotocol/clientCapabilities"]`.
  A request missing them gets `-32602`, another version gets `-32022` with `data.supported` and `data.requested`.
  `server/discover` answers with the supported versions, capabilities and `instructions`.
  Results carry `resultType: "complete"` and `serverInfo` in `_meta`, and `tools/list` and `server/discover` add `ttlMs` and `cacheScope`.
- 2025-11-25: `initialize` answers with `protocolVersion: "2025-11-25"` and switches the process to legacy semantics, where requests carry no version `_meta` and `ping` works.

A stdin reader thread hands requests to the main thread, which runs them in order.
A panic in a call answers it with `-32603` and ends the process, even while the reader waits for input.
`notifications/cancelled` cancels the running call's `Progress` or drops a call that still waits, and neither gets a reply.
When a call carries `_meta.progressToken`, the server sends `notifications/progress` at most every 500 ms, only when the count grew.

## Arguments

A handler reads each argument with a helper such as `optional_number`, which fails the call when the argument has the wrong type or an unknown value.
An ignored option would give the client the answer to another question.
Numbers may also come as decimal or `0x` strings.

## Limits

- The user names the processes a client may read with `--allow <pid or name>` when the server starts, or passes `--allow-any`.
  Every tool opens its target through `Allow::open`, which refuses the others, and `list_processes` leaves them out.
  A refusal reads the same whether or not such a process runs, so a client can't probe for them.
  A pid counts for the run that was alive at the start, and a name for every process that has it.
  Windows can't tell runs of a program apart yet, so there a pid stays allowed when the same program gets it again, but not when another one does.
- A call returns at most 4096 bytes of target memory, counting raw bytes, typed values, inspect text and disassembled code (15 bytes per instruction asked for).
  Addresses and pointer chains don't count.
- Lists default to 50 entries and return at most 1000, with the total count.
- There is no dump tool, because a dump is only useful for its contents, which hard rule 4 keeps on this machine.
- `list_processes` leaves out command lines, which can hold secrets.

| Tool | Library call |
| --- | --- |
| `list_processes` | `processes()` |
| `list_modules` | `modules()` |
| `list_regions` | `readable_regions()` |
| `read_memory` | `read_runs` |
| `read_values` | `resolve_cached`, `read_bytes` |
| `resolve` | `resolve` |
| `inspect` | `inspect` |
| `scan_start` | `scan`, `snapshot` |
| `scan_filter` | `filter`, `filter_snapshot` |
| `scan_undo` | (search) |
| `scan_results` | `read_values` |
| `find` | `find_pattern`, `resolve_match` |
| `find_refs` | `refs` |
| `pointer_scan` | `pointer_scan` (keeps every chain) |
| `pointer_verify` | `verify_chains` on the kept or given chains |
| `disassemble` | `disassemble` |
| `find_code_refs` | `code_refs` |
| `make_signature` | `signatures` |

Every tool is annotated `readOnlyHint: true` and `openWorldHint: false`.
The cap limits what a call returns, not what it reads, so `make_signature` and `find_code_refs` still sweep whole modules, with progress and cancel like scans.
`make_signature` returns only signatures the library verified, each with the `rip` or `abs` that `find` needs to resolve the address again after a restart or rebuild.
`mat_mcp` enables the library's `disasm` and `serde` features explicitly, and on non-x86 hosts these three tools return the library's `Unsupported` error.

## Search

The scan lives in memory, like the CLI's session file: the current step and five to undo, each a candidate list or a snapshot file.
`filter` borrows the current step's list, so steps are never copied, and a snapshot becomes a list once at most 100 000 candidates are left.
A new scan drops the steps of the one before it.
A call that fails or is cancelled changes neither the scan nor the kept chains, and `pointer_verify` also keeps them when none leads to the address, since the address may be wrong.
A filter refuses a process that is not the scanned run (`is_same_run_as`), because a new process reused the pid.
Snapshots live in a folder only the user can read, one per search.
On Unix it is in `/var/tmp`, or in `TMPDIR` if that is set, because a snapshot is as large as the target's writable memory and `/tmp` is often kept in memory itself.
On Unix a snapshot file loses its name as soon as it is open, so a killed server leaves only an empty dir.
On Windows it is deleted when its step leaves the history, and everywhere the dir goes when the server exits.

## Tests

Tests feed JSON-RPC lines to `rpc::serve` and check the replies.
Like the library's tests, they only ever target the test process's own pid.
