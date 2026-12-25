# AGENTS.md: `mat_mcp`

The [hard rules](../../AGENTS.md#hard-rules) and the [Windows hard rules](../../AGENTS.md#hard-rules-windows) apply.
Hard rule 1 lets this crate write to a target only in `write_value`, through `Process::write_bytes`, and in `patch_memory`, through `Patch`.
Do not add another tool that writes until the user has extended rule 1 to it.

## Scope

The `mat-mcp` binary is an MCP server over stdio for the [`mat` library](../mat/AGENTS.md).
`main.rs` sets up logging, `allow.rs` holds which processes and dumps the user allowed, `rpc.rs` speaks the protocol, and `tools.rs` holds one schema and one handler function per tool.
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

- A client may read and change every process the user can, unless the user names some with `--allow <pid, name or @dump file>` when the server starts.
  `--allow-any` adds every process to those, which is only of use together with a dump.
  Every tool opens its target through `Allow::open`, which refuses the others, and `list_processes` leaves them out.
  A refusal reads the same whether or not such a process runs, so a client can't probe for them.
  A pid counts for the run that was alive at the start, and a name for every process that has it.
  A dump counts by its file as the user wrote it, also with `--allow-any`, so a client can't open or probe for other files.
  A scan of a dump is filtered in that dump, never in the process it came from.
- A call returns at most 4096 bytes of target memory, counting raw bytes, typed values, inspect text with the strings it shows, and disassembled code (15 bytes per instruction asked for).
  Addresses, pointer chains and the names of modules, symbols, classes and fields don't count.
- Lists default to 50 entries and return at most 1000, with the total count.
- There is no dump tool, because a dump is only useful for its contents, which hard rule 4 keeps on this machine.
- `list_processes` leaves out command lines, which can hold secrets.

| Tool | Library call |
| --- | --- |
| `list_processes` | `Process::list` |
| `list_modules` | `Map::modules` |
| `list_symbols` | `symbols` |
| `list_classes` | `classes` |
| `list_regions` | `Memory::regions` |
| `read_memory` | `Memory::read_holes` |
| `read_values` | `Resolver::resolve`, `Memory::read_values` |
| `resolve` | `Expr::resolve` |
| `inspect` | `inspect` |
| `scan_start` | `Session::start` |
| `scan_filter` | `Session::filter` |
| `scan_undo` | `Session::undo` |
| `scan_results` | `Session::page`, `Session::now` |
| `find` | `find`, `Resolve::follow` |
| `find_refs` | `refs` |
| `find_objects` | `objects` |
| `pointer_scan` | `ChainSearch` (keeps every chain) |
| `pointer_verify` | `verify_chains` on the kept or given chains |
| `disassemble` | `disassemble` |
| `find_code_refs` | `code_refs` |
| `make_signature` | `signatures` |
| `write_value` | `Process::write_bytes` |
| `patch_memory` | `Patch::apply` |

Every tool is annotated `openWorldHint: false`, those that write `readOnlyHint: false` and `destructiveHint: true`, and the others `readOnlyHint: true`.
The cap limits what a call returns, not what it reads, so `make_signature` and `find_code_refs` still sweep whole modules, with progress and cancel like scans.
`make_signature` returns only signatures the library verified, each with the `rip` or `abs` that `find` needs to resolve the address again after a restart or rebuild.
`mat_mcp` enables the library's `disasm` and `serde` features explicitly, and on non-x86 hosts these three tools return the library's `Unsupported` error.

## Scan

The scan is the library's `Session` in a temporary file (`Session::temporary`), which only the user can read and which is gone with the server, even when it is killed.
On Unix it is in `/var/tmp`, or in `TMPDIR` if that is set, because it can grow as large as the target's writable memory and `/tmp` is often kept in memory itself.
A new scan replaces the one before it.
A call that fails or is cancelled changes neither the scan nor the kept chains, and `pointer_verify` also keeps them when none leads to the address, since the address may be wrong.
A filter refuses a process that is not the scanned run, because a new process reused the pid.
A reply lists the first candidates only while there are at most 1000, since more of them say nothing yet.

## Tests

Tests feed JSON-RPC lines to `rpc::serve` and check the replies.
Like the library's tests, they only ever target the test process's own pid.
