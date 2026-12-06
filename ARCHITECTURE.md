# ARCHITECTURE

`pinhole-mcp` is a **host-side security boundary** for exposing narrowly scoped, user-vetted host scripts to sandboxed coding agents over MCP. It does **not** weaken the sandbox (`agentwrap` / bubblewrap); instead, it opens a single authenticated, ephemeral HTTP "pinhole" bound to a host-only link-local address (`169.254.100.1`), validates every tool call against a strict manifest schema, and executes pinned host scripts directly via `execve`.

## The short version

1. **Repo authors** propose tools in `<repo>/.pinhole/` (untrusted until reviewed).
2. **The host user** runs `pinhole-mcp promote`, which rejects symlinks, validates `manifest.yaml` and referenced scripts, shows a diff (`git diff --no-index` / `meld`), prompts `[y/N]`, and syncs clean copies (`0644`/`0755`) into `~/.config/ZeePal/pinhole-mcp/<profile>/`.
3. **Harness wrappers** run `pinhole-mcp run -- /usr/local/bin/agentwrap <harness> "$@"`.
4. If no matching profile exists, `pinhole-mcp run` `exec`s the wrapped command directly (zero port, zero overhead).
5. If a profile exists, `pinhole-mcp run` verifies ownership/permissions/symlinks/workspace prefix, binds a free port on `169.254.100.1`, generates an in-memory 256-bit CSPRNG Bearer token, exports `ZP_PINHOLE_MCP_URL` and `ZP_PINHOLE_MCP_TOKEN` to the child, and watches the profile dir via Linux `inotify`.
6. **Inside the sandbox**, the MCP client launches `pinhole-mcp bridge`, which proxies `stdio` JSON-RPC to `POST /mcp` and forwards `GET /mcp` SSE `notifications/tools/list_changed` events back to `stdout`.
7. On `tools/call`, the host server re-validates all arguments, optionally prompts via `kdialog --yesno`, re-verifies the script with `O_NOFOLLOW`, and executes it directly via `execve` in its own process group with a strict environment and timeout.

## Main flow

```text
+------------------------------------------------------------------------------+
|  HOST (trusted)                                                              |
|                                                                              |
|  ~/.config/ZeePal/pinhole-mcp/<profile>/   <---  pinhole-mcp promote         |
|    - manifest.yaml (0644, no symlinks)           (human diff + [y/N] gate)   |
|    - scripts (0755, no symlinks)                                             |
|         |                                                                    |
|         v  (inotify watch + O_NOFOLLOW + uid/mode checks)                    |
|  pinhole-mcp run                                                             |
|    - binds http://169.254.100.1:<port>/mcp                                   |
|    - holds 256-bit CSPRNG Bearer token in RAM only                           |
|    - validates args -> optional kdialog -> execve(script) in own pgrp        |
|         ^                               |                                    |
|         | HTTP POST /mcp + GET /mcp SSE | spawns child with                  |
|         | (Authorization: Bearer ...)   | ZP_PINHOLE_MCP_{URL,TOKEN}         |
|  =======|===============================|==================================  |
|  SANDBOX (agentwrap / untrusted)        v                                    |
|                                    agentwrap -> harness (T3 / agy / ...)     |
|                                         |                                    |
|                                         v  (MCP stdio JSON-RPC)              |
|                                    pinhole-mcp bridge                        |
|                                      - exits 0 if env vars unset             |
|                                      - proxies stdin/stdout <-> HTTP/SSE     |
+------------------------------------------------------------------------------+
```

## Trust boundaries

### 1) Promotion boundary (`.pinhole` -> `~/.config/ZeePal/pinhole-mcp/<profile>/`)
A repository's `.pinhole/` directory is treated as **untrusted** (an agent or PR can edit it). `pinhole-mcp run` never executes anything directly from the workspace.
- `pinhole-mcp promote` is the explicit human review gate: rejects symlinks in both source and destination, validates `manifest.yaml` and all referenced scripts before diffing, displays `git diff --no-index` (or `meld --gui`), requires explicit `[y/N]` confirmation, enforces strict modes (`0644` manifest, `0755` scripts/dirs), and prunes stale files.

### 2) Transport & authentication boundary
- Binds only to `--bind` (`169.254.100.1` by default) on a free port in `--port-range` (`4110-4999`).
- Generates a fresh 256-bit CSPRNG Bearer token per session in memory (never written to disk).
- Enforces constant-time Bearer token verification (`subtle::ConstantTimeEq`) in middleware on **every** HTTP route (`POST /mcp`, `GET /mcp` SSE, and fallback routes), returning `401 Unauthorized` otherwise.
- Server shuts down cleanly as soon as the wrapped child exits, invalidating the port and token.

### 3) Manifest & argument validation boundary
- Profile dir, `manifest.yaml`, intermediate directories, and every referenced script must be owned by the current effective UID (or root), not group/world-writable (`mode & 0o022 == 0`), free of symlinks (`O_NOFOLLOW`), and canonicalize strictly inside the profile directory (no `..` or absolute paths).
- Resolved workspace (canonicalized) must match `workspace.allow_prefixes` (component-aware path prefix check with `~/` expansion).
- Every `tools/call` rejects unknown arguments and validates every value before `execve`:
  - Rejects NUL bytes (`\0`) everywhere.
  - Rejects control characters and newlines unless `allow_newlines: true` (still rejecting `\0` and non-newline control chars).
  - Rejects leading `-` on strings unless `allow_leading_dash: true` (prevents option injection).
  - Requires `pattern` (regex) and `max_len` on every `type: string`, and `max_items` on every `type: array`.
  - Separates positional arguments after `--` in explicit `0..N` order.
- `inotify`-triggered manifest reloads re-run every security check (symlinks, ownership, mode, schema, scripts, workspace prefix) and keep the last-known-good manifest if a reload fails.

### 4) Execution & containment boundary
- Scripts are re-verified via `O_NOFOLLOW` + `fstat` immediately before launch (minimizing TOCTOU) and executed directly via `execve` (`Command::new`) — **never** through `sh -c`.
- Environment starts from `clear` or a narrow `baseline` allowlist (`HOME`, `USER`, `LOGNAME`, `PATH`, `LANG`, `TERM`, `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`), applies `pass-add`/`pass-remove`/`set`, and finally injects trusted host variables (`ZP_PINHOLE_WORKSPACE`, `ZP_PINHOLE_PROFILE`) that manifest config cannot override or remove.
- Optional `confirm: true` gates execution behind a host-side `kdialog --yesno` prompt (fail-closed if declined or if `kdialog` cannot launch).
- Each script runs in its own process group (`process_group(0)`); exceeding `timeout_seconds` sends `SIGKILL` to the entire process group (`kill(-pgid, SIGKILL)`).

## Security properties that matter here

- **Zero ambient authority.** Missing profile dir means no server, no open port, and direct `exec` passthrough.
- **No repo-controlled code execution.** Only promoted files under `~/.config/ZeePal/pinhole-mcp/<profile>/` are loaded or executed.
- **Defense in depth on arguments.** Both JSON Schema (`tools/list`) and server-side validation (`tools/call`) enforce types, regexes, lengths, bounds, and dash/control-char rules.
- **No shell interpolation.** Arguments are passed as raw `argv` elements via `execve`.
- **No token on disk.** The 256-bit Bearer token lives only in host process memory and the child's environment.
- **Zero-CPU hot reload.** Linux `inotify` watches the profile directory (catching atomic renames and `promote` syncs) and pushes MCP `notifications/tools/list_changed` over authenticated SSE.

## Non-goals and assumptions

- **Script safety is the author's responsibility.** `pinhole-mcp` guarantees *which* script runs and *what* arguments reach it; a promoted script that unsafely `eval`s input or follows symlinks in world-writable directories (e.g. `/tmp`) can still be misused.
- **Per-session bearer scope.** Any process inside the same sandbox session that can read `ZP_PINHOLE_MCP_TOKEN` can call the tools allowed for that session's profile.
- **Sandbox enforcement belongs to `agentwrap`.** `pinhole-mcp` assumes `agentwrap` isolates the agent filesystem/network and only permits reaching the `--bind` link-local endpoint.

## Subcommands at a glance

| Subcommand | Runs on | Purpose |
| --- | --- | --- |
| `pinhole-mcp run` | Host | Validate profile, start ephemeral HTTP/SSE MCP server, run wrapped child |
| `pinhole-mcp bridge` | Sandbox | Proxy MCP `stdio` JSON-RPC <-> authenticated HTTP POST & SSE |
| `pinhole-mcp promote` | Host | Validate `.pinhole`, diff (`git diff` / `meld`), confirm `[y/N]`, sync to profile dir |

## Repo map

- `src/main.rs` — CLI entry point and subcommand dispatch
- `src/cli.rs` — `clap` argument definitions for `run`, `bridge`, `promote`
- `src/workspace.rs` — workspace resolution, git-root lookup, profile paths, prefix checks
- `src/security.rs` — CSPRNG token, constant-time auth, `O_NOFOLLOW`, symlink/uid/mode verification
- `src/manifest.rs` — `manifest.yaml` schema (`schema_version: 1`) parsing and validation
- `src/args.rs` — argument validation, injection defense, `argv` construction, JSON Schema generation
- `src/executor.rs` — env construction, `kdialog` confirmation, `execve` + process-group timeout
- `src/mcp.rs` — JSON-RPC 2.0 / MCP handlers and fail-safe manifest hot-reload
- `src/server.rs` — Axum router, Bearer auth middleware, `POST /mcp`, `GET /mcp` SSE, port-range binding
- `src/run.rs` — `run` lifecycle, zero-overhead fast path, Linux `inotify` watcher
- `src/bridge.rs` — `stdio` <-> Streamable HTTP + SSE notification listener
- `src/promote.rs` — `.pinhole` pre-diff validation, `git diff`/`meld`, confirmation, strict-mode sync
- `tests/integration.rs` — schema, security, auth, timeout, hot-reload SSE, promote, and E2E tests
