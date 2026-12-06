# pinhole-mcp

Secure, host-side "pinhole" MCP script-wrapper server, `stdio`↔Streamable HTTP bridge, and `.pinhole` promotion CLI.

## Install

```bash
cargo install --locked --path .
```

## CLI Usage

### `pinhole-mcp run`

Starts an ephemeral host-side HTTP MCP server for the resolved workspace profile, exports `ZP_PINHOLE_MCP_URL` and `ZP_PINHOLE_MCP_TOKEN` to `<cmd...>`, shuts down cleanly on exit, and propagates the child's exit code.

If `~/.config/ZeePal/pinhole-mcp/<profile>/` does not exist, `run` skips starting the server and `exec`s `<cmd...>` directly (zero overhead).

```bash
pinhole-mcp run \
  [--profile <name>] \
  [--workspace <dir>] \
  [--bind 169.254.100.1] \
  [--port-range 4110-4999] \
  -- <cmd...>
```

### `pinhole-mcp bridge`

Runs inside a sandboxed agent (e.g. `agentwrap`) as a standard `stdio` MCP server, proxying newline-delimited JSON-RPC to `ZP_PINHOLE_MCP_URL` with `Authorization: Bearer $ZP_PINHOLE_MCP_TOKEN`. Exits `0` immediately if either env var is unset or empty.

```bash
pinhole-mcp bridge
```

### `pinhole-mcp promote`

Validates a project's `.pinhole` directory (rejecting symlinks and invalid manifests/scripts before diffing), displays `git diff --no-index` (respecting `delta` / git pager) or `meld` with `--gui`, prompts `[y/N]`, and cleanly syncs files into `~/.config/ZeePal/pinhole-mcp/<profile>/` (`0755` for scripts, `0644` for `manifest.yaml`, removing stale files).

```bash
pinhole-mcp promote [--src <dir>] [--dest <dir>] [--profile <name>] [--gui]
```

## `manifest.yaml` (`schema_version: 1`)

```yaml
schema_version: 1
description: Host-side deployment helpers
workspace:
  required: true
  allow_prefixes:
    - ~/git/ZeePal
environment:
  default: baseline # baseline | clear
  pass-add: [AWS_PROFILE]
  pass-remove: [TERM]
  set:
    ENV_MODE: safe
tools:
  deploy:
    description: Deploy a release tag
    script: scripts/deploy.sh
    timeout_seconds: 60
    confirm: true
    args:
      env:
        type: enum
        values: [staging, prod]
        flag: --env
        required: true
      dry_run:
        type: boolean
        flag: --dry-run
      retries:
        type: integer
        min: 0
        max: 5
        flag: --retries
        default: 1
      tags:
        type: array
        flag: --tag
        repeat_flag: true
        max_items: 5
        items:
          type: string
          pattern: '^[a-z0-9._-]+$'
          max_len: 32
      target:
        type: string
        pattern: '^[a-zA-Z0-9._-]+$'
        max_len: 64
        position: 0
        required: true
```

Every script receives trusted host variables `ZP_PINHOLE_WORKSPACE` (canonicalized) and `ZP_PINHOLE_PROFILE`, and is executed directly via `execve` (never via a shell) in its own process group.

## Harness Wrappers

Wrap `agentwrap` with `pinhole-mcp run` on the host side so `pinhole-mcp` starts the ephemeral server (only when a matching profile exists) and passes `ZP_PINHOLE_MCP_URL` and `ZP_PINHOLE_MCP_TOKEN` into `agentwrap`:

```sh
#!/bin/sh
exec pinhole-mcp run -- /usr/local/bin/agentwrap /usr/local/bin/agy "$@"
```

Replace `pinhole-mcp` with its full path (e.g. `/usr/local/bin/pinhole-mcp` or `$HOME/.cargo/bin/pinhole-mcp`) if your wrapper runs with a minimal `PATH`. Ensure `agentwrap` forwards `ZP_PINHOLE_MCP_URL` and `ZP_PINHOLE_MCP_TOKEN` into the sandbox and allows TCP traffic to the `--bind` address (`169.254.100.1` by default).

## T3 Code `settings.json`

Define `pinhole` globally with `enabled: false`, then enable it per project under `projectSettingsOverrides`:

```json
{
  "mcpServers": {
    "pinhole": {
      "enabled": false,
      "transport": {
        "type": "stdio",
        "command": "pinhole-mcp",
        "args": ["bridge"],
        "env": []
      }
    }
  },
  "projectSettingsOverrides": {
    "<project-id>": {
      "mcpServers": {
        "pinhole": { "enabled": true }
      }
    }
  }
}
```

Look up `<project-id>` values from T3 Code's SQLite state:

```bash
sqlite3 ~/.t3/userdata/statev2.sqlite \
  'SELECT project_id, title, workspace_root FROM projection_projects WHERE deleted_at IS NULL;'
```
