# Vexora MCP server

A dependency-free [Model Context Protocol](https://modelcontextprotocol.io)
server for Vexora, implemented in Ruby and speaking MCP over stdio.

It exposes **all 86 Vexora modules** as individual MCP tools, plus discovery,
search, module-info, generic/single/batch-run and console tools (92 tools total):

| Tool | Purpose |
| --- | --- |
| `list_modules` | Every module with description, options and MITRE ATT&CK mapping |
| `search_modules` | Search modules by keyword and/or MITRE ATT&CK ID, name or tactic |
| `module_info` | One module's options and MITRE mapping |
| `run_module` | Run any module by name with an options object |
| `run_modules` | Run modules in sequence with shared options and per-module overrides |
| `console` | Run Vexora console commands (`use …; set …; run`) |
| `<module>` | One tool per module, e.g. `secrets`, `wordpress`, `github`, `all` |

Resources (5):

- `vexora://modules` — complete module catalogue as JSON
- `vexora://mitre` — complete technique reference and module index
- `vexora://readme` — this repository's README
- `vexora://version` — server name and version JSON
- `vexora://changelog` — release history

Resource templates (2):

- `vexora://modules/{module}` — options, defaults and MITRE mapping for one module
- `vexora://mitre/{technique}` — technique metadata and mapped modules

Prompts (4):

- `authorized_recon` — a safe starting prompt for an authorized target
- `web_recon` — web fingerprinting, headers, secrets, APIs and exposed files workflow
- `exposed_panels_recon` — Actuator, Grafana, QuestDB, Kubernetes, Docker, Prometheus and service checks
- `local_radio_recon` — local Wi-Fi and Bluetooth inventory on an authorized machine

Every tool result includes JSON `content` and, on modern clients,
`structuredContent`. A module-level `mitre` mapping is attached automatically;
individual findings also carry their own ATT&CK techniques.

## Requirements

- Ruby 2.6+ (the repository currently runs on Ruby 4.x)
- Installed via `gem install Vexora` or checked out locally

## Launch

When installed as a gem:

```bash
vexora-mcp
```

Or from a local checkout:

```bash
ruby /absolute/path/to/Vexora/exe/vexora-mcp
```

The server reads newline-delimited JSON-RPC from stdin and writes responses to
stdout. Nothing else is written to stdout: module console output and the run-all
progress are captured, so the protocol stream stays clean. Server diagnostics
and scanner warnings go to stderr.

When run from an interactive terminal the server prints a one-line startup
banner to stderr (stdout stays reserved for JSON-RPC); when launched by a
client over a pipe it stays silent. From a local checkout, verify it end to end
with:

```bash
make mcp-test
```

Get the absolute path once:

```bash
realpath exe/vexora-mcp
```

## Client setup

The JSON files in [`clients/`](clients/) are ready to copy. Replace
`/absolute/path/to/Vexora/exe/vexora-mcp` with your real path first.

### Claude Code

When installed via `gem install Vexora`:

```bash
# Project scope (default)
claude mcp add vexora -- vexora-mcp

# User-wide across all projects
claude mcp add --scope user vexora -- vexora-mcp

# With optional API keys
claude mcp add --scope user \
  -e GITHUB_TOKEN=ghp_xxx \
  -e SHODAN_API_KEY=xxx \
  vexora -- vexora-mcp
```

Or from a local checkout:

```bash
claude mcp add vexora -- ruby /absolute/path/to/Vexora/exe/vexora-mcp
```

Verify registration:

```bash
claude mcp list
```

Or add to `.mcp.json` / `~/.claude.json`:

```json
{
  "mcpServers": {
    "vexora": {
      "command": "vexora-mcp",
      "env": {}
    }
  }
}
```

For a local checkout in `.mcp.json`, set `"command": "ruby"` and `"args": ["/absolute/path/to/Vexora/exe/vexora-mcp"]`.

### OpenCode (V2)

Copy [`clients/opencode.json`](clients/opencode.json) into `opencode.json` / `opencode.jsonc` in your project root or `~/.config/opencode/opencode.json`. V2 stores servers under `mcp.servers`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "vexora": {
        "type": "local",
        "command": ["vexora-mcp"],
        "protocol": "legacy",
        "timeout": { "execution": 600000 },
        "environment": {}
      }
    }
  }
}
```

For a local checkout, set `"command": ["ruby", "/absolute/path/to/Vexora/exe/vexora-mcp"]`.
`protocol: "legacy"` skips OpenCode's discovery probe and speaks the classic `initialize` handshake. Tools appear as `vexora_<tool>` (for example `vexora_secrets`).

### Claude Desktop

Add to:
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

Template: [`clients/claude_desktop.json`](clients/claude_desktop.json). Use `"command": "vexora-mcp"` (or the full path from `which vexora-mcp` if Claude Desktop does not inherit your shell `PATH`).

### Cursor

Copy [`clients/cursor.json`](clients/cursor.json) to `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (project).

### Trae

Copy [`clients/trae.json`](clients/trae.json) to `~/.trae/mcp.json` or `.trae/mcp.json`.

### VS Code / GitHub Copilot

Copy [`clients/vscode.json`](clients/vscode.json) to `.vscode/mcp.json`.

### Windsurf, Cline & Roo Code

These clients all use the `mcpServers` JSON shape ([`clients/windsurf.json`](clients/windsurf.json) / [`clients/claude_desktop.json`](clients/claude_desktop.json)):

- **Windsurf:** `~/.codeium/windsurf/mcp_config.json`
- **Cline:** Cline panel → **MCP Servers** → **Configure MCP Servers**
- **Roo Code:** Roo Code panel → **MCP Servers** → **Edit Global / Project MCP** (`.roo/mcp.json`)

### Zed

Copy [`clients/zed.json`](clients/zed.json) into `~/.config/zed/settings.json`.

## Environment variables

Pass these through the client config's `env` / `environment` block:

| Variable | Module |
| --- | --- |
| `GITHUB_TOKEN` | `github` (raises rate limits) |
| `SHODAN_API_KEY` | `shodan` |
| `CENSYS_API_ID` + `CENSYS_API_SECRET` | `censys` |

Prefer environment variables over putting tokens in tool arguments: arguments
may be stored in client logs.

## Example prompts

- "List Vexora modules, then run `tech_fingerprint` against
  `https://example.com` and summarize the MITRE techniques."
- "Use `search_modules` with `mitre=T1046` to find service-discovery modules."
- "Use `run_modules` with shared `TARGET` to run `security_headers`, `cookies`
  and `secrets` in one call."
- "Use `secrets` and `security_headers` on this authorized staging URL."
- "Run `wordpress` against the authorized target and explain each finding."
- "Run `all` with `ONLY=secrets,security_headers,wordpress` on the target and
  point me at the generated log."
- "Use the `console` tool to run: `use cookies; set TARGET https://example.com; run`."

## Safety

Vexora performs active reconnaissance. Only use these tools against systems you
own or have explicit written permission to assess. The `all` and `report` tools
run other modules and can take a long time; scope them with `ONLY` / `SKIP`.

## Troubleshooting

- **Server seems to hang or prints nothing** — expected: it waits silently for
  JSON-RPC input on stdin (interactive terminals show a banner on stderr).
  Run `make mcp-test` to confirm the handshake and tool list work.
- **Client cannot start the server** — run the launch command manually. It
  should wait for JSON-RPC input, not print a banner on stdout.
- **`Unknown command: ruby`** — use an absolute Ruby path in the client config
  (for example `/opt/homebrew/opt/ruby/bin/ruby`).
- **Tool list is empty** — check the client's MCP logs; the server writes
  diagnostics to stderr only.
- **`all` is slow** — pass `ONLY` with a few modules or use `SKIP`.
- **Missing API key errors** — set the environment variables in the client MCP
  config, not in the repository.
