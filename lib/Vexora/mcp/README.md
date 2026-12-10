# Vexora MCP server

A dependency-free [Model Context Protocol](https://modelcontextprotocol.io)
server for Vexora, implemented in Ruby and speaking MCP over stdio.

It exposes **all 68 Vexora modules** as individual MCP tools, plus discovery,
module-info, generic-run and console tools:

| Tool | Purpose |
| --- | --- |
| `list_modules` | Every module with description, options and MITRE ATT&CK mapping |
| `module_info` | One module's options and MITRE mapping |
| `run_module` | Run any module by name with an options object |
| `console` | Run Vexora console commands (`use …; set …; run`) |
| `<module>` | One tool per module, e.g. `secrets`, `wordpress`, `github`, `all` |

Resources:

- `vexora://modules` — complete module catalogue as JSON
- `vexora://mitre` — complete technique reference and module index
- `vexora://readme` — this repository's README

Prompt:

- `authorized_recon` — a safe starting prompt for an authorized target

Every tool result includes JSON `content` and, on modern clients,
`structuredContent`. A module-level `mitre` mapping is attached automatically;
individual findings also carry their own ATT&CK techniques.

## Requirements

- Ruby 2.6+ (the repository currently runs on Ruby 4.x)
- No gems beyond the Ruby standard library
- Vexora checked out locally

## Launch

```bash
ruby /absolute/path/to/Vexora/exe/vexora-mcp
```

The server reads newline-delimited JSON-RPC from stdin and writes responses to
stdout. Nothing else is written to stdout: module console output and the run-all
progress are captured, so the protocol stream stays clean. Server diagnostics
and scanner warnings go to stderr.

Get the absolute path once:

```bash
realpath exe/vexora-mcp
```

## Client setup

The JSON files in [`clients/`](clients/) are ready to copy. Replace
`/absolute/path/to/Vexora/exe/vexora-mcp` with your real path first.

### Claude Code

```bash
claude mcp add vexora -- ruby /absolute/path/to/Vexora/exe/vexora-mcp
```

Or add to `.mcp.json` / the user config:

```json
{
  "mcpServers": {
    "vexora": {
      "command": "ruby",
      "args": ["/absolute/path/to/Vexora/exe/vexora-mcp"]
    }
  }
}
```

### Cursor

Copy [`clients/cursor.json`](clients/cursor.json) to `~/.cursor/mcp.json` or
`.cursor/mcp.json` in the project.

### Trae

Copy [`clients/trae.json`](clients/trae.json) to the Trae MCP settings file
(usually `~/.trae/mcp.json` or the project `.trae/mcp.json`).

### OpenCode (V2)

Copy [`clients/opencode.json`](clients/opencode.json) into `opencode.json` or
`opencode.jsonc`. V2 stores servers under `mcp.servers`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "vexora": {
        "type": "local",
        "command": ["ruby", "/absolute/path/to/Vexora/exe/vexora-mcp"],
        "protocol": "legacy",
        "timeout": { "execution": 600000 }
      }
    }
  }
}
```

`protocol: "legacy"` skips OpenCode's 2026-07-28 discovery probe and speaks the
classic `initialize` handshake. Tools appear as `vexora_<tool>` (for example
`vexora_secrets`).

### VS Code / GitHub Copilot

Copy [`clients/vscode.json`](clients/vscode.json) to `.vscode/mcp.json`.

### Claude Desktop, Windsurf, Cline, Roo Code

These clients use the `mcpServers` shape. Copy
[`clients/claude_desktop.json`](clients/claude_desktop.json) or
[`clients/windsurf.json`](clients/windsurf.json) into the client's MCP config.

### Zed

Copy [`clients/zed.json`](clients/zed.json) into Zed's `settings.json`.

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

- **Client cannot start the server** — run the launch command manually. It
  should wait silently for JSON-RPC input, not print a banner.
- **`Unknown command: ruby`** — use an absolute Ruby path in the client config
  (for example `/opt/homebrew/opt/ruby/bin/ruby`).
- **Tool list is empty** — check the client's MCP logs; the server writes
  diagnostics to stderr only.
- **`all` is slow** — pass `ONLY` with a few modules or use `SKIP`.
- **Missing API key errors** — set the environment variables in the client MCP
  config, not in the repository.
