# mcp-inventory

Offline inventory and static policy check for MCP (Model Context Protocol) server configuration files. One static Go binary. It reads config files from disk and nothing else.

- Never starts a server, never connects to a URL, never calls a tool.
- Finds MCP configs for Claude Code, Claude Desktop, Codex, Cursor, VS Code, Windsurf, Gemini CLI and Zed, at user and project scope.
- Emits text, JSON or SARIF 2.1.0 (for GitHub code scanning).
- Secrets are redacted in every output. Env vars and headers are reported by name only.
- Each rule id maps to a section of the CC0 [MCP Security Best Practices](https://github.com/mcp-security-project/mcp-security-best-practices) guide.

## What it is not

Other tools already scan MCP servers themselves: tool descriptions, prompt injection, tool poisoning, dependency vulnerabilities, live probing. Examples are snyk/agent-scan, cisco-ai-defense/mcp-scanner and devlab-group/mcp-scanner (Go, SARIF, known-config discovery plus source and live scans). mcp-inventory does none of that. It only answers: which MCP servers are configured on this machine or in this repository, and does the configuration itself break basic hygiene (literal secrets, plain http, unpinned launches, shell wrappers, auto-approval). Use it next to a server scanner, not instead of one.

## Install

```
go install github.com/AbdAlrahmanAlQaroot/mcp-inventory/cmd/mcp-inventory@latest
```

Or build from source:

```
go build -o mcp-inventory ./cmd/mcp-inventory
```

## Usage

```
mcp-inventory                          scan user-level files and the current directory, text output
mcp-inventory --format sarif --output mcp.sarif --no-user --project . --recursive
mcp-inventory --format json
mcp-inventory --config codex:./config.toml --no-user --no-project
mcp-inventory rules
mcp-inventory version
```

Flags:

- `--format text|json|sarif`
- `--output FILE`
- `--fail-on error|warning|note|none` (default `warning`)
- `--project DIR` (repeatable, default current directory), `--recursive`
- `--no-user`, `--no-project`
- `--home DIR`, `--os linux|darwin|windows` (resolve user-level paths for another home or OS)
- `--client NAME` (repeatable), `--config [CLIENT:]PATH` (repeatable), `--disable-rule ID` (repeatable)
- `--ignore-errors`

Exit codes:

- `0`: no findings at or above `--fail-on`
- `1`: findings at or above `--fail-on`
- `2`: usage error, or a config file could not be read or parsed (`--ignore-errors` turns the parse case off)

## Config sources

User scope (relative to the home directory):

- Claude Code: `.claude.json` (top-level `mcpServers` as user scope, `projects[path].mcpServers` as local scope) and `.claude/settings.json` (`enableAllProjectMcpServers`)
- Codex: `.codex/config.toml`, `[mcp_servers.<name>]` tables
- Cursor: `.cursor/mcp.json`
- Claude Desktop: `Library/Application Support/Claude/claude_desktop_config.json` (macOS), `AppData/Roaming/Claude/claude_desktop_config.json` (Windows), `.config/Claude/claude_desktop_config.json` (Linux)
- VS Code: `Code/User/mcp.json` under the same application-data directory, key `servers`
- Windsurf: `.codeium/windsurf/mcp_config.json`
- Gemini CLI: `.gemini/settings.json`
- Zed: `.config/zed/settings.json` (`AppData/Roaming/Zed/settings.json` on Windows), key `context_servers`

Project scope (in each project directory):

- `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`
- `.codex/config.toml`
- `.cursor/mcp.json`
- `.vscode/mcp.json`
- `.gemini/settings.json`
- `.zed/settings.json`

Claude Code, Codex and Cursor locations follow their vendor documentation. The Claude Desktop, VS Code, Windsurf, Gemini CLI and Zed paths follow the clients' commonly documented defaults and should be checked against your client version. Managed or enterprise config locations are not read. JSON files may contain comments and trailing commas.

## Rules

- `inline-secret-env` (error): Credential stored as a literal value in server env. Guide: [05-secrets-data-and-privacy.md#credential-isolation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/05-secrets-data-and-privacy.md#credential-isolation)
- `inline-secret-header` (error): Credential stored as a literal value in a request header. Guide: [05-secrets-data-and-privacy.md#credential-isolation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/05-secrets-data-and-privacy.md#credential-isolation)
- `inline-secret-arg` (error): Credential passed as a literal command-line argument. Guide: [05-secrets-data-and-privacy.md#credential-isolation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/05-secrets-data-and-privacy.md#credential-isolation)
- `inline-secret-url` (error): Credential embedded in the server URL. Guide: [05-secrets-data-and-privacy.md#credential-isolation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/05-secrets-data-and-privacy.md#credential-isolation)
- `insecure-remote-url` (error): Remote MCP endpoint uses plain http. Guide: [04-transport-and-network.md#streamable-http](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/04-transport-and-network.md#streamable-http)
- `tls-verification-disabled` (warning): TLS certificate verification is turned off. Guide: [05-secrets-data-and-privacy.md#encryption-in-transit](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/05-secrets-data-and-privacy.md#encryption-in-transit)
- `unpinned-package` (warning): Server launched from an unpinned package. Guide: [06-local-servers-and-supply-chain.md#dependency-and-artifact-controls](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/06-local-servers-and-supply-chain.md#dependency-and-artifact-controls)
- `unpinned-container-image` (warning): Container image has no tag, or uses latest. Guide: [06-local-servers-and-supply-chain.md#dependency-and-artifact-controls](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/06-local-servers-and-supply-chain.md#dependency-and-artifact-controls)
- `container-weak-isolation` (warning): Container started with weak isolation. Guide: [06-local-servers-and-supply-chain.md#process-sandbox](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/06-local-servers-and-supply-chain.md#process-sandbox)
- `shell-wrapped-command` (warning): Server launched through a shell interpreter. Guide: [03-tools-and-content-security.md#os-commands](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/03-tools-and-content-security.md#os-commands)
- `untrusted-command-location` (warning): Command runs from a temporary, download or relative path. Guide: [06-local-servers-and-supply-chain.md#safe-local-server-installation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/06-local-servers-and-supply-chain.md#safe-local-server-installation)
- `broad-filesystem-root` (warning): Server is given a very broad filesystem root. Guide: [03-tools-and-content-security.md#paths](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/03-tools-and-content-security.md#paths)
- `auto-approve-tools` (warning): Tool calls for this server are approved automatically. Guide: [03-tools-and-content-security.md#approval-and-intent-validation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/03-tools-and-content-security.md#approval-and-intent-validation)
- `project-servers-auto-approved` (error): Project-scope MCP servers are approved by default. Guide: [06-local-servers-and-supply-chain.md#inventory-and-governance](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/06-local-servers-and-supply-chain.md#inventory-and-governance)
- `duplicate-server-name` (warning): Server name defined in more than one scope. Guide: [06-local-servers-and-supply-chain.md#inventory-and-governance](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/06-local-servers-and-supply-chain.md#inventory-and-governance)

Disabled servers (`disabled: true` or `enabled = false`) are still checked for literal secrets and TLS settings; other rules skip them.

## Redaction

- Env var and header values are never stored. Only the names are kept, plus a flag when the value looks like a literal credential.
- Arguments, URLs and commands pass through a redactor: token-shaped values (GitHub, Slack, AWS, OpenAI-style, JWT and similar), values of credential-named flags and assignments, URL userinfo and credential-named query parameters become `[REDACTED]`.
- References such as `${VAR}`, `$VAR`, `%VAR%`, `${env:VAR}` and `${input:id}` are not treated as secrets.
- Redaction is heuristic. Review the output before sharing it.

## GitHub code scanning

`action.yml` is a composite action that builds the binary, scans the checked-out repository (user-level files are skipped), uploads SARIF and then applies the exit code:

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  mcp-inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AbdAlrahmanAlQaroot/mcp-inventory@v0.1.0
        with:
          fail-on: error
```

SARIF locations for project files are repository-relative with `uriBaseId` `%SRCROOT%`. The inventory is attached to the run under `properties.inventory`.

## Development

```
go build ./...
go vet ./...
```

## Licence

Apache-2.0 for the code. The rule mappings link to the MCP Security Best Practices guide, which is CC0-1.0.
