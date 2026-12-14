# mcp-inventory

Lists the MCP servers configured on a machine or in a repo and flags risky configuration (inline secrets, unpinned `npx`/`uvx` launches, auto-approval flags). For people who use AI coding clients and want to audit their MCP setup, or add the check to CI. One static Go binary; offline: it reads config files and never starts a server or opens a connection.

    go install github.com/AbdAlrahmanAlQaroot/mcp-inventory/cmd/mcp-inventory@latest
    mcp-inventory

Early release (v0.2.0). A GitHub Action is available; see below.

- Never starts a server, never connects to a URL, never calls a tool.
- Finds MCP configs for Claude Code, Claude Desktop, Codex, Copilot CLI, Cursor, VS Code, Windsurf, Gemini CLI and Zed, at user, project and system scope.
- Emits text, JSON or SARIF 2.1.0 (for GitHub code scanning).
- Secrets are redacted in every output. Env vars and headers are reported by name only.
- Each rule id maps to a section of the CC0 [MCP Security Best Practices](https://github.com/mcp-security-project/mcp-security-best-practices) guide.

## Install

Install with Go (see the top of this page), or build from source:

```
git clone https://github.com/AbdAlrahmanAlQaroot/mcp-inventory
cd mcp-inventory
go build -o mcp-inventory ./cmd/mcp-inventory
```

## Usage

```
mcp-inventory                          scan user-level files and the current directory, text output
mcp-inventory --format sarif --output mcp.sarif --no-user --project . --recursive
mcp-inventory --format json
mcp-inventory --config codex:./config.toml --no-user --no-project
mcp-inventory snapshot --output mcp-baseline.json
mcp-inventory --baseline mcp-baseline.json
mcp-inventory rules
mcp-inventory version
```

Flags:

- `--format text|json|sarif`
- `--output FILE`
- `--fail-on error|warning|note|none` (default `warning`)
- `--project DIR` (repeatable, default current directory), `--recursive`
- `--no-user`, `--no-project`
- `--home DIR`, `--os linux|darwin|windows` (resolve user-level and system paths for another home or OS)
- `--absolute-paths` (keep absolute home paths in SARIF)
- `--client NAME` (repeatable), `--config [CLIENT:]PATH` (repeatable), `--disable-rule ID` (repeatable)
- `--baseline FILE` (add drift findings for capability expansion since a snapshot to the normal scan, see [Drift check](#drift-check))
- `--ignore-errors`

`snapshot` takes `--output` and the same discovery flags as `scan`.

Exit codes:

- `0`: no findings at or above `--fail-on`
- `1`: findings at or above `--fail-on`
- `2`: usage error, or a config file could not be read or parsed (`--ignore-errors` turns the parse case off)
## How it differs from other MCP scanners

Compared from each project's own README and docs.

- [devlab-group/mcp-scanner](https://github.com/devlab-group/mcp-scanner) (Go, Apache-2.0): scans source trees, npm and PyPI packages and live remote or stdio servers for injection, SSRF, path traversal, poisoned tool descriptions, hidden Unicode and vulnerable dependencies. Its [`known-configs`](https://github.com/devlab-group/mcp-scanner/blob/master/docs/cli.md) command lists servers from common client config paths (its docs name Claude Desktop, VS Code and Cursor), and with `--run` connects to them (stdio entries only with `--include-stdio`). It emits SARIF per scanned target. Its documented checks are about the server's behaviour and content; I did not find a rule in its docs for how a client config launches a server (inline secrets in env or headers, unpinned `npx`/`uvx`/container launches, shell wrappers, auto-approval flags, duplicate names across scopes).
- [snyk/agent-scan](https://github.com/snyk/agent-scan) (Python, Apache-2.0): discovers agent configs across many clients, connects to the servers to read tool descriptions, and sends data to the Snyk analysis API for prompt injection, tool poisoning and toxic-flow risks ([scanning docs](https://github.com/snyk/agent-scan/blob/main/docs/scanning.md), [risk reference](https://github.com/snyk/agent-scan/blob/main/docs/risks.md)).
- [cisco-ai-defense/mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) (Python, Apache-2.0): scans servers with YARA, optional LLM and API analyzers; `--scan-known-configs` connects to servers found in well-known client configs.

mcp-inventory does none of that. It never starts a server or opens a connection, so it needs no network and cannot be harmed by a hostile server. It reads config locations including Claude Code (managed and plugin files), Codex, Copilot CLI, Windsurf channels, Gemini CLI system settings, Zed, keeps a per-server inventory, and checks the configuration itself with rule ids mapped to the MCP security guide. Use it next to a server scanner, not instead of one.

## Config sources

User scope (relative to the home directory):

- Claude Code: `.claude.json` (top-level `mcpServers` as user scope, `projects[path].mcpServers` as local scope), `.claude/settings.json` (`enableAllProjectMcpServers`), and plugin files under `.claude/plugins` (`.mcp.json` and `.claude-plugin/plugin.json`)
- Codex: `.codex/config.toml`, `[mcp_servers.<name>]` tables
- Cursor: `.cursor/mcp.json`
- Claude Desktop: `Library/Application Support/Claude/claude_desktop_config.json` (macOS), `AppData/Roaming/Claude/claude_desktop_config.json` (Windows), `.config/Claude/claude_desktop_config.json` (Linux)
- VS Code: `Code/User/mcp.json` under the same application-data directory, key `servers`
- Copilot CLI: `.copilot/mcp-config.json`, key `mcpServers`
- Windsurf: `.codeium/windsurf/mcp_config.json`, plus the `windsurf-next` and `windsurf-insiders` channel directories
- Gemini CLI: `.gemini/settings.json`
- Zed: `.config/zed/settings.json` (`AppData/Roaming/Zed/settings.json` on Windows), key `context_servers`

System scope (absolute locations, read only when user scope is on; with `--home DIR` they are resolved under `DIR` instead of `/`):

- Claude Code managed-mcp.json: `/Library/Application Support/ClaudeCode/` (macOS), `/etc/claude-code/` (Linux and WSL), `C:\Program Files\ClaudeCode\` (Windows)
- Gemini CLI system settings: `/Library/Application Support/GeminiCli/settings.json` (macOS), `/etc/gemini-cli/settings.json` (Linux), `C:\ProgramData\gemini-cli\settings.json` (Windows)

Project scope (in each project directory):

- `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude-plugin/plugin.json`
- `.codex/config.toml`
- `.cursor/mcp.json`
- `.vscode/mcp.json`
- `.gemini/settings.json`
- `.zed/settings.json`

Documentation used:

- Claude Code: [MCP](https://code.claude.com/docs/en/mcp) (scopes, plugin `.mcp.json` and `plugin.json`) and [managed MCP](https://code.claude.com/docs/en/managed-mcp) (managed-mcp.json paths)
- Claude Desktop: [Connect to local MCP servers](https://modelcontextprotocol.io/docs/develop/connect-local-servers)
- VS Code and Copilot: [MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) (`.vscode/mcp.json` and profile `mcp.json` with `servers`; `~/.copilot/mcp-config.json` with `mcpServers`)
- Windsurf: [Windsurf import settings in the Devin CLI docs](https://docs.devin.ai/cli/reference/configuration/read-config-from) (`~/.codeium/<channel>/mcp_config.json`). Windsurf's own MCP page now redirects to Devin Desktop docs, which describe `.devin/mcp_config.json` and `~/.config/devin/mcp_config.json`; those are not read.
- Gemini CLI: [MCP servers](https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md) and [configuration](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) (user, project and system `settings.json`)
- Zed: [MCP](https://zed.dev/docs/ai/mcp) (`context_servers`) and [configuring Zed](https://github.com/zed-industries/zed/blob/main/docs/src/configuring-zed.md) (`~/.config/zed/settings.json`, `%APPDATA%\Zed\settings.json`, `.zed/settings.json`)
- Codex: [MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

Not confirmed in the docs: the VS Code docs do not give per-OS paths for the profile `mcp.json`, so `Code/User/mcp.json` is the conventional location. The VS Code page also marks `.vscode/mcp.json` and the profile file as deprecated for the Local harness. Cursor paths follow earlier research and were not re-read. Plugin installs are found by walking `.claude/plugins` for those two file names, since the docs give the file names inside a plugin but not the install directory. JSON files may contain comments and trailing commas.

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
- `drift-new-server` (warning): MCP server added since the baseline. Guide: [06-local-servers-and-supply-chain.md#inventory-and-governance](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/06-local-servers-and-supply-chain.md#inventory-and-governance)
- `drift-package-changed` (warning): Server package or version changed since the baseline. Guide: [06-local-servers-and-supply-chain.md#dependency-and-artifact-controls](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/06-local-servers-and-supply-chain.md#dependency-and-artifact-controls)
- `drift-new-remote-host` (warning): Server reaches a remote host not in the baseline. Guide: [04-transport-and-network.md#streamable-http](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/04-transport-and-network.md#streamable-http)
- `drift-new-env-name` (note): Server receives env vars not in the baseline. Guide: [05-secrets-data-and-privacy.md#credential-isolation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/05-secrets-data-and-privacy.md#credential-isolation)
- `drift-new-header-name` (note): Server sends request headers not in the baseline. Guide: [05-secrets-data-and-privacy.md#credential-isolation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/05-secrets-data-and-privacy.md#credential-isolation)
- `drift-auto-approve-widened` (warning): Automatic tool approval added or widened since the baseline. Guide: [03-tools-and-content-security.md#approval-and-intent-validation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/03-tools-and-content-security.md#approval-and-intent-validation)
- `drift-command-changed` (warning): Server launch command changed since the baseline. Guide: [06-local-servers-and-supply-chain.md#safe-local-server-installation](https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/06-local-servers-and-supply-chain.md#safe-local-server-installation)

Disabled servers (`disabled: true` or `enabled = false`) are still checked for literal secrets and TLS settings; other rules skip them.

## Drift check

A scan only sees the configuration as it is now. `snapshot` records the launch surface of every discovered server, and a later scan with `--baseline` adds drift findings for what grew since then on top of the usual hygiene findings:

```
mcp-inventory snapshot --no-user --project . --output mcp-baseline.json
git add mcp-baseline.json
mcp-inventory --no-user --project . --baseline mcp-baseline.json --fail-on warning
```

```
  WARNING  drift-package-changed  .mcp.json:3
      Server "search" (claude-code, project scope) package example-search-mcp version changed from 1.0.0 to 1.1.0.
  ERROR  drift-command-changed  .mcp.json:8
      Server "notes" (claude-code, project scope) command changed from uvx to bash.
```

The baseline holds, per server: client, scope, config file (home-redacted), name, transport, command, redacted args, package launcher, name and version or pin, remote hosts from the URL and URL arguments, env var and header names (never values), and the auto-approve setting. It carries a `schemaVersion` and is not meant to be edited by hand. Servers are matched on client, config file and name, so a server moved to another file shows up as new.

Drift rules, all of which respect `--disable-rule`, `--fail-on` and the text, JSON and SARIF formats:

- `drift-new-server` (warning): server added, or enabled after being disabled in the baseline
- `drift-package-changed` (warning, error when a pin is removed): different package, or a different version or tag
- `drift-new-remote-host` (warning): host in the URL or in a URL argument that the baseline did not have
- `drift-new-env-name` (note): env var names added
- `drift-new-header-name` (note): header names added
- `drift-auto-approve-widened` (warning, error for all tools): none to a list, or a list to all
- `drift-command-changed` (warning, error when the new command is a shell): command differs

Removals and narrowing are not reported. Changes to arguments alone, the contents of an auto-approve list, and what a package does at a given version are not compared.

In the GitHub Action, pass `baseline: mcp-baseline.json`.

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
      - uses: AbdAlrahmanAlQaroot/mcp-inventory@v0.2.0
        with:
          fail-on: error
```

The action installs the binary matching its own ref unless the `version` input is set.

SARIF locations for project files are repository-relative with `uriBaseId` `%SRCROOT%`. Locations under the home directory use a home-relative path with `uriBaseId` `%HOME%`, and home paths in messages become `~`, so a local SARIF file does not contain the absolute home path. Pass `--absolute-paths` to keep absolute `file://` URIs. The inventory is attached to the run under `properties.inventory`.

## Development

```
go build ./...
go vet ./...
go test ./...
(cd e2e && go test ./...)
```

## FAQ

### How do I audit MCP server configs for secrets?

Run `mcp-inventory`. It reads the MCP config files of supported clients and reports literal credentials in env, headers, arguments and URLs (`inline-secret-env`, `inline-secret-header`, `inline-secret-arg`, `inline-secret-url`). Secrets are redacted in every output.

### Is there a Go tool that lists MCP servers for Claude Code, Cursor and VS Code?

Yes. `go install github.com/AbdAlrahmanAlQaroot/mcp-inventory/cmd/mcp-inventory@latest` installs one static binary that covers Claude Code, Claude Desktop, Codex, Copilot CLI, Cursor, VS Code, Windsurf, Gemini CLI and Zed. It is an early release (v0.2.0).

### How do I run an MCP config check in GitHub Actions?

Use the composite action with `uses: AbdAlrahmanAlQaroot/mcp-inventory@v0.2.0` and `fail-on: error`. It scans the checked-out repository and uploads SARIF to GitHub code scanning; see [GitHub code scanning](#github-code-scanning) for the full workflow.

### Does mcp-inventory start or connect to my MCP servers?

No. It reads config files only, so it needs no network and cannot be affected by a hostile server.

### How does mcp-inventory compare to other MCP scanners?

Other scanners listed in the README check server behaviour and content, and some connect to servers. mcp-inventory checks how the client configuration launches a server, and the README suggests using it next to a server scanner, not instead of one. See [How it differs from other MCP scanners](#how-it-differs-from-other-mcp-scanners).

### How do I detect when an MCP server config changes?

Run `mcp-inventory snapshot --output mcp-baseline.json`, commit it, then scan with `--baseline mcp-baseline.json`. The scan adds drift findings for capability expansion since the snapshot on top of the usual hygiene findings; see [Drift check](#drift-check).

## Licence

Apache-2.0 for the code. The rule mappings link to the MCP Security Best Practices guide, which is CC0-1.0.
