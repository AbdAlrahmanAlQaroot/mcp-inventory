package rules

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/model"
	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/parse"
)

const GuideBase = "https://github.com/mcp-security-project/mcp-security-best-practices/blob/main/MCP-Security-Best-Practices/"

type Rule struct {
	ID     string
	Name   string
	Level  model.Level
	Short  string
	Full   string
	Guide  string
	Anchor string
}

func (r Rule) HelpURI() string {
	return GuideBase + r.Guide + "#" + r.Anchor
}

const (
	chIdentity = "02-identity-and-authorization.md"
	chTools    = "03-tools-and-content-security.md"
	chNet      = "04-transport-and-network.md"
	chSecrets  = "05-secrets-data-and-privacy.md"
	chSupply   = "06-local-servers-and-supply-chain.md"
)

var All = []Rule{
	{"inline-secret-env", "InlineSecretInEnv", model.LevelError, "Credential stored as a literal value in server env", "An environment variable with a credential-like name or token-shaped value is set to a literal in the MCP config. Reference it from the environment or a secret store instead.", chSecrets, "credential-isolation"},
	{"inline-secret-header", "InlineSecretInHeader", model.LevelError, "Credential stored as a literal value in a request header", "A header with a credential-like name or token-shaped value is set to a literal in the MCP config. Use an environment reference or the client's secret input mechanism.", chSecrets, "credential-isolation"},
	{"inline-secret-arg", "InlineSecretInArgs", model.LevelError, "Credential passed as a literal command-line argument", "A launch argument carries a literal credential. Arguments are visible in process listings and shell history; pass the value through an environment reference.", chSecrets, "credential-isolation"},
	{"inline-secret-url", "InlineSecretInURL", model.LevelError, "Credential embedded in the server URL", "The server URL contains userinfo or a credential-like query parameter. URLs are logged by proxies and clients; move the credential into an authorization header sourced from a secret store.", chSecrets, "credential-isolation"},
	{"insecure-remote-url", "InsecureRemoteURL", model.LevelError, "Remote MCP endpoint uses plain http", "A non-loopback MCP endpoint is configured with http://. Use https so tokens and tool traffic are encrypted in transit.", chNet, "streamable-http"},
	{"tls-verification-disabled", "TLSVerificationDisabled", model.LevelWarning, "TLS certificate verification is turned off", "The server is launched with NODE_TLS_REJECT_UNAUTHORIZED=0 or an insecure flag, which disables certificate verification.", chSecrets, "encryption-in-transit"},
	{"unpinned-package", "UnpinnedPackageLaunch", model.LevelWarning, "Server launched from an unpinned package", "The server is started through npx, uvx, pipx, bunx or similar without an exact version, so each launch can run different code. Pin an exact version or a commit.", chSupply, "dependency-and-artifact-controls"},
	{"unpinned-container-image", "UnpinnedContainerImage", model.LevelWarning, "Container image has no tag, or uses latest", "The server runs a container image without a digest or explicit tag, or with the latest tag. Pin a digest.", chSupply, "dependency-and-artifact-controls"},
	{"container-weak-isolation", "ContainerWeakIsolation", model.LevelWarning, "Container started with weak isolation", "The container runs privileged, shares the host network or PID namespace, or mounts the Docker socket or the host root.", chSupply, "process-sandbox"},
	{"shell-wrapped-command", "ShellWrappedCommand", model.LevelWarning, "Server launched through a shell interpreter", "The command is a shell or interpreter with an inline script. Shell wrapping hides what is executed and enables injection through expansion. Launch the program directly.", chTools, "os-commands"},
	{"untrusted-command-location", "UntrustedCommandLocation", model.LevelWarning, "Command runs from a temporary, download or relative path", "The command path points into a temp or downloads directory, or is relative and depends on the working directory.", chSupply, "safe-local-server-installation"},
	{"broad-filesystem-root", "BroadFilesystemRoot", model.LevelWarning, "Server is given a very broad filesystem root", "An argument or mount exposes a filesystem root, a home directory or a system directory. Scope servers to the narrowest directory they need.", chTools, "paths"},
	{"auto-approve-tools", "AutoApproveTools", model.LevelWarning, "Tool calls for this server are approved automatically", "autoApprove, alwaysAllow or trust is set for the server, which skips human approval for tool calls. A wildcard or trust-all is reported as an error.", chTools, "approval-and-intent-validation"},
	{"project-servers-auto-approved", "ProjectServersAutoApproved", model.LevelError, "Project-scope MCP servers are approved by default", "enableAllProjectMcpServers is true, so any .mcp.json committed to a repository starts without an approval prompt.", chSupply, "inventory-and-governance"},
	{"duplicate-server-name", "DuplicateServerName", model.LevelWarning, "Server name defined in more than one scope", "The same server name exists in several config files for one client. Which definition wins depends on client precedence, so a project file can shadow a user definition.", chSupply, "inventory-and-governance"},
	{"drift-new-server", "DriftNewServer", model.LevelWarning, "MCP server added since the baseline", "A server that is not in the baseline snapshot now exists in the configuration, or a server that was disabled in the baseline is now enabled.", chSupply, "inventory-and-governance"},
	{"drift-package-changed", "DriftPackageChanged", model.LevelWarning, "Server package or version changed since the baseline", "The package the server launches changed name or version, or a pinned version became unpinned, so the code that runs differs from the baseline. Removing a pin is reported as an error.", chSupply, "dependency-and-artifact-controls"},
	{"drift-new-remote-host", "DriftNewRemoteHost", model.LevelWarning, "Server reaches a remote host not in the baseline", "The server URL or a URL argument points to a host that the baseline did not contain.", chNet, "streamable-http"},
	{"drift-new-env-name", "DriftNewEnvName", model.LevelNote, "Server receives env vars not in the baseline", "The server config passes environment variable names that the baseline did not contain. Only names are compared, never values.", chSecrets, "credential-isolation"},
	{"drift-new-header-name", "DriftNewHeaderName", model.LevelNote, "Server sends request headers not in the baseline", "The server config sends header names that the baseline did not contain. Only names are compared, never values.", chSecrets, "credential-isolation"},
	{"drift-auto-approve-widened", "DriftAutoApproveWidened", model.LevelWarning, "Automatic tool approval added or widened since the baseline", "Automatic approval went from none to a list of tools, or to all tools. Approving every tool call is reported as an error.", chTools, "approval-and-intent-validation"},
	{"drift-command-changed", "DriftCommandChanged", model.LevelWarning, "Server launch command changed since the baseline", "The command that starts the server differs from the baseline. A change to a shell interpreter is reported as an error.", chSupply, "safe-local-server-installation"},
}

var byID = func() map[string]Rule {
	m := map[string]Rule{}
	for _, r := range All {
		m[r.ID] = r
	}
	return m
}()

func Lookup(id string) (Rule, bool) {
	r, ok := byID[id]
	return r, ok
}

type Options struct {
	Home     string
	Disabled map[string]bool
}

var shellBins = map[string]string{"sh": "-c", "bash": "-c", "zsh": "-c", "dash": "-c", "fish": "-c", "ksh": "-c", "cmd": "/c", "powershell": "-command", "pwsh": "-command"}

var shortC = regexp.MustCompile(`^-[a-z]*c$`)

var tempPrefixes = []string{"/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/"}

var scopeOrder = map[string]int{"local": 0, "project-local": 1, "project": 2, "user": 3, "explicit": 4}

func Run(inv model.Inventory, o Options) []model.Finding {
	var out []model.Finding
	emit := func(id string, s *model.Server, level model.Level, msg string) {
		if o.Disabled[id] {
			return
		}
		r := byID[id]
		if level == "" {
			level = r.Level
		}
		f := model.Finding{RuleID: id, Level: level, Message: msg}
		if s != nil {
			f.Client, f.Scope, f.Server, f.File, f.Line = s.Client, s.Scope, s.Name, s.File, s.Line
		}
		out = append(out, f)
	}

	for i := range inv.Servers {
		s := &inv.Servers[i]
		label := fmt.Sprintf("Server %q (%s, %s scope)", s.Name, s.Client, s.Scope)
		for _, n := range s.SecretEnv {
			emit("inline-secret-env", s, "", fmt.Sprintf("%s sets a literal credential in env var %s.", label, n))
		}
		for _, n := range s.SecretHeaders {
			emit("inline-secret-header", s, "", fmt.Sprintf("%s sets a literal credential in header %s.", label, n))
		}
		if s.SecretArgs > 0 {
			emit("inline-secret-arg", s, "", fmt.Sprintf("%s passes %d literal credential value(s) in command-line arguments.", label, s.SecretArgs))
		}
		if s.SecretURL {
			emit("inline-secret-url", s, "", fmt.Sprintf("%s embeds a credential in its URL.", label))
		}
		if s.TLSDisabled {
			emit("tls-verification-disabled", s, "", fmt.Sprintf("%s disables TLS certificate verification.", label))
		}
		if s.Disabled {
			continue
		}
		urls := []string{}
		if s.URL != "" {
			urls = append(urls, s.URL)
		}
		for _, a := range s.Args {
			if strings.HasPrefix(strings.ToLower(a), "http://") {
				urls = append(urls, a)
			}
		}
		for _, u := range urls {
			if insecureRemote(u) {
				emit("insecure-remote-url", s, "", fmt.Sprintf("%s uses plain http for a remote endpoint (%s).", label, hostOf(u)))
				break
			}
		}
		if p := s.Package; p != nil {
			switch p.Ecosystem {
			case "oci":
				if !p.Pinned {
					emit("unpinned-container-image", s, "", fmt.Sprintf("%s runs container image %s without a pinned tag or digest.", label, p.Name))
				}
				if reasons := containerIsolation(s.Args); len(reasons) > 0 {
					emit("container-weak-isolation", s, "", fmt.Sprintf("%s runs a container with weak isolation: %s.", label, strings.Join(reasons, ", ")))
				}
			default:
				if !p.Pinned {
					v := p.Version
					if v == "" {
						v = "no version"
					}
					emit("unpinned-package", s, "", fmt.Sprintf("%s launches %s package %s via %s with %s.", label, p.Ecosystem, p.Name, p.Launcher, v))
				}
			}
		}
		if s.Command != "" {
			base := parse.LauncherBase(s.Command)
			if flag, ok := shellBins[base]; ok {
				for _, a := range s.Args {
					la := strings.ToLower(a)
					if la == flag || la == "-encodedcommand" || (flag == "-c" && shortC.MatchString(la)) {
						emit("shell-wrapped-command", s, "", fmt.Sprintf("%s is launched through %s with an inline script.", label, base))
						break
					}
				}
			}
			if untrustedLocation(s.Command) {
				emit("untrusted-command-location", s, "", fmt.Sprintf("%s runs a command from an untrusted or relative location (%s).", label, s.Command))
			}
		}
		if root := broadRoot(s.Args, o.Home); root != "" {
			emit("broad-filesystem-root", s, "", fmt.Sprintf("%s is given a broad filesystem root (%s).", label, root))
		}
		switch s.AutoApprove {
		case "all":
			emit("auto-approve-tools", s, model.LevelError, fmt.Sprintf("%s approves all tool calls automatically.", label))
		case "list":
			emit("auto-approve-tools", s, model.LevelWarning, fmt.Sprintf("%s auto-approves a list of tools.", label))
		}
	}

	for _, st := range inv.Settings {
		if st.Key == "enableAllProjectMcpServers" && st.Value == "true" && !o.Disabled["project-servers-auto-approved"] {
			out = append(out, model.Finding{RuleID: "project-servers-auto-approved", Level: byID["project-servers-auto-approved"].Level, Message: fmt.Sprintf("enableAllProjectMcpServers is true in %s scope, so repository-provided MCP servers start without approval.", st.Scope), Client: st.Client, Scope: st.Scope, File: st.File, Line: st.Line})
		}
	}

	out = append(out, duplicates(inv.Servers, o)...)

	Sort(out)
	return out
}

func IsShellLauncher(cmd string) bool {
	_, ok := shellBins[parse.LauncherBase(cmd)]
	return ok
}

func Sort(out []model.Finding) {
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message < b.Message
	})
}

func duplicates(servers []model.Server, o Options) []model.Finding {
	if o.Disabled["duplicate-server-name"] {
		return nil
	}
	groups := map[string][]model.Server{}
	for _, s := range servers {
		k := s.Client + "\x00" + s.Name
		groups[k] = append(groups[k], s)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		type loc struct{ file, scope, project string }
		distinct := map[loc]bool{}
		for _, s := range g {
			distinct[loc{s.File, s.Scope, s.Project}] = true
		}
		if len(distinct) < 2 {
			continue
		}
		sort.SliceStable(g, func(i, j int) bool {
			if scopeOrder[g[i].Scope] != scopeOrder[g[j].Scope] {
				return scopeOrder[g[i].Scope] < scopeOrder[g[j].Scope]
			}
			return g[i].File < g[j].File
		})
		for i, s := range g {
			var others []string
			for j, t := range g {
				if i != j && (t.File != s.File || t.Scope != s.Scope || t.Project != s.Project) {
					others = append(others, t.Scope)
				}
			}
			if len(others) == 0 {
				continue
			}
			out = append(out, model.Finding{RuleID: "duplicate-server-name", Level: byID["duplicate-server-name"].Level, Client: s.Client, Scope: s.Scope, Server: s.Name, File: s.File, Line: s.Line, Message: fmt.Sprintf("Server %q (%s, %s scope) is also defined in scope(s): %s.", s.Name, s.Client, s.Scope, strings.Join(others, ", "))})
		}
	}
	return out
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "unparsed"
	}
	return u.Host
}

func insecureRemote(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	h := strings.ToLower(u.Hostname())
	switch h {
	case "", "localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal":
		return false
	}
	if strings.HasPrefix(h, "127.") || strings.HasSuffix(h, ".localhost") {
		return false
	}
	return true
}

func untrustedLocation(cmd string) bool {
	c := strings.ReplaceAll(cmd, `\`, "/")
	lc := strings.ToLower(c)
	for _, p := range tempPrefixes {
		if strings.HasPrefix(lc, p) {
			return true
		}
	}
	if strings.Contains(lc, "/downloads/") || strings.Contains(lc, "/appdata/local/temp/") || strings.Contains(lc, "/windows/temp/") {
		return true
	}
	if strings.HasPrefix(c, "./") || strings.HasPrefix(c, "../") {
		return true
	}
	return false
}

var broadAbs = map[string]bool{"/": true, "~": true, "$home": true, "${home}": true, "%userprofile%": true, "$userprofile": true, "/users": true, "/home": true, "/etc": true, "/var": true, "/usr": true, "/root": true, "/opt": true, "/library": true, "/system": true, "c:": true, "c:/users": true, "c:/windows": true, "d:": true}
var homeDir = regexp.MustCompile(`(?i)^(/users|/home|[a-z]:/users)/[^/]+$`)
var driveRoot = regexp.MustCompile(`(?i)^[a-z]:$`)

func normalizeRoot(s string) string {
	s = strings.Trim(s, `"'`)
	s = strings.ReplaceAll(s, `\`, "/")
	for len(s) > 1 && strings.HasSuffix(s, "/") {
		s = s[:len(s)-1]
	}
	if s == "~/" {
		s = "~"
	}
	return s
}

func isBroad(s, home string) bool {
	n := normalizeRoot(s)
	if n == "" {
		return false
	}
	l := strings.ToLower(n)
	if l == "/" || broadAbs[l] || homeDir.MatchString(n) || driveRoot.MatchString(n) {
		return true
	}
	if home != "" && l == strings.ToLower(normalizeRoot(home)) {
		return true
	}
	return false
}

func broadRoot(args []string, home string) string {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && !strings.Contains(a, "=") {
			continue
		}
		cands := []string{a}
		if i := strings.Index(a, "="); i >= 0 {
			cands = append(cands, a[i+1:])
		}
		if i := strings.Index(a, ":"); i > 1 {
			cands = append(cands, a[:i])
		}
		for _, c := range cands {
			if strings.HasPrefix(strings.ToLower(c), "http") {
				continue
			}
			if isBroad(c, home) {
				return normalizeRoot(c)
			}
		}
	}
	return ""
}

func containerIsolation(args []string) []string {
	var out []string
	add := func(s string) {
		for _, e := range out {
			if e == s {
				return
			}
		}
		out = append(out, s)
	}
	for i, a := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case a == "--privileged" || strings.HasPrefix(a, "--privileged="):
			add("privileged")
		case a == "--network=host" || a == "--net=host" || ((a == "--network" || a == "--net") && next == "host"):
			add("host network")
		case a == "--pid=host" || (a == "--pid" && next == "host"):
			add("host pid namespace")
		case strings.Contains(a, "docker.sock"):
			add("docker socket mount")
		case a == "-v" || a == "--volume":
			src := next
			if j := strings.Index(src, ":"); j > 0 {
				src = src[:j]
			}
			if normalizeRoot(src) == "/" {
				add("host root mount")
			}
		case strings.HasPrefix(a, "--volume=") || strings.HasPrefix(a, "-v="):
			src := a[strings.Index(a, "=")+1:]
			if j := strings.Index(src, ":"); j > 0 {
				src = src[:j]
			}
			if normalizeRoot(src) == "/" {
				add("host root mount")
			}
		}
	}
	return out
}
