package discover

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type Format int

const (
	FormatMCPJSON Format = iota
	FormatClaudeJSON
	FormatCodexTOML
	FormatZedJSON
	FormatClaudeSettings
)

type Source struct {
	Client  string
	Scope   string
	Path    string
	Format  Format
	Key     string
	Project string
}

type Options struct {
	Home         string
	GOOS         string
	Projects     []string
	Recursive    bool
	UserScope    bool
	ProjectScope bool
	Clients      []string
	Explicit     []string
	SystemRoot   string
}

var Clients = []string{"claude-code", "claude-desktop", "codex", "copilot", "cursor", "gemini-cli", "vscode", "windsurf", "zed"}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "dist": true, "target": true, "build": true, ".next": true, "__pycache__": true}

const maxDepth = 6

func Find(o Options) []Source {
	var out []Source
	add := func(s Source) {
		if len(o.Clients) > 0 && !contains(o.Clients, s.Client) {
			return
		}
		out = append(out, s)
	}
	if o.UserScope && o.Home != "" {
		for _, s := range userSources(o.Home, o.GOOS) {
			add(s)
		}
		for _, s := range pluginSources(o.Home) {
			add(s)
		}
	}
	if o.UserScope {
		sysRoot := o.SystemRoot
		if sysRoot == "" {
			sysRoot = defaultSystemRoot()
		}
		for _, s := range systemSources(sysRoot, o.GOOS) {
			add(s)
		}
	}
	if o.ProjectScope {
		seen := map[string]bool{}
		for _, p := range o.Projects {
			for _, dir := range projectDirs(p, o.Recursive) {
				if seen[dir] {
					continue
				}
				seen[dir] = true
				for _, s := range projectSources(dir) {
					add(s)
				}
			}
		}
	}
	for _, e := range o.Explicit {
		if s, ok := ParseExplicit(e); ok {
			out = append(out, s)
		}
	}
	var existing []Source
	for _, s := range out {
		if st, err := os.Stat(s.Path); err == nil && st.Mode().IsRegular() {
			existing = append(existing, s)
		}
	}
	return dedupe(existing)
}

func defaultSystemRoot() string {
	if runtime.GOOS == "windows" {
		return `C:\`
	}
	return string(filepath.Separator)
}

func systemSources(root, goos string) []Source {
	switch goos {
	case "darwin":
		return []Source{
			{Client: "claude-code", Scope: "managed", Path: filepath.Join(root, "Library", "Application Support", "ClaudeCode", "managed-mcp.json"), Format: FormatMCPJSON, Key: "mcpServers"},
			{Client: "gemini-cli", Scope: "system", Path: filepath.Join(root, "Library", "Application Support", "GeminiCli", "settings.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		}
	case "windows":
		return []Source{
			{Client: "claude-code", Scope: "managed", Path: filepath.Join(root, "Program Files", "ClaudeCode", "managed-mcp.json"), Format: FormatMCPJSON, Key: "mcpServers"},
			{Client: "gemini-cli", Scope: "system", Path: filepath.Join(root, "ProgramData", "gemini-cli", "settings.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		}
	default:
		return []Source{
			{Client: "claude-code", Scope: "managed", Path: filepath.Join(root, "etc", "claude-code", "managed-mcp.json"), Format: FormatMCPJSON, Key: "mcpServers"},
			{Client: "gemini-cli", Scope: "system", Path: filepath.Join(root, "etc", "gemini-cli", "settings.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		}
	}
}

func pluginSources(home string) []Source {
	base := filepath.Join(home, ".claude", "plugins")
	var out []Source
	if st, err := os.Stat(base); err != nil || !st.IsDir() {
		return nil
	}
	depth := strings.Count(base, string(filepath.Separator))
	_ = filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && (d.Name() == ".git" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if strings.Count(path, string(filepath.Separator))-depth > 8 {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == ".mcp.json" || (d.Name() == "plugin.json" && filepath.Base(filepath.Dir(path)) == ".claude-plugin") {
			out = append(out, Source{Client: "claude-code", Scope: "plugin", Path: path, Format: FormatMCPJSON, Key: "mcpServers"})
		}
		return nil
	})
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func dedupe(in []Source) []Source {
	seen := map[string]bool{}
	var out []Source
	for _, s := range in {
		k := s.Client + "\x00" + s.Path
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Client != out[j].Client {
			return out[i].Client < out[j].Client
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func projectDirs(root string, recursive bool) []string {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	if !recursive {
		return []string{abs}
	}
	var dirs []string
	base := strings.Count(abs, string(filepath.Separator))
	_ = filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if path != abs && skipDirs[d.Name()] {
			return filepath.SkipDir
		}
		if strings.Count(path, string(filepath.Separator))-base > maxDepth {
			return filepath.SkipDir
		}
		dirs = append(dirs, path)
		return nil
	})
	return dirs
}

func projectSources(dir string) []Source {
	return []Source{
		{Client: "claude-code", Scope: "project", Path: filepath.Join(dir, ".mcp.json"), Format: FormatMCPJSON, Key: "mcpServers", Project: dir},
		{Client: "claude-code", Scope: "project", Path: filepath.Join(dir, ".claude", "settings.json"), Format: FormatClaudeSettings, Project: dir},
		{Client: "claude-code", Scope: "project-local", Path: filepath.Join(dir, ".claude", "settings.local.json"), Format: FormatClaudeSettings, Project: dir},
		{Client: "claude-code", Scope: "plugin", Path: filepath.Join(dir, ".claude-plugin", "plugin.json"), Format: FormatMCPJSON, Key: "mcpServers", Project: dir},
		{Client: "codex", Scope: "project", Path: filepath.Join(dir, ".codex", "config.toml"), Format: FormatCodexTOML, Project: dir},
		{Client: "cursor", Scope: "project", Path: filepath.Join(dir, ".cursor", "mcp.json"), Format: FormatMCPJSON, Key: "mcpServers", Project: dir},
		{Client: "vscode", Scope: "project", Path: filepath.Join(dir, ".vscode", "mcp.json"), Format: FormatMCPJSON, Key: "servers", Project: dir},
		{Client: "gemini-cli", Scope: "project", Path: filepath.Join(dir, ".gemini", "settings.json"), Format: FormatMCPJSON, Key: "mcpServers", Project: dir},
		{Client: "zed", Scope: "project", Path: filepath.Join(dir, ".zed", "settings.json"), Format: FormatZedJSON, Key: "context_servers", Project: dir},
	}
}

func userSources(home, goos string) []Source {
	var appSupport string
	switch goos {
	case "darwin":
		appSupport = filepath.Join(home, "Library", "Application Support")
	case "windows":
		appSupport = filepath.Join(home, "AppData", "Roaming")
	default:
		appSupport = filepath.Join(home, ".config")
	}
	zed := filepath.Join(home, ".config", "zed", "settings.json")
	if goos == "windows" {
		zed = filepath.Join(appSupport, "Zed", "settings.json")
	}
	return []Source{
		{Client: "claude-code", Scope: "user", Path: filepath.Join(home, ".claude.json"), Format: FormatClaudeJSON},
		{Client: "claude-code", Scope: "user", Path: filepath.Join(home, ".claude", "settings.json"), Format: FormatClaudeSettings},
		{Client: "claude-desktop", Scope: "user", Path: filepath.Join(appSupport, "Claude", "claude_desktop_config.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		{Client: "codex", Scope: "user", Path: filepath.Join(home, ".codex", "config.toml"), Format: FormatCodexTOML},
		{Client: "cursor", Scope: "user", Path: filepath.Join(home, ".cursor", "mcp.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		{Client: "vscode", Scope: "user", Path: filepath.Join(appSupport, "Code", "User", "mcp.json"), Format: FormatMCPJSON, Key: "servers"},
		{Client: "copilot", Scope: "user", Path: filepath.Join(home, ".copilot", "mcp-config.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		{Client: "windsurf", Scope: "user", Path: filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		{Client: "windsurf", Scope: "user", Path: filepath.Join(home, ".codeium", "windsurf-next", "mcp_config.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		{Client: "windsurf", Scope: "user", Path: filepath.Join(home, ".codeium", "windsurf-insiders", "mcp_config.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		{Client: "gemini-cli", Scope: "user", Path: filepath.Join(home, ".gemini", "settings.json"), Format: FormatMCPJSON, Key: "mcpServers"},
		{Client: "zed", Scope: "user", Path: zed, Format: FormatZedJSON, Key: "context_servers"},
	}
}

func ParseExplicit(spec string) (Source, bool) {
	client, path := "", spec
	if i := strings.Index(spec, ":"); i > 0 && contains(append([]string{"generic"}, Clients...), spec[:i]) {
		client, path = spec[:i], spec[i+1:]
	}
	if path == "" {
		return Source{}, false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return Source{}, false
	}
	base := filepath.Base(abs)
	if client == "" {
		switch {
		case strings.HasSuffix(base, ".toml"):
			client = "codex"
		case base == ".claude.json":
			client = "claude-code"
		case base == ".mcp.json":
			client = "claude-code"
		default:
			client = "generic"
		}
	}
	s := Source{Client: client, Scope: "explicit", Path: abs, Format: FormatMCPJSON, Key: "mcpServers"}
	switch {
	case client == "codex" || strings.HasSuffix(base, ".toml"):
		s.Format = FormatCodexTOML
	case client == "zed":
		s.Format, s.Key = FormatZedJSON, "context_servers"
	case client == "vscode":
		s.Key = "servers"
	case client == "claude-code" && base == ".claude.json":
		s.Format = FormatClaudeJSON
	}
	return s, true
}
