package discover

import (
	"os"
	"path/filepath"
	"testing"
)

func touch(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func has(ss []Source, client, scope string, path string) bool {
	for _, s := range ss {
		if s.Client == client && s.Scope == scope && s.Path == path {
			return true
		}
	}
	return false
}

func TestUserPathsPerOS(t *testing.T) {
	cases := map[string]map[string]string{
		"darwin": {
			"claude-desktop": "Library/Application Support/Claude/claude_desktop_config.json",
			"zed":            ".config/zed/settings.json",
		},
		"linux": {
			"claude-desktop": ".config/Claude/claude_desktop_config.json",
			"zed":            ".config/zed/settings.json",
		},
		"windows": {
			"claude-desktop": "AppData/Roaming/Claude/claude_desktop_config.json",
			"zed":            "AppData/Roaming/Zed/settings.json",
		},
	}
	for goos, want := range cases {
		home := t.TempDir()
		for _, rel := range want {
			touch(t, filepath.Join(home, filepath.FromSlash(rel)))
		}
		touch(t, filepath.Join(home, ".gemini", "settings.json"))
		touch(t, filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"))
		touch(t, filepath.Join(home, ".codeium", "windsurf-next", "mcp_config.json"))
		touch(t, filepath.Join(home, ".copilot", "mcp-config.json"))
		got := Find(Options{Home: home, GOOS: goos, UserScope: true, SystemRoot: t.TempDir()})
		for client, rel := range want {
			if !has(got, client, "user", filepath.Join(home, filepath.FromSlash(rel))) {
				t.Errorf("%s: missing %s", goos, client)
			}
		}
		for _, c := range []struct{ client, rel string }{
			{"gemini-cli", ".gemini/settings.json"},
			{"windsurf", ".codeium/windsurf/mcp_config.json"},
			{"windsurf", ".codeium/windsurf-next/mcp_config.json"},
			{"copilot", ".copilot/mcp-config.json"},
		} {
			if !has(got, c.client, "user", filepath.Join(home, filepath.FromSlash(c.rel))) {
				t.Errorf("%s: missing %s %s", goos, c.client, c.rel)
			}
		}
	}
}

func TestManagedAndSystemPaths(t *testing.T) {
	cases := map[string][2]string{
		"darwin":  {"Library/Application Support/ClaudeCode/managed-mcp.json", "Library/Application Support/GeminiCli/settings.json"},
		"linux":   {"etc/claude-code/managed-mcp.json", "etc/gemini-cli/settings.json"},
		"windows": {"Program Files/ClaudeCode/managed-mcp.json", "ProgramData/gemini-cli/settings.json"},
	}
	for goos, rels := range cases {
		root := t.TempDir()
		touch(t, filepath.Join(root, filepath.FromSlash(rels[0])))
		touch(t, filepath.Join(root, filepath.FromSlash(rels[1])))
		got := Find(Options{Home: t.TempDir(), GOOS: goos, UserScope: true, SystemRoot: root})
		if !has(got, "claude-code", "managed", filepath.Join(root, filepath.FromSlash(rels[0]))) {
			t.Errorf("%s: managed-mcp.json not found", goos)
		}
		if !has(got, "gemini-cli", "system", filepath.Join(root, filepath.FromSlash(rels[1]))) {
			t.Errorf("%s: gemini system settings not found", goos)
		}
	}
}

func TestPluginSources(t *testing.T) {
	home := t.TempDir()
	a := filepath.Join(home, ".claude", "plugins", "cache", "m", "p", "1.0", ".mcp.json")
	b := filepath.Join(home, ".claude", "plugins", "cache", "m", "q", "1.0", ".claude-plugin", "plugin.json")
	skip := filepath.Join(home, ".claude", "plugins", "cache", "m", "p", "1.0", "node_modules", "x", ".mcp.json")
	touch(t, a)
	touch(t, b)
	touch(t, skip)
	got := Find(Options{Home: home, GOOS: "linux", UserScope: true, SystemRoot: t.TempDir()})
	if !has(got, "claude-code", "plugin", a) || !has(got, "claude-code", "plugin", b) {
		t.Fatalf("plugin files not found: %+v", got)
	}
	if has(got, "claude-code", "plugin", skip) {
		t.Fatal("node_modules not skipped")
	}
}

func TestProjectPluginManifest(t *testing.T) {
	proj := t.TempDir()
	p := filepath.Join(proj, ".claude-plugin", "plugin.json")
	touch(t, p)
	got := Find(Options{Projects: []string{proj}, ProjectScope: true})
	if !has(got, "claude-code", "plugin", p) {
		t.Fatalf("project plugin manifest not found: %+v", got)
	}
}

func TestClientFilter(t *testing.T) {
	home := t.TempDir()
	touch(t, filepath.Join(home, ".cursor", "mcp.json"))
	touch(t, filepath.Join(home, ".gemini", "settings.json"))
	got := Find(Options{Home: home, GOOS: "linux", UserScope: true, Clients: []string{"cursor"}, SystemRoot: t.TempDir()})
	if len(got) != 1 || got[0].Client != "cursor" {
		t.Fatalf("got %+v", got)
	}
}
