package e2e

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinesAndFalsePositives(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, ".mcp.json"), "{\n  // c\n  \"mcpServers\": {\n    \"a\": {\"command\": \"node\", \"args\": [\"--author=bob\", \"--auth-url=https://x/y\", \"--token-file=/etc/t\"], \"env\": {\"API_KEY\": \"${API_KEY}\", \"AUTH_URL\": \"https://a\", \"DEBUG\": \"1\", \"PWD_HINT_FILE\": \"x\", \"API_TOKEN\": \"<your-token-here>\"}, \"headers\": {\"Authorization\": \"Bearer ${TOKEN}\"}, \"url\": \"https://ok/mcp\"},\n    \"b\": {\"command\": \"node\", \"args\": [\"/\"]}\n  }\n}")
	out, _, _ := run(t, root, "--no-user", "--project", root, "--format", "json", "--fail-on", "none")
	var doc struct {
		Servers []struct {
			Name string
			Line int
		}
		Findings []struct {
			RuleID, Server string
			Line           int
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	lines := map[string]int{}
	for _, s := range doc.Servers {
		lines[s.Name] = s.Line
	}
	if lines["a"] != 4 || lines["b"] != 5 {
		t.Fatalf("lines %v", lines)
	}
	for _, f := range doc.Findings {
		if f.Server == "a" {
			t.Errorf("false positive %s on a", f.RuleID)
		}
	}
	if !strings.Contains(out, `"broad-filesystem-root"`) {
		t.Error("missing broad root for b")
	}
}

func TestSettingsLine(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, ".claude", "settings.json"), "{\n  \"a\": 1,\n  \"enableAllProjectMcpServers\": true\n}")
	out, _, c := run(t, root, "--no-user", "--project", root, "--format", "json")
	if c != 1 || !strings.Contains(out, `"line": 3`) || !strings.Contains(out, "project-servers-auto-approved") {
		t.Fatalf("%d %s", c, out)
	}
}
