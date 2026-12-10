package e2e

import (
	"encoding/json"
	"os"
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

func driftBaseline(t *testing.T, args ...string) (string, string) {
	t.Helper()
	tmp := t.TempDir()
	out := filepath.Join(tmp, "baseline.json")
	full := append([]string{"snapshot", "--no-user", "--project", "testdata/drift/before", "--output", out}, args...)
	_, errOut, code := run(t, ".", full...)
	if code != 0 {
		t.Fatalf("snapshot exit %d: %s", code, errOut)
	}
	return out, tmp
}

func driftRuleIDs(t *testing.T, sarif string) map[string]int {
	t.Helper()
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarif), &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, r := range doc.Runs[0].Results {
		if strings.HasPrefix(r.RuleID, "drift-") {
			got[r.RuleID]++
		}
	}
	return got
}

func TestDriftSnapshotAndCheck(t *testing.T) {
	baseline, _ := driftBaseline(t)
	data, err := os.ReadFile(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"schemaVersion": 1`) {
		t.Fatalf("baseline: %s", data)
	}
	for _, v := range []string{`"1"`, `"2"`, `"x"`} {
		if strings.Contains(string(data), v) {
			t.Fatalf("baseline leaks env value %s", v)
		}
	}
	for _, f := range []string{"text", "json", "sarif"} {
		out, errOut, code := run(t, ".", "--no-user", "--project", "testdata/drift/after", "--baseline", baseline, "--format", f)
		if code != 1 {
			t.Fatalf("%s: exit %d %s", f, code, errOut)
		}
		for _, id := range []string{"drift-new-server", "drift-package-changed", "drift-new-remote-host", "drift-new-env-name", "drift-new-header-name", "drift-auto-approve-widened", "drift-command-changed"} {
			if !strings.Contains(out, id) {
				t.Fatalf("%s output missing %s", f, id)
			}
		}
	}
	out, _, _ := run(t, ".", "--no-user", "--project", "testdata/drift/after", "--baseline", baseline, "--format", "sarif")
	got := driftRuleIDs(t, out)
	if got["drift-new-server"] != 1 || got["drift-command-changed"] != 1 || got["drift-auto-approve-widened"] != 1 {
		t.Fatalf("counts %v", got)
	}
}

func TestDriftNarrowingIsSilent(t *testing.T) {
	baseline, tmp := driftBaseline(t)
	narrow := filepath.Join(tmp, "narrow")
	write(t, filepath.Join(narrow, ".mcp.json"), `{"mcpServers": {
  "notes": {"command": "uvx", "args": ["example-notes-mcp==0.4.0"]},
  "wide": {"command": "npx", "args": ["-y", "example-wide-mcp@2.0.0"], "env": {"A": "1"}, "alwaysAllow": ["read"]}
}}`)
	out, _, _ := run(t, ".", "--no-user", "--project", narrow, "--baseline", baseline, "--format", "sarif")
	if !strings.Contains(out, `"example-wide-mcp"`) {
		t.Fatalf("narrow config not scanned: %s", out)
	}
	if got := driftRuleIDs(t, out); len(got) != 0 {
		t.Fatalf("narrowing reported %v", got)
	}
}

func TestDriftIdenticalAndFailOn(t *testing.T) {
	baseline, _ := driftBaseline(t)
	out, _, _ := run(t, ".", "--no-user", "--project", "testdata/drift/before", "--baseline", baseline, "--format", "sarif")
	if got := driftRuleIDs(t, out); len(got) != 0 {
		t.Fatalf("identical reported %v", got)
	}
	_, _, code := run(t, ".", "--no-user", "--project", "testdata/drift/after", "--baseline", baseline, "--fail-on", "none")
	if code != 0 {
		t.Fatalf("fail-on none exit %d", code)
	}
	_, _, code = run(t, ".", "--no-user", "--project", "testdata/drift/after", "--baseline", baseline, "--disable-rule", "drift-new-server", "--format", "sarif", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestDriftBadBaseline(t *testing.T) {
	tmp := t.TempDir()
	bad := filepath.Join(tmp, "bad.json")
	write(t, bad, `{"schemaVersion": 99, "servers": []}`)
	_, errOut, code := run(t, ".", "--no-user", "--project", "testdata/drift/after", "--baseline", bad)
	if code != 2 || !strings.Contains(errOut, "schemaVersion") {
		t.Fatalf("exit %d %s", code, errOut)
	}
	_, _, code = run(t, ".", "--no-user", "--project", "testdata/drift/after", "--baseline", filepath.Join(tmp, "missing.json"))
	if code != 2 {
		t.Fatalf("missing exit %d", code)
	}
}

func TestDriftHomeRedactedInSnapshot(t *testing.T) {
	home, proj := fixture(t)
	out, errOut, code := run(t, proj, "snapshot", "--home", home, "--os", "darwin", "--project", proj)
	if code != 0 {
		t.Fatalf("exit %d %s", code, errOut)
	}
	if strings.Contains(out, home) || strings.Contains(out, ghToken) || strings.Contains(out, sentinel) {
		t.Fatalf("snapshot leaks: %s", out)
	}
	if !strings.Contains(out, `"file": "~/`) {
		t.Fatalf("expected home-relative file: %s", out)
	}
}
