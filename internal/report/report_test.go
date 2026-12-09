package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/model"
)

func ctx(home, root string, abs bool) Context {
	file := filepath.Join(home, ".cursor", "mcp.json")
	proj := filepath.Join(root, ".mcp.json")
	return Context{
		Version: "test",
		Root:    root,
		Home:    home,
		Inv: model.Inventory{
			Servers: []model.Server{
				{Client: "cursor", Scope: "user", Name: "a", File: file, Line: 3, Command: filepath.Join(home, "bin", "srv")},
				{Client: "claude-code", Scope: "project", Name: "b", File: proj, Line: 2},
			},
			Errors: []model.ParseError{{File: file, Message: "read " + file + ": permission denied"}},
		},
		Findings: []model.Finding{
			{RuleID: "unpinned-package", Level: model.Level("warning"), Client: "cursor", Scope: "user", Server: "a", File: file, Line: 3, Message: "from " + filepath.Join(home, "bin", "srv")},
			{RuleID: "unpinned-package", Level: model.Level("warning"), Client: "claude-code", Scope: "project", Server: "b", File: proj, Line: 2, Message: "m"},
		},
		AbsolutePaths: abs,
	}
}

func sarif(t *testing.T, c Context) string {
	t.Helper()
	var buf bytes.Buffer
	if err := SARIF(&buf, c); err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	return buf.String()
}

func TestSARIFDoesNotEmbedHomeByDefault(t *testing.T) {
	home := "/Users/someone"
	out := sarif(t, ctx(home, "/work/repo", false))
	if strings.Contains(out, home) {
		t.Fatalf("home path leaked:\n%s", out)
	}
	if !strings.Contains(out, `"uriBaseId": "%HOME%"`) && !strings.Contains(out, `"uriBaseId":"%HOME%"`) {
		t.Fatalf("no %%HOME%% base:\n%s", out)
	}
	if !strings.Contains(out, ".cursor/mcp.json") {
		t.Fatal("relative user path missing")
	}
	if !strings.Contains(out, "%SRCROOT%") {
		t.Fatal("project base missing")
	}
	if !strings.Contains(out, "~") {
		t.Fatal("scrubbed message missing")
	}
}

func TestSARIFAbsolutePathsFlag(t *testing.T) {
	home := "/Users/someone"
	out := sarif(t, ctx(home, "/work/repo", true))
	if !strings.Contains(out, "file:///Users/someone/.cursor/mcp.json") {
		t.Fatalf("absolute uri missing:\n%s", out)
	}
	if strings.Contains(out, "%HOME%") {
		t.Fatal("unexpected %HOME% base")
	}
}

func TestSARIFProjectInsideHomeStaysRootRelative(t *testing.T) {
	home := "/Users/someone"
	root := "/Users/someone/code/repo"
	out := sarif(t, ctx(home, root, false))
	if strings.Contains(out, home) {
		t.Fatalf("home path leaked:\n%s", out)
	}
}

func TestSARIFUserFilesOutsideHomeKeepAbsoluteURI(t *testing.T) {
	c := ctx("/Users/someone", "/work/repo", false)
	c.Inv.Servers[0].File = "/etc/claude-code/managed-mcp.json"
	c.Findings[0].File = "/etc/claude-code/managed-mcp.json"
	out := sarif(t, c)
	if !strings.Contains(out, "file:///etc/claude-code/managed-mcp.json") {
		t.Fatalf("system path missing:\n%s", out)
	}
}

func TestTextDisplayUsesTilde(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, ctx("/Users/someone", "/work/repo", false)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "~/.cursor/mcp.json") {
		t.Fatalf("got:\n%s", buf.String())
	}
}
