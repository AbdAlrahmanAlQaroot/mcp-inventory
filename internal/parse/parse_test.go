package parse

import (
	"testing"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/discover"
)

func TestPinnedAndUnpinnedPackages(t *testing.T) {
	cases := []struct {
		cmd    string
		args   []string
		pinned bool
	}{
		{"npx", []string{"-y", "@scope/pkg@1.2.3"}, true},
		{"npx", []string{"-y", "@scope/pkg"}, false},
		{"uvx", []string{"tool==1.0.0"}, true},
		{"uvx", []string{"tool"}, false},
	}
	for _, c := range cases {
		p := Detect(c.cmd, c.args)
		if p == nil {
			t.Fatalf("%s %v: no package", c.cmd, c.args)
		}
		if p.Pinned != c.pinned {
			t.Errorf("%s %v: pinned=%v want %v", c.cmd, c.args, p.Pinned, c.pinned)
		}
	}
}

func TestParseMCPJSONWithComments(t *testing.T) {
	src := discover.Source{Client: "cursor", Scope: "user", Path: "x", Format: discover.FormatMCPJSON, Key: "mcpServers"}
	data := []byte("{\n// c\n\"mcpServers\": {\"a\": {\"command\": \"npx\", \"args\": [\"-y\", \"p@1.0.0\"],},},\n}")
	servers, _, err := File(src, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0].Name != "a" || servers[0].Line != 3 {
		t.Fatalf("got %+v", servers)
	}
}

func TestParsePluginManifest(t *testing.T) {
	src := discover.Source{Client: "claude-code", Scope: "plugin", Path: "x", Format: discover.FormatMCPJSON, Key: "mcpServers"}
	servers, _, err := File(src, []byte(`{"name":"p","mcpServers":{"api":{"command":"${CLAUDE_PLUGIN_ROOT}/srv"}}}`))
	if err != nil || len(servers) != 1 || servers[0].Scope != "plugin" {
		t.Fatalf("got %+v err=%v", servers, err)
	}
}

func TestParseCodexTOML(t *testing.T) {
	src := discover.Source{Client: "codex", Scope: "user", Path: "x", Format: discover.FormatCodexTOML}
	servers, _, err := File(src, []byte("[mcp_servers.a]\ncommand = \"npx\"\nargs = [\"-y\", \"p\"]\n"))
	if err != nil || len(servers) != 1 {
		t.Fatalf("got %+v err=%v", servers, err)
	}
}
