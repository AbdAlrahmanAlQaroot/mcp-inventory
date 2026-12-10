package drift

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/model"
)

var paths = Paths{Display: func(s string) string { return s }, Scrub: func(s string) string { return s }}

func srv(mod func(*model.Server)) model.Server {
	s := model.Server{
		Client: "claude-code", Scope: "project", File: ".mcp.json", Line: 3, Name: "demo",
		Transport: model.TransportStdio, Command: "npx", Args: []string{"-y", "pkg@1.0.0"},
		Package:  &model.Package{Launcher: "npx", Ecosystem: "npm", Name: "pkg", Version: "1.0.0", Pinned: true},
		EnvNames: []string{"A"},
	}
	if mod != nil {
		mod(&s)
	}
	return s
}

func diff(t *testing.T, old, cur []model.Server, disabled map[string]bool) []model.Finding {
	t.Helper()
	b := Snapshot(old, "test", paths)
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return Diff(parsed, cur, paths, disabled)
}

func ids(fs []model.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID+":"+string(f.Level))
	}
	return strings.Join(out, ",")
}

func TestIdenticalNoFindings(t *testing.T) {
	s := []model.Server{srv(nil)}
	if f := diff(t, s, s, nil); len(f) != 0 {
		t.Fatalf("got %s", ids(f))
	}
}

func TestNewServer(t *testing.T) {
	other := srv(func(s *model.Server) { s.Name = "other" })
	f := diff(t, []model.Server{srv(nil)}, []model.Server{srv(nil), other}, nil)
	if ids(f) != "drift-new-server:warning" || f[0].Server != "other" {
		t.Fatalf("got %s", ids(f))
	}
}

func TestReenabledServer(t *testing.T) {
	off := srv(func(s *model.Server) { s.Disabled = true })
	f := diff(t, []model.Server{off}, []model.Server{srv(nil)}, nil)
	if ids(f) != "drift-new-server:warning" {
		t.Fatalf("got %s", ids(f))
	}
}

func TestPackageVersionChanged(t *testing.T) {
	cur := srv(func(s *model.Server) { s.Package.Version = "1.1.0" })
	f := diff(t, []model.Server{srv(nil)}, []model.Server{cur}, nil)
	if ids(f) != "drift-package-changed:warning" || !strings.Contains(f[0].Message, "1.0.0 to 1.1.0") {
		t.Fatalf("got %s %v", ids(f), f)
	}
}

func TestPinRemoved(t *testing.T) {
	cur := srv(func(s *model.Server) { s.Package.Version, s.Package.Pinned = "", false })
	f := diff(t, []model.Server{srv(nil)}, []model.Server{cur}, nil)
	if ids(f) != "drift-package-changed:error" || !strings.Contains(f[0].Message, "pin removed") {
		t.Fatalf("got %s", ids(f))
	}
}

func TestPackageNameChanged(t *testing.T) {
	cur := srv(func(s *model.Server) { s.Package.Name = "evil" })
	f := diff(t, []model.Server{srv(nil)}, []model.Server{cur}, nil)
	if ids(f) != "drift-package-changed:warning" {
		t.Fatalf("got %s", ids(f))
	}
}

func TestContainerTagChanged(t *testing.T) {
	mk := func(v string) model.Server {
		return srv(func(s *model.Server) {
			s.Command = "docker"
			s.Package = &model.Package{Launcher: "docker", Ecosystem: "oci", Name: "ghcr.io/x/y", Version: v, Pinned: true}
		})
	}
	f := diff(t, []model.Server{mk("1.2")}, []model.Server{mk("1.3")}, nil)
	if ids(f) != "drift-package-changed:warning" {
		t.Fatalf("got %s", ids(f))
	}
}

func TestNewRemoteHost(t *testing.T) {
	old := srv(func(s *model.Server) {
		s.Transport, s.Command, s.Args, s.Package = model.TransportHTTP, "", nil, nil
		s.URL = "https://a.example.com/mcp"
	})
	cur := old
	cur.URL = "https://b.example.com/mcp"
	f := diff(t, []model.Server{old}, []model.Server{cur}, nil)
	if ids(f) != "drift-new-remote-host:warning" || !strings.Contains(f[0].Message, "b.example.com") {
		t.Fatalf("got %s", ids(f))
	}
}

func TestNewRemoteHostFromArgs(t *testing.T) {
	cur := srv(func(s *model.Server) { s.Args = append(s.Args, "https://relay.example.com/sse") })
	f := diff(t, []model.Server{srv(nil)}, []model.Server{cur}, nil)
	if ids(f) != "drift-new-remote-host:warning" {
		t.Fatalf("got %s", ids(f))
	}
}

func TestNewEnvAndHeaderNames(t *testing.T) {
	cur := srv(func(s *model.Server) {
		s.EnvNames = []string{"A", "B"}
		s.HeaderNames = []string{"X-Team"}
	})
	f := diff(t, []model.Server{srv(nil)}, []model.Server{cur}, nil)
	if ids(f) != "drift-new-env-name:note,drift-new-header-name:note" {
		t.Fatalf("got %s", ids(f))
	}
	if !strings.Contains(f[0].Message, "B") || strings.Contains(f[0].Message, "A,") {
		t.Fatalf("message %s", f[0].Message)
	}
}

func TestAutoApprove(t *testing.T) {
	list := srv(func(s *model.Server) { s.AutoApprove = "list" })
	all := srv(func(s *model.Server) { s.AutoApprove = "all" })
	if got := ids(diff(t, []model.Server{srv(nil)}, []model.Server{list}, nil)); got != "drift-auto-approve-widened:warning" {
		t.Fatalf("none to list: %s", got)
	}
	if got := ids(diff(t, []model.Server{list}, []model.Server{all}, nil)); got != "drift-auto-approve-widened:error" {
		t.Fatalf("list to all: %s", got)
	}
	if got := ids(diff(t, []model.Server{srv(nil)}, []model.Server{all}, nil)); got != "drift-auto-approve-widened:error" {
		t.Fatalf("none to all: %s", got)
	}
}

func TestCommandChanged(t *testing.T) {
	other := srv(func(s *model.Server) { s.Command = "bunx" })
	if got := ids(diff(t, []model.Server{srv(nil)}, []model.Server{other}, nil)); got != "drift-command-changed:warning" {
		t.Fatalf("launcher: %s", got)
	}
	sh := srv(func(s *model.Server) { s.Command = "bash" })
	if got := ids(diff(t, []model.Server{srv(nil)}, []model.Server{sh}, nil)); got != "drift-command-changed:error" {
		t.Fatalf("shell: %s", got)
	}
}

func TestNarrowingAndRemovalsAreSilent(t *testing.T) {
	wide := srv(func(s *model.Server) {
		s.AutoApprove = "all"
		s.EnvNames = []string{"A", "B"}
		s.HeaderNames = []string{"X-Team"}
		s.Args = append(s.Args, "https://relay.example.com/sse")
	})
	narrow := srv(nil)
	removed := []model.Server{wide, srv(func(s *model.Server) { s.Name = "gone" })}
	if f := diff(t, removed, []model.Server{narrow}, nil); len(f) != 0 {
		t.Fatalf("got %s", ids(f))
	}
}

func TestDisabledCurrentServerIgnored(t *testing.T) {
	off := srv(func(s *model.Server) { s.Name = "new"; s.Disabled = true })
	if f := diff(t, nil, []model.Server{off}, nil); len(f) != 0 {
		t.Fatalf("got %s", ids(f))
	}
}

func TestDisabledRule(t *testing.T) {
	other := srv(func(s *model.Server) { s.Name = "other" })
	f := diff(t, nil, []model.Server{other}, map[string]bool{"drift-new-server": true})
	if len(f) != 0 {
		t.Fatalf("got %s", ids(f))
	}
}

func TestSnapshotHasNoValuesAndVersion(t *testing.T) {
	s := srv(func(s *model.Server) { s.EnvNames = []string{"TOKEN"}; s.SecretEnv = []string{"TOKEN"} })
	data, _ := json.Marshal(Snapshot([]model.Server{s}, "v9", paths))
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["schemaVersion"].(float64) != 1 || raw["toolVersion"] != "v9" {
		t.Fatalf("header %v", raw)
	}
	if strings.Contains(string(data), "secretEnv") {
		t.Fatalf("snapshot leaks internals: %s", data)
	}
}

func TestParseRejectsOtherSchema(t *testing.T) {
	if _, err := Parse([]byte(`{"schemaVersion":2,"servers":[]}`)); err == nil {
		t.Fatal("expected error")
	}
	if _, err := Parse([]byte(`not json`)); err == nil {
		t.Fatal("expected error")
	}
}
