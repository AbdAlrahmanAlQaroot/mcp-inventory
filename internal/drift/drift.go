package drift

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/model"
	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/rules"
)

const SchemaVersion = 1

type Package struct {
	Launcher  string `json:"launcher"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Pinned    bool   `json:"pinned"`
}

type Server struct {
	Client      string   `json:"client"`
	Scope       string   `json:"scope"`
	File        string   `json:"file"`
	Name        string   `json:"name"`
	Transport   string   `json:"transport"`
	Command     string   `json:"command,omitempty"`
	Args        []string `json:"args,omitempty"`
	Package     *Package `json:"package,omitempty"`
	RemoteHosts []string `json:"remoteHosts,omitempty"`
	EnvNames    []string `json:"envNames,omitempty"`
	HeaderNames []string `json:"headerNames,omitempty"`
	AutoApprove string   `json:"autoApprove,omitempty"`
	Disabled    bool     `json:"disabled,omitempty"`
}

type Baseline struct {
	SchemaVersion int      `json:"schemaVersion"`
	Tool          string   `json:"tool"`
	ToolVersion   string   `json:"toolVersion"`
	Servers       []Server `json:"servers"`
}

type Paths struct {
	Display func(string) string
	Scrub   func(string) string
}

func remoteHosts(s model.Server) []string {
	set := map[string]bool{}
	add := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "ws", "wss":
			set[strings.ToLower(u.Host)] = true
		}
	}
	if s.URL != "" {
		add(s.URL)
	}
	for _, a := range s.Args {
		if strings.Contains(a, "://") {
			add(a)
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func FromServer(s model.Server, p Paths) Server {
	out := Server{
		Client:      s.Client,
		Scope:       s.Scope,
		File:        p.Display(s.File),
		Name:        s.Name,
		Transport:   string(s.Transport),
		Command:     p.Scrub(s.Command),
		RemoteHosts: remoteHosts(s),
		EnvNames:    sortedCopy(s.EnvNames),
		HeaderNames: sortedCopy(s.HeaderNames),
		AutoApprove: s.AutoApprove,
		Disabled:    s.Disabled,
	}
	for _, a := range s.Args {
		out.Args = append(out.Args, p.Scrub(a))
	}
	if s.Package != nil {
		out.Package = &Package{Launcher: s.Package.Launcher, Ecosystem: s.Package.Ecosystem, Name: s.Package.Name, Version: s.Package.Version, Pinned: s.Package.Pinned}
	}
	return out
}

func Snapshot(servers []model.Server, version string, p Paths) Baseline {
	b := Baseline{SchemaVersion: SchemaVersion, Tool: "mcp-inventory", ToolVersion: version, Servers: []Server{}}
	for _, s := range servers {
		b.Servers = append(b.Servers, FromServer(s, p))
	}
	sort.SliceStable(b.Servers, func(i, j int) bool {
		a, c := b.Servers[i], b.Servers[j]
		if a.Client != c.Client {
			return a.Client < c.Client
		}
		if a.File != c.File {
			return a.File < c.File
		}
		return a.Name < c.Name
	})
	return b
}

func Parse(data []byte) (Baseline, error) {
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return b, fmt.Errorf("invalid baseline JSON")
	}
	if b.SchemaVersion != SchemaVersion {
		return b, fmt.Errorf("unsupported baseline schemaVersion %d (this build reads %d)", b.SchemaVersion, SchemaVersion)
	}
	return b, nil
}

func key(client, file, name string) string {
	return client + "\x00" + file + "\x00" + name
}

func added(old, cur []string) []string {
	have := map[string]bool{}
	for _, v := range old {
		have[v] = true
	}
	var out []string
	for _, v := range cur {
		if !have[v] {
			out = append(out, v)
		}
	}
	return out
}

func approveRank(v string) int {
	switch v {
	case "all":
		return 2
	case "list":
		return 1
	}
	return 0
}

func approveLabel(v string) string {
	if v == "" {
		return "none"
	}
	return v
}

func Diff(base Baseline, servers []model.Server, p Paths, disabled map[string]bool) []model.Finding {
	prev := map[string]Server{}
	for _, s := range base.Servers {
		prev[key(s.Client, s.File, s.Name)] = s
	}
	var out []model.Finding
	for _, ms := range servers {
		cur := FromServer(ms, p)
		if cur.Disabled {
			continue
		}
		label := fmt.Sprintf("Server %q (%s, %s scope)", cur.Name, cur.Client, cur.Scope)
		emit := func(id string, level model.Level, msg string) {
			if disabled[id] {
				return
			}
			r, _ := rules.Lookup(id)
			if level == "" {
				level = r.Level
			}
			out = append(out, model.Finding{RuleID: id, Level: level, Message: msg, Client: ms.Client, Scope: ms.Scope, Server: ms.Name, File: ms.File, Line: ms.Line})
		}
		old, ok := prev[key(cur.Client, cur.File, cur.Name)]
		if !ok {
			emit("drift-new-server", "", fmt.Sprintf("%s is not in the baseline.", label))
			continue
		}
		if old.Disabled {
			emit("drift-new-server", "", fmt.Sprintf("%s was disabled in the baseline and is now enabled.", label))
			continue
		}
		if cur.Command != old.Command {
			level := model.Level("")
			if rules.IsShellLauncher(ms.Command) && !rules.IsShellLauncher(old.Command) {
				level = model.LevelError
			}
			emit("drift-command-changed", level, fmt.Sprintf("%s command changed from %s to %s.", label, orNone(old.Command), orNone(cur.Command)))
		}
		switch {
		case old.Package != nil && cur.Package == nil:
			emit("drift-package-changed", "", fmt.Sprintf("%s no longer launches package %s.", label, old.Package.Name))
		case old.Package == nil && cur.Package != nil:
			emit("drift-package-changed", "", fmt.Sprintf("%s now launches package %s (%s).", label, cur.Package.Name, pin(cur.Package)))
		case old.Package != nil && cur.Package != nil:
			o, c := old.Package, cur.Package
			switch {
			case o.Name != c.Name || o.Ecosystem != c.Ecosystem:
				emit("drift-package-changed", "", fmt.Sprintf("%s package changed from %s to %s.", label, o.Name, c.Name))
			case o.Pinned && !c.Pinned:
				emit("drift-package-changed", model.LevelError, fmt.Sprintf("%s pin removed for package %s (was %s, now %s).", label, c.Name, pin(o), pin(c)))
			case o.Version != c.Version:
				emit("drift-package-changed", "", fmt.Sprintf("%s package %s version changed from %s to %s.", label, c.Name, pin(o), pin(c)))
			}
		}
		if hosts := added(old.RemoteHosts, cur.RemoteHosts); len(hosts) > 0 {
			emit("drift-new-remote-host", "", fmt.Sprintf("%s reaches new remote host(s): %s.", label, strings.Join(hosts, ", ")))
		}
		if n := added(old.EnvNames, cur.EnvNames); len(n) > 0 {
			emit("drift-new-env-name", "", fmt.Sprintf("%s has new env var name(s): %s.", label, strings.Join(n, ", ")))
		}
		if n := added(old.HeaderNames, cur.HeaderNames); len(n) > 0 {
			emit("drift-new-header-name", "", fmt.Sprintf("%s has new header name(s): %s.", label, strings.Join(n, ", ")))
		}
		if approveRank(cur.AutoApprove) > approveRank(old.AutoApprove) {
			level := model.Level("")
			if cur.AutoApprove == "all" {
				level = model.LevelError
			}
			emit("drift-auto-approve-widened", level, fmt.Sprintf("%s auto-approval widened from %s to %s.", label, approveLabel(old.AutoApprove), approveLabel(cur.AutoApprove)))
		}
	}
	return out
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func pin(p *Package) string {
	if p.Version == "" {
		return "no version"
	}
	if !p.Pinned {
		return p.Version + " (unpinned)"
	}
	return p.Version
}
