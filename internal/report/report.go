package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/model"
	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/rules"
)

const ToolName = "mcp-inventory"

type Context struct {
	Version  string
	Root     string
	Home     string
	Inv      model.Inventory
	Findings []model.Finding

	AbsolutePaths bool
}

type Summary struct {
	Servers  int            `json:"servers"`
	Findings int            `json:"findings"`
	ByLevel  map[string]int `json:"byLevel"`
	Errors   int            `json:"errors"`
}

func (c Context) summary() Summary {
	s := Summary{Servers: len(c.Inv.Servers), Findings: len(c.Findings), ByLevel: map[string]int{"error": 0, "warning": 0, "note": 0}, Errors: len(c.Inv.Errors)}
	for _, f := range c.Findings {
		s.ByLevel[string(f.Level)]++
	}
	return s
}

func (c Context) display(path string) string {
	if c.Root != "" {
		if rel, err := filepath.Rel(c.Root, path); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	if c.Home != "" {
		if rel, err := filepath.Rel(c.Home, path); err == nil && !strings.HasPrefix(rel, "..") {
			return "~/" + filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(path)
}

func (c Context) sarifURI(path string) (string, string) {
	if c.Root != "" {
		if rel, err := filepath.Rel(c.Root, path); err == nil && !strings.HasPrefix(rel, "..") {
			u := url.URL{Path: filepath.ToSlash(rel)}
			return u.EscapedPath(), "%SRCROOT%"
		}
	}
	if !c.AbsolutePaths && c.Home != "" {
		if rel, err := filepath.Rel(c.Home, path); err == nil && !strings.HasPrefix(rel, "..") {
			u := url.URL{Path: filepath.ToSlash(rel)}
			return u.EscapedPath(), "%HOME%"
		}
	}
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p}
	return u.String(), ""
}

func (c Context) scrub(msg string) string {
	if c.AbsolutePaths || c.Home == "" {
		return msg
	}
	msg = strings.ReplaceAll(msg, c.Home, "~")
	return strings.ReplaceAll(msg, filepath.ToSlash(c.Home), "~")
}

func Text(w io.Writer, c Context) error {
	fmt.Fprintf(w, "%s %s\n\n", ToolName, c.Version)
	fmt.Fprintf(w, "Servers (%d)\n", len(c.Inv.Servers))
	for _, s := range c.Inv.Servers {
		target := s.Command
		if len(s.Args) > 0 {
			target += " " + strings.Join(s.Args, " ")
		}
		if s.URL != "" {
			target = s.URL
		}
		pin := ""
		if s.Package != nil {
			if s.Package.Pinned {
				pin = "  [pinned " + s.Package.Ecosystem + "]"
			} else {
				pin = "  [unpinned " + s.Package.Ecosystem + "]"
			}
		}
		dis := ""
		if s.Disabled {
			dis = "  [disabled]"
		}
		fmt.Fprintf(w, "  %s/%s  %s  %s  %s%s%s\n", s.Client, s.Scope, s.Name, s.Transport, strings.TrimSpace(target), pin, dis)
		if len(s.EnvNames) > 0 {
			fmt.Fprintf(w, "      env: %s\n", strings.Join(s.EnvNames, ", "))
		}
		if len(s.HeaderNames) > 0 {
			fmt.Fprintf(w, "      headers: %s\n", strings.Join(s.HeaderNames, ", "))
		}
		fmt.Fprintf(w, "      %s:%d\n", c.display(s.File), s.Line)
	}
	if len(c.Inv.Servers) == 0 {
		fmt.Fprintln(w, "  none found")
	}
	fmt.Fprintf(w, "\nFindings (%d)\n", len(c.Findings))
	for _, f := range c.Findings {
		r, _ := rules.Lookup(f.RuleID)
		fmt.Fprintf(w, "  %s  %s  %s:%d\n      %s\n      guide: %s\n", strings.ToUpper(string(f.Level)), f.RuleID, c.display(f.File), f.Line, f.Message, r.HelpURI())
	}
	if len(c.Findings) == 0 {
		fmt.Fprintln(w, "  none")
	}
	if len(c.Inv.Errors) > 0 {
		fmt.Fprintf(w, "\nErrors (%d)\n", len(c.Inv.Errors))
		for _, e := range c.Inv.Errors {
			fmt.Fprintf(w, "  %s: %s\n", c.display(e.File), e.Message)
		}
	}
	s := c.summary()
	fmt.Fprintf(w, "\nSummary: %d servers, %d errors, %d warnings, %d notes\n", s.Servers, s.ByLevel["error"], s.ByLevel["warning"], s.ByLevel["note"])
	return nil
}

type jsonServer struct {
	model.Server
	File string `json:"file"`
}

func JSON(w io.Writer, c Context) error {
	servers := make([]jsonServer, len(c.Inv.Servers))
	for i, s := range c.Inv.Servers {
		servers[i] = jsonServer{Server: s, File: c.display(s.File)}
	}
	findings := make([]model.Finding, len(c.Findings))
	for i, f := range c.Findings {
		f.File = c.display(f.File)
		findings[i] = f
	}
	errs := make([]model.ParseError, len(c.Inv.Errors))
	for i, e := range c.Inv.Errors {
		errs[i] = model.ParseError{File: c.display(e.File), Message: e.Message}
	}
	out := struct {
		Tool     string             `json:"tool"`
		Version  string             `json:"version"`
		Summary  Summary            `json:"summary"`
		Servers  []jsonServer       `json:"servers"`
		Findings []model.Finding    `json:"findings"`
		Errors   []model.ParseError `json:"errors"`
	}{ToolName, c.Version, c.summary(), servers, findings, errs}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

type sarifMsg struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifMsg       `json:"shortDescription"`
	FullDescription      sarifMsg       `json:"fullDescription"`
	HelpURI              string         `json:"helpUri"`
	DefaultConfiguration map[string]any `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI       string `json:"uri"`
			URIBaseID string `json:"uriBaseId,omitempty"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMsg          `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

func newLocation(uri, base string, line int) sarifLocation {
	if line < 1 {
		line = 1
	}
	var l sarifLocation
	l.PhysicalLocation.ArtifactLocation.URI = uri
	l.PhysicalLocation.ArtifactLocation.URIBaseID = base
	l.PhysicalLocation.Region.StartLine = line
	return l
}

func SARIF(w io.Writer, c Context) error {
	ruleList := make([]sarifRule, len(rules.All))
	index := map[string]int{}
	for i, r := range rules.All {
		index[r.ID] = i
		ruleList[i] = sarifRule{
			ID:                   r.ID,
			Name:                 r.Name,
			ShortDescription:     sarifMsg{r.Short},
			FullDescription:      sarifMsg{r.Full},
			HelpURI:              r.HelpURI(),
			DefaultConfiguration: map[string]any{"level": string(r.Level)},
			Properties:           map[string]any{"tags": []string{"security", "mcp", "configuration"}, "guide": r.Guide + "#" + r.Anchor, "guideLicense": "CC0-1.0"},
		}
	}
	results := make([]sarifResult, 0, len(c.Findings))
	for _, f := range c.Findings {
		uri, base := c.sarifURI(f.File)
		h := sha256.Sum256([]byte(strings.Join([]string{f.RuleID, f.Client, f.Scope, f.Server, uri}, "\x00")))
		results = append(results, sarifResult{
			RuleID:              f.RuleID,
			RuleIndex:           index[f.RuleID],
			Level:               string(f.Level),
			Message:             sarifMsg{c.scrub(f.Message)},
			Locations:           []sarifLocation{newLocation(uri, base, f.Line)},
			PartialFingerprints: map[string]string{"mcpInventory/v1": hex.EncodeToString(h[:16])},
			Properties:          map[string]any{"client": f.Client, "scope": f.Scope, "server": f.Server},
		})
	}
	invServers := make([]map[string]any, len(c.Inv.Servers))
	for i, s := range c.Inv.Servers {
		uri, _ := c.sarifURI(s.File)
		m := map[string]any{"client": s.Client, "scope": s.Scope, "name": s.Name, "transport": string(s.Transport), "file": uri, "line": s.Line}
		if s.Command != "" {
			m["command"] = c.scrub(s.Command)
		}
		if len(s.Args) > 0 {
			args := make([]string, len(s.Args))
			for j, a := range s.Args {
				args[j] = c.scrub(a)
			}
			m["args"] = args
		}
		if s.URL != "" {
			m["url"] = s.URL
		}
		if len(s.EnvNames) > 0 {
			m["envNames"] = s.EnvNames
		}
		if len(s.HeaderNames) > 0 {
			m["headerNames"] = s.HeaderNames
		}
		if s.Package != nil {
			m["package"] = s.Package
		}
		invServers[i] = m
	}
	notifs := make([]map[string]any, 0, len(c.Inv.Errors))
	for _, e := range c.Inv.Errors {
		uri, base := c.sarifURI(e.File)
		notifs = append(notifs, map[string]any{"level": "error", "message": sarifMsg{c.scrub(e.Message)}, "locations": []sarifLocation{newLocation(uri, base, 1)}})
	}
	sort.SliceStable(notifs, func(i, j int) bool { return fmt.Sprint(notifs[i]["message"]) < fmt.Sprint(notifs[j]["message"]) })
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":            ToolName,
				"version":         c.Version,
				"semanticVersion": c.Version,
				"rules":           ruleList,
			}},
			"invocations": []any{map[string]any{"executionSuccessful": len(c.Inv.Errors) == 0, "toolExecutionNotifications": notifs}},
			"results":     results,
			"properties":  map[string]any{"inventory": invServers},
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func (c Context) DisplayPath(path string) string { return c.display(path) }

func (c Context) Scrub(msg string) string { return c.scrub(msg) }
