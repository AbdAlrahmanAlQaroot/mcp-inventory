package parse

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/discover"
	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/model"
	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/redact"
)

func File(src discover.Source, data []byte) ([]model.Server, []model.Setting, error) {
	switch src.Format {
	case discover.FormatCodexTOML:
		return parseCodex(src, data)
	case discover.FormatClaudeSettings:
		s, err := parseClaudeSettings(src, data)
		return nil, s, err
	default:
		srv, err := parseJSONServers(src, data)
		return srv, nil, err
	}
}

func decodeJSON(data []byte) (map[string]any, []byte, error) {
	clean := stripJSONC(data)
	if len(strings.TrimSpace(string(clean))) == 0 {
		return map[string]any{}, clean, nil
	}
	var root map[string]any
	if err := json.Unmarshal(clean, &root); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON: %s", sanitizeErr(err))
	}
	return root, clean, nil
}

func sanitizeErr(err error) string {
	if se, ok := err.(*json.SyntaxError); ok {
		return fmt.Sprintf("syntax error at byte %d", se.Offset)
	}
	if ute, ok := err.(*json.UnmarshalTypeError); ok {
		return fmt.Sprintf("unexpected %s at byte %d", ute.Value, ute.Offset)
	}
	return "decode failed"
}

func parseJSONServers(src discover.Source, data []byte) ([]model.Server, error) {
	root, text, err := decodeJSON(data)
	if err != nil {
		return nil, err
	}
	t := string(text)
	var servers []model.Server
	base := model.Server{Client: src.Client, Scope: src.Scope, File: src.Path, Project: src.Project}

	collect := func(container map[string]any, keys []string, scope, project string) {
		names := sortedKeys(container)
		for _, name := range names {
			m, ok := container[name].(map[string]any)
			if !ok {
				continue
			}
			b := base
			b.Scope, b.Project = scope, project
			s := buildServer(b, src.Client, name, m)
			s.Line = locateJSON(t, keys, name)
			servers = append(servers, s)
		}
	}

	switch src.Format {
	case discover.FormatClaudeJSON:
		if c, ok := root["mcpServers"].(map[string]any); ok {
			collect(c, []string{"mcpServers"}, "user", "")
		}
		if projs, ok := root["projects"].(map[string]any); ok {
			for _, p := range sortedKeys(projs) {
				pm, ok := projs[p].(map[string]any)
				if !ok {
					continue
				}
				if c, ok := pm["mcpServers"].(map[string]any); ok {
					collect(c, []string{"projects", p, "mcpServers"}, "local", p)
				}
			}
		}
	default:
		keys := []string{src.Key}
		container, _ := root[src.Key].(map[string]any)
		if container == nil {
			for _, alt := range []string{"mcpServers", "servers", "context_servers"} {
				if c, ok := root[alt].(map[string]any); ok {
					container, keys = c, []string{alt}
					break
				}
			}
		}
		if container != nil {
			collect(container, keys, src.Scope, src.Project)
		}
	}
	return servers, nil
}

func parseCodex(src discover.Source, data []byte) ([]model.Server, []model.Setting, error) {
	var root map[string]any
	if _, err := toml.Decode(string(data), &root); err != nil {
		return nil, nil, fmt.Errorf("invalid TOML: %s", tomlErr(err))
	}
	container, _ := root["mcp_servers"].(map[string]any)
	var servers []model.Server
	text := string(data)
	for _, name := range sortedKeys(container) {
		m, ok := container[name].(map[string]any)
		if !ok {
			continue
		}
		b := model.Server{Client: src.Client, Scope: src.Scope, File: src.Path, Project: src.Project}
		s := buildServer(b, src.Client, name, m)
		s.Line = locateTOML(text, name)
		servers = append(servers, s)
	}
	return servers, nil, nil
}

func tomlErr(err error) string {
	if pe, ok := err.(toml.ParseError); ok {
		return fmt.Sprintf("syntax error at line %d", pe.Position.Line)
	}
	return "decode failed"
}

func parseClaudeSettings(src discover.Source, data []byte) ([]model.Setting, error) {
	root, text, err := decodeJSON(data)
	if err != nil {
		return nil, err
	}
	var out []model.Setting
	if v, ok := root["enableAllProjectMcpServers"].(bool); ok && v {
		out = append(out, model.Setting{Client: src.Client, Scope: src.Scope, File: src.Path, Line: locateJSON(string(text), []string{"enableAllProjectMcpServers"}, ""), Key: "enableAllProjectMcpServers", Value: "true"})
	}
	return out, nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	case bool, float64, int64:
		return fmt.Sprint(x)
	}
	return ""
}

func strList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		out = append(out, str(e))
	}
	return out
}

func strMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		out[k] = str(val)
	}
	return out
}

func first(m map[string]any, keys ...string) (string, string) {
	for _, k := range keys {
		if s := str(m[k]); s != "" {
			return k, s
		}
	}
	return "", ""
}

func buildServer(s model.Server, client, name string, m map[string]any) model.Server {
	s.Name = name
	var command string
	var args []string
	env := strMap(m["env"])
	switch c := m["command"].(type) {
	case string:
		command = c
		args = strList(m["args"])
	case map[string]any:
		_, command = first(c, "path", "command")
		args = strList(c["args"])
		if e := strMap(c["env"]); e != nil {
			env = e
		}
	}
	if len(args) == 0 {
		args = strList(m["args"])
	}
	urlKey, rawURL := first(m, "url", "serverUrl", "httpUrl", "uri")
	headers := strMap(m["headers"])
	if headers == nil {
		headers = strMap(m["http_headers"])
	}
	for k, v := range strMap(m["env_http_headers"]) {
		_ = v
		if headers == nil {
			headers = map[string]string{}
		}
		if _, ok := headers[k]; !ok {
			headers[k] = "${" + v + "}"
		}
	}

	pkg := Detect(command, args)
	if pkg != nil {
		pkg.Name, _ = redact.String(pkg.Name)
		pkg.Version, _ = redact.String(pkg.Version)
	}
	s.Package = pkg

	redArgs, nsec := redact.Args(args)
	s.Args = redArgs
	s.SecretArgs = nsec
	if command != "" {
		s.Command, _ = redact.String(command)
	}
	if rawURL != "" {
		s.URL, s.SecretURL = redact.URL(rawURL)
	}
	for _, k := range sortedStr(env) {
		s.EnvNames = append(s.EnvNames, k)
		if redact.LiteralSecret(k, env[k]) {
			s.SecretEnv = append(s.SecretEnv, k)
		}
		if k == "NODE_TLS_REJECT_UNAUTHORIZED" && strings.TrimSpace(env[k]) == "0" {
			s.TLSDisabled = true
		}
	}
	if arr, ok := m["env_vars"].([]any); ok {
		for _, e := range arr {
			if n := str(e); n != "" {
				s.EnvNames = append(s.EnvNames, n)
			}
		}
	}
	for _, k := range sortedStr(headers) {
		s.HeaderNames = append(s.HeaderNames, k)
		if redact.LiteralSecret(k, headers[k]) {
			s.SecretHeaders = append(s.SecretHeaders, k)
		}
	}
	for _, a := range args {
		if a == "--insecure" || a == "--no-check-certificate" || a == "--disable-ssl-verification" {
			s.TLSDisabled = true
		}
	}

	typ := strings.ToLower(str(m["type"]))
	if typ == "" {
		typ = strings.ToLower(str(m["transport"]))
	}
	switch {
	case typ == "sse":
		s.Transport = model.TransportSSE
	case typ == "http" || typ == "streamable-http" || typ == "streamable_http" || typ == "streamablehttp":
		s.Transport = model.TransportHTTP
	case typ == "stdio":
		s.Transport = model.TransportStdio
	case command != "":
		s.Transport = model.TransportStdio
	case rawURL != "":
		s.Transport = model.TransportHTTP
		if client == "gemini-cli" && urlKey == "url" {
			s.Transport = model.TransportSSE
		}
	default:
		s.Transport = model.TransportUnknown
	}

	if v, ok := m["disabled"].(bool); ok && v {
		s.Disabled = true
	}
	if v, ok := m["enabled"].(bool); ok && !v {
		s.Disabled = true
	}
	for _, k := range []string{"autoApprove", "alwaysAllow", "auto_approve", "autoapprove"} {
		switch v := m[k].(type) {
		case bool:
			if v {
				s.AutoApprove = "all"
			}
		case []any:
			if len(v) > 0 && s.AutoApprove == "" {
				s.AutoApprove = "list"
			}
			for _, e := range v {
				if str(e) == "*" {
					s.AutoApprove = "all"
				}
			}
		}
	}
	if v, ok := m["trust"].(bool); ok && v {
		s.AutoApprove = "all"
	}
	return s
}

func sortedStr(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func lineAt(text string, off int) int {
	if off < 0 {
		return 1
	}
	return strings.Count(text[:off], "\n") + 1
}

func findKey(text string, from int, key string) int {
	q, _ := json.Marshal(key)
	needle := string(q)
	pos := from
	for pos < len(text) {
		i := strings.Index(text[pos:], needle)
		if i < 0 {
			return -1
		}
		idx := pos + i
		j := idx + len(needle)
		for j < len(text) && (text[j] == ' ' || text[j] == '\t' || text[j] == '\n' || text[j] == '\r') {
			j++
		}
		if j < len(text) && text[j] == ':' {
			return idx
		}
		pos = idx + len(needle)
	}
	return -1
}

func locateJSON(text string, keys []string, name string) int {
	pos, last := 0, 0
	all := keys
	if name != "" {
		all = append(append([]string{}, keys...), name)
	}
	for _, k := range all {
		idx := findKey(text, pos, k)
		if idx < 0 {
			return lineAt(text, last)
		}
		last = idx
		pos = idx + len(k)
	}
	return lineAt(text, last)
}

func locateTOML(text, name string) int {
	re := regexp.MustCompile(`(?m)^\s*\[\s*mcp_servers\s*\.\s*("` + regexp.QuoteMeta(name) + `"|'` + regexp.QuoteMeta(name) + `'|` + regexp.QuoteMeta(name) + `)\s*\]`)
	if loc := re.FindStringIndex(text); loc != nil {
		return lineAt(text, loc[0])
	}
	re2 := regexp.MustCompile(`(?m)^\s*\[\s*mcp_servers\s*\.\s*("` + regexp.QuoteMeta(name) + `"|` + regexp.QuoteMeta(name) + `)\s*\.`)
	if loc := re2.FindStringIndex(text); loc != nil {
		return lineAt(text, loc[0])
	}
	return 1
}
