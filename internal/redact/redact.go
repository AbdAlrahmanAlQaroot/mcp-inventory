package redact

import (
	"net/url"
	"regexp"
	"strings"
)

const Mask = "[REDACTED]"

var knownToken = regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{16,}|sk-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,}|xox[abprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_\-]{20,}|hf_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}|-----BEGIN [A-Z ]*PRIVATE KEY-----`)

var secretName = regexp.MustCompile(`(?i)(api[-_]?key|apikey|token|secret|passw(or)?d|passwd|pwd|credential|private[-_]?key|(^|[-_.])auth(orization)?($|[-_.])|bearer|access[-_]?key|cookie|session[-_]?id|dsn|connection[-_]?string)`)

var excludedSuffix = regexp.MustCompile(`(?i)[-_.](file|path|dir|env|env[-_]var|url|uri|name|type|mode|method|flow|provider|scope|header|headers|endpoint|host)$`)

var reference = regexp.MustCompile(`\$\{?[A-Za-z_]|%[A-Za-z_][A-Za-z0-9_]*%|\{env:|\{\{|\$\{input:|\$\{env:`)

var placeholder = regexp.MustCompile(`(?i)^(<.*>|\[.*\]|your[-_ ].*|.*[-_]here|x{3,}|\*{3,}|changeme|todo|example.*|null|none|undefined)$`)

var bearer = regexp.MustCompile(`(?i)\b(bearer|basic|token)(\s+)([A-Za-z0-9._~+/=\-]{8,})`)

var assignment = regexp.MustCompile(`([A-Za-z0-9_.\-]+)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"';&|]+)`)

var trivial = map[string]bool{"true": true, "false": true, "0": true, "1": true, "yes": true, "no": true, "none": true, "null": true}

func IsReference(v string) bool {
	return reference.MatchString(v)
}

func SecretName(name string) bool {
	return secretName.MatchString(name) && !excludedSuffix.MatchString(name)
}

func KnownToken(v string) bool {
	return knownToken.MatchString(v)
}

func LiteralSecret(name, value string) bool {
	v := strings.TrimSpace(value)
	if v == "" || IsReference(v) || placeholder.MatchString(v) {
		return false
	}
	if knownToken.MatchString(v) {
		return true
	}
	if !SecretName(name) || len(v) < 4 || trivial[strings.ToLower(v)] {
		return false
	}
	return true
}

func String(s string) (string, bool) {
	found := false
	out := bearer.ReplaceAllStringFunc(s, func(m string) string {
		parts := bearer.FindStringSubmatch(m)
		v := parts[3]
		if IsReference(v) || placeholder.MatchString(v) {
			return m
		}
		if strings.EqualFold(parts[1], "token") && !knownToken.MatchString(v) {
			return m
		}
		found = true
		return parts[1] + parts[2] + Mask
	})
	out = assignment.ReplaceAllStringFunc(out, func(m string) string {
		parts := assignment.FindStringSubmatch(m)
		name, sep, val := parts[1], parts[2], parts[3]
		unq := strings.Trim(val, `"'`)
		switch strings.ToLower(unq) {
		case "bearer", "basic", "token":
			return m
		}
		if val == Mask || unq == Mask || strings.HasSuffix(unq, Mask) || !SecretName(name) || !LiteralSecret(name, unq) {
			return m
		}
		found = true
		return name + sep + Mask
	})
	out = knownToken.ReplaceAllStringFunc(out, func(m string) string {
		found = true
		return Mask
	})
	return out, found
}

func Args(args []string) ([]string, int) {
	out := make([]string, len(args))
	count := 0
	maskNext := false
	for i, a := range args {
		if maskNext {
			maskNext = false
			if !strings.HasPrefix(a, "-") && LiteralSecret("token", a) {
				out[i] = Mask
				count++
				continue
			}
		}
		r, found := String(a)
		out[i] = r
		if found {
			count++
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.Contains(a, "=") && SecretName(strings.TrimLeft(a, "-")) {
			maskNext = true
		}
	}
	return out, count
}

func URL(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return String(raw)
	}
	found := false
	prefix := u.Scheme + "://"
	if u.User != nil {
		prefix += Mask + "@"
		found = true
	}
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteString(u.Host)
	b.WriteString(u.EscapedPath())
	if u.RawQuery != "" {
		pairs := strings.Split(u.RawQuery, "&")
		for i, p := range pairs {
			k, v, ok := strings.Cut(p, "=")
			if ok {
				dk, _ := url.QueryUnescape(k)
				dv, _ := url.QueryUnescape(v)
				if SecretName(dk) && LiteralSecret(dk, dv) {
					pairs[i] = k + "=" + Mask
					found = true
				}
			}
		}
		b.WriteString("?" + strings.Join(pairs, "&"))
	}
	if u.Fragment != "" {
		b.WriteString("#" + u.Fragment)
	}
	res, f2 := String(b.String())
	return res, found || f2
}
