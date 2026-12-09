package model

type Level string

const (
	LevelNote    Level = "note"
	LevelWarning Level = "warning"
	LevelError   Level = "error"
)

func (l Level) Rank() int {
	switch l {
	case LevelError:
		return 3
	case LevelWarning:
		return 2
	case LevelNote:
		return 1
	}
	return 0
}

func ParseLevel(s string) (Level, bool) {
	switch s {
	case "error":
		return LevelError, true
	case "warning":
		return LevelWarning, true
	case "note":
		return LevelNote, true
	}
	return "", false
}

type Transport string

const (
	TransportStdio   Transport = "stdio"
	TransportHTTP    Transport = "http"
	TransportSSE     Transport = "sse"
	TransportUnknown Transport = "unknown"
)

type Package struct {
	Launcher  string `json:"launcher"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Pinned    bool   `json:"pinned"`
}

type Server struct {
	Client        string    `json:"client"`
	Scope         string    `json:"scope"`
	Project       string    `json:"project,omitempty"`
	File          string    `json:"file"`
	Line          int       `json:"line"`
	Name          string    `json:"name"`
	Transport     Transport `json:"transport"`
	Command       string    `json:"command,omitempty"`
	Args          []string  `json:"args,omitempty"`
	URL           string    `json:"url,omitempty"`
	EnvNames      []string  `json:"envNames,omitempty"`
	HeaderNames   []string  `json:"headerNames,omitempty"`
	Package       *Package  `json:"package,omitempty"`
	Disabled      bool      `json:"disabled,omitempty"`
	SecretEnv     []string  `json:"secretEnv,omitempty"`
	SecretHeaders []string  `json:"secretHeaders,omitempty"`
	SecretArgs    int       `json:"secretArgs,omitempty"`
	SecretURL     bool      `json:"secretUrl,omitempty"`
	AutoApprove   string    `json:"autoApprove,omitempty"`
	TLSDisabled   bool      `json:"tlsDisabled,omitempty"`
}

type Setting struct {
	Client string
	Scope  string
	File   string
	Line   int
	Key    string
	Value  string
}

type ParseError struct {
	File    string `json:"file"`
	Message string `json:"message"`
}

type Inventory struct {
	Servers  []Server
	Settings []Setting
	Errors   []ParseError
}

type Finding struct {
	RuleID  string `json:"ruleId"`
	Level   Level  `json:"level"`
	Message string `json:"message"`
	Client  string `json:"client"`
	Scope   string `json:"scope"`
	Server  string `json:"server,omitempty"`
	File    string `json:"file"`
	Line    int    `json:"line"`
}
