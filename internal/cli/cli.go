package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/discover"
	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/model"
	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/parse"
	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/report"
	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/rules"
)

const (
	ExitOK       = 0
	ExitFindings = 1
	ExitError    = 2

	maxFileSize = 64 << 20
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

const usage = `mcp-inventory inventories MCP server configuration files and checks them offline.

Usage:
  mcp-inventory [scan] [flags]
  mcp-inventory rules
  mcp-inventory version

Flags for scan:
  --format text|json|sarif   output format (default text)
  --output FILE              write the report to FILE instead of stdout
  --fail-on LEVEL            exit 1 when a finding at or above LEVEL exists: error, warning, note, none (default warning)
  --project DIR              project directory to scan, repeatable (default: current directory)
  --recursive                walk subdirectories of each project directory
  --no-user                  skip user-level config files in the home directory
  --no-project               skip project-level config files
  --home DIR                 home directory used to resolve user-level paths
  --absolute-paths           keep absolute home paths in SARIF locations
  --os NAME                  resolve user-level paths for linux, darwin or windows
  --client NAME              only scan this client, repeatable
  --config [CLIENT:]PATH     scan an explicit config file, repeatable
  --disable-rule ID          disable a rule, repeatable
  --ignore-errors            do not exit 2 when a config file cannot be parsed

Exit codes:
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  usage error, or a config file could not be read or parsed
`

func Run(args []string, version string, stdout, stderr io.Writer) int {
	cmd := "scan"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "scan":
		return scan(args, version, stdout, stderr)
	case "rules":
		return listRules(stdout)
	case "version":
		fmt.Fprintf(stdout, "%s %s\n", report.ToolName, version)
		return ExitOK
	case "help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
	return ExitError
}

func listRules(w io.Writer) int {
	for _, r := range rules.All {
		fmt.Fprintf(w, "%-30s %-8s %s\n    %s\n", r.ID, r.Level, r.Short, r.HelpURI())
	}
	return ExitOK
}

func scan(args []string, version string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	format := fs.String("format", "text", "")
	output := fs.String("output", "", "")
	failOn := fs.String("fail-on", "warning", "")
	recursive := fs.Bool("recursive", false, "")
	noUser := fs.Bool("no-user", false, "")
	noProject := fs.Bool("no-project", false, "")
	home := fs.String("home", "", "")
	goos := fs.String("os", runtime.GOOS, "")
	ignoreErrors := fs.Bool("ignore-errors", false, "")
	absPaths := fs.Bool("absolute-paths", false, "")
	var projects, clients, configs, disabled multi
	fs.Var(&projects, "project", "")
	fs.Var(&clients, "client", "")
	fs.Var(&configs, "config", "")
	fs.Var(&disabled, "disable-rule", "")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return ExitError
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		fmt.Fprintf(stderr, "invalid --format %q\n", *format)
		return ExitError
	}
	threshold := 0
	if *failOn != "none" {
		l, ok := model.ParseLevel(*failOn)
		if !ok {
			fmt.Fprintf(stderr, "invalid --fail-on %q\n", *failOn)
			return ExitError
		}
		threshold = l.Rank()
	}
	for _, c := range clients {
		if !containsStr(discover.Clients, c) {
			fmt.Fprintf(stderr, "unknown client %q (known: %s)\n", c, strings.Join(discover.Clients, ", "))
			return ExitError
		}
	}
	disabledSet := map[string]bool{}
	for _, d := range disabled {
		if _, ok := rules.Lookup(d); !ok {
			fmt.Fprintf(stderr, "unknown rule %q\n", d)
			return ExitError
		}
		disabledSet[d] = true
	}
	switch *goos {
	case "linux", "darwin", "windows":
	default:
		fmt.Fprintf(stderr, "invalid --os %q\n", *goos)
		return ExitError
	}
	homeGiven := *home != ""
	if *home == "" && !*noUser {
		h, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(stderr, "cannot determine home directory: %v\n", err)
			return ExitError
		}
		*home = h
	}
	if len(projects) == 0 {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "cannot determine working directory: %v\n", err)
			return ExitError
		}
		projects = multi{wd}
	}
	absHome := *home
	if absHome != "" {
		if a, err := filepath.Abs(absHome); err == nil {
			absHome = a
		}
	}
	root, _ := filepath.Abs(projects[0])

	systemRoot := ""
	if homeGiven {
		systemRoot = absHome
	}
	sources := discover.Find(discover.Options{
		Home:         absHome,
		GOOS:         *goos,
		Projects:     projects,
		Recursive:    *recursive,
		UserScope:    !*noUser,
		ProjectScope: !*noProject,
		Clients:      clients,
		Explicit:     configs,
		SystemRoot:   systemRoot,
	})
	for _, c := range configs {
		if _, ok := discover.ParseExplicit(c); !ok {
			fmt.Fprintf(stderr, "invalid --config %q\n", c)
			return ExitError
		}
	}

	var inv model.Inventory
	for _, src := range sources {
		data, err := readLimited(src.Path)
		if err != nil {
			inv.Errors = append(inv.Errors, model.ParseError{File: src.Path, Message: err.Error()})
			continue
		}
		servers, settings, err := parse.File(src, data)
		if err != nil {
			inv.Errors = append(inv.Errors, model.ParseError{File: src.Path, Message: err.Error()})
			continue
		}
		inv.Servers = append(inv.Servers, servers...)
		inv.Settings = append(inv.Settings, settings...)
	}
	sortInventory(&inv)

	findings := rules.Run(inv, rules.Options{Home: absHome, Disabled: disabledSet})
	ctx := report.Context{Version: version, Root: root, Home: absHome, Inv: inv, Findings: findings, AbsolutePaths: *absPaths}

	var w io.Writer = stdout
	var f *os.File
	if *output != "" {
		var err error
		f, err = os.Create(*output)
		if err != nil {
			fmt.Fprintf(stderr, "cannot write %s: %v\n", *output, err)
			return ExitError
		}
		w = f
	}
	var err error
	switch *format {
	case "json":
		err = report.JSON(w, ctx)
	case "sarif":
		err = report.SARIF(w, ctx)
	default:
		err = report.Text(w, ctx)
	}
	if f != nil {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "cannot write report: %v\n", err)
		return ExitError
	}
	for _, e := range inv.Errors {
		fmt.Fprintf(stderr, "error: %s: %s\n", filepath.Base(e.File), e.Message)
	}
	if len(inv.Errors) > 0 && !*ignoreErrors {
		return ExitError
	}
	if threshold > 0 {
		for _, fd := range findings {
			if fd.Level.Rank() >= threshold {
				return ExitFindings
			}
		}
	}
	return ExitOK
}

func readLimited(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot stat file")
	}
	if st.Size() > maxFileSize {
		return nil, fmt.Errorf("file larger than %d bytes", maxFileSize)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read file")
	}
	return b, nil
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

var scopeRank = map[string]int{"local": 0, "project-local": 1, "project": 2, "user": 3, "explicit": 4}

func sortInventory(inv *model.Inventory) {
	sort.SliceStable(inv.Servers, func(i, j int) bool {
		a, b := inv.Servers[i], inv.Servers[j]
		if a.Client != b.Client {
			return a.Client < b.Client
		}
		if scopeRank[a.Scope] != scopeRank[b.Scope] {
			return scopeRank[a.Scope] < scopeRank[b.Scope]
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Name < b.Name
	})
	sort.SliceStable(inv.Errors, func(i, j int) bool { return inv.Errors[i].File < inv.Errors[j].File })
}
