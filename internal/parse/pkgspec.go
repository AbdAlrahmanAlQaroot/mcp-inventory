package parse

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/model"
)

var exactVersion = regexp.MustCompile(`^v?\d+(\.\d+){1,3}([-+][0-9A-Za-z.\-+]+)?$`)
var gitSHA = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)

func launcherBase(command string) string {
	b := filepath.Base(strings.ReplaceAll(command, `\`, "/"))
	b = strings.ToLower(b)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		b = strings.TrimSuffix(b, ext)
	}
	return b
}

func LauncherBase(command string) string {
	return launcherBase(command)
}

var npxValued = map[string]bool{"-p": true, "--package": true, "--registry": true, "--cache": true, "--prefix": true, "--userconfig": true, "-w": true, "--workspace": true, "--call": true, "-c": true}
var uvxValued = map[string]bool{"--from": true, "--with": true, "-w": true, "--python": true, "-p": true, "--index": true, "--index-url": true, "-i": true, "--extra-index-url": true, "--env-file": true, "--directory": true, "--with-requirements": true, "--with-editable": true, "--constraint": true, "-c": true, "--refresh-package": true, "--config-file": true, "--project": true}
var pipxValued = map[string]bool{"--spec": true, "--python": true, "--index-url": true, "-i": true, "--pip-args": true}
var dockerValued = map[string]bool{"-e": true, "--env": true, "-v": true, "--volume": true, "-p": true, "--publish": true, "--name": true, "--network": true, "--net": true, "-w": true, "--workdir": true, "-u": true, "--user": true, "--mount": true, "--entrypoint": true, "--platform": true, "--env-file": true, "-l": true, "--label": true, "--add-host": true, "-m": true, "--memory": true, "--cpus": true, "--restart": true, "--hostname": true, "-h": true, "--dns": true, "--cap-add": true, "--cap-drop": true, "--device": true, "--security-opt": true, "--pull": true, "--log-driver": true, "--tmpfs": true, "--ulimit": true, "--group-add": true, "--shm-size": true, "--pid": true, "--ipc": true, "--runtime": true, "--gpus": true}

func Detect(command string, args []string) *model.Package {
	b := launcherBase(command)
	switch b {
	case "npx", "bunx", "pnpx":
		return npmPackage(b, args)
	case "npm":
		if len(args) > 0 && (args[0] == "exec" || args[0] == "x") {
			return npmPackage("npm exec", args[1:])
		}
	case "pnpm", "yarn":
		if len(args) > 0 && args[0] == "dlx" {
			return npmPackage(b+" dlx", args[1:])
		}
	case "bun":
		if len(args) > 0 && args[0] == "x" {
			return npmPackage("bun x", args[1:])
		}
	case "uvx":
		return pypiPackage("uvx", args, uvxValued, "--from")
	case "uv":
		if len(args) > 1 && args[0] == "tool" && args[1] == "run" {
			return pypiPackage("uv tool run", args[2:], uvxValued, "--from")
		}
	case "pipx":
		if len(args) > 0 && args[0] == "run" {
			return pypiPackage("pipx run", args[1:], pipxValued, "--spec")
		}
	case "docker", "podman":
		if len(args) > 0 && args[0] == "run" {
			return dockerImage(b, args[1:])
		}
	case "deno":
		for _, a := range args {
			if strings.HasPrefix(a, "npm:") || strings.HasPrefix(a, "jsr:") {
				return npmPackage("deno", []string{strings.TrimPrefix(strings.TrimPrefix(a, "npm:"), "jsr:")})
			}
		}
	}
	return nil
}

func firstSpec(args []string, valued map[string]bool, fromFlag string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == fromFlag || a == "-p" && fromFlag == "--package" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(a, fromFlag+"=") {
			return strings.TrimPrefix(a, fromFlag+"=")
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && valued[a] {
				i++
			}
			continue
		}
		return a
	}
	return ""
}

func npmPackage(launcher string, args []string) *model.Package {
	spec := firstSpec(args, npxValued, "--package")
	if spec == "" {
		return nil
	}
	spec = strings.TrimPrefix(spec, "npm:")
	if strings.Contains(spec, "://") || strings.HasPrefix(spec, "git+") || strings.HasPrefix(spec, "github:") || strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") {
		return urlPackage(launcher, "npm", spec)
	}
	name, ver := spec, ""
	if i := strings.LastIndex(spec, "@"); i > 0 {
		name, ver = spec[:i], spec[i+1:]
	}
	return &model.Package{Launcher: launcher, Ecosystem: "npm", Name: name, Version: ver, Pinned: exactVersion.MatchString(ver)}
}

func urlPackage(launcher, eco, spec string) *model.Package {
	p := &model.Package{Launcher: launcher, Ecosystem: eco, Name: spec}
	if i := strings.LastIndex(spec, "#"); i >= 0 {
		p.Version = spec[i+1:]
		p.Pinned = gitSHA.MatchString(p.Version)
		p.Name = spec[:i]
	} else if i := strings.LastIndex(spec, "@"); i > strings.Index(spec, "://")+3 && strings.Contains(spec, "://") {
		p.Version = spec[i+1:]
		p.Pinned = gitSHA.MatchString(p.Version)
		p.Name = spec[:i]
	}
	if strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") {
		p.Pinned = true
	}
	p.Name = stripUserinfo(p.Name)
	return p
}

func stripUserinfo(s string) string {
	i := strings.Index(s, "://")
	if i < 0 {
		return s
	}
	rest := s[i+3:]
	j := strings.IndexAny(rest, "/")
	host := rest
	if j >= 0 {
		host = rest[:j]
	}
	if k := strings.LastIndex(host, "@"); k >= 0 {
		return s[:i+3] + rest[k+1:]
	}
	return s
}

func pypiPackage(launcher string, args []string, valued map[string]bool, fromFlag string) *model.Package {
	spec := firstSpec(args, valued, fromFlag)
	if spec == "" {
		return nil
	}
	if strings.Contains(spec, "://") || strings.HasPrefix(spec, "git+") {
		return urlPackage(launcher, "pypi", spec)
	}
	name, ver, pinned := spec, "", false
	if i := strings.Index(spec, "=="); i > 0 {
		name, ver = spec[:i], spec[i+2:]
		pinned = ver != "" && !strings.ContainsAny(ver, "*,<>!~") && exactVersion.MatchString(ver)
	} else if i := strings.Index(spec, "@"); i > 0 {
		name, ver = spec[:i], spec[i+1:]
		pinned = exactVersion.MatchString(ver)
	} else if i := strings.IndexAny(spec, "<>~!"); i > 0 {
		name, ver = spec[:i], spec[i:]
	}
	if i := strings.Index(name, "["); i > 0 {
		name = name[:i]
	}
	return &model.Package{Launcher: launcher, Ecosystem: "pypi", Name: name, Version: ver, Pinned: pinned}
}

func dockerImage(launcher string, args []string) *model.Package {
	image := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && dockerValued[a] {
				i++
			}
			continue
		}
		image = a
		break
	}
	if image == "" {
		return nil
	}
	p := &model.Package{Launcher: launcher, Ecosystem: "oci", Name: image}
	if i := strings.Index(image, "@"); i > 0 {
		p.Name, p.Version, p.Pinned = image[:i], image[i+1:], true
		if j := strings.LastIndex(p.Name, ":"); j > strings.LastIndex(p.Name, "/") {
			p.Name = p.Name[:j]
		}
		return p
	}
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		p.Name, p.Version = image[:i], image[i+1:]
		p.Pinned = p.Version != "latest" && p.Version != ""
	}
	return p
}
