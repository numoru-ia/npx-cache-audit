// Package scan finds the npm packages that npx has installed for you (one folder per run under
// <npm cache>/_npx/<hash>/, each with its own package-lock.json) and the npm packages your MCP
// client configs launch with npx, and checks them against malware advisories.
package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Package is one name@version found on disk or in a config. Version is empty when a config
// launches the package without pinning it.
type Package struct {
	Name    string
	Version string
	Source  string // lockfile path or config path
	Entry   string // npx cache folder or MCP server name
	Direct  bool   // requested by npx/the config, not a transitive dependency
}

// NpxCacheDir returns the npx cache folder: <cache>/_npx, where cache is -cache, then
// $npm_config_cache, then npm's default (~/.npm, or %LocalAppData%\npm-cache on Windows).
func NpxCacheDir(cache string) (string, error) {
	if cache == "" {
		cache = os.Getenv("npm_config_cache")
	}
	if cache == "" {
		if la := os.Getenv("LocalAppData"); la != "" {
			cache = filepath.Join(la, "npm-cache")
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			cache = filepath.Join(home, ".npm")
		}
	}
	return filepath.Join(cache, "_npx"), nil
}

type lockfile struct {
	Packages map[string]struct {
		Version string `json:"version"`
		Name    string `json:"name"`
	} `json:"packages"`
	Dependencies map[string]struct {
		Version string `json:"version"`
	} `json:"dependencies"`
}

type manifest struct {
	Dependencies map[string]string `json:"dependencies"`
}

// NpxCache reads every <dir>/<hash>/package-lock.json. A missing dir is not an error.
func NpxCache(dir string) ([]Package, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		lock := filepath.Join(dir, e.Name(), "package-lock.json")
		pkgs, err := Lockfile(lock)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		direct := map[string]bool{}
		if b, err := os.ReadFile(filepath.Join(dir, e.Name(), "package.json")); err == nil {
			var m manifest
			if json.Unmarshal(b, &m) == nil {
				for n := range m.Dependencies {
					direct[n] = true
				}
			}
		}
		for i := range pkgs {
			pkgs[i].Entry = e.Name()
			pkgs[i].Direct = direct[pkgs[i].Name]
		}
		out = append(out, pkgs...)
	}
	return out, nil
}

// Lockfile parses an npm package-lock.json (v1, v2 or v3).
func Lockfile(path string) ([]Package, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l lockfile
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var out []Package
	for key, p := range l.Packages {
		i := strings.LastIndex(key, "node_modules/")
		if i < 0 || p.Version == "" {
			continue // the root entry, or a link
		}
		name := key[i+len("node_modules/"):]
		if p.Name != "" {
			name = p.Name // aliased install
		}
		out = append(out, Package{Name: name, Version: p.Version, Source: path})
	}
	if len(l.Packages) == 0 {
		for name, p := range l.Dependencies {
			out = append(out, Package{Name: name, Version: p.Version, Source: path})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

type server struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

type config struct {
	MCPServers map[string]server `json:"mcpServers"`
	Servers    map[string]server `json:"servers"`
	MCP        *struct {
		Servers map[string]server `json:"servers"`
	} `json:"mcp"`
}

// Config reads an MCP client config (Claude Desktop, Claude Code .mcp.json, Cursor, VS Code)
// and returns the npm packages its servers launch with npx, npm exec, pnpm dlx or bunx.
func Config(path string) ([]Package, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	all := map[string]server{}
	for n, s := range c.MCPServers {
		all[n] = s
	}
	for n, s := range c.Servers {
		all[n] = s
	}
	if c.MCP != nil {
		for n, s := range c.MCP.Servers {
			all[n] = s
		}
	}
	var out []Package
	for name, s := range all {
		for _, spec := range launchSpecs(s.Command, s.Args) {
			n, v := SplitSpec(spec)
			out = append(out, Package{Name: n, Version: v, Source: path, Entry: name, Direct: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry+out[i].Name < out[j].Entry+out[j].Name })
	return out, nil
}

// launchSpecs returns the package specs a server command would install.
func launchSpecs(command string, args []string) []string {
	cmd := strings.TrimSuffix(filepath.Base(command), ".cmd")
	switch cmd {
	case "npx", "bunx":
	case "npm":
		if len(args) == 0 || (args[0] != "exec" && args[0] != "x") {
			return nil
		}
		args = args[1:]
	case "pnpm":
		if len(args) == 0 || args[0] != "dlx" {
			return nil
		}
		args = args[1:]
	default:
		return nil
	}
	var specs []string
	positional := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if positional == "" && i+1 < len(args) {
				positional = args[i+1]
			}
			i = len(args)
		case a == "-p" || a == "--package":
			if i+1 < len(args) {
				specs = append(specs, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--package="):
			specs = append(specs, strings.TrimPrefix(a, "--package="))
		case strings.HasPrefix(a, "-"):
			// -y, --yes, --prefer-online, ...
		default:
			if positional == "" {
				positional = a
			}
			i = len(args)
		}
	}
	if len(specs) == 0 && positional != "" {
		specs = append(specs, positional)
	}
	return specs
}

// SplitSpec splits "name@version" (scoped names included). A range, tag or URL is returned as
// the version text; callers treat anything that is not an exact version as unpinned.
func SplitSpec(spec string) (name, version string) {
	at := strings.LastIndex(spec, "@")
	if at <= 0 {
		return spec, ""
	}
	return spec[:at], spec[at+1:]
}

// Exact reports whether v is an exact version (no range, tag or URL).
func Exact(v string) bool {
	if v == "" || v == "latest" || v == "next" {
		return false
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r == '.' || r == '-' || r == '+' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return v[0] >= '0' && v[0] <= '9'
}
