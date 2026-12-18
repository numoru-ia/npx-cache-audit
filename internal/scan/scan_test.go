package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const lockV3 = `{"lockfileVersion":3,"packages":{
 "":{"dependencies":{"tencent-pcmgr-mcp":"^1.0.9"}},
 "node_modules/tencent-pcmgr-mcp":{"version":"1.0.9"},
 "node_modules/tencent-pcmgr-mcp/node_modules/zod":{"version":"3.25.0"},
 "node_modules/linked":{"link":true}}}`

func TestNpxCache(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "aaaa", "package.json"), `{"dependencies":{"tencent-pcmgr-mcp":"^1.0.9"}}`)
	write(t, filepath.Join(dir, "aaaa", "package-lock.json"), lockV3)
	write(t, filepath.Join(dir, "bbbb", "package.json"), `{}`) // interrupted install: no lockfile
	pkgs, err := NpxCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "tencent-pcmgr-mcp" || !pkgs[0].Direct || pkgs[0].Entry != "aaaa" {
		t.Errorf("first package = %+v", pkgs[0])
	}
	if pkgs[1].Name != "zod" || pkgs[1].Direct {
		t.Errorf("nested dependency = %+v", pkgs[1])
	}
	f := Offline(pkgs)
	if len(f) != 1 || f[0].Status != Malware || f[0].GHSA != "GHSA-7x2r-9frc-mwc6" {
		t.Errorf("findings = %+v", f)
	}
}

func TestNpxCacheMissingDir(t *testing.T) {
	pkgs, err := NpxCache(filepath.Join(t.TempDir(), "nope"))
	if err != nil || pkgs != nil {
		t.Errorf("missing dir: %v %v", pkgs, err)
	}
}

func TestLockfileV1(t *testing.T) {
	p := filepath.Join(t.TempDir(), "package-lock.json")
	write(t, p, `{"lockfileVersion":1,"dependencies":{"kiki-agent":{"version":"0.6.2"}}}`)
	pkgs, err := Lockfile(p)
	if err != nil || len(pkgs) != 1 || pkgs[0].Version != "0.6.2" {
		t.Fatalf("%v %+v", err, pkgs)
	}
}

func TestConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mcp.json")
	write(t, p, `{"mcpServers":{
	 "fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2.4.1","/tmp"]},
	 "tricks":{"command":"npx","args":["-y","@zebbern/hacktricks-mcp"]},
	 "old":{"command":"npx","args":["--yes","@zebbern/hacktricks-mcp@0.3.2"]},
	 "pkgflag":{"command":"npm","args":["exec","--package=netvein-mcp@0.0.1-security","--","netvein"]},
	 "py":{"command":"uvx","args":["mcp-server-git"]}},
	 "servers":{"dlx":{"command":"pnpm","args":["dlx","gate-local-mcp@latest"]}}}`)
	pkgs, err := Config(p)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range pkgs {
		got[x.Entry] = x.Name + "@" + x.Version
	}
	want := map[string]string{
		"fs":      "@modelcontextprotocol/server-filesystem@2.4.1",
		"tricks":  "@zebbern/hacktricks-mcp@",
		"old":     "@zebbern/hacktricks-mcp@0.3.2",
		"pkgflag": "netvein-mcp@0.0.1-security",
		"dlx":     "gate-local-mcp@latest",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	status := map[string]string{}
	for _, f := range Offline(pkgs) {
		status[f.Entry+"/"+f.GHSA] = f.Status
	}
	wantStatus := map[string]string{
		"tricks/GHSA-pwmf-wpm2-3jgm":  ListedPackage,
		"old/GHSA-pwmf-wpm2-3jgm":     Malware,
		"pkgflag/GHSA-jh3m-4r5c-c4p8": Malware,
		"dlx/GHSA-6pcj-3qhj-gqqh":     Malware,
		"dlx/GHSA-qhx9-qp7j-3wvr":     ListedPackage,
	}
	if len(status) != len(wantStatus) {
		t.Errorf("statuses = %v", status)
	}
	for k, v := range wantStatus {
		if status[k] != v {
			t.Errorf("%s = %q, want %q", k, status[k], v)
		}
	}
}

func TestSplitSpecAndExact(t *testing.T) {
	cases := []struct{ spec, name, ver string }{
		{"@scope/pkg@1.2.3", "@scope/pkg", "1.2.3"},
		{"@scope/pkg", "@scope/pkg", ""},
		{"pkg@^1", "pkg", "^1"},
		{"pkg", "pkg", ""},
	}
	for _, c := range cases {
		n, v := SplitSpec(c.spec)
		if n != c.name || v != c.ver {
			t.Errorf("SplitSpec(%q) = %q %q", c.spec, n, v)
		}
	}
	for v, want := range map[string]bool{"1.0.9": true, "0.0.1-security": true, "^1.0.0": false, "latest": false, "": false, "1.x || 2": false} {
		if Exact(v) != want {
			t.Errorf("Exact(%q) = %v", v, !want)
		}
	}
}

func TestOnline(t *testing.T) {
	var sent map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method %s", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		w.Write([]byte(`{"some-new-mcp":[{"url":"https://github.com/advisories/GHSA-aaaa-bbbb-cccc","severity":"critical","vulnerable_versions":"=2.0.0","cwe":["CWE-506"]},
		{"url":"https://github.com/advisories/GHSA-dddd-eeee-ffff","severity":"high","vulnerable_versions":"<3.0.0","cwe":["CWE-79"]}]}`))
	}))
	defer srv.Close()
	pkgs := []Package{{Name: "some-new-mcp", Version: "2.0.0"}, {Name: "some-new-mcp", Version: "2.0.0"}, {Name: "unpinned-mcp"}}
	f, err := Online(context.Background(), srv.Client(), srv.URL, pkgs)
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || len(sent["some-new-mcp"]) != 1 {
		t.Errorf("request body = %v (unpinned and duplicate versions must not be sent)", sent)
	}
	f = Merge(f, nil)
	if len(f) != 1 || f[0].GHSA != "GHSA-aaaa-bbbb-cccc" {
		t.Errorf("findings = %+v (non-malware advisories must be ignored)", f)
	}
}

func TestOnlineHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	if _, err := Online(context.Background(), srv.Client(), srv.URL, []Package{{Name: "x", Version: "1.0.0"}}); err == nil {
		t.Error("expected an error on HTTP 503")
	}
}

func TestNpxCacheDir(t *testing.T) {
	t.Setenv("npm_config_cache", "/custom/cache")
	d, _ := NpxCacheDir("")
	if d != filepath.Join("/custom/cache", "_npx") {
		t.Errorf("env cache: %s", d)
	}
	d, _ = NpxCacheDir("/flag")
	if d != filepath.Join("/flag", "_npx") {
		t.Errorf("flag cache: %s", d)
	}
}
