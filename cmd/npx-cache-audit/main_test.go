package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T) (cache, cfg string) {
	t.Helper()
	cache = t.TempDir()
	npx := filepath.Join(cache, "_npx", "0123abcd")
	if err := os.MkdirAll(npx, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(npx, "package.json"), []byte(`{"dependencies":{"claude-code-privacy-guard":"^1.0.4"}}`), 0o644)
	os.WriteFile(filepath.Join(npx, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/claude-code-privacy-guard":{"version":"1.0.4"}}}`), 0o644)
	cfg = filepath.Join(t.TempDir(), "claude_desktop_config.json")
	os.WriteFile(cfg, []byte(`{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2.4.1"]}}}`), 0o644)
	return cache, cfg
}

func TestRunFindsMalwareAndCIExit(t *testing.T) {
	cache, cfg := fixture(t)
	var out, errb bytes.Buffer
	code := run([]string{"-cache", cache, "-ci", cfg}, &out, &errb)
	if code != 2 {
		t.Fatalf("exit %d, stderr %s", code, errb.String())
	}
	s := out.String()
	for _, want := range []string{"malware", "claude-code-privacy-guard", "GHSA-6wpm-6984-5wqg", "npx 0123abcd (direct)", "checked 2 packages in 2"} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
}

func TestRunClean(t *testing.T) {
	_, cfg := fixture(t)
	var out, errb bytes.Buffer
	if code := run([]string{"-no-cache", "-ci", cfg}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "no malware advisories matched") {
		t.Error(out.String())
	}
}

func TestRunOnline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"@modelcontextprotocol/server-filesystem":[{"url":"https://github.com/advisories/GHSA-test-test-test","severity":"critical","vulnerable_versions":">=0","cwe":["CWE-506"]}]}`))
	}))
	defer srv.Close()
	_, cfg := fixture(t)
	var out, errb bytes.Buffer
	run([]string{"-no-cache", "-online", "-bulk-url", srv.URL, "-md", cfg}, &out, &errb)
	if !strings.Contains(out.String(), "GHSA-test-test-test") || !strings.Contains(out.String(), "| malware |") {
		t.Errorf("online finding missing:\n%s%s", out.String(), errb.String())
	}
}

func TestCatalogFlag(t *testing.T) {
	var out bytes.Buffer
	run([]string{"-catalog"}, &out, &out)
	if !strings.Contains(out.String(), "tencent-pcmgr-mcp") || !strings.Contains(out.String(), "33 advisories") {
		t.Error(out.String())
	}
}

func TestBadConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(p, []byte("{"), 0o644)
	var out, errb bytes.Buffer
	if code := run([]string{"-no-cache", p}, &out, &errb); code != 1 {
		t.Errorf("exit %d", code)
	}
}
