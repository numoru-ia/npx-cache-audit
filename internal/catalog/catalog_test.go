package catalog

import (
	"regexp"
	"testing"
)

func TestCatalogShape(t *testing.T) {
	ghsa := regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
	date := regexp.MustCompile(`^2026-12-(0[1-9]|1[0-8])$`)
	seen := map[string]bool{}
	for _, a := range All {
		if !ghsa.MatchString(a.GHSA) {
			t.Errorf("bad GHSA id %q", a.GHSA)
		}
		if seen[a.GHSA] {
			t.Errorf("duplicate %s", a.GHSA)
		}
		seen[a.GHSA] = true
		if !date.MatchString(a.Published) {
			t.Errorf("%s: published %q outside the snapshot window", a.GHSA, a.Published)
		}
		if a.AllVersions == (a.Version != "") {
			t.Errorf("%s: exactly one of Version and AllVersions must be set", a.GHSA)
		}
	}
	if len(All) != 33 {
		t.Errorf("catalog has %d advisories, want 33", len(All))
	}
}

func TestAffects(t *testing.T) {
	single := Advisory{Package: "x", Version: "1.0.9"}
	if !single.Affects("1.0.9") || single.Affects("1.0.10") || single.Affects("") {
		t.Error("single-version advisory matched wrongly")
	}
	all := Advisory{Package: "x", AllVersions: true}
	if !all.Affects("") || !all.Affects("9.9.9") {
		t.Error("all-versions advisory should match anything")
	}
	if got := single.Range(); got != "= 1.0.9" {
		t.Errorf("Range = %q", got)
	}
}

func TestForPackage(t *testing.T) {
	if n := len(ForPackage("gate-local-mcp")); n != 2 {
		t.Errorf("gate-local-mcp has %d advisories, want 2", n)
	}
	if n := len(ForPackage("left-pad")); n != 0 {
		t.Errorf("left-pad has %d advisories, want 0", n)
	}
}
