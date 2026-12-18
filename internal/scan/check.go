package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"

	"github.com/numoru-ia/npx-cache-audit/internal/catalog"
)

// Status of a finding.
const (
	Malware       = "malware"         // this exact version is covered by a malware advisory
	ListedPackage = "listed-unpinned" // config launches a package with a malware advisory, unpinned
)

// Finding is a package matched by an advisory.
type Finding struct {
	Package
	Status   string
	GHSA     string
	URL      string
	Range    string
	Severity string
}

// Offline matches packages against the bundled catalog.
func Offline(pkgs []Package) []Finding {
	var out []Finding
	for _, p := range pkgs {
		for _, a := range catalog.ForPackage(p.Name) {
			pinned := Exact(p.Version)
			switch {
			case pinned && a.Affects(p.Version), !pinned && a.AllVersions:
				out = append(out, Finding{Package: p, Status: Malware, GHSA: a.GHSA, URL: a.URL(), Range: a.Range(), Severity: "critical"})
			case !pinned:
				out = append(out, Finding{Package: p, Status: ListedPackage, GHSA: a.GHSA, URL: a.URL(), Range: a.Range(), Severity: "critical"})
			}
		}
	}
	sortFindings(out)
	return out
}

// DefaultBulkURL is the npm registry endpoint npm audit posts to.
const DefaultBulkURL = "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk"

type bulkAdvisory struct {
	URL                string   `json:"url"`
	Title              string   `json:"title"`
	Severity           string   `json:"severity"`
	VulnerableVersions string   `json:"vulnerable_versions"`
	CWE                []string `json:"cwe"`
}

// Online sends the exact name@version pairs (never paths, configs or anything else) to the
// registry's bulk advisory endpoint and returns the malware advisories (CWE-506) it reports.
// Unpinned config entries cannot be checked this way and are skipped.
func Online(ctx context.Context, client *http.Client, url string, pkgs []Package) ([]Finding, error) {
	body := map[string][]string{}
	for _, p := range pkgs {
		if Exact(p.Version) && !contains(body[p.Name], p.Version) {
			body[p.Name] = append(body[p.Name], p.Version)
		}
	}
	if len(body) == 0 {
		return nil, nil
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bulk advisory endpoint: HTTP %d", resp.StatusCode)
	}
	var res map[string][]bulkAdvisory
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&res); err != nil {
		return nil, fmt.Errorf("bulk advisory endpoint: %w", err)
	}
	var out []Finding
	for _, p := range pkgs {
		if !Exact(p.Version) {
			continue
		}
		for _, a := range res[p.Name] {
			if !contains(a.CWE, "CWE-506") || !inRange(a.VulnerableVersions, p.Version) {
				continue
			}
			out = append(out, Finding{Package: p, Status: Malware, GHSA: ghsaFromURL(a.URL), URL: a.URL, Range: a.VulnerableVersions, Severity: a.Severity})
		}
	}
	sortFindings(out)
	return out, nil
}

// inRange understands the two shapes malware advisories use: "=X" and ">=0". Anything else is
// treated as a match so that a real advisory is never dropped; the URL lets the user check.
func inRange(r, v string) bool {
	switch {
	case r == ">=0" || r == ">= 0" || r == "*":
		return true
	case len(r) > 1 && r[0] == '=' && r[1] != '=':
		return trimSpace(r[1:]) == v
	}
	return true
}

func trimSpace(s string) string { return string(bytes.TrimSpace([]byte(s))) }

func ghsaFromURL(u string) string {
	for i := len(u) - 1; i >= 0; i-- {
		if u[i] == '/' {
			return u[i+1:]
		}
	}
	return u
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Merge removes duplicates (same source, entry, package, version and advisory).
func Merge(a, b []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range append(a, b...) {
		k := f.Source + "|" + f.Entry + "|" + f.Name + "|" + f.Version + "|" + f.GHSA
		if !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	sortFindings(out)
	return out
}

func sortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Source != f[j].Source {
			return f[i].Source < f[j].Source
		}
		if f[i].Name != f[j].Name {
			return f[i].Name < f[j].Name
		}
		return f[i].GHSA < f[j].GHSA
	})
}
