// Command npx-cache-audit checks the packages npx installed for you, and the ones your MCP
// client configs launch, against malware advisories.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/numoru-ia/npx-cache-audit/internal/catalog"
	"github.com/numoru-ia/npx-cache-audit/internal/scan"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("npx-cache-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cache := fs.String("cache", "", "npm cache folder (default: $npm_config_cache or npm's default)")
	noCache := fs.Bool("no-cache", false, "do not read the npx cache, only the given MCP configs")
	online := fs.Bool("online", false, "also ask the npm registry's bulk advisory endpoint (sends name@version pairs only)")
	bulkURL := fs.String("bulk-url", scan.DefaultBulkURL, "bulk advisory endpoint for -online")
	md := fs.Bool("md", false, "Markdown output")
	ci := fs.Bool("ci", false, "exit 2 if anything is found")
	showCatalog := fs.Bool("catalog", false, "print the bundled advisory catalog and exit")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: npx-cache-audit [flags] [mcp-config.json ...]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *showCatalog {
		printCatalog(stdout, *md)
		return 0
	}

	var pkgs []scan.Package
	cacheDir := ""
	if !*noCache {
		d, err := scan.NpxCacheDir(*cache)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		cacheDir = d
		p, err := scan.NpxCache(d)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		pkgs = append(pkgs, p...)
	}
	for _, path := range fs.Args() {
		p, err := scan.Config(path)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		pkgs = append(pkgs, p...)
	}

	findings := scan.Offline(pkgs)
	if *online {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		f, err := scan.Online(ctx, &http.Client{Timeout: 30 * time.Second}, *bulkURL, pkgs)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		findings = scan.Merge(findings, f)
	}

	entries := map[string]bool{}
	for _, p := range pkgs {
		entries[p.Source+"|"+p.Entry] = true
	}
	mode := "offline catalog " + catalog.SnapshotDate
	if *online {
		mode += " + npm bulk advisories"
	}
	if cacheDir != "" {
		fmt.Fprintf(stdout, "npx cache: %s\n", cacheDir)
	}
	fmt.Fprintf(stdout, "checked %d packages in %d npx folders/MCP servers (%s)\n\n", len(pkgs), len(entries), mode)
	if len(findings) == 0 {
		fmt.Fprintln(stdout, "no malware advisories matched")
		return 0
	}
	printFindings(stdout, findings, *md)
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "malware: treat the machine as compromised, rotate its secrets from another machine, remove the npx folder.")
	fmt.Fprintln(stdout, "listed-unpinned: the config runs whatever version is current; pin a reviewed version or remove it.")
	if *ci {
		return 2
	}
	return 0
}

func printFindings(w io.Writer, f []scan.Finding, md bool) {
	if md {
		fmt.Fprintln(w, "| Status | Package | Version | Advisory | Range | Where |")
		fmt.Fprintln(w, "|---|---|---|---|---|---|")
		for _, x := range f {
			fmt.Fprintf(w, "| %s | `%s` | %s | [%s](%s) | `%s` | %s |\n", x.Status, x.Name, orDash(x.Version), x.GHSA, x.URL, x.Range, where(x))
		}
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tPACKAGE\tVERSION\tADVISORY\tRANGE\tWHERE")
	for _, x := range f {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", x.Status, x.Name, orDash(x.Version), x.GHSA, x.Range, where(x))
	}
	tw.Flush()
}

func where(f scan.Finding) string {
	kind := "transitive"
	if f.Direct {
		kind = "direct"
	}
	if strings.HasSuffix(f.Source, "package-lock.json") {
		return fmt.Sprintf("npx %s (%s)", f.Entry, kind)
	}
	return fmt.Sprintf("%s: %s", f.Source, f.Entry)
}

func orDash(s string) string {
	if s == "" {
		return "(unpinned)"
	}
	return s
}

func printCatalog(w io.Writer, md bool) {
	if md {
		fmt.Fprintln(w, "| Published | Package | Range | Advisory |")
		fmt.Fprintln(w, "|---|---|---|---|")
		for _, a := range catalog.All {
			fmt.Fprintf(w, "| %s | `%s` | `%s` | [%s](%s) |\n", a.Published, a.Package, a.Range(), a.GHSA, a.URL())
		}
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "PUBLISHED\tPACKAGE\tRANGE\tADVISORY\t(snapshot %s, %d advisories)\n", catalog.SnapshotDate, len(catalog.All))
	for _, a := range catalog.All {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Published, a.Package, a.Range(), a.GHSA)
	}
	tw.Flush()
}
