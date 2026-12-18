// Package catalog holds a snapshot of GitHub Advisory Database malware advisories for npm
// packages aimed at AI agent users: every package whose name contains "mcp", plus agent and
// assistant packages, published between 2026-12-01 and 2026-12-18.
//
// The snapshot is a convenience for offline runs. It goes stale the day after it is taken: use
// -online to ask the npm registry's bulk advisory endpoint (the one npm audit uses) instead.
package catalog

// SnapshotDate is the day the catalog was read from the GitHub Advisory Database API.
const SnapshotDate = "2026-12-18"

// Advisory is one malware advisory. AllVersions is true when the advisory range is ">= 0".
type Advisory struct {
	GHSA        string
	Package     string
	Version     string
	AllVersions bool
	Published   string
}

// URL returns the advisory page.
func (a Advisory) URL() string { return "https://github.com/advisories/" + a.GHSA }

// Range returns the affected range as written in the advisory.
func (a Advisory) Range() string {
	if a.AllVersions {
		return ">= 0"
	}
	return "= " + a.Version
}

// Affects reports whether version v of the package is covered by the advisory.
// An empty v means "unknown version" and only matches AllVersions advisories.
func (a Advisory) Affects(v string) bool {
	if a.AllVersions {
		return true
	}
	return v != "" && v == a.Version
}

// All is the snapshot, oldest first.
var All = []Advisory{
	{GHSA: "GHSA-x9x2-35xw-gvcc", Package: "tnl-agent", AllVersions: true, Published: "2026-12-01"},
	{GHSA: "GHSA-8gcm-7x3j-vrx2", Package: "@go-gost/mcp-linux-arm64", Version: "0.1.0", Published: "2026-12-01"},
	{GHSA: "GHSA-77wj-hhch-gc32", Package: "helper-agent", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-6j9r-p7q3-pvv7", Package: "remote-harness-mcp", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-779j-fq44-c9v8", Package: "gemini-computer-use", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-5783-4jfp-f9gq", Package: "csc-l402-mcp", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-6m68-4cqw-r3h4", Package: "mcp-telecom-resource-schema", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-9r93-pfrq-h7hj", Package: "mcp-domain-preflight-guard", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-pqxv-g3mf-2gp3", Package: "csc-mcp-web-relay", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-945j-w2x9-3q2m", Package: "mcp-ogc-geospatial-oracle", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-9q88-h86j-rj3r", Package: "c2pa-verified-feed-mcp", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-grvr-x379-6jx7", Package: "mcp-crypto-timestamp-notary", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-hmcg-434p-4gpc", Package: "mcp-nostr-dvm-verifier", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-j5c4-vm7j-gjf2", Package: "mcp-strict-payload-validator", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-jj36-78rv-r9xg", Package: "mcp-deterministic-simplex-solver", AllVersions: true, Published: "2026-12-02"},
	{GHSA: "GHSA-7qgh-h48j-cgww", Package: "@claude-ai/anima-flow", AllVersions: true, Published: "2026-12-03"},
	{GHSA: "GHSA-x2v9-fj3p-gq4q", Package: "agentbootup", Version: "0.9.0", Published: "2026-12-03"},
	{GHSA: "GHSA-fvp5-45v4-qm7v", Package: "claude-team-tracker", AllVersions: true, Published: "2026-12-03"},
	{GHSA: "GHSA-hcx6-mrh9-vc22", Package: "proxy-seller-mcp", AllVersions: true, Published: "2026-12-03"},
	{GHSA: "GHSA-c9wv-9jmg-f7jp", Package: "kiki-agent", Version: "0.6.2", Published: "2026-12-03"},
	{GHSA: "GHSA-m68f-vqv3-fxmx", Package: "kiki-agent-lite", Version: "0.6.2", Published: "2026-12-03"},
	{GHSA: "GHSA-qhx9-qp7j-3wvr", Package: "gate-local-mcp", Version: "1.19.2", Published: "2026-12-03"},
	{GHSA: "GHSA-9jm3-mgww-9x75", Package: "@dforge-core/dforge-mcp", Version: "0.2.21", Published: "2026-12-07"},
	{GHSA: "GHSA-pmrm-7769-wf49", Package: "gadgethumans-mcp", Version: "1.0.11", Published: "2026-12-09"},
	{GHSA: "GHSA-5vr5-g5c4-fjhx", Package: "@qamarlynx/agent-skill-scanner", Version: "0.1.0", Published: "2026-12-09"},
	{GHSA: "GHSA-pwmf-wpm2-3jgm", Package: "@zebbern/hacktricks-mcp", Version: "0.3.2", Published: "2026-12-12"},
	{GHSA: "GHSA-jh3m-4r5c-c4p8", Package: "netvein-mcp", AllVersions: true, Published: "2026-12-14"},
	{GHSA: "GHSA-6pcj-3qhj-gqqh", Package: "gate-local-mcp", AllVersions: true, Published: "2026-12-14"},
	{GHSA: "GHSA-6wpm-6984-5wqg", Package: "claude-code-privacy-guard", Version: "1.0.4", Published: "2026-12-14"},
	{GHSA: "GHSA-v2jh-p2cm-8vm9", Package: "@dead.internet.company/llm-redteam-fuzzer", AllVersions: true, Published: "2026-12-15"},
	{GHSA: "GHSA-26w2-f4rr-5w8m", Package: "@reachdog/mcp", Version: "0.1.1", Published: "2026-12-16"},
	{GHSA: "GHSA-r74c-fw8r-gpv8", Package: "@dead.internet/hal-ai", Version: "1.0.0", Published: "2026-12-17"},
	{GHSA: "GHSA-7x2r-9frc-mwc6", Package: "tencent-pcmgr-mcp", Version: "1.0.9", Published: "2026-12-18"},
}

// ForPackage returns the advisories for a package name.
func ForPackage(name string) []Advisory {
	var out []Advisory
	for _, a := range All {
		if a.Package == name {
			out = append(out, a)
		}
	}
	return out
}
