# npx-cache-audit

Checks the npm packages that **npx has already installed on your machine**, and the ones your **MCP
client configs** launch with `npx`, against malware advisories.

Companion to the Numoru article
[«Los avisos de malware de MCP llegan a npm audit, pero nadie audita la caché de npx»](https://numoru.com/en/contributions/mcp-npx-malware-cache-sin-auditar).

## Why

An MCP server configured as `"command": "npx", "args": ["-y", "some-mcp"]` is installed by
[`npm exec`](https://docs.npmjs.com/cli/commands/npm-exec) into a folder of the npm cache, not into
any project. `npm audit` audits "the dependencies configured in your project", from its
`package-lock.json`, so it never looks at that folder. Yet each folder (`<npm cache>/_npx/<hash>/`)
has its own `package.json` and `package-lock.json`, which is exactly what an audit needs.

Between 2026-12-01 and 2026-12-18 the GitHub Advisory Database published 1,305 malware advisories for
npm packages; 21 of them are for 20 packages with `mcp` in their name. The registry's bulk advisory
endpoint (the one `npm audit` uses) returns them, so an audit of an npx folder does catch them. This
tool runs that check across every npx folder and every MCP config you point it at.

## What it does and does not do

- Reads `<cache>/_npx/*/package-lock.json` (v1, v2 or v3). The cache is `-cache`, else
  `$npm_config_cache`, else npm's default (`~/.npm`, or `%LocalAppData%\npm-cache` on Windows).
- Reads MCP client JSON configs with `mcpServers`, `servers` or `mcp.servers` (Claude Desktop, Claude
  Code `.mcp.json`, Cursor, VS Code) and extracts the packages launched with `npx`, `npm exec`,
  `pnpm dlx` or `bunx`, including `-p`/`--package`.
- **Offline by default**: matches against a bundled catalog of 33 malware advisories (all npm `mcp`
  packages plus agent and assistant packages, 2026-12-01 to 2026-12-18; see `-catalog`).
- `-online` also posts the exact `name: [versions]` pairs, and nothing else, to
  `registry.npmjs.org/-/npm/v1/security/advisories/bulk` (no account or token) and keeps the
  advisories tagged CWE-506 (embedded malicious code).
- Never runs, installs or deletes anything. Does not read `uvx`/pip caches, Docker images or global
  installs (`npm ls -g` covers those).

## Usage

```sh
go install github.com/numoru-ia/npx-cache-audit/cmd/npx-cache-audit@latest

npx-cache-audit                                  # npx cache, offline catalog
npx-cache-audit ~/Library/Application\ Support/Claude/claude_desktop_config.json .mcp.json
npx-cache-audit -online -ci                      # also ask the registry; exit 2 on findings
npx-cache-audit -catalog -md                     # the bundled advisories
```

Statuses:

- `malware`: this version is covered by a malware advisory (or the advisory covers every version).
  Treat the machine as compromised: rotate its secrets from another machine, then remove the folder.
- `listed-unpinned`: a config launches a package that had a malicious version, without pinning one.
  It runs whatever is current when npx resolves it; pin a version you have reviewed, or drop it.

## Demo

```sh
go build -o bin/ ./cmd/...
./examples/demo.sh
```

The npm cache and the MCP config in `examples/` are fictitious: lockfiles only, no package code.

## License

Apache 2.0. See `LICENSE` and `NOTICE`. Not affiliated with GitHub, npm or the Model Context Protocol
project.
