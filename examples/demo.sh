#!/usr/bin/env bash
# End-to-end demo against the fictitious npm cache and MCP config in examples/. No network.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=./bin/npx-cache-audit
[ -x "$BIN" ] || go build -o bin/ ./cmd/...

echo "== catalog (first lines)"
"$BIN" -catalog | head -5

echo
echo "== fictitious npm cache + MCP config"
set +e
"$BIN" -cache examples/npm-cache -ci examples/configs/claude_desktop_config.example.json | tee /tmp/npx-cache-audit-demo.txt
code=${PIPESTATUS[0]}
set -e
[ "$code" -eq 2 ] || { echo "expected exit 2, got $code"; exit 1; }
grep -q "malware.*tencent-pcmgr-mcp.*1.0.9.*GHSA-7x2r-9frc-mwc6" /tmp/npx-cache-audit-demo.txt
grep -q "listed-unpinned.*@zebbern/hacktricks-mcp" /tmp/npx-cache-audit-demo.txt
if grep -q "server-filesystem" /tmp/npx-cache-audit-demo.txt; then echo "clean package reported"; exit 1; fi

echo
echo "== clean config only"
"$BIN" -no-cache -ci <(printf '{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2.4.1"]}}}')
echo
echo "demo OK"
