#!/usr/bin/env bash
# Offline verification tests: real Ed25519 signatures and the SDK's real
# verification with stand-ins for DNSid lookups and log evidence.
set -euo pipefail
cd "$(dirname "$0")/.."

node -e 'process.exit(process.versions.node.split(".")[0] === "24" ? 0 : 1)' \
  || { echo "Node.js 24.x is required (found $(node --version))." >&2; exit 1; }
npm ci --no-audit --no-fund
npm test
