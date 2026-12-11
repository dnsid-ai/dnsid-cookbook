#!/usr/bin/env bash
# Offline verification tests: verifier, shims, transport, recorded public
# evidence, policy validation, and Demo Bank unit tests (no Fastly account).
set -euo pipefail
cd "$(dirname "$0")/.."

node -e 'const [a, b, c] = process.versions.node.split(".").map(Number); const ok = (a === 22 && b * 1000 + c >= 23004) || (a === 24 && b * 1000 + c >= 22001); process.exit(ok ? 0 : 1)' \
  || { echo "Node.js ^22.23.4 or ^24.22.1 is required (found $(node --version))." >&2; exit 1; }

. scripts/lib/install.sh
install_dependencies
npm test
