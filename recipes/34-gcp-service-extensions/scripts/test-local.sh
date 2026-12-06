#!/usr/bin/env bash
# Offline verification tests: typecheck and verifier/origin unit tests.
set -euo pipefail
cd "$(dirname "$0")/.."

node -e 'const [maj, min, pat] = process.versions.node.split(".").map(Number); process.exit(maj === 24 && (min > 22 || (min === 22 && pat >= 3)) ? 0 : 1)' \
  || { echo "Node.js 24.x (>= 24.22.3) is required (found $(node --version))." >&2; exit 1; }

npm ci --no-audit --no-fund
npm run typecheck
npm run test:unit
