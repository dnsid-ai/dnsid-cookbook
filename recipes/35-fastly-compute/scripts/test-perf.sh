#!/usr/bin/env bash
# The performance tests against a deployment (scripts/test-perf.mjs says what each case asserts): the plain deployment
# for cold and repeated timings and CPU time, or a test-only one made with `scripts/deploy.sh --test-build <name>`.
# Reads DEPLOY_OUT, DNSID_AGENT_ID, DNSID_AGENT_KEY_FILE and PERF_OUT; the Fastly login (FASTLY_API_TOKEN, or the CLI's)
# for Fastly's reported CPU time. Writes $PERF_OUT/report.json. Never prints a key or the login.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
. scripts/lib/install.sh
install_dependencies > /dev/null
exec node scripts/test-perf.mjs
