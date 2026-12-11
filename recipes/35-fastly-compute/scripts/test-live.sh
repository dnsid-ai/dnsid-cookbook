#!/usr/bin/env bash
# The live tests against a deployment (scripts/test-live.mjs says what each case asserts). Reads DEPLOY_OUT, MODE
# (live | allow | revoked), DNSID_AGENT_ID, DNSID_AGENT_KEY_FILE (the agent's private key as the Partner Preview Portal
# exports it), OTHER_AGENT_ID (a second real identity) and LIVE_OUT; writes $LIVE_OUT/report.json. Never prints a key.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
. scripts/lib/install.sh
install_dependencies > /dev/null
exec node scripts/test-live.mjs
