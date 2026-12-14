#!/usr/bin/env bash
# The live test of a staged update, its rollback and its automatic revert (scripts/test-update-live.mjs says what each
# case asserts), on the deployment in $STATE_DIR ($DEPLOY_OUT), after scripts/test-live.sh and before a revocation; it
# leaves the deployment serving what it served before. Reads DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE (an ACTIVE agent
# the trust list admits; never a revoked or disposable one), the Fastly login as deploy.sh does, and LIVE_OUT; writes
# $LIVE_OUT/report.json. Never prints a key.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
. scripts/lib/install.sh
install_dependencies > /dev/null
[ -n "${DNSID_AGENT_ID:-}" ] && [ -n "${DNSID_AGENT_KEY_FILE:-}" ] || { echo "test-update-live.sh: needs DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE" >&2; exit 2; }
exec node scripts/test-update-live.mjs
