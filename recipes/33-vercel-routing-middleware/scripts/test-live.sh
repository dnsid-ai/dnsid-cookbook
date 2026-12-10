#!/usr/bin/env bash
# Live cases against the deployment in $DEPLOY_OUT (written by deploy.sh, and
# removed by teardown.sh with the project: without it this stops, exit 2),
# signing as $DNSID_AGENT_ID with the private key at $DNSID_AGENT_KEY_FILE.
# $OTHER_AGENT_ID: a second real identity (required for MODE=live), claimed in
# deny-other-identity; its derived account is asked for in deny-not-entitled.
# MODE=live (every live case but deny-revoked), allow (allow-trusted only) or
# revoked (deny-revoked only). Writes $LIVE_OUT/report.json, kept as
# report-<mode>-<time>.json. Never prints a key.
# Exit 1: a case failed. Exit 3: every case passed, but the report's evidence
# item failed: a request the middleware decided has no decision record tied to
# it in the logs, or an incomplete one.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${DEPLOY_OUT:=$PWD/.deploy/deploy.json}" "${LIVE_OUT:=$PWD/.deploy/live}" "${MODE:=live}"
[ -s "$DEPLOY_OUT" ] || { echo "No deployment found at $DEPLOY_OUT (scripts/teardown.sh removes it with the project): run scripts/deploy.sh first. No request was sent." >&2; exit 2; }
[ -n "${DNSID_AGENT_ID:-}" ] && [ -r "${DNSID_AGENT_KEY_FILE:-}" ] \
  || { echo "Set DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE (the agent's private key file)." >&2; exit 2; }
[ -x node_modules/.bin/vercel ] || npm ci --no-audit --no-fund > /dev/null
DEPLOY_OUT="$DEPLOY_OUT" LIVE_OUT="$LIVE_OUT" MODE="$MODE" node scripts/test-live.mjs
