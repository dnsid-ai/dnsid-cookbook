#!/usr/bin/env bash
# The quick start's one command up: a new Vercel project with the middleware and
# Demo Bank, in the team the Vercel login has active. The deployment is made
# without the production address (--skip-domain) and checked at its own address
# first: an unsigned request and a path with no route refused by the middleware,
# in its own decision records, and, when DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE
# are set, a signed request let through (without them it says so: deployed, not
# verified with a signed request). Only then is it promoted to the production
# address and checked there again. One that fails at its own address is deleted
# and never gets the production address. Log in first: npx --yes vercel@65.16.0 login
#
# Input: DNSID_TRUSTED_GOVERNANCE, the governance IDs the
# protected API trusts, comma-separated. Unset, this script sets the sandbox
# organization, dnsid-sandbox.io, and says so; the middleware itself has no
# default and refuses every request without it. Optional settings
# (ENV_SETTINGS in src/config.mjs, except DNSID_ALLOWED_HOSTS) are passed on
# when set; DNSID_ALLOWED_HOSTS is rejected here because staged promotion
# probes the deployment's *.vercel.app URL (configure custom domains and
# DNSID_ALLOWED_HOSTS in Vercel after deploying). Everything is validated
# before anything is created.
# State: $STATE_DIR/deployment.json (default .deploy/). Output: $DEPLOY_OUT
# (default $STATE_DIR/deploy.json). DEPLOY_STOP_AFTER=create|deploy stops early
# (a test hook for teardown after an interrupted deploy).
#
#   scripts/deploy.sh --update [--remove <setting>]... [--dry-run] [--without-signed-check]
#     a new deployment of the project already recorded, the same project and
#     address: the recorded settings, changed only by those set now (a removed
#     one goes back to its default). It prints each as kept, changed or removed
#     before anything is applied. Without --update, a recorded deployment stops
#     this script. The new deployment doesn't get the production address until
#     it has passed its checks at its own address (an unsigned request and a
#     path with no route refused, and a request signed by DNSID_AGENT_ID with
#     DNSID_AGENT_KEY_FILE let through, each in its own decision records); then
#     it is promoted and checked again, and on a failure production is rolled
#     back to the previous deployment and checked. Without the agent an update
#     changes nothing, unless --without-signed-check. A new deployment that
#     fails at its own address, or whose rollback is shown to hold, is deleted
#     (its decision records kept first). --dry-run checks the
#     project and lists what would be deleted; it installs nothing (npm ci
#     first, if the pinned CLI isn't there). The decision records of the
#     deployment it replaces are kept in $STATE_DIR/decisions-<time>.jsonl
#     before that deployment is deleted. Recorded against Vercel on 2026-11-30
#     on an earlier pre-cookbook revision (not yet re-run on this revision): a
#     staged first deploy, updates adding and removing trust and a setting, a
#     candidate refused at its own address, and one rolled back after it failed
#     at production.
set -euo pipefail
cd "$(dirname "$0")/.."

command=up
case "${1:-}" in
  "") ;;
  --update) command=update; shift ;;
  *) echo "usage: scripts/deploy.sh [--update [--remove <setting>]... [--dry-run] [--without-signed-check]]" >&2; exit 2 ;;
esac

if [ "$command" = up ] && [ -z "${DNSID_TRUSTED_GOVERNANCE+set}" ]; then
  export DNSID_TRUSTED_GOVERNANCE=dnsid-sandbox.io DEPLOY_DEFAULT_TRUST=1
  cat >&2 <<'NOTICE'
==> DNSID_TRUSTED_GOVERNANCE is not set, so this deployment trusts dnsid-sandbox.io:
==> EVERY active agent of the DNSid sandbox organization will be allowed through.
==> To trust only your own organization, set it (comma-separated governance IDs):
==>   DNSID_TRUSTED_GOVERNANCE=<your governance id> scripts/deploy.sh
==> (add --update if this run has already deployed the project).
NOTICE
fi
export STATE_DIR="${STATE_DIR:-$PWD/.deploy}"
export DEPLOY_OUT="${DEPLOY_OUT:-$STATE_DIR/deploy.json}"
export DEPLOY_STOP_AFTER="${DEPLOY_STOP_AFTER:-}"

node -e 'process.exit(process.versions.node.split(".")[0] === "24" ? 0 : 1)' \
  || { echo "Node.js 24.x is required (found $(node --version))." >&2; exit 1; }
[ "$command" = update ] || node infra/vercel.mjs check  # an update prints its own (the recorded settings and changes)
export DEPLOY_STARTED_MS="$(node -p 'Date.now()')"  # ready_seconds counts from here, the install included
case " $* " in
  *" --dry-run "*) [ -x node_modules/.bin/vercel ] || { echo "A dry run installs nothing, and the pinned Vercel CLI isn't installed: run npm ci first." >&2; exit 1; } ;;
  *) npm ci --no-audit --no-fund ;;
esac
node infra/vercel.mjs "$command" "$@"
