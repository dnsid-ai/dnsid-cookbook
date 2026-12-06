#!/usr/bin/env bash
# The quick start's one command down: deletes the Vercel project deploy.sh
# recorded in $STATE_DIR/deployment.json (by its id, with all its deployments),
# and says what it removed. First it reads the project back from Vercel: its
# id, name, team and the marker deploy.sh set must all match the record, or
# nothing is deleted and the record is kept, naming what didn't match. That
# shows the id is still the project this deploy made, as Vercel reports it at
# that moment; it is no lock on the project, which anyone in the team can
# still change. A recorded id that answers 404 keeps the record: the project
# found by its name with the marker is named, and one found nowhere is said
# to be gone, the record removed only with --forget-missing. --dry-run makes the same checks, lists what would be deleted
# and changes nothing. Off a terminal it needs --yes (or CI set, as automated
# runs have it); from a terminal it asks once. The runtime logs, with the
# decision records, go too: those of every deployment recorded are kept first
# in $STATE_DIR/decisions-<time>.jsonl (read again for 2 minutes); those that
# can't be are named, and the project is deleted anyway. --require-logs deletes
# nothing then; --discard-logs doesn't read them. Run
# again, it finds nothing to do. With the project it removes the state file and
# the deployment details ($STATE_DIR/deploy.json, or $DEPLOY_OUT) when they are
# that project's, so test-live.sh no longer finds a deployment. The address may
# still answer for a short while after the project is gone. $STATE_DIR/lock
# keeps it from running beside a deploy or an update.
set -euo pipefail
cd "$(dirname "$0")/.."

export STATE_DIR="${STATE_DIR:-$PWD/.deploy}"
[ -x node_modules/.bin/vercel ] || npm ci --no-audit --no-fund
node infra/vercel.mjs down "$@"
