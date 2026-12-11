#!/usr/bin/env bash
# The quick start's one command down: destroys everything scripts/deploy.sh made, from the same $STATE_DIR, and says
# what it removed. Works after a deploy that failed partway: everything Terraform created is in its state, and the two
# secrets deploy.sh wrote go with their Secret Store. Finally it lists the account's services, Config Stores, Secret
# Stores, KV Stores and domains, every page of each, and fails if anything carrying the deployment's suffix is left or
# if any listing can't be completed (a store or domain listing refused with 403 counts as empty when Terraform never
# made that kind: the account doesn't have the product). The suffix is kept in $STATE_DIR/suffix until that check
# passes, so running teardown.sh again after a failed check checks again rather than reporting success. It refuses, and
# destroys nothing, when the state holds anything this recipe didn't make, and when Fastly doesn't show it to be this
# deployment, in the account deploy.sh recorded (scripts/lib/ownership.mjs): then the state is kept, and what didn't
# match is said. One run at a time on a state folder (scripts/lib/lock.sh).
#   scripts/teardown.sh --dry-run    # what would be destroyed; changes nothing
#   scripts/teardown.sh --record-signed-in-account   # a deployment with no recorded account
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# `--test-build <name>`: the separate test-only deployment `scripts/deploy.sh --test-build <name>` made.
# `--dry-run`: lists what would be destroyed, from the state; with a login it also runs and reports the checks on Fastly
# (read-only). No Terraform; changes nothing.
# `--record-signed-in-account`: for a deployment with no account recorded in $STATE_DIR/account (made by earlier
# scripts, or the file lost): shows the signed-in account, requires every resource in the state to show it (the checks
# above, with nothing already gone), records it, then tears down as usual. With --dry-run it records nothing.
dry_run="" adopt=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry_run=1 ;;
    --record-signed-in-account) adopt=1 ;;
    --test-build)
      case "${2:-}" in full-scan | cpu-overrun) STATE_DIR="${STATE_DIR:-$HOME/.dnsid-fastly-compute/test-$2/state}"; shift ;; *) echo "teardown.sh: --test-build is full-scan or cpu-overrun" >&2; exit 2 ;; esac ;;
    *) echo "teardown.sh: the options are --dry-run, --record-signed-in-account and --test-build full-scan|cpu-overrun" >&2; exit 2 ;;
  esac
  shift
done
STATE_DIR="${STATE_DIR:-$HOME/.dnsid-fastly-compute/state}"
state="$STATE_DIR/terraform.tfstate"
suffix_file="$STATE_DIR/suffix"
created_file="$STATE_DIR/created"   # the resource types Terraform made, kept with the suffix for the account check

say() { printf '== %s\n' "$*"; }
die() { printf 'teardown.sh: %s\n' "$*" >&2; exit 1; }

if [ ! -s "$state" ] && [ ! -s "$suffix_file" ]; then
  say "nothing to tear down: no Terraform state at $state"
  exit 0
fi
command -v node > /dev/null || die "needs node on the PATH"
[ -n "$dry_run" ] || { . scripts/lib/lock.sh; take_lock teardown.sh; }

# The login, as in deploy.sh: FASTLY_API_TOKEN, or the token `fastly auth login` stored for the CLI on the PATH.
login() {
  [ -n "${FASTLY_API_TOKEN:-}" ] || FASTLY_API_TOKEN="$( { command -v fastly > /dev/null && fastly auth token 2> /dev/null; } || true)"
  [ -n "$FASTLY_API_TOKEN" ] || return 1
  export FASTLY_API_TOKEN FASTLY_API_KEY="$FASTLY_API_TOKEN"
}
# Fastly's own answers, before anything is destroyed: the account and each resource in the state (scripts/lib/ownership.mjs).
owned() {
  say "checking on Fastly that the state is this deployment, in the account it was made in"
  node scripts/lib/ownership.mjs "$state" "$STATE_DIR/account" ${adopt:+--record-signed-in-account} || return 1
  [ -n "$adopt" ] && [ ! -s "$STATE_DIR/account" ] || return 0
  if [ -n "$dry_run" ]; then say "dry run: teardown.sh --record-signed-in-account would record the signed-in account as this deployment's, then tear it down"
  else node scripts/lib/ownership.mjs --account > "$STATE_DIR/account" && say "recorded the signed-in account as this deployment's (every resource above shows it)"; fi
}

# Teardown destroys everything in the state, so it refuses when the state holds anything this recipe didn't make (a
# resource imported into it, or renamed): nothing is destroyed then.
suffix="$(cat "$suffix_file" 2> /dev/null || true)"
if [ -s "$state" ]; then
  say "the state at $state holds:"
  node scripts/lib/state-resources.mjs "$state" "$suffix" \
    || die "the state holds resources this recipe didn't make, or a suffix that isn't its own (above); nothing was destroyed. The commands above take each out of this state, or delete it; then run teardown.sh again for the rest"
fi
if [ -n "$dry_run" ]; then
  if [ -s "$state" ] && login; then
    owned || die "dry run: Fastly doesn't show the state to be this deployment (above): teardown.sh would destroy nothing; nothing was changed"
  elif [ -s "$state" ]; then
    say "dry run: not logged in to Fastly, so the checks on Fastly weren't run"
  fi
  if [ -s "$state" ]; then say "dry run: teardown.sh would destroy every resource listed above, then check the account for anything left with the deployment's suffix; nothing was changed"
  else say "dry run: Terraform has nothing left; teardown.sh would check the account again for anything with the suffix $suffix; nothing was changed"; fi
  exit 0
fi
for tool in terraform curl; do
  command -v "$tool" > /dev/null || die "needs $tool on the PATH"
done

login || die "not logged in to Fastly: run \`fastly auth login\` with the Fastly CLI on the PATH, or set FASTLY_API_TOKEN"
export TF_DATA_DIR="$STATE_DIR/.terraform"
export TF_IN_AUTOMATION=1

if [ -s "$state" ]; then
  owned || die "Fastly doesn't show the state to be this deployment, in the account it was made in (above); nothing was destroyed, and the state is kept"
  terraform -chdir=infra init -input=false -reconfigure -backend-config="path=$state" > "$STATE_DIR/terraform-init.log" \
    || { cat "$STATE_DIR/terraform-init.log"; die "terraform init failed"; }

  [ -n "$suffix" ] || suffix="$(terraform -chdir=infra output -raw suffix 2> /dev/null || true)"
  if [ -z "$suffix" ]; then
    # A deploy that stopped before its first apply finished may have no outputs yet; the suffix is in the state.
    suffix="$(node -e 'const s = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")); const r = (s.resources ?? []).find(x => x.type === "random_id"); process.stdout.write(r?.instances?.[0]?.attributes?.hex ?? "");' "$state")"
  fi
  # Kept until the account check passes: after the destroy the state no longer has it.
  [ -z "$suffix" ] || printf '%s\n' "$suffix" > "$suffix_file"
  say "tearing down the deployment with suffix ${suffix:-unknown}; Terraform manages:"
  listed="$(terraform -chdir=infra state list)"
  printf '%s\n' "$listed" | sed 's/^/   /'
  printf '%s\n' "$listed" | cut -d. -f1 >> "$created_file"

  # Placeholder packages let Terraform plan the destroy where the packages were never built (a deploy that stopped
  # before its build, or a fresh clone); nothing is uploaded on destroy.
  for name in dnsid-edge demo-bank; do
    if [ ! -s "pkg/$name.tar.gz" ]; then
      placeholder="$(mktemp -d)"
      mkdir -p "$placeholder/$name" pkg
      printf 'manifest_version = 3\nname = "%s"\nlanguage = "javascript"\n' "$name" > "$placeholder/$name/fastly.toml"
      tar -czf "pkg/$name.tar.gz" -C "$placeholder" "$name"
      rm -rf "$placeholder"
    fi
  done

  destroyed=0
  for attempt in 1 2 3; do
    # Deleting a store waits on its service link; a second pass finishes what the first couldn't order.
    if terraform -chdir=infra destroy -input=false -auto-approve; then destroyed=1; break; fi
    say "destroy attempt $attempt didn't finish; retrying"
    sleep 10
  done
  [ "$destroyed" = 1 ] || die "terraform destroy failed three times; the state is still at $state"
  say "removed every resource listed above"
else
  say "Terraform has nothing left; checking the account again for the deployment with suffix $suffix"
fi

if [ -n "$suffix" ]; then
  say "checking the account for anything left with the suffix $suffix (every page of services, stores and domains)"
  set +e
  # shellcheck disable=SC2046  # one argument per resource type
  left="$(node scripts/lib/inventory.mjs "$suffix" $(sort -u "$created_file" 2> /dev/null))"
  rc=$?
  set -e
  case "$rc" in
    0) say "nothing with the suffix $suffix is left in the account" ;;
    1) printf '%s\n' "$left" | sed 's/^/   still there: /'
       die "some resources with the suffix $suffix are still in the account; remove them, then run teardown.sh again (the suffix is kept in $suffix_file)" ;;
    *) die "couldn't complete the account check, so cleanup isn't confirmed; run teardown.sh again (the suffix is kept in $suffix_file)" ;;
  esac
else
  # No suffix anywhere: the deploy stopped before Terraform created its first resource, so nothing was named.
  say "the state records no deployment suffix: Terraform created nothing with a name"
fi
# The deployment's outputs, wherever deploy.sh wrote them (DEPLOY_OUT, recorded in $STATE_DIR/deploy-out): the evidence
# token in them is dead with its Secret Store, but nothing of the deployment is left behind. Only what deploy.sh may
# write: $STATE_DIR/deploy.json, or a regular file outside $STATE_DIR that is this deployment's record (its suffix).
deploy_out="$(cat "$STATE_DIR/deploy-out" 2> /dev/null || true)"
state_abs="$(cd "$STATE_DIR" && pwd -P)"
for out in "$STATE_DIR/deploy.json" ${deploy_out:+"$deploy_out"}; do
  [ -e "$out" ] || [ -L "$out" ] || continue
  out_abs="$(cd "$(dirname "$out")" 2> /dev/null && pwd -P)/$(basename "$out")"
  case "$out_abs" in "$state_abs/deploy.json") ;; "$state_abs"/*) say "not removed: $out is in $STATE_DIR but isn't the record"; continue ;; esac
  if [ -L "$out" ] || [ ! -f "$out" ] || ! node -e 'const r = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")); process.exit(r.suffix && r.suffix === process.argv[2] ? 0 : 1)' "$out" "$suffix" 2> /dev/null; then
    say "not removed: $out isn't this deployment's record (a regular file naming the suffix $suffix)"
    continue
  fi
  # The demo's sidecar goes with the record only when it is provably this deployment's: a regular file whose JSON names
  # the record's deployed_at. Anything else beside it is kept, and named.
  side="$out.revocation-before.json"
  if [ -e "$side" ] || [ -L "$side" ]; then
    if [ ! -L "$side" ] && [ -f "$side" ] && node -e 'const fs = require("node:fs"); const [s, r] = process.argv.slice(1).map(f => JSON.parse(fs.readFileSync(f, "utf8"))); process.exit(s.deployed_at && s.deployed_at === r.deployed_at ? 0 : 1)' "$side" "$out" 2> /dev/null; then
      rm -f -- "$side"
    else
      say "not removed: $side isn't this deployment's (a regular file naming its deployed_at)"
    fi
  fi
  rm -f -- "$out"
done
rm -f "$state" "$state.backup" "$suffix_file" "$created_file" "$STATE_DIR/deploy-out" "$STATE_DIR/account" "$STATE_DIR/lifecycle.json" "$STATE_DIR/update.tfvars.json" "$STATE_DIR/outputs.json"
say "torn down"
