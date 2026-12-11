#!/usr/bin/env bash
# The quick start's deploy: the DNSid verifier and Demo Bank on Fastly Compute, from nothing.
#
#   fastly auth login        # once, with the Fastly CLI on your PATH (or set FASTLY_API_TOKEN instead)
#   scripts/deploy.sh        # optional input: DNSID_TRUSTED_GOVERNANCE (default dnsid-sandbox.io)
#
# Terraform state goes to $STATE_DIR (default ~/.dnsid-fastly-compute/state), never into the repository; the deployment's
# addresses go to $DEPLOY_OUT (default $STATE_DIR/deploy.json). Prerequisites: the Fastly CLI, a non-trial Fastly account
# whose plan includes Compute, Key Value Store and Secret Store, with dynamic backends enabled (Fastly Support switches
# dynamic backends on), Node.js ^22.23.4 or ^24.22.1 (package.json's engines), Terraform 1.7 or later, curl and openssl. Key Value Store and Secret Store are
# checked before anything is created. Fastly's API has no read-only check for Compute, nor for the other two account
# prerequisites: Fastly refuses the first Compute service of a plan without Compute, and the deployed verifier checks the
# other two itself. When any of these doesn't pass, or any step after `terraform apply` starts fails, this script tears
# down everything it made (scripts/teardown.sh) before it stops.
#
#   scripts/deploy.sh --dry-run    # shows what would be created or changed (terraform plan); creates nothing
#   scripts/deploy.sh --update     # changes the deployment already in $STATE_DIR (same hostnames), staged and checked:
#                                  # needs DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE, an ACTIVE agent the new trust admits
#   scripts/deploy.sh --update --no-staging            # the same without staging: the new version serves before it is checked
#   scripts/deploy.sh --update --rotate-origin-secret   # the same, and writes a new origin secret
#   scripts/deploy.sh --rollback   # back to the versions that served before the last update (scripts/lib/lifecycle.mjs)
#   scripts/deploy.sh --record     # rebuilds the record ($DEPLOY_OUT) from the Terraform state; changes no resource
# $DEPLOY_OUT is checked before anything: its folder is made, and it is refused when it can't be written or names
# anything else the recipe keeps in $STATE_DIR. The record is always written aside and renamed into place.
# Without --update, the script refuses to run when $STATE_DIR already holds a deployment, so a re-run never touches a
# working deployment by accident; over a deployment it refuses, changing nothing, when the state holds anything this
# recipe didn't make, or when Fastly doesn't show it to be this deployment (scripts/lib/ownership.mjs). An apply makes
# drafts only. From nothing, they are activated once the secrets are written; an update stages the verifier's draft,
# checks it there, activates it and checks it on production, reverting by itself when that fails, then does the same
# for Demo Bank only when its bundle changed (scripts/lib/lifecycle.mjs). An update (and a dry run over a deployment) keeps every policy input the deployment has (the trust
# lists of /accounts and /internal, read from its Terraform state; refused when they can't be read) unless
# DNSID_TRUSTED_GOVERNANCE or TF_VAR_restricted_governance is given, and before it applies says, for every Config Store
# entry, whether the plan keeps or changes it. A deployment from nothing says every entry it will write the same way,
# as new: the routes and whom /accounts and /internal will trust (the two host names only once the apply has made the
# suffix they carry). The trust list is checked by the verifier's own policy loader before anything is made. A failure tears down only a deployment this run started from nothing; a failed --update leaves the
# deployment (and anything the update added) in place and says so. Its record is marked "confirmed": false before the
# first change and rewritten as each step succeeds, and from the state after an apply that failed part-way (the new
# evidence token before it is written, with the last one confirmed written beside it until it is), so it stays true of
# the deployment wherever the update stops.
#
#   scripts/deploy.sh --test-build full-scan|cpu-overrun
# makes a separate, test-only deployment for the performance tests (scripts/test-perf.sh): the verifier built with that
# test build (scripts/lib/test-builds.mjs), its own state (default ~/.dnsid-fastly-compute/test-<name>/state) and its
# own suffix. Never use it for anything but those tests; the quick start doesn't need it.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

test_build="" update="" dry_run="" record="" rotate="" rollback="" no_staging=""
while [ $# -gt 0 ]; do
  case "$1" in
    --update) update=1 ;;
    --rollback) rollback=1 ;;
    --no-staging) no_staging=1 ;;
    --rotate-origin-secret) rotate=1 ;;
    --dry-run) dry_run=1 ;;
    --record) record=1 ;;
    --test-build)
      test_build="${2:-}"; shift || true
      case "$test_build" in full-scan | cpu-overrun) ;; *) echo "deploy.sh: --test-build is full-scan or cpu-overrun" >&2; exit 2 ;; esac ;;
    *) echo "deploy.sh: the options are --dry-run, --update, --no-staging and --rotate-origin-secret (with --update), --rollback, --record and --test-build full-scan|cpu-overrun" >&2; exit 2 ;;
  esac
  shift
done
[ -z "$rotate" ] || [ -n "$update" ] || { echo "deploy.sh: --rotate-origin-secret goes with --update" >&2; exit 2; }
[ -z "$no_staging" ] || [ -n "$update" ] || { echo "deploy.sh: --no-staging goes with --update" >&2; exit 2; }
[ -z "$rollback" ] || [ -z "$update$dry_run$record" ] || { echo "deploy.sh: --rollback goes alone" >&2; exit 2; }
if [ -n "$test_build" ]; then
  STATE_DIR="${STATE_DIR:-$HOME/.dnsid-fastly-compute/test-$test_build/state}"
fi
STATE_DIR="${STATE_DIR:-$HOME/.dnsid-fastly-compute/state}"
DEPLOY_OUT="${DEPLOY_OUT:-$STATE_DIR/deploy.json}"
governance_given="${DNSID_TRUSTED_GOVERNANCE:+1}" restricted_given="${TF_VAR_restricted_governance:+1}"
FASTLY_CLI_VERSION=17.1.0
started=$(date +%s)
mkdir -p "$STATE_DIR"

say() { printf '== %s\n' "$*"; }
die() { printf 'deploy.sh: %s\n' "$*" >&2; exit 1; }
# One run at a time on $STATE_DIR (scripts/lib/lock.sh), including --dry-run (which builds pkg/, initializes Terraform,
# and runs terraform plan).
. scripts/lib/lock.sh
take_lock deploy.sh

# The record's place: never the state, the suffix or anything else the recipe keeps in $STATE_DIR (a record written over
# them would leave a deployment teardown can't find), and writable, before anything is applied.
mkdir -p "$(dirname "$DEPLOY_OUT")" 2> /dev/null || die "couldn't make the folder for DEPLOY_OUT ($DEPLOY_OUT); nothing was changed"
state_abs="$(cd "$STATE_DIR" && pwd -P)" out_abs="$(cd "$(dirname "$DEPLOY_OUT")" && pwd -P)/$(basename "$DEPLOY_OUT")"
case "$out_abs" in
  "$state_abs/deploy.json") ;;
  "$state_abs"/*) die "DEPLOY_OUT ($DEPLOY_OUT) is in $STATE_DIR, where the recipe keeps its state: use $STATE_DIR/deploy.json or a file outside it; nothing was changed" ;;
esac
{ [ ! -d "$DEPLOY_OUT" ] && [ -w "$(dirname "$DEPLOY_OUT")" ]; } || die "DEPLOY_OUT ($DEPLOY_OUT) can't be written there; nothing was changed"

for tool in node npm terraform curl openssl tar; do
  command -v "$tool" > /dev/null || die "needs $tool on the PATH (see the README's prerequisites)"
done

# A deployment already in $STATE_DIR (its state, or the suffix a failed teardown kept) is changed only on request, and
# never when its state holds anything this recipe didn't make: an apply over it could change or destroy that too.
existing=""
if [ -s "$STATE_DIR/terraform.tfstate" ] || [ -s "$STATE_DIR/suffix" ]; then existing=1; fi
if [ -n "$existing" ] && [ -z "$update$dry_run$record$rollback" ]; then
  die "$STATE_DIR already holds a deployment; nothing was changed. Change it in place with scripts/deploy.sh --update (see first what would change with --dry-run), or take it down with scripts/teardown.sh${test_build:+ --test-build $test_build}"
fi
[ -z "$update" ] || [ -n "$existing" ] || die "--update: there is no deployment in $STATE_DIR to update; nothing was changed"
[ -z "$record" ] || [ -n "$existing" ] || die "--record: there is no deployment in $STATE_DIR to record; nothing was written"
[ -z "$rollback" ] || [ -n "$existing" ] || die "--rollback: there is no deployment in $STATE_DIR; nothing was changed"
life="$STATE_DIR/lifecycle.json"
if [ -s "$STATE_DIR/terraform.tfstate" ]; then
  held="$(node scripts/lib/state-resources.mjs "$STATE_DIR/terraform.tfstate" "$(cat "$STATE_DIR/suffix" 2> /dev/null || true)")" \
    || { printf '%s\n' "$held"; die "the state holds resources this recipe didn't make, or a suffix that isn't its own (above); nothing was changed. The commands above take each out of this state, or delete it"; }
fi

export TF_DATA_DIR="$STATE_DIR/.terraform"
export TF_IN_AUTOMATION=1
tf_init() {
  terraform -chdir=infra init -input=false -reconfigure -backend-config="path=$STATE_DIR/terraform.tfstate" > "$STATE_DIR/terraform-init.log" \
    || { cat "$STATE_DIR/terraform-init.log"; die "terraform init failed"; }
}

# The deployment record ($DEPLOY_OUT, mode 0600), from Terraform's outputs: written before an update's first change
# ("confirmed": false), after each step that changes what it holds, and with "confirmed": true once every check passed.
# The evidence token can't be read back from Fastly: it is the one this script last wrote, and until its write is
# confirmed the last one confirmed written is kept beside it (previous_token), through any later run. The record is
# written aside and renamed into place. Where it went is kept for teardown.sh, which removes it.
evidence_token="" previous_token=""
if [ -n "$existing" ] && [ -s "$DEPLOY_OUT" ]; then
  read -r evidence_token previous_token <<< "$(node -e 'const r = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")); process.stdout.write(`${r.evidence?.token ?? ""} ${r.evidence?.previous_token ?? ""}`)' "$DEPLOY_OUT" 2> /dev/null || true)"
fi
write_record() {  # write_record <confirmed> <seconds to a working endpoint, or ""> [keep: --record's rebuild]
  printf '%s\n' "$DEPLOY_OUT" > "$STATE_DIR/deploy-out"
  EVIDENCE_TOKEN="$evidence_token" PREVIOUS_TOKEN="$previous_token" OUTPUTS="$outputs" node -e '
const fs = require("node:fs");
const [file, testBuild, confirmed, seconds, keep, lifeFile] = process.argv.slice(1);
const o = Object.fromEntries(Object.entries(JSON.parse(process.env.OUTPUTS)).map(([k, v]) => [k, v.value]));
// What serves: the slot and the package lifecycle.json records as current, not the newest drafts.
let current = null;
try { current = JSON.parse(fs.readFileSync(lifeFile, "utf8")).current; } catch { /* a deploy from nothing, before its activation */ }
const slot = current?.slot ?? o.policy_slot ?? "a";
const policy = o.policy_slots?.[slot] ?? o.policy;
const origin = o.origin_endpoint, edgeHost = o.edge_host, originHost = o.origin_host;
const out = {
  endpoint: o.endpoint, protected_path: "/accounts", restricted_path: "/internal", origin_endpoint: origin,
  edge_host: edgeHost, origin_host: originHost, suffix: o.suffix,
  bypass: {
    origin_direct: `${origin}/accounts`,
    http: `http://${edgeHost}/accounts`,
    fronting: { connect_to: edgeHost, sni: originHost, host: originHost, path: "/accounts" },
    dotdot: "/accounts/../internal",
    unrouted_path: "/admin"
  },
  evidence: { url: `${origin}/__evidence`, token: process.env.EVIDENCE_TOKEN || null,
    ...(process.env.PREVIOUS_TOKEN ? { previous_token: process.env.PREVIOUS_TOKEN } : {}) },
  trusted_governance: policy["trusted.accounts"],
  policy,
  policy_slot: slot,
  confirmed: confirmed === "true",
  seconds_to_working_endpoint: seconds === "" ? null : Number(seconds),
  verifier_service_id: o.verifier_service_id,
  config_store_id: o.policy_store_ids?.[slot] ?? o.config_store_id,
  verifier_package_hash: current?.package_hash ?? o.verifier_package_hash,
  ...(testBuild ? { test_build: testBuild } : {}),
  deployed_at: new Date().toISOString()
};
// --record: a record that already matches the state keeps when it was deployed and whether that was confirmed.
if (keep) {
  let old = null;
  try { old = JSON.parse(fs.readFileSync(file, "utf8")); } catch { /* none, or unreadable: written anew */ }
  const kept = ["confirmed", "seconds_to_working_endpoint", "deployed_at"];
  const changed = old ? Object.keys({ ...old, ...out }).filter(k => !kept.includes(k) && JSON.stringify(old[k]) !== JSON.stringify(out[k])) : null;
  if (changed?.length === 0) for (const k of kept) out[k] = old[k];
  console.log(changed === null ? "== no readable record was there: written from the state, \"confirmed\": false"
    : changed.length ? `== the record differed from the state in: ${changed.join(", ")}; rewritten, "confirmed": false`
    : `== the record already matched the state: nothing changed ("confirmed": ${out.confirmed}, deployed_at kept)`);
}
const aside = `${file}.${process.pid}.tmp`;
fs.writeFileSync(aside, JSON.stringify(out, null, 2) + "\n", { mode: 0o600 });
fs.renameSync(aside, file);
' "$DEPLOY_OUT" "$test_build" "$1" "$2" "${3:-}" "$life"
}

# The read-only rebuild: Terraform's outputs from the state, the evidence token from the record there was, unconfirmed.
if [ -n "$record" ]; then
  tf_init
  outputs="$(terraform -chdir=infra output -json)"
  [ "$outputs" != "{}" ] || die "--record: the state has no outputs (a deploy that stopped before its apply finished); nothing was written. Take it down with scripts/teardown.sh${test_build:+ --test-build $test_build}"
  write_record false "" keep
  say "rebuilt $DEPLOY_OUT from the state; nothing in the account was changed"
  [ -n "$evidence_token" ] || say "the evidence token isn't known (Fastly doesn't read it back): scripts/deploy.sh --update writes a new one"
  exit 0
fi

# The quick start's default trust (every sandbox agent) is for Demo Bank only. An origin of your own (infra/main.tf's
# origin_host entry and origin backend edited) never inherits it, nor a kept one:
# DNSid shows who an agent is, and which agents the API admits is its owner's to say, in DNSID_TRUSTED_GOVERNANCE.
if ! { grep -Eq '^  origin_host *= "dnsid-demo-bank-\$\{local\.suffix\}\.edgecompute\.app"$' infra/main.tf \
       && grep -Eq '^ *"origin_host" *= *local\.origin_host$' infra/main.tf && grep -Eq '^ *address *= *local\.origin_host$' infra/main.tf; } \
   && [ -z "$governance_given" ]; then
  die "infra/main.tf's origin isn't Demo Bank, and DNSID_TRUSTED_GOVERNANCE isn't set: the sandbox default is for Demo Bank only. DNSid shows who an agent is; which agents your API admits is yours to say: set DNSID_TRUSTED_GOVERNANCE to the governance IDs it trusts (see README.md, Run it); nothing was created or changed"
fi

# The policy inputs: whom /accounts admits, and whom /internal admits (no agent, as shipped). An update keeps what is
# deployed (the Config Store entries in the Terraform state) unless the input is given; it is refused when they can't
# be read. Said before anything is created or changed.
restricted_var=()
if [ -n "$existing" ]; then
  deployed_policy="$(node -e '
const fs = require("node:fs");
const s = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
let slot = "a";
try { slot = JSON.parse(fs.readFileSync(process.argv[2], "utf8")).current.slot ?? "a"; } catch { /* none recorded: slot A */ }
const r = (s.resources ?? []).find(x => x.mode === "managed" && x.type === "fastly_configstore_entries" && x.name === (slot === "b" ? "policy_b" : "policy"));
const e = r?.instances?.[0]?.attributes?.entries ?? {};
if (e["trusted.accounts"] && e["trusted.internal"]) process.stdout.write(`${e["trusted.accounts"]}\n${e["trusted.internal"]}`);' "$STATE_DIR/terraform.tfstate" "$life" 2> /dev/null || true)"
  [ -n "$deployed_policy" ] || { [ -n "$governance_given" ] && [ -n "$restricted_given" ]; } \
    || die "couldn't read the policy deployed for /accounts and /internal from $STATE_DIR/terraform.tfstate; nothing was changed. Set DNSID_TRUSTED_GOVERNANCE (and TF_VAR_restricted_governance, for /internal) to what this deployment should trust, and run this command again"
  how="given as DNSID_TRUSTED_GOVERNANCE"
  [ -n "$governance_given" ] || { DNSID_TRUSTED_GOVERNANCE="${deployed_policy%%$'\n'*}"; how="kept from the deployment; set DNSID_TRUSTED_GOVERNANCE to change it"; }
  say "TRUST: /accounts admits agents registered under: $DNSID_TRUSTED_GOVERNANCE ($how)"
  how="given as TF_VAR_restricted_governance"
  [ -n "$restricted_given" ] || { TF_VAR_restricted_governance="${deployed_policy#*$'\n'}"; how="kept from the deployment"; }
  say "TRUST: /internal admits: $TF_VAR_restricted_governance ($how)"
  restricted_var=(-var "restricted_governance=$TF_VAR_restricted_governance")
elif [ -n "$governance_given" ]; then
  say "TRUST: the protected route /accounts admits agents registered under: $DNSID_TRUSTED_GOVERNANCE (DNSID_TRUSTED_GOVERNANCE)"
else
  DNSID_TRUSTED_GOVERNANCE=dnsid-sandbox.io
  cat << 'EOT'
==
== TRUST: DNSID_TRUSTED_GOVERNANCE is not set, so the protected route /accounts will admit EVERY agent registered
==        under the sandbox organization dnsid-sandbox.io, not only yours. That is the quick start's sample policy.
==        To choose otherwise, set DNSID_TRUSTED_GOVERNANCE to the governance IDs you trust (comma-separated; an
==        entity-key pin as <governance>#<thumbprint>) and run this command again.
==
EOT
fi

# The Fastly CLI, pinned and checked against the SHA-256 Fastly publishes for v17.1.0 (fastly_v17.1.0_SHA256SUMS).
install_fastly_cli() {
  local arch sum dir="$STATE_DIR/bin" tarball got
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) arch=linux-amd64; sum=d391a61fd3851e49eb7cfd0d580dd8ee7e87ace60a71acb59ea2739b8713d9c9 ;;
    Linux-aarch64 | Linux-arm64) arch=linux-arm64; sum=d140b95c198ef2003f99e181eaa35f69f2e7008419b4b5c9f84f67918f570f51 ;;
    Darwin-arm64) arch=darwin-arm64; sum=6fed8e71ab094312eb089bcdc7f6764bac6e8951f5a695e601afa2d322f2d841 ;;
    Darwin-x86_64) arch=darwin-amd64; sum=b831d85c98ae855a4bc9c36d8c9d9c94271342e49eebcba91633a8537124dcd7 ;;
    *) die "no pinned Fastly CLI for $(uname -s)-$(uname -m): install it yourself (https://www.fastly.com/documentation/reference/tools/cli/)" ;;
  esac
  mkdir -p "$dir"
  tarball="$dir/fastly.tar.gz"
  curl -fsSL -o "$tarball" "https://github.com/fastly/cli/releases/download/v${FASTLY_CLI_VERSION}/fastly_v${FASTLY_CLI_VERSION}_${arch}.tar.gz"
  if command -v sha256sum > /dev/null; then got="$(sha256sum "$tarball" | cut -d' ' -f1)"; else got="$(shasum -a 256 "$tarball" | cut -d' ' -f1)"; fi
  [ "$got" = "$sum" ] || { rm -f "$tarball"; die "the Fastly CLI download doesn't match its published SHA-256"; }
  tar -xzf "$tarball" -C "$dir" fastly
  rm -f "$tarball"
}

# The login. A person runs `fastly auth login` once with the Fastly CLI on their PATH, and this script reads the token
# it stored. An automated run sets FASTLY_API_TOKEN instead and needs no CLI on the PATH: the pinned one above is
# installed into $STATE_DIR/bin for the two secret writes.
if command -v fastly > /dev/null; then
  fastly_cli="$(command -v fastly)"
  FASTLY_API_TOKEN="${FASTLY_API_TOKEN:-$("$fastly_cli" auth token 2> /dev/null || true)}"
  [ -n "$FASTLY_API_TOKEN" ] || die "not logged in to Fastly: run \`fastly auth login\` first"
else
  [ -n "${FASTLY_API_TOKEN:-}" ] || die "needs the Fastly CLI on the PATH, logged in with \`fastly auth login\` (https://www.fastly.com/documentation/reference/tools/cli/)"
  fastly_cli="$STATE_DIR/bin/fastly"
  [ -x "$fastly_cli" ] || { say "installing the Fastly CLI v${FASTLY_CLI_VERSION} into $STATE_DIR/bin"; install_fastly_cli; }
fi
export FASTLY_API_TOKEN FASTLY_API_KEY="$FASTLY_API_TOKEN"   # FASTLY_API_KEY is what the Terraform provider reads

# The token goes to curl on stdin (-K -), never on a command line, where other processes could read it.
say "checking the Fastly login"
code="$(printf 'header = "Fastly-Key: %s"\n' "$FASTLY_API_KEY" | curl -K - -s -o /dev/null -w '%{http_code}' https://api.fastly.com/current_user || true)"
[ "$code" = 200 ] || die "the Fastly API refused the login (HTTP ${code:-none}): run \`fastly auth login\` again"
# The account a deployment from nothing is made in, recorded for teardown.sh, which destroys only in that account.
if [ -z "$existing$dry_run" ]; then
  node scripts/lib/ownership.mjs --account > "$STATE_DIR/account" || die "couldn't read the signed-in Fastly account; nothing was created"
fi
# Over a deployment, Fastly must show it to be this one, in the account it was made in, before anything reads or
# changes it: the same check teardown.sh makes (reads only).
if [ -n "$existing" ] && [ -s "$STATE_DIR/terraform.tfstate" ] && [ -z "$record" ]; then
  say "checking on Fastly that the state is this deployment, in the account it was made in"
  node scripts/lib/ownership.mjs "$STATE_DIR/terraform.tfstate" "$STATE_DIR/account" \
    || die "Fastly doesn't show the state to be this deployment, in the account it was made in (above); nothing was changed"
fi

# --rollback: back to the recorded previous versions, checked against Fastly first; no build, no apply.
if [ -n "$rollback" ]; then
  tf_init
  outputs="$(terraform -chdir=infra output -json)"
  node scripts/lib/lifecycle.mjs rollback "$STATE_DIR/terraform.tfstate" "$life" "$DEPLOY_OUT" \
    || { write_record false ""; die "the rollback didn't complete (above); nothing was torn down"; }
  write_record true ""
  say "rolled back; details in $DEPLOY_OUT"
  exit 0
fi

# Compute, Key Value Store and Secret Store are separate products, each added on its own on the products page of the
# Fastly control panel. Listing an account's KV Stores or Secret Stores is read-only and is refused with 403 when the
# plan lacks that product, the refusal Terraform would otherwise meet halfway through creating things.
no_product() { die "the account's plan doesn't include $1$2: add $1 on the products page of the Fastly control panel (https://manage.fastly.com), then run scripts/deploy.sh again; ${3:-nothing was created}"; }
for product in "Key Value Store kv" "Secret Store secret"; do
  name="${product% *}" kind="${product##* }"
  say "checking that the account's plan includes $name"
  code="$(printf 'header = "Fastly-Key: %s"\n' "$FASTLY_API_KEY" | curl -K - -s -o /dev/null -w '%{http_code}' "https://api.fastly.com/resources/stores/$kind?limit=1" || true)"
  case "$code" in
    200) ;;
    403) no_product "$name" " (listing its stores was refused with 403)" ;;
    *) die "couldn't check that the account's plan includes $name (HTTP ${code:-none}); nothing was created" ;;
  esac
done

say "building the two Compute packages"
. scripts/lib/install.sh
install_dependencies
node scripts/lib/check-trust.mjs "$DNSID_TRUSTED_GOVERNANCE" ${TF_VAR_restricted_governance+"$TF_VAR_restricted_governance"} \
  || die "set DNSID_TRUSTED_GOVERNANCE (TF_VAR_restricted_governance, for /internal) to a valid list (see README.md, Concepts); nothing was created or changed"
node scripts/build.mjs
verifier_package="../pkg/dnsid-edge.tar.gz"
if [ -n "$test_build" ]; then
  say "building the test-only verifier: $test_build"
  node scripts/build.mjs --target verifier --test-build "$test_build"
  verifier_package="../pkg/test/dnsid-edge-$test_build.tar.gz"
fi

tf_init

# Dry runs write plan and tfvars scratch files to a temporary folder cleaned up on exit so they never touch $STATE_DIR.
work_dir="$STATE_DIR"
dry_tmp=""
if [ -n "$dry_run" ]; then
  dry_tmp="$(mktemp -d "${TMPDIR:-/tmp}/dnsid-fastly-dryrun.XXXXXX")"
  work_dir="$dry_tmp"
  cleanup_dry_tmp() { rm -rf "$dry_tmp"; }
  trap 'cleanup_dry_tmp; release_lock' EXIT
fi

# An update first finds on Fastly what serves (scripts/lib/lifecycle.mjs): the policy slot the active verifier links is
# kept exactly as Fastly serves it, the other is the candidate this apply writes; it settles an earlier update that was
# interrupted, and checks the deployment on production with the readiness agent before anything changes.
plan_vars=()
if [ -n "$existing" ]; then
  vars="$work_dir/update.tfvars.json"
  rc=0
  node scripts/lib/lifecycle.mjs prepare "$STATE_DIR/terraform.tfstate" "$life" "$DEPLOY_OUT" "$vars" "$(printf '%s' "$DNSID_TRUSTED_GOVERNANCE" | tr -d ' ')" ${dry_run:+--dry-run} || rc=$?
  case "$rc" in
    0) ;;
    3) outputs="$(terraform -chdir=infra output -json)"; write_record true ""; say "nothing more to do: the earlier update is settled (above); details in $DEPLOY_OUT"; exit 0 ;;
    *) die "the update stopped (above: it says whether anything was changed)" ;;
  esac
  candidate_slot="$(node -e 'process.stdout.write(require(process.argv[1]).policy_slot)' "$vars")"
  active_slot=a; [ "$candidate_slot" = b ] || active_slot=b
  say "policy slot $active_slot serves and is kept as it is; this update writes slot $candidate_slot"
  plan_vars=(-var-file="$vars")
fi

# The plan, saved and applied as it is: what is said here is what is applied. Each Config Store entry is said kept or
# changed (an entry edited in Fastly since the last apply shows as changed back) before anything is applied; from
# nothing, each is said new, read from infra/main.tf and the plan's inputs (scripts/lib/policy-plan.mjs says why).
plan="$work_dir/deploy.tfplan"
terraform -chdir=infra plan -input=false -out="$plan" -var "trusted_governance=$DNSID_TRUSTED_GOVERNANCE" ${restricted_var[@]+"${restricted_var[@]}"} -var "verifier_package=$verifier_package" ${plan_vars[@]+"${plan_vars[@]}"}
terraform -chdir=infra show -json "$plan" > "$work_dir/plan.json"
if [ -n "$existing" ]; then
  node scripts/lib/policy-plan.mjs "$candidate_slot" "$(node -e 'process.stdout.write(JSON.stringify(require(process.argv[1]).kept_policy))' "$vars")" < "$work_dir/plan.json"
  # The guard: a plan that would change the active slot, activate or stage a service, or delete anything is never applied.
  node scripts/lib/lifecycle.mjs guard "$active_slot" < "$work_dir/plan.json" || { rm -f "$plan"; die "the plan would change what serves (above); nothing was applied"; }
else
  node scripts/lib/policy-plan.mjs < "$work_dir/plan.json"
fi
rm -f "$work_dir/plan.json"
if [ -n "$dry_run" ]; then
  rm -f "$plan"
  say "dry run: what scripts/deploy.sh${update:+ --update} would create or change (above); nothing is applied and no secret is written"
  say "dry run: nothing was created or changed"
  exit 0
fi

# Before an update's first change, its record says it is no longer confirmed (refused, changing nothing, when it can't).
if [ -n "$update" ]; then
  outputs="$(terraform -chdir=infra output -json)"
  [ "$outputs" = "{}" ] || write_record false "" || die "couldn't write $DEPLOY_OUT; nothing was changed"
fi
# From here on a failure of a run that started from nothing tears down what it made: a half-made deployment is billed
# like a whole one. A failed --update tears nothing down: the deployment was there before this run.
deployed=""
before="$(terraform -chdir=infra state list 2> /dev/null || true)"
on_exit() {
  rm -f "$plan"
  [ -z "$deployed" ] || return 0
  if [ -n "$update" ]; then
    # An apply that failed part-way changed some resources: the record is rewritten from the state as it now is.
    outputs="$(terraform -chdir=infra output -json 2> /dev/null || true)"
    [ -z "$outputs" ] || [ "$outputs" = "{}" ] || write_record false "" || say "couldn't rewrite $DEPLOY_OUT: scripts/deploy.sh --record rebuilds it"
    say "the update didn't finish: nothing was torn down; what serves is what Fastly shows active, said above (its record \"confirmed\": false)"
    comm -13 <(printf '%s\n' "$before" | sort) <(terraform -chdir=infra state list 2> /dev/null | sort) | sed 's/^/   added by this run: /'
    say "fix the cause and run scripts/deploy.sh --update again, or take it all down with scripts/teardown.sh${test_build:+ --test-build $test_build}"
    return 0
  fi
  say "the deploy didn't finish: tearing down what it made"
  STATE_DIR="$STATE_DIR" DEPLOY_OUT="$DEPLOY_OUT" scripts/teardown.sh \
    || say "teardown failed too: run scripts/teardown.sh${test_build:+ --test-build $test_build} again"
}
trap 'on_exit; release_lock' EXIT

say "terraform apply (state in $STATE_DIR)"
terraform -chdir=infra apply -input=false -auto-approve "$plan" 2>&1 | tee "$STATE_DIR/apply.log" || {
  grep -qi "plan doesn.t include Compute" "$STATE_DIR/apply.log" && no_product Compute " (Fastly refused the first Compute service)" "what was made is torn down below"
  die "terraform apply failed (above)"
}
rm -f "$plan"
outputs="$(terraform -chdir=infra output -json)"
out() { node -e 'const o = JSON.parse(process.argv[1]); const v = o[process.argv[2]].value; process.stdout.write(typeof v === "string" ? v : JSON.stringify(v));' "$outputs" "$1"; }
endpoint="$(out endpoint)"
store_id="$(out secret_store_id)"
write_record false ""
# Recovery metadata for teardown.sh: it keeps the suffix until its account check passes.
printf '%s\n' "$(out suffix)" > "$STATE_DIR/suffix"

# The two secrets, 32 random bytes each, made here and piped to the CLI, never written to Terraform state: the origin
# secret, which never touches disk, and the evidence token, which reads Demo Bank's test records and runs the
# verifier's prerequisite check, nothing else, and is deliberately also written to $DEPLOY_OUT (mode 0600) for the
# live tests. The origin secret is written from nothing, and on an update only with --rotate-origin-secret: until the
# new value reaches every location, Demo Bank may refuse an allowed request (403 origin_secret_invalid).
if [ -z "$update" ] || [ -n "$rotate" ]; then
  say "writing the origin secret to the Secret Store"
  origin_secret="$(openssl rand -hex 32)"
  printf '%s' "$origin_secret" | "$fastly_cli" secret-store-entry create --store-id "$store_id" --name origin_secret --stdin --recreate-allow --non-interactive --quiet
  unset origin_secret
else
  say "the origin secret is kept (--rotate-origin-secret writes a new one)"
fi
say "writing the evidence token to the Secret Store"
[ -n "$previous_token" ] || previous_token="$evidence_token"
evidence_token="$(openssl rand -hex 32)"
write_record false ""
printf '%s' "$evidence_token" | "$fastly_cli" secret-store-entry create --store-id "$store_id" --name evidence_token --stdin --recreate-allow --non-interactive --quiet
previous_token=""
write_record false ""

printf '%s' "$outputs" > "$STATE_DIR/outputs.json"
if [ -z "$update" ]; then
  say "activating the two services' first versions"
  node scripts/lib/lifecycle.mjs start "$STATE_DIR/terraform.tfstate" "$life" "$STATE_DIR/outputs.json" pkg/build-info.json || die "the activation failed (above)"
fi

say "waiting for $endpoint/accounts to refuse an unsigned request"
answer=""
for _ in $(seq 1 120); do
  answer="$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$endpoint/accounts" || true)"
  [ "$answer" = 403 ] && break
  sleep 5
done
[ "$answer" = 403 ] || die "the endpoint didn't answer an unsigned request with 403 within 10 minutes (last answer: ${answer:-none})"
working=$(( $(date +%s) - started ))
say "working: an unsigned request was refused ${working}s after the command started"

say "checking the account's prerequisites (dynamic backends; more than ten backend requests per execution)"
SELFCHECK_TOKEN="$evidence_token" node scripts/lib/canary.mjs "$endpoint" \
  || die "the account's prerequisites aren't confirmed (above): fix the account, then run scripts/deploy.sh${update:+ --update} again"

# An update: staging, the verifier first, production readiness, Demo Bank if its bundle changed; reverted by itself on
# a failed check (scripts/lib/lifecycle.mjs).
if [ -n "$update" ]; then
  node scripts/lib/lifecycle.mjs rollout "$STATE_DIR/terraform.tfstate" "$life" "$DEPLOY_OUT" "$STATE_DIR/outputs.json" pkg/build-info.json \
    "$(printf '%s' "$DNSID_TRUSTED_GOVERNANCE" | tr -d ' ')" ${no_staging:+--no-staging} || die "the update didn't complete (above)"
  write_record true "$working"
  deployed=1
  say "updated: $endpoint (protected path /accounts); details in $DEPLOY_OUT; scripts/deploy.sh --rollback returns to the versions before"
  exit 0
fi

# The deployment's own decisions, checked against Demo Bank's records (scripts/lib/readiness.mjs); with an agent and
# its key given (DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE, read there), a signed request allowed with that identity too.
say "checking the deployment's decisions against Demo Bank's records"
readiness="$(node scripts/lib/readiness.mjs "$DEPLOY_OUT")" || { printf '%s\n' "$readiness"; die "the deployment didn't decide as it should (above)"; }
printf '%s\n' "$readiness"

case "$readiness" in
  *"readiness: verified with a signed request"*) signed="deployed, verified with a signed request" ;;
  *) signed="" ;;
esac
node scripts/lib/lifecycle.mjs confirm "$life" "${signed:-deployed, signed readiness NOT confirmed}"
write_record true "$working"
deployed=1
if [ -n "$signed" ]; then say "deployed and verified with a signed request: $endpoint (protected path /accounts); details in $DEPLOY_OUT"
else say "deployed; signed readiness NOT confirmed (DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE weren't given): $endpoint (protected path /accounts); details in $DEPLOY_OUT"; fi
say "take it down with scripts/teardown.sh${test_build:+ --test-build $test_build}"
