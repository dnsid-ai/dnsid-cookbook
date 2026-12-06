#!/usr/bin/env bash
# One command down: removes everything scripts/deploy.sh created, from the state it kept, after a complete deployment,
# an interrupted one or one that failed partway, and says what it removed.
#
#   GOOGLE_CLOUD_PROJECT=<project> scripts/teardown.sh [--dry-run | --yes] [--record-account]
#
#   --dry-run   the preview, and the way to look first: logs in, checks the account and what the state names (below),
#               lists what the state holds (what would be removed, and the API enablements that would only be dropped
#               from the state) and what exists by the deployment's name (the same listing as below), and exits (1 when
#               a real run would refuse); nothing is cancelled or removed and the state is kept
#   --yes       the confirmation, when not run from a terminal (from a terminal the teardown asks once, after the checks
#               below; in automation, CI=true, as CI systems and this recipe's own runs set it, confirms it too)
#   --record-account   for a deployment record that names no account (made before version 0.1.2): shows the signed-in
#               account, and only if every resource in the state passes the checks below records it as the deployment's
#               account and continues (with --dry-run: says it would)
#
# The same inputs, login and STATE_DIR as the deploy (STATE_DIR defaults to
# ~/.local/state/dnsid-gcp-service-extensions/<project>; when STATE_DIR is given, GOOGLE_CLOUD_PROJECT may be omitted).
#
# Before anything is cancelled or removed, the teardown proves the deployment is the one its state describes:
#   - the signed-in account must be the one the deployment was made with (recorded by scripts/deploy.sh);
#   - each resource in both stages' state is read back from the project by the id Terraform would destroy, and must be
#     named after the deployment, in its project, with the label dnsid-deployment=<name> where the kind carries labels
#     (the grants: on its repository or bucket, to its build identity). One that is gone is fine; one that isn't this
#     deployment's, or can't be read, stops the teardown: nothing is cancelled or removed, the state is kept, and the
#     resource is named. So is a recorded build that isn't tagged with the deployment's name.
#
# Order:
#   1. builds: every image build of this deployment that is still queued or running is cancelled and seen to stop, so
#      none can publish into the repository while it is being removed
#   2. the service stage (load balancer, policy, extension, certificate, Cloud Run services, NEGs, runtime identities)
#   3. the bootstrap stage (address, repository with its images, the build bucket with its sources and logs, the build
#      identity and its grants)
#   4. a final inventory: nothing named after the deployment may remain
# Before 2, the same inventory (and the grants on the repository and bucket) is listed and printed, so the record of
# every teardown, after a complete or a partial deployment, shows what was there as well as that nothing is left. That
# listing only reports; the checks above decide.
# Only then is the deployment's state removed from STATE_DIR (both stages' Terraform state and logs, the build records,
# the deployment record), with DEPLOY_OUT wherever the deploy wrote it (its record says where). Anything that couldn't
# be removed or confirmed leaves the state in place, says what went wrong, and exits non-zero; running it again is safe
# and continues where it stopped.
#
# Left in STATE_DIR, and named in the output: last-teardown.json, this teardown's own record (the deployment's name, the
# project, what was found, removed and confirmed), and whatever else is there that isn't the deployment's state: by
# default the live tests' reports (LIVE_OUT is live-out/ beside DEPLOY_OUT), which name the agent, the endpoint address
# and the deployment. They are yours to remove.
#
# Kept on purpose: the APIs the deployment enabled stay enabled (they cost nothing and may be in use by other work).
# The bootstrap stage's state lists each as a resource; destroying the stage drops those entries and disables nothing
# (disable_on_destroy = false), so they are reported as kept, apart from what is removed.
# Not deployed resources, but history Google Cloud keeps: build records, Cloud Logging entries, and deleted service
# accounts (undeletable for 30 days). Nothing else in the project is touched: only resources in this deployment's state,
# and builds tagged with its name.
#
# Exit codes: 0 everything removed and confirmed (or nothing was deployed); 1 something remains or couldn't be confirmed,
# or the state names what is not this deployment's (state kept); 2 an input, a tool or the login is missing, or the
# signed-in account is not the deployment's; 3 another deploy or teardown holds STATE_DIR;
# 130/143 interrupted (state kept).
set -euo pipefail
umask 077
# The terminal's stderr, kept: an interruption can run the exit trap while a command's own redirection (such as
# `2> /dev/null`) is still in effect, and the report of what was interrupted must not go there.
exec 9>&2

DG_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/lib/common.sh
source "$DG_ROOT/scripts/lib/common.sh"

dry_run=0 yes=0 record_account=0
while (($# > 0)); do
  case "$1" in
    --dry-run) dry_run=1 ;;
    --yes) yes=1 ;;
    --record-account) record_account=1 ;;
    *) dg_die "usage: scripts/teardown.sh [--dry-run | --yes] [--record-account] (inputs from the environment: the same as the deploy's)" 2 ;;
  esac
  shift
done
((dry_run + yes < 2)) || dg_die "choose either --dry-run or --yes" 2
[[ "${CI:-}" != true ]] || yes=1

project="${GOOGLE_CLOUD_PROJECT:-}"
if [[ -n "${STATE_DIR:-}" ]]; then
  DG_STATE_DIR="$(dg_abs_path "$STATE_DIR")"
elif [[ -n "$project" ]]; then
  dg_check_project "$project"
  DG_STATE_DIR="$(dg_default_state_dir "$project")"
else
  dg_die "GOOGLE_CLOUD_PROJECT is required (the same project you deployed to), or STATE_DIR if you set one for the deploy" 2
fi

record="$DG_STATE_DIR/deployment.json"
has_state() { [[ -s "$record" || -s "$DG_STATE_DIR/bootstrap/terraform.tfstate" || -s "$DG_STATE_DIR/service/terraform.tfstate" ]]; }
if [[ ! -d "$DG_STATE_DIR" ]] || ! has_state; then
  echo "Nothing to tear down: no deployment state in $DG_STATE_DIR."
  exit 0
fi

for tool in terraform gcloud node curl; do
  command -v "$tool" > /dev/null 2>&1 || dg_die "$tool is not installed (see README.md, Prerequisites)" 2
done
if ((dry_run == 0 && yes == 0)) && [[ ! -t 0 ]]; then
  dg_die "not run from a terminal, so there is no one to confirm the teardown: rerun with --yes (look first with --dry-run). Nothing was changed" 2
fi

phase="starting"
on_exit() {
  local rc=$?
  set +e
  trap - EXIT INT TERM
  dg_auth_cleanup
  dg_unlock
  if ((rc != 0)) && [[ "$phase" != "starting" ]]; then
    echo >&9
    echo "TEARDOWN NOT COMPLETE (during: $phase, exit $rc). The state is kept in $DG_STATE_DIR." >&9
    echo "Fix what is reported above if anything is, then run scripts/teardown.sh again; it continues where it stopped." >&9
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

dg_lock "$DG_STATE_DIR"

# The deployment's name, project and region, from the record (or the stages' own variables if the record is missing).
name="" region="" deploy_out="" account=""
if [[ -s "$record" ]]; then
  name="$(dg_json_get "$record" name)"
  deploy_out="$(dg_json_get "$record" deploy_out)"
  recorded_project="$(dg_json_get "$record" project)"
  region="$(dg_json_get "$record" region)"
  recipe="$(dg_json_get "$record" recipe)"
  account="$(dg_json_get "$record" account)"
  # Another copy's default state is the same folder: a teardown from this copy must not remove that copy's deployment.
  if [[ -n "$recipe" && "$recipe" != "$(cd "$DG_ROOT" && pwd -P)" && -d "$recipe" ]]; then
    dg_die "$DG_STATE_DIR holds deployment $name, made from the recipe copy at $recipe, not this one; run that copy's scripts/teardown.sh, or set STATE_DIR to this copy's deployment" 2
  fi
else
  vars="$DG_STATE_DIR/bootstrap/terraform.tfvars.json"
  [[ -s "$vars" ]] || vars="$DG_STATE_DIR/service/terraform.tfvars.json"
  [[ -s "$vars" ]] || dg_die "the state in $DG_STATE_DIR has no deployment record and no stage variables; it can't be torn down safely by this script" 1
  name="$(dg_json_get "$vars" deployment_name)"
  recorded_project="$(dg_json_get "$vars" project_id)"
  region="$(dg_json_get "$vars" region)"
fi
dg_check_name "$name" || dg_die "the deployment record in $DG_STATE_DIR is damaged (no valid deployment name)" 1
if [[ -n "$project" && "$project" != "$recorded_project" ]]; then
  dg_die "STATE_DIR holds deployment $name in another project than GOOGLE_CLOUD_PROJECT; refusing" 2
fi
project="$recorded_project"
dg_check_project "$project"
dg_check_region "$region"
echo "$( ((dry_run)) && echo "Teardown preview for" || echo "Tearing down") deployment $name in project $project, region $region (state in $DG_STATE_DIR)"

phase="authenticating"
dg_auth_setup
unrecorded=0
if [[ -n "$account" ]]; then
  dg_check_account "$account"
elif [[ -s "$DG_STATE_DIR/builds/builds.tsv" || -s "$DG_STATE_DIR/bootstrap/terraform.tfstate" || -s "$DG_STATE_DIR/service/terraform.tfstate" ]]; then
  ((record_account)) || dg_die "the deployment record in $DG_STATE_DIR names no account it was made with (a deployment made before version 0.1.2), so this teardown can't show the deployment is yours; nothing was changed. If it is yours, preview with --dry-run --record-account, then run with --record-account: every resource must still pass the checks" 2
  account="$(dg_account)" || dg_die "the signed-in account could not be read (Google's userinfo endpoint gave no email for this login); nothing was changed" 2
  echo "The deployment record names no account. Signed in as $account: with --record-account, it is recorded as the deployment's account only if every resource below is this deployment's."
  unrecorded=1
fi
echo "Login: $(dg_auth_description)${account:+, as $account}"

# ---------- before anything is cancelled or removed: is what the state names this deployment's? ----------
phase="checking what the state names"
owned=1
echo "What the state names, read back from $project (each must be this deployment's):"
dg_check_owned "$name" "$project" || owned=0
# The builds it recorded must be tagged with its name, as cloudbuild.yaml tags them (those found below by that tag are).
if [[ -s "$DG_STATE_DIR/builds/builds.tsv" ]]; then
  echo "  build records:"
  while IFS=$'\t' read -r id _; do
    [[ "$id" =~ ^[0-9a-f-]{36}$ ]] || continue
    if ! tags="$(dg_gcloud builds describe "$id" --project="$project" --region="$region" --format='value(tags)' 2> /dev/null)"; then
      echo "  build $id: could not be read (stopping it is confirmed below)"
    elif [[ ";$tags;" == *";$name;"* ]]; then
      echo "  build $id: ok (tagged $name)"
    else
      echo "  build $id: NOT THIS DEPLOYMENT'S: in this deployment's build records, but not tagged $name"
      owned=0
    fi
  done < "$DG_STATE_DIR/builds/builds.tsv"
fi
if ((owned == 0)) && ((dry_run == 0)); then
  dg_die "the state names what is not this deployment's, or what couldn't be read (above): nothing was cancelled or removed, and the state is kept in $DG_STATE_DIR" 1
fi
if ((unrecorded && owned)) && ((dry_run == 0)) && [[ -s "$record" ]]; then
  node -e '
    const fs = require("node:fs");
    const [file, account] = process.argv.slice(1);
    const record = { ...JSON.parse(fs.readFileSync(file, "utf8")), account };
    fs.writeFileSync(`${file}.tmp`, JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(`${file}.tmp`, file);
  ' "$record" "$account"
  echo "Recorded $account as the account deployment $name was made with (--record-account)"
fi

# inventory CALLBACK: every kind of resource the deployment creates, listed by the deployment's name from Google's own
# APIs (not from the state), and the project-level IAM bindings naming it (the deployment grants none; this confirms
# it). Calls `CALLBACK KIND LISTING-COMMAND…` for each kind.
inventory() {
  local cb="$1" prefix="name~^$name"
  "$cb" "forwarding rules" dg_gcloud compute forwarding-rules list --project="$project" --filter="$prefix" --format='value(name)'
  "$cb" "target HTTPS proxies" dg_gcloud compute target-https-proxies list --project="$project" --filter="$prefix" --format='value(name)'
  "$cb" "URL maps" dg_gcloud compute url-maps list --project="$project" --filter="$prefix" --format='value(name)'
  "$cb" "backend services" dg_gcloud compute backend-services list --project="$project" --filter="$prefix" --format='value(name)'
  "$cb" "SSL certificates" dg_gcloud compute ssl-certificates list --project="$project" --filter="$prefix" --format='value(name)'
  "$cb" "network endpoint groups" dg_gcloud compute network-endpoint-groups list --project="$project" --filter="$prefix" --format='value(name)'
  "$cb" "addresses" dg_gcloud compute addresses list --project="$project" --filter="$prefix" --format='value(name)'
  "$cb" "authorization policies" dg_gcloud network-security authz-policies list --project="$project" --location=global --filter="name~/$name" --format='value(name)'
  "$cb" "authorization extensions" dg_gcloud service-extensions authz-extensions list --project="$project" --location=global --filter="name~/$name" --format='value(name)'
  "$cb" "Cloud Run services" dg_gcloud run services list --project="$project" --region="$region" --filter="metadata.name~^$name" --format='value(metadata.name)'
  "$cb" "Artifact Registry repositories" dg_gcloud artifacts repositories list --project="$project" --location="$region" --filter="name~/$name\$" --format='value(name)'
  "$cb" "storage buckets" dg_gcloud storage buckets list --project="$project" --filter="name~^$name" --format='value(name)'
  "$cb" "service accounts" dg_gcloud iam service-accounts list --project="$project" --filter="email~^$name" --format='value(email)'
  "$cb" "running builds" dg_gcloud builds list --project="$project" --region="$region" --ongoing --filter="tags=$name" --format='value(id)'
  "$cb" "project IAM bindings" dg_gcloud projects get-iam-policy "$project" --flatten='bindings[].members' --filter="bindings.members~$name" --format='value(bindings.role,bindings.members)'
}

# What exists before removal, listed the same way as the final confirmation (and printed by --dry-run). Not a condition
# for removal (a listing that fails here is reported, not fatal); it makes the record of a teardown, after a complete
# or a partial deployment, show what was there as well as what is left.
found_before() {
  local kind="$1" output errors="$DG_STATE_DIR/inventory-errors"
  shift
  if output="$("$@" 2> "$errors")"; then
    [[ -z "$output" ]] || found+=("$kind: ${output//$'\n'/ }")
  elif grep -qE 'has not been used|is disabled|SERVICE_DISABLED' "$errors"; then
    :
  else
    unlisted_before+=("$kind: $(head -1 "$errors")")
  fi
}
# The grants the bootstrap stage makes are on its repository and bucket, so they go with them; listed here while those
# exist. A repository or bucket that doesn't exist (a partial deployment) has no grants; a policy that can't be read
# for another reason is reported as not listed, never as empty.
found_grants() {
  local kind="$1" output errors="$DG_STATE_DIR/inventory-errors"
  shift
  if output="$("$@" 2> "$errors")"; then
    [[ -z "$output" ]] || found+=("$kind: ${output//$'\n'/ }")
  elif grep -qE 'has not been used|is disabled|SERVICE_DISABLED|NOT_FOUND|not found|does not exist' "$errors"; then
    :
  else
    unlisted_before+=("$kind: $(head -1 "$errors")")
  fi
}
list_existing() {
  found=() unlisted_before=()
  inventory found_before
  found_grants "grants on the repository" dg_gcloud artifacts repositories get-iam-policy "$name" --project="$project" --location="$region" --flatten='bindings[].members' --format='value(bindings.role,bindings.members)'
  found_grants "grants on the build bucket" dg_gcloud storage buckets get-iam-policy "gs://$name-build" --project="$project" --flatten='bindings[].members' --format='value(bindings.role,bindings.members)'
  echo "Found in $project before removal, listed by name:"
  if ((${#found[@]} > 0)); then printf '  %s\n' ${found[@]+"${found[@]}"}; else echo "  nothing"; fi
  if ((${#unlisted_before[@]} > 0)); then
    echo "Not listed before removal (removal goes ahead; the final confirmation still decides):"
    for entry in ${unlisted_before[@]+"${unlisted_before[@]}"}; do echo "  ${entry%%: *}: could not be listed: ${entry#*: }"; done
  fi
}

removed=() kept_apis=()

# A stage's state lists the APIs the deployment enabled as resources too (google_project_service). Destroying the stage
# drops those entries and leaves the APIs enabled, so they are told apart from what is removed, here and in the preview.
api_entries() { grep -E '^google_project_service\.' <<< "$1" || true; }
removable_entries() { grep -vE '^google_project_service\.' <<< "$1" || true; }
# api_name ENTRY: the API an entry enables (google_project_service.required["run.googleapis.com"] -> run.googleapis.com).
api_name() { sed -E 's/^google_project_service\.[A-Za-z0-9_]+\["([^"]+)"\]$/\1/' <<< "$1"; }
count_entries() { if [[ -z "$1" ]]; then echo 0; else wc -l <<< "$1" | tr -d ' '; fi; }

if ((dry_run)); then
  phase="previewing"
  for stage in service bootstrap; do
    dg_tf_init "$stage" || dg_die "the $stage stage could not be initialized (see $DG_STATE_DIR/$stage/init.log)"
    listed="$(dg_tf_resources "$stage")" || dg_die "the $stage stage's state can't be read"
    removable="$(removable_entries "$listed")"
    apis="$(api_entries "$listed")"
    echo "$stage stage state, would be removed:"
    if [[ -n "$removable" ]]; then echo "  ${removable//$'\n'/$'\n'  }"; else echo "  nothing"; fi
    if [[ -n "$apis" ]]; then
      echo "$stage stage state, would be dropped from the state only (the APIs stay enabled):"
      echo "  ${apis//$'\n'/$'\n'  }"
    fi
  done
  list_existing
  echo "DRY RUN: nothing cancelled or removed; the state is kept in $DG_STATE_DIR."
  ((owned)) || { echo "A real run would refuse: the state names what is not this deployment's, or what couldn't be read (above)."; exit 1; }
  ((unrecorded == 0)) || echo "A real run with --record-account would record $account as the deployment's account, then remove it."
  exit 0
fi

# From a terminal, the one question: after the checks, before anything is cancelled or removed.
if ((yes == 0)); then
  read -r -p "Remove deployment $name and everything in its state from $project? Type yes to go on: " answer || answer=""
  [[ "$answer" == yes ]] || dg_die "not confirmed: nothing was cancelled or removed, and the state is kept in $DG_STATE_DIR" 2
fi

# ---------- 1. builds ----------
phase="stopping image builds"
ledger="$DG_STATE_DIR/builds/builds.tsv"
bootstrap_resources="$(dg_tf_init bootstrap > /dev/null && dg_tf_resources bootstrap)" \
  || dg_die "the bootstrap stage's state can't be read (see $DG_STATE_DIR/bootstrap/init.log)"
if [[ -n "$bootstrap_resources" || -s "$ledger" ]]; then
  ids=()
  if [[ -s "$ledger" ]]; then
    while IFS=$'\t' read -r id _; do [[ -n "$id" ]] && ids+=("$id"); done < "$ledger"
  fi
  # Builds started for this deployment but not recorded (an interrupted submit) are found by their tag.
  errors="$DG_STATE_DIR/builds/list-errors"
  if listed="$(dg_gcloud builds list --project="$project" --region="$region" --ongoing --filter="tags=$name" --format='value(id)' 2> "$errors")"; then
    while IFS= read -r id; do [[ -n "$id" ]] && ids+=("$id"); done <<< "$listed"
  elif grep -qE 'has not been used|is disabled|SERVICE_DISABLED' "$errors"; then
    echo "Cloud Build was never enabled in this project: no builds to stop"
  else
    dg_die "the project's ongoing builds could not be listed, so a running build can't be ruled out: $(head -3 "$errors" | tr '\n' ' ')"
  fi
  if ((${#ids[@]} > 0)); then
    unconfirmed=()
    for id in $(printf '%s\n' ${ids[@]+"${ids[@]}"} | sort -u); do
      [[ "$id" =~ ^[0-9a-f-]{36}$ ]] || continue
      now="$(dg_seconds)"
      deadline=$((now + 300))
      while :; do
        status="$(dg_gcloud builds describe "$id" --project="$project" --region="$region" --format='value(status)' 2> /dev/null || true)"
        case "$status" in
          SUCCESS | FAILURE | INTERNAL_ERROR | TIMEOUT | CANCELLED | EXPIRED)
            echo "build $id: $status"
            break
            ;;
          QUEUED | PENDING | WORKING)
            dg_gcloud builds cancel "$id" --project="$project" --region="$region" > /dev/null 2>&1 || true
            ;;
        esac
        now="$(dg_seconds)"
        if ((now >= deadline)); then
          unconfirmed+=("$id (${status:-unknown})")
          break
        fi
        sleep 10
      done
    done
    ((${#unconfirmed[@]} == 0)) || dg_die "these builds could not be confirmed stopped, so nothing was removed: ${unconfirmed[*]-}"
  fi
fi

# ---------- before removal: what exists ----------
phase="listing what exists"
dg_auth_refresh || true
list_existing

# destroy STAGE: terraform destroy with the stage's recorded variables, retried once; then the state must be empty.
destroy() {
  local stage="$1" attempt listed
  listed="$(dg_tf_resources "$stage")" || dg_die "the $stage stage's state can't be read"
  if [[ -z "$listed" ]]; then
    echo "$stage stage: nothing in its state"
    return 0
  fi
  [[ -s "$DG_STATE_DIR/$stage/terraform.tfvars.json" ]] \
    || dg_die "the $stage stage has resources in its state but its variables file is missing ($DG_STATE_DIR/$stage/terraform.tfvars.json)"
  local removable apis
  removable="$(removable_entries "$listed")"
  apis="$(api_entries "$listed")"
  if [[ -n "$apis" ]]; then
    echo "$stage stage: removing $(count_entries "$removable") resource(s), and dropping $(count_entries "$apis") API enablement(s) from its state (the APIs stay enabled)"
  else
    echo "$stage stage: removing $(count_entries "$removable") resource(s)"
  fi
  for attempt in 1 2; do
    dg_auth_refresh || true
    if dg_tf "$stage" destroy -auto-approve -input=false -no-color -var-file="$DG_STATE_DIR/$stage/terraform.tfvars.json" \
      > "$DG_STATE_DIR/$stage/destroy.log" 2>&1; then
      break
    fi
    tail -25 "$DG_STATE_DIR/$stage/destroy.log" >&2
    if ((attempt == 2)); then
      dg_die "terraform destroy ($stage) failed twice (log: $DG_STATE_DIR/$stage/destroy.log)"
    fi
    echo "terraform destroy ($stage) failed; retrying once in 30 s" >&2
    sleep 30
  done
  local left
  left="$(dg_tf_resources "$stage")" || dg_die "the $stage stage's state can't be read after destroy"
  [[ -z "$left" ]] || dg_die "after destroy, the $stage stage's state still lists: ${left//$'\n'/ }"
  while IFS= read -r address; do [[ -z "$address" ]] || removed+=("$stage: $address"); done <<< "$removable"
  while IFS= read -r address; do [[ -z "$address" ]] || kept_apis+=("$(api_name "$address")"); done <<< "$apis"
}

# ---------- 2. service, then 3. bootstrap ----------
phase="removing the service stage"
dg_tf_init service || dg_die "the service stage could not be initialized (see $DG_STATE_DIR/service/init.log)"
destroy service
phase="removing the bootstrap stage"
destroy bootstrap

# ---------- 4. the final inventory ----------
phase="confirming"
dg_auth_refresh || true
problems=()
# check KIND LISTING-COMMAND…: lists resources named after the deployment; anything listed, or a listing that fails for
# any reason but a disabled API, is a problem.
# Only the listing's standard output counts as resources: gcloud writes notes such as "Listed 0 items." to stderr.
check() {
  local kind="$1" output errors="$DG_STATE_DIR/inventory-errors"
  shift
  if output="$("$@" 2> "$errors")"; then
    [[ -z "$output" ]] || problems+=("$kind remaining: ${output//$'\n'/ }")
  elif grep -qE 'has not been used|is disabled|SERVICE_DISABLED' "$errors"; then
    : # the API was never enabled, so none can exist
  elif [[ "$kind" == "project IAM bindings" ]]; then
    # The deployment grants nothing on the project, so this listing confirms rather than finds; a login that may not
    # read the project's IAM policy is told so, and the teardown doesn't fail on it. The category is then recorded as
    # not inspected, and the confirmation doesn't name it.
    echo "Note: project IAM bindings could not be listed (the deployment grants none): $(head -1 "$errors")" >&2
    not_checked+=("$kind: $(head -1 "$errors")")
    return 0
  else
    problems+=("$kind could not be listed: $(head -2 "$errors" | tr '\n' ' ')")
  fi
  checked+=("$kind")
}
checked=() not_checked=()
inventory check
if ((${#problems[@]} > 0)); then
  printf 'NOT CONFIRMED: %s\n' ${problems[@]+"${problems[@]}"} >&2
  dg_die "the deployment could not be confirmed removed"
fi

# ---------- done: the deployment's state goes; this teardown's record is written and stays ----------
phase="removing the state"
# Every list goes to node as its length then its entries.
node -e '
  const args = process.argv.slice(4), lists = [];
  while (args.length > 0) { const n = Number(args.shift()); lists.push(args.splice(0, n)); }
  const [found, notListed, removed, checked, notChecked, keptApis] = lists;
  const reasons = (entries) => entries.map((e) => ({ kind: e.slice(0, e.indexOf(": ")), reason: e.slice(e.indexOf(": ") + 2) }));
  const record = {
    deployment: process.argv[2], project: process.argv[3], torn_down_at: new Date().toISOString(),
    found_before: found, not_listed_before: reasons(notListed), removed, kept_enabled_apis: keptApis,
    checked_after: checked, not_checked_after: reasons(notChecked), remaining_after: [],
  };
  require("node:fs").writeFileSync(process.argv[1], JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });
' "$DG_STATE_DIR/last-teardown.json" "$name" "$project" \
  "${#found[@]}" ${found[@]+"${found[@]}"} "${#unlisted_before[@]}" ${unlisted_before[@]+"${unlisted_before[@]}"} \
  "${#removed[@]}" ${removed[@]+"${removed[@]}"} "${#checked[@]}" ${checked[@]+"${checked[@]}"} \
  "${#not_checked[@]}" ${not_checked[@]+"${not_checked[@]}"} "${#kept_apis[@]}" ${kept_apis[@]+"${kept_apis[@]}"}
# DEPLOY_OUT wherever the deploy wrote it (recorded with the deployment), if it is this deployment's.
outs=()
for out in "$DG_STATE_DIR/deploy-out.json" ${deploy_out:+"$deploy_out"}; do
  if [[ -f "$out" && "$(dg_json_get "$out" deployment 2> /dev/null)" == "$name" ]]; then rm -f "$out" && outs+=("$out"); fi
done
rm -rf "$DG_STATE_DIR/bootstrap" "$DG_STATE_DIR/service" "$DG_STATE_DIR/builds" "$DG_STATE_DIR/inventory-errors" "$record"
phase="done"

echo
echo "Removed deployment $name:"
if ((${#removed[@]} > 0)); then printf '  %s\n' ${removed[@]+"${removed[@]}"}; else echo "  (nothing had been created)"; fi
for out in ${outs[@]+"${outs[@]}"}; do echo "  DEPLOY_OUT $out"; done
echo "  its state in $DG_STATE_DIR: both stages' Terraform state and logs, the build records, the deployment record"
echo "Confirmed: nothing named $name remains in $project, in what was listed:"
if ((${#checked[@]} > 0)); then printf '  %s\n' ${checked[@]+"${checked[@]}"}; else echo "  nothing"; fi
if ((${#not_checked[@]} > 0)); then
  echo "Not inspected (recorded in $DG_STATE_DIR/last-teardown.json; this teardown doesn't confirm them):"
  for entry in ${not_checked[@]+"${not_checked[@]}"}; do echo "  ${entry%%: *}: could not be listed: ${entry#*: }"; done
fi
if ((${#kept_apis[@]} > 0)); then
  echo "Kept on purpose: the enabled APIs. These stay enabled in $project; only their entries in the state are gone:"
  printf '  %s\n' ${kept_apis[@]+"${kept_apis[@]}"}
else
  echo "Kept on purpose: the enabled APIs (the state listed none; any the deployment enabled stays enabled)."
fi
echo "Kept by Google Cloud as history, not deployed: build records, logs in Cloud Logging, and the deleted service"
echo "accounts' 30-day undelete window."
# What is still in STATE_DIR: this teardown's record, and anything that was never the deployment's state.
echo "Left in $DG_STATE_DIR, yours to remove when you no longer need them:"
for entry in "$DG_STATE_DIR"/* "$DG_STATE_DIR"/.[!.]*; do
  [[ -e "$entry" || -L "$entry" ]] || continue
  case "${entry##*/}" in
    .lock | .lock.*) ;; # this command's own lock, released as it exits
    last-teardown.json) echo "  last-teardown.json: this teardown's record (the deployment's name, the project, what was found, removed and confirmed)" ;;
    live-out) echo "  live-out/: the live tests' reports (they name the agent, the endpoint address and the deployment)" ;;
    *) echo "  ${entry##*/}" ;;
  esac
done
