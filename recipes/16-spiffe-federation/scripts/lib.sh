# Shared settings and helpers for bootstrap.sh, verify.sh and clean.sh. Sourced, not executed (bash 3.2+).
# shellcheck shell=bash disable=SC2034  # the settings below are used by the scripts that source this file

R=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)   # the recipe directory
OUT="$R/.state"                    # everything bootstrap writes (policy, pins, logs); removed by every reset
DNSID_STATE="$R/.dnsid-local"      # this recipe's OWN DNSid Local instance, never ~/.dnsid-local
PROJECT=recipe16-spiffe            # this recipe's Compose project: SPIRE and the example workloads
PY="$R/.venv/bin/python"

SIGNER=spire-fed.rackloria.test    # Rackloria's DNSid identity that signs the federation binding
GOVERNANCE=rackloria.test          # Rackloria's organization (the signer's governance ID, gi=)

# Host ports (127.0.0.1). DNSid Local's HTTPS proxy must be 443: the local registry writes its port into
# every published URL and into the transparency-log origin.
export DNSID_LOCAL_REGISTRY_PORT=7965 DNSID_LOCAL_DNS_PORT=7963 DNSID_LOCAL_PROXY_PORT=443
PURCHASING_PORT=18080 INVENTORY_PORT=18081 SUPPLIER_PORT=18082
CONTROLLER_PORT=18085 PUBLISHER_PORT=18090 BUNDLE_ENDPOINT_PORT=18443
RECIPE_PORTS="443 7965 7963 18080 18081 18082 18085 18090 18443"   # all of the above

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '  ok   %s\n' "$*"; }
die()  { printf 'ERROR %s\n' "$*" >&2; exit 1; }

# docker compose, scoped to this recipe's project only. compose.env holds the SPIRE agents' join tokens.
dc() {
  if [ -f "$OUT/compose.env" ]; then
    docker compose --progress quiet -p "$PROJECT" --project-directory "$R" -f "$R/compose.yaml" \
      --env-file "$OUT/compose.env" "$@"
  else
    docker compose --progress quiet -p "$PROJECT" --project-directory "$R" -f "$R/compose.yaml" "$@"
  fi
}

# spire ORG ARGS... : the SPIRE server CLI of acme or rackloria, on its admin socket (scripts/spire-server.sh).
spire() {
  local org=$1
  shift
  "$R/scripts/spire-server.sh" "$org" "$@" -socketPath /run/spire/server/api.sock
}

# json EXPR : evaluate a Python expression over the JSON document on stdin (bound to d) and print it.
json() { "$PY" -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }

# wait_for SECONDS DESCRIPTION CMD... : run CMD once a second until it succeeds; fail after SECONDS.
wait_for() {
  local limit=$1 what=$2 i=0
  shift 2
  until "$@" >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt "$limit" ] || { say "  timed out after ${limit}s waiting for $what"; return 1; }
    sleep 1
  done
}

# Refuse to touch a recipe16-spiffe project that another checkout created: the project name is fixed, so a
# second checkout of this recipe would otherwise share (and reset) the first one's containers and volumes.
check_project_owner() {
  local dirs
  dirs=$(docker ps -a --filter "label=com.docker.compose.project=$PROJECT" \
           --format '{{.Label "com.docker.compose.project.working_dir"}}' | sort -u)
  [ -z "$dirs" ] || [ "$dirs" = "$R" ] ||
    die "Compose project $PROJECT belongs to another checkout ($dirs); nothing was changed. Run make clean there first."
}

# Remove only this recipe's own runtime resources: its Compose project (containers, volumes, network), its
# own DNSid Local instance (selected by --state) and .state/. Images are kept; `make clean` removes them.
reset_recipe() {
  check_project_owner
  dc down --volumes --remove-orphans --timeout 5 >/dev/null 2>&1 || die "docker compose down ($PROJECT) failed"
  if [ -d "$DNSID_STATE" ]; then
    out=$(dnsid local reset --hard --state "$DNSID_STATE" 2>&1) || { say "$out"; die "dnsid local reset (recipe state) failed"; }
  fi
  rm -rf "$OUT"
}
