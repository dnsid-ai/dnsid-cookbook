#!/usr/bin/env bash
# make bootstrap: a fresh, one-shot setup for the three acts.
#
# Every run starts over. It removes this recipe's own previous resources (its Compose project, its
# DNSid Local instance in .dnsid-local/, and .state/), then builds everything again and issues a NEW
# federation signer for Rackloria. This deliberate reset is the only place a signer is ever issued:
# once Act 3 revokes it, nothing replaces it until you run bootstrap again.
#
# Nothing outside this recipe is changed. If another checkout owns the Compose project, bootstrap stops
# before changing anything. Port conflicts are checked after the reset, so they stop the setup but not the
# reset of this recipe's own previous run.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "$0")/lib.sh"
t0=$(date +%s)

step "preflight: tools, conflicting resources and ports"
for tool in docker dnsid uv dig curl; do command -v "$tool" >/dev/null || die "$tool is required"; done
docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable"
check_project_owner
reset_recipe
ok "previous recipe-local state removed (Compose project $PROJECT, .dnsid-local/, .state/)"
for port in $RECIPE_PORTS; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    die "port $port is in use outside this recipe (containers: $(docker ps --filter "publish=$port" \
      --format '{{.Names}}' | tr '\n' ' ')). Stop it and run make bootstrap again."
  fi
done
ok "ports free: $RECIPE_PORTS"

step "DNSid Local: this recipe's own local registry (.dnsid-local/)"
mkdir -p "$DNSID_STATE"
printf '%s\n' 'zone: test' 'defaults:' "  registryUrl: http://localhost:$DNSID_LOCAL_REGISTRY_PORT" \
  "  proxyPort: \"$DNSID_LOCAL_PROXY_PORT\"" 'agents: {}' > "$DNSID_STATE/config.yml"
out=$(dnsid local up --zone test --state "$DNSID_STATE" 2>&1) || { say "$out"; die "dnsid local up failed"; }
ok "local registry up (registry :$DNSID_LOCAL_REGISTRY_PORT, DNS :$DNSID_LOCAL_DNS_PORT, HTTPS proxy :443)"
(cd "$R" && uv sync --frozen -q) || die "uv sync failed"
ok "Python environment (.venv) matches uv.lock"

step "SPIRE: two independent trust domains, acme.test and rackloria.test"
mkdir -p "$OUT/acme/bootstrap" "$OUT/rackloria/bootstrap"
(umask 077 && : > "$OUT/compose.env")
dc build -q || die "image build failed"
dc up -d --wait acme-server rackloria-server || die "SPIRE servers did not become healthy"
for org in acme rackloria; do
  spire "$org" bundle show > "$OUT/$org/bootstrap/bundle.crt"   # each agent trusts only its own server
done
# Rackloria -> Acme trust is ordinary SPIFFE federation, deliberately NOT gated by DNSid in this recipe.
spire acme bundle show -format spiffe | spire rackloria bundle set -format spiffe -id spiffe://acme.test >/dev/null
for org in acme rackloria; do
  token=$(spire "$org" token generate -spiffeID "spiffe://$org.test/node/agent" -ttl 600 | awk '{print $2}')
  [ -n "$token" ] || die "join token generation failed ($org)"
  echo "$(echo "$org" | tr '[:lower:]' '[:upper:]')_JOIN_TOKEN=$token" >> "$OUT/compose.env"
done
dc up -d --wait acme-agent rackloria-agent || die "SPIRE agents did not become healthy"
ok "servers and agents healthy (join-token attestation)"
spire acme entry create -parentID spiffe://acme.test/node/agent -spiffeID spiffe://acme.test/inventory \
  -selector unix:uid:10002 >/dev/null
spire acme entry create -parentID spiffe://acme.test/node/agent -spiffeID spiffe://acme.test/purchasing \
  -selector unix:uid:10001 >/dev/null
spire rackloria entry create -parentID spiffe://rackloria.test/node/agent \
  -spiffeID spiffe://rackloria.test/supplier-api -selector unix:uid:10003 -federatesWith spiffe://acme.test >/dev/null
ok "workload entries: acme.test/inventory, acme.test/purchasing, rackloria.test/supplier-api"
dc up -d --wait acme-inventory rackloria-supplier-api acme-purchasing || die "workloads did not become healthy"
wait_for 60 "purchasing's SVID" sh -c "curl -sf http://127.0.0.1:$PURCHASING_PORT/status | grep -q spiffe://acme.test/purchasing" \
  || die "purchasing did not receive its SVID"
ok "workloads up; purchasing holds spiffe://acme.test/purchasing"

step "Rackloria's federation signer: a fresh DNSid identity, $SIGNER"
dnsid local agent ensure "$SIGNER" --state "$DNSID_STATE" --upstream "http://localhost:$PUBLISHER_PORT" -- \
  dnsid log issue --domain "$SIGNER" > "$OUT/signer-issue.log" 2>&1 || die "issuing $SIGNER failed (.state/signer-issue.log)"
ok "issued; its _dnsid record, keys and log entry are published by the local registry"

step "Acme's trust inputs, from public sources only"
public=$(dnsid local env --state "$DNSID_STATE" --format json) || die "dnsid local env failed"
dns=$(printf '%s' "$public" | json 'd["DNSID_DNS_SERVER"]')
ca=$(printf '%s' "$public" | json 'd["DNSID_CA_BUNDLE"]')
log_policy_url=$(printf '%s' "$public" | json 'd["DNSID_LOG_POLICY_URL"]')
[ "${dns##*:}" = "$DNSID_LOCAL_DNS_PORT" ] || die "dnsid local env reports DNS at $dns, not this recipe's port $DNSID_LOCAL_DNS_PORT"
# pin.py waits until the signer's _dnsid record is fully published, then pins Rackloria's entity key and
# captures the C2SP log policy from DNSID_LOG_POLICY_URL. It sees only these three public values.
env -i PATH="$PATH" HOME="$HOME" DNSID_DNS_SERVER="$dns" DNSID_CA_BUNDLE="$ca" DNSID_LOG_POLICY_URL="$log_policy_url" \
  "$PY" "$R/scripts/pin.py" "$SIGNER" "$GOVERNANCE" "$OUT/trust" | sed 's/^/  ok   /' || die "trust capture failed"

step "Acme's federation policy (.state/policy.toml)"
sed -e "s|__PINS__|$(tr -d '\n' < "$OUT/trust/pins.json")|" -e "s|__DNS__|$dns|" \
  -e "s|__LOG_POLICY__|$OUT/trust/log-policy.txt|" -e "s|__CA_BUNDLE__|$ca|" \
  "$R/config/federation-policy.template.toml" > "$OUT/policy.toml"
PYTHONPATH="$R/src" "$PY" -c 'import sys; from dnsidfed.policy import load_policy; load_policy(sys.argv[1])' \
  "$OUT/policy.toml" || die "the rendered policy does not load"
ok "rendered and loaded: trust_domain rackloria.test, governance rackloria.test, signer $SIGNER"

step "bootstrap complete in $(( $(date +%s) - t0 )) s. Next: make run (watch) or make verify (assert)."
