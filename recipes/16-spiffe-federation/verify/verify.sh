#!/usr/bin/env bash
# The three acts, against a fresh `make bootstrap` (the Makefile runs it first).
#
#   make verify   every check must pass; exits nonzero on any miss
#   make run      the same acts to watch; failed checks are reported but not fatal (ASSERT=0)
#
# Two host processes play the DNSid roles, started here and stopped when this script exits:
#   Acme's federation controller    env -i: verifies with the public inputs in its policy (DNS server,
#                                   TLS root, pinned entity key, log policy); needs no DNSid credentials
#   Rackloria's binding publisher   dnsid local run <signer>: the signer's identity and keys, with the
#                                   registry API key removed from its environment (env -u DNSID_API_KEY)
# Both run as your OS user, so this is credential minimization, not isolation (see the README).
#
# Act 3 permanently revokes the signer. Nothing re-issues it; run `make bootstrap` to start over.
# shellcheck disable=SC2329  # some functions are called only through trap or wait_for
set -euo pipefail
set -m   # each background process gets its own process group, so cleanup also stops its children
# shellcheck source=scripts/lib.sh
. "$(dirname "$0")/../scripts/lib.sh"
[ -s "$OUT/policy.toml" ] || die "no policy: run make bootstrap first"

ASSERT=${ASSERT:-1}
FAILED=0
GROUPS_TO_STOP=""
stop_processes() {
  local rc=$? g f
  for g in $GROUPS_TO_STOP; do kill -TERM -- "-$g" 2>/dev/null || true; done
  for g in $GROUPS_TO_STOP; do wait "$g" 2>/dev/null || true; done
  if [ "$rc" != 0 ]; then   # the host processes' logs, for a failed run (CI dumps the containers' logs)
    for f in "$OUT/controller.log" "$OUT/publisher.log"; do
      [ -f "$f" ] && { say "--- tail ${f#"$R"/}"; tail -n 40 "$f"; }
    done
  fi
}
trap stop_processes EXIT
trap 'exit 130' INT TERM

pass() { printf '  PASS %s\n' "$1"; }
fail() { printf '  FAIL %s\n' "$1"; FAILED=$((FAILED + 1)); }
expect() { # expect DESCRIPTION ACTUAL EXPECTED
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (got: $2)"; fi
}
act() { printf '\n%s\n%s\n' "$*" "------------------------------------------------------------------------------"; }
now() { "$PY" -I -c 'import time; print(f"{time.time():.1f}")'; }
since() { "$PY" -I -c 'import sys, time; print(f"{time.time() - float(sys.argv[1]):.1f}")' "$1"; }

# --- what the acts observe
controller() { curl -sf --max-time 3 "http://127.0.0.1:$CONTROLLER_PORT/status"; }
decision() { controller | json '" ".join((d["last"]["decision"], d["last"]["action"], d["last"]["reason"])) if d["last"] else "none"'; }
evidence() { controller | json "d['last']['evidence'].get('$1')"; }
probe() { curl -sf --max-time 20 -X POST "http://127.0.0.1:$PURCHASING_PORT/probe"; }
# result TARGET KIND : "ok" or "failed at LAYER" for purchasing's latest probe of inventory|supplier
result() { printf '%s' "$P" | json "'ok' if (r := d['results']['$1']['$2'])['ok'] else 'failed at ' + r.get('layer', '?')"; }
reused() { printf '%s' "$P" | json "d['results']['supplier']['held_connection'].get('reused')"; }
supplier_new_is() { P=$(probe) && [ "$(result supplier new_handshake)" = "$1" ]; }
acme_bundle() { # present | absent | error, from Acme's SPIRE server itself
  local err
  if err=$(spire acme bundle list -id spiffe://rackloria.test -format spiffe 2>&1 >/dev/null); then echo present
  elif [ "$err" = "Error: rpc error: code = NotFound desc = bundle not found" ]; then echo absent
  else echo "error: $err"; fi
}
purchasing_federates() {
  spire acme entry show -spiffeID spiffe://acme.test/purchasing -output json |
    json "'rackloria.test' in (d['entries'][0].get('federates_with') or [])"
}
registry_state() { # the signer's live status document, found through its _dnsid record (su=)
  local su
  su=$(dig @127.0.0.1 -p "$DNSID_LOCAL_DNS_PORT" "_dnsid.$SIGNER" TXT +short |
       PYTHONPATH="$R/scripts" "$PY" -c 'import sys, pin; print(pin.parse_record(sys.stdin.read())["su"])')
  curl -sf --max-time 5 --resolve "$(echo "$su" | cut -d/ -f3):443:127.0.0.1" --cacert "$CA" "$su" | json 'd["state"]'
}
env_names() { # the variable NAMES (never values) in a running process's environment
  if [ -r "/proc/$1/environ" ]; then tr '\0' '\n' < "/proc/$1/environ"; else ps -E -ww -o command= -p "$1" | tr ' ' '\n'; fi |
    sed -n 's/^\([A-Z_][A-Z0-9_]*\)=.*/\1/p' | sort -u | tr '\n' ' '
}
decided_after() { [ "$(controller | json 'd["last"]["at"]')" != "$1" ]; }   # a newer cycle has finished
await_decision() { # await_decision PATTERN SECONDS : poll the controller until its decision matches
  local i=0 d
  while [ "$i" -lt $(($2 * 2)) ]; do
    d=$(decision 2>/dev/null || echo none)
    # shellcheck disable=SC2254  # $1 is a glob pattern on purpose
    case $d in $1) echo "$d"; return 0 ;; esac
    sleep 0.5; i=$((i + 1))
  done
  echo "$d"; return 1
}

CA=$(dnsid local env --state "$DNSID_STATE" --format json | json 'd["DNSID_CA_BUNDLE"]')
PINS=$(cat "$OUT/trust/pins.json")

# ------------------------------------------------------------------ Act 1
act "Act 1 - Acme runs SPIFFE internally; Rackloria is not trusted"
env -i PATH="$PATH" HOME="$HOME" ${DOCKER_HOST:+"DOCKER_HOST=$DOCKER_HOST"} PYTHONPATH="$R/src" \
  "$PY" -m dnsidfed.controller --policy "$OUT/policy.toml" --port "$CONTROLLER_PORT" \
  --spire-cmd "'$R/scripts/spire-server.sh' acme" > "$OUT/controller.log" 2>&1 &
CONTROLLER_PID=$!
GROUPS_TO_STOP="$CONTROLLER_PID"
say "  Acme's controller started (pid $CONTROLLER_PID; log .state/controller.log)"
D=$(await_decision 'DENY *' 30) || true
say "  controller decision: $D"
expect "no federation: Rackloria publishes no binding, so the controller does not allow" "$D" "DENY NONE BINDING_UNAVAILABLE"
expect "Acme's SPIRE holds no rackloria.test bundle" "$(acme_bundle)" absent
P=$(probe) || die "purchasing probe failed"
expect "Acme internal mTLS: purchasing -> inventory succeeds" "$(result inventory new_handshake)" ok
expect "cross-domain: purchasing -> Rackloria's supplier fails at the SPIFFE layer" "$(result supplier new_handshake)" "failed at SPIFFE"

# ------------------------------------------------------------------ Act 2
act "Act 2 - Rackloria publishes a signed federation binding; Acme verifies it and federates"
t2=$(now)
dnsid local run --state "$DNSID_STATE" --port "$PUBLISHER_PORT" "$SIGNER" -- \
  env -u DNSID_API_KEY PYTHONPATH="$R/src" BINDING_TRUST_DOMAIN=rackloria.test \
  BINDING_ENDPOINT_URL="https://127.0.0.1:$BUNDLE_ENDPOINT_PORT" \
  BINDING_ENDPOINT_SPIFFE_ID=spiffe://rackloria.test/spire/server \
  "$PY" -m dnsidfed.publisher --spire-cmd "'$R/scripts/spire-server.sh' rackloria" > "$OUT/publisher.log" 2>&1 &
PUBLISHER_GROUP=$!
GROUPS_TO_STOP="$CONTROLLER_PID $PUBLISHER_GROUP"
say "  Rackloria's publisher started under dnsid local run (log .state/publisher.log)"
wait_for 30 "the publisher's first signature" sh -c "curl -sf http://127.0.0.1:$PUBLISHER_PORT/binding.jws" ||
  fail "the publisher did not sign a binding"
D=$(await_decision 'ALLOW *' 60) || true
say "  controller decision: $D ($(since "$t2") s after the publisher started)"
expect "the controller ALLOWs and installs Rackloria's bundle" "$D" "ALLOW INSTALLED OK"
expect "[DNSid] binding signed by the verified identity $SIGNER" "$(evidence signer)" "$SIGNER"
expect "[DNSid] the signer is governed by the pinned organization rackloria.test" "$(evidence governance_id)" "$GOVERNANCE"
expect "[DNSid] the record-signing entity key matches Acme's pin" \
  "$(printf '%s' "$PINS" | json "'$(evidence entity_key_thumbprint)' in d")" True
expect "[DNSid] the registry reports the signer ACTIVE (asked live this cycle)" "$(evidence registry_state)" ACTIVE
expect "[C2SP] the transparency log shows the signer ACTIVE" "$(evidence logged_state)" ACTIVE
expect "[C2SP] the witness-cosigned checkpoint is fresh (<= 300 s)" \
  "$(controller | json '-60 <= d["last"]["evidence"]["evidence_age_s"] <= 300')" True
expect "Acme's SPIRE holds the rackloria.test bundle" "$(acme_bundle)" present
expect "purchasing's entry (the policy's federated_entries) federates with rackloria.test" "$(purchasing_federates)" True
if wait_for 60 "the SPIRE agent to deliver the bundle" supplier_new_is ok; then :; fi
say "  first successful cross-domain handshake $(since "$t2") s after the publisher started"
P=$(probe) || die "purchasing probe failed"
expect "cross-domain: purchasing -> supplier succeeds (SPIFFE mTLS across trust domains)" "$(result supplier new_handshake)" ok
expect "[AuthZ] the supplier's own allow-list admitted spiffe://acme.test/purchasing" \
  "$(curl -sf "http://127.0.0.1:$SUPPLIER_PORT/status" | json 'd["authz"]["last"]')" "allow spiffe://acme.test/purchasing"
# A long-lived connection, opened now, shows in Act 3 what withdrawal does to established sessions.
curl -sf -X POST "http://127.0.0.1:$PURCHASING_PORT/held/reset" >/dev/null
probe >/dev/null || die "purchasing probe failed"
P=$(probe) || die "purchasing probe failed"
expect "a long-lived TLS connection to the supplier is open and being reused" "$(result supplier held_connection)/$(reused)" "ok/True"
# The launch mechanisms, checked on the running processes (variable names only, never values).
# pgrep exits 1 when nothing matches (reported as a FAIL below) and 2 or more when it cannot search (stop).
pid_rc=0
publisher_pid=$(pgrep -g "$PUBLISHER_GROUP" -f "^$PY -m dnsidfed.publisher") || pid_rc=$?
[ "$pid_rc" -le 1 ] || die "pgrep could not search for the publisher process (exit $pid_rc)"
publisher_env=""
if [ -n "$publisher_pid" ]; then publisher_env=$(env_names "$(echo "$publisher_pid" | head -1)" || true); fi
controller_env=$(env_names "$CONTROLLER_PID" || true)
# A "has no X" check on an environment that could not be read would pass vacuously, so each one runs only
# after PATH (which both processes are given) was found in that environment.
has() { case " $1 " in *" $2 "*) return 0 ;; esac; return 1; }   # has NAMES NAME
readable() { if has "$1" PATH; then echo yes; else echo no; fi; }
expect "the publisher process is found and its environment is readable" "$(readable "$publisher_env")" yes
expect "the controller's environment is readable" "$(readable "$controller_env")" yes
if [ "$(readable "$publisher_env")" = yes ]; then
  identity=no
  if has "$publisher_env" DNSID_CONFIG_DIR && has "$publisher_env" DNSID_DOMAIN; then identity=yes; fi
  expect "publisher's environment names its signing identity (DNSID_CONFIG_DIR, DNSID_DOMAIN)" "$identity" yes
  expect "publisher's environment has no registry API key (DNSID_API_KEY)" "$(echo " $publisher_env" | grep -c ' DNSID_API_KEY ' || true)" 0
fi
if [ "$(readable "$controller_env")" = yes ]; then
  expect "controller's environment has no DNSID_* variables (no signing or registry credentials)" \
    "$(echo " $controller_env" | grep -c ' DNSID_' || true)" 0
fi

# ------------------------------------------------------------------ Act 3
act "Act 3 - Rackloria's federation signer is revoked; Acme withdraws trust on its own"
t3=$(now)
# Revocation is Rackloria's administrative action, so it uses the registry API key (not the publisher).
(eval "$(dnsid local env --state "$DNSID_STATE" "$SIGNER")" &&
  dnsid revoke --domain "$SIGNER" --reason owner_request --yes) > "$OUT/revoke.log" 2>&1 || die "revocation failed (.state/revoke.log)"
expect "the registry reports $SIGNER REVOKED" "$(registry_state)" REVOKED
say "  revoked at +0.0 s; registry REVOKED confirmed at +$(since "$t3") s"
D=$(await_decision 'DENY *' 60) || true
say "  controller decision: $D (+$(since "$t3") s)"
say "  why verification failed: $(controller | json 'd["last"]["detail"][:150]')"
expect "the controller's verification of the binding now fails (DENY)" "${D%% *}" DENY
expect "the controller withdraws Acme's trust in rackloria.test (SPIRE confirmed the delete)" "$(echo "$D" | cut -d' ' -f2)" WITHDRAWN
expect "Acme's SPIRE no longer holds the rackloria.test bundle" "$(acme_bundle)" absent
expect "purchasing no longer federates with rackloria.test" "$(purchasing_federates)" False
if wait_for 60 "the SPIRE agent to drop the bundle" supplier_new_is "failed at SPIFFE"; then :; fi
say "  first refused cross-domain handshake at +$(since "$t3") s"
P=$(probe) || die "purchasing probe failed"
expect "new cross-domain connections fail at the SPIFFE layer" "$(result supplier new_handshake)" "failed at SPIFFE"
expect "the connection opened in Act 2 survives withdrawal (same TLS session, still serving)" \
  "$(result supplier held_connection)/$(reused)" "ok/True"
expect "Acme internal mTLS still succeeds" "$(result inventory new_handshake)" ok
say "      Withdrawal stops NEW handshakes. Trust is checked when a connection is made; DNSid does not"
say "      end established TLS sessions. Closing them is the application's own connection policy."
curl -sf -X POST "http://127.0.0.1:$PURCHASING_PORT/held/reset" >/dev/null
P=$(probe) || die "purchasing probe failed"
expect "control: once that connection is closed, reconnecting fails at the SPIFFE layer" \
  "$(result supplier held_connection)" "failed at SPIFFE"
wait_for 30 "another controller cycle" decided_after "$(controller | json 'd["last"]["at"]')" || true
expect "the revoked signer is not replaced: the controller still denies" "$(decision | cut -d' ' -f1-2)" "DENY NONE"
expect "the registry still reports $SIGNER REVOKED" "$(registry_state)" REVOKED

say ""
if [ "$FAILED" -eq 0 ]; then say "All checks passed."; exit 0; fi
say "$FAILED check(s) failed. Logs: .state/controller.log, .state/publisher.log"
[ "$ASSERT" = 1 ] && exit 1
exit 0
