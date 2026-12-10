// scripts/deploy.sh and scripts/teardown.sh with stand-ins for terraform, the Fastly CLI and curl on the PATH (each
// records how it was called), and a local HTTPS server standing in for the deployed verifier. Checks the order of the
// steps, that the two secrets and the Fastly token reach the CLI and curl on stdin and never on a command line, what
// DEPLOY_OUT holds, the account prerequisite check (a deployment that doesn't pass it is torn down), that a re-run never
// touches an existing deployment without --update, an update keeps the deployed trust, a failed --update tears nothing
// down and leaves a true record, a trust list the verifier would refuse stops it first, the dry runs, teardown's refusal
// of a state holding what this recipe didn't make, teardown's inventory check, and how the performance tests' test-only builds are selected (never as the published package).
// Fastly itself is exercised by the live run.
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import https from "node:https";
import path from "node:path";
import tls from "node:tls";
import { promisify } from "node:util";

import { freePort, makeCertificates, root, tempDir } from "../lib/test-helpers.mjs";

const run = promisify(execFile);
const PIN = `${"B".repeat(42)}A`;
const build = args => run(process.execPath, [path.join(root, "scripts/build.mjs"), ...args], { cwd: root, timeout: 300_000 });
const ctx = {};
// The hash the stand-in apply records for the verifier package it was given: it differs from build to build.
const packageHash = () => createHash("sha256").update(readFileSync(path.join(root, "pkg/dnsid-edge.tar.gz"))).digest("hex");

function stub(file, body) {
  writeFileSync(file, `#!/usr/bin/env bash\n${body}\n`);
  chmodSync(file, 0o755);
}

before(async () => {
  const dir = tempDir();
  const bin = path.join(dir, "bin");
  mkdirSync(bin);
  const log = path.join(dir, "calls.log");
  const { caFile, leaves } = makeCertificates(dir, ["edge.test", "bank.test"]);
  const port = await freePort();
  ctx.selfcheck = "pass";
  ctx.bankSeen = new Map();
  const bankContext = tls.createSecureContext(leaves["bank.test"]);
  // The fake Fastly the stand-in terraform and API keep (fastly.json): each service's versions, the active and the
  // staged one, and each policy slot's entries. A request to ::1, the staging address the fake API gives, is answered
  // by the staged version; any other by the active one. A version in ctx.broken allows everything.
  const fastlyFile = path.join(dir, "fastly.json");
  const fastly = () => (existsSync(fastlyFile) ? JSON.parse(readFileSync(fastlyFile, "utf8")) : null);
  const seen = (id, entry) => ctx.bankSeen.set(id, { ...ctx.bankSeen.get(id), ...entry });
  // Demo Bank says its active version, as the deployed one does (X-Demo-Bank-Service-Version).
  const bankVersion = () => (fastly()?.services["svc-2"].active ? { "x-demo-bank-service-version": String(fastly().services["svc-2"].active) } : {});
  ctx.broken = [];
  ctx.server = https.createServer({ ...leaves["edge.test"], SNICallback: (name, cb) => cb(null, name === "bank.test" ? bankContext : undefined) }, (req, res) => {
    const staging = req.socket.localAddress === "::1";
    if (req.url === "/__dnsid/selfcheck") {
      const stored = existsSync(path.join(dir, "secret-evidence_token")) ? readFileSync(path.join(dir, "secret-evidence_token"), "utf8") : null;
      // "token-late": as Fastly's edge after a secret is rewritten, the token just written is refused for a while
      // (ctx.tokenLate more requests), then accepted; "token-never": it never is.
      const notYet = ctx.selfcheck === "token-never" || (ctx.selfcheck === "token-late" && ctx.tokenLate-- > 0);
      if (!stored || req.headers["x-dnsid-selfcheck-token"] !== stored || notYet) {
        res.writeHead(403, { "content-type": "application/json", "x-dnsid-decision": "deny", "x-dnsid-reason": "no_route" }).end('{"denied_by":"dnsid-edge","reason":"no_route"}');
        return;
      }
      if (ctx.selfcheck === "platform-503") return res.writeHead(503).end("Service Unavailable");
      const mode = ctx.selfcheck === "token-late" ? "pass" : ctx.selfcheck;
      const parts = { pass: ["ok", "ok"], "no-dynamic": ["unavailable", "failed"], trial: ["ok", "limited"], inconclusive: ["failed", "ok"] }[mode];
      const result = mode === "pass" ? "pass" : mode === "inconclusive" ? "inconclusive" : "fail";
      res.writeHead(200, { "content-type": "application/json", "x-dnsid-selfcheck": result });
      res.end(JSON.stringify({ dynamic_backends: parts[0], backend_requests: parts[1], made: 12, needed: 12, detail: [], result, elapsed_ms: 300 }));
      return;
    }
    // Demo Bank, by Host: its refusal without the origin secret, recorded, and the records behind the evidence token.
    if (req.headers.host === `bank.test:${port}`) {
      const url = new URL(req.url, "https://bank.test");
      if (url.pathname === "/__evidence") {
        const stored = existsSync(path.join(dir, "secret-evidence_token")) ? readFileSync(path.join(dir, "secret-evidence_token"), "utf8") : null;
        if (!stored || req.headers["x-evidence-token"] !== stored) return res.writeHead(403).end('{"denied_by":"demo-bank","reason":"evidence_token_invalid"}');
        const id = url.searchParams.get("test_id");
        const { ingress = null, access = null } = ctx.bankSeen.get(id) ?? {};
        return res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ test_id: id, ingress, access }));
      }
      if (staging && ctx.bankFailsOpen) return res.writeHead(200, { "content-type": "application/json" }).end("{}");
      seen(req.headers["x-test-id"], { ingress: { secret_valid: false } });
      return res.writeHead(403, { "content-type": "application/json", ...bankVersion() }).end(JSON.stringify({ denied_by: "demo-bank", reason: req.headers["x-origin-auth"] ? "origin_secret_invalid" : "origin_secret_missing" }));
    }
    const world = fastly();
    const version = world && (staging ? world.services["svc-1"].staging : world.services["svc-1"].active);
    const policy = version ? world.items[world.services["svc-1"].versions[version].links.dnsid_edge_config] : null;
    const head = { "content-type": "application/json", "x-dnsid-backend-requests": "9", "x-dnsid-dynamic-backends": "4", "x-dnsid-elapsed-ms": "800", ...(version ? { "x-dnsid-service-version": String(version) } : {}) };
    if (world && !version) return res.writeHead(503).end("no version serves here");
    if (ctx.broken.includes(version)) return res.writeHead(200, head).end("{}");
    const claim = /keyid="([^"#]+)#/.exec(req.headers["signature-input"] ?? "")?.[1];
    // The sandbox governance, unpinned or pinned to the key it has (PIN).
    const trusted = policy?.["trusted.accounts"].split(",").some(e => e === "dnsid-sandbox.io" || e === `dnsid-sandbox.io#${PIN}`);
    if (req.headers.host === `edge.test:${port}` && req.url === "/accounts" && claim === "agent.test" && trusted) {
      const account = `acct-${createHash("sha256").update("agent.test").digest("hex").slice(0, 12)}`;
      seen(req.headers["x-test-id"], { ingress: { secret_valid: true, verified_domain: "agent.test" }, access: { account_id: account, verified_domain: "agent.test" } });
      return res.writeHead(200, { ...head, ...bankVersion(), "x-dnsid-decision": "allow" }).end(JSON.stringify({ accounts: [{ account_id: account }], seen: { verified_domain: "agent.test", governance: "dnsid-sandbox.io" } }));
    }
    const reason = req.headers.host !== `edge.test:${port}` ? "wrong_host" : req.url === "/admin" && !ctx.misrouted ? "no_route"
      : claim === "agent.test" && policy ? "untrusted_governance" : req.headers.signature ? "key_not_found" : "unsigned";
    res.writeHead(403, { ...head, "x-dnsid-decision": "deny", "x-dnsid-reason": reason });
    res.end(JSON.stringify({ denied_by: "dnsid-edge", reason }));
  });
  await new Promise(r => ctx.server.listen(port, "::", r));
  const outputs = {
    suffix: "a1b2c3d4", endpoint: `https://edge.test:${port}`, edge_host: "edge.test", origin_endpoint: `https://bank.test:${port}`,
    origin_host: "bank.test", secret_store_id: "store-123", config_store_id: "cfg-1", verifier_service_id: "svc-1", demo_bank_service_id: "svc-2"
  };

  // A saved plan holds the variables it was made with (a -var-file's too); `show -json` reports each policy slot's
  // entries from the state to the plan; an apply of it leaves a state with what infra/main.tf makes, named with the
  // suffix, and the policy and the package it applied, which `terraform output -json` then reports. The apply also
  // keeps the fake Fastly (fastly.json): a new draft of the verifier when its bundle or its policy slot changed, of
  // Demo Bank when its bundle did (or FAKE_BANK_NEW), never activating anything, and each slot's entries.
  writeFileSync(path.join(dir, "tf.mjs"), `import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
const [command, file, statefile, ...vars] = process.argv.slice(2);
const v = Object.fromEntries(vars.map(a => [a.slice(0, a.indexOf("=")), a.slice(a.indexOf("=") + 1)]));
if (v["var-file"]) Object.assign(v, JSON.parse(readFileSync(v["var-file"], "utf8")));
const read = f => (existsSync(f) && readFileSync(f, "utf8") ? JSON.parse(readFileSync(f, "utf8")) : null);
const state = read(statefile);
// Before: as a plan refreshes it, from Fastly (the fake's items), where there are any.
const fastlyItems = read(${JSON.stringify(path.join(dir, "fastly.json"))})?.items;
const entriesOf = name => fastlyItems?.[name === "policy" ? "cfg-1" : "cfg-2"] ?? state?.resources.find(r => r.type === "fastly_configstore_entries" && r.name === name)?.instances[0].attributes.entries ?? null;
const planned = p => ({ host: "edge.test", origin_host: "bank.test", routes: "accounts,internal", "trusted.accounts": (p.trusted_governance ?? "dnsid-sandbox.io").replaceAll(" ", ""),
  "trusted.internal": p.restricted_governance ?? process.env.TF_VAR_restricted_governance ?? "restricted.dnsid-edge.invalid" });
const slotOf = p => p.policy_slot ?? "a";
const slots = p => ({ a: slotOf(p) === "a" || !p.kept_policy ? planned(p) : p.kept_policy, b: slotOf(p) === "b" || !p.kept_policy ? planned(p) : p.kept_policy });
if (command === "plan") writeFileSync(file, JSON.stringify(v));
// As Terraform reports it: over a deployment, each slot's entries before and after, and each service updated, not
// activated; from nothing, no entries at all (the whole map is known after apply, since the host names carry the
// suffix), and the plan's variables as they were given.
if (command === "show") {
  const p = JSON.parse(readFileSync(file, "utf8"));
  const variables = { trusted_governance: { value: p.trusted_governance ?? "dnsid-sandbox.io" }, restricted_governance: { value: p.restricted_governance ?? process.env.TF_VAR_restricted_governance ?? "restricted.dnsid-edge.invalid" } };
  const after = { activate: process.env.FAKE_PLAN_ACTIVATE ? true : false, stage: false };
  const services = ["verifier", "demo_bank"].map(n => ({ address: "fastly_service_compute." + n, change: { actions: [state ? "update" : "create"], after } }));
  const entries = [["policy", "a"], ["policy_b", "b"]].map(([name, slot]) => {
    if (!state) return { address: "fastly_configstore_entries." + name, change: { actions: ["create"], before: null, after: { manage_entries: true }, after_unknown: { entries: true, id: true, store_id: true } } };
    const want = process.env.FAKE_PLAN_TOUCH === slot ? { ...slots(p)[slot], routes: "accounts" } : slots(p)[slot];
    return { address: "fastly_configstore_entries." + name, change: { actions: JSON.stringify(entriesOf(name)) === JSON.stringify(want) ? ["no-op"] : ["update"], before: { entries: entriesOf(name) }, after: { entries: want } } };
  });
  console.log(JSON.stringify({ variables, resource_changes: [...entries, ...services] }));
}
if (command === "apply") {
  const p = JSON.parse(readFileSync(file, "utf8"));
  const sl = slots(p);
  const hash = createHash("sha256").update(readFileSync("infra/" + (p.verifier_package ?? "../pkg/dnsid-edge.tar.gz"))).digest("hex");
  const r = (type, name, attributes = {}) => ({ mode: "managed", type, name, instances: [{ attributes }] });
  writeFileSync(statefile, JSON.stringify({ resources: [r("random_id", "suffix", { hex: "a1b2c3d4" }), r("fastly_secretstore", "secrets", { id: "store-123", name: "dnsid-edge-secrets-a1b2c3d4" }),
    r("fastly_kvstore", "evidence", { id: "kv-1", name: "dnsid-edge-evidence-a1b2c3d4" }), r("fastly_configstore", "policy", { id: "cfg-1", name: "dnsid-edge-policy-a1b2c3d4" }),
    r("fastly_configstore_entries", "policy", { store_id: "cfg-1", entries: sl.a }), r("fastly_configstore", "policy_b", { id: "cfg-2", name: "dnsid-edge-policy-b-a1b2c3d4" }),
    r("fastly_configstore_entries", "policy_b", { store_id: "cfg-2", entries: sl.b }), r("fastly_service_compute", "demo_bank", { id: "svc-2", name: "dnsid-demo-bank-a1b2c3d4" }),
    r("fastly_service_compute", "verifier", { id: "svc-1", name: "dnsid-edge-a1b2c3d4" }), { mode: "data", type: "fastly_package_hash", name: "verifier", instances: [] }] }));
  const fastlyFile = ${JSON.stringify(path.join(dir, "fastly.json"))};
  const f = read(fastlyFile) ?? { services: { "svc-1": { versions: {}, active: null, staging: null }, "svc-2": { versions: {}, active: null, staging: null } }, items: {} };
  const latest = svc => Math.max(0, ...Object.keys(svc.versions).map(Number));
  const bundles = JSON.parse(readFileSync("pkg/build-info.json", "utf8")).bundles;
  const draft = (svc, wanted) => { const last = svc.versions[latest(svc)]; if (!last || JSON.stringify({ ...last, links: undefined }) !== JSON.stringify({ ...wanted, links: undefined })) svc.versions[latest(svc) + 1] = wanted; };
  draft(f.services["svc-1"], { bundle: bundles["dnsid-edge"], slot: slotOf(p), links: { dnsid_edge_config: slotOf(p) === "a" ? "cfg-1" : "cfg-2", dnsid_edge_secrets: "store-123" } });
  draft(f.services["svc-2"], { bundle: bundles["demo-bank"] + (process.env.FAKE_BANK_NEW ? Date.now() : ""), links: { dnsid_edge_secrets: "store-123", dnsid_edge_evidence: "kv-1" } });
  f.items = { "cfg-1": sl.a, "cfg-2": sl.b };
  writeFileSync(fastlyFile, JSON.stringify(f));
  const slot = slotOf(p);
  writeFileSync(${JSON.stringify(path.join(dir, "outputs.json"))}, JSON.stringify(Object.fromEntries(Object.entries({ ...${JSON.stringify(outputs)}, policy: sl[slot], policy_slots: sl,
    policy_store_ids: { a: "cfg-1", b: "cfg-2" }, policy_slot: slot, config_store_id: slot === "a" ? "cfg-1" : "cfg-2", verifier_package_hash: hash,
    versions: { verifier: latest(f.services["svc-1"]), demo_bank: latest(f.services["svc-2"]) } }).map(([k, v]) => [k, { value: v }]))));
}
`);
  stub(path.join(bin, "terraform"), `
echo "terraform $*" >> "${log}"
env | grep -q '^FASTLY_API_KEY=test-token$' || [[ " $* " == *" output "* || " $* " == *" init "* ]] || { echo "terraform: FASTLY_API_KEY missing" >&2; exit 9; }
last="\${@: -1}"
case " $* " in
  *" output -json "*) if [ -s "$STATE_STATEFILE" ] && [ -f "${dir}/outputs.json" ]; then cat "${dir}/outputs.json"; else echo "{}"; fi ;;
  *" output -raw suffix"*) printf a1b2c3d4 ;;
  *" state list"*) printf 'fastly_service_compute.verifier\\nfastly_secretstore.secrets\\n' ;;
  *" plan "*) out="$(printf '%s\\n' "$@" | sed -n 's/^-out=//p')"
    node "${dir}/tf.mjs" plan "$out" "$STATE_STATEFILE" $(printf '%s\\n' "$@" | sed 's/^-var-file=/var-file=/' | grep -E '^((trusted|restricted)_governance|verifier_package|var-file)=' | tr -d ' ')
    echo "Plan: 9 to add, 0 to change, 0 to destroy." ;;
  *" show -json "*) node "${dir}/tf.mjs" show "$last" "$STATE_STATEFILE" ;;
  *" apply "*) node "${dir}/tf.mjs" apply "$last" "$STATE_STATEFILE"
    [ -n "\${FAKE_APPLY_FAIL:-}" ] && { echo "Error: 503 - Service Unavailable (after changing what it had applied so far)" >&2; exit 1; }
    [ -n "\${FAKE_NO_COMPUTE:-}" ] && { echo "Error: 400 - Bad Request: Your current plan doesn't include Compute." >&2; exit 1; } ;;
esac
exit 0`);
  stub(path.join(bin, "fastly"), `
if [ "$1 $2" = "auth token" ]; then [ -n "\${FAKE_NO_LOGIN:-}" ] && exit 1; printf test-token; exit 0; fi
echo "fastly $*" >> "${log}"
value="$(cat)"
echo "stdin \${#value} $(printf %s "$value" | tr -d '0-9a-f' | wc -c | tr -d ' ')" >> "${log}"
name="$(echo "$*" | sed -E 's/.*--name ([a-z_]+).*/\\1/')"
[ -f "$DEPLOY_OUT" ] && grep -q "$value" "$DEPLOY_OUT" && echo "the record names $name before it is written" >> "${log}"
[ "\${FAKE_SECRET_FAIL:-}" = "$name" ] && { echo "Error: the Secret Store refused the write" >&2; exit 1; }
printf %s "$value" > "${dir}/secret-$name"
exit 0`);
  // Fastly's API, as the fake Fastly (fastly.json) stands: each service's details and versions' links, a slot's items,
  // a store by id, Fastly's validation and the staging address (::1) of a version, and activation and staging (PUT).
  // FAKE_API_ANSWERS (JSON, path → body, null for a 404) overrides a GET; FAKE_ACTIVATE_FAIL=<service>:<version> refuses
  // that activation; FAKE_NO_STAGING_IP gives no staging address.
  const marker = "Made by the dnsid-fastly-compute quick start.";
  writeFileSync(path.join(dir, "api.mjs"), `import { existsSync, readFileSync, writeFileSync } from "node:fs";
const file = ${JSON.stringify(path.join(dir, "fastly.json"))};
const f = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : null;
const [url, method = "GET"] = process.argv.slice(2);
const { pathname: p } = new URL(url);
const names = { "svc-1": ["dnsid-edge-a1b2c3d4", "DNSid verifier. ${marker}", "edge.test"], "svc-2": ["dnsid-demo-bank-a1b2c3d4", "Demo Bank. ${marker}", "bank.test"] };
const stores = { "config/cfg-1": "dnsid-edge-policy-a1b2c3d4", "config/cfg-2": "dnsid-edge-policy-b-a1b2c3d4", "secret/store-123": "dnsid-edge-secrets-a1b2c3d4", "kv/kv-1": "dnsid-edge-evidence-a1b2c3d4" };
const latest = s => Math.max(0, ...Object.keys(s.versions).map(Number));
const fail = status => { console.error("curl: (22) The requested URL returned error: " + status); process.exit(22); };
let m, answer;
if (p === "/current_user") answer = { customer_id: "cust-1" };
else if ((m = /^\\/service\\/(svc-\\d)\\/details$/.exec(p)) && f?.services[m[1]]) {
  const s = f.services[m[1]];
  answer = { id: m[1], name: names[m[1]][0], customer_id: "cust-1", comment: names[m[1]][1], active_version: s.active ? { number: s.active } : null, version: { number: latest(s) } };
} else if ((m = /^\\/service\\/(svc-\\d)\\/version\\/(\\d+)\\/resource$/.exec(p)) && f?.services[m[1]]?.versions[m[2]]) {
  answer = Object.entries(f.services[m[1]].versions[m[2]].links).map(([name, resource_id]) => ({ name, resource_id }));
} else if ((m = /^\\/service\\/(svc-\\d)\\/version\\/(\\d+)\\/(activate|activate\\/staging|deactivate\\/staging|validate|domain)$/.exec(p)) && f?.services[m[1]]?.versions[m[2]]) {
  const [, id, n, action] = m;
  if (action === "validate") answer = { status: "ok", msg: null };
  else if (action === "domain") answer = [{ name: names[id][2], ...(process.env.FAKE_NO_STAGING_IP ? {} : { staging_ips: ["::1"] }) }];
  else if (method !== "PUT") fail(405);
  else {
    if (process.env.FAKE_ACTIVATE_FAIL === id + ":" + n && action === "activate") fail(503);
    const s = f.services[id];
    if (action === "activate") s.active = Number(n); else if (action === "activate/staging") s.staging = Number(n); else s.staging = null;
    writeFileSync(file, JSON.stringify(f));
    answer = { status: "ok" };
  }
} else if ((m = /^\\/resources\\/stores\\/config\\/(cfg-\\d)\\/items$/.exec(p)) && f?.items[m[1]]) {
  answer = Object.entries(f.items[m[1]]).map(([item_key, item_value]) => ({ item_key, item_value }));
} else if ((m = /^\\/resources\\/stores\\/(\\w+\\/[\\w-]+)$/.exec(p)) && stores[m[1]]) {
  answer = { ...(m[1].startsWith("kv/") ? {} : { id: m[1].split("/")[1] }), name: stores[m[1]] };
}
const overrides = JSON.parse(process.env.FAKE_API_ANSWERS || "{}");
if (method === "GET" && p in overrides) answer = overrides[p];
if (answer === undefined || answer === null) fail(404);
process.stdout.write(JSON.stringify(answer));
`);
  stub(path.join(bin, "curl"), `
echo "curl $*" >> "${log}"
case " $* " in *" -K - "*) cfg="$(cat)"; [[ "$cfg" == *'header = "Fastly-Key: test-token"'* ]] && echo "curl: the token on stdin" >> "${log}" ;; esac
method=GET prev=""
for a in "$@"; do url="$a"; [ "$prev" = "-X" ] && method="$a"; prev="$a"; done
empty_page='{"data":[],"meta":{"next_cursor":null}}'
if [ -n "\${FAKE_API_FAIL:-}" ] && [[ "$url" == *"\${FAKE_API_FAIL}"* ]]; then echo "curl: (22) The requested URL returned error: 503" >&2; exit 22; fi
if [ -n "\${FAKE_API_403:-}" ] && [[ "$url" == *"\${FAKE_API_403}"* ]]; then
  case " $* " in *" -w "*) printf 403; exit 0 ;; esac
  echo "curl: (22) The requested URL returned error: 403" >&2; exit 22
fi
case "$url" in
  https://api.fastly.com/current_user) case " $* " in *" -w "*) printf 200 ;; *) node "${dir}/api.mjs" "$url" ;; esac ;;
  https://api.fastly.com/service/*/* | https://api.fastly.com/resources/stores/*/*) node "${dir}/api.mjs" "$url" "$method" ;;
  "https://api.fastly.com/resources/stores/kv?limit=1" | "https://api.fastly.com/resources/stores/secret?limit=1") printf 200 ;;
  "https://api.fastly.com/service?page=1&per_page=100") printf '%s' "\${FAKE_SERVICES:-[]}" ;;
  "https://api.fastly.com/service?page="*) printf '[]' ;;
  https://api.fastly.com/resources/stores/config) printf '[]' ;;
  "https://api.fastly.com/resources/stores/secret?limit=200") printf '%s' "\${FAKE_SECRET_PAGE1:-$empty_page}" ;;
  "https://api.fastly.com/resources/stores/secret?limit=200&cursor=page2") printf '%s' "\${FAKE_SECRET_PAGE2:-$empty_page}" ;;
  "https://api.fastly.com/resources/stores/kv?limit=100") printf '%s' "$empty_page" ;;
  "https://api.fastly.com/domain-management/v1/domains?limit=100") printf '{"data":[],"meta":{"next_cursor":""}}' ;;
  */accounts) printf 403 ;;
  *) echo "unexpected curl $url" >&2; exit 22 ;;
esac`);
  // The readiness agent's key, as the Partner Preview Portal exports one (a private JWK file).
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const { kty, crv, x, d } = await crypto.subtle.exportKey("jwk", pair.privateKey);
  writeFileSync(path.join(dir, "agent.jwk"), JSON.stringify({ kty, crv, x, d }), { mode: 0o600 });
  Object.assign(ctx, { dir, bin, log, caFile, agent: { DNSID_AGENT_ID: "agent.test", DNSID_AGENT_KEY_FILE: path.join(dir, "agent.jwk") } });
});

after(() => ctx.server?.close());

async function script(name, extraEnv = {}, recipe = root) {
  const stateDir = extraEnv.STATE_DIR ?? path.join(ctx.dir, "state");
  const env = {
    PATH: `${ctx.bin}:${process.env.PATH}`, HOME: ctx.dir, STATE_DIR: stateDir, STATE_STATEFILE: path.join(stateDir, "terraform.tfstate"),
    DEPLOY_OUT: path.join(ctx.dir, "deploy.json"), NODE_EXTRA_CA_CERTS: ctx.caFile, READINESS_SETTLE_S: "0", READINESS_DEADLINE_S: "3", READINESS_RETRY_S: "0",
    NODE_OPTIONS: `--import=${path.join(root, "tests/lib/dns-hook.mjs")}`, ...extraEnv
  };
  try {
    const args = (extraEnv.TEST_ARGS ?? "").split(" ").filter(Boolean);
    const { stdout, stderr } = await run("bash", [path.join(recipe, "scripts", name), ...args], { env, cwd: ctx.dir, timeout: 240_000 });
    return { code: 0, out: stdout + stderr };
  } catch (error) {
    return { code: error.code, out: (error.stdout ?? "") + (error.stderr ?? "") };
  }
}

const calls = () => (existsSync(ctx.log) ? readFileSync(ctx.log, "utf8") : "");
// An update, with the readiness agent it needs.
const update = (args = "", env = {}) => script("deploy.sh", { TEST_ARGS: `--update ${args}`.trim(), ...ctx.agent, ...env });
const fastlyNow = () => JSON.parse(readFileSync(path.join(ctx.dir, "fastly.json"), "utf8"));
const lifeNow = () => JSON.parse(readFileSync(path.join(ctx.dir, "state", "lifecycle.json"), "utf8"));
// The default state directory, emptied: the next deploy.sh starts from nothing.
const fresh = () => { rmSync(path.join(ctx.dir, "state"), { recursive: true, force: true }); rmSync(path.join(ctx.dir, "fastly.json"), { force: true }); writeFileSync(ctx.log, ""); };

describe("deploy.sh", () => {
  test("not logged in: stops before anything is built or applied", async () => {
    writeFileSync(ctx.log, "");
    const { code, out } = await script("deploy.sh", { FAKE_NO_LOGIN: "1" });
    assert.notEqual(code, 0);
    assert.match(out, /fastly auth login/);
    assert.doesNotMatch(calls(), /terraform/);
  });

  for (const [product, listing] of [["Key Value Store", "kv"], ["Secret Store", "secret"]]) {
    test(`an account whose plan lacks ${product}: stops before anything is built or applied, and names it`, async () => {
      writeFileSync(ctx.log, "");
      const { code, out } = await script("deploy.sh", { FAKE_API_403: `/resources/stores/${listing}` });
      assert.notEqual(code, 0);
      assert.match(out, new RegExp(`the account's plan doesn't include ${product} .*add ${product} on the products page of the Fastly control panel.*nothing was created`));
      assert.match(calls(), new RegExp(`curl -K - -s .*resources/stores/${listing}\\?limit=1\ncurl: the token on stdin`));
      assert.doesNotMatch(calls(), /terraform|fastly secret/);
    });
  }

  test("an account whose plan lacks Compute: Fastly's refusal at apply is named, and what was made is torn down", async () => {
    writeFileSync(ctx.log, "");
    const { code, out } = await script("deploy.sh", { FAKE_NO_COMPUTE: "1" });
    assert.notEqual(code, 0);
    assert.match(out, /the account's plan doesn't include Compute \(Fastly refused the first Compute service\): add Compute on the products page/);
    assert.match(calls(), /terraform -chdir=infra destroy/);
    assert.match(out, /== torn down/);
    assert.doesNotMatch(calls(), /fastly secret/);
  });

  test("deploys from nothing: build, apply with the input, the secrets on stdin, the 403 wait, the prerequisite check, DEPLOY_OUT", async () => {
    writeFileSync(ctx.log, "");
    const { code, out } = await script("deploy.sh", { DNSID_TRUSTED_GOVERNANCE: "example-gov.example" });
    assert.equal(code, 0, out.slice(-3000));
    const log = calls();
    assert.match(log, new RegExp(`terraform -chdir=infra init -input=false -reconfigure -backend-config=path=${ctx.dir}/state/terraform.tfstate`));
    assert.match(log, new RegExp(`terraform -chdir=infra plan -input=false -out=${ctx.dir}/state/deploy.tfplan -var trusted_governance=example-gov.example`));
    assert.match(log, new RegExp(`terraform -chdir=infra apply -input=false -auto-approve ${ctx.dir}/state/deploy.tfplan`), "the plan applied as it was said");
    assert.ok(!existsSync(path.join(ctx.dir, "state/deploy.tfplan")), "and removed");
    assert.match(log, /fastly secret-store-entry create --store-id store-123 --name origin_secret --stdin --recreate-allow/);
    assert.match(log, /fastly secret-store-entry create --store-id store-123 --name evidence_token --stdin --recreate-allow/);
    assert.deepEqual(log.match(/^stdin .*$/gm), ["stdin 64 0", "stdin 64 0"], "two secrets, each 64 hex characters on stdin");
    assert.match(log, /curl -K - -s .*current_user\ncurl: the token on stdin/);
    assert.ok(!log.includes("test-token"), "the Fastly token is never on a command line");
    const originSecret = readFileSync(path.join(ctx.dir, "secret-origin_secret"), "utf8");
    assert.ok(!log.includes(originSecret), "never on a command line");
    assert.ok(!out.includes(originSecret), "or in the output");
    assert.match(out, /canary: prerequisites confirmed: dynamic backends ok, backend requests ok/);
    for (const said of ["Demo Bank refuses a request without the origin secret", "an unsigned request is refused by the verifier (403 dnsid-edge unsigned; it never reached Demo Bank)",
      "a path with no route is refused by the verifier (403 dnsid-edge no_route;", "a Host the deployment doesn't serve (edge.test:8443) is refused (403 dnsid-edge wrong_host;"]) {
      assert.ok(out.includes(`readiness: ok   ${said}`), said);
    }
    assert.match(out, /== deployed; signed readiness NOT confirmed \(DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE weren't given\): https:\/\/edge\.test:\d+ /, "without an agent and its key, said so");
    assert.match(out, /the verifier version 1: activation accepted by Fastly's API/, "the apply made drafts: the first versions are activated through the API");
    const life = JSON.parse(readFileSync(path.join(ctx.dir, "state", "lifecycle.json"), "utf8"));
    assert.deepEqual([life.current.verifier, life.current.demo_bank, life.current.slot, life.phase, life.outcome], [1, 1, "a", "confirmed", "deployed, signed readiness NOT confirmed"]);
    const deployOut = JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8"));
    assert.equal(deployOut.protected_path, "/accounts");
    assert.equal(deployOut.restricted_path, "/internal");
    assert.match(deployOut.endpoint, /^https:\/\/edge\.test:\d+$/);
    assert.equal(deployOut.bypass.http, "http://edge.test/accounts");
    assert.match(deployOut.bypass.origin_direct, /^https:\/\/bank\.test:\d+\/accounts$/);
    assert.equal(deployOut.evidence.token, readFileSync(path.join(ctx.dir, "secret-evidence_token"), "utf8"));
    assert.ok(!JSON.stringify(deployOut).includes(originSecret), "DEPLOY_OUT never holds the origin secret");
    assert.equal(deployOut.trusted_governance, "example-gov.example");
    assert.deepEqual([deployOut.config_store_id, deployOut.verifier_package_hash], ["cfg-1", packageHash()], "what the demo's preflight compares with Fastly");
    assert.match(out, /TRUST: the protected route \/accounts admits agents registered under: example-gov.example/);
    // From nothing, the plan holds no entries: every entry it will write is still said before the apply, as new.
    for (const said of ["== policy routes: new: accounts,internal", "== policy trusted.accounts: new: example-gov.example",
      "== policy trusted.internal: new: restricted.dnsid-edge.invalid", "== policy host: new: (known after apply)", "== policy origin_host: new: (known after apply)"]) {
      const at = out.indexOf(`${said}\n`);
      assert.ok(at >= 0 && at < out.indexOf("== terraform apply"), `${said}, before the apply`);
    }
    assert.deepEqual([deployOut.policy.routes, deployOut.policy["trusted.accounts"], deployOut.policy["trusted.internal"]], ["accounts,internal", "example-gov.example", "restricted.dnsid-edge.invalid"], "and it is what was applied");
    assert.ok(existsSync(path.join(root, "pkg/dnsid-edge.tar.gz")) && existsSync(path.join(root, "pkg/demo-bank.tar.gz")));
    assert.ok(!existsSync(path.join(root, "infra/terraform.tfstate")), "no state in the repository");
  });

  test("DEPLOY_OUT: its folder is made; refused, before anything, where the recipe keeps its state or where it can't be written", async () => {
    fresh();
    const nested = path.join(ctx.dir, "records", "new", "deploy.json");
    const made = await script("deploy.sh", { DEPLOY_OUT: nested });
    assert.equal(made.code, 0, made.out.slice(-3000));
    assert.equal(JSON.parse(readFileSync(nested, "utf8")).confirmed, true);
    // Over that deployment: the suffix and the state are never overwritten.
    const suffix = path.join(ctx.dir, "state", "suffix"), statefile = path.join(ctx.dir, "state", "terraform.tfstate");
    const kept = [readFileSync(suffix, "utf8"), readFileSync(statefile, "utf8")];
    for (const [out, args] of [[suffix, "--record"], [statefile, "--update"], [path.join(ctx.dir, "state", ".terraform", "deploy.json"), "--update"]]) {
      writeFileSync(ctx.log, "");
      const { code, out: said } = await script("deploy.sh", { DEPLOY_OUT: out, TEST_ARGS: args, FAKE_NO_LOGIN: "1" });
      assert.notEqual(code, 0, out);
      assert.match(said, /DEPLOY_OUT \(.*\) is in .*state, where the recipe keeps its state: use .*deploy\.json or a file outside it; nothing was changed/, out);
      assert.equal(calls(), "", `${out}: no terraform, curl or Fastly CLI call`);
    }
    assert.deepEqual([readFileSync(suffix, "utf8"), readFileSync(statefile, "utf8")], kept);
    assert.equal((await script("teardown.sh", { DEPLOY_OUT: nested })).code, 0);
    const locked = path.join(ctx.dir, "locked");
    mkdirSync(locked, { recursive: true });
    chmodSync(locked, 0o500);
    try {
      fresh();
      const { code, out } = await script("deploy.sh", { DEPLOY_OUT: path.join(locked, "deploy.json") });
      assert.notEqual(code, 0);
      assert.match(out, /DEPLOY_OUT \(.*locked\/deploy\.json\) can't be written there; nothing was changed/);
      assert.equal(calls(), "", "no terraform, curl or Fastly CLI call");
    } finally {
      chmodSync(locked, 0o700);
    }
  });

  test("--test-build: a separate deployment, with its own state, of the test-only verifier package", async () => {
    writeFileSync(ctx.log, "");
    const stateDir = path.join(ctx.dir, ".dnsid-fastly-compute", "test-cpu-overrun", "state");
    const { code, out } = await script("deploy.sh", { STATE_DIR: "", STATE_STATEFILE: path.join(stateDir, "terraform.tfstate"), TEST_ARGS: "--test-build cpu-overrun" });
    assert.equal(code, 0, out.slice(-3000));
    assert.match(calls(), new RegExp(`-backend-config=path=${stateDir}/terraform.tfstate`));
    assert.match(calls(), /plan -input=false -out=\S+ -var trusted_governance=dnsid-sandbox.io -var verifier_package=..\/pkg\/test\/dnsid-edge-cpu-overrun.tar.gz/);
    assert.equal(JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8")).test_build, "cpu-overrun");
    assert.match(out, /scripts\/teardown.sh --test-build cpu-overrun/);
    assert.equal((await script("deploy.sh", { TEST_ARGS: "--test-build faster" })).code, 2);
  });

  test("an origin of one's own never inherits the sandbox default: refused before anything, unless DNSID_TRUSTED_GOVERNANCE is given", async () => {
    // A copy of the recipe's scripts and infra/, with the origin_host entry and the origin backend edited as
    // docs/configuration.md#your-own-api says.
    const copy = path.join(ctx.dir, "own-api");
    for (const dir of ["scripts", "infra"]) cpSync(path.join(root, dir), path.join(copy, dir), { recursive: true, filter: f => !f.includes(".terraform") && !f.endsWith(".backup") });
    const main = readFileSync(path.join(root, "infra/main.tf"), "utf8");
    writeFileSync(path.join(copy, "infra/main.tf"), main.replace('"origin_host"      = local.origin_host', '"origin_host" = "api.acme-bank.net"').replace(/(address|ssl_cert_hostname|ssl_sni_hostname|override_host)(\s+)= local\.origin_host/g, '$1$2= "api.acme-bank.net"'));
    fresh();
    const refused = await script("deploy.sh", {}, copy);
    assert.notEqual(refused.code, 0);
    assert.match(refused.out, /infra\/main\.tf's origin isn't Demo Bank, and DNSID_TRUSTED_GOVERNANCE isn't set: the sandbox default is for Demo Bank only\. DNSid shows who an agent is; which agents your API admits is yours to say: .*nothing was created or changed/);
    assert.doesNotMatch(refused.out, /EVERY agent registered/);
    assert.equal(calls(), "", "no terraform, curl or Fastly CLI call");
    const given = await script("deploy.sh", { DNSID_TRUSTED_GOVERNANCE: "acme-partners.net", FAKE_NO_LOGIN: "1" }, copy);
    assert.match(given.out, /TRUST: the protected route \/accounts admits agents registered under: acme-partners\.net/);
    assert.match(given.out, /not logged in to Fastly/, "past the check, to the login");
  });

  test("the quick start's default trust is said prominently before anything is applied", async () => {
    fresh();
    const { code, out } = await script("deploy.sh");
    assert.equal(code, 0, out.slice(-3000));
    const banner = out.indexOf("TRUST: DNSID_TRUSTED_GOVERNANCE is not set, so the protected route /accounts will admit EVERY agent");
    assert.ok(banner >= 0, "the banner is printed");
    assert.ok(banner < out.indexOf("== terraform apply"), "before the apply");
    assert.match(out, /To choose otherwise, set DNSID_TRUSTED_GOVERNANCE/);
  });

  test("a re-run against an existing deployment changes nothing without --update", async () => {
    // The state the previous test's deploy left.
    writeFileSync(ctx.log, "");
    const before = readFileSync(path.join(ctx.dir, "state", "terraform.tfstate"), "utf8");
    const { code, out } = await script("deploy.sh");
    assert.notEqual(code, 0);
    assert.match(out, /already holds a deployment; nothing was changed\. Change it in place with scripts\/deploy\.sh --update/);
    assert.equal(calls(), "", "no terraform, curl or Fastly CLI call at all");
    assert.equal(readFileSync(path.join(ctx.dir, "state", "terraform.tfstate"), "utf8"), before);
  });

  test("--dry-run shows the plan and creates nothing, with or without a deployment", async () => {
    for (const state of ["existing", "none"]) {
      if (state === "none") fresh();
      writeFileSync(ctx.log, "");
      const { code, out } = await script("deploy.sh", { TEST_ARGS: "--dry-run" });
      assert.equal(code, 0, out.slice(-3000));
      assert.match(out, /Plan: 9 to add/);
      assert.match(out, /dry run: nothing was created or changed/);
      assert.match(calls(), /terraform -chdir=infra plan -input=false -out=\S+ -var trusted_governance=dnsid-sandbox.io/);
      assert.match(out, state === "existing" ? /== policy trusted\.accounts: kept: dnsid-sandbox\.io/ : /== policy trusted\.accounts: new: dnsid-sandbox\.io/);
      assert.match(out, state === "existing" ? /== policy trusted\.internal: kept: restricted\.dnsid-edge\.invalid/ : /== policy trusted\.internal: new: restricted\.dnsid-edge\.invalid/);
      assert.match(out, state === "existing" ? /== policy routes: kept: accounts,internal/ : /== policy routes: new: accounts,internal/);
      assert.ok(!existsSync(path.join(ctx.dir, "state/deploy.tfplan")), "no plan left behind");
      assert.doesNotMatch(calls(), /apply|destroy|fastly secret/, state);
    }
  });

  test("--update: refused with nothing to update; a failed update tears nothing down", async () => {
    fresh();
    const none = await update();
    assert.notEqual(none.code, 0);
    assert.match(none.out, /--update: there is no deployment in .* to update; nothing was changed/);
    assert.equal((await script("deploy.sh")).code, 0);
    ctx.selfcheck = "no-dynamic";
    writeFileSync(ctx.log, "");
    try {
      const { code, out } = await update("", { CANARY_RETRY_S: "0" });
      assert.notEqual(code, 0);
      assert.match(calls(), /terraform -chdir=infra apply/);
      assert.doesNotMatch(calls(), /destroy/, "the deployment that was there is not torn down");
      assert.match(out, /the update didn't finish: nothing was torn down/);
      assert.ok(existsSync(path.join(ctx.dir, "state", "terraform.tfstate")), "the state is kept");
    } finally {
      ctx.selfcheck = "pass";
    }
    writeFileSync(ctx.log, "");
    const ok = await update();
    assert.equal(ok.code, 0, ok.out.slice(-3000));
    assert.doesNotMatch(calls(), /destroy/);
  });

  test("--update waits for the rewritten evidence token to be accepted at the edge before the prerequisite check counts", async () => {
    fresh();
    assert.equal((await script("deploy.sh")).code, 0);
    // The token the update just wrote is refused (403 no_route) for the first four tries, as on Fastly on 2026-11-19.
    Object.assign(ctx, { selfcheck: "token-late", tokenLate: 4 });
    writeFileSync(ctx.log, "");
    try {
      const late = await update("", { CANARY_TOKEN_POLL_S: "0", CANARY_RETRY_S: "0" });
      assert.equal(late.code, 0, late.out.slice(-3000));
      assert.match(late.out, /canary: the verifier doesn't accept the evidence token yet \(403 no_route\): a secret just written takes time to reach the edge; waiting up to 180 s/);
      assert.match(late.out, /canary: the evidence token was accepted \d+ s after the first try\ncanary: prerequisites confirmed/);
      assert.equal(JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8")).confirmed, true);
      // A token that is never accepted: the wait ends, the three attempts are inconclusive, the update doesn't finish.
      ctx.selfcheck = "token-never";
      const never = await update("", { CANARY_TOKEN_WAIT_S: "0", CANARY_RETRY_S: "0" });
      assert.notEqual(never.code, 0);
      assert.match(never.out, /canary: attempt 3 inconclusive \(status 403, reason no_route: not the self-check's answer\)/);
      assert.match(never.out, /the update didn't finish: nothing was torn down/);
      assert.equal(JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8")).confirmed, false);
      assert.doesNotMatch(calls(), /destroy/);
    } finally {
      ctx.selfcheck = "pass";
    }
  });

  test("an update keeps the origin secret; --rotate-origin-secret, with --update only, writes a new one", async () => {
    fresh();
    assert.equal((await script("deploy.sh")).code, 0);
    const secret = () => readFileSync(path.join(ctx.dir, "secret-origin_secret"), "utf8");
    const first = secret();
    writeFileSync(ctx.log, "");
    const kept = await update();
    assert.equal(kept.code, 0, kept.out.slice(-3000));
    assert.doesNotMatch(calls(), /--name origin_secret/, "no write of the origin secret");
    assert.match(calls(), /--name evidence_token/);
    assert.match(kept.out, /the origin secret is kept \(--rotate-origin-secret writes a new one\)/);
    assert.equal(secret(), first);
    const rotated = await update("--rotate-origin-secret");
    assert.equal(rotated.code, 0, rotated.out.slice(-3000));
    assert.match(calls(), /fastly secret-store-entry create --store-id store-123 --name origin_secret --stdin --recreate-allow/);
    assert.notEqual(secret(), first);
    writeFileSync(ctx.log, "");
    const alone = await script("deploy.sh", { TEST_ARGS: "--rotate-origin-secret" });
    assert.equal(alone.code, 2);
    assert.match(alone.out, /--rotate-origin-secret goes with --update/);
    assert.equal(calls(), "", "no terraform, curl or Fastly CLI call");
  });

  test("--update keeps the deployed trust unless it is given, says which before applying, and refuses when it can't read it", async () => {
    fresh();
    const pinned = `dnsid-sandbox.io,partner.example#${"A".repeat(42)}E`;
    assert.equal((await script("deploy.sh", { DNSID_TRUSTED_GOVERNANCE: pinned })).code, 0);
    writeFileSync(ctx.log, "");
    const kept = await update();
    assert.equal(kept.code, 0, kept.out.slice(-3000));
    assert.match(calls(), new RegExp(`plan -input=false -out=\\S+ -var trusted_governance=${pinned} `), "the deployed trust, not the sandbox default");
    const said = kept.out.indexOf(`TRUST: /accounts admits agents registered under: ${pinned} (kept from the deployment`);
    assert.ok(said >= 0 && said < kept.out.indexOf("== terraform apply"), "said before the apply");
    assert.doesNotMatch(kept.out, /EVERY agent registered/);
    assert.equal(JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8")).trusted_governance, pinned);
    writeFileSync(ctx.log, "");
    const changed = await update("", { DNSID_TRUSTED_GOVERNANCE: "dnsid-sandbox.io,other.example" });
    assert.equal(changed.code, 0, changed.out.slice(-3000));
    assert.match(calls(), /plan -input=false -out=\S+ -var trusted_governance=dnsid-sandbox.io,other.example /);
    assert.match(changed.out, /== policy trusted\.accounts: CHANGED: dnsid-sandbox\.io,partner\.example#A+E -> dnsid-sandbox\.io,other\.example/);
    assert.equal(JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8")).policy["trusted.accounts"], "dnsid-sandbox.io,other.example");
    // A state whose policy can't be read: refused, nothing changed.
    writeFileSync(path.join(ctx.dir, "state", "terraform.tfstate"), JSON.stringify({ resources: [] }));
    writeFileSync(ctx.log, "");
    const blind = await update();
    assert.notEqual(blind.code, 0);
    assert.match(blind.out, /couldn't read the policy deployed for \/accounts and \/internal .*nothing was changed\. Set DNSID_TRUSTED_GOVERNANCE/);
    assert.equal(calls(), "", "no terraform, curl or Fastly CLI call");
  });

  test("a trust list the verifier would refuse stops the deploy before anything is created", async () => {
    for (const [bad, internal] of [["a.example,A.example"], ["a.example#AbC_dEf-123"], ["a.example#x#y"], ["a.example", ""], ["a.example", "a.invalid,A.invalid"]]) {
      fresh();
      const { code, out } = await script("deploy.sh", { DNSID_TRUSTED_GOVERNANCE: bad, ...(internal === undefined ? {} : { TF_VAR_restricted_governance: internal }) });
      assert.notEqual(code, 0, bad + out);
      assert.match(out, /the trust list for \/(accounts|internal) would be refused by the verifier: trusted\.\1 (lists a\.(example|invalid) twice|has an invalid key pin|has an entry with more than one #|is empty)\ndeploy\.sh: set DNSID_TRUSTED_GOVERNANCE \(TF_VAR_restricted_governance, for \/internal\) to a valid list .*nothing was created or changed/, bad);
      assert.doesNotMatch(calls(), /terraform|fastly secret/, bad);
    }
  });

  test("a failed --update leaves a record that is true of the deployment: the rotated evidence token, unconfirmed", async () => {
    fresh();
    assert.equal((await script("deploy.sh")).code, 0);
    assert.equal(JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8")).confirmed, true);
    const serving = JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8")).verifier_package_hash;
    ctx.selfcheck = "no-dynamic";
    try {
      assert.notEqual((await update("", { CANARY_RETRY_S: "0" })).code, 0);
    } finally {
      ctx.selfcheck = "pass";
    }
    const record = JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8"));
    assert.equal(record.evidence.token, readFileSync(path.join(ctx.dir, "secret-evidence_token"), "utf8"), "the token now in the Secret Store");
    assert.equal(record.confirmed, false);
    assert.equal(record.verifier_package_hash, serving, "the package that serves, not the draft the update made");
    assert.notEqual(packageHash(), serving);
  });

  test("a failed --update leaves a true record wherever it stops: unconfirmed first, then each step as it succeeds", async () => {
    fresh();
    const deployed = await script("deploy.sh");
    assert.equal(deployed.code, 0, deployed.out.slice(-3000));
    const record = () => JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8"));
    const stored = () => readFileSync(path.join(ctx.dir, "secret-evidence_token"), "utf8");
    const first = stored();
    // An apply that fails part-way, after writing the candidate slot and a draft: the record says what serves, which
    // the drafts don't change.
    const oldHash = record().verifier_package_hash;
    assert.notEqual((await update("", { FAKE_APPLY_FAIL: "1", DNSID_TRUSTED_GOVERNANCE: "dnsid-sandbox.io,other.example" })).code, 0);
    assert.notEqual(packageHash(), oldHash, "the update built another package");
    assert.deepEqual([record().confirmed, record().policy["trusted.accounts"], record().policy_slot, record().verifier_package_hash, record().evidence.token],
      [false, "dnsid-sandbox.io", "a", oldHash, first], "what serves, unconfirmed, the token still in the Secret Store");
    assert.equal(fastlyNow().items["cfg-2"]["trusted.accounts"], "dnsid-sandbox.io,other.example", "only the candidate slot was written");
    assert.notEqual((await update("--rotate-origin-secret", { FAKE_SECRET_FAIL: "origin_secret" })).code, 0);
    assert.deepEqual([record().confirmed, record().evidence.token], [false, first], "the origin secret's write: unconfirmed, the token still in the Secret Store");
    writeFileSync(ctx.log, "");
    assert.notEqual((await update("", { FAKE_SECRET_FAIL: "evidence_token" })).code, 0);
    assert.match(calls(), /the record names evidence_token before it is written/);
    assert.equal(stored(), first, "the write failed");
    assert.deepEqual([record().confirmed, record().evidence.previous_token], [false, first], "the token in the store is the previous one, kept beside the new");
    // Kept through a --record and another failed write, until a token is confirmed written.
    assert.equal((await script("deploy.sh", { TEST_ARGS: "--record", FAKE_NO_LOGIN: "1" })).code, 0);
    assert.equal(record().evidence.previous_token, first, "--record keeps it");
    assert.notEqual((await update("", { FAKE_SECRET_FAIL: "evidence_token" })).code, 0);
    assert.equal(record().evidence.previous_token, first, "a second failed write keeps the one confirmed written, not the one that failed");
    const ok = await update();
    assert.equal(ok.code, 0, ok.out.slice(-3000));
    assert.deepEqual([record().confirmed, record().evidence.token, record().evidence.previous_token], [true, stored(), undefined]);
  });

  test("--record rebuilds the record from the state, read-only, and keeps a confirmed record that matches it as it was", async () => {
    fresh();
    assert.equal((await script("deploy.sh")).code, 0);
    const file = path.join(ctx.dir, "deploy.json");
    const confirmed = JSON.parse(readFileSync(file, "utf8"));
    const inode = statSync(file).ino;
    writeFileSync(ctx.log, "");
    const rebuilt = await script("deploy.sh", { TEST_ARGS: "--record", FAKE_NO_LOGIN: "1" });
    assert.equal(rebuilt.code, 0, rebuilt.out.slice(-3000));
    assert.match(rebuilt.out, /the record already matched the state: nothing changed \("confirmed": true, deployed_at kept\)\n== rebuilt .*deploy\.json from the state; nothing in the account was changed/);
    assert.doesNotMatch(calls(), /plan|apply|destroy|curl|fastly/);
    assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), confirmed, "deployed_at and confirmed kept: what the demo's revocation step and preflight read");
    assert.notEqual(statSync(file).ino, inode, "written aside and renamed into place");
    assert.deepEqual(readdirSync(ctx.dir).filter(f => f.endsWith(".tmp")), []);
    // The state says otherwise (the policy changed since): rewritten, unconfirmed, and what changed is said.
    const statefile = path.join(ctx.dir, "state", "terraform.tfstate");
    const outputsFile = path.join(ctx.dir, "outputs.json");
    const outputs = JSON.parse(readFileSync(outputsFile, "utf8"));
    outputs.policy_slots.value.a["trusted.accounts"] = "other.example";
    writeFileSync(outputsFile, JSON.stringify(outputs));
    const changed = await script("deploy.sh", { TEST_ARGS: "--record", FAKE_NO_LOGIN: "1" });
    assert.match(changed.out, /the record differed from the state in: trusted_governance, policy; rewritten, "confirmed": false/);
    const record = JSON.parse(readFileSync(file, "utf8"));
    assert.deepEqual([record.confirmed, record.evidence.token, record.policy["trusted.accounts"], record.config_store_id], [false, confirmed.evidence.token, "other.example", "cfg-1"]);
    assert.ok(existsSync(statefile));
    rmSync(file);
    const lost = await script("deploy.sh", { TEST_ARGS: "--record", FAKE_NO_LOGIN: "1" });
    assert.equal(lost.code, 0);
    assert.match(lost.out, /the evidence token isn't known .*--update writes a new one/);
    assert.equal(JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8")).evidence.token, null);
  });

  test("--update keeps /internal's trust too, and says every policy entry kept or changed before applying", async () => {
    fresh();
    assert.equal((await script("deploy.sh", { TF_VAR_restricted_governance: "nobody.dnsid-edge.invalid" })).code, 0);
    writeFileSync(ctx.log, "");
    const kept = await update();
    assert.equal(kept.code, 0, kept.out.slice(-3000));
    assert.match(calls(), /plan .* -var restricted_governance=nobody\.dnsid-edge\.invalid /, "the deployed override, not the default");
    assert.match(kept.out, /TRUST: \/internal admits: nobody\.dnsid-edge\.invalid \(kept from the deployment\)/);
    const apply = kept.out.indexOf("== terraform apply");
    for (const entry of ["host: kept: edge.test", "routes: kept: accounts,internal", "trusted.accounts: kept: dnsid-sandbox.io", "trusted.internal: kept: nobody.dnsid-edge.invalid"]) {
      const at = kept.out.indexOf(`== policy ${entry}`);
      assert.ok(at >= 0 && at < apply, `${entry}, before the apply`);
    }
    // An entry of the serving slot edited in Fastly since: kept there as Fastly serves it, and the candidate slot's
    // entry said changed from it.
    const f = fastlyNow();
    f.items[lifeNow().current.slot === "a" ? "cfg-1" : "cfg-2"].routes = "accounts";
    writeFileSync(path.join(ctx.dir, "fastly.json"), JSON.stringify(f));
    const given = await update("--dry-run", { TF_VAR_restricted_governance: "other.dnsid-edge.invalid" });
    assert.equal(given.code, 0, given.out.slice(-3000));
    assert.match(given.out, /== policy routes: CHANGED: accounts -> accounts,internal/);
    assert.match(given.out, /NOTE: slot b's entries differ from what was confirmed serving \(edited in Fastly\?\); they are kept as Fastly serves them/);
    assert.match(given.out, /TRUST: \/internal admits: other\.dnsid-edge\.invalid \(given as TF_VAR_restricted_governance\)/);
    assert.match(given.out, /== policy trusted\.internal: CHANGED: nobody\.dnsid-edge\.invalid -> other\.dnsid-edge\.invalid/);
  });

  test("over a state holding what this recipe didn't make, --update and --dry-run refuse and change nothing", async () => {
    fresh();
    assert.equal((await script("deploy.sh")).code, 0);
    const statefile = path.join(ctx.dir, "state", "terraform.tfstate");
    const state = JSON.parse(readFileSync(statefile, "utf8"));
    state.resources.push({ mode: "managed", type: "fastly_service_vcl", name: "orders", instances: [{ attributes: { name: "orders-api" } }] });
    writeFileSync(statefile, JSON.stringify(state));
    for (const args of ["--update", "--dry-run", "--update --dry-run"]) {
      writeFileSync(ctx.log, "");
      const { code, out } = await script("deploy.sh", { TEST_ARGS: args });
      assert.notEqual(code, 0, args);
      assert.match(out, /NOT MADE BY THIS RECIPE: fastly_service_vcl\.orders {2}orders-api/, args);
      assert.match(out, /the state holds resources this recipe didn't make.*nothing was changed/, args);
      assert.equal(calls(), "", `${args}: no terraform, curl or Fastly CLI call`);
    }
    fresh();
  });

  for (const [mode, expected] of [
    ["no-dynamic", /dynamic backends are not enabled/],
    ["trial", /non-trial account is required/],
    ["inconclusive", /couldn't confirm the account's prerequisites/],
    ["platform-503", /couldn't confirm the account's prerequisites \(status 503: not the self-check's answer\)/]
  ]) {
    test(`the prerequisite check stops the deploy and tears it down: ${mode}`, async () => {
      ctx.selfcheck = mode;
      fresh();
      rmSync(path.join(ctx.dir, "deploy.json"), { force: true });
      try {
        const { code, out } = await script("deploy.sh", { CANARY_RETRY_S: "0" });
        assert.notEqual(code, 0);
        assert.match(out, expected);
        assert.match(out, /the account's prerequisites aren't confirmed/);
        assert.doesNotMatch(out, /== deployed/, "never announced as deployed");
        assert.ok(!existsSync(path.join(ctx.dir, "deploy.json")), "no DEPLOY_OUT for the live tests");
        assert.match(out, /tearing down what it made/);
        assert.match(calls(), /terraform -chdir=infra destroy/, "nothing is left up, and billed");
        assert.match(out, /== torn down/);
        assert.ok(!existsSync(path.join(ctx.dir, "state", "terraform.tfstate")));
      } finally {
        ctx.selfcheck = "pass";
      }
    });
  }

  test("a deployment that doesn't decide as it should (a path with no route not refused as no_route) is torn down", async () => {
    ctx.misrouted = true;
    fresh();
    try {
      const { code, out } = await script("deploy.sh");
      assert.notEqual(code, 0);
      assert.match(out, /readiness: FAIL a path with no route is refused by the verifier \(403 dnsid-edge unsigned;/);
      assert.match(out, /the deployment didn't decide as it should/);
      assert.doesNotMatch(out, /== deployed/);
      assert.match(out, /== torn down/);
    } finally {
      ctx.misrouted = false;
    }
  });
});

// Staged updates (scripts/lib/lifecycle.mjs) through deploy.sh, against the fake Fastly: what serves is the fake's
// active version, a request to its staging address (::1) the staged one.
describe("deploy.sh --update, staged, and --rollback", () => {
  const record = () => JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8"));
  const active = () => [fastlyNow().services["svc-1"].active, fastlyNow().services["svc-2"].active];
  const deployed = async (env = {}) => {
    fresh();
    const out = await script("deploy.sh", { ...ctx.agent, ...env });
    assert.equal(out.code, 0, out.out.slice(-3000));
    assert.match(out.out, /== deployed and verified with a signed request/);
    writeFileSync(ctx.log, "");
  };
  const SECOND = "dnsid-sandbox.io,second.dnsid-edge.invalid";

  test("an update goes to the other slot through staging, then production; --rollback returns, and again changes nothing; teardown takes both slots", async () => {
    await deployed();
    const up = await update("", { DNSID_TRUSTED_GOVERNANCE: SECOND });
    assert.equal(up.code, 0, up.out.slice(-4000));
    const order = ["policy slot a serves and is kept as it is; this update writes slot b", "== terraform apply", "readiness on staging ::1 (verifier version 2)",
      "the verifier version 2: activation accepted by Fastly's API", "readiness on production (verifier version 2), pass 2 of 2 in a row", "== updated:"];
    const at = order.map(said => up.out.indexOf(said));
    assert.ok(at.every((n, i) => n >= 0 && (i === 0 || n > at[i - 1])), `in order: ${JSON.stringify(at)}`);
    assert.match(up.out, /Demo Bank's bundle is unchanged, so its version stays as it is/);
    assert.deepEqual(active(), [2, 1], "the verifier's new version serves; Demo Bank's was never activated");
    assert.equal(fastlyNow().services["svc-1"].staging, null, "taken off staging");
    assert.deepEqual([fastlyNow().items["cfg-2"]["trusted.accounts"], fastlyNow().items["cfg-1"]["trusted.accounts"]], [SECOND, "dnsid-sandbox.io"], "the candidate slot written, the active one untouched");
    assert.deepEqual([record().policy_slot, record().trusted_governance, record().config_store_id, record().confirmed], ["b", SECOND, "cfg-2", true]);
    assert.deepEqual([lifeNow().phase, lifeNow().current.verifier, lifeNow().previous.verifier], ["confirmed", 2, 1]);
    assert.equal(JSON.stringify(lifeNow()).split("agent.test").length, 1, "the agent is never recorded in lifecycle state");
    assert.equal(readFileSync(path.join(ctx.dir, "state", "terraform.tfstate"), "utf8").split("agent.test").length, 1, "the agent is never recorded in tfstate");

    writeFileSync(ctx.log, "");
    const back = await script("deploy.sh", { TEST_ARGS: "--rollback", ...ctx.agent });
    assert.equal(back.code, 0, back.out.slice(-3000));
    assert.match(back.out, /Fastly now shows verifier version 1 active, linked to policy slot a, and Demo Bank version 1/);
    assert.deepEqual([active(), record().policy_slot, record().trusted_governance, lifeNow().phase], [[1, 1], "a", "dnsid-sandbox.io", "rolled back"]);
    assert.doesNotMatch(calls(), /terraform -chdir=infra (plan|apply)/, "no plan, no apply");
    const again = await script("deploy.sh", { TEST_ARGS: "--rollback", ...ctx.agent });
    assert.equal(again.code, 0, again.out.slice(-3000));
    assert.match(again.out, /verifier version 1 and Demo Bank version 1 are already active: checking them/);
    const down = await script("teardown.sh");
    assert.equal(down.code, 0, down.out.slice(-3000));
    assert.match(down.out, /fastly_configstore\.policy_b dnsid-edge-policy-b-a1b2c3d4/);
    assert.ok(!existsSync(path.join(ctx.dir, "state", "lifecycle.json")));
  });

  test("scripts/test-update-live.sh against the fake: every case passes, the gates' facts redacted, and what served before serves again", async () => {
    // A trust list already pinned to the governance's own key, beside an unpinned entry: the revert case must still fail
    // production readiness, so every pin is replaced, not kept.
    const trust = `dnsid-sandbox.io#${PIN},second.dnsid-edge.invalid`;
    await deployed({ DNSID_TRUSTED_GOVERNANCE: trust });
    const before = active();
    const live = path.join(ctx.dir, "live-update");
    const { code, out } = await script("test-update-live.sh", { ...ctx.agent, LIVE_OUT: live });
    const report = JSON.parse(readFileSync(path.join(live, "report.json"), "utf8"));
    assert.deepEqual(report.cases.filter(c => !c.pass).map(c => `${c.id}: ${c.got} ${c.detail}`), [], out.slice(-3000));
    assert.equal(code, 0);
    assert.deepEqual(report.cases.map(c => c.id), ["gate-facts", "gate-G6", "update-staged", "update-candidate-slot", "update-active-slot-untouched", "update-demo-bank-unchanged",
      "rollback-versions", "rollback-links", "rollback-trust", "rollback-readiness", "revert-after-production-failure", "serving-original"]);
    for (const c of report.cases) assert.deepEqual(Object.keys(c), ["id", "expect", "got", "pass", "detail"]);
    assert.deepEqual(report.gates.G7.service_details.customer_id, "string", "types, not values");
    assert.ok(!JSON.stringify(report).includes("cust-1") && !JSON.stringify(report).includes("svc-1"), "no account or service id");
    assert.deepEqual([active(), record().confirmed, record().trusted_governance], [before, true, trust]);
    assert.match(readFileSync(path.join(live, readdirSync(live).find(f => /-update-no-staging\.log$/.test(f))), "utf8"), /failed readiness on production: reactivating/);
  });

  test("refused before anything changes: no agent, an agent the new trust list doesn't admit, a plan that would touch what serves", async () => {
    await deployed();
    for (const [what, env, said] of [
      ["no agent", { DNSID_AGENT_ID: "", DNSID_AGENT_KEY_FILE: "" }, /an update needs a readiness agent/],
      ["not admitted by the new list", { DNSID_TRUSTED_GOVERNANCE: "other.example" }, /governance dnsid-sandbox\.io, not in the trust list checked[^]*the readiness agent's governance isn't in the update's \/accounts trust list: nothing was changed/],
      ["the active slot written", { FAKE_PLAN_TOUCH: "a" }, /PLAN REFUSED: fastly_configstore_entries\.policy \(the active slot a\) would be updated[^]*the plan would change what serves \(above\); nothing was applied/],
      ["a service activated by the apply", { FAKE_PLAN_ACTIVATE: "1" }, /PLAN REFUSED: fastly_service_compute\.verifier would be activated or staged by the apply/]
    ]) {
      const { code, out } = await update("", env);
      assert.notEqual(code, 0, what);
      assert.match(out, said, what);
      assert.doesNotMatch(calls(), /terraform -chdir=infra apply|-X PUT/, `${what}: nothing applied or activated`);
      assert.deepEqual(active(), [1, 1], what);
    }
  });

  test("a staging failure activates nothing; with --no-staging, a production failure is reverted by itself; an activation the API refuses stops", async () => {
    await deployed();
    ctx.broken = [2];
    try {
      const staged = await update("", { DNSID_TRUSTED_GOVERNANCE: SECOND });
      assert.notEqual(staged.code, 0, staged.out.slice(-4000));
      assert.match(staged.out, /readiness: FAIL an unsigned request is refused[^]*the new verifier failed readiness on staging .* nothing was activated; production still serves verifier version 1, and policy slot a is as it was/);
      assert.deepEqual([active(), fastlyNow().services["svc-1"].staging, fastlyNow().items["cfg-1"]["trusted.accounts"]], [[1, 1], null, "dnsid-sandbox.io"]);
      assert.match(staged.out, /the update didn't finish: nothing was torn down/);
      assert.equal(record().confirmed, false);
      // The same draft again: nothing changed since it was made, so the apply makes no new version.
      const unstaged = await update("--no-staging", { DNSID_TRUSTED_GOVERNANCE: SECOND });
      assert.notEqual(unstaged.code, 0, unstaged.out.slice(-3000));
      assert.match(unstaged.out, /WARNING: --no-staging: the new verifier takes production traffic before any check of it/);
      assert.match(unstaged.out, /the new verifier failed readiness on production: reactivating verifier version 1[^]*reverted: verifier version 1 serves again, confirmed by readiness/);
      assert.deepEqual([active(), lifeNow().phase], [[1, 1], "reverted"]);
      assert.doesNotMatch(calls(), /destroy/);
    } finally {
      ctx.broken = [];
    }
    const refused = await update("", { DNSID_TRUSTED_GOVERNANCE: SECOND, FAKE_ACTIVATE_FAIL: "svc-1:2" });
    assert.notEqual(refused.code, 0, refused.out.slice(-3000));
    assert.match(refused.out, /activating the verifier version 2 failed .* Fastly shows version 1 active/);
    assert.deepEqual(active(), [1, 1]);
  });

  test("Demo Bank: activated only when its bundle changed, after the verifier and its own staging checks; another origin contract stops it all", async () => {
    await deployed();
    const life = path.join(ctx.dir, "state", "lifecycle.json");
    const edit = change => { const l = lifeNow(); change(l); writeFileSync(life, JSON.stringify(l)); };
    edit(l => { l.current.contract = 0; });
    const contract = await update();
    assert.notEqual(contract.code, 0);
    assert.match(contract.out, /the origin contract changed \(version 0 serving, 1 built\).*nothing was activated/);
    assert.deepEqual(active(), [1, 1]);
    edit(l => { l.current.contract = 1; l.current.bundles["demo-bank"] = "an earlier bundle"; });
    const bank = await update("", { FAKE_BANK_NEW: "1" });
    assert.equal(bank.code, 0, bank.out.slice(-4000));
    for (const said of ["Demo Bank on staging, no origin secret: 403 origin_secret_missing", "Demo Bank on staging, forged identity headers, no secret: 403 origin_secret_missing",
      "Demo Bank on staging, a wrong origin secret: 403 origin_secret_invalid"]) assert.ok(bank.out.includes(`readiness: ok   ${said}`), said);
    assert.ok(bank.out.indexOf("Demo Bank version 2: activation accepted") > bank.out.indexOf("the verifier version 2: activation accepted"), "the verifier first");
    assert.deepEqual(active(), [2, 2]);
    ctx.bankFailsOpen = true;
    try {
      edit(l => { l.current.bundles["demo-bank"] = "an earlier bundle"; });
      const open = await update("", { FAKE_BANK_NEW: "1" });
      assert.notEqual(open.code, 0);
      assert.match(open.out, /readiness: FAIL Demo Bank on staging, no origin secret[^]*Demo Bank's new version failed its checks on staging \(above\): it wasn't activated\. The new verifier serves, with Demo Bank version 2/);
      assert.deepEqual(active(), [3, 2]);
    } finally {
      ctx.bankFailsOpen = false;
    }
  });

  test("an update interrupted after its activation is confirmed by the next --update; a rollback the API refuses is reported incomplete, nothing destroyed", async () => {
    await deployed();
    const l = lifeNow();
    const f = fastlyNow();
    f.services["svc-1"].versions[2] = { ...f.services["svc-1"].versions[1], slot: "b", links: { dnsid_edge_config: "cfg-2", dnsid_edge_secrets: "store-123" } };
    f.services["svc-1"].active = 2;
    writeFileSync(path.join(ctx.dir, "fastly.json"), JSON.stringify(f));
    writeFileSync(path.join(ctx.dir, "state", "lifecycle.json"), JSON.stringify({ ...l, candidate: { ...l.current, verifier: 2, slot: "b" }, phase: "activated" }));
    const resumed = await update();
    assert.equal(resumed.code, 0, resumed.out.slice(-3000));
    assert.match(resumed.out, /an earlier update stopped after activating verifier version 2: checking it on production[^]*the interrupted update is confirmed[^]*nothing more to do/);
    assert.doesNotMatch(calls(), /terraform -chdir=infra apply/);
    assert.deepEqual([lifeNow().phase, lifeNow().current.verifier, record().policy_slot], ["confirmed", 2, "b"]);
    const refused = await script("deploy.sh", { TEST_ARGS: "--rollback", FAKE_ACTIVATE_FAIL: "svc-1:1", ...ctx.agent });
    assert.notEqual(refused.code, 0);
    assert.match(refused.out, /activating the verifier version 1 failed[^]*the rollback didn't complete \(above\); nothing was torn down/);
    assert.deepEqual([active(), record().confirmed], [[2, 1], false]);
    assert.doesNotMatch(calls(), /destroy/);
  });
});

describe("teardown.sh", () => {
  test("with nothing deployed, says so", async () => {
    const { code, out } = await script("teardown.sh", { STATE_DIR: path.join(ctx.dir, "empty-state") });
    assert.equal(code, 0);
    assert.match(out, /nothing to tear down/);
  });

  test("fails, and keeps the state and the suffix, when an inventory request fails", async () => {
    fresh();
    await script("deploy.sh");
    const { code, out } = await script("teardown.sh", { FAKE_API_FAIL: "/resources/stores/secret?" });
    assert.notEqual(code, 0);
    assert.match(out, /inventory incomplete: \/resources\/stores\/secret: the request failed/);
    assert.match(out, /couldn't complete the account check, so cleanup isn't confirmed/);
    assert.doesNotMatch(out, /nothing with the suffix|torn down/);
    assert.ok(existsSync(path.join(ctx.dir, "state", "terraform.tfstate")), "the state is kept");
    assert.equal(readFileSync(path.join(ctx.dir, "state", "suffix"), "utf8").trim(), "a1b2c3d4");
  });

  test("a 403 on a product Terraform never made counts as none and says so; a 403 on one it made still fails", async () => {
    fresh();
    await script("deploy.sh");
    // The stand-in state lists a service and a Secret Store, never a KV Store.
    const kv = await script("teardown.sh", { FAKE_API_403: "/resources/stores/kv?" });
    assert.equal(kv.code, 0, kv.out.slice(-2000));
    assert.match(kv.out, /KV stores: refused with 403, and Terraform never created one: the account doesn't have the product, counted as none/);
    assert.match(kv.out, /== torn down/);
    fresh();
    await script("deploy.sh");
    const secret = await script("teardown.sh", { FAKE_API_403: "/resources/stores/secret?" });
    assert.notEqual(secret.code, 0);
    assert.match(secret.out, /inventory incomplete: \/resources\/stores\/secret: the request failed .*403/);
    assert.equal(readFileSync(path.join(ctx.dir, "state", "suffix"), "utf8").trim(), "a1b2c3d4", "kept to check again");
    assert.ok(existsSync(path.join(ctx.dir, "state", "created")), "and so is what Terraform made");
    assert.equal((await script("teardown.sh")).code, 0);
  });

  test("run again after a failed check, checks the account again before it says anything is torn down", async () => {
    fresh();
    await script("deploy.sh");
    const leftover = { FAKE_SERVICES: '[{"id":"svc-1","name":"dnsid-edge-a1b2c3d4"}]' };
    assert.notEqual((await script("teardown.sh", leftover)).code, 0);
    // The destroy emptied the state of the suffix; the kept suffix file still names the deployment.
    writeFileSync(path.join(ctx.dir, "state", "terraform.tfstate"), "");
    const again = await script("teardown.sh", leftover);
    assert.notEqual(again.code, 0, "still there: still a failure");
    assert.match(again.out, /still there: service dnsid-edge-a1b2c3d4/);
    const failing = await script("teardown.sh", { FAKE_API_FAIL: "/service?" });
    assert.notEqual(failing.code, 0, "an incomplete inventory is still a failure");
    const clean = await script("teardown.sh");
    assert.equal(clean.code, 0, clean.out.slice(-2000));
    assert.match(clean.out, /nothing with the suffix a1b2c3d4 is left in the account/);
    assert.ok(!existsSync(path.join(ctx.dir, "state", "suffix")), "the suffix goes only once the check passes");
  });

  test("--dry-run lists what would be destroyed and changes nothing, with no login", async () => {
    fresh();
    await script("deploy.sh");
    writeFileSync(ctx.log, "");
    const { code, out } = await script("teardown.sh", { TEST_ARGS: "--dry-run", FAKE_NO_LOGIN: "1" });
    assert.equal(code, 0, out.slice(-2000));
    assert.match(out, /fastly_service_compute\.verifier {2}dnsid-edge-a1b2c3d4/);
    assert.match(out, /dry run: teardown\.sh would destroy every resource listed above.*nothing was changed/);
    assert.equal(calls(), "", "no terraform, curl or Fastly CLI call");
    assert.ok(existsSync(path.join(ctx.dir, "state", "terraform.tfstate")));
  });

  test("refuses, and destroys nothing, when the state holds a resource this recipe didn't make", async () => {
    const statefile = path.join(ctx.dir, "state", "terraform.tfstate");
    for (const [what, change] of [
      ["an imported service", s => s.resources.push({ mode: "managed", type: "fastly_service_vcl", name: "orders", instances: [{ attributes: { name: "orders-api" } }] })],
      ["one of its resources under another name", s => { s.resources.find(r => r.name === "verifier").instances[0].attributes.name = "orders-edge"; }],
      ["policy entries in another Config Store", s => { s.resources.find(r => r.type === "fastly_configstore_entries").instances[0].attributes.store_id = "cfg-orders"; }]
    ]) {
      fresh();
      await script("deploy.sh");
      const state = JSON.parse(readFileSync(statefile, "utf8"));
      change(state);
      writeFileSync(statefile, JSON.stringify(state));
      writeFileSync(ctx.log, "");
      for (const args of ["", "--dry-run"]) {
        const { code, out } = await script("teardown.sh", { TEST_ARGS: args });
        assert.notEqual(code, 0, `${what} ${args}`);
        assert.match(out, /NOT MADE BY THIS RECIPE: (fastly_service_vcl\.orders {2}orders-api|fastly_service_compute\.verifier {2}orders-edge|fastly_configstore_entries\.policy)\n/, what);
        assert.match(out, /to leave (fastly_service_vcl\.orders|fastly_service_compute\.verifier|fastly_configstore_entries\.policy) in Fastly and out of this state: TF_DATA_DIR=".*\/state\/\.terraform" terraform -chdir=infra state rm '\1'/, what);
        // A delete command only for the recipe's own kinds of resource, never for one it didn't declare.
        if (what === "an imported service") assert.doesNotMatch(out, /delete it too/);
        if (what.startsWith("one of its")) assert.match(out, /if it is this deployment's, delete it too, with the user's approval: fastly service delete --force --service-id svc-1/);
        assert.match(out, /the state holds resources this recipe didn't make.*nothing was destroyed\. The commands above/, what);
      }
      assert.doesNotMatch(calls(), /terraform|curl/, `${what}: nothing destroyed, nothing called`);
      assert.ok(existsSync(statefile));
    }
    fresh();
  });

  test("Fastly must show the state to be this deployment, in its account: otherwise nothing is destroyed and the state is kept", async () => {
    const statefile = path.join(ctx.dir, "state", "terraform.tfstate");
    const svc = (id, extra) => ({ [`/service/${id}/details`]: { id, name: id === "svc-1" ? "dnsid-edge-a1b2c3d4" : "dnsid-demo-bank-a1b2c3d4", customer_id: "cust-1", comment: "Made by the dnsid-fastly-compute quick start.", active_version: { number: 1 }, ...extra } });
    for (const [what, answers, said, change] of [
      // The state's verifier id swapped for another service's: Fastly answers with that one's name.
      ["a swapped id", { "/service/svc-9/details": { id: "svc-9", name: "orders-api", customer_id: "cust-1", comment: "" } }, /fastly_service_compute\.verifier svc-9: Fastly names it orders-api, the state dnsid-edge-a1b2c3d4; its comment lacks the recipe's marker/, st => { st.resources.find(r => r.name === "verifier").instances[0].attributes.id = "svc-9"; }],
      ["another account signed in", { "/current_user": { customer_id: "cust-2" } }, /signed in to account cust-2, but the deployment was made in cust-1/],
      ["a service without the marker", svc("svc-2", { comment: "Demo Bank" }), /fastly_service_compute\.demo_bank svc-2: its comment lacks the recipe's marker/],
      ["an active version linked to another store", { "/service/svc-1/version/1/resource": [{ name: "dnsid_edge_config", resource_id: "cfg-orders" }, { name: "dnsid_edge_secrets", resource_id: "store-123" }] }, /active version 1 links dnsid_edge_config to cfg-orders, not fastly_configstore\.policy cfg-1 or fastly_configstore\.policy_b cfg-2/],
      ["a KV store answering with another id", { "/resources/stores/kv/kv-1": { id: "kv-9", name: "dnsid-edge-evidence-a1b2c3d4" } }, /fastly_kvstore\.evidence: Fastly answered for id kv-9, the state has kv-1/],
      ["a KV store of another name", { "/resources/stores/kv/kv-1": { name: "orders-cache" } }, /fastly_kvstore\.evidence kv-1: Fastly names it orders-cache/],
      ["no account recorded", {}, /no account was recorded for this deployment/, () => rmSync(path.join(ctx.dir, "state", "account"))]
    ]) {
      fresh();
      assert.equal((await script("deploy.sh")).code, 0);
      if (change) {
        if (change.length) { const st = JSON.parse(readFileSync(statefile, "utf8")); change(st); writeFileSync(statefile, JSON.stringify(st)); } else change();
      }
      writeFileSync(ctx.log, "");
      const env = { FAKE_API_ANSWERS: JSON.stringify(answers) };
      const { code, out } = await script("teardown.sh", env);
      assert.notEqual(code, 0, what);
      assert.match(out, said, what);
      assert.match(out, /Fastly doesn't show the state to be this deployment, in the account it was made in \(above\); nothing was destroyed, and the state is kept/, what);
      assert.doesNotMatch(calls(), /terraform/, `${what}: nothing destroyed`);
      assert.ok(existsSync(statefile), `${what}: the state is kept`);
      // The dry run, with a login, reports the same; without one it still works offline.
      const dry = await script("teardown.sh", { TEST_ARGS: "--dry-run", ...env });
      assert.notEqual(dry.code, 0, what);
      assert.match(dry.out, said, `${what}, dry run`);
      assert.match(dry.out, /dry run: Fastly doesn't show the state to be this deployment \(above\): teardown\.sh would destroy nothing/);
    }
    // A valid one: KV answered by name only, every check shown, then torn down.
    fresh();
    assert.equal((await script("deploy.sh")).code, 0);
    const dry = await script("teardown.sh", { TEST_ARGS: "--dry-run" });
    assert.equal(dry.code, 0, dry.out.slice(-2000));
    assert.match(dry.out, /shown on Fastly: account cust-1: the one the deployment was made in/);
    assert.match(dry.out, /shown on Fastly: fastly_kvstore\.evidence dnsid-edge-evidence-a1b2c3d4 \(by name: the answer has no id\)/);
    assert.match(dry.out, /shown on Fastly: fastly_service_compute\.verifier dnsid-edge-a1b2c3d4: active version 1 links this deployment's stores/);
    const ok = await script("teardown.sh");
    assert.equal(ok.code, 0, ok.out.slice(-2000));
    assert.ok(!existsSync(path.join(ctx.dir, "state", "account")), "the recorded account goes with the state");
  });

  test("no account recorded: refused without --record-signed-in-account; with it, a matching state is recorded and torn down, another refused", async () => {
    const account = path.join(ctx.dir, "state", "account");
    fresh();
    assert.equal((await script("deploy.sh")).code, 0);
    rmSync(account);
    const refused = await script("teardown.sh");
    assert.notEqual(refused.code, 0);
    assert.match(refused.out, /no account was recorded for this deployment.*teardown\.sh --record-signed-in-account/);
    // Another account's services: nothing recorded, nothing destroyed.
    writeFileSync(ctx.log, "");
    const elsewhere = { FAKE_API_ANSWERS: JSON.stringify({ "/current_user": { customer_id: "cust-2" } }), TEST_ARGS: "--record-signed-in-account" };
    const other = await script("teardown.sh", elsewhere);
    assert.notEqual(other.code, 0);
    assert.match(other.out, /fastly_service_compute\.verifier svc-1: it is in account cust-1/);
    assert.doesNotMatch(calls(), /terraform/);
    assert.ok(!existsSync(account), "not recorded");
    // A resource already gone can't show the account either.
    const gone = await script("teardown.sh", { FAKE_API_ANSWERS: JSON.stringify({ "/service/svc-2/details": null }), TEST_ARGS: "--record-signed-in-account" });
    assert.notEqual(gone.code, 0);
    assert.match(gone.out, /fastly_service_compute\.demo_bank svc-2: Fastly has no such resource, so it can't show account cust-1/);
    const dry = await script("teardown.sh", { TEST_ARGS: "--dry-run --record-signed-in-account" });
    assert.equal(dry.code, 0, dry.out.slice(-2000));
    assert.match(dry.out, /shown on Fastly: account cust-1: signed in; no account was recorded/);
    assert.match(dry.out, /dry run: teardown\.sh --record-signed-in-account would record the signed-in account/);
    assert.ok(!existsSync(account), "the dry run records nothing");
    const ok = await script("teardown.sh", { TEST_ARGS: "--record-signed-in-account" });
    assert.equal(ok.code, 0, ok.out.slice(-2000));
    assert.match(ok.out, /recorded the signed-in account as this deployment's[^]*== torn down/);
  });

  test("a deploy from nothing that stopped before any version was activated is still removable", async () => {
    fresh();
    assert.equal((await script("deploy.sh")).code, 0);
    const never = { ...Object.fromEntries(["svc-1", "svc-2"].map(id => [`/service/${id}/details`, {
      id, name: id === "svc-1" ? "dnsid-edge-a1b2c3d4" : "dnsid-demo-bank-a1b2c3d4", customer_id: "cust-1", comment: "Made by the dnsid-fastly-compute quick start.", active_version: null
    }])), "/service/svc-1/version/1/resource": null, "/service/svc-2/version/1/resource": null };
    const { code, out } = await script("teardown.sh", { FAKE_API_ANSWERS: JSON.stringify(never) });
    assert.equal(code, 0, out.slice(-2000));
    assert.match(out, /fastly_service_compute\.verifier dnsid-edge-a1b2c3d4: never activated, so it has no links to check/);
    assert.doesNotMatch(out, /DOESN'T MATCH/);
    assert.match(out, /== torn down/);
  });

  test("removes only the record deploy.sh wrote: never another file deploy-out names", async () => {
    // A symlink, even to a file that is this deployment's record (its suffix), is never followed.
    const victims = { inState: path.join(ctx.dir, "state", "terraform.tfstate.keep"), other: path.join(ctx.dir, "notes.json"), folder: path.join(ctx.dir, "a-folder"),
      symlink: path.join(ctx.dir, "linked.json"), text: path.join(ctx.dir, "notes.txt"), climbing: path.join(ctx.dir, "state", "..", "climbed.txt") };
    const linkedTo = path.join(ctx.dir, "kept-record.json");
    for (const [what, target] of Object.entries(victims)) {
      fresh();
      assert.equal((await script("deploy.sh")).code, 0);
      if (what === "symlink") { writeFileSync(linkedTo, '{"suffix":"a1b2c3d4"}'); rmSync(target, { force: true }); symlinkSync(linkedTo, target); }
      else if (what === "folder") mkdirSync(target, { recursive: true }); else writeFileSync(target, ["text", "climbing"].includes(what) ? "keep me" : '{"suffix":"0badc0de"}');
      writeFileSync(path.join(ctx.dir, "state", "deploy-out"), `${target}\n`);
      const { code, out } = await script("teardown.sh");
      assert.equal(code, 0, out.slice(-2000));
      assert.match(out, /not removed: .* (is in .* but isn't the record|isn't this deployment's record)/, what);
      assert.ok(existsSync(target), `${what}: left as it was`);
      if (what === "symlink") assert.ok(lstatSync(target).isSymbolicLink() && existsSync(linkedTo), "the link and the file it names are both left");
      if (!["symlink", "folder"].includes(what)) rmSync(target);
    }
    // The demo's sidecar beside the record goes with it only when it is a regular file naming the record's deployed_at:
    // a link, a folder, a malformed file or another deployment's is kept.
    for (const what of ["link", "folder", "malformed", "another deployment's", "this deployment's"]) {
      fresh();
      assert.equal((await script("deploy.sh")).code, 0);
      const side = path.join(ctx.dir, "deploy.json.revocation-before.json");
      const deployedAt = JSON.parse(readFileSync(path.join(ctx.dir, "deploy.json"), "utf8")).deployed_at;
      if (what === "link") { writeFileSync(linkedTo, "keep me"); symlinkSync(linkedTo, side); } else if (what === "folder") mkdirSync(side);
      else writeFileSync(side, { malformed: "{not json", "another deployment's": '{"deployed_at":"2026-01-01T00:00:00.000Z"}' }[what] ?? JSON.stringify({ deployed_at: deployedAt }));
      const { code, out } = await script("teardown.sh");
      assert.equal(code, 0, out.slice(-2000));
      assert.ok(!existsSync(path.join(ctx.dir, "deploy.json")), `${what}: the record removed`);
      if (what === "this deployment's") { assert.ok(!existsSync(side), "its own sidecar removed with it"); continue; }
      assert.match(out, /not removed: .*deploy\.json\.revocation-before\.json isn't this deployment's/, what);
      assert.ok(lstatSync(side), `${what}: the sidecar kept`);
      rmSync(side, { recursive: true });
    }
    assert.equal(readFileSync(linkedTo, "utf8"), "keep me", "what the link named is untouched");
  });

  test("one run at a time on a state folder: a second is refused; a lock left by a process that is gone is taken over", async () => {
    fresh();
    assert.equal((await script("deploy.sh")).code, 0);
    const lock = path.join(ctx.dir, "state", "lock");
    mkdirSync(lock);
    writeFileSync(path.join(lock, "pid"), `${process.pid}\n`);   // a live process holds it
    writeFileSync(ctx.log, "");
    for (const [name, args] of [["teardown.sh", ""], ["deploy.sh", "--update"], ["deploy.sh", "--record"], ["deploy.sh", "--dry-run"]]) {
      const { code, out } = await script(name, { TEST_ARGS: args });
      assert.notEqual(code, 0, name);
      assert.match(out, new RegExp(`${name.replace(".", "\\.")}: another deploy\\.sh or teardown\\.sh \\(pid ${process.pid}\\) is working on .*; nothing was changed`), name);
    }
    assert.equal(calls(), "", "no terraform, curl or Fastly CLI call");
    const gone = spawnSync("true").pid;
    writeFileSync(path.join(lock, "pid"), `${gone}\n`);
    const { code, out } = await script("teardown.sh");
    assert.equal(code, 0, out.slice(-2000));
    assert.match(out, new RegExp(`the lock in .* was left by a process that is gone \\(pid ${gone}\\): taking it over`));
    assert.ok(!existsSync(lock), "released at the end");
  });

  test("a lock left by a process that is gone, taken over by 40 runs at once: exactly one holds it, in every round", async () => {
    const state = path.join(ctx.dir, "race");
    const holders = path.join(state, "holders");
    const takerScript = path.join(ctx.dir, "taker.sh");
    stub(takerScript, '. scripts/lib/lock.sh\ntake_lock taker\necho $$ >> "$STATE_DIR/holders"\nsleep 2');
    for (let round = 1; round <= 8; round++) {
      rmSync(state, { recursive: true, force: true });
      mkdirSync(path.join(state, "lock"), { recursive: true });
      writeFileSync(path.join(state, "lock", "pid"), `${spawnSync("true").pid}\n`);
      const runs = await Promise.all(Array.from({ length: 40 }, () => run("bash", [takerScript], { cwd: root, env: { ...process.env, STATE_DIR: state } })
        .then(() => 0, error => error.code)));
      const held = readFileSync(holders, "utf8").trim().split("\n");
      assert.equal(held.length, 1, `round ${round}: ${held.length} holders`);
      assert.deepEqual([runs.filter(c => c === 0).length, runs.filter(c => c === 1).length], [1, 39], `round ${round}: the others refused`);
      assert.ok(!existsSync(path.join(state, "lock")), `round ${round}: released`);
      assert.deepEqual(readdirSync(state).sort(), ["holders"], `round ${round}: no takeover or stale folder left`);
    }
  });

  test("a suffix kept from an earlier deployment that isn't the state's: refused, with the commands for both", async () => {
    fresh();
    await script("deploy.sh");
    writeFileSync(path.join(ctx.dir, "state", "suffix"), "0badc0de\n");
    writeFileSync(ctx.log, "");
    const { code, out } = await script("teardown.sh");
    assert.notEqual(code, 0);
    assert.doesNotMatch(out, /NOT MADE BY THIS RECIPE/, "the resources carry the state's own suffix");
    assert.match(out, /the suffix kept in .*state\/suffix \(0badc0de\) isn't this state's \(a1b2c3d4\).*\n.*printf '%s\\n' a1b2c3d4 > ".*state\/suffix" && STATE_DIR=".*state" scripts\/teardown\.sh && printf '%s\\n' 0badc0de > /);
    assert.doesNotMatch(calls(), /terraform|curl/, "nothing destroyed, nothing called");
    writeFileSync(path.join(ctx.dir, "state", "suffix"), "a1b2c3d4\n");
    assert.equal((await script("teardown.sh")).code, 0, "with the state's suffix, it tears down");
  });

  test("destroys from the state, lists what it removed, checks the account, and removes the state and a custom DEPLOY_OUT", async () => {
    fresh();
    const custom = path.join(ctx.dir, "custom-out.json");
    assert.equal((await script("deploy.sh", { DEPLOY_OUT: custom })).code, 0);
    assert.ok(existsSync(custom));
    const { code, out } = await script("teardown.sh");
    assert.equal(code, 0, out.slice(-2000));
    assert.match(calls(), /terraform -chdir=infra destroy -input=false -auto-approve/);
    assert.match(out, /fastly_service_compute\.verifier/);
    assert.match(out, /nothing with the suffix a1b2c3d4 is left in the account/);
    assert.ok(!existsSync(path.join(ctx.dir, "state", "terraform.tfstate")));
    assert.ok(!existsSync(path.join(ctx.dir, "state", "suffix")));
    assert.ok(!existsSync(custom), "the custom DEPLOY_OUT, with its evidence token, is removed");
    assert.match(calls(), /curl -fsS -K - .*https:\/\/api\.fastly\.com\/resources\/stores\/secret\?limit=200\ncurl: the token on stdin/);
    assert.ok(!calls().includes("test-token"), "the Fastly token is never on a command line");
  });
});

describe("selecting a test build (scripts/build.mjs --test-build)", () => {
  const out = tempDir();
  after(() => rmSync(out, { recursive: true, force: true }));

  test("--test-build wraps the verifier and packages it under pkg/test/; the published build carries none of it", async () => {
    await build(["--target", "verifier", "--test-build", "cpu-overrun", "--out", path.join(out, "cpu"), "--pkg-dir", path.join(out, "pkg")]);
    assert.match(readFileSync(path.join(out, "cpu", "dnsid-edge", "bundle.js"), "utf8"), /x-dnsid-test-build/);
    assert.ok(existsSync(path.join(out, "pkg", "test", "dnsid-edge-cpu-overrun.tar.gz")));
    assert.ok(!existsSync(path.join(out, "pkg", "dnsid-edge.tar.gz")), "never written as the published package");
    await build(["--target", "verifier", "--out", path.join(out, "plain"), "--pkg-dir", path.join(out, "pkg")]);
    const bundle = readFileSync(path.join(out, "plain", "dnsid-edge", "bundle.js"), "utf8");
    for (const word of ["x-dnsid-test-build", "withheld by the full-scan", "burnCpu"]) assert.ok(!bundle.includes(word), word);
    await assert.rejects(build(["--target", "verifier", "--test-build", "faster", "--out", path.join(out, "x")]), /--test-build must be one of/);
  });
});

// The scripts run under the Mac's own /bin/bash, 3.2: there an empty array is unset, so under `set -u` "${a[@]}" stops
// the script; the guarded form ${a[@]+"${a[@]}"} doesn't. Every shell script here, the demo kit's and the skill's.
describe("every shell script runs under bash 3.2", () => {
  const bash4 = [
    [/\$\{\w+\[[@*]\]\}/, "an array expansion without the ${a[@]+\"${a[@]}\"} guard (unbound when empty under set -u)"],
    [/\b(declare|local|typeset) -[a-zA-Z]*[An]/, "associative arrays or namerefs"],
    [/\b(mapfile|readarray|coproc)\b|shopt -s globstar|wait -n\b/, "a bash 4 builtin"],
    [/\$\{\w+(\[[^\]]*\])?(,,?|\^\^?|@[QEPAaUuLK])\}/, "case modification or @ transformation"],
    [/&>>|\|&|;;&|;&/, "a bash 4 operator"],
    [/\$\{\w+\[-\d+\]\}/, "a negative array index"],
  ];
  const sh = dir => existsSync(dir) ? readdirSync(dir, { recursive: true }).filter(f => /\.sh$/.test(f)).map(f => path.join(dir, f)) : [];
  const files = [root, path.join(root, "../../internal-demos/dnsid-fastly-compute"), path.join(root, "../../agent-skill/dnsid-fastly-compute")]
    .flatMap(base => ["scripts", "publish"].flatMap(d => sh(path.join(base, d))));
  test("uses no bash 4 feature", () => {
    assert.ok(files.some(f => f.endsWith("deploy.sh")) && files.some(f => f.endsWith("teardown.sh")), files.join(", "));
    const found = files.flatMap(file => readFileSync(file, "utf8").split("\n").flatMap((line, i) =>
      bash4.filter(([re]) => re.test(line.replace(/\$\{(\w+)\[@\]\+"\$\{\1\[@\]\}"\}/g, ""))).map(([, why]) => `${path.relative(root, file)}:${i + 1}: ${why}`)));
    assert.deepEqual(found, []);
  });

  test("falls back to shasum where sha256sum is absent (a Mac has only shasum)", () => {
    assert.deepEqual(files.filter(f => /\bsha256sum\b/.test(readFileSync(f, "utf8")) && !/shasum -a 256/.test(readFileSync(f, "utf8"))).map(f => path.relative(root, f)), []);
  });
});
