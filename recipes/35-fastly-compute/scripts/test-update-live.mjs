#!/usr/bin/env node
// The live test of a staged update and its rollback, on the deployment in $STATE_DIR ($DEPLOY_OUT), after the live
// suite and before the revocation; it leaves the deployment serving what it served before. Readiness signs as
// $DNSID_AGENT_ID with $DNSID_AGENT_KEY_FILE (an ACTIVE agent the trust list admits). Writes $LIVE_OUT/report.json:
// {cases: [{id, expect, got, pass, detail}], gates, timings}; exits 0 only when every case passed.
//   1. The gates' facts, read only, values redacted (field names and types): G1 the staging-IP answer, G4 Fastly's
//      validation, G5 a KV store's answer and what `version` in a service's details is, G6 the answering version on a
//      request, of each service (a case of its own: an update needs it), G7 the fields teardown's ownership check reads.
//   2. scripts/deploy.sh --update adding a governance ID no agent uses (dnsid-update-test.invalid): staging readiness,
//      activation, production readiness; the candidate slot written, the slot that served untouched.
//   3. scripts/deploy.sh --rollback: the earlier versions active again, their policy link back (G2), the original trust
//      serving, readiness passed; how long it took (G3, one observation).
//   4. The automatic revert, through the shipped path with no test-only code: --update --no-staging with every trusted
//      governance pinned to a key no agent has (any pin it had replaced), so production readiness fails once the new
//      version serves, and the update reverts itself. Then the original versions serve again, and a second --rollback,
//      with nothing to reactivate, checks them and leaves the record confirmed.
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { apiRequest } from "./lib/inventory.mjs";
import { digest, discover, items, stateIds } from "./lib/lifecycle.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const stateDir = process.env.STATE_DIR ?? path.join(process.env.HOME, ".dnsid-fastly-compute/state");
const out = process.env.LIVE_OUT ?? path.join(root, "live-out");
mkdirSync(out, { recursive: true });
if (!process.env.FASTLY_API_TOKEN) process.env.FASTLY_API_TOKEN = spawnSync("fastly", ["auth", "token"], { encoding: "utf8" }).stdout?.trim() ?? "";
const api = (method, p) => apiRequest(method, p);
const ids = stateIds(JSON.parse(readFileSync(path.join(stateDir, "terraform.tfstate"), "utf8")));
const record = () => JSON.parse(readFileSync(process.env.DEPLOY_OUT ?? path.join(stateDir, "deploy.json"), "utf8"));
const cases = [], gates = {}, timings = {};
const add = (id, expect, got, pass, detail = "") => { cases.push({ id, expect, got, pass: Boolean(pass), detail }); console.log(`${pass ? "PASS" : "FAIL"} ${id}: ${got}`); };
/** Field names and types only, never values. */
const shape = v => (Array.isArray(v) ? (v.length ? [shape(v[0])] : []) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, shape(x)])) : v === null ? "null" : typeof v);
const read = async p => api("GET", p).then(body => ({ body }), error => ({ error: error.message.replace(/svc-|[A-Za-z0-9]{20,}/g, "<id>") }));
const serving = async () => { const s = await discover(ids, api); return { ...s, a: digest(await items(api, ids.stores.a)), b: digest(await items(api, ids.stores.b)) }; };
let runs = 0;
function deploy(args, env = {}) {
  const started = Date.now();
  const run = spawnSync("bash", [path.join(root, "scripts/deploy.sh"), ...args], { encoding: "utf8", env: { ...process.env, ...env }, maxBuffer: 64 * 1024 * 1024 });
  const log = `${run.stdout}${run.stderr}`;
  writeFileSync(path.join(out, `deploy-${++runs}${args.join("").replace(/-+/g, "-")}.log`), log);
  return { code: run.status, log, seconds: Math.round((Date.now() - started) / 1000) };
}

try {
  // 1. The gates' facts (reads only).
  const before = await serving();
  const v = before.verifier;
  const details = await read(`/service/${ids.verifier}/details`);
  const versions = await read(`/service/${ids.verifier}/version`);
  const latest = Math.max(...[versions.body ?? []].flat().map(x => x.number ?? 0));
  gates.G1 = await read(`/service/${ids.verifier}/version/${v}/domain?include=staging_ips`).then(r => ({ answer: shape(r.body), error: r.error }));
  gates.G4 = await read(`/service/${ids.verifier}/version/${v}/validate`).then(r => ({ answer: shape(r.body), error: r.error }));
  const kv = await read(`/resources/stores/kv/${(JSON.parse(readFileSync(path.join(stateDir, "terraform.tfstate"), "utf8")).resources.find(r => r.type === "fastly_kvstore")?.instances[0].attributes.id)}`);
  const detailVersion = details.body?.version?.number ?? details.body?.version;
  gates.G5 = { kv_store_answer: shape(kv.body), kv_answer_has_id: kv.body ? "id" in kv.body : null, details_version_is: detailVersion === v ? "the active version" : detailVersion === latest ? "the latest version" : "neither the active nor the latest version",
    active_version: v, latest_version: latest };
  const said = async (url, name) => (await fetch(url, { signal: AbortSignal.timeout(20_000) }).catch(() => null))?.headers.get(name) ?? null;
  const [verifierSaid, bankSaid] = [await said(`${record().endpoint}/accounts`, "x-dnsid-service-version"), await said(record().bypass.origin_direct, "x-demo-bank-service-version")];
  gates.G6 = { header: verifierSaid ? "present" : "absent", matches_active: verifierSaid ? Number(verifierSaid) === v : null,
    bank_header: bankSaid ? "present" : "absent", bank_matches_active: bankSaid ? Number(bankSaid) === before.bank : null };
  gates.G7 = { current_user: shape((await read("/current_user")).body), service_details: shape(details.body), version_links: shape((await read(`/service/${ids.verifier}/version/${v}/resource`)).body),
    config_store: shape((await read(`/resources/stores/config/${ids.stores.a}`)).body), kv_store: shape(kv.body) };
  const g7 = gates.G7.service_details;
  add("gate-facts", "the fields the scripts read are there", Object.keys(g7 ?? {}).filter(k => ["customer_id", "comment", "active_version"].includes(k)).join(", "),
    g7 && ["customer_id", "comment", "active_version"].every(k => k in g7) && Array.isArray(gates.G7.version_links), JSON.stringify(gates));
  add("gate-G6", "each service says it is its active version (readiness requires it)", `verifier ${gates.G6.header}, Demo Bank ${gates.G6.bank_header}`,
    gates.G6.matches_active && gates.G6.bank_matches_active);

  // 2. A staged update: a second governance ID no agent uses.
  const trust = record().trusted_governance;
  const up = deploy(["--update"], { DNSID_TRUSTED_GOVERNANCE: `${trust},dnsid-update-test.invalid` });
  timings.update_s = up.seconds;
  const after = await serving();
  const candidate = before.slot === "a" ? "b" : "a";
  add("update-staged", "exit 0, checked on staging, activated, then checked on production", `exit ${up.code}`,
    up.code === 0 && /readiness on staging .*\n[^]*activation accepted[^]*pass 2 of 2 in a row/.test(up.log), up.log.split("\n").filter(l => /^== (readiness|updated|STOPPED)/.test(l)).join(" | "));
  add("update-candidate-slot", `the new version serves on slot ${candidate}, which holds the new ID`, `verifier ${after.verifier} on slot ${after.slot}`,
    after.verifier !== before.verifier && after.slot === candidate && (await items(api, ids.stores[candidate]))["trusted.accounts"]?.includes("dnsid-update-test.invalid"));
  add("update-active-slot-untouched", `slot ${before.slot} as it was`, after[before.slot] === before[before.slot] ? "unchanged" : "changed", after[before.slot] === before[before.slot]);
  add("update-demo-bank-unchanged", "Demo Bank's version as it was (its bundle didn't change)", `Demo Bank ${after.bank}`, after.bank === before.bank);

  // 3. --rollback.
  const back = deploy(["--rollback"]);
  timings.rollback_s = back.seconds;
  timings.rollback_readiness_attempts = (back.log.match(/readiness on production after the rollback/g) ?? []).length;
  const restored = await serving();
  add("rollback-versions", "the earlier versions active again", `verifier ${restored.verifier}, Demo Bank ${restored.bank}`, back.code === 0 && restored.verifier === before.verifier && restored.bank === before.bank);
  add("rollback-links", `G2: the earlier version's policy link is slot ${before.slot} again`, `slot ${restored.slot}`, restored.slot === before.slot && restored[before.slot] === before[before.slot]);
  add("rollback-trust", "the original trust list serves", record().trusted_governance === trust ? "the original" : "another", record().trusted_governance === trust);
  add("rollback-readiness", "readiness passed after the rollback", /rolled back: .* confirmed by readiness/.test(back.log) ? "passed" : "not confirmed", /rolled back: .* confirmed by readiness/.test(back.log),
    `G3, one observation: ${back.seconds} s for the rollback command, ${timings.rollback_readiness_attempts} readiness attempt(s)`);

  // 4. The automatic revert: every trusted governance pinned to a key no agent has, without staging.
  const pinned = trust.split(",").map(e => `${e.split("#")[0]}#${"A".repeat(42)}E`).join(",");
  const revert = deploy(["--update", "--no-staging"], { DNSID_TRUSTED_GOVERNANCE: pinned, READINESS_DEADLINE_S: process.env.READINESS_DEADLINE_S ?? "120" });
  timings.revert_s = revert.seconds;
  // The record is left unconfirmed by the failed update; --rollback, with nothing to reactivate, checks what serves
  // and confirms it again.
  const settle = deploy(["--rollback"]);
  const final = await serving();
  add("revert-after-production-failure", "refused on production once the new version served, then reverted by itself and confirmed",
    `exit ${revert.code}`, revert.code !== 0 && /failed readiness on production: reactivating[^]*reverted: verifier version \d+ serves again, confirmed by readiness/.test(revert.log),
    revert.log.split("\n").filter(l => /^== (WARNING|readiness on production|the new verifier|reverted|REVERT|STOPPED)/.test(l)).join(" | "));
  add("serving-original", "the deployment serves what it did before this test", `verifier ${final.verifier} on slot ${final.slot}, Demo Bank ${final.bank}`,
    settle.code === 0 && record().confirmed === true && final.verifier === before.verifier && final.slot === before.slot && final.bank === before.bank && final[before.slot] === before[before.slot],
    /are already active: checking them/.test(settle.log) ? "a second --rollback found them active and checked them" : settle.log.slice(-300));
} catch (error) {
  add("update-test", "the test ran to its end", `couldn't complete: ${error.message}`, false);
}
writeFileSync(path.join(out, "report.json"), `${JSON.stringify({ cases, gates, timings }, null, 2)}\n`);
process.exit(cases.length && cases.every(c => c.pass) ? 0 : 1);
