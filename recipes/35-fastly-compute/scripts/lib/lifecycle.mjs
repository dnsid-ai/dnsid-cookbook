#!/usr/bin/env node
// Staged, checked updates and rollback. Terraform only makes drafts
// (infra/main.tf); what serves is decided here, from what Fastly says is active, never from the Terraform state alone.
// The Fastly API (https://www.fastly.com/documentation/reference/api/), through curl as scripts/lib/inventory.mjs does:
//   GET /service/{id}/details                              active_version: what serves
//   GET /service/{id}/version/{n}/resource                 the version's links: dnsid_edge_config names its policy slot
//   GET /resources/stores/config/{id}/items                a slot's entries
//   GET /service/{id}/version/{n}/validate                 Fastly's own check of a draft (its answer's shape isn't
//                                                          documented: gate G4; reported, never taken as proof)
//   PUT /service/{id}/version/{n}/activate/staging         staging; deactivate/staging undoes it
//   GET /service/{id}/version/{n}/domain?include=staging_ips   the staging IP (named in Fastly's staging guide only, the
//                                                          field not at all: gate G1; none found means no staging)
//   PUT /service/{id}/version/{n}/activate                 activation, and reactivation of an earlier version
// $STATE_DIR/lifecycle.json (never in DEPLOY_OUT; no secrets, no agent) holds `current` (what was last confirmed
// serving: each service's version, the policy slot, the slot's entries' digest, the bundles' digests, the origin
// contract), `previous` (the rollback target), `candidate` (an update in progress) and `phase`. It is written before
// each step, aside and renamed into place, so an interrupted run is picked up from what Fastly then shows.
//   node scripts/lib/lifecycle.mjs prepare  <state> <lifecycle> <record> <tfvars out> <candidate trust> [--dry-run]
//   node scripts/lib/lifecycle.mjs guard    <active slot>              (terraform show -json of the plan on stdin)
//   node scripts/lib/lifecycle.mjs rollout  <state> <lifecycle> <record> <outputs> <build info> <candidate trust> [--no-staging]
//   node scripts/lib/lifecycle.mjs start    <state> <lifecycle> <outputs> <build info>      (a deploy from nothing)
//   node scripts/lib/lifecycle.mjs confirm  <lifecycle> <outcome>
//   node scripts/lib/lifecycle.mjs rollback <state> <lifecycle> <record>
// `prepare` writes the Terraform variables (the candidate slot, and the active slot's entries to keep) to <tfvars out>.
// Exit 0: done. Exit 1: stopped or failed (said why, and what serves). Exit 3 (prepare): an interrupted update was
// settled, confirmed or reverted, and readiness confirmed what serves; nothing to apply.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import https from "node:https";
import { isIP } from "node:net";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { apiRequest } from "./inventory.mjs";

export class Stop extends Error {}
const SLOT_STORES = { a: "fastly_configstore.policy", b: "fastly_configstore.policy_b" };
const other = slot => (slot === "a" ? "b" : "a");
const sleep = s => new Promise(r => setTimeout(r, s * 1000));
const say = line => console.log(`== ${line}`);
export const digest = entries => createHash("sha256").update(JSON.stringify(Object.entries(entries ?? {}).sort())).digest("hex");

/** The ids the Terraform state holds: both services and both policy slots' stores. */
export function stateIds(state) {
  const top = address => (state.resources ?? []).find(r => r.mode === "managed" && !r.module && `${r.type}.${r.name}` === address)?.instances?.[0]?.attributes?.id;
  return { verifier: top("fastly_service_compute.verifier"), bank: top("fastly_service_compute.demo_bank"), stores: { a: top(SLOT_STORES.a), b: top(SLOT_STORES.b) } };
}

const number = v => (typeof v === "number" ? v : v?.number ?? null);

/** What Fastly serves: each service's active version, and the policy slot the verifier's active version links. */
export async function discover(ids, api) {
  if (!ids.verifier || !ids.bank || !ids.stores.a || !ids.stores.b) throw new Stop("the state doesn't name both services and both policy slots: this deployment predates staged updates; take it down and deploy it again");
  const active = async id => number((await api("GET", `/service/${encodeURIComponent(id)}/details`))?.active_version);
  const [verifier, bank] = [await active(ids.verifier), await active(ids.bank)];
  if (!verifier || !bank) throw new Stop(`Fastly shows no active version of ${!verifier ? "the verifier" : "Demo Bank"}`);
  const links = await api("GET", `/service/${encodeURIComponent(ids.verifier)}/version/${verifier}/resource`);
  if (!Array.isArray(links)) throw new Error("the verifier's links: the answer isn't an array");
  const config = links.filter(l => l?.name === "dnsid_edge_config").map(l => l.resource_id);
  if (config.length !== 1) throw new Stop(`the verifier's active version ${verifier} has ${config.length} policy links, not one`);
  const slot = Object.keys(ids.stores).find(s => ids.stores[s] === config[0]);
  if (!slot) throw new Stop(`the verifier's active version ${verifier} links the policy store ${config[0]}, which is neither of this deployment's slots`);
  return { verifier, bank, slot };
}

/** A slot's entries as Fastly serves them. */
export async function items(api, storeId) {
  const answer = await api("GET", `/resources/stores/config/${encodeURIComponent(storeId)}/items`);
  const list = Array.isArray(answer) ? answer : answer?.data;
  if (!Array.isArray(list)) throw new Error(`the Config Store ${storeId}'s items: the answer isn't a list`);
  return Object.fromEntries(list.map(i => [i.item_key, i.item_value]));
}

/** What in a saved plan would touch what serves: the active slot's store or entries, a service activated, anything deleted. */
export function guardPlan(plan, activeSlot) {
  const problems = [];
  const touched = [SLOT_STORES[activeSlot], SLOT_STORES[activeSlot].replace("fastly_configstore.", "fastly_configstore_entries.")];
  for (const { address, change = {} } of plan.resource_changes ?? []) {
    const actions = change.actions ?? [];
    if (touched.includes(address) && actions.some(a => !["no-op", "read"].includes(a))) problems.push(`${address} (the active slot ${activeSlot}) would be ${actions.join(" and ")}d`);
    else if (actions.includes("delete")) problems.push(`${address} would be deleted`);
    if (address.startsWith("fastly_service_compute.") && (change.after?.activate !== false || change.after?.stage === true)) problems.push(`${address} would be activated or staged by the apply`);
  }
  return problems;
}

/** The staging address Fastly gives a version's domain (gate G1: any IP address under a key naming staging), or null. */
export async function stagingAddress(api, service, version, host) {
  const answer = await api("GET", `/service/${encodeURIComponent(service)}/version/${version}/domain?include=staging_ips`);
  const domains = [answer].flat().filter(d => !host || d?.name === host);
  const found = [];
  const walk = (value, staging) => {
    if (typeof value === "string" && staging && isIP(value)) found.push(value);
    else if (value && typeof value === "object") for (const [k, v] of Object.entries(value)) walk(v, staging || /staging/i.test(k));
  };
  walk(domains, false);
  return found[0] ?? null;
}

/** Runs scripts/lib/readiness.mjs until it passes `passes` times in a row, or the deadline passes. */
export function readinessRunner(record) {
  const script = path.join(path.dirname(fileURLToPath(import.meta.url)), "readiness.mjs");
  return async ({ label, connect, version, bank, trust, passes = 1 }) => {
    const until = Date.now() + Number(process.env.READINESS_DEADLINE_S ?? 300) * 1000;
    for (let attempt = 1, inRow = 0; ; attempt++) {
      say(`readiness on ${label}${passes > 1 ? `, pass ${inRow + 1} of ${passes} in a row` : ""}${attempt > 1 ? ` (attempt ${attempt})` : ""}`);
      const env = { ...process.env, READINESS_CONNECT: connect ?? "", READINESS_VERSION: version ? String(version) : "", READINESS_BANK_VERSION: bank ? String(bank) : "", READINESS_TRUST: trust ?? "" };
      const ok = spawnSync(process.execPath, [script, record], { stdio: ["ignore", "inherit", "inherit"], env }).status === 0;
      inRow = ok ? inRow + 1 : 0;
      if (inRow >= passes) return true;
      if (Date.now() >= until) return false;
      if (!ok) await sleep(Number(process.env.READINESS_RETRY_S ?? 10));
    }
  };
}

/** Demo Bank on its staging address: without the secret, with forged identity headers, and with a wrong secret, refused. */
export async function bankFailsClosed(origin, connect) {
  const { hostname } = new URL(origin);
  const ask = headers => new Promise((resolve, reject) => {
    https.get(`${origin}/accounts`, { headers, servername: hostname, lookup: (n, o, cb) => (o?.all ? cb(null, [{ address: connect, family: isIP(connect) }]) : cb(null, connect, isIP(connect))), timeout: 20_000 }, res => {
      let text = "";
      res.setEncoding("utf8").on("data", c => { text += c; }).on("end", () => { try { resolve([res.statusCode, JSON.parse(text).reason]); } catch { resolve([res.statusCode, null]); } });
    }).on("timeout", function () { this.destroy(new Error("no answer within 20 s")); }).on("error", reject);
  });
  const failures = [];
  for (const [what, headers, reason] of [["no origin secret", {}, "origin_secret_missing"],
    ["forged identity headers, no secret", { "x-dnsid-verified-domain": "victim.example", "x-dnsid-governance": "dnsid-sandbox.io" }, "origin_secret_missing"],
    ["a wrong origin secret", { "x-origin-auth": "0".repeat(64), "x-dnsid-verified-domain": "victim.example" }, "origin_secret_invalid"]]) {
    const [status, got] = await ask(headers).catch(error => [0, error.message]);
    console.log(`readiness: ${status === 403 && got === reason ? "ok  " : "FAIL"} Demo Bank on staging, ${what}: 403 ${reason} (got ${status} ${got})`);
    if (status !== 403 || got !== reason) failures.push(what);
  }
  return failures.length === 0;
}

export function readLife(file) {
  try { return JSON.parse(readFileSync(file, "utf8")); } catch { return null; }
}

export function writeLife(file, life) {
  const aside = `${file}.${process.pid}.tmp`;
  writeFileSync(aside, `${JSON.stringify({ ...life, updated_at: new Date().toISOString() }, null, 2)}\n`, { mode: 0o600 });
  renameSync(aside, file);
}

/** Activates a version; when the call fails, what Fastly then shows active decides (an activation that went through is reported as such). */
async function activate(api, id, version, what) {
  try {
    await api("PUT", `/service/${encodeURIComponent(id)}/version/${version}/activate`);
  } catch (error) {
    const now = number((await api("GET", `/service/${encodeURIComponent(id)}/details`).catch(() => null))?.active_version);
    if (now !== version) throw new Stop(`activating ${what} version ${version} failed (${error.message}); Fastly shows version ${now ?? "unknown"} active`);
  }
  say(`${what} version ${version}: activation accepted by Fastly's API (not yet confirmed by readiness)`);
}

const unstage = (api, id, version) => api("PUT", `/service/${encodeURIComponent(id)}/version/${version}/deactivate/staging`).catch(error => say(`couldn't take version ${version} off staging (${error.message}); it serves no production traffic`));

/**
 * Before the plan of an update: what serves (from Fastly), an interrupted update settled, the baseline readiness on
 * production (signed, with the agent's governance in the candidate's trust list), and the active slot's entries for
 * Terraform to keep. Returns { active, candidate, kept } or { settled: true }.
 */
export async function prepare({ ids, life, api, readiness, write, trust, dryRun }) {
  if (!life?.current) throw new Stop("this deployment has no lifecycle record ($STATE_DIR/lifecycle.json): it predates staged updates; take it down and deploy it again");
  const found = await discover(ids, api);
  const { current: cur, candidate: cand } = life;
  say(`Fastly serves verifier version ${found.verifier} (policy slot ${found.slot}) and Demo Bank version ${found.bank}`);
  const agent = () => {
    if (!process.env.DNSID_AGENT_ID || !process.env.DNSID_AGENT_KEY_FILE) {
      throw new Stop("an update needs a readiness agent: DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE, an ACTIVE agent the new /accounts trust list admits (never a revoked or disposable one). Nothing was changed");
    }
  };
  // An update interrupted once an activation was sent ("activating bank": the verifier was confirmed, then Demo Bank's
  // activation sent): settled from what Fastly shows. When that activation didn't go through, it continues as usual.
  const bankStep = life.phase === "activating bank";
  if (!dryRun && cand?.verifier && ["activating", "activated", "activating bank"].includes(life.phase)
    && (bankStep ? found.verifier === cur.verifier && found.bank === cand.demo_bank : found.verifier === cand.verifier && found.bank === cur.demo_bank)) {
    agent();
    const { staged, ...c } = cand;
    const settled = bankStep ? { ...cur, demo_bank: c.demo_bank, bundles: c.bundles } : { ...c, demo_bank: cur.demo_bank, bundles: { ...c.bundles, "demo-bank": cur.bundles["demo-bank"] } };
    say(`an earlier update stopped after activating ${bankStep ? `Demo Bank version ${c.demo_bank}` : `verifier version ${c.verifier}`}: checking it on production before anything else`);
    if (await readiness({ label: `production (verifier version ${settled.verifier}, Demo Bank version ${settled.demo_bank})`, version: settled.verifier, bank: settled.demo_bank, trust, passes: 2 })) {
      if (staged && !bankStep) await unstage(api, ids.verifier, c.verifier);
      write({ ...life, previous: bankStep ? life.previous : cur, current: settled, candidate: null, phase: "confirmed", outcome: "the interrupted update was confirmed" });
      say(`the interrupted update is confirmed: verifier version ${settled.verifier} and Demo Bank version ${settled.demo_bank} serve${!bankStep && c.demo_bank !== cur.demo_bank ? "; Demo Bank's new version wasn't activated: run --update again for it" : ""}`);
      return { settled: true };
    }
    if (!await revert({ api, ids, life, to: cur, readiness, write, why: "the interrupted update's version failed readiness" })) throw new Stop("the interrupted update failed readiness and its revert is INCOMPLETE or UNVERIFIED (above)");
    return { settled: true };
  }
  if (found.verifier !== cur.verifier || found.bank !== cur.demo_bank || found.slot !== cur.slot) {
    throw new Stop(`Fastly's active versions aren't the ones recorded as serving (verifier ${cur.verifier}, slot ${cur.slot}, Demo Bank ${cur.demo_bank}): changed outside this recipe? Nothing was changed. scripts/deploy.sh --rollback returns to the recorded ones`);
  }
  const kept = await items(api, ids.stores[found.slot]);
  if (digest(kept) !== cur.policy_sha256) say(`NOTE: slot ${found.slot}'s entries differ from what was confirmed serving (edited in Fastly?); they are kept as Fastly serves them`);
  const result = { active: found.slot, candidate: other(found.slot), kept };
  if (dryRun) return result;
  agent();
  if (cand?.staged) await unstage(api, ids.verifier, cand.verifier);
  if (!await readiness({ label: "production, before the update", version: cur.verifier, bank: cur.demo_bank, trust })) {
    throw new Stop("the deployment doesn't pass readiness as it is (above), or the readiness agent's governance isn't in the update's /accounts trust list: nothing was changed. Missing configuration or a missing origin secret also stops it here: then tear the deployment down and deploy it again");
  }
  write({ ...life, candidate: { slot: result.candidate }, phase: "planned" });
  return result;
}

/** Back to `to`: each service whose active version isn't `to`'s reactivated, then readiness. Never destroys anything. */
async function revert({ api, ids, life, to, readiness, write, why }) {
  say(`${why}: reactivating verifier version ${to.verifier} and Demo Bank version ${to.demo_bank}`);
  try {
    for (const [id, version, what] of [[ids.verifier, to.verifier, "the verifier"], [ids.bank, to.demo_bank, "Demo Bank"]]) {
      const now = number((await api("GET", `/service/${encodeURIComponent(id)}/details`))?.active_version);
      if (now !== version) await activate(api, id, version, what);
    }
  } catch (error) {
    write({ ...life, phase: "revert incomplete", outcome: why });
    say(`REVERT INCOMPLETE (${error.message}). Run scripts/deploy.sh --rollback, or reactivate by hand: fastly service-version activate --service-id ${ids.verifier} --version ${to.verifier}`);
    return false;
  }
  const ok = await readiness({ label: `production after the revert (verifier version ${to.verifier})`, version: to.verifier, bank: to.demo_bank });
  write({ ...life, phase: ok ? "reverted" : "reverted, not confirmed", outcome: why });
  say(ok ? `reverted: verifier version ${to.verifier} serves again, confirmed by readiness` : `reverted by the API, but readiness didn't confirm it (above): the revert is UNVERIFIED`);
  return ok;
}

/** After the apply made the drafts: staging, the verifier first, then Demo Bank only if its bundle changed. */
export async function rollout({ ids, life, api, readiness, write, outputs, build, trust, noStaging, edgeHost, originEndpoint, bankCheck = bankFailsClosed }) {
  const cur = life.current;
  const slot = life.candidate?.slot;
  if (life.phase !== "planned" || !slot) throw new Stop("no update was prepared (lifecycle.json): nothing was activated");
  const found = await discover(ids, api);
  if (found.verifier !== cur.verifier || found.bank !== cur.demo_bank || found.slot !== cur.slot) throw new Stop("what Fastly serves changed during the apply: nothing was activated");
  const cand = { verifier: outputs.versions.verifier, demo_bank: outputs.versions.demo_bank, slot, policy_sha256: digest(outputs.policy_slots[slot]),
    bundles: build.bundles, contract: build.contract, package_hash: outputs.verifier_package_hash };
  if (cand.contract !== cur.contract) {
    write({ ...life, candidate: cand, phase: "refused", outcome: "origin contract changed" });
    throw new Stop(`the origin contract changed (version ${cur.contract} serving, ${cand.contract} built): the verifier and Demo Bank can't be swapped one after the other. That needs a two-step migration, which isn't built; nothing was activated`);
  }
  const bankChanged = cand.bundles["demo-bank"] !== cur.bundles["demo-bank"];
  if (bankChanged && cand.demo_bank === cur.demo_bank) throw new Stop("Demo Bank's bundle changed but the apply made no new version of it: nothing was activated");
  if (cand.verifier === cur.verifier) throw new Stop("the apply made no new verifier version: nothing to activate");
  say(`candidate: verifier version ${cand.verifier} on policy slot ${slot}${bankChanged ? `, Demo Bank version ${cand.demo_bank}` : "; Demo Bank's bundle is unchanged, so its version stays as it is"}`);
  for (const [id, version, what] of [[ids.verifier, cand.verifier, "the verifier"], ...(bankChanged ? [[ids.bank, cand.demo_bank, "Demo Bank"]] : [])]) {
    const answer = await api("GET", `/service/${encodeURIComponent(id)}/version/${version}/validate`).catch(error => ({ unreadable: error.message }));
    if (answer?.status === "error") throw new Stop(`Fastly's validation of ${what}'s draft ${version} refused it (${answer.msg ?? "no message"}): nothing was activated`);
    say(`Fastly's validation of ${what}'s draft ${version}: ${answer?.unreadable ? `couldn't be read (${answer.unreadable})` : JSON.stringify(answer?.status ?? answer)} (not taken as proof)`);
  }
  life = { ...life, candidate: cand, phase: "drafts" };
  write(life);

  if (noStaging) {
    say("WARNING: --no-staging: the new verifier takes production traffic before any check of it. Until readiness passes, or the automatic revert has propagated, requests may get its answers");
  } else {
    await api("PUT", `/service/${encodeURIComponent(ids.verifier)}/version/${cand.verifier}/activate/staging`);
    life = { ...life, candidate: { ...cand, staged: true }, phase: "staged" };
    write(life);
    const ip = await stagingAddress(api, ids.verifier, cand.verifier, edgeHost).catch(() => null);
    if (!ip) {
      await unstage(api, ids.verifier, cand.verifier);
      write({ ...life, phase: "staging failed" });
      throw new Stop("Fastly gave no staging address for the verifier's new version: nothing was activated. Production is untouched. scripts/deploy.sh --update --no-staging updates without staging, with the exposure that brings");
    }
    if (!await readiness({ label: `staging ${ip} (verifier version ${cand.verifier})`, connect: ip, version: cand.verifier, bank: cur.demo_bank, trust })) {
      await unstage(api, ids.verifier, cand.verifier);
      write({ ...life, phase: "staging failed" });
      throw new Stop(`the new verifier failed readiness on staging (above): nothing was activated; production still serves verifier version ${cur.verifier}, and policy slot ${cur.slot} is as it was`);
    }
  }

  write({ ...life, phase: "activating" });
  await activate(api, ids.verifier, cand.verifier, "the verifier");
  life = { ...life, phase: "activated" };
  write(life);
  if (!await readiness({ label: `production (verifier version ${cand.verifier})`, version: cand.verifier, bank: cur.demo_bank, trust, passes: Number(process.env.READINESS_PASSES ?? 2) })) {
    const back = await revert({ api, ids, life, to: cur, readiness, write, why: "the new verifier failed readiness on production" });
    throw new Stop(back ? "the update was reverted (above)" : "the update failed readiness and its revert is INCOMPLETE or UNVERIFIED (above)");
  }
  if (life.candidate.staged) await unstage(api, ids.verifier, cand.verifier);
  let serving = { ...cand, demo_bank: cur.demo_bank, bundles: { ...cand.bundles, "demo-bank": cur.bundles["demo-bank"] } };
  write({ ...life, phase: "verifier confirmed", current: serving, previous: cur });

  if (bankChanged) {
    const bankLife = { ...life, current: serving, previous: cur };
    if (!noStaging) {
      await api("PUT", `/service/${encodeURIComponent(ids.bank)}/version/${cand.demo_bank}/activate/staging`);
      const ip = await stagingAddress(api, ids.bank, cand.demo_bank, new URL(originEndpoint).hostname).catch(() => null);
      const ok = ip && await bankCheck(originEndpoint, ip);
      await unstage(api, ids.bank, cand.demo_bank);
      if (!ok) {
        write({ ...bankLife, candidate: null, phase: "confirmed", outcome: "Demo Bank's new version failed staging" });
        throw new Stop(`Demo Bank's new version ${ip ? "failed its checks on staging (above)" : "got no staging address"}: it wasn't activated. The new verifier serves, with Demo Bank version ${cur.demo_bank}`);
      }
    }
    write({ ...bankLife, phase: "activating bank" });
    await activate(api, ids.bank, cand.demo_bank, "Demo Bank");
    if (!await readiness({ label: `production (Demo Bank version ${cand.demo_bank})`, version: cand.verifier, bank: cand.demo_bank, trust, passes: Number(process.env.READINESS_PASSES ?? 2) })) {
      const back = await revert({ api, ids, life: bankLife, to: serving, readiness, write, why: "Demo Bank's new version failed readiness on production" });
      throw new Stop(back ? "Demo Bank was reverted (above); the new verifier serves" : "Demo Bank's new version failed readiness and its revert is INCOMPLETE or UNVERIFIED (above)");
    }
    serving = { ...serving, demo_bank: cand.demo_bank, bundles: cand.bundles };
  }
  write({ ...life, current: serving, previous: cur, candidate: null, phase: "confirmed", outcome: "updated" });
  say(`updated: verifier version ${serving.verifier} (policy slot ${serving.slot}) and Demo Bank version ${serving.demo_bank} serve, confirmed by readiness; scripts/deploy.sh --rollback returns to verifier version ${cur.verifier}`);
}

/** --rollback: back to the recorded previous versions (or, mid-update, the current ones), checked against Fastly first. */
export async function rollback({ ids, life, api, readiness, write }) {
  const target = life?.phase === "confirmed" ? life.previous : life?.current;
  if (!target) throw new Stop("nothing to roll back to: no earlier version is recorded");
  const found = await discover(ids, api);
  if (found.verifier === target.verifier && found.bank === target.demo_bank && found.slot === target.slot) {
    say(`verifier version ${target.verifier} and Demo Bank version ${target.demo_bank} are already active: checking them`);
  } else {
    const links = await api("GET", `/service/${encodeURIComponent(ids.verifier)}/version/${target.verifier}/resource`);
    const linked = [links].flat().filter(l => l?.name === "dnsid_edge_config").map(l => l.resource_id);
    if (linked.length !== 1 || linked[0] !== ids.stores[target.slot]) throw new Stop(`verifier version ${target.verifier} doesn't link policy slot ${target.slot} as recorded: refused, nothing was changed`);
    if (digest(await items(api, ids.stores[target.slot])) !== target.policy_sha256) {
      throw new Stop(`policy slot ${target.slot}'s entries changed since verifier version ${target.verifier} served with them: rolling back would serve another policy. Refused, nothing was changed`);
    }
    if (found.verifier !== target.verifier) await activate(api, ids.verifier, target.verifier, "the verifier");
    if (found.bank !== target.demo_bank) await activate(api, ids.bank, target.demo_bank, "Demo Bank");
  }
  const ok = await readiness({ label: `production after the rollback (verifier version ${target.verifier})`, version: target.verifier, bank: target.demo_bank });
  const now = await discover(ids, api);
  say(`Fastly now shows verifier version ${now.verifier} active, linked to policy slot ${now.slot}, and Demo Bank version ${now.bank}`);
  const back = now.verifier === target.verifier && now.slot === target.slot && now.bank === target.demo_bank;
  write({ ...life, current: target, previous: null, candidate: null, phase: ok && back ? "rolled back" : "rolled back, not confirmed", outcome: "rollback" });
  if (!ok || !back) throw new Stop("the rollback is UNVERIFIED: the API accepted it, but readiness or Fastly's active versions don't confirm it (above). Run scripts/deploy.sh --rollback again");
  say(`rolled back: verifier version ${target.verifier} and Demo Bank version ${target.demo_bank} serve, confirmed by readiness`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [command, ...args] = process.argv.slice(2);
  const json = file => JSON.parse(readFileSync(file, "utf8"));
  const values = file => Object.fromEntries(Object.entries(json(file)).map(([k, v]) => [k, v.value]));
  const api = (method, p) => apiRequest(method, p);
  try {
    if (command === "guard") {
      const problems = guardPlan(JSON.parse(readFileSync(0, "utf8")), args[0]);
      for (const p of problems) console.log(`== PLAN REFUSED: ${p}`);
      process.exit(problems.length ? 1 : 0);
    }
    if (command === "confirm") {
      writeLife(args[0], { ...readLife(args[0]), phase: "confirmed", outcome: args[1] });
      process.exit(0);
    }
    const ids = stateIds(json(args[0]));
    const lifeFile = args[1];
    const write = life => writeLife(lifeFile, life);
    if (command === "start") {
      const outputs = values(args[2]), build = json(args[3]);
      await activate(api, ids.bank, outputs.versions.demo_bank, "Demo Bank");
      await activate(api, ids.verifier, outputs.versions.verifier, "the verifier");
      write({ current: { verifier: outputs.versions.verifier, demo_bank: outputs.versions.demo_bank, slot: "a", policy_sha256: digest(outputs.policy_slots.a),
        bundles: build.bundles, contract: build.contract, package_hash: outputs.verifier_package_hash }, previous: null, candidate: null, phase: "activated" });
      process.exit(0);
    }
    const life = readLife(lifeFile);
    const readiness = readinessRunner(args[2]);
    if (command === "prepare") {
      const dryRun = args.includes("--dry-run");
      const out = await prepare({ ids, life, api, readiness, write, trust: args[4], dryRun });
      if (out.settled) process.exit(3);
      writeFileSync(args[3], JSON.stringify({ policy_slot: out.candidate, kept_policy: out.kept }));
    } else if (command === "rollout") {
      const record = json(args[2]);
      await rollout({ ids, life, api, readiness, write, outputs: values(args[3]), build: json(args[4]), trust: args[5], noStaging: args.includes("--no-staging"),
        edgeHost: record.edge_host, originEndpoint: record.origin_endpoint });
    } else if (command === "rollback") {
      await rollback({ ids, life, api, readiness, write });
    } else {
      throw new Error(`unknown command ${command}`);
    }
  } catch (error) {
    console.log(error instanceof Stop ? `== STOPPED: ${error.message}` : `== the lifecycle step couldn't complete: ${error.message}`);
    process.exit(1);
  }
}
