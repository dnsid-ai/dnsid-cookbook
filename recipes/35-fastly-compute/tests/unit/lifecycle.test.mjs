// Staged updates and rollback (scripts/lib/lifecycle.mjs) against a fake Fastly API and a fake readiness check: the
// active slot found from Fastly, the plan guard, staging before activation, the automatic revert, interrupted updates,
// and rollback. The mutation tests at the end run the same assertions against altered copies of the module, and show
// that they fail. deploy.sh's own use of it is in scripts.test.mjs.
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

import * as real from "../../scripts/lib/lifecycle.mjs";
import { root, tempDir } from "../lib/test-helpers.mjs";

const { digest } = real;
const IDS = { verifier: "svc-1", bank: "svc-2", stores: { a: "cfg-a", b: "cfg-b" } };
const POLICY = { routes: "accounts,internal", "trusted.accounts": "dnsid-sandbox.io" };
const NEW = { ...POLICY, "trusted.accounts": "dnsid-sandbox.io,second.example" };
const current = { verifier: 2, demo_bank: 1, slot: "a", policy_sha256: digest(POLICY), bundles: { "dnsid-edge": "v1", "demo-bank": "b1" }, contract: 1 };

/** Fastly as the fake has it: verifier 2 active on slot A, its draft 3 on slot B; Demo Bank 1 active, 2 a draft. */
function fastly({ failActivate, noStagingIp } = {}) {
  const links = slot => [{ name: "dnsid_edge_config", resource_id: IDS.stores[slot] }, { name: "dnsid_edge_secrets", resource_id: "sec" }];
  const world = {
    services: { "svc-1": { active: 2, staging: null, versions: { 1: links("a"), 2: links("a"), 3: links("b") } }, "svc-2": { active: 1, staging: null, versions: { 1: [], 2: [] } } },
    items: { "cfg-a": POLICY, "cfg-b": NEW }, calls: []
  };
  world.api = async (method, p) => {
    world.calls.push(`${method} ${p}`);
    let m;
    if ((m = /^\/service\/(svc-\d)\/details$/.exec(p))) return { active_version: { number: world.services[m[1]].active } };
    if ((m = /^\/service\/(svc-\d)\/version\/(\d+)\/resource$/.exec(p))) return world.services[m[1]].versions[m[2]];
    if ((m = /^\/resources\/stores\/config\/([\w-]+)\/items$/.exec(p))) return Object.entries(world.items[m[1]]).map(([item_key, item_value]) => ({ item_key, item_value }));
    if ((m = /^\/service\/(svc-\d)\/version\/(\d+)\/validate$/.exec(p))) return { status: "ok" };
    if ((m = /^\/service\/(svc-\d)\/version\/(\d+)\/domain/.exec(p))) return [{ name: m[1] === "svc-1" ? "edge.example" : "bank.example", ...(noStagingIp ? {} : { staging_ips: ["198.51.100.7"] }) }];
    if ((m = /^\/service\/(svc-\d)\/version\/(\d+)\/(activate|activate\/staging|deactivate\/staging)$/.exec(p)) && method === "PUT") {
      if (failActivate === `${m[1]}:${m[2]}` && m[3] === "activate") throw new Error("503");
      const s = world.services[m[1]];
      if (m[3] === "activate") s.active = Number(m[2]); else if (m[3] === "activate/staging") s.staging = Number(m[2]); else s.staging = null;
      return {};
    }
    throw new Error(`unexpected ${method} ${p}`);
  };
  return world;
}

/** A readiness check that passes where `ok(call)` says, and records each call and what served then. */
function readinessOf(world, ok = () => true) {
  const calls = [];
  const readiness = async call => {
    calls.push({ ...call, active: world.services["svc-1"].active, staged: world.services["svc-1"].staging });
    return ok(call, world);
  };
  return { readiness, calls };
}

const OUTPUTS = { versions: { verifier: 3, demo_bank: 2 }, policy_slots: { a: POLICY, b: NEW }, verifier_package_hash: "h3" };
const BUILD = { bundles: { "dnsid-edge": "v2", "demo-bank": "b1" }, contract: 1 };
function run(lib, fn, { world = fastly(), ok, life = { current, previous: null, candidate: { slot: "b" }, phase: "planned" }, ...rest } = {}) {
  const { readiness, calls } = readinessOf(world, ok);
  const written = [];
  const write = l => written.push(structuredClone(l));
  const done = lib[fn]({ ids: IDS, life, api: world.api, readiness, write, outputs: OUTPUTS, build: BUILD, trust: "dnsid-sandbox.io,second.example",
    edgeHost: "edge.example", originEndpoint: "https://bank.example", bankCheck: async () => true, ...rest });
  return { done, world, calls, written, last: () => written.at(-1) };
}
const puts = world => world.calls.filter(c => c.startsWith("PUT "));

describe("finding what serves (discover) and the plan guard", () => {
  test("the active slot is the one the verifier's active version links; no link, two, or an unknown store stops", async () => {
    const world = fastly();
    assert.deepEqual(await real.discover(IDS, world.api), { verifier: 2, bank: 1, slot: "a" });
    world.services["svc-1"].active = 3;
    assert.equal((await real.discover(IDS, world.api)).slot, "b");
    for (const [what, links] of [["none", [{ name: "dnsid_edge_secrets", resource_id: "sec" }]], ["two", [{ name: "dnsid_edge_config", resource_id: "cfg-a" }, { name: "dnsid_edge_config", resource_id: "cfg-b" }]],
      ["unknown", [{ name: "dnsid_edge_config", resource_id: "cfg-x" }]]]) {
      world.services["svc-1"].versions[3] = links;
      await assert.rejects(real.discover(IDS, world.api), real.Stop, what);
    }
  });

  test("a plan that writes the active slot, activates or stages a service, or deletes anything is refused; the candidate slot may change", () => {
    const change = (address, actions, after = {}) => ({ address, change: { actions, after } });
    const service = after => change("fastly_service_compute.verifier", ["update"], after);
    const clean = [change("fastly_configstore_entries.policy", ["no-op"]), change("fastly_configstore_entries.policy_b", ["update"]), service({ activate: false, stage: false })];
    assert.deepEqual(real.guardPlan({ resource_changes: clean }, "a"), []);
    for (const [what, changes, said] of [
      ["the active slot's entries", [change("fastly_configstore_entries.policy", ["update"])], /policy \(the active slot a\) would be updated/],
      ["the active slot's store replaced", [change("fastly_configstore.policy", ["delete", "create"])], /the active slot a\) would be delete and created/],
      ["an activation", [service({ activate: true })], /would be activated or staged/],
      ["staging", [service({ activate: false, stage: true })], /would be activated or staged/],
      ["a deletion", [change("fastly_kvstore.evidence", ["delete"])], /fastly_kvstore\.evidence would be deleted/]
    ]) assert.match(real.guardPlan({ resource_changes: [...clean, ...changes] }, "a").join("\n"), said, what);
    assert.match(real.guardPlan({ resource_changes: clean }, "b").join("\n"), /policy_b \(the active slot b\) would be updated/, "with slot B serving, B is the one kept");
  });

  test("the staging address: any IP address under a key naming staging, for the edge host only (the field name is undocumented)", async () => {
    const api = answer => async () => answer;
    assert.equal(await real.stagingAddress(api([{ name: "edge.example", staging_ips: ["198.51.100.7"] }]), "s", 1, "edge.example"), "198.51.100.7");
    assert.equal(await real.stagingAddress(api({ name: "edge.example", staging: { ipv4: "203.0.113.9" } }), "s", 1, "edge.example"), "203.0.113.9");
    assert.equal(await real.stagingAddress(api([{ name: "other.example", staging_ips: ["198.51.100.7"] }, { name: "edge.example", comment: "1.2.3.4" }]), "s", 1, "edge.example"), null);
  });
});

describe("an update after its apply (rollout)", () => {
  test("staged and checked there before activation, then checked on production twice in a row; Demo Bank, unchanged, never activated", async () => {
    const out = run(real, "rollout");
    await out.done;
    assert.deepEqual(puts(out.world), ["PUT /service/svc-1/version/3/activate/staging", "PUT /service/svc-1/version/3/activate", "PUT /service/svc-1/version/3/deactivate/staging"]);
    assert.deepEqual(out.calls.map(c => [c.connect ?? "production", c.version, c.bank, c.active, c.passes ?? 1]), [["198.51.100.7", 3, 1, 2, 1], ["production", 3, 1, 3, 2]]);
    assert.equal(out.calls[0].trust, "dnsid-sandbox.io,second.example", "checked against the candidate's trust");
    assert.deepEqual([out.last().phase, out.last().current.verifier, out.last().current.slot, out.last().current.demo_bank, out.last().previous], ["confirmed", 3, "b", 1, current]);
    assert.ok(out.written.findIndex(l => l.phase === "activating") < out.written.findIndex(l => l.phase === "activated"), "recorded before the activation call");
  });

  test("staging fails: nothing activated, staging undone, the previous version and its slot as they were", async () => {
    const out = run(real, "rollout", { ok: call => !call.connect });
    await assert.rejects(out.done, /failed readiness on staging .* nothing was activated; production still serves verifier version 2, and policy slot a is as it was/);
    assert.equal(out.world.services["svc-1"].active, 2);
    assert.ok(!puts(out.world).some(c => /\/activate$/.test(c)), "no activation");
    assert.equal(out.world.services["svc-1"].staging, null);
    assert.deepEqual(out.world.items["cfg-a"], POLICY);
    assert.equal(out.last().phase, "staging failed");
  });

  test("no staging address: refused unless --no-staging, which warns and activates without staging", async () => {
    const refused = run(real, "rollout", { world: fastly({ noStagingIp: true }) });
    await assert.rejects(refused.done, /no staging address .* nothing was activated.*--no-staging/);
    assert.equal(refused.world.services["svc-1"].active, 2);
    const forced = run(real, "rollout", { noStaging: true });
    await forced.done;
    assert.deepEqual(puts(forced.world), ["PUT /service/svc-1/version/3/activate"]);
  });

  test("production readiness fails: the previous version reactivated and checked; the update reported reverted", async () => {
    const out = run(real, "rollout", { ok: call => call.connect || call.version !== 3 });
    await assert.rejects(out.done, /reverted/);
    assert.equal(out.world.services["svc-1"].active, 2);
    assert.deepEqual(puts(out.world).filter(c => /\/activate$/.test(c)), ["PUT /service/svc-1/version/3/activate", "PUT /service/svc-1/version/2/activate"]);
    assert.equal(out.calls.at(-1).version, 2, "the revert is checked too");
    assert.deepEqual([out.last().phase, out.last().current], ["reverted", current]);
    const unverified = run(real, "rollout", { ok: call => Boolean(call.connect) });
    await assert.rejects(unverified.done);
    assert.equal(unverified.last().phase, "reverted, not confirmed");
  });

  test("an activation the API refuses: stopped, with what Fastly shows active", async () => {
    const out = run(real, "rollout", { world: fastly({ failActivate: "svc-1:3" }) });
    await assert.rejects(out.done, /activating the verifier version 3 failed .* Fastly shows version 2 active/);
    assert.equal(out.world.services["svc-1"].active, 2);
  });

  test("another origin contract stops before any activation; a changed Demo Bank goes after the verifier, staged and checked", async () => {
    const contract = run(real, "rollout", { build: { ...BUILD, contract: 2 } });
    await assert.rejects(contract.done, /origin contract changed .* nothing was activated/);
    assert.deepEqual(puts(contract.world), []);
    const bank = run(real, "rollout", { build: { ...BUILD, bundles: { ...BUILD.bundles, "demo-bank": "b2" } } });
    await bank.done;
    assert.deepEqual(puts(bank.world).filter(c => /activate/.test(c)).map(c => c.replace("PUT /service/", "")),
      ["svc-1/version/3/activate/staging", "svc-1/version/3/activate", "svc-1/version/3/deactivate/staging", "svc-2/version/2/activate/staging", "svc-2/version/2/deactivate/staging", "svc-2/version/2/activate"]);
    assert.deepEqual([bank.last().current.demo_bank, bank.last().current.bundles["demo-bank"]], [2, "b2"]);
    const failing = run(real, "rollout", { build: { ...BUILD, bundles: { ...BUILD.bundles, "demo-bank": "b2" } }, bankCheck: async () => false });
    await assert.rejects(failing.done, /Demo Bank's new version failed its checks on staging .* it wasn't activated/);
    assert.deepEqual([failing.world.services["svc-1"].active, failing.world.services["svc-2"].active], [3, 1]);
  });
});

describe("before an update's plan (prepare), and rollback", () => {
  const ready = { current, previous: null, candidate: null, phase: "confirmed" };
  const agent = () => { process.env.DNSID_AGENT_ID = "agent.example"; process.env.DNSID_AGENT_KEY_FILE = "/k"; };

  test("the active slot kept as Fastly serves it, after a baseline on production; refused without an agent or when production fails it", async () => {
    agent();
    const out = run(real, "prepare", { life: ready });
    assert.deepEqual(await out.done, { active: "a", candidate: "b", kept: POLICY });
    assert.deepEqual([out.calls[0].version, out.calls[0].trust, out.last().phase], [2, "dnsid-sandbox.io,second.example", "planned"]);
    const failing = run(real, "prepare", { life: ready, ok: () => false });
    await assert.rejects(failing.done, /doesn't pass readiness as it is .* nothing was changed/);
    assert.deepEqual(puts(failing.world), []);
    delete process.env.DNSID_AGENT_ID;
    await assert.rejects(run(real, "prepare", { life: ready }).done, /needs a readiness agent/);
    const moved = fastly();
    moved.services["svc-1"].active = 1;
    await assert.rejects(run(real, "prepare", { life: ready, world: moved }).done, /aren't the ones recorded as serving/);
  });

  test("an update interrupted after its activation: confirmed when production passes, reverted when it fails", async () => {
    agent();
    const interrupted = { current, previous: null, candidate: { ...current, verifier: 3, slot: "b" }, phase: "activated" };
    const world = fastly();
    world.services["svc-1"].active = 3;
    const confirmed = run(real, "prepare", { life: interrupted, world });
    assert.deepEqual(await confirmed.done, { settled: true });
    assert.deepEqual([confirmed.last().phase, confirmed.last().current.verifier, confirmed.last().previous], ["confirmed", 3, current]);
    const reverted = run(real, "prepare", { life: interrupted, world, ok: call => call.version !== 3 });
    await reverted.done;
    assert.deepEqual([world.services["svc-1"].active, reverted.last().phase], [2, "reverted"]);
  });

  test("an interrupted update whose revert fails is a failure, never settled; without an agent nothing is checked or changed", async () => {
    agent();
    const interrupted = { current, previous: null, candidate: { ...current, verifier: 3, slot: "b", staged: true }, phase: "activated" };
    const refused = fastly({ failActivate: "svc-1:2" });
    refused.services["svc-1"].active = 3;
    const incomplete = run(real, "prepare", { life: interrupted, world: refused, ok: () => false });
    await assert.rejects(incomplete.done, /revert is INCOMPLETE or UNVERIFIED/);
    assert.deepEqual([refused.services["svc-1"].active, incomplete.last().phase], [3, "revert incomplete"]);
    const world = fastly();
    world.services["svc-1"].active = 3;
    const unverified = run(real, "prepare", { life: interrupted, world, ok: call => call.version !== 3 && call.version !== 2 });
    await assert.rejects(unverified.done, /revert is INCOMPLETE or UNVERIFIED/);
    assert.deepEqual([world.services["svc-1"].active, unverified.last().phase], [2, "reverted, not confirmed"]);
    const untouched = fastly();
    untouched.services["svc-1"].active = 3;
    delete process.env.DNSID_AGENT_ID;
    const unsigned = run(real, "prepare", { life: interrupted, world: untouched });
    await assert.rejects(unsigned.done, /needs a readiness agent/);
    assert.deepEqual([puts(untouched), unsigned.calls, unsigned.written], [[], [], []]);
  });

  test("an interrupted update with a new Demo Bank: the bank that serves is recorded, and the next update installs the outstanding one", async () => {
    agent();
    const bundles = { "dnsid-edge": "v2", "demo-bank": "b2" };
    const world = fastly();
    world.services["svc-1"].active = 3;
    const verifierStep = { current, previous: null, candidate: { ...current, verifier: 3, demo_bank: 2, slot: "b", bundles }, phase: "activated" };
    const confirmed = run(real, "prepare", { life: verifierStep, world });
    await confirmed.done;
    assert.deepEqual([confirmed.last().current.demo_bank, confirmed.last().current.bundles], [1, { "dnsid-edge": "v2", "demo-bank": "b1" }], "Demo Bank 1 serves, with its own bundle");
    assert.equal(confirmed.calls[0].bank, 1);
    world.services["svc-1"].versions[4] = world.services["svc-1"].versions[2];
    const next = run(real, "rollout", { world, life: { ...confirmed.last(), candidate: { slot: "a" }, phase: "planned" }, outputs: { ...OUTPUTS, versions: { verifier: 4, demo_bank: 2 } }, build: { ...BUILD, bundles } });
    await next.done;
    assert.deepEqual([world.services["svc-2"].active, next.last().current.demo_bank, next.last().current.bundles["demo-bank"]], [2, 2, "b2"], "the next update activates it");
    assert.equal(next.calls.at(-1).bank, 2, "and confirms it by Demo Bank's own version");
    assert.ok(next.written.findIndex(l => l.phase === "activating bank") >= 0, "recorded before Demo Bank's activation");

    // Interrupted once Demo Bank's activation was sent: confirmed by Demo Bank's version, or reverted to the bank before.
    const bankStep = { current: { ...current, verifier: 3, slot: "b", bundles: { ...bundles, "demo-bank": "b1" } }, previous: current, candidate: { ...current, verifier: 3, demo_bank: 2, slot: "b", bundles }, phase: "activating bank" };
    const both = fastly();
    both.services["svc-1"].active = 3;
    both.services["svc-2"].active = 2;
    const done = run(real, "prepare", { life: bankStep, world: both });
    assert.deepEqual(await done.done, { settled: true });
    assert.deepEqual([done.last().phase, done.last().current.demo_bank, done.last().current.bundles["demo-bank"], done.last().previous], ["confirmed", 2, "b2", current]);
    assert.deepEqual([done.calls[0].version, done.calls[0].bank], [3, 2]);
    const failed = run(real, "prepare", { life: bankStep, world: both, ok: call => call.bank !== 2 });
    await failed.done;
    assert.deepEqual([both.services["svc-2"].active, failed.last().phase], [1, "reverted"]);
  });

  test("a dry run changes nothing, even with a staged candidate on record: no call but GETs", async () => {
    agent();
    const world = fastly();
    world.services["svc-1"].staging = 3;
    const out = run(real, "prepare", { life: { current, previous: null, candidate: { ...current, verifier: 3, slot: "b", staged: true }, phase: "staged" }, world, dryRun: true });
    assert.deepEqual(await out.done, { active: "a", candidate: "b", kept: POLICY });
    assert.deepEqual([world.calls.filter(c => !c.startsWith("GET ")), out.calls, out.written, world.services["svc-1"].staging], [[], [], [], 3]);
  });

  test("rollback: to the recorded previous versions, checked first; already active, only checked; refused when their slot changed", async () => {
    const updated = { current: { ...current, verifier: 3, slot: "b", policy_sha256: digest(NEW) }, previous: current, candidate: null, phase: "confirmed" };
    const world = fastly();
    world.services["svc-1"].active = 3;
    const back = run(real, "rollback", { life: updated, world });
    await back.done;
    assert.deepEqual([world.services["svc-1"].active, back.last().phase, back.last().current], [2, "rolled back", current]);
    assert.equal(back.calls.at(-1).version, 2);
    const again = run(real, "rollback", { life: back.last(), world });
    await again.done;
    assert.deepEqual(puts(again.world).slice(puts(back.world).length), [], "already active: nothing reactivated");
    world.services["svc-1"].active = 3;
    world.items["cfg-a"] = { ...POLICY, routes: "accounts" };
    await assert.rejects(run(real, "rollback", { life: updated, world }).done, /policy slot a's entries changed since .* Refused, nothing was changed/);
    assert.equal(world.services["svc-1"].active, 3);
    world.items["cfg-a"] = POLICY;
    const unverified = run(real, "rollback", { life: updated, world, ok: () => false });
    await assert.rejects(unverified.done, /the rollback is UNVERIFIED/);
  });
});

// Each mutant is the module with one safeguard removed; the assertion that guards it must then fail.
describe("mutation tests (each must make the test above fail)", () => {
  const source = readFileSync(path.join(root, "scripts/lib/lifecycle.mjs"), "utf8")
    .replace('"./inventory.mjs"', JSON.stringify(pathToFileURL(path.join(root, "scripts/lib/inventory.mjs")).href));
  const dir = tempDir();
  async function mutant(name, from, to) {
    assert.ok(source.includes(from), `${name}: the code it mutates is there`);
    const file = path.join(dir, `${name}.mjs`);
    writeFileSync(file, source.replace(from, to));
    return import(pathToFileURL(file).href);
  }

  test("MUTATION: activating before staging readiness: the staging failure activates the new version", async () => {
    const lib = await mutant("activate-first", "  if (noStaging) {", "  await activate(api, ids.verifier, cand.verifier, \"the verifier\");\n  if (noStaging) {");
    const out = run(lib, "rollout", { ok: call => !call.connect });
    await assert.rejects(out.done);
    assert.throws(() => assert.equal(out.world.services["svc-1"].active, 2), assert.AssertionError, "the staging test's own assertion fails");
  });

  test("MUTATION: a guard that lets the active slot be written: the refusal assertion fails", async () => {
    const lib = await mutant("guard-active", "if (touched.includes(address) && actions", "if (false && actions");
    const problems = lib.guardPlan({ resource_changes: [{ address: "fastly_configstore_entries.policy", change: { actions: ["update"], after: {} } }] }, "a");
    assert.throws(() => assert.match(problems.join("\n"), /the active slot a\) would be updated/), assert.AssertionError);
  });
});
