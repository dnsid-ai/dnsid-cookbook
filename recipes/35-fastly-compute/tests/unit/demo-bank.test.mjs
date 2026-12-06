// Demo Bank's own decisions (ADD-12, the origin side of EDGE-09 and ADD-04): the origin secret, ownership-based account
// authorization from the verified domain, the Authorization pass-through report, and the ingress and protected-access
// records the live tests read back.
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { accountFor, constantTimeEqual, handleBankRequest, sha256Hex } from "../../src/demo-bank/bank.js";
import * as contract from "../../src/shared/origin-contract.js";

const SECRET = "demo-bank-secret-0123456789abcdef0123456789";
const TOKEN = "evidence-token-abcdef";

function bank({ failRecord, failRead, serviceVersion } = {}) {
  const events = new Map();
  const store = {
    async record(kind, id, value) { if (failRecord?.(kind)) throw new Error("KV store write failed"); if (!events.has(`${kind}:${id}`)) events.set(`${kind}:${id}`, value); },
    async read(kind, id) { if (failRead) throw new Error("KV store read failed"); return events.get(`${kind}:${id}`) ?? null; }
  };
  const env = { readSecret: async key => ({ origin_secret: SECRET, evidence_token: TOKEN })[key] ?? null, events: store, log: () => {}, serviceVersion };
  const call = async (path, headers = {}, method = "GET") => {
    const res = await handleBankRequest(new Request(`https://bank.example${path}`, { method, headers }), env);
    return { res, body: await res.json() };
  };
  return { call, events };
}

test("Demo Bank says its service version on an answer and a refusal alike (X-Demo-Bank-Service-Version), when Fastly gives it", async () => {
  const { call } = bank({ serviceVersion: "2" });
  for (const headers of [{}, verified("agent.example")]) assert.equal((await call("/accounts", headers)).res.headers.get("x-demo-bank-service-version"), "2");
  assert.equal((await bank().call("/accounts")).res.headers.get("x-demo-bank-service-version"), null);
});

const verified = (domain, extra = {}) => ({ "x-origin-auth": SECRET, "x-dnsid-verified-domain": domain, "x-dnsid-governance": "dnsid-sandbox.io", ...extra });

test("no origin secret: Demo Bank's own 403, ingress recorded, no protected access; a forged one isn't trusted", async () => {
  const { call, events } = bank();
  const missing = await call("/accounts", { "x-test-id": "t1" });
  assert.deepEqual([missing.res.status, missing.body.denied_by, missing.body.reason], [403, "demo-bank", "origin_secret_missing"]);
  assert.equal(events.get("ingress:t1").secret_valid, false);
  assert.equal(events.has("access:t1"), false);
  const forged = await call("/accounts", { "x-origin-auth": "guess", "x-dnsid-verified-domain": "victim.example", "x-test-id": "t2" });
  assert.deepEqual([forged.res.status, forged.body.reason], [403, "origin_secret_invalid"]);
  assert.equal(forged.body.seen.verified_domain, null);
  assert.equal(events.get("ingress:t2").verified_domain, null);
});

test("the origin secret comparison is length-safe", () => {
  assert.equal(constantTimeEqual(SECRET, SECRET), true);
  for (const [a, b] of [[SECRET, `${SECRET}x`], [SECRET, ""], [null, SECRET]]) assert.equal(constantTimeEqual(a, b), false);
});

describe("application authorization by ownership (ADD-12)", () => {
  test("an agent's own account: derived from its verified domain, served, and recorded as protected access", async () => {
    const { call, events } = bank();
    const own = await accountFor("Agent.Example");
    assert.equal(own.account_id, `acct-${(await sha256Hex("agent.example")).slice(0, 12)}`);
    const list = await call("/accounts", verified("agent.example", { "x-test-id": "t3" }));
    assert.equal(list.res.status, 200);
    assert.equal(list.res.headers.get("cache-control"), "private, no-store");
    assert.deepEqual(list.body.accounts.map(a => a.account_id), [own.account_id]);
    assert.equal(events.get("access:t3").account_id, own.account_id);
    const one = await call(`/accounts/${own.account_id}`, verified("agent.example"));
    assert.deepEqual([one.res.status, one.body.account_id], [200, own.account_id]);
  });

  test("another agent's account, or one that doesn't exist or isn't one: 403 account_not_authorized, no data, no access", async () => {
    const { call, events } = bank();
    const theirs = (await accountFor("other-agent.example")).account_id;
    for (const [i, id] of [theirs, "acct-ffffffffffff", "anything", "..%2f"].entries()) {
      const { res, body } = await call(`/accounts/${id}`, verified("agent.example", { "x-test-id": `n${i}` }));
      assert.equal(res.status, 403, id);
      assert.deepEqual(Object.keys(body).sort(), ["denied_by", "reason", "seen"], id);
      assert.equal(body.reason, "account_not_authorized", id);
      assert.equal(events.get(`ingress:n${i}`).secret_valid, true, id);
      assert.equal(events.has(`access:n${i}`), false, id);
    }
  });

  test("no verified domain, the internal report, unknown paths, and methods other than GET and HEAD", async () => {
    const { call } = bank();
    const anonymous = await call("/accounts", { "x-origin-auth": SECRET });
    assert.deepEqual([anonymous.res.status, anonymous.body.reason], [403, "no_verified_identity"], "a verifier fault");
    assert.equal((await call("/internal", verified("agent.example"))).res.status, 200);
    assert.equal((await call("/elsewhere", verified("agent.example"))).res.status, 404);
    assert.equal((await call("/accounts", verified("agent.example"), "POST")).body.reason, "method_not_allowed");
  });
});

test("what Demo Bank reports seeing: Authorization as presence and SHA-256, never its value; framing headers", async () => {
  const { call } = bank();
  const { body } = await call("/accounts", verified("agent.example", { authorization: "Bearer test-value-123" }));
  assert.equal(body.seen.authorization_received, true);
  assert.equal(body.seen.authorization_sha256, await sha256Hex("Bearer test-value-123"));
  assert.ok(!JSON.stringify(body).includes("test-value-123"));
  assert.deepEqual([body.seen.content_length, body.seen.transfer_encoding], [null, null]);
});

test("the evidence endpoint needs the evidence token, and returns only the records for one test ID", async () => {
  const { call } = bank();
  await call("/accounts", verified("agent.example", { "x-test-id": "t9" }));
  for (const headers of [{}, { "x-evidence-token": "wrong" }]) assert.equal((await call("/__evidence?test_id=t9", headers)).res.status, 403);
  const { res, body } = await call("/__evidence?test_id=t9", { "x-evidence-token": TOKEN });
  assert.equal(res.status, 200);
  assert.equal(body.ingress.secret_valid, true);
  assert.equal(body.access.account_id, (await accountFor("agent.example")).account_id);
  assert.equal((await call("/__evidence?test_id=never", { "x-evidence-token": TOKEN })).body.ingress, null);
  assert.equal((await call("/__evidence", { "x-evidence-token": TOKEN })).res.status, 400);
});

// Records that can't be written or read: no silent loss of evidence.
test("a failed ingress or protected-access record: 503 evidence_unavailable, and no data served unrecorded", async () => {
  const cases = [["ingress", { "x-test-id": "f1" }], ["ingress", verified("agent.example", { "x-test-id": "f2" })],
    ["access", verified("agent.example", { "x-test-id": "f3" })]];
  for (const [kind, headers] of cases) {
    const { res, body } = await bank({ failRecord: k => k === kind }).call("/accounts", headers);
    assert.equal(res.status, 503, kind);
    assert.deepEqual([body.denied_by, body.reason], ["demo-bank", "evidence_unavailable"], kind);
    assert.equal(body.accounts, undefined, kind);
  }
});

test("an evidence store that can't be read is 503, not an empty record; no test ID is served without records", async () => {
  const { res, body } = await bank({ failRead: true }).call("/__evidence?test_id=t1", { "x-evidence-token": TOKEN });
  assert.equal(res.status, 503);
  assert.equal(body.ingress, undefined);
  assert.equal((await bank({ failRecord: () => true }).call("/accounts", verified("agent.example"))).res.status, 200);
});

test("the origin contract is the one its version names: a change to it needs ORIGIN_CONTRACT_VERSION changed too", () => {
  const { ORIGIN_CONTRACT_VERSION: version, ...terms } = contract;
  const KNOWN = { 1: "b87c099ec566c024" };   // the first 16 hex of SHA-256 over the sorted terms, per version
  assert.equal(createHash("sha256").update(JSON.stringify(Object.entries(terms).sort())).digest("hex").slice(0, 16), KNOWN[version],
    `the origin contract changed without a new ORIGIN_CONTRACT_VERSION (or version ${version} isn't recorded here)`);
});
