// The live test's evidence beside the cases: the middleware's decision records read back from `vercel logs --json`
// and tied to their requests, and the check that OTHER_AGENT_ID is a real, ACTIVE identity before it is used.
// Stand-ins for the logs and the SDK verifier; not evidence of Vercel's log format.

import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { createMiddleware } from "../../src/middleware.mjs";
import { createAuthorizer } from "../../src/authorize.mjs";
import { CAUSES, allowsBefore, decisionRecords, judgeDecisions, recordProblems, recordsFor } from "../../scripts/lib/decisions.mjs";
import { activeIdentityProblem } from "../../scripts/lib/identity.mjs";

const ID = "sfo1::iad1::abcde-1763450000000-0123456789ab";

test("a decision record the middleware logs is found again in the logs by the request's x-vercel-id", async () => {
  const lines = [];
  const original = { log: console.log, warn: console.warn };
  console.log = console.warn = line => lines.push(line);
  try {
    const middleware = createMiddleware({ config: { trustedEntities: [{ governanceId: "partner.dnsid-edge-fixture.net" }], profileDomain: "verifier.dnsid-edge-fixture.net", logTrust: "dnsid-managed" } });
    await middleware(new Request("https://h.vercel.app/api/Accounts", { headers: { host: "h.vercel.app", "x-vercel-id": ID } }));
  } finally { Object.assign(console, original); }

  // The line as a top-level message, and prefixed in CLI 65.16.0's layout ({"type":"log","data":…}); noise; a summary.
  const logs = [
    JSON.stringify({ type: "log", requestId: "abcde-1763450000000-0123456789ab", message: lines[0] }),
    JSON.stringify({ type: "log", data: { source: "function", message: `prefix ${lines[0]}` } }),
    "not json",
    JSON.stringify({ type: "log", message: "unrelated" }),
    JSON.stringify({ type: "summary", recordsReturned: 4, pagination: { hasMore: false, next: null } })
  ].join("\n");
  const records = decisionRecords(logs);
  assert.equal(records.length, 2);
  assert.deepEqual(records[1], { requestId: ID, decision: "DENY", code: "ROUTE_NOT_ALLOWED", node: process.version }, "the Node.js version is kept (ADD-09)");
  assert.equal(recordsFor(records, [ID]).length, 2);
  assert.equal(recordsFor(records, ["sfo1::iad1::other-1"]).length, 0);
  assert.equal(recordsFor(records, [undefined]).length, 0);
});

test("the demo's readiness check: an ALLOW of the revoked agent counts only when its log entry is earlier than the revocation", () => {
  const line = (decision, signer, timestamp) => JSON.stringify({ type: "log", data: { timestamp, message: JSON.stringify({ event: "dnsid.authorization", decision, signer }) } });
  const logs = [line("ALLOW", "gone.dnsid-edge-fixture.net", 1763450000000), line("ALLOW", "gone.dnsid-edge-fixture.net", "2026-11-18T10:00:00.000Z"),
    line("ALLOW", "gone.dnsid-edge-fixture.net"), line("ALLOW", "other.dnsid-edge-fixture.net", 1), line("DENY", "gone.dnsid-edge-fixture.net", 1)].join("\n");
  assert.deepEqual(allowsBefore(logs, "gone.dnsid-edge-fixture.net", "2026-11-18T09:00:00.000Z"), { before: 1, after: 1, untimed: 1 });
  assert.deepEqual(allowsBefore(logs, "gone.dnsid-edge-fixture.net", "2025-01-01T00:00:00.000Z"), { before: 0, after: 2, untimed: 1 });
  assert.deepEqual(allowsBefore(logs, "gone.dnsid-edge-fixture.net", undefined), { before: 0, after: 0, untimed: 3 }, "no revocation time: nothing is judged");
});

test("a record is tied to its request by the request's own id, the last segment: a refusal's id is the record's, an allowed request's carries the function's region too", () => {
  // Made-up ids in the two shapes Vercel gives: the middleware logs <region>::<id>; a refusal is answered with the
  // same, a request answered by the function with <region>::<function's region>::<id>.
  const refusedId = "fra1::k7m2p-1763500000000-a1b2c3d4e5f6", allowedOwn = "q9x4t-1763500000001-0f1e2d3c4b5a";
  const refusal = { requestId: refusedId, decision: "DENY", code: "SIGNATURE_INVALID", route: "accounts", reason: "missing Signature or Signature-Input headers" };
  const allow = { requestId: `fra1::${allowedOwn}`, decision: "ALLOW", route: "accounts", signer: "a.example", governanceId: "g.example", loggedState: "ACTIVE", freshnessTime: "2026-11-19T00:00:00.000Z", freshnessAgeMs: 900, completenessMode: "stream-bundle" };
  const records = [refusal, allow];
  assert.deepEqual(recordsFor(records, [refusedId]), [refusal], "two segments on both sides");
  assert.deepEqual(recordsFor(records, [`fra1::iad1::${allowedOwn}`]), [allow], "three segments in the response, two in the record");
  assert.deepEqual(recordsFor(records, [allowedOwn]), [allow], "the own id alone");
  // Another request is not this one's record, whatever regions they share; nor is a longer id that only ends alike.
  assert.deepEqual(recordsFor(records, ["fra1::iad1::q9x4t-1763500000001-0f1e2d3c4b5b"]), []);
  assert.deepEqual(recordsFor(records, [`fra1::iad1::x${allowedOwn}`]), []);
  assert.deepEqual(recordsFor(records, ["fra1::iad1::", "", undefined]), []);
  assert.deepEqual(recordsFor([{ requestId: "fra1::" }, { decision: "DENY" }], ["fra1::iad1::"]), [], "a record with no own id matches nothing");

  // Through the live test's judgement: both requests have their record, so the evidence item passes.
  const cases = [{ id: "allow-trusted", pass: true, detail: "200" }, { id: "deny-unsigned", pass: true, detail: "403" }];
  const responses = new Map([["allow-trusted", [{ headers: { "x-vercel-id": `fra1::iad1::${allowedOwn}` }, layer: "demo-bank" }]],
    ["deny-unsigned", [{ headers: { "x-vercel-id": refusedId }, layer: "middleware", reason: "SIGNATURE_INVALID" }]]]);
  const evidence = judgeDecisions(cases, responses, records);
  assert.deepEqual([evidence.pass, evidence.detail], [true, "every one of the 2 requests the middleware decided has a complete decision record"]);
  assert.deepEqual(cases.map(c => c.decision_records), ["1 of 1 decided requests", "1 of 1 decided requests"]);
  assert.equal(cases[0].decisions[0].decision, "ALLOW");
});

test("a decided request with no record fails the evidence item, apart from the cases; a record with another cause fails its case", () => {
  const res = (id, layer) => ({ headers: { "x-vercel-id": id }, layer });
  const cases = [{ id: "deny-other-identity", pass: true, detail: "403; 403" }, { id: "fidelity-http2", pass: true, detail: "200" }, { id: "deny-bypass-http", pass: true, detail: "308" }];
  const responses = new Map([["deny-other-identity", [res("r1", "middleware"), res("r2", "middleware")]], ["fidelity-http2", [res("r3", "demo-bank")]], ["deny-bypass-http", [res("r4", "platform")]]]);
  const causes = { "deny-other-identity": [{ code: "IDENTITY_UNVERIFIED", sdkCode: "KeyNotFound" }, { code: "IDENTITY_UNVERIFIED", sdkCode: "RecordNotFound" }] };
  const deny = { decision: "DENY", code: "IDENTITY_UNVERIFIED", route: "accounts", reason: "no key" };
  const allow = { decision: "ALLOW", route: "accounts", signer: "a.example", governanceId: "g.example", loggedState: "ACTIVE", freshnessTime: "2026-11-18T00:00:00.000Z", freshnessAgeMs: 900, completenessMode: "stream-bundle" };
  const records = [{ requestId: "r1", ...deny, sdkCode: "KeyNotFound" }, { requestId: "r2", ...deny, sdkCode: "RecordNotFound" }, { requestId: "r3", ...allow }];

  const complete = judgeDecisions(structuredClone(cases), responses, records, causes);
  assert.deepEqual([complete.id, complete.kind, complete.pass], ["decision-records", "evidence", true]);

  const missing = structuredClone(cases);
  const partial = judgeDecisions(missing, responses, records.slice(0, 2), causes, "read");
  assert.equal(partial.pass, false);
  assert.match(partial.detail, /no decision record for: fidelity-http2 \(1 of 1\)/);
  assert.ok(missing.every(c => c.pass), "a missing record fails the evidence item, not a security case");

  const wrongCause = structuredClone(cases);
  judgeDecisions(wrongCause, responses, [{ ...records[0], sdkCode: "SignatureInvalid", code: "SIGNATURE_INVALID" }, ...records.slice(1)], causes);
  assert.equal(wrongCause[0].pass, false);
  assert.match(wrongCause[0].detail, /request 1: SIGNATURE_INVALID \(SignatureInvalid\), expected IDENTITY_UNVERIFIED \(KeyNotFound\)/);
});

test("a record that only matches its request is not evidence: each field the decision got to is required, and kept in the report", () => {
  const cases = [{ id: "allow-trusted", pass: true, detail: "200" }, { id: "deny-untrusted-governance", pass: true, detail: "403" }];
  const responses = new Map([["allow-trusted", [{ headers: { "x-vercel-id": "r1" }, layer: "demo-bank" }]],
    ["deny-untrusted-governance", [{ headers: { "x-vercel-id": "r2" }, layer: "middleware", reason: "GOVERNANCE_REJECTED" }]]]);
  const full = [{ requestId: "r1", decision: "ALLOW", route: "accounts", signer: "a.example", governanceId: "g.example", loggedState: "ACTIVE", freshnessTime: "2026-11-18T00:00:00.000Z", freshnessAgeMs: 900, completenessMode: "stream-bundle" },
    { requestId: "r2", decision: "DENY", code: "GOVERNANCE_REJECTED", route: "internal", reason: "not trusted", signer: "a.example", governanceId: "g.example" }];
  const kept = structuredClone(cases);
  assert.equal(judgeDecisions(kept, responses, decisionRecords(full.map(r => JSON.stringify({ message: JSON.stringify({ event: "dnsid.authorization", ...r }) })).join("\n"))).pass, true);
  assert.deepEqual(kept[0].decisions[0], { decision: "ALLOW", ...Object.fromEntries(Object.entries(full[0]).slice(2)) }, "signer, governance, evidence time and completeness mode kept");

  const empty = judgeDecisions(structuredClone(cases), responses, [{ requestId: "r1" }, { ...full[1], code: "SIGNATURE_INVALID", signer: undefined }]);
  assert.equal(empty.pass, false);
  assert.match(empty.detail, /incomplete record for: allow-trusted record 1 \(decision undefined, route, signer, governanceId, loggedState, freshnessTime, freshnessAgeMs, completenessMode\); deny-untrusted-governance record 1 \(code SIGNATURE_INVALID, answer GOVERNANCE_REJECTED\)/);
});

test("every kind of decision the middleware logs is a complete record, and a null field makes it incomplete", async () => {
  const fail = (code, message, extra = {}) => ({ verifySignedHttpRequest: async () => { throw Object.assign(new Error(message), { code, ...extra }); } });
  const identity = ({ governance = "partner.dnsid-edge-fixture.net", evidence = { loggedState: "ACTIVE", completenessMode: "stream-bundle", freshnessTime: new Date() }, lifecycleError } = {}) => ({
    verifySignedHttpRequest: async () => ({ domain: "agent.partner.dnsid-edge-fixture.net", signingKeyThumbprint: "t",
      record: { governanceId: () => { if (governance instanceof Error) throw governance; return governance; } },
      verifyNonRevocation: async () => { if (lifecycleError) throw lifecycleError; return evidence; } })
  });
  const kinds = {
    ALLOW: [identity()],
    SIGNATURE_INVALID: [fail(undefined, "missing Signature or Signature-Input headers")],
    "IDENTITY_UNVERIFIED (SDK)": [fail("KeyNotFound", "no key")],
    "IDENTITY_UNVERIFIED (governance)": [identity({ governance: new Error("no governance") })],
    "GOVERNANCE_REJECTED (SDK)": [fail("CounterpartyNotAccepted", "not accepted", { verifiedGovernanceId: "other.example" })],
    GOVERNANCE_REJECTED: [identity({ governance: "other.example" })],
    "NOT_ACTIVE (SDK)": [fail("StatusNotActive", "agent is not ACTIVE: REVOKED")],
    "NOT_ACTIVE (log, identity)": [fail("LogError", "domain agent.partner.dnsid-edge-fixture.net is revoked")],
    "NOT_ACTIVE (log, lifecycle)": [identity({ lifecycleError: Object.assign(new Error("domain agent.partner.dnsid-edge-fixture.net was revoked"), { code: "LogError" }) })],
    "NOT_ACTIVE (logged state)": [identity({ evidence: { loggedState: "REVOKED", freshnessTime: new Date() } })],
    LIFECYCLE_UNVERIFIED: [identity({ lifecycleError: Object.assign(new Error("checkpoint unavailable"), { code: "LogError" }) })],
    "LIFECYCLE_UNVERIFIED (no evidence)": [identity({ evidence: null })],
    EVIDENCE_STALE: [identity({ evidence: { loggedState: "ACTIVE", freshnessTime: new Date(Date.now() - 3600000) } })],
    TIMEOUT: [{ verifySignedHttpRequest: () => new Promise(() => {}) }, { requestTimeoutMs: 500 }],
    INTERNAL: [null],
    REQUEST_UNSUPPORTED: [identity(), {}, { method: "POST", body: "x" }],
    ROUTE_NOT_ALLOWED: [identity(), {}, {}, "/api/other"]
  };
  const config = { trustedEntities: [{ governanceId: "partner.dnsid-edge-fixture.net" }], profileDomain: "verifier.dnsid-edge-fixture.net", logTrust: "dnsid-managed" };
  const lines = [];
  const original = { log: console.log, warn: console.warn };
  console.log = console.warn = line => lines.push(line);
  try {
    for (const [verifier, extra = {}, init = {}, path = "/api/accounts"] of Object.values(kinds)) {
      const middleware = createMiddleware({ config: { ...config, ...extra },
        authorizerFactory: async c => { if (!verifier) throw new Error("verifier unavailable"); return createAuthorizer(c, { signatureVerifier: verifier }); } });
      await middleware(new Request(`https://h.vercel.app${path}`, { ...init, headers: { host: "h.vercel.app" } }));
    }
  } finally { Object.assign(console, original); }

  const records = lines.map(line => JSON.parse(line));
  Object.keys(kinds).forEach((kind, i) => {
    const record = records[i];
    assert.equal(record.decision === "ALLOW" ? "ALLOW" : record.code, kind.split(" ")[0], kind);
    const response = { layer: record.decision === "ALLOW" ? "demo-bank" : "middleware", reason: record.code };
    assert.deepEqual(recordProblems(record, response), [], `${kind}: ${JSON.stringify(record)}`);
  });
  const allow = records[0], governance = records[Object.keys(kinds).indexOf("GOVERNANCE_REJECTED")];
  assert.deepEqual(recordProblems({ ...allow, signer: null, completenessMode: null }, { layer: "demo-bank" }), ["signer", "completenessMode"]);
  assert.deepEqual(recordProblems({ ...governance, governanceId: null }, { layer: "middleware", reason: "GOVERNANCE_REJECTED" }), ["governanceId"]);
  assert.deepEqual(recordProblems({ ...allow, freshnessTime: null }, { layer: "demo-bank" }), ["freshnessTime"]);
  // Values, not only presence: an evidence time that isn't a date, or a negative age, is no evidence.
  assert.deepEqual(recordProblems({ ...allow, freshnessTime: "not a date", freshnessAgeMs: -5 }, { layer: "demo-bank" }), ["freshnessTime not a date", "freshnessAgeMs -5"]);
  assert.deepEqual(recordProblems({ ...allow, freshnessAgeMs: "900" }, { layer: "demo-bank" }), ["freshnessAgeMs 900"]);
});

test("deny-tampered: the HEAD answer has no body, so its record must show SIGNATURE_INVALID; a TIMEOUT fails the case", () => {
  const res = id => ({ headers: { "x-vercel-id": id }, layer: "middleware", method: "HEAD" });
  const record = code => [{ requestId: "h3", decision: "DENY", code, route: "accounts", reason: "x" }];
  const responses = new Map([["deny-tampered", [res("h1"), res("h2"), res("h3")]]]);
  const [timeout, invalid] = [[{ id: "deny-tampered", pass: true, detail: "403" }], [{ id: "deny-tampered", pass: true, detail: "403" }]];
  judgeDecisions(timeout, responses, record("TIMEOUT"), CAUSES); // the live test's own rule
  assert.equal(timeout[0].pass, false);
  assert.match(timeout[0].detail, /request 3: TIMEOUT \(undefined\), expected SIGNATURE_INVALID$/);
  judgeDecisions(invalid, responses, record("SIGNATURE_INVALID"), CAUSES);
  assert.equal(invalid[0].pass, true);
});

test("EDGE-03: OTHER_AGENT_ID must be ACTIVE and trusted under the deployment's recorded settings, without the signing key's id; anything else is refused", async () => {
  const G = "dnsid-edge-fixture.net", PIN = "P".repeat(43);
  let options;
  const verifier = (outcome, governance = G, kids = ["other-kid"]) => async given => { options = given; return { verifyDomain: async domain => {
    if (outcome === "none") throw Object.assign(new Error(`no _dnsid record for ${domain}`), { code: "RecordNotFound" });
    return { record: { governanceId: () => governance }, jwks: { keys: kids.map(kid => ({ kid })) }, signingKeyThumbprint: "T".repeat(43),
      verifyNonRevocation: async () => ({ loggedState: outcome, freshnessTime: new Date() }) };
  } }; };
  const check = (create, settings = { DNSID_TRUSTED_GOVERNANCE: G }) => activeIdentityProblem("other.agent.dnsid-edge-fixture.net", { settings, kid: "signing-kid", create });
  assert.match(await check(verifier("none")), /not a verified DNSid identity \(RecordNotFound/);
  assert.match(await check(verifier("REVOKED")), /REVOKED, not ACTIVE/);
  assert.match(await check(verifier("ACTIVE", "elsewhere.dnsid-edge-fixture.net")), /governance elsewhere\.dnsid-edge-fixture\.net .*isn't trusted by the deployment \(dnsid-edge-fixture\.net, with its pins\), so it would be refused GOVERNANCE_REJECTED/);
  assert.match(await check(verifier("ACTIVE", G, ["other-kid", "signing-kid"])), /publishes a key with the signing key's id signing-kid, so the signature would fail/);
  assert.equal(await check(verifier("ACTIVE")), undefined);
  // The trust list normalised as the middleware normalises it: case and a trailing dot don't matter.
  assert.equal(await check(verifier("ACTIVE"), { DNSID_TRUSTED_GOVERNANCE: "DNSid-Edge-Fixture.NET." }), undefined);
  // The deployment's pins and DNSSEC mode apply: a pinned deployment refuses another entity key, and the SDK gets both.
  const pinned = { DNSID_TRUSTED_GOVERNANCE: G, DNSID_ENTITY_KEY_PINS: `${G}=${PIN}`, DNSID_DNSSEC_MODE: "required" };
  assert.match(await check(verifier("ACTIVE"), pinned), /entity key T{43}\) isn't trusted/);
  assert.deepEqual(options.verification, { dnssecMode: "required", trustedEntities: [{ governanceId: G, entityKeyThumbprints: [PIN] }] });
  assert.equal(await check(verifier("ACTIVE"), { ...pinned, DNSID_ENTITY_KEY_PINS: `${G}=${"T".repeat(43)}` }), undefined);
  assert.match(await check(verifier("ACTIVE"), {}), /recorded settings don't validate \(trustedEntities: required/);
});

// A deployment record and an agent key, as the live test reads them before it checks OTHER_AGENT_ID.
function deployment() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "live-"));
  after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, "deploy.json"), JSON.stringify({ endpoint: "https://h.invalid", trusted_governance: "dnsid-edge-fixture.net" }));
  fs.writeFileSync(path.join(dir, "agent.jwk"), JSON.stringify(generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" })));
  return { DEPLOY_OUT: path.join(dir, "deploy.json"), DNSID_AGENT_KEY_FILE: path.join(dir, "agent.jwk") };
}

test("EDGE-03: test-live.mjs stops before any request on an unknown MODE, and for MODE=live without OTHER_AGENT_ID, with DNSID_AGENT_ID itself or with one that isn't a real identity", () => {
  for (const [env, message] of [[{ MODE: "revokd" }, /MODE=revokd is not one of live, allow, revoked\. No request was sent/], [{ MODE: "live", OTHER_AGENT_ID: "" }, /Set OTHER_AGENT_ID/],
    [{ MODE: "live", DNSID_AGENT_ID: "a.dnsid-edge-fixture.net", OTHER_AGENT_ID: "a.dnsid-edge-fixture.net", DEPLOY_OUT: "/nonexistent" }, /it is DNSID_AGENT_ID itself/],
    [{ MODE: "live", DNSID_AGENT_ID: "agent.dnsid-edge-fixture.net", OTHER_AGENT_ID: "no-dnsid-identity.invalid", ...deployment() },
      /OTHER_AGENT_ID must be a second real, ACTIVE DNSid identity under the deployment's trust, with no key of the signing key's id, and no-dnsid-identity\.invalid: it is not a verified DNSid identity .*No request was sent/]]) {
    const run = spawnSync(process.execPath, [path.resolve(import.meta.dirname, "../../scripts/test-live.mjs")], { encoding: "utf8", timeout: 60000, env: { ...process.env, ...env } });
    assert.equal(run.status, 2, run.stderr);
    assert.match(run.stderr, message);
  }
});
