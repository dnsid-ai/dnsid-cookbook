// Decision-logic tests with stubbed SDK objects (no network).
// Positive and negative paths for governance, lifecycle and freshness.

import { test } from "node:test";
import assert from "node:assert/strict";

import { VerificationError } from "@dnsid-ai/protocol";

import {
  DENY_CODES,
  classifyVerificationError,
  createAuthorizer,
  verifierOptions,
  decide,
  evaluateLifecycle
} from "../../src/authorize.mjs";
import { configFromEnv, validateConfig } from "../../src/config.mjs";
import { RESTRICTED_GOVERNANCE } from "../../src/routes.mjs";

const NOW = Date.parse("2026-11-01T12:00:00Z");
const PIN = "diJDlbLry3-FLMU2qSOrjfw0b_UYx63tuG02KfeA2HQ";
const OTHER_PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const config = validateConfig({
  trustedEntities: [{ governanceId: "partner.dnsid-edge-fixture.net" }],
  profileDomain: "edge-verifier.dnsid-edge-fixture.net",
  logTrust: "dnsid-managed"
});

const pinnedConfig = validateConfig({
  trustedEntities: [{ governanceId: "partner.dnsid-edge-fixture.net", entityKeyThumbprints: [PIN] }],
  profileDomain: "edge-verifier.dnsid-edge-fixture.net",
  logTrust: "dnsid-managed"
});

function sdkError(code, message, extra = {}) {
  return Object.assign(new Error(message), { code, ...extra });
}

function identity({
  domain = "agent.partner.dnsid-edge-fixture.net",
  governanceId = "partner.dnsid-edge-fixture.net",
  thumbprint = PIN,
  evidence = { loggedState: "ACTIVE", completenessMode: "stream-bundle", freshnessTime: new Date(NOW - 1000) },
  lifecycleError
} = {}) {
  return {
    domain,
    signingKeyThumbprint: thumbprint,
    record: { governanceId: () => governanceId },
    async verifyNonRevocation(at) {
      assert.ok(at instanceof Date, "verifyNonRevocation receives the decision time");
      if (lifecycleError) throw lifecycleError;
      return evidence;
    }
  };
}

const verifierReturning = id => ({ verifySignedHttpRequest: async () => id });
const verifierThrowing = error => ({ verifySignedHttpRequest: async () => { throw error; } });
const request = new Request("https://dnsid-vercel-0123456789abcdef.vercel.app/api/accounts");
const run = (verifier, cfg = config) => decide(request, verifier, cfg, { now: () => NOW });

test("EDGE-01 (unit): ACTIVE identity from a trusted governance ID with fresh evidence is allowed", async () => {
  const result = await run(verifierReturning(identity()));
  assert.equal(result.decision, "ALLOW");
  assert.equal(result.signer, "agent.partner.dnsid-edge-fixture.net");
  assert.equal(result.governanceId, "partner.dnsid-edge-fixture.net");
  assert.equal(result.loggedState, "ACTIVE");
  assert.equal(result.freshnessAgeMs, 1000);
});

test("EDGE-02/03/04/05/06 (unit): each SDK verification failure is denied with its code, keeping the SDK's code or the governance it observed", async () => {
  const unverified = ["RecordNotFound", "KeyNotFound", "DNSResolution", "TLSError", "StatusUnavailable", "LogError", "DNSSECFailed"];
  for (const [error, code, kept = {}] of [
    [sdkError("SignatureInvalid", "missing Signature or Signature-Input headers"), DENY_CODES.SIGNATURE_INVALID],
    [sdkError("RecordInvalid", "malformed Signature-Input header"), DENY_CODES.SIGNATURE_INVALID],
    [new Error("unexpected parser failure"), DENY_CODES.SIGNATURE_INVALID],
    ...unverified.map(sdkCode => [sdkError(sdkCode, `${sdkCode} failure`), DENY_CODES.IDENTITY_UNVERIFIED, { sdkCode }]),
    [sdkError("CounterpartyNotAccepted", "counterparty not accepted", { verifiedGovernanceId: "other.dnsid-edge-fixture.net" }), DENY_CODES.GOVERNANCE_REJECTED, { governanceId: "other.dnsid-edge-fixture.net" }],
    [sdkError("StatusNotActive", "agent is not ACTIVE: REVOKED"), DENY_CODES.NOT_ACTIVE]
  ]) {
    const result = await run(verifierThrowing(error));
    assert.deepEqual([result.decision, result.code, ...Object.keys(kept).map(field => result[field])], ["DENY", code, ...Object.values(kept)], error.message);
  }
});

test("EDGE-04 (unit): explicit check denies an untrusted governance ID (exact match only) even if the SDK accepted it", async () => {
  for (const governanceId of ["other.dnsid-edge-fixture.net", "sub.partner.dnsid-edge-fixture.net", "dnsid-edge-fixture.net"]) {
    assert.equal((await run(verifierReturning(identity({ governanceId })))).code, DENY_CODES.GOVERNANCE_REJECTED, governanceId);
  }
});

test("EDGE-04 (unit): explicit check denies a mismatched entity key pin, and allows the matching one", async () => {
  assert.equal((await run(verifierReturning(identity({ thumbprint: OTHER_PIN })), pinnedConfig)).code, DENY_CODES.GOVERNANCE_REJECTED);
  assert.equal((await run(verifierReturning(identity()), pinnedConfig)).decision, "ALLOW");
});

test("EDGE-05 (unit): a non-ACTIVE logged state is denied", async () => {
  for (const loggedState of ["REVOKED", "RETIRED", "UNKNOWN", "PENDING"]) {
    const result = await run(verifierReturning(identity({
      evidence: { loggedState, freshnessTime: new Date(NOW) }
    })));
    assert.equal(result.decision, "DENY", loggedState);
    assert.equal(result.code, DENY_CODES.NOT_ACTIVE, loggedState);
  }
});

test("EDGE-05 (unit): the SDK's log-revocation error shapes (copied here) map to NOT_ACTIVE; a log or status outage does not", async () => {
  // Error objects written to match the SDK's (0.37.0). tests/unit/revocation.test.mjs has the SDK itself throw them.
  const domain = "agent.partner.dnsid-edge-fixture.net";
  const fromIdentity = await run(verifierThrowing(new VerificationError(`domain ${domain} is REVOKED`, { code: "LogError" })));
  assert.equal(fromIdentity.code, DENY_CODES.NOT_ACTIVE);
  for (const state of ["revoked", "retired"]) {
    const result = await run(verifierReturning(identity({ lifecycleError: new VerificationError(`domain ${domain} was ${state}`, { code: "LogError" }) })));
    assert.equal(result.code, DENY_CODES.NOT_ACTIVE, state);
  }

  for (const error of [
    new VerificationError("C2SP non-revocation evidence has no verified history bounds", { code: "LogError" }),
    new VerificationError("status re-fetch failed: connect ECONNREFUSED", { code: "StatusUnavailable", transient: true }),
    new Error(`domain ${domain} was revoked`)
  ]) {
    assert.equal((await run(verifierReturning(identity({ lifecycleError: error })))).code, DENY_CODES.LIFECYCLE_UNVERIFIED, error.message);
  }
  const outage = await run(verifierThrowing(new VerificationError("C2SP checkpoint fetch failed", { code: "LogError" })));
  assert.equal(outage.code, DENY_CODES.IDENTITY_UNVERIFIED);

});

test("EDGE-06 (unit): missing, stale or future lifecycle evidence is denied", async () => {
  const cases = [
    { evidence: null, code: DENY_CODES.LIFECYCLE_UNVERIFIED },
    { evidence: { loggedState: "ACTIVE" }, code: DENY_CODES.EVIDENCE_STALE },
    { evidence: { loggedState: "ACTIVE", freshnessTime: new Date("invalid") }, code: DENY_CODES.EVIDENCE_STALE },
    { evidence: { loggedState: "ACTIVE", freshnessTime: new Date(NOW - 300001) }, code: DENY_CODES.EVIDENCE_STALE },
    { evidence: { loggedState: "ACTIVE", freshnessTime: new Date(NOW + 60000) }, code: DENY_CODES.EVIDENCE_STALE }
  ];
  for (const { evidence, code } of cases) {
    const result = await run(verifierReturning(identity({ evidence })));
    assert.equal(result.decision, "DENY");
    assert.equal(result.code, code);
  }
});

test("evaluateLifecycle honors the configured maximum evidence age", () => {
  const evidence = { loggedState: "ACTIVE", freshnessTime: new Date(NOW - 10000) };
  assert.equal(evaluateLifecycle(evidence, { maxEvidenceAgeMs: 10000, now: NOW }).decision, "ALLOW");
  assert.equal(evaluateLifecycle(evidence, { maxEvidenceAgeMs: 9999, now: NOW }).code, DENY_CODES.EVIDENCE_STALE);
});

test("a governance ID that cannot be read is denied", async () => {
  const id = identity();
  id.record.governanceId = () => { throw new Error("no gi"); };
  const result = await run(verifierReturning(id));
  assert.equal(result.code, DENY_CODES.IDENTITY_UNVERIFIED);
});

test("classifyVerificationError truncates long reasons", () => {
  const result = classifyVerificationError(new Error("x".repeat(1000)));
  assert.ok(result.reason.length <= 301);
});

test("EDGE-04 (unit): the internal route trusts only the restricted governance ID", async () => {
  const authorizeWith = async governanceId => (await createAuthorizer(config, {
    now: () => NOW,
    signatureVerifier: verifierReturning(identity({ governanceId }))
  }))(request, "internal");
  const trusted = await authorizeWith("partner.dnsid-edge-fixture.net");
  assert.equal(trusted.code, DENY_CODES.GOVERNANCE_REJECTED);
  assert.equal((await authorizeWith(RESTRICTED_GOVERNANCE)).decision, "ALLOW");
});

test("ADD-11 (unit): the deployed verifier gets no injected fetcher, resolver or transport exception, and the environment's pins and DNSSEC mode", () => {
  assert.throws(() => validateConfig(configFromEnv({})), /trustedEntities: required/);

  const options = verifierOptions(validateConfig(configFromEnv({ DNSID_TRUSTED_GOVERNANCE: "dnsid-sandbox.io" })));
  assert.deepEqual(Object.keys(options), ["verification"]);
  assert.deepEqual(options.verification.trustedEntities, [{ governanceId: "dnsid-sandbox.io" }]);
  assert.equal(options.verification.dnssecMode, "auto");

  const pinned = verifierOptions(validateConfig(configFromEnv({
    DNSID_TRUSTED_GOVERNANCE: "dnsid-sandbox.io,partner.dnsid-edge-fixture.net",
    DNSID_ENTITY_KEY_PINS: `partner.dnsid-edge-fixture.net=${PIN},partner.dnsid-edge-fixture.net=${OTHER_PIN}`,
    DNSID_DNSSEC_MODE: "required"
  })));
  assert.deepEqual(Object.keys(pinned), ["verification"]);
  assert.deepEqual(pinned.verification, {
    dnssecMode: "required",
    trustedEntities: [{ governanceId: "dnsid-sandbox.io" }, { governanceId: "partner.dnsid-edge-fixture.net", entityKeyThumbprints: [PIN, OTHER_PIN] }]
  });
});
