import { test } from "node:test";
import assert from "node:assert/strict";

import { ConfigError, LIMITS, configFromEnv, validateConfig } from "../../src/config.mjs";

const base = () => ({
  trustedEntities: [{ governanceId: "partner.dnsid-edge-fixture.net" }],
  profileDomain: "edge-verifier.dnsid-edge-fixture.net",
  logTrust: "dnsid-managed"
});

const rejects = (raw, pattern, target = "vercel") =>
  assert.throws(() => validateConfig(raw, { target }), error =>
    error instanceof ConfigError && pattern.test(error.message));

test("accepts a minimal deployed configuration and applies defaults", () => {
  const config = validateConfig(base());
  assert.equal(config.target, "vercel");
  assert.deepEqual(config.trustedEntities, [{ governanceId: "partner.dnsid-edge-fixture.net" }]);
  assert.equal(config.logTrust.kind, "dnsid-managed");
  assert.equal(config.dnssecMode, "auto");
  assert.equal(config.signature.maxAgeSeconds, LIMITS.signatureMaxAgeSeconds.default);
  assert.equal(config.signature.clockSkewSeconds, LIMITS.signatureClockSkewSeconds.default);
  assert.equal(config.lifecycle.maxEvidenceAgeMs, LIMITS.maxEvidenceAgeMs.default);
  assert.ok(Object.isFrozen(config) && Object.isFrozen(config.trustedEntities[0]));
});

test("EDGE-04: trustedEntities is mandatory and never empty (no allow-any mode)", () => {
  rejects({ ...base(), trustedEntities: undefined }, /trustedEntities: required/);
  rejects({ ...base(), trustedEntities: [] }, /non-empty array/);
});

test("normalizes governance IDs (case, trailing dot)", () => {
  const config = validateConfig({ ...base(), trustedEntities: [{ governanceId: "Partner.DNSid-Edge-Fixture.NET." }] });
  assert.equal(config.trustedEntities[0].governanceId, "partner.dnsid-edge-fixture.net");
});

test("rejects duplicate and malformed governance IDs", () => {
  rejects({ ...base(), trustedEntities: [{ governanceId: "a.dnsid-edge-fixture.net" }, { governanceId: "A.dnsid-edge-fixture.net" }] }, /duplicate/);
  rejects({ ...base(), trustedEntities: [{ governanceId: "not a domain" }] }, /not a valid/);
  rejects({ ...base(), trustedEntities: ["partner.dnsid-edge-fixture.net"] }, /must be an object/);
});

test("rejects reserved placeholder suffixes as trust inputs", () => {
  for (const id of ["gov.example", "gov.invalid", "gov.localhost"]) {
    rejects({ ...base(), trustedEntities: [{ governanceId: id }] }, /reserved suffix/);
    rejects({ ...base(), trustedEntities: [{ governanceId: id }] }, /reserved suffix/, "local");
  }
});

test(".test governance IDs are allowed only for the local target", () => {
  const local = { ...base(), trustedEntities: [{ governanceId: "buyer.test" }] };
  rejects(local, /reserved suffix "\.test"/);
  assert.equal(validateConfig(local, { target: "local" }).trustedEntities[0].governanceId, "buyer.test");
});

test("validates entity key thumbprint pins", () => {
  const pinned = pins => ({ ...base(), trustedEntities: [{ governanceId: "partner.dnsid-edge-fixture.net", entityKeyThumbprints: pins }] });
  const pin = "diJDlbLry3-FLMU2qSOrjfw0b_UYx63tuG02KfeA2HQ";
  assert.deepEqual(validateConfig(pinned([pin])).trustedEntities[0].entityKeyThumbprints, [pin]);
  rejects(pinned([]), /non-empty array when present/);
  rejects(pinned(["short"]), /RFC 7638/);
});

test("security caps cannot be relaxed", () => {
  rejects({ ...base(), signature: { maxAgeSeconds: 301 } }, /signature\.maxAgeSeconds/);
  rejects({ ...base(), signature: { maxAgeSeconds: 0 } }, /signature\.maxAgeSeconds/);
  rejects({ ...base(), signature: { clockSkewSeconds: 31 } }, /clockSkewSeconds/);
  rejects({ ...base(), lifecycle: { maxEvidenceAgeMs: 300001 } }, /maxEvidenceAgeMs/);
  rejects({ ...base(), lifecycle: { checkpointMaxAgeMs: 999999 } }, /checkpointMaxAgeMs/);
  rejects({ ...base(), requestTimeoutMs: 60000 }, /requestTimeoutMs/);
});

test("rejects unknown settings at every level", () => {
  rejects({ ...base(), allowAnyActiveIdentity: true }, /unknown setting "allowAnyActiveIdentity"/);
  rejects({ ...base(), signature: { maxAge: 10 } }, /unknown setting "maxAge"/);
  rejects({ ...base(), lifecycle: { skipRevocationCheck: true } }, /unknown setting/);
});

test("dnssecMode must be a known mode", () => {
  assert.equal(validateConfig({ ...base(), dnssecMode: "required" }).dnssecMode, "required");
  rejects({ ...base(), dnssecMode: "off" }, /dnssecMode/);
});

test("logTrust is required; custom C2SP policies are local-only", () => {
  rejects({ ...base(), logTrust: undefined }, /logTrust: required/);
  rejects({ ...base(), logTrust: { policyText: "log x" } }, /only for target "local"/);
  assert.equal(validateConfig({ ...base(), logTrust: { policyText: "log x+1+AA" } }, { target: "local" }).logTrust.kind, "policy");
  rejects({ ...base(), logTrust: "anything-else" }, /logTrust: must be/);
});

test("transport overrides are local-only", () => {
  const transport = { dnsServer: "127.0.0.1:7753", privateAddressHosts: [".test"] };
  rejects({ ...base(), transport }, /only for target "local"/);
  const config = validateConfig({ ...base(), transport }, { target: "local" });
  assert.deepEqual(config.transport, transport);
  rejects({ ...base(), transport: { proxy: "x" } }, /unknown setting "proxy"/, "local");
});

test("rejects non-object configuration and unknown targets", () => {
  rejects(undefined, /must be a JSON object/);
  rejects([], /must be a JSON object/);
  assert.throws(() => validateConfig(base(), { target: "gcp" }), /target must be one of/);
});

test("ADD-11: the deployed configuration reads its own settings only, for the vercel target", () => {
  const fromEnv = env => validateConfig(configFromEnv(env));
  const config = fromEnv({
    DNSID_TRUSTED_GOVERNANCE: " a.dnsid-edge-fixture.net, b.dnsid-edge-fixture.net ",
    DNSID_DNS_SERVER: "127.0.0.1:7753",
    DNSID_CA_BUNDLE: "/tmp/ca.pem",
    DNSID_PRIVATE_HOSTS: ".test",
    DNSID_LOG_POLICY_URL: "https://registry.test/policy"
  });
  assert.equal(config.target, "vercel");
  assert.deepEqual(config.trustedEntities.map(e => e.governanceId), ["a.dnsid-edge-fixture.net", "b.dnsid-edge-fixture.net"]);
  assert.equal(config.logTrust.kind, "dnsid-managed");
  assert.equal(config.transport, undefined);
  assert.throws(() => fromEnv({ DNSID_TRUSTED_GOVERNANCE: " , " }), /trustedEntities: required/);
  assert.throws(() => fromEnv({ DNSID_TRUSTED_GOVERNANCE: "buyer.test" }), /reserved suffix/);
});

test("EDGE-04: without DNSID_TRUSTED_GOVERNANCE, or with it empty, there is no trust and the configuration is refused", () => {
  for (const env of [{}, { DNSID_TRUSTED_GOVERNANCE: "" }, { DNSID_TRUSTED_GOVERNANCE: " " }]) {
    assert.throws(() => validateConfig(configFromEnv(env)), /trustedEntities: required/, JSON.stringify(env));
  }
});

test("the deployment settings: entity key pins, a shorter signature window, stricter freshness, DNSSEC mode", () => {
  const pin = "A".repeat(43), other = "B".repeat(43);
  const config = validateConfig(configFromEnv({
    DNSID_TRUSTED_GOVERNANCE: "a.dnsid-edge-fixture.net,b.dnsid-edge-fixture.net",
    DNSID_ENTITY_KEY_PINS: `a.dnsid-edge-fixture.net=${pin}, A.dnsid-edge-fixture.net.=${other}`,
    DNSID_SIGNATURE_MAX_AGE_SECONDS: "60",
    DNSID_MAX_EVIDENCE_AGE_MS: "60000",
    DNSID_DNSSEC_MODE: "required"
  }));
  assert.deepEqual(config.trustedEntities, [
    { governanceId: "a.dnsid-edge-fixture.net", entityKeyThumbprints: [pin, other] },
    { governanceId: "b.dnsid-edge-fixture.net" }
  ]);
  assert.deepEqual([config.signature.maxAgeSeconds, config.lifecycle.maxEvidenceAgeMs, config.dnssecMode], [60, 60000, "required"]);

  const defaults = validateConfig(configFromEnv({ DNSID_TRUSTED_GOVERNANCE: "a.dnsid-edge-fixture.net", DNSID_DNSSEC_MODE: "", DNSID_ENTITY_KEY_PINS: " " }));
  assert.deepEqual([defaults.signature.maxAgeSeconds, defaults.lifecycle.maxEvidenceAgeMs, defaults.dnssecMode], [300, 300000, "auto"]);
  assert.equal(defaults.trustedEntities[0].entityKeyThumbprints, undefined);

  const fromEnv = settings => () => validateConfig(configFromEnv({ DNSID_TRUSTED_GOVERNANCE: "a.dnsid-edge-fixture.net", ...settings }));
  assert.throws(fromEnv({ DNSID_ENTITY_KEY_PINS: `c.dnsid-edge-fixture.net=${pin}` }), /not in DNSID_TRUSTED_GOVERNANCE/);
  assert.throws(fromEnv({ DNSID_ENTITY_KEY_PINS: pin }), /not <governanceId>=<thumbprint>/);
  assert.throws(fromEnv({ DNSID_ENTITY_KEY_PINS: "a.dnsid-edge-fixture.net=short" }), /43 characters/);
  assert.throws(fromEnv({ DNSID_SIGNATURE_MAX_AGE_SECONDS: "301" }), /1 to 300/);
  assert.throws(fromEnv({ DNSID_SIGNATURE_MAX_AGE_SECONDS: "60s" }), /1 to 300/);
  assert.throws(fromEnv({ DNSID_MAX_EVIDENCE_AGE_MS: "600000" }), /1000 to 300000/);
  assert.throws(fromEnv({ DNSID_DNSSEC_MODE: "off" }), /dnssecMode/);
});
