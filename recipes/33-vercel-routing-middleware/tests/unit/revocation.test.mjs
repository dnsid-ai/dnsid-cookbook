// The SDK's own C2SP lifecycle verification, offline: a small C2SP tlog (an
// ISSUANCE, then optionally a REVOCATION, signed with a generated entity key; a
// checkpoint signed by a generated log key and cosigned by a generated witness)
// served from memory through the SDK's resource-fetcher interface, optionally
// with a stream bundle signed by a generated bundle key. The SDK's reader
// verifies it and throws its own log-proven revocation errors, which decide()
// must map to NOT_ACTIVE, and its own errors for each signature altered. Only the network is replaced; the DNS record,
// JWKS and status document stay out of scope (the identity object is built here).

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";

import {
  canonicalBytes, checkpointPath, createC2spTlogVerificationRegistry, encodeEntryBundle, entryBundlePath, generateC2spTlogStreamId,
  merkleRootFromEntries, parseSignedNoteVerifierKey, prepareC2spTlogEventForSigning, requiredC2spResourceFetchGuarantees,
  signPreparedC2spTlogEvent, stateHash, writePreparedEvent
} from "@dnsid-ai/log-c2sp-tlog";
import { jwkThumbprint } from "@dnsid-ai/protocol";

import { DENY_CODES, decide } from "../../src/authorize.mjs";
import { validateConfig } from "../../src/config.mjs";

const PREFIX = "https://log.dnsid-edge-fixture.net";
const ORIGIN = "log.dnsid-edge-fixture.net";
const DOMAIN = "agent.partner.dnsid-edge-fixture.net";
const GOVERNANCE = "partner.dnsid-edge-fixture.net";

const config = validateConfig({ trustedEntities: [{ governanceId: GOVERNANCE }], profileDomain: "verifier.dnsid-edge-fixture.net", logTrust: "dnsid-managed" });
const request = new Request("https://dnsid-vercel-0123456789abcdef.vercel.app/api/accounts");

function lifecycleKey(kid) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { jwk: { ...publicKey.export({ format: "jwk" }), kid, alg: "EdDSA", use: "sig" }, privateKey };
}
const provider = key => ({ jwk: async () => key.jwk, signKey: async (kid, bytes) => new Uint8Array(sign(null, bytes, key.privateKey)) });

// Signed-note keys: the log's (type 0x01), a witness's cosignature key (type 0x04) and a stream bundle signer's.
function noteKey(name, type) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const typed = Buffer.concat([Buffer.from([type]), publicKey.export({ format: "der", type: "spki" }).subarray(12)]);
  const keyId = createHash("sha256").update(Buffer.concat([Buffer.from(`${name}\n`), typed])).digest().subarray(0, 4);
  return { name, privateKey, keyId, vkey: `${name}+${keyId.toString("hex")}+${typed.toString("base64")}` };
}
const logKey = noteKey(ORIGIN, 0x01);
const witnessKey = noteKey("witness.dnsid-edge-fixture.net", 0x04);
const bundleKey = noteKey("bundles.dnsid-edge-fixture.net", 0x01);
const policyDocument = new TextEncoder().encode(`log ${logKey.vkey}\nwitness w1 ${witnessKey.vkey}\nquorum w1\n`);

// What `tamper` alters, the first byte of one signature: the checkpoint's log signature ("log"), the witness's
// cosignature ("witness"), the entity signature of the last entry served ("entry") or the stream bundle's ("bundle").
const flipped = signature => { const copy = Buffer.from(signature); copy[0] ^= 1; return copy; };
function withAlteredEntitySignature(bytes) {
  const entry = JSON.parse(new TextDecoder().decode(bytes));
  entry.sigs.ae.sig = flipped(Buffer.from(entry.sigs.ae.sig, "base64url")).toString("base64url");
  return new TextEncoder().encode(JSON.stringify(entry));
}

function checkpoint(entries, witnessSeconds, tamper) {
  const body = `${ORIGIN}\n${entries.length}\n${Buffer.from(merkleRootFromEntries(entries)).toString("base64")}\n`;
  const time = Buffer.alloc(8);
  time.writeBigUInt64BE(BigInt(witnessSeconds));
  let cosignature = sign(null, Buffer.from(`cosignature/v1\ntime ${witnessSeconds}\n${body}`), witnessKey.privateKey);
  let logSignature = sign(null, Buffer.from(body), logKey.privateKey);
  if (tamper === "log") logSignature = flipped(logSignature);
  if (tamper === "witness") cosignature = flipped(cosignature);
  const line = (key, signature) => `— ${key.name} ${Buffer.concat([key.keyId, signature]).toString("base64")}`;
  return `${body}\n${line(logKey, logSignature)}\n${line(witnessKey, Buffer.concat([time, cosignature]))}\n`;
}

/** The signed stream bundle of a stream holding the ISSUANCE alone (a one-entry tree needs no inclusion proof). */
function streamBundle(lr, [issuance], checkpointText, witnessSeconds, tamper) {
  const unsigned = {
    checkpoint: Buffer.from(checkpointText).toString("base64url"), complete_through_size: 1, completeness_mode: "trusted-index",
    events: [{ entry: Buffer.from(issuance).toString("base64url"), index: 0, proof: "" }], expires: witnessSeconds + 60, fqdn: DOMAIN, lr,
    policy_hash: createHash("sha256").update(policyDocument).digest("base64url"),
    state: { event_count: 1, last_event_type: "ISSUANCE", logged_state: "ACTIVE" }, type: "dnsid-c2sp-stream-bundle", v: 1
  };
  let signature = sign(null, canonicalBytes(unsigned), bundleKey.privateKey);
  if (tamper === "bundle") signature = flipped(signature);
  const sig = { alg: "EdDSA", kid: `${bundleKey.name}+${bundleKey.keyId.toString("hex")}`, value: signature.toString("base64url") };
  return canonicalBytes({ ...unsigned, sig });
}

/**
 * A stream for DOMAIN: ISSUANCE 120 s ago and, when `revoke`, a REVOCATION 60 s ago; witnessed 1 s ago. With
 * `bundle`, the reader trusts the bundle key and requires the stream bundle (of the ISSUANCE alone: no `revoke`).
 * `serve(count, tamper)` changes what the log serves from then on: its first `count` entries, `tamper` altered.
 */
async function logStream({ revoke, bundle = false }) {
  const entity = lifecycleKey("ek-1");
  const operational = lifecycleKey("ku-1");
  const lr = `c2sp-tlog:public:${PREFIX}#${generateC2spTlogStreamId()}`;
  const now = Math.floor(Date.now() / 1000);
  const entries = [];
  const submit = async bytes => ({ index: entries.push(bytes) - 1 });
  const context = { expectedFqdn: DOMAIN, expectedGovernanceId: GOVERNANCE, entityKey: entity.jwk, operationalKey: operational.jwk };

  const issuance = {
    type: "ISSUANCE", domain: DOMAIN, governanceId: GOVERNANCE, timestamp: new Date((now - 120) * 1000),
    initialEntityKid: "ek-1", initialEntityAlg: "EdDSA", initialEntityPublicKey: entity.jwk, initialEntityThumbprint: await jwkThumbprint(entity.jwk),
    initialOperationalKid: "ku-1", initialOperationalAlg: "EdDSA", initialOperationalPublicKey: operational.jwk,
    initialOperationalThumbprint: await jwkThumbprint(operational.jwk)
  };
  let prepared = prepareC2spTlogEventForSigning(issuance, lr);
  prepared = await signPreparedC2spTlogEvent(prepared, "Entity", provider(entity), context);
  prepared = await signPreparedC2spTlogEvent(prepared, "OperationalCountersignature", provider(operational), context);
  await writePreparedEvent(prepared, { ...context, submit });

  if (revoke) {
    const chain = {
      sequence: 1, previousEventId: prepared.eventId,
      previousStateHash: stateHash({ fqdn: DOMAIN, status: "ACTIVE", entity_thumb: issuance.initialEntityThumbprint, operational_thumb: issuance.initialOperationalThumbprint })
    };
    let revocation = prepareC2spTlogEventForSigning({ type: "REVOCATION", domain: DOMAIN, reason: "keyCompromise", timestamp: new Date((now - 60) * 1000) }, lr, chain);
    revocation = await signPreparedC2spTlogEvent(revocation, "Entity", provider(entity), { entityKey: entity.jwk });
    await writePreparedEvent(revocation, { entityKey: entity.jwk, submit, validateChain: async () => {} });
  }

  let files;
  const serve = (count, tamper) => {
    const served = entries.slice(0, count);
    if (tamper === "entry") served[count - 1] = withAlteredEntitySignature(served[count - 1]);
    const signed = checkpoint(served, now - 1, tamper);
    files = new Map([
      [checkpointPath(PREFIX), new TextEncoder().encode(signed)],
      [entryBundlePath(PREFIX, 0, count), encodeEntryBundle(served)],
      ...bundle ? [[`${PREFIX}/streams/${DOMAIN}?format=bundle`, streamBundle(lr, served, signed, now - 1, tamper)]] : []
    ]);
  };
  serve(entries.length);
  const resourceFetcher = {
    securityGuarantees: () => requiredC2spResourceFetchGuarantees(),
    async fetchBounded(url) {
      if (!files.has(url)) throw new Error(`404 for ${url}`);
      return files.get(url);
    }
  };
  const registry = await createC2spTlogVerificationRegistry({
    policyDocument, resourceFetcher, checkpointMaxAge: 300000,
    ...bundle ? { bundleVerifierKeys: [parseSignedNoteVerifierKey(bundleKey.vkey)], maxBundleLifetimeMs: 300000, requireStreamBundle: true } : {}
  });
  return { reader: registry.newReader(lr), entity, operational, serve };
}

/**
 * The SDK's checks in the order identity verification and decide() run them: the bilateral binding
 * (identity verification: "is REVOKED") and then verifyNonRevocation ("was revoked").
 */
async function verifier({ revoke }) {
  const { reader, entity, operational } = await logStream({ revoke });
  let bindingError;
  try {
    await reader.verifyBilateralBinding({ domain: DOMAIN, gi: GOVERNANCE }, entity.jwk, operational.jwk);
  } catch (error) {
    bindingError = error;
  }
  const identity = {
    domain: DOMAIN,
    signingKeyThumbprint: await jwkThumbprint(entity.jwk),
    record: { governanceId: () => GOVERNANCE },
    verifyNonRevocation: at => reader.verifyNonRevocation(DOMAIN, at)
  };
  return {
    bindingError,
    fromIdentity: { verifySignedHttpRequest: async () => { if (bindingError) throw bindingError; return identity; } },
    fromLifecycle: { verifySignedHttpRequest: async () => identity }
  };
}

test("EDGE-05 (SDK log, offline): an ACTIVE stream verified by the SDK's C2SP reader is allowed with its witnessed freshness", async () => {
  const { bindingError, fromIdentity } = await verifier({ revoke: false });
  assert.equal(bindingError, undefined);
  const result = await decide(request, fromIdentity, config);
  assert.equal(result.decision, "ALLOW", JSON.stringify(result));
  assert.equal(result.loggedState, "ACTIVE");
  assert.ok(result.freshnessAgeMs >= 0 && result.freshnessAgeMs < 10000, String(result.freshnessAgeMs));
});

test("EDGE-05 (SDK log, offline): the SDK's own log-proven revocation errors are refused NOT_ACTIVE", async () => {
  const { bindingError, fromIdentity, fromLifecycle } = await verifier({ revoke: true });

  // Identity verification: the SDK's binding check reads the log and finds the stream REVOKED.
  assert.equal(bindingError?.code, "LogError");
  assert.equal(bindingError.message, `domain ${DOMAIN} is REVOKED`);
  const byIdentity = await decide(request, fromIdentity, config);
  assert.equal(byIdentity.code, DENY_CODES.NOT_ACTIVE, JSON.stringify(byIdentity));
  assert.equal(byIdentity.sdkCode, "LogError");

  // Lifecycle verification: the SDK's verifyNonRevocation finds the REVOCATION before the decision time.
  const byLifecycle = await decide(request, fromLifecycle, config);
  assert.equal(byLifecycle.code, DENY_CODES.NOT_ACTIVE, JSON.stringify(byLifecycle));
  assert.equal(byLifecycle.sdkCode, "LogError");
  assert.equal(byLifecycle.reason, `domain ${DOMAIN} was revoked`);
});

test("EDGE-06 (SDK log, offline): on a revoked stream, a lifecycle check the SDK can't complete (no trusted entity key) is LIFECYCLE_UNVERIFIED, not NOT_ACTIVE", async () => {
  const { reader, entity } = await logStream({ revoke: true });
  const identity = {
    domain: DOMAIN,
    signingKeyThumbprint: await jwkThumbprint(entity.jwk),
    record: { governanceId: () => GOVERNANCE },
    // No trusted entity key was learned (no binding check ran): the SDK refuses to judge the history.
    verifyNonRevocation: at => reader.verifyNonRevocation(DOMAIN, at)
  };
  const result = await decide(request, { verifySignedHttpRequest: async () => identity }, config);
  assert.equal(result.code, DENY_CODES.LIFECYCLE_UNVERIFIED, JSON.stringify(result));
  assert.equal(result.sdkCode, "LogError");
  assert.match(result.reason, /trusted entity key/);
});

test("ASSURE-01 (SDK log, offline): the stream with its stream bundle as signed is allowed, from the bundle (the bundle case's control)", async () => {
  const { reader, entity, operational } = await logStream({ revoke: false, bundle: true });
  await reader.verifyBilateralBinding({ domain: DOMAIN, gi: GOVERNANCE }, entity.jwk, operational.jwk);
  const identity = {
    domain: DOMAIN,
    signingKeyThumbprint: await jwkThumbprint(entity.jwk),
    record: { governanceId: () => GOVERNANCE },
    verifyNonRevocation: at => reader.verifyNonRevocation(DOMAIN, at)
  };
  const result = await decide(request, { verifySignedHttpRequest: async () => identity }, config);
  assert.deepEqual([result.decision, result.completenessMode], ["ALLOW", "trusted-index"], JSON.stringify(result));
});

test("ASSURE-01 (SDK log, offline): each log signature altered is refused for its own reason, at identity verification and at the lifecycle check", async () => {
  for (const [tamper, bundle, reason] of [
    ["log", false, "checkpoint missing accepted log signature"],
    ["witness", false, "checkpoint witness quorum not satisfied by valid timestamped cosignatures"],
    // The SDK's scan leaves an entry whose signatures don't verify out of the stream, which then has no ISSUANCE.
    ["entry", false, "lifecycle contains no ISSUANCE event"],
    ["bundle", true, "invalid stream bundle signature"]
  ]) {
    // Identity verification: the SDK's binding check reads the stream with the signature altered.
    const altered = await logStream({ revoke: false, bundle });
    altered.serve(1, tamper);
    const bindingError = await altered.reader.verifyBilateralBinding({ domain: DOMAIN, gi: GOVERNANCE }, altered.entity.jwk, altered.operational.jwk)
      .then(() => undefined, error => error);
    const byIdentity = await decide(request, { verifySignedHttpRequest: async () => { throw bindingError; } }, config);
    assert.deepEqual([byIdentity.code, byIdentity.sdkCode, byIdentity.reason], [DENY_CODES.IDENTITY_UNVERIFIED, "LogError", reason], tamper);
    if (tamper === "entry") continue; // An altered entry at the same tree size is another tree: a checkpoint conflict, not this.

    // Lifecycle verification: the binding read the stream as signed; the log then serves it with the signature altered.
    const { reader, entity, operational, serve } = await logStream({ revoke: false, bundle });
    await reader.verifyBilateralBinding({ domain: DOMAIN, gi: GOVERNANCE }, entity.jwk, operational.jwk);
    serve(1, tamper);
    const identity = {
      domain: DOMAIN,
      signingKeyThumbprint: await jwkThumbprint(entity.jwk),
      record: { governanceId: () => GOVERNANCE },
      verifyNonRevocation: at => reader.verifyNonRevocation(DOMAIN, at)
    };
    const byLifecycle = await decide(request, { verifySignedHttpRequest: async () => identity }, config);
    assert.deepEqual([byLifecycle.code, byLifecycle.sdkCode, byLifecycle.reason], [DENY_CODES.LIFECYCLE_UNVERIFIED, "LogError", reason], tamper);
  }
});
