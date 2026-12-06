// Real DNSid evidence, replayed offline: the publicly hosted identity's TXT record, entity and operational keys, status
// and its partners-log stream bundle (signed and witnessed), recorded through the verifier's transport, verified here by
// the unmodified SDK's DNSid-managed log registry through the same transport, with the clock set to the capture time.
// Covers EDGE-05 and EDGE-06 with real log evidence, ADD-09 (a bundle signed with the logs' new keys), the transport's
// address binding on real answers, and the crypto shim's JavaScript Ed25519 on the real log signatures (ADD-03).
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";

import { CAPTURED_AT, FRESHNESS, aAnswer, bodyOf, forgeCheckpointLine, fullScanRecording, recording, replayPlatform } from "../lib/hosted.mjs";
import * as shim from "../../src/shims/crypto.js";
import { createBudget } from "../../src/verifier/budget.js";
import { classify, createIdentityStack, evaluateLifecycle } from "../../src/verifier/decide.js";
import { createEvidenceTransport } from "../../src/verifier/transport.js";
import { AUDITED_SDK, verifyWithPrewarmedEd25519 } from "../../src/verifier/prewarm.js";
import { withholdStreamBundles } from "../../scripts/lib/test-builds.mjs";
import deployedProfile from "../../src/verifier/profile.deployed.js";

const IDENTITY = recording.identity;

/** verifyDomain + verifyNonRevocation + the freshness check, as the verifier does them, at a chosen time. */
async function verifyAt(t, at, options = {}) {
  t.mock.timers.enable({ apis: ["Date"], now: at });
  const { platform, calls } = replayPlatform(options);
  const budget = createBudget({ budgetMs: 2500 });
  const transport = createEvidenceTransport({ platform, budget, profile: deployedProfile });
  try {
    const verifier = await createIdentityStack({ transport, budget, trustedEntities: [{ governanceId: options.trust ?? "dnsid-sandbox.io" }] });
    const identity = await verifier.verifyDomain(IDENTITY, undefined, { signal: budget.signal, timeoutMs: 2500 });
    const evidence = await identity.verifyNonRevocation(new Date(at));
    const ageMs = evaluateLifecycle(evidence, at);
    return { ok: true, evidence, ageMs, transport, calls };
  } catch (error) {
    return { ok: false, reason: classify(error, transport.failure()).reason, error, transport, calls };
  } finally {
    budget.dispose();
    t.mock.timers.reset();
  }
}

const bundleJson = () => JSON.parse(bodyOf("/streams/").toString("utf8"));
const changed = { count: 0 };
/** A `mutate` that changes the recorded stream bundle; `changed.count` says it was served. */
const bundleWith = change => ({ "/streams/": () => { const bundle = bundleJson(); change(bundle); changed.count++; return JSON.stringify(bundle); } });
const unpadded = text => Buffer.from(text).toString("base64").replace(/=+$/, "");
const forgeWitness = bundle => {
  const lines = Buffer.from(bundle.checkpoint, "base64").toString("utf8").split("\n");
  const i = lines.findIndex(l => l.includes("witness."));
  const [dash, name, value] = lines[i].split(" ");
  const bytes = Buffer.from(value, "base64");
  bytes[bytes.length - 3] ^= 0x40;
  lines[i] = [dash, name, bytes.toString("base64")].join(" ");
  bundle.checkpoint = unpadded(lines.join("\n"));
};

describe("recorded evidence of the hosted identity", () => {
  test("verifies ACTIVE at capture time (SDK 0.37.0 accepts its bundle key), with 9 backend requests and 4 dynamic backends bound to the validated addresses", async t => {
    const out = await verifyAt(t, CAPTURED_AT);
    assert.equal(out.ok, true, out.error?.message);
    assert.equal(out.evidence.loggedState, "ACTIVE");
    assert.equal(out.ageMs, CAPTURED_AT - FRESHNESS);
    assert.equal(out.transport.counters.backendRequests, 9);
    assert.equal(out.transport.counters.dynamicBackends, 4);
    for (const backend of out.calls.backends) {
      assert.match(backend.target, /^\d+\.\d+\.\d+\.\d+:443$/);
      assert.equal(backend.sniHostname, backend.hostOverride);
    }
    // ADD-09's SDK floor: the bundle is signed with one of the logs' stream-bundle keys that SDK 0.37.0 accepts.
    const sdk = readFileSync(new URL("../../node_modules/@dnsid-ai/log-c2sp-tlog/dist/index.js", import.meta.url), "utf8");
    assert.ok(sdk.includes(`"${bundleJson().sig.kid}+`), "the bundle's key is in the SDK's managed catalog");
  });

  test("an untrusted governance is refused inside the SDK too", async t => {
    assert.equal((await verifyAt(t, CAPTURED_AT, { trust: "another-governance.example" })).reason, "untrusted_governance");
  });

  test("the log's Ed25519 checks in the crypto shim's JavaScript reach the same result, and a changed checkpoint cosignature is refused", async t => {
    const restore = routeLogCryptoToShim();
    shim.ed25519Hooks.stats = { verifications: 0, fromTable: 0, inJavaScript: 0 };
    try {
      const out = await verifyAt(t, CAPTURED_AT);
      assert.equal(out.ok, true, out.error?.message);
      assert.equal(out.evidence.loggedState, "ACTIVE");
      assert.ok(shim.ed25519Hooks.stats.inJavaScript >= 3, `the log package made ${shim.ed25519Hooks.stats.inJavaScript} Ed25519 checks`);
      assert.equal(shim.ed25519Hooks.stats.fromTable, 0);
      const forged = await verifyAt(t, CAPTURED_AT, { mutate: bundleWith(forgeWitness) });
      assert.equal(forged.reason, "lifecycle_unverified");
      assert.match(forged.error.message, /invalid stream bundle signature/, "refused by the bundle's signature, not for the change's encoding");
    } finally {
      restore();
    }
  });
});

/**
 * Routes the log package's `crypto` imports to the shim, as the Compute build's alias does (with no turn held, every
 * check runs in JavaScript); other SDK packages' keys still go to Node. Returns the undo.
 */
function routeLogCryptoToShim() {
  const original = { createPublicKey: nodeCrypto.createPublicKey, verify: nodeCrypto.verify };
  nodeCrypto.createPublicKey = o => (o?.format === "der" && o?.type === "spki" && o.key?.length === 44 ? shim.createPublicKey(o) : original.createPublicKey(o));
  nodeCrypto.verify = (a, d, k, s) => (k?.raw instanceof Uint8Array ? shim.verify(a, d, k, s) : original.verify(a, d, k, s));
  syncBuiltinESMExports();
  return () => {
    Object.assign(nodeCrypto, original);
    syncBuiltinESMExports();
  };
}

describe("the two-pass Ed25519 path on real evidence, through the shim (overlapping verifications)", () => {
  const { privateKey } = nodeCrypto.generateKeyPairSync("ed25519");
  /** One verification as the verifier runs it: a rehearsal, Web Crypto, then the authoritative pass. */
  const twoPass = (from, options = {}) => {
    const { platform } = replayPlatform({ from, mutate: options.mutate });
    const budget = createBudget({ budgetMs: 2500 });
    const plain = createEvidenceTransport({ platform, budget, profile: deployedProfile });
    const transport = from === fullScanRecording ? withholdStreamBundles(plain) : plain;
    return verifyWithPrewarmedEd25519(async () => {
      const verifier = await createIdentityStack({ transport, budget, trustedEntities: [{ governanceId: from.governance ?? "dnsid-sandbox.io" }] });
      const identity = await verifier.verifyDomain(from.identity, undefined, { signal: budget.signal, timeoutMs: 2500 });
      return evaluateLifecycle(await identity.verifyNonRevocation(new Date(Date.now())), Date.now());
    }, { budget, subtle: options.subtle, onRehearsalDone: () => { plain.resetFailure(); options.onRehearsalDone?.(); } })
      .then(() => "allowed", error => `refused: ${classify(error, plain.failure()).reason}: ${error.message}`)
      .finally(() => budget.dispose());
  };
  // [case, recording, mutate, what refuses it]
  const forgeries = [
    ["a stream bundle signed by an untrusted key", recording, bundleWith(b => {
      b.sig.value = nodeCrypto.sign(null, Buffer.from("anything"), privateKey).toString("base64url");
    }), /invalid stream bundle signature/],
    ["a stream bundle whose checkpoint cosignature was changed", recording, bundleWith(forgeWitness), /invalid stream bundle signature/],
    ["a checkpoint whose log signature was forged (read directly, the full scan)", fullScanRecording, { "/checkpoint": forgeCheckpointLine("log") }, /checkpoint missing accepted log signature/],
    ["a checkpoint whose witness cosignature was forged (read directly, the full scan)", fullScanRecording, { "/checkpoint": forgeCheckpointLine("witness") }, /witness quorum not satisfied/]
  ];
  let restore;
  before(() => { restore = routeLogCryptoToShim(); });
  after(() => restore());

  for (const [name, from, mutate, said] of forgeries) {
    test(`${name}: refused alone and in both orders of an overlap; the honest one beside it allowed`, async t => {
      t.mock.timers.enable({ apis: ["Date"], now: Date.parse(from.captured_at) });
      try {
        const forged = await twoPass(from, { mutate });
        assert.match(forged, /^refused: lifecycle_unverified/);
        assert.match(forged, said);
        // Each starts the other as its rehearsal ends: the moment the shared hooks used to let a recorder answer the
        // forged verification's authoritative pass.
        for (const forgedFirst of [true, false]) {
          let other;
          const start = () => { other = forgedFirst ? twoPass(from) : twoPass(from, { mutate }); };
          const first = forgedFirst ? twoPass(from, { mutate, onRehearsalDone: start }) : twoPass(from, { onRehearsalDone: start });
          const [a, b] = [await first, await other];
          const [forgedOut, honestOut] = forgedFirst ? [a, b] : [b, a];
          assert.match(forgedOut, said, `forged ${forgedFirst ? "first" : "second"}`);
          assert.equal(honestOut, "allowed", `honest ${forgedFirst ? "second" : "first"}`);
        }
        // The refusal rests on the authoritative result: with every answer "valid", the same forgery would be allowed.
        const valid = { importKey: async () => ({}), verify: async () => true };
        assert.equal(await twoPass(from, { mutate, subtle: valid }), "allowed");
      } finally {
        t.mock.timers.reset();
      }
    });
  }
});

describe("stale, future-dated and forged log evidence (EDGE-06)", () => {
  const { privateKey } = nodeCrypto.generateKeyPairSync("ed25519");
  // [case, clock, verifyAt options, the reason, what the SDK or the transport said]
  const cases = [
    ["evidence over 300 s old", FRESHNESS + 301_000, {}, "lifecycle_unverified", /stream bundle is expired/],
    ["evidence long expired (the bundle's own lifetime)", CAPTURED_AT + 3_600_000, {}, "lifecycle_unverified", /stream bundle checkpoint is too stale/],
    ["evidence from the future (witness time ahead of the clock)", FRESHNESS - 10_000, {}, "lifecycle_unverified", /witness quorum not satisfied/],
    ["a tampered checkpoint", CAPTURED_AT, { mutate: bundleWith(b => {
      const note = Buffer.from(b.checkpoint, "base64").toString("utf8");
      assert.match(note, /\n859\n/);
      b.checkpoint = unpadded(note.replace(/\n859\n/, "\n860\n"));
    }) }, "lifecycle_unverified", /invalid stream bundle signature/],
    ["a stream bundle whose state summary was changed", CAPTURED_AT, { mutate: bundleWith(b => { assert.notEqual(b.state.event_count, 2); b.state.event_count = 2; }) }, "lifecycle_unverified", /invalid stream bundle signature/],
    ["a stream bundle signed by an untrusted key", CAPTURED_AT, { mutate: bundleWith(b => {
      b.sig.value = nodeCrypto.sign(null, Buffer.from("anything"), privateKey).toString("base64url");
    }) }, "lifecycle_unverified", /invalid stream bundle signature/],
    ["a stream bundle naming an unknown signing key", CAPTURED_AT, { mutate: bundleWith(b => { b.sig.kid = "dnsid-stream-bundle+00000000"; }) }, "lifecycle_unverified", /signature key is not uniquely trusted/],
    // The bundle's signature covers its checkpoint, so a changed cosignature fails it first; a forged cosignature on a
    // checkpoint read directly is test-builds.test.mjs's full-scan case.
    ["a stream bundle whose checkpoint cosignature was changed", CAPTURED_AT, { mutate: bundleWith(forgeWitness) }, "lifecycle_unverified", /invalid stream bundle signature/],
    ["an oversized log response", CAPTURED_AT, { mutate: { "/streams/": () => Buffer.alloc(2 * 1024 * 1024 + 10, 0x20) } }, "response_too_large", /stream bundle is unavailable/],
    ["a missing stream bundle (404)", CAPTURED_AT, { mutate: Object.fromEntries(["/streams/", "/checkpoint", "/tile/"].map(u => [u, () => new Response("no", { status: 404 })])) }, "evidence_unavailable", /stream bundle is unavailable/]
  ];
  for (const [name, at, options, reason, said] of cases) {
    test(`${name}: ${reason}`, async t => {
      changed.count = 0;
      const out = await verifyAt(t, at, options);
      assert.equal(out.ok, false);
      assert.equal(out.reason, reason);
      assert.match(out.error.message, said);
      if (name.startsWith("a stream bundle") || name === "a tampered checkpoint") assert.equal(changed.count, 1, "the changed bundle was the one served");
    });
  }
});

describe("unavailable evidence (EDGE-07) and revocation (EDGE-05) on real evidence", () => {
  const gone = () => new Response("gone", { status: 410 });
  const revokedStatus = () => JSON.stringify({ state: "REVOKED", lastTransitionAt: recording.captured_at, revocationReason: "cessationOfOperation" });
  const cases = [
    ["the log answering 503", { mutate: { "log.partners.dnsid.ai/": () => new Response("down", { status: 503 }) } }, "evidence_unavailable"],
    ["the log unreachable", { mutate: { "log.partners.dnsid.ai/": () => new Error("connection reset") } }, "evidence_unavailable"],
    ["the status document answering REVOKED", { mutate: { "/v1/status/": () => JSON.stringify({ state: "REVOKED", lastTransitionAt: recording.captured_at, revocationReason: "keyCompromise" }) } }, "revoked"],
    ["the log host resolving to a private address", { mutate: { "name=log.partners.dnsid.ai.&type=A": () => aAnswer("log.partners.dnsid.ai", ["10.0.0.7"]) } }, "unsafe_destination"],
    ["the operational keys' host resolving to cloud metadata", { mutate: { [`name=${IDENTITY}.&type=A`]: () => aAnswer(IDENTITY, ["169.254.169.254"]) } }, "unsafe_destination"],
    ["dynamic backends disabled on the service", { backendError: new Error("dynamic backends are not enabled") }, "backend_unavailable"],
    // A revoked agent's own key endpoint answers 410 Gone while its status says REVOKED (seen live, 2026-11-17).
    ["the keys answering 410 and the status REVOKED", { mutate: { [`${IDENTITY}/.well-known/jwks.json`]: gone, "/v1/status/": revokedStatus } }, "revoked"],
    ["the keys answering 410 and the status ACTIVE", { mutate: { [`${IDENTITY}/.well-known/jwks.json`]: gone } }, "evidence_unavailable"],
    ["the keys answering 410 and the status unreachable", { mutate: { [`${IDENTITY}/.well-known/jwks.json`]: gone, "/v1/status/": () => new Error("connection reset") } }, "evidence_unavailable"]
  ];
  for (const [name, options, reason] of cases) {
    test(`${name}: ${reason}`, async t => {
      assert.equal((await verifyAt(t, CAPTURED_AT, options)).reason, reason);
    });
  }
});

describe("the pinned runtime (ADD-09)", () => {
  test("every @dnsid-ai package pinned or installed is an audited one at the audited version; @fastly/js-compute 4.2.0 with its graph", () => {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
    const lock = JSON.parse(readFileSync(new URL("../../package-lock.json", import.meta.url), "utf8"));
    const version = name => lock.packages[`node_modules/${name}`]?.version;
    const audit = `the audited ${AUDITED_SDK.version} (AUDITED_SDK): a new version needs a new audit first (docs/security-model.md, "The Ed25519 hooks")`;
    // An override "$<name>" is the version `dependencies` pins for <name> (npm's rule).
    const pinned = [...Object.entries(pkg.dependencies), ...Object.entries(pkg.overrides)].filter(([name]) => name.startsWith("@dnsid-ai/"))
      .map(([name, v]) => [name, v.startsWith("$") ? pkg.dependencies[v.slice(1)] : v]);
    const installed = Object.entries(lock.packages).filter(([path]) => path.includes("node_modules/@dnsid-ai/"))
      .map(([path, p]) => [path.slice(path.lastIndexOf("node_modules/") + 13), p.version, path]);
    for (const [name, v, where = "package.json"] of [...pinned, ...installed]) {
      assert.ok(AUDITED_SDK.packages.includes(name) && v === AUDITED_SDK.version, `${where}: ${name} ${v} isn't ${audit}`);
    }
    for (const name of AUDITED_SDK.packages) assert.equal(version(name), AUDITED_SDK.version, name);
    assert.deepEqual(["@fastly/js-compute", "@noble/curves", "@noble/hashes", "buffer"].map(version), ["4.2.0", "2.4.0", "2.4.0", "6.0.3"]);
    const unpinned = Object.entries(lock.packages).filter(([path, p]) => path && p.version && !p.integrity && !p.link && !p.inBundle);
    assert.deepEqual(unpinned.map(([path]) => path), [], "every installed package has an integrity hash (bundled ones ship inside their parent)");
  });
});
