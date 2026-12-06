// The verifier's request handler end to end in Node: real RFC 9421 signatures, real DNSid records and keys, the real
// SDK identity verifier and the real evidence transport over a fake Fastly platform; only the log is a stub (the real
// log is in evidence.test.mjs). Covers the local rows of the acceptance matrix: EDGE-01 to EDGE-09, ADD-01, ADD-02's
// framing cases, ADD-04, ADD-05's budget cases, ADD-07 and ADD-08.
import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { fakePlatform, fixtureIdentity, fixtureStack, policyStore, signedRequest } from "../lib/fixtures.mjs";
import { handleRequest } from "../../src/verifier/handler.js";
import deployedProfile from "../../src/verifier/profile.deployed.js";

const EDGE = "https://edge.example";
const SECRET = "origin-secret-for-tests-0123456789abcdef";

const trusted = await fixtureIdentity("agent.example");
const other = await fixtureIdentity("other-agent.example");
const untrusted = await fixtureIdentity("partner.example", { governance: "untrusted.example" });
const revokedStatus = await fixtureIdentity("revoked.example", { status: "REVOKED" });
const revokedInLog = await fixtureIdentity("logrevoked.example", { loggedState: "REVOKED" });
const retired = await fixtureIdentity("retired.example", { loggedState: "RETIRED" });
const identities = [trusted, other, untrusted, revokedStatus, revokedInLog, retired];

function environment(world, identitiesFor, envOptions, log) {
  return {
    platform: world.platform, openConfig: policyStore(), readOriginSecret: async () => SECRET, clientTls: "TLSv1.3",
    profile: deployedProfile, createStack: fixtureStack(identitiesFor, envOptions.now), log, ...envOptions
  };
}

async function run(request, { world: worldOptions, env: envOptions = {}, identitiesFor = identities } = {}) {
  const world = fakePlatform(worldOptions);
  for (const identity of identitiesFor) world.publish(identity);
  Object.assign(world.documents, worldOptions?.overrides ?? {});
  const logs = [];
  const res = await handleRequest(request, environment(world, identitiesFor, envOptions, line => logs.push(line)));
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch { body = text; }
  return { res, body, world, logs };
}

// A signed request from the trusted agent (or another identity), and the same signature replayed with changes.
const signed = (path = "/accounts", options = {}, identity = trusted) => signedRequest(identity, path.startsWith("http") ? path : `${EDGE}${path}`, options);
function resent(request, { url = request.url, method = request.method, set = {}, drop = [] } = {}) {
  const headers = new Headers(request.headers);
  for (const [name, value] of Object.entries(set)) headers.set(name, value);
  for (const name of drop) headers.delete(name);
  return new Request(url, { method, headers });
}

function assertVerifierDenial({ res, body, world }, reason) {
  assert.equal(res.status, 403);
  assert.equal(res.headers.get("x-dnsid-decision"), "deny");
  assert.equal(res.headers.get("x-dnsid-reason"), reason, "every denial carries its reason in a header too (for HEAD)");
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.deepEqual(body, { denied_by: "dnsid-edge", reason });
  assert.equal(world.calls.origin.length, 0, "the origin is never called on a denial");
}
const VERIFIED = { "x-dnsid-verified-domain": "agent.example", "x-dnsid-governance": "trusted.example", "x-origin-auth": SECRET };
const originHeaders = (origin, ...extra) => Object.fromEntries([...Object.keys(VERIFIED), ...extra].map(name => [name, origin.headers.get(name)]));
const denies = async (request, reason, options) => assertVerifierDenial(await run(await request, options), reason);

describe("allowed requests (EDGE-01)", () => {
  test("a valid signed GET from an ACTIVE, trusted identity is forwarded with the verifier's headers", async () => {
    const out = await run(await signed("/accounts?b=2&a=1", { headers: { authorization: "Bearer reader-token" } }));
    assert.equal(out.res.status, 200);
    assert.equal(out.res.headers.get("x-dnsid-decision"), "allow");
    assert.equal(out.world.calls.origin.length, 1);
    const [origin] = out.world.calls.origin;
    assert.equal(origin.url, "https://bank.example/accounts?b=2&a=1", "the origin receives exactly the verified path and query");
    // The pinned origin backend, uncached, with no body; existing credentials pass through unchanged.
    assert.deepEqual([origin.init.backend, origin.init.cacheOverride.mode, origin.init.body], ["origin", "pass", undefined]);
    assert.deepEqual(originHeaders(origin, "authorization"), { ...VERIFIED, authorization: "Bearer reader-token" });
    assert.deepEqual([out.logs[0].decision, out.logs[0].signer], ["allow", "agent.example"]);
  });

  test("the answering service version is said on an allow and a denial alike (X-DNSid-Service-Version), when Fastly gives it", async () => {
    const env = { serviceVersion: "7" };
    assert.equal((await run(await signed(), { env })).res.headers.get("x-dnsid-service-version"), "7");
    assert.equal((await run(new Request(`${EDGE}/accounts`), { env })).res.headers.get("x-dnsid-service-version"), "7");
    assert.equal((await run(new Request(`${EDGE}/accounts`))).res.headers.get("x-dnsid-service-version"), null);
  });

  test("HEAD is forwarded as HEAD; an origin 3xx is returned as is, never followed", async () => {
    const head = await run(await signed("/accounts", { method: "HEAD" }));
    assert.equal(head.res.status, 200);
    assert.equal(head.world.calls.origin[0].init.method, "HEAD");
    const out = await run(await signed(), {
      world: { origin: () => new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } }) }
    });
    assert.equal(out.res.status, 302);
    assert.equal(out.res.headers.get("location"), "https://elsewhere.example/");
    assert.equal(out.world.calls.origin.length, 1);
  });

  test("a replay of the same signed request within its window is accepted (ADD-07, documented limitation)", async () => {
    const request = await signed();
    assert.equal((await run(request.clone())).res.status, 200);
    assert.equal((await run(request.clone())).res.status, 200);
  });
});

describe("forged identity headers never reach the origin (ADD-04)", () => {
  test("caller-supplied X-DNSid-* and X-Origin-Auth are removed before the verifier sets its own", async () => {
    const out = await run(await signed("/accounts", {
      headers: { "x-dnsid-verified-domain": "victim.example", "X-DNSid-Governance": "dnsid-sandbox.io", "x-dnsid-anything": "1", "x-origin-auth": "guess" }
    }));
    assert.equal(out.res.status, 200);
    assert.deepEqual(originHeaders(out.world.calls.origin[0], "x-dnsid-anything"), { ...VERIFIED, "x-dnsid-anything": null });
  });
});

describe("missing or invalid signatures (EDGE-02)", () => {
  async function twoSignatures() {
    const [a, b] = [await signed("/accounts", { label: "sig1" }), await signed("/accounts", { label: "sig2" })];
    const headers = new Headers();
    for (const name of ["signature-input", "signature"]) for (const r of [a, b]) headers.append(name, r.headers.get(name));
    return new Request(`${EDGE}/accounts`, { headers });
  }
  const cases = [
    ["unsigned", async () => new Request(`${EDGE}/accounts`), "unsigned"],
    ["malformed Signature-Input", async () => new Request(`${EDGE}/accounts`, { headers: { "signature-input": "sig1=(", signature: "sig1=:AAAA:" } }), "malformed_signature"],
    ["only one of the two headers", async () => resent(await signed(), { drop: ["signature"] }), "malformed_signature"],
    ["two signatures (duplicate Signature headers)", twoSignatures, "signature_count"],
    ["path changed after signing", async () => resent(await signed(), { url: `${EDGE}/accounts/acct-ffffffffffff` }), "signature_invalid"],
    ["query changed after signing", async () => resent(await signed("/accounts?limit=1"), { url: `${EDGE}/accounts?limit=100` }), "signature_invalid"],
    ["method changed after signing", async () => resent(await signed(), { method: "HEAD" }), "signature_invalid"],
    // The signer covered the URL it built; Fastly delivers the parsed one, which the signature doesn't cover.
    ["a path the URL parser changed (dot segments)", async () => resent(await signed("/accounts/x/../../internal"), { url: new URL("/accounts/x/../../accounts", EDGE) }), "signature_invalid"],
    ["a signature that doesn't cover the required components", () => signed("/accounts", { components: ["@method"] }), "signature_invalid"]
  ];
  for (const [label, build, reason] of cases) test(label, async () => denies(build(), reason));

  test("log lines never contain signature values", async () => {
    const request = await signed();
    const out = await run(request);
    assert.ok(!JSON.stringify(out.logs).includes(request.headers.get("signature").split(":")[1]));
  });
});

describe("claimed identities (EDGE-03)", () => {
  test("one identity's key claiming another real identity", () => denies(signed("/accounts", { claim: "other-agent.example" }), "key_not_found"));
  test("a valid signature claiming a domain with no DNSid identity", () => denies(signed("/accounts", { claim: "nobody.example" }), "identity_not_found"));
});

describe("governance (EDGE-04)", () => {
  test("an untrusted governance is refused by policy, and the trusted agent on the restricted route, with no setting changed", async () => {
    await denies(signed("/accounts", {}, untrusted), "untrusted_governance");
    await denies(signed("/internal"), "untrusted_governance");
  });

  test("changing the Config Store entry allows it, with no new package", async () => {
    const out = await run(await signed("/accounts", {}, untrusted), { env: { openConfig: policyStore({ trusted: "trusted.example,untrusted.example" }) } });
    assert.equal(out.res.status, 200);
  });

  test("a wrong entity-key pin is refused", () =>
    denies(signed(), "untrusted_governance", { env: { openConfig: policyStore({ trusted: `trusted.example#${"A".repeat(43)}` }) } }));
});

describe("lifecycle (EDGE-05)", () => {
  test("a registry status of REVOKED", () => denies(signed("/accounts", {}, revokedStatus), "revoked"));
  test("status still ACTIVE while the log's history shows the revocation: the log check alone refuses", () => denies(signed("/accounts", {}, revokedInLog), "revoked"));
  test("a RETIRED identity", () => denies(signed("/accounts", {}, retired), "not_active"));
  test("a REVOKED status while the revoked agent's keys answer 410 Gone, as on the live service", () =>
    denies(signed("/accounts", {}, revokedStatus), "revoked", { world: { overrides: { "https://revoked.example/.well-known/jwks.json": () => new Response("gone", { status: 410 }) } } }));
});

describe("evidence freshness (EDGE-06)", () => {
  const cases = [
    ["lifecycle evidence older than 300 s", log => { log.freshnessTime = new Date(Date.now() - 301_000); }, "evidence_stale"],
    ["lifecycle evidence more than 5 s in the future", log => { log.freshnessTime = new Date(Date.now() + 10_000); }, "evidence_stale"],
    ["the log failing to produce evidence", log => { log.error = Object.assign(new Error("checkpoint signature invalid"), { code: "LogError" }); }, "lifecycle_unverified"]
  ];
  for (const [label, change, reason] of cases) {
    test(label, async () => {
      const identity = await fixtureIdentity("fresh.example");
      change(identity.log);
      await denies(signed("/accounts", {}, identity), reason, { identitiesFor: [identity] });
    });
  }
});

describe("dependencies unavailable (EDGE-07)", () => {
  test("DNS-over-HTTPS unreachable or 503, or the ku, ek or su document answering 500", async () => {
    const fail = () => new Response("fail", { status: 500 });
    for (const world of [
      { fetchError: (url, init) => init.backend === "doh" ? new Error("connection refused") : undefined },
      { doh: () => new Response("busy", { status: 503 }) },
      { overrides: { "https://agent.example/.well-known/jwks.json": fail } },
      { overrides: { "https://trusted.example/.well-known/dnsid-ek.json": fail } },
      { overrides: { "https://registry.example/v1/status/agent.example": fail } }
    ]) await denies(signed(), "evidence_unavailable", { world });
  });

  test("dynamic backends refused by the platform, or Fastly's backend-request limit error from fetch", async () => {
    await denies(signed(), "backend_unavailable", { world: { backendError: new Error("Dynamic backends are not enabled for this service") } });
    let n = 0;
    await denies(signed(), "backend_request_limit", { world: { fetchError: () => (++n === 3 ? new Error("Backend request limit exceeded for this execution") : undefined) } });
  });

  test("a backend slow past the budget is denied at its deadline", async () => {
    const started = Date.now();
    await denies(signed(), "verification_timeout", {
      world: { delay: (url, init) => init.backend !== "doh" && init.backend !== "origin" ? new Promise(r => setTimeout(r, 2000)) : undefined },
      env: { budgetMs: 150 }
    });
    assert.ok(Date.now() - started < 1500, "denied at the deadline, not when the backend answers");
  });

  // A host call that "blocks" past the deadline, on a clock the test moves: whatever answers late is never forwarded
  // (the origin is never called, per assertVerifierDenial).
  const late = [
    ["a new Backend() that returns after the deadline is denied and never forwarded", clock => ({ world: { onBackend: () => { clock.t += 5000; } } })],
    ["a verification that finishes after its deadline is never forwarded",
      clock => ({ world: { delay: (url, init) => { if (init.backend === "doh" && url.includes("type=TXT")) clock.t += 3000; } } })],
    ["a Secret Store read that ends after the deadline is never forwarded", clock => ({ env: { readOriginSecret: async () => { clock.t += 3000; return SECRET; } } })]
  ];
  for (const [label, options] of late) {
    test(label, () => {
      const clock = { t: Date.now() };
      const { world, env } = options(clock);
      return denies(signed(), "verification_timeout", { world, env: { now: () => clock.t, ...env } });
    });
  }

  test("an SDK error once the deadline has passed is verification_timeout, not a signature or lifecycle failure", async () => {
    // As seen on a forced full scan of the partners log: the SDK's own timeout check fails with an ArgumentError.
    let clock = Date.now();
    const lateFailure = () => { clock += 3000; const e = new Error("verification timeout must be finite and positive"); e.name = "ArgumentError"; throw e; };
    for (const stage of ["signature", "lifecycle"]) {
      const createStack = async () => ({
        verifySignedHttpRequest: async () => {
          if (stage === "signature") lateFailure();
          return { record: { governanceId: () => "trusted.example" }, signingKeyThumbprint: "x", verifyNonRevocation: async () => lateFailure() };
        }
      });
      await denies(signed(), "verification_timeout", { env: { now: () => clock, createStack } });
    }
  });

  test("a Secret Store read that never answers is denied at the deadline", async () => {
    const started = Date.now();
    await denies(signed(), "verification_timeout", { env: { budgetMs: 1000, readOriginSecret: () => new Promise(r => setTimeout(() => r(SECRET), 2500)) } });
    assert.ok(Date.now() - started < 2000, "denied at the deadline, not when the secret arrives");
  });

  test("the verifier's elapsed time excludes the origin's response time", async () => {
    let clock = Date.now();
    const out = await run(await signed(), { world: { origin: () => { clock += 4000; return new Response("ok"); } }, env: { now: () => clock } });
    assert.equal(out.res.status, 200);
    assert.ok(Number(out.res.headers.get("x-dnsid-elapsed-ms")) < 2500, "time to forwarding, not to the origin's answer");
    assert.equal(out.res.headers.get("x-dnsid-origin-ms"), "4000");
    assert.equal(out.logs[0].origin_ms, 4000);
    assert.ok(out.logs[0].verify_ms < 2500);
  });

  test("the origin unreachable after an allow", async () => {
    const out = await run(await signed(), { world: { origin: () => { throw new Error("connect failed"); } } });
    assert.equal(out.res.status, 403);
    assert.equal(out.body.reason, "origin_unavailable");
  });
});

describe("signature expiration (EDGE-08)", () => {
  test("created an hour ago or an hour in the future", async () => {
    for (const offset of [-3600, 3600]) await denies(signed("/accounts", { created: Math.floor(Date.now() / 1000) + offset }), "signature_expired");
  });
});

describe("routes, methods, framing and Host (EDGE-09, ADD-02, ADD-08)", () => {
  test("POST, PUT, DELETE, PATCH and OPTIONS are refused", async () => {
    for (const method of ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"]) await denies(signed("/accounts", { method }), "method_not_allowed");
  });

  test("a GET or HEAD declaring content, or a chunked GET, is refused", async () => {
    await denies(resent(await signed(), { set: { "content-length": "5" } }), "body_not_allowed");
    await denies(resent(await signed("/accounts", { method: "HEAD" }), { set: { "content-length": "5" } }), "body_not_allowed");
    await denies(resent(await signed(), { set: { "transfer-encoding": "chunked" } }), "body_not_allowed");
  });

  test("Content-Length: 0 is not content; Host in upper case verifies (Fastly lowercases it, RFC 9421 compares lowercase)", async () => {
    const out = await run(resent(await signed(), { set: { "content-length": "0" } }));
    assert.equal(out.res.status, 200);
    assert.equal(out.world.calls.origin[0].headers.get("content-length"), null);
    assert.equal((await run(resent(await signed("https://EDGE.example/accounts"), { url: `${EDGE}/accounts` }))).res.status, 200);
  });

  test("an unprotected path, another Host (fronting) or plain HTTP is refused, never forwarded", async () => {
    for (const path of ["/admin", "/accountsx", "/"]) await denies(signed(path), "no_route");
    await denies(signed("https://other-host.example/accounts"), "wrong_host");
    // Signed for this host, sent with another Host: refused for the Host, before the signature is looked at.
    await denies(resent(await signed(), { url: "https://other-host.example/accounts" }), "wrong_host");
    await denies(signed("http://edge.example/accounts"), "insecure_scheme");
    await denies(signed(), "insecure_scheme", { env: { clientTls: null } });
  });

  test("repeated unsigned requests after an allowed one are each refused (no cache reuse)", async () => {
    const world = fakePlatform();
    world.publish(trusted);
    const env = environment(world, identities, {}, () => {});
    assert.equal((await handleRequest(await signed(), env)).status, 200);
    for (let i = 0; i < 3; i++) assert.equal((await handleRequest(new Request(`${EDGE}/accounts`), env)).status, 403);
    assert.equal(world.calls.origin.length, 1);
  });
});

describe("response contract (ADD-01)", () => {
  test("a missing Config Store entry, a Config Store that can't be opened, or no origin secret is a denial, not an open route", async () => {
    await denies(signed(), "config_unavailable", { env: { readOriginSecret: async () => null } });
    await denies(signed(), "config_unavailable", { env: { openConfig: () => () => null } });
    await denies(signed(), "config_unavailable", { env: { openConfig: () => { throw new Error("no such store"); } } });
  });

  test("an unexpected error inside verification is the verifier's 403", () =>
    denies(signed(), "internal_error", { env: { createStack: async () => { throw new TypeError("boom"); } } }));
});
