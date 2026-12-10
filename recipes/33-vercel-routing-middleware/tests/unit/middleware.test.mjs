// The middleware with real Ed25519 signatures and the SDK's real RFC 9421
// verification; a fake identity resolver and fake lifecycle evidence stand in
// for DNSid (no network). Fixture tests: at most Partial evidence.

import { test } from "node:test";
import assert from "node:assert/strict";

import { JWKS, jwkThumbprint } from "@dnsid-ai/protocol";
import { HttpSignaturesProfile } from "@dnsid-ai/http-signatures";
import { LocalKeyProvider } from "@dnsid-ai/sdk/node";

import { createAuthorizer, verifierOptions } from "../../src/authorize.mjs";
import { createMiddleware, verifiableRequest } from "../../src/middleware.mjs";
import { ENV_SETTINGS, configFromEnv, validateConfig } from "../../src/config.mjs";
import { keySigner } from "../../scripts/lib/sign.mjs";

const HOST = "dnsid-vercel-0123456789abcdef.vercel.app";
const AGENT = "agent.partner.dnsid-edge-fixture.net";
const GOVERNANCE = "partner.dnsid-edge-fixture.net";

const keyProvider = await LocalKeyProvider.generate();
const publicKey = await keyProvider.signingKey();
const signer = keySigner(keyProvider, publicKey);

const raw = (overrides = {}) => ({
  trustedEntities: [{ governanceId: GOVERNANCE }],
  profileDomain: "verifier.dnsid-edge-fixture.net",
  logTrust: "dnsid-managed",
  ...overrides
});

// The SDK's HttpSignaturesProfile over a resolver that knows one agent.
function fixtureVerifier({ evidence = () => ({ loggedState: "ACTIVE", freshnessTime: new Date() }), thumbprint = "unpinned" } = {}) {
  return new HttpSignaturesProfile({
    domain: "verifier.dnsid-edge-fixture.net",
    identityResolver: {
      async verifyDomain(domain) {
        if (domain !== AGENT) throw Object.assign(new Error(`no DNSid record for ${domain}`), { code: "RecordNotFound" });
        return {
          domain,
          jwks: new JWKS([publicKey]),
          signingKeyThumbprint: thumbprint,
          record: { governanceId: () => GOVERNANCE },
          verifyNonRevocation: async () => evidence()
        };
      }
    }
  });
}

const fixtureMiddleware = (options = {}) => createMiddleware({
  config: raw(),
  authorizerFactory: config => createAuthorizer(config, { signatureVerifier: fixtureVerifier(options) }),
  ...options
});

const get = (path, headers = {}, init = {}) =>
  new Request(`https://${HOST}${path}`, { ...init, headers: { host: HOST, ...headers } });

const signedGet = async (path, options = {}) => {
  const init = { method: options.method ?? "GET" };
  const signed = await signer.sign(get(path, {}, init), { claimedDomain: AGENT, ...options });
  return get(path, Object.fromEntries(signed.headers), init);
};

async function assertDenied(response, reason) {
  assert.equal(response.status, 403);
  assert.equal(response.headers.get("x-dnsid-decision"), "deny");
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("x-demo-bank"), null);
  assert.deepEqual(await response.json(), { denied_by: "dnsid-edge", reason });
}

function assertAllowed(response) {
  assert.equal(response.headers.get("x-middleware-next"), "1", `expected next(), got ${response.status}`);
  return response;
}

test("EDGE-01 (fixture): a validly signed GET from a trusted, active agent continues with the verified identity", async () => {
  const response = assertAllowed(await fixtureMiddleware()(await signedGet("/api/accounts?b=2&a=1")));
  assert.equal(response.headers.get("x-middleware-request-x-dnsid-verified-domain"), AGENT);
  assert.equal(response.headers.get("x-middleware-request-x-dnsid-governance"), GOVERNANCE);
  assert.equal(response.headers.get("x-middleware-request-x-dnsid-route"), "accounts");
});

test("EDGE-02 (fixture): unsigned, malformed and tampered requests are refused SIGNATURE_INVALID", async () => {
  const middleware = fixtureMiddleware();
  await assertDenied(await middleware(get("/api/accounts")), "SIGNATURE_INVALID");
  await assertDenied(await middleware(get("/api/accounts", { "signature-input": "sig1=!!!", signature: "sig1=:AAAA:" })), "SIGNATURE_INVALID");
  await assertDenied(await middleware(get("/api/accounts", { "signature-input": 'sig1=("@method");keyid="a.b#c";created=1' })), "SIGNATURE_INVALID");

  const headers = Object.fromEntries((await signedGet("/api/accounts?qty=2")).headers);
  await assertDenied(await middleware(get("/api/accounts?qty=2000", headers)), "SIGNATURE_INVALID");
  await assertDenied(await middleware(get("/api/internal?qty=2", headers)), "SIGNATURE_INVALID");
  await assertDenied(await middleware(get("/api/accounts?qty=2", { ...headers, host: "other.vercel.app" })), "SIGNATURE_INVALID");
  assertAllowed(await middleware(get("/api/accounts?qty=2", headers)));
});

test("EDGE-03 (fixture): a valid signature claiming a domain with no DNSid identity is refused", async () => {
  const signed = await signer.sign(get("/api/accounts"), { claimedDomain: "nobody.dnsid-edge-fixture.net" });
  await assertDenied(await fixtureMiddleware()(get("/api/accounts", Object.fromEntries(signed.headers))), "IDENTITY_UNVERIFIED");
});

test("EDGE-08 (fixture): a signature created an hour ago or an hour ahead is refused", async () => {
  const now = Math.floor(Date.now() / 1000);
  for (const created of [now - 3600, now + 3600]) {
    await assertDenied(await fixtureMiddleware()(await signedGet("/api/accounts", { created })), "SIGNATURE_INVALID");
  }
});

test("EDGE-04 (fixture): DNSID_ENTITY_KEY_PINS reaches the SDK's trust list, and a signer whose entity key differs from the pin is refused GOVERNANCE_REJECTED", async () => {
  // The signer's record-signing (entity) key, as the SDK reports it after verifying the identity.
  const entityThumbprint = await jwkThumbprint(await (await LocalKeyProvider.generate()).signingKey());
  const otherPin = await jwkThumbprint(await (await LocalKeyProvider.generate()).signingKey());
  const pinnedTo = pin => configFromEnv({ DNSID_TRUSTED_GOVERNANCE: GOVERNANCE, DNSID_ENTITY_KEY_PINS: `${GOVERNANCE}=${pin}` });
  const middlewareFor = raw => createMiddleware({
    config: raw,
    authorizerFactory: config => createAuthorizer(config, { signatureVerifier: fixtureVerifier({ thumbprint: entityThumbprint }) })
  });

  assert.deepEqual(verifierOptions(validateConfig(pinnedTo(otherPin))).verification.trustedEntities,
    [{ governanceId: GOVERNANCE, entityKeyThumbprints: [otherPin] }]);
  await assertDenied(await middlewareFor(pinnedTo(otherPin))(await signedGet("/api/accounts")), "GOVERNANCE_REJECTED");
  assertAllowed(await middlewareFor(pinnedTo(entityThumbprint))(await signedGet("/api/accounts")));
  assertAllowed(await middlewareFor(configFromEnv({ DNSID_TRUSTED_GOVERNANCE: GOVERNANCE }))(await signedGet("/api/accounts")));
});

test("ADD-03/D-18 (fixture): only the exact canonical spelling of a route is verified; every other is refused first", async () => {
  let built = 0;
  const middleware = createMiddleware({ config: raw(), authorizerFactory: async () => { built++; return async () => ({ decision: "ALLOW" }); } });
  const variants = [
    "/api/Internal", "/API/internal", "/api/%69nternal", "/api/internal%2f", "/api/internal/", "/api//internal",
    "/api/internal;x", "/api/internal%00", "/api/internal.json", "/api/accounts/", "/api/accounts/acct-ABCDEF012345",
    "/api/accounts/acct-0123", "/", "/api", "/api/other",
    ...[..."/api/internal"].map((c, i, all) => all.slice(0, i).join("") + `%${c.charCodeAt(0).toString(16)}` + all.slice(i + 1).join("")).slice(1)
  ];
  for (const path of variants) {
    await assertDenied(await middleware(await signedGet(path)), "ROUTE_NOT_ALLOWED");
  }
  // A dot segment or backslash is resolved by URL parsing before the middleware sees it, so it can only reach
  // the route it resolves to: here /api/internal, with the internal route's own policy.
  for (const path of ["/api/./internal", "/api/accounts/../internal", "/api\\internal"]) {
    const response = await fixtureMiddleware()(await signedGet(path));
    await assertDenied(response, "GOVERNANCE_REJECTED");
  }
  assert.equal(built, 0, "no verification work for a refused route");
});

test("ADD-08/ADD-02 (fixture): other methods, bodies, framing headers and two signatures are refused REQUEST_UNSUPPORTED", async () => {
  const middleware = fixtureMiddleware();
  for (const method of ["POST", "PUT", "DELETE"]) {
    await assertDenied(await middleware(get("/api/accounts", {}, { method, body: "x" })), "REQUEST_UNSUPPORTED");
  }
  await assertDenied(await middleware(get("/api/accounts", { "content-length": "5" })), "REQUEST_UNSUPPORTED");
  await assertDenied(await middleware(get("/api/accounts", { "transfer-encoding": "chunked" })), "REQUEST_UNSUPPORTED");

  const signed = await signedGet("/api/accounts");
  const twice = new Headers(signed.headers);
  twice.append("signature", signed.headers.get("signature"));
  await assertDenied(await middleware(new Request(signed.url, { headers: twice })), "REQUEST_UNSUPPORTED");
  assertAllowed(await middleware(await signedGet("/api/accounts", { method: "HEAD" })));
});

test("ADD-02 (fixture): the URL is rebuilt from the Host header with the path and query exactly as received", () => {
  const request = new Request("http://internal.invalid/api/acc%6Funts?b=2&a=1&b=1", { headers: { host: HOST } });
  assert.equal(verifiableRequest(request).url, `https://${HOST}/api/acc%6Funts?b=2&a=1&b=1`);
  assert.throws(() => verifiableRequest(new Request("https://x.invalid/api/accounts", { headers: { host: `${HOST}, other.vercel.app` } })), /Host/);
});

test("ADD-02 (fixture): a request signed for another host and sent with that Host verifies unless the served hosts are given; signed for this host and sent with another, it never does", async () => {
  const other = "foreign.dnsid-edge-fixture.net";
  const forOther = await signer.sign(new Request(`https://${other}/api/accounts`, { headers: { host: other } }), { claimedDomain: AGENT });
  const asOther = () => new Request(`https://${HOST}/api/accounts`, { headers: { ...Object.fromEntries(forOther.headers), host: other } });
  assertAllowed(await fixtureMiddleware()(asOther()));
  await assertDenied(await fixtureMiddleware({ hosts: () => [HOST] })(asOther()), "REQUEST_UNSUPPORTED");
  const forThis = await signedGet("/api/accounts");
  await assertDenied(await fixtureMiddleware()(new Request(forThis.url, { headers: { ...Object.fromEntries(forThis.headers), host: other } })), "SIGNATURE_INVALID");
  assertAllowed(await fixtureMiddleware({ hosts: () => [HOST] })(await signedGet("/api/accounts")));
});

test("ADD-04 (fixture): caller X-DNSid-* and x-middleware-* headers never reach Demo Bank", async () => {
  const signed = await signedGet("/api/accounts");
  const forged = new Headers(signed.headers);
  forged.set("X-DNSid-Verified-Domain", "forged.dnsid-edge-fixture.net");
  forged.set("x-middleware-request-x-dnsid-verified-domain", "forged.dnsid-edge-fixture.net");
  const response = assertAllowed(await fixtureMiddleware()(new Request(signed.url, { headers: forged })));
  const forwarded = response.headers.get("x-middleware-override-headers").split(",");
  assert.equal(forwarded.filter(name => name.startsWith("x-dnsid-")).length, 3);
  assert.ok(!forwarded.some(name => name.startsWith("x-middleware-")));
  assert.equal(response.headers.get("x-middleware-request-x-dnsid-verified-domain"), AGENT);
  for (const value of response.headers.values()) {
    assert.notEqual(value, "forged.dnsid-edge-fixture.net");
  }

  // Unsigned requests carrying the headers some frameworks use to skip middleware are still verified.
  for (const name of ["x-middleware-subrequest", "x-middleware-override-headers", "x-middleware-request-x-dnsid-route", "x-middleware-next"]) {
    await assertDenied(await fixtureMiddleware()(get("/api/accounts", { [name]: "middleware" })), "SIGNATURE_INVALID");
  }
});

test("EDGE-07/ADD-05 (fixture): a stalled lookup is refused TIMEOUT at each request's own deadline, and recovery follows", async () => {
  let release;
  const stalled = new Promise(resolve => { release = resolve; });
  let stall = true;
  const middleware = createMiddleware({
    config: raw({ requestTimeoutMs: 500 }),
    authorizerFactory: config => createAuthorizer(config, {
      signatureVerifier: fixtureVerifier({ evidence: () => stall ? stalled : { loggedState: "ACTIVE", freshnessTime: new Date() } })
    })
  });
  const started = Date.now();
  const first = middleware(await signedGet("/api/accounts"));
  await new Promise(resolve => setTimeout(resolve, 200));
  const second = middleware(await signedGet("/api/accounts"));
  const [a, b] = await Promise.all([first, second]);
  await assertDenied(a, "TIMEOUT");
  await assertDenied(b, "TIMEOUT");
  assert.ok(Date.now() - started < 1200, "each answered by its own deadline");

  stall = false;
  release({ loggedState: "ACTIVE", freshnessTime: new Date(0) });
  assertAllowed(await middleware(await signedGet("/api/accounts")));
});

test("EDGE-07/ADD-01 (fixture): a verifier that fails to start is a 403 INTERNAL, and the next request builds it again and continues", async () => {
  let attempts = 0;
  const middleware = fixtureMiddleware({
    authorizerFactory: async config => {
      if (++attempts === 1) throw new Error("log catalog unavailable");
      return createAuthorizer(config, { signatureVerifier: fixtureVerifier() });
    }
  });
  await assertDenied(await middleware(await signedGet("/api/accounts")), "INTERNAL");
  const response = assertAllowed(await middleware(await signedGet("/api/accounts")));
  assert.equal(response.headers.get("x-middleware-request-x-dnsid-verified-domain"), AGENT);
  assertAllowed(await middleware(await signedGet("/api/accounts")));
  assert.equal(attempts, 2, "built again once after the failure, then kept");
});

test("EDGE-07/ADD-01 (fixture): an authorizer that throws, or a configuration that can't be read, is a 403 INTERNAL", async () => {
  const throwing = fixtureMiddleware({ authorizerFactory: async () => async () => { throw new Error("unexpected"); } });
  await assertDenied(await throwing(await signedGet("/api/accounts")), "INTERNAL");
  await assertDenied(await throwing(await signedGet("/api/accounts")), "INTERNAL");

  let built = 0;
  const broken = createMiddleware({
    config: () => { throw new Error("bad configuration"); },
    authorizerFactory: async () => { built++; return async () => ({ decision: "ALLOW" }); }
  });
  await assertDenied(await broken(await signedGet("/api/accounts")), "INTERNAL");
  assert.equal(built, 0, "no verifier is built without a valid configuration");
});

test("EDGE-02/R1 (composition): the deployed entry refuses everything INTERNAL until DNSID_TRUSTED_GOVERNANCE is valid, then an unsigned request SIGNATURE_INVALID; a host it doesn't serve REQUEST_UNSUPPORTED", async () => {
  const VERCEL = ["VERCEL_URL", "VERCEL_PROJECT_PRODUCTION_URL"];
  const saved = Object.fromEntries([...ENV_SETTINGS, ...VERCEL].map(name => [name, process.env[name]]));
  try {
    for (const name of [...ENV_SETTINGS, ...VERCEL]) delete process.env[name];
    const { default: deployed } = await import("../../middleware.js");
    // No host known (neither DNSID_ALLOWED_HOSTS nor Vercel's own variables): every request refused.
    process.env.DNSID_TRUSTED_GOVERNANCE = "dnsid-sandbox.io";
    await assertDenied(await deployed(get("/api/accounts")), "REQUEST_UNSUPPORTED");
    process.env.VERCEL_URL = HOST;
    // No trust list, an empty one, a reserved name or an invalid setting: fail closed, before any verification.
    for (const env of [{}, { DNSID_TRUSTED_GOVERNANCE: " " }, { DNSID_TRUSTED_GOVERNANCE: "partner.example" },
      { DNSID_TRUSTED_GOVERNANCE: GOVERNANCE, DNSID_SIGNATURE_MAX_AGE_SECONDS: "301" }]) {
      for (const name of ENV_SETTINGS) delete process.env[name];
      Object.assign(process.env, env);
      await assertDenied(await deployed(get("/api/accounts")), "INTERNAL");
    }
    // The same instance validates again on the next request (a failure is never cached).
    for (const name of ENV_SETTINGS) delete process.env[name];
    process.env.DNSID_TRUSTED_GOVERNANCE = "dnsid-sandbox.io";
    await assertDenied(await deployed(get("/api/accounts")), "SIGNATURE_INVALID");
    // Another authority than the deployment's own, or than DNSID_ALLOWED_HOSTS when it is set, is never verified.
    const foreign = new Request(`https://${HOST}/api/accounts`, { headers: { host: "foreign.dnsid-edge-fixture.net" } });
    await assertDenied(await deployed(foreign), "REQUEST_UNSUPPORTED");
    process.env.DNSID_ALLOWED_HOSTS = "api.dnsid-edge-fixture.net";
    await assertDenied(await deployed(get("/api/accounts")), "REQUEST_UNSUPPORTED");
    await assertDenied(await deployed(new Request(`https://${HOST}/api/accounts`, { headers: { host: "API.dnsid-edge-fixture.net" } })), "SIGNATURE_INVALID");
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
  }
});
