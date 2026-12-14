// What the tests rest on. A request whose RFC 9421 signature is altered is
// refused for the SDK's own reason (tests/unit/revocation.test.mjs does the
// same for the log's signatures); the verification result, and nothing else,
// turns that refusal into an allowed request; and the @dnsid-ai packages are
// the version docs/security-model.md was written for. Real Ed25519 signatures
// and the SDK's real RFC 9421 verification over a fake identity resolver, as
// in tests/unit/middleware.test.mjs (no network).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

import { JWKS } from "@dnsid-ai/protocol";
import { HttpSignaturesProfile } from "@dnsid-ai/http-signatures";
import { LocalKeyProvider } from "@dnsid-ai/sdk/node";

import { createAuthorizer } from "../../src/authorize.mjs";
import { createMiddleware } from "../../src/middleware.mjs";
import { validateConfig } from "../../src/config.mjs";
import { keySigner } from "../../scripts/lib/sign.mjs";

const HOST = "dnsid-vercel-0123456789abcdef.vercel.app";
const AGENT = "agent.partner.dnsid-edge-fixture.net";
const GOVERNANCE = "partner.dnsid-edge-fixture.net";

const keyProvider = await LocalKeyProvider.generate();
const publicKey = await keyProvider.signingKey();
const signer = keySigner(keyProvider, publicKey);
const raw = { trustedEntities: [{ governanceId: GOVERNANCE }], profileDomain: "verifier.dnsid-edge-fixture.net", logTrust: "dnsid-managed" };

// The SDK's HttpSignaturesProfile over a resolver that knows one agent, ACTIVE with fresh evidence.
const fixtureVerifier = () => new HttpSignaturesProfile({
  domain: "verifier.dnsid-edge-fixture.net",
  identityResolver: {
    async verifyDomain(domain) {
      if (domain !== AGENT) throw Object.assign(new Error(`no DNSid record for ${domain}`), { code: "RecordNotFound" });
      return {
        domain,
        jwks: new JWKS([publicKey]),
        signingKeyThumbprint: "unpinned",
        record: { governanceId: () => GOVERNANCE },
        verifyNonRevocation: async () => ({ loggedState: "ACTIVE", freshnessTime: new Date() })
      };
    }
  }
});
const middlewareWith = signatureVerifier => createMiddleware({ config: raw, authorizerFactory: config => createAuthorizer(config, { signatureVerifier }) });

async function signedGet() {
  const url = `https://${HOST}/api/accounts`;
  const signed = await signer.sign(new Request(url, { headers: { host: HOST } }), { claimedDomain: AGENT });
  return new Request(url, { headers: { host: HOST, ...Object.fromEntries(signed.headers) } });
}

// The request with the first byte of its RFC 9421 signature flipped; everything the signature covers unchanged.
function withAlteredSignature(request) {
  const headers = new Headers(request.headers);
  headers.set("signature", headers.get("signature").replace(/:([^:]+):/, (_, value) => {
    const bytes = Buffer.from(value, "base64");
    bytes[0] ^= 1;
    return `:${bytes.toString("base64")}:`;
  }));
  return new Request(request.url, { headers });
}

async function assertDenied(response, reason) {
  assert.equal(response.status, 403);
  assert.equal(response.headers.get("x-dnsid-decision"), "deny");
  assert.deepEqual(await response.json(), { denied_by: "dnsid-edge", reason });
}
const assertAllowed = response => assert.equal(response.headers.get("x-middleware-next"), "1", `expected next(), got ${response.status}`);

test("ASSURE-01 (fixture): a request whose RFC 9421 signature bytes are altered is refused SIGNATURE_INVALID, for the SDK's own reason", async () => {
  const signed = await signedGet();
  const altered = withAlteredSignature(signed);
  const result = await (await createAuthorizer(validateConfig(raw), { signatureVerifier: fixtureVerifier() }))(altered, "accounts");
  assert.deepEqual([result.code, result.sdkCode, result.reason], ["SIGNATURE_INVALID", "SignatureInvalid", "HTTP message signature invalid"]);
  await assertDenied(await middlewareWith(fixtureVerifier())(altered), "SIGNATURE_INVALID");
  assertAllowed(await middlewareWith(fixtureVerifier())(signed));
});

test("ASSURE-02 (fixture): the verification result decides: the same refused request is allowed once the verifier returns a valid result", async () => {
  const altered = withAlteredSignature(await signedGet());
  const verifier = fixtureVerifier();
  // What the SDK's verifier returns when a signature verifies: the signer's identity from the same stand-in resolver.
  const forced = { verifySignedHttpRequest: () => verifier.identityResolver.verifyDomain(AGENT) };

  await assertDenied(await middlewareWith(verifier)(altered), "SIGNATURE_INVALID");
  const response = await middlewareWith(forced)(altered);
  assertAllowed(response);
  assert.equal(response.headers.get("x-middleware-request-x-dnsid-verified-domain"), AGENT);
});

// docs/security-model.md names the SDK version where its claims rest on the SDK's own behaviour ("SDK 0.37.0").
const root = new URL("../../", import.meta.url);
const DOCUMENT = "docs/security-model.md";
const json = path => JSON.parse(readFileSync(new URL(path, root), "utf8"));

test("ASSURE-03: every @dnsid-ai package installed and required is the version docs/security-model.md was written for", () => {
  const stated = new Set([...readFileSync(new URL(DOCUMENT, root), "utf8").matchAll(/\bSDK (\d+\.\d+\.\d+)\b/g)].map(match => match[1]));
  assert.equal(stated.size, 1, `${DOCUMENT} should name one SDK version, names: ${[...stated].join(", ") || "none"}`);
  const [version] = stated;

  const { dependencies, overrides } = json("package.json");
  const required = Object.entries({ ...dependencies, ...overrides })
    .filter(([name]) => name.startsWith("@dnsid-ai/"))
    // An override "$<name>" is the version of that dependency.
    .map(([name, spec]) => [`package.json ${name}`, spec.startsWith("$") ? dependencies[spec.slice(1)] : spec]);
  const installed = readdirSync(new URL("node_modules/@dnsid-ai/", root))
    .map(name => [`node_modules/@dnsid-ai/${name}`, json(`node_modules/@dnsid-ai/${name}/package.json`).version]);

  assert.ok(required.length >= 5 && installed.length >= 5, "the @dnsid-ai packages were found");
  const other = [...required, ...installed].filter(([, found]) => found !== version);
  assert.deepEqual(other, [], `${DOCUMENT} was written for @dnsid-ai ${version}; these differ, and the security model ` +
    `must be read again against them before the version changes: ${other.map(([where, found]) => `${where} ${found}`).join(", ")}`);
});
