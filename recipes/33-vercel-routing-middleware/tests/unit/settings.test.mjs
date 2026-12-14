// The deployment settings (configFromEnv) reach the SDK: the middleware with the
// verifier createSignatureVerifier builds (the SDK's real HttpSignaturesProfile
// and identity verifier), real Ed25519 signatures, and a stub DNS resolver in
// place of the network. No identity verifies here, so each case is a
// differential: the same request refused at a different step by a setting.

import { test } from "node:test";
import assert from "node:assert/strict";

import { DNSSECState } from "@dnsid-ai/protocol";
import { LocalKeyProvider } from "@dnsid-ai/sdk/node";

import { createAuthorizer, createSignatureVerifier } from "../../src/authorize.mjs";
import { configFromEnv } from "../../src/config.mjs";
import { createMiddleware } from "../../src/middleware.mjs";
import { keySigner } from "../../scripts/lib/sign.mjs";

const HOST = "dnsid-vercel-0123456789abcdef.vercel.app";
const AGENT = "agent.partner.dnsid-edge-fixture.net";
const provider = await LocalKeyProvider.generate();
const signer = keySigner(provider, await provider.signingKey());

/** A DNS resolver that answers every TXT query with no records and the given DNSSEC state. */
function stubResolver(state = DNSSECState.UNKNOWN) {
  const queries = [];
  return { queries, async fetchTXT(name) { queries.push(name); return [[], state]; } };
}

/** The deployed middleware for `env`, over the SDK verifier with `dnsResolver`; returns its decision log line. */
function deployed(env, dnsResolver) {
  const middleware = createMiddleware({
    config: configFromEnv({ DNSID_TRUSTED_GOVERNANCE: "partner.dnsid-edge-fixture.net", ...env }),
    authorizerFactory: async config => createAuthorizer(config, { signatureVerifier: await createSignatureVerifier(config, { dnsResolver }) })
  });
  return async request => {
    const lines = [];
    const original = { log: console.log, warn: console.warn };
    console.log = console.warn = line => lines.push(line);
    try {
      const response = await middleware(request);
      return { status: response.status, decision: JSON.parse(lines.find(line => line.includes("dnsid.authorization"))) };
    } finally {
      Object.assign(console, original);
    }
  };
}

async function signed(options = {}) {
  const request = new Request(`https://${HOST}/api/accounts`, { headers: { host: HOST } });
  const result = await signer.sign(request, { claimedDomain: AGENT, ...options });
  return new Request(result.url, { headers: result.headers });
}

test("the deployed verifier requires every signed request component before resolving the agent", async () => {
  const required = ["@method", "@authority", "@target-uri"];
  for (const omitted of required) {
    const dns = stubResolver();
    const components = required.filter(name => name !== omitted);
    const result = await deployed({}, dns)(await signed({ components }));
    assert.equal(result.status, 403, omitted);
    assert.equal(result.decision.code, "SIGNATURE_INVALID", omitted);
    assert.deepEqual(dns.queries, [], omitted);
  }
});

test("EDGE-08 (SDK): DNSID_SIGNATURE_MAX_AGE_SECONDS=60 refuses a signature 120 s old that the default window lets through", async () => {
  const created = Math.floor(Date.now() / 1000) - 120;

  const strictDns = stubResolver();
  const strict = await deployed({ DNSID_SIGNATURE_MAX_AGE_SECONDS: "60" }, strictDns)(await signed({ created }));
  assert.equal(strict.status, 403);
  assert.equal(strict.decision.code, "SIGNATURE_INVALID", JSON.stringify(strict.decision));
  assert.match(strict.decision.reason, /expired/);
  assert.deepEqual(strictDns.queries, [], "refused before any identity lookup");

  // The default (300 s): past the window check, refused only at the identity lookup.
  for (const env of [{}, { DNSID_SIGNATURE_MAX_AGE_SECONDS: "" }, { DNSID_SIGNATURE_MAX_AGE_SECONDS: "300" }]) {
    const dns = stubResolver();
    const result = await deployed(env, dns)(await signed({ created }));
    assert.equal(result.decision.code, "IDENTITY_UNVERIFIED", JSON.stringify(result.decision));
    assert.equal(result.decision.sdkCode, "RecordNotFound");
    assert.deepEqual(dns.queries, [`_dnsid.${AGENT}`]);
  }
});

test("EDGE-03 (SDK): DNSID_DNSSEC_MODE reaches the SDK: required refuses an answer that isn't DNSSEC-validated, auto doesn't", async () => {
  const cases = [
    // [mode, DNSSEC state of the answer, expected SDK code]
    [undefined, DNSSECState.UNKNOWN, "RecordNotFound"],
    ["auto", DNSSECState.UNKNOWN, "RecordNotFound"],
    ["auto", DNSSECState.UNSIGNED, "RecordNotFound"],
    ["validated", DNSSECState.UNKNOWN, "DNSSECFailed"],
    ["validated", DNSSECState.UNSIGNED, "RecordNotFound"],
    ["required", DNSSECState.UNKNOWN, "DNSSECFailed"],
    ["required", DNSSECState.UNSIGNED, "DNSSECFailed"],
    ["required", DNSSECState.VALID, "RecordNotFound"]
  ];
  for (const [mode, state, sdkCode] of cases) {
    const result = await deployed(mode ? { DNSID_DNSSEC_MODE: mode } : {}, stubResolver(state))(await signed());
    const label = `${mode ?? "unset"} / ${state}: ${JSON.stringify(result.decision)}`;
    assert.equal(result.status, 403, label);
    assert.equal(result.decision.code, "IDENTITY_UNVERIFIED", label);
    assert.equal(result.decision.sdkCode, sdkCode, label);
  }
});
