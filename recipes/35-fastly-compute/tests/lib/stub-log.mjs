// A stub DNSid log for fixture identities, and the verification stack over it (pure JS, no Node-only APIs).
import { createIdentityVerifier, LogRegistry } from "@dnsid-ai/sdk";
import { HttpSignaturesProfile } from "@dnsid-ai/http-signatures";

import { RequestIdentityCache } from "../../src/verifier/decide.js";

/** A LogRegistry whose `microledger` reader reports each identity's configured lifecycle state. */
export function stubLogRegistry(identities, now = () => Date.now()) {
  const evidence = identity => ({
    logReference: "microledger:ref", loggedState: identity.log.loggedState, historyStart: "microledger:ref@0",
    historyEnd: "microledger:ref@0", completeThrough: "1", completenessMode: "fixture", checkpoint: new Uint8Array(),
    freshnessTime: identity.log.freshnessTime ?? new Date(now())
  });
  const registry = new LogRegistry();
  registry.register("microledger", (_lr, invocation) => {
    const byDomain = domain => identities.find(i => i.domain === domain);
    return {
      canonical: async () => new Uint8Array(),
      keyTimestamp: async () => new Date(now() - 60_000),
      verifyBilateralBinding: async () => ({ initialOperationalThumbprint: "i", initialEntityThumbprint: "e", timestamp: new Date(now() - 60_000) }),
      verifyOperationalContinuity: async () => {},
      verifyNonRevocation: async domain => {
        const identity = byDomain(domain) ?? identities[0];
        if (identity.log.error) throw identity.log.error;
        return evidence(identity);
      },
      readEvent: async () => { throw new Error("not implemented"); },
      rebuildHistory: async () => []
    };
  });
  return registry;
}

/** createStack for decide(): the real identity verifier and signature profile, over the real transport, with the stub log. */
export function fixtureStack(identities, now) {
  return async ({ transport, trustedEntities }) => new HttpSignaturesProfile({
    domain: "dnsid-edge.invalid",
    identityResolver: createIdentityVerifier(
      { verification: { dnssecMode: "auto", trustedEntities } },
      { dnsResolver: transport.dnsResolver, fetchJson: transport.jsonFetcher, logRegistry: stubLogRegistry(identities, now), cache: new RequestIdentityCache() }
    ),
    httpMessageSignatures: { maxAge: 300, clockSkew: 30 }
  });
}
