// Read-only check that a domain is a real DNSid identity, ACTIVE now: verified the way the deployment verifies a
// signer, under its recorded settings (the trust list as src/config.mjs normalises it, the entity-key pins and the
// DNSSEC mode), with the DNSid-managed logs. The live test checks OTHER_AGENT_ID with it before using it, so that
// deny-other-identity can only be refused for the key mismatch (KeyNotFound): an invented name has no record, an
// identity outside the deployment's trust is refused GOVERNANCE_REJECTED, and one publishing the signing key's id with
// other key material fails the signature.

import { createDnsidManagedVerificationRegistry } from "@dnsid-ai/log-c2sp-tlog";
import { createNodeIdentityVerifier } from "@dnsid-ai/sdk/node";

import { isTrustedEntity, verifierOptions } from "../../src/authorize.mjs";
import { configFromEnv, validateConfig } from "../../src/config.mjs";

/**
 * Why `domain` is not a verified, ACTIVE DNSid identity that the deployment with these `settings` (deploy.json's)
 * trusts and that publishes no key with the id `kid`, or undefined when it is. `create` makes the verifier.
 */
export async function activeIdentityProblem(domain, { settings, kid, create = createNodeIdentityVerifier } = {}) {
  try {
    const config = validateConfig(configFromEnv(settings ?? {}));
    const verifier = await create(verifierOptions(config), { logRegistry: await createDnsidManagedVerificationRegistry() });
    const identity = await verifier.verifyDomain(domain);
    const evidence = await identity.verifyNonRevocation(new Date());
    if (evidence?.loggedState !== "ACTIVE") return `its logged lifecycle state is ${evidence?.loggedState}, not ACTIVE`;
    const governance = identity.record.governanceId();
    if (!isTrustedEntity(config.trustedEntities, governance, identity.signingKeyThumbprint)) return `its governance ${governance} (entity key ${identity.signingKeyThumbprint}) isn't trusted by the deployment (${config.trustedEntities.map(e => e.governanceId).join(", ")}, with its pins), so it would be refused GOVERNANCE_REJECTED`;
    if (identity.jwks.keys.some(key => key.kid === kid)) return `it publishes a key with the signing key's id ${kid}, so the signature would fail instead`;
    return undefined;
  } catch (error) {
    if (error?.name === "ConfigError") return `the deployment's recorded settings don't validate (${error.message})`;
    if (error?.code === "CounterpartyNotAccepted") return `the deployment doesn't trust it (CounterpartyNotAccepted), so it would be refused GOVERNANCE_REJECTED`;
    return `it is not a verified DNSid identity (${error?.code ?? "error"}: ${String(error?.message ?? error).slice(0, 200)})`;
  }
}
