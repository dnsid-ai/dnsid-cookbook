#!/usr/bin/env node
// Read-only (DNS, the agent's key and status hosts and the DNSid-managed logs;
// changes nothing): verifies a public DNSid agent the way the middleware does,
// but with no trust list, and prints its governance ID (the value to put in
// DNSID_TRUSTED_GOVERNANCE), its entity key thumbprint (for DNSID_ENTITY_KEY_PINS),
// its registry status, its log reference, its logged lifecycle state and the age
// and completeness of that evidence. Run it in the recipe after `npm ci`:
//
//   node scripts/inspect-identity.mjs <agent-domain>
//
// Exits 0 only when the identity verifies and its logged state is ACTIVE.
// Never prints key material or signatures.

import { createNodeIdentityVerifier } from "@dnsid-ai/sdk/node";
import { createDnsidManagedVerificationRegistry } from "@dnsid-ai/log-c2sp-tlog";

const domain = process.argv[2];
if (!domain || domain.startsWith("-")) {
  console.error("usage: node scripts/inspect-identity.mjs <agent-domain>");
  process.exit(2);
}

const row = (label, value) => console.log(`  ${label.padEnd(24)} ${value}`);

try {
  const verifier = await createNodeIdentityVerifier({ verification: { dnssecMode: "auto" } }, {
    logRegistry: await createDnsidManagedVerificationRegistry()
  });
  console.log(`DNSid identity: ${domain}`);

  let identity;
  try {
    identity = await verifier.verifyDomain(domain);
  } catch (error) {
    row("identity", `NOT VERIFIED (${error.code ?? "error"}): ${error.message}`);
    if (error.code === "RecordNotFound") console.log("\nNo _dnsid record is published for this name: it can't sign requests yet.");
    process.exit(1);
  }

  const governanceId = identity.record.governanceId();
  row("identity", "verified (record, keys, status)");
  row("governance ID (gi)", governanceId);
  row("registry status", identity.registryStatus?.state ?? "unknown");
  row("log reference (lr)", identity.record.lr ?? "none");
  row("entity key thumbprint", identity.signingKeyThumbprint);
  row("DNSSEC", String(identity.dnssecState));

  let active = false;
  try {
    const evidence = await identity.verifyNonRevocation(new Date());
    active = evidence.loggedState === "ACTIVE";
    row("logged lifecycle state", evidence.loggedState);
    row("completeness", evidence.completenessMode);
    row("evidence freshness", `${evidence.freshnessTime.toISOString()} (${Math.max(0, Date.now() - evidence.freshnessTime.getTime())} ms old; the middleware allows 300000 unless DNSID_MAX_EVIDENCE_AGE_MS is lower)`);
  } catch (error) {
    row("lifecycle evidence", `NOT VERIFIED (${error.code ?? "error"}): ${error.message}`);
  }

  console.log(`\nTo trust this agent's organization: DNSID_TRUSTED_GOVERNANCE=${governanceId} (comma-separate several)`);
  console.log(`Optional key pin (update it when the entity key rotates): DNSID_ENTITY_KEY_PINS=${governanceId}=${identity.signingKeyThumbprint}`);
  process.exit(active ? 0 : 1);
} catch (error) {
  console.error(`inspect-identity failed: ${error.message}`);
  process.exit(1);
}
