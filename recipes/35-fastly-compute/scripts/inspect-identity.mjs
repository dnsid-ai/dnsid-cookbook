#!/usr/bin/env node
// Read-only: verifies a DNSid identity the way the Fastly verifier does (DNS over HTTPS, every evidence host's
// addresses checked, the DNSid-managed log registry, the 300 s freshness limit) and prints its governance ID, entity-key
// thumbprint (for a pin), DNSSEC state, status, logged state, completeness mode and evidence age. Run it from the recipe
// directory after `npm ci` (the recipe ships it as scripts/inspect-identity.mjs, the skill a copy):
//   node scripts/inspect-identity.mjs <agent-domain> [--trust <trusted.<route> value>]
// --trust takes a `trusted.<route>` value as the Config Store holds it (IDs, each optionally pinned `<id>#<thumbprint>`),
// read by the recipe's own policy loader.
// It uses the recipe's own modules; a connection-bound Node client (bound-fetch.mjs) stands in for Fastly's dynamic
// backends: each connection goes to the address the transport validated, with the name only for TLS and Host, so the
// transport's address guarantees hold here too. Prints no secrets.
import path from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import { boundPlatform } from "./bound-fetch.mjs";

let parsed;
try {
  parsed = parseArgs({ allowPositionals: true, options: { trust: { type: "string" } } });
} catch (error) {
  parsed = { error };
}
const domain = parsed.positionals?.[0];
if (parsed.error || !domain || parsed.positionals.length > 1) {
  console.error("usage: inspect-identity.mjs <agent-domain> [--trust <governance-id>[#<thumbprint>|...][,...]]");
  process.exit(2);
}
const trust = parsed.values.trust;

const recipe = process.cwd();
const load = file => import(pathToFileURL(path.join(recipe, file)).href);
const [{ createBudget }, { createIdentityStack, evaluateLifecycle, classifyWithin }, { createEvidenceTransport }, { default: profile }, { loadPolicy }] = await Promise.all([
  load("src/verifier/budget.js"), load("src/verifier/decide.js"), load("src/verifier/transport.js"), load("src/verifier/profile.deployed.js"),
  load("src/verifier/config.js")
]).catch(error => {
  console.error(`run this from the recipe directory after npm ci (${error.message})`);
  process.exit(2);
});

const targets = [];
const platform = boundPlatform({ onConnect: ({ host, target }) => targets.push(`${host} -> ${target}`) });

const budget = createBudget({ budgetMs: 10_000 });
const transport = createEvidenceTransport({ platform, budget, profile });
const out = { domain, trusted_governance: trust ?? null };
try {
  // With no --trust, trust whatever governance the record names, so the identity itself is what's checked.
  let trustedEntities;
  if (trust) {
    const entries = { host: "inspect.invalid", origin_host: "inspect.invalid", routes: "route", "trusted.route": trust };
    trustedEntities = loadPolicy(key => entries[key] ?? null).routes[0].trustedEntities;
  } else {
    const [records] = await transport.dnsResolver.fetchTXT(`_dnsid.${domain}`);
    trustedEntities = [{ governanceId: records.map(r => r.strings.join("")).join(";").match(/(?:^|;)gi=([^;]+)/)?.[1] ?? "unknown.invalid" }];
  }
  const verifier = await createIdentityStack({ transport, budget, trustedEntities });
  const identity = await verifier.verifyDomain(domain, undefined, { signal: budget.signal });
  Object.assign(out, {
    governance: identity.record.governanceId(),
    entity_key_thumbprint: identity.signingKeyThumbprint,
    dnssec: String(identity.dnssecState),
    status: identity.cachedState(),
    log: identity.record.lr
  });
  const evidence = await identity.verifyNonRevocation(new Date());
  Object.assign(out, { logged_state: evidence.loggedState, completeness: evidence.completenessMode });
  out.evidence_age_ms = evaluateLifecycle(evidence, Date.now());
  out.ok = true;
} catch (error) {
  Object.assign(out, { ok: false, reason: classifyWithin(budget, error, transport.failure()).reason, detail: String(error?.message ?? error) });
} finally {
  budget.dispose();
}
Object.assign(out, { backend_requests: transport.counters.backendRequests, dynamic_backends: transport.counters.dynamicBackends, connected_targets: targets });
console.log(JSON.stringify(out, null, 2));
process.exit(out.ok ? 0 : 1);
