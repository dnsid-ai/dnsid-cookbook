// The service's policy, read from the Config Store linked to it (`dnsid_edge_config`), so a policy change needs no new
// package (decision D-13). Entries:
//   host              the verifier's own hostname (requests for any other Host are refused)
//   origin_host       the origin's hostname (the `origin` backend)
//   routes            comma-separated route names; route `accounts` protects /accounts and everything below it
//   trusted.<route>   comma-separated governance IDs the route trusts; each may pin entity keys as
//                     `<governance-id>#<thumbprint>|<thumbprint>` (RFC 7638 SHA-256 thumbprints)
// A missing or malformed entry is a denial (`config_unavailable`), never an open route.
import { normalizeFQDN } from "@dnsid-ai/protocol";

import { deny } from "./errors.js";

const ROUTE_NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;
// 43 base64url characters for 32 bytes; the last one carries 2 padding bits, which must be zero (canonical, as the SDK
// requires), so it is one of A E I M Q U Y c g k o s w 0 4 8.
const THUMBPRINT = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const HOST = /^[a-z0-9.-]+(:\d{1,5})?$/;

function parseTrusted(value, route) {
  const entries = String(value ?? "").split(",").map(s => s.trim()).filter(Boolean);
  if (entries.length === 0) throw deny("config_unavailable", `trusted.${route} is empty`);
  const seen = new Set();
  return entries.map(entry => {
    const sections = entry.split("#");
    if (sections.length > 2) throw deny("config_unavailable", `trusted.${route} has an entry with more than one #`);
    const [gi, pins] = sections;
    let governanceId;
    try {
      governanceId = normalizeFQDN(gi);
    } catch {
      throw deny("config_unavailable", `trusted.${route} has an invalid governance ID`);
    }
    if (seen.has(governanceId)) throw deny("config_unavailable", `trusted.${route} lists ${governanceId} twice`);
    seen.add(governanceId);
    if (pins === undefined) return { governanceId };
    const thumbprints = pins.split("|").map(s => s.trim());
    if (thumbprints.length === 0 || !thumbprints.every(t => THUMBPRINT.test(t))) {
      throw deny("config_unavailable", `trusted.${route} has an invalid key pin`);
    }
    return { governanceId, entityKeyThumbprints: thumbprints };
  });
}

/** Reads and validates the policy. `get(key)` returns the entry's value or null. */
export function loadPolicy(get) {
  const host = (get("host") ?? "").trim().toLowerCase();
  const originHost = (get("origin_host") ?? "").trim().toLowerCase();
  if (!HOST.test(host)) throw deny("config_unavailable", "host is missing or invalid");
  if (!HOST.test(originHost)) throw deny("config_unavailable", "origin_host is missing or invalid");
  const names = String(get("routes") ?? "").split(",").map(s => s.trim()).filter(Boolean);
  if (names.length === 0 || !names.every(n => ROUTE_NAME.test(n))) throw deny("config_unavailable", "routes is missing or invalid");
  const routes = names.map(name => ({ name, prefix: `/${name}`, trustedEntities: parseTrusted(get(`trusted.${name}`), name) }));
  return { host, originHost, routes };
}

/** The route protecting `path`, matched on a path-segment boundary, or null. */
export function routeFor(policy, path) {
  return policy.routes.find(route => path === route.prefix || path.startsWith(`${route.prefix}/`)) ?? null;
}
