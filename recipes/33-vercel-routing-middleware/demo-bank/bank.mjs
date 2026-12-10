// Demo Bank: a sample API with synthetic data, served only after the middleware.
//
// Application authorization stays Demo Bank's: a verified, trusted agent sees
// only the one account derived from its own verified domain, and is refused
// (403 NOT_ENTITLED, from Demo Bank) any other. Nothing is stored; the account
// and its data come from SHA-256 of the domain.

import { createHash } from "node:crypto";

import { rawPath, routeOf } from "../src/routes.mjs";

const HEADERS = { "Content-Type": "application/json", "Cache-Control": "private, no-store", "X-Demo-Bank": "1" };

function respond(request, status, body) {
  return new Response(request.method === "HEAD" ? null : JSON.stringify(body), { status, headers: HEADERS });
}

/** The account a verified agent domain owns: acct- and 12 hex digits of SHA-256 of the domain. */
export function accountOf(domain) {
  const hash = createHash("sha256").update(domain.toLowerCase()).digest("hex");
  return {
    id: `acct-${hash.slice(0, 12)}`,
    currency: "USD",
    balance: (parseInt(hash.slice(12, 20), 16) % 10000000) / 100,
    transactions: [0, 1, 2].map(i => ({
      id: `txn-${hash.slice(20 + 8 * i, 28 + 8 * i)}`,
      amount: -(parseInt(hash.slice(20 + 8 * i, 26 + 8 * i), 16) % 50000) / 100
    }))
  };
}

export async function bank(request) {
  const route = routeOf(rawPath(request.url));
  const agent = request.headers.get("x-dnsid-verified-domain");

  // Served only when the middleware verified this request for this same route.
  if (!agent || !route || route !== request.headers.get("x-dnsid-route")) {
    console.warn(JSON.stringify({ event: "demo-bank", route, decision: "ROUTE_MISMATCH" }));
    return respond(request, 403, { denied_by: "demo-bank", reason: "ROUTE_MISMATCH" });
  }

  const own = accountOf(agent);
  const id = rawPath(request.url).split("/")[3];
  const entitled = route !== "account" || id === own.id;

  console.log(JSON.stringify({ event: "demo-bank", route, agent, entitled }));

  if (!entitled) {
    return respond(request, 403, { denied_by: "demo-bank", reason: "NOT_ENTITLED" });
  }

  if (route === "internal") {
    return respond(request, 200, { agent, internal: "restricted operations report" });
  }

  return respond(request, 200, route === "accounts"
    ? { agent, accounts: [{ id: own.id, currency: own.currency, balance: own.balance }] }
    : { agent, account: own });
}
