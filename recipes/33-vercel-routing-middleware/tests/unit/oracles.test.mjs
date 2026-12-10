// The live test's oracles (scripts/lib/oracles.mjs) refuse the false positives
// a broken deployment would give (its refusals to start: decisions.test.mjs).

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

import { accountOf } from "../../demo-bank/bank.mjs";
import { allowed, cacheReuse, deploymentProtection, gather, middleware403, redirectPath, requestTimes, restrictedSpelling, allDeployments, inventoryProblem } from "../../scripts/lib/oracles.mjs";

const AGENT = "agent.partner.dnsid-edge-fixture.net";
const OWN = accountOf(AGENT).id;
const deny = (reason, headers = {}) => ({ method: "GET", status: 403, reason, body: JSON.stringify({ denied_by: "dnsid-edge", reason }),
  headers: { "x-dnsid-decision": "deny", "cache-control": "no-store", ...headers } });
const bank = (body, headers = {}) => ({ method: "GET", status: 200, body: JSON.stringify(body), headers: { "x-demo-bank": "1", ...headers } });
const listing = bank({ agent: AGENT, accounts: [{ id: OWN }] });

test("a response carrying both layers' markers is neither the middleware's nor Demo Bank's", () => {
  assert.equal(middleware403(deny("SIGNATURE_INVALID", { "x-demo-bank": "1" }), "SIGNATURE_INVALID"), false);
  assert.equal(allowed(bank({ agent: AGENT, accounts: [{ id: OWN }] }, { "x-dnsid-decision": "deny" }), AGENT, OWN), false);
  assert.equal(middleware403(deny("SIGNATURE_INVALID"), "SIGNATURE_INVALID"), true);
});

test("allow-trusted needs this agent's own account only, not any Demo Bank 200", () => {
  assert.equal(allowed(listing, AGENT, OWN), true);
  assert.equal(allowed(bank({ agent: AGENT, accounts: [{ id: OWN }, { id: "acct-treasury" }] }), AGENT, OWN), false);
  assert.equal(allowed(bank({ agent: "other.dnsid-edge-fixture.net", accounts: [{ id: OWN }] }), AGENT, OWN), false);
  assert.equal(allowed(bank({ error: "x" }), AGENT, OWN), false);
});

test("deny-cache-reuse: four Demo Bank 200s (cached or not) fail; the allowed request, then three uncached middleware 403s, pass", () => {
  const judge = cacheReuse(AGENT, OWN);
  const pass = results => results.every(judge);
  assert.equal(pass([listing, listing, listing, listing]), false);
  assert.equal(pass([listing, bank({ agent: AGENT, accounts: [{ id: OWN }] }, { "x-vercel-cache": "HIT" }), deny("SIGNATURE_INVALID"), deny("SIGNATURE_INVALID")]), false);
  assert.equal(pass([listing, deny("SIGNATURE_INVALID", { age: "4" }), deny("SIGNATURE_INVALID"), deny("SIGNATURE_INVALID")]), false);
  assert.equal(pass([deny("SIGNATURE_INVALID"), deny("SIGNATURE_INVALID"), deny("SIGNATURE_INVALID"), deny("SIGNATURE_INVALID")]), false);
  assert.equal(pass([listing, deny("SIGNATURE_INVALID"), deny("SIGNATURE_INVALID"), deny("SIGNATURE_INVALID")]), true);
});

test("deny-bypass-restricted-signed: GOVERNANCE_REJECTED only for a spelling URL parsing resolves to the internal route", () => {
  assert.equal(restrictedSpelling("/api/./internal", "/api/internal")(deny("GOVERNANCE_REJECTED")), true);
  assert.equal(restrictedSpelling("/api/accounts/../internal", "/api/internal")(deny("GOVERNANCE_REJECTED")), true);
  assert.equal(restrictedSpelling("/api/Internal", "/api/internal")(deny("GOVERNANCE_REJECTED")), false);
  assert.equal(restrictedSpelling("/api/Internal", "/api/internal")(deny("ROUTE_NOT_ALLOWED")), true);
  assert.equal(restrictedSpelling("/api/./internal", "/api/internal")(bank({ agent: AGENT, internal: "x" })), false);
});

test("deny-bypass-deployment-url: every page is listed, and the project must hold the recorded deployment and nothing else", () => {
  // A deployment listed on two pages counts once; each keeps its state.
  const pages = { undefined: { deployments: [{ uid: "dpl_2", url: "b", readyState: "READY" }], pagination: { next: 5 } },
    5: { deployments: [{ uid: "dpl_2", url: "b", readyState: "READY" }, { uid: "dpl_1", url: "a", readyState: "ERROR" }], pagination: { next: null } } };
  assert.deepEqual(allDeployments(until => pages[until]), [{ id: "dpl_2", url: "b", state: "READY" }, { id: "dpl_1", url: "a", state: "ERROR" }]);
  assert.equal(allDeployments(() => ({ deployments: [], pagination: { next: 5 } })), undefined, "a page that doesn't advance");
  assert.equal(allDeployments(() => undefined), undefined);
  const deploy = { deployment_id: "dpl_2" };
  assert.match(inventoryProblem(undefined, deploy), /not listed/);
  assert.match(inventoryProblem([{ id: "dpl_1" }], deploy), /recorded deployment is not among the project's 1/);
  assert.equal(inventoryProblem(allDeployments(until => pages[until]), deploy), "1 other deployment(s) in the project: 1 not serving (ERROR)", "a failed build is not called serving");
  assert.equal(inventoryProblem([{ id: "dpl_2" }, { id: "dpl_3", state: "READY" }, { id: "dpl_1", state: "CANCELED" }], deploy),
    "2 other deployment(s) in the project: 1 READY, still serving at its own address (not deleted by an update?); 1 not serving (CANCELED)");
  assert.equal(inventoryProblem([{ id: "dpl_2" }], deploy), undefined);
});

test("a platform redirect is followed only to the same https host; Deployment Protection only redirects to the Vercel login", () => {
  const moved = location => ({ status: 308, headers: { location } });
  assert.equal(redirectPath(moved("/api/accounts"), "h.vercel.app", "/api//accounts"), "/api/accounts");
  assert.equal(redirectPath(moved("https://h.vercel.app/api/internal"), "h.vercel.app", "/api//internal"), "/api/internal");
  assert.equal(redirectPath(moved("https://other.example/api/accounts"), "h.vercel.app", "/api//accounts"), undefined);
  assert.equal(redirectPath(moved("http://h.vercel.app/api/accounts"), "h.vercel.app", "/api//accounts"), undefined);
  assert.equal(redirectPath({ ...deny("ROUTE_NOT_ALLOWED"), status: 308, headers: { ...deny().headers, location: "/x" } }, "h.vercel.app", "/x"), undefined);
  assert.equal(deploymentProtection({ status: 302, headers: { location: "https://vercel.com/sso-api?url=x" } }), true);
  assert.equal(deploymentProtection({ status: 401, headers: {} }), true);
  assert.equal(deploymentProtection({ status: 302, headers: { location: "https://vercel.com.dnsid-edge-fixture.net/" } }), false);
  assert.equal(deploymentProtection({ status: 302, headers: { location: "/api/accounts" } }), false);
});

test("a live case's report keeps when each request was sent and answered, a followed redirect's too, and those answered before an error", async () => {
  const answer = (sentAt, next) => ({ ...listing, sentAt, answeredAt: `${sentAt}+1`, next });
  const { results, error } = await gather([async () => answer("t1", answer("t2")), async () => answer("t3"), async () => { throw new Error("timeout"); }, async () => answer("t4")]);
  assert.equal(error.message, "timeout");
  assert.deepEqual(requestTimes(results), ["t1", "t2", "t3"].map(t => ({ sent_at: t, answered_at: `${t}+1` })));
  assert.equal((await gather([async () => answer("t1")])).error, undefined);
});
