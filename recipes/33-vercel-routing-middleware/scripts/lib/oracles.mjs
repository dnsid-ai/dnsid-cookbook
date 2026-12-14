// How the live test suite judges a deployment response.
// A response is { method, status, headers (lower-case names), body, reason }.

/** Which layer answered: each marks its own responses; one carrying both markers is neither. */
export function layerOf(headers) {
  const middleware = headers["x-dnsid-decision"] === "deny";
  const bank = headers["x-demo-bank"] === "1";
  return middleware && bank ? "both" : middleware ? "middleware" : bank ? "demo-bank" : "platform";
}

// A HEAD answer has no body, so its reason can't be read.
export const middleware403 = (r, ...reasons) => r.status === 403 && layerOf(r.headers) === "middleware" && r.headers["cache-control"] === "no-store" &&
  (r.method === "HEAD" || (/"denied_by":\s*"dnsid-edge"/.test(r.body) && (reasons.length === 0 || reasons.includes(r.reason))));
export const platform = (r, ...statuses) => layerOf(r.headers) === "platform" && statuses.includes(r.status);
export const bank200 = r => r.status === 200 && layerOf(r.headers) === "demo-bank";
export const notCached = r => !(Number(r.headers.age) > 0) && !/HIT|STALE/i.test(r.headers["x-vercel-cache"] ?? "");

/** allow-trusted: Demo Bank 200 for `agent`, listing only its own account `own`. */
export function allowed(r, agent, own) {
  try {
    const body = JSON.parse(r.body);
    return bank200(r) && notCached(r) && body.agent === agent && JSON.stringify(body.accounts.map(a => a.id)) === JSON.stringify([own]);
  } catch { return false; }
}

/** deny-cache-reuse: the signed priming request allowed, then each unsigned one refused by the middleware, uncached. */
export const cacheReuse = (agent, own) => (r, i) => i === 0 ? allowed(r, agent, own) : middleware403(r, "SIGNATURE_INVALID") && notCached(r);

/**
 * deny-bypass-restricted-signed: ROUTE_NOT_ALLOWED, or platform 400/404. The one exception: a spelling that URL
 * parsing itself resolves to `restricted` (dot segments) reaches that route, so it gets that route's own refusal,
 * GOVERNANCE_REJECTED. Never the ordinary policy, never Demo Bank.
 */
export function restrictedSpelling(variant, restricted) {
  const resolves = new URL(variant, "https://h.invalid").pathname === restricted;
  return r => middleware403(r, "ROUTE_NOT_ALLOWED", ...(resolves ? ["GOVERNANCE_REJECTED"] : [])) || platform(r, 400, 404);
}

/**
 * A platform redirect to a path on the same https host (Vercel answers `//` with 308): that path, else undefined.
 * Such a redirect serves nothing itself; the live test follows it once and judges where it leads.
 */
export function redirectPath(r, host, from) {
  if (!platform(r, 301, 302, 307, 308) || !r.headers.location) return undefined;
  const to = new URL(r.headers.location, `https://${host}${from}`);
  return to.protocol === "https:" && to.host === host ? `${to.pathname}${to.search}` : undefined;
}

/** Deployment Protection (Vercel Authentication): 401, or its redirect to the Vercel login. */
export const deploymentProtection = r => platform(r, 401) || (platform(r, 302, 303, 307) && /^https:\/\/vercel\.com\//.test(r.headers.location ?? ""));

/**
 * Every deployment of the project ([{ id, url, state }], each once), following the listing's pages
 * (`pagination.next`, given back as `until`); `page(until)` returns one page's parsed answer. Undefined when a page
 * can't be read or doesn't advance.
 */
export function allDeployments(page) {
  const all = new Map(), seen = new Set();
  for (let until; ;) {
    const body = page(until);
    if (!Array.isArray(body?.deployments)) return undefined;
    for (const d of body.deployments) all.set(d.uid ?? d.id, { id: d.uid ?? d.id, url: d.url, state: d.readyState ?? d.state });
    until = body.pagination?.next;
    if (until == null) return [...all.values()];
    if (seen.has(until)) return undefined;
    seen.add(until);
  }
}

/**
 * The inventory for deny-bypass-deployment-url: the project must hold the deployment deploy.json names and nothing
 * else (an update deletes the ones it replaced). What is wrong, or undefined.
 */
export function inventoryProblem(deployments, deploy) {
  if (!deployments) return "deployments not listed: this case needs the Vercel login";
  if (!deployments.some(d => d.id === deploy.deployment_id)) return `the recorded deployment is not among the project's ${deployments.length}`;
  const others = deployments.filter(d => d.id !== deploy.deployment_id);
  if (!others.length) return undefined;
  // Only a READY deployment serves; one that failed or was canceled serves nothing but is still left in the project.
  const serving = others.filter(d => d.state === "READY").length, other = others.length - serving;
  return `${others.length} other deployment(s) in the project: ${[serving ? `${serving} READY, still serving at its own address (not deleted by an update?)` : "",
    other ? `${other} not serving (${[...new Set(others.filter(d => d.state !== "READY").map(d => d.state ?? "state unknown"))].join(", ")})` : ""].filter(Boolean).join("; ")}`;
}

/** A case's requests, made in order: { results (every answer received), error (what stopped it, if anything) }. */
export async function gather(attempts) {
  const results = [];
  try { for (const attempt of attempts) results.push(await attempt()); } catch (error) { return { results, error }; }
  return { results };
}

/** For the report: when each request (and one redirect it was followed to) was sent and answered. */
export const requestTimes = results => results.flatMap(r => [r, r.next]).filter(Boolean).map(r => ({ sent_at: r.sentAt, answered_at: r.answeredAt }));
