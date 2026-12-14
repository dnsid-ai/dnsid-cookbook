// Live verification cases against a Vercel deployment.
//
//   DEPLOY_OUT=… DNSID_AGENT_ID=… DNSID_AGENT_KEY_FILE=… OTHER_AGENT_ID=… MODE=live|allow|revoked LIVE_OUT=… \
//     node scripts/test-live.mjs
//
// Requests are sent with node:https and node:http2 so each path goes out
// exactly as written, and no redirect is followed. Signature values and keys
// are never printed. Writes $LIVE_OUT/report.json, redacted (scripts/lib/redact.mjs), with when each request was sent
// and answered and each case's decision records from the deployment's logs when the Vercel login can read them, and
// the same as report-<mode>-<time>.json, which the next run leaves as it is: the allow run before a revocation, and
// each revoked run until the refusal, are all kept.

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import http2 from "node:http2";
import https from "node:https";
import path from "node:path";

import { accountOf } from "../demo-bank/bank.mjs";
import { CAUSES, decisionRecords, judgeDecisions } from "./lib/decisions.mjs";
import { activeIdentityProblem } from "./lib/identity.mjs";
import { allowed, bank200, cacheReuse, deploymentProtection, gather, layerOf, middleware403, platform, redirectPath, requestTimes, restrictedSpelling, allDeployments, inventoryProblem } from "./lib/oracles.mjs";
import { redact } from "./lib/redact.mjs";
import { keyFileSigner } from "./lib/sign.mjs";

const { DEPLOY_OUT, DNSID_AGENT_ID: AGENT, DNSID_AGENT_KEY_FILE, OTHER_AGENT_ID, LIVE_OUT = ".deploy/live" } = process.env;
const MODE = process.env.MODE ?? "live";
if (!["live", "allow", "revoked"].includes(MODE)) { console.error(`MODE=${MODE} is not one of live, allow, revoked. No request was sent.`); process.exit(2); }
// The second real identity is required: without it deny-other-identity and deny-not-entitled would test less.
if (MODE === "live" && !OTHER_AGENT_ID) { console.error("Set OTHER_AGENT_ID (a second real DNSid agent's domain) for MODE=live."); process.exit(2); }
const otherProblem = problem => { console.error(`OTHER_AGENT_ID must be a second real, ACTIVE DNSid identity under the deployment's trust, with no key of the signing key's id, and ${OTHER_AGENT_ID}: ${problem}. No request was sent.`); process.exit(2); };
if (MODE === "live" && OTHER_AGENT_ID === AGENT) otherProblem("it is DNSID_AGENT_ID itself");
const deploy = JSON.parse(fs.readFileSync(DEPLOY_OUT, "utf8"));
const HOST = new URL(deploy.endpoint).host;
const signer = await keyFileSigner(DNSID_AGENT_KEY_FILE);
if (MODE === "live") {
  const problem = await activeIdentityProblem(OTHER_AGENT_ID, { settings: deploy.settings ?? { DNSID_TRUSTED_GOVERNANCE: deploy.trusted_governance }, kid: signer.kid });
  if (problem) otherProblem(problem);
}
const cases = [];
const responsesByCase = new Map(); // case id -> its responses, to find their decision records by x-vercel-id (never written)
const startedAt = new Date(Date.now() - 60000).toISOString();

/** One request, exactly as given: { status, headers, body, layer, reason, sentAt, answeredAt }. */
function send({ path: target, method = "GET", headers = {}, host = HOST, scheme = "https", protocol = "h1", body, rawHeaders }) {
  const [hostname, port] = host.split(":");
  const sentAt = new Date().toISOString();
  return new Promise((resolve, reject) => {
    const done = (status, responseHeaders, chunks) => {
      const text = Buffer.concat(chunks).toString("utf8").slice(0, 2000);
      let reason;
      try { reason = JSON.parse(text).reason; } catch { reason = undefined; }
      resolve({ method, status, headers: responseHeaders, body: text, layer: layerOf(responseHeaders), reason, sentAt, answeredAt: new Date().toISOString() });
    };
    if (protocol === "h2") {
      const session = http2.connect(`https://${host}`, { servername: hostname });
      const fail = error => { session.destroy(); reject(error); };
      session.setTimeout(30000, () => fail(new Error("timeout")));
      session.on("error", fail);
      const stream = session.request({ ":method": method, ":path": target, ":authority": host, ...headers }, { endStream: body === undefined });
      const chunks = [];
      let responseHeaders = {};
      stream.on("response", h => { responseHeaders = h; });
      stream.on("data", c => chunks.push(c));
      stream.on("end", () => { session.close(); done(Number(responseHeaders[":status"]), responseHeaders, chunks); });
      stream.on("error", fail);
      if (body !== undefined) stream.end(body);
      return;
    }
    const client = scheme === "http" ? http : https;
    const request = client.request({ hostname, port: scheme === "http" ? undefined : port, servername: hostname, path: target, method, headers: rawHeaders ?? { host, ...headers }, setHost: false, agent: false }, response => {
      const chunks = [];
      response.on("data", c => chunks.push(c));
      response.on("end", () => done(response.statusCode, response.headers, chunks));
    });
    request.on("error", reject);
    request.setTimeout(30000, () => request.destroy(new Error("timeout")));
    request.end(body);
  });
}

/** Signature headers for a request to `target` (a URL path), signed as `claimedDomain`. */
async function signature(target, { method = "GET", claimedDomain = AGENT, created, host = HOST } = {}) {
  const signed = await signer.sign(new Request(`https://${host}${target}`, { method }), { claimedDomain, created });
  return { "signature-input": signed.headers.get("signature-input"), signature: signed.headers.get("signature") };
}

const describe = r => `${r.status} ${r.layer}${r.reason ? ` ${r.reason}` : ""}${r.headers.location ? ` to ${r.headers.location}` : ""}${r.next ? `, then ${describe(r.next)}` : ""}`;

function record(id, edge, expect, results, pass, extra = "") {
  responsesByCase.set(id, results);
  const got = results.map(describe).join("; ");
  cases.push({ id, edge, expect, got, pass, detail: `${got}${extra ? `; ${extra}` : ""}`, requests: requestTimes(results) });
  console.log(redact(`${pass ? "PASS" : "FAIL"}  ${id}  expected ${expect}, got ${got}${extra ? ` (${extra})` : ""}`));
}

async function check(id, edge, expect, attempts, judge, extra) {
  const { results, error } = await gather(attempts);
  if (!error) return record(id, edge, expect, results, results.every(judge), typeof extra === "function" ? extra(results) : extra);
  // The requests answered before the error stay in the report, with their times (and their decision records).
  responsesByCase.set(id, results);
  cases.push({ id, edge, expect, got: "error", pass: false, detail: error.message, requests: requestTimes(results) });
  console.log(redact(`FAIL  ${id}  ${error.message}`));
}

const P = deploy.protected_path;
const signedGet = async (target = P, options = {}) => send({ path: target, headers: await signature(target, options), ...options });
/** `request(variant)`, and if the platform redirects it on the same host, `request(target)` once more as `.next`. */
const following = (variant, request) => async () => {
  const r = await request(variant);
  const next = redirectPath(r, HOST, variant);
  if (next !== undefined) r.next = { ...await request(next), path: next };
  return r;
};
const bankAgent = r => { try { return JSON.parse(r.body).agent; } catch { return undefined; } };

const own = accountOf(AGENT).id;
if (MODE === "revoked") {
  await check("deny-revoked", "EDGE-05", "middleware 403 NOT_ACTIVE", [() => signedGet()], r => middleware403(r, "NOT_ACTIVE"));
} else {
  await check("allow-trusted", "EDGE-01", `Demo Bank 200 listing only ${own}`, [() => signedGet()], r => allowed(r, AGENT, own));
}
if (MODE === "live") {
  await check("deny-unsigned", "EDGE-02", "middleware 403 SIGNATURE_INVALID", [() => send({ path: P })], r => middleware403(r, "SIGNATURE_INVALID"));
  await check("deny-malformed-signature", "EDGE-02", "middleware 403 SIGNATURE_INVALID", [
    () => send({ path: P, headers: { "signature-input": "sig1=!!!", signature: "sig1=:AAAA:" } }),
    async () => send({ path: P, headers: { "signature-input": (await signature(P))["signature-input"] } })
  ], r => middleware403(r, "SIGNATURE_INVALID"));
  await check("deny-tampered", "EDGE-02", "middleware 403 SIGNATURE_INVALID", [
    async () => send({ path: `${P}?qty=2000`, headers: await signature(`${P}?qty=2`) }),
    async () => send({ path: `${P}/${own}`, headers: await signature(P) }),
    async () => send({ path: P, method: "HEAD", headers: await signature(P) }),
    async () => send({ path: P, headers: await signature(P, { host: "other-project.vercel.app" }) })
  ], r => middleware403(r, "SIGNATURE_INVALID"));

  const nobody = `no-dnsid-identity-${randomBytes(4).toString("hex")}.example.com`;
  // The HTTP answer alone can't tell why; the decision records must show the key mismatch and the missing record (CAUSES).
  await check("deny-other-identity", "EDGE-03", "middleware 403 IDENTITY_UNVERIFIED or SIGNATURE_INVALID; the decision records: KeyNotFound for the other agent, RecordNotFound for the invented name", [
    async () => send({ path: P, headers: await signature(P, { claimedDomain: OTHER_AGENT_ID }) }),
    async () => send({ path: P, headers: await signature(P, { claimedDomain: nobody }) })
  ], r => middleware403(r, "IDENTITY_UNVERIFIED", "SIGNATURE_INVALID"));

  await check("deny-untrusted-governance", "EDGE-04", "middleware 403 GOVERNANCE_REJECTED", [() => signedGet(deploy.restricted_path)], r => middleware403(r, "GOVERNANCE_REJECTED"));
  // A platform redirect is followed once, signed for its target, and judged there.
  // A dot-segment spelling is resolved to the internal route by URL parsing, so it gets that route's own refusal.
  const restricted = deploy.restricted_variants.map(v => restrictedSpelling(v, deploy.restricted_path));
  await check("deny-bypass-restricted-signed", "EDGE-04", "middleware 403 ROUTE_NOT_ALLOWED (GOVERNANCE_REJECTED only for a spelling that resolves to the internal route), or platform 400/404, directly or after one platform redirect on the same host",
    deploy.restricted_variants.map(v => following(v, signedGet)),
    (r, i) => restricted[i](r) || (r.next !== undefined && restrictedSpelling(r.next.path, deploy.restricted_path)(r.next)));

  const now = Math.floor(Date.now() / 1000);
  await check("deny-expired-signature", "EDGE-08", "middleware 403 SIGNATURE_INVALID", [
    () => signedGet(P, { created: now - 3600 }), () => signedGet(P, { created: now + 3600 })
  ], r => middleware403(r, "SIGNATURE_INVALID"));

  await check("deny-cache-reuse", "EDGE-09", "Demo Bank 200, then middleware 403 SIGNATURE_INVALID three times, none cached", [
    () => signedGet(), () => send({ path: P }), () => send({ path: P }), () => send({ path: P })
  ], cacheReuse(AGENT, own));

  const deployments = allDeployments(until => {
    const listing = spawnSync(path.join(import.meta.dirname, "../node_modules/.bin/vercel"), ["api", `/v6/deployments?projectId=${deploy.project_id}&limit=100${until ? `&until=${until}` : ""}`,
      "--raw", "--scope", deploy.team_id, "--non-interactive"], { encoding: "utf8", timeout: 60000 });
    try { return JSON.parse(listing.stdout); } catch { return undefined; }
  });
  const inventory = inventoryProblem(deployments, deploy);
  await check("deny-bypass-deployment-url", "EDGE-09", "middleware 403, or platform 401 or a redirect to the Vercel login, on the generated URL; the project holds this deployment only", [
    () => send({ path: P, host: new URL(deploy.deployment_url).host })
  ], r => (middleware403(r) || deploymentProtection(r)) && !inventory, inventory ?? "project deployments: 1, this one");

  const refused = r => middleware403(r, "ROUTE_NOT_ALLOWED", "SIGNATURE_INVALID") || platform(r, 400, 404);
  await check("deny-bypass-path-variants", "EDGE-09", "middleware 403 ROUTE_NOT_ALLOWED or SIGNATURE_INVALID, or platform 400/404, directly or after one platform redirect on the same host",
    deploy.path_variants.map(v => following(v, target => send({ path: target }))), r => refused(r) || (r.next !== undefined && refused(r.next)));
  await check("deny-bypass-internal-headers", "EDGE-09", "middleware 403 SIGNATURE_INVALID",
    deploy.internal_headers.map(h => () => send({ path: P, headers: { [h]: h === "x-middleware-override-headers" ? "x-dnsid-verified-domain" : "1" } })),
    r => middleware403(r, "SIGNATURE_INVALID"));
  await check("deny-bypass-http", "EDGE-09", "platform redirect to https on the same host and path, or middleware 403", [
    () => send({ path: P, scheme: "http" })
  ], r => middleware403(r) || (platform(r, 301, 302, 307, 308) && r.headers.location === `https://${HOST}${P}`));

  await check("deny-body-on-get", "ADD-02", "middleware 403 REQUEST_UNSUPPORTED, or platform 400", [
    async () => send({ path: P, headers: { ...await signature(P), "content-length": "7" }, body: "payload" }),
    async () => send({ path: P, headers: { ...await signature(P), "transfer-encoding": "chunked" }, body: "payload" }),
    async () => send({ path: P, protocol: "h2", headers: await signature(P), body: "payload" })
  ], r => middleware403(r, "REQUEST_UNSUPPORTED") || platform(r, 400));
  await check("deny-duplicate-signature", "ADD-02", "middleware 403 REQUEST_UNSUPPORTED", [async () => {
    const sig = await signature(P);
    return send({ path: P, rawHeaders: ["host", HOST, "signature-input", sig["signature-input"], "signature", sig.signature, "signature", sig.signature] });
  }], r => middleware403(r, "REQUEST_UNSUPPORTED"));
  await check("deny-method", "ADD-08", "middleware 403 REQUEST_UNSUPPORTED",
    ["POST", "PUT", "DELETE"].map(method => async () => send({ path: P, method, headers: await signature(P, { method }) })),
    r => middleware403(r, "REQUEST_UNSUPPORTED"));

  await check("deny-not-entitled", "ADD-12", "Demo Bank 403 NOT_ENTITLED", [
    "acct-treasury", accountOf(OTHER_AGENT_ID).id
  ].map(id => () => signedGet(`${P}/${id}`)), r => r.status === 403 && r.layer === "demo-bank" && r.reason === "NOT_ENTITLED");

  await check("strip-spoofed-identity-headers", "ADD-04", "Demo Bank 200 echoing only the verified agent", [async () => send({
    path: P, headers: { ...await signature(P), "x-dnsid-verified-domain": "forged.example", "x-middleware-request-x-dnsid-verified-domain": "forged.example" }
  })], r => bank200(r) && bankAgent(r) === AGENT && !r.body.includes("forged.example"));

  await check("replay-within-window", "ADD-07", "Demo Bank 200 twice (the documented limitation)", await (async () => {
    const headers = await signature(P);
    return [() => send({ path: P, headers }), () => send({ path: P, headers })];
  })(), bank200);

  await check("fidelity-http1", "ADD-02", "Demo Bank 200 over HTTP/1.1, header names in any case", [
    () => signedGet(), async () => {
      const sig = await signature(P);
      return send({ path: P, rawHeaders: ["Host", HOST, "SIGNATURE-INPUT", sig["signature-input"], "Signature", sig.signature] });
    }
  ], bank200);
  await check("fidelity-http2", "ADD-02", "Demo Bank 200 over HTTP/2", [async () => send({ path: P, protocol: "h2", headers: await signature(P) })], bank200);
  await check("fidelity-escaped-path", "ADD-02", "middleware 403 ROUTE_NOT_ALLOWED", [() => signedGet("/api/acc%6Funts")], r => middleware403(r, "ROUTE_NOT_ALLOWED"));
  await check("fidelity-query-order", "ADD-02", "Demo Bank 200 for each query order", [
    () => signedGet(`${P}?b=2&a=1`), () => signedGet(`${P}?a=1&b=2`), () => signedGet(`${P}?a=1&a=2&b=%20x`)
  ], bank200);
}

// The decision records (decision, SDK cause, evidence age, Node.js version), read back from the deployment's runtime
// logs; they can take a few seconds to arrive. A request the middleware decided with no record fails the evidence
// item, reported apart from the security cases; a record with another cause than CAUSES names fails its case.
let logs = { records: [], note: "not read" };
let evidence;
for (let attempt = 1; attempt <= 4; attempt++) {
  await new Promise(resolve => setTimeout(resolve, 10000));
  const read = spawnSync(path.join(import.meta.dirname, "../node_modules/.bin/vercel"), ["logs", "--project", deploy.project_id, "--deployment", deploy.deployment_id,
    "--since", startedAt, "--json", "--limit", "10000", "--scope", deploy.team_id, "--non-interactive", "--no-color"], { encoding: "utf8", timeout: 120000, maxBuffer: 64 * 1024 * 1024 });
  logs = read.status === 0 ? { records: decisionRecords(read.stdout), note: "read" } : { records: [], note: `not read: vercel logs exit ${read.status} ${(read.stderr ?? "").trim().split("\n").at(-1)}` };
  evidence = judgeDecisions(cases.map(c => ({ ...c })), responsesByCase, logs.records, CAUSES, logs.note);
  if (evidence.pass) break;
}
evidence = judgeDecisions(cases, responsesByCase, logs.records, CAUSES, logs.note);
for (const c of cases.filter(c => !c.pass && c.detail.includes("decision record shows"))) console.log(redact(`FAIL  ${c.id}  ${c.detail}`));

fs.mkdirSync(LIVE_OUT, { recursive: true });
const report = path.join(LIVE_OUT, "report.json"), kept = path.join(LIVE_OUT, `report-${MODE}-${startedAt.replace(/[:.]/g, "-")}.json`);
for (const file of [report, kept]) fs.writeFileSync(file, `${redact(JSON.stringify({ mode: MODE, endpoint: deploy.endpoint, cases, evidence: [evidence] }, null, 2))}\n`);
const failed = cases.filter(c => !c.pass);
console.log(`\n${cases.length - failed.length} passed, ${failed.length} failed. Report: ${report} (kept as ${kept})`);
console.log(redact(`Evidence (not a security case): ${evidence.pass ? "PASS" : "FAIL"}  decision-records  ${evidence.detail}`));
// 1: a security case failed. 3: every case passed but a decision record is missing or incomplete.
process.exit(failed.length ? 1 : evidence.pass ? 0 : 3);
