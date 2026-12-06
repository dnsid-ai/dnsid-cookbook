#!/usr/bin/env node
// After a deploy, once the prerequisite check passed: the deployment's own decisions, each sent with an X-Test-Id and
// checked against Demo Bank's records for it (read back through /__evidence with the record's evidence token).
//   - refused by the verifier, never reaching Demo Bank: an unsigned request (unsigned) and a path with no route
//     (no_route); and a Host the deployment doesn't serve, refused by the verifier (wrong_host, as it is locally) or by
//     Fastly before the verifier runs, and never reaching Demo Bank. With an agent given it is signed, by that agent and
//     for that Host, so a verifier that ignored the Host would allow it;
//   - an observation control straight to Demo Bank (its 403 origin_secret_missing, its ingress on record), so that a
//     missing record means "never reached Demo Bank" and not "records unreadable";
//   - with an agent and its key in the environment (DNSID_AGENT_ID, DNSID_AGENT_KEY_FILE): a signed request allowed for
//     that agent, answered by Demo Bank with that agent's own account, and on record there with the origin secret
//     valid, the verified identity and the protected access. A bare 200 or 403 doesn't count.
// Every record counts only when it was read and is for its own test ID: an unreadable answer fails the check, never an
// absence. The control's and the signed request's records are awaited for up to $READINESS_SETTLE_S (60); an absence
// counts only when it is read again once that long has passed since the last request, as the live tests settle.
// The key is read from its file and used to sign here; it is never printed or written anywhere.
// For an update (scripts/lib/lifecycle.mjs), also:
//   - READINESS_CONNECT=<IPv4>: every request to the verifier goes to that address (a staged version's staging IP),
//     with the edge host for TLS and Host; Demo Bank is reached as usual;
//   - with an agent, a request it signs for /internal is refused by the verifier untrusted_governance, never reaching
//     Demo Bank; READINESS_TRUST=<trusted.accounts>: the governance Demo Bank saw for the allowed request is in it;
//   - READINESS_VERSION=<n>: every verifier decision, the signed allow among them, says it is service version n
//     (X-DNSid-Service-Version); one that doesn't say it fails the check;
//   - READINESS_BANK_VERSION=<n>: Demo Bank's answers, to the control and to the signed allow, say they are its service
//     version n (X-Demo-Bank-Service-Version); one that doesn't say it fails the check.
//   node scripts/lib/readiness.mjs <deployment record>
// Exit 0: every check passed (prints "verified with a signed request" or "not verified with a signed request").
// Exit 1: a check failed (each one said).
import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import https from "node:https";
import { isIP } from "node:net";

import { agentSigner, sign } from "./sign.mjs";

const deployment = JSON.parse(readFileSync(process.argv[2], "utf8"));
const { endpoint, edge_host: edgeHost } = deployment;
const runId = randomUUID().slice(0, 8);
const sleep = s => new Promise(r => setTimeout(r, s * 1000));
const settleS = Number(process.env.READINESS_SETTLE_S ?? 60);

const connect = process.env.READINESS_CONNECT ?? "";
/** A GET with an X-Test-Id; to the verifier's host, connected to READINESS_CONNECT when given. `host` sets Host. */
function send(label, url, { headers: given, host } = {}) {
  const testId = `ready-${runId}-${label}`;
  const { hostname } = new URL(url);
  const lookup = connect && hostname === edgeHost ? (name, options, cb) => (options?.all ? cb(null, [{ address: connect, family: isIP(connect) }]) : cb(null, connect, isIP(connect))) : undefined;
  return new Promise((resolve, reject) => {
    const headers = { ...(given ? Object.fromEntries(new Headers(given)) : {}), ...(host ? { host } : {}), "x-test-id": testId };
    const req = https.request(url, { servername: hostname, headers, lookup, timeout: 20_000 }, res => {
      let text = "";
      res.setEncoding("utf8").on("data", c => { text += c; }).on("end", () => {
        let body = null;
        try { body = JSON.parse(text); } catch { /* not JSON */ }
        resolve({ testId, status: res.statusCode, headers: res.headers, body });
      });
    });
    req.on("timeout", () => req.destroy(new Error("no answer within 20 s"))).on("error", reject).end();
  });
}

/**
 * Demo Bank's records for a test ID, { ingress, access }, or { error } when they couldn't be read: never an absence.
 * The record's evidence token, or, when Demo Bank refuses it, the last one confirmed written (a write that failed).
 */
async function records(testId) {
  try {
    let res;
    for (const token of [deployment.evidence.token, deployment.evidence.previous_token].filter(Boolean)) {
      res = await fetch(`${deployment.evidence.url}?test_id=${encodeURIComponent(testId)}`, { headers: { "x-evidence-token": token }, signal: AbortSignal.timeout(20_000) });
      if (res.status !== 403) break;
    }
    if (!res) return { error: "Demo Bank's records couldn't be read: the record has no evidence token" };
    if (res.status !== 200) return { error: `Demo Bank's records couldn't be read: the evidence endpoint answered ${res.status}` };
    const body = await res.json().catch(() => null);
    if (body?.test_id !== testId || !("ingress" in body) || !("access" in body)) return { error: "Demo Bank's records couldn't be read: the answer wasn't the records of this test ID" };
    return body;
  } catch (error) {
    return { error: `Demo Bank's records couldn't be read: ${error?.message ?? error}` };
  }
}

/** Re-reads a test ID's records until they hold what `done` wants, they can't be read, or the settle time has passed. */
async function recorded(testId, done) {
  const until = Date.now() + settleS * 1000;
  for (;;) {
    const got = await records(testId);
    if (got.error || done(got) || Date.now() >= until) return got;
    await sleep(Math.min(3, settleS));
  }
}

const versionOf = r => r.headers["x-dnsid-service-version"];
const verifierDenied = (r, reason) => r.status === 403 && r.headers["x-dnsid-decision"] === "deny" && r.body?.denied_by === "dnsid-edge" && r.body?.reason === reason;
const said = r => `${r.status}${r.body?.denied_by ? ` ${r.body.denied_by}` : ""}${r.body?.reason ? ` ${r.body.reason}` : ""}`;
const failures = [];
const check = (ok, what, detail) => {
  console.log(`readiness: ${ok ? "ok  " : "FAIL"} ${what}${detail ? ` (${detail})` : ""}`);
  if (!ok) failures.push(what);
};

const agentId = process.env.DNSID_AGENT_ID ?? "";
const keyFile = process.env.DNSID_AGENT_KEY_FILE ?? "";
try {
  const agent = agentId && keyFile ? await agentSigner(agentId, keyFile) : null;
  const unsigned = await send("unsigned", `${endpoint}/accounts`);
  const unrouted = await send("unrouted", `${endpoint}${deployment.bypass?.unrouted_path ?? "/admin"}`);
  const otherHost = `${edgeHost}:8443`;
  const other = await send("wrong-host", `${endpoint}/accounts`, { host: otherHost, headers: agent && (await sign(agent, `https://${otherHost}/accounts`)).headers });
  const control = await send("control", deployment.origin_endpoint + "/accounts");
  const signed = agent && await sign(agent, `${endpoint}/accounts`);
  const allowed = agent && await send("signed", signed.url, { headers: signed.headers });
  const restricted = agent && await send("internal", `${endpoint}/internal`, { headers: (await sign(agent, `${endpoint}/internal`)).headers });
  const lastRequestAt = Date.now();

  const seen = await recorded(control.testId, r => r.ingress);
  const controlled = control.status === 403 && control.body?.denied_by === "demo-bank" && control.body?.reason === "origin_secret_missing" && seen.ingress?.secret_valid === false;
  check(controlled, "Demo Bank refuses a request without the origin secret, and its record of it is readable", `${said(control)}${seen.error ? `; ${seen.error}` : ""}`);
  // An absence counts only after the settle time from the last request, as in the live tests, read again then.
  const settleLeft = lastRequestAt + settleS * 1000 - Date.now();
  if (settleLeft > 0) await sleep(settleLeft / 1000);
  for (const [what, r, ok] of [
    ["an unsigned request is refused by the verifier", unsigned, verifierDenied(unsigned, "unsigned")],
    ["a path with no route is refused by the verifier", unrouted, verifierDenied(unrouted, "no_route")],
    [`a Host the deployment doesn't serve (${otherHost}${agent ? ", signed for it" : ""}) is refused`, other, verifierDenied(other, other.body?.reason) || (other.status >= 400 && !other.headers["x-dnsid-decision"] && other.body?.denied_by !== "demo-bank")],
    ...(agent ? [[`a request signed by ${agentId} for /internal is refused by the verifier`, restricted, verifierDenied(restricted, "untrusted_governance")]] : [])
  ]) {
    const got = controlled ? await records(r.testId) : { error: "Demo Bank's records couldn't be read: its control isn't on record" };
    check(ok && !got.error && !got.ingress, what, `${said(r)}${r.headers["x-dnsid-decision"] ? "" : ", no verifier decision"}; ${got.error ?? (got.ingress ? "it reached Demo Bank" : "it never reached Demo Bank")}`);
  }

  if (agent) {
    const domain = agentId.toLowerCase();
    const own = `acct-${createHash("sha256").update(domain).digest("hex").slice(0, 12)}`;
    const accounts = allowed.body?.accounts?.map(a => a.account_id) ?? [];
    const got = await recorded(allowed.testId, r => r.ingress && r.access);
    const governance = allowed.body?.seen?.governance;
    const trust = process.env.READINESS_TRUST;
    const trusted = !trust || trust.split(",").some(e => e.split("#")[0].trim().toLowerCase().replace(/\.$/, "") === String(governance).toLowerCase());
    const genuine = trusted && allowed.status === 200 && allowed.headers["x-dnsid-decision"] === "allow"
      && accounts.length === 1 && accounts[0] === own && allowed.body?.seen?.verified_domain === domain
      && got.ingress?.secret_valid === true && got.ingress.verified_domain === domain && got.access?.account_id === own && got.access.verified_domain === domain;
    check(genuine, `a request signed by ${agentId} is allowed and answered by Demo Bank with its own account, on record there`,
      `${said(allowed)}${allowed.headers["x-dnsid-decision"] ? ` (${allowed.headers["x-dnsid-decision"]})` : ""}; account ${accounts.join(",") || "none"}; ${got.error ?? (got.access ? "access on record" : `no access on record after ${settleS} s`)}${trust ? `; governance ${governance ?? "none"}${trusted ? "" : ", not in the trust list checked"}` : ""}`);
  }
  const want = process.env.READINESS_VERSION;
  if (want) {
    const answers = [unsigned, unrouted, other, allowed, restricted].filter(r => r && (r === allowed || r.headers["x-dnsid-decision"]));
    check(answers.every(r => versionOf(r) === want), `every verifier decision${agent ? ", the signed allow among them," : ""} says it is service version ${want}`, answers.map(r => versionOf(r) ?? "none").join(", "));
  }
  const bankWant = process.env.READINESS_BANK_VERSION;
  if (bankWant) {
    const answers = [control, allowed].filter(Boolean).map(r => r.headers["x-demo-bank-service-version"]);
    check(answers.every(v => v === bankWant), `Demo Bank's answers say it is service version ${bankWant}`, answers.map(v => v ?? "none").join(", "));
  }
  if (failures.length) process.exit(1);
  console.log(agent ? "readiness: verified with a signed request" : "readiness: not verified with a signed request (DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE weren't given)");
} catch (error) {
  console.error(`readiness: couldn't complete the checks: ${error?.message ?? error}`);
  process.exit(1);
}
