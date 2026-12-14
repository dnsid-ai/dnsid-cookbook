#!/usr/bin/env node
// After a deploy: the verifier's prerequisite self-check (src/verifier/selfcheck.js), with the evidence token deploy.sh
// wrote to the Secret Store (SELFCHECK_TOKEN in the environment, never on the command line). It needs no DNSid identity and no
// trust policy. The deploy goes on only when both prerequisites are confirmed:
//   exit 0  pass: a dynamic backend bound to a checked address worked, and the execution made more than ten backend
//           requests (a trial account allows ten)
//   exit 3  fail: a prerequisite is confirmed missing (dynamic backends not enabled, or a trial account)
//   exit 4  inconclusive after three attempts: neither confirmed nor ruled out (a timeout, a platform error, an answer
//           that isn't the self-check's), so readiness is unknown
// The self-check answers only the evidence token in effect at the edge, and any other request for its path as a path
// the verifier doesn't serve: 403 no_route. `deploy.sh --update` rewrites that token, and a rewritten secret takes time
// to reach the edge (on Fastly, 2026-11-19, three updates: the new token was accepted between about 25 s and a minute
// after it was written). So that one answer is waited out first, for up to $CANARY_TOKEN_WAIT_S (180) seconds, and the
// three attempts count from when the token is accepted; a token that never is still ends inconclusive.
// node scripts/lib/canary.mjs <endpoint>
const endpoint = process.argv[2];
const token = process.env.SELFCHECK_TOKEN ?? "";
if (!endpoint || !token) {
  console.error("usage: SELFCHECK_TOKEN=<token> canary.mjs <endpoint>");
  process.exit(2);
}

async function attempt() {
  try {
    const res = await fetch(`${endpoint}/__dnsid/selfcheck`, { headers: { "x-dnsid-selfcheck-token": token }, signal: AbortSignal.timeout(20_000) });
    const text = await res.text();
    let body;
    try { body = JSON.parse(text); } catch { body = null; }
    if (res.status !== 200 || !body || !["pass", "fail", "inconclusive"].includes(body.result) || res.headers.get("x-dnsid-selfcheck") !== body.result) {
      return { result: "inconclusive", tokenRefused: res.status === 403 && body?.reason === "no_route",
        detail: `status ${res.status}${body?.reason ? `, reason ${body.reason}` : ""}: not the self-check's answer` };
    }
    return { ...body, detail: `dynamic backends ${body.dynamic_backends}, backend requests ${body.backend_requests} (${body.made} of ${body.needed}), ${body.elapsed_ms} ms${body.detail?.length ? `; ${body.detail.join("; ")}` : ""}` };
  } catch (error) {
    return { result: "inconclusive", detail: `no answer: ${error?.message ?? error}` };
  }
}

const sleep = seconds => new Promise(r => setTimeout(r, seconds * 1000));
const tokenWaitS = Number(process.env.CANARY_TOKEN_WAIT_S ?? 180);
const waitStarted = Date.now();
let out = await attempt();
if (out.tokenRefused) {
  console.log(`canary: the verifier doesn't accept the evidence token yet (403 no_route): a secret just written takes time to reach the edge; waiting up to ${tokenWaitS} s`);
  while (out.tokenRefused && Date.now() - waitStarted < tokenWaitS * 1000) {
    await sleep(Number(process.env.CANARY_TOKEN_POLL_S ?? 5));
    out = await attempt();
  }
  if (!out.tokenRefused) console.log(`canary: the evidence token was accepted ${Math.round((Date.now() - waitStarted) / 1000)} s after the first try`);
}
for (let i = 1; i <= 3; i++) {
  if (i > 1) out = await attempt();
  if (out.result !== "inconclusive") break;
  console.log(`canary: attempt ${i} inconclusive (${out.detail})`);
  if (i < 3) await sleep(Number(process.env.CANARY_RETRY_S ?? 10));
}

if (out.result === "pass") {
  console.log(`canary: prerequisites confirmed: ${out.detail}`);
  process.exit(0);
}
if (out.result === "fail") {
  if (out.dynamic_backends === "unavailable") {
    console.error(`canary: dynamic backends are not enabled for this service (${out.detail}).`);
    console.error("The verifier reaches each identity's own hosts through dynamic backends, which Fastly enables through Support.");
    console.error("Ask Fastly Support to enable dynamic backends for the account, then run scripts/deploy.sh again.");
  }
  if (out.backend_requests === "limited" || out.dynamic_backends === "limited") {
    console.error(`canary: the platform's backend-request limit was reached (${out.detail}).`);
    console.error("Trial accounts allow 10 backend requests per execution; a verification needs about ten plus the origin. A non-trial account is required.");
  }
  process.exit(3);
}
console.error(`canary: couldn't confirm the account's prerequisites (${out.detail}).`);
console.error("Readiness is unknown, so the deploy isn't reported as working. Run scripts/deploy.sh again.");
process.exit(4);
