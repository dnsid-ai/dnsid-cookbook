#!/usr/bin/env node
// The performance tests (ADD-01, ADD-05), against a deployment ($DEPLOY_OUT), signing as $DNSID_AGENT_ID with the key at
// $DNSID_AGENT_KEY_FILE. What runs depends on the deployment's build (`test_build` in $DEPLOY_OUT):
//   the plain build          cpu-time: a cold request right after deploy, then repeated ones; the verifier's timings and
//                            counts, and Fastly's reported CPU time for the service
//   --test-build full-scan   forced-full-scan: every request verified with the stream bundle withheld (the log package's
//                            full scan), allowed within 2,500 ms, 24 backend requests and 4 dynamic backends; CPU time
//   --test-build cpu-overrun forced-cpu-overrun: each allowed verification then burns CPU past the limit: Fastly's 503,
//                            no verifier decision, and no Demo Bank ingress (with observation controls)
// Fastly's CPU time comes from its historical stats API (compute_execution_time_ms over compute_requests, per minute),
// so the CPU cases check each minute's average per request, never one request's own CPU time; it needs the Fastly login (FASTLY_API_TOKEN, or `fastly auth token`); without it the CPU case fails as not measured.
// compute_execution_time_ms is, in Fastly's words, "the amount of active CPU time used to process your requests"; the
// limit it is held to is the one Fastly documents for one execution, 50 ms ("Maximum CPU time available to a single
// request instance", Compute resource limits). The case never moves that limit. Beside the average it reports what
// Fastly's own counters for the same minutes say happened to the requests: how many it answered 200 and 503, how many
// it ended at its vCPU limit (compute_service_vcpu_exceeded_error), and their total time, so a result over the limit
// says whether Fastly enforced it.
// Writes $PERF_OUT/report.json: {"cases": [{"id", "edge", "expect", "got", "pass", "detail"}], "requests": [...],
// "cpu": {<case id>: what the stats API gave, per minute and in total}}.
// Never prints a key, a signature or the login.
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

import { agentSigner, sign } from "./lib/sign.mjs";

const env = name => process.env[name] ?? "";
const deployment = JSON.parse(readFileSync(env("DEPLOY_OUT") || "deploy.json", "utf8"));
const outDir = env("PERF_OUT") || "perf-out";
const endpoint = deployment.endpoint;
const build = deployment.test_build ?? "plain";
const CPU_LIMIT_MS = 50;
const runId = randomUUID().slice(0, 8);
let sequence = 0;

if (!env("DNSID_AGENT_ID") || !env("DNSID_AGENT_KEY_FILE")) {
  console.error("test-perf: DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE are required");
  process.exit(2);
}
const agent = await agentSigner(env("DNSID_AGENT_ID"), env("DNSID_AGENT_KEY_FILE"));
const cases = [];
const requests = [];
const cpuStats = {};

function record(id, edge, expect, got, pass, detail) {
  cases.push({ id, edge, expect, got, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"}  ${id}  expected ${expect}, got ${got}`);
}

async function send(request, label) {
  const testId = `perf-${runId}-${label}-${++sequence}`;
  const headers = new Headers(request.headers);
  headers.set("x-test-id", testId);
  const started = Date.now();
  let res;
  try {
    res = await fetch(new Request(request.url, { method: request.method, headers, redirect: "manual" }));
  } catch (error) {
    const out = { testId, status: 0, headers: {}, ms: Date.now() - started, error: String(error?.message ?? error) };
    requests.push(out);
    return out;
  }
  await res.arrayBuffer().catch(() => {});
  const h = Object.fromEntries(res.headers);
  const out = {
    testId, status: res.status, ms: Date.now() - started, decision: h["x-dnsid-decision"] ?? null, reason: h["x-dnsid-reason"] ?? null,
    elapsed_ms: num(h["x-dnsid-elapsed-ms"]), backend_requests: num(h["x-dnsid-backend-requests"]), dynamic_backends: num(h["x-dnsid-dynamic-backends"]),
    stream_bundle: h["x-dnsid-stream-bundle"] ?? null, test_build: h["x-dnsid-test-build"] ?? null
  };
  requests.push(out);
  return out;
}
const num = v => (v === undefined ? null : Number(v));
const signed = label => sign(agent, `${endpoint}/accounts`).then(r => send(r, label));
const withinBudgets = r => r.status === 200 && r.decision === "allow" && r.elapsed_ms !== null && r.elapsed_ms <= 2500 &&
  r.backend_requests !== null && r.backend_requests <= 24 && r.dynamic_backends !== null && r.dynamic_backends <= 4;
const timings = rs => rs.map(r => `${r.status}${r.reason ? ` ${r.reason}` : ""} ${r.elapsed_ms ?? "-"} ms/${r.backend_requests ?? "-"} req/${r.dynamic_backends ?? "-"} dyn`).join("; ");

/** Fastly's CPU time for the service over [from, to]: per-minute sums of active CPU time and requests. */
async function cpuTime(fromS, toS, expectedRequests) {
  let token = env("FASTLY_API_TOKEN");
  if (!token) {
    try { token = execFileSync("fastly", ["auth", "token"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { token = ""; }
  }
  if (!token) return { measured: false, why: "no Fastly login (FASTLY_API_TOKEN or `fastly auth login`) to read the stats API" };
  if (!deployment.verifier_service_id) return { measured: false, why: "DEPLOY_OUT has no verifier_service_id" };
  const deadline = Date.now() + Number(env("PERF_STATS_WAIT_S") || 900) * 1000;
  const base = env("FASTLY_API_URL") || "https://api.fastly.com";
  let last;
  while (Date.now() < deadline) {
    try {
      const url = `${base}/stats/service/${deployment.verifier_service_id}?from=${fromS - 60}&to=${toS + 60}&by=minute`;
      const res = await fetch(url, { headers: { "Fastly-Key": token, accept: "application/json" } });
      if (res.status !== 200) throw new Error(`the stats API answered ${res.status}`);
      const body = await res.json();
      if (!Array.isArray(body?.data)) throw new Error("the stats API answered without data");
      const minutes = body.data.filter(m => Number(m.compute_requests) > 0);
      const reqs = minutes.reduce((n, m) => n + Number(m.compute_requests), 0);
      const cpu = minutes.reduce((n, m) => n + Number(m.compute_execution_time_ms), 0);
      // Fastly's other counters for the same minutes; one the answer doesn't carry stays null.
      const counted = field => (minutes.every(m => m[field] === undefined) ? null : minutes.reduce((n, m) => n + Number(m[field] ?? 0), 0));
      last = { requests: reqs, cpu_ms: cpu, per_minute: minutes.map(m => ({ start: m.start_time, requests: Number(m.compute_requests), cpu_ms: Number(m.compute_execution_time_ms), cpu_ms_per_request: Number(m.compute_execution_time_ms) / Number(m.compute_requests) })),
        fastly: { vcpu_limit_errors: counted("compute_service_vcpu_exceeded_error"), resource_limit_exceeded: counted("compute_resource_limit_exceeded"), status_503: counted("compute_resp_status_503"),
          status_200: counted("compute_resp_status_200"), request_time_ms: counted("compute_request_time_ms") } };
      if (reqs >= expectedRequests) {
        return { measured: true, ...last, cpu_ms_per_request: cpu / reqs, max_minute_cpu_ms_per_request: Math.max(...last.per_minute.map(m => m.cpu_ms_per_request)) };
      }
    } catch (error) {
      last = { error: String(error?.message ?? error) };
    }
    await new Promise(r => setTimeout(r, Number(env("PERF_STATS_POLL_S") || 30) * 1000));
  }
  return { measured: false, why: `the stats didn't show the ${expectedRequests} requests in time (${JSON.stringify(last)})` };
}

/**
 * What Fastly's own counters say it did with the requests of the measured minutes. Its stats leave a counter out of a
 * minute in which it counted nothing (seen 2026-11-19: 403s only in the minute that had one), so a missing one is said
 * as "none reported", and "ended none" is concluded only when every request is accounted for as answered 200.
 */
function fastlySaid(cpu) {
  const n = value => (value === null ? "none reported" : String(value));
  const f = cpu.fastly;
  return `Fastly's counters for those minutes: ${f.status_200 === null ? "answered 200: none reported" : `${f.status_200} of ${cpu.requests} requests answered 200`}; answered 503: ${n(f.status_503)}; ended at its vCPU limit: ${n(f.vcpu_limit_errors)}` +
    (f.request_time_ms === null ? "" : `; ${(f.request_time_ms / cpu.requests).toFixed(1)} ms of total time per request`);
}

function cpuCase(id, cpu) {
  cpuStats[id] = cpu;
  const pass = cpu.measured && cpu.max_minute_cpu_ms_per_request <= CPU_LIMIT_MS;
  record(id, "ADD-05", `Fastly's CPU time, averaged per request within each minute, at most ${CPU_LIMIT_MS} ms in every minute (not any one request's maximum)`,
    cpu.measured ? `${cpu.cpu_ms_per_request.toFixed(1)} ms per request on average (worst minute's average ${cpu.max_minute_cpu_ms_per_request.toFixed(1)} ms; ${cpu.requests} requests)` : "not measured",
    pass, cpu.measured ? `${fastlySaid(cpu)}; per minute ${JSON.stringify(cpu.per_minute)}` : cpu.why);
  if (!cpu.measured) return;
  console.log(`NOTE  ${id}  ${fastlySaid(cpu)}`);
  // Over the documented limit with every request answered 200: said plainly, and still a failure of this case.
  const f = cpu.fastly;
  if (!pass && f.status_200 === cpu.requests && !(f.status_503 > 0) && !(f.vcpu_limit_errors > 0)) {
    console.log(`NOTE  ${id}  over Fastly's documented ${CPU_LIMIT_MS} ms of CPU for one execution, and Fastly answered every one of these requests 200: it ended none of them for CPU, so the limit wasn't enforced on this account for them. ` +
      "Behavior under an enforced 50 ms limit was not tested. The case fails: the limit it checks is Fastly's, and isn't moved");
  }
}

async function bankRecords(testId) {
  const res = await fetch(`${deployment.evidence.url}?test_id=${encodeURIComponent(testId)}`, { headers: { "x-evidence-token": deployment.evidence.token } });
  if (res.status !== 200) throw new Error(`Demo Bank's evidence endpoint answered ${res.status}`);
  const body = await res.json();
  if (body?.test_id !== testId) throw new Error("malformed evidence record");
  return body;
}

/** Whether Demo Bank saw none of `testIds`, decided only once observation controls around them are on record. */
async function noIngress(testIds, controls) {
  await new Promise(r => setTimeout(r, Number(env("LIVE_EVIDENCE_SETTLE_S") || 60) * 1000));
  const deadline = Date.now() + Number(env("LIVE_EVIDENCE_WAIT_S") || 120) * 1000;
  for (;;) {
    const seen = await Promise.all(controls.map(id => bankRecords(id).catch(() => null)));
    if (seen.every(s => s?.ingress && s.ingress.secret_valid === false)) break;
    if (Date.now() > deadline) return { known: false, why: "the observation controls weren't all recorded, so an absent record proves nothing" };
    await new Promise(r => setTimeout(r, 5000));
  }
  const records = await Promise.all(testIds.map(id => bankRecords(id).catch(error => ({ error: error.message }))));
  if (records.some(r => r.error)) return { known: false, why: records.find(r => r.error).error };
  return { known: true, arrived: testIds.filter((id, i) => records[i].ingress) };
}
const observe = async label => (await send(new Request(deployment.bypass.origin_direct), `observe-${label}`)).testId;

const started = Math.floor(Date.now() / 1000);
if (build === "plain") {
  const cold = await signed("cold");
  const repeated = [];
  for (let i = 0; i < 10; i++) repeated.push(await signed("repeated"));
  record("cold-and-repeated", "ADD-05", "the first request and ten repeated ones allowed within the budgets", timings([cold, ...repeated]),
    [cold, ...repeated].every(withinBudgets), `cold ${cold.elapsed_ms} ms; repeated ${repeated.map(r => r.elapsed_ms).join("/")} ms`);
  cpuCase("cpu-time", await cpuTime(started, Math.floor(Date.now() / 1000), requests.length));
} else if (build === "full-scan") {
  const runs = [];
  for (let i = 0; i < 5; i++) runs.push(await signed("full-scan"));
  const scanned = runs.every(r => r.stream_bundle === "withheld" && r.test_build === "full-scan");
  record("forced-full-scan", "ADD-05", "five full-scan verifications allowed within 2,500 ms, 24 backend requests and 4 dynamic backends", timings(runs),
    scanned && runs.every(withinBudgets), `stream bundle ${runs.map(r => r.stream_bundle ?? "fetched").join("/")}`);
  cpuCase("forced-full-scan-cpu-time", await cpuTime(started, Math.floor(Date.now() / 1000), requests.length));
} else if (build === "cpu-overrun") {
  const before = await observe("before");
  const runs = [];
  for (let i = 0; i < 3; i++) runs.push(await signed("cpu-overrun"));
  const after = await observe("after");
  const platform503 = runs.every(r => r.status === 503 && r.decision === null);
  const origin = await noIngress(runs.map(r => r.testId), [before, after]);
  record("forced-cpu-overrun", "ADD-01", "Fastly's 503 with no verifier decision, three times, and no Demo Bank ingress",
    `${runs.map(r => `${r.status}${r.decision ? ` (${r.decision})` : ""}`).join("; ")}; origin ${origin.known ? (origin.arrived.length ? `saw ${origin.arrived.join(",")}` : "saw none") : "unknown"}`,
    platform503 && origin.known && origin.arrived.length === 0, origin.known ? "observation controls before and after are on record" : origin.why);
} else {
  console.error(`test-perf: unknown test build ${build}`);
  process.exit(2);
}

mkdirSync(outDir, { recursive: true });
writeFileSync(path.join(outDir, "report.json"), `${JSON.stringify({ build, endpoint, run_id: runId, cases, requests, cpu: cpuStats }, null, 2)}\n`);
console.log(`\n${cases.filter(c => c.pass).length} of ${cases.length} cases passed; report in ${path.join(outDir, "report.json")}`);
process.exit(cases.every(c => c.pass) ? 0 : 1);
