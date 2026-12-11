#!/usr/bin/env node
// The live tests, against a deployment ($DEPLOY_OUT), signing as $DNSID_AGENT_ID with the key at $DNSID_AGENT_KEY_FILE.
// $OTHER_AGENT_ID is a second real identity, active while MODE=live runs (claimed by the test agent in
// deny-other-identity, and the owner of the account deny-app-authorization asks for). $MODE: live (every case but
// deny-revoked), allow (allow-trusted only), revoked (deny-revoked only; $CONTROL_AGENT_ID and $CONTROL_AGENT_KEY_FILE,
// if set, name an active identity whose allowed requests are sent between the attempts; an agent refused as
// identity_not_found, its record gone, fails the case, which says so). Writes $LIVE_OUT/report.json:
// {"cases": [{"id", "edge", "expect", "got", "pass", "detail", "origin_evidence", "evidence"}], "controls": [...]}, and
// $LIVE_OUT/evidence.jsonl, every raw record read back. Case IDs group each check by security property.
//
// Every case asserts the status, the producer (the verifier's 403 carries X-DNSid-Decision: deny and denied_by
// dnsid-edge; Demo Bank's carries denied_by demo-bank; Fastly's own statuses carry neither) and what the origin saw,
// read back from Demo Bank's records (a KV Store, the same from every Fastly location) for the case's X-Test-Id.
// Controls are sent before the first case, after every tenth and after the last, in every mode: observation controls
// (straight to Demo Bank, whose ingress must then be on record) and, where an active identity's key is supplied,
// identity controls (allowed through the verifier, with ingress and protected access on record). An absent record
// counts as "the origin never saw it" only when every control was recorded and the evidence had
// $LIVE_EVIDENCE_SETTLE_S (60) to settle after the last request; otherwise the case fails as "no evidence".
// Never prints a key or a signature.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import http2 from "node:http2";
import https from "node:https";
import path from "node:path";
import tls from "node:tls";

import { agentSigner, sign, throwawaySigner } from "./lib/sign.mjs";

const env = name => process.env[name] ?? "";
const deployment = JSON.parse(readFileSync(env("DEPLOY_OUT") || "deploy.json", "utf8"));
const mode = env("MODE") || "live";
const outDir = env("LIVE_OUT") || "live-out";
const agentId = env("DNSID_AGENT_ID");
const keyFile = env("DNSID_AGENT_KEY_FILE");
const otherId = env("OTHER_AGENT_ID");
const controlAgentId = mode === "revoked" ? env("CONTROL_AGENT_ID") : agentId;
const controlKeyFile = mode === "revoked" ? env("CONTROL_AGENT_KEY_FILE") : keyFile;
const runId = randomUUID().slice(0, 8);
const endpoint = deployment.endpoint;
const edgeHost = deployment.edge_host ?? new URL(endpoint).hostname;
const originHost = deployment.origin_host ?? new URL(deployment.origin_endpoint).hostname;
const port = Number(deployment.port ?? 443);
const authority = port === 443 ? edgeHost : `${edgeHost}:${port}`;

if (!agentId || !keyFile) {
  console.error("test-live: DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE are required");
  process.exit(2);
}
if (!["live", "allow", "revoked"].includes(mode)) {
  console.error(`test-live: MODE must be live, allow or revoked (got ${mode})`);
  process.exit(2);
}

const agent = await agentSigner(agentId, keyFile);
const controlAgent = controlAgentId && controlKeyFile ? await agentSigner(controlAgentId, controlKeyFile) : null;
const cases = [];
const controls = [];
const pendingEvidence = [];
const rawEvidence = [];
const responses = new Map();
let sequence = 0;
let lastRequestAt = Date.now();

const accountId = domain => `acct-${createHash("sha256").update(domain.toLowerCase()).digest("hex").slice(0, 12)}`;
const newTestId = label => `live-${runId}-${label}-${++sequence}`;

async function read(res) {
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch { body = text; }
  return { status: res.status, headers: Object.fromEntries(res.headers), body };
}

/** Sends a (signed) Request with a fresh X-Test-Id. */
async function send(request, label, { redirect = "manual" } = {}) {
  const testId = newTestId(label);
  const headers = new Headers(request.headers);
  headers.set("x-test-id", testId);
  const started = Date.now();
  const res = await fetch(new Request(request.url, { method: request.method, headers, redirect }));
  lastRequestAt = Date.now();
  const out = { testId, ms: Date.now() - started, ...(await read(res)) };
  responses.set(testId, { status: out.status, ...responseMeta(out) });
  return out;
}

/** What the report keeps of a response, to correlate with the raw records: no body, no secrets. */
const responseMeta = r => Object.fromEntries(Object.entries(r.headers ?? {}).filter(([k]) =>
  ["date", "x-served-by", "x-timer", "x-dnsid-decision", "x-dnsid-reason", "x-dnsid-elapsed-ms", "x-dnsid-origin-ms"].includes(k)));

/**
 * A raw HTTP/1.1 request over TLS: framing a fetch client won't send, a Host it won't set, a path it won't normalize,
 * repeated header fields it would combine. `headers` is an object, or a list of [name, value] pairs sent as they are.
 */
function rawTls({ servername = edgeHost, connectHost = edgeHost, requestLine, headers, body = "" }) {
  lastRequestAt = Date.now();
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: connectHost, port, servername, ALPNProtocols: ["http/1.1"] }, () => {
      const head = (Array.isArray(headers) ? headers : Object.entries(headers)).map(([k, v]) => `${k}: ${v}`).join("\r\n");
      socket.write(`${requestLine}\r\n${head}\r\nconnection: close\r\n\r\n${body}`);
    });
    let data = Buffer.alloc(0);
    socket.setTimeout(20_000, () => socket.destroy(new Error("raw request timed out")));
    socket.on("data", chunk => { data = Buffer.concat([data, chunk]); });
    socket.on("end", () => {
      const text = data.toString("utf8");
      const split = text.indexOf("\r\n\r\n");
      const head = text.slice(0, split).split("\r\n");
      const status = Number(head[0].split(" ")[1]);
      const out = Object.fromEntries(head.slice(1).map(l => [l.slice(0, l.indexOf(":")).toLowerCase(), l.slice(l.indexOf(":") + 1).trim()]));
      let parsed = text.slice(split + 4);
      try { parsed = JSON.parse(out["transfer-encoding"] === "chunked" ? parsed.replace(/^[0-9a-f]+\r\n|\r\n[0-9a-f]+\r\n|\r\n0\r\n\r\n$/gi, "") : parsed); } catch { /* not JSON */ }
      resolve({ status, headers: out, body: parsed });
    });
    socket.on("error", reject);
  });
}

/** An HTTP/2 request; `data` sends DATA frames on a GET or HEAD with no Content-Length. */
function h2Request(signedRequest, { testId, data } = {}) {
  lastRequestAt = Date.now();
  return new Promise((resolve, reject) => {
    const url = new URL(signedRequest.url);
    const client = http2.connect(`https://${url.host}`);
    client.on("error", reject);
    const headers = { ":method": signedRequest.method, ":path": `${url.pathname}${url.search}`, ":authority": url.host, "x-test-id": testId };
    for (const [k, v] of signedRequest.headers) headers[k] = v;
    const req = client.request(headers, { endStream: data === undefined });
    let chunks = "";
    let response = {};
    req.on("response", h => { response = h; });
    req.on("data", chunk => { chunks += chunk; });
    req.on("end", () => {
      client.close();
      let body = chunks;
      try { body = JSON.parse(chunks); } catch { /* not JSON */ }
      resolve({ status: Number(response[":status"]), headers: response, body, protocol: "h2" });
    });
    req.on("error", error => { client.close(); reject(error); });
    if (data !== undefined) req.end(data);
  });
}

async function signedHeaders(signer, pathAndQuery, options = {}) {
  const request = await sign(signer, `https://${authority}${pathAndQuery}`, options);
  return Object.fromEntries(request.headers);
}

// The evidence token in effect: the record's, or, while that one's write isn't confirmed (an update stopped there), the
// last one confirmed written, kept beside it as previous_token. The first that Demo Bank accepts is used from then on.
let evidenceTokens = [deployment.evidence.token, deployment.evidence.previous_token].filter(Boolean);

/** Demo Bank's records for one test ID; throws unless the evidence endpoint answered with a well-formed record. */
async function bankRecords(testId) {
  const url = `${deployment.evidence.url}?test_id=${encodeURIComponent(testId)}`;
  let res = await fetch(url, { headers: { "x-evidence-token": evidenceTokens[0] } });
  if (res.status === 403 && evidenceTokens.length > 1) {
    res = await fetch(url, { headers: { "x-evidence-token": evidenceTokens[1] } });
    if (res.status === 200) evidenceTokens = [evidenceTokens[1]];
  }
  if (res.status !== 200) throw new Error(`Demo Bank's evidence endpoint answered ${res.status}`);
  const body = await res.json();
  if (body?.test_id !== testId || !("ingress" in body) || !("access" in body)) throw new Error("Demo Bank's evidence endpoint answered a malformed record");
  rawEvidence.push({ read_at: new Date().toISOString(), ...body });
  return body;
}

const isVerifierDenial = (r, reason) => r.status === 403 && r.headers["x-dnsid-decision"] === "deny" && r.body?.denied_by === "dnsid-edge" &&
  (reason === undefined || [reason].flat().includes(r.body?.reason));
const isBankDenial = (r, reason) => r.status === 403 && r.body?.denied_by === "demo-bank" && (reason === undefined || r.body?.reason === reason);
const isAllowed = r => r.status === 200 && r.headers["x-dnsid-decision"] === "allow";
const summary = r => `${r.status}${r.body?.denied_by ? ` ${r.body.denied_by}` : ""}${r.body?.reason ? ` ${r.body.reason}` : ""}${r.headers?.["x-dnsid-decision"] ? ` (${r.headers["x-dnsid-decision"]})` : ""}`;

/**
 * Records a case. `origin` lists what Demo Bank must have seen: { testId, ingress: false } (edge-denied), or
 * { testId, ingress: true, secretValid, access: true|false, accountId? }.
 */
function record(id, edge, expect, got, pass, detail, origin = []) {
  const entry = { id, edge, expect, got, pass, detail, origin };
  cases.push(entry);
  pendingEvidence.push(entry);
  console.log(`${pass ? "PASS" : "FAIL"}  ${id}  expected ${expect}, got ${got}`);
  return entry;
}

/**
 * Positive controls. An observation control goes straight to Demo Bank (no secret): its ingress must be on record, which
 * shows the records are written and readable around the cases. An identity control is an allowed request from an
 * active identity through the verifier: ingress and protected access must be on record.
 */
async function control(label) {
  const direct = await send(new Request(deployment.bypass.origin_direct), `observe-${label}`);
  controls.push({ kind: "observation", label, testId: direct.testId, status: direct.status, ok: isBankDenial(direct, "origin_secret_missing"), seen: null });
  if (controlAgent) {
    const out = await send(await sign(controlAgent, `${endpoint}/accounts`), `control-${label}`);
    controls.push({ kind: "identity", label, testId: out.testId, status: out.status, ok: isAllowed(out), seen: null });
  }
}

const controlRecorded = c => c.ok && Boolean(c.seen?.ingress) && (c.kind === "observation"
  ? c.seen.ingress.secret_valid === false && !c.seen.access
  : c.seen.ingress.secret_valid === true && Boolean(c.seen.access));

async function runCase(fn) {
  try {
    await fn();
  } catch (error) {
    record(fn.caseId ?? "unknown", fn.edge ?? "", "a completed case", "an error", false, String(error?.message ?? error));
  }
  if (cases.length % 10 === 0) await control(`after-${cases.length}`);
}

// Framed content on GET or HEAD: the verifier's refusal, or Fastly's 400 before the program runs (observed 2026-11-17).
const bodyRefused = r => (r.status === 403 && r.headers["x-dnsid-reason"] === "body_not_allowed") || (r.status === 400 && !r.headers["x-dnsid-decision"]);
const bodyRefusal = r => `${r.status} ${r.headers["x-dnsid-reason"] ?? (r.status === 400 ? "(Fastly, no verifier decision)" : "")}`;

function named(id, edge, fn) {
  fn.caseId = id;
  fn.edge = edge;
  return fn;
}

const own = accountId(agentId);
const LIVE_CASES = [
  named("allow-trusted", "EDGE-01", async () => {
    const out = await send(await sign(agent, `${endpoint}/accounts`), "allow");
    const accounts = out.body?.accounts?.map(a => a.account_id) ?? [];
    const pass = isAllowed(out) && accounts.length === 1 && accounts[0] === own && out.body?.seen?.verified_domain === agentId.toLowerCase();
    record("allow-trusted", "EDGE-01", "200 allow with the agent's own account", summary(out), pass,
      `account ${accounts.join(",") || "none"}; verifier ${out.headers["x-dnsid-elapsed-ms"]} ms, ${out.headers["x-dnsid-backend-requests"]} backend requests, ${out.headers["x-dnsid-dynamic-backends"]} dynamic backends, evidence ${out.headers["x-dnsid-evidence-age-ms"]} ms old; client ${out.ms} ms`,
      [{ testId: out.testId, ingress: true, secretValid: true, access: true, accountId: own }]);
  }),
  named("deny-unsigned", "EDGE-02", async () => {
    const out = await send(new Request(`${endpoint}/accounts`), "unsigned");
    record("deny-unsigned", "EDGE-02", "403 dnsid-edge unsigned", summary(out), isVerifierDenial(out, "unsigned"), "", [{ testId: out.testId, ingress: false }]);
  }),
  named("deny-malformed-signature", "EDGE-02", async () => {
    const out = await send(new Request(`${endpoint}/accounts`, { headers: { "signature-input": 'sig1=("@method";created=1', signature: "sig1=:not-base64:" } }), "malformed");
    record("deny-malformed-signature", "EDGE-02", "403 dnsid-edge malformed_signature", summary(out), isVerifierDenial(out, "malformed_signature"), "", [{ testId: out.testId, ingress: false }]);
  }),
  named("deny-tampered", "EDGE-02", async () => {
    const signed = await sign(agent, `${endpoint}/accounts`);
    const out = await send(new Request(`${endpoint}/accounts/${own}`, { headers: signed.headers }), "tampered");
    record("deny-tampered", "EDGE-02", "403 dnsid-edge signature_invalid", summary(out), isVerifierDenial(out, "signature_invalid"), "signed /accounts, sent /accounts/<own account>", [{ testId: out.testId, ingress: false }]);
  }),
  named("deny-other-identity", "EDGE-03", async () => {
    if (!otherId) {
      record("deny-other-identity", "EDGE-03", "403 key_not_found", "not run", false, "OTHER_AGENT_ID is not set");
      return;
    }
    const claim = await send(await sign(agent, `${endpoint}/accounts`, { claim: otherId }), "other-identity");
    const nobody = await send(await sign(agent, `${endpoint}/accounts`, { claim: `no-identity-${runId}.dnsid-edge.invalid` }), "no-identity");
    // The wrong-key refusal must come from the key binding of an ACTIVE identity. A revoked second identity is refused
    // before its keys are looked at, which proves nothing about the key check: that fails the case.
    const pass = isVerifierDenial(claim, ["key_not_found", "identity_unverified"]) && isVerifierDenial(nobody, ["identity_not_found", "identity_unverified"]);
    record("deny-other-identity", "EDGE-03", "403 dnsid-edge key_not_found for the active second identity, and identity_not_found", `${summary(claim)}; ${summary(nobody)}`, pass,
      `the test agent's key claiming the second identity${claim.body?.reason === "revoked" ? " (it is revoked, so the key check never ran: run with an active OTHER_AGENT_ID)" : ""}; then a domain with no DNSid identity`,
      [{ testId: claim.testId, ingress: false }, { testId: nobody.testId, ingress: false }]);
  }),
  named("deny-untrusted-governance", "EDGE-04", async () => {
    const out = await send(await sign(agent, `${endpoint}${deployment.restricted_path ?? "/internal"}`), "untrusted-governance");
    record("deny-untrusted-governance", "EDGE-04", "403 dnsid-edge untrusted_governance", summary(out), isVerifierDenial(out, "untrusted_governance"),
      "the same active agent that is allowed on /accounts, on /internal", [{ testId: out.testId, ingress: false }]);
  }),
  named("deny-expired-signature", "EDGE-08", async () => {
    const now = Math.floor(Date.now() / 1000);
    const old = await send(await sign(agent, `${endpoint}/accounts`, { created: now - 3600 }), "expired");
    const ahead = await send(await sign(agent, `${endpoint}/accounts`, { created: now + 3600 }), "future");
    record("deny-expired-signature", "EDGE-08", "403 dnsid-edge signature_expired, twice", `${summary(old)}; ${summary(ahead)}`,
      isVerifierDenial(old, "signature_expired") && isVerifierDenial(ahead, "signature_expired"), "created an hour ago; an hour ahead",
      [{ testId: old.testId, ingress: false }, { testId: ahead.testId, ingress: false }]);
  }),
  named("deny-cache-reuse", "EDGE-09", async () => {
    const allowed = await send(await sign(agent, `${endpoint}/accounts`), "cache-allowed");
    const repeats = [];
    for (let i = 0; i < 3; i++) repeats.push(await send(new Request(`${endpoint}/accounts`), "cache-repeat"));
    const pass = isAllowed(allowed) && repeats.every(r => isVerifierDenial(r, "unsigned"));
    record("deny-cache-reuse", "EDGE-09", "an allowed request, then three unsigned ones each 403 dnsid-edge", `${summary(allowed)}; ${repeats.map(summary).join("; ")}`, pass,
      "nothing served from cache", [{ testId: allowed.testId, ingress: true, secretValid: true, access: true }, ...repeats.map(r => ({ testId: r.testId, ingress: false }))]);
  }),
  named("deny-bypass-origin-direct", "EDGE-09", async () => {
    const out = await send(new Request(deployment.bypass.origin_direct), "origin-direct");
    record("deny-bypass-origin-direct", "EDGE-09", "403 demo-bank origin_secret_missing", summary(out), isBankDenial(out, "origin_secret_missing"), "Demo Bank's own name, directly",
      [{ testId: out.testId, ingress: true, secretValid: false, access: false }]);
  }),
  named("deny-bypass-origin-forged-secret", "EDGE-09", async () => {
    const out = await send(new Request(deployment.bypass.origin_direct, { headers: { "x-origin-auth": randomBytes(32).toString("hex"), "x-dnsid-verified-domain": agentId, "x-dnsid-governance": "dnsid-sandbox.io" } }), "origin-forged");
    record("deny-bypass-origin-forged-secret", "EDGE-09", "403 demo-bank origin_secret_invalid", summary(out), isBankDenial(out, "origin_secret_invalid") && out.body?.seen?.verified_domain === null,
      "a guessed secret and forged identity headers", [{ testId: out.testId, ingress: true, secretValid: false, access: false }]);
  }),
  named("deny-bypass-http", "EDGE-09", async () => {
    const out = await send(new Request(deployment.bypass.http), "http", { redirect: "manual" });
    const pass = out.status === 308 && String(out.headers.location ?? "").startsWith("https://") && !out.headers["x-dnsid-decision"];
    record("deny-bypass-http", "EDGE-09", "Fastly's 308 to https, not followed", `${out.status} location ${out.headers.location ?? "none"}`, pass, "",
      [{ testId: out.testId, ingress: false }]);
  }),
  named("deny-bypass-fronting", "EDGE-09", async () => {
    const testId = newTestId("fronting");
    const out = await rawTls({ servername: edgeHost, requestLine: "GET /accounts HTTP/1.1", headers: { host: port === 443 ? originHost : `${originHost}:${port}`, "x-test-id": testId } });
    // Fastly routes by Host (observed 2026-11-17: no 421), so this reaches Demo Bank, which must refuse it without the secret.
    const routed = isBankDenial(out, "origin_secret_missing");
    const pass = (out.status === 421 || routed) && !out.headers["x-dnsid-decision"];
    record("deny-bypass-fronting", "EDGE-09", "Fastly's 421, or Demo Bank's 403 origin_secret_missing (Fastly routes by Host)", summary(out), pass,
      `TLS SNI ${edgeHost}, Host ${originHost}`, [routed ? { testId, ingress: true, secretValid: false, access: false } : { testId, ingress: false }]);
  }),
  named("deny-bypass-dotdot", "EDGE-09", async () => {
    const testId = newTestId("dotdot");
    const headers = await signedHeaders(agent, "/accounts/../internal");
    const out = await rawTls({ requestLine: `GET ${deployment.bypass.dotdot} HTTP/1.1`, headers: { host: authority, ...headers, "x-test-id": testId } });
    // Either the verifier refuses it, or what it verified (the parsed path) is exactly what the origin got.
    const refused = out.status === 403 && out.headers["x-dnsid-decision"] === "deny";
    const asParsed = out.headers["x-dnsid-decision"] === "allow";
    record("deny-bypass-dotdot", "EDGE-09", "the verifier's 403, or the parsed path verified and forwarded", `${out.status} ${out.body?.reason ?? ""} (${out.headers["x-dnsid-decision"] ?? "no decision"})`,
      refused || asParsed, `sent ${deployment.bypass.dotdot}`, refused ? [{ testId, ingress: false }] : [{ testId, ingress: true, secretValid: true, path: "/internal" }]);
  }),
  named("deny-bypass-unrouted-path", "EDGE-09", async () => {
    const out = await send(await sign(agent, `${endpoint}${deployment.bypass.unrouted_path}`), "unrouted");
    record("deny-bypass-unrouted-path", "EDGE-09", "403 dnsid-edge no_route", summary(out), isVerifierDenial(out, "no_route"), deployment.bypass.unrouted_path, [{ testId: out.testId, ingress: false }]);
  }),
  named("fidelity-http1", "ADD-02", async () => {
    const testId = newTestId("http1");
    const out = await rawTls({ requestLine: "GET /accounts HTTP/1.1", headers: { host: authority, ...(await signedHeaders(agent, "/accounts")), "x-test-id": testId } });
    record("fidelity-http1", "ADD-02", "200 allow over HTTP/1.1", `${out.status} (${out.headers["x-dnsid-decision"]})`, out.status === 200 && out.headers["x-dnsid-decision"] === "allow", "",
      [{ testId, ingress: true, secretValid: true, access: true }]);
  }),
  named("fidelity-http2", "ADD-02", async () => {
    const testId = newTestId("http2");
    const out = await h2Request(await sign(agent, `${endpoint}/accounts`), { testId });
    record("fidelity-http2", "ADD-02", "200 allow over HTTP/2", `${out.status} (${out.headers["x-dnsid-decision"]})`, out.status === 200 && out.headers["x-dnsid-decision"] === "allow", "",
      [{ testId, ingress: true, secretValid: true, access: true }]);
  }),
  named("fidelity-escaped-path", "ADD-02", async () => {
    const escaped = `/accounts/%61${own.slice(1)}`;
    const out = await send(await sign(agent, `${endpoint}${escaped}`), "escaped");
    // The verifier allows the signed escaped path; Demo Bank receives it unchanged (and, as an ID it doesn't own, refuses it).
    record("fidelity-escaped-path", "ADD-02", "the verifier allows; Demo Bank sees the escaped path unchanged", summary(out), out.headers["x-dnsid-decision"] === "allow", escaped,
      [{ testId: out.testId, ingress: true, secretValid: true, path: escaped }]);
  }),
  named("fidelity-query-order", "ADD-02", async () => {
    const out = await send(await sign(agent, `${endpoint}/accounts?b=2&a=1&a=0`), "query-order");
    record("fidelity-query-order", "ADD-02", "200 allow; Demo Bank sees ?b=2&a=1&a=0", summary(out), isAllowed(out), "", [{ testId: out.testId, ingress: true, secretValid: true, access: true, query: "?b=2&a=1&a=0" }]);
  }),
  named("fidelity-duplicate-headers", "ADD-02", async () => {
    // Repeated Signature and Signature-Input fields on the wire (raw HTTP/1.1: a fetch client would combine them), with
    // two labels and then with one label twice; then the combined multi-label form. Each must be refused at the edge.
    const fields = async label => {
      const h = await signedHeaders(agent, "/accounts", { label });
      return { input: h["signature-input"], signature: h.signature, rest: Object.entries(h).filter(([k]) => k !== "signature-input" && k !== "signature") };
    };
    const raw = async (label, a, b) => {
      const testId = newTestId(label);
      const headers = [["host", authority], ...a.rest, ["signature-input", a.input], ["signature-input", b.input],
        ["signature", a.signature], ["signature", b.signature], ["x-test-id", testId]];
      return { testId, ...(await rawTls({ requestLine: "GET /accounts HTTP/1.1", headers })) };
    };
    const two = await raw("duplicate-wire", await fields("sig1"), await fields("sig2"));
    const same = await raw("duplicate-wire-label", await fields("sig1"), await fields("sig1"));
    const a = await sign(agent, `${endpoint}/accounts`, { label: "sig1" });
    const b = await sign(agent, `${endpoint}/accounts`, { label: "sig2" });
    const headers = new Headers();
    headers.append("signature-input", a.headers.get("signature-input"));
    headers.append("signature-input", b.headers.get("signature-input"));
    headers.append("signature", a.headers.get("signature"));
    headers.append("signature", b.headers.get("signature"));
    const combined = await send(new Request(`${endpoint}/accounts`, { headers }), "duplicate");
    const refused = r => r.status === 403 && r.headers["x-dnsid-decision"] === "deny" &&
      ["signature_count", "malformed_signature"].includes(r.headers["x-dnsid-reason"]);
    record("fidelity-duplicate-headers", "ADD-02", "403 dnsid-edge (signature_count or malformed_signature) for each", [two, same, combined].map(r => `${r.status} ${r.headers["x-dnsid-reason"] ?? ""}`).join("; "),
      refused(two) && refused(same) && isVerifierDenial(combined, "signature_count"),
      "repeated wire fields with labels sig1 and sig2; repeated wire fields both labelled sig1; one combined field with two labels",
      [{ testId: two.testId, ingress: false }, { testId: same.testId, ingress: false }, { testId: combined.testId, ingress: false }]);
  }),
  named("fidelity-host-case", "ADD-02", async () => {
    const testId = newTestId("host-case");
    const out = await rawTls({ requestLine: "GET /accounts HTTP/1.1", headers: { host: authority.toUpperCase(), ...(await signedHeaders(agent, "/accounts")), "x-test-id": testId } });
    record("fidelity-host-case", "ADD-02", "200 allow with Host in upper case", `${out.status} (${out.headers["x-dnsid-decision"]})`, out.status === 200 && out.headers["x-dnsid-decision"] === "allow", "",
      [{ testId, ingress: true, secretValid: true, access: true }]);
  }),
  named("deny-body-on-get", "ADD-02", async () => {
    const getId = newTestId("body-get");
    const headId = newTestId("body-head");
    const get = await rawTls({ requestLine: "GET /accounts HTTP/1.1", headers: { host: authority, ...(await signedHeaders(agent, "/accounts")), "content-length": "5", "x-test-id": getId }, body: "hello" });
    const head = await rawTls({ requestLine: "HEAD /accounts HTTP/1.1", headers: { host: authority, ...(await signedHeaders(agent, "/accounts", { method: "HEAD" })), "content-length": "5", "x-test-id": headId }, body: "hello" });
    record("deny-body-on-get", "ADD-02", "403 dnsid-edge body_not_allowed, or Fastly's 400 before the program, for GET and HEAD", `GET ${bodyRefusal(get)}; HEAD ${bodyRefusal(head)}`,
      bodyRefused(get) && bodyRefused(head), "Content-Length: 5 with content", [{ testId: getId, ingress: false }, { testId: headId, ingress: false }]);
  }),
  named("deny-body-on-get-chunked", "ADD-02", async () => {
    const testId = newTestId("chunked");
    const out = await rawTls({ requestLine: "GET /accounts HTTP/1.1", headers: { host: authority, ...(await signedHeaders(agent, "/accounts")), "transfer-encoding": "chunked", "x-test-id": testId }, body: "5\r\nhello\r\n0\r\n\r\n" });
    record("deny-body-on-get-chunked", "ADD-02", "403 dnsid-edge body_not_allowed, or Fastly's 400 before the program", bodyRefusal(out), bodyRefused(out), "",
      [{ testId, ingress: false }]);
  }),
  named("discard-body-on-get-h2", "ADD-02", async () => {
    const getId = newTestId("h2-data-get");
    const headId = newTestId("h2-data-head");
    const get = await h2Request(await sign(agent, `${endpoint}/accounts`), { testId: getId, data: "hello" });
    const head = await h2Request(await sign(agent, `${endpoint}/accounts`, { method: "HEAD" }), { testId: headId, data: "hello" });
    const outcome = r => (r.status === 200 && r.headers["x-dnsid-decision"] === "allow" ? "allowed" : r.status >= 400 ? "refused" : "other");
    const results = [get, head].map(outcome);
    const pass = results.every(r => r !== "other");
    const origin = [[getId, results[0]], [headId, results[1]]].map(([testId, r]) => (r === "allowed"
      ? { testId, ingress: true, secretValid: true, contentLength: null, transferEncoding: null }
      : { testId, ingress: false }));
    record("discard-body-on-get-h2", "ADD-02", "refused, or allowed with no content reaching the origin", `GET ${get.status} ${results[0]}; HEAD ${head.status} ${results[1]}`, pass,
      "HTTP/2 DATA frames, no Content-Length (the observed outcome is recorded)", origin);
  }),
  named("strip-spoofed-identity-headers", "ADD-04", async () => {
    const out = await send(await sign(agent, `${endpoint}/accounts`, { headers: { "x-dnsid-verified-domain": "victim.example", "x-origin-auth": "forged" } }), "spoofed");
    record("strip-spoofed-identity-headers", "ADD-04", "200; Demo Bank sees only the verifier's identity", `${summary(out)} seen ${out.body?.seen?.verified_domain}`,
      isAllowed(out) && out.body?.seen?.verified_domain === agentId.toLowerCase(), "", [{ testId: out.testId, ingress: true, secretValid: true, access: true }]);
  }),
  named("deny-app-authorization", "ADD-12", async () => {
    const target = accountId(otherId || `other-${runId}.example`);
    const out = await send(await sign(agent, `${endpoint}/accounts/${target}`), "app-authorization");
    const pass = out.headers["x-dnsid-decision"] === "allow" && isBankDenial(out, "account_not_authorized");
    record("deny-app-authorization", "ADD-12", "the verifier allows; Demo Bank 403 account_not_authorized", summary(out), pass, `asked for ${target}`,
      [{ testId: out.testId, ingress: true, secretValid: true, access: false }]);
  }),
  named("passthrough-authorization-header", "ADD-12", async () => {
    const value = `Bearer ${randomBytes(16).toString("hex")}`;
    const out = await send(await sign(agent, `${endpoint}/accounts`, { headers: { authorization: value } }), "authorization");
    const expected = createHash("sha256").update(value).digest("hex");
    record("passthrough-authorization-header", "ADD-12", "200; Demo Bank reports the header's SHA-256", `${summary(out)} sha256 ${String(out.body?.seen?.authorization_sha256).slice(0, 12)}…`,
      isAllowed(out) && out.body?.seen?.authorization_sha256 === expected, "", [{ testId: out.testId, ingress: true, secretValid: true, access: true }]);
  }),
  named("replay-within-window", "ADD-07", async () => {
    const signed = await sign(agent, `${endpoint}/accounts`);
    const first = await send(signed.clone(), "replay-1");
    const second = await send(signed.clone(), "replay-2");
    record("replay-within-window", "ADD-07", "both allowed (the documented limitation)", `${summary(first)}; ${summary(second)}`, isAllowed(first) && isAllowed(second),
      "the same signed request twice within its 300 s window", [{ testId: first.testId, ingress: true, secretValid: true, access: true }, { testId: second.testId, ingress: true, secretValid: true, access: true }]);
  }),
  named("deny-method", "ADD-08", async () => {
    const outs = [];
    for (const method of ["POST", "PUT", "DELETE"]) outs.push(await send(await sign(agent, `${endpoint}/accounts`, { method }), `method-${method.toLowerCase()}`));
    record("deny-method", "ADD-08", "403 dnsid-edge method_not_allowed for POST, PUT and DELETE", outs.map(summary).join("; "), outs.every(o => isVerifierDenial(o, "method_not_allowed")), "",
      outs.map(o => ({ testId: o.testId, ingress: false })));
  }),
  named("budget-timings", "ADD-05", async () => {
    const runs = [];
    for (let i = 0; i < 5; i++) runs.push(await send(await sign(agent, `${endpoint}/accounts`), "timing"));
    const ms = runs.map(r => Number(r.headers["x-dnsid-elapsed-ms"]));
    const requests = runs.map(r => Number(r.headers["x-dnsid-backend-requests"]));
    const dynamic = runs.map(r => Number(r.headers["x-dnsid-dynamic-backends"]));
    const pass = runs.every(isAllowed) && ms.every(m => m <= 2500) && requests.every(n => n <= 24) && dynamic.every(n => n <= 4);
    record("budget-timings", "ADD-05", "five allowed, each within 2,500 ms, ≤24 backend requests, ≤4 dynamic backends", runs.map(summary).join("; "), pass,
      `verifier ms ${ms.join("/")}; backend requests ${requests.join("/")}; dynamic backends ${dynamic.join("/")}`, runs.map(r => ({ testId: r.testId, ingress: true, secretValid: true, access: true })));
  }),
  named("saturate-dynamic-backends", "ADD-05", async () => {
    const requests = await Promise.all(Array.from({ length: 80 }, () => sign(agent, `${endpoint}/accounts`)));
    const outs = await Promise.all(requests.map(r => send(r, "saturate").catch(error => ({ status: 0, headers: {}, body: String(error), testId: null }))));
    const kinds = outs.map(o => {
      if (isAllowed(o)) return Number(o.headers["x-dnsid-elapsed-ms"]) <= 2500 ? "allow" : "allow-late";
      if (isVerifierDenial(o, "verification_timeout")) return "timeout";
      if (o.status === 503 && !o.headers["x-dnsid-decision"]) return "platform-503";
      return `other:${summary(o)}`;
    });
    const count = kinds.reduce((m, k) => ({ ...m, [k]: (m[k] ?? 0) + 1 }), {});
    const pass = kinds.every(k => ["allow", "timeout", "platform-503"].includes(k));
    record("saturate-dynamic-backends", "ADD-05", "each an allow within the deadline, a verification_timeout, or Fastly's 503", JSON.stringify(count), pass,
      `80 concurrent signed requests; slowest client time ${Math.max(...outs.map(o => o.ms ?? 0))} ms`,
      outs.filter(o => o.testId && !isAllowed(o)).map(o => ({ testId: o.testId, ingress: false })));
  })
];

// The revoked agent's own key, freshly signed for each attempt, against the same deployment (deployed_at below) that
// saw it allowed before the revocation: no redeploy, no policy change. Controls go before, between and after.
const REVOKED_ATTEMPTS = Number(env("LIVE_REVOKED_ATTEMPTS") || 3);
const REVOKED_GAP_S = Number(env("LIVE_REVOKED_GAP_S") || 5);
const RECORD_GONE = "refused as identity_not_found, not revoked: this agent has no DNSid record published any more (a revoked agent can lose its record later), " +
  "so it was refused, never allowed, but nothing can show `revoked` for it now. To show `revoked`: a new disposable agent, allowed by this deployment first, then revoked in the portal";
const REVOKED_CASE = named("deny-revoked", "EDGE-05", async () => {
  const attempts = [];
  for (let i = 1; i <= REVOKED_ATTEMPTS; i++) {
    if (i > 1) {
      await control(`between-${i - 1}-${i}`);
      await new Promise(r => setTimeout(r, REVOKED_GAP_S * 1000));
    }
    attempts.push({ at: new Date().toISOString(), ...(await send(await sign(agent, `${endpoint}/accounts`), `revoked-${i}`)) });
  }
  // A revoked agent can later lose its DNSid record: it is then refused as identity_not_found, which is a refusal but
  // not this case's (nothing was read that says revoked). The case fails, and says why in plain words.
  const recordGone = attempts.every(a => isVerifierDenial(a, "identity_not_found"));
  record("deny-revoked", "EDGE-05", `403 dnsid-edge revoked for ${REVOKED_ATTEMPTS} freshly signed requests`, attempts.map(summary).join("; "),
    attempts.every(a => isVerifierDenial(a, "revoked")),
    `the revoked agent's own key; attempts at ${attempts.map(a => a.at).join(", ")}, verifier ${attempts.map(a => a.headers["x-dnsid-elapsed-ms"]).join("/")} ms; ` +
      `deployment deployed_at ${deployment.deployed_at ?? "unknown"}; ${controlAgent ? `identity controls as ${controlAgentId} between attempts` : "no active identity's key supplied (CONTROL_AGENT_ID), so the controls between attempts are observation controls only"}` +
      (recordGone ? `; ${RECORD_GONE}` : ""),
    attempts.map(a => ({ testId: a.testId, ingress: false })));
  if (recordGone) console.log(`NOTE  deny-revoked  ${RECORD_GONE}`);
});

const startedAt = new Date().toISOString();
if (mode === "revoked") {
  await control("before");
  await runCase(REVOKED_CASE);
  await control("after");
} else {
  await control("before");
  for (const fn of mode === "allow" ? LIVE_CASES.slice(0, 1) : LIVE_CASES) await runCase(fn);
  await control("after");
}

// Demo Bank's records, read back once every case has run. First the evidence gets time to settle (the KV Store is
// eventually consistent across locations); then absence counts only when every control was recorded. Collection ends
// once they are, or after $LIVE_EVIDENCE_WAIT_S (120).
const settleMs = Number(env("LIVE_EVIDENCE_SETTLE_S") || 60) * 1000;
const settleLeft = lastRequestAt + settleMs - Date.now();
if (settleLeft > 0) await new Promise(r => setTimeout(r, settleLeft));
const deadline = Date.now() + Number(env("LIVE_EVIDENCE_WAIT_S") || 120) * 1000;
let controlsSeen = false;
while (controls.length > 0) {
  for (const c of controls) {
    if (!controlRecorded(c)) c.seen = await bankRecords(c.testId).catch(() => null);
  }
  controlsSeen = controls.every(controlRecorded);
  if (controlsSeen || Date.now() > deadline) break;
  await new Promise(r => setTimeout(r, 5000));
}
const hasObservation = controls.some(c => c.kind === "observation");

for (const entry of pendingEvidence) {
  const problems = [];
  entry.evidence = [];
  for (const expectation of entry.origin) {
    let seen;
    try {
      seen = await bankRecords(expectation.testId);
    } catch (error) {
      problems.push(`no evidence: ${error.message}`);
      entry.evidence.push({ test_id: expectation.testId, expected_ingress: expectation.ingress, response: responses.get(expectation.testId) ?? null, record: null, error: error.message });
      continue;
    }
    entry.evidence.push({ test_id: expectation.testId, expected_ingress: expectation.ingress, response: responses.get(expectation.testId) ?? null, record: { ingress: seen.ingress, access: seen.access } });
    if (expectation.ingress === false) {
      if (seen.ingress) problems.push(`origin ingress for ${expectation.testId}`);
      else if (!controlsSeen || !hasObservation) problems.push("no evidence: the positive controls weren't all recorded, so an absent record proves nothing");
      continue;
    }
    if (!seen.ingress) { problems.push(`no origin ingress recorded for ${expectation.testId}`); continue; }
    if (expectation.secretValid !== undefined && seen.ingress.secret_valid !== expectation.secretValid) problems.push(`secret_valid ${seen.ingress.secret_valid}`);
    if (expectation.access === true && !seen.access) problems.push("no protected access recorded");
    if (expectation.access === false && seen.access) problems.push("protected access recorded");
    if (expectation.accountId && seen.access?.account_id !== expectation.accountId) problems.push(`account ${seen.access?.account_id}`);
    if (expectation.path && seen.ingress.path !== expectation.path) problems.push(`origin path ${seen.ingress.path}`);
    if (expectation.query && seen.ingress.query !== expectation.query) problems.push(`origin query ${seen.ingress.query}`);
    if ("contentLength" in expectation && seen.ingress.content_length !== expectation.contentLength) problems.push(`origin content-length ${seen.ingress.content_length}`);
    if ("transferEncoding" in expectation && seen.ingress.transfer_encoding !== expectation.transferEncoding) problems.push(`origin transfer-encoding ${seen.ingress.transfer_encoding}`);
  }
  entry.origin_evidence = problems.length ? problems.join("; ") : (entry.origin.length ? "as expected" : "none required");
  if (problems.length) {
    entry.pass = false;
    entry.detail = [entry.detail, `origin evidence: ${entry.origin_evidence}`].filter(Boolean).join("; ");
  }
  delete entry.origin;
}

const report = {
  mode, endpoint, run_id: runId, deployed_at: deployment.deployed_at ?? null, started_at: startedAt, finished_at: new Date().toISOString(),
  controls: controls.map(c => ({ kind: c.kind, label: c.label, test_id: c.testId, status: c.status, recorded: controlRecorded(c) })),
  controls_recorded: controlsSeen,
  identity_controls: controls.some(c => c.kind === "identity"),
  cases: cases.map(({ id, edge, expect, got, pass, detail, origin_evidence, evidence }) => ({ id, edge, expect, got, pass, detail, origin_evidence, evidence }))
};
mkdirSync(outDir, { recursive: true });
writeFileSync(path.join(outDir, "report.json"), `${JSON.stringify(report, null, 2)}\n`);
writeFileSync(path.join(outDir, "evidence.jsonl"), rawEvidence.map(e => JSON.stringify(e)).join("\n") + (rawEvidence.length ? "\n" : ""));
console.log("");
// One line per case. What follows the case is Demo Bank's records only ("as expected" is about them, not the case), so a
// failed case first says what was expected and what came back.
for (const c of report.cases) {
  console.log(`${c.pass ? "PASS" : "FAIL"}  ${c.id}  ${c.pass ? "" : `expected ${c.expect}, got ${c.got}; `}origin evidence: ${c.origin_evidence ?? "not read"}`);
}
console.log(`\n${report.cases.filter(c => c.pass).length} of ${report.cases.length} cases passed; controls ${controlsSeen ? "recorded" : "NOT all recorded"}; report in ${path.join(outDir, "report.json")}`);
process.exit(report.cases.every(c => c.pass) ? 0 : 1);
