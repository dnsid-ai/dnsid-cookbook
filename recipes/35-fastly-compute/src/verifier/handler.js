// The Compute program's request handler. In order (see docs/security-model.md): Host and scheme; method and framing; the
// route and its trusted governance; the signature, identity, governance, non-revocation and freshness (decide.js); the
// deadline; then the origin, with the caller's identity headers replaced by the verifier's own. Every failure the
// program decides or catches is a 403 from the verifier with a reason code; the origin is fetched only after an allow.
import { cancelPendingTimeouts } from "../shims/abort.js";
import { loadPolicy, routeFor } from "./config.js";
import { createBudget } from "./budget.js";
import { decide, inspectSignature } from "./decide.js";
import { deny, describe, isDenial } from "./errors.js";
import { ORIGIN_BACKEND, ORIGIN_SECRET_HEADER, VERIFICATION_BUDGET_MS } from "./limits.js";
import { GOVERNANCE_HEADER, VERIFIED_DOMAIN_HEADER } from "../shared/origin-contract.js";
import { createEvidenceTransport } from "./transport.js";
import { verifyWithPrewarmedEd25519 } from "./prewarm.js";
import { runSelfCheck, SELF_CHECK_PATH, selfCheckAllowed } from "./selfcheck.js";

/** Request headers never forwarded to the origin: hop-by-hop and framing headers (the origin request has no body). */
const NOT_FORWARDED = new Set([
  "host", "content-length", "transfer-encoding", "connection", "keep-alive", "te", "trailer", "upgrade",
  "proxy-authorization", "proxy-connection", "expect"
]);

// X-DNSid-Elapsed-Ms is the verifier's own time: up to the denial, or up to forwarding for an allow. The origin's
// response time is reported apart, in X-DNSid-Origin-Ms.
function telemetry(headers, { budget, transport, elapsedMs, extra = {} }) {
  if (elapsedMs !== undefined) headers.set("x-dnsid-elapsed-ms", String(Math.round(elapsedMs)));
  else if (budget) headers.set("x-dnsid-elapsed-ms", String(Math.round(budget.elapsed())));
  if (transport) {
    headers.set("x-dnsid-backend-requests", String(transport.counters.backendRequests));
    headers.set("x-dnsid-dynamic-backends", String(transport.counters.dynamicBackends));
  }
  for (const [name, value] of Object.entries(extra)) headers.set(name, String(value));
}

/** The verifier's denial: 403, `Cache-Control: no-store`, `X-DNSid-Decision: deny` and a JSON reason. */
export function denialResponse(reason, context = {}) {
  const headers = new Headers({
    "content-type": "application/json",
    "cache-control": "no-store",
    "x-dnsid-decision": "deny",
    "x-dnsid-reason": reason
  });
  telemetry(headers, context);
  return new Response(JSON.stringify({ denied_by: "dnsid-edge", reason }), { status: 403, headers });
}

/** Checks Host, scheme, method and framing. Returns the parsed URL. */
export function checkRequestShape(request, { policy, clientTls, profile }) {
  const url = new URL(request.url);
  const secure = url.protocol === "https:" && clientTls !== null;
  if (!secure && !profile.allowInsecureDownstream) throw deny("insecure_scheme", `${url.protocol} request`);
  const host = (request.headers.get("host") ?? url.host).toLowerCase();
  if (host !== policy.host || url.host.toLowerCase() !== policy.host) throw deny("wrong_host", `Host ${host}`);
  if (request.method !== "GET" && request.method !== "HEAD") throw deny("method_not_allowed", request.method);
  const length = request.headers.get("content-length");
  if (length !== null && length.trim() !== "0") throw deny("body_not_allowed", `Content-Length ${length}`);
  if (request.headers.get("transfer-encoding") !== null) throw deny("body_not_allowed", "Transfer-Encoding");
  return url;
}

/** The headers the origin receives: the caller's, without X-DNSid-* and X-Origin-Auth, plus the verifier's own. */
export function originHeaders(request, verified, originSecret) {
  const headers = new Headers();
  for (const [name, value] of request.headers) {
    const lower = name.toLowerCase();
    if (lower.startsWith("x-dnsid-") || lower === ORIGIN_SECRET_HEADER || NOT_FORWARDED.has(lower)) continue;
    headers.append(lower, value);
  }
  headers.set(VERIFIED_DOMAIN_HEADER, verified.signer);
  headers.set(GOVERNANCE_HEADER, verified.governanceId);
  headers.set("x-dnsid-evidence-age-ms", String(Math.round(verified.evidenceAgeMs)));
  headers.set(ORIGIN_SECRET_HEADER, originSecret);
  return headers;
}

/**
 * @param {Request} request
 * @param {object} env
 * @param {{ fetch: Function, Backend: Function, CacheOverride: Function }} env.platform
 * @param {() => (key: string) => (string | null)} env.openConfig opens the Config Store
 * @param {() => Promise<string>} env.readOriginSecret reads the origin secret from the Secret Store
 * @param {() => Promise<string|null>} [env.readSelfCheckToken] reads the token the self-check accepts: the evidence token (selfcheck.js)
 * @param {string | null | undefined} env.clientTls the downstream TLS protocol, null for plain HTTP
 * @param {object} env.profile the build profile (profile.deployed.js, or the local build's)
 * @param {string} [env.serviceVersion] the Fastly service version answering (FASTLY_SERVICE_VERSION), said in
 *   X-DNSid-Service-Version so an update's checks can tell which version answered
 */
export async function handleRequest(request, env) {
  const response = await respond(request, env);
  if (env.serviceVersion) response.headers.set("x-dnsid-service-version", env.serviceVersion);
  return response;
}

async function respond(request, env) {
  const now = env.now ?? (() => Date.now());
  const log = env.log ?? (line => console.log(JSON.stringify(line)));
  const entry = { event: "dnsid-edge", method: request.method, path: undefined };
  let budget;
  let transport;
  try {
    let policy;
    try {
      policy = loadPolicy(env.openConfig());
    } catch (error) {
      throw isDenial(error) ? error : deny("config_unavailable", describe(error));
    }
    const url = checkRequestShape(request, { policy, clientTls: env.clientTls, profile: env.profile });
    entry.path = url.pathname;
    if (url.pathname === SELF_CHECK_PATH && env.readSelfCheckToken && await selfCheckAllowed(request, env.readSelfCheckToken)) {
      budget = createBudget({ now, budgetMs: env.budgetMs ?? VERIFICATION_BUDGET_MS });
      transport = createEvidenceTransport({ platform: env.platform, budget, profile: env.profile, limits: env.limits });
      const result = await runSelfCheck({ transport, budget, platform: env.platform });
      Object.assign(entry, { decision: "selfcheck", result: result.result });
      return new Response(JSON.stringify(result), {
        status: 200, headers: { "content-type": "application/json", "cache-control": "no-store", "x-dnsid-selfcheck": result.result }
      });
    }
    const route = routeFor(policy, url.pathname);
    if (!route) throw deny("no_route", url.pathname);
    entry.route = route.name;
    const signature = inspectSignature(request.headers, now());
    entry.claimed = signature.claimedDomain;

    budget = createBudget({ now, budgetMs: env.budgetMs ?? VERIFICATION_BUDGET_MS });
    transport = createEvidenceTransport({ platform: env.platform, budget, profile: env.profile, limits: env.limits });
    const verified = await verifyWithPrewarmedEd25519(
      () => decide(request, { transport, budget, trustedEntities: route.trustedEntities, now, createStack: env.createStack }),
      { budget, onRehearsalDone: () => transport.resetFailure() }
    );
    // The deadline again: a verification that finished late is never forwarded, however its checks came out.
    budget.check("after verification");

    let originSecret;
    try {
      // The secret read is bounded by the same deadline, so a slow Secret Store can't push forwarding past it.
      originSecret = await budget.race(Promise.resolve().then(() => env.readOriginSecret()));
    } catch (error) {
      if (isDenial(error)) throw error;
      throw deny("config_unavailable", `origin secret: ${describe(error)}`);
    }
    if (!originSecret) throw deny("config_unavailable", "origin secret is missing");

    // The last check, with nothing awaited between it and the origin request.
    budget.check("before the origin request");
    const forwardedAtMs = budget.elapsed();
    entry.verify_ms = Math.round(forwardedAtMs);
    let upstream;
    try {
      upstream = await env.platform.fetch(`https://${policy.originHost}${url.pathname}${url.search}`, {
        method: request.method,
        headers: originHeaders(request, verified, originSecret),
        backend: ORIGIN_BACKEND,
        cacheOverride: new env.platform.CacheOverride("pass")
      });
    } catch (error) {
      throw deny("origin_unavailable", describe(error));
    }
    const headers = new Headers(upstream.headers);
    headers.set("x-dnsid-decision", "allow");
    const originMs = budget.elapsed() - forwardedAtMs;
    telemetry(headers, {
      budget, transport, elapsedMs: forwardedAtMs,
      extra: { "x-dnsid-evidence-age-ms": Math.round(verified.evidenceAgeMs), "x-dnsid-origin-ms": Math.round(originMs) }
    });
    Object.assign(entry, {
      decision: "allow", signer: verified.signer, governance: verified.governanceId,
      evidence_age_ms: Math.round(verified.evidenceAgeMs), completeness: verified.completenessMode,
      origin_status: upstream.status, origin_ms: Math.round(originMs)
    });
    return new Response(upstream.body, { status: upstream.status, headers });
  } catch (error) {
    const denial = isDenial(error) ? error : deny("internal_error", describe(error));
    Object.assign(entry, { decision: "deny", reason: denial.reason, detail: denial.detail });
    return denialResponse(denial.reason, { budget, transport });
  } finally {
    if (budget) {
      entry.elapsed_ms = Math.round(budget.elapsed());
      budget.dispose();
    }
    cancelPendingTimeouts();
    if (transport) {
      entry.backend_requests = transport.counters.backendRequests;
      entry.dynamic_backends = transport.counters.dynamicBackends;
      entry.evidence_bytes = transport.counters.bytes;
    }
    try { log(entry); } catch { /* logging never changes a decision */ }
  }
}
