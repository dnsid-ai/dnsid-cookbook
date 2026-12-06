// Vercel Routing Middleware: verifies every request before the cache and Demo Bank.
//
// Fail-closed: a path that isn't a route's canonical spelling, an unsupported
// request, any error, a verification past the deadline, or any non-ALLOW
// decision is a 403 from here. Only an ALLOW continues, with request headers
// the middleware sets itself.

import { next } from "@vercel/functions/middleware";

import { DENY_CODES, createAuthorizer, deny, reasonOf } from "./authorize.mjs";
import { validateConfig } from "./config.mjs";
import { rawPath, routeOf } from "./routes.mjs";

/** The middleware's 403: the reason code only, never cached. */
export function forbiddenResponse(code) {
  return new Response(JSON.stringify({ denied_by: "dnsid-edge", reason: code }), {
    status: 403,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-DNSid-Decision": "deny"
    }
  });
}

/**
 * The request the SDK verifies: GET or HEAD with no body, one Host (one of
 * `hosts`, when given), at most one signature, and the URL rebuilt from the
 * Host header with the path and query as received (not re-encoded). Throws
 * when the request is one it won't handle.
 */
export function verifiableRequest(request, hosts) {
  if (!["GET", "HEAD"].includes(request.method)) {
    throw new Error(`method ${request.method} is not supported`);
  }

  const length = request.headers.get("content-length");

  if (request.body !== null || (length !== null && length.trim() !== "0") || request.headers.has("transfer-encoding")) {
    throw new Error("request bodies are not supported");
  }

  const host = request.headers.get("host");

  if (!host || /[/?#\s,]/.test(host)) {
    throw new Error("expected exactly one valid Host header");
  }

  if (hosts && !hosts.includes(host.toLowerCase())) {
    throw new Error(hosts.length ? `host ${host} is not one this deployment serves` : "no host this deployment serves is known (DNSID_ALLOWED_HOSTS, VERCEL_URL, VERCEL_PROJECT_PRODUCTION_URL)");
  }

  // Headers joins repeated fields with ", ": two Signature fields arrive as a
  // dictionary with two members. A signature value (sig=:base64:) has no comma.
  if ((request.headers.get("signature") ?? "").split(",").length > 1) {
    throw new Error("more than one signature");
  }

  const url = new URL(request.url);
  const headers = new Headers(request.headers);

  return new Request(`https://${host}${rawPath(request.url)}${url.search}`, { method: request.method, headers });
}

/**
 * The headers Demo Bank receives in place of the incoming ones: the incoming
 * headers without any X-DNSid-* or x-middleware-* field, plus the verified
 * identity set here.
 */
export function forwardedHeaders(incoming, result, route) {
  const headers = new Headers();

  for (const [name, value] of incoming) {
    if (!/^(x-dnsid-|x-middleware-)/i.test(name)) headers.append(name, value);
  }

  headers.set("X-DNSid-Verified-Domain", result.signer);
  headers.set("X-DNSid-Governance", result.governanceId);
  headers.set("X-DNSid-Route", route);
  return headers;
}

// One structured log line per decision (event: "dnsid.authorization"). Never includes request
// headers (but the platform's request id, x-vercel-id, to find the record again), signature values or key material.
function logDecision(entry) {
  const line = JSON.stringify({ event: "dnsid.authorization", node: process.version, ...entry });
  (entry.decision === "ALLOW" ? console.log : console.warn)(line);
}

/**
 * Creates the middleware.
 *
 * @param {object} options
 * @param {unknown | (() => unknown)} options.config - Raw configuration, or a
 *   function returning it.
 * @param {"vercel" | "local"} [options.target]
 * @param {() => string[]} [options.hosts] - The hosts served (the deployed entry's servedHosts); any other is
 *   refused. Not checked when omitted (the tests and local runners).
 * @param {(config: object) => Promise<Function>} [options.authorizerFactory] - Override for tests.
 */
export function createMiddleware({
  config,
  target = "vercel",
  hosts,
  authorizerFactory = createAuthorizer
} = {}) {
  let validated;
  let authorizerPromise;

  // Validated on first use; a failure (to validate or to build the verifier)
  // is retried on the next request, never cached.
  function getConfig() {
    validated ??= validateConfig(typeof config === "function" ? config() : config, { target });
    return validated;
  }

  function getAuthorizer(validConfig) {
    authorizerPromise ??= Promise.resolve()
      .then(() => authorizerFactory(validConfig))
      .catch(error => {
        authorizerPromise = undefined;
        throw error;
      });

    return authorizerPromise;
  }

  async function verify(request, route) {
    const validConfig = getConfig();
    const authorize = await getAuthorizer(validConfig);
    return authorize(request, route);
  }

  // The whole verification races the deadline. A verification that loses
  // carries on in the background, bounded by the SDK's own budget, and can't
  // change this request's answer.
  async function decideWithinDeadline(request, route) {
    let timer;
    try {
      const deadlineMs = getConfig().requestTimeoutMs;
      const deadline = new Promise(resolve => {
        timer = setTimeout(() => resolve(deny(DENY_CODES.TIMEOUT, { reason: `no decision within ${deadlineMs} ms` })), deadlineMs);
      });
      return await Promise.race([verify(request, route), deadline]);
    } catch (error) {
      return deny(DENY_CODES.INTERNAL, { reason: reasonOf(error) });
    } finally {
      clearTimeout(timer);
    }
  }

  return async function middleware(request) {
    const started = Date.now();
    const route = routeOf(rawPath(request.url));
    const requestId = request.headers.get("x-vercel-id") ?? undefined;

    if (!route) {
      logDecision({ decision: "DENY", code: DENY_CODES.ROUTE_NOT_ALLOWED, requestId });
      return forbiddenResponse(DENY_CODES.ROUTE_NOT_ALLOWED);
    }

    let verifiable;

    try {
      verifiable = verifiableRequest(request, hosts?.());
    } catch (error) {
      logDecision({ decision: "DENY", code: DENY_CODES.REQUEST_UNSUPPORTED, route, reason: reasonOf(error), requestId });
      return forbiddenResponse(DENY_CODES.REQUEST_UNSUPPORTED);
    }

    const result = await decideWithinDeadline(verifiable, route);
    const elapsedMs = Date.now() - started;

    if (result?.decision === "ALLOW") {
      logDecision({ ...result, route, elapsedMs, requestId });
      return next({ request: { headers: forwardedHeaders(request.headers, result, route) } });
    }

    logDecision({ ...result, decision: "DENY", route, elapsedMs, requestId });
    return forbiddenResponse(result?.code ?? DENY_CODES.INTERNAL);
  };
}
