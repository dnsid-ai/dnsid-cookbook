// The deployment's prerequisite check (verifying dynamic backends and non-trial backend limits), run by scripts/deploy.sh once the service
// answers. It needs no DNSid identity and no trust policy, so its answer doesn't depend on either:
//   dynamic backends  one fetch of DNSid's partners-log checkpoint through the evidence transport: an address resolved
//                     over DNS over HTTPS, checked, and a dynamic backend bound to it;
//   backend requests  then DNS-over-HTTPS queries until the execution has made SELF_CHECK_REQUESTS backend requests,
//                     more than a trial account's 10 per execution.
// Each part is "ok", "unavailable" or "limited" (the prerequisite is confirmed missing) or "failed" (inconclusive:
// anything else). It answers only a request carrying the deployment's evidence token (the one Demo Bank's test records
// are read with, which deploy.sh wrote to the Secret Store); any other request for the path is refused as `no_route`,
// like any unprotected path.
import { describe, isDenial } from "./errors.js";
import { DOH_BACKEND, DOH_URL } from "./limits.js";

export const SELF_CHECK_PATH = "/__dnsid/selfcheck";
export const SELF_CHECK_TOKEN_HEADER = "x-dnsid-selfcheck-token";
export { EVIDENCE_TOKEN_KEY as SELF_CHECK_TOKEN_KEY } from "../shared/origin-contract.js";
/** Backend requests the check makes in all: more than a trial account allows (10), within the verifier's own 24. */
export const SELF_CHECK_REQUESTS = 12;
const PROBE_URL = "https://log.partners.dnsid.ai/checkpoint";

const encoder = new TextEncoder();

/** Compares two strings in time that depends only on their lengths. */
function constantTimeEqual(a, b) {
  const x = encoder.encode(String(a));
  const y = encoder.encode(String(b));
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

const isLimit = error => /limit/i.test(String(error?.message ?? error)) && /request|backend/i.test(String(error?.message ?? error));

/** Whether the request carries this deployment's evidence token. A missing token disables the check. */
export async function selfCheckAllowed(request, readToken) {
  const presented = request.headers.get(SELF_CHECK_TOKEN_HEADER);
  if (presented === null) return false;
  let token;
  try {
    token = await readToken();
  } catch {
    return false;
  }
  return Boolean(token) && token.length >= 32 && constantTimeEqual(presented, token);
}

export async function runSelfCheck({ transport, budget, platform }) {
  const out = { dynamic_backends: "failed", backend_requests: "failed", made: 0, needed: SELF_CHECK_REQUESTS, detail: [] };
  try {
    await transport.resourceFetcher.fetchBounded(PROBE_URL, 4096, { timeoutMs: budget.remaining() });
    out.dynamic_backends = "ok";
  } catch (error) {
    const reason = isDenial(error) ? error.reason : "internal_error";
    out.dynamic_backends = reason === "backend_unavailable" ? "unavailable" : reason === "backend_request_limit" ? "limited" : "failed";
    out.detail.push(`dynamic backend: ${reason}: ${describe(error)}`);
  }
  out.made = transport.counters.backendRequests;
  if (out.dynamic_backends === "limited") {
    out.backend_requests = "limited";
  } else {
    try {
      for (let i = 0; out.made < SELF_CHECK_REQUESTS; i++) {
        budget.check("during the self-check");
        const url = `${DOH_URL}?name=selfcheck-${i}.dnsid-edge.invalid&type=A`;
        const res = await budget.race(platform.fetch(url, {
          method: "GET", headers: { accept: "application/dns-json" }, backend: DOH_BACKEND, cacheOverride: new platform.CacheOverride("pass")
        }));
        out.made++;
        await res.arrayBuffer().catch(() => {});
        if (res.status !== 200) throw new Error(`DNS over HTTPS answered ${res.status}`);
      }
      out.backend_requests = "ok";
    } catch (error) {
      out.backend_requests = isLimit(error) ? "limited" : "failed";
      out.detail.push(`backend request ${out.made + 1}: ${describe(error)}`);
    }
  }
  const parts = [out.dynamic_backends, out.backend_requests];
  out.result = parts.every(p => p === "ok") ? "pass" : parts.some(p => p === "unavailable" || p === "limited") ? "fail" : "inconclusive";
  out.elapsed_ms = Math.round(budget.elapsed());
  return out;
}
