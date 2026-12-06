// Build-time alias for @dnsid-ai/transport, which is Node-only (undici, node:dns, node:tls). The log package imports it
// for its default fetcher; this verifier always injects its own resource fetcher and JSON fetcher, so nothing here
// runs. Every export throws, so a code path that reached for the Node transport would fail closed.
function unavailable() {
  throw new Error("@dnsid-ai/transport is not available on Fastly Compute; the verifier injects its own fetchers");
}

export const createSsrfSafeFetch = unavailable;
export const createSsrfSafeJsonFetcher = unavailable;
export const createDefaultJsonFetcher = unavailable;
export const isUnsafeIp = unavailable;
export default { createSsrfSafeFetch, createSsrfSafeJsonFetcher, createDefaultJsonFetcher, isUnsafeIp };
