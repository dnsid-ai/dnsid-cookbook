// The verifier's test-only builds (scripts/build.mjs --test-build <name>), each for a separate deployment the
// performance tests use (scripts/test-perf.mjs; ADD-01, ADD-05). Each wraps the published handler from outside
// (test-build-entry.js is their entry point), so the published program carries none of it:
//   full-scan    the log's stream bundle is withheld (answered as the log package's 404), so it scans the log instead;
//   cpu-overrun  200 ms of CPU just before the origin request: past Fastly's 50 ms limit, so Fastly should end the
//                program with its 503 and the origin should never see the request (were the limit not enforced, it would).
import { C2spTlogError } from "@dnsid-ai/log-c2sp-tlog";

import { createVerificationStack } from "../../src/verifier/decide.js";
import { ORIGIN_BACKEND } from "../../src/verifier/limits.js";

export const TEST_BUILDS = Object.freeze(["full-scan", "cpu-overrun"]);

function burnCpu(ms) {
  const until = performance.now() + ms;
  let x = 0;
  while (performance.now() < until) x = (x * 33 + 7) % 1000003;
  return x;
}

/** The evidence transport with every log stream bundle withheld (full-scan); `onWithheld` counts them. */
export function withholdStreamBundles(transport, onWithheld = () => {}) {
  const { fetchBounded } = transport.resourceFetcher;
  const resourceFetcher = {
    ...transport.resourceFetcher,
    fetchBounded(url, ...rest) {
      if (!new URL(url).pathname.startsWith("/streams/")) return fetchBounded(url, ...rest);
      onWithheld();
      return Promise.reject(new C2spTlogError(`stream bundle withheld by the full-scan test build: ${url}`, { status: 404, transient: false }));
    }
  };
  return { ...transport, resourceFetcher };
}

/** The handler's environment for test build `name`, and `mark`, which labels its response. */
export function testBuildEnv(name, env) {
  let withheld = 0;
  const out = { ...env };
  if (name === "full-scan") {
    out.createStack = ({ transport, ...options }) => createVerificationStack({ ...options, transport: withholdStreamBundles(transport, () => withheld++) });
  }
  if (name === "cpu-overrun") {
    out.platform = {
      ...env.platform,
      fetch(url, init) {
        if (init?.backend === ORIGIN_BACKEND) burnCpu(200);
        return env.platform.fetch(url, init);
      }
    };
  }
  const mark = response => {
    const headers = new Headers(response.headers);
    headers.set("x-dnsid-test-build", name);
    if (withheld) headers.set("x-dnsid-stream-bundle", "withheld");
    return new Response(response.body, { status: response.status, headers });
  };
  return { env: out, mark };
}
