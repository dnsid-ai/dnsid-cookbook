// The Compute entry point of a test-only build (test-builds.mjs): the published program, wrapped. scripts/build.mjs
// defines DNSID_TEST_BUILD as the build's name.
import "../../src/shims/abort.js";
import { enforceExplicitBackends } from "fastly:backend";

import { handleRequest } from "../../src/verifier/handler.js";
import { fastlyEnv } from "../../src/verifier/platform.js";
import { testBuildEnv } from "./test-builds.mjs";

enforceExplicitBackends();

addEventListener("fetch", event => event.respondWith((async () => {
  const { env, mark } = testBuildEnv(DNSID_TEST_BUILD, fastlyEnv(event));
  return mark(await handleRequest(event.request, env));
})()));
