// Vercel Routing Middleware entry: runs on Node.js before the cache on every
// request (no matcher), with the configuration from DNSID_TRUSTED_GOVERNANCE,
// for the hosts this deployment serves only.

import { configFromEnv, servedHosts } from "./src/config.mjs";
import { createMiddleware } from "./src/middleware.mjs";

export const config = { runtime: "nodejs" };

export default createMiddleware({ config: () => configFromEnv(process.env), hosts: () => servedHosts(process.env), target: "vercel" });
