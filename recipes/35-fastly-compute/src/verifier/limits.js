// The verifier's fixed limits. Changing one is a code change, reviewed like any other.

/** Time for one request's verification (ms), checked again after every blocking host call and before the origin. */
export const VERIFICATION_BUDGET_MS = 2500;

/** RFC 9421 `created` window (s) and the clock skew allowed in either direction (s). */
export const SIGNATURE_MAX_AGE_S = 300;
export const SIGNATURE_CLOCK_SKEW_S = 30;

/** Lifecycle evidence may be this old (ms), and at most this far in the future (ms). */
export const EVIDENCE_MAX_AGE_MS = 300_000;
export const EVIDENCE_FUTURE_SKEW_MS = 5_000;

/** Backend requests one verification may make (Fastly allows 32 per execution on paid accounts; one is the origin's). */
export const MAX_BACKEND_REQUESTS = 24;

/** Dynamic backends one request may register (the ek, ku, su and log hosts). */
export const MAX_DYNAMIC_BACKENDS = 4;

/** Response size caps (bytes): JSON documents and DoH answers, each log response, and everything in one request. */
export const MAX_JSON_BYTES = 1024 * 1024;
export const MAX_LOG_RESPONSE_BYTES = 2 * 1024 * 1024;
export const MAX_TOTAL_BYTES = 8 * 1024 * 1024;

/** The lifetime the JSON fetcher reports as `tlsCert.notAfter` (s): a cache bound for the SDK, not a certificate. */
export const JSON_CERT_LIFETIME_S = 300;

/** Timeouts for every backend the verifier uses (ms). The static ones are set to the same values in Terraform. */
export const BACKEND_TIMEOUTS = Object.freeze({ connectTimeout: 1000, firstByteTimeout: 2000, betweenBytesTimeout: 1000 });

/** The only logs lifecycle evidence is read from: DNSid's production and partners logs (decision D-06). */
export const ALLOWED_LOG_HOSTS = Object.freeze(["log.dnsid.ai", "log.partners.dnsid.ai"]);

/** The DNS-over-HTTPS resolver (a static backend named `doh`). */
export const DOH_URL = "https://cloudflare-dns.com/dns-query";
export const DOH_BACKEND = "doh";

/** The origin (a static backend named `origin`). */
export const ORIGIN_BACKEND = "origin";

/** Names of the stores linked to both services. */
export const CONFIG_STORE = "dnsid_edge_config";
export { ORIGIN_SECRET_HEADER, ORIGIN_SECRET_KEY, SECRET_STORE } from "../shared/origin-contract.js";

/**
 * The longest one verification may hold the Ed25519 hooks (ms), counted from when it takes them: twice the budget, well
 * inside Fastly's own limit on a request (60 s on trial accounts, 2 minutes otherwise). A pass still running then is
 * abandoned (its request was refused at its deadline) and the hooks go to the next verification (prewarm.js).
 */
export const HOOK_HOLD_LIMIT_MS = 2 * VERIFICATION_BUDGET_MS;
