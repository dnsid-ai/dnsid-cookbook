// Demo Bank: the sample API behind the verifier, with synthetic data only. It makes its own decisions after the edge's:
//   - it answers only requests carrying the origin secret (constant-time comparison); everything else is its own 403;
//   - it trusts X-DNSid-Verified-Domain only with the secret, and authorizes by ownership (decision D-17): each verified
//     agent domain owns one synthetic account, acct-<first 12 hex of SHA-256(lowercased domain)>, and no other.
// It records two kinds of event per X-Test-Id: ingress (every request that reaches it) and protected access (every
// response that served account or internal data). The live tests read them back through /__evidence, which needs the
// deployment's evidence token and serves only those records. A record that can't be written is never silently lost:
// the request is answered 503 `evidence_unavailable` instead of being served or refused unrecorded.

import { EVIDENCE_TOKEN_KEY, GOVERNANCE_HEADER, ORIGIN_SECRET_HEADER, ORIGIN_SECRET_KEY, VERIFIED_DOMAIN_HEADER } from "../shared/origin-contract.js";

const TEST_ID = /^[A-Za-z0-9._-]{1,80}$/;
const ACCOUNT_ID = /^acct-[0-9a-f]{12}$/;

const encoder = new TextEncoder();

export async function sha256Hex(text) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text)));
  return Array.from(digest, b => b.toString(16).padStart(2, "0")).join("");
}

/** Compares two strings in time that depends only on their lengths. */
export function constantTimeEqual(a, b) {
  const x = encoder.encode(String(a ?? ""));
  const y = encoder.encode(String(b ?? ""));
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

/** The synthetic account a verified agent domain owns. Nothing is stored: the data derives from the hash. */
export async function accountFor(domain) {
  const hex = await sha256Hex(String(domain).toLowerCase());
  const word = i => Number.parseInt(hex.slice(i, i + 8), 16);
  const id = `acct-${hex.slice(0, 12)}`;
  const balanceCents = 100_000 + (word(12) % 9_900_000);
  const merchants = ["Northwind Supplies", "Contoso Travel", "Fabrikam Energy", "Tailspin Freight", "Litware Cloud"];
  const transactions = Array.from({ length: 3 }, (_, i) => ({
    id: `txn-${hex.slice(20 + i * 8, 28 + i * 8)}`,
    description: merchants[word(20 + i * 8) % merchants.length],
    amount: -((word(44 + i * 4) % 50_000) + 500) / 100,
    currency: "USD"
  }));
  return {
    account_id: id,
    owner: String(domain).toLowerCase(),
    currency: "USD",
    balance: balanceCents / 100,
    transactions,
    synthetic: true
  };
}

function json(status, body, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "private, no-store", ...extra }
  });
}

/**
 * @param {Request} request
 * @param {object} env
 * @param {() => Promise<string|null>} env.readSecret   reads a secret by key ("origin_secret", "evidence_token")
 * @param {{ record(kind: string, testId: string, value: object): Promise<void>, read(kind: string, testId: string): Promise<object|null> }} env.events
 * @param {(line: object) => void} [env.log]
 * @param {string} [env.serviceVersion] Demo Bank's Fastly service version (FASTLY_SERVICE_VERSION), said in
 *   X-Demo-Bank-Service-Version so an update's checks can tell which version answered
 */
export async function handleBankRequest(request, env) {
  const response = await respond(request, env);
  if (env.serviceVersion) response.headers.set("x-demo-bank-service-version", env.serviceVersion);
  return response;
}

async function respond(request, env) {
  const log = env.log ?? (line => console.log(JSON.stringify(line)));
  const url = new URL(request.url);
  const testIdHeader = request.headers.get("x-test-id");
  const testId = testIdHeader && TEST_ID.test(testIdHeader) ? testIdHeader : undefined;

  if (url.pathname === "/__evidence") return evidence(request, url, env);

  const presented = request.headers.get(ORIGIN_SECRET_HEADER);
  const secret = await env.readSecret(ORIGIN_SECRET_KEY);
  const secretValid = Boolean(secret) && presented !== null && constantTimeEqual(presented, secret);
  const authorization = request.headers.get("authorization");
  const verifiedDomain = secretValid ? request.headers.get(VERIFIED_DOMAIN_HEADER) : null;
  const seen = {
    test_id: testId ?? null,
    verified_domain: verifiedDomain,
    governance: secretValid ? request.headers.get(GOVERNANCE_HEADER) : null,
    authorization_received: authorization !== null,
    authorization_sha256: authorization !== null ? await sha256Hex(authorization) : null,
    content_length: request.headers.get("content-length"),
    transfer_encoding: request.headers.get("transfer-encoding")
  };

  const decide = async () => {
    if (!secretValid) return { status: 403, reason: presented === null ? "origin_secret_missing" : "origin_secret_invalid" };
    if (request.method !== "GET" && request.method !== "HEAD") return { status: 403, reason: "method_not_allowed" };
    if (!verifiedDomain) return { status: 403, reason: "no_verified_identity" };
    const own = await accountFor(verifiedDomain);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    if (path === "/accounts") return { status: 200, body: { accounts: [own] }, account: own.account_id };
    const match = /^\/accounts\/([^/]+)$/.exec(path);
    if (match) {
      if (ACCOUNT_ID.test(match[1]) && match[1] === own.account_id) return { status: 200, body: own, account: own.account_id };
      return { status: 403, reason: "account_not_authorized" };
    }
    if (path === "/internal" || path.startsWith("/internal/")) {
      return { status: 200, body: { report: "Synthetic internal report", accounts_open: 1, synthetic: true }, account: "internal" };
    }
    return { status: 404, reason: "not_found" };
  };

  const outcome = await decide();
  const ingress = {
    at: new Date().toISOString(), method: request.method, path: url.pathname, query: url.search, secret_valid: secretValid,
    decision: outcome.status === 200 ? "serve" : "refuse", status: outcome.status, reason: outcome.reason ?? null, ...seen
  };
  log({ event: "demo-bank-ingress", ...ingress });
  if (testId && !(await recorded(env, "ingress", testId, ingress, log))) return evidenceUnavailable(seen);

  if (outcome.status !== 200) {
    return json(outcome.status, { denied_by: "demo-bank", reason: outcome.reason, seen });
  }
  const access = { at: ingress.at, path: url.pathname, account_id: outcome.account, verified_domain: verifiedDomain, test_id: testId ?? null };
  log({ event: "demo-bank-protected-access", ...access });
  if (testId && !(await recorded(env, "access", testId, access, log))) return evidenceUnavailable(seen);
  return json(200, { ...outcome.body, seen });
}

async function recorded(env, kind, testId, value, log) {
  try {
    await env.events.record(kind, testId, value);
    return true;
  } catch (error) {
    log({ event: "demo-bank-evidence-failed", kind, test_id: testId, error: String(error?.message ?? error) });
    return false;
  }
}

const evidenceUnavailable = seen => json(503, { denied_by: "demo-bank", reason: "evidence_unavailable", seen });

async function evidence(request, url, env) {
  const token = await env.readSecret(EVIDENCE_TOKEN_KEY);
  const presented = request.headers.get("x-evidence-token");
  if (!token || presented === null || !constantTimeEqual(presented, token)) {
    return json(403, { denied_by: "demo-bank", reason: "evidence_token_invalid" });
  }
  const testId = url.searchParams.get("test_id");
  if (!testId || !TEST_ID.test(testId)) return json(400, { reason: "test_id_required" });
  try {
    return json(200, {
      test_id: testId,
      ingress: await env.events.read("ingress", testId),
      access: await env.events.read("access", testId)
    });
  } catch {
    // An unreadable store is no evidence, not "no record".
    return json(503, { reason: "evidence_unavailable" });
  }
}
