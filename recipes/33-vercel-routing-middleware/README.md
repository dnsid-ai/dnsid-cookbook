# Recipe 33 — DNSid in Vercel Routing Middleware

> Refuse signed agent requests before Vercel's cache and your API unless the agent's DNSid identity, governance, and lifecycle verify.

**Spec version:** `dnsid-draft-01`

**Status:** Deploy-only. Run `make verify` without a Vercel account. Testing the hosted middleware requires a deployment.

**Standards used:** RFC 9421 (HTTP Message Signatures), RFC 7517 (JWK sets), RFC 7638 (key thumbprints), C2SP tlog (transparency log)

**Estimated time:** ~10 minutes for the hosted walkthrough once you have an agent and Vercel access.

---

## What you'll build

Protect a bank API with Vercel Routing Middleware. An unsigned request stops before the cache. A trusted agent can list its own account. Ask for the treasury account with the same identity and **Demo Bank** refuses it.

The middleware runs on Node.js. It verifies the request and the agent's identity. Demo Bank decides which account that identity may read.

```mermaid
flowchart LR
    A[Signed Agent] -->|HTTPS + RFC 9421| M[Vercel Routing Middleware]
    M -->|Any check fails| D[403 dnsid-edge]
    M -->|Verified headers| B[Demo Bank API]
```

## Why this matters

A valid signature tells you which key signed a request. DNSid checks that the agent's domain publishes that key, that its accountable organization is trusted for this route, and that the identity is still active. Your API can use the verified domain to make its own access decision.

This example accepts bodyless `GET` and `HEAD` requests. The same signed request can succeed again within the default 300-second window. A payment or other write would need separate replay protection.

## Prerequisites

### Local tests

- Node.js 24.x (`>= 24.22.1`), npm, `make`, bash, `curl`, and OpenSSL (for local unit tests).
- A clone of this cookbook.

### Optional hosted walkthrough

- A Vercel account (Vercel's Hobby plan is personal/non-commercial only; use an eligible paid plan for commercial use). The deployment driver uses the Vercel CLI pinned in `package.json`.
- For an allowed live request: a DNSid agent and its private key file (for example, issued under the Partner Preview sandbox governance `dnsid-sandbox.io`). Deploying and testing unsigned/malformed refusals requires no agent.

The `@dnsid-ai/*` SDK packages are pinned to `0.37.0` in `package.json` and `package-lock.json`.

## Concepts

- **DNSid identity** — a domain with a signed `_dnsid` DNS TXT record (`v=...; ku=...; su=...`), published public keys (a JWKS, [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517)), a registry status document, and transparency-log lifecycle evidence checked together by the verifier.
- **Governance ID** — the organization accountable for an agent, carried in its verified DNSid record. Your trust list (`DNSID_TRUSTED_GOVERNANCE`) lists the governance IDs allowed to reach protected routes.
- **RFC 9421 request signature** — detached `Signature` and `Signature-Input` headers covering `@method`, `@authority`, and `@target-uri` with a `created` timestamp (300 s window by default) and `keyid` naming the agent domain and key.
- **C2SP transparency-log freshness** — verifiable log proofs confirming the agent is `ACTIVE` (not `REVOKED` or `RETIRED`), checked on every request and required to be no older than 300 s.
- **Vercel Routing Middleware** — Node.js middleware (`middleware.js`) that runs ahead of Vercel's cache and Functions on every route, allowing outbound DNS and HTTPS verification lookups.

## Running system

| Process | Where | Role |
|---|---|---|
| Routing Middleware | `middleware.js` → `src/middleware.mjs`, Vercel Node.js 24.x runtime | Verifies route, request shape, RFC 9421 signature, DNSid identity, governance, revocation, and freshness; returns 403 or continues |
| Demo Bank API | `api/*.js` → `demo-bank/bank.mjs`, Vercel Functions in the same project | Sample API with synthetic accounts; enforces per-account entitlement (`NOT_ENTITLED`) on top of verified headers |
| DNSid infrastructure | Agent DNS, JWKS, status hosts, and DNSid-managed transparency logs | Answers the middleware's verification lookups via the SDK's default guarded transports |

## Step 1 — Identify the protected routes

[`src/routes.mjs`](src/routes.mjs) defines the exact canonical paths Demo Bank serves, shared between the middleware and the origin functions:

```js
export const ROUTES = Object.freeze([
  { name: "accounts", pattern: /^\/api\/accounts$/ },
  { name: "account", pattern: /^\/api\/accounts\/acct-(?:[0-9a-f]{12}|treasury)$/ },
  { name: "internal", pattern: /^\/api\/internal$/ }
]);
```

Paths are matched byte-for-byte without decoding or collapsing slashes; anything outside this list is refused with `403 ROUTE_NOT_ALLOWED` before any lookup. `/api/internal` trusts only a reserved governance ID (`restricted.dnsid-edge.invalid`) that nobody can register, demonstrating per-route policy rejection for an otherwise valid agent.

## Step 2 — Trace a request through Routing Middleware

[`middleware.js`](middleware.js) runs on Node.js with no `matcher` so no route can bypass verification:

```js
import { configFromEnv, servedHosts } from "./src/config.mjs";
import { createMiddleware } from "./src/middleware.mjs";

export const config = { runtime: "nodejs" };

export default createMiddleware({
  config: () => configFromEnv(process.env),
  hosts: () => servedHosts(process.env),
  target: "vercel"
});
```

[`src/middleware.mjs`](src/middleware.mjs) validates route and request shape (GET/HEAD only, no body, single `Host`, at most one signature), then runs [`src/authorize.mjs`](src/authorize.mjs) under a 5,000 ms deadline using `@dnsid-ai/sdk` `0.37.0`: signature check (`HttpSignaturesProfile`), identity and trust policy (`createNodeIdentityVerifier`), route governance check, `verifyNonRevocation()`, and freshness check.

Any refusal returns `403 Forbidden` with `Cache-Control: no-store`, `X-DNSid-Decision: deny`, and `{"denied_by":"dnsid-edge","reason":"..."}`. An allowed request strips caller-supplied `X-DNSid-*` and `x-middleware-*` headers and forwards `X-DNSid-Verified-Domain`, `X-DNSid-Governance`, and `X-DNSid-Route`.

## Step 3 — Keep application authorization in the origin

[`demo-bank/bank.mjs`](demo-bank/bank.mjs) accepts requests only when `X-DNSid-Verified-Domain` and matching `X-DNSid-Route` headers are present, then derives one synthetic account per verified agent domain (`acct-<sha256-prefix>`). Requesting `acct-treasury` or another agent's account returns `403 {"denied_by":"demo-bank","reason":"NOT_ENTITLED"}`.

The key decision in `demo-bank/bank.mjs` happens **after** middleware verification.

```js
const id = rawPath(request.url).split("/")[3];
const entitled = route !== "account" || id === own.id;

console.log(JSON.stringify({ event: "demo-bank", route, agent, entitled }));

if (!entitled) {
  return respond(request, 403, { denied_by: "demo-bank", reason: "NOT_ENTITLED" });
}
```

## Run it

From `recipes/33-vercel-routing-middleware/`, start with the local checks. The first run installs locked npm dependencies. The tests use real signatures with fixtures and a stand-in Vercel CLI.

```bash
make verify
```

## Verify

### Check the local results

Look for these passing cases (timings omitted) and `ℹ fail 0` in the summary.

```text
✔ EDGE-01 (unit): ACTIVE identity from a trusted governance ID with fresh evidence is allowed
✔ EDGE-05 (unit): a non-ACTIVE logged state is denied
✔ EDGE-06 (unit): missing, stale or future lifecycle evidence is denied
```

`make verify` runs `make test`. It covers request handling, Demo Bank authorization and the deployment driver. It does not start DNSid Local or contact Vercel. You can stop here.

### Optional — Deploy and check an unsigned request

Replace the quoted placeholders throughout. Use the governance ID responsible for the agent you intend to test. Check the active Vercel team before creating a project.

```bash
./node_modules/.bin/vercel login
export DNSID_TRUSTED_GOVERNANCE='<your-governance-id>'
node infra/vercel.mjs check
```

Review the settings, then deploy. The script defaults to `dnsid-sandbox.io` if you omit the trust list. This trusts the entire sandbox organization. It checks middleware refusals in the candidate's decision logs before promoting it to production and checking again.

```bash
scripts/deploy.sh
curl -i "$(node -p 'require("./.deploy/deploy.json").endpoint')/api/accounts"
```

Expect `403`, `X-DNSid-Decision: deny` and `SIGNATURE_INVALID`. If you see a Vercel login page instead, check Deployment Protection before interpreting the result. The script can use a temporary bypass for its own probes.

### Try a signed read

Use the domain registered for your agent and the path to its corresponding private key. The test signs locally. For the full suite, use a second active identity trusted by this deployment. Its published keys must exclude the first agent's signing key ID.

```bash
export DNSID_AGENT_ID='<agent-domain>' DNSID_AGENT_KEY_FILE='<path-to-key>'
MODE=allow scripts/test-live.sh
OTHER_AGENT_ID='<second-agent-domain>' MODE=live scripts/test-live.sh
```

| Request | Expected response | Decision made by |
|---|---|---|
| Unsigned `GET /api/accounts` | `403 SIGNATURE_INVALID` | Middleware |
| Trusted signed `GET /api/accounts` | `200` with the agent's single synthetic account | Demo Bank |
| Same agent signs `GET /api/accounts/acct-treasury` | `403 NOT_ENTITLED` | Demo Bank |

A `403` alone cannot tell you who refused a request. Look at `denied_by` in the body (`dnsid-edge` or `demo-bank`). Exit code 3 from the live script means the cases passed but their decision records were missing or incomplete.

### Status and security limitations

- **Earlier live Vercel runs (not yet re-run on this cookbook revision):** On pre-cookbook builds (including `deec2a6026b8` for the November 30 staged run), the project was deployed from nothing, verified across 23 live security cases, tested for allow-then-revoke-then-refuse without redeploy (2026-11-22), and verified live for staged first deploy, `--update` adding/removing settings, rejected candidate cleanup, and automatic production rollback (2026-11-30). Those live Vercel runs have not been repeated on this revision.
- **Not yet tested live:** Log-only revocation with a stale ACTIVE registry status against hosted DNSid; failed promotion and rollback-check-failure paths (covered offline by the stand-in CLI tests in `tests/unit/deploy-driver.test.mjs`).
- **Known limitations:** No shared replay nonce store (replays within the 300 s signature window are accepted); C2SP checkpoints are cached in memory per instance (production needs durable storage); DNSSEC mode defaults to `auto` because bundled resolvers report `UNKNOWN`; GET/HEAD without request bodies only; Next.js apps and external origins behind rewrites are outside this recipe's scope. See [docs/security-model.md](docs/security-model.md) for the complete verification order and limitations.

## What to try next

### Change the trust list

Keep an active readiness agent that both policies trust. Preview the change, review it, then apply it. A failed production check triggers a rollback attempt.

```bash
export DNSID_TRUSTED_GOVERNANCE='<updated-governance-ids>'
scripts/deploy.sh --update --dry-run
scripts/deploy.sh --update
```

Leave `DNSID_ALLOWED_HOSTS` unset for this workflow. It replaces the deployment's generated host list. Even setting a custom-domain-only list in the Vercel project would exclude the candidate's `*.vercel.app` address and prevent staged checks.

### Check revocation

Use a disposable agent. Run the first command with its credentials, have its owner revoke the identity, then run the second command with the same credentials. Expect `403 NOT_ACTIVE` without a redeploy.

```bash
DNSID_AGENT_ID='<disposable-domain>' DNSID_AGENT_KEY_FILE='<disposable-key-file>' MODE=allow scripts/test-live.sh
```

```bash
DNSID_AGENT_ID='<disposable-domain>' DNSID_AGENT_KEY_FILE='<disposable-key-file>' MODE=revoked scripts/test-live.sh
```

### Related recipes

- [Recipe 32](../32-cloudflare-workers/) — DNSid ingress and egress on Cloudflare Workers.
- [Recipe 6b](../06b-go-http-stripe/) — server-side RFC 9421 verification without an edge layer.

## Clean up

For local tests, `make clean` leaves Vercel and the deployment records untouched.
If you deployed, keep the same account, `STATE_DIR` and `DEPLOY_OUT` used for deployment.
Preview the resources first.

```bash
scripts/teardown.sh --dry-run
```

After confirming the preview lists only the project you want to remove, run the teardown.

```bash
scripts/teardown.sh
```

## Glossary

- **C2SP tlog** — a verifiable transparency-log format using signed checkpoints and witness cosignatures so a verifier can confirm an agent's lifecycle state has not been concealed.
- **Fluid compute** — Vercel's Node.js runtime model where warm instances serve concurrent requests, allowing the middleware's identity verifier cache to be reused across calls.
- **RFC 7638 thumbprint** — canonical SHA-256 hash of a JWK public key, used when pinning an organization's signing key.
