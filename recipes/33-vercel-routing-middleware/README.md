# Recipe 33 — DNSid in Vercel Routing Middleware

> Refuse signed agent requests before Vercel's cache and your API unless the agent's DNSid identity, governance, and lifecycle verify.

**Spec version:** `dnsid-draft-01`

**Status:** deploy-only (Vercel account required; no DNSid Local harness — `make verify` runs the offline fixture/stand-in unit suite via `make test`)

**Standards used:** RFC 9421 (HTTP Message Signatures), RFC 7517 (JWK sets), RFC 7638 (key thumbprints), C2SP tlog (transparency log)

**Estimated time:** ~10 minutes

---

## What you'll build

A Vercel project with two parts. **Routing Middleware** (`middleware.js`, running on Node.js) intercepts every request before Vercel's cache and verifies the caller as a DNSid agent: its RFC 9421 HTTP signature, its `_dnsid` DNS binding and published keys, its accountable organization (governance ID) against your route trust list, its non-revocation in the transparency log, and evidence freshness. Any failure returns `403` from the middleware and never reaches the origin. **Demo Bank** (`api/*.js` → `demo-bank/bank.mjs`) is a sample API in the same Vercel project that keeps its own account-level authorization on top of the verified identity headers.

```mermaid
flowchart LR
    A[Signed Agent] -->|HTTPS + RFC 9421| M[Vercel Routing Middleware]
    M -->|Any check fails| D[403 dnsid-edge]
    M -->|Verified headers| B[Demo Bank API]
```

## Why this matters

Vercel's built-in bot controls identify known bot operators from a platform directory; they do not verify which organization is accountable for an individual agent against your own trust policy or check whether that agent was revoked minutes ago. DNSid composes with RFC 9421 HTTP Message Signatures to bind a request's signing key to a domain, a governance organization, and a public transparency log. After this recipe, your Vercel edge refuses untrusted and revoked agents before cache or origin without per-agent API keys, partner onboarding calls, or redeploys on revocation, while your API keeps control of application authorization.

## Prerequisites

- Node.js 24.x (`>= 24.22.1`), npm, `make`, bash, `curl`, and OpenSSL (for local unit tests).
- A Vercel account (Vercel's Hobby plan is personal/non-commercial only; use an eligible paid plan for commercial use). The deployment driver uses the Vercel CLI pinned in `package.json`.
- A clone of this cookbook.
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

## Step 1 — Enforce canonical routes

[`src/routes.mjs`](src/routes.mjs) defines the exact canonical paths Demo Bank serves, shared between the middleware and the origin functions:

```js
export const ROUTES = Object.freeze([
  { name: "accounts", pattern: /^\/api\/accounts$/ },
  { name: "account", pattern: /^\/api\/accounts\/acct-(?:[0-9a-f]{12}|treasury)$/ },
  { name: "internal", pattern: /^\/api\/internal$/ }
]);
```

Paths are matched byte-for-byte without decoding or collapsing slashes; anything outside this list is refused with `403 ROUTE_NOT_ALLOWED` before any lookup. `/api/internal` trusts only a reserved governance ID (`restricted.dnsid-edge.invalid`) that nobody can register, demonstrating per-route policy rejection for an otherwise valid agent.

## Step 2 — Verify every request in Routing Middleware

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

## Run it

Log in to Vercel once (the active team is where the project will be created):

```bash
npm ci --no-audit --no-fund
./node_modules/.bin/vercel login
```

Deploy a new project (set `DNSID_TRUSTED_GOVERNANCE` to your organization's governance IDs; if unset, `deploy.sh` defaults to `dnsid-sandbox.io` and prints a notice):

```bash
DNSID_TRUSTED_GOVERNANCE=<your-governance-id> scripts/deploy.sh
```

`scripts/deploy.sh` deploys without the production address first (`--skip-domain`), verifies the middleware's unsigned refusal in that deployment's own decision records (behind Deployment Protection via a temporary bypass secret), and promotes to the production address only after those checks pass.

To update trust settings in place with staged verification and automatic rollback:

```bash
DNSID_TRUSTED_GOVERNANCE=<updated-governance-ids> DNSID_AGENT_ID=<agent> DNSID_AGENT_KEY_FILE=<key-file> scripts/deploy.sh --update
```

To tear down the project and preserve decision logs in `.deploy/`:

```bash
scripts/teardown.sh
```

`make clean` leaves Vercel resources and deployment state intact. Preview removal with
`scripts/teardown.sh --dry-run`. Use the same state directory for preview and teardown.

## Verify

### Offline unit tests (no Vercel account required)

```bash
make test
```

This deploy-only recipe has no DNSid Local harness, so `make verify` delegates to `make test` and runs the offline fixture/stand-in unit suite under `tests/unit/` using real Ed25519 signatures and `@dnsid-ai/sdk` `0.37.0` verification: route canonicalization, signature tampering, verifier assurance/mutation tests, outbound SSRF transport guards, revocation/freshness rules, config/settings validation, Demo Bank authorization, deploy/update/rollback driver stand-in CLI tests, ownership checks, decision-record correlation, and live-suite oracles.

### Live verification against your deployment

Confirm an unsigned request is refused:

```bash
curl -i "$(node -p 'require("./.deploy/deploy.json").endpoint')/api/accounts"
```

Run an allowed signed request or the full live suite:

```bash
DNSID_AGENT_ID=<agent-domain> DNSID_AGENT_KEY_FILE=<key-file> MODE=allow scripts/test-live.sh
DNSID_AGENT_ID=<agent-domain> DNSID_AGENT_KEY_FILE=<key-file> OTHER_AGENT_ID=<second-agent-domain> scripts/test-live.sh
```

### Status and security limitations

- **Earlier live Vercel runs (not yet re-run on this cookbook revision):** On pre-cookbook builds (including `deec2a6026b8` for the November 30 staged run), the project was deployed from nothing, verified across 23 live security cases, tested for allow-then-revoke-then-refuse without redeploy (2026-11-22), and verified live for staged first deploy, `--update` adding/removing settings, rejected candidate cleanup, and automatic production rollback (2026-11-30). Those live Vercel runs have not been repeated on this revision.
- **Not yet tested live:** Log-only revocation with a stale ACTIVE registry status against hosted DNSid; failed promotion and rollback-check-failure paths (covered offline by the stand-in CLI tests in `tests/unit/deploy-driver.test.mjs` and `tests/unit/ownership.test.mjs`).
- **Known limitations:** No shared replay nonce store (replays within the 300 s signature window are accepted); C2SP checkpoints are cached in memory per instance (production needs durable storage); DNSSEC mode defaults to `auto` because bundled resolvers report `UNKNOWN`; GET/HEAD without request bodies only; Next.js apps and external origins behind rewrites are outside this recipe's scope. See [docs/security-model.md](docs/security-model.md) for the complete verification order and limitations.

## What to try next

- To check revocation, first confirm `MODE=allow` succeeds with a disposable agent. After its owner revokes it, repeat the request using that same agent and key. Expect `403 NOT_ACTIVE` without a redeploy.

  ```bash
  DNSID_AGENT_ID="$DISPOSABLE_AGENT_ID" DNSID_AGENT_KEY_FILE="$DISPOSABLE_KEY_FILE" MODE=revoked scripts/test-live.sh
  ```
- [Recipe 32](../32-cloudflare-workers/) — DNSid ingress and egress on Cloudflare Workers.
- [Recipe 6b](../06b-go-http-stripe/) — server-side RFC 9421 verification without an edge layer.

## Glossary

- **C2SP tlog** — a verifiable transparency-log format using signed checkpoints and witness cosignatures so a verifier can confirm an agent's lifecycle state has not been concealed.
- **Fluid compute** — Vercel's Node.js runtime model where warm instances serve concurrent requests, allowing the middleware's identity verifier cache to be reused across calls.
- **RFC 7638 thumbprint** — canonical SHA-256 hash of a JWK public key, used when pinning an organization's signing key.
