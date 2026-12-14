# Recipe 35 — DNSid verification at the Fastly edge (Compute)

> Verify every signed agent request at the Fastly edge, before the cache or the origin, and refuse the rest with a 403.

**Spec version:** `dnsid-draft-01`

**Status:** Deploy-only. Run the handler tests locally without a Fastly account. Hosted verification requires a non-trial account with dynamic backends.

**Standards used:** RFC 9421 (HTTP Message Signatures), RFC 7517 (JSON Web Keys), RFC 7638 (key thumbprints), C2SP tlog (transparency log), DNS over HTTPS (DoH)

**Estimated time:** ~2 minutes to deploy once dynamic backends are enabled on your Fastly account

---

> [!IMPORTANT]
> **Check CPU feasibility before planning a rollout.** A pre-cookbook sandbox run measured **406–417 ms** of CPU per allowed verification against a documented **50 ms** budget. That account served the requests. Operation under an enforced 50 ms cap remains unverified.
>
> **The deployment path has changed.** The last hosted test used the previous activation path. The current first deployment, API activation, staged updates and rollback have offline coverage only. See [validation limits](#status-and-security-limitations).

## What you'll build

Deploy two Fastly Compute services. The first verifies an agent before forwarding `GET /accounts`. The second, **Demo Bank**, requires a secret from the verifier before serving the agent's synthetic account. An unsigned request stops at the first service. A direct request to the second also fails.

```mermaid
flowchart LR
    A[Signed Agent] -->|HTTPS + RFC 9421| V[Fastly Compute Verifier]
    V -->|DoH + validated dynamic backends| DNS[DNSid DNS, JWKS, Status, C2SP Log]
    V -->|Any check fails| D[403 dnsid-edge]
    V -->|X-DNSid-* + origin secret| B[Demo Bank Compute Service]
```

## Why this matters

An agent's signature binds its key to the request. DNSid lets your service check that the domain publishes that key, the accountable organization is trusted for this route and the agent is still active. Fastly's Config Store holds the route policy. The origin secret keeps a caller from bypassing the verifier by sending its own identity headers straight to Demo Bank.

This example accepts only bodyless `GET` and `HEAD`. Replaying a signed read within the 300-second window can succeed. Add separate replay protection before adapting this design to writes.

## Prerequisites

### Local tests

- Node.js `^22.23.4` or `^24.22.1`, npm, `make`, and OpenSSL (note: on macOS, stock LibreSSL is incompatible with some crypto tests; use Homebrew `openssl@3` if needed).
- A clone of this cookbook.
- Terraform 1.7 or later for the full infrastructure checks. If it is missing, the local suite skips the mock-provider test. The short handler test works without it.

### Optional hosted walkthrough

- A **non-trial Fastly account** with Compute, Config Store, Secret Store, KV Store, and **dynamic backends** enabled (Fastly Support enables dynamic backends on request; trial accounts cap backend requests below what verification needs).
- Fastly CLI logged in (`fastly auth login`), Terraform 1.7 or later, `curl`, and `tar`.
- A DNSid agent and private key file (for example, issued under `dnsid-sandbox.io`) to send allowed requests.

All eight `@dnsid-ai/*` SDK packages are pinned to `0.37.0` and the runtime dependencies (`@fastly/js-compute` `4.2.0`, `@noble/curves` `2.4.0`, `@noble/hashes` `2.4.0`, `buffer` `6.0.3`) are exact-pinned in `package.json` and `package-lock.json`. Bumping `@dnsid-ai/*` (grouped in Dependabot) or any of those pinned runtime packages requires re-auditing the Ed25519 hooks ([docs/security-model.md](docs/security-model.md#the-ed25519-hooks)) and updating `AUDITED_SDK` and the version check in `tests/unit/evidence.test.mjs`.

## Concepts

- **DNSid identity** — a domain publishing a signed `_dnsid` TXT record, JWKS ([RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517)), status document, and C2SP transparency-log entry verified together.
- **Per-route Config Store policy** — `infra/main.tf` provisions Fastly Config Store entries (`routes`, `trusted.accounts`, `trusted.internal`, `host`, `origin_host`) so each route defines its own trusted governance IDs (with optional RFC 7638 key thumbprint pins).
- **Validated dynamic backends** — Fastly Compute fetches external evidence through dynamic backends; [`src/verifier/transport.js`](src/verifier/transport.js) resolves names via DoH, rejects any non-public IP (`src/verifier/address.js`), and binds each dynamic backend directly to the checked IP on HTTPS port 443.
- **Ed25519 prewarm & turn lock** — Fastly Compute runs Web Crypto asynchronously while the C2SP log package calls Node's synchronous `crypto.verify`; [`src/verifier/prewarm.js`](src/verifier/prewarm.js) and [`src/shims/crypto.js`](src/shims/crypto.js) run a bounded rehearsal pass and serialize turns so an authoritative pass verifies every signature against audited SDK `0.37.0` call paths.

## Running system

| Process | Where | Role |
|---|---|---|
| Verifier (`src/verifier/index.js`) | Fastly Compute (`dnsid-edge-<suffix>.edgecompute.app`) | Verifies Host, method, route, RFC 9421 signature, DNSid identity, governance, revocation, freshness; forwards allowed requests with origin secret |
| Demo Bank (`src/demo-bank/index.js`) | Fastly Compute (`dnsid-demo-bank-<suffix>.edgecompute.app`) | Requires the shared origin secret; serves synthetic account responses and records live-test evidence in its KV Store |
| Config Store & Secret Store | Fastly (`infra/main.tf`) | Holds route trust lists (`policy` map across two slots for staged updates) and the origin/evidence secrets |

## Step 1 — Enforce route, transport, and SSRF bounds

[`src/verifier/handler.js`](src/verifier/handler.js) enforces HTTPS, `Host`, `GET`/`HEAD` without body, and exact canonical routes (`/accounts`, `/internal`, where `/internal` trusts only `restricted.dnsid-edge.invalid`). [`src/verifier/transport.js`](src/verifier/transport.js) enforces HTTPS on port 443, refuses private/loopback/link-local/CGN addresses from DoH (`src/verifier/doh.js`), disables redirects, and bounds total backend requests and response sizes (`src/verifier/limits.js`).

Look at the first checks in [`checkRequestShape`](src/verifier/handler.js). The URL and Host header must both name the configured verifier.

```js
const url = new URL(request.url);
const secure = url.protocol === "https:" && clientTls !== null;
if (!secure && !profile.allowInsecureDownstream) throw deny("insecure_scheme", `${url.protocol} request`);
const host = (request.headers.get("host") ?? url.host).toLowerCase();
if (host !== policy.host || url.host.toLowerCase() !== policy.host) throw deny("wrong_host", `Host ${host}`);
if (request.method !== "GET" && request.method !== "HEAD") throw deny("method_not_allowed", request.method);
```

## Step 2 — Verify signature, identity, governance, and C2SP lifecycle

[`src/verifier/decide.js`](src/verifier/decide.js) verifies the RFC 9421 signature (`@method`, `@authority`, `@target-uri`; 300 s window, 30 s skew), resolves the agent's DNSid identity and route governance policy, verifies `ACTIVE` status and C2SP non-revocation with freshness ≤ 300 s, and enforces a 2,500 ms deadline. Denied requests return `403` with `Cache-Control: no-store` and a JSON reason code; nothing reaches Demo Bank.

Follow the trust list from `route.trustedEntities` into `decide`. The prewarm step prepares Ed25519 checks for the synchronous log verifier. Even a valid result must finish within the budget.

```js
transport = createEvidenceTransport({ platform: env.platform, budget, profile: env.profile, limits: env.limits });
const verified = await verifyWithPrewarmedEd25519(
  () => decide(request, { transport, budget, trustedEntities: route.trustedEntities, now, createStack: env.createStack }),
  { budget, onRehearsalDone: () => transport.resetFailure() }
);
// The deadline again: a verification that finished late is never forwarded, however its checks came out.
budget.check("after verification");
```

## Step 3 — Check where the origin secret goes

In [`src/verifier/handler.js`](src/verifier/handler.js), the destination host comes from the configured policy. Only the path and query come from the request. The verifier filters the inbound headers and disables caching for this fetch.

```js
upstream = await env.platform.fetch(`https://${policy.originHost}${url.pathname}${url.search}`, {
  method: request.method,
  headers: originHeaders(request, verified, originSecret),
  backend: ORIGIN_BACKEND,
  cacheOverride: new env.platform.CacheOverride("pass")
});
```

[Demo Bank](src/demo-bank/bank.js) checks the secret before accepting the forwarded domain. A direct call without it returns `403 origin_secret_missing`.

```js
const presented = request.headers.get(ORIGIN_SECRET_HEADER);
const secret = await env.readSecret(ORIGIN_SECRET_KEY);
const secretValid = Boolean(secret) && presented !== null && constantTimeEqual(presented, secret);
```

## Run it

From `recipes/35-fastly-compute/`, try just the handler tests first. You need npm access to install dependencies. No Fastly login is required.

```bash
npm ci --no-audit --no-fund
node --test tests/unit/handler.test.mjs
```

## Verify

### Check the local results

Look for these passing cases (timings omitted). The replay case passes because it documents a limitation of the example.

```text
✔ a valid signed GET from an ACTIVE, trusted identity is forwarded with the verifier's headers
✔ a replay of the same signed request within its window is accepted (documented limitation)
✔ repeated unsigned requests after an allowed one are each refused (no cache reuse)
```

Run the full suite to check the origin, DNS transport and public log fixtures and to simulate deployment and rollback. Check the summary for `ℹ fail 0` and review any skips. The tests use fixtures and stand-ins. They do not exercise Fastly Compute or measure its CPU use.

```bash
make test
```

### Optional — Preview and deploy both services

Confirm that your test account has dynamic backends and the stores listed in [Prerequisites](#prerequisites). Replace the placeholders, choosing the governance ID responsible for your agent. If you omit the trust list, the sample deploy script trusts the entire `dnsid-sandbox.io` sandbox organization.

```bash
fastly auth login
export DNSID_TRUSTED_GOVERNANCE='<your-governance-id>'
scripts/deploy.sh --dry-run
```

Review the planned services and stores, then deploy. These examples use the default deployment record. If you customized `STATE_DIR` or `DEPLOY_OUT`, use your recorded path throughout.

```bash
scripts/deploy.sh
export DEPLOY_OUT="$HOME/.dnsid-fastly-compute/state/deploy.json"
endpoint="$(node -p 'require(process.env.DEPLOY_OUT).endpoint')"
curl -i "$endpoint/accounts"
```

### Compare the same read with a signature

Use the registered agent's domain and its private JWK file. The signing script prints the response status and decision headers. It omits the account data.

```bash
export DNSID_AGENT_ID='<agent-domain>' DNSID_AGENT_KEY_FILE='<path-to-private-jwk>'
node scripts/sign-request.mjs --agent "$DNSID_AGENT_ID" --key-file "$DNSID_AGENT_KEY_FILE" --url "$endpoint/accounts"
```

| Result | What it means |
|---|---|
| `403`, `X-DNSid-Reason: unsigned` | The verifier refused the unsigned request before calling Demo Bank. |
| `200`, `X-DNSid-Decision: allow` | The signed request passed verification and Demo Bank served it. |
| `403`, `X-DNSid-Reason: origin_unavailable` | Verification succeeded but the origin fetch failed. Check the backend and service health. |

### Check the deployment and CPU budget

Supply a second active agent domain for the full suite. Then measure CPU on this deployment before changing policy.

```bash
OTHER_AGENT_ID='<second-agent-domain>' MODE=live LIVE_OUT=./live-out scripts/test-live.sh
scripts/test-perf.sh
```

Check `cpu-time` in the performance report. The script compares the highest **per-minute average** against 50 ms. That average cannot establish a maximum for individual requests. Confirm that allowed requests actually succeed under the target account's enforced limit before recommending this deployment.

### Status and security limitations

- **Earlier live Fastly runs (not yet re-run on this cookbook revision):** On pre-cookbook revision `424a395` (2026-11-23), the recipe verified deploy from nothing, 30/30 live security cases, allow-revoke-refuse on a fresh disposable agent without redeploy, and ownership-checked teardown. Those live Fastly runs have not been repeated on this revision.
- **CPU budget (known limitation):** Allowed verifications measured **406–417 ms** CPU on Fastly sandbox (2026-11-19, earlier pre-cookbook revision) vs. Fastly's documented 50 ms limit (`cpu-time` fails in `scripts/test-perf.sh`); behavior under an enforced 50 ms cap is untested.
- **Not yet tested live on Fastly:** 2026-11-24 draft-only Terraform + Fastly API activation, staged `--update`, `--rollback`, `--no-staging`, automatic revert, forced full scan, and forced CPU overrun (covered offline by `tests/unit/lifecycle.test.mjs`, `tests/unit/ownership.test.mjs`, `tests/unit/inventory.test.mjs`, and `tests/unit/scripts.test.mjs`).
- **Other limitations:** No shared replay protection (replays within 300 s accepted); checkpoint history is rebuilt per request (relies on witness cosignature + 300 s freshness); DNSSEC mode (`auto`) and windows are fixed in code; relies on Cloudflare DoH; `GET`/`HEAD` without bodies only. See [docs/security-model.md](docs/security-model.md) for the full security model and Ed25519 shim audit.

### Troubleshooting

Every verifier denial returns `403 Forbidden` with `X-DNSid-Decision: deny`, `X-DNSid-Reason: <reason>`, `Cache-Control: no-store`, and `{"denied_by":"dnsid-edge","reason":"<reason>"}`:

| Reason code | Meaning | What to check |
|---|---|---|
| `unsigned`, `malformed_signature`, `signature_count` | Missing, malformed, or multiple RFC 9421 signatures | Send exactly one well-formed RFC 9421 signature (`Signature` + `Signature-Input`) |
| `signature_invalid` | Cryptographic signature check failed or covered components did not match | Ensure `@method`, `@authority`, and `@target-uri` match the sent request |
| `signature_expired` | Signature `created` is older than 300 s, more than 30 s in the future, or past `expires` | Check client clock and re-sign |
| `key_not_found` | Signing `kid` is not in the claimed identity's published JWKS | Use the agent's own key and claimed domain |
| `identity_not_found`, `identity_unverified`, `dnssec_failed` | Missing or invalid `_dnsid` record, failed DNSSEC validation, or withdrawn record after revocation | Inspect the agent (`node scripts/inspect-identity.mjs <agent>`) |
| `untrusted_governance` | Agent's governance ID is not on the route's trust list, or fails its key thumbprint pin | Check `DNSID_TRUSTED_GOVERNANCE` and key pins with `scripts/inspect-identity.mjs` |
| `revoked`, `not_active` | Agent is revoked or retired in its status document or transparency log | Expected for revoked/retired agents |
| `evidence_stale`, `lifecycle_unverified` | Transparency-log evidence is older than 300 s, future-dated, or failed verification | Check clock and transparency-log health |
| `evidence_unavailable` | DNS, JWKS, status, or log endpoint did not answer or returned an error | Retry and verify the identity's published hosts |
| `unsafe_destination`, `destination_not_allowed`, `redirect_refused`, `log_not_allowed` | Target host resolved to a non-public IP, is not HTTPS on port 443, redirected, or is not an allowed DNSid log host | Fix the identity's published URLs or log reference |
| `backend_unavailable` | Fastly dynamic backends are not enabled on the account | Ask Fastly Support to enable dynamic backends |
| `backend_request_limit` | Fastly's per-request backend limit was reached (trial accounts allow 10) | Use a non-trial Fastly account |
| `evidence_budget`, `response_too_large`, `verification_timeout` | Verification exceeded its request/backend cap, response-size cap, or 2,500 ms deadline | Retry; identities exceeding the caps are refused by design |
| `wrong_host`, `insecure_scheme`, `method_not_allowed`, `body_not_allowed`, `no_route` | Request did not match a protected `GET`/`HEAD` HTTPS route without a body on this host | Send `GET` or `HEAD` over HTTPS with no body to `/accounts` or `/internal` |
| `config_unavailable` | Config Store policy entry is missing/malformed or the origin secret is missing | Re-deploy if baseline configuration or secrets are missing |
| `origin_unavailable` | Request verified, but the origin backend failed to answer | Check the `origin` backend and Demo Bank service |
| `internal_error` | Unexpected internal verifier or Ed25519 hook error | Inspect Compute logs and re-run `make test` |

## What to try next

On a test deployment, use an active agent to exercise staged update, rollback and automatic revert after the live suite. This changes the running service. Run it before revoking any test identity.

```bash
LIVE_OUT=./live-out/update scripts/test-update-live.sh
```

To change the trust list yourself, keep a readiness agent trusted by **both** policies so that rollback can also be checked. Preview the plan before applying it.

```bash
export DNSID_TRUSTED_GOVERNANCE='<updated-governance-ids>'
scripts/deploy.sh --update --dry-run
scripts/deploy.sh --update
```

### Related recipes

- [Recipe 32](../32-cloudflare-workers/) — DNSid ingress and egress on Cloudflare Workers.
- [Recipe 12](../12-a2a-dnsid/) — Signed DNSid identities for agent-to-agent messaging.

## Clean up

For local tests, `make clean` leaves Fastly and the deployment records untouched.
If you deployed, keep the same account, `STATE_DIR` and `DEPLOY_OUT` used for deployment.
Preview the resources first.

```bash
scripts/teardown.sh --dry-run
```

After confirming the preview lists only the services and stores you want to remove, run the teardown.

```bash
scripts/teardown.sh
```

## Glossary

- **C2SP tlog** — verifiable transparency-log format using signed checkpoints and witness cosignatures to prove lifecycle state has not been concealed.
- **Dynamic backend** — a Fastly Compute backend constructed at request time against a validated IP address rather than statically declared in service config.
- **RFC 7638 thumbprint** — canonical SHA-256 hash of a JWK public key used to pin an organization's signing key (`<governance>#<thumbprint>`).
