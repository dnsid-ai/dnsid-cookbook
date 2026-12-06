# Recipe 35 — DNSid verification at the Fastly edge (Compute)

> Verify every signed agent request at the Fastly edge, before the cache or the origin, and refuse the rest with a 403.

**Spec version:** `dnsid-draft-01`

**Status:** deploy-only (non-trial Fastly account with Compute, Config Store, Secret Store, KV Store, and dynamic backends required; offline unit tests run locally with `make test`)

**Standards used:** RFC 9421 (HTTP Message Signatures), RFC 7517 (JSON Web Keys), RFC 7638 (key thumbprints), C2SP tlog (transparency log), DNS over HTTPS (DoH)

**Estimated time:** ~2 minutes to deploy once dynamic backends are enabled on your Fastly account

---

> [!IMPORTANT]
> **Read before deploying:**
> - **Measured CPU time exceeds Fastly's documented 50 ms limit:** Live measurements on a Fastly sandbox account recorded **406–417 ms of CPU per allowed verification** (`scripts/test-perf.sh`, 2026-11-19) against Fastly's documented 50 ms execution budget. Those requests succeeded on the test account (no `503` terminations observed), but behavior on an account that strictly enforces the 50 ms CPU cap is **not verified**. Run `scripts/test-perf.sh` against your own Fastly account before relying on it in production.
> - **2026-11-24 staged updates and API activation are tested locally only (`NOT YET TESTED` live on Fastly):** The latest live Fastly run (2026-11-23) verified deploy from nothing, 30/30 live cases, allow-revoke-refuse without redeploy, and ownership-checked teardown. Draft-only Terraform with Fastly API activation, staged `--update`, automatic revert, and `--rollback` were added on 2026-11-24 and verified offline only.

## What you'll build

A Fastly Compute service (`src/verifier/`) that sits in front of an API and forwards requests only when signed by an active DNSid agent from an organization trusted for that route. The verifier checks the RFC 9421 signature, resolves DNS over HTTPS via Cloudflare (`cloudflare-dns.com`), validates every resolved destination address before creating a Fastly dynamic backend, verifies the agent's DNSid identity and per-route governance allowlist from a Fastly Config Store, and verifies C2SP transparency-log non-revocation and freshness. Any failure returns `403` with `Cache-Control: no-store`. Allowed requests are forwarded with `X-DNSid-*` headers and an origin secret to **Demo Bank** (`src/demo-bank/`), a second Fastly Compute service that refuses direct calls lacking the origin secret.

```mermaid
flowchart LR
    A[Signed Agent] -->|HTTPS + RFC 9421| V[Fastly Compute Verifier]
    V -->|DoH + validated dynamic backends| DNS[DNSid DNS, JWKS, Status, C2SP Log]
    V -->|Any check fails| D[403 dnsid-edge]
    V -->|X-DNSid-* + origin secret| B[Demo Bank Compute Service]
```

## Why this matters

RFC 9421 proves possession of a signing key; DNSid binds that key to a domain, an accountable governance organization, and a public transparency log. Verifying inside Fastly Compute rejects unauthorized and revoked agents at the PoP before reaching your origin, with no per-agent shared secrets or partner onboarding, and revocation takes effect without redeploying your service. Fastly's WAF, TLS, and rate limits stay in place, and your API keeps its own application authorization.

## Prerequisites

For offline tests (`make test`):

- Node.js `^22.23.4` or `^24.22.1`, npm, `make`, and OpenSSL (note: on macOS, stock LibreSSL is incompatible with some crypto tests; use Homebrew `openssl@3` if needed).
- A clone of this cookbook.

For deploying to Fastly (`scripts/deploy.sh`):

- A **non-trial Fastly account** with Compute, Config Store, Secret Store, KV Store, and **dynamic backends** enabled (Fastly Support enables dynamic backends on request; trial accounts cap backend requests below what verification needs).
- Fastly CLI logged in (`fastly auth login`), Terraform 1.7 or later, `curl`, and `tar`.
- A DNSid agent and private key file (for example, issued under `dnsid-sandbox.io`) to send allowed requests.

All eight `@dnsid-ai/*` SDK packages are pinned to `0.37.0` and `@fastly/js-compute` to `4.2.0` in `package.json` and `package-lock.json`.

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

## Step 2 — Verify signature, identity, governance, and C2SP lifecycle

[`src/verifier/decide.js`](src/verifier/decide.js) verifies the RFC 9421 signature (`@method`, `@authority`, `@target-uri`; 300 s window, 30 s skew), resolves the agent's DNSid identity and route governance policy, verifies `ACTIVE` status and C2SP non-revocation with freshness ≤ 300 s, and enforces a 2,500 ms deadline. Denied requests return `403` with `Cache-Control: no-store` and a JSON reason code; nothing reaches Demo Bank.

## Step 3 — Protect the origin against bypass

[`src/demo-bank/bank.js`](src/demo-bank/bank.js) requires the shared origin secret (`src/shared/origin-contract.js`) set by the verifier on forwarded requests, refusing direct calls that bypass the Fastly verifier.

## Run it

Authenticate with the Fastly CLI once:

```bash
fastly auth login
```

Deploy both Compute services and stores (if `DNSID_TRUSTED_GOVERNANCE` is unset, `deploy.sh` defaults to `dnsid-sandbox.io` for Demo Bank and prints a notice):

```bash
DNSID_TRUSTED_GOVERNANCE=<your-governance-id> scripts/deploy.sh
```

Preview first with `scripts/deploy.sh --dry-run`. To update trust settings in place using staged activation and automatic rollback (requires an active agent accepted by the new policy):

```bash
DNSID_TRUSTED_GOVERNANCE=<updated-governance-ids> DNSID_AGENT_ID=<agent> DNSID_AGENT_KEY_FILE=<key-file> scripts/deploy.sh --update
```

Tear down all resources created by the deployment:

```bash
scripts/teardown.sh
```

## Verify

### Offline unit tests (no Fastly account required)

```bash
make test
```

Runs the eight core unit test suites under `tests/unit/` covering Demo Bank origin protection, DoH and public-IP address filtering, recorded public C2SP evidence verification and SDK `0.37.0` audit pins, handler/policy decisions, self-checks, Ed25519 shims and turn isolation, and transport bounds.

### Live verification against your Fastly deployment

Send one signed request or run the full live and performance suites:

```bash
node scripts/sign-request.mjs --agent <agent-domain> --key-file <key-file> --url "$(node -p 'require(process.env.HOME + "/.dnsid-fastly-compute/state/deploy.json").endpoint')/accounts"

DEPLOY_OUT=~/.dnsid-fastly-compute/state/deploy.json MODE=live \
  DNSID_AGENT_ID=<agent-domain> DNSID_AGENT_KEY_FILE=<key-file> OTHER_AGENT_ID=<second-agent-domain> \
  LIVE_OUT=./live-out scripts/test-live.sh

DEPLOY_OUT=~/.dnsid-fastly-compute/state/deploy.json \
  DNSID_AGENT_ID=<agent-domain> DNSID_AGENT_KEY_FILE=<key-file> scripts/test-perf.sh
```

### Status and security limitations

- **Verified live on Fastly (2026-11-23):** Deploy from nothing, 30/30 live security cases, allow-revoke-refuse on a fresh disposable agent without redeploy, and ownership-checked teardown.
- **CPU budget (known limitation):** Allowed verifications measured **406–417 ms** CPU on Fastly sandbox (2026-11-19) vs. Fastly's documented 50 ms limit (`cpu-time` fails in `scripts/test-perf.sh`); behavior under an enforced 50 ms cap is untested.
- **Not yet tested live on Fastly:** 2026-11-24 draft-only Terraform + Fastly API activation, staged `--update`, `--rollback`, `--no-staging`, automatic revert, forced full scan, and forced CPU overrun.
- **Other limitations:** No shared replay protection (replays within 300 s accepted); checkpoint history is rebuilt per request (relies on witness cosignature + 300 s freshness); DNSSEC mode (`auto`) and windows are fixed in code; relies on Cloudflare DoH; `GET`/`HEAD` without bodies only. See [docs/security-model.md](docs/security-model.md) for the full security model and Ed25519 shim audit.

## What to try next

- Run `scripts/test-perf.sh` against your Fastly account to measure CPU execution time under your plan.
- [Recipe 32](../32-cloudflare-workers/) — DNSid ingress and egress on Cloudflare Workers.
- [Recipe 12](../12-a2a-dnsid/) — Signed DNSid identities for agent-to-agent messaging.

## Glossary

- **C2SP tlog** — verifiable transparency-log format using signed checkpoints and witness cosignatures to prove lifecycle state has not been concealed.
- **Dynamic backend** — a Fastly Compute backend constructed at request time against a validated IP address rather than statically declared in service config.
- **RFC 7638 thumbprint** — canonical SHA-256 hash of a JWK public key used to pin an organization's signing key (`<governance>#<thumbprint>`).
