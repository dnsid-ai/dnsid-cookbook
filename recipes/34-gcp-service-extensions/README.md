# Recipe 34 — DNSid authorization at the Google Cloud load balancer

> Verify signed agent identity at a Google Cloud Application Load Balancer, and require the verifier's attestation before the API serves data.

**Spec version:** `dnsid-draft-01`

**Status:** deploy-only (Google Cloud project required for cloud deployment; offline unit tests run with `make test` and local end-to-end mode runs against DNSid Local with `make verify`)

**Standards used:** RFC 9421 (HTTP Message Signatures), RFC 7517 (JSON Web Keys), C2SP tlog (transparency log), Envoy `ext_proc` (Service Extensions callout protocol)

**Estimated time:** ~10 minutes locally; ~15–35 minutes on Google Cloud (mostly load-balancer authorization policy propagation)

---

## What you'll build

A DNSid authorization verifier running on Cloud Run behind a Google Cloud global external Application Load Balancer using a **Service Extensions authorization extension** (`ext_proc` over gRPC). For every request, the load balancer asks the verifier whether the request may continue. The verifier checks the RFC 9421 HTTP signature, the signer's DNSid identity, its accountable organization (governance ID) against your mandatory trust list, C2SP transparency-log non-revocation, and evidence freshness. Allowed requests carry verified identity headers plus a fresh HMAC attestation (`x-dnsid-attestation`) signed by the verifier; **Demo Bank** (`demo-bank/server.ts`) refuses any request lacking a valid attestation and enforces per-account authorization on top.

```mermaid
flowchart LR
    A[Signed Agent] -->|HTTPS + RFC 9421| LB[Cloud Load Balancer]
    LB -->|ext_proc gRPC| V[Cloud Run Verifier]
    V -->|Fail: 403 reason| LB
    V -->|Allow + x-dnsid-attestation| LB
    LB -->|Verified + attested| B[Demo Bank API]
```

## Why this matters

RFC 9421 proves a request was signed by a key, not which organization owns that key or whether it was revoked minutes ago. DNSid anchors the key to a domain, a governance organization, and a witnessed transparency log. Running verification as a Service Extensions callout enforces identity across every route attached to the load balancer without per-agent API keys or redeploys on revocation, while requiring the verifier's attestation in the origin closes Google Cloud's policy-propagation window so forged headers cannot bypass the callout.

## Prerequisites

For offline tests (`make test`) and local mode (`make verify`):

- Node.js `24.22.3+` (`24.x`), npm, and `make`.
- For `make verify` (DNSid Local mode): Docker 24+ (running) and the `dnsid` CLI (`brew install dnsid-ai/tap/dnsid` or [installation docs](https://docs.dnsid.ai/cli-installation)).
- A clone of this cookbook.

For Google Cloud deployment (`scripts/deploy.sh`):

- A Google Cloud project with billing enabled and `gcloud` logged in (`gcloud auth application-default login`).
- Terraform `1.17.2+` (below 2.0), `curl`, and `bash` 3.2+. (No local Docker required; Cloud Build builds the containers.)
- A DNSid agent and private key file (for example, from the Partner Preview Portal under `dnsid-sandbox.io`) to send allowed requests.

The `@dnsid-ai/*` SDK packages are pinned to `0.37.0` in `package.json` and `package-lock.json`.

## Concepts

- **DNSid identity** — a domain with a signed `_dnsid` DNS TXT record (`v=...; ku=...; su=...`), published public keys (JWKS, [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517)), status document, and transparency-log entry verified together.
- **Governance ID** — the organization accountable for an agent. `DNSID_TRUSTED_GOVERNANCE` is mandatory; the verifier refuses to start without it.
- **RFC 9421 signature** — detached `Signature` and `Signature-Input` headers covering method, authority, and target URI within a bounded `created` window (300 s default, 5 s clock skew).
- **Service Extensions authorization extension** — Google Cloud's gRPC (`envoy.service.ext_proc.v3.ExternalProcessor`) callout from a global external Application Load Balancer (`fail_open = false`). It inspects headers only (no request bodies), so only `GET` and `HEAD` without bodies are permitted.
- **Origin attestation (`x-dnsid-attestation`)** — a short-lived HMAC proof minted by the verifier over the verified identity (agent domain and governance ID) and timestamp only (not the HTTP method or route) so Demo Bank rejects requests that reach it without passing through the verifier during Google's policy rollout window.

## Running system

| Process | Where | Role |
|---|---|---|
| Global external Application Load Balancer | Google Cloud (`infra/service/main.tf`) | Terminates HTTPS and calls the authorization extension (`fail_open = false`) |
| Verifier (`src/main.ts` → `src/service.ts`) | Cloud Run (or host in local mode) | Handles `ext_proc` gRPC callouts; checks signature, DNSid identity, governance, revocation, freshness; mints attestation |
| Demo Bank (`demo-bank/server.ts`) | Cloud Run (or host in local mode) | Requires valid `x-dnsid-attestation`; serves synthetic per-agent accounts and enforces entitlement |
| DNSid Local (local mode only) | CLI-managed Docker containers (`local/recipe.ts`) | Issues `alice.test` (active) and `bob.test` (revoked) for `make verify` |

## Step 1 — Validate request preconditions and `ext_proc` headers

[`src/preconditions.ts`](src/preconditions.ts) and [`src/ext-proc.ts`](src/ext-proc.ts) decode the Envoy `ext_proc` `ProcessingRequest` using the vendored schemas under [`proto/`](proto/), enforce canonical `GET`/`HEAD` paths with no body (`body_indicated` / `body_not_ruled_out`), and strip any caller-supplied `x-dnsid-*` headers.

## Step 2 — Verify identity, governance, and C2SP lifecycle

[`src/callout.ts`](src/callout.ts) coordinates [`src/signature.ts`](src/signature.ts), [`src/identity.ts`](src/identity.ts), and [`src/lifecycle.ts`](src/lifecycle.ts) using `@dnsid-ai/sdk` `0.37.0`:

- Verifies the RFC 9421 signature over the exact method, host, and target URI.
- Resolves and verifies the signer's DNSid identity and enforces `DNSID_TRUSTED_GOVERNANCE` (plus optional entity-key thumbprint pins via `--settings`).
- Checks C2SP transparency-log non-revocation and freshness (≤ 300 s) with in-memory checkpoint verification.
- On denial, [`src/response.ts`](src/response.ts) returns an `ImmediateResponse` with HTTP `403`, `cache-control: no-store`, and a structured JSON reason code.

## Step 3 — Attest verified identity to Demo Bank

On allow, [`src/attestation.ts`](src/attestation.ts) signs the verified identity headers into `x-dnsid-attestation`. [`demo-bank/server.ts`](demo-bank/server.ts) rejects any request missing a valid, fresh attestation—closing the window observed during Google Cloud policy rollout where requests can reach the backend before the extension applies—and enforces per-account authorization (`403 account_not_permitted`).

## Run it

### Option A — Deploy to Google Cloud

Authenticate with Application Default Credentials:

```bash
gcloud auth application-default login
```

Deploy (set `DNSID_TRUSTED_GOVERNANCE` to your governance IDs; if unset on the unmodified Demo Bank recipe, `deploy.sh` defaults to `dnsid-sandbox.io` and prints a notice):

```bash
GOOGLE_CLOUD_PROJECT=<your-project-id> DNSID_TRUSTED_GOVERNANCE=<your-governance-id> scripts/deploy.sh
```

`scripts/deploy.sh` runs two Terraform stages (`infra/bootstrap` for APIs/repos/buckets and `infra/service` for Cloud Run, the load balancer, and the authorization extension), builds images with Cloud Build, and waits until unsigned requests receive the verifier's `403 signature_missing`. Details are written to `~/.local/state/dnsid-gcp-service-extensions/<project>/deploy-out.json`. See [docs/operating.md](docs/operating.md) for `--dry-run`, `--update`, `--settings`, billing, certificates, and least-privilege deployer roles.

Tear down everything created by the deployment (keeping enabled APIs):

```bash
GOOGLE_CLOUD_PROJECT=<your-project-id> scripts/teardown.sh
```

### Option B — Run locally against DNSid Local

```bash
make verify
make clean
```

## Verify

Run `make test-infra` with Terraform 1.17.2 or later (below 2.0) to check both stages in temporary copies.
It installs the locked providers, validates the configuration and runs mock-provider tests. It requires
provider downloads or a populated cache. It uses no Google Cloud credentials and creates no cloud resources.

### Offline unit tests and typecheck (no cloud account or Docker required)

```bash
make test
```

Runs `tsc --noEmit` and the 24 unit test suites under `tests/unit/` covering `ext_proc` wire parsing, preconditions, RFC 9421 signatures, governance/pins, C2SP lifecycle & checkpoint rules, shared material caching, verifier callout/gRPC service and executable startup, outbound transport guards, response formatting, forwarding, Demo Bank attestation/entitlement, Cloud Build/Docker/Terraform build configs, container smoke cleanup, deploy/teardown/inventory/sample-API tooling, live-test helpers, and the DNSid Local mode lifecycle.

### Live verification against your Google Cloud deployment

Run one allowed request or the full live suite:

```bash
DEPLOY_OUT=~/.local/state/dnsid-gcp-service-extensions/<project>/deploy-out.json \
  DNSID_AGENT_ID=<agent-domain> DNSID_AGENT_KEY_FILE=<key-file> MODE=allow scripts/test-live.sh

DEPLOY_OUT=~/.local/state/dnsid-gcp-service-extensions/<project>/deploy-out.json \
  DNSID_AGENT_ID=<agent-domain> DNSID_AGENT_KEY_FILE=<key-file> OTHER_AGENT_ID=<second-agent-domain> scripts/test-live.sh
```

### Status and security limitations

- **Earlier live Google Cloud runs (not yet re-run on this cookbook revision):** On pre-cookbook build `925c54fe31c3` (0.1.3), the project deployed from nothing (682 s), passed all 30 live cases plus allow-revoke-refuse on a fresh disposable agent without redeploy, and tore down cleanly (216 s) on 2026-11-22; DNSid Local `make verify` also passed all 9 checks against a running DNSid Local on 2026-11-19. Those live Google Cloud runs have not been repeated on this revision; CI runs `make verify` end to end against an isolated DNSid Local instance on every PR.
- **Not yet tested live on Google Cloud:** `--update` read-back and `--record-account` ownership checks, signed deploy readiness when an agent is passed to `deploy.sh`, signed unserved-authority refusal, Application Default Credentials login (live runs used a short-lived token), and custom deployer roles (`infra/deployer-role.yaml`).
- **Known limitations:** The origin's `x-dnsid-attestation` check is mandatory (Google applies new authorization policies gradually, and requests were observed reaching Demo Bank before policy enforcement completed) and covers verified identity and timestamp only (not HTTP method or path); Terraform passes `DNSID_ATTESTATION_KEY` as a plaintext Cloud Run environment variable (readable by any project principal with `run.services.get`, e.g. `roles/run.viewer`, so production deployments should move it to Secret Manager mounted via `secret_key_ref`); replay within the 300 s signature window is accepted (no shared nonce store); `GET`/`HEAD` without bodies only; C2SP checkpoints live in per-instance memory; quick start uses a 7-day self-signed IP certificate; DNSSEC defaults to `auto` (`validated`/`required` refuse all agents under the SDK's resolvers). See [docs/operating.md](docs/operating.md) for operational details.

## What to try next

- Run `scripts/deploy.sh --dry-run --settings <file>` to preview tightening signature age, evidence age, or adding entity-key pins without redeploying the load balancer.
- [Recipe 32](../32-cloudflare-workers/) — DNSid ingress and egress on Cloudflare Workers.
- [Recipe 12](../12-a2a-dnsid/) — Signed DNSid identities for agent-to-agent messaging.

## Glossary

- **C2SP tlog** — verifiable transparency-log format using signed checkpoints and witness cosignatures to prove lifecycle state has not been hidden.
- **Envoy `ext_proc`** — external processing gRPC protocol used by Google Cloud Service Extensions to inspect request headers and allow or immediately refuse requests.
- **Origin attestation** — short-lived verifier-signed header (`x-dnsid-attestation`) checked by the backend so callers cannot forge identity headers if traffic bypasses the authorization extension.
