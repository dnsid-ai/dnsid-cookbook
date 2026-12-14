# Recipe 34 — DNSid authorization at the Google Cloud load balancer

> Verify signed agent identity at a Google Cloud Application Load Balancer, and require the verifier's attestation before the API serves data.

**Spec version:** `dnsid-draft-01`

**Status:** Deploy-only on Google Cloud. `make verify` exercises the verifier and Demo Bank with DNSid Local and a local proxy. No cloud account is needed for that path.

**Standards used:** RFC 9421 (HTTP Message Signatures), RFC 7517 (JSON Web Keys), C2SP tlog (transparency log), Envoy `ext_proc` (Service Extensions callout protocol)

**Estimated time:** Allow ~15 minutes locally plus the first Docker image download; ~15–35 minutes on Google Cloud (mostly load-balancer authorization policy propagation)

---

## What you'll build

Put a DNSid verifier behind a Google Cloud Application Load Balancer. For each request the load balancer calls a Cloud Run service using Service Extensions. The service checks the agent and, on success, issues a short-lived attestation for **Demo Bank**.

Try it locally first. You'll see Alice read her account, watch a forged identity header get replaced, and confirm that revoked Bob never reaches the bank.

```mermaid
flowchart LR
    A[Signed Agent] -->|HTTPS + RFC 9421| LB[Cloud Load Balancer]
    LB -->|ext_proc gRPC| V[Cloud Run Verifier]
    V -->|Fail: 403 reason| LB
    V -->|Allow + x-dnsid-attestation| LB
    LB -->|Verified + attested| B[Demo Bank API]
```

## Why this matters

During a policy rollout, a request can reach the backend before the authorization extension takes effect. Anyone can supply a header claiming to be Alice. Requiring the verifier's attestation gives the bank a way to reject that claim even during rollout. The bank still decides which accounts Alice can read.

Only bodyless `GET` and `HEAD` are supported. The same signed request can be accepted again within the default 300-second window. Protect writes against replay separately.

## Prerequisites

### Local tests

- Node.js `24.22.3+` (`24.x`), npm, and `make`.
- For `make verify` (DNSid Local mode): Docker 24+ (running) and the `dnsid` CLI (`brew install dnsid-ai/tap/dnsid` or [installation docs](https://docs.dnsid.ai/cli-installation)).
- A clone of this cookbook.

### Optional hosted walkthrough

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

Follow one message through [`src/callout.ts`](src/callout.ts). A decoding error or an ineligible request returns immediately, before any identity lookup.

```ts
const decoded = decodeProcessingRequest(bytes);
if (decoded.outcome === 'reject') return respond(decoded, [], context, observer);
const checked = checkRequestPreconditions(decoded.message);
if (checked.outcome !== 'eligible_for_verification') return respond(checked, [], context, observer);
const result = await verifyRequest(checked, context, observer);
return respond(result, checked.headers, context, observer);
```

## Step 2 — Verify identity, governance, and C2SP lifecycle

[`src/callout.ts`](src/callout.ts) coordinates [`src/signature.ts`](src/signature.ts), [`src/identity.ts`](src/identity.ts), and [`src/lifecycle.ts`](src/lifecycle.ts) using `@dnsid-ai/sdk` `0.37.0`:

- Verifies the RFC 9421 signature over the exact method, host, and target URI.
- Resolves and verifies the signer's DNSid identity and enforces `DNSID_TRUSTED_GOVERNANCE` (plus optional entity-key thumbprint pins via `--settings`).
- Checks C2SP transparency-log non-revocation and freshness (≤ 300 s) with in-memory checkpoint verification.
- On denial, [`src/response.ts`](src/response.ts) returns an `ImmediateResponse` with HTTP `403`, `cache-control: no-store`, and a structured JSON reason code.

Look for the live lifecycle check in [`src/lifecycle.ts`](src/lifecycle.ts). The verifier asks for proof at the time of the request, even when it already knows the agent's key.

```ts
evidence = await scope.bounded(() => verified.verifyNonRevocation(new Date()));
```

## Step 3 — Check what Demo Bank trusts

The agent signs the HTTP request. The verifier uses a separate key shared with Demo Bank to authenticate the verified domain, governance ID and timestamp. The HMAC in [`src/attestation.ts`](src/attestation.ts) does not cover the method or path.

```ts
export function attest(key: Uint8Array, domain: string, governanceId: string, nowMs: number = Date.now()): string {
  const seconds = Math.floor(nowMs / 1000);
  const mac = createHmac('sha256', key).update(attestationInput(seconds, domain, governanceId), 'utf8').digest('base64url');
  return `v1.${seconds}.${mac}`;
}
```

In [`demo-bank/server.ts`](demo-bank/server.ts), notice the order. The bank checks the attestation **before** using the domain to look up accounts.

```ts
const attested = checkAttestation(request.rawHeaders, identity, key, now());
if (attested !== 'attested') return refuse(attested);
const permitted = accountsFor(identity.verifiedDomain);
```

## Run it

From `recipes/34-gcp-service-extensions/`, start Docker and run the local walkthrough with the `dnsid` CLI on your path. Leave `DNSID_GCP_LOCAL_SHARED_STATE` unset for an isolated instance.

```bash
make verify
```

This installs dependencies, typechecks the code, runs the unit tests, starts DNSid Local and exercises the local proxy, verifier and Demo Bank. The first run can take several minutes before you see Alice's request.

## Verify

### Read the local results

Look for these lines among the nine checks. Three requests should reach the bank — Alice's signed GET, her HEAD and the request whose forged headers were replaced.

```text
✓ unsigned request refused (signature_missing)
✓ alice.test signed GET allowed: Demo Bank's synthetic data, for alice.test under alice.test
✓ alice.test signed HEAD allowed
✓ forged x-dnsid-* headers replaced: Demo Bank saw the verified identity
✓ revoked bob.test refused (identity_inactive, identity_invalid or lifecycle_not_established), the revocation shown by its status document or log
✓ Demo Bank served exactly the three allowed requests, each for the verified identity
✓ nothing refused reached Demo Bank
✓ verify passed (DNSid Local and a local forwarding harness; this says nothing about Google's load balancer)
```

If you only want the local exercise, skip to [cleanup](#clean-up). If Docker is unavailable, `make test` runs the typecheck and unit tests alone. For a separate infrastructure check, run `make test-infra` with Terraform 1.17.2 or later (below 2.0). It uses locked providers in temporary directories, validates both stages and runs mock-provider tests. Provider installation needs a download or populated cache. No cloud credentials are required.

### Optional — Preview and deploy to Google Cloud

Use a billing-enabled test project. Check [costs and permissions](docs/operating.md#what-it-is-billed-for) first. Replace the placeholders and use the governance ID responsible for your test agent. The unmodified sample defaults to `dnsid-sandbox.io` if you omit the list. This trusts the entire sandbox organization.

```bash
export GOOGLE_CLOUD_PROJECT='<your-project-id>'
export DNSID_TRUSTED_GOVERNANCE='<your-governance-id>'
scripts/deploy.sh --dry-run
```

The preview uses Node.js only. Look for `A real run would CREATE a new deployment` on the first run. Review the settings before logging in. Deployment enables APIs, provisions build infrastructure, builds images with Cloud Build and creates the services, load balancer and authorization extension. Wait for the verifier's `403 signature_missing` on an unsigned probe. A refusal from Demo Bank alone does not establish that the callout is active.

```bash
gcloud auth application-default login
scripts/deploy.sh
```

### Check the hosted service

Use the default record below or the actual `DEPLOY_OUT` path if you changed it. The first test needs one agent and its private key file. The full suite also needs a second registered domain for the identity mismatch check.

```bash
export DEPLOY_OUT="$HOME/.local/state/dnsid-gcp-service-extensions/$GOOGLE_CLOUD_PROJECT/deploy-out.json"
export DNSID_AGENT_ID='<agent-domain>' DNSID_AGENT_KEY_FILE='<path-to-key>'
MODE=allow scripts/test-live.sh
OTHER_AGENT_ID='<second-agent-domain>' MODE=live scripts/test-live.sh
```

| Case | What to expect |
|---|---|
| `allow-trusted` | Demo Bank returns `200` for signed GET and HEAD with the verified identity. |
| `deny-unsigned` | The verifier refuses with `403 signature_missing`. |
| `app-account-policy` | Demo Bank returns `403 account_not_permitted` when the signed request names another account. |

See the [live case labels](docs/operating.md#reading-live-case-labels) to interpret the report.

### Status and security limitations

- **Earlier live Google Cloud runs (not yet re-run on this cookbook revision):** On pre-cookbook build `925c54fe31c3` (0.1.3), the project deployed from nothing (682 s), passed all 30 live cases plus allow-revoke-refuse on a fresh disposable agent without redeploy, and tore down cleanly (216 s) on 2026-11-22. Those live Google Cloud runs have not been repeated on this revision; CI runs `make verify` end to end against an isolated DNSid Local instance on every PR.
- **Not yet tested live on Google Cloud:** `--update` read-back and `--record-account` ownership checks, signed deploy readiness when an agent is passed to `deploy.sh`, signed unserved-authority refusal, Application Default Credentials login (live runs used a short-lived token), and custom deployer roles (`infra/deployer-role.yaml`).
- **Known limitations:** The origin's `x-dnsid-attestation` check is mandatory (Google applies new authorization policies gradually, and requests were observed reaching Demo Bank before policy enforcement completed) and covers verified identity and timestamp only (not HTTP method or path); Terraform passes `DNSID_ATTESTATION_KEY` as a plaintext Cloud Run environment variable (readable by any project principal with `run.services.get`, e.g. `roles/run.viewer`, so production deployments should move it to Secret Manager mounted via `secret_key_ref`); replay within the 300 s signature window is accepted (no shared nonce store); `GET`/`HEAD` without bodies only; C2SP checkpoints live in per-instance memory; quick start uses a 7-day self-signed IP certificate; DNSSEC defaults to `auto` (`validated`/`required` refuse all agents under the SDK's resolvers). See [docs/operating.md](docs/operating.md) for operational details.

## What to try next

- Run `scripts/deploy.sh --dry-run --settings <file>` to preview tightening signature age, evidence age, or adding entity-key pins without redeploying the load balancer.
- [Recipe 32](../32-cloudflare-workers/) — DNSid ingress and egress on Cloudflare Workers.
- [Recipe 12](../12-a2a-dnsid/) — Signed DNSid identities for agent-to-agent messaging.

## Clean up

If you ran `make verify`, stop the local proxy and remove the recipe's isolated DNSid Local instance.

```bash
make clean
```

For Google Cloud, use the same account, project and state directory you deployed with. Preview the resources before removing them.

```bash
scripts/teardown.sh --dry-run
```

After checking the preview, run the teardown. Enabled APIs remain enabled.

```bash
scripts/teardown.sh
```

## Glossary

- **C2SP tlog** — verifiable transparency-log format using signed checkpoints and witness cosignatures to prove lifecycle state has not been hidden.
- **Envoy `ext_proc`** — external processing gRPC protocol used by Google Cloud Service Extensions to inspect request headers and allow or immediately refuse requests.
- **Origin attestation** — short-lived verifier-signed header (`x-dnsid-attestation`) checked by the backend so callers cannot forge identity headers if traffic bypasses the authorization extension.
