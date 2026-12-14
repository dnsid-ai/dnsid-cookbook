# Security model

What the middleware checks, in what order, what an allowed request guarantees, and the known limitations.

## How it works

```
 agent (DNSid identity)          Vercel                                                     Demo Bank
 ──────────────────────          ─────────────────────────────────────────────────          ─────────
 signs GET/HEAD (RFC 9421) ───►  firewall, Deployment Protection
   keyid = "<agent>#<kid>"       Routing Middleware (Node.js, no matcher, every request)
                                   1. route: exact spelling in src/routes.mjs
                                   2. request shape: GET/HEAD, no body, one Host, one signature
                                   ── within 5,000 ms ──────────────────────────────
                                   3. signature: covered components, created window, key
                                   4. identity: DNS record, keys, status; SDK trust policy
                                   5. governance trusted for this route (and pins)
                                   6. C2SP lifecycle: logged state ACTIVE
                                   7. lifecycle evidence fresh
                                        │
                          all pass ─────┼──► next(): verified headers set ──► CDN cache ──► Demo Bank
                                        │                                    (nothing cacheable)
                        any failure ────┴──► 403 {"denied_by":"dnsid-edge","reason":…}, no-store
```

## What is verified, in order

[`src/middleware.mjs`](../src/middleware.mjs) checks the request before any lookup:

1. **Route.** The path is compared byte for byte with the routes in [`src/routes.mjs`](../src/routes.mjs). Nothing is
   decoded, lower-cased or collapsed, so any other spelling (a `%`, an upper-case letter, `//`, a trailing `/`, `;`)
   matches no route and is refused `ROUTE_NOT_ALLOWED` before verification. **Dot segments and backslashes are the exception:** the
   request's URL is parsed (WHATWG URL) before the middleware sees it, so `/api/./internal`,
   `/api/accounts/../internal`, or `/api\internal` arrive already resolved, as `/api/internal`, and get that route's own policy (an
   ordinary agent is refused `GOVERNANCE_REJECTED`), never another route's. The unit tests
   show this; on Vercel, the live tests accept either answer for those spellings. A trusted agent can sign any path it
   likes; a looser match could give another spelling of the restricted route the ordinary policy.
2. **Request shape.** GET or HEAD; no body (a body, a non-zero `Content-Length` or any `Transfer-Encoding`); exactly
   one valid `Host`; at most one signature. Anything else is `REQUEST_UNSUPPORTED`. The URL the SDK verifies is rebuilt
   from the `Host` header with the path and query exactly as received.

Then [`src/authorize.mjs`](../src/authorize.mjs), raced against the 5,000 ms deadline (`TIMEOUT` past it):

3. **RFC 9421 signature** (`HttpSignaturesProfile`): the covered components `@method`, `@authority` and
   `@target-uri`, the `created` time within the window (300 s by default, `DNSID_SIGNATURE_MAX_AGE_SECONDS`; 5 s clock
   skew), and the key in the signer's verified DNSid operational key set.
4. **DNSid identity** of the signer domain (`createNodeIdentityVerifier`): its `_dnsid` record, keys and registry
   status, and the SDK's own acceptance policy against `DNSID_TRUSTED_GOVERNANCE` and any pins
   (`CounterpartyNotAccepted` when it fails).
5. **Governance for this route**, checked again by the middleware: `/api/accounts` and `/api/accounts/<id>` use
   `DNSID_TRUSTED_GOVERNANCE` (with its pins); `/api/internal` trusts only `restricted.dnsid-edge.invalid`, a reserved
   name nobody can register.
6. **Lifecycle** (`verifyNonRevocation()`): the C2SP log's history for the signer must show ACTIVE. REVOKED, RETIRED
   and anything else is `NOT_ACTIVE`.
7. **Freshness:** the evidence's freshness time must be present, at most 5 s in the future, and no older than 300 s
   (`DNSID_MAX_EVIDENCE_AGE_MS`), otherwise `EVIDENCE_STALE`.

The verifier is built once per instance and reused. Records and keys stay cached in memory until they expire; the
registry status and the log evidence are fetched on every request.

**What an allowed request guarantees.** At decision time the request was signed by a key in the signer's published
DNSid operational key set, over the exact method, host and URL that arrived; the signer's organization is trusted for
the route; and its complete lifecycle history showed ACTIVE as of evidence no older than the limit.

## Fail-closed rules

- Every verification failure, and every error the middleware catches (including a configuration that doesn't
  validate and a verifier that fails to start), is a `403` from the middleware with `Cache-Control: no-store`,
  `X-DNSid-Decision: deny` and the reason code. There is no path from an error to `next()`.
- An invalid configuration or a verifier that fails to start is not remembered: every request is refused `INTERNAL`
  and the next one tries again.
- A verification past the 5,000 ms deadline is refused `TIMEOUT`. The abandoned work may finish in the background,
  bounded by the SDK's own budget, but can't change that request's answer.
- Only a fault the middleware can't catch (a platform failure, Vercel's own time limit) gives Vercel's `500` or
  `504`; neither reaches Demo Bank.
- Each decision is one JSON log line (`"event":"dnsid.authorization"`). It can include the request host and
  Vercel’s `x-vercel-id` for correlation. It omits signature values and key material.

## Headers Demo Bank receives

An allowed request continues with `next({ request: { headers } })`. The headers are rebuilt
(`forwardedHeaders()` in [`src/middleware.mjs`](../src/middleware.mjs)): every incoming field **except** any
`X-DNSid-*` or `x-middleware-*` one, plus three set by the middleware:

| Header | Value |
|---|---|
| `X-DNSid-Verified-Domain` | the verified signer's domain |
| `X-DNSid-Governance` | its governance ID |
| `X-DNSid-Route` | the route name the policy was chosen for |

A caller can't forge them, and the `x-middleware-*` headers some frameworks use to skip middleware or carry its
overrides are dropped.

**Demo Bank trusts these headers.** [`demo-bank/bank.mjs`](../demo-bank/bank.mjs) serves a request only when
`X-DNSid-Verified-Domain` is present and `X-DNSid-Route` matches the route it is serving, and then decides on its own
which account that agent may read (`NOT_ENTITLED` otherwise). That is safe only because Demo Bank is in the same
project and **every route of the project runs the middleware** (no matcher). An origin outside Vercel behind a
rewrite would need its own check, such as a secret header set on the rewrite that the origin verifies; that is not
built or proven here.

## Outbound lookups

The SDK's default transports make every DNS and HTTPS fetch: HTTPS only, every resolved address checked against
private, loopback, link-local and other reserved ranges, redirects re-checked (identity) or refused (log). The
deployment injects no fetcher and sets no exception; custom DNS server, CA bundle, and private-address transport
settings are refused by configuration validation (`tests/unit/config.test.mjs`, `tests/unit/outbound-policy.test.mjs`).

## Known limitations

These are documented decisions, not hidden behavior:

- **A revocation that only the log shows is not shown end to end.** Against a local DNSid registry with real identities
  and real C2SP evidence on an earlier pre-cookbook revision (recorded 2026-11-19), a revoked identity was refused by its status. A local registry changes a revoked
  identity's status, key set and log together (the key set answers HTTP 410), so the refusal by the log alone was
  produced only when the test held the status and the key set as they were before the revocation; with the status
  alone held, the request is refused `IDENTITY_UNVERIFIED` before the log is read. Against hosted DNSid the path has
  not been shown.
- **A trust change is a new deployment.** Every setting is the deployment's environment. `scripts/deploy.sh --update`
  makes a new deployment of the recorded project at the same address, keeping every recorded setting not changed,
  checks it at its own URL before promoting, and rolls back automatically if the post-promotion check fails. On
  2026-11-30 on an earlier pre-cookbook revision (not yet re-run on this revision), this ran live on Vercel: adding and removing a governance ID and a setting, refusing a candidate at its
  own URL without promoting it, and rolling back a candidate that failed at the production address. A failed promotion
  and a rollback whose own check fails have been exercised only against stand-in CLI tests (`tests/unit/deploy-driver.test.mjs`). An update deletes the
  deployment it replaced once the new one answers, keeping the replaced deployment's decision records first.
- **Checkpoints are kept per instance, in memory.** The SDK's store of trusted C2SP checkpoints has no history across
  instances or cold starts, so protection against a log rolled back or forked across a new instance rests on the
  witness quorum and the freshness limit. Production needs durable storage.
- **Demo Bank trusts the middleware's headers**, as above. An outside origin behind a rewrite needs its own check; not
  built or proven.
- **Replay within the signature window is accepted.** A captured signed request can be sent again until `created` plus
  the window (300 s by default). Recorded live on 2026-11-18 on an earlier pre-cookbook revision: the same signed request was allowed twice. Stopping it
  needs a nonce store shared by every instance; not built.
- **No revocation propagation time is claimed.** A revoked agent is refused once the registry status or the log shows
  the revocation, on every instance, with no redeploy. How long that takes depends on DNSid's registry, status caching,
  log and witnesses. Recorded live twice on 2026-11-18 on an earlier pre-cookbook revision: a disposable agent revoked in the portal was refused `NOT_ACTIVE`; the
  portal's revocation time wasn't recorded in either run, so no time to denial is established.
- **DNSSEC is reported as UNKNOWN** by the SDK's Node.js resolvers, so `DNSID_DNSSEC_MODE=validated` or `required`
  refuses every agent (`DNSSECFailed`; read in the SDK 0.37.0 code and unit-tested with a stub resolver, not run on a
  deployment). The default `auto` accepts UNKNOWN: no DNSSEC validation takes place.
- **GET and HEAD only.** Request bodies aren't supported or covered by the signature.
- **The route policy is a fixed demonstration.** Ordinary routes use `DNSID_TRUSTED_GOVERNANCE`; `/api/internal`
  uses the reserved governance. Per-route trust for your own routes is a code change in `src/routes.mjs` and
  `createAuthorizer`.
- **Telling a log-proven revocation from a log failure** (`NOT_ACTIVE` rather than `IDENTITY_UNVERIFIED` or
  `LIFECYCLE_UNVERIFIED`) matches the SDK 0.37.0 error message. If a later SDK words it differently, such a request is
  still refused, under the other code.
- **Not covered:** Next.js applications (they build their own middleware), an origin outside Vercel, and Vercel's
  routing under every alias or platform setting: the recorded live runs cover the production domain and the generated
  deployment URL of one deployment each.
