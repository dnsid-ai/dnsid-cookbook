# Security model

What the verifier checks, what an ALLOW does and doesn't establish, and the recipe's limits. See the
[README](../README.md#status-and-security-limitations) for the deployment summary.

## How it works

Every request to the verifier is checked in this order (`src/verifier/handler.js`): the `Host` and the scheme (HTTPS
only), the method and framing (GET or HEAD, no content), the route; then `src/verifier/decide.js`: exactly one RFC 9421
signature covering `@method`, `@authority` and `@target-uri`, `created` within 300 s (30 s skew), the signer's DNSid
identity (its signed `_dnsid` record, entity and operational keys, status document), its governance ID against the
route's trusted list (inside the SDK's `trustedEntities` and again explicitly, with any key pin), `verifyNonRevocation()`
against the DNSid-managed log, and the verifier's own lifecycle check. Then the deadline once more, and only then the
origin request, built from scratch with the verified identity headers and the origin secret. Anything that fails, or
can't be checked within 2,500 ms, is the verifier's 403; nothing is forwarded.

Every evidence fetch goes through one transport (`src/verifier/transport.js`): HTTPS on 443 to a DNS name, resolved over
DNS over HTTPS, refused if any address is non-public, fetched through a dynamic backend bound to the checked address,
no redirects, size and request caps.

## Lifecycle and freshness

| Check | Done by | Rule |
|---|---|---|
| Lifecycle history | SDK | Verified against a checkpoint signed by the log's key and cosigned by its witnesses, from the identity's stream bundle (`trusted-index`) or, without one, a scan of the log (`full-scan`) |
| Logged state | verifier | `ACTIVE` only; `REVOKED` is `revoked`, anything else `not_active` |
| Evidence age | verifier | The evidence's freshness time present, at most 5 s in the future and at most 300 s old, else `evidence_stale` |
| Status document | SDK | Fetched on every request, never cached; a non-active status is refused |

**What an ALLOW establishes.** At decision time, the signer's lifecycle history, verified against a witnessed
checkpoint no older than 300 s, showed it ACTIVE, and its status document didn't say otherwise.

**The 300 s bound is on the evidence's age, not on the time from a revocation to its enforcement.** A revocation reaches
the log evidence only after the registry submits it, the log integrates it and the witnesses cosign a checkpoint with
it; this recipe controls none of those delays and hasn't measured them. The status document usually says REVOKED
sooner, but it isn't witnessed evidence. The recorded revocation (2026-11-17) shows refusal on the deployment that had
allowed the agent; it doesn't establish the time from revocation to the first refusal.

## Known limitations

- **No replay protection.** A captured request is accepted again within its 300 s window (observed live). Use it for
  read-only APIs, or add replay protection before writes.
- **Checkpoint history is rebuilt for every request.** Each request runs in a fresh sandbox, and the verifier builds a
  new log registry and checkpoint store for every verification pass. Protection against a rolled-back or forked log
  rests on the witness cosignature and the 300 s age limit alone; the reference AWS integration keeps checkpoints across
  requests in a warm execution environment, this one keeps none.
- **Fixed in code: DNSSEC mode and the windows.** The SDK's DNSSEC mode is `auto` (an unsigned zone is accepted, a
  failed validation refused), and the signature window (300 s, 30 s skew) and the evidence age (300 s) are constants
  in `src/verifier/limits.js`; an operator can't change them in configuration,
  as the reference AWS integration allows. Its signature skew (30 s) is looser than that recipe's default (5 s).
- **The deploy token.** The scripts were run with a token of Fastly's `global` scope; no narrower token was tested.
- **Builds aren't reproducible.** Two builds of unchanged source give the same JavaScript bundle but different Wasm and
  packages (the Compute runtime's pre-initialized snapshot differs from build to build; observed on 2026-11-18), so the
  files hash in the deployment record identifies the package `scripts/deploy.sh` uploaded, not the source it came from,
  and every `--update` uploads a new package version. Which Demo Bank to activate is decided on the bundle digest
  (`pkg/build-info.json`), which is the same for the same source.
- **An update is checked, not proven safe.** It is staged and checked with one readiness agent before it serves, and
  checked again on production (`scripts/deploy.sh --update`); a fault those requests don't
  reach can still ship. The serving policy slot is never written by an update, and the previous version and its slot
  are kept to roll back to. With `--no-staging`, the new verifier serves before any check, until the production check
  fails and the revert has propagated. Staging traffic is billed as production. Built 2026-11-24; NOT YET TESTED on
  Fastly, including the staging address's field and how long a reactivation takes to serve.
- **Cached keys.** DNS answers and the `ek` and `ku` documents go through Fastly's HTTP cache for as long as their
  publishers' `Cache-Control` allows; a withdrawn key that isn't revoked can still be accepted at a location until its
  copy expires. Status and log evidence are never cached.
- **The origin must refuse calls around the verifier.** Demo Bank does (the origin secret); another API behind the
  verifier receives that secret on every allowed request but can't check it as the recipe stands.
- **Trusted parties.** Cloudflare's DNS-over-HTTPS resolver for DNS answers and their DNSSEC status, and Fastly to
  connect to the address it is given. Sandbox identities' zones are unsigned (`dnssec: UNSIGNED`).
- **A second cryptographic path.** Compute's Web Crypto verifies the log's Ed25519 signatures in a rehearsal pass; the
  authoritative pass answers from those results and checks anything else in JavaScript (`src/verifier/prewarm.js`). The
  rehearsal decides nothing. One verification holds the shim's hooks at a time ([below](#the-ed25519-hooks)).
- **CPU time over Fastly's documented limit.** By Fastly's stats an allowed verification used about 410 ms of CPU
  (2026-11-19: 406.0 to 417.0 ms per request) against the 50 ms Fastly documents for one execution. The test account
  didn't enforce it: no request was ended and none answered `503`. Behavior under an enforced 50 ms limit was not
  tested; Fastly documents that a program over its limit is ended with a `503` (`scripts/test-perf.sh`).
- **Not measured on a deployment:** a forced full scan on Fastly, and a forced CPU
  overrun. A full scan of the partners log completes locally from a recording (14 backend requests, four dynamic
  backends, 2026-11-18), with the clock frozen at the recording's time, so its time against the 2,500 ms budget is not
  measured there; its time and CPU on Fastly are unproven.
- **A revoked agent's reason changes.** It is refused as `revoked` while its record is published and as
  `identity_not_found` once the record is withdrawn (two days after a revocation, 2026-11-19): still refused, but a
  log line or a test can no longer tell it was revoked.
- **GET and HEAD only.**

## The Ed25519 hooks

The shim's hooks are one module-level object (`src/shims/crypto.js`, `ed25519Hooks`). Fastly runs one request in an
instance by default (`maxRequests` defaults to 1 in `@fastly/js-compute`'s `types/experimental.d.ts`) and the verifier
never opts into reuse, but the code doesn't depend on that:

- One verification holds the turn (`src/verifier/prewarm.js`, `takeTurn`). One that starts meanwhile waits, until its
  own deadline, and is then refused `verification_timeout`. Each pass is bounded by the deadline, and the turn is
  released in `finally`. A pass still running after its deadline (an orphan) keeps the next verification waiting
  until it ends, or until the hold limit (`HOOK_HOLD_LIMIT_MS`, 5,000 ms from when it took the turn; Fastly's own limit
  on a request is 60 s on trial accounts, 2 minutes otherwise). Then it is abandoned and the hooks go to the next
  verification, so a pass that never ends can't refuse every later one.
- Each turn has a generation, which moves on when a turn is handed out and when one is abandoned. The shim answers
  only the turn of the current generation; a pass of an abandoned turn that returns is refused
  (`verification_timeout`), never allowed; its release releases nothing. What it might still ask the shim is answered
  in the holder's state: recorded in a rehearsal (then verified with Web Crypto like any other triple), or the real
  result in an authoritative pass, so it can't make the holder's answers untrue. It gets no new evidence either: past
  its deadline the transport refuses every request (`budget.check`).
- The shim checks the turn on every answer (`src/shims/crypto.js`, `turnProblem`). It records only in a rehearsal,
  and answers from the table only in an authoritative pass. Any other state refuses the verification
  (`internal_error`), whatever the log package makes of the throw: a recorder and a table both installed, an answer
  between passes, or an orphan still running while someone holds the turn.

**Each pass gets its own copy of the fetched evidence.** `fetchEvidence` (`src/verifier/transport.js`) fetches each
response once per request (`memo`), so the rehearsal costs no backend requests of its own (one verification may make
24, `src/verifier/limits.js`; Fastly allows 32, and one is the origin's). Every caller is handed its own copy
(`copyBytes`, a plain `Uint8Array`, anything else refused; `copyDohAnswer`, new arrays and objects; never a JSON round
trip), so nothing one pass does to what it was given reaches the other. The bytes come only from addresses the
transport checked, and the authoritative pass verifies them again in full.

**The audit of the SDK paths that reach the shim, SDK 0.37.0** (the eight `@dnsid-ai` packages the lockfile
installs, all 0.37.0). It holds for that version only. `AUDITED_SDK` (`src/verifier/prewarm.js`) names the version
and the packages, and `tests/unit/evidence.test.mjs` fails when `package.json` pins, or `package-lock.json` installs,
any `@dnsid-ai` package that isn't one of them at that version. **The re-audit rule:** before the SDK is changed, the
checks below are repeated on the new version's source, then `AUDITED_SDK` is updated, in that order.

- **Node's synchronous `crypto.verify` (the shim):** only `@dnsid-ai/log-c2sp-tlog`, in two places.
  - `verifyNoteSignature` (`dist/index.js:119`) checks the checkpoint's log signatures (`verifyCheckpointSignature`, line
    107, required at line 210) and the witness cosignatures (`verifiedCosignatureTimestamp`, line 110, the quorum at
    line 313). A throw is caught there and counts as `false`.
  - `verifyBundleSignature` (`dist/index.js:1457`) checks the stream bundle's signature. A throw or `false` is
    `invalid stream bundle signature`.
  - Either way, a refusal from the shim can only make a signature fail, never pass.
- **Web Crypto directly, never the shim:** the RFC 9421 request signature, the identity records' keys and the log's
  lifecycle event signatures (`@dnsid-ai/protocol` `verifyWithKey`, `dist/index.js:660`, `crypto.subtle.verify`;
  `log-c2sp-tlog` `verifyEventSignature`, line 1004, calls it).
- **The shim's other calls:** `createHash` (SHA-256) from `log-c2sp-tlog`. `@dnsid-ai/transport`, which imports
  `randomInt`, is replaced at build by `src/shims/transport.js` (`scripts/build.mjs`). `@dnsid-ai/sdk`'s
  `createPrivateKey` (`dist/node.js`) is signing-only and not in the Compute build.
- **State kept between calls:** none found.
  - The verifier builds the log registry, its checkpoint store and the identity cache afresh for each pass
    (`src/verifier/decide.js`, `createIdentityStack`).
  - The packages' module-level declarations are constants (algorithm and tag sets, size limits). There is no
    module-level `let` and no module-level cache.

**What the tests show.** `tests/unit/evidence.test.mjs` corrupts, on its own, each of the three signatures the
rehearsal can reach (the log's on a checkpoint, the witness's cosignature, and the stream bundle's) in recorded real
evidence, and the authoritative pass refuses each (both alone and under overlapping verifications). In an earlier
pre-cookbook test run against Fastly's local Compute runtime, two mutant controls also confirmed the refusals rest on
that pass: a Web Crypto stub answering
"valid" for everything caused each corrupted signature to be accepted (`ACTIVE`), and a recorder left answering in the
authoritative pass was refused by the hooks' own check (`internal_error`). The test of a changed stream bundle state
isn't one of them: a content check refuses it whatever the signature says.

**Finding: overlapping verifications could accept a forged signature.** As the hooks stood before the turn (to
2026-11-20), two verifications overlapping in one sandbox shared them: the second's rehearsal recorder, answering
"valid", answered the first one's authoritative checks. `tests/unit/evidence.test.mjs` ("refused alone and in both
orders of an overlap") starts each verification as the other's rehearsal ends: against those hooks the forged one is
allowed, and against the turn it is refused. On Fastly one request runs in a sandbox at a time (above), so this is the
platform's documented behaviour, not this code, protecting deployments that ran the earlier hooks; the turn is what
protects any host that runs requests concurrently.
