# Recipe 16 — Architecture

Reference material for [the README](README.md): the processes, which credentials each needs, the signed statement, and every outcome the controller can report.

## Four decisions, four places

| Layer | Question it answers | Decided by |
|---|---|---|
| **DNSid identity verification** | Who signed Rackloria's federation binding, which organization governs that signer, and is the signer still active? | The DNSid SDK, called by Acme's controller (`src/dnsidfed/verify.py`) |
| **Federation trust** | Should Acme's SPIRE hold Rackloria's bundle right now? | Acme's controller, from Acme's policy (`src/dnsidfed/controller.py`, `binding.py`) |
| **Workload authentication** | Is this peer the SPIFFE ID it claims to be? | SPIRE and mTLS, unchanged |
| **Authorization** | May this workload call this API? | Each application's allow-list (`workloads/main.go`) |

DNSid never sees workload traffic. Its evidence feeds one decision: whether Acme's SPIRE holds Rackloria's bundle at all.

## Components

```mermaid
flowchart LR
  subgraph local["DNSid local registry (dnsid CLI, .dnsid-local/)"]
    dns["DNS :7963"]
    reg["Registry, status, C2SP log"]
    proxy["HTTPS proxy :443"]
  end

  subgraph rack["Rackloria (rackloria.test)"]
    pub["Binding publisher (host)<br/>needs signing credentials"]
    rs["SPIRE server<br/>bundle endpoint :18443"]
    sup["supplier-api"]
  end

  subgraph acme["Acme (acme.test)"]
    ctl["Federation controller (host)<br/>public verification inputs"]
    as["SPIRE server"]
    pur["purchasing"]
    inv["inventory"]
  end

  pub -- "reads own CA keys" --> rs
  ctl -- "GET /binding.jws" --> pub
  ctl -- "verify signer: record, keys, status, log" --> local
  ctl -- "GET bundle (checked against the signed key list)" --> rs
  ctl -- "bundle set / delete, federatesWith" --> as
  as -- "via SPIRE agent" --> pur
  pur -- "mTLS" --> inv
  pur -- "mTLS, only while Acme holds Rackloria's bundle" --> sup
  rs -. "ordinary SPIFFE federation, not DNSid-gated" .-> as
```

Text equivalent: Rackloria's publisher reads its own SPIRE server's CA keys and serves a signed binding. Acme's controller fetches the binding, verifies its signer against the DNSid local registry, fetches Rackloria's bundle from its bundle endpoint, and then sets or deletes that bundle in Acme's SPIRE server. Acme's SPIRE agent delivers it to purchasing, which can then reach Rackloria's supplier API over mTLS. Rackloria trusts Acme through ordinary SPIFFE federation, without DNSid.

Both DNSid processes run on the host and reach SPIRE through `scripts/spire-server.sh`, which runs `spire-server` inside the right Compose container (`docker compose exec`). The SPIRE servers, agents and workloads run in the Compose project `recipe16-spiffe`.

## Which credentials each process needs

| Process | Launched by | Needs | Removed from its environment |
|---|---|---|---|
| Rackloria's binding publisher | `dnsid local run … -- env -u DNSID_API_KEY …` | The signer's DNSid identity directory (`DNSID_CONFIG_DIR`, with its private key) | The registry API key |
| Acme's federation controller | `env -i …` (empty environment) | Public verification inputs: Acme's policy, the pinned entity-key thumbprint, the captured log policy, the local registry's TLS root. Plus admin access to Acme's SPIRE. | Everything; it needs no DNSid signing or registry credentials |
| Revocation (Act 3) | `dnsid revoke`, with the registry API key | Rackloria's registry administration | — |

`make verify` checks the first two rows on the running processes (variable names only, never values). This is credential minimization, not isolation: all host processes run under the same OS user, and removing a credential from a process environment does not stop that process from reading credentials stored in files it can access (the local registry keeps its API key under `.dnsid-local/`). In production, run each process under its own security principal.

## The federation binding

A compact JWS (RFC 7515) signed with the signer's Ed25519 key. Its payload (this format belongs to the recipe; DNSid defines no SPIFFE binding):

```json
{"typ": "dnsid-spiffe-federation+v0", "iss": "spire-fed.rackloria.test",
 "trust_domain": "rackloria.test",
 "bundle_endpoint": {"url": "https://127.0.0.1:18443", "spiffe_id": "spiffe://rackloria.test/spire/server"},
 "x509_authorities_spki_sha256": ["<base64url SHA-256 of each CA public key>"],
 "seq": 1795481417, "iat": 1795481417, "exp": 1795482317}
```

The controller takes the signer's name from what the DNSid SDK verified, never from `iss`, and requires the two to match. Every field is checked against the recipe format and Acme's policy; `seq` must never go backwards.

## Controller outcomes

One decision every `poll_interval_s` (5 s). Each one reports what SPIRE actually did.

| Decision | Action | Meaning |
|---|---|---|
| ALLOW | `INSTALLED` | Every check passed; SPIRE now holds the verified bundle |
| ALLOW | `UPDATED` | Rackloria's CA set changed and the new statement covers it; SPIRE holds the new bundle |
| ALLOW | `UNCHANGED` | The SHA-256 hashes of the CA keys SPIRE held matched the verified set, so nothing was written (other bundle fields are not compared) |
| ALLOW | `APPLY_FAILED` | SPIRE didn't take the verified bundle. The controller removed whatever SPIRE held (or reports that this also failed). `/healthz` returns 503. Retried next cycle. |
| DENY | `WITHDRAWN` | A check failed; SPIRE confirmed the bundle and every `federatesWith` for Rackloria are gone |
| DENY | `NONE` | A check failed; SPIRE held nothing to withdraw |
| DENY | `WITHDRAW_FAILED` | A check failed, but SPIRE refused the delete or couldn't be reached. **Trust may still be in place.** `/healthz` returns 503. Retried next cycle. |

The reason names which check failed. SDK errors keep the SDK's own classification (`DNSID_<code>`), except where the SDK's structured fields say more: `GOVERNANCE_NOT_APPROVED` (wrong organization or entity key), `IDENTITY_NOT_ACTIVE` (the status service or the log reports a non-active state), `LOG_INCONSISTENT` (a rolled-back or forked log). Every reason leads to the same action.

"Absent" in SPIRE is recognized only by SPIRE's exact "bundle not found" answer (SPIRE 1.15). Any other CLI failure is an error, so an unreachable SPIRE is never mistaken for "nothing to withdraw". If a later SPIRE release words that answer differently, the controller reports failures rather than passing.

## Bounds on what the controller fetches

| Fetch | Limit |
|---|---|
| Binding (`binding_url`) | 64 KiB, 5 s overall; any HTTP error status is a failure |
| Rackloria's bundle | 1 MiB, 5 s overall; anything but HTTP 200 is a failure |
| SPIRE admin CLI | 20 s per call. A timeout ends the host-side command; it does not prove the operation inside the container was cancelled. |

A response that is too large or too slow is rejected, never truncated. The DNSid SDK applies its own limits to the requests it makes.

## Limits of this design

The README's [Ready for production](README.md#ready-for-production) lists what to change before relying on this pattern. In short: the bundle fetch is not TLS-authenticated (the signed key list is the only protection), log checkpoints are kept in memory only, the entity-key pin is trust on first use, a stopped controller withdraws nothing, and established connections survive withdrawal.
