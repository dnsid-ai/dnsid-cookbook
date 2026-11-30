# Recipe 16 — DNSid-verified SPIFFE/SPIRE federation

> Acme trusts Rackloria's SPIFFE workloads only while a federation statement signed by an active, pinned Rackloria DNSid identity verifies. Revoke that identity and Acme withdraws trust for new connections on its own.

**Spec version:** `dnsid-draft-01`
**Status:** runnable
**Standards used:** [SPIFFE](https://spiffe.io/docs/latest/spiffe-about/overview/) (X.509-SVIDs, trust bundles, federation), RFC 7515 (JWS), RFC 8037 (Ed25519 in JOSE), RFC 7517 (JWK Set), RFC 7638 (JWK thumbprint), RFC 8615 (well-known URIs), [C2SP tlog-checkpoint](https://c2sp.org/tlog-checkpoint) (transparency log)
**Estimated time:** ~20 minutes (the first `make bootstrap` builds three small container images)

---

## What you'll build

Two companies each run their own [SPIRE](https://spiffe.io/docs/latest/spire-about/), the reference implementation of SPIFFE workload identity:

```
          Acme (acme.test)                                     Rackloria (rackloria.test)
  purchasing ──mTLS──> inventory                              supplier-api
      │                                                             ▲
      └──────────────── mTLS, only while Acme trusts Rackloria ─────┘

  federation controller  <── signed federation statement ──  binding publisher
  (verifies with DNSid, then installs or                      (signs as DNSid identity
   withdraws Rackloria's bundle in Acme's SPIRE)               spire-fed.rackloria.test)
```

Acme's purchasing service wants a price quote from Rackloria's supplier API. That only works once Acme's SPIRE holds Rackloria's **trust bundle** (the CA keys that verify Rackloria's workloads). In this recipe the only way that bundle gets into Acme's SPIRE is through Acme's **federation controller**, a small Python process (`src/dnsidfed/`) that installs it after verifying a statement Rackloria signed with a DNSid identity, and removes it again when that verification fails.

You'll run three acts: no trust yet, trust established, and trust withdrawn after Rackloria's signing identity is revoked.

## Why this matters

SPIFFE federation standardizes *how* one trust domain accepts another's workload identities: fetch the other side's bundle from its bundle endpoint. It leaves *whether* to trust that endpoint, and the organization behind it, to each operator, usually as a URL and a CA certificate exchanged once and never revisited.

DNSid adds the missing evidence. Rackloria signs a short statement ("these are our CA keys, this is our bundle endpoint") with a DNSid identity. Anyone can check through DNS which organization governs that identity, whether its keys match, and whether it is still active according to the registry and an append-only transparency log. After this recipe, Acme's trust in Rackloria is tied to a live, revocable identity: revoking one DNSid identity removes the federation on the controller's next check, without anyone touching Acme's systems.

DNSid does not replace SPIFFE, SPIRE, mTLS or application authorization. Four separate decisions happen, in four places:

| Decision | Who decides | Where |
|---|---|---|
| **DNSid identity verification**: who signed this statement, which organization governs them, are they still active? | DNSid SDK, called by Acme's controller | [`src/dnsidfed/verify.py`](src/dnsidfed/verify.py) |
| **Federation trust**: should Acme's SPIRE hold Rackloria's bundle right now? | Acme's controller, from Acme's own policy | [`src/dnsidfed/controller.py`](src/dnsidfed/controller.py), [`config/federation-policy.template.toml`](config/federation-policy.template.toml) |
| **Workload authentication**: is this peer really `spiffe://rackloria.test/supplier-api`? | SPIRE and mTLS, unchanged | SPIRE agents; [`workloads/main.go`](workloads/main.go) |
| **Authorization**: may this caller use this API? | Each application's own allow-list | [`workloads/main.go`](workloads/main.go) (HTTP 403 otherwise) |

DNSid provides identity evidence. Acme decides whether to federate.

## Prerequisites

- Docker 25+ with the `docker compose` plugin (running). The images are `linux/amd64`; on Apple silicon they run under emulation.
- `make`, `curl`, `dig`
- The `dnsid` CLI — `brew install dnsid-ai/tap/dnsid`, or download a binary per the [installation docs](https://docs.dnsid.ai/cli-installation) and put it on `PATH`
- [`uv`](https://docs.astral.sh/uv/) (it installs Python 3.11+ for you)
- A clone of this repo
- Free host ports: **443** (the DNSid local registry's HTTPS proxy), 7963, 7965, 18080–18082, 18085, 18090 and 18443, all on 127.0.0.1. Only one DNSid local registry can hold port 443 at a time.

Tested with `dnsid` CLI 2026.10.29-537b773, dnsid-py v0.36.0, SPIRE 1.15.5 and Python 3.11, 3.13 and 3.14. Python dependencies are pinned in [`pyproject.toml`](pyproject.toml), SPIRE in [`images/`](images/).

## Concepts

- **SPIFFE trust domain, bundle and federation** — a *trust domain* (`acme.test`) is one organization's namespace of workload identities, such as `spiffe://acme.test/purchasing`. SPIRE issues each workload a short-lived X.509 certificate (an *SVID*) for its identity. A trust domain's *bundle* is the set of CA keys that verify its SVIDs. *Federation* means holding another domain's bundle, so your workloads can authenticate its workloads over mTLS.
- **DNSid identity** — a domain that publishes its public keys through DNS. A verifier looks up its `_dnsid.<domain>` TXT record, fetches the keys at the record's `ku=` URL, and checks its live status at the `su=` URL. No certificate authority and no shared secret is involved.
- **Governance ID and entity key** — the record's `gi=` names the organization accountable for the identity (here `rackloria.test`). That organization signs its identities' records with its *entity key*, published at the record's `ek=` URL. Acme pins both, so a valid identity from another organization, or another key claiming to be Rackloria, is rejected.
- **Federation signer and binding** — the *signer* is a DNSid identity under Rackloria's domain, `spire-fed.rackloria.test`, used only to sign the *federation binding*: a JWS (a signed JSON document) naming Rackloria's trust domain, bundle endpoint and the CA keys it vouches for. The signer is not Rackloria's organizational identity; revoking it leaves Rackloria's governance ID and entity key untouched.
- **C2SP transparency log** — an append-only log of every DNSid identity's lifecycle events (issued, revoked, …). Its *checkpoints* are signed snapshots that *witnesses* cosign to confirm everyone sees the same log. Acme requires a fresh, cosigned checkpoint showing the signer ACTIVE.
- **The DNSid local registry** — a complete, disposable DNSid deployment (DNS, registry, transparency log, HTTPS proxy) that the `dnsid` CLI runs in Docker with `dnsid local`. This recipe gives it its own state directory, `.dnsid-local/`, so your default `~/.dnsid-local` is never touched.

## Running system

| Process | Where | Needs | Role |
|---|---|---|---|
| DNS server | local registry container, `127.0.0.1:7963` | — | Serves live `_dnsid.<identity>.test` TXT records |
| Registry + transparency log | local registry container, `127.0.0.1:7965` | — | Issues, revokes and reports identities; C2SP log |
| HTTPS proxy | local registry container, `127.0.0.1:443` | — | Serves identity keys, status and the log policy with a local CA |
| SPIRE servers and agents | Compose project `recipe16-spiffe` | each SPIRE server's CA keys | `acme.test` and `rackloria.test`; Rackloria's bundle endpoint on `127.0.0.1:18443` |
| `acme-purchasing`, `acme-inventory` | Compose; status `:18080`, `:18081` | their SVIDs | Acme's client and internal API |
| `rackloria-supplier-api` | Compose; status `:18082` | its SVID | Rackloria's API; allow-lists `spiffe://acme.test/purchasing` |
| **Binding publisher** (Rackloria) | host process under `dnsid local run`, `:18090` | the signer's DNSid signing credentials; the registry API key is removed from its environment | Signs and serves the federation binding |
| **Federation controller** (Acme) | host process, `:18085` | public verification inputs; Acme's SPIRE admin access | Verifies the binding, then installs or withdraws Rackloria's bundle |

The local registry's containers are CLI-managed. `compose.yaml` contains only SPIRE and the example workloads. The two DNSid processes run on your machine and reach SPIRE through [`scripts/spire-server.sh`](scripts/spire-server.sh), which runs the `spire-server` admin CLI inside the right container. [`architecture.md`](architecture.md) has a diagram and the full list of controller outcomes.

## Step 1 — Bootstrap: local registry, SPIRE and a fresh signer

```bash
make bootstrap
```

[`scripts/bootstrap.sh`](scripts/bootstrap.sh) is one straight sequence:

1. Stops without changing anything if another checkout owns the Compose project `recipe16-spiffe`.
2. **Removes this recipe's previous run**: its containers and volumes, its own DNSid local registry instance, and `.state/`. Nothing outside the recipe is touched. This always happens, even if the next check fails.
3. Checks that every recipe port is free, and stops naming the container if one is taken.
4. Starts the local registry (`dnsid local up --zone test --state .dnsid-local`), then both SPIRE trust domains and the workloads.
5. Issues a **new** federation signer:

   ```bash
   dnsid local agent ensure spire-fed.rackloria.test --state .dnsid-local --upstream http://localhost:18090 -- \
     dnsid log issue --domain spire-fed.rackloria.test
   ```

6. Captures Acme's two trust inputs (Step 2) and writes Acme's policy to `.state/policy.toml`.

Every bootstrap starts over and issues a fresh signer on purpose: Act 3 revokes the signer, and a revoked identity can't sign again, so each run gets a new identity (same name, new keys, in a new local registry). That makes the recipe repeatable. It is not how you manage signers in production (see [Ready for production](#ready-for-production)).

Rackloria (`rackloria.test`) trusts Acme through ordinary SPIFFE federation. Only Acme's acceptance of Rackloria is gated by DNSid, which is why Acme's SPIRE config has no `federates_with` block for Rackloria ([`spire/acme/server.conf`](spire/acme/server.conf)): SPIRE would otherwise fetch Rackloria's bundle on its own.

Look at the signer's published record:

```bash
dig @127.0.0.1 -p 7963 _dnsid.spire-fed.rackloria.test TXT +short
```

```
"v=dnsid-draft-01;ek=https://dnsid.rackloria.test/.well-known/dnsid-ek.json;gi=rackloria.test;ku=https://spire-fed.rackloria.test/.well-known/jwks.json;lr=c2sp-tlog:testnet:https://registry.test#ag-8f51c47e1d7bacbce4548f58;sg=K9EewlMy4flEkrU" "26zJT5FYO8DGrCD5iZ2piAZm-ncWfdOQ2CqgJ1WkVRZLTYUFNXR0DMKzwldweh1Ew87XnDQ;su=https://registry.test/v1/status/spire-fed.rackloria.test"
```

It is one value split into 255-byte DNS strings. `gi=` names Rackloria's organization, `ek=` locates its entity key, `ku=` the signer's keys, `su=` its status, `lr=` its transparency-log entry, and `sg=` is the entity key's signature over the record. (`testnet` inside `lr=` is the log's verification scope, not a CLI command.)

## Step 2 — Write down what Acme trusts

Acme's whole trust decision is one file, [`config/federation-policy.template.toml`](config/federation-policy.template.toml):

```toml
[federation]
trust_domain = "rackloria.test"                 # the SPIFFE trust domain this policy governs
governance_id = "rackloria.test"                # the only DNSid governance ID allowed to speak for it
# Pinned RFC 7638 thumbprint(s) of Rackloria's DNSid entity key. In this recipe they are captured at
# bootstrap from the local registry (trust on first use). In production, confirm them with Rackloria out
# of band. A different entity key under the same governance ID is rejected.
entity_key_thumbprints = __PINS__
signer_pattern = "spire-fed.rackloria.test"     # the DNSid identity allowed to sign the binding (a pattern is allowed)
binding_url = "http://127.0.0.1:18090/binding.jws"   # Rackloria's publisher (content is signed)
bundle_endpoint_url = "https://127.0.0.1:18443"        # Rackloria's SPIFFE bundle endpoint
bundle_endpoint_spiffe_id = "spiffe://rackloria.test/spire/server"
federated_entries = ["spiffe://acme.test/purchasing"]   # only purchasing may federate with Rackloria
```

Bootstrap fills in two values with [`scripts/pin.py`](scripts/pin.py), which sees only three public inputs (`DNSID_DNS_SERVER`, `DNSID_CA_BUNDLE`, `DNSID_LOG_POLICY_URL`):

- **The entity-key pin**: the RFC 7638 thumbprint (a hash that names a key) of the key at the signer record's `ek=` URL. The URL is accepted only if `gi=` is exactly `rackloria.test` and the URL is HTTPS on `rackloria.test` or a subdomain.
- **The transparency log's trust policy**: fetched from `DNSID_LOG_POLICY_URL`, never from anything the log or the identity record says. A log that could name its own trust policy could vouch for itself.

Both are captured from the local registry the first time it is seen (trust on first use). In production, confirm the pin with Rackloria and obtain the log policy out of band.

## Step 3 — Rackloria signs a federation binding

[`src/dnsidfed/publisher.py`](src/dnsidfed/publisher.py) reads Rackloria's current CA keys from its own SPIRE server, puts their SHA-256 hashes into a statement, and signs it with the signer's DNSid key:

```python
def sign(statement: dict) -> str:
    """Sign with this process's DNSid identity (its operational key, via the SDK's JOSE profile)."""
    with identity_manager_from_environment() as manager:
        return JoseProfile.from_identity_manager(manager).create_jws(json.dumps(statement, sort_keys=True).encode())
```

It serves the result at `GET /binding.jws`, and re-signs when Rackloria's CA keys change or the statement nears expiry (statements live 15 minutes). The statement format, `dnsid-spiffe-federation+v0`, belongs to this recipe; [`architecture.md`](architecture.md#the-federation-binding) shows it.

The publisher runs under `dnsid local run`, which supplies the signer's identity, with the registry API key removed from its environment:

```bash
dnsid local run --state .dnsid-local --port 18090 spire-fed.rackloria.test -- \
  env -u DNSID_API_KEY … python -m dnsidfed.publisher --spire-cmd "scripts/spire-server.sh rackloria"
```

(Abridged; the full command is in [`verify/verify.sh`](verify/verify.sh) and under [What to try next](#what-to-try-next).)

The publisher needs its DNSid signing credentials but does not need the registry API key. The recipe removes the API key from the publisher's process environment, and `make verify` checks the running process for that (by variable name only).

That is credential minimization, not isolation. The recipe runs its host processes under the same OS user. Removing credentials from a process environment does not prevent that process from reading credentials stored in accessible files, and the local registry keeps its API key in files under `.dnsid-local/`.

## Step 4 — Acme verifies, then decides

Acme's controller runs **outside** `dnsid local run`, started with an empty environment (`env -i`). The controller performs DNSid verification using public verification inputs. It does not require DNSid signing credentials or registry API credentials. Everything it needs is in its policy file: the DNS server, the local registry's TLS root, the entity-key pin and the log policy. (Like the publisher, it runs as your OS user, so an empty environment is not an access boundary.)

Every 5 seconds, [`Controller.cycle`](src/dnsidfed/controller.py) makes one decision:

```python
            v = self.verify(jws, p, self.checkpoints)                       # [DNSid]
            ...
            if not p.signer_allowed(v.signer):
                raise Rejected("SIGNER_NOT_ALLOWED", f"{v.signer} does not match {p.signer_pattern}")
            stmt = check_statement(v.payload, signer=v.signer, policy=p, now=now, last_seq=self.last_seq)
            evidence["statement"] = {"seq": stmt.seq, "exp": stmt.exp, "spki": sorted(stmt.spki)}
            bundle = covered_bundle(self.fetch_bundle(p.bundle_endpoint_url), stmt)
        except Rejected as r:
            d = self._withdraw(now, r.reason, r.detail, evidence)
        except Exception as exc:  # noqa: BLE001 - a bug or surprise is never a pass
            d = self._withdraw(now, "CONTROLLER_ERROR", f"{type(exc).__name__}: {exc}", evidence)
        else:
            self.last_seq = stmt.seq
            d = self._install(now, bundle, evidence)
```

The DNSid part is [`verify_binding`](src/dnsidfed/verify.py), using the DNSid SDK:

```python
        with new_manager(policy, store) as manager:
            payload, vd = JoseProfile(resolver=manager).verify_jws(jws)        # 1. who signed it
            gi = (vd.record.gi or "").lower().rstrip(".")
            if gi != policy.governance_id:  # the SDK's TrustedEntity enforces this too; checked again here
                raise Rejected("GOVERNANCE_NOT_APPROVED", f"signer is governed by {gi!r}")
            ev = manager.verify_log_evidence(vd)                              # 2 + 3. lifecycle, log
            if ev.logged_state != "ACTIVE":
                raise Rejected("IDENTITY_NOT_ACTIVE", f"the log shows {ev.logged_state}")
```

In order, a cycle checks:

1. **[DNSid] Who signed it.** The SDK resolves the signer's record, checks the record's signature against the pinned entity key, fetches the signer's keys and verifies the JWS.
2. **[DNSid] Is the signer still active.** The SDK asks the registry's status service on every call (`status_check_interval=timedelta(0)`), then requires a fresh, witness-cosigned log checkpoint showing ACTIVE. A brand-new SDK verifier is built every cycle, so no lifecycle answer comes from a cache.
3. **[Acme's policy] Is this the statement Acme expects.** Allowed signer, the right trust domain and bundle endpoint, not expired, and not older than one already accepted (rollback protection).
4. **[Acme's policy] Does it cover what Rackloria serves.** The controller fetches Rackloria's bundle and requires **every** CA key in it to be listed in the signed statement. One uncovered key and nothing is installed.

The controller keeps one in-memory store of the last log checkpoint it trusted and shares it across cycles, so a log that is rolled back or forked between cycles is rejected.

## Step 5 — Install or withdraw, and report what SPIRE did

If every check passes, the controller writes Rackloria's bundle into Acme's SPIRE (`bundle set`) and adds `federatesWith rackloria.test` to the entries listed in the policy's `federated_entries`, here only purchasing's. It doesn't inspect or change any other registration entry. If any check fails, or anything unexpected happens, it withdraws at once: `bundle delete -mode dissociate` removes the bundle and every entry's `federatesWith` for Rackloria. There is no grace period.

Each decision reports what SPIRE actually did, not what the controller intended:

- `ALLOW INSTALLED` or `UPDATED` — the controller wrote the verified bundle. `ALLOW UNCHANGED` — the CA keys SPIRE already held (compared by their SHA-256 hashes) are the verified set, so nothing was written.
- `DENY WITHDRAWN` — SPIRE confirmed the delete. `DENY NONE` — there was nothing to delete.
- `DENY WITHDRAW_FAILED` — SPIRE refused or couldn't be reached, so **trust may still be in place**. The controller says so, `GET /healthz` returns 503, and it tries again next cycle.
- `ALLOW APPLY_FAILED` — SPIRE didn't take the verified bundle. The controller then removes whatever bundle SPIRE holds rather than leave an older one in place.

SPIRE's own changes reach workloads through the SPIRE agents, a few seconds later.

## Run it

```bash
make run
```

`make run` runs `make bootstrap`, then [`verify/verify.sh`](verify/verify.sh) with failed checks reported but not fatal. The script starts the controller and the publisher, and stops both when it exits, including on Ctrl-C. Their logs are in `.state/controller.log` and `.state/publisher.log`.

**Act 1 — No federation yet.** The controller is running, but Rackloria publishes nothing, so it decides `DENY NONE BINDING_UNAVAILABLE`. Purchasing reaches Acme's inventory over mTLS. Its call to Rackloria's supplier fails during the TLS handshake, because Acme's SPIRE holds no `rackloria.test` bundle.

**Act 2 — Rackloria publishes; Acme verifies and federates.** The publisher signs a binding. On its next cycle the controller verifies it and decides `ALLOW INSTALLED OK`. The run then prints the evidence: signer, governing organization, pinned key, registry status and log status. After the SPIRE agent delivers the bundle, purchasing's call to the supplier succeeds, and the supplier's own allow-list admits `spiffe://acme.test/purchasing`. Purchasing also opens one long-lived connection to the supplier for Act 3.

**Act 3 — The signer is revoked; Acme withdraws.** Rackloria revokes `spire-fed.rackloria.test` with `dnsid revoke`, an administrative action that uses the registry API key, which the publisher's environment doesn't contain. Then the run shows, each independently:

- the registry reports the signer `REVOKED`;
- the controller's verification fails, and it withdraws (`DENY WITHDRAWN`), confirmed by asking Acme's SPIRE;
- new cross-domain handshakes fail, and Acme's internal mTLS keeps working;
- the connection opened in Act 2 **keeps working**: withdrawal stops new handshakes, but SPIFFE trust is checked when a connection is made, so established TLS sessions are not closed;
- nothing replaces the revoked signer: later cycles keep denying.

The reason the controller logs is whatever the SDK reported first. On the local registry that is usually `DNSID_TLS_ERROR`: once revoked, the signer's key set answers HTTP 410, so verification fails before the status and log checks. The recipe doesn't guess a lifecycle state from an HTTP error. The registry's `REVOKED` status is checked separately.

## Verify

```bash
make verify
```

This runs the offline unit tests (`make test`: no Docker or network needed; that's the fast check), then a fresh `make bootstrap`, then the three acts with every check asserted. It exits nonzero on any failure and prints the controller's and publisher's logs. Because bootstrap starts over, you can run `make verify` again right away.

From a run on macOS (Apple silicon, Docker Desktop), 2026-11-30; timings differ on every run and are not limits:

```
Act 2 - Rackloria publishes a signed federation binding; Acme verifies it and federates
------------------------------------------------------------------------------
  controller decision: ALLOW INSTALLED OK (6.0 s after the publisher started)
  PASS the controller ALLOWs and installs Rackloria's bundle
  PASS [DNSid] binding signed by the verified identity spire-fed.rackloria.test
  PASS [DNSid] the signer is governed by the pinned organization rackloria.test
  PASS [DNSid] the record-signing entity key matches Acme's pin
  PASS [DNSid] the registry reports the signer ACTIVE (asked live this cycle)
  PASS [C2SP] the transparency log shows the signer ACTIVE
  ...
  PASS publisher's environment names its signing identity (DNSID_CONFIG_DIR, DNSID_DOMAIN)
  PASS publisher's environment has no registry API key (DNSID_API_KEY)
  PASS controller's environment has no DNSID_* variables (no signing or registry credentials)

Act 3 - Rackloria's federation signer is revoked; Acme withdraws trust on its own
------------------------------------------------------------------------------
  PASS the registry reports spire-fed.rackloria.test REVOKED
  revoked at +0.0 s; registry REVOKED confirmed at +0.1 s
  controller decision: DENY WITHDRAWN DNSID_TLS_ERROR (+4.5 s)
  why verification failed: [TLS_ERROR] JWKS fetch returned HTTP 410 for 'https://spire-fed.rackloria.test/.well-known/jwks.json'
  PASS the controller's verification of the binding now fails (DENY)
  PASS the controller withdraws Acme's trust in rackloria.test (SPIRE confirmed the delete)
  PASS Acme's SPIRE no longer holds the rackloria.test bundle
  PASS purchasing no longer federates with rackloria.test
  first refused cross-domain handshake at +8.2 s
  PASS new cross-domain connections fail at the SPIFFE layer
  PASS the connection opened in Act 2 survives withdrawal (same TLS session, still serving)
  PASS Acme internal mTLS still succeeds
  ...
All checks passed.
```

SPIRE and the local registry stay up after the run, so you can inspect what happened:

```bash
curl -s --resolve registry.test:443:127.0.0.1 --cacert .dnsid-local/certs/root-ca.pem \
  https://registry.test/v1/status/spire-fed.rackloria.test      # {"state":"REVOKED",...}
scripts/spire-server.sh acme bundle list -id spiffe://rackloria.test -socketPath /run/spire/server/api.sock
                                                                 # Error: ... bundle not found
```

When you're done:

```bash
make clean
```

It removes this recipe's containers, volumes, network and the three images it built, its local registry instance (`.dnsid-local/`) and `.state/`. Base images, the DNSid local registry image and anything that isn't this recipe's are kept.

## What goes wrong

- **The controller stops.** Withdrawal is something the controller does. If it crashes or is killed, the last installed bundle stays in Acme's SPIRE. This was tested: with the controller killed after Act 2, the signer revoked, and 20 seconds of waiting, new cross-domain handshakes still succeeded. A restarted controller withdraws on its first cycle. Watch `GET http://127.0.0.1:18085/healthz`: it returns 503 when no cycle has finished recently or SPIRE didn't carry out the last decision.
- **SPIRE refuses a change.** A failed verification is not the same as removed trust. If the delete fails, the decision is `WITHDRAW_FAILED`, not `WITHDRAWN`. Trust stays in place until a retry succeeds.
- **Established connections outlive withdrawal.** See Act 3. If that matters for you, give connections a maximum lifetime or re-authenticate in the application.
- **Port 443 is taken.** Usually by another DNSid local registry (yours, or another recipe's). Bootstrap checks ports after it has reset this recipe's own previous run, so that run is gone either way. It then stops and names the container; stop it, then run `make bootstrap` again.
- **Another checkout owns `recipe16-spiffe`.** The Compose project name is fixed, so bootstrap and clean refuse to touch a project created from a different directory. Run `make clean` in that checkout first.
- **Running `verify/verify.sh` twice without bootstrapping.** The second run fails in Act 2: the signer from the last bootstrap is revoked, and the DNSid SDK refuses to sign as a revoked identity (`.state/publisher.log` shows `signing failed`). That's intended. Use `make verify`, which bootstraps first.

## Ready for production

This recipe is the smallest version of the integration that is still secure enough to learn from. It is not a federation platform. Before you rely on the pattern:

- **Authenticate the bundle fetch, and keep continuity.** Here, Acme fetches Rackloria's bundle over TLS without checking the server certificate. The bundle is trusted only because every CA key in it must be listed in the signed statement. So anyone who controls **both** Rackloria's federation signing key **and** the bundle response Acme receives can get a CA of their choosing installed. Production should authenticate later fetches with the bundle already approved (SPIFFE's `https_spiffe` profile), and require each new CA set to be introduced by the previous one.
- **Keep log checkpoints durably.** The controller remembers the last trusted transparency-log checkpoint only in memory. After a restart it trusts the first checkpoint it sees again, so a rollback that happens across a restart goes unnoticed. Persist the store, and treat its loss as an incident.
- **Keep statement sequence continuity.** The controller also keeps the highest accepted statement sequence in memory. Restarting it loses that history, so an older, otherwise valid statement may be accepted again while it is still within its validity window (here, up to 15 minutes after it was signed). Production deployments should preserve statement-sequence continuity across restarts.
- **Provision the entity-key pin out of band.** Bootstrap pins whatever key the local registry serves. In production, confirm Rackloria's entity-key thumbprint with Rackloria directly, and get the log policy from your log operator.
- **Manage signers deliberately.** `make bootstrap` deletes everything and issues a fresh signer every time, to make the demo repeatable. That is not a lifecycle pattern. Plan rotation with overlapping signers (`signer_pattern` can allow more than one), and **never replace a revoked signer automatically**: revocation is a decision someone made, and replacing it should be one too.
- **Monitor the controller.** A stopped controller withdraws nothing. Run it supervised, alert on `/healthz`, and alert on `WITHDRAW_FAILED` and `APPLY_FAILED`.
- **Choose how strict withdrawal should be.** Any failure here withdraws at once, including a brief outage of Rackloria's publisher or your DNS. That's the safe default for a demo, at the cost of availability. A bounded grace period for transient errors trades some safety back for availability; decide that explicitly.
- **Decide what happens to open connections.** Withdrawal does not close established sessions. Bound connection lifetimes if that matters.
- **Expect ambiguous SPIRE outcomes.** A timeout of the host-side SPIRE administration command does not necessarily prove that the operation inside the container was cancelled; a timed-out operation could complete later. This is a limitation of the implementation, not something observed in a run. Each later cycle re-reads the bundle SPIRE holds and deletes or rewrites it to match its own decision, but that is not guaranteed to succeed. Production deployments should account for ambiguous administrative outcomes and reconcile against actual SPIRE state.
- **Give the controller only the SPIRE access it needs.** Here it reaches SPIRE through `docker compose exec`, and Docker access is effectively root on the host. In production, give it only the SPIRE server's admin socket or an admin SPIFFE ID.
- **Isolate credentials.** This recipe minimizes credentials but does not isolate them. In production, run the publisher under a separate security principal with access only to its required signing credentials. Restrict access to registry administration credentials and their storage. Keep the signing key in a KMS or HSM (the SDK warns that local file keys are unsuitable for production). The controller needs no DNSid credentials; give it its own principal too.
- **Keep an audit trail.** The controller prints each decision with its evidence to stdout and keeps only the last 20 in memory. Ship decisions to durable, tamper-evident storage.

## What to try next

- **Watch a different rejection.** Run `make bootstrap`, then start Rackloria's publisher in a second terminal:

  ```bash
  dnsid local run --state .dnsid-local --port 18090 spire-fed.rackloria.test -- \
    env -u DNSID_API_KEY PYTHONPATH=src BINDING_TRUST_DOMAIN=rackloria.test \
    BINDING_ENDPOINT_URL=https://127.0.0.1:18443 BINDING_ENDPOINT_SPIFFE_ID=spiffe://rackloria.test/spire/server \
    .venv/bin/python -m dnsidfed.publisher --spire-cmd "scripts/spire-server.sh rackloria"
  ```

  Change one character of `entity_key_thumbprints` in `.state/policy.toml`, then run a single controller cycle:

  ```bash
  PYTHONPATH=src .venv/bin/python -m dnsidfed.controller --policy .state/policy.toml --once \
    --spire-cmd "scripts/spire-server.sh acme" | head -1
  ```

  It decides `DENY` with `GOVERNANCE_NOT_APPROVED`: the identity is valid and active, but its record wasn't signed by the entity key Acme pinned. `make bootstrap` puts everything back.
- **Read the tests as a specification.** [`tests/test_controller.py`](tests/test_controller.py) walks every way a cycle can fail, and what Acme's SPIRE holds afterwards.
- **Recipe 12 — A2A protocol + DNSid** and **Recipe 31 — LangGraph agent with a DNSid identity** use DNSid identities to sign and verify individual requests, rather than to gate a federation.

## Glossary

- **Bundle endpoint** — the HTTPS URL where a SPIRE server publishes its trust domain's current bundle for federated peers.
- **Checkpoint** — a signed statement of a transparency log's size and root hash at one moment; witnesses cosign it to confirm they saw the same log.
- **JWS** — JSON Web Signature (RFC 7515): a JSON payload plus a signature over it, sent as one compact string.
- **mTLS** — mutual TLS: both sides of a connection present certificates. In SPIFFE, those certificates are SVIDs.
- **SPKI hash** — SHA-256 of a public key's encoding; names a CA key independently of the certificate that carries it.
- **SVID** — SPIFFE Verifiable Identity Document; here, a short-lived X.509 certificate naming a workload's SPIFFE ID.
