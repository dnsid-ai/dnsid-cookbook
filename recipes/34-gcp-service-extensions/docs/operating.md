# Operating the Google Cloud deployment

How to choose whom the deployment trusts, tighten its checks, preview and change it, roll it back, keep its certificate
valid, and what it is billed for. The quick start (README.md) needs none of this; a deployment you keep for more than a
trial does.

**Mostly locally tested.** The 2026-11-19 pre-cookbook run deployed from `363fd3f` with the 0.1.1 version change and used `49da75b` for subsequent steps. It covered the preview of a new deployment and of
an update, the refusal without `--update`, one update with `--settings` (a key pin for `dnsid-sandbox.io`, after the
live tests had run: one resource changed, the verifier's service, as the preview said; the agent was still allowed and
an unsigned request still refused), and the teardown preview. Not on a deployment: any other setting (and
`--settings` keeping what a file leaves out), an update of the trusted list, rolling back, and the deployer roles.
The earlier live run of 2026-11-18 (build `b22fb8feaa7b`) deployed with the default settings, and the verifier's refusal to start without a trust
setting is the one addition it exercised (the deploy script set the trust). None of these live Google Cloud runs have been
repeated on this cookbook revision. The rest are tested offline against simulated cloud/Terraform commands and in the
verifier's own unit tests under `tests/unit/`.

## Reading live case labels

The `id` in [the live cases](../scripts/live/cases.ts) names the individual check. The `edge` label groups related checks in the report. Multiple cases can share a label.

| Group | What it checks |
|---|---|
| `EDGE-01`, `EDGE-02`, `EDGE-03` | Trusted reads and account policy, missing or invalid signatures, and identity mismatch |
| `EDGE-04`, `EDGE-05`, `EDGE-06` | Governance trust, revoked identity and evidence freshness |
| `EDGE-08`, `EDGE-09` | Expired signatures and paths that could bypass authorization or reuse cached results |
| `ADD-01`, `ADD-02` | Verifier outage and request fidelity across HTTP versions, paths, headers and bodies |
| `ADD-03`, `ADD-04` | [Forwarding rule inventory](../scripts/lib/inventory.ts), forged headers and direct backend access |
| `ADD-05`, `ADD-07`, `ADD-08` | Verification time, replay within the allowed window and method restrictions |

## Choosing whom to trust

The edge lets through only agents whose governance ID (the organization accountable for them) is in
`DNSID_TRUSTED_GOVERNANCE`. When it is unset on a new deployment of the sample API as shipped (Demo Bank, the quick
start), `scripts/deploy.sh` sets it to `dnsid-sandbox.io` and says so before it creates anything: that trusts **every
agent of the shared DNSid sandbox organization**, every Partner Preview Portal agent, not only yours. For any other API
(a copy whose Demo Bank files or image build differ from the shipped ones) there is no default: the deploy refuses
until the list is set. DNSid shows who an agent is and which organization answers for it; which agents may call an API
is its owner's decision. The verifier itself has no default: it refuses to start without the setting.

To trust only your own organization, find its governance ID from one of its agents. This verifies the agent the way the
verifier does, but with no trust policy, and prints its governance ID, its entity-key thumbprint (for a pin), its log
reference, its DNSSEC state and its lifecycle evidence (it needs `npm ci` first, and sends nothing to any edge):

```sh
node --input-type=module -e 'const { inspectIdentity } = await import("./scripts/live/status.ts"); console.log(JSON.stringify(await inspectIdentity(process.argv[1]), null, 2))' <agent domain>
```

Check that `lifecycle.loggedState` is `ACTIVE` and that the governance ID is the organization you mean, then deploy with
`DNSID_TRUSTED_GOVERNANCE=<governance ID>`. A verified identity is not thereby trusted: trusting it is your decision.

A rerun keeps the governance the deployment was made with when the variable is unset; a different value is a change,
which needs `--update` (below). It is never silently replaced by the default.

## Tightening the checks: `--settings <file>`

`scripts/deploy.sh --settings <file>` gives the verifier these settings, from a JSON file. The file changes only what it
gives: a new deployment starts from the defaults, a rerun from the settings the deployment has, and every setting the
file leaves out is kept. To remove a setting (back to its default), give it as `null`; for pins, `{"entityKeyPins":
{"<governance ID>": null}}` removes one organization's and `{"entityKeyPins": null}` removes them all. Before anything
is applied (and in the preview) the script prints each setting as `kept`, `changed` or `removed`, with its value before
and after. Unknown keys, values out of range, malformed pins and pins for a governance ID that isn't trusted (also after
a trust change: remove its pins in the same run) are refused before anything is created, and again by the verifier when
it starts. Governance IDs are compared the way the trust list is: case and a trailing dot don't matter.

```json
{
  "entityKeyPins": { "your-governance.example": ["<43-character RFC 7638 SHA-256 thumbprint>"] },
  "dnssecMode": "auto",
  "signatureMaxAgeSeconds": 300,
  "signatureClockSkewSeconds": 5,
  "evidenceMaxAgeSeconds": 300
}
```

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `entityKeyPins` | none | per trusted governance ID, a non-empty list | The signer's current entity key must match one of these thumbprints. Update the pin before the entity key rotates, or every request is refused (`governance_not_trusted`). |
| `dnssecMode` | `auto` | `auto`, `validated`, `required` | DNSSEC enforcement. **With the SDK's own resolver, which reports DNSSEC as UNKNOWN, `validated` and `required` refuse every request**; they need a DNSSEC-validating resolver, which this recipe doesn't supply. The deploy says so and stops unless given `--confirm-dnssec`. |
| `signatureMaxAgeSeconds` | 300 | 1 to 300 | The oldest a signature's `created` may be (and the longest `expires` may follow it). |
| `signatureClockSkewSeconds` | 5 | 0 to 5 | How far ahead of the verifier's clock `created` may be (and how long after `expires`). |
| `evidenceMaxAgeSeconds` | 300 | 1 to 300 | The oldest the lifecycle evidence's witnessed freshness time may be. |

The limits can only be tightened: none can be raised past the default. The settings reach the verifier as environment
variables (`DNSID_ENTITY_KEY_PINS`, `DNSID_DNSSEC_MODE`, `DNSID_SIGNATURE_MAX_AGE_S`, `DNSID_SIGNATURE_CLOCK_SKEW_S`,
`DNSID_EVIDENCE_MAX_AGE_S`; `src/settings.ts`). A rerun without `--settings` keeps the settings the deployment has.
The live governance case (`deny-untrusted-governance`) removes the agent's organization's pins with its trust and puts
both back together, so it runs with pins configured.

One more verifier setting is not in the settings file: `DNSID_SERVED_AUTHORITIES`, the authorities the deployment
serves (comma-separated `<host>[:<port>]`, normalized as the signature check normalizes `@authority`: the host in lower
case, `:443` dropped). `infra/service/main.tf` sets it to the load balancer's own address, so a request whose
`:authority` is anything else is refused with 403 `authority_not_served` before its signature is checked: a signature
an agent made for another host never verifies here, even though the URL map sends every `Host` to Demo Bank. It is
required: the verifier refuses to start without it, or with it empty or malformed (`src/settings.ts`). A deployment
reached by a domain name of its own would set it to that name (`infra/service/main.tf`); the recipe has none.

## Previewing and changing a deployment

- **Preview:** `scripts/deploy.sh --dry-run` checks the inputs and the settings file as the verifier checks them at
  startup, and prints whether a real run would CREATE a new deployment, RESUME an unfinished one or UPDATE one, the
  trust and settings it would set, and what would change. It creates nothing: no state directory, no login, no call to
  Google Cloud; it needs Node.js only, not gcloud or Terraform. Preview an update with the deployment's own
  `STATE_DIR`: with another (or none, in another project), it previews a new deployment and says nothing about the
  update.
- **Update:** a deployment that finished is changed only with `--update`. Without it the script refuses (exit 2), so a
  rerun can't change someone's deployment by accident. An unfinished deployment rerun with the same inputs just
  resumes; with a different trust or settings it also needs `--update`. An update applies both Terraform stages again,
  and Terraform changes only what differs: a new trust or new settings change one resource, the verifier's Cloud Run
  service (a new revision), and the service stage then ends `Resources: 0 added, 1 changed, 0 destroyed`; the address,
  the certificate and its key, the attestation key, the service accounts and the load balancer stay. That holds after
  the live tests too: they change both Cloud Run services with `gcloud` and put them back, which leaves gcloud's own
  name and version on the services, and the service stage ignores those two fields so an update after the live tests
  leaves Demo Bank's service untouched. Anything else
  changed on the deployment's resources outside these scripts is put back by the same apply, and no preview can list
  that: the preview makes no call to Google Cloud. The images are rebuilt only when the source changed (an image
  already built for the same source is reused), and then both services get a new revision. It waits for readiness
  again and ends, as a new deployment does, `Deployed <name> in <N>s`. Its
  `DEPLOY_OUT` is removed before the service stage applies and written again, unconfirmed and then confirmed, so a file
  older than the change is never left to restore from; if the readiness wait fails, rerun `scripts/deploy.sh` (it
  resumes). Past the certificate's seven days an update is untried: tear down and deploy (The certificate, below).
- **Review an update:** run `--dry-run` first with the same inputs; after the update, run the live tests
  (`scripts/test-live.sh`) or at least one signed and one unsigned request, with `DEPLOY_OUT` the file the update
  wrote:

  ```sh
  DEPLOY_OUT=<deploy-out.json> DNSID_AGENT_ID=<agent> DNSID_AGENT_KEY_FILE=<its private key> MODE=allow scripts/test-live.sh
  DEPLOY_OUT=<deploy-out.json> node scripts/live/request.ts unsigned
  ```

  The first ends `1/1 passed`; the second prints `✓ as expected: the verifier's 403 signature_missing` and exits 0.

Options the script doesn't know are refused, as is `--dry-run` with `--update`.

- **Preview a teardown:** `scripts/teardown.sh --dry-run` logs in, makes the teardown's checks (the account, and every
  resource in the state read back as the deployment's), lists what each stage's state holds (what would be removed,
  and apart from it the API enablements, which would only be dropped from the state: the APIs stay enabled) and what
  exists in the project by the deployment's name, and exits: nothing is cancelled or removed and the state is kept.
  Other options are refused before anything runs. The teardown itself asks once from a terminal, after its checks;
  not from a terminal it needs `--yes` (`CI=true`, as CI systems set it, confirms it too).
- **A deployment record lacking a recorded account** is refused by teardown.
  `scripts/teardown.sh --dry-run --record-account` shows the signed-in account and the checks;
  `scripts/teardown.sh --record-account` records that account as the deployment's, and goes on, only when every
  resource in the state passes them.
- **An update or a resume reads the deployment back first.** Before it applies anything, `scripts/deploy.sh` requires
  the account the deployment was made with and reads every resource in both stages' state back from the project, as
  the teardown does; on a mismatch it stops with `NOT THIS DEPLOYMENT'S`, and nothing is applied and the record is
  unchanged.
- **A signed request at the end of the deploy:** with `DNSID_AGENT_ID` and `DNSID_AGENT_KEY_FILE` set (and `npm ci`
  run), the deploy ends by checking that this agent's signed `GET /accounts` is served by Demo Bank as that agent, as
  well as the refusals it always checks; without them it ends `Status: deployed, not verified with a signed request`.
  The key is only read to sign: it is not written to the state, the record, `DEPLOY_OUT` or the output.

## Rolling back

There is no separate rollback command. Two ways, neither yet exercised on a deployment:

- **The previous revision, in place:** check out the previous revision of the recipe and run `scripts/deploy.sh --update`
  with the inputs you used before. It rebuilds the images from that source and applies both stages. If an older record
  lacks the signed-in account, take it back with `scripts/teardown.sh --record-account` or roll back from nothing.
- **From nothing:** `scripts/teardown.sh`, then `scripts/deploy.sh` from the version you want. This is the path the
  live runs have exercised (deploy, test, tear down), and it also issues a new certificate.

## The certificate

The quick start's certificate is self-signed for the deployment's IP address and valid for **seven days** (168 hours)
from the service stage's first apply. Nothing renews it while it is valid, and whether an `--update` after it has
expired would re-create it hasn't been tried. When it expires, clients that pin it (such as the live tests and
`scripts/live/request.ts`) fail at TLS. To keep going, tear the deployment down and deploy again from nothing
(the tested way): the new deployment has a new certificate, and a new `DEPLOY_OUT` with its fingerprint. `DEPLOY_OUT`
records its end (`tls.not_after`). For more than a trial, use a Google-managed certificate on a domain you control; that
is not part of this recipe (it needs DNS for the domain and can take more than an hour to be served).

## What it is billed for

No cost was measured for this recipe. While it is deployed, the project is billed, at Google's prices, for:

- **the load balancer**: the forwarding rule by the hour, and the data it processes;
- **the authorization extension**: Service Extensions' own charges, if any, per callout;
- **the verifier on Cloud Run**: one instance always running with its CPU always allocated (1 vCPU, 512 MiB; up to 3
  instances under load), so it is billed for every hour the deployment exists, whether or not requests arrive;
- **Demo Bank on Cloud Run**: one instance kept (256 MiB), its CPU billed only while it handles requests;
- **the reserved global IP address** while it is reserved;
- **Cloud Build** for each image build, **Artifact Registry** for the stored images and **Cloud Storage** for the
  uploaded source and build logs;
- **Cloud Logging** for the records written (the verifier and Demo Bank write one per request).

`scripts/teardown.sh` removes all of it except the enabled APIs, which cost nothing. Use Google's pricing calculator for
your region before leaving a deployment up.

## The deployer's permissions

The locked Google provider (8.11.0) issues a separate `setLabels` request after creating the labeled
[global address](https://github.com/hashicorp/terraform-provider-google/blob/v8.11.0/google/services/compute/resource_compute_global_address.go#L404-L437)
and [forwarding rule](https://github.com/hashicorp/terraform-provider-google/blob/v8.11.0/google/services/compute/resource_compute_global_forwarding_rule.go#L737-L771).
The sample role therefore includes [`compute.globalAddresses.setLabels`](https://docs.cloud.google.com/compute/docs/reference/rest/v1/globalAddresses/setLabels)
and [`compute.globalForwardingRules.setLabels`](https://docs.cloud.google.com/compute/docs/reference/rest/v1/globalForwardingRules/setLabels).
The role test checks the permission list locally. Only a hosted deployment can validate the complete role.

`infra/deployer-role.yaml` is a starting point for a least-privilege custom role, instead of the project's Owner role.
**It is untested: no deployment has used it yet**, as far as the records show: on earlier pre-cookbook revisions, the
deployments through 2026-11-18 ran with the project's Owner role, and the deployer service account runs on 2026-11-19
and 2026-11-22 did not record their exact IAM roles. Create
it and grant it to the deployer:

```sh
gcloud iam roles create dnsidGseDeployer --project=<project> --file=infra/deployer-role.yaml
gcloud projects add-iam-policy-binding <project> --member=user:<you> --role=projects/<project>/roles/dnsidGseDeployer
gcloud iam roles create dnsidGseDeployerStorage --project=<project> --file=infra/deployer-storage-role.yaml
gcloud projects add-iam-policy-binding <project> --member=user:<you> --role=projects/<project>/roles/dnsidGseDeployerStorage \
  --condition='title=dnsid-gse buckets,expression=resource.name.startsWith("projects/_/buckets/dnsid-gse-")'
```

The second role holds what acts inside the build bucket (its objects, its IAM policy, its deletion), granted only on
buckets named `dnsid-gse-*`. The rest stays project-wide: a custom role can't name resources, and the deployment's
names are generated when it is made. That includes `iam.serviceAccounts.actAs` on every service account in the
project, Cloud Run update, delete and IAM policy on every service, and Artifact Registry delete and IAM policy on every
repository. Deploy into a project that holds nothing else, so that project-wide means this deployment only.

If a step is refused, the error names the missing permission. The role can set IAM policies on the project's Cloud Run
services, Artifact Registry repositories and Cloud Storage buckets (the deployment itself grants only on its own image
repository and bucket, and disables its services' invoker check); it can't grant project roles.
