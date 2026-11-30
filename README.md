# dnsid-cookbook

Practical recipes for building with DNSid — DNS-anchored identity for agents and services. New to DNSid? See [WHAT_DNSID_IS.md](WHAT_DNSID_IS.md).

## Browse

[INDEX.md](INDEX.md) lists every recipe, organized by where DNSid shows up: **Publish → Verify → Federate → Operate**, plus a Standards map and Anti-recipes.

## Recipe structure

Every recipe lives in `recipes/NN-slug/` with a `README.md` that follows [RECIPE_TEMPLATE.md](RECIPE_TEMPLATE.md). Every locally runnable recipe uses the [`dnsid` CLI local registry](https://github.com/dnsid-ai/dnsid#local-registry) as its harness; the CLI owns the local registry containers, DNS, registry, transparency log, and TLS lifecycle. Recipes do not ship their own Docker Compose DNS stacks.

```bash
cd recipes/NN-slug/
make bootstrap  # start the local registry and provision identities
make run        # launch the recipe processes
make verify     # assert the expected result; exit nonzero on failure
make clean      # stop the local registry
```

Deploy-only recipes require real vendor infrastructure, such as CloudFront, Fastly Compute, or Akamai EdgeWorkers, and document their platform-specific deploy-and-verify steps instead of claiming local runnability.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Runnable recipes must pass `make bootstrap` / `run` / `verify` / `clean`
on a clean clone and be in the CI verify matrix.

## Security & trust

Recipes are examples for the DNSid SDKs, not production deployments. Every runnable recipe targets the
local `dnsid` CLI local registry with distinct second-level identities such as `alice.test` and
`bob.test`; nothing here contains real identities, keys, or credentials.
Bootstrap selects `--zone test`. The CLI must include [second-level local identity support](https://github.com/dnsid-ai/dnsid/pull/2578);
`2026.09.29-07dd440` predates that change and fails provisioning with `invalid DNS name`.
If you have older local registry state, use a fresh `--state` directory, or run
`dnsid local reset --hard` to discard its identities before reprovisioning. Report problems per [SECURITY.md](https://github.com/dnsid-ai/dnsid-cookbook/security/policy). For what the SDKs themselves do on the
network and why software is not identity, see the "Security & trust" section in each SDK README
([go](https://github.com/dnsid-ai/dnsid-go), [ts](https://github.com/dnsid-ai/dnsid-ts), [py](https://github.com/dnsid-ai/dnsid-py)).

## License

Sample code (everything under `recipes/*/` and `examples/*/` that is not a Markdown file) is licensed
under the [Apache License 2.0](LICENSE.txt). Documentation and recipe prose (Markdown files) are
licensed under [CC BY 4.0](LICENSE-docs.txt). Code blocks embedded in Markdown are Apache-2.0.
