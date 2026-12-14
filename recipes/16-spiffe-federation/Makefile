.PHONY: bootstrap run test verify clean

# Fresh, one-shot setup: removes this recipe's previous containers, volumes, DNSid Local instance and
# .state/, then starts DNSid Local, two SPIRE trust domains and their workloads, issues a NEW federation
# signer for Rackloria, pins its entity key and renders Acme's policy. Touches nothing outside the recipe.
bootstrap:
	bash scripts/bootstrap.sh

# The three acts, to watch: failed checks are reported but do not stop the run.
run: bootstrap
	ASSERT=0 bash verify/verify.sh

# Offline unit tests: no Docker, no DNSid Local, no network beyond loopback.
test:
	uv run --frozen pytest -q

# One-shot: offline tests, a fresh bootstrap, then the three acts with every check asserted.
# Act 3 revokes the signer, so each run starts from a fresh bootstrap; safe to run repeatedly.
verify: test bootstrap
	bash verify/verify.sh

# Removes this recipe's containers, volumes, network and images, its DNSid Local instance and .state/.
clean:
	bash scripts/clean.sh
