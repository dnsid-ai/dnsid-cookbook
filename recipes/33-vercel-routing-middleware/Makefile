.PHONY: bootstrap run verify test clean

bootstrap:
	npm ci --no-audit --no-fund

test:
	npm ci --no-audit --no-fund
	npm test

verify: test

run:
	bash scripts/deploy.sh

# This deploy-only recipe owns no local registry. Never infer permission to
# destroy a hosted service from a routine workspace cleanup.
clean:
	@echo "No local registry to clean. Vercel resources are unchanged. Preview removal with scripts/teardown.sh --dry-run."
