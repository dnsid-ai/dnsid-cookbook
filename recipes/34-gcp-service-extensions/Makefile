.PHONY: bootstrap run verify test test-infra clean

NODE ?= node

bootstrap: node_modules/.package-lock.json
	$(NODE) local/recipe.ts bootstrap

run: bootstrap
	$(NODE) local/recipe.ts run

verify: test run
	$(NODE) local/recipe.ts verify

test: node_modules/.package-lock.json
	npm run typecheck
	npm run test:unit

test-infra:
	bash scripts/test-infra.sh

clean:
	@if [ -f node_modules/.package-lock.json ]; then $(NODE) local/recipe.ts clean; else true; fi

node_modules/.package-lock.json: package.json package-lock.json
	npm ci --no-audit --no-fund
