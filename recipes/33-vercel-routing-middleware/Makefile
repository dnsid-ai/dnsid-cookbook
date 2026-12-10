.PHONY: bootstrap run verify test clean

bootstrap:
	npm ci --no-audit --no-fund

test:
	npm ci --no-audit --no-fund
	npm test

verify: test

run:
	bash scripts/deploy.sh

clean:
	@if [ -f .deploy/deployment.json ]; then bash scripts/teardown.sh; else true; fi
