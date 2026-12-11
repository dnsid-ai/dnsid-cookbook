.PHONY: bootstrap run verify test clean

bootstrap:
	bash -euo pipefail -c '. scripts/lib/install.sh && install_dependencies'

test: bootstrap
	npm test

verify: test
	@if [ -n "$$DNSID_AGENT_ID" ]; then \
	  DEPLOY_OUT="$${DEPLOY_OUT:-$$HOME/.dnsid-fastly-compute/state/deploy.json}" MODE=live LIVE_OUT="$${LIVE_OUT:-live-out}" scripts/test-live.sh; \
	else echo "live tests skipped: set DNSID_AGENT_ID, DNSID_AGENT_KEY_FILE and OTHER_AGENT_ID to run them against your deployment"; fi

run:
	scripts/deploy.sh

clean:
	@state_dir="$${STATE_DIR:-$$HOME/.dnsid-fastly-compute/state}"; \
	if [ -s "$$state_dir/terraform.tfstate" ] || [ -s "$$state_dir/suffix" ]; then scripts/teardown.sh; else true; fi
