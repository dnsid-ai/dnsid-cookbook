#!/usr/bin/env bash
# Work in fresh copies so init and mock tests never use a deployment's backend or state.
set -euo pipefail
cd "$(dirname "$0")/.."
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
unset TF_DATA_DIR TF_WORKSPACE TF_CLI_ARGS TF_CLI_ARGS_init TF_CLI_ARGS_test TF_CLI_ARGS_validate
for stage in bootstrap service; do
  dest="$scratch/$stage"
  mkdir -p "$dest/tests"
  cp "infra/$stage/"*.tf "infra/$stage/.terraform.lock.hcl" "$dest/"
  cp "infra/$stage/tests/"*.tftest.hcl "$dest/tests/"
  terraform -chdir="$dest" fmt -check -recursive
  terraform -chdir="$dest" init -backend=false -input=false -lockfile=readonly
  terraform -chdir="$dest" validate
  terraform -chdir="$dest" test
done
