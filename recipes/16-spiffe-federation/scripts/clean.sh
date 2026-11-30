#!/usr/bin/env bash
# make clean: remove everything this recipe created, and nothing else.
#   * Compose project recipe16-spiffe: containers, volumes, network (refused if another checkout owns it)
#   * this recipe's DNSid Local instance (dnsid local reset --hard --state .dnsid-local) and .state/
#   * the three images this recipe builds, by exact name. Base images (SPIRE, Go, Alpine, BusyBox) and
#     the DNSid Local registry image are shared with other projects and are kept.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "$0")/lib.sh"

reset_recipe
rm -rf "$DNSID_STATE"
for image in recipe16-spiffe/spire-server:dev recipe16-spiffe/spire-agent:dev recipe16-spiffe/workload:dev; do
  docker image inspect "$image" >/dev/null 2>&1 || continue
  if [ -n "$(docker ps -aq --filter "ancestor=$image")" ]; then
    say "  kept $image: a container outside this recipe uses it"
  else
    docker image rm "$image" >/dev/null
  fi
done
ok "removed Compose project $PROJECT, its images, .dnsid-local/ and .state/"
