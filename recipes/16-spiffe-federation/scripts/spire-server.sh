#!/usr/bin/env bash
# spire-server.sh ORG ARGS... : run the SPIRE server CLI of ORG (acme or rackloria) inside that
# organization's own server container, so the admin socket never leaves it.
#
# Bootstrap and verify use it, and so do the two host processes, through --spire-cmd: Acme's controller
# (`spire-server.sh acme`) and Rackloria's publisher (`spire-server.sh rackloria`). Docker access is a
# highly privileged stand-in for this recipe only; production grants a controller just the SPIRE server
# admin socket or an admin SPIFFE ID.
set -euo pipefail
org=${1:-}
case $org in acme | rackloria) shift ;; *) echo "usage: $0 acme|rackloria ARGS..." >&2; exit 2 ;; esac
R=$(cd "$(dirname "$0")/.." && pwd -P)
exec docker compose -p recipe16-spiffe --project-directory "$R" -f "$R/compose.yaml" \
  exec -T "$org-server" /opt/spire/bin/spire-server "$@"
