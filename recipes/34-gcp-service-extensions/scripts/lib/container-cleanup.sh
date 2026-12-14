# shellcheck shell=bash
# Cleanup for scripts/container-smoke.sh, sourced by it and by tests/unit/container-cleanup.test.ts.
#
# smoke_cleanup STATUS LABEL WORK: removes every container carrying LABEL and the temporary directory WORK, then takes a
# final inventory. It reports only what that inventory confirms, and exits non-zero
# when cleanup cannot be confirmed: a removal that failed, an inventory that could not be taken, or anything left over.
# A run whose checks all passed (STATUS 0) but whose cleanup is unconfirmed exits 1; a run that already failed keeps its
# own non-zero STATUS.
smoke_cleanup() {
  local status="$1" label="$2" work="$3"
  local problems=() ids

  if ids="$(docker ps -aq --filter "label=$label")"; then
    if [[ -n "$ids" ]]; then
      # shellcheck disable=SC2086 # one id per word
      docker rm -f $ids > /dev/null || problems+=("removing containers failed")
    fi
  else
    problems+=("listing containers failed")
  fi


  [[ -z "$work" ]] || rm -rf "$work" || problems+=("removing the temporary directory failed")

  # The final inventory, independent of what the removals reported.
  local containers_left
  if containers_left="$(docker ps -aq --filter "label=$label")"; then
    [[ -z "$containers_left" ]] || problems+=("containers left: ${containers_left//$'\n'/ }")
  else
    problems+=("the final container inventory could not be taken")
  fi
  [[ -z "$work" || ! -e "$work" ]] || problems+=("temporary directory left: $work")

  if ((${#problems[@]} == 0)); then
    echo "cleanup: confirmed: no containers with label $label, temporary directory removed"
    return "$status"
  fi
  local problem
  for problem in ${problems[@]+"${problems[@]}"}; do echo "CLEANUP NOT CONFIRMED: $problem" >&2; done
  ((status != 0)) || status=1
  return "$status"
}
