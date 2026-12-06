# One lock in $STATE_DIR for deploy.sh (an update too) and teardown.sh: a second run on the same state is refused. The
# lock is a folder (mkdir is atomic) holding the holder's pid; one whose process is gone is recognised and taken over.
# One run takes over a given dead holder's lock (mkdir of lock.takeover.<pid> is atomic): it renames the stale folder
# to a unique name and removes it, then makes a fresh one with mkdir, which only one run can do. A run that read the
# dead pid late finds the pid changed and is refused like any second run. A folder that names no holder is a run
# starting; it is never taken over. teardown.sh run by deploy.sh to clean up after a failed deploy shares its parent's
# lock (DNSID_LOCK_PID). Bash 3.2.
#   . scripts/lib/lock.sh; take_lock <script name>    releases on exit (callers that trap EXIT call release_lock)
take_lock() {
  local dir="$STATE_DIR/lock" holder tries=0
  if [ -n "${DNSID_LOCK_PID:-}" ] && [ "$DNSID_LOCK_PID" = "$PPID" ] && [ "$(cat "$dir/pid" 2> /dev/null)" = "$PPID" ]; then
    lock_owned=""   # the parent's lock: it releases it
    return 0
  fi
  until mkdir "$dir" 2> /dev/null; do
    tries=$((tries + 1))
    [ "$tries" -le 3 ] || { printf '%s: couldn'"'"'t take the lock in %s; nothing was changed\n' "$1" "$STATE_DIR" >&2; exit 1; }
    holder="$(cat "$dir/pid" 2> /dev/null || true)"
    if [ -z "$holder" ]; then
      [ -d "$dir" ] || continue   # released meanwhile
      printf '%s: another deploy.sh or teardown.sh is starting on %s (its lock names no holder yet); nothing was changed. If none is running, remove the folder %s\n' "$1" "$STATE_DIR" "$dir" >&2
      exit 1
    fi
    if kill -0 "$holder" 2> /dev/null; then
      printf '%s: another deploy.sh or teardown.sh (pid %s) is working on %s; nothing was changed. Wait for it to finish\n' "$1" "$holder" "$STATE_DIR" >&2
      exit 1
    fi
    mkdir "$dir.takeover.$holder" 2> /dev/null || {
      printf '%s: another run is taking over the lock in %s left by pid %s; nothing was changed. If none is running, remove the folder %s\n' "$1" "$STATE_DIR" "$holder" "$dir.takeover.$holder" >&2
      exit 1
    }
    if [ "$(cat "$dir/pid" 2> /dev/null)" = "$holder" ] && mv "$dir" "$dir.stale.$$" 2> /dev/null; then
      printf '== the lock in %s was left by a process that is gone (pid %s): taking it over\n' "$STATE_DIR" "$holder"
      rm -- "$dir.stale.$$/pid"
      rmdir "$dir.stale.$$"
    fi
    rmdir "$dir.takeover.$holder"
  done
  printf '%s\n' "$$" > "$dir/pid"
  lock_owned=1
  export DNSID_LOCK_PID="$$"
  trap release_lock EXIT
}

release_lock() {
  [ -n "${lock_owned:-}" ] || return 0
  [ "$(cat "$STATE_DIR/lock/pid" 2> /dev/null)" = "$$" ] && rm -- "$STATE_DIR/lock/pid" && rmdir "$STATE_DIR/lock" 2> /dev/null
  lock_owned=""
  return 0
}
