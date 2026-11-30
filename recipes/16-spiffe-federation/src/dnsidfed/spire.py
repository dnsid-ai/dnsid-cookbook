"""A small adapter over the SPIRE server's admin CLI.

`cmd` says how to reach the CLI and is the only thing that depends on where the process runs: plain
`["spire-server"]` next to the server, or `docker compose ... exec -T acme-server spire-server` from the
host, as this recipe does. Reaching a SPIRE server's admin API is a powerful privilege (and Docker access
is more powerful still); production grants only the admin socket or an admin SPIFFE ID.
"""
from __future__ import annotations

import json
import subprocess


class SpireError(RuntimeError):
    pass


class Spire:
    def __init__(self, cmd: list[str], socket: str = "/run/spire/server/api.sock", timeout: float = 20.0):
        self.cmd, self.socket, self.timeout = list(cmd), socket, timeout

    def _run(self, *args: str, stdin: str | None = None, missing: str | None = None):
        """Run one CLI call. `missing` is SPIRE's exact error for "no such bundle": only that answer means
        "absent" (returns None). Any other failure, including a CLI or container that could not be
        reached, raises SpireError, so it is never mistaken for "nothing to withdraw"."""
        cp = subprocess.run([*self.cmd, *args, "-socketPath", self.socket], input=stdin,
                            capture_output=True, text=True, timeout=self.timeout)
        if cp.returncode == 0:
            return cp.stdout
        if missing and cp.stderr.strip() == missing:
            return None
        raise SpireError(f"spire-server {' '.join(args[:2])} failed: {cp.stderr.strip()[-300:]}")

    def get_bundle(self, trust_domain: str) -> dict | None:
        """The federated bundle Acme's server holds for `trust_domain`, or None."""
        out = self._run("bundle", "list", "-id", f"spiffe://{trust_domain}", "-format", "spiffe",
                        missing="Error: rpc error: code = NotFound desc = bundle not found")  # SPIRE 1.15
        return json.loads(out) if out else None

    def own_bundle(self) -> dict:
        """This server's own trust bundle (what Rackloria's publisher vouches for)."""
        return json.loads(self._run("bundle", "show", "-format", "spiffe"))

    def set_bundle(self, trust_domain: str, bundle: dict) -> None:
        self._run("bundle", "set", "-format", "spiffe", "-id", f"spiffe://{trust_domain}",
                  stdin=json.dumps(bundle))

    def delete_bundle(self, trust_domain: str) -> bool:
        """Withdraw: delete the bundle and remove the trust domain from every entry's federatesWith
        ("dissociate"). Returns False if there was nothing to delete; raises if SPIRE refused."""
        td = f"spiffe://{trust_domain}"
        out = self._run("bundle", "delete", "-id", td, "-mode", "dissociate",
                        missing=f'Error: failed to delete federated bundle "{td}": bundle not found')  # SPIRE 1.15
        return out is not None

    def ensure_federates(self, spiffe_id: str, trust_domain: str) -> bool:
        """Let one Acme workload (by SPIFFE ID) accept peers from `trust_domain`. True if changed."""
        entries = json.loads(self._run("entry", "show", "-spiffeID", spiffe_id, "-output", "json"))
        entries = entries.get("entries") or []
        if len(entries) != 1:
            raise SpireError(f"expected exactly one entry for {spiffe_id}, found {len(entries)}")
        e = entries[0]
        feds = list(e.get("federates_with") or [])
        if trust_domain in feds:
            return False
        parent = e["parent_id"]
        args = ["entry", "update", "-entryID", e["id"], "-spiffeID", spiffe_id,
                "-parentID", f"spiffe://{parent['trust_domain']}{parent['path']}"]
        for s in e.get("selectors", []):
            args += ["-selector", f"{s['type']}:{s['value']}"]
        for td in feds + [trust_domain]:
            args += ["-federatesWith", f"spiffe://{td}"]
        self._run(*args)
        return True
