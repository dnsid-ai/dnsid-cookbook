"""Acme's DNSid federation controller.

Every few seconds it makes one decision about Rackloria's SPIFFE bundle:

    fetch the signed binding  ->  [DNSid] verify signer, organization, lifecycle, log    (verify.py)
    ->  check the statement against Acme's policy                                      (binding.py)
    ->  fetch Rackloria's bundle; every CA key in it must be covered by the signature  (binding.py)
    ->  ALLOW: install the bundle in Acme's SPIRE, let the approved workloads federate
        DENY:  withdraw the bundle at once                                             (fail closed)

There is no grace period: any failed check or error withdraws trust immediately, and the next cycle
re-verifies from scratch. Enforcement is reported as it happened: WITHDRAWN only after SPIRE confirms
the delete; if SPIRE refuses, the decision says WITHDRAW_FAILED and the next cycle tries again. If SPIRE
fails to take a verified bundle (APPLY_FAILED), the controller withdraws whatever it holds instead of
leaving an older bundle in place.

Withdrawal stops NEW cross-domain handshakes. It does not close TLS connections that are already open.
Withdrawal is something this process does: if the controller is not running, nothing is withdrawn.

    python -m dnsidfed.controller --policy policy.toml --spire-cmd "spire-server" [--port 18085]
"""
from __future__ import annotations

import argparse
import json
import shlex
import sys
import threading
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dnsid.c2sp_tlog import InMemoryCheckpointStore

from .binding import Rejected, check_statement, covered_bundle, fetch_bundle, read_limited, x509_authorities
from .policy import Policy, load_policy
from .spire import Spire
from .verify import verify_binding


@dataclass
class Decision:
    at: float
    decision: str      # ALLOW | DENY
    action: str        # INSTALLED | UPDATED | UNCHANGED | APPLY_FAILED  |  WITHDRAWN | NONE | WITHDRAW_FAILED
    reason: str        # OK, or why verification failed
    detail: str = ""
    evidence: dict = field(default_factory=dict)
    enforcement_error: str = ""   # set when SPIRE did not carry out the decision
    cycle_ms: int = 0


def http_get(url: str, timeout: float = 5.0, limit: int = 64 * 1024) -> str:
    """GET the signed binding: HTTP errors raise; the body must arrive within `timeout` and `limit`."""
    deadline = time.monotonic() + timeout
    with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310 - URL comes from Acme's policy
        return read_limited(r, limit, deadline).decode().strip()


class Controller:
    def __init__(self, policy: Policy, spire: Spire, *, fetch_binding=http_get, fetch_bundle=fetch_bundle,
                 verify=verify_binding, clock=time.time):
        self.policy, self.spire, self.clock = policy, spire, clock
        self.fetch_binding, self.fetch_bundle, self.verify = fetch_binding, fetch_bundle, verify
        self.checkpoints = InMemoryCheckpointStore()  # one per process, shared by every fresh verifier
        self.last_seq: int | None = None              # highest statement seq accepted (anti-rollback)
        self.last: Decision | None = None
        self.history: list[dict] = []
        self.lock = threading.Lock()

    def cycle(self) -> Decision:
        t0, now, p = time.monotonic(), self.clock(), self.policy
        evidence: dict = {}
        try:
            try:
                jws = self.fetch_binding(p.binding_url)
            except Exception as exc:  # noqa: BLE001
                raise Rejected("BINDING_UNAVAILABLE", f"{type(exc).__name__}: {exc}") from exc
            v = self.verify(jws, p, self.checkpoints)                       # [DNSid]
            evidence = {"signer": v.signer, "governance_id": v.governance_id,
                        "entity_key_thumbprint": v.entity_key_thumbprint, "registry_state": v.registry_state,
                        "logged_state": v.logged_state, "checkpoint_size": v.checkpoint_size,
                        "evidence_age_s": round(now - v.witness_time.timestamp(), 1)}
            if not p.signer_allowed(v.signer):
                raise Rejected("SIGNER_NOT_ALLOWED", f"{v.signer} does not match {p.signer_pattern}")
            stmt = check_statement(v.payload, signer=v.signer, policy=p, now=now, last_seq=self.last_seq)
            evidence["statement"] = {"seq": stmt.seq, "exp": stmt.exp, "spki": sorted(stmt.spki)}
            bundle = covered_bundle(self.fetch_bundle(p.bundle_endpoint_url), stmt)
        except Rejected as r:
            d = self._withdraw(now, r.reason, r.detail, evidence)
        except Exception as exc:  # noqa: BLE001 - a bug or surprise is never a pass
            d = self._withdraw(now, "CONTROLLER_ERROR", f"{type(exc).__name__}: {exc}", evidence)
        else:
            self.last_seq = stmt.seq
            d = self._install(now, bundle, evidence)
        d.cycle_ms = int((time.monotonic() - t0) * 1000)
        self._record(d)
        return d

    def _install(self, now: float, bundle: dict, evidence: dict) -> Decision:
        td = self.policy.trust_domain
        try:
            held = self.spire.get_bundle(td)
            if held is None:
                action = "INSTALLED"
            elif set(x509_authorities(held)) == set(x509_authorities(bundle)):
                action = "UNCHANGED"
            else:
                action = "UPDATED"
            if action != "UNCHANGED":
                self.spire.set_bundle(td, bundle)
            for spiffe_id in self.policy.federated_entries:
                self.spire.ensure_federates(spiffe_id, td)
        except Exception as exc:  # noqa: BLE001
            # Fail closed: if SPIRE did not take exactly what was verified, hold nothing for this trust
            # domain. An older bundle may carry CA keys the current signed statement no longer covers.
            error = f"{type(exc).__name__}: {exc}"
            try:
                self.spire.delete_bundle(td)
                error += f"; SPIRE now holds no {td} bundle; retrying next cycle"
            except Exception as exc2:  # noqa: BLE001
                error += f"; withdrawal also failed ({type(exc2).__name__}: {exc2}); retrying next cycle"
            return Decision(now, "ALLOW", "APPLY_FAILED", "OK", evidence=evidence, enforcement_error=error)
        return Decision(now, "ALLOW", action, "OK", evidence=evidence)

    def _withdraw(self, now: float, reason: str, detail: str, evidence: dict) -> Decision:
        try:
            action = "WITHDRAWN" if self.spire.delete_bundle(self.policy.trust_domain) else "NONE"
        except Exception as exc:  # noqa: BLE001 - never claim a withdrawal SPIRE did not confirm
            return Decision(now, "DENY", "WITHDRAW_FAILED", reason, detail, evidence,
                            enforcement_error=f"{type(exc).__name__}: {exc}; retrying next cycle")
        return Decision(now, "DENY", action, reason, detail, evidence)

    def _record(self, d: Decision) -> None:
        with self.lock:
            self.last = d
            self.history = (self.history + [{k: getattr(d, k) for k in ("at", "decision", "action", "reason")}])[-20:]
        print(json.dumps({"decision": d.decision, "action": d.action, "reason": d.reason,
                          "detail": d.detail[:300], "enforcement_error": d.enforcement_error[:300],
                          "signer": d.evidence.get("signer"), "cycle_ms": d.cycle_ms}), flush=True)

    def status(self) -> dict:
        with self.lock:
            last, history = self.last, list(self.history)
        p = self.policy
        return {"policy": {"trust_domain": p.trust_domain, "governance_id": p.governance_id,
                           "entity_key_thumbprints": list(p.entity_key_thumbprints),
                           "signer_pattern": p.signer_pattern, "poll_interval_s": p.poll_interval_s},
                "last": asdict(last) if last else None, "history": history}

    def healthy(self) -> bool:
        """Enforcing: a cycle finished recently and SPIRE carried out its decision."""
        with self.lock:
            last = self.last
        return bool(last and not last.enforcement_error
                    and self.clock() - last.at <= 3 * self.policy.poll_interval_s + 30)


def serve(ctrl: Controller, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/status":
                code, body = 200, json.dumps(ctrl.status(), default=str).encode()
            elif self.path == "/healthz":
                code = 200 if ctrl.healthy() else 503
                body = b"ok\n" if code == 200 else b"not enforcing\n"
            else:
                code, body = 404, b"not found\n"
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Acme's DNSid federation controller")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--spire-cmd", default="spire-server", help="how to run Acme's spire-server CLI")
    ap.add_argument("--spire-socket", default="/run/spire/server/api.sock")
    ap.add_argument("--port", type=int, default=18085)
    ap.add_argument("--once", action="store_true", help="run one cycle, print the decision, exit")
    a = ap.parse_args(argv)
    ctrl = Controller(load_policy(a.policy), Spire(shlex.split(a.spire_cmd), a.spire_socket))
    if a.once:
        print(json.dumps(asdict(ctrl.cycle()), indent=2, default=str))
        return 0
    threading.Thread(target=serve, args=(ctrl, a.port), daemon=True).start()
    try:
        while True:
            ctrl.cycle()
            time.sleep(ctrl.policy.poll_interval_s)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
