"""Rackloria's binding publisher.

Reads Rackloria's current CA keys from its own SPIRE server, signs a federation binding with its DNSid
identity, and serves it at GET /binding.jws (plain HTTP is fine: the content is signed). It re-signs
when the CA keys change and before the statement expires.

It runs under `dnsid local run <signer>`, which supplies the signer identity's DNSID_* environment and
keys. It needs only what signing needs: the registry API key is removed from its environment.

    BINDING_ENDPOINT_URL=... python -m dnsidfed.publisher --spire-cmd "spire-server" [--port $PORT]
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dnsid import JoseProfile, identity_manager_from_environment

from . import BINDING_TYPE
from .binding import x509_authorities
from .spire import Spire

LIFETIME_S = 900        # a statement is valid for 15 minutes ...
RESIGN_BEFORE_S = 300   # ... and replaced 5 minutes before it expires


def make_statement(signer: str, spki: list[str], now: int) -> dict:
    return {"typ": BINDING_TYPE, "iss": signer, "trust_domain": os.environ["BINDING_TRUST_DOMAIN"],
            "bundle_endpoint": {"url": os.environ["BINDING_ENDPOINT_URL"],
                                "spiffe_id": os.environ["BINDING_ENDPOINT_SPIFFE_ID"]},
            "x509_authorities_spki_sha256": spki, "seq": now, "iat": now, "exp": now + LIFETIME_S}


def sign(statement: dict) -> str:
    """Sign with this process's DNSid identity (its operational key, via the SDK's JOSE profile)."""
    with identity_manager_from_environment() as manager:
        return JoseProfile.from_identity_manager(manager).create_jws(json.dumps(statement, sort_keys=True).encode())


class Publisher:
    def __init__(self, spire: Spire, signer: str, sign_fn=sign, clock=time.time):
        self.spire, self.signer, self.sign_fn, self.clock = spire, signer, sign_fn, clock
        self.jws: str | None = None
        self.statement: dict | None = None
        self.error: str | None = None

    def tick(self) -> None:
        try:
            spki = sorted(x509_authorities(self.spire.own_bundle()))
            cur = self.statement
            if cur is None or cur["x509_authorities_spki_sha256"] != spki \
                    or cur["exp"] - self.clock() < RESIGN_BEFORE_S:
                stmt = make_statement(self.signer, spki, int(self.clock()))
                self.jws, self.statement, self.error = self.sign_fn(stmt), stmt, None
                print(json.dumps({"msg": "binding signed", "signer": self.signer, "spki": spki,
                                  "seq": stmt["seq"]}), flush=True)
        except Exception as exc:  # noqa: BLE001 - keep serving the last good statement until it expires
            self.error = f"{type(exc).__name__}: {exc}"
            print(json.dumps({"msg": "signing failed", "error": self.error[:300]}), flush=True)


def serve(pub: Publisher, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            jws = pub.jws
            if self.path == "/binding.jws" and jws:
                code, ctype, body = 200, "application/jose", jws.encode()
            elif self.path == "/status":
                code, ctype = 200, "application/json"
                body = json.dumps({"signer": pub.signer, "statement": pub.statement, "error": pub.error}).encode()
            else:
                code, ctype, body = (503 if self.path == "/binding.jws" else 404), "text/plain", b"unavailable\n"
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Rackloria's DNSid binding publisher")
    ap.add_argument("--spire-cmd", default="spire-server", help="how to run Rackloria's spire-server CLI")
    ap.add_argument("--spire-socket", default="/run/spire/server/api.sock")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "18090")))
    ap.add_argument("--interval", type=float, default=5.0)
    a = ap.parse_args(argv)
    pub = Publisher(Spire(shlex.split(a.spire_cmd), a.spire_socket), os.environ["DNSID_DOMAIN"])
    threading.Thread(target=serve, args=(pub, a.port), daemon=True).start()
    try:
        while True:
            pub.tick()
            time.sleep(a.interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
