"""The federation binding: what Rackloria signs, and how Acme checks it against its policy and against
the bundle Rackloria actually serves. Pure rules plus one HTTPS fetch; no DNSid SDK calls here.

The binding is the JSON payload of a compact JWS signed by a Rackloria DNSid identity:

    {"typ": "dnsid-spiffe-federation+v0", "iss": "spire-fed.rackloria.test",
     "trust_domain": "rackloria.test",
     "bundle_endpoint": {"url": "https://...", "spiffe_id": "spiffe://rackloria.test/spire/server"},
     "x509_authorities_spki_sha256": ["<base64url SHA-256 of each CA public key>"],
     "seq": 1795481417, "iat": 1795481417, "exp": 1795482317}

This statement format belongs to this recipe; the DNSid draft defines no binding for SPIFFE bundles.
"""
from __future__ import annotations

import base64
import hashlib
import json
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from http.client import HTTPSConnection

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import BINDING_TYPE
from .policy import Policy


class Rejected(Exception):
    """Verification failed. The controller withdraws federation trust for every Rejected reason."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}")
        self.reason, self.detail = reason, detail


@dataclass(frozen=True)
class Statement:
    seq: int
    exp: int
    spki: frozenset[str]   # the CA keys Rackloria vouches for


def spki_sha256(cert_der: bytes) -> str:
    """base64url SHA-256 of a certificate's SubjectPublicKeyInfo: how the binding names a CA key."""
    spki = x509.load_der_x509_certificate(cert_der).public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.urlsafe_b64encode(hashlib.sha256(spki).digest()).rstrip(b"=").decode()


def x509_authorities(bundle: dict) -> dict[str, dict]:
    """SPKI hash -> JWK for every X.509 CA in a SPIFFE bundle. JWT keys are ignored (never installed)."""
    out = {}
    for k in bundle.get("keys", []):
        if k.get("use") == "x509-svid":
            if len(k.get("x5c") or []) != 1:
                raise Rejected("BUNDLE_INVALID", "an x509-svid key must carry exactly one certificate")
            out[spki_sha256(base64.b64decode(k["x5c"][0]))] = k
    return out


def check_statement(payload: bytes, *, signer: str, policy: Policy, now: float,
                    last_seq: int | None) -> Statement:
    """Check the signed statement against Acme's policy. `signer` is the identity the DNSid SDK verified
    as the JWS signer; it is never taken from the payload."""
    try:
        doc = json.loads(payload)
        iss, td, ep = doc["iss"], doc["trust_domain"], doc["bundle_endpoint"]
        spki, seq, iat, exp = doc["x509_authorities_spki_sha256"], doc["seq"], doc["iat"], doc["exp"]
        if doc.get("typ") != BINDING_TYPE or not isinstance(ep, dict) or not spki \
                or not all(isinstance(s, str) and s for s in spki) \
                or not all(type(v) is int for v in (seq, iat, exp)) or exp <= iat:
            raise ValueError("unexpected field types or values")
    except (ValueError, KeyError, TypeError) as exc:
        raise Rejected("BINDING_MALFORMED", str(exc)) from exc

    if str(iss).lower().rstrip(".") != signer.lower().rstrip("."):
        raise Rejected("BINDING_ISSUER_MISMATCH", f"iss {iss} is not the verified signer {signer}")
    if td != policy.trust_domain:
        raise Rejected("TRUST_DOMAIN_NOT_BOUND", f"binds {td!r}; policy governs {policy.trust_domain!r}")
    if ep.get("url") != policy.bundle_endpoint_url or ep.get("spiffe_id") != policy.bundle_endpoint_spiffe_id:
        raise Rejected("BUNDLE_ENDPOINT_MISMATCH", f"endpoint {ep} is not the one in Acme's policy")
    if iat > now + policy.clock_skew_s:
        raise Rejected("BINDING_NOT_YET_VALID", f"iat {iat} is in the future")
    if exp <= now - policy.clock_skew_s or now - iat > policy.max_statement_age_s:
        raise Rejected("BINDING_EXPIRED", f"iat {iat}, exp {exp}")
    if last_seq is not None and seq < last_seq:  # an older statement replayed after a newer one
        raise Rejected("BINDING_ROLLBACK", f"seq {seq} < last accepted {last_seq}")
    return Statement(seq=seq, exp=exp, spki=frozenset(spki))


def read_limited(resp, limit: int, deadline: float) -> bytes:
    """Read an HTTP response body of at most `limit` bytes, finishing before `deadline` (time.monotonic()).
    Anything larger or slower is an error, never a silently truncated document."""
    body = b""
    while chunk := resp.read1(65536):
        body += chunk
        if len(body) > limit:
            raise ValueError(f"response larger than {limit} bytes")
        if time.monotonic() > deadline:
            raise TimeoutError("response not complete in time")
    return body


def fetch_bundle(url: str, timeout: float = 5.0, limit: int = 1 << 20) -> dict:
    """GET Rackloria's SPIFFE bundle endpoint.

    The TLS channel is NOT authenticated here. What makes the bundle trustworthy is the coverage check
    below: every CA key it contains must be listed in the DNSid-signed binding. (Production hardening,
    see the README: also authenticate later fetches with the CA keys approved earlier.)"""
    u = urllib.parse.urlsplit(url)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # deliberate: authenticity comes from the signed coverage check
    deadline = time.monotonic() + timeout
    conn = HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=timeout)
    try:
        conn.request("GET", u.path or "/")
        resp = conn.getresponse()
        if resp.status != 200:
            raise Rejected("BUNDLE_UNAVAILABLE", f"HTTP {resp.status}")
        body = read_limited(resp, limit, deadline)
    except (OSError, ValueError, ssl.SSLError) as exc:  # OSError includes timeouts
        raise Rejected("BUNDLE_UNAVAILABLE", f"{type(exc).__name__}: {exc}") from exc
    finally:
        conn.close()
    try:
        return json.loads(body)
    except ValueError as exc:
        raise Rejected("BUNDLE_INVALID", "bundle is not JSON") from exc


def covered_bundle(served: dict, statement: Statement) -> dict:
    """Coverage: EVERY CA key Rackloria serves must be in the signed set, or nothing is installed.
    Returns the bundle to install: X.509 authorities only."""
    cas = x509_authorities(served)
    if not cas:
        raise Rejected("BUNDLE_INVALID", "the bundle endpoint served no X.509 authorities")
    uncovered = sorted(set(cas) - statement.spki)
    if uncovered:
        raise Rejected("BUNDLE_NOT_COVERED", f"served CA keys not in the signed binding: {uncovered}")
    out = {"keys": [cas[h] for h in sorted(cas)]}
    for k in ("spiffe_sequence", "spiffe_refresh_hint"):
        if k in served:
            out[k] = served[k]
    return out
