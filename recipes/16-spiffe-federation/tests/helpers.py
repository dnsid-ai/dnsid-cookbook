"""Shared test fixtures: real CA certificates, Acme's policy, a binding statement, and an in-memory SPIRE."""
from __future__ import annotations

import base64
import copy
import datetime as dt
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from dnsidfed import BINDING_TYPE
from dnsidfed.binding import spki_sha256
from dnsidfed.policy import Policy
from dnsidfed.verify import Verified

NOW = 1_800_000_000.0
TD = GOV = "rackloria.test"
SIGNER = "spire-fed.rackloria.test"
ENDPOINT_URL = "https://127.0.0.1:18443"
ENDPOINT_ID = "spiffe://rackloria.test/spire/server"
PURCHASING = "spiffe://acme.test/purchasing"


def make_policy(**over) -> Policy:
    kw = dict(trust_domain=TD, governance_id=GOV, entity_key_thumbprints=("pin1",),
              signer_pattern="spire-fed.rackloria.test", binding_url="http://127.0.0.1:18090/binding.jws",
              bundle_endpoint_url=ENDPOINT_URL, bundle_endpoint_spiffe_id=ENDPOINT_ID,
              federated_entries=(PURCHASING,), log_policy_file="/nonexistent/log-policy.txt",
              dns_server="127.0.0.1:7753", ca_bundle_path="/nonexistent/root-ca.pem")
    kw.update(over)
    return Policy(**kw)


class CA:
    """A real self-signed EC CA certificate, as it appears in a SPIFFE bundle."""

    def __init__(self, cn="ca"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
                     .not_valid_after(dt.datetime(2036, 1, 1, tzinfo=dt.timezone.utc))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                     .sign(self.key, hashes.SHA256()))
        self.der = self.cert.public_bytes(Encoding.DER)
        self.spki = spki_sha256(self.der)

    def jwk(self) -> dict:
        n = self.key.public_key().public_numbers()
        b64 = lambda i: base64.urlsafe_b64encode(i.to_bytes(32, "big")).rstrip(b"=").decode()  # noqa: E731
        return {"use": "x509-svid", "kty": "EC", "crv": "P-256", "x": b64(n.x), "y": b64(n.y),
                "x5c": [base64.b64encode(self.der).decode()]}


def bundle_of(*cas: CA, jwt_key: bool = True) -> dict:
    keys = [c.jwk() for c in cas]
    if jwt_key:  # SPIRE bundles also carry JWT keys; the controller never installs those
        keys.append({"use": "jwt-svid", "kty": "EC", "crv": "P-256", "kid": "k1", "x": "AA", "y": "AA"})
    return {"keys": keys, "spiffe_sequence": 1, "spiffe_refresh_hint": 60}


def statement(*cas: CA, seq: int = 5, now: float = NOW, **over) -> dict:
    doc = {"typ": BINDING_TYPE, "iss": SIGNER, "trust_domain": TD,
           "bundle_endpoint": {"url": ENDPOINT_URL, "spiffe_id": ENDPOINT_ID},
           "x509_authorities_spki_sha256": [c.spki for c in cas], "seq": seq,
           "iat": int(now) - 10, "exp": int(now) + 600}
    doc.update(over)
    return doc


def verified(payload: dict | bytes, signer: str = SIGNER, now: float = NOW) -> Verified:
    """What verify.verify_binding returns when DNSid verification passes."""
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return Verified(payload=raw, signer=signer, governance_id=GOV, entity_key_thumbprint="pin1",
                    registry_state="ACTIVE", logged_state="ACTIVE", checkpoint_size=7,
                    witness_time=dt.datetime.fromtimestamp(now - 2, dt.timezone.utc))


class FakeSpire:
    """Acme's SPIRE server in memory. `fail` names a method that should raise, to simulate SPIRE errors."""

    def __init__(self):
        self.bundles: dict[str, dict] = {}
        self.federates: dict[str, set[str]] = {PURCHASING: set()}
        self.fail: set[str] = set()

    def _maybe_fail(self, name):
        if name in self.fail:
            from dnsidfed.spire import SpireError
            raise SpireError(f"{name}: SPIRE unavailable")

    def get_bundle(self, td):
        self._maybe_fail("get_bundle")
        return copy.deepcopy(self.bundles.get(td))

    def set_bundle(self, td, bundle):
        self._maybe_fail("set_bundle")
        self.bundles[td] = copy.deepcopy(bundle)

    def delete_bundle(self, td):
        self._maybe_fail("delete_bundle")
        if td not in self.bundles:
            return False
        del self.bundles[td]
        for tds in self.federates.values():  # "dissociate" mode
            tds.discard(td)
        return True

    def ensure_federates(self, spiffe_id, td):
        self._maybe_fail("ensure_federates")
        changed = td not in self.federates[spiffe_id]
        self.federates[spiffe_id].add(td)
        return changed


def sdk_error(code: str, msg: str = "x", **structured):
    """A real dnsid.VerificationError, as the SDK raises it."""
    from dnsid import VerificationError
    from dnsid.enums import VerificationCode
    return VerificationError(VerificationCode[code], msg, **structured)
