"""Rackloria's publisher signs exactly what Acme's controller checks, and re-signs when it must."""
import pytest

import helpers as H
from dnsidfed import publisher as P
from dnsidfed.binding import check_statement


@pytest.fixture(autouse=True)
def binding_env(monkeypatch):
    monkeypatch.setenv("BINDING_TRUST_DOMAIN", H.TD)
    monkeypatch.setenv("BINDING_ENDPOINT_URL", H.ENDPOINT_URL)
    monkeypatch.setenv("BINDING_ENDPOINT_SPIFFE_ID", H.ENDPOINT_ID)


class OwnSpire:
    def __init__(self, *cas):
        self.cas = list(cas)

    def own_bundle(self):
        return H.bundle_of(*self.cas)


def make(*cas, now=H.NOW):
    clock = {"t": now}
    signed = []

    def sign(stmt):
        signed.append(stmt)
        return f"jws-{len(signed)}"

    pub = P.Publisher(OwnSpire(*cas), H.SIGNER, sign_fn=sign, clock=lambda: clock["t"])
    return pub, signed, clock


def test_statement_covers_its_own_ca_keys_and_passes_acmes_checks():
    import json
    A = H.CA("A")
    pub, signed, _ = make(A)
    pub.tick()
    assert pub.jws == "jws-1" and signed[0]["x509_authorities_spki_sha256"] == [A.spki]
    s = check_statement(json.dumps(signed[0]).encode(), signer=H.SIGNER, policy=H.make_policy(),
                        now=H.NOW, last_seq=None)
    assert s.spki == {A.spki}


def test_resigns_only_on_ca_change_or_near_expiry():
    A, B = H.CA("A"), H.CA("B")
    pub, signed, clock = make(A)
    pub.tick()
    pub.tick()
    assert len(signed) == 1
    pub.spire.cas.append(B)
    pub.tick()
    assert len(signed) == 2 and len(signed[1]["x509_authorities_spki_sha256"]) == 2
    clock["t"] += P.LIFETIME_S - P.RESIGN_BEFORE_S + 1
    pub.tick()
    assert len(signed) == 3 and signed[2]["seq"] > signed[1]["seq"]


def test_signing_failure_keeps_the_last_good_statement():
    A = H.CA("A")
    pub, signed, clock = make(A)
    pub.tick()

    def broken(stmt):
        raise RuntimeError("registry unreachable")

    pub.sign_fn = broken
    clock["t"] += P.LIFETIME_S
    pub.tick()
    assert pub.jws == "jws-1" and "registry unreachable" in pub.error
