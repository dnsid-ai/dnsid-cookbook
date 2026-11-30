"""The signed statement must match Acme's policy, and every served CA key must be covered by it."""
import io
import json

import pytest

import dnsidfed.binding as B
import helpers as H
from dnsidfed.binding import Rejected, check_statement, covered_bundle, fetch_bundle

POLICY = H.make_policy()
A, C = H.CA("A"), H.CA("C")


def check(doc, signer=H.SIGNER, now=H.NOW, last_seq=None):
    return check_statement(json.dumps(doc).encode(), signer=signer, policy=POLICY, now=now, last_seq=last_seq)


def test_valid_statement_is_accepted():
    s = check(H.statement(A, seq=7))
    assert s.seq == 7 and s.spki == {A.spki}


@pytest.mark.parametrize("over,reason", [
    ({"typ": "something-else"}, "BINDING_MALFORMED"),
    ({"seq": True}, "BINDING_MALFORMED"),                      # bool is not an int here
    ({"x509_authorities_spki_sha256": []}, "BINDING_MALFORMED"),
    ({"exp": int(H.NOW) - 20, "iat": int(H.NOW) - 10}, "BINDING_MALFORMED"),   # exp before iat
    ({"iss": "mallory.test"}, "BINDING_ISSUER_MISMATCH"),
    ({"trust_domain": "acme.test"}, "TRUST_DOMAIN_NOT_BOUND"),
    ({"bundle_endpoint": {"url": "https://attacker.example:8443", "spiffe_id": H.ENDPOINT_ID}},
     "BUNDLE_ENDPOINT_MISMATCH"),
    ({"bundle_endpoint": {"url": H.ENDPOINT_URL, "spiffe_id": "spiffe://rackloria.test/other"}},
     "BUNDLE_ENDPOINT_MISMATCH"),
    ({"iat": int(H.NOW) + 3600, "exp": int(H.NOW) + 4000}, "BINDING_NOT_YET_VALID"),
    ({"iat": int(H.NOW) - 2000, "exp": int(H.NOW) - 100}, "BINDING_EXPIRED"),
    ({"iat": int(H.NOW) - 1000, "exp": int(H.NOW) + 600}, "BINDING_EXPIRED"),  # older than max age
])
def test_statement_rejections(over, reason):
    with pytest.raises(Rejected) as e:
        check(H.statement(A, **over))
    assert e.value.reason == reason


def test_missing_field_and_non_json_are_malformed():
    doc = H.statement(A)
    del doc["bundle_endpoint"]
    for payload in (json.dumps(doc).encode(), b"not json"):
        with pytest.raises(Rejected, match="BINDING_MALFORMED"):
            check_statement(payload, signer=H.SIGNER, policy=POLICY, now=H.NOW, last_seq=None)


def test_issuer_comes_from_the_verified_signer_not_the_payload():
    with pytest.raises(Rejected, match="BINDING_ISSUER_MISMATCH"):
        check(H.statement(A), signer="spire-fed-2.rackloria.test")


def test_anti_rollback_rejects_an_older_statement_but_accepts_a_repeat():
    assert check(H.statement(A, seq=10), last_seq=10).seq == 10
    with pytest.raises(Rejected, match="BINDING_ROLLBACK"):
        check(H.statement(A, seq=9), last_seq=10)


# ------------------------------------------------------------------ coverage
def test_covered_bundle_installs_only_x509_authorities():
    out = covered_bundle(H.bundle_of(A), check(H.statement(A)))
    assert [k["use"] for k in out["keys"]] == ["x509-svid"]


def test_signed_but_not_yet_served_key_is_fine():  # a pre-announced CA rotation
    out = covered_bundle(H.bundle_of(A), check(H.statement(A, C)))
    assert len(out["keys"]) == 1


def test_served_key_missing_from_the_signed_set_installs_nothing():
    with pytest.raises(Rejected) as e:
        covered_bundle(H.bundle_of(A, C), check(H.statement(A)))
    assert e.value.reason == "BUNDLE_NOT_COVERED" and C.spki in e.value.detail


@pytest.mark.parametrize("bundle", [
    {"keys": []},
    H.bundle_of(jwt_key=True),                                       # JWT keys only
    {"keys": [{**A.jwk(), "x5c": [A.jwk()["x5c"][0]] * 2}]},          # two certs in one key
])
def test_unusable_bundles_are_invalid(bundle):
    with pytest.raises(Rejected, match="BUNDLE_INVALID"):
        covered_bundle(bundle, check(H.statement(A)))


# ------------------------------------------------------------------ fetching the bundle
class FakeConn:
    seen: dict = {}

    def __init__(self, host, port, context, timeout):
        FakeConn.seen = {"host": host, "port": port, "context": context}

    def request(self, method, path):
        FakeConn.seen["path"] = path

    def getresponse(self):
        resp = io.BytesIO(FakeConn.body)
        resp.status = FakeConn.status
        return resp

    def close(self):
        pass


@pytest.fixture
def fake_https(monkeypatch):
    monkeypatch.setattr(B, "HTTPSConnection", FakeConn)
    FakeConn.status, FakeConn.body = 200, json.dumps(H.bundle_of(A)).encode()
    return FakeConn


def test_fetch_bundle_uses_tls12_or_newer(fake_https):
    assert fetch_bundle("https://127.0.0.1:18443")["keys"]
    ctx = fake_https.seen["context"]
    assert ctx.minimum_version >= B.ssl.TLSVersion.TLSv1_2
    assert (fake_https.seen["host"], fake_https.seen["port"], fake_https.seen["path"]) == ("127.0.0.1", 18443, "/")


@pytest.mark.parametrize("status,body,reason", [
    (503, b"", "BUNDLE_UNAVAILABLE"), (200, b"<html>", "BUNDLE_INVALID")])
def test_fetch_bundle_failures(fake_https, status, body, reason):
    fake_https.status, fake_https.body = status, body
    with pytest.raises(Rejected, match=reason):
        fetch_bundle("https://127.0.0.1:18443")


def test_fetch_bundle_rejects_an_oversized_body_instead_of_truncating_it(fake_https):
    fake_https.body = b"{" + b" " * (1 << 20)
    with pytest.raises(Rejected, match="BUNDLE_UNAVAILABLE.*larger than"):
        fetch_bundle("https://127.0.0.1:18443")


def test_read_limited_enforces_an_overall_deadline():
    """A server that trickles bytes cannot stretch a fetch past its deadline (per-read timeouts alone
    would let it)."""
    import time
    with pytest.raises(TimeoutError):
        B.read_limited(io.BytesIO(b"abc"), 1024, deadline=time.monotonic() - 1)


def test_fetch_bundle_unreachable():
    with pytest.raises(Rejected, match="BUNDLE_UNAVAILABLE"):
        fetch_bundle("https://127.0.0.1:1", timeout=1)
