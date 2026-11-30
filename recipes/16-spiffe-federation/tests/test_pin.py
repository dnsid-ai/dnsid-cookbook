"""Setup-time trust capture: the entity key is located only through the expected organization's own
HTTPS URL, and the log policy comes only from DNSID_LOG_POLICY_URL."""
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from dnsid.models import JWK

import pin
from pin import RecordError, entity_key_url, parse_record, thumbprints

GOV = "rackloria.test"
EK = "https://dnsid.rackloria.test/.well-known/dnsid-ek.json"


def test_parse_record_joins_txt_strings():
    out = '"v=dnsid-draft-01;ek=https://dnsid.rackloria.test/.well-k" "nown/dnsid-ek.json;gi=rackloria.test;sg=x"\n'
    rec = parse_record(out)
    assert rec["ek"] == EK and rec["gi"] == GOV


def test_duplicate_keys_are_refused():
    with pytest.raises(RecordError, match="duplicate"):
        parse_record('"v=1;gi=rackloria.test;gi=acme.test"')


def test_expected_organization_url_is_accepted():
    assert entity_key_url({"gi": GOV, "ek": EK}, GOV) == EK
    assert entity_key_url({"gi": GOV, "ek": "https://rackloria.test/ek.json"}, GOV)


@pytest.mark.parametrize("record,why", [
    ({"ek": EK}, "no gi="),
    ({"gi": "acme.test", "ek": EK}, "not the expected governance"),
    ({"gi": GOV, "ek": "http://dnsid.rackloria.test/ek.json"}, "plain https"),
    ({"gi": GOV, "ek": "https://acme.test/ek.json"}, "not rackloria.test"),
    ({"gi": GOV, "ek": "https://evilrackloria.test/ek.json"}, "not rackloria.test"),
    ({"gi": GOV, "ek": "https://user@dnsid.rackloria.test/ek.json"}, "plain https"),
    ({"gi": GOV, "ek": "https://DNSID.rackloria.test/ek.json"}, "plain https"),
    ({"gi": GOV, "ek": "https://dnsid.rackloria.test:8443/ek.json"}, "plain https"),
    ({"gi": GOV, "ek": EK + "?x=1"}, "plain https"),
])
def test_entity_key_url_rejections(record, why):
    with pytest.raises(RecordError, match=why):
        entity_key_url(record, GOV)


def test_thumbprints_match_the_sdk():
    pub = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    import base64
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(pub).rstrip(b"=").decode()}
    assert thumbprints(json.dumps({"keys": [jwk]}).encode()) == [JWK.from_dict(jwk).thumbprint()]
    with pytest.raises(RecordError, match="no keys"):
        thumbprints(b'{"keys": []}')


def test_log_policy_comes_only_from_dnsid_log_policy_url(monkeypatch, tmp_path):
    record = {"gi": GOV, "ek": EK, "lr": "c2sp-tlog:testnet:https://registry.test#ag-1"}
    fetched = []

    def https_get(url):
        fetched.append(url)
        return b"log registry.test/log key\n" if url.endswith("/dnsid-policy") else b'{"keys": [{"kty": "x"}]}'

    monkeypatch.setenv("DNSID_LOG_POLICY_URL", "https://logpolicy.test/dnsid-policy")
    monkeypatch.setattr(pin, "published_record", lambda signer: record)
    monkeypatch.setattr(pin, "https_get", https_get)
    monkeypatch.setattr(pin, "thumbprints", lambda doc: ["pin1"])
    pin.main("spire-fed.rackloria.test", GOV, str(tmp_path))
    assert fetched == [EK, "https://logpolicy.test/dnsid-policy"]   # nothing derived from lr=
    assert json.loads((tmp_path / "pins.json").read_text()) == ["pin1"]
