"""Acme's policy file: the shipped template loads, and its organizational rules hold."""
from pathlib import Path

import pytest

import helpers as H
from dnsidfed.policy import PolicyError, load_policy

TEMPLATE = Path(__file__).resolve().parents[1] / "config" / "federation-policy.template.toml"


def render(tmp_path, text=None):
    text = text if text is not None else TEMPLATE.read_text()
    for placeholder, value in (("__PINS__", '["pin1"]'), ("__DNS__", "127.0.0.1:7963"),
                               ("__LOG_POLICY__", "/tmp/log-policy.txt"), ("__CA_BUNDLE__", "/tmp/root-ca.pem")):
        text = text.replace(placeholder, value)
    assert "__" not in text, "unrendered placeholder in the template"
    p = tmp_path / "policy.toml"
    p.write_text(text)
    return p


def test_template_loads(tmp_path):
    p = load_policy(render(tmp_path))
    assert (p.trust_domain, p.governance_id, p.entity_key_thumbprints) == ("rackloria.test", "rackloria.test", ("pin1",))
    assert p.federated_entries == (H.PURCHASING,)


def test_an_entity_key_must_be_pinned(tmp_path):
    with pytest.raises(PolicyError, match="pin"):
        load_policy(render(tmp_path, TEMPLATE.read_text().replace("__PINS__", "[]")))


def test_signers_must_be_beneath_the_governing_organization(tmp_path):
    text = TEMPLATE.read_text().replace('"spire-fed.rackloria.test"', '"acme.test"')
    with pytest.raises(PolicyError, match="beneath"):
        load_policy(render(tmp_path, text))


def test_unknown_keys_are_refused(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(render(tmp_path, TEMPLATE.read_text() + "\nsurprise = 1\n"))


@pytest.mark.parametrize("fqdn,ok", [
    ("spire-fed.rackloria.test", True),
    ("SPIRE-FED.rackloria.test.", True),
    ("acme.test", False),                            # another organization
    ("spire-fed-abc" + ".rackl0ria.test", False),   # lookalike organization
    ("rackloria.test", False),                       # the organization itself does not sign bindings
])
def test_signer_pattern(fqdn, ok):
    assert H.make_policy().signer_allowed(fqdn) is ok
