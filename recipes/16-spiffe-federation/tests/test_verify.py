"""[DNSid] verification: a fresh SDK verifier every call, one shared checkpoint store, and every failure
becomes a Rejected reason (which the controller turns into a withdrawal)."""
import datetime as dt
import types
from datetime import timedelta

import pytest
from dnsid.c2sp_tlog import C2spCheckpointConsistencyError, InMemoryCheckpointStore, TrustedCheckpoint

import dnsidfed.verify as V
import helpers as H
from dnsidfed.binding import Rejected


WT = dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc)
ORIGIN = "registry.test/log"


def accept(store, size, fill):
    store.verify_and_advance(TrustedCheckpoint(ORIGIN, size, bytes([fill]) * 32, WT), lambda trusted: None)


def fork_error():
    """A real C2spCheckpointConsistencyError, raised by the SDK store on an equal-size fork."""
    store = InMemoryCheckpointStore()
    accept(store, 5, 1)
    try:
        accept(store, 5, 9)
    except C2spCheckpointConsistencyError as exc:
        return exc
    raise AssertionError("the SDK store accepted a fork")


def evidence(state="ACTIVE", age_s=2.0):
    return types.SimpleNamespace(logged_state=state, checkpoint=b"registry.test/log\n9\nroot\n",
                                 freshness_time=dt.datetime.fromtimestamp(H.NOW - age_s, dt.timezone.utc))


class FakeManager:
    """Stands in for a dnsid IdentityManager for one verification."""

    def __init__(self, gi=H.GOV, ev=None, jws_error=None, log_error=None):
        self.gi, self.ev, self.jws_error, self.log_error = gi, ev or evidence(), jws_error, log_error
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True
        return False

    def verify_log_evidence(self, vd):
        if self.log_error:
            raise self.log_error
        return self.ev


class FakeJose:
    def __init__(self, resolver):
        self.m = resolver

    def verify_jws(self, jws):
        if self.m.jws_error:
            raise self.m.jws_error
        vd = types.SimpleNamespace(domain=H.SIGNER, record=types.SimpleNamespace(gi=self.m.gi),
                                   signing_key_thumbprint="pin1",
                                   registry_status=types.SimpleNamespace(state="ACTIVE"))
        return b'{"payload": 1}', vd


@pytest.fixture(autouse=True)
def fake_jose(monkeypatch):
    monkeypatch.setattr(V, "JoseProfile", FakeJose)


def run(manager, store=None):
    made = []

    def new_manager(policy, s):
        made.append(s)
        return manager

    out = V.verify_binding("a.b.c", H.make_policy(), store or InMemoryCheckpointStore(),
                           new_manager=new_manager, now=lambda: H.NOW)
    return out, made


def test_verified_binding_reports_what_dnsid_proved():
    m = FakeManager()
    v, _ = run(m)
    assert (v.signer, v.governance_id, v.entity_key_thumbprint) == (H.SIGNER, H.GOV, "pin1")
    assert (v.registry_state, v.logged_state, v.checkpoint_size) == ("ACTIVE", "ACTIVE", 9)
    assert v.payload == b'{"payload": 1}' and m.closed


def test_every_call_builds_a_new_manager_but_shares_one_checkpoint_store():
    store, managers, stores_seen = InMemoryCheckpointStore(), [], []

    def new_manager(policy, s):
        stores_seen.append(s)
        managers.append(FakeManager())
        return managers[-1]

    for _ in range(3):
        V.verify_binding("a.b.c", H.make_policy(), store, new_manager=new_manager, now=lambda: H.NOW)
    assert len({id(m) for m in managers}) == 3          # no lifecycle answer reused from a cached verifier
    assert all(s is store for s in stores_seen)          # rollback/fork protection carries across cycles


@pytest.mark.parametrize("manager,reason", [
    (FakeManager(gi="mallory.test"), "GOVERNANCE_NOT_APPROVED"),
    (FakeManager(ev=evidence("REVOKED")), "IDENTITY_NOT_ACTIVE"),
    (FakeManager(ev=evidence(age_s=-3600)), "EVIDENCE_STALE"),          # witness time in the future
    (FakeManager(log_error=fork_error()), "LOG_INCONSISTENT"),
    (FakeManager(log_error=RuntimeError("surprise")), "VERIFICATION_ERROR"),
])
def test_failed_verification_is_rejected(manager, reason):
    with pytest.raises(Rejected) as e:
        run(manager)
    assert e.value.reason == reason


@pytest.mark.parametrize("code,msg,structured,reason", [
    ("SIGNATURE_INVALID", "bad signature", {}, "BINDING_SIGNATURE_INVALID"),
    ("KEY_NOT_FOUND", "no such kid", {}, "BINDING_SIGNATURE_INVALID"),
    ("COUNTERPARTY_NOT_ACCEPTED", "entity key not pinned", {}, "GOVERNANCE_NOT_APPROVED"),
    ("STATUS_NOT_ACTIVE", "REVOKED", {}, "IDENTITY_NOT_ACTIVE"),
    ("TLS_ERROR", "JWKS fetch returned HTTP 410", {}, "DNSID_TLS_ERROR"),   # no lifecycle inferred from HTTP
    ("LOG_ERROR", "x", {"category": "TERMINAL_STATE"}, "IDENTITY_NOT_ACTIVE"),
    ("LOG_ERROR", "x", {"agent_state": "RETIRED"}, "IDENTITY_NOT_ACTIVE"),
    ("LOG_ERROR", "x", {"category": "LOG_ROLLBACK"}, "LOG_INCONSISTENT"),
    ("LOG_ERROR", "x", {"category": "LOG_FORK"}, "LOG_INCONSISTENT"),
    ("LOG_ERROR", "checkpoint too stale", {}, "EVIDENCE_STALE"),
    ("RECORD_NOT_FOUND", "nxdomain", {}, "IDENTITY_NOT_FOUND"),
    ("DNS_RESOLUTION", "timeout", {"transient": True}, "DNSID_DNS_RESOLUTION"),
])
def test_sdk_errors_are_rejected_with_a_readable_reason(code, msg, structured, reason):
    with pytest.raises(Rejected) as e:
        run(FakeManager(jws_error=H.sdk_error(code, msg, **structured)))
    assert e.value.reason == reason


def test_new_identity_manager_configuration(monkeypatch, tmp_path):
    """The real SDK wiring: pinned organization, live status every call, pinned log policy, shared store."""
    (tmp_path / "log-policy.txt").write_bytes(b"log registry.test/log key\n")
    policy = H.make_policy(log_policy_file=str(tmp_path / "log-policy.txt"), checkpoint_freshness_s=300)
    seen = {}
    monkeypatch.setattr(V, "create_c2sp_tlog_verification_registry", lambda opts: seen.setdefault("opts", opts))
    monkeypatch.setattr(V.IdentityManager, "for_verification",
                        lambda deps, verification, transport: seen.update(cfg=verification, transport=transport))
    store = InMemoryCheckpointStore()
    V.new_identity_manager(policy, store)
    opts, cfg = seen["opts"], seen["cfg"]
    assert opts.trusted_checkpoint_store is store
    assert opts.policy_document == b"log registry.test/log key\n"
    assert opts.checkpoint_freshness_ms == 300_000
    assert cfg.status_check_interval == timedelta(0)
    (entity,) = cfg.trusted_entities
    assert (entity.governance_id, list(entity.entity_key_thumbprints)) == (H.GOV, ["pin1"])
    assert seen["transport"].dns_server == "127.0.0.1:7753"


# ------------------------------------------------------------------ what the shared store itself guarantees
def test_store_detects_a_fork_and_never_moves_backwards():
    store = InMemoryCheckpointStore()
    accept(store, 5, 1)
    with pytest.raises(C2spCheckpointConsistencyError):   # same size, different root: a forked log
        accept(store, 5, 9)
    accept(store, 3, 2)                                    # an older checkpoint never replaces a newer one
    assert store.get(ORIGIN).tree_size == 5
    accept(store, 8, 3)
    assert store.get(ORIGIN).tree_size == 8


def test_store_hands_the_trusted_checkpoint_to_the_log_reader():
    """The SDK's log reader receives the last trusted checkpoint and proves the new one extends it;
    a reader that rejects (a rolled-back log) leaves the trusted checkpoint unchanged."""
    store = InMemoryCheckpointStore()
    accept(store, 5, 1)
    seen = []

    def reader_rejects(trusted):
        seen.append(trusted.tree_size)
        raise fork_error()  # stands in for the reader's "does not extend the trusted checkpoint"

    with pytest.raises(C2spCheckpointConsistencyError):
        store.verify_and_advance(TrustedCheckpoint(ORIGIN, 3, bytes([2]) * 32, WT), reader_rejects)
    assert seen == [5] and store.get(ORIGIN).tree_size == 5
