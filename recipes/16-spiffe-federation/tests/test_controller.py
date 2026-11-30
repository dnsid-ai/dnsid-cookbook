"""The controller's decision: ALLOW installs, any failure withdraws at once, and enforcement is reported
exactly as SPIRE carried it out."""
import copy

import pytest
from dnsid.c2sp_tlog import InMemoryCheckpointStore

import helpers as H
from dnsidfed.binding import Rejected
from dnsidfed.controller import Controller

TD = H.TD


class Rackloria:
    """What Rackloria publishes and serves; tests change it between cycles."""

    def __init__(self):
        self.A, self.B = H.CA("A"), H.CA("B")
        self.signed, self.served, self.seq = [self.A], [self.A], 5
        self.over: dict = {}
        self.publishing = True
        self.verify_error: Exception | None = None
        self.signer = H.SIGNER
        self.stores: list = []

    def fetch_binding(self, url):
        if not self.publishing:
            raise ConnectionRefusedError("connection refused")
        return "header.payload.signature"

    def verify(self, jws, policy, store):
        self.stores.append(store)
        if self.verify_error:
            raise self.verify_error
        return H.verified(H.statement(*self.signed, seq=self.seq, **self.over), signer=self.signer)

    def fetch_bundle(self, url):
        return H.bundle_of(*self.served)


@pytest.fixture
def world():
    r, spire = Rackloria(), H.FakeSpire()
    ctrl = Controller(H.make_policy(), spire, fetch_binding=r.fetch_binding, fetch_bundle=r.fetch_bundle,
                      verify=r.verify, clock=lambda: H.NOW)
    return r, spire, ctrl


def summary(d):
    return d.decision, d.action, d.reason


# ------------------------------------------------------------------ the three acts
def test_act1_nothing_published_nothing_trusted(world):
    r, spire, ctrl = world
    r.publishing = False
    assert summary(ctrl.cycle()) == ("DENY", "NONE", "BINDING_UNAVAILABLE")
    assert spire.bundles == {} and spire.federates[H.PURCHASING] == set()


def test_act2_verified_binding_installs_the_bundle_and_federates_purchasing(world):
    r, spire, ctrl = world
    d = ctrl.cycle()
    assert summary(d) == ("ALLOW", "INSTALLED", "OK")
    assert d.evidence["signer"] == H.SIGNER and d.evidence["logged_state"] == "ACTIVE"
    assert [k["use"] for k in spire.bundles[TD]["keys"]] == ["x509-svid"]   # never the JWT keys
    assert spire.federates[H.PURCHASING] == {TD}
    assert summary(ctrl.cycle()) == ("ALLOW", "UNCHANGED", "OK")


def test_act3_revoked_signer_withdraws_and_nothing_replaces_it(world):
    r, spire, ctrl = world
    ctrl.cycle()
    r.verify_error = Rejected("IDENTITY_NOT_ACTIVE", "the log shows REVOKED")
    assert summary(ctrl.cycle()) == ("DENY", "WITHDRAWN", "IDENTITY_NOT_ACTIVE")
    assert TD not in spire.bundles and spire.federates[H.PURCHASING] == set()
    assert summary(ctrl.cycle()) == ("DENY", "NONE", "IDENTITY_NOT_ACTIVE")   # stays withdrawn


def test_ca_rotation_updates_the_installed_bundle(world):
    r, spire, ctrl = world
    ctrl.cycle()
    r.signed, r.served, r.seq = [r.A, r.B], [r.A, r.B], 6
    assert summary(ctrl.cycle()) == ("ALLOW", "UPDATED", "OK")
    assert len(spire.bundles[TD]["keys"]) == 2


# ------------------------------------------------------------------ fail closed, immediately
def _unpublished(r): r.publishing = False
def _revoked(r): r.verify_error = Rejected("IDENTITY_NOT_ACTIVE")
def _wrong_org(r): r.verify_error = Rejected("GOVERNANCE_NOT_APPROVED")
def _stale(r): r.verify_error = Rejected("EVIDENCE_STALE")
def _log_rollback(r): r.verify_error = Rejected("LOG_INCONSISTENT")
def _crash(r): r.verify_error = RuntimeError("bug")
def _signer_outside_policy(r): r.signer = r.over["iss"] = "spire-fed-other.rackloria.test"
def _wrong_trust_domain(r): r.over["trust_domain"] = "acme.test"
def _expired(r): r.over.update(iat=int(H.NOW) - 2000, exp=int(H.NOW) - 100)
def _uncovered_ca(r): r.served = [r.A, r.B]


@pytest.mark.parametrize("break_it,reason", [
    (_unpublished, "BINDING_UNAVAILABLE"), (_revoked, "IDENTITY_NOT_ACTIVE"),
    (_wrong_org, "GOVERNANCE_NOT_APPROVED"), (_stale, "EVIDENCE_STALE"), (_log_rollback, "LOG_INCONSISTENT"),
    (_crash, "CONTROLLER_ERROR"), (_signer_outside_policy, "SIGNER_NOT_ALLOWED"),
    (_wrong_trust_domain, "TRUST_DOMAIN_NOT_BOUND"), (_expired, "BINDING_EXPIRED"),
    (_uncovered_ca, "BUNDLE_NOT_COVERED"),
])
def test_any_failure_withdraws_on_the_same_cycle(world, break_it, reason):
    r, spire, ctrl = world
    assert ctrl.cycle().decision == "ALLOW"
    break_it(r)
    assert summary(ctrl.cycle()) == ("DENY", "WITHDRAWN", reason)
    assert TD not in spire.bundles and spire.federates[H.PURCHASING] == set()


def test_recovers_by_full_reverification_after_a_transient_failure(world):
    r, spire, ctrl = world
    ctrl.cycle()
    r.publishing = False
    ctrl.cycle()
    r.publishing = True
    assert summary(ctrl.cycle()) == ("ALLOW", "INSTALLED", "OK")


def test_an_older_statement_after_a_newer_one_is_a_rollback(world):
    r, spire, ctrl = world
    r.seq = 10
    ctrl.cycle()
    r.seq = 9
    assert summary(ctrl.cycle()) == ("DENY", "WITHDRAWN", "BINDING_ROLLBACK")


def test_one_checkpoint_store_for_the_life_of_the_controller(world):
    r, spire, ctrl = world
    for _ in range(3):
        ctrl.cycle()
    assert len(r.stores) == 3 and all(s is ctrl.checkpoints for s in r.stores)
    assert isinstance(ctrl.checkpoints, InMemoryCheckpointStore)


# ------------------------------------------------------------------ enforcement is reported as it happened
def test_failed_withdrawal_is_reported_and_retried(world):
    r, spire, ctrl = world
    ctrl.cycle()
    r.verify_error = Rejected("IDENTITY_NOT_ACTIVE")
    spire.fail.add("delete_bundle")
    d = ctrl.cycle()
    assert summary(d) == ("DENY", "WITHDRAW_FAILED", "IDENTITY_NOT_ACTIVE")
    assert "SPIRE unavailable" in d.enforcement_error and TD in spire.bundles
    assert not ctrl.healthy()
    spire.fail.clear()
    assert summary(ctrl.cycle()) == ("DENY", "WITHDRAWN", "IDENTITY_NOT_ACTIVE")
    assert TD not in spire.bundles and ctrl.healthy()


def test_failed_install_is_reported_not_claimed(world):
    r, spire, ctrl = world
    spire.fail.add("set_bundle")
    d = ctrl.cycle()
    assert summary(d) == ("ALLOW", "APPLY_FAILED", "OK") and d.enforcement_error
    assert spire.bundles == {} and not ctrl.healthy()


@pytest.mark.parametrize("failing", ["set_bundle", "ensure_federates"])
def test_partial_install_leaves_no_bundle_behind(world, failing):
    """Bundle set but federatesWith failed, or the reverse: SPIRE ends up holding nothing for Rackloria."""
    r, spire, ctrl = world
    spire.fail.add(failing)
    d = ctrl.cycle()
    assert summary(d) == ("ALLOW", "APPLY_FAILED", "OK") and "holds no rackloria.test bundle" in d.enforcement_error
    assert TD not in spire.bundles and spire.federates[H.PURCHASING] == set() and not ctrl.healthy()
    spire.fail.clear()
    assert summary(ctrl.cycle()) == ("ALLOW", "INSTALLED", "OK")


def test_failed_rotation_does_not_keep_the_old_ca(world):
    """CA A was approved; the new statement vouches only for B. If SPIRE refuses the update, A must go."""
    r, spire, ctrl = world
    ctrl.cycle()
    r.signed, r.served, r.seq = [r.B], [r.B], 6
    spire.fail.add("set_bundle")
    assert summary(ctrl.cycle()) == ("ALLOW", "APPLY_FAILED", "OK")
    assert TD not in spire.bundles


def test_failed_install_and_failed_withdrawal_are_both_reported(world):
    r, spire, ctrl = world
    ctrl.cycle()
    r.signed, r.served, r.seq = [r.B], [r.B], 6
    spire.fail |= {"set_bundle", "delete_bundle"}
    d = ctrl.cycle()
    assert summary(d) == ("ALLOW", "APPLY_FAILED", "OK") and "withdrawal also failed" in d.enforcement_error
    assert not ctrl.healthy()   # the old bundle is still there, and nothing claims otherwise


def test_status_reports_policy_last_decision_and_history(world):
    r, spire, ctrl = world
    ctrl.cycle()
    st = ctrl.status()
    assert st["policy"]["governance_id"] == H.GOV and st["policy"]["entity_key_thumbprints"] == ["pin1"]
    assert st["last"]["decision"] == "ALLOW" and st["last"]["evidence"]["statement"]["seq"] == 5
    assert [h["action"] for h in st["history"]] == ["INSTALLED"]
    assert ctrl.healthy()


def test_withdrawal_leaves_other_trust_domains_alone(world):
    r, spire, ctrl = world
    other = {"keys": [r.B.jwk()]}
    spire.bundles["partner.test"] = copy.deepcopy(other)
    ctrl.cycle()
    r.verify_error = Rejected("IDENTITY_NOT_ACTIVE")
    ctrl.cycle()
    assert spire.bundles == {"partner.test": other}


def test_status_and_health_endpoints_over_http(world):
    """What verify.sh reads: /healthz is 503 until a cycle has enforced its decision, then 200."""
    import json
    import socket
    import threading
    import urllib.error
    import urllib.request

    from dnsidfed.controller import serve

    r, spire, ctrl = world
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    threading.Thread(target=serve, args=(ctrl, port), daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            urllib.request.urlopen(f"{base}/healthz", timeout=1)
        except urllib.error.HTTPError as e:
            assert e.code == 503
            break
        except OSError:
            threading.Event().wait(0.05)
    ctrl.cycle()
    assert urllib.request.urlopen(f"{base}/healthz", timeout=1).status == 200
    st = json.load(urllib.request.urlopen(f"{base}/status", timeout=1))
    assert (st["last"]["decision"], st["last"]["action"]) == ("ALLOW", "INSTALLED")


# ------------------------------------------------------------------ fetching the binding (bounded)
@pytest.fixture
def binding_server():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    replies = {"status": 200, "body": b"header.payload.signature"}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(replies["status"])
            self.send_header("Content-Length", str(len(replies["body"])))
            self.end_headers()
            self.wfile.write(replies["body"])

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/binding.jws", replies
    srv.shutdown()


def test_http_get_reads_the_binding(binding_server):
    from dnsidfed.controller import http_get
    url, replies = binding_server
    assert http_get(url) == "header.payload.signature"


@pytest.mark.parametrize("status,body,error", [
    (404, b"unavailable", "HTTP Error 404"), (503, b"", "HTTP Error 503"),
    (200, b"x" * (64 * 1024 + 1), "larger than 65536 bytes")])
def test_http_get_errors_are_errors_never_truncated_documents(binding_server, status, body, error):
    from dnsidfed.controller import http_get
    url, replies = binding_server
    replies.update(status=status, body=body)
    with pytest.raises(Exception, match=error):
        http_get(url)


def test_binding_fetch_failure_withdraws(world, binding_server):
    from dnsidfed.controller import http_get
    url, replies = binding_server
    r, spire, ctrl = world
    ctrl.cycle()
    ctrl.fetch_binding = http_get
    ctrl.policy = H.make_policy(binding_url=url)
    replies.update(status=200, body=b"x" * (64 * 1024 + 1))
    d = ctrl.cycle()
    assert summary(d) == ("DENY", "WITHDRAWN", "BINDING_UNAVAILABLE") and "larger than" in d.detail
