"""The real SPIRE adapter against a stand-in `spire-server` that records its argv and answers like SPIRE."""
import json
import sys
import textwrap

import pytest

from dnsidfed.spire import Spire, SpireError

SOCK = "/run/spire/server/api.sock"
PURCHASING = "spiffe://acme.test/purchasing"


def entry(feds):
    return {"entries": [{"id": "entry-1", "parent_id": {"trust_domain": "acme.test", "path": "/node/agent"},
                         "selectors": [{"type": "unix", "value": "uid:10001"}], "federates_with": feds}]}


@pytest.fixture
def cli(tmp_path):
    """Returns (spire, calls, answer): answer("verb noun", rc, stdout, stderr) scripts the stand-in."""
    log, answers = tmp_path / "argv.jsonl", tmp_path / "answers.json"
    answers.write_text("{}")
    exe = tmp_path / "spire-server"
    exe.write_text(textwrap.dedent(f"""\
        #!{sys.executable}
        import json, sys
        argv = sys.argv[1:]
        open({str(log)!r}, "a").write(json.dumps({{"argv": argv, "stdin": sys.stdin.read()}}) + "\\n")
        rc, out, err = json.load(open({str(answers)!r})).get(" ".join(argv[:2]), [0, "", ""])
        sys.stdout.write(out); sys.stderr.write(err); sys.exit(rc)
        """))
    exe.chmod(0o755)

    def calls():
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def answer(verb, rc=0, out="", err=""):
        a = json.loads(answers.read_text())
        a[verb] = [rc, out, err]
        answers.write_text(json.dumps(a))

    # The launch mechanism is just a command prefix, e.g. ["docker", "compose", ..., "exec", "-T", ...].
    return Spire(["env", str(exe)], SOCK), calls, answer


def test_every_call_goes_through_the_command_prefix_and_socket(cli):
    spire, calls, answer = cli
    answer("bundle show", out='{"keys": []}')
    assert spire.own_bundle() == {"keys": []}
    assert calls()[0]["argv"] == ["bundle", "show", "-format", "spiffe", "-socketPath", SOCK]


# What SPIRE 1.15.5 actually prints when Acme holds no rackloria.test bundle (observed against a live server).
LIST_MISSING = "Error: rpc error: code = NotFound desc = bundle not found\n"
DELETE_MISSING = 'Error: failed to delete federated bundle "spiffe://rackloria.test": bundle not found\n'


def test_get_bundle_returns_none_when_spire_holds_none(cli):
    spire, calls, answer = cli
    answer("bundle list", rc=1, err=LIST_MISSING)
    assert spire.get_bundle("rackloria.test") is None


@pytest.mark.parametrize("err", [
    "docker: command not found",                                   # the CLI was never reached
    'service "acme-server" is not running',                        # the container was never reached
    "Error: rpc error: code = Unavailable desc = connection error",  # the admin socket was never reached
    "Error: rpc error: code = NotFound desc = entry not found",    # some other missing thing
])
def test_other_failures_are_errors_not_absence(cli, err):
    spire, calls, answer = cli
    answer("bundle list", rc=1, err=err)
    with pytest.raises(SpireError):
        spire.get_bundle("rackloria.test")
    answer("bundle delete", rc=1, err=err)
    with pytest.raises(SpireError):
        spire.delete_bundle("rackloria.test")


def test_set_bundle_sends_the_bundle_on_stdin(cli):
    spire, calls, answer = cli
    spire.set_bundle("rackloria.test", {"keys": [1]})
    c = calls()[0]
    assert c["argv"][:5] == ["bundle", "set", "-format", "spiffe", "-id"] and json.loads(c["stdin"]) == {"keys": [1]}


def test_withdrawal_dissociates_entries_and_reports_what_happened(cli):
    spire, calls, answer = cli
    assert spire.delete_bundle("rackloria.test") is True
    assert calls()[0]["argv"][:6] == ["bundle", "delete", "-id", "spiffe://rackloria.test", "-mode", "dissociate"]
    answer("bundle delete", rc=1, err=DELETE_MISSING)
    assert spire.delete_bundle("rackloria.test") is False
    answer("bundle delete", rc=1, err="connection refused")
    with pytest.raises(SpireError):          # never mistaken for "nothing to withdraw"
        spire.delete_bundle("rackloria.test")


def test_ensure_federates_keeps_selectors_and_existing_federations(cli):
    spire, calls, answer = cli
    answer("entry show", out=json.dumps(entry(["partner.test"])))
    assert spire.ensure_federates(PURCHASING, "rackloria.test") is True
    upd = calls()[1]["argv"]
    assert upd[:4] == ["entry", "update", "-entryID", "entry-1"]
    assert "unix:uid:10001" in upd and upd.count("-federatesWith") == 2
    assert "spiffe://partner.test" in upd and "spiffe://rackloria.test" in upd


def test_ensure_federates_is_a_no_op_when_already_federated(cli):
    spire, calls, answer = cli
    answer("entry show", out=json.dumps(entry(["rackloria.test"])))
    assert spire.ensure_federates(PURCHASING, "rackloria.test") is False
    assert len(calls()) == 1


def test_ambiguous_entry_is_an_error(cli):
    spire, calls, answer = cli
    answer("entry show", out=json.dumps({"entries": []}))
    with pytest.raises(SpireError, match="exactly one"):
        spire.ensure_federates(PURCHASING, "rackloria.test")
