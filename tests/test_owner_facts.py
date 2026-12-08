"""One step for what the owner already knows (trials finding P3): `owner
assert` and `owner seed`. Seeds stay replaceable by agents unless locked
(review S2)."""

from __future__ import annotations

import json
import shutil
import tempfile
import threading
from pathlib import Path

import pytest

from dance_master import cli
from dance_master.mcp import socket_call

SUBJ = "ops/deploy-day"
TUESDAYS = {"about": SUBJ, "text": "Deploys go out on Tuesdays."}


def serving(passphrase=None):
    d = Path(tempfile.mkdtemp(prefix="do", dir="/tmp"))
    cli.init(d, ["agent-a"], "dance:test/owner", passphrase=passphrase)
    srv = cli.serve(d, quiet=True)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return d, srv


def close(d, srv):
    srv.shutdown()
    srv.server_close()
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def floor():
    d, srv = serving()
    yield d
    close(d, srv)


def agent(d, method, **params):
    token = (d / "tokens" / "agent-a.token").read_text().strip()
    r = socket_call(str(d / "host.sock"), {"id": 1, "method": method, "token": token, "params": params})
    assert r["ok"], r
    return r["result"]


def live(d, query="deploy"):
    out = agent(d, "ask", query=query)
    return out["claims"] + out["notes"]


def threads(d):
    return cli._owner_call(d, "threads", limit=200)["threads"]


def update(d, old):
    seq = agent(d, "ask", query="deploy")["log_seq"]
    return agent(d, "propose", proposal={"kind": "change", "intent": "It moved.", "read_seq": seq, "claims": [
        {"op": "assert", "about": SUBJ, "kind": "fact", "text": "Deploys go out on Thursdays.", "replaces": [old]}]})


def test_owner_assert_records_a_signed_fact(floor, capsys):
    assert cli.main(["owner", "assert", str(floor), "--about", "ops/staging-db", "--text", "Staging uses db-1.",
                     "--value", "db-1", "--kind", "decision", "--yes"]) == 0
    assert "change hash" in capsys.readouterr().out
    (row,) = live(floor, "staging")
    assert (row["status"], row["kind"], row["value"]) == ("asserted", "decision", "db-1")
    log = cli.LogStore(floor / "data" / "floor.db")
    receipt = [e.body["receipt"] for e in log.entries() if e.body.get("kind") == "receipt"][-1]
    assert receipt["approval"]["proof"]["type"] == "ed25519"
    assert cli.verify_floor(floor)["receipts_bad"] == 0


def test_owner_assert_in_a_private_scope_stays_hidden_from_bots(floor):
    cli.owner_assert(floor, {"about": "misc/pay", "text": "Pay runs on Fridays.", "scope": "private"}, yes=True)
    assert live(floor, "pay") == []


def test_saying_no_leaves_nothing_waiting(floor, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    with pytest.raises(SystemExit):
        cli.owner_assert(floor, TUESDAYS)
    assert live(floor) == [] and [t["state"] for t in threads(floor)] == ["withdrawn"]


def test_a_wrong_passphrase_files_nothing():
    d, srv = serving(passphrase="correct horse")
    try:
        with pytest.raises(ValueError):
            cli.owner_assert(d, TUESDAYS, yes=True, passphrase="battery staple")
        assert threads(d) == []
        assert cli.owner_assert(d, TUESDAYS, yes=True, passphrase="correct horse")["asserted"] == 1
    finally:
        close(d, srv)


def test_a_fact_already_on_the_floor_is_not_recorded_twice(floor):
    cli.owner_assert(floor, TUESDAYS, yes=True)
    with pytest.raises(SystemExit, match="duplicate"):
        cli.owner_assert(floor, TUESDAYS, yes=True)
    assert len(live(floor)) == 1


def test_seeded_facts_can_be_updated_by_an_agent_and_the_owner_hears_of_it(floor, tmp_path, capsys):
    facts = tmp_path / "facts.json"
    facts.write_text(json.dumps([TUESDAYS, {"about": "ops/on-call", "text": "Sam is on call."}]))
    assert cli.main(["owner", "seed", str(floor), str(facts)]) == 0
    assert json.loads(capsys.readouterr().out)["unverified"] == 2
    (old,) = live(floor)
    assert (old["status"], old["proposed_by"]) == ("unverified", {"runtime": cli.OWNER_RUNTIME})
    r = update(floor, old["id"])
    assert r["outcome"] == "accepted"
    assert [c["text"] for c in live(floor)] == ["Deploys go out on Thursdays."]
    assert cli.OWNER_RUNTIME in agent(floor, "status", thread=r["thread"])["participants"]
    assert old["id"] in cli.owner_digest(floor)


def test_locked_seeds_are_asserted_and_replacing_one_waits_for_the_owner(floor, tmp_path, capsys):
    facts = tmp_path / "facts.json"
    facts.write_text(json.dumps([TUESDAYS]))
    assert cli.main(["owner", "seed", str(floor), str(facts), "--lock", "--yes"]) == 0
    (old,) = live(floor)
    assert old["status"] == "asserted"
    r = update(floor, old["id"])
    assert (r["outcome"], r["rule"]) == ("held", "retire.protected")


def test_a_seed_signs_only_what_the_floor_protects(floor):
    out = cli.owner_seed(floor, [TUESDAYS, {"about": "rules/deploy", "kind": "rule", "text": "Deploy before noon."}],
                         yes=True)
    assert (out["asserted"], out["unverified"], len(out["threads"])) == (1, 1, 2)
    assert {c["about"]: c["status"] for c in live(floor)} == {SUBJ: "unverified", "rules/deploy": "asserted"}


def test_a_seed_the_floor_declines_says_so_and_adds_none_of_that_batch(floor):
    cli.owner_seed(floor, [TUESDAYS])
    with pytest.raises(SystemExit, match="not seeded"):
        cli.owner_seed(floor, [{"about": "ops/on-call", "text": "Sam is on call."}, TUESDAYS])
    assert live(floor, "on-call") == []


@pytest.mark.parametrize("bad", [
    {}, [], ["a fact"], [{"about": "ops/x"}], [{"text": "no subject"}], [dict(TUESDAYS, scpoe="private")],
    [dict(TUESDAYS, op="retire")], [dict(TUESDAYS, kind=["rule"])], [dict(TUESDAYS, scope=None)],
])
def test_a_malformed_seed_files_nothing(floor, bad):
    with pytest.raises(SystemExit):
        cli.owner_seed(floor, bad)
    assert threads(floor) == []


def test_the_command_line_needs_its_arguments(floor, tmp_path):
    for argv in (["assert", str(floor), "--about", "ops/x"], ["seed", str(floor)],
                 ["seed", str(floor), str(tmp_path / "missing.json")]):
        with pytest.raises(SystemExit):
            cli.main(["owner", *argv])
