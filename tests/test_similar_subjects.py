"""A new subject that sits next to an old one forks the record (trials finding
P4), so the reply to its assert names the old ones. Advice only."""

from __future__ import annotations

from conftest import BOT, OWNER_OP, OPS, attest, change, fact
from dance_master.host import MAX_SIMILAR, SIMILAR_SAMPLE


def say(host, who, about, text, **extra):
    return host.propose(who, change(fact(about, text, **extra)))


def similar(result, i=0):
    return result["claims"][i].get("similar_subjects", [])


def test_a_new_subject_names_the_one_beside_it(host):
    say(host, OPS, "ops/deploy-day", "Deploys go out on Tuesdays.")
    r = say(host, BOT, "deploy schedule", "Deploys are frozen until Friday.")
    assert r["outcome"] == "accepted"  # advice does not change the outcome
    assert similar(r) == [{"about": "ops/deploy-day", "claims": 1, "status": "unverified",
                           "sample": "Deploys go out on Tuesdays."}]


def test_words_are_matched_as_ask_matches_them(host):
    say(host, OPS, "ops/deploys", "Tuesdays.")
    assert [s["about"] for s in similar(say(host, BOT, "Deploy-window", "Mornings."))] == ["ops/deploys"]


def test_no_list_for_a_subject_that_exists_or_shares_nothing(host):
    say(host, OPS, "ops/deploy-day", "Tuesdays.")
    say(host, OPS, "ops/deploy-window", "Mornings.")
    assert "similar_subjects" not in say(host, BOT, "ops/deploy-day", "Thursdays.")["claims"][0]
    assert "similar_subjects" not in say(host, BOT, "billing/reviewers", "Two.")["claims"][0]


def test_the_closest_come_first_and_at_most_five(host):
    say(host, OPS, "ops/deploy-day", "Tuesdays.")
    for i in range(MAX_SIMILAR + 1):
        say(host, OPS, f"ops/thing-{i}", f"Thing {i}.")
    rows = similar(say(host, BOT, "ops/deploy-time", "Noon."))
    assert len(rows) == MAX_SIMILAR
    # two words shared beats a newer subject that shares one
    assert [s["about"] for s in rows[:2]] == ["ops/deploy-day", f"ops/thing-{MAX_SIMILAR}"]


def test_the_count_and_the_sample(host):
    say(host, OPS, "ops/deploy-day", "Tuesdays.")
    say(host, OPS, "ops/deploy-day", "Not on holidays. " + "x" * 300)
    (row,) = similar(say(host, BOT, "deploy schedule", "Friday."))
    assert row["claims"] == 2 and row["sample"].startswith("Not on holidays.")
    assert len(row["sample"]) == SIMILAR_SAMPLE


def test_a_retired_claim_is_not_listed(host):
    old = say(host, BOT, "ops/deploy-day", "Tuesdays.")["claims"][0]["id"]
    host.propose(BOT, change({"op": "retire", "about": "ops/deploy-day", "claim": old}))
    assert similar(say(host, BOT, "deploy schedule", "Friday.")) == []


def test_private_subjects_stay_hidden_from_a_bot(host):
    held = say(host, OWNER_OP, "ops/deploy-day", "Private plan.", scope="private")
    host.apply_approved(held["thread"], attest())
    assert similar(say(host, BOT, "deploy schedule", "Friday.")) == []
    assert "ops/deploy-day" in [s["about"] for s in similar(say(host, OPS, "deploy times", "Noon."))]
    # a bot is told a subject it cannot read is new, and is shown only what it can read
    r = say(host, BOT, "ops/deploy-day", "Tuesdays.")
    assert {s["about"] for s in similar(r)} == {"deploy schedule", "deploy times"}


def test_another_agents_note_on_a_settled_subject_is_not_the_sample(host):
    held = say(host, OPS, "ops/deploy-day", "Never deploy on Fridays.", kind="rule")
    host.apply_approved(held["thread"], attest())
    say(host, OPS, "ops/deploy-day", "A newer note by someone else.")
    (row,) = similar(say(host, BOT, "deploy schedule", "Friday."))
    assert row == {"about": "ops/deploy-day", "claims": 2, "status": "asserted",
                   "sample": "Never deploy on Fridays."}


def test_subjects_started_together_do_not_name_each_other(host):
    say(host, OPS, "ops/deploy-day", "Tuesdays.")
    r = host.propose(BOT, change(fact("deploy schedule", "Friday."), fact("deploy owner", "Sam.")))
    assert [s["about"] for s in similar(r, 0)] == ["ops/deploy-day"] == [s["about"] for s in similar(r, 1)]


def test_a_held_new_subject_is_advised_and_a_declined_one_is_not(host):
    say(host, OPS, "ops/deploy-day", "Tuesdays.")
    held = say(host, BOT, "rules/deploy", "Never on Fridays.", kind="rule")
    assert held["outcome"] == "held" and similar(held)
    declined = host.propose(BOT, change(fact("deploy schedule", "Friday."), {"op": "bogus", "about": "x"}))
    assert declined["outcome"] == "declined" and similar(declined) == []
