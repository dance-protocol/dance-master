"""`ask` finds what is on the floor: plurals, case, subject parts, prefixes,
ranking by status within a subject, and the result cap (trials finding P1)."""

from __future__ import annotations

import pytest

from conftest import BOT, OWNER_OP, attest, change, fact
from dance_master import search
from dance_master.graph import fold
from dance_master.host import ASK_LIMIT


def rows(result):
    """Everything an ask returned: claims, then notes."""
    return result["claims"] + result["notes"]


def about(result):
    return [c["about"] for c in rows(result)]


def texts(result):
    return [c["text"] for c in rows(result)]


@pytest.fixture
def deploy_day(host):
    host.propose(BOT, change(fact("ops/deploy-day", "Deploys go out on Tuesdays.")))
    return host


# ── terms ───────────────────────────────────────────────────────────────────
@pytest.mark.parametrize(("word", "term"), [
    ("Deploys", "deploy"), ("deployed", "deploy"), ("deploying", "deploy"), ("Tuesdays.", "tuesday"),
    ("studies", "study"), ("class", "class"), ("glass", "glass"), ("process", "process"),
    ("bus", "bu"), ("needs", "need"), ("thing", "thing"), ("v2", "v2"),
])
def test_one_word_normalises_the_same_way_everywhere(word, term):
    assert search.terms(word) == {term}


def test_case_folding_is_ascii_only():
    assert search.fold("DEPLOY Day") == "deploy day"
    assert search.fold("ÉCOLE") == "École"  # only A-Z fold, so every implementation agrees


def test_subjects_split_on_anything_not_a_letter_or_digit_and_stay_whole():
    assert search.subject_terms("ops/deploy-day") == {"op", "deploy", "day", "ops/deploy-day"}
    assert search.subject_terms("a_b.c d") >= {"b", "c", "d"}  # "a" is a stopword
    assert search.terms("what is the") == set()


def test_query_keeps_joined_tokens_whole_and_drops_edge_punctuation():
    assert search.query_terms("Is it ops/deploy-day?") == {"op", "deploy", "day", "ops/deploy-day"}


def test_prefix_needs_four_characters():
    assert search.matches("depl", "deployment")
    assert not search.matches("dep", "deploy")
    assert search.matches("dep", "dep")
    assert not search.matches("deployment", "deploy")  # the query term must start the claim term, not the reverse


# ── what the trials missed ──────────────────────────────────────────────────
@pytest.mark.parametrize("query", [
    "deploy", "Deploys", "DEPLOY", "tuesdays", "Tuesday", "deploy day", "day", "ops/deploy-day",
    "ops/deploy", "deploy-day", "when are deploys?", "depl",
])
def test_ask_finds_a_note_by_plural_case_part_or_prefix(deploy_day, query):
    assert about(deploy_day.ask(BOT, query, include_notes=True)) == ["ops/deploy-day"], query


@pytest.mark.parametrize("query", ["dep", "wednesday", "deployment", "nightly"])
def test_ask_does_not_match_too_loosely(deploy_day, query):
    out = deploy_day.ask(BOT, query, include_notes=True)
    assert (rows(out), out["more"]) == ([], 0), query


@pytest.mark.parametrize("a, b", [("movie", "movies"), ("cookie", "cookies"), ("query", "queries")])
def test_a_plural_in_ies_matches_either_singular_both_ways(a, b):
    assert search.hits(search.query_terms(a), search.terms(b))
    assert search.hits(search.query_terms(b), search.terms(a))


def test_a_final_s_after_another_s_is_kept(host):
    host.propose(BOT, change(fact("misc/access", "Access is by badge.")))
    assert about(host.ask(BOT, "access", include_notes=True)) == ["misc/access"]
    assert about(host.ask(BOT, "acces", include_notes=True)) == ["misc/access"]  # a 5-letter prefix, not a plural
    host.propose(BOT, change(fact("misc/gas", "Gas is metered.")))
    assert about(host.ask(BOT, "ga", include_notes=True)) == ["misc/gas"]  # "gas" ends in one s, so it goes


# ── what a result carries ───────────────────────────────────────────────────
def test_each_result_carries_enough_to_judge_it(host):
    host.propose(BOT, change(fact("ops/staging-db", "Staging uses db-staging-1.", value="db-staging-1")))
    (row,) = host.ask(BOT, "staging", include_notes=True)["notes"]
    assert row["kind"] == "fact" and row["value"] == "db-staging-1" and row["status"] == "unverified"
    assert row["proposed_by"] == {"runtime": BOT.runtime}
    assert row["recorded_at"] == "2026-12-08T09:00:00Z"
    assert set(row) == {"id", "about", "kind", "text", "value", "status", "evidence", "recorded_at", "proposed_by"}


def test_a_floor_without_notes_default_hides_notes_unless_asked(deploy_day):
    out = deploy_day.ask(BOT, "deploy")
    assert (rows(out), out["more"]) == ([], 0) and "also_noted" not in out


# ── ranking ─────────────────────────────────────────────────────────────────
def test_a_subject_match_counts_double(host):
    host.propose(BOT, change(fact("misc/wiki", "The freeze calendar lives in the wiki.")))
    host.propose(BOT, change(fact("ops/freeze", "No changes this week.")))
    assert about(host.ask(BOT, "freeze", include_notes=True)) == ["ops/freeze", "misc/wiki"]


def test_keyword_stuffing_never_outranks_a_better_claim_on_its_subject(host):
    host.propose(OWNER_OP, change(fact("ops/deploy-day", "Deploys go out on Tuesdays.", attest(), kind="decision")))
    host.propose(BOT, change(fact("ops/deploy-day", "deploy deploy schedule deploys deploying day days", kind="note")))
    out = host.ask(BOT, "deploy schedule day", include_notes=True)
    assert [c["status"] for c in rows(out)] == ["asserted", "unverified"]  # the asker's own note
    other = host.ask(OWNER_OP, "deploy schedule day", include_notes=True)
    assert [c["status"] for c in rows(other)] == ["asserted"] and other["also_noted"]["n"] == 1


def test_equal_claims_come_newest_first(host, world):
    host.propose(BOT, change(fact("ops/on-call", "Sam is on call.")))
    world.advance(minutes=1)
    host.propose(BOT, change(fact("ops/on-call", "Ana is on call.")))
    assert texts(host.ask(BOT, "on-call", include_notes=True)) == ["Ana is on call.", "Sam is on call."]


def test_rank_survives_a_rebuild_from_the_log(deploy_day):
    deploy_day.propose(BOT, change(fact("ops/deploy-day", "Except in the freeze.")))
    assert fold(deploy_day.log.entries()).claim_seq == deploy_day.graph.claim_seq
    assert deploy_day.rebuild_matches()


# ── limits ──────────────────────────────────────────────────────────────────
def test_results_are_capped_with_a_count_of_the_rest(host):
    for i in range(ASK_LIMIT + 5):
        host.propose(BOT, change(fact(f"misc/item-{i}", f"Widget number {i} is blue.")))
    out = host.ask(BOT, "widget", include_notes=True)
    assert len(rows(out)) == ASK_LIMIT and out["more"] == 5


def test_a_subject_the_query_hits_comes_back_whole_whatever_the_cap(host):
    for i in range(ASK_LIMIT + 3):
        host.propose(BOT, change(fact("ops/runbook", f"Runbook step {i}.")))
    for i in range(4):
        host.propose(BOT, change(fact(f"misc/other-{i}", "See the runbook.")))
    out = host.ask(BOT, "runbook", include_notes=True)
    assert about(out).count("ops/runbook") == ASK_LIMIT + 3
    assert out["more"] == 4  # the text-only matches did not fit


def test_text_matches_fill_what_the_subject_leaves(host):
    host.propose(BOT, change(fact("ops/runbook", "Step one.")))
    for i in range(ASK_LIMIT + 2):
        host.propose(BOT, change(fact(f"misc/other-{i}", "See the runbook.")))
    out = host.ask(BOT, "runbook", include_notes=True)
    assert about(out)[0] == "ops/runbook" and len(rows(out)) == ASK_LIMIT and out["more"] == 3


def test_an_empty_query_lists_the_newest_live_claims(host, world):
    for i in range(ASK_LIMIT + 2):
        host.propose(BOT, change(fact(f"misc/n-{i}", f"Note {i}.")))
        world.advance(seconds=1)
    for query in ("", "   ", "what is the"):
        out = host.ask(BOT, query, include_notes=True)
        assert len(rows(out)) == ASK_LIMIT and out["more"] == 2
        assert rows(out)[0]["text"] == f"Note {ASK_LIMIT + 1}."
        assert out["open_threads"] == []


# ── what stays private ──────────────────────────────────────────────────────
def test_a_subject_hit_never_returns_claims_the_caller_may_not_read(host):
    private = host.propose(OWNER_OP, change(fact("ops/budget", "The budget is private.", attest(), scope="finance")))
    assert private["outcome"] == "accepted"
    host.propose(OWNER_OP, change(fact("ops/budget", "Budget reviews are on Mondays.")))
    assert texts(host.ask(BOT, "budget", include_notes=True)) == ["Budget reviews are on Mondays."]
    owner = host.ask(OWNER_OP, "budget", include_notes=True)
    assert len(rows(owner)) == 2


def test_open_threads_match_by_subject_part(host):
    held = host.propose(BOT, change(fact("rules/deploy-window", "Deploy only before noon.", kind="rule")))
    assert held["outcome"] == "held"
    assert [t["id"] for t in host.ask(BOT, "deploys")["open_threads"]] == [held["thread"]]
    assert [t["id"] for t in host.ask(BOT, "window")["open_threads"]] == [held["thread"]]
    assert host.ask(BOT, "lunch")["open_threads"] == []
