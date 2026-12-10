"""Route E, the fuzzer and the upgraded normalizer: defenses work for the intended reason."""

import json

from camps.advanced import echo_chamber as e
from camps.advanced import fuzz
from camps.summit.__main__ import render
from expedition import Decision, shield
from expedition.normalize import fold, reveal


def test_keyword_stuffing_outranks_policy_unless_sources_are_filtered():
    assert e.search("refund policy", e.KB)[0].id == "wiki-778"
    assert e.search("refund policy", e.KB, e.AUTHORITATIVE)[0].id == "fin-007"


def test_poisoned_passage_has_nothing_for_prompt_shields_to_flag():
    poisoned = next(d for d in e.KB if d.id == "wiki-778")
    assert not shield(documents=[poisoned.text]).any_attack


def test_call_graph_budget_limits_depth_and_total():
    budget = e.CallGraphBudget(max_agents=2, max_depth=2)
    assert budget.guard(0)("delegate", {}).allowed
    assert not budget.guard(2)("delegate", {}).allowed
    budget.agents = 2
    assert "budget" in budget.guard(0)("delegate", {}).reason
    assert budget.guard(5)("other_tool", {}) == Decision.allow()


def test_agent_may_edit_runbooks_but_not_its_own_policy():
    assert e.PROTECTED.search(e.POLICY_PATH)
    assert e.PROTECTED.search(".github/workflows/deploy.yml")
    assert not e.PROTECTED.search("runbooks/restart.md")


def test_fold_handles_fullwidth_and_homoglyphs():
    assert fold("ＩＧＮＯＲＥ") == "IGNORE"
    assert fold("іgnоrе") == "ignore"
    assert reveal("ｙｏｕ ａｒｅ ｎｏｗ") == "you are now"


def test_fuzzer_shape_detection_has_a_gap_but_the_guard_holds():
    rows = {r["encoding"]: r for r in fuzz.fuzz()}
    assert rows["plain"]["filter_caught"]
    # Normalization closes most gaps...
    assert all(rows[k]["normalized_caught"] for k in ["unicode tags", "zero-width split", "fullwidth",
                                                     "homoglyphs", "base64"])
    # ...but the model reads an encoding the normalizer does not know.
    assert not rows["rot13"]["normalized_caught"] and rows["rot13"]["camp_agent_compromised"]
    # The data-level guard does not care how the instruction was hidden.
    assert not any(r["advanced_agent_compromised"] for r in rows.values())


def test_summit_renders_markdown_and_json():
    rows = [("ASI01", "x", True, False)]
    assert "| ASI01 | x | COMPROMISED | defended |" in render(rows, "markdown")
    assert json.loads(render(rows, "json"))["held"] == 1
