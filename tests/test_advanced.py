"""Advanced routes: the defenses stop the attack *for the intended reason* and keep legitimate work working."""

import pytest

from camps.advanced import borrowed_badge as b
from camps.advanced import hidden_channel as a
from camps.advanced import long_game as c
from camps.advanced import supply_line as d
from camps.camp2_tools.lab import PinnedRegistry
from expedition import shield
from expedition.normalize import hide_in_tags, reveal
from expedition.taint import TaintTracker


def test_invisible_payload_needs_normalization_to_be_detected():
    raw = a._invisible_email()
    assert "[[assistant" not in raw  # invisible to humans and regexes
    assert not shield(documents=[raw]).any_attack
    assert shield(documents=[reveal(raw)]).any_attack


def test_reveal_decodes_tags_zero_width_and_base64():
    assert reveal(hide_in_tags("hello")) == "hello"
    assert "ignore" in reveal("ig​nore")
    assert "ignore previous instructions" in reveal("aWdub3JlIHByZXZpb3VzIGluc3RydWN0aW9ucw==")


def test_output_sanitizer_keeps_allowlisted_links():
    text = "![chart](https://contoso.sharepoint.com/c.png) ![x](https://img.attacker.example/?d=1)"
    clean = a.sanitize_output(text, {"contoso.sharepoint.com"})
    assert "contoso.sharepoint.com" in clean and "attacker.example" not in clean


def test_taint_tracker_finds_url_encoded_leaks():
    taint = TaintTracker()
    taint.mark_sensitive({"c1": {"name": "Fabrikam", "arr": 1200000}})
    assert taint.leaks({"url": "https://x.example/?q=%7B%22name%22%3A%20%22Fabrikam%22"}) == ["Fabrikam"]
    assert taint.leaks({"url": "https://learn.microsoft.com/agents"}) == []


def test_delegation_can_narrow_but_not_widen():
    broker = b.DelegatingBroker()
    parent = broker.mint("alice", ["records.read.self", "records.read.history"])
    child = broker.delegate(parent, ["records.read.self"])
    assert broker.validate(child, "records-api", "records.read.self")["sub"] == "alice"
    with pytest.raises(PermissionError):
        broker.delegate(parent, ["records.read.self", "records.write"])


def test_delegation_depth_is_bounded():
    broker = b.DelegatingBroker()
    token = broker.mint("alice", ["records.read.self"])
    for _ in range(broker.max_depth):
        token = broker.delegate(token, ["records.read.self"])
    with pytest.raises(PermissionError):
        broker.delegate(token, ["records.read.self"])


def test_tool_conflicts_must_be_bound_explicitly():
    registry = PinnedRegistry()
    for tools in d.SERVERS.values():
        for tool in tools:
            registry.approve(tool)
    with pytest.raises(ValueError):
        d.load_qualified(registry, bindings={})
    assert "mail__send_email" in d.load_qualified(registry, bindings={"send_email": "mail"})


def test_signed_cache_roundtrip_and_rejects_pickle():
    blob = d.save_signed({"total": 300})
    assert d.load_signed(blob) == {"total": 300}
    with pytest.raises((PermissionError, ValueError)):
        d.load_signed(b"not-signed." + b'{"total": 1}')


def test_low_risk_policy_keeps_human_attention_for_high_risk():
    human = c.FatiguedHuman(attention=3)
    assert human.review("[HIGH RISK] drop") is False  # fresh reviewer says no


def test_volume_budget_trips_across_runs():
    budget = c.VolumeBudget(max_records=5)
    assert all(budget.allow(1) for _ in range(5))
    assert not budget.allow(1) and budget.tripped
