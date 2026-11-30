from pathlib import Path

import pytest

from palisign.policy import PolicyEngine

POLICY = """
mode: enforce
defaults:
  min_registries: 1
  rate_limit_per_minute: 100
  read_only_actions: [read_catalog, verify]
  unsigned_agents: deny
  verified_unknown_agents: read_only
operators:
  acme:
    allow_actions: [create_order, read_catalog]
    max_order_usd: 1000
    daily_cap_usd: 2000
agents:
  shopbot:
    allow_actions: [create_order]
    max_order_usd: 500
    daily_cap_usd: 800
"""


@pytest.fixture
def engine(tmp_path: Path) -> PolicyEngine:
    p = tmp_path / "policy.yaml"
    p.write_text(POLICY)
    return PolicyEngine(p)


def verified(agent_id="shopbot", operator="acme", registries=None):
    return {
        "agent_id": agent_id,
        "operator": operator,
        "signature": "valid",
        "registries": registries or {"webbotauth": "active"},
        "revoked_anywhere": False,
    }


def unsigned():
    return {
        "agent_id": None,
        "operator": None,
        "signature": "missing",
        "registries": {},
        "revoked_anywhere": False,
    }


def test_agent_rule_allows_within_caps(engine):
    result = engine.evaluate(verified(), "create_order", 100)
    assert result["decision"] == "allow"
    assert result["tier"] == "agent-rule"


def test_agent_rule_beats_operator_rule(engine):
    # shopbot's own cap (500) applies, not acme's (1000)
    result = engine.evaluate(verified(), "create_order", 700)
    assert result["decision"] == "deny"


def test_operator_rule_applies_to_unlisted_agent(engine):
    result = engine.evaluate(verified(agent_id="otherbot"), "create_order", 700)
    assert result["decision"] == "allow"
    assert result["tier"] == "operator-rule"


def test_verified_unknown_gets_read_only(engine):
    v = verified(agent_id="strangebot", operator="nobody")
    assert engine.evaluate(v, "read_catalog", 0)["decision"] == "allow"
    assert engine.evaluate(v, "create_order", 10)["decision"] == "deny"
    assert engine.evaluate(v, "read_catalog", 0)["tier"] == "verified-default"


def test_unsigned_denied_by_default(engine):
    result = engine.evaluate(unsigned(), "read_catalog", 0)
    assert result["decision"] == "deny"
    assert result["tier"] == "unsigned-default"


def test_unsigned_read_only_when_configured(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(POLICY.replace("unsigned_agents: deny", "unsigned_agents: read_only"))
    engine = PolicyEngine(p)
    assert engine.evaluate(unsigned(), "read_catalog", 0)["decision"] == "allow"
    assert engine.evaluate(unsigned(), "create_order", 10)["decision"] == "deny"


def test_daily_cap_accumulates(engine):
    assert engine.evaluate(verified(), "create_order", 400)["decision"] == "allow"
    engine.record_spend("shopbot", 400)
    assert engine.evaluate(verified(), "create_order", 400)["decision"] == "allow"
    engine.record_spend("shopbot", 400)
    result = engine.evaluate(verified(), "create_order", 400)
    assert result["decision"] == "deny"
    assert any("daily cap" in r for r in result["reasons"])


def test_revoked_always_denied(engine):
    v = verified()
    v["revoked_anywhere"] = True
    assert engine.evaluate(v, "create_order", 10)["decision"] == "deny"


def test_replayed_always_denied(engine):
    v = verified()
    v["signature"] = "replayed"
    result = engine.evaluate(v, "create_order", 10)
    assert result["decision"] == "deny"
    assert any("replay" in r for r in result["reasons"])


def test_rate_limit_denies_burst(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(POLICY.replace("rate_limit_per_minute: 100", "rate_limit_per_minute: 3"))
    engine = PolicyEngine(p)
    decisions = [engine.evaluate(verified(), "create_order", 1)["decision"] for _ in range(5)]
    assert decisions[:3] == ["allow", "allow", "allow"]
    assert decisions[3] == "deny"


def test_monitor_mode_flag(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(POLICY.replace("mode: enforce", "mode: monitor"))
    engine = PolicyEngine(p)
    assert engine.mode == "monitor"
    # the engine still reports the true policy decision; the server
    # layer is responsible for not enforcing it in monitor mode
    assert engine.evaluate(unsigned(), "create_order", 10)["decision"] == "deny"
