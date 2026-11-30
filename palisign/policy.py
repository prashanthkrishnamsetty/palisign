"""Customer-defined policy evaluation with graduated trust tiers.

The field reality (Arkose Q3 2026): only ~2% of legitimate agent
traffic carries a verified signature, and false-positive declines are
merchants' #1 complaint. So "deny everything unsigned" is a broken
policy. Palisign resolves every request to a trust tier and lets the
customer choose what each tier may do:

  agent-rule        explicit rule for this agent id (strongest)
  operator-rule     rule for the verified operator behind the agent
  verified-default  signature valid + registry-vouched, but no rule
  unsigned-default  no (valid) signature at all

Plus two global modes:

  enforce   denies are enforced (403)
  monitor   nothing is blocked; would-be decisions are recorded in the
            evidence log so a customer can see what a policy WOULD do
            before turning it on. This is how you adopt Palisign
            without ever causing a false-positive decline.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .state import RateLimiter, SpendLedger

READ_ONLY_RULE = {"max_order_usd": 0, "daily_cap_usd": 0}


class PolicyEngine:
    def __init__(
        self,
        policy_path: Path,
        ledger: SpendLedger | None = None,
        limiter: RateLimiter | None = None,
    ):
        self.config = yaml.safe_load(Path(policy_path).read_text())
        self.mode = self.config.get("mode", "enforce")
        self.defaults = self.config.get("defaults", {})
        self.ledger = ledger or SpendLedger()
        self.limiter = limiter or RateLimiter()

    def _resolve_rule(self, verification: dict) -> tuple[str, dict | None]:
        """Map a verification result to (tier, rule)."""
        agent_id = verification.get("agent_id") or ""
        operator = verification.get("operator") or ""
        signature_ok = verification["signature"] == "valid"

        agent_rule = self.config.get("agents", {}).get(agent_id)
        if signature_ok and agent_rule is not None:
            return "agent-rule", agent_rule

        operator_rule = self.config.get("operators", {}).get(operator)
        if signature_ok and operator_rule is not None:
            return "operator-rule", operator_rule

        if signature_ok:
            if self.defaults.get("verified_unknown_agents", "read_only") == "read_only":
                return "verified-default", {
                    **READ_ONLY_RULE,
                    "allow_actions": self.defaults.get("read_only_actions", []),
                }
            return "verified-default", None

        if verification["signature"] == "missing" and not verification["revoked_anywhere"]:
            if self.defaults.get("unsigned_agents", "deny") == "read_only":
                return "unsigned-default", {
                    **READ_ONLY_RULE,
                    "allow_actions": self.defaults.get("read_only_actions", []),
                }
        # invalid / expired / replayed / unverifiable / revoked: never a rule
        return "unsigned-default", None

    def evaluate(self, verification: dict, action: str, amount_usd: float) -> dict:
        checks: list[dict] = []

        def check(name: str, passed: bool, detail: str) -> None:
            checks.append({"check": name, "passed": passed, "detail": detail})

        tier, rule = self._resolve_rule(verification)
        sig = verification["signature"]
        agent_id = verification.get("agent_id") or "anonymous"

        # -- rate limiting applies to everyone, signed or not
        limit = (rule or {}).get(
            "rate_limit_per_minute", self.defaults.get("rate_limit_per_minute", 60)
        )
        within, hits = self.limiter.check(agent_id, limit)
        check("rate_limit", within, f"{hits} requests in window (limit {limit}/min)")

        # -- hard failures regardless of tier
        check(
            "not_revoked",
            not verification["revoked_anywhere"],
            "revoked in at least one registry"
            if verification["revoked_anywhere"]
            else "no revocations found",
        )
        check(
            "not_replayed",
            sig != "replayed",
            "signature nonce was already used (replay attack)"
            if sig == "replayed"
            else "nonce is fresh",
        )

        # -- tier resolution
        check(
            "trust_tier",
            rule is not None,
            f"resolved to tier '{tier}'"
            + ("" if rule is not None else f" with no permissions (signature is {sig})"),
        )

        if rule is not None:
            # registry coverage only applies to signed tiers
            if sig == "valid":
                recognized = sum(
                    1 for s in verification["registries"].values() if s == "active"
                )
                min_registries = self.defaults.get("min_registries", 1)
                check(
                    "registry_coverage",
                    recognized >= min_registries,
                    f"active in {recognized} registries (minimum {min_registries})",
                )

            allowed = rule.get("allow_actions", [])
            check("action_allowed", action in allowed, f"action '{action}' vs allowed {allowed}")

            cap = rule.get("max_order_usd", 0)
            check(
                "within_order_cap",
                amount_usd <= cap,
                f"amount ${amount_usd:,.2f} vs per-order cap ${cap:,.2f}",
            )

            daily_cap = rule.get("daily_cap_usd")
            if daily_cap is not None and amount_usd > 0:
                spent = self.ledger.spent_today(agent_id)
                check(
                    "within_daily_cap",
                    spent + amount_usd <= daily_cap,
                    f"${spent:,.2f} spent today + ${amount_usd:,.2f} vs daily cap ${daily_cap:,.2f}",
                )

        decision = "allow" if all(c["passed"] for c in checks) else "deny"
        return {
            "decision": decision,
            "tier": tier,
            "checks": checks,
            "reasons": [c["detail"] for c in checks if not c["passed"]],
        }

    def record_spend(self, agent_id: str | None, amount_usd: float) -> None:
        if agent_id:
            self.ledger.record(agent_id, amount_usd)
