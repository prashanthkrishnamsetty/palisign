//! Customer-defined policy with graduated trust tiers.
//!
//! Tiers, strongest first:
//!   agent-rule          verified agent with an explicit rule
//!   operator-rule       verified agent whose registry operator has a rule
//!   verified-default    verified, registry-listed, no rule
//!   verified-unlisted   verified through its own key directory only
//!   ip-verified         registered crawler verified by IP range
//!   human-attested      valid Privacy Pass token (if attested_humans is set)
//!   revoked             genuine signature from a revoked agent or key
//!   unsigned-default    automated-looking or failed-verification traffic
//!   unclassified-default  everything else (possibly human, not proven)
//!
//! Rate limits and spend are keyed by the VERIFIED identity only. An
//! unverified request is keyed by client IP (or a shared anonymous
//! bucket), never by a name it merely claims, so nobody can exhaust a
//! named agent's limits by sending requests in its name.

use std::net::IpAddr;

use serde_json::{json, Value};

use crate::classify::Classification;
use crate::config::{PolicyConfig, Rule, Stance};
use crate::state::{RateLimiter, Reservation, SpendLedger};
use crate::verifier::{SigState, Verification};

pub struct PolicyEngine {
    pub cfg: PolicyConfig,
    pub limiter: RateLimiter,
    pub ledger: SpendLedger,
}

pub struct Evaluation {
    pub decision: &'static str,
    pub tier: &'static str,
    pub checks: Vec<Value>,
    pub reasons: Vec<String>,
    pub identity_key: String,
    pub reservation: Option<Reservation>,
}

pub fn identity_key(v: &Verification, c: &Classification, client_ip: Option<IpAddr>) -> String {
    if v.is_valid() {
        if let Some(a) = &v.agent {
            return format!("agent:{}", a.id);
        }
    }
    if c.kind == "ip_verified_bot" {
        if let Some(id) = &c.identity {
            return format!("agent:{id}");
        }
    }
    match client_ip {
        Some(ip) => format!("ip:{ip}"),
        None => "anonymous".into(),
    }
}

impl PolicyEngine {
    pub fn new(cfg: PolicyConfig) -> Self {
        PolicyEngine { cfg, limiter: RateLimiter::new(100_000), ledger: SpendLedger::default() }
    }

    fn read_only(&self) -> Rule {
        Rule { allow_actions: self.cfg.defaults.read_only_actions.clone(), ..Default::default() }
    }

    fn stance(&self, s: Stance) -> Option<Rule> {
        match s {
            Stance::ReadOnly => Some(self.read_only()),
            Stance::Deny => None,
        }
    }

    fn resolve(&self, v: &Verification, c: &Classification) -> (&'static str, Option<Rule>) {
        let d = &self.cfg.defaults;
        if v.is_valid() {
            let agent = v.agent.as_ref().expect("valid has agent");
            if v.revoked_anywhere {
                // the signature is genuine, which is exactly the problem
                return ("revoked", None);
            }
            if let Some(rule) = self.cfg.agents.get(&agent.id) {
                return ("agent-rule", Some(rule.clone()));
            }
            if let Some(rule) = agent.operator.as_ref().and_then(|op| self.cfg.operators.get(op)) {
                return ("operator-rule", Some(rule.clone()));
            }
            return if agent.listed {
                ("verified-default", self.stance(d.verified_unknown_agents))
            } else {
                ("verified-unlisted", self.stance(d.unlisted_agents))
            };
        }
        if v.state != SigState::Missing || c.kind == "revoked_agent" {
            // invalid / expired / replayed / unverifiable / revoked: never a rule
            return ("unsigned-default", None);
        }
        if c.kind == "ip_verified_bot" {
            return ("ip-verified", self.stance(d.ip_verified_bots));
        }
        if c.kind == "attested_human" {
            if let Some(rule) = &d.attested_humans {
                return ("human-attested", Some(rule.clone()));
            }
        }
        if c.is_bot() {
            return ("unsigned-default", self.stance(d.unsigned_agents));
        }
        ("unclassified-default", self.stance(self.cfg.unclassified_stance()))
    }

    pub fn evaluate(&self, v: &Verification, c: &Classification, action: &str, amount: f64, client_ip: Option<IpAddr>) -> Evaluation {
        let d = &self.cfg.defaults;
        let mut checks: Vec<Value> = Vec::new();
        let mut check = |name: &str, passed: bool, detail: String| {
            checks.push(json!({"check": name, "passed": passed, "detail": detail}));
        };

        let (tier, rule) = self.resolve(v, c);
        let key = identity_key(v, c, client_ip);

        let limit = rule.as_ref().and_then(|r| r.rate_limit_per_minute).unwrap_or(d.rate_limit_per_minute);
        let (within, hits) = self.limiter.hit(&key, limit);
        check(
            "rate_limit",
            within,
            if hits == usize::MAX {
                "rate limiter is tracking too many callers; refusing new ones".into()
            } else {
                format!("{hits} requests in window for {key} (limit {limit}/min)")
            },
        );

        let revoked = v.revoked_anywhere || c.kind == "revoked_agent";
        check("not_revoked", !revoked, if revoked { "revoked in at least one registry".into() } else { "no revocations found".into() });
        check(
            "not_replayed",
            v.state != SigState::Replayed,
            if v.state == SigState::Replayed { "signature nonce was already used (replay attack)".into() } else { "no replay detected".into() },
        );
        check(
            "trust_tier",
            rule.is_some(),
            match &rule {
                Some(_) => format!("resolved to tier '{tier}'"),
                None => format!("resolved to tier '{tier}' with no permissions (signature {}, client {} / {})", v.state.as_str(), c.class, c.kind),
            },
        );

        let mut reservation = None;
        if let Some(rule) = &rule {
            if v.is_valid() && v.agent.as_ref().is_some_and(|a| a.listed) {
                let recognized = v.registries.values().filter(|s| *s == "active").count();
                check("registry_coverage", recognized >= d.min_registries, format!("active in {recognized} registries (minimum {})", d.min_registries));
            }
            check("action_allowed", rule.allow_actions.iter().any(|a| a == action), format!("action '{action}' vs allowed {:?}", rule.allow_actions));
            check("within_order_cap", amount <= rule.max_order_usd, format!("amount ${amount:.2} vs per-order cap ${:.2}", rule.max_order_usd));
            if let Some(cap) = rule.daily_cap_usd {
                if amount > 0.0 {
                    match self.ledger.try_reserve(&key, amount, cap) {
                        Ok((r, spent)) => {
                            reservation = Some(r);
                            check("within_daily_cap", true, format!("${spent:.2} spent today + ${amount:.2} vs daily cap ${cap:.2}"));
                        }
                        Err(spent) => check("within_daily_cap", false, format!("${spent:.2} spent today + ${amount:.2} vs daily cap ${cap:.2}")),
                    }
                }
            }
        }

        let reasons: Vec<String> = checks.iter().filter(|c| c["passed"] == false).filter_map(|c| c["detail"].as_str().map(str::to_string)).collect();
        let decision = if reasons.is_empty() { "allow" } else { "deny" };
        Evaluation { decision, tier, checks, reasons, identity_key: key, reservation }
    }
}
