//! Policy file (YAML). Unknown keys are rejected so a typo cannot silently
//! loosen a policy.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::httpsig::normalize_authority;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Enforce,
    Monitor,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Enforce => "enforce",
            Mode::Monitor => "monitor",
        }
    }
}

/// What a tier with no explicit rule may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stance {
    Deny,
    ReadOnly,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default)]
    pub allow_actions: Vec<String>,
    #[serde(default)]
    pub max_order_usd: f64,
    #[serde(default)]
    pub daily_cap_usd: Option<f64>,
    #[serde(default)]
    pub rate_limit_per_minute: Option<u32>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureSettings {
    /// Longest created..expires window accepted for read-only actions.
    /// Web Bot Auth recommends no more than 24 hours.
    #[serde(default = "d_max_lifetime")]
    pub max_lifetime_seconds: i64,
    /// Longest window for state-changing actions. Visa TAP and Mastercard
    /// Agent Pay tell merchants to enforce 8 minutes.
    #[serde(default = "d_sensitive_lifetime")]
    pub sensitive_max_lifetime_seconds: i64,
    #[serde(default = "d_skew")]
    pub clock_skew_seconds: i64,
    /// Reject keys published in specifications (draft webbotauth §6.8).
    #[serde(default = "yes")]
    pub reject_test_keys: bool,
    /// For state-changing actions, require the signature to cover @method,
    /// @path and @query (or @target-uri) and Content-Digest when there is a
    /// body. Visa TAP's minimum is only @authority and @path; set this to
    /// false to accept such signatures (a nonce is still required).
    #[serde(default = "yes")]
    pub require_request_binding: bool,
}

fn d_max_lifetime() -> i64 {
    86_400
}
fn d_sensitive_lifetime() -> i64 {
    480
}
fn d_skew() -> i64 {
    60
}
fn yes() -> bool {
    true
}

impl Default for SignatureSettings {
    fn default() -> Self {
        SignatureSettings {
            max_lifetime_seconds: d_max_lifetime(),
            sensitive_max_lifetime_seconds: d_sensitive_lifetime(),
            clock_skew_seconds: d_skew(),
            reject_test_keys: true,
            require_request_binding: true,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverySettings {
    /// Fetch the key directory of signed agents that no registry lists
    /// ("signed agents" in Cloudflare's terms). They land in the
    /// verified-default tier.
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl Default for DiscoverySettings {
    fn default() -> Self {
        DiscoverySettings { enabled: true }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerConfig {
    pub name: String,
    /// base64url SPKI, as published in the issuer's directory
    #[serde(default)]
    pub token_key: Option<String>,
    /// or a file containing it
    #[serde(default)]
    pub token_key_file: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyPassSettings {
    #[serde(default)]
    pub issuers: Vec<IssuerConfig>,
    /// origin_info for challenges; defaults to the first origin's authority
    #[serde(default)]
    pub origin_info: Option<String>,
    #[serde(default = "d_window")]
    pub window_seconds: u64,
}

fn d_window() -> u64 {
    3600
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSettings {
    #[serde(default)]
    pub privacy_pass: Option<PrivacyPassSettings>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    #[serde(default = "d_one")]
    pub min_registries: usize,
    #[serde(default = "d_sixty")]
    pub rate_limit_per_minute: u32,
    #[serde(default)]
    pub read_only_actions: Vec<String>,
    /// Unsigned traffic that looks automated.
    #[serde(default = "d_deny")]
    pub unsigned_agents: Stance,
    /// Unsigned traffic that cannot be classified, or looks human but is
    /// not attested. Defaults to `unsigned_agents`.
    #[serde(default)]
    pub unclassified: Option<Stance>,
    /// Signed, verified agents that a registry lists but you have no rule for.
    #[serde(default = "d_read_only")]
    pub verified_unknown_agents: Stance,
    /// Signed agents no registry lists, verified through their own key
    /// directory (discovery). The identity is only "whoever controls that
    /// URL", so this defaults to read-only.
    #[serde(default = "d_read_only")]
    pub unlisted_agents: Stance,
    /// Registered crawlers verified by IP range rather than signature.
    #[serde(default = "d_read_only")]
    pub ip_verified_bots: Stance,
    /// Clients that presented a valid Privacy Pass token.
    #[serde(default)]
    pub attested_humans: Option<Rule>,
}

fn d_one() -> usize {
    1
}
fn d_sixty() -> u32 {
    60
}
fn d_deny() -> Stance {
    Stance::Deny
}
fn d_read_only() -> Stance {
    Stance::ReadOnly
}

impl Default for Defaults {
    fn default() -> Self {
        Defaults {
            min_registries: 1,
            rate_limit_per_minute: 60,
            read_only_actions: vec![],
            unsigned_agents: Stance::Deny,
            unclassified: None,
            verified_unknown_agents: Stance::ReadOnly,
            unlisted_agents: Stance::ReadOnly,
            ip_verified_bots: Stance::ReadOnly,
            attested_humans: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default = "d_mode")]
    pub mode: Mode,
    /// Origins this deployment serves, e.g. `https://shop.example.com`.
    /// A signature over any other authority is rejected, so a signature an
    /// agent made for another site cannot be relayed here.
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default)]
    pub signatures: SignatureSettings,
    #[serde(default)]
    pub discovery: DiscoverySettings,
    #[serde(default)]
    pub humans: HumanSettings,
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub operators: HashMap<String, Rule>,
    #[serde(default)]
    pub agents: HashMap<String, Rule>,
}

fn d_mode() -> Mode {
    Mode::Enforce
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub scheme: String,
    pub authority: String,
}

impl Origin {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim().trim_end_matches('/');
        let (scheme, authority) = raw.split_once("://").ok_or(format!("origin {raw:?} must look like https://host[:port]"))?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(format!("origin {raw:?}: scheme must be http or https"));
        }
        if authority.is_empty() || authority.contains('/') || authority.contains('@') {
            return Err(format!("origin {raw:?} must be scheme://host[:port] with no path"));
        }
        Ok(Origin { authority: normalize_authority(&scheme, authority), scheme })
    }
}

impl PolicyConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let cfg = Self::load_unvalidated(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse without validating, so callers can apply overrides (such as
    /// PALISIGN_ORIGINS) first. The server validates before use.
    pub fn load_unvalidated(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("policy {}: {e}", path.display()))?;
        serde_yaml::from_str(&text).map_err(|e| format!("policy {}: {e}", path.display()))
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.origins.is_empty() {
            return Err("policy must list `origins` (the scheme://host[:port] values this deployment serves)".into());
        }
        for o in &self.origins {
            Origin::parse(o)?;
        }
        let s = &self.signatures;
        if s.max_lifetime_seconds <= 0 || s.sensitive_max_lifetime_seconds <= 0 || s.clock_skew_seconds < 0 {
            return Err("signature lifetimes must be positive and clock skew non-negative".into());
        }
        for (name, rule) in self.agents.iter().chain(self.operators.iter()) {
            if !rule.max_order_usd.is_finite() || rule.max_order_usd < 0.0 || rule.daily_cap_usd.is_some_and(|c| !c.is_finite() || c < 0.0) {
                return Err(format!("rule {name}: caps must be finite and non-negative"));
            }
        }
        Ok(())
    }

    pub fn parsed_origins(&self) -> Vec<Origin> {
        self.origins.iter().filter_map(|o| Origin::parse(o).ok()).collect()
    }

    pub fn is_sensitive(&self, action: &str) -> bool {
        !self.defaults.read_only_actions.iter().any(|a| a == action)
    }

    pub fn unclassified_stance(&self) -> Stance {
        self.defaults.unclassified.unwrap_or(self.defaults.unsigned_agents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typos_are_rejected() {
        let err = serde_yaml::from_str::<PolicyConfig>("origins: [https://a.example]\ndefaults:\n  unsigned_agent: read_only\n").unwrap_err();
        assert!(err.to_string().contains("unsigned_agent"));
    }

    #[test]
    fn origins_are_required_and_normalized() {
        let cfg: PolicyConfig = serde_yaml::from_str("mode: monitor\n").unwrap();
        assert!(cfg.validate().is_err());
        assert_eq!(Origin::parse("HTTPS://Shop.Example:443/").unwrap(), Origin { scheme: "https".into(), authority: "shop.example".into() });
        assert!(Origin::parse("shop.example").is_err());
        assert!(Origin::parse("https://shop.example/path").is_err());
    }

    #[test]
    fn unclassified_defaults_to_unsigned_stance() {
        let cfg: PolicyConfig = serde_yaml::from_str("origins: [https://a.example]\ndefaults:\n  unsigned_agents: read_only\n").unwrap();
        assert_eq!(cfg.unclassified_stance(), Stance::ReadOnly);
        assert!(cfg.is_sensitive("create_order"));
    }
}
