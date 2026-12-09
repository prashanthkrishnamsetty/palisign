//! Agent signature verification: RFC 9421 signatures in the Web Bot Auth,
//! Visa TAP and Mastercard Agent Pay profiles, keys from the registry or
//! the agent's own key directory, plus replay protection.
//!
//! Outcomes (draft-ietf-webbotauth-httpsig-protocol Appendix C.1):
//!   valid         signature verifies with a key the agent's URL or a
//!                 registry provides
//!   missing       no signature with a recognized tag
//!   invalid       signature, covered components, key or freshness fail
//!   expired       outside its created..expires window
//!   replayed      valid, but its nonce was already used
//!   unverifiable  could not get a key to decide (unknown agent, directory
//!                 unreachable, replay store unavailable)

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use sfv::{BareItem, ListEntry, Parser};

use crate::config::{Origin, PolicyConfig};
use crate::directory::{normalize_signature_agent, DirectoryCache, Resolution, WELL_KNOWN_PATH};
use crate::httpsig::{check_content_digest, parse_signatures, signature_base, verify_ed25519, RequestParts, SignatureCandidate};
use crate::jwk::{Ed25519Jwk, KNOWN_TEST_KEY_THUMBPRINTS};
use crate::registry::{Hit, Registry, Status, TAG_AGENT_BROWSER, TAG_AGENT_PAYER, TAG_WEB_BOT_AUTH};
use crate::state::{Budget, NonceOutcome, NonceStores, RateLimiter};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigState {
    Missing,
    Valid,
    Invalid,
    Expired,
    Replayed,
    Unverifiable,
}

impl SigState {
    pub fn as_str(&self) -> &'static str {
        match self {
            SigState::Missing => "missing",
            SigState::Valid => "valid",
            SigState::Invalid => "invalid",
            SigState::Expired => "expired",
            SigState::Replayed => "replayed",
            SigState::Unverifiable => "unverifiable",
        }
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedAgent {
    /// Registry id, or the directory URL for an agent no registry lists.
    pub id: String,
    pub operator: Option<String>,
    pub category: Option<String>,
    pub name: Option<String>,
    pub directory: Option<String>,
    pub thumbprint: String,
    /// "pinned" (registry entry) or "directory" (fetched from its URL)
    pub key_source: &'static str,
    /// Whether any registry lists it.
    pub listed: bool,
    pub trigger: Option<String>,
    pub purpose: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Verification {
    pub state: SigState,
    pub detail: String,
    pub label: Option<String>,
    pub tag: Option<String>,
    pub keyid: Option<String>,
    pub covered: Vec<String>,
    /// "request": covers method, path, query (and body digest when there is
    /// a body). "authority": valid for any request to this origin until it
    /// expires.
    pub binding: Option<&'static str>,
    pub created: Option<i64>,
    pub expires: Option<i64>,
    pub nonce: bool,
    pub agent: Option<VerifiedAgent>,
    pub registries: BTreeMap<String, String>,
    pub revoked_anywhere: bool,
}

impl Verification {
    fn new(state: SigState, detail: impl Into<String>) -> Self {
        Verification {
            state,
            detail: detail.into(),
            label: None,
            tag: None,
            keyid: None,
            covered: vec![],
            binding: None,
            created: None,
            expires: None,
            nonce: false,
            agent: None,
            registries: BTreeMap::new(),
            revoked_anywhere: false,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.state == SigState::Valid
    }

    pub fn to_json(&self) -> Value {
        json!({
            "signature": self.state.as_str(),
            "detail": self.detail,
            "label": self.label,
            "tag": self.tag,
            "keyid": self.keyid,
            "covered_components": self.covered,
            "binding": self.binding,
            "created": self.created,
            "expires": self.expires,
            "nonce": self.nonce,
            "key_source": self.agent.as_ref().map(|a| a.key_source),
            "signature_agent": self.agent.as_ref().and_then(|a| a.directory.clone()),
            "registries": self.registries,
        })
    }
}

#[derive(Clone, Debug)]
pub struct VerifierSettings {
    pub max_lifetime: i64,
    pub sensitive_max_lifetime: i64,
    pub skew: i64,
    pub reject_test_keys: bool,
    pub require_request_binding: bool,
    pub discovery: bool,
    pub discovery_well_known_only: bool,
    pub discovery_global_per_minute: u32,
    pub discovery_client_per_minute: u32,
    pub origins: Vec<Origin>,
    /// Unix time this process started. Nonce'd signatures created earlier
    /// are refused: the nonce store did not exist when they were made.
    pub started_at: i64,
}

impl VerifierSettings {
    pub fn from_policy(p: &PolicyConfig, started_at: i64) -> Self {
        VerifierSettings {
            max_lifetime: p.signatures.max_lifetime_seconds,
            sensitive_max_lifetime: p.signatures.sensitive_max_lifetime_seconds,
            skew: p.signatures.clock_skew_seconds,
            reject_test_keys: p.signatures.reject_test_keys,
            require_request_binding: p.signatures.require_request_binding,
            discovery: p.discovery.enabled,
            discovery_well_known_only: p.discovery.well_known_only,
            discovery_global_per_minute: p.discovery.max_new_per_minute,
            discovery_client_per_minute: p.discovery.max_new_per_client_per_minute,
            origins: p.parsed_origins(),
            started_at,
        }
    }
}

pub struct Verifier {
    pub settings: VerifierSettings,
    pub registry: Arc<Registry>,
    pub directories: Arc<DirectoryCache>,
    pub nonces: Arc<NonceStores>,
    /// New directory fetches for unlisted agents, all clients together.
    pub discovery_budget: Budget,
    /// New directory fetches per client.
    pub discovery_per_client: RateLimiter,
}

impl Verifier {
    pub fn new(settings: VerifierSettings, registry: Arc<Registry>, directories: Arc<DirectoryCache>, nonces: Arc<NonceStores>) -> Self {
        Verifier {
            discovery_budget: Budget::new(settings.discovery_global_per_minute),
            discovery_per_client: RateLimiter::new(50_000),
            settings,
            registry,
            directories,
            nonces,
        }
    }
}

const RECOGNIZED_TAGS: [&str; 3] = [TAG_WEB_BOT_AUTH, TAG_AGENT_BROWSER, TAG_AGENT_PAYER];

struct Accepted {
    cand: SignatureCandidate,
    agent: VerifiedAgent,
    binding: &'static str,
}

type Fail = (SigState, String);

impl Verifier {
    /// `client` is the caller's rate-limit key (client IP), used to bound
    /// how many directory fetches one client can cause.
    pub async fn verify(&self, req: &RequestParts, body: &[u8], sensitive: bool, now: i64, client: Option<&str>) -> Verification {
        let cands = match parse_signatures(req) {
            Ok(c) => c,
            Err(e) => return Verification::new(SigState::Invalid, e),
        };
        if cands.is_empty() {
            return Verification::new(SigState::Missing, "request is not signed");
        }
        let recognized: Vec<SignatureCandidate> = cands.into_iter().filter(|c| c.params.tag.as_deref().is_some_and(|t| RECOGNIZED_TAGS.contains(&t))).collect();
        if recognized.is_empty() {
            return Verification::new(SigState::Missing, "no signature tagged web-bot-auth, agent-browser-auth or agent-payer-auth");
        }

        let mut first_failure: Option<(SignatureCandidate, Fail)> = None;
        let mut accepted = None;
        for cand in recognized {
            match self.evaluate(req, body, sensitive, now, client, &cand).await {
                Ok((agent, binding)) => {
                    accepted = Some(Accepted { cand, agent, binding });
                    break;
                }
                Err(f) => {
                    first_failure.get_or_insert((cand, f));
                }
            }
        }

        let Some(acc) = accepted else {
            let (cand, (state, detail)) = first_failure.expect("at least one candidate");
            let mut v = Verification::new(state, detail);
            fill_from_candidate(&mut v, &cand);
            return v;
        };

        let mut v = Verification::new(SigState::Valid, "signature verified");
        fill_from_candidate(&mut v, &acc.cand);
        v.binding = Some(acc.binding);
        let snap = self.registry.snapshot();
        let (registries, revoked) = snap.statuses(Some(&acc.agent.id), acc.agent.directory.as_deref(), Some(&acc.agent.thumbprint));
        v.registries = registries;
        v.revoked_anywhere = revoked;

        if let Some(nonce) = &acc.cand.params.nonce {
            let created = acc.cand.params.created.unwrap_or(now);
            if created < self.settings.started_at {
                // Nonces live in memory. Anything signed before this process
                // started may already have been used, and we cannot know.
                v.state = SigState::Unverifiable;
                v.detail = "signed before this server started, so replay protection cannot cover it; sign the request again".into();
                v.agent = Some(acc.agent);
                return v;
            }
            let expires = acc.cand.params.expires.unwrap_or(now);
            // remember the nonce for as long as ANY accepted signature could live
            let longest = self.settings.max_lifetime.max(self.settings.sensitive_max_lifetime);
            let ttl = (expires + self.settings.skew - now).clamp(1, longest + self.settings.skew);
            let store = if acc.agent.listed { &self.nonces.listed } else { &self.nonces.unlisted };
            match store.check_and_record(&acc.agent.thumbprint, nonce, Duration::from_secs(ttl as u64)) {
                NonceOutcome::Fresh => {}
                NonceOutcome::Replayed => {
                    v.state = SigState::Replayed;
                    v.detail = "this signature's nonce was already used (replay)".into();
                }
                NonceOutcome::Unavailable => {
                    v.state = SigState::Unverifiable;
                    v.detail = "replay protection unavailable: nonce store is full".into();
                }
                NonceOutcome::OverQuota => {
                    v.state = SigState::Unverifiable;
                    v.detail = "replay protection unavailable: this key holds too many live nonces".into();
                }
            }
        } else {
            v.detail = "signature verified; it carries no nonce, so it can be replayed until it expires".into();
        }
        v.agent = Some(acc.agent);
        v
    }

    async fn evaluate(
        &self,
        req: &RequestParts,
        body: &[u8],
        sensitive: bool,
        now: i64,
        client: Option<&str>,
        cand: &SignatureCandidate,
    ) -> Result<(VerifiedAgent, &'static str), Fail> {
        let invalid = |m: String| (SigState::Invalid, m);
        if let Some(p) = &cand.problem {
            return Err(invalid(p.clone()));
        }
        let p = &cand.params;
        let tag = p.tag.as_deref().unwrap_or_default();
        let keyid = p.keyid.as_deref().ok_or_else(|| invalid("keyid is required".into()))?;
        let created = p.created.ok_or_else(|| invalid("created is required".into()))?;
        let expires = p.expires.ok_or_else(|| invalid("expires is required".into()))?;
        if let Some(alg) = &p.alg {
            if !alg.eq_ignore_ascii_case("ed25519") {
                return Err(invalid(format!("algorithm {alg:?} is not supported (ed25519 only)")));
            }
        }

        // freshness
        let s = &self.settings;
        if created > now + s.skew {
            return Err(invalid("created is in the future".into()));
        }
        if expires <= created {
            return Err(invalid("expires is not after created".into()));
        }
        if expires + s.skew < now {
            return Err((SigState::Expired, format!("signature expired {}s ago", now - expires)));
        }
        let max = if sensitive { s.sensitive_max_lifetime } else { s.max_lifetime };
        if expires - created > max {
            return Err(invalid(format!(
                "signature is valid for {}s; policy allows at most {max}s{}",
                expires - created,
                if sensitive { " for state-changing actions" } else { "" }
            )));
        }

        // what the signature covers
        if !cand.covers("@authority") && !cand.covers("@target-uri") {
            return Err(invalid("signature must cover @authority or @target-uri".into()));
        }
        if !s.origins.iter().any(|o| o.scheme == req.scheme && o.authority == req.authority) {
            return Err(invalid(format!("request authority {}://{} is not one of this deployment's origins", req.scheme, req.authority)));
        }
        let covers_target = cand.covers("@target-uri");
        let covers_request =
            cand.covers("@method") && (covers_target || (cand.covers("@path") && cand.covers("@query"))) && (body.is_empty() || cand.covers("content-digest"));
        if sensitive {
            let mut missing = Vec::new();
            if s.require_request_binding {
                if !cand.covers("@method") {
                    missing.push("@method");
                }
                if !covers_target && !cand.covers("@path") {
                    missing.push("@path");
                }
                if !covers_target && !cand.covers("@query") {
                    missing.push("@query");
                }
                if !body.is_empty() && !cand.covers("content-digest") {
                    missing.push("content-digest");
                }
            }
            if p.nonce.is_none() {
                missing.push("a nonce");
            }
            if !missing.is_empty() {
                return Err(invalid(format!("a state-changing action needs the signature to include {}", missing.join(", "))));
            }
        }
        if cand.covers("content-digest") {
            check_content_digest(req, body).map_err(invalid)?;
        }
        if s.reject_test_keys && KNOWN_TEST_KEY_THUMBPRINTS.contains(&keyid) {
            return Err(invalid("signed with a published test key (RFC 9421 example key)".into()));
        }

        // where the key comes from
        let signature_agent = signature_agent_member(req, cand);
        if tag == TAG_WEB_BOT_AUTH && signature_agent.is_none() {
            return Err(invalid("web-bot-auth signatures must carry Signature-Agent and cover its member".into()));
        }
        let (key, agent) = self.resolve_key(tag, keyid, signature_agent.as_deref(), client).await?;
        if !key.usable_at(now) {
            return Err(invalid("key is outside its nbf/exp validity window".into()));
        }

        let base = signature_base(req, cand).map_err(invalid)?;
        let sig = cand.signature.as_ref().ok_or_else(|| invalid("no signature value".into()))?;
        if !verify_ed25519(&base, sig, &key.key) {
            return Err(invalid("signature does not verify".into()));
        }
        Ok((agent, if covers_request { "request" } else { "authority" }))
    }

    /// May an UNLISTED agent's directory be fetched now? Listed agents are
    /// never subject to this: their directories were chosen by whoever
    /// curates the registry, not by the request.
    fn discovery_allowed(&self, raw: &str, client: Option<&str>) -> Result<(), String> {
        if self.directories.answers_from_cache(raw) {
            return Ok(());
        }
        let s = &self.settings;
        if s.discovery_well_known_only {
            let path = url::Url::parse(raw).map(|u| u.path().to_string()).unwrap_or_default();
            if path != WELL_KNOWN_PATH {
                return Err(format!("unlisted agents must publish keys at {WELL_KNOWN_PATH}"));
            }
        }
        if let Some(c) = client {
            if !self.discovery_per_client.hit(c, s.discovery_client_per_minute).0 {
                return Err("too many new key directories from this client; try again in a minute".into());
            }
        }
        if !self.discovery_budget.take() {
            return Err("directory discovery is busy; try again in a minute".into());
        }
        Ok(())
    }

    async fn resolve_key(&self, tag: &str, keyid: &str, signature_agent: Option<&str>, client: Option<&str>) -> Result<(Ed25519Jwk, VerifiedAgent), Fail> {
        let unverifiable = |m: String| (SigState::Unverifiable, m);
        let snap = self.registry.snapshot();
        let usable = |h: &Hit| h.source.accepts_tag(tag) && h.agent.record.status != Status::Pending;

        if let Some(raw) = signature_agent {
            let (_, ident) = normalize_signature_agent(raw).map_err(|e| (SigState::Invalid, e))?;
            let hits: Vec<Hit> = snap.by_directory(&ident).into_iter().filter(|h| usable(h)).collect();
            if let Some(h) = hits.iter().find(|h| h.agent.has_key(keyid)) {
                let key = h.agent.keys.iter().find(|k| k.thumbprint == keyid).unwrap().clone();
                return Ok((key, agent_from_hit(h, Some(ident), keyid, "pinned")));
            }
            let needs_fetch = hits.iter().any(|h| h.agent.keys.is_empty()) || (hits.is_empty() && self.settings.discovery);
            if !needs_fetch {
                return Err(unverifiable(if hits.is_empty() {
                    format!("{ident} is not in any registry and discovery is disabled")
                } else {
                    "keyid is not one of the agent's registered keys".into()
                }));
            }
            if hits.is_empty() {
                self.discovery_allowed(raw, client).map_err(unverifiable)?;
            }
            return match self.directories.resolve(raw).await {
                Resolution::Failed(e) => Err(unverifiable(format!("could not fetch key directory: {e}"))),
                Resolution::Keys { dir, .. } => {
                    let key = dir.key(keyid).cloned().ok_or_else(|| unverifiable(format!("{ident} does not list keyid {keyid}")))?;
                    let agent = match hits.iter().find(|h| h.agent.keys.is_empty()) {
                        Some(h) => agent_from_hit(h, Some(ident), keyid, "directory"),
                        None => VerifiedAgent {
                            id: ident.clone(),
                            operator: None,
                            category: None,
                            name: None,
                            directory: Some(ident),
                            thumbprint: keyid.to_string(),
                            key_source: "directory",
                            listed: false,
                            trigger: None,
                            purpose: None,
                        },
                    };
                    Ok((key, agent))
                }
            };
        }

        // No Signature-Agent: payment-network profiles look the key up by keyid.
        let hits: Vec<Hit> = snap.by_key(keyid).into_iter().filter(|h| usable(h)).collect();
        let h = hits.first().ok_or_else(|| unverifiable(format!("keyid {keyid} is not in any registry that accepts tag {tag:?}")))?;
        let key = h.agent.keys.iter().find(|k| k.thumbprint == keyid).unwrap().clone();
        Ok((key, agent_from_hit(h, h.agent.directory.clone(), keyid, "pinned")))
    }
}

fn agent_from_hit(h: &Hit, directory: Option<String>, keyid: &str, key_source: &'static str) -> VerifiedAgent {
    let meta = h.agent.meta();
    VerifiedAgent {
        id: h.agent.record.id.clone(),
        operator: h.agent.record.operator.clone(),
        category: h.agent.record.category.clone(),
        name: h.agent.record.card.as_ref().and_then(|c| c.client_name.clone()),
        directory,
        thumbprint: keyid.to_string(),
        key_source,
        listed: true,
        trigger: meta.and_then(|m| m.trigger.clone()),
        purpose: meta.and_then(|m| m.purpose.clone()),
    }
}

fn fill_from_candidate(v: &mut Verification, c: &SignatureCandidate) {
    v.label = Some(c.label.clone());
    v.tag = c.params.tag.clone();
    v.keyid = c.params.keyid.clone();
    v.covered = c.covered_identifiers();
    v.created = c.params.created;
    v.expires = c.params.expires;
    v.nonce = c.params.nonce.is_some();
}

/// The Signature-Agent URL this signature covers, if it covers one.
/// Dictionary form: the member keyed by the signature's label, covered as
/// `"signature-agent";key="<label>"`. Legacy form: a bare string, covered
/// as `"signature-agent"` (draft §5.2.1 allows accepting it).
fn signature_agent_member(req: &RequestParts, cand: &SignatureCandidate) -> Option<String> {
    let raw = req.header("signature-agent")?;
    if raw.trim_start().starts_with('"') {
        if !cand.covers("signature-agent") {
            return None;
        }
        return match Parser::parse_item(raw.as_bytes()).ok()?.bare_item {
            BareItem::String(s) => Some(s),
            _ => None,
        };
    }
    if !cand.covers_keyed("signature-agent", &cand.label) {
        return None;
    }
    let dict = Parser::parse_dictionary(raw.as_bytes()).ok()?;
    match dict.get(&cand.label)? {
        // members must not carry parameters (§5.2.1)
        ListEntry::Item(item) if item.params.is_empty() => match &item.bare_item {
            BareItem::String(s) => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    pub fn unsigned() -> super::Verification {
        super::Verification::new(super::SigState::Missing, "request is not signed")
    }
}
