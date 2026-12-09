//! Who sent this request: a bot, a human, or someone we cannot tell?
//!
//! Strongest evidence wins, in this order:
//!
//! 1. Cryptographic agent identity: a valid Web Bot Auth / TAP / Agent Pay
//!    signature. Certain about the key holder, and for `fetcher` agents and
//!    payment-network tags, that a person directed the request.
//! 2. Registry IP verification: the client IP is inside a registered
//!    crawler's published ranges and its User-Agent matches. This is how
//!    Cloudflare verifies crawlers that do not sign.
//! 3. A trusted edge's verdict (Cloudflare verified bot), forwarded by an
//!    authenticated caller.
//! 4. Cryptographic human attestation: a valid Privacy Pass token
//!    (RFC 9577/9578). Proves an attester vouched for the client, without
//!    identifying the person.
//! 5. Self-identification and impersonation: failed signatures, bot or
//!    automation-library User-Agents, and User-Agents that claim a
//!    registered agent the request could not be verified as.
//! 6. A trusted edge's bot score (1-99, Cloudflare scale: 1-29 automated).
//! 7. Header consistency heuristics. Weak: a scripted client can copy a
//!    browser's headers, so these can say "likely", never "verified".
//!
//! Anything that reaches the bottom is "unknown". An unsigned request does
//! not establish whether the sender is human (draft webbotauth §6.11).

use std::net::IpAddr;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::httpsig::RequestParts;
use crate::registry::{contains_token, Snapshot, Status, TAG_AGENT_BROWSER, TAG_AGENT_PAYER};
use crate::verifier::{SigState, Verification};

/// Signals from a bot-management edge, accepted only from authenticated
/// callers of /v1/decisions.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeSignals {
    #[serde(default)]
    pub provider: Option<String>,
    /// 1 (automated) to 99 (human), Cloudflare's scale.
    #[serde(default)]
    pub bot_score: Option<u8>,
    #[serde(default)]
    pub verified_bot: Option<bool>,
    #[serde(default)]
    pub verified_bot_category: Option<String>,
    #[serde(default)]
    pub ja4: Option<String>,
}

#[derive(Clone, Debug)]
pub enum HumanProof {
    Absent,
    Valid { issuer: String },
    Invalid(String),
}

#[derive(Clone, Debug)]
pub struct Signal {
    pub name: &'static str,
    /// "bot", "human" or "neutral"
    pub indicates: &'static str,
    /// "verified", "high", "medium" or "low"
    pub strength: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct Classification {
    /// "bot", "human" or "unknown"
    pub class: &'static str,
    pub kind: &'static str,
    pub confidence: &'static str,
    /// For agents: whether a person directed this request (`fetcher`
    /// trigger or a payment-network tag) rather than an autonomous crawl.
    pub acting_for_human: Option<bool>,
    /// Verified identity: agent id, or Privacy Pass issuer for humans.
    pub identity: Option<String>,
    /// A registered agent the User-Agent claims to be, verified or not.
    pub claimed_agent: Option<String>,
    pub signals: Vec<Signal>,
}

impl Classification {
    pub fn to_json(&self) -> Value {
        json!({
            "class": self.class,
            "kind": self.kind,
            "confidence": self.confidence,
            "acting_for_human": self.acting_for_human,
            "identity": self.identity,
            "claimed_agent": self.claimed_agent,
            "signals": self.signals.iter().map(|s| json!({
                "signal": s.name, "indicates": s.indicates, "strength": s.strength, "detail": s.detail,
            })).collect::<Vec<_>>(),
        })
    }

    pub fn is_bot(&self) -> bool {
        self.class == "bot"
    }
}

const AUTOMATION_TOOLS: &[&str] = &[
    "curl/",
    "wget/",
    "python-requests/",
    "python-urllib/",
    "python-httpx/",
    "aiohttp/",
    "go-http-client/",
    "okhttp/",
    "java/",
    "apache-httpclient/",
    "node-fetch/",
    "axios/",
    "undici",
    "libwww-perl/",
    "scrapy/",
    "httpie/",
    "postmanruntime/",
    "insomnia/",
    "headlesschrome",
    "phantomjs",
    "puppeteer",
    "playwright",
    "selenium",
    "electron/",
];

/// Agent product tokens that do not end in "bot", "crawler" or "spider".
const KNOWN_AGENT_TOKENS: &[&str] = &[
    "ChatGPT-User",
    "ChatGPT-Agent",
    "Claude-User",
    "Claude-SearchBot",
    "Perplexity-User",
    "MistralAI-User",
    "Google-Extended",
    "GoogleOther",
    "Google-Agent",
    "facebookexternalhit",
    "meta-externalagent",
    "meta-externalfetcher",
    "anthropic-ai",
    "cohere-ai",
];

fn declared_bot_token(ua: &str) -> Option<String> {
    if let Some(t) = KNOWN_AGENT_TOKENS.iter().find(|t| contains_token(ua, t)) {
        return Some((*t).to_string());
    }
    ua.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .find(|w| {
            let l = w.to_ascii_lowercase();
            l.len() > 3 && (l.ends_with("bot") || l.ends_with("crawler") || l.ends_with("spider"))
        })
        .map(str::to_string)
}

fn automation_tool(ua: &str) -> Option<&'static str> {
    let l = ua.to_ascii_lowercase();
    AUTOMATION_TOOLS.iter().copied().find(|t| l.contains(t))
}

fn looks_like_browser(ua: &str) -> bool {
    ua.starts_with("Mozilla/5.0") && ["Chrome/", "Firefox/", "Safari/", "Edg/"].iter().any(|t| ua.contains(t))
}

fn is_chromium(ua: &str) -> bool {
    (ua.contains("Chrome/") || ua.contains("Edg/")) && !ua.contains("CriOS")
}

pub struct ClassifyInput<'a> {
    pub req: &'a RequestParts,
    pub verification: &'a Verification,
    pub client_ip: Option<IpAddr>,
    pub edge: Option<&'a EdgeSignals>,
    pub human: &'a HumanProof,
    pub snapshot: &'a Snapshot,
    /// A registered crawler this client IP was confirmed as by
    /// forward-confirmed reverse DNS: (agent id, host name).
    pub dns_verified: Option<(String, String)>,
}

/// The registered crawler a User-Agent claims whose identity can be
/// checked by reverse DNS, when its IP ranges did not already match.
pub fn reverse_dns_candidate(snapshot: &Snapshot, ua: &str, ip: IpAddr) -> Option<(String, Vec<String>)> {
    let ip_hits = snapshot.by_ip(ip);
    if ip_hits.iter().any(|h| h.agent.matches_user_agent(ua)) {
        return None;
    }
    snapshot
        .by_user_agent(ua)
        .into_iter()
        .find(|h| h.agent.record.status == Status::Active && !h.agent.record.reverse_dns.is_empty())
        .map(|h| (h.agent.id().to_string(), h.agent.record.reverse_dns.clone()))
}

pub fn classify(input: &ClassifyInput) -> Classification {
    let v = input.verification;
    let ua = input.req.header("user-agent").unwrap_or_default();
    let mut signals = Vec::new();
    let mut push = |name, indicates, strength, detail: String| signals.push(Signal { name, indicates, strength, detail });

    // what the User-Agent claims, against the registry
    let claimed = input.snapshot.by_user_agent(&ua).into_iter().find(|h| h.agent.record.status != Status::Pending).map(|h| h.agent.id().to_string());

    // 1. signature
    if v.state == SigState::Valid {
        let agent = v.agent.as_ref().expect("valid signature has an agent");
        push("http_message_signature", "bot", "verified", format!("{} signature by {} ({})", v.tag.as_deref().unwrap_or("?"), agent.id, agent.key_source));
        let acting_for_human = match (v.tag.as_deref(), agent.trigger.as_deref()) {
            (Some(TAG_AGENT_BROWSER) | Some(TAG_AGENT_PAYER), _) => Some(true),
            (_, Some("fetcher")) => Some(true),
            (_, Some("crawler")) => Some(false),
            _ => None,
        };
        if let Some(c) = &claimed {
            if *c != agent.id {
                push("user_agent_mismatch", "neutral", "low", format!("User-Agent claims {c} but the signature is {}", agent.id));
            }
        }
        return Classification {
            class: "bot",
            kind: "signed_agent",
            confidence: "verified",
            acting_for_human,
            identity: Some(agent.id.clone()),
            claimed_agent: claimed,
            signals,
        };
    }

    // 2. registry IP verification
    if let Some(ip) = input.client_ip {
        let by_ip = input.snapshot.by_ip(ip);
        if let Some(h) = by_ip
            .iter()
            .find(|h| h.agent.meta().is_none_or(|m| m.expected_user_agent.is_empty() && m.product_token.is_none()) || h.agent.matches_user_agent(&ua))
        {
            if input.snapshot.statuses(Some(h.agent.id()), None, None).1 {
                push("registry_ip_range", "bot", "high", format!("{ip} is in {}'s published ranges, but that agent is revoked", h.agent.id()));
                return Classification {
                    class: "bot",
                    kind: "revoked_agent",
                    confidence: "high",
                    acting_for_human: None,
                    identity: Some(h.agent.id().to_string()),
                    claimed_agent: claimed,
                    signals,
                };
            }
            push("registry_ip_range", "bot", "high", format!("{ip} is in {}'s published ranges ({})", h.agent.id(), h.source.name));
            let trigger = h.agent.meta().and_then(|m| m.trigger.clone());
            return Classification {
                class: "bot",
                kind: "ip_verified_bot",
                confidence: "high",
                acting_for_human: trigger.as_deref().map(|t| t == "fetcher"),
                identity: Some(h.agent.id().to_string()),
                claimed_agent: claimed,
                signals,
            };
        }
    }

    // 2b. forward-confirmed reverse DNS, for crawlers outside their listed ranges
    if let Some((id, host)) = &input.dns_verified {
        if let Some(h) = input.snapshot.by_id(id).into_iter().find(|h| h.agent.record.status == Status::Active) {
            let revoked = input.snapshot.statuses(Some(id), None, None).1;
            push(
                "reverse_dns",
                "bot",
                "high",
                format!(
                    "{} forward-confirms to {host}{}",
                    input.client_ip.map(|i| i.to_string()).unwrap_or_default(),
                    if revoked { ", but that agent is revoked" } else { "" }
                ),
            );
            let trigger = h.agent.meta().and_then(|m| m.trigger.clone());
            return Classification {
                class: "bot",
                kind: if revoked { "revoked_agent" } else { "ip_verified_bot" },
                confidence: "high",
                acting_for_human: if revoked { None } else { trigger.as_deref().map(|t| t == "fetcher") },
                identity: Some(id.clone()),
                claimed_agent: claimed,
                signals,
            };
        }
    }

    // 3. edge verified bot
    if let Some(edge) = input.edge {
        if edge.verified_bot == Some(true) {
            let provider = edge.provider.clone().unwrap_or_else(|| "edge".into());
            push(
                "edge_verified_bot",
                "bot",
                "high",
                format!("{provider} verified bot{}", edge.verified_bot_category.as_ref().map(|c| format!(" ({c})")).unwrap_or_default()),
            );
            return Classification {
                class: "bot",
                kind: "edge_verified_bot",
                confidence: "high",
                acting_for_human: None,
                identity: edge.verified_bot_category.clone(),
                claimed_agent: claimed,
                signals,
            };
        }
    }

    // 4. Privacy Pass
    let mut human_issuer = None;
    match input.human {
        HumanProof::Valid { issuer } => {
            push("privacy_pass", "human", "high", format!("valid token from issuer {issuer}"));
            human_issuer = Some(issuer.clone());
        }
        HumanProof::Invalid(e) => push("privacy_pass", "neutral", "low", format!("token rejected: {e}")),
        HumanProof::Absent => {}
    }

    // collect the remaining evidence before deciding, so the verdict lists it
    let failed_sig = !matches!(v.state, SigState::Missing | SigState::Valid);
    if failed_sig {
        push("http_message_signature", "bot", "medium", format!("signature present but {}: {}", v.state.as_str(), v.detail));
    }
    let tool = automation_tool(&ua);
    if let Some(t) = tool {
        push("automation_tool", "bot", "high", format!("User-Agent is an HTTP library or automation tool ({t})"));
    }
    let declared = if tool.is_none() { declared_bot_token(&ua) } else { None };
    if let Some(t) = &declared {
        push("declared_bot", "bot", "high", format!("User-Agent declares a bot ({t})"));
    }
    if let Some(c) = &claimed {
        push("impersonation", "bot", "high", format!("User-Agent claims registered agent {c}, but neither a valid signature nor its IP ranges verify it"));
    }
    if ua.is_empty() {
        push("no_user_agent", "bot", "medium", "no User-Agent header".into());
    }
    let mut edge_says = None;
    if let Some(score) = input.edge.and_then(|e| e.bot_score) {
        let provider = input.edge.and_then(|e| e.provider.clone()).unwrap_or_else(|| "edge".into());
        if (1..=29).contains(&score) {
            push("edge_bot_score", "bot", if score == 1 { "high" } else { "medium" }, format!("{provider} bot score {score}"));
            edge_says = Some(("bot", if score == 1 { "high" } else { "medium" }));
        } else if (30..=99).contains(&score) {
            push("edge_bot_score", "human", "medium", format!("{provider} bot score {score}"));
            edge_says = Some(("human", "medium"));
        }
    }
    let mut inconsistencies = 0;
    let mut strong_inconsistency = false;
    let browser = looks_like_browser(&ua) && tool.is_none() && declared.is_none();
    if browser {
        let h = |n: &str| input.req.header(n).is_some();
        if !h("accept-language") {
            push("browser_header_mismatch", "bot", "medium", "browser User-Agent without Accept-Language".into());
            inconsistencies += 1;
            strong_inconsistency = true;
        }
        if !h("sec-fetch-mode") {
            push("browser_header_mismatch", "bot", "low", "browser User-Agent without Sec-Fetch-Mode".into());
            inconsistencies += 1;
        }
        if is_chromium(&ua) && !h("sec-ch-ua") {
            push("browser_header_mismatch", "bot", "low", "Chromium User-Agent without client hints (Sec-CH-UA)".into());
            inconsistencies += 1;
        }
        if inconsistencies == 0 {
            push("browser_headers", "human", "low", "headers are consistent with the browser the User-Agent names".into());
        }
    }
    if let Some(ja4) = input.edge.and_then(|e| e.ja4.as_ref()) {
        push("ja4", "neutral", "low", format!("TLS fingerprint {ja4} (recorded, not scored)"));
    }

    let decide = |class, kind, confidence, identity: Option<String>, signals| Classification {
        class,
        kind,
        confidence,
        acting_for_human: None,
        identity,
        claimed_agent: claimed.clone(),
        signals,
    };
    if let Some(issuer) = human_issuer {
        return decide("human", "attested_human", "high", Some(issuer), signals);
    }
    if failed_sig {
        // A signer that got it wrong (or a replay) is automation either way;
        // the impersonation signal, if any, stays in the list.
        return decide("bot", "failed_signature", "high", None, signals);
    }
    if claimed.is_some() {
        return decide("bot", "impersonation_suspected", "high", None, signals);
    }
    if tool.is_some() {
        return decide("bot", "automation_tool", "high", None, signals);
    }
    if declared.is_some() {
        return decide("bot", "declared_bot", "high", None, signals);
    }
    if let Some((class, conf)) = edge_says {
        return decide(class, if class == "bot" { "edge_scored_bot" } else { "edge_scored_human" }, conf, None, signals);
    }
    if ua.is_empty() || strong_inconsistency || inconsistencies >= 2 {
        return decide("bot", "suspected_automation", "medium", None, signals);
    }
    if inconsistencies == 1 {
        return decide("bot", "suspected_automation", "low", None, signals);
    }
    if browser {
        return decide("human", "likely_human", "low", None, signals);
    }
    push("non_browser_client", "neutral", "low", "User-Agent is neither a browser nor a known bot".into());
    decide("unknown", "unknown", "low", None, signals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Registry;

    const CHROME: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    fn unsigned() -> Verification {
        crate::verifier::tests_support::unsigned()
    }

    fn snapshot() -> (tempfile::TempDir, Registry) {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("crawlers.json"),
            json!({"agents": [{"id": "googlebot", "status": "active", "ip_ranges": ["66.249.64.0/19"],
                "card": {"web_bot_auth": {"expected-user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1*", "rfc9309-product-token": "Googlebot", "trigger": "crawler"}}}]})
                .to_string(),
        )
        .unwrap();
        let (r, _) = Registry::load(d.path(), crate::registry::LoadOptions::default()).unwrap();
        (d, r)
    }

    fn run(headers: &[(&str, &str)], ip: Option<&str>, edge: Option<EdgeSignals>, human: HumanProof) -> Classification {
        let (_d, reg) = snapshot();
        let snap = reg.snapshot();
        let req = RequestParts::from_target_uri("GET", "https://shop.example/", headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()).unwrap();
        let v = unsigned();
        classify(&ClassifyInput {
            req: &req,
            verification: &v,
            client_ip: ip.map(|s| s.parse().unwrap()),
            edge: edge.as_ref(),
            human: &human,
            snapshot: &snap,
            dns_verified: None,
        })
    }

    const BROWSER_HEADERS: [(&str, &str); 4] =
        [("user-agent", CHROME), ("accept-language", "en-US"), ("sec-fetch-mode", "navigate"), ("sec-ch-ua", "\"Chromium\";v=\"131\"")];

    #[test]
    fn real_crawler_ip_is_verified_and_spoofed_one_is_flagged() {
        let ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        let real = run(&[("user-agent", ua)], Some("66.249.66.1"), None, HumanProof::Absent);
        assert_eq!((real.class, real.kind), ("bot", "ip_verified_bot"));
        assert_eq!(real.identity.as_deref(), Some("googlebot"));
        assert_eq!(real.acting_for_human, Some(false));
        let fake = run(&[("user-agent", ua)], Some("203.0.113.7"), None, HumanProof::Absent);
        assert_eq!((fake.class, fake.kind), ("bot", "impersonation_suspected"));
        assert_eq!(fake.claimed_agent.as_deref(), Some("googlebot"));
    }

    #[test]
    fn tools_and_declared_bots() {
        assert_eq!(run(&[("user-agent", "curl/8.7.1")], None, None, HumanProof::Absent).kind, "automation_tool");
        assert_eq!(run(&[("user-agent", "python-requests/2.32")], None, None, HumanProof::Absent).kind, "automation_tool");
        let gpt = run(
            &[("user-agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)")],
            None,
            None,
            HumanProof::Absent,
        );
        assert_eq!((gpt.class, gpt.kind), ("bot", "declared_bot"));
        assert_eq!(run(&[("user-agent", "Mozilla/5.0 ChatGPT-User/1.0")], None, None, HumanProof::Absent).kind, "declared_bot");
        assert_eq!(run(&[], None, None, HumanProof::Absent).kind, "suspected_automation");
    }

    #[test]
    fn browser_header_heuristics() {
        let human = run(&BROWSER_HEADERS, None, None, HumanProof::Absent);
        assert_eq!((human.class, human.kind, human.confidence), ("human", "likely_human", "low"));
        let bare = run(&[("user-agent", CHROME)], None, None, HumanProof::Absent);
        assert_eq!((bare.class, bare.kind, bare.confidence), ("bot", "suspected_automation", "medium"));
        let one_missing = run(&BROWSER_HEADERS[..3], None, None, HumanProof::Absent);
        assert_eq!((one_missing.kind, one_missing.confidence), ("suspected_automation", "low"));
        assert_eq!(run(&[("user-agent", "AcmeApp/3.1 (iOS)")], None, None, HumanProof::Absent).class, "unknown");
    }

    #[test]
    fn attestation_and_edge_signals() {
        let attested = run(&[("user-agent", CHROME)], None, None, HumanProof::Valid { issuer: "pat-issuer.example".into() });
        assert_eq!((attested.class, attested.kind, attested.confidence), ("human", "attested_human", "high"));
        let edge_bot = EdgeSignals { bot_score: Some(5), ..Default::default() };
        assert_eq!(run(&BROWSER_HEADERS, None, Some(edge_bot), HumanProof::Absent).kind, "edge_scored_bot");
        let edge_human = EdgeSignals { bot_score: Some(88), ..Default::default() };
        let c = run(&[("user-agent", CHROME)], None, Some(edge_human), HumanProof::Absent);
        assert_eq!((c.class, c.kind), ("human", "edge_scored_human"), "network-wide score outranks local heuristics");
        let verified = EdgeSignals { verified_bot: Some(true), verified_bot_category: Some("Search Engine Crawler".into()), ..Default::default() };
        assert_eq!(run(&[("user-agent", "x")], None, Some(verified), HumanProof::Absent).kind, "edge_verified_bot");
    }

    #[test]
    fn token_matching_avoids_substrings() {
        assert!(declared_bot_token("Mozilla/5.0 (compatible; bingbot/2.0)").is_some());
        assert!(declared_bot_token(CHROME).is_none());
        assert!(declared_bot_token("Mozilla/5.0 (iPhone) Mobile/15E148 Robotics-App").is_none());
    }
}
