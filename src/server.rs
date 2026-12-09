//! HTTP API.
//!
//! Public (the audience is any agent or browser):
//!   GET  /health
//!   POST /verify          signature self-check for agents (no policy details)
//!   POST /api/orders      demo protected endpoint (action create_order)
//!   GET  /api/catalog     demo protected endpoint (action read_catalog)
//!
//! Authenticated with an API key (see `auth`):
//!   POST /v1/decisions                     decide on a forwarded request   [decide]
//!   GET  /v1/decisions/{evidence_id}       full verdict of a recent decision [admin]
//!   GET  /stats                            counters since startup           [admin]
//!   GET  /v1/registry/agents               list registered agents           [admin]
//!   POST /v1/registry/agents               submit an agent                  [admin]
//!   GET  /v1/registry/agents/{id}          one agent                        [admin]
//!   POST /v1/registry/agents/{id}/status   approve / revoke                 [admin]
//!   GET  /v1/registry.txt                  export (draft registry format)   [admin]
//!   GET  /v1/evidence/head                 signed chain head to anchor      [admin]
//!
//! Clients of protected endpoints only ever see a short public answer
//! (decision, coarse reason, evidence id, challenge headers). The full
//! verdict, with caps, spend and policy details, stays in the evidence log
//! and is available to API-key holders.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as UrlPath, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand_core::RngCore;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::auth::{ApiKeys, AuthError, Scope};
use crate::classify::{classify, reverse_dns_candidate, ClassifyInput, EdgeSignals, HumanProof};
use crate::config::{Mode, PolicyConfig};
use crate::directory::{DirectoryCache, Resolution};
use crate::evidence::{self, EvidenceLog};
use crate::httpsig::{normalize_authority, RequestParts};
use crate::jwk::parse_jwks;
use crate::net::{FetchLimits, SafeHttpsTransport, Transport};
use crate::policy::{Evaluation, PolicyEngine};
use crate::privacypass::{parse_authorization, Issuer, PrivacyPass};
use crate::rdns::{CrawlerDns, Dns, SystemDns};
use crate::registry::{AgentCard, AgentRecord, LoadOptions, Registry, Status};
use crate::state::{client_key, NonceOutcome, NonceStores, RateLimiter};
use crate::verifier::{SigState, Verification, Verifier, VerifierSettings};

pub const MAX_BODY_BYTES: usize = 1 << 20;
/// Full verdicts kept in memory for `GET /v1/decisions/{id}`.
const RECENT_VERDICTS: usize = 10_000;

pub struct ServerConfig {
    pub policy: PolicyConfig,
    /// SHA-256 of the policy file as loaded, for the startup audit record.
    pub policy_digest: Option<String>,
    pub registry_dir: PathBuf,
    pub registry_state: Option<PathBuf>,
    pub evidence: EvidenceLog,
    pub api_keys: ApiKeys,
    pub insecure_no_auth: bool,
    pub alert_webhook: Option<String>,
    /// Override the outbound transport (tests).
    pub transport: Option<Arc<dyn Transport>>,
    /// Override DNS for reverse-DNS crawler checks (tests).
    pub dns: Option<Arc<dyn Dns>>,
}

#[derive(Default)]
struct Recent {
    by_id: HashMap<String, Value>,
    order: VecDeque<String>,
}

pub struct AppState {
    pub policy: PolicyEngine,
    pub verifier: Verifier,
    pub registry: Arc<Registry>,
    pub directories: Arc<DirectoryCache>,
    pub nonces: Arc<NonceStores>,
    pub privacy_pass: Option<PrivacyPass>,
    pub evidence: Mutex<EvidenceLog>,
    pub stats: Mutex<BTreeMap<String, u64>>,
    pub auth: ApiKeys,
    pub insecure_no_auth: bool,
    pub alert: Option<(reqwest::Client, String)>,
    /// Per-client limit applied before any verification work.
    ingress: RateLimiter,
    crawler_dns: CrawlerDns,
    recent: Mutex<Recent>,
}

type Shared = Arc<AppState>;

fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn build_state(cfg: ServerConfig) -> Result<(Shared, Vec<String>), String> {
    cfg.policy.validate()?;
    let started_at = now_unix();
    let trusted_signers = cfg.policy.registry.signer_keys()?;
    let mut log = cfg.evidence;
    let (registry, mut warnings) = Registry::load(
        &cfg.registry_dir,
        LoadOptions { local_path: cfg.registry_state.as_deref(), trusted_signers: &trusted_signers, local_signer: Some(log.signer()) },
    )?;
    if trusted_signers.is_empty() {
        warnings.push("registry files are not signature-checked: set registry.signers in the policy to require signed registries".into());
    }
    let registry = Arc::new(registry);
    let transport: Arc<dyn Transport> = match cfg.transport {
        Some(t) => t,
        None => Arc::new(SafeHttpsTransport::new(FetchLimits::default())?),
    };
    let directories = Arc::new(DirectoryCache::new(transport, 8, 10_000));
    let nonces = Arc::new(NonceStores::default());

    let privacy_pass = match &cfg.policy.humans.privacy_pass {
        None => None,
        Some(pp) => {
            let mut issuers = Vec::new();
            for i in &pp.issuers {
                let key = match (&i.token_key, &i.token_key_file) {
                    (Some(k), None) => k.clone(),
                    (None, Some(f)) => std::fs::read_to_string(f).map_err(|e| format!("privacy pass issuer {}: {f}: {e}", i.name))?,
                    _ => return Err(format!("privacy pass issuer {}: set exactly one of token_key, token_key_file", i.name)),
                };
                issuers.push(Issuer::new(&i.name, &key)?);
            }
            let origin_info = pp.origin_info.clone().unwrap_or_else(|| cfg.policy.parsed_origins()[0].authority.clone());
            let mut secret = [0u8; 32];
            rand_core::OsRng.fill_bytes(&mut secret);
            Some(PrivacyPass::new(issuers, origin_info, pp.window_seconds, secret))
        }
    };

    if cfg.api_keys.is_empty() && !cfg.insecure_no_auth {
        warnings.push("no API keys configured: /v1/* and /stats answer 401 until PALISIGN_API_KEYS_FILE lists one".into());
    }
    let alert = match cfg.alert_webhook {
        Some(url) => Some((reqwest::Client::builder().timeout(Duration::from_secs(3)).build().map_err(|e| e.to_string())?, url)),
        None => None,
    };

    // Daily caps must survive restarts: rebuild today's spend from the log.
    let policy = PolicyEngine::new(cfg.policy);
    let text = std::fs::read_to_string(log.path()).unwrap_or_default();
    for (key, amount) in evidence::spend_today(&text) {
        policy.ledger.add(&key, amount);
    }

    // Record what this process trusts, so registry or policy changes made
    // between restarts are visible in the log.
    let sources: Vec<Value> = registry.digests().iter().map(|(f, h)| json!({"file": f, "sha256": h})).collect();
    let startup = json!({
        "event": "startup",
        "version": env!("CARGO_PKG_VERSION"),
        "started_at": started_at,
        "policy_sha256": cfg.policy_digest,
        "registry_sources": sources,
        "registry_signers": trusted_signers.len(),
    });
    log.append_durable(startup.as_object().cloned().unwrap_or_default())?;

    let verifier = Verifier::new(VerifierSettings::from_policy(&policy.cfg, started_at), registry.clone(), directories.clone(), nonces.clone());
    let state = AppState {
        policy,
        verifier,
        registry,
        directories,
        nonces,
        privacy_pass,
        evidence: Mutex::new(log),
        stats: Mutex::new(BTreeMap::new()),
        auth: cfg.api_keys,
        insecure_no_auth: cfg.insecure_no_auth,
        alert,
        ingress: RateLimiter::new(200_000),
        crawler_dns: CrawlerDns::new(cfg.dns.unwrap_or_else(|| Arc::new(SystemDns)), 120),
        recent: Mutex::new(Recent::default()),
    };
    Ok((Arc::new(state), warnings))
}

pub fn router(state: Shared) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/verify", post(verify_endpoint))
        .route("/api/orders", post(orders))
        .route("/api/catalog", get(catalog))
        .route("/v1/decisions", post(decisions))
        .route("/v1/decisions/{id}", get(get_decision))
        .route("/stats", get(stats))
        .route("/v1/registry/agents", get(list_agents).post(submit_agent))
        .route("/v1/registry/agents/{id}", get(get_agent))
        .route("/v1/registry/agents/{id}/status", post(set_agent_status))
        .route("/v1/registry.txt", get(export_registry))
        .route("/v1/evidence/head", get(evidence_head))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(10)))
        .with_state(state)
}

// ------------------------------------------------------------- errors

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

fn bad_request(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, m.into())
}

/// The API key's name when the caller may proceed.
fn authorize(state: &AppState, headers: &HeaderMap, scope: Scope) -> Result<String, Box<Response>> {
    if state.insecure_no_auth {
        return Ok("insecure-no-auth".into());
    }
    let value = headers.get("authorization").and_then(|v| v.to_str().ok());
    match state.auth.check(value, scope) {
        Ok(name) => Ok(name),
        Err(AuthError::Unauthenticated) => {
            let mut r = ApiError(StatusCode::UNAUTHORIZED, "missing or unknown API key".into()).into_response();
            r.headers_mut().insert("www-authenticate", HeaderValue::from_static("Bearer realm=\"palisign\""));
            Err(Box::new(r))
        }
        Err(AuthError::Forbidden) => Err(Box::new(ApiError(StatusCode::FORBIDDEN, "API key lacks the required scope".into()).into_response())),
    }
}

macro_rules! require {
    ($state:expr, $headers:expr, $scope:expr) => {
        match authorize(&$state, &$headers, $scope) {
            Ok(actor) => actor,
            Err(r) => return *r,
        }
    };
}

// ------------------------------------------------------------- pipeline

pub struct DecisionInput {
    pub req: RequestParts,
    pub body: Vec<u8>,
    pub action: String,
    pub amount: Option<f64>,
    pub client_ip: Option<IpAddr>,
    pub edge: Option<EdgeSignals>,
}

/// What the requesting client should be told. Integrations return this
/// as-is instead of the full verdict.
#[derive(Clone, Debug)]
pub struct Public {
    pub status: u16,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

impl Public {
    pub fn to_json(&self) -> Value {
        let headers: Map<String, Value> = self.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        json!({"status": self.status, "body": self.body, "headers": headers})
    }

    fn into_response(self, allow_status: StatusCode) -> Response {
        let status = if self.status == 200 { allow_status } else { StatusCode::from_u16(self.status).unwrap_or(StatusCode::FORBIDDEN) };
        let mut r = (status, Json(self.body)).into_response();
        for (k, v) in self.headers {
            if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
                r.headers_mut().insert(k, v);
            }
        }
        r
    }
}

pub struct Outcome {
    /// None when the request was throttled before any work was done.
    pub verdict: Option<Value>,
    pub public: Public,
    pub verification: Option<Verification>,
}

fn human_proof(state: &AppState, req: &RequestParts, now: i64) -> HumanProof {
    let Some(auth) = req.header("authorization") else { return HumanProof::Absent };
    let Some(token) = parse_authorization(&auth) else { return HumanProof::Absent };
    let Some(pp) = &state.privacy_pass else { return HumanProof::Invalid("this origin does not accept Privacy Pass tokens".into()) };
    match pp.redeem(&token, now) {
        Err(e) => HumanProof::Invalid(e),
        Ok(r) => {
            let ttl = Duration::from_secs(pp.window_secs * 2 + 60);
            match state.nonces.tokens.check_and_record(&r.issuer, &hex::encode(r.nonce), ttl) {
                NonceOutcome::Fresh => HumanProof::Valid { issuer: r.issuer },
                NonceOutcome::Replayed => HumanProof::Invalid("token was already redeemed".into()),
                NonceOutcome::Unavailable | NonceOutcome::OverQuota => HumanProof::Invalid("double-spend store is full".into()),
            }
        }
    }
}

fn accept_signature(sensitive: bool, has_body: bool) -> String {
    let digest = if sensitive && has_body { " \"content-digest\"" } else { "" };
    format!("sig1=(\"@method\" \"@authority\" \"@path\" \"@query\" \"signature-agent\";key=\"sig1\"{digest});created;expires;nonce;tag=\"web-bot-auth\"")
}

fn throttled() -> Public {
    Public { status: 429, body: json!({"decision": "deny", "reason": "rate_limited"}), headers: vec![("retry-after".into(), "60".into())] }
}

/// Coarse public answer: enough for an honest client to know what to do,
/// nothing about caps, spend, registries or rules.
fn public_answer(enforced: &str, eval: &Evaluation, v: &Verification, accept_sig: Option<String>, www_auth: Option<String>, evidence_id: &str) -> Public {
    if enforced == "allow" {
        return Public { status: 200, body: json!({"decision": "allow", "evidence_id": evidence_id}), headers: vec![] };
    }
    let mut headers = Vec::new();
    let (status, reason) = if eval.rate_limited {
        headers.push(("retry-after".to_string(), "60".to_string()));
        (429, "rate_limited")
    } else if www_auth.is_some() {
        (401, "proof_required")
    } else if !matches!(v.state, SigState::Missing | SigState::Valid) {
        (403, "signature_rejected")
    } else {
        (403, "not_permitted")
    };
    if let Some(a) = accept_sig {
        headers.push(("accept-signature".into(), a));
    }
    if let Some(w) = www_auth {
        headers.push(("www-authenticate".into(), w));
    }
    Public { status, body: json!({"decision": "deny", "reason": reason, "evidence_id": evidence_id}), headers }
}

fn remember(state: &AppState, id: &str, verdict: &Value) {
    let mut r = state.recent.lock().unwrap();
    if r.order.len() >= RECENT_VERDICTS {
        if let Some(old) = r.order.pop_front() {
            r.by_id.remove(&old);
        }
    }
    r.order.push_back(id.to_string());
    r.by_id.insert(id.to_string(), verdict.clone());
}

fn bump(state: &AppState, keys: &[String]) {
    let mut stats = state.stats.lock().unwrap();
    for k in keys {
        *stats.entry(k.clone()).or_insert(0) += 1;
    }
}

pub async fn decide(state: &AppState, input: DecisionInput) -> Result<Outcome, ApiError> {
    let now = now_unix();
    let cfg = &state.policy.cfg;
    let client = input.client_ip.map(client_key);

    // 1. per-client budget before any signature work or directory fetch
    if let Some(c) = &client {
        if !state.ingress.hit(c, cfg.defaults.ingress_rate_limit_per_minute).0 {
            bump(state, &["throttled".into()]);
            return Ok(Outcome { verdict: None, public: throttled(), verification: None });
        }
    }

    let amount = match input.amount {
        Some(a) => a,
        None => serde_json::from_slice::<Value>(&input.body).ok().and_then(|v| v.get("amount_usd").and_then(Value::as_f64)).unwrap_or(0.0),
    };
    if !amount.is_finite() || amount < 0.0 {
        return Err(bad_request("amount_usd must be a finite, non-negative number"));
    }
    let sensitive = cfg.is_sensitive(&input.action, &input.req.method);

    let verification = state.verifier.verify(&input.req, &input.body, sensitive, now, client.as_deref()).await;
    let human = human_proof(state, &input.req, now);
    let snapshot = state.registry.snapshot();

    // crawlers outside their published ranges: forward-confirmed reverse DNS
    let mut dns_verified = None;
    let mut dns_note = None;
    if !verification.is_valid() {
        if let (Some(ip), Some(ua)) = (input.client_ip, input.req.header("user-agent")) {
            if let Some((id, suffixes)) = reverse_dns_candidate(&snapshot, &ua, ip) {
                match state.crawler_dns.confirm(ip, &suffixes).await {
                    Ok(host) => dns_verified = Some((id, host)),
                    Err(e) => dns_note = Some(format!("reverse DNS check for {id}: {e}")),
                }
            }
        }
    }
    let classification = classify(&ClassifyInput {
        req: &input.req,
        verification: &verification,
        client_ip: input.client_ip,
        edge: input.edge.as_ref(),
        human: &human,
        snapshot: &snapshot,
        dns_verified,
    });
    let mut eval = state.policy.evaluate(&verification, &classification, &input.action, amount, client.as_deref());
    if let Some(n) = dns_note {
        eval.notes.push(n);
    }
    let enforced = if cfg.mode == Mode::Enforce { eval.decision } else { "allow" };

    let agent = verification.agent.as_ref().filter(|_| verification.is_valid());
    // an IP-verified crawler has no signature, so take its details from the registry
    let ip_agent =
        (classification.kind == "ip_verified_bot").then(|| classification.identity.as_deref().and_then(|id| snapshot.by_id(id).into_iter().next())).flatten();
    let pick = |signed: Option<String>, listed: Option<String>| signed.or(listed);
    let mut verdict = json!({
        "decision": enforced,
        "policy_decision": eval.decision,
        "mode": cfg.mode.as_str(),
        "tier": eval.tier,
        "action": input.action,
        "sensitive": sensitive,
        "amount_usd": amount,
        "request": {"method": input.req.method, "target": input.req.target_uri()},
        "agent": {
            "id": pick(agent.map(|a| a.id.clone()), ip_agent.as_ref().map(|h| h.agent.id().to_string())),
            "operator": pick(agent.and_then(|a| a.operator.clone()), ip_agent.as_ref().and_then(|h| h.agent.record.operator.clone())),
            "category": pick(agent.and_then(|a| a.category.clone()), ip_agent.as_ref().and_then(|h| h.agent.record.category.clone())),
            "name": pick(agent.and_then(|a| a.name.clone()), ip_agent.as_ref().and_then(|h| h.agent.record.card.as_ref().and_then(|c| c.client_name.clone()))),
            "listed": agent.map(|a| a.listed).or(ip_agent.as_ref().map(|_| true)),
            "trigger": agent.and_then(|a| a.trigger.clone()),
            "purpose": agent.and_then(|a| a.purpose.clone()),
        },
        "client": classification.to_json(),
        "verification": verification.to_json(),
        "policy": {"checks": eval.checks, "rate_key": eval.rate_key, "spend_key": eval.spend_key, "notes": eval.notes},
        "reasons": eval.reasons,
    });

    let mut challenges = (None, None);
    if enforced == "deny" {
        if verification.state != SigState::Valid {
            challenges.0 = Some(accept_signature(sensitive, !input.body.is_empty()));
        }
        if !classification.is_bot() {
            challenges.1 = state.privacy_pass.as_ref().and_then(|pp| pp.www_authenticate(now));
        }
        verdict["challenges"] = json!({"accept_signature": challenges.0, "www_authenticate": challenges.1});
    }

    // spend must survive a crash, so records that carry spend are fsynced
    let record: Map<String, Value> = verdict.as_object().cloned().unwrap_or_default();
    let carries_spend = enforced == "allow" && amount > 0.0;
    let appended = {
        let mut log = state.evidence.lock().unwrap();
        if carries_spend {
            log.append_durable(record)
        } else {
            log.append(record)
        }
    };
    let (seq, hash) = match appended {
        Ok(v) => v,
        Err(e) => {
            if let Some(r) = eval.reservation {
                state.policy.ledger.release(r);
            }
            eprintln!("palisign: {e}");
            return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "decision could not be recorded; refusing to answer without evidence".into()));
        }
    };
    verdict["evidence_id"] = json!(hash);
    verdict["evidence_seq"] = json!(seq);

    match (enforced, eval.reservation.take()) {
        ("deny", Some(r)) => state.policy.ledger.release(r),
        ("allow", None) if amount > 0.0 && eval.spend_key.starts_with("agent:") => state.policy.ledger.add(&eval.spend_key, amount),
        _ => {}
    }

    bump(
        state,
        &[
            format!("decision:{enforced}"),
            format!("policy_decision:{}", eval.decision),
            format!("signature:{}", verification.state.as_str()),
            format!("tier:{}", eval.tier),
            format!("client:{}", classification.class),
            format!("client_kind:{}", classification.kind),
        ],
    );

    let public = public_answer(enforced, &eval, &verification, challenges.0, challenges.1, &hash);
    verdict["public"] = public.to_json();
    remember(state, &hash, &verdict);
    if enforced == "deny" {
        if let Some((client, url)) = &state.alert {
            let (client, url, body) = (client.clone(), url.clone(), verdict.clone());
            tokio::spawn(async move {
                let _ = client.post(url).json(&body).send().await; // best effort; never blocks the data path
            });
        }
    }
    Ok(Outcome { verdict: Some(verdict), public, verification: Some(verification) })
}

/// Append an audit record for a change to who is trusted.
fn audit(state: &AppState, mut fields: Map<String, Value>) -> Result<(u64, String), ApiError> {
    fields.insert("event".into(), json!("registry_change"));
    state
        .evidence
        .lock()
        .unwrap()
        .append_durable(fields)
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, format!("audit record could not be written: {e}")))
}

fn collect_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers.iter().filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_ascii_lowercase(), v.to_string()))).collect()
}

/// Build RequestParts for a request this server received directly. The
/// scheme comes from the configured origin whose authority matches Host.
fn direct_parts(state: &AppState, method: &Method, uri: &Uri, headers: &HeaderMap) -> RequestParts {
    let host = headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let origins = &state.verifier.settings.origins;
    let scheme = origins.iter().find(|o| normalize_authority(&o.scheme, &host) == o.authority).map(|o| o.scheme.clone()).unwrap_or_else(|| "http".into());
    RequestParts {
        method: method.as_str().to_string(),
        authority: normalize_authority(&scheme, &host),
        scheme,
        path: if uri.path().is_empty() { "/".into() } else { uri.path().to_string() },
        query: uri.query().map(str::to_string),
        headers: collect_headers(headers),
    }
}

async fn direct(state: &AppState, method: Method, uri: Uri, headers: HeaderMap, peer: SocketAddr, body: Bytes, action: &str) -> Result<Outcome, ApiError> {
    let req = direct_parts(state, &method, &uri, &headers);
    decide(state, DecisionInput { req, body: body.to_vec(), action: action.to_string(), amount: None, client_ip: Some(peer.ip()), edge: None }).await
}

// ------------------------------------------------------------- handlers

async fn health(State(state): State<Shared>) -> Json<Value> {
    Json(json!({"status": "ok", "version": env!("CARGO_PKG_VERSION"), "mode": state.policy.cfg.mode.as_str()}))
}

/// Signature self-check for agent developers: what Palisign saw in the
/// signature, nothing about policy, limits or other clients.
async fn verify_endpoint(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match direct(&s, method, uri, headers, peer, body, "verify").await {
        Ok(Outcome { verdict: None, public, .. }) => public.into_response(StatusCode::OK),
        Ok(Outcome { verdict: Some(v), verification, .. }) => {
            let ver = verification.expect("verified");
            Json(json!({
                "signature": ver.state.as_str(),
                "detail": ver.detail,
                "tag": ver.tag,
                "keyid": ver.keyid,
                "covered_components": ver.covered,
                "binding": ver.binding,
                "agent": {"id": v["agent"]["id"], "listed": v["agent"]["listed"]},
                "evidence_id": v["evidence_id"],
            }))
            .into_response()
        }
        Err(e) => e.into_response(),
    }
}

async fn orders(State(s): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    match direct(&s, method, uri, headers, peer, body, "create_order").await {
        Ok(o) => o.public.into_response(StatusCode::CREATED),
        Err(e) => e.into_response(),
    }
}

async fn catalog(State(s): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    match direct(&s, method, uri, headers, peer, body, "read_catalog").await {
        Ok(o) => o.public.into_response(StatusCode::OK),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HeaderValues {
    One(String),
    Many(Vec<String>),
}

/// What an integration forwards to /v1/decisions.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    method: String,
    /// Absolute target URI as your app received it, query included.
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, HeaderValues>,
    #[serde(default)]
    body_b64: Option<String>,
    #[serde(default = "default_action")]
    action: String,
    #[serde(default)]
    amount_usd: Option<f64>,
    #[serde(default)]
    client_ip: Option<IpAddr>,
    #[serde(default)]
    edge: Option<EdgeSignals>,
}

fn default_action() -> String {
    "verify".into()
}

async fn decisions(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    require!(s, headers, Scope::Decide);
    let env: Envelope = match serde_json::from_slice(&body) {
        Ok(e) => e,
        Err(e) => {
            return bad_request(format!("bad envelope ({e}); expected method, url, and optional headers, body_b64, action, amount_usd, client_ip, edge"))
                .into_response()
        }
    };
    let mut fwd = Vec::new();
    for (k, v) in env.headers {
        match v {
            HeaderValues::One(s) => fwd.push((k, s)),
            HeaderValues::Many(list) => fwd.extend(list.into_iter().map(|s| (k.clone(), s))),
        }
    }
    let req = match RequestParts::from_target_uri(&env.method, &env.url, fwd) {
        Ok(r) => r,
        Err(e) => return bad_request(e).into_response(),
    };
    let inner_body = match env.body_b64.as_deref().map(|b| B64.decode(b)) {
        None => vec![],
        Some(Ok(b)) => b,
        Some(Err(_)) => return bad_request("body_b64 is not base64").into_response(),
    };
    // A signed body is what the agent committed to. When it states an
    // amount, the envelope may not claim a different one.
    if let (Some(claimed), Some(signed)) =
        (env.amount_usd, serde_json::from_slice::<Value>(&inner_body).ok().and_then(|v| v.get("amount_usd").and_then(Value::as_f64)))
    {
        if (claimed - signed).abs() > f64::EPSILON {
            return bad_request(format!("amount_usd {claimed} does not match the request body's amount_usd {signed}")).into_response();
        }
    }
    let input = DecisionInput { req, body: inner_body, action: env.action, amount: env.amount_usd, client_ip: env.client_ip, edge: env.edge };
    match decide(&s, input).await {
        Ok(Outcome { verdict: Some(v), .. }) => Json(v).into_response(),
        Ok(Outcome { verdict: None, public, .. }) => Json(json!({"decision": "deny", "throttled": true, "public": public.to_json()})).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn get_decision(State(s): State<Shared>, headers: HeaderMap, UrlPath(id): UrlPath<String>) -> Response {
    require!(s, headers, Scope::Admin);
    match s.recent.lock().unwrap().by_id.get(&id) {
        Some(v) => Json(v.clone()).into_response(),
        None => {
            ApiError(StatusCode::NOT_FOUND, format!("no recent decision {id}; only the last {RECENT_VERDICTS} are kept in memory, search the evidence log"))
                .into_response()
        }
    }
}

async fn stats(State(s): State<Shared>, headers: HeaderMap) -> Response {
    require!(s, headers, Scope::Admin);
    let counters = s.stats.lock().unwrap().clone();
    Json(json!({
        "since_startup": counters,
        "nonces_tracked": {"listed": s.nonces.listed.len(), "unlisted": s.nonces.unlisted.len(), "tokens": s.nonces.tokens.len()},
    }))
    .into_response()
}

async fn list_agents(State(s): State<Shared>, headers: HeaderMap) -> Response {
    require!(s, headers, Scope::Admin);
    Json(json!({"agents": s.registry.snapshot().list()})).into_response()
}

async fn get_agent(State(s): State<Shared>, headers: HeaderMap, UrlPath(id): UrlPath<String>) -> Response {
    require!(s, headers, Scope::Admin);
    let snap = s.registry.snapshot();
    let hits: Vec<Value> = snap.by_id(&id).iter().map(|h| h.agent.summary(&h.source.name)).collect();
    if hits.is_empty() {
        return ApiError(StatusCode::NOT_FOUND, format!("no agent with id {id:?}")).into_response();
    }
    let (statuses, revoked) = snap.statuses(Some(&id), None, None);
    Json(json!({"id": id, "entries": hits, "registries": statuses, "revoked_anywhere": revoked})).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    id: String,
    #[serde(default)]
    signature_agent: Option<String>,
    #[serde(default)]
    jwks: Option<Value>,
    #[serde(default)]
    operator: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    card: Option<AgentCard>,
    #[serde(default)]
    ip_ranges: Vec<String>,
    #[serde(default)]
    reverse_dns: Vec<String>,
    /// Default `pending`: listed for review, not yet trusted.
    #[serde(default)]
    status: Option<Status>,
    #[serde(default)]
    note: Option<String>,
}

/// Cloudflare-style submission: the operator names its key directory; we
/// fetch it now, check the keys, and list the agent as pending review.
async fn submit_agent(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    let actor = require!(s, headers, Scope::Admin);
    let sub: Submission = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return bad_request(format!("bad submission: {e}")).into_response(),
    };
    if let Some(source) = s.registry.read_only_source_of(&sub.id) {
        return ApiError(
            StatusCode::CONFLICT,
            format!("agent id {:?} is already defined by the {source} registry; submit under a new id, or change its status instead", sub.id),
        )
        .into_response();
    }
    let reject_test_keys = s.policy.cfg.signatures.reject_test_keys;
    let mut check = json!(null);
    if let Some(jwks) = &sub.jwks {
        match parse_jwks(jwks, true) {
            Ok((keys, _)) if keys.iter().any(|k| reject_test_keys && k.is_known_test_key()) => {
                return ApiError(StatusCode::UNPROCESSABLE_ENTITY, "jwks contains a published test key".into()).into_response()
            }
            Ok(_) => {}
            Err(e) => return ApiError(StatusCode::UNPROCESSABLE_ENTITY, e).into_response(),
        }
    } else if let Some(sa) = &sub.signature_agent {
        match s.directories.resolve(sa).await {
            Resolution::Failed(e) => return ApiError(StatusCode::UNPROCESSABLE_ENTITY, format!("could not fetch the key directory: {e}")).into_response(),
            Resolution::Keys { dir, .. } => {
                let usable: Vec<&str> = dir.keys.iter().filter(|k| !(reject_test_keys && k.is_known_test_key())).map(|k| k.thumbprint.as_str()).collect();
                if usable.is_empty() {
                    return ApiError(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("key directory has no usable Ed25519 keys ({} keys, {} skipped, test keys rejected)", dir.keys.len(), dir.skipped.len()),
                    )
                    .into_response();
                }
                let host = url::Url::parse(&dir.identifier).ok().and_then(|u| u.host_str().map(str::to_string));
                check = json!({"directory": dir.identifier, "directory_host": host, "key_thumbprints": usable, "skipped": dir.skipped});
            }
        }
    }
    let record = AgentRecord {
        id: sub.id,
        status: sub.status.unwrap_or(Status::Pending),
        operator: sub.operator,
        category: sub.category,
        signature_agent: sub.signature_agent,
        jwks: sub.jwks,
        card: sub.card,
        ip_ranges: sub.ip_ranges,
        reverse_dns: sub.reverse_dns,
        note: sub.note,
        updated_at: None,
    };
    let id = record.id.clone();
    let previous = s.registry.snapshot().statuses(Some(&id), None, None).0.get("local").cloned();
    match s.registry.upsert_local(record) {
        Ok(summary) => {
            let audit_rec =
                json!({"change": "submit", "actor": actor, "agent_id": id, "previous_status": previous, "agent": summary, "directory_check": check});
            if let Err(e) = audit(&s, audit_rec.as_object().cloned().unwrap_or_default()) {
                return e.into_response();
            }
            (StatusCode::CREATED, Json(json!({"agent": summary, "directory_check": check}))).into_response()
        }
        Err(e) => ApiError(StatusCode::UNPROCESSABLE_ENTITY, e).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusChange {
    status: Status,
    #[serde(default)]
    note: Option<String>,
}

async fn set_agent_status(State(s): State<Shared>, headers: HeaderMap, UrlPath(id): UrlPath<String>, body: Bytes) -> Response {
    let actor = require!(s, headers, Scope::Admin);
    let change: StatusChange = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return bad_request(format!("expected {{\"status\": \"active|revoked|pending\", \"note\": ...}}: {e}")).into_response(),
    };
    let previous = s.registry.snapshot().statuses(Some(&id), None, None).0;
    match s.registry.set_status(&id, change.status, change.note.clone()) {
        Ok(summary) => {
            let audit_rec = json!({
                "change": "status", "actor": actor, "agent_id": id, "new_status": change.status.as_str(),
                "previous_statuses": previous, "note": change.note, "agent": summary,
            });
            if let Err(e) = audit(&s, audit_rec.as_object().cloned().unwrap_or_default()) {
                return e.into_response();
            }
            Json(json!({"agent": summary})).into_response()
        }
        Err(e) if e.starts_with("no agent") => ApiError(StatusCode::NOT_FOUND, e).into_response(),
        Err(e) => ApiError(StatusCode::UNPROCESSABLE_ENTITY, e).into_response(),
    }
}

async fn export_registry(State(s): State<Shared>, headers: HeaderMap) -> Response {
    require!(s, headers, Scope::Admin);
    ([("content-type", "text/plain; charset=utf-8")], s.registry.snapshot().export_text()).into_response()
}

async fn evidence_head(State(s): State<Shared>, headers: HeaderMap) -> Response {
    require!(s, headers, Scope::Admin);
    let head = s.evidence.lock().unwrap().head();
    Json(head).into_response()
}

/// Serve until Ctrl-C.
pub async fn serve(listener: tokio::net::TcpListener, state: Shared) -> std::io::Result<()> {
    axum::serve(listener, router(state).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}
