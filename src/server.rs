//! HTTP API.
//!
//! Public (the audience is any agent or browser):
//!   GET  /health
//!   POST /verify          verify THIS request as received (agent self-check)
//!   POST /api/orders      demo protected endpoint (action create_order)
//!   GET  /api/catalog     demo protected endpoint (action read_catalog)
//!
//! Authenticated with an API key (see `auth`):
//!   POST /v1/decisions                     decide on a forwarded request   [decide]
//!   GET  /stats                            counters since startup           [admin]
//!   GET  /v1/registry/agents               list registered agents           [admin]
//!   POST /v1/registry/agents               submit an agent                  [admin]
//!   GET  /v1/registry/agents/{id}          one agent                        [admin]
//!   POST /v1/registry/agents/{id}/status   approve / revoke                 [admin]
//!   GET  /v1/registry.txt                  export (draft registry format)   [admin]
//!   GET  /v1/evidence/head                 signed chain head to anchor      [admin]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as UrlPath, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand_core::RngCore;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::auth::{ApiKeys, AuthError, Scope};
use crate::classify::{classify, ClassifyInput, EdgeSignals, HumanProof};
use crate::config::{Mode, PolicyConfig};
use crate::directory::{DirectoryCache, Resolution};
use crate::evidence::EvidenceLog;
use crate::httpsig::{normalize_authority, RequestParts};
use crate::jwk::parse_jwks;
use crate::net::{FetchLimits, SafeHttpsTransport, Transport};
use crate::policy::PolicyEngine;
use crate::privacypass::{parse_authorization, Issuer, PrivacyPass};
use crate::registry::{AgentCard, AgentRecord, Registry, Status};
use crate::state::{NonceOutcome, NonceStore};
use crate::verifier::{SigState, Verifier, VerifierSettings};

pub const MAX_BODY_BYTES: usize = 1 << 20;

pub struct ServerConfig {
    pub policy: PolicyConfig,
    pub registry_dir: PathBuf,
    pub registry_state: Option<PathBuf>,
    pub evidence: EvidenceLog,
    pub api_keys: ApiKeys,
    pub insecure_no_auth: bool,
    pub alert_webhook: Option<String>,
    /// Override the outbound transport (tests).
    pub transport: Option<Arc<dyn Transport>>,
}

pub struct AppState {
    pub policy: PolicyEngine,
    pub verifier: Verifier,
    pub registry: Arc<Registry>,
    pub directories: Arc<DirectoryCache>,
    pub nonces: Arc<NonceStore>,
    pub privacy_pass: Option<PrivacyPass>,
    pub evidence: Mutex<EvidenceLog>,
    pub stats: Mutex<BTreeMap<String, u64>>,
    pub auth: ApiKeys,
    pub insecure_no_auth: bool,
    pub alert: Option<(reqwest::Client, String)>,
}

type Shared = Arc<AppState>;

pub fn build_state(cfg: ServerConfig) -> Result<(Shared, Vec<String>), String> {
    cfg.policy.validate()?;
    let (registry, mut warnings) = Registry::load(&cfg.registry_dir, cfg.registry_state.as_deref())?;
    let registry = Arc::new(registry);
    let transport: Arc<dyn Transport> = match cfg.transport {
        Some(t) => t,
        None => Arc::new(SafeHttpsTransport::new(FetchLimits::default())?),
    };
    let directories = Arc::new(DirectoryCache::new(transport, 8, 10_000));
    let nonces = Arc::new(NonceStore::new(1_000_000));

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

    let verifier =
        Verifier { settings: VerifierSettings::from_policy(&cfg.policy), registry: registry.clone(), directories: directories.clone(), nonces: nonces.clone() };
    let state = AppState {
        policy: PolicyEngine::new(cfg.policy),
        verifier,
        registry,
        directories,
        nonces,
        privacy_pass,
        evidence: Mutex::new(cfg.evidence),
        stats: Mutex::new(BTreeMap::new()),
        auth: cfg.api_keys,
        insecure_no_auth: cfg.insecure_no_auth,
        alert,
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

/// `Some(response)` when the caller may not proceed.
fn auth_denial(state: &AppState, headers: &HeaderMap, scope: Scope) -> Option<Response> {
    if state.insecure_no_auth {
        return None;
    }
    let value = headers.get("authorization").and_then(|v| v.to_str().ok());
    match state.auth.check(value, scope) {
        Ok(_) => None,
        Err(AuthError::Unauthenticated) => {
            let mut r = ApiError(StatusCode::UNAUTHORIZED, "missing or unknown API key".into()).into_response();
            r.headers_mut().insert("www-authenticate", HeaderValue::from_static("Bearer realm=\"palisign\""));
            Some(r)
        }
        Err(AuthError::Forbidden) => Some(ApiError(StatusCode::FORBIDDEN, "API key lacks the required scope".into()).into_response()),
    }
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

pub struct Challenges {
    pub accept_signature: Option<String>,
    pub www_authenticate: Option<String>,
}

fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

fn human_proof(state: &AppState, req: &RequestParts, now: i64) -> HumanProof {
    let Some(auth) = req.header("authorization") else { return HumanProof::Absent };
    let Some(token) = parse_authorization(&auth) else { return HumanProof::Absent };
    let Some(pp) = &state.privacy_pass else { return HumanProof::Invalid("this origin does not accept Privacy Pass tokens".into()) };
    match pp.redeem(&token, now) {
        Err(e) => HumanProof::Invalid(e),
        Ok(r) => {
            let ttl = Duration::from_secs(pp.window_secs * 2 + 60);
            match state.nonces.check_and_record(&format!("pp:{}", hex::encode(r.nonce)), ttl) {
                NonceOutcome::Fresh => HumanProof::Valid { issuer: r.issuer },
                NonceOutcome::Replayed => HumanProof::Invalid("token was already redeemed".into()),
                NonceOutcome::Unavailable => HumanProof::Invalid("double-spend store is full".into()),
            }
        }
    }
}

fn accept_signature(sensitive: bool, has_body: bool) -> String {
    let digest = if sensitive && has_body { " \"content-digest\"" } else { "" };
    format!("sig1=(\"@method\" \"@authority\" \"@path\" \"@query\" \"signature-agent\";key=\"sig1\"{digest});created;expires;nonce;tag=\"web-bot-auth\"")
}

pub async fn decide(state: &AppState, input: DecisionInput) -> Result<(Value, Challenges), ApiError> {
    let now = now_unix();
    let amount = match input.amount {
        Some(a) => a,
        None => serde_json::from_slice::<Value>(&input.body).ok().and_then(|v| v.get("amount_usd").and_then(Value::as_f64)).unwrap_or(0.0),
    };
    if !amount.is_finite() || amount < 0.0 {
        return Err(bad_request("amount_usd must be a finite, non-negative number"));
    }
    let cfg = &state.policy.cfg;
    let sensitive = cfg.is_sensitive(&input.action);

    let verification = state.verifier.verify(&input.req, &input.body, sensitive, now).await;
    let human = human_proof(state, &input.req, now);
    let snapshot = state.registry.snapshot();
    let classification = classify(&ClassifyInput {
        req: &input.req,
        verification: &verification,
        client_ip: input.client_ip,
        edge: input.edge.as_ref(),
        human: &human,
        snapshot: &snapshot,
    });
    let eval = state.policy.evaluate(&verification, &classification, &input.action, amount, input.client_ip);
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
        "policy": {"checks": eval.checks, "rate_key": eval.identity_key},
        "reasons": eval.reasons,
    });

    let record: Map<String, Value> = verdict.as_object().cloned().unwrap_or_default();
    let appended = state.evidence.lock().unwrap().append(record);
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

    match (enforced, eval.reservation) {
        ("deny", Some(r)) => state.policy.ledger.release(r),
        ("allow", None) if amount > 0.0 && eval.identity_key.starts_with("agent:") => state.policy.ledger.add(&eval.identity_key, amount),
        _ => {}
    }

    {
        let mut stats = state.stats.lock().unwrap();
        for key in [
            format!("decision:{enforced}"),
            format!("policy_decision:{}", eval.decision),
            format!("signature:{}", verification.state.as_str()),
            format!("tier:{}", eval.tier),
            format!("client:{}", classification.class),
            format!("client_kind:{}", classification.kind),
        ] {
            *stats.entry(key).or_insert(0) += 1;
        }
    }

    let mut challenges = Challenges { accept_signature: None, www_authenticate: None };
    if enforced == "deny" {
        if verification.state != SigState::Valid {
            challenges.accept_signature = Some(accept_signature(sensitive, !input.body.is_empty()));
        }
        if !classification.is_bot() {
            challenges.www_authenticate = state.privacy_pass.as_ref().and_then(|pp| pp.www_authenticate(now));
        }
        verdict["challenges"] = json!({"accept_signature": challenges.accept_signature, "www_authenticate": challenges.www_authenticate});
        if let Some((client, url)) = &state.alert {
            let (client, url, body) = (client.clone(), url.clone(), verdict.clone());
            tokio::spawn(async move {
                let _ = client.post(url).json(&body).send().await; // best effort; never blocks the data path
            });
        }
    }
    Ok((verdict, challenges))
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

async fn direct(
    state: &AppState,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    peer: SocketAddr,
    body: Bytes,
    action: &str,
) -> Result<(Value, Challenges), ApiError> {
    let req = direct_parts(state, &method, &uri, &headers);
    decide(state, DecisionInput { req, body: body.to_vec(), action: action.to_string(), amount: None, client_ip: Some(peer.ip()), edge: None }).await
}

fn protected_response(ok: StatusCode, verdict: Value, ch: Challenges) -> Response {
    if verdict["decision"] == "allow" {
        return (ok, Json(verdict)).into_response();
    }
    let status = if ch.www_authenticate.is_some() { StatusCode::UNAUTHORIZED } else { StatusCode::FORBIDDEN };
    let mut r = (status, Json(verdict)).into_response();
    if let Some(v) = ch.accept_signature.and_then(|v| HeaderValue::from_str(&v).ok()) {
        r.headers_mut().insert("accept-signature", v);
    }
    if let Some(v) = ch.www_authenticate.and_then(|v| HeaderValue::from_str(&v).ok()) {
        r.headers_mut().insert("www-authenticate", v);
    }
    r
}

// ------------------------------------------------------------- handlers

async fn health(State(state): State<Shared>) -> Json<Value> {
    Json(json!({"status": "ok", "version": env!("CARGO_PKG_VERSION"), "mode": state.policy.cfg.mode.as_str()}))
}

async fn verify_endpoint(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match direct(&s, method, uri, headers, peer, body, "verify").await {
        Ok((v, _)) => Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn orders(State(s): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    match direct(&s, method, uri, headers, peer, body, "create_order").await {
        Ok((v, ch)) => protected_response(StatusCode::CREATED, v, ch),
        Err(e) => e.into_response(),
    }
}

async fn catalog(State(s): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    match direct(&s, method, uri, headers, peer, body, "read_catalog").await {
        Ok((v, ch)) => protected_response(StatusCode::OK, v, ch),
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
    if let Some(r) = auth_denial(&s, &headers, Scope::Decide) {
        return r;
    }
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
    let input = DecisionInput { req, body: inner_body, action: env.action, amount: env.amount_usd, client_ip: env.client_ip, edge: env.edge };
    match decide(&s, input).await {
        Ok((v, _)) => Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn stats(State(s): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(r) = auth_denial(&s, &headers, Scope::Admin) {
        return r;
    }
    let counters = s.stats.lock().unwrap().clone();
    Json(json!({"since_startup": counters, "nonces_tracked": s.nonces.len()})).into_response()
}

async fn list_agents(State(s): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(r) = auth_denial(&s, &headers, Scope::Admin) {
        return r;
    }
    Json(json!({"agents": s.registry.snapshot().list()})).into_response()
}

async fn get_agent(State(s): State<Shared>, headers: HeaderMap, UrlPath(id): UrlPath<String>) -> Response {
    if let Some(r) = auth_denial(&s, &headers, Scope::Admin) {
        return r;
    }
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
    /// Default `pending`: listed for review, not yet trusted.
    #[serde(default)]
    status: Option<Status>,
    #[serde(default)]
    note: Option<String>,
}

/// Cloudflare-style submission: the operator names its key directory; we
/// fetch it now, check the keys, and list the agent as pending review.
async fn submit_agent(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = auth_denial(&s, &headers, Scope::Admin) {
        return r;
    }
    let sub: Submission = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return bad_request(format!("bad submission: {e}")).into_response(),
    };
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
                check = json!({"directory": dir.identifier, "key_thumbprints": usable, "skipped": dir.skipped});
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
        note: sub.note,
        updated_at: None,
    };
    match s.registry.upsert_local(record) {
        Ok(summary) => (StatusCode::CREATED, Json(json!({"agent": summary, "directory_check": check}))).into_response(),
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
    if let Some(r) = auth_denial(&s, &headers, Scope::Admin) {
        return r;
    }
    let change: StatusChange = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return bad_request(format!("expected {{\"status\": \"active|revoked|pending\", \"note\": ...}}: {e}")).into_response(),
    };
    match s.registry.set_status(&id, change.status, change.note) {
        Ok(summary) => Json(json!({"agent": summary})).into_response(),
        Err(e) if e.starts_with("no agent") => ApiError(StatusCode::NOT_FOUND, e).into_response(),
        Err(e) => ApiError(StatusCode::UNPROCESSABLE_ENTITY, e).into_response(),
    }
}

async fn export_registry(State(s): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(r) = auth_denial(&s, &headers, Scope::Admin) {
        return r;
    }
    ([("content-type", "text/plain; charset=utf-8")], s.registry.snapshot().export_text()).into_response()
}

async fn evidence_head(State(s): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(r) = auth_denial(&s, &headers, Scope::Admin) {
        return r;
    }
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
