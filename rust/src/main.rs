//! Palisign verification core (Rust).
//!
//! Drop-in replacement for the Python server's data path: same endpoints,
//! same verdict JSON, same policy YAML and registry files. Exists because a
//! verdict sits in front of every protected request, so it must be cheap.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Json;
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_CLOCK_SKEW_SECS: i64 = 300;
const NONCE_TTL: Duration = Duration::from_secs(600);
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ---------------------------------------------------------------- config

#[derive(Deserialize)]
struct PolicyConfig {
    #[serde(default = "default_enforce")]
    mode: String,
    #[serde(default)]
    defaults: Defaults,
    #[serde(default)]
    operators: HashMap<String, Rule>,
    #[serde(default)]
    agents: HashMap<String, Rule>,
}

fn default_enforce() -> String {
    "enforce".into()
}

#[derive(Deserialize, Default)]
struct Defaults {
    #[serde(default = "one")]
    min_registries: u32,
    #[serde(default = "sixty")]
    rate_limit_per_minute: u32,
    #[serde(default)]
    read_only_actions: Vec<String>,
    #[serde(default = "deny")]
    unsigned_agents: String,
    #[serde(default = "read_only")]
    verified_unknown_agents: String,
}

fn one() -> u32 { 1 }
fn sixty() -> u32 { 60 }
fn deny() -> String { "deny".into() }
fn read_only() -> String { "read_only".into() }

#[derive(Deserialize, Clone, Default)]
struct Rule {
    #[serde(default)]
    allow_actions: Vec<String>,
    #[serde(default)]
    max_order_usd: f64,
    daily_cap_usd: Option<f64>,
    rate_limit_per_minute: Option<u32>,
}

#[derive(Deserialize, Clone)]
struct RegistryEntry {
    public_key: Option<String>,
    #[serde(default)]
    public_keys: Vec<String>,
    operator: Option<String>,
    status: String,
}

impl RegistryEntry {
    fn candidate_keys(&self) -> Vec<String> {
        if !self.public_keys.is_empty() {
            self.public_keys.clone()
        } else {
            self.public_key.iter().cloned().collect()
        }
    }
}

// ---------------------------------------------------------------- state

struct Evidence {
    path: PathBuf,
    prev_hash: String,
}

impl Evidence {
    fn open(path: PathBuf) -> Self {
        let prev_hash = fs::read_to_string(&path)
            .ok()
            .and_then(|text| {
                text.lines().last().and_then(|line| {
                    serde_json::from_str::<Value>(line)
                        .ok()
                        .and_then(|v| v["hash"].as_str().map(String::from))
                })
            })
            .unwrap_or_else(|| GENESIS.into());
        Evidence { path, prev_hash }
    }

    fn append(&mut self, mut record: BTreeMap<String, Value>) -> String {
        record.insert("timestamp".into(), json!(chrono::Utc::now().to_rfc3339()));
        record.insert("prev_hash".into(), json!(self.prev_hash));
        let material = serde_json::to_string(&record).expect("serializable record");
        let hash = hex::encode(Sha256::digest(material.as_bytes()));
        record.insert("hash".into(), json!(hash));
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(file, "{}", serde_json::to_string(&record).unwrap());
        }
        self.prev_hash = hash.clone();
        hash
    }
}

struct AppState {
    policy: PolicyConfig,
    registries: BTreeMap<String, HashMap<String, RegistryEntry>>,
    nonces: Mutex<HashMap<String, Instant>>,
    rates: Mutex<HashMap<String, VecDeque<Instant>>>,
    spend: Mutex<HashMap<(String, String), f64>>,
    evidence: Mutex<Evidence>,
    stats: Mutex<HashMap<String, u64>>,
}

type Shared = std::sync::Arc<AppState>;

// ---------------------------------------------------------------- verifier

struct Verification {
    agent_id: Option<String>,
    operator: Option<String>,
    signature: &'static str,
    registries: BTreeMap<String, String>,
    revoked_anywhere: bool,
}

fn canonical_string(method: &str, path: &str, body: &[u8], created: i64, nonce: &str, agent: &str) -> Vec<u8> {
    let digest = hex::encode(Sha256::digest(body));
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_uppercase(), path, digest, created, nonce, agent
    )
    .into_bytes()
}

fn header(headers: &HashMap<String, String>, name: &str) -> Option<String> {
    headers.get(name).cloned()
}

fn verify_request(
    state: &AppState,
    method: &str,
    path: &str,
    body: &[u8],
    headers: &HashMap<String, String>,
) -> Verification {
    let mut result = Verification {
        agent_id: None,
        operator: None,
        signature: "missing",
        registries: BTreeMap::new(),
        revoked_anywhere: false,
    };

    let agent_id = match header(headers, "signature-agent") {
        Some(a) => a,
        None => return result,
    };
    result.agent_id = Some(agent_id.clone());

    let mut active_entry: Option<&RegistryEntry> = None;
    for (name, registry) in &state.registries {
        let status = registry
            .get(&agent_id)
            .map(|e| e.status.clone())
            .unwrap_or_else(|| "unknown".into());
        if status == "revoked" {
            result.revoked_anywhere = true;
        }
        if status == "active" && active_entry.is_none() {
            active_entry = registry.get(&agent_id);
        }
        result.registries.insert(name.clone(), status);
    }
    if let Some(entry) = active_entry {
        result.operator = entry.operator.clone();
    }

    let (sig_b64, created_raw) = match (header(headers, "signature"), header(headers, "signature-created")) {
        (Some(s), Some(c)) => (s, c),
        _ => return result,
    };
    let nonce = header(headers, "signature-nonce").unwrap_or_default();

    let created: i64 = match created_raw.parse() {
        Ok(c) => c,
        Err(_) => {
            result.signature = "invalid";
            return result;
        }
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    if (now - created).abs() > MAX_CLOCK_SKEW_SECS {
        result.signature = "expired";
        return result;
    }

    let entry = match active_entry {
        Some(e) => e,
        None => {
            result.signature = "unverifiable";
            return result;
        }
    };

    let message = canonical_string(method, path, body, created, &nonce, &agent_id);
    let sig_bytes = match B64.decode(&sig_b64) {
        Ok(b) => b,
        Err(_) => {
            result.signature = "invalid";
            return result;
        }
    };
    let signature = match Signature::from_slice(&sig_bytes) {
        Ok(s) => s,
        Err(_) => {
            result.signature = "invalid";
            return result;
        }
    };

    let mut verified = false;
    for key_b64 in entry.candidate_keys() {
        if let Ok(key_bytes) = B64.decode(&key_b64) {
            if let Ok(arr) = <[u8; 32]>::try_from(key_bytes.as_slice()) {
                if let Ok(vk) = VerifyingKey::from_bytes(&arr) {
                    if vk.verify(&message, &signature).is_ok() {
                        verified = true;
                        break;
                    }
                }
            }
        }
    }
    if !verified {
        result.signature = "invalid";
        return result;
    }

    // replay protection: a valid signature may only be presented once
    if !nonce.is_empty() {
        let mut nonces = state.nonces.lock().unwrap();
        let now = Instant::now();
        if nonces.len() > 10_000 {
            nonces.retain(|_, t| now.duration_since(*t) < NONCE_TTL);
        }
        if let Some(seen) = nonces.get(&nonce) {
            if now.duration_since(*seen) < NONCE_TTL {
                result.signature = "replayed";
                return result;
            }
        }
        nonces.insert(nonce, now);
    }

    result.signature = "valid";
    result
}

// ---------------------------------------------------------------- policy

fn resolve_rule<'a>(state: &'a AppState, v: &Verification) -> (&'static str, Option<Rule>) {
    let d = &state.policy.defaults;
    let signature_ok = v.signature == "valid";
    let agent_id = v.agent_id.clone().unwrap_or_default();
    let operator = v.operator.clone().unwrap_or_default();

    if signature_ok {
        if let Some(rule) = state.policy.agents.get(&agent_id) {
            return ("agent-rule", Some(rule.clone()));
        }
        if let Some(rule) = state.policy.operators.get(&operator) {
            return ("operator-rule", Some(rule.clone()));
        }
        if d.verified_unknown_agents == "read_only" {
            return (
                "verified-default",
                Some(Rule { allow_actions: d.read_only_actions.clone(), ..Default::default() }),
            );
        }
        return ("verified-default", None);
    }

    if v.signature == "missing" && !v.revoked_anywhere && d.unsigned_agents == "read_only" {
        return (
            "unsigned-default",
            Some(Rule { allow_actions: d.read_only_actions.clone(), ..Default::default() }),
        );
    }
    ("unsigned-default", None)
}

struct Decision {
    decision: &'static str,
    tier: &'static str,
    checks: Vec<Value>,
    reasons: Vec<String>,
}

fn evaluate(state: &AppState, v: &Verification, action: &str, amount: f64) -> Decision {
    let d = &state.policy.defaults;
    let mut checks: Vec<Value> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    let mut check = |name: &str, passed: bool, detail: String| {
        if !passed {
            reasons.push(detail.clone());
        }
        checks.push(json!({"check": name, "passed": passed, "detail": detail}));
    };

    let (tier, rule) = resolve_rule(state, v);
    let agent_key = v.agent_id.clone().unwrap_or_else(|| "anonymous".into());

    // rate limiting applies to everyone
    let limit = rule
        .as_ref()
        .and_then(|r| r.rate_limit_per_minute)
        .unwrap_or(d.rate_limit_per_minute);
    let hits = {
        let mut rates = state.rates.lock().unwrap();
        let window = rates.entry(agent_key.clone()).or_default();
        let now = Instant::now();
        while window.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60)) {
            window.pop_front();
        }
        window.push_back(now);
        window.len()
    };
    check("rate_limit", hits as u32 <= limit, format!("{hits} requests in window (limit {limit}/min)"));

    check(
        "not_revoked",
        !v.revoked_anywhere,
        if v.revoked_anywhere { "revoked in at least one registry".into() } else { "no revocations found".into() },
    );
    check(
        "not_replayed",
        v.signature != "replayed",
        if v.signature == "replayed" {
            "signature nonce was already used (replay attack)".into()
        } else {
            "nonce is fresh".into()
        },
    );
    check(
        "trust_tier",
        rule.is_some(),
        if rule.is_some() {
            format!("resolved to tier '{tier}'")
        } else {
            format!("resolved to tier '{tier}' with no permissions (signature is {})", v.signature)
        },
    );

    if let Some(rule) = rule {
        if v.signature == "valid" {
            let recognized = v.registries.values().filter(|s| *s == "active").count() as u32;
            check(
                "registry_coverage",
                recognized >= d.min_registries,
                format!("active in {recognized} registries (minimum {})", d.min_registries),
            );
        }
        check(
            "action_allowed",
            rule.allow_actions.iter().any(|a| a == action),
            format!("action '{action}' vs allowed {:?}", rule.allow_actions),
        );
        check(
            "within_order_cap",
            amount <= rule.max_order_usd,
            format!("amount ${amount:.2} vs per-order cap ${:.2}", rule.max_order_usd),
        );
        if let Some(daily_cap) = rule.daily_cap_usd {
            if amount > 0.0 {
                let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
                let spent = *state
                    .spend
                    .lock()
                    .unwrap()
                    .get(&(agent_key.clone(), today))
                    .unwrap_or(&0.0);
                check(
                    "within_daily_cap",
                    spent + amount <= daily_cap,
                    format!("${spent:.2} spent today + ${amount:.2} vs daily cap ${daily_cap:.2}"),
                );
            }
        }
    }

    let decision = if checks.iter().all(|c| c["passed"].as_bool().unwrap_or(false)) {
        "allow"
    } else {
        "deny"
    };
    Decision { decision, tier, checks, reasons }
}

// ---------------------------------------------------------------- pipeline

fn decide(
    state: &AppState,
    method: &str,
    path: &str,
    body: &[u8],
    headers: &HashMap<String, String>,
    action: &str,
    amount: Option<f64>,
) -> Value {
    let amount = amount.unwrap_or_else(|| {
        serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("amount_usd").and_then(Value::as_f64))
            .unwrap_or(0.0)
    });

    let verification = verify_request(state, method, path, body, headers);
    let decision = evaluate(state, &verification, action, amount);
    let enforced = if state.policy.mode == "enforce" { decision.decision } else { "allow" };

    let mut verdict = json!({
        "decision": enforced,
        "policy_decision": decision.decision,
        "mode": state.policy.mode,
        "tier": decision.tier,
        "action": action,
        "amount_usd": amount,
        "agent": {"id": verification.agent_id, "operator": verification.operator},
        "verification": {"signature": verification.signature, "registries": verification.registries},
        "policy": {"checks": decision.checks},
        "reasons": decision.reasons,
    });

    let record: BTreeMap<String, Value> =
        serde_json::from_value(verdict.clone()).expect("verdict is an object");
    let evidence_id = state.evidence.lock().unwrap().append(record);
    verdict["evidence_id"] = json!(evidence_id);

    if enforced == "allow" && amount > 0.0 {
        if let Some(agent) = &verification.agent_id {
            let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
            *state.spend.lock().unwrap().entry((agent.clone(), today)).or_insert(0.0) += amount;
        }
    }

    {
        let mut stats = state.stats.lock().unwrap();
        for key in [
            format!("decision:{enforced}"),
            format!("policy_decision:{}", decision.decision),
            format!("signature:{}", verification.signature),
            format!("tier:{}", decision.tier),
        ] {
            *stats.entry(key).or_insert(0) += 1;
        }
    }

    verdict
}

fn lower_headers(headers: &HeaderMap) -> HashMap<String, String> {
    headers
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_lowercase(), v.to_string())))
        .collect()
}

// ---------------------------------------------------------------- handlers

async fn direct(state: Shared, request: Request, action: &str) -> Value {
    let method = request.method().as_str().to_string();
    let path = request.uri().path().to_string();
    let headers = lower_headers(request.headers());
    let body = to_bytes(request.into_body(), 1 << 20).await.unwrap_or_default();
    decide(&state, &method, &path, &body, &headers, action, None)
}

async fn health(State(state): State<Shared>) -> Json<Value> {
    Json(json!({"status": "ok", "version": env!("CARGO_PKG_VERSION"), "mode": state.policy.mode, "core": "rust"}))
}

async fn stats(State(state): State<Shared>) -> Json<Value> {
    Json(json!({"since_startup": *state.stats.lock().unwrap()}))
}

async fn verify_endpoint(State(state): State<Shared>, request: Request) -> Json<Value> {
    Json(direct(state, request, "verify").await)
}

async fn orders(State(state): State<Shared>, request: Request) -> (StatusCode, Json<Value>) {
    let verdict = direct(state, request, "create_order").await;
    let status = if verdict["decision"] == "allow" { StatusCode::CREATED } else { StatusCode::FORBIDDEN };
    (status, Json(verdict))
}

async fn catalog(State(state): State<Shared>, request: Request) -> (StatusCode, Json<Value>) {
    let verdict = direct(state, request, "read_catalog").await;
    let status = if verdict["decision"] == "allow" { StatusCode::OK } else { StatusCode::FORBIDDEN };
    (status, Json(verdict))
}

async fn decisions(State(state): State<Shared>, request: Request) -> (StatusCode, Json<Value>) {
    let body = to_bytes(request.into_body(), 1 << 20).await.unwrap_or_default();
    let envelope: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "envelope must include method, path; optional headers, body_b64, action, amount_usd"})),
            )
        }
    };
    let (method, path) = match (envelope["method"].as_str(), envelope["path"].as_str()) {
        (Some(m), Some(p)) => (m.to_string(), p.to_string()),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "envelope must include method, path; optional headers, body_b64, action, amount_usd"})),
            )
        }
    };
    let inner_body = envelope["body_b64"]
        .as_str()
        .and_then(|b| B64.decode(b).ok())
        .unwrap_or_default();
    let headers: HashMap<String, String> = envelope["headers"]
        .as_object()
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.to_lowercase(), v.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let action = envelope["action"].as_str().unwrap_or("verify").to_string();
    let amount = envelope["amount_usd"].as_f64();
    (
        StatusCode::OK,
        Json(decide(&state, &method, &path, &inner_body, &headers, &action, amount)),
    )
}

// ---------------------------------------------------------------- main

fn env_path(var: &str, default: &str) -> PathBuf {
    PathBuf::from(std::env::var(var).unwrap_or_else(|_| default.to_string()))
}

#[tokio::main]
async fn main() {
    let policy_path = env_path("PALISIGN_POLICY", "policies/default.yaml");
    let registry_dir = env_path("PALISIGN_REGISTRY_DIR", "registries");
    let evidence_path = env_path("PALISIGN_EVIDENCE_LOG", "evidence.log");
    let port: u16 = std::env::var("PALISIGN_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8400);

    let policy: PolicyConfig =
        serde_yaml::from_str(&fs::read_to_string(&policy_path).expect("policy file readable"))
            .expect("policy file parses");

    let mut registries = BTreeMap::new();
    let mut paths: Vec<_> = fs::read_dir(&registry_dir)
        .expect("registry dir readable")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    for path in paths {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let entries: HashMap<String, RegistryEntry> =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).expect("registry parses");
        registries.insert(name, entries);
    }

    let state = std::sync::Arc::new(AppState {
        policy,
        registries,
        nonces: Mutex::new(HashMap::new()),
        rates: Mutex::new(HashMap::new()),
        spend: Mutex::new(HashMap::new()),
        evidence: Mutex::new(Evidence::open(evidence_path)),
        stats: Mutex::new(HashMap::new()),
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/stats", get(stats))
        .route("/verify", post(verify_endpoint))
        .route("/v1/decisions", post(decisions))
        .route("/api/orders", post(orders))
        .route("/api/catalog", get(catalog))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.expect("bind");
    println!("palisign-core (rust) listening on :{port}");
    axum::serve(listener, app).await.expect("serve");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_matches_python_layout() {
        let c = canonical_string("post", "/x", b"{}", 1234, "n1", "bot");
        let text = String::from_utf8(c).unwrap();
        let parts: Vec<&str> = text.split('\n').collect();
        assert_eq!(parts.len(), 6);
        assert_eq!(parts[0], "POST");
        assert_eq!(parts[3], "1234");
        assert_eq!(parts[2], hex::encode(Sha256::digest(b"{}")));
    }

    #[test]
    fn evidence_chain_links() {
        let dir = std::env::temp_dir().join(format!("palisign-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("evidence.log");
        let _ = fs::remove_file(&path);
        let mut ev = Evidence::open(path.clone());
        let h1 = ev.append(BTreeMap::from([("decision".into(), json!("allow"))]));
        let h2 = ev.append(BTreeMap::from([("decision".into(), json!("deny"))]));
        assert_ne!(h1, h2);
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<Value> =
            text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines[0]["prev_hash"], json!(GENESIS));
        assert_eq!(lines[1]["prev_hash"], lines[0]["hash"]);
    }
}
