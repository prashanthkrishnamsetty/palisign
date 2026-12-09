//! End-to-end tests against a real server on a loopback port.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use url::Url;

use palisign::auth::{self, ApiKeys};
use palisign::config::PolicyConfig;
use palisign::demo::{sign_as, Coverage, SignOptions};
use palisign::directory::DIRECTORY_MEDIA_TYPE;
use palisign::evidence::{self, EvidenceLog};
use palisign::httpsig::{Component, RequestParts, SignSpec};
use palisign::jwk::Ed25519Jwk;
use palisign::net::{BoxFuture, HttpResponse, Transport};
use palisign::server::{self, ServerConfig};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};

struct FakeDirectories(HashMap<String, Value>);

impl Transport for FakeDirectories {
    fn get<'a>(&'a self, url: &'a Url, _accept: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
        let found = self.0.get(url.as_str()).cloned();
        Box::pin(async move {
            match found {
                Some(body) => Ok(HttpResponse {
                    status: 200,
                    content_type: Some(DIRECTORY_MEDIA_TYPE.into()),
                    cache_control: Some("max-age=300".into()),
                    body: serde_json::to_vec(&body).unwrap(),
                }),
                None => Err("connection refused".into()),
            }
        })
    }
}

struct Agent {
    url: String,
    key: SigningKey,
}

impl Agent {
    fn new(name: &str) -> Self {
        Agent {
            url: format!("https://{name}.test-agents.example/.well-known/http-message-signatures-directory"),
            key: SigningKey::generate(&mut rand_core::OsRng),
        }
    }
    fn jwks(&self) -> Value {
        json!({"keys": [Ed25519Jwk::from_verifying_key(self.key.verifying_key()).to_json()]})
    }
    fn thumbprint(&self) -> String {
        Ed25519Jwk::from_verifying_key(self.key.verifying_key()).thumbprint
    }
}

/// An agent whose directory serves the RFC 9421 example key, whose private
/// half is printed in the RFC.
fn rfc_test_agent() -> Agent {
    let d = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU").unwrap();
    Agent {
        url: "https://copycat.test-agents.example/.well-known/http-message-signatures-directory".into(),
        key: SigningKey::from_bytes(&d.try_into().unwrap()),
    }
}

struct Harness {
    base: String,
    admin: String,
    decide: String,
    shop: Agent,
    tap: Agent,
    unlisted: Agent,
    http: reqwest::Client,
    dir: tempfile::TempDir,
}

const POLICY: &str = r#"
mode: enforce
origins: [ORIGIN]
defaults:
  rate_limit_per_minute: 20
  read_only_actions: [read_catalog, verify]
  unsigned_agents: deny
  unclassified: read_only
  attested_humans:
    allow_actions: [read_catalog, create_order]
    max_order_usd: 100
humans:
  privacy_pass:
    issuers:
      - name: issuer.test
        token_key: ISSUER_KEY
agents:
  shopbot:
    allow_actions: [create_order, read_catalog]
    max_order_usd: 500
    daily_cap_usd: 800
"#;

async fn start() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let shop = Agent::new("shopbot");
    let tap = Agent::new("tapbot");
    let unlisted = Agent::new("unlisted");
    let reg = dir.path().join("registries");
    std::fs::create_dir(&reg).unwrap();
    std::fs::write(
        reg.join("webbotauth.json"),
        json!({"agents": [{"id": "shopbot", "status": "active", "operator": "acme", "signature_agent": shop.url, "jwks": shop.jwks()}]}).to_string(),
    )
    .unwrap();
    std::fs::write(
        reg.join("visa-tap.json"),
        json!({"accepted_tags": ["agent-browser-auth", "agent-payer-auth"], "agents": [{"id": "tapbot", "status": "active", "jwks": tap.jwks()}]}).to_string(),
    )
    .unwrap();

    // Privacy Pass issuer for the human-attestation tests
    let issuer_sk = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap();
    std::fs::write(dir.path().join("issuer.key"), B64.encode(issuer_sk.to_pkcs8_der().unwrap().as_bytes())).unwrap();
    let issuer_pub = base64::engine::general_purpose::URL_SAFE.encode(issuer_sk.to_public_key().to_public_key_der().unwrap().as_bytes());

    let policy: PolicyConfig = serde_yaml::from_str(&POLICY.replace("ORIGIN", &base).replace("ISSUER_KEY", &issuer_pub)).unwrap();
    let (admin, admin_line) = auth::generate("ops", "admin").unwrap();
    let (decide, decide_line) = auth::generate("backend", "decide").unwrap();
    let (key, _) = evidence::load_or_create_key(&dir.path().join("evidence.key")).unwrap();
    let log = EvidenceLog::open(&dir.path().join("evidence.log"), key).unwrap();
    let directories = FakeDirectories(HashMap::from([
        (unlisted.url.clone(), unlisted.jwks()),
        (rfc_test_agent().url, json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}]})),
    ]));
    let cfg = ServerConfig {
        policy,
        registry_dir: reg,
        registry_state: Some(dir.path().join("state.json")),
        evidence: log,
        api_keys: ApiKeys::parse(&format!("{admin_line}\n{decide_line}\n")).unwrap(),
        insecure_no_auth: false,
        alert_webhook: None,
        transport: Some(Arc::new(directories)),
    };
    let (state, _) = server::build_state(cfg).unwrap();
    tokio::spawn(async move {
        axum::serve(listener, server::router(state).into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    Harness { base, admin, decide, shop, tap, unlisted, http: reqwest::Client::new(), dir }
}

impl Harness {
    fn req(&self, method: &str, path: &str) -> RequestParts {
        RequestParts::from_target_uri(method, &format!("{}{}", self.base, path), vec![("user-agent".into(), "TestAgent/1.0".into())]).unwrap()
    }

    fn order(&self, agent: &Agent, amount: f64, opts: &SignOptions) -> (RequestParts, Vec<u8>) {
        let body = serde_json::to_vec(&json!({"amount_usd": amount})).unwrap();
        let mut r = self.req("POST", "/api/orders");
        sign_as(&agent.key, &agent.url, &mut r, &body, opts).unwrap();
        (r, body)
    }

    async fn send(&self, r: &RequestParts, body: &[u8]) -> (u16, Value) {
        let mut b = self.http.request(r.method.parse().unwrap(), format!("{}{}", self.base, r.request_target()));
        for (k, v) in &r.headers {
            b = b.header(k, v);
        }
        let resp = b.body(body.to_vec()).send().await.unwrap();
        (resp.status().as_u16(), resp.json().await.unwrap_or(Value::Null))
    }

    async fn decide_envelope(&self, env: Value, key: Option<&str>) -> (u16, Value) {
        let mut b = self.http.post(format!("{}/v1/decisions", self.base)).json(&env);
        if let Some(k) = key {
            b = b.bearer_auth(k);
        }
        let resp = b.send().await.unwrap();
        (resp.status().as_u16(), resp.json().await.unwrap_or(Value::Null))
    }

    async fn admin(&self, method: &str, path: &str, body: Option<Value>, key: Option<&str>) -> (u16, Value) {
        let mut b = self.http.request(method.parse().unwrap(), format!("{}{}", self.base, path));
        if let Some(k) = key {
            b = b.bearer_auth(k);
        }
        if let Some(body) = body {
            b = b.json(&body);
        }
        let resp = b.send().await.unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }
}

#[tokio::test]
async fn signed_orders_follow_policy_and_replays_fail() {
    let h = start().await;
    let (r, b) = h.order(&h.shop, 120.0, &SignOptions::default());
    let (status, v) = h.send(&r, &b).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(v["tier"], "agent-rule");
    assert_eq!(v["client"]["kind"], "signed_agent");
    assert_eq!(v["verification"]["binding"], "request");

    let (status, v) = h.send(&r, &b).await;
    assert_eq!(status, 403);
    assert_eq!(v["verification"]["signature"], "replayed");

    let (r, b) = h.order(&h.shop, 900.0, &SignOptions::default());
    assert_eq!(h.send(&r, &b).await.0, 403, "over the per-order cap");
}

#[tokio::test]
async fn gap1_signed_order_without_nonce_is_refused() {
    let h = start().await;
    let (r, b) = h.order(&h.shop, 10.0, &SignOptions { nonce: false, ..Default::default() });
    let (status, v) = h.send(&r, &b).await;
    assert_eq!(status, 403);
    assert_eq!(v["verification"]["signature"], "invalid");
    assert!(v["verification"]["detail"].as_str().unwrap().contains("nonce"));
}

#[tokio::test]
async fn gap2_signature_must_bind_the_request() {
    let h = start().await;
    // authority-only signature, valid per Web Bot Auth, but not for an order
    let (r, b) = h.order(&h.shop, 10.0, &SignOptions { coverage: Coverage::AuthorityOnly, ..Default::default() });
    let (status, v) = h.send(&r, &b).await;
    assert_eq!(status, 403);
    assert!(v["verification"]["detail"].as_str().unwrap().contains("@query"));

    // query added after signing a catalog read
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut r, &[], &SignOptions::default()).unwrap();
    assert_eq!(h.send(&r, &[]).await.0, 200);
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut r, &[], &SignOptions::default()).unwrap();
    r.query = Some("limit=100000".into());
    let (status, v) = h.send(&r, &[]).await;
    assert_eq!(status, 403);
    assert_eq!(v["verification"]["detail"], "signature does not verify");

    // body changed after signing
    let (r, _) = h.order(&h.shop, 10.0, &SignOptions::default());
    let (status, v) = h.send(&r, br#"{"amount_usd": 499}"#).await;
    assert_eq!(status, 403);
    assert!(v["verification"]["detail"].as_str().unwrap().contains("Content-Digest"));
}

#[tokio::test]
async fn gap3_impostors_cannot_exhaust_a_named_agents_rate_limit() {
    let h = start().await;
    for _ in 0..25 {
        let mut r = h.req("GET", "/api/catalog");
        r.set_header("signature-agent", &format!("sig1=\"{}\"", h.shop.url));
        h.send(&r, &[]).await;
    }
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut r, &[], &SignOptions::default()).unwrap();
    let (status, v) = h.send(&r, &[]).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["policy"]["rate_key"], "agent:shopbot");
}

#[tokio::test]
async fn gap4_evidence_head_detects_truncation() {
    let h = start().await;
    for amount in [1.0, 2.0, 3.0] {
        let (r, b) = h.order(&h.shop, amount, &SignOptions::default());
        h.send(&r, &b).await;
    }
    assert_eq!(h.admin("GET", "/v1/evidence/head", None, None).await.0, 401);
    let (status, head) = h.admin("GET", "/v1/evidence/head", None, Some(&h.admin)).await;
    assert_eq!(status, 200);
    let head: evidence::SignedHead = serde_json::from_value(head).unwrap();
    assert_eq!(head.seq, 3);
    evidence::verify_head(&head, None).unwrap();
    let text = std::fs::read_to_string(h.dir.path().join("evidence.log")).unwrap();
    let info = evidence::verify_chain(&text).unwrap();
    evidence::verify_against_head(&info, &head).unwrap();
    let truncated: String = text.lines().take(2).collect::<Vec<_>>().join("\n");
    let info = evidence::verify_chain(&truncated).unwrap();
    assert!(evidence::verify_against_head(&info, &head).is_err());
}

#[tokio::test]
async fn decision_api_requires_a_key_with_the_right_scope() {
    let h = start().await;
    let env = json!({"method": "GET", "url": format!("{}/api/catalog", h.base), "headers": {"user-agent": "AcmeApp/3.1 (iOS)"}, "action": "read_catalog"});
    assert_eq!(h.decide_envelope(env.clone(), None).await.0, 401);
    assert_eq!(h.decide_envelope(env.clone(), Some("psk_not_a_real_key")).await.0, 401);
    let (status, v) = h.decide_envelope(env, Some(&h.decide)).await;
    assert_eq!(status, 200);
    assert_eq!(v["tier"], "unclassified-default");
    assert_eq!(h.admin("GET", "/stats", None, Some(&h.decide)).await.0, 403, "decide key is not admin");
    assert_eq!(h.admin("GET", "/stats", None, Some(&h.admin)).await.0, 200);
}

#[tokio::test]
async fn signatures_for_other_origins_are_rejected() {
    let h = start().await;
    let body = serde_json::to_vec(&json!({"amount_usd": 10})).unwrap();
    let mut r = RequestParts::from_target_uri("POST", "https://elsewhere.example/api/orders", vec![]).unwrap();
    sign_as(&h.shop.key, &h.shop.url, &mut r, &body, &SignOptions::default()).unwrap();
    let headers: serde_json::Map<String, Value> = r.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    let env = json!({"method": "POST", "url": r.target_uri(), "headers": headers, "body_b64": B64.encode(&body), "action": "create_order"});
    let (_, v) = h.decide_envelope(env, Some(&h.decide)).await;
    assert_eq!(v["decision"], "deny");
    assert!(v["verification"]["detail"].as_str().unwrap().contains("not one of this deployment's origins"));
}

#[tokio::test]
async fn unlisted_agents_are_verified_through_their_directory() {
    let h = start().await;
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&h.unlisted.key, &h.unlisted.url, &mut r, &[], &SignOptions::default()).unwrap();
    let (status, v) = h.send(&r, &[]).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["tier"], "verified-unlisted");
    assert_eq!(v["verification"]["key_source"], "directory");
    assert_eq!(v["agent"]["listed"], false);
    let (r, b) = h.order(&h.unlisted, 5.0, &SignOptions::default());
    assert_eq!(h.send(&r, &b).await.0, 403, "unlisted agents are read-only");

    // an agent whose directory cannot be fetched stays unverifiable
    let ghost = Agent::new("ghost");
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&ghost.key, &ghost.url, &mut r, &[], &SignOptions::default()).unwrap();
    let (_, v) = h.send(&r, &[]).await;
    assert_eq!(v["verification"]["signature"], "unverifiable");
}

#[tokio::test]
async fn payment_network_signatures_resolve_by_keyid() {
    let h = start().await;
    let body = serde_json::to_vec(&json!({"amount_usd": 0})).unwrap();
    let mut r = h.req("POST", "/verify");
    r.set_header("content-digest", &palisign::httpsig::content_digest_header(&body));
    let now = palisign::demo::unix_now();
    let spec = SignSpec {
        label: "sig2".into(),
        components: vec![Component::new("@authority"), Component::new("@path"), Component::new("content-digest")],
        created: now,
        expires: Some(now + 300),
        keyid: h.tap.thumbprint(),
        nonce: Some(palisign::demo::random_nonce()),
        tag: Some("agent-browser-auth".into()),
        alg: Some("Ed25519".into()),
    };
    palisign::httpsig::sign_request(&mut r, &spec, &h.tap.key).unwrap();
    let (status, v) = h.send(&r, &body).await;
    assert_eq!(status, 200);
    assert_eq!(v["verification"]["signature"], "valid", "{v}");
    assert_eq!(v["agent"]["id"], "tapbot");
    assert_eq!(v["client"]["acting_for_human"], true);
    assert_eq!(v["verification"]["binding"], "authority");
}

#[tokio::test]
async fn registry_submission_review_and_revocation() {
    let h = start().await;
    let newcomer = &h.unlisted;
    let sub = json!({"id": "newcomer", "signature_agent": newcomer.url, "operator": "new-co", "category": "ai-assistant"});
    assert_eq!(h.admin("POST", "/v1/registry/agents", Some(sub.clone()), Some(&h.decide)).await.0, 403);
    let (status, v) = h.admin("POST", "/v1/registry/agents", Some(sub), Some(&h.admin)).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(v["agent"]["status"], "pending");
    assert_eq!(v["directory_check"]["key_thumbprints"][0], newcomer.thumbprint());

    let catalog = |agent: &Agent| {
        let mut r = h.req("GET", "/api/catalog");
        sign_as(&agent.key, &agent.url, &mut r, &[], &SignOptions::default()).unwrap();
        r
    };
    let (_, v) = h.send(&catalog(newcomer), &[]).await;
    assert_eq!(v["tier"], "verified-unlisted", "pending entries confer nothing");

    let (status, _) = h.admin("POST", "/v1/registry/agents/newcomer/status", Some(json!({"status": "active"})), Some(&h.admin)).await;
    assert_eq!(status, 200);
    let (_, v) = h.send(&catalog(newcomer), &[]).await;
    assert_eq!(v["tier"], "verified-default");
    assert_eq!(v["agent"]["id"], "newcomer");
    assert_eq!(v["agent"]["operator"], "new-co");

    // revoke an agent that lives in a read-only source: a local override wins
    let (status, _) = h.admin("POST", "/v1/registry/agents/shopbot/status", Some(json!({"status": "revoked", "note": "key leaked"})), Some(&h.admin)).await;
    assert_eq!(status, 200);
    let (status, v) = h.send(&catalog(&h.shop), &[]).await;
    assert_eq!(status, 403);
    assert_eq!(v["tier"], "revoked");

    let (_, text) = h.admin("GET", "/v1/registry.txt", None, Some(&h.admin)).await;
    assert!(text.as_str().unwrap().contains(&newcomer.url));
    let (_, one) = h.admin("GET", "/v1/registry/agents/shopbot", None, Some(&h.admin)).await;
    assert_eq!(one["revoked_anywhere"], true);
}

#[tokio::test]
async fn sensitive_signatures_must_be_short_lived() {
    let h = start().await;
    let (r, b) = h.order(&h.shop, 10.0, &SignOptions { lifetime: 3600, ..Default::default() });
    let (status, v) = h.send(&r, &b).await;
    assert_eq!(status, 403);
    assert!(v["verification"]["detail"].as_str().unwrap().contains("at most 480s"));
    // the same lifetime is fine for a read
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut r, &[], &SignOptions { lifetime: 3600, ..Default::default() }).unwrap();
    assert_eq!(h.send(&r, &[]).await.0, 200);
}

#[tokio::test]
async fn bad_input_is_rejected() {
    let h = start().await;
    let (r, _) = h.order(&h.shop, 10.0, &SignOptions::default());
    let (status, _) = h.send(&r, br#"{"amount_usd": -500}"#).await;
    assert_eq!(status, 400, "negative amounts");
    let big = vec![b'x'; server::MAX_BODY_BYTES + 1];
    assert_eq!(h.send(&h.req("POST", "/api/orders"), &big).await.0, 413);
    let (status, _) = h.decide_envelope(json!({"method": "GET", "path": "/api/catalog"}), Some(&h.decide)).await;
    assert_eq!(status, 400, "envelope needs an absolute url");
}

#[tokio::test]
async fn published_test_keys_are_rejected() {
    let h = start().await;
    let copycat = rfc_test_agent();
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&copycat.key, &copycat.url, &mut r, &[], &SignOptions::default()).unwrap();
    let (status, v) = h.send(&r, &[]).await;
    assert_eq!(status, 403);
    assert_eq!(v["verification"]["signature"], "invalid");
    assert!(v["verification"]["detail"].as_str().unwrap().contains("test key"));
}

fn browser(h: &Harness, method: &str, path: &str) -> RequestParts {
    let mut r = h.req(method, path);
    for (k, v) in [
        ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
        ("accept-language", "en-US"),
        ("sec-fetch-mode", "cors"),
        ("sec-ch-ua", "\"Chromium\";v=\"131\""),
    ] {
        r.set_header(k, v);
    }
    r
}

#[tokio::test]
async fn privacy_pass_attests_a_human_once_per_token() {
    let h = start().await;
    let r = browser(&h, "POST", "/api/orders");
    let body = br#"{"amount_usd": 40}"#;
    let resp = h.http.post(format!("{}/api/orders", h.base)).headers(header_map(&r)).body(body.to_vec()).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 401, "a likely human gets a challenge, not a flat 403");
    let www = resp.headers()["www-authenticate"].to_str().unwrap().to_string();
    let challenge = www.split("challenge=\"").nth(1).unwrap().split('"').next().unwrap();

    let token = palisign::demo::mint_token(&h.dir.path().join("issuer.key"), challenge).unwrap();
    let mut with_token = r.clone();
    with_token.set_header("authorization", &format!("PrivateToken token=\"{token}\""));
    let (status, v) = h.send(&with_token, body).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(v["client"]["kind"], "attested_human");
    assert_eq!(v["tier"], "human-attested");

    let (status, v) = h.send(&with_token, body).await;
    assert_eq!(status, 401, "a token is single use");
    assert!(v["client"]["signals"].to_string().contains("already redeemed"));

    // a token minted for some other challenge is refused
    let forged = palisign::demo::mint_token(&h.dir.path().join("issuer.key"), "AAIAC2lzc3Vlci50ZXN0AAAA").unwrap();
    let mut bad = r.clone();
    bad.set_header("authorization", &format!("PrivateToken token=\"{forged}\""));
    assert_eq!(h.send(&bad, body).await.0, 401);
}

fn header_map(r: &RequestParts) -> reqwest::header::HeaderMap {
    let mut m = reqwest::header::HeaderMap::new();
    for (k, v) in &r.headers {
        m.append(reqwest::header::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
    }
    m
}
