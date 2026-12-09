//! End-to-end tests against a real server on a loopback port.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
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
use palisign::rdns::Dns;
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

/// 192.0.2.77 is a real Googlebot outside the listed ranges. 198.51.100.5
/// points its own PTR record at googlebot.com, but the name does not
/// resolve back to it.
struct FakeDns;

impl Dns for FakeDns {
    fn reverse(&self, ip: IpAddr) -> BoxFuture<'_, Result<String, String>> {
        let r = match ip.to_string().as_str() {
            "192.0.2.77" => Ok("crawl-192-0-2-77.googlebot.com".to_string()),
            "198.51.100.5" => Ok("crawl-198-51-100-5.googlebot.com".to_string()),
            _ => Err("NXDOMAIN".to_string()),
        };
        Box::pin(async move { r })
    }
    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        let r = match name {
            "crawl-192-0-2-77.googlebot.com" => Ok(vec!["192.0.2.77".parse().unwrap()]),
            "crawl-198-51-100-5.googlebot.com" => Ok(vec!["192.0.2.1".parse().unwrap()]),
            _ => Err("NXDOMAIN".to_string()),
        };
        Box::pin(async move { r })
    }
}

#[derive(Clone)]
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

const GOOGLEBOT_UA: &str = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

#[derive(Clone, Default)]
struct Opts {
    ingress: Option<u32>,
    shop_domain: Option<String>,
    signers: Vec<String>,
    sign_registries: Option<SigningKey>,
}

struct Harness {
    base: String,
    admin: String,
    decide: String,
    keys_file: String,
    issuer_pub: String,
    shop: Agent,
    tap: Agent,
    unlisted: Agent,
    http: reqwest::Client,
    dir: tempfile::TempDir,
    opts: Opts,
}

const POLICY: &str = r#"
mode: enforce
origins: [ORIGIN, "https://shop.test"]
defaults:
  rate_limit_per_minute: 20
  ingress_rate_limit_per_minute: INGRESS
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
registry:
  signers: SIGNERS
agents:
  shopbot:
    SHOP_DOMAIN
    allow_actions: [create_order, read_catalog]
    max_order_usd: 500
    daily_cap_usd: 800
"#;

async fn start() -> Harness {
    start_opts(Opts::default()).await
}

async fn start_opts(opts: Opts) -> Harness {
    let dir = tempfile::tempdir().unwrap();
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
    std::fs::write(
        reg.join("crawlers.json"),
        json!({"agents": [{"id": "googlebot", "status": "active", "operator": "google", "ip_ranges": ["66.249.64.0/27"], "reverse_dns": ["googlebot.com"],
            "card": {"web_bot_auth": {"expected-user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1*", "rfc9309-product-token": "Googlebot", "trigger": "crawler"}}}]})
        .to_string(),
    )
    .unwrap();
    if let Some(k) = &opts.sign_registries {
        for f in ["webbotauth.json", "visa-tap.json", "crawlers.json"] {
            palisign::registry::sign_file(&reg.join(f), k).unwrap();
        }
    }

    let issuer_sk = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap();
    std::fs::write(dir.path().join("issuer.key"), B64.encode(issuer_sk.to_pkcs8_der().unwrap().as_bytes())).unwrap();
    let issuer_pub = base64::engine::general_purpose::URL_SAFE.encode(issuer_sk.to_public_key().to_public_key_der().unwrap().as_bytes());
    let (admin, admin_line) = auth::generate("ops", "admin").unwrap();
    let (decide, decide_line) = auth::generate("backend", "decide").unwrap();
    let h = Harness {
        base: String::new(),
        admin,
        decide,
        keys_file: format!("{admin_line}\n{decide_line}\n"),
        issuer_pub,
        shop,
        tap,
        unlisted,
        http: reqwest::Client::new(),
        dir,
        opts,
    };
    h.serve().await
}

impl Harness {
    /// (Re)start a server on this harness's directory: same registries,
    /// evidence log, writable registry and keys, new process state.
    async fn serve(mut self) -> Harness {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        self.base = format!("http://{addr}");
        let signers = if self.opts.signers.is_empty() {
            "[]".to_string()
        } else {
            format!("[{}]", self.opts.signers.iter().enumerate().map(|(i, k)| format!("{{name: s{i}, public_key: \"{k}\"}}")).collect::<Vec<_>>().join(", "))
        };
        let text = POLICY
            .replace("ORIGIN", &self.base)
            .replace("ISSUER_KEY", &self.issuer_pub)
            .replace("INGRESS", &self.opts.ingress.unwrap_or(600).to_string())
            .replace("SIGNERS", &signers)
            .replace("SHOP_DOMAIN", &self.opts.shop_domain.as_ref().map(|d| format!("domain: {d}")).unwrap_or_default());
        let policy: PolicyConfig = serde_yaml::from_str(&text).unwrap();
        let (key, _) = evidence::load_or_create_key(&self.dir.path().join("evidence.key")).unwrap();
        let log = EvidenceLog::open(&self.dir.path().join("evidence.log"), key).unwrap();
        let directories = FakeDirectories(HashMap::from([
            (self.unlisted.url.clone(), self.unlisted.jwks()),
            (rfc_test_agent().url, json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}]})),
        ]));
        let cfg = ServerConfig {
            policy,
            policy_digest: None,
            registry_dir: self.dir.path().join("registries"),
            registry_state: Some(self.dir.path().join("state.json")),
            evidence: log,
            api_keys: ApiKeys::parse(&self.keys_file).unwrap(),
            insecure_no_auth: false,
            alert_webhook: None,
            transport: Some(Arc::new(directories)),
            dns: Some(Arc::new(FakeDns)),
        };
        let (state, _) = server::build_state(cfg).unwrap();
        tokio::spawn(async move {
            axum::serve(listener, server::router(state).into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
        self
    }

    fn req(&self, method: &str, path: &str) -> RequestParts {
        RequestParts::from_target_uri(method, &format!("{}{}", self.base, path), vec![("user-agent".into(), "TestAgent/1.0".into())]).unwrap()
    }

    fn order(&self, agent: &Agent, amount: f64, opts: &SignOptions) -> (RequestParts, Vec<u8>) {
        let body = serde_json::to_vec(&json!({"amount_usd": amount})).unwrap();
        let mut r = self.req("POST", "/api/orders");
        sign_as(&agent.key, &agent.url, &mut r, &body, opts).unwrap();
        (r, body)
    }

    /// What the client itself receives.
    async fn send_raw(&self, r: &RequestParts, body: &[u8]) -> (u16, reqwest::header::HeaderMap, Value) {
        let mut b = self.http.request(r.method.parse().unwrap(), format!("{}{}", self.base, r.request_target()));
        for (k, v) in &r.headers {
            b = b.header(k, v);
        }
        let resp = b.body(body.to_vec()).send().await.unwrap();
        let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
        (status, headers, resp.json().await.unwrap_or(Value::Null))
    }

    /// Status the client got, plus the full verdict (looked up by evidence id).
    async fn send(&self, r: &RequestParts, body: &[u8]) -> (u16, Value) {
        let (status, _, public) = self.send_raw(r, body).await;
        match public["evidence_id"].as_str() {
            Some(id) => {
                let (s, full) = self.admin("GET", &format!("/v1/decisions/{id}"), None, Some(&self.admin)).await;
                assert_eq!(s, 200, "verdict lookup");
                (status, full)
            }
            None => (status, public),
        }
    }

    async fn decide_envelope(&self, env: Value, key: Option<&str>) -> (u16, Value) {
        let mut b = self.http.post(format!("{}/v1/decisions", self.base)).json(&env);
        if let Some(k) = key {
            b = b.bearer_auth(k);
        }
        let resp = b.send().await.unwrap();
        (resp.status().as_u16(), resp.json().await.unwrap_or(Value::Null))
    }

    /// Forward a request through the decision API as an integration would.
    async fn forward(&self, r: &RequestParts, body: &[u8], action: &str, client_ip: Option<&str>) -> Value {
        let headers: serde_json::Map<String, Value> = r.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        let mut env = json!({"method": r.method, "url": r.target_uri(), "headers": headers, "action": action});
        if !body.is_empty() {
            env["body_b64"] = json!(B64.encode(body));
        }
        if let Some(ip) = client_ip {
            env["client_ip"] = json!(ip);
        }
        let (status, v) = self.decide_envelope(env, Some(&self.decide)).await;
        assert_eq!(status, 200, "{v}");
        v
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

    fn evidence(&self) -> Vec<Value> {
        std::fs::read_to_string(self.dir.path().join("evidence.log")).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }
}

fn detail(v: &Value) -> String {
    v["verification"]["detail"].as_str().unwrap_or_default().to_string()
}

// ------------------------------------------------------------- first review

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
    assert!(detail(&v).contains("nonce"));
}

#[tokio::test]
async fn gap2_signature_must_bind_the_request() {
    let h = start().await;
    // authority-only signature, valid per Web Bot Auth, but not for an order
    let (r, b) = h.order(&h.shop, 10.0, &SignOptions { coverage: Coverage::AuthorityOnly, ..Default::default() });
    let (status, v) = h.send(&r, &b).await;
    assert_eq!(status, 403);
    assert!(detail(&v).contains("@query"));

    // query added after signing a catalog read
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut r, &[], &SignOptions::default()).unwrap();
    assert_eq!(h.send(&r, &[]).await.0, 200);
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut r, &[], &SignOptions::default()).unwrap();
    r.query = Some("limit=100000".into());
    let (status, v) = h.send(&r, &[]).await;
    assert_eq!(status, 403);
    assert_eq!(detail(&v), "signature does not verify");

    // body changed after signing
    let (r, _) = h.order(&h.shop, 10.0, &SignOptions::default());
    let (status, v) = h.send(&r, br#"{"amount_usd": 499}"#).await;
    assert_eq!(status, 403);
    assert!(detail(&v).contains("Content-Digest"));
}

#[tokio::test]
async fn gap3_impostors_cannot_exhaust_a_named_agents_rate_limit() {
    let h = start().await;
    let mut impostor = Value::Null;
    for _ in 0..25 {
        let mut r = h.req("GET", "/api/catalog");
        r.set_header("signature-agent", &format!("sig1=\"{}\"", h.shop.url));
        impostor = h.send(&r, &[]).await.1;
    }
    assert_eq!(impostor["policy"]["rate_key"], "ip:127.0.0.1", "a claimed name never becomes the rate key");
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
    assert_eq!(head.seq, 4, "startup record plus three decisions");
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
    let id = v["evidence_id"].as_str().unwrap();
    assert_eq!(h.admin("GET", &format!("/v1/decisions/{id}"), None, Some(&h.decide)).await.0, 403, "full verdicts need admin");
}

#[tokio::test]
async fn signatures_for_other_origins_are_rejected() {
    let h = start().await;
    let body = serde_json::to_vec(&json!({"amount_usd": 10})).unwrap();
    let mut r = RequestParts::from_target_uri("POST", "https://elsewhere.example/api/orders", vec![]).unwrap();
    sign_as(&h.shop.key, &h.shop.url, &mut r, &body, &SignOptions::default()).unwrap();
    let v = h.forward(&r, &body, "create_order", None).await;
    assert_eq!(v["decision"], "deny");
    assert!(detail(&v).contains("not one of this deployment's origins"));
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
    // their nonces live in the separate, smaller store
    let (_, stats) = h.admin("GET", "/stats", None, Some(&h.admin)).await;
    assert_eq!(stats["nonces_tracked"]["unlisted"], 2, "{stats}");
    assert_eq!(stats["nonces_tracked"]["listed"], 0, "{stats}");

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
    let mut r = h.req("GET", "/api/catalog");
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
    assert_eq!(status, 200, "{v}");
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
async fn bad_input_is_rejected() {
    let h = start().await;
    let (r, _) = h.order(&h.shop, 10.0, &SignOptions::default());
    let (status, _) = h.send(&r, br#"{"amount_usd": -500}"#).await;
    assert_eq!(status, 400, "negative amounts");
    let big = vec![b'x'; server::MAX_BODY_BYTES + 1];
    assert_eq!(h.send(&h.req("POST", "/api/orders"), &big).await.0, 413);
    let (status, _) = h.decide_envelope(json!({"method": "GET", "path": "/api/catalog"}), Some(&h.decide)).await;
    assert_eq!(status, 400, "envelope needs an absolute url");
    // the envelope may not understate the amount the agent signed
    let (r, body) = h.order(&h.shop, 400.0, &SignOptions::default());
    let headers: serde_json::Map<String, Value> = r.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    let env = json!({"method": "POST", "url": r.target_uri(), "headers": headers, "body_b64": B64.encode(&body), "action": "create_order", "amount_usd": 4.0});
    let (status, v) = h.decide_envelope(env, Some(&h.decide)).await;
    assert_eq!(status, 400, "{v}");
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
    assert!(detail(&v).contains("test key"));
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
    let (status, headers, _) = h.send_raw(&r, body).await;
    assert_eq!(status, 401, "a likely human gets a challenge, not a flat 403");
    let www = headers["www-authenticate"].to_str().unwrap().to_string();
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

// ------------------------------------------------------------- second review

/// 1. Anyone can mint unlisted identities; that must not lock out
///    registered agents or turn Palisign into a fetch proxy.
#[tokio::test]
async fn fix1_discovery_is_bounded_and_cannot_lock_out_listed_agents() {
    let h = start().await;
    let catalog = |agent: &Agent| {
        let mut r = h.req("GET", "/api/catalog");
        sign_as(&agent.key, &agent.url, &mut r, &[], &SignOptions::default()).unwrap();
        r
    };
    // arbitrary paths are not fetched for unlisted agents
    let mut odd = Agent::new("odd");
    odd.url = "https://odd.test-agents.example/any/path/at/all".into();
    let (_, v) = h.send(&catalog(&odd), &[]).await;
    assert!(detail(&v).contains("must publish keys at /.well-known/"), "{v}");

    // one client may trigger at most 5 new directory fetches a minute
    let mut details = Vec::new();
    for i in 0..6 {
        let (_, v) = h.send(&catalog(&Agent::new(&format!("flood{i}"))), &[]).await;
        details.push(detail(&v));
    }
    assert!(details[..5].iter().all(|d| d.contains("could not fetch")), "{details:?}");
    assert!(details[5].contains("too many new key directories"), "{details:?}");

    // the registered agent is unaffected
    let (status, v) = h.send(&catalog(&h.shop), &[]).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["verification"]["signature"], "valid");
}

#[tokio::test]
async fn fix1_new_directory_fetches_are_capped_across_all_clients() {
    let h = start().await;
    let mut last = Value::Null;
    for i in 0..61 {
        let a = Agent::new(&format!("swarm{i}"));
        let mut r = h.req("GET", "/api/catalog");
        sign_as(&a.key, &a.url, &mut r, &[], &SignOptions::default()).unwrap();
        last = h.forward(&r, &[], "read_catalog", Some(&format!("198.18.0.{i}"))).await;
    }
    assert!(detail(&last).contains("discovery is busy"), "{last}");
    // a registered agent never needs the budget
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut r, &[], &SignOptions::default()).unwrap();
    assert_eq!(h.forward(&r, &[], "read_catalog", Some("198.18.1.1")).await["decision"], "allow");
}

#[test]
fn shipped_registries_are_signed_and_the_crawler_list_is_complete() {
    use palisign::registry::{LoadOptions, Registry};
    let pk = std::fs::read_to_string("demo/keys/registry-signer.pub").unwrap();
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(pk.trim()).unwrap();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&raw.try_into().unwrap()).unwrap();
    let (reg, _) = Registry::load(std::path::Path::new("registries"), LoadOptions { trusted_signers: &[key], ..Default::default() })
        .expect("every file in registries/ must be signed; run `palisign keygen` or `palisign registry sign`");
    let snap = reg.snapshot();
    let g = &snap.by_id("googlebot")[0].agent;
    assert!(g.ip_nets.len() >= 300, "Google publishes ~317 prefixes; found {}", g.ip_nets.len());
    assert!(g.ip_nets.iter().any(|n| matches!(n, ipnet::IpNet::V6(_))), "IPv6 ranges are missing");
    assert!(g.record.reverse_dns.contains(&"googlebot.com".to_string()));
}

#[tokio::test]
async fn fix1_ingress_limit_throttles_before_any_work() {
    let h = start_opts(Opts { ingress: Some(3), ..Default::default() }).await;
    for _ in 0..3 {
        assert_ne!(h.send_raw(&h.req("GET", "/api/catalog"), &[]).await.0, 429);
    }
    let (status, headers, body) = h.send_raw(&h.req("GET", "/api/catalog"), &[]).await;
    assert_eq!(status, 429);
    assert_eq!(headers["retry-after"], "60");
    assert!(body.get("evidence_id").is_none(), "throttled requests are not verified or recorded");
}

/// 2. The integration names the action; the method backstops it.
#[tokio::test]
async fn fix2_unsafe_methods_get_strict_rules_whatever_the_action_label() {
    let h = start().await;
    let (r, b) = h.order(&h.shop, 10.0, &SignOptions { coverage: Coverage::AuthorityOnly, nonce: false, ..Default::default() });
    let v = h.forward(&r, &b, "read_catalog", None).await;
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["sensitive"], true);
    assert!(detail(&v).contains("@method") && detail(&v).contains("nonce"), "{v}");
}

/// 3. A captured nonce-less read cannot drain the agent's own budget.
#[tokio::test]
async fn fix3_replayable_reads_are_short_lived_and_bucketed_apart() {
    let h = start().await;
    let mut captured = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut captured, &[], &SignOptions { nonce: false, ..Default::default() }).unwrap();
    let mut last = Value::Null;
    for _ in 0..25 {
        last = h.forward(&captured, &[], "read_catalog", Some("203.0.113.66")).await;
    }
    assert_eq!(last["decision"], "deny", "the replayer hits its own limit");
    assert_eq!(last["policy"]["rate_key"], "agent:shopbot|replayable|ip:203.0.113.66");

    let mut fresh = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut fresh, &[], &SignOptions::default()).unwrap();
    let v = h.forward(&fresh, &[], "read_catalog", Some("192.0.2.200")).await;
    assert_eq!(v["decision"], "allow", "{v}");
    assert_eq!(v["policy"]["rate_key"], "agent:shopbot");

    // reads may not be signed for an hour any more
    let mut long = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut long, &[], &SignOptions { lifetime: 3600, ..Default::default() }).unwrap();
    let (status, v) = h.send(&long, &[]).await;
    assert_eq!(status, 403);
    assert!(detail(&v).contains("at most 300s"), "{v}");
    // and orders still have the tighter 8-minute window
    let (r, b) = h.order(&h.shop, 10.0, &SignOptions { lifetime: 600, ..Default::default() });
    assert!(detail(&h.send(&r, &b).await.1).contains("at most 480s"));
}

/// 4. A restart must not reset daily caps or reopen replays.
#[tokio::test]
async fn fix4_caps_and_replay_protection_survive_a_restart() {
    let h = start().await;
    let (r, b) = h.order(&h.shop, 500.0, &SignOptions::default());
    assert_eq!(h.send(&r, &b).await.0, 201);

    // an order signed before the restart, for an origin that outlives the port
    let body = serde_json::to_vec(&json!({"amount_usd": 10})).unwrap();
    let mut pre = RequestParts::from_target_uri("POST", "https://shop.test/api/orders", vec![]).unwrap();
    sign_as(&h.shop.key, &h.shop.url, &mut pre, &body, &SignOptions::default()).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let h = h.serve().await;
    let (r, b) = h.order(&h.shop, 400.0, &SignOptions::default());
    let (status, v) = h.send(&r, &b).await;
    assert_eq!(status, 403, "{v}");
    assert!(v["reasons"].to_string().contains("$500.00 spent today"), "{v}");

    let v = h.forward(&pre, &body, "create_order", None).await;
    assert_eq!(v["verification"]["signature"], "unverifiable");
    assert!(detail(&v).contains("signed before this server started"), "{v}");
}

/// 5. Real crawlers outside a stale range list are confirmed by reverse DNS.
#[tokio::test]
async fn fix5_crawlers_outside_listed_ranges_are_confirmed_by_reverse_dns() {
    let h = start().await;
    let mut r = h.req("GET", "/api/catalog");
    r.set_header("user-agent", GOOGLEBOT_UA);
    let v = h.forward(&r, &[], "read_catalog", Some("192.0.2.77")).await;
    assert_eq!(v["decision"], "allow", "{v}");
    assert_eq!(v["client"]["kind"], "ip_verified_bot");
    assert!(v["client"]["signals"].to_string().contains("crawl-192-0-2-77.googlebot.com"));
    assert_eq!(v["agent"]["id"], "googlebot");

    // a forged PTR record without the forward match is still an impostor
    let v = h.forward(&r, &[], "read_catalog", Some("198.51.100.5")).await;
    assert_eq!(v["client"]["kind"], "impersonation_suspected", "{v}");
    assert!(v["policy"]["notes"].to_string().contains("does not resolve back"));
}

/// 6. Clients learn what to do next, not how the policy works.
#[tokio::test]
async fn fix6_clients_only_get_a_short_answer() {
    let h = start().await;
    let (r, b) = h.order(&h.shop, 40_000.0, &SignOptions::default());
    let (status, _, body) = h.send_raw(&r, &b).await;
    assert_eq!(status, 403);
    let keys: Vec<&String> = body.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["decision", "evidence_id", "reason"], "{body}");
    assert_eq!(body["reason"], "not_permitted");
    assert!(!body.to_string().contains('$'));

    let mut bad = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut bad, &[], &SignOptions::default()).unwrap();
    bad.query = Some("x=1".into());
    let (status, headers, body) = h.send_raw(&bad, &[]).await;
    assert_eq!((status, body["reason"].as_str()), (403, Some("signature_rejected")));
    assert!(headers.contains_key("accept-signature"));

    // the agent self-check shows the signature, not the policy
    let mut r = h.req("POST", "/verify");
    sign_as(&h.shop.key, &h.shop.url, &mut r, &[], &SignOptions::default()).unwrap();
    let (_, _, body) = h.send_raw(&r, &[]).await;
    assert_eq!(body["signature"], "valid", "{body}");
    for hidden in ["policy", "reasons", "client", "tier", "amount_usd"] {
        assert!(body.get(hidden).is_none(), "/verify leaked {hidden}: {body}");
    }
}

/// 7. Who-is-trusted changes are audited, signed, and bound to domains.
#[tokio::test]
async fn fix7_trust_changes_are_audited() {
    let h = start().await;
    let (status, _) = h.admin("POST", "/v1/registry/agents/shopbot/status", Some(json!({"status": "revoked", "note": "key leaked"})), Some(&h.admin)).await;
    assert_eq!(status, 200);
    let audit: Vec<Value> = h.evidence().into_iter().filter(|r| r["event"] == "registry_change").collect();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["actor"], "ops");
    assert_eq!(audit[0]["agent_id"], "shopbot");
    assert_eq!(audit[0]["new_status"], "revoked");
    assert_eq!(audit[0]["previous_statuses"]["webbotauth"], "active");
    assert!(h.evidence()[0]["registry_sources"].as_array().unwrap().len() >= 3, "startup record lists every source digest");

    // a submission may not shadow an id a curated source defines
    let sub = json!({"id": "googlebot", "signature_agent": h.unlisted.url});
    assert_eq!(h.admin("POST", "/v1/registry/agents", Some(sub), Some(&h.admin)).await.0, 409);
}

#[tokio::test]
async fn fix7_rules_bound_to_a_domain_do_not_follow_a_reused_name() {
    let h = start_opts(Opts { shop_domain: Some("acme.example".into()), ..Default::default() }).await;
    let (r, b) = h.order(&h.shop, 10.0, &SignOptions::default());
    let (status, v) = h.send(&r, &b).await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["tier"], "verified-default");
    assert!(v["policy"]["notes"].to_string().contains("requires domain acme.example"), "{v}");

    let h = start_opts(Opts { shop_domain: Some("test-agents.example".into()), ..Default::default() }).await;
    let (r, b) = h.order(&h.shop, 10.0, &SignOptions::default());
    assert_eq!(h.send(&r, &b).await.0, 201, "subdomain of the bound domain");
}

#[tokio::test]
async fn fix7_registry_files_must_be_signed_when_signers_are_set() {
    let signer = SigningKey::generate(&mut rand_core::OsRng);
    let pk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signer.verifying_key().as_bytes());
    let unsigned = tokio::spawn(start_opts(Opts { signers: vec![pk.clone()], ..Default::default() })).await;
    assert!(unsigned.is_err(), "build_state must refuse unsigned registry files");

    let h = start_opts(Opts { signers: vec![pk], sign_registries: Some(signer), ..Default::default() }).await;
    let mut r = h.req("GET", "/api/catalog");
    sign_as(&h.shop.key, &h.shop.url, &mut r, &[], &SignOptions::default()).unwrap();
    assert_eq!(h.send(&r, &[]).await.0, 200);
    let startup = &h.evidence()[0];
    assert_eq!(startup["event"], "startup");
    assert_eq!(startup["registry_signers"], 1);
}
