//! Demo tooling: key generation, a request signer, and the scenario client
//! behind `palisign demo`.
//!
//! The demo keys under demo/keys/ are committed on purpose and carry no
//! trust. Anyone can sign with them.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE as B64URL_PAD, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use ed25519_dalek::SigningKey;
use rand_core::RngCore;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::signature::RandomizedSigner;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha384};

use crate::httpsig::{content_digest_header, sign_request, Component, RequestParts, SignSpec};
use crate::jwk::Ed25519Jwk;
use crate::privacypass::TOKEN_TYPE_BLIND_RSA;

pub struct DemoAgent {
    pub id: &'static str,
    pub operator: &'static str,
    pub registries: &'static [(&'static str, &'static str)],
    pub trigger: &'static str,
    pub purpose: &'static str,
}

/// shopbot: well known, in two registries. travelbot: Mastercard only.
/// roguebot: credentials revoked. newbot: registered, but no customer rule.
pub const AGENTS: &[DemoAgent] = &[
    DemoAgent {
        id: "shopbot",
        operator: "acme-shopping-ai",
        registries: &[("webbotauth", "active"), ("visa-tap", "active")],
        trigger: "fetcher",
        purpose: "shopping",
    },
    DemoAgent { id: "travelbot", operator: "globetrot-ai", registries: &[("mc-agentpay", "active")], trigger: "fetcher", purpose: "travel-booking" },
    DemoAgent { id: "roguebot", operator: "unknown-operator", registries: &[("webbotauth", "revoked")], trigger: "crawler", purpose: "unknown" },
    DemoAgent { id: "newbot", operator: "fresh-startup-ai", registries: &[("webbotauth", "active")], trigger: "fetcher", purpose: "price-comparison" },
];

pub const PP_ISSUER: &str = "demo-issuer.palisign.example";

pub fn signature_agent_url(id: &str) -> String {
    format!("https://{id}.agents.palisign.example/.well-known/http-message-signatures-directory")
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let raw = B64.decode(text.trim()).map_err(|_| format!("{}: not base64", path.display()))?;
    let seed: [u8; 32] = raw.try_into().map_err(|_| format!("{}: expected a 32-byte Ed25519 seed", path.display()))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn write_new(path: &Path, contents: &str, force: bool) -> Result<bool, String> {
    if path.exists() && !force {
        return Ok(false);
    }
    fs::write(path, contents).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(true)
}

/// Create demo keys (kept if present unless `force`) and rewrite the three
/// demo registries from them.
pub fn keygen(base: &Path, force: bool) -> Result<Vec<String>, String> {
    let keys_dir = base.join("demo/keys");
    let reg_dir = base.join("registries");
    fs::create_dir_all(&keys_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&reg_dir).map_err(|e| e.to_string())?;
    let mut log = Vec::new();

    let mut registries: std::collections::BTreeMap<&str, Vec<Value>> = Default::default();
    for a in AGENTS {
        let path = keys_dir.join(format!("{}.key", a.id));
        let key = if path.exists() && !force {
            load_signing_key(&path)?
        } else {
            let k = SigningKey::generate(&mut rand_core::OsRng);
            write_new(&path, &B64.encode(k.to_bytes()), true)?;
            log.push(format!("wrote {}", path.display()));
            k
        };
        let jwk = Ed25519Jwk::from_verifying_key(key.verifying_key());
        for (reg, status) in a.registries {
            registries.entry(reg).or_default().push(json!({
                "id": a.id,
                "status": status,
                "operator": a.operator,
                "category": "ai-agent",
                "signature_agent": signature_agent_url(a.id),
                "jwks": {"keys": [jwk.to_json()]},
                "card": {
                    "client_name": a.id,
                    "client_uri": format!("https://{}.agents.palisign.example/", a.id),
                    "web_bot_auth": {"trigger": a.trigger, "purpose": a.purpose, "expected-user-agent": format!("Mozilla/5.0 (compatible; {}/1.0*", a.id)}
                }
            }));
        }
    }
    let tags = |reg: &str| match reg {
        "visa-tap" => json!(["agent-browser-auth", "agent-payer-auth"]),
        "mc-agentpay" => json!(["web-bot-auth", "agent-payer-auth"]),
        _ => json!(["web-bot-auth"]),
    };
    let describe = |reg: &str| match reg {
        "visa-tap" => "Mock mirror of the Visa Trusted Agent Protocol key store (demo data).",
        "mc-agentpay" => "Mock mirror of the Mastercard Agent Pay directory (demo data).",
        _ => "Mock Web Bot Auth registry (demo data). Keys are pinned so the demo runs offline.",
    };
    for (reg, agents) in registries {
        let path = reg_dir.join(format!("{reg}.json"));
        let body = json!({"description": describe(reg), "accepted_tags": tags(reg), "agents": agents});
        fs::write(&path, serde_json::to_string_pretty(&body).unwrap() + "\n").map_err(|e| e.to_string())?;
        log.push(format!("wrote {}", path.display()));
    }

    let sk_path = keys_dir.join("pp-issuer.key");
    let pk_path = keys_dir.join("pp-issuer.pub");
    if !sk_path.exists() || force {
        let sk = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).map_err(|e| e.to_string())?;
        let der = sk.to_pkcs8_der().map_err(|e| e.to_string())?;
        write_new(&sk_path, &B64.encode(der.as_bytes()), true)?;
        let spki = sk.to_public_key().to_public_key_der().map_err(|e| e.to_string())?;
        write_new(&pk_path, &B64URL_PAD.encode(spki.as_bytes()), true)?;
        log.push(format!("wrote {} and {}", sk_path.display(), pk_path.display()));
    }

    // Registry signer: the demo policy only trusts registry files it signed.
    let rs_path = keys_dir.join("registry-signer.key");
    let signer = if rs_path.exists() && !force {
        load_signing_key(&rs_path)?
    } else {
        let k = SigningKey::generate(&mut rand_core::OsRng);
        write_new(&rs_path, &B64.encode(k.to_bytes()), true)?;
        log.push(format!("wrote {}", rs_path.display()));
        k
    };
    let pub_path = keys_dir.join("registry-signer.pub");
    fs::write(&pub_path, B64URL.encode(signer.verifying_key().as_bytes()) + "\n").map_err(|e| e.to_string())?;
    let mut files: Vec<PathBuf> = fs::read_dir(&reg_dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json" || x == "txt"))
        .collect();
    files.sort();
    for f in files {
        let sig = crate::registry::sign_file(&f, &signer)?;
        log.push(format!("signed {}", sig.display()));
    }
    Ok(log)
}

pub fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

pub fn random_nonce() -> String {
    let mut b = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut b);
    B64.encode(b)
}

/// How much of the request a demo signature covers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// @method @authority @path @query signature-agent (+content-digest)
    Request,
    /// Web Bot Auth's minimum: @authority and signature-agent only
    AuthorityOnly,
}

pub struct SignOptions {
    pub nonce: bool,
    pub coverage: Coverage,
    pub lifetime: i64,
    pub tag: &'static str,
}

impl Default for SignOptions {
    fn default() -> Self {
        SignOptions { nonce: true, coverage: Coverage::Request, lifetime: 300, tag: "web-bot-auth" }
    }
}

/// Sign a request as `agent_url` would, Web Bot Auth style.
pub fn sign_as(key: &SigningKey, agent_url: &str, req: &mut RequestParts, body: &[u8], opts: &SignOptions) -> Result<(), String> {
    let label = "sig1";
    req.set_header("signature-agent", &format!("{label}=\"{agent_url}\""));
    let mut comps = match opts.coverage {
        Coverage::Request => vec![Component::new("@method"), Component::new("@authority"), Component::new("@path"), Component::new("@query")],
        Coverage::AuthorityOnly => vec![Component::new("@authority")],
    };
    comps.push(Component::keyed("signature-agent", label));
    if !body.is_empty() && opts.coverage == Coverage::Request {
        req.set_header("content-digest", &content_digest_header(body));
        comps.push(Component::new("content-digest"));
    }
    let created = unix_now();
    let spec = SignSpec {
        label: label.into(),
        components: comps,
        created,
        expires: Some(created + opts.lifetime),
        keyid: Ed25519Jwk::from_verifying_key(key.verifying_key()).thumbprint,
        nonce: opts.nonce.then(random_nonce),
        tag: Some(opts.tag.into()),
        alg: Some("ed25519".into()),
    };
    sign_request(req, &spec, key).map(|_| ())
}

/// Mint a Privacy Pass token for a challenge, acting as the demo issuer.
/// A real issuer signs blindly so it never sees the token; the resulting
/// authenticator is the same RSASSA-PSS signature either way.
pub fn mint_token(issuer_key_path: &Path, challenge_b64: &str) -> Result<String, String> {
    let der = B64.decode(fs::read_to_string(issuer_key_path).map_err(|e| e.to_string())?.trim()).map_err(|e| e.to_string())?;
    let sk = rsa::RsaPrivateKey::from_pkcs8_der(&der).map_err(|e| e.to_string())?;
    let spki = sk.to_public_key().to_public_key_der().map_err(|e| e.to_string())?;
    let challenge = B64URL.decode(challenge_b64.trim_end_matches('=')).map_err(|_| "challenge is not base64url".to_string())?;
    let mut nonce = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let mut token = Vec::new();
    token.extend_from_slice(&TOKEN_TYPE_BLIND_RSA.to_be_bytes());
    token.extend_from_slice(&nonce);
    token.extend_from_slice(&Sha256::digest(&challenge));
    token.extend_from_slice(&Sha256::digest(spki.as_bytes()));
    let signer = rsa::pss::SigningKey::<Sha384>::new_with_salt_len(sk, 48);
    let sig = signer.sign_with_rng(&mut rand_core::OsRng, &token);
    token.extend_from_slice(&Box::<[u8]>::from(sig));
    Ok(B64URL_PAD.encode(token))
}

// ------------------------------------------------------------- demo client

pub struct Demo {
    pub base: String,
    pub api_key: Option<String>,
    pub keys_dir: PathBuf,
    client: reqwest::Client,
}

pub struct Reply {
    pub status: u16,
    /// The full verdict (fetched with the admin key for direct requests).
    pub verdict: Value,
    /// What the client itself received.
    pub public: Value,
    pub headers: reqwest::header::HeaderMap,
}

const CHROME: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const GOOGLEBOT: &str = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

fn browser_headers() -> Vec<(String, String)> {
    [
        ("user-agent", CHROME),
        ("accept", "text/html,application/json"),
        ("accept-language", "en-US,en;q=0.9"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-site", "same-origin"),
        ("sec-ch-ua", "\"Chromium\";v=\"131\", \"Google Chrome\";v=\"131\""),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

impl Demo {
    pub fn new(base: &str, api_key: Option<String>, keys_dir: PathBuf) -> Self {
        Demo { base: base.trim_end_matches('/').to_string(), api_key, keys_dir, client: reqwest::Client::new() }
    }

    fn parts(&self, method: &str, path: &str, headers: Vec<(String, String)>) -> RequestParts {
        RequestParts::from_target_uri(method, &format!("{}{}", self.base, path), headers).expect("valid demo url")
    }

    pub fn key(&self, id: &str) -> SigningKey {
        load_signing_key(&self.keys_dir.join(format!("{id}.key"))).expect("demo key (run `palisign keygen`)")
    }

    /// Build an order or catalog request, signed by `agent` if given.
    pub fn build(&self, agent: Option<&str>, method: &str, path: &str, amount: f64, opts: &SignOptions) -> (RequestParts, Vec<u8>) {
        let body = if method == "GET" { vec![] } else { serde_json::to_vec(&json!({"amount_usd": amount, "item": "demo-item"})).unwrap() };
        let ua = agent.map(|a| format!("Mozilla/5.0 (compatible; {a}/1.0; +https://{a}.agents.palisign.example/)")).unwrap_or_else(|| "curl/8.7.1".into());
        let mut req = self.parts(method, path, vec![("user-agent".into(), ua), ("content-type".into(), "application/json".into())]);
        if let Some(a) = agent {
            sign_as(&self.key(a), &signature_agent_url(a), &mut req, &body, opts).expect("sign");
        }
        (req, body)
    }

    pub async fn send(&self, req: &RequestParts, body: &[u8]) -> Reply {
        let url = format!("{}{}", self.base, req.request_target());
        let mut rb = self.client.request(req.method.parse().unwrap(), url);
        for (k, v) in &req.headers {
            if k != "host" {
                rb = rb.header(k, v);
            }
        }
        if !body.is_empty() {
            rb = rb.body(body.to_vec());
        }
        let mut r = Self::reply(rb.send().await.expect("server reachable")).await;
        // The client only gets the short public answer. Look up the full
        // verdict by evidence id, the way support or an operator would.
        if let (Some(id), Some(_)) = (r.public["evidence_id"].as_str(), &self.api_key) {
            let full = self.admin_get(&format!("/v1/decisions/{id}")).await;
            if full.status == 200 {
                r.verdict = full.verdict;
            }
        }
        r
    }

    async fn reply(resp: reqwest::Response) -> Reply {
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp.json::<Value>().await.unwrap_or(Value::Null);
        Reply { status, verdict: body.clone(), public: body, headers }
    }

    /// Forward a request through the authenticated decision API, the way
    /// a customer's backend or edge integration would.
    pub async fn envelope(&self, req: &RequestParts, body: &[u8], action: &str, client_ip: Option<&str>, edge: Option<Value>) -> Reply {
        let mut headers = serde_json::Map::new();
        for (k, v) in &req.headers {
            headers.insert(k.clone(), json!(v));
        }
        let mut env = json!({"method": req.method, "url": req.target_uri(), "headers": headers, "action": action});
        if !body.is_empty() {
            env["body_b64"] = json!(B64.encode(body));
        }
        if let Some(ip) = client_ip {
            env["client_ip"] = json!(ip);
        }
        if let Some(e) = edge {
            env["edge"] = e;
        }
        let mut rb = self.client.post(format!("{}/v1/decisions", self.base)).json(&env);
        if let Some(k) = &self.api_key {
            rb = rb.bearer_auth(k);
        }
        Self::reply(rb.send().await.expect("server reachable")).await
    }

    pub async fn admin_get(&self, path: &str) -> Reply {
        let mut rb = self.client.get(format!("{}{}", self.base, path));
        if let Some(k) = &self.api_key {
            rb = rb.bearer_auth(k);
        }
        Self::reply(rb.send().await.expect("server reachable")).await
    }
}

fn line(r: &Reply) -> String {
    let v = &r.verdict;
    let client = format!("{}/{}", v["client"]["class"].as_str().unwrap_or("?"), v["client"]["kind"].as_str().unwrap_or("?"));
    format!(
        "HTTP {}  {}  tier={}  client={}  signature={}",
        r.status,
        v["decision"].as_str().unwrap_or("?").to_uppercase(),
        v["tier"].as_str().unwrap_or("?"),
        client,
        v["verification"]["signature"].as_str().unwrap_or("?")
    )
}

fn show(title: &str, r: &Reply) {
    println!("\n=== {title}");
    println!("    {}", line(r));
    let p = &r.verdict["public"];
    if p.is_object() && r.verdict["decision"] == "deny" {
        let mut body = p["body"].clone();
        if let Some(id) = body["evidence_id"].as_str() {
            body["evidence_id"] = json!(format!("{}...", &id[..12.min(id.len())]));
        }
        println!("    the client is told: HTTP {} {body}", p["status"]);
    }
    if let Some(id) = r.verdict["agent"]["id"].as_str() {
        println!("    agent={id}  operator={}", r.verdict["agent"]["operator"].as_str().unwrap_or("-"));
    }
    let detail = r.verdict["verification"]["detail"].as_str().unwrap_or("");
    if r.verdict["verification"]["signature"] != "missing" && r.verdict["verification"]["signature"] != "valid" {
        println!("    signature detail: {detail}");
    }
    if let Some(reasons) = r.verdict["reasons"].as_array().filter(|a| !a.is_empty()) {
        let rs: Vec<&str> = reasons.iter().filter_map(Value::as_str).collect();
        println!("    denied because: {}", rs.join("; "));
    }
    if r.verdict.get("error").is_some() {
        println!("    error: {}", r.verdict["error"]);
    }
}

pub async fn run(demo: &Demo) -> Result<(), String> {
    let d = demo;
    let full = SignOptions::default();

    println!("--- Who sent it, and may they do this?");
    let (req, body) = d.build(None, "POST", "/api/orders", 120.0, &full);
    show("1. A script (curl User-Agent, unsigned) places an order", &d.send(&req, &body).await);

    let req = d.parts("GET", "/api/catalog", browser_headers());
    show("2. A browser visitor reads the catalog (unsigned, browser-consistent headers)", &d.send(&req, &[]).await);

    let (req, body) = d.build(Some("shopbot"), "POST", "/api/orders", 120.0, &full);
    show("3. shopbot (signed, in 2 registries) orders $120; per-order cap $500", &d.send(&req, &body).await);

    let (req, body) = d.build(Some("shopbot"), "POST", "/api/orders", 40_000.0, &full);
    show("4. Same shopbot tries a $40,000 order", &d.send(&req, &body).await);

    println!("\n=== 5. shopbot keeps buying: daily cap is $800");
    for amount in [300.0, 300.0, 300.0] {
        let (req, body) = d.build(Some("shopbot"), "POST", "/api/orders", amount, &full);
        let r = d.send(&req, &body).await;
        let reasons: Vec<&str> = r.verdict["reasons"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        println!(
            "    ${amount}: {} ({})",
            r.verdict["decision"].as_str().unwrap_or("?").to_uppercase(),
            if reasons.is_empty() { "within caps".into() } else { reasons.join("; ") }
        );
    }

    let (req, body) = d.build(Some("newbot"), "GET", "/api/catalog", 0.0, &full);
    show("6a. newbot: registered, but you have no rule for it, reads the catalog", &d.send(&req, &body).await);
    let (req, body) = d.build(Some("newbot"), "POST", "/api/orders", 25.0, &full);
    show("6b. Same newbot tries to place an order", &d.send(&req, &body).await);

    let (req, body) = d.build(Some("travelbot"), "POST", "/api/orders", 50.0, &full);
    show("7. travelbot (read-only rule) tries to order", &d.send(&req, &body).await);

    let (req, body) = d.build(Some("roguebot"), "POST", "/api/orders", 10.0, &full);
    show("8. roguebot (credentials revoked) tries to order", &d.send(&req, &body).await);

    println!("\n=== 9. Replay: an attacker captures shopbot's signed request and resends it");
    let (req, body) = d.build(Some("shopbot"), "POST", "/api/orders", 45.0, &full);
    let first = d.send(&req, &body).await;
    let again = d.send(&req, &body).await;
    println!("    original: {}", line(&first));
    println!("    replayed: {}", line(&again));

    println!("\n=== 10. Rate limit: travelbot is capped at 5 requests/minute");
    let mut out = Vec::new();
    for _ in 0..7 {
        let (req, body) = d.build(Some("travelbot"), "GET", "/api/catalog", 0.0, &full);
        out.push(d.send(&req, &body).await.verdict["decision"].as_str().unwrap_or("?").to_uppercase());
    }
    println!("    7 rapid calls: {}", out.join(" "));

    println!("\n--- The four gaps from the review, now closed");
    let no_nonce = SignOptions { nonce: false, ..SignOptions::default() };
    let (req, body) = d.build(Some("shopbot"), "POST", "/api/orders", 10.0, &no_nonce);
    show("11. Signed order with no nonce (replayable) is refused", &d.send(&req, &body).await);

    let weak = SignOptions { coverage: Coverage::AuthorityOnly, ..SignOptions::default() };
    let (req, body) = d.build(Some("shopbot"), "POST", "/api/orders", 10.0, &weak);
    show("12. Signature over @authority only (fits any request) used to order", &d.send(&req, &body).await);

    let (mut req, body) = d.build(Some("newbot"), "GET", "/api/catalog", 0.0, &full);
    req.query = Some("sku=anything&limit=100000".into());
    show("13. Query string added after signing (signature covers @query)", &d.send(&req, &body).await);

    println!("\n--- Proving a human without a CAPTCHA (Privacy Pass)");
    let mut headers = browser_headers();
    headers.push(("content-type".into(), "application/json".into()));
    let req = d.parts("POST", "/api/orders", headers.clone());
    let body = serde_json::to_vec(&json!({"amount_usd": 60})).unwrap();
    let first = d.send(&req, &body).await;
    show("14a. A browser visitor tries to order with no proof", &first);
    let www = first.headers.get("www-authenticate").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    println!("    server sent: WWW-Authenticate: {}...", www.chars().take(60).collect::<String>());
    let challenge = www.split("challenge=\"").nth(1).and_then(|s| s.split('"').next()).ok_or("no Privacy Pass challenge in the response")?;
    let token = mint_token(&d.keys_dir.join("pp-issuer.key"), challenge)?;
    let mut with_token = req.clone();
    with_token.set_header("authorization", &format!("PrivateToken token=\"{token}\""));
    show("14b. Retry with a token from the attesting issuer", &d.send(&with_token, &body).await);
    show("14c. Reusing the same token", &d.send(&with_token, &body).await);

    println!("\n=== 15. Name squatting: 61 unsigned requests claim to be newbot, then the real newbot calls");
    let mut last = None;
    for _ in 0..61 {
        let mut req = d.parts("GET", "/api/catalog", vec![("user-agent".into(), "curl/8.7.1".into())]);
        req.set_header("signature-agent", &format!("sig1=\"{}\"", signature_agent_url("newbot")));
        last = Some(d.send(&req, &[]).await);
    }
    let last = last.unwrap();
    println!("    61st impostor: {}  rate_key={}", line(&last), last.verdict["policy"]["rate_key"].as_str().unwrap_or("?"));
    let (req, body) = d.build(Some("newbot"), "GET", "/api/catalog", 0.0, &full);
    let real = d.send(&req, &body).await;
    println!("    real newbot:   {}  rate_key={}", line(&real), real.verdict["policy"]["rate_key"].as_str().unwrap_or("?"));

    if d.api_key.is_none() {
        println!("\n(PALISIGN_DEMO_API_KEY not set: skipping scenarios that use the authenticated API)");
        return Ok(());
    }

    println!("\n--- Through the authenticated decision API (your backend forwards the request)");
    let key = d.key("shopbot");
    let mut relayed = RequestParts::from_target_uri("POST", "https://other-shop.example/api/orders", vec![("user-agent".into(), "x".into())]).unwrap();
    let body = serde_json::to_vec(&json!({"amount_usd": 20})).unwrap();
    sign_as(&key, &signature_agent_url("shopbot"), &mut relayed, &body, &full)?;
    show("16. shopbot's signature for another site, relayed here", &d.envelope(&relayed, &body, "create_order", None, None).await);

    let req = d.parts("GET", "/api/catalog", vec![("user-agent".into(), GOOGLEBOT.into())]);
    show(
        "17a. Googlebot User-Agent from 66.249.66.1 (inside Google's published ranges)",
        &d.envelope(&req, &[], "read_catalog", Some("66.249.66.1"), None).await,
    );
    show("17b. Same User-Agent from 198.51.100.23 (not Google's)", &d.envelope(&req, &[], "read_catalog", Some("198.51.100.23"), None).await);

    let req = d.parts("GET", "/api/catalog", browser_headers());
    show(
        "18. Browser-looking request your edge scored as automated (bot score 4)",
        &d.envelope(
            &req,
            &[],
            "read_catalog",
            Some("192.0.2.10"),
            Some(json!({"provider": "cloudflare", "bot_score": 4, "ja4": "t13d1516h2_8daaf6152771_02713d6af862"})),
        )
        .await,
    );

    println!("\n--- Second review: the blocking fixes");
    let (req, body) = d.build(Some("shopbot"), "POST", "/api/orders", 10.0, &weak);
    show("19. A POST the integration mislabels as read_catalog, signed over @authority only", &d.envelope(&req, &body, "read_catalog", None, None).await);

    let (req, body) = d.build(Some("newbot"), "GET", "/api/catalog", 0.0, &no_nonce);
    let replayed = d.envelope(&req, &body, "read_catalog", Some("203.0.113.50"), None).await;
    show("20. A nonce-less catalog signature replayed from someone else's IP", &replayed);
    println!("    rate_key={} (the agent's own bucket is untouched)", replayed.verdict["policy"]["rate_key"].as_str().unwrap_or("?"));

    let req = d.parts("GET", "/api/catalog", vec![("user-agent".into(), GOOGLEBOT.into())]);
    show(
        "21. Googlebot over IPv6 from 2001:4860:4801:10::1 (in Google's full list)",
        &d.envelope(&req, &[], "read_catalog", Some("2001:4860:4801:10::1"), None).await,
    );

    let head = d.admin_get("/v1/evidence/head").await;
    println!("\n=== 22. Signed evidence head (store it outside this machine)");
    println!("    seq={}  hash={}", head.verdict["seq"], head.verdict["hash"].as_str().unwrap_or("?"));
    fs::write("evidence-head.json", serde_json::to_string_pretty(&head.verdict).unwrap()).map_err(|e| e.to_string())?;
    println!("    wrote evidence-head.json");

    let stats = d.admin_get("/stats").await;
    println!("\nServer stats: {}", serde_json::to_string_pretty(&stats.verdict["since_startup"]).unwrap());
    Ok(())
}
