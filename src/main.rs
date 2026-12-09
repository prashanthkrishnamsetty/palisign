//! `palisign` command line: serve, demo, keygen, sign, apikey, evidence.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use palisign::auth::{self, ApiKeys};
use palisign::config::PolicyConfig;
use palisign::demo;
use palisign::directory::{DirectoryCache, Resolution};
use palisign::evidence::{self, EvidenceLog, SignedHead};
use palisign::httpsig::RequestParts;
use palisign::net::{FetchLimits, SafeHttpsTransport};
use palisign::server::{self, ServerConfig};

#[derive(Parser)]
#[command(name = "palisign", version, about = "The decision layer for AI agent traffic")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the decision server.
    Serve {
        /// Listen address. Defaults to loopback; widen it only behind a
        /// proxy or inside a container whose port is published to 127.0.0.1.
        #[arg(long, env = "PALISIGN_BIND", default_value = "127.0.0.1:8400")]
        bind: SocketAddr,
        #[arg(long, env = "PALISIGN_POLICY", default_value = "policies/default.yaml")]
        policy: PathBuf,
        #[arg(long, env = "PALISIGN_REGISTRY_DIR", default_value = "registries")]
        registry_dir: PathBuf,
        /// Writable registry for agents added through the API.
        #[arg(long, env = "PALISIGN_REGISTRY_STATE", default_value = "registry-state.json")]
        registry_state: PathBuf,
        #[arg(long, env = "PALISIGN_EVIDENCE_LOG", default_value = "evidence.log")]
        evidence_log: PathBuf,
        /// Ed25519 key that signs evidence heads (created if missing).
        #[arg(long, env = "PALISIGN_EVIDENCE_KEY", default_value = "evidence.key")]
        evidence_key: PathBuf,
        /// API keys file: `<name> <scope[,scope]> <sha256-hex>` per line.
        #[arg(long, env = "PALISIGN_API_KEYS_FILE")]
        api_keys_file: Option<PathBuf>,
        /// Comma-separated origins, overriding the policy's `origins`.
        #[arg(long, env = "PALISIGN_ORIGINS")]
        origins: Option<String>,
        /// POST every enforced deny here (best effort).
        #[arg(long, env = "PALISIGN_ALERT_WEBHOOK")]
        alert_webhook: Option<String>,
        /// Disable API-key checks. Local testing only; refused unless the
        /// bind address is loopback.
        #[arg(long, env = "PALISIGN_INSECURE_NO_AUTH", default_value_t = false)]
        insecure_no_auth: bool,
    },
    /// Run the scenario client against a running server.
    Demo {
        #[arg(long, default_value = "http://127.0.0.1:8400")]
        base_url: String,
        /// Admin API key, for the scenarios that use the decision API.
        #[arg(long, env = "PALISIGN_DEMO_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "demo/keys")]
        keys_dir: PathBuf,
    },
    /// Create demo agent keys and the demo registries.
    Keygen {
        /// Replace existing keys.
        #[arg(long)]
        force: bool,
    },
    /// Print Web Bot Auth headers for a request (for curl testing).
    Sign {
        #[arg(long)]
        key: PathBuf,
        /// The agent's key-directory URL (its identity).
        #[arg(long)]
        signature_agent: String,
        #[arg(long, default_value = "GET")]
        method: String,
        /// Absolute URL of the request.
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "")]
        body: String,
        #[arg(long, default_value_t = 300)]
        lifetime: i64,
    },
    /// Fetch a Web Bot Auth key directory the way the server would
    /// (SSRF-guarded) and list its keys.
    Directory {
        /// Key-directory URL, e.g. https://agent.example/.well-known/http-message-signatures-directory
        url: String,
    },
    /// Manage API keys.
    Apikey {
        #[command(subcommand)]
        cmd: ApikeyCmd,
    },
    /// Evidence log tools.
    Evidence {
        #[command(subcommand)]
        cmd: EvidenceCmd,
    },
    /// Registry file tools.
    Registry {
        #[command(subcommand)]
        cmd: RegistryCmd,
    },
}

#[derive(Subcommand)]
enum RegistryCmd {
    /// Sign registry files (writes <file>.sig next to each). The server
    /// requires these when the policy lists registry.signers.
    Sign {
        /// Ed25519 signing key file (base64 32-byte seed)
        #[arg(long)]
        key: PathBuf,
        files: Vec<PathBuf>,
    },
    /// Print the public key for a signing key file, for registry.signers.
    PublicKey {
        #[arg(long)]
        key: PathBuf,
    },
}

#[derive(Subcommand)]
enum ApikeyCmd {
    /// Generate a key. Prints the key once and the line for the keys file.
    New {
        #[arg(long)]
        name: String,
        /// decide, admin, or decide,admin
        #[arg(long, default_value = "decide")]
        scope: String,
    },
}

#[derive(Subcommand)]
enum EvidenceCmd {
    /// Verify a log's hash chain, optionally against a stored signed head.
    Verify {
        log: PathBuf,
        /// A head saved from GET /v1/evidence/head.
        #[arg(long)]
        anchor: Option<PathBuf>,
        /// The server's evidence public key (base64url). Without it the
        /// anchor is checked against the key it carries. Pass it as
        /// `--public-key=<key>`: a base64url key may start with "-".
        #[arg(long, allow_hyphen_values = true)]
        public_key: Option<String>,
    },
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("palisign: {msg}");
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    match Cli::parse().cmd {
        Cmd::Serve { bind, policy, registry_dir, registry_state, evidence_log, evidence_key, api_keys_file, origins, alert_webhook, insecure_no_auth } => {
            if insecure_no_auth && !bind.ip().is_loopback() {
                return fail(format!("refusing to run without API-key checks on {bind}: --insecure-no-auth needs a loopback bind"));
            }
            let policy_digest = std::fs::read(&policy).ok().map(|b| {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&b))
            });
            let mut policy = match PolicyConfig::load_unvalidated(&policy) {
                Ok(p) => p,
                Err(e) => return fail(e),
            };
            if let Some(o) = origins {
                policy.origins = o.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            }
            let api_keys = match &api_keys_file {
                Some(p) => match ApiKeys::load(p) {
                    Ok(k) => k,
                    Err(e) => return fail(e),
                },
                None => ApiKeys::default(),
            };
            let (key, created) = match evidence::load_or_create_key(&evidence_key) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            let log = match EvidenceLog::open(&evidence_log, key) {
                Ok(l) => l,
                Err(e) => return fail(e),
            };
            if created {
                println!("created evidence signing key {}", evidence_key.display());
            }
            println!("evidence public key: {}", log.public_key());
            let cfg = ServerConfig {
                policy,
                policy_digest,
                registry_dir,
                registry_state: Some(registry_state),
                evidence: log,
                api_keys,
                insecure_no_auth,
                alert_webhook,
                transport: None,
                dns: None,
            };
            let (state, warnings) = match server::build_state(cfg) {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            for w in warnings {
                eprintln!("palisign: warning: {w}");
            }
            if insecure_no_auth {
                eprintln!("palisign: warning: API-key checks are OFF (--insecure-no-auth)");
            }
            let listener = match tokio::net::TcpListener::bind(bind).await {
                Ok(l) => l,
                Err(e) => return fail(format!("bind {bind}: {e}")),
            };
            println!("palisign {} listening on http://{bind}", env!("CARGO_PKG_VERSION"));
            match server::serve(listener, state).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(e),
            }
        }
        Cmd::Demo { base_url, api_key, keys_dir } => {
            let d = demo::Demo::new(&base_url, api_key, keys_dir);
            match demo::run(&d).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(e),
            }
        }
        Cmd::Keygen { force } => match demo::keygen(Path::new("."), force) {
            Ok(log) => {
                for l in &log {
                    println!("{l}");
                }
                if log.is_empty() {
                    println!("keys already present; registries unchanged (use --force to regenerate)");
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Cmd::Sign { key, signature_agent, method, url, body, lifetime } => {
            let key = match demo::load_signing_key(&key) {
                Ok(k) => k,
                Err(e) => return fail(e),
            };
            let mut req = match RequestParts::from_target_uri(&method, &url, vec![]) {
                Ok(r) => r,
                Err(e) => return fail(e),
            };
            let opts = demo::SignOptions { lifetime, ..Default::default() };
            if let Err(e) = demo::sign_as(&key, &signature_agent, &mut req, body.as_bytes(), &opts) {
                return fail(e);
            }
            for (k, v) in &req.headers {
                println!("{k}: {v}");
            }
            ExitCode::SUCCESS
        }
        Cmd::Registry { cmd: RegistryCmd::Sign { key, files } } => {
            let key = match demo::load_signing_key(&key) {
                Ok(k) => k,
                Err(e) => return fail(e),
            };
            if files.is_empty() {
                return fail("name at least one registry file to sign");
            }
            for f in &files {
                match palisign::registry::sign_file(f, &key) {
                    Ok(sig) => println!("signed {} -> {}", f.display(), sig.display()),
                    Err(e) => return fail(e),
                }
            }
            ExitCode::SUCCESS
        }
        Cmd::Registry { cmd: RegistryCmd::PublicKey { key } } => match demo::load_signing_key(&key) {
            Ok(k) => {
                use base64::Engine;
                println!("{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k.verifying_key().as_bytes()));
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Cmd::Directory { url } => {
            let transport = match SafeHttpsTransport::new(FetchLimits::default()) {
                Ok(t) => t,
                Err(e) => return fail(e),
            };
            let cache = DirectoryCache::new(Arc::new(transport), 1, 1);
            match cache.resolve(&url).await {
                Resolution::Failed(e) => fail(format!("{url}: {e}")),
                Resolution::Keys { dir, .. } => {
                    println!("identifier: {}", dir.identifier);
                    for k in &dir.keys {
                        let note = if k.is_known_test_key() { "  (published TEST key: rejected by default)" } else { "" };
                        println!("key: {}{note}", k.thumbprint);
                    }
                    for s in &dir.skipped {
                        println!("skipped: {s}");
                    }
                    ExitCode::SUCCESS
                }
            }
        }
        Cmd::Apikey { cmd: ApikeyCmd::New { name, scope } } => match auth::generate(&name, &scope) {
            Ok((key, line)) => {
                println!("key (shown once, store it as a secret): {key}");
                println!("keys-file line: {line}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Cmd::Evidence { cmd: EvidenceCmd::Verify { log, anchor, public_key } } => {
            let text = match std::fs::read_to_string(&log) {
                Ok(t) => t,
                Err(e) => return fail(format!("{}: {e}", log.display())),
            };
            let info = match evidence::verify_chain(&text) {
                Ok(i) => i,
                Err(e) => {
                    println!("FAIL {e}");
                    return ExitCode::FAILURE;
                }
            };
            println!("OK   chain intact: {} records verified", info.count);
            if let Some(anchor) = anchor {
                let head: SignedHead =
                    match std::fs::read_to_string(&anchor).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string())) {
                        Ok(h) => h,
                        Err(e) => return fail(format!("{}: {e}", anchor.display())),
                    };
                if let Err(e) = evidence::verify_head(&head, public_key.as_deref()) {
                    println!("FAIL anchor: {e}");
                    return ExitCode::FAILURE;
                }
                if let Err(e) = evidence::verify_against_head(&info, &head) {
                    println!("FAIL {e}");
                    return ExitCode::FAILURE;
                }
                println!(
                    "OK   matches the signed head at record {}{}",
                    head.seq,
                    if public_key.is_none() { " (key not pinned: pass --public-key to pin it)" } else { "" }
                );
            }
            ExitCode::SUCCESS
        }
    }
}
