//! The agent registry: who the known bots and agents are, how to verify
//! them, and whether they are still trusted.
//!
//! Modeled on Cloudflare's verified-bots / signed-agents directory and on
//! draft-meunier-webbotauth-registry (Signature Agent Cards). Each source
//! is one curated list (a Web Bot Auth list, a Visa TAP mirror, your own
//! local list). An entry says how the agent proves itself:
//!
//! - `signature_agent`: its Web Bot Auth key-directory URL. Keys are fetched
//!   from there unless the entry pins them (`jwks`).
//! - `jwks`: pinned keys, for networks such as Visa TAP whose key store is
//!   looked up by `keyid` rather than by URL, or for offline operation.
//! - `ip_ranges` (+ `card.web_bot_auth.expected-user-agent`): for crawlers
//!   that publish IP lists instead of signing, the way Cloudflare verifies
//!   Googlebot. Weaker: it proves the network, not the request.
//!
//! Revocation is Palisign's addition (Web Bot Auth defines none): an entry
//! with status `revoked` revokes its id, its directory URL and every key it
//! lists, in every source.
//!
//! Source formats:
//! - `*.json`: Palisign registry file, see `RegistryFile`.
//! - `*.txt`: the draft's plain list, one `https://` key-directory URL or
//!   `data:application/json,` inline Signature Agent Card per line.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::directory::normalize_signature_agent;
use crate::jwk::{parse_jwks, Ed25519Jwk};

pub const LOCAL_SOURCE: &str = "local";
pub const TAG_WEB_BOT_AUTH: &str = "web-bot-auth";
pub const TAG_AGENT_BROWSER: &str = "agent-browser-auth";
pub const TAG_AGENT_PAYER: &str = "agent-payer-auth";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Active,
    Revoked,
    Pending,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Active => "active",
            Status::Revoked => "revoked",
            Status::Pending => "pending",
        }
    }
}

fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Option::<OneOrMany>::deserialize(d)? {
        None => vec![],
        Some(OneOrMany::One(s)) => vec![s],
        Some(OneOrMany::Many(v)) => v,
    })
}

/// The `web_bot_auth` object of a Signature Agent Card
/// (draft-meunier-webbotauth-registry §3.2).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WebBotAuthMeta {
    #[serde(rename = "expected-user-agent", default, deserialize_with = "one_or_many", skip_serializing_if = "Vec::is_empty")]
    pub expected_user_agent: Vec<String>,
    #[serde(rename = "rfc9309-product-token", default, skip_serializing_if = "Option::is_none")]
    pub product_token: Option<String>,
    #[serde(rename = "rfc9309-compliance", default, skip_serializing_if = "Option::is_none")]
    pub robots_compliance: Option<bool>,
    /// `fetcher` (a user asked for this request) or `crawler` (autonomous).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(rename = "targeted-content", default, skip_serializing_if = "Option::is_none")]
    pub targeted_content: Option<String>,
    #[serde(rename = "rate-expectation", default, skip_serializing_if = "Option::is_none")]
    pub rate_expectation: Option<String>,
}

/// Signature Agent Card fields Palisign uses (the rest are ignored).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AgentCard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_bot_auth: Option<WebBotAuthMeta>,
}

/// One agent as stored in a registry file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: String,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// e.g. ai-assistant, ai-crawler, search-engine, monitoring, shopping-agent
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<AgentCard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_ranges: Vec<String>,
    /// Domain suffixes for forward-confirmed reverse DNS, e.g.
    /// `googlebot.com`. A client whose IP reverse-resolves to a name under
    /// one of them, and whose name resolves back to the same IP, is
    /// verified even when it is outside `ip_ranges`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reverse_dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Signature tags this source vouches for. Default: web-bot-auth.
    #[serde(default = "default_tags")]
    pub accepted_tags: Vec<String>,
    #[serde(default)]
    pub agents: Vec<AgentRecord>,
}

fn default_tags() -> Vec<String> {
    vec![TAG_WEB_BOT_AUTH.to_string()]
}

/// An agent entry, validated and indexed.
#[derive(Clone, Debug)]
pub struct Agent {
    pub record: AgentRecord,
    /// Normalized Signature-Agent identifier, if any.
    pub directory: Option<String>,
    pub keys: Vec<Ed25519Jwk>,
    pub ip_nets: Vec<IpNet>,
}

impl Agent {
    pub fn from_record(record: AgentRecord) -> Result<(Agent, Vec<String>), String> {
        let id = record.id.trim();
        if id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
            return Err(format!("agent id {:?} is empty, too long, or has control characters", record.id));
        }
        let directory = match &record.signature_agent {
            Some(sa) => Some(normalize_signature_agent(sa).map_err(|e| format!("agent {id}: {e}"))?.1),
            None => None,
        };
        let mut warnings = Vec::new();
        let jwks = record.jwks.clone().or_else(|| record.card.as_ref().and_then(|c| c.jwks.clone()));
        let keys = match jwks {
            Some(v) => {
                let (keys, skipped) = parse_jwks(&v, true).map_err(|e| format!("agent {id}: {e}"))?;
                warnings.extend(skipped.into_iter().map(|s| format!("agent {id}: skipped {s}")));
                keys
            }
            None => vec![],
        };
        let ip_nets =
            record.ip_ranges.iter().map(|r| r.parse::<IpNet>().map_err(|_| format!("agent {id}: bad ip range {r:?}"))).collect::<Result<Vec<_>, _>>()?;
        for suffix in &record.reverse_dns {
            let ok = suffix.contains('.')
                && !suffix.starts_with('.')
                && !suffix.ends_with('.')
                && suffix.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-');
            if !ok {
                return Err(format!("agent {id}: reverse_dns suffix {suffix:?} must be a lowercase domain like googlebot.com"));
            }
        }
        if record.status == Status::Active && directory.is_none() && keys.is_empty() && ip_nets.is_empty() && record.reverse_dns.is_empty() {
            return Err(format!("agent {id}: an active agent needs signature_agent, jwks, ip_ranges or reverse_dns"));
        }
        Ok((Agent { record, directory, keys, ip_nets }, warnings))
    }

    pub fn id(&self) -> &str {
        &self.record.id
    }

    pub fn meta(&self) -> Option<&WebBotAuthMeta> {
        self.record.card.as_ref().and_then(|c| c.web_bot_auth.as_ref())
    }

    pub fn has_key(&self, thumbprint: &str) -> bool {
        self.keys.iter().any(|k| k.thumbprint == thumbprint)
    }

    /// Does this User-Agent match the card's expected-user-agent patterns
    /// (prefix match, `*` wildcard) or contain its robots.txt product token?
    pub fn matches_user_agent(&self, ua: &str) -> bool {
        let Some(meta) = self.meta() else { return false };
        meta.expected_user_agent.iter().any(|p| wildcard_match(p, ua)) || meta.product_token.as_ref().is_some_and(|t| !t.is_empty() && contains_token(ua, t))
    }

    pub fn summary(&self, source: &str) -> Value {
        let meta = self.meta();
        json!({
            "id": self.record.id,
            "source": source,
            "status": self.record.status.as_str(),
            "operator": self.record.operator,
            "category": self.record.category,
            "name": self.record.card.as_ref().and_then(|c| c.client_name.clone()),
            "signature_agent": self.directory,
            "key_thumbprints": self.keys.iter().map(|k| k.thumbprint.clone()).collect::<Vec<_>>(),
            "ip_ranges": self.record.ip_ranges,
            "trigger": meta.and_then(|m| m.trigger.clone()),
            "purpose": meta.and_then(|m| m.purpose.clone()),
            "verification_methods": self.verification_methods(),
            "note": self.record.note,
            "updated_at": self.record.updated_at,
        })
    }

    pub fn verification_methods(&self) -> Vec<&'static str> {
        let mut m = Vec::new();
        if self.directory.is_some() || !self.keys.is_empty() {
            m.push("http-message-signature");
        }
        if !self.ip_nets.is_empty() {
            m.push("ip-range");
        }
        m
    }
}

/// `pattern` is a prefix; `*` matches any run of characters.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = text;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

/// Case-insensitive search for a product token bounded by non-alphanumerics.
pub fn contains_token(haystack: &str, token: &str) -> bool {
    let h = haystack.to_ascii_lowercase();
    let t = token.to_ascii_lowercase();
    let bytes = h.as_bytes();
    let mut start = 0;
    while let Some(pos) = h[start..].find(&t) {
        let i = start + pos;
        let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let end = i + t.len();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = i + 1;
    }
    false
}

#[derive(Debug)]
pub struct Source {
    pub name: String,
    pub description: Option<String>,
    pub accepted_tags: Vec<String>,
    pub agents: Vec<Agent>,
}

impl Source {
    pub fn accepts_tag(&self, tag: &str) -> bool {
        self.accepted_tags.iter().any(|t| t == tag)
    }
}

/// An immutable, indexed view of every source. Swapped atomically on change.
#[derive(Debug, Default)]
pub struct Snapshot {
    pub sources: Vec<Source>,
    by_directory: HashMap<String, Vec<(usize, usize)>>,
    by_key: HashMap<String, Vec<(usize, usize)>>,
    by_id: HashMap<String, Vec<(usize, usize)>>,
}

pub struct Hit<'a> {
    pub source: &'a Source,
    pub agent: &'a Agent,
}

impl Snapshot {
    pub fn new(mut sources: Vec<Source>) -> Self {
        sources.sort_by(|a, b| a.name.cmp(&b.name));
        let mut snap = Snapshot { sources, ..Default::default() };
        for (si, src) in snap.sources.iter().enumerate() {
            for (ai, agent) in src.agents.iter().enumerate() {
                if let Some(d) = &agent.directory {
                    snap.by_directory.entry(d.clone()).or_default().push((si, ai));
                }
                for k in &agent.keys {
                    snap.by_key.entry(k.thumbprint.clone()).or_default().push((si, ai));
                }
                snap.by_id.entry(agent.record.id.clone()).or_default().push((si, ai));
            }
        }
        snap
    }

    fn hits(&self, idx: Option<&Vec<(usize, usize)>>) -> Vec<Hit<'_>> {
        idx.map(|v| v.iter().map(|&(s, a)| Hit { source: &self.sources[s], agent: &self.sources[s].agents[a] }).collect()).unwrap_or_default()
    }

    pub fn by_directory(&self, ident: &str) -> Vec<Hit<'_>> {
        self.hits(self.by_directory.get(ident))
    }

    pub fn by_key(&self, thumbprint: &str) -> Vec<Hit<'_>> {
        self.hits(self.by_key.get(thumbprint))
    }

    pub fn by_id(&self, id: &str) -> Vec<Hit<'_>> {
        self.hits(self.by_id.get(id))
    }

    /// Per-source status for an agent known by any of id / directory / key,
    /// and whether any source revoked any of them.
    pub fn statuses(&self, id: Option<&str>, directory: Option<&str>, thumbprint: Option<&str>) -> (BTreeMap<String, String>, bool) {
        let mut out: BTreeMap<String, String> = self.sources.iter().map(|s| (s.name.clone(), "unknown".to_string())).collect();
        let mut revoked = false;
        let mut seen: Vec<Hit> = Vec::new();
        if let Some(id) = id {
            seen.extend(self.by_id(id));
        }
        if let Some(d) = directory {
            seen.extend(self.by_directory(d));
        }
        if let Some(t) = thumbprint {
            seen.extend(self.by_key(t));
        }
        for hit in seen {
            let status = hit.agent.record.status;
            if status == Status::Revoked {
                revoked = true;
            }
            let slot = out.entry(hit.source.name.clone()).or_default();
            // revoked beats pending beats active within one source
            let rank = |s: &str| match s {
                "revoked" => 3,
                "pending" => 2,
                "active" => 1,
                _ => 0,
            };
            if rank(status.as_str()) > rank(slot) {
                *slot = status.as_str().to_string();
            }
        }
        (out, revoked)
    }

    /// Active agents that publish IP ranges containing `ip`.
    pub fn by_ip(&self, ip: IpAddr) -> Vec<Hit<'_>> {
        let mut out = Vec::new();
        for src in &self.sources {
            for agent in &src.agents {
                if agent.record.status == Status::Active && agent.ip_nets.iter().any(|n| n.contains(&ip)) {
                    out.push(Hit { source: src, agent });
                }
            }
        }
        out
    }

    /// Agents whose card says they send this User-Agent.
    pub fn by_user_agent(&self, ua: &str) -> Vec<Hit<'_>> {
        let mut out = Vec::new();
        for src in &self.sources {
            for agent in &src.agents {
                if agent.matches_user_agent(ua) {
                    out.push(Hit { source: src, agent });
                }
            }
        }
        out
    }

    pub fn list(&self) -> Vec<Value> {
        self.sources.iter().flat_map(|s| s.agents.iter().map(move |a| a.summary(&s.name))).collect()
    }

    /// Export active, signature-verified agents in the draft's text format.
    pub fn export_text(&self) -> String {
        let mut lines = vec!["# Palisign agent registry export (draft-meunier-webbotauth-registry)".to_string()];
        let mut seen = std::collections::BTreeSet::new();
        for src in &self.sources {
            for a in &src.agents {
                if a.record.status == Status::Active {
                    if let Some(d) = &a.directory {
                        if seen.insert(d.clone()) {
                            lines.push(format!("{d}  # {} ({})", a.record.id, src.name));
                        }
                    }
                }
            }
        }
        lines.join("\n") + "\n"
    }
}

fn parse_text_registry(name: &str, text: &str) -> Result<(Source, Vec<String>), String> {
    let mut agents = Vec::new();
    let mut warnings = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let record = if line.starts_with("https://") {
            AgentRecord {
                id: normalize_signature_agent(line).map_err(|e| format!("{name}.txt line {}: {e}", n + 1))?.1,
                status: Status::Active,
                operator: None,
                category: None,
                signature_agent: Some(line.to_string()),
                jwks: None,
                card: None,
                ip_ranges: vec![],
                reverse_dns: vec![],
                note: None,
                updated_at: None,
            }
        } else if let Some(data) = line.strip_prefix("data:") {
            let (meta, payload) = data.split_once(',').ok_or(format!("{name}.txt line {}: malformed data URL", n + 1))?;
            let bytes = if meta.ends_with(";base64") {
                B64.decode(payload).map_err(|_| format!("{name}.txt line {}: bad base64", n + 1))?
            } else {
                percent_encoding::percent_decode_str(payload).collect()
            };
            let card: AgentCard = serde_json::from_slice(&bytes).map_err(|e| format!("{name}.txt line {}: bad card: {e}", n + 1))?;
            let id = card
                .client_id
                .clone()
                .or_else(|| card.client_name.clone())
                .or_else(|| card.jwks_uri.clone())
                .ok_or(format!("{name}.txt line {}: card has no client_id, client_name or jwks_uri", n + 1))?;
            AgentRecord {
                id,
                status: Status::Active,
                operator: None,
                category: None,
                signature_agent: card.jwks_uri.clone(),
                jwks: None,
                card: Some(card),
                ip_ranges: vec![],
                reverse_dns: vec![],
                note: None,
                updated_at: None,
            }
        } else {
            warnings.push(format!("{name}.txt line {}: skipped entry that is neither https: nor data:", n + 1));
            continue;
        };
        let (agent, w) = Agent::from_record(record)?;
        warnings.extend(w);
        agents.push(agent);
    }
    Ok((Source { name: name.to_string(), description: None, accepted_tags: default_tags(), agents }, warnings))
}

fn parse_json_registry(name: &str, text: &str) -> Result<(Source, Vec<String>), String> {
    let file: RegistryFile = serde_json::from_str(text).map_err(|e| format!("{name}.json: {e}"))?;
    let mut warnings = Vec::new();
    let mut agents = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for rec in file.agents {
        if !ids.insert(rec.id.clone()) {
            return Err(format!("{name}.json: agent id {:?} appears twice", rec.id));
        }
        let (agent, w) = Agent::from_record(rec)?;
        warnings.extend(w);
        agents.push(agent);
    }
    Ok((Source { name: name.to_string(), description: file.description, accepted_tags: file.accepted_tags, agents }, warnings))
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Domain separation for registry file signatures.
const SIGNATURE_CONTEXT: &[u8] = b"palisign-registry-file/v1\n";

fn signature_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_os_string();
    s.push(".sig");
    PathBuf::from(s)
}

/// Sign a registry file; writes `<file>.sig` (base64url Ed25519 signature
/// over a context string plus the file's exact bytes).
pub fn sign_file(file: &Path, key: &SigningKey) -> Result<PathBuf, String> {
    let bytes = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let msg = [SIGNATURE_CONTEXT, bytes.as_slice()].concat();
    let sig = key.sign(&msg);
    let out = signature_path(file);
    fs::write(&out, B64URL.encode(sig.to_bytes()) + "\n").map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(out)
}

/// Check `<file>.sig` against any of `keys`.
pub fn verify_file(file: &Path, bytes: &[u8], keys: &[VerifyingKey]) -> Result<(), String> {
    let sig_path = signature_path(file);
    let text = fs::read_to_string(&sig_path).map_err(|_| format!("{} has no signature ({} is missing)", file.display(), sig_path.display()))?;
    let raw = B64URL.decode(text.trim()).map_err(|_| format!("{}: not base64url", sig_path.display()))?;
    let sig = Signature::from_slice(&raw).map_err(|_| format!("{}: malformed signature", sig_path.display()))?;
    let msg = [SIGNATURE_CONTEXT, bytes].concat();
    if keys.iter().any(|k| k.verify_strict(&msg, &sig).is_ok()) {
        Ok(())
    } else {
        Err(format!("{}: signature does not verify with any trusted registry signer (file changed after signing?)", file.display()))
    }
}

#[derive(Default)]
pub struct LoadOptions<'a> {
    /// Writable registry for agents added through the API.
    pub local_path: Option<&'a Path>,
    /// When non-empty, every read-only source file must be signed by one
    /// of these keys.
    pub trusted_signers: &'a [VerifyingKey],
    /// Signs the writable registry on every write and checks it on load,
    /// so edits made outside Palisign are caught.
    pub local_signer: Option<SigningKey>,
}

pub struct Registry {
    snapshot: RwLock<Arc<Snapshot>>,
    /// Read-only sources (everything except `local`), kept to rebuild snapshots.
    fixed: Mutex<Vec<Arc<SourceData>>>,
    local_path: Option<PathBuf>,
    local: Mutex<RegistryFile>,
    local_signer: Option<SigningKey>,
    /// (file name, SHA-256 hex) of every source as loaded, for the audit log.
    digests: Vec<(String, String)>,
}

/// Raw records of a read-only source, so snapshots can be rebuilt.
#[derive(Debug)]
struct SourceData {
    name: String,
    description: Option<String>,
    accepted_tags: Vec<String>,
    agents: Vec<Agent>,
}

impl Registry {
    /// Load every `*.json` / `*.txt` in `dir`, plus the writable local
    /// registry (created on first write). Returns warnings.
    pub fn load(dir: &Path, opts: LoadOptions) -> Result<(Self, Vec<String>), String> {
        let local_path = opts.local_path;
        let mut warnings = Vec::new();
        let mut fixed = Vec::new();
        let mut digests = Vec::new();
        let mut paths: Vec<PathBuf> =
            fs::read_dir(dir).map_err(|e| format!("registry dir {}: {e}", dir.display()))?.filter_map(Result::ok).map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if local_path.is_some_and(|lp| same_file(lp, &path)) {
                continue;
            }
            let Some(stem) = path.file_stem().map(|s| s.to_string_lossy().to_string()) else { continue };
            if stem == LOCAL_SOURCE {
                return Err(format!("{}: the source name \"local\" is reserved for the writable registry", path.display()));
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext != "json" && ext != "txt" {
                continue;
            }
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if !opts.trusted_signers.is_empty() {
                verify_file(&path, &bytes, opts.trusted_signers)?;
            }
            let text = String::from_utf8(bytes).map_err(|_| format!("{}: not UTF-8", path.display()))?;
            digests.push((path.file_name().unwrap().to_string_lossy().to_string(), hex::encode(Sha256::digest(text.as_bytes()))));
            let parsed = if ext == "json" { parse_json_registry(&stem, &text)? } else { parse_text_registry(&stem, &text)? };
            warnings.extend(parsed.1);
            let s = parsed.0;
            fixed.push(Arc::new(SourceData { name: s.name, description: s.description, accepted_tags: s.accepted_tags, agents: s.agents }));
        }
        let local = match local_path {
            Some(p) if p.exists() => {
                let bytes = fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
                if let Some(k) = &opts.local_signer {
                    verify_file(p, &bytes, &[k.verifying_key()])
                        .map_err(|e| format!("writable registry was changed outside Palisign, refusing to load it: {e}"))?;
                }
                digests.push((format!("{LOCAL_SOURCE} ({})", p.display()), hex::encode(Sha256::digest(&bytes))));
                let file: RegistryFile = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", p.display()))?;
                file
            }
            _ => RegistryFile { description: Some("Agents added through the registry API".into()), accepted_tags: all_tags(), agents: vec![] },
        };
        let reg = Registry {
            snapshot: RwLock::new(Arc::new(Snapshot::default())),
            fixed: Mutex::new(fixed),
            local_path: local_path.map(Path::to_path_buf),
            local: Mutex::new(local),
            local_signer: opts.local_signer,
            digests,
        };
        let local = reg.local.lock().unwrap().clone();
        reg.rebuild(&local)?;
        Ok((reg, warnings))
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.read().unwrap().clone()
    }

    /// (file, SHA-256) of every source as loaded.
    pub fn digests(&self) -> &[(String, String)] {
        &self.digests
    }

    /// The read-only source that already defines `id`, if any. Submissions
    /// may not reuse such an id: that would shadow a curated agent.
    pub fn read_only_source_of(&self, id: &str) -> Option<String> {
        self.fixed.lock().unwrap().iter().find(|s| s.agents.iter().any(|a| a.record.id == id)).map(|s| s.name.clone())
    }

    fn rebuild(&self, local: &RegistryFile) -> Result<(), String> {
        let mut sources: Vec<Source> = self
            .fixed
            .lock()
            .unwrap()
            .iter()
            .map(|d| Source { name: d.name.clone(), description: d.description.clone(), accepted_tags: d.accepted_tags.clone(), agents: d.agents.clone() })
            .collect();
        let mut agents = Vec::new();
        for rec in &local.agents {
            agents.push(Agent::from_record(rec.clone())?.0);
        }
        sources.push(Source { name: LOCAL_SOURCE.into(), description: local.description.clone(), accepted_tags: local.accepted_tags.clone(), agents });
        *self.snapshot.write().unwrap() = Arc::new(Snapshot::new(sources));
        Ok(())
    }

    fn persist(&self, local: &RegistryFile) -> Result<(), String> {
        let Some(path) = &self.local_path else { return Ok(()) };
        let tmp = path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(local).map_err(|e| e.to_string())? + "\n";
        fs::write(&tmp, text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        if let Some(k) = &self.local_signer {
            // sign the bytes about to become the file, then swap both in
            let sig = sign_file(&tmp, k)?;
            fs::rename(&sig, signature_path(path)).map_err(|e| format!("rename signature: {e}"))?;
        }
        fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))
    }

    /// Add or replace an agent in the local registry.
    pub fn upsert_local(&self, mut record: AgentRecord) -> Result<Value, String> {
        record.updated_at = Some(now_rfc3339());
        let (agent, _) = Agent::from_record(record.clone())?;
        let mut local = self.local.lock().unwrap();
        let mut next = local.clone();
        next.agents.retain(|a| a.id != record.id);
        next.agents.push(record);
        self.persist(&next)?;
        self.rebuild(&next)?;
        *local = next;
        Ok(agent.summary(LOCAL_SOURCE))
    }

    /// Change an agent's status. An agent that only exists in a read-only
    /// source gets a local override carrying its directory and keys, so a
    /// revocation covers them too.
    pub fn set_status(&self, id: &str, status: Status, note: Option<String>) -> Result<Value, String> {
        let existing_local = self.local.lock().unwrap().agents.iter().find(|a| a.id == id).cloned();
        let mut record = match existing_local {
            Some(r) => r,
            None => {
                let snap = self.snapshot();
                let hit = snap.by_id(id).into_iter().next().ok_or(format!("no agent with id {id:?}"))?;
                let keys: Vec<Value> = hit.agent.keys.iter().map(Ed25519Jwk::to_json).collect();
                AgentRecord {
                    id: id.to_string(),
                    status,
                    operator: hit.agent.record.operator.clone(),
                    category: hit.agent.record.category.clone(),
                    signature_agent: hit.agent.directory.clone(),
                    jwks: if keys.is_empty() { None } else { Some(json!({ "keys": keys })) },
                    card: hit.agent.record.card.clone(),
                    ip_ranges: hit.agent.record.ip_ranges.clone(),
                    reverse_dns: hit.agent.record.reverse_dns.clone(),
                    note: None,
                    updated_at: None,
                }
            }
        };
        record.status = status;
        if note.is_some() {
            record.note = note;
        }
        self.upsert_local(record)
    }
}

pub fn all_tags() -> Vec<String> {
    vec![TAG_WEB_BOT_AUTH.into(), TAG_AGENT_BROWSER.into(), TAG_AGENT_PAYER.into()]
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const X: &str = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
    const T: &str = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";

    fn write(dir: &Path, name: &str, body: &str) {
        fs::write(dir.join(name), body).unwrap();
    }

    fn sample_dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "webbotauth.json",
            &json!({
                "agents": [
                    {"id": "shopbot", "status": "active", "operator": "acme",
                     "signature_agent": "https://shopbot.example/.well-known/http-message-signatures-directory",
                     "jwks": {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": X}]}},
                    {"id": "crawler", "status": "active", "ip_ranges": ["66.249.64.0/27"],
                     "card": {"web_bot_auth": {"expected-user-agent": "Mozilla/5.0 (compatible; Crawler/2.1*", "rfc9309-product-token": "Crawler"}}}
                ]
            })
            .to_string(),
        );
        write(d.path(), "visa-tap.json", &json!({"accepted_tags": ["agent-browser-auth"], "agents": [{"id": "shopbot", "status": "revoked", "jwks": {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": X}]}}]}).to_string());
        write(d.path(), "open.txt", "# a list\nhttps://other.example/.well-known/http-message-signatures-directory\n\ndata:application/json,%7B%22client_name%22%3A%22Inline%22%2C%22jwks_uri%22%3A%22https%3A%2F%2Finline.example%2Fkeys%22%7D\n");
        d
    }

    #[test]
    fn loads_json_and_text_sources_and_indexes_them() {
        let d = sample_dir();
        let (reg, warnings) = Registry::load(d.path(), LoadOptions::default()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let snap = reg.snapshot();
        assert_eq!(snap.sources.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["local", "open", "visa-tap", "webbotauth"]);
        assert_eq!(snap.by_key(T).len(), 2);
        assert_eq!(snap.by_directory("https://shopbot.example/.well-known/http-message-signatures-directory").len(), 1);
        assert_eq!(snap.by_directory("https://inline.example/keys")[0].agent.id(), "Inline");
        let (statuses, revoked) = snap.statuses(Some("shopbot"), None, Some(T));
        assert!(revoked, "revoked in visa-tap revokes everywhere");
        assert_eq!(statuses["visa-tap"], "revoked");
        assert_eq!(statuses["webbotauth"], "active");
        assert_eq!(statuses["open"], "unknown");
    }

    #[test]
    fn ip_and_user_agent_lookup() {
        let d = sample_dir();
        let (reg, _) = Registry::load(d.path(), LoadOptions::default()).unwrap();
        let snap = reg.snapshot();
        assert_eq!(snap.by_ip("66.249.64.5".parse().unwrap())[0].agent.id(), "crawler");
        assert!(snap.by_ip("66.249.65.5".parse().unwrap()).is_empty());
        assert_eq!(snap.by_user_agent("Mozilla/5.0 (compatible; Crawler/2.1; +https://x)").len(), 1);
        assert_eq!(snap.by_user_agent("SomethingCrawler/1").len(), 0, "token must be bounded");
        assert_eq!(snap.by_user_agent("Mozilla/5.0 crawler/9").len(), 1, "product token match");
    }

    #[test]
    fn local_writes_persist_and_override_read_only_sources() {
        let d = sample_dir();
        let state_dir = tempfile::tempdir().unwrap();
        let local = state_dir.path().join("state.json");
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let opts = || LoadOptions { local_path: Some(&local), local_signer: Some(key.clone()), ..Default::default() };
        let (reg, _) = Registry::load(d.path(), opts()).unwrap();
        reg.set_status("crawler", Status::Revoked, Some("abuse report".into())).unwrap();
        assert!(reg.snapshot().statuses(Some("crawler"), None, None).1);
        assert_eq!(reg.read_only_source_of("crawler").as_deref(), Some("webbotauth"));
        // reload from disk: still revoked
        let (reg2, _) = Registry::load(d.path(), opts()).unwrap();
        let (st, revoked) = reg2.snapshot().statuses(Some("crawler"), None, None);
        assert!(revoked);
        assert_eq!(st["local"], "revoked");
        assert!(reg.set_status("nobody", Status::Revoked, None).is_err());

        // an edit made outside Palisign (here: un-revoking) is refused
        let text = fs::read_to_string(&local).unwrap().replace("\"revoked\"", "\"active\"");
        fs::write(&local, text).unwrap();
        let err = Registry::load(d.path(), opts()).err().unwrap();
        assert!(err.contains("changed outside Palisign"), "{err}");
    }

    #[test]
    fn signed_sources_are_required_when_signers_are_configured() {
        let d = sample_dir();
        let signer = SigningKey::generate(&mut rand_core::OsRng);
        let trusted = [signer.verifying_key()];
        let opts = || LoadOptions { trusted_signers: &trusted, ..Default::default() };
        let err = Registry::load(d.path(), opts()).err().unwrap();
        assert!(err.contains("has no signature"), "{err}");
        for f in ["webbotauth.json", "visa-tap.json", "open.txt"] {
            sign_file(&d.path().join(f), &signer).unwrap();
        }
        let (reg, _) = Registry::load(d.path(), opts()).unwrap();
        assert_eq!(reg.digests().len(), 3);
        // a key added after signing breaks the signature
        let path = d.path().join("visa-tap.json");
        let text = fs::read_to_string(&path).unwrap().replace("revoked", "active");
        fs::write(&path, text).unwrap();
        assert!(Registry::load(d.path(), opts()).err().unwrap().contains("does not verify"));
        // and a signature from an untrusted key is no better than none
        sign_file(&path, &SigningKey::generate(&mut rand_core::OsRng)).unwrap();
        assert!(Registry::load(d.path(), opts()).is_err());
    }

    #[test]
    fn invalid_entries_are_rejected() {
        let bad = [
            json!({"id": "x", "status": "active"}),
            json!({"id": "x", "status": "active", "reverse_dns": [".googlebot.com"]}),
            json!({"id": "x", "status": "active", "reverse_dns": ["com"]}),
            json!({"id": "x", "status": "active", "signature_agent": "http://insecure.example/keys"}),
            json!({"id": "x", "status": "active", "signature_agent": "https://10.0.0.1/keys"}),
            json!({"id": "x", "status": "active", "ip_ranges": ["not-a-cidr"]}),
            json!({"id": "", "status": "active", "ip_ranges": ["1.2.3.0/24"]}),
        ];
        for rec in bad {
            let rec: AgentRecord = serde_json::from_value(rec).unwrap();
            assert!(Agent::from_record(rec).is_err());
        }
    }

    #[test]
    fn wildcard_and_token_matching() {
        assert!(wildcard_match("Mozilla/5.0 *Bot/1.0", "Mozilla/5.0 (compatible) Bot/1.0 extra"));
        assert!(!wildcard_match("Mozilla/5.0 *Bot/1.0", "curl/8"));
        assert!(contains_token("Mozilla/5.0 (compatible; GPTBot/1.1)", "gptbot"));
        assert!(!contains_token("NotGPTBotX", "GPTBot"));
    }
}
