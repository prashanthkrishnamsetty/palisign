//! Web Bot Auth key-directory discovery and caching
//! (draft-ietf-webbotauth-httpsig-protocol §5.5, §6.10, Appendix C.3-C.5).
//!
//! Rules this cache follows:
//! - The identifier is the fetched URL without its query.
//! - A directory that resolves replaces whatever was cached, even when it
//!   drops a key. That is how a removed key stops verifying.
//! - A failed fetch is not evidence: it never evicts cached keys, so an
//!   operator's outage does not revoke their keys everywhere at once.
//! - Failures are negatively cached for at most five minutes.
//! - Concurrent lookups of one URL share a single fetch, and the number of
//!   fetches in flight is capped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use url::Url;

use crate::jwk::{parse_jwks, Ed25519Jwk};
use crate::net::{check_fetchable_url, Transport};

pub const WELL_KNOWN_PATH: &str = "/.well-known/http-message-signatures-directory";
pub const DIRECTORY_MEDIA_TYPE: &str = "application/http-message-signatures-directory+json";
const ACCEPT: &str = "application/http-message-signatures-directory+json, application/jwk-set+json;q=0.9";

const MIN_FRESHNESS: Duration = Duration::from_secs(60);
const MAX_FRESHNESS: Duration = Duration::from_secs(24 * 3600);
const DEFAULT_FRESHNESS: Duration = Duration::from_secs(3600);
const FAILURE_BACKOFF: Duration = Duration::from_secs(60);
const MAX_FAILURE_BACKOFF: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub struct Directory {
    /// Normalized identifier: the URL without query or fragment.
    pub identifier: String,
    pub keys: Vec<Ed25519Jwk>,
    pub skipped: Vec<String>,
}

impl Directory {
    pub fn key(&self, keyid: &str) -> Option<&Ed25519Jwk> {
        self.keys.iter().find(|k| k.thumbprint == keyid)
    }
}

#[derive(Debug)]
pub enum Resolution {
    /// `stale` is true when a refresh failed and we fell back to cached keys.
    Keys {
        dir: Arc<Directory>,
        stale: bool,
    },
    Failed(String),
}

struct Entry {
    dir: Option<Arc<Directory>>,
    fresh_until: Instant,
    retry_after: Option<Instant>,
    failures: u32,
    last_error: Option<String>,
}

pub struct DirectoryCache {
    transport: Arc<dyn Transport>,
    entries: Mutex<HashMap<String, Entry>>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    fetch_slots: tokio::sync::Semaphore,
    max_entries: usize,
}

/// Parse a Signature-Agent member value into (URL to fetch, identifier).
pub fn normalize_signature_agent(raw: &str) -> Result<(Url, String), String> {
    let url = Url::parse(raw).map_err(|_| format!("Signature-Agent {raw:?} is not an absolute URL"))?;
    check_fetchable_url(&url)?;
    let mut ident = url.clone();
    ident.set_query(None);
    ident.set_fragment(None);
    let mut fetch = url;
    fetch.set_fragment(None);
    Ok((fetch, ident.to_string()))
}

fn media_type(content_type: Option<&str>) -> String {
    content_type.unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

fn freshness(cache_control: Option<&str>) -> Duration {
    let Some(cc) = cache_control else { return DEFAULT_FRESHNESS };
    let mut max_age = None;
    for directive in cc.split(',') {
        let d = directive.trim().to_ascii_lowercase();
        if d == "no-store" || d == "no-cache" {
            return MIN_FRESHNESS;
        }
        if let Some(v) = d.strip_prefix("s-maxage=").or_else(|| d.strip_prefix("max-age=")) {
            if let Ok(secs) = v.trim_matches('"').parse::<u64>() {
                max_age = Some(Duration::from_secs(secs));
            }
        }
    }
    max_age.unwrap_or(DEFAULT_FRESHNESS).clamp(MIN_FRESHNESS, MAX_FRESHNESS)
}

impl DirectoryCache {
    pub fn new(transport: Arc<dyn Transport>, max_concurrent_fetches: usize, max_entries: usize) -> Self {
        DirectoryCache {
            transport,
            entries: Mutex::new(HashMap::new()),
            locks: Mutex::new(HashMap::new()),
            fetch_slots: tokio::sync::Semaphore::new(max_concurrent_fetches.max(1)),
            max_entries,
        }
    }

    /// Whether resolving this URL right now would be answered from cache
    /// (fresh keys, or a recent failure), i.e. would not cost a fetch.
    pub fn answers_from_cache(&self, signature_agent: &str) -> bool {
        match normalize_signature_agent(signature_agent) {
            Ok((_, ident)) => self.cached(&ident, Instant::now()).is_some(),
            Err(_) => true, // rejected without a fetch
        }
    }

    /// What we would answer without touching the network, if anything.
    fn cached(&self, ident: &str, now: Instant) -> Option<Resolution> {
        let entries = self.entries.lock().unwrap();
        let entry = entries.get(ident)?;
        if let Some(dir) = &entry.dir {
            if now < entry.fresh_until {
                return Some(Resolution::Keys { dir: dir.clone(), stale: false });
            }
        }
        if entry.retry_after.is_some_and(|t| now < t) {
            return Some(match &entry.dir {
                Some(dir) => Resolution::Keys { dir: dir.clone(), stale: true },
                None => Resolution::Failed(entry.last_error.clone().unwrap_or_else(|| "discovery failed recently".into())),
            });
        }
        None
    }

    pub async fn resolve(&self, signature_agent: &str) -> Resolution {
        let (fetch_url, ident) = match normalize_signature_agent(signature_agent) {
            Ok(v) => v,
            Err(e) => return Resolution::Failed(e),
        };
        if let Some(hit) = self.cached(&ident, Instant::now()) {
            return hit;
        }

        let lock = {
            let mut locks = self.locks.lock().unwrap();
            if !locks.contains_key(&ident) && locks.len() >= self.max_entries {
                return Resolution::Failed("discovery cache is full; not fetching new directories".into());
            }
            locks.entry(ident.clone()).or_default().clone()
        };
        let _guard = lock.lock().await;
        // Someone else may have refreshed it while we waited.
        if let Some(hit) = self.cached(&ident, Instant::now()) {
            return hit;
        }

        let result = match self.fetch_slots.try_acquire() {
            Ok(_permit) => self.fetch(&fetch_url, &ident).await,
            Err(_) => Err("too many directory fetches in flight".to_string()),
        };

        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap();
        let entry = entries.entry(ident.clone()).or_insert(Entry { dir: None, fresh_until: now, retry_after: None, failures: 0, last_error: None });
        match result {
            Ok((dir, fresh_for)) => {
                let dir = Arc::new(dir);
                entry.dir = Some(dir.clone());
                entry.fresh_until = now + fresh_for;
                entry.retry_after = None;
                entry.failures = 0;
                entry.last_error = None;
                Resolution::Keys { dir, stale: false }
            }
            Err(e) => {
                entry.failures = entry.failures.saturating_add(1);
                let backoff = FAILURE_BACKOFF.saturating_mul(1 << entry.failures.min(3)).min(MAX_FAILURE_BACKOFF);
                entry.retry_after = Some(now + backoff);
                entry.last_error = Some(e.clone());
                match &entry.dir {
                    Some(dir) => Resolution::Keys { dir: dir.clone(), stale: true },
                    None => Resolution::Failed(e),
                }
            }
        }
    }

    async fn fetch(&self, url: &Url, ident: &str) -> Result<(Directory, Duration), String> {
        let resp = self.transport.get(url, ACCEPT).await?;
        if resp.status != 200 {
            return Err(format!("directory returned HTTP {}", resp.status));
        }
        let well_known = url.path() == WELL_KNOWN_PATH;
        let mt = media_type(resp.content_type.as_deref());
        let acceptable =
            if well_known { mt == DIRECTORY_MEDIA_TYPE } else { [DIRECTORY_MEDIA_TYPE, "application/jwk-set+json", "application/json"].contains(&mt.as_str()) };
        if !acceptable {
            return Err(format!("directory served with media type {mt:?}"));
        }
        let json: Value = serde_json::from_slice(&resp.body).map_err(|_| "directory is not JSON".to_string())?;
        let (keys, skipped) = parse_jwks(&json, well_known)?;
        Ok((Directory { identifier: ident.to_string(), keys, skipped }, freshness(resp.cache_control.as_deref())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{BoxFuture, HttpResponse};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const X1: &str = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
    const URL: &str = "https://agent.example/.well-known/http-message-signatures-directory";

    struct Fake {
        responses: Mutex<Vec<Result<HttpResponse, String>>>,
        calls: AtomicUsize,
    }

    impl Fake {
        fn new(responses: Vec<Result<HttpResponse, String>>) -> Arc<Self> {
            Arc::new(Fake { responses: Mutex::new(responses), calls: AtomicUsize::new(0) })
        }
    }

    impl Transport for Fake {
        fn get<'a>(&'a self, _url: &'a Url, _accept: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let next = self.responses.lock().unwrap().remove(0);
            Box::pin(async move { next })
        }
    }

    fn ok(keys: Value, max_age: u64) -> Result<HttpResponse, String> {
        Ok(HttpResponse {
            status: 200,
            content_type: Some(DIRECTORY_MEDIA_TYPE.into()),
            cache_control: Some(format!("max-age={max_age}")),
            body: serde_json::to_vec(&json!({ "keys": keys })).unwrap(),
        })
    }

    fn expire(cache: &DirectoryCache) {
        for e in cache.entries.lock().unwrap().values_mut() {
            e.fresh_until = Instant::now() - Duration::from_secs(1);
            e.retry_after = None;
        }
    }

    #[tokio::test]
    async fn caches_fresh_directories() {
        let fake = Fake::new(vec![ok(json!([{"kty": "OKP", "crv": "Ed25519", "x": X1}]), 600)]);
        let cache = DirectoryCache::new(fake.clone(), 4, 100);
        for _ in 0..3 {
            match cache.resolve(URL).await {
                Resolution::Keys { dir, stale } => {
                    assert!(!stale);
                    assert!(dir.key("poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U").is_some());
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn failed_refresh_keeps_cached_keys() {
        let fake = Fake::new(vec![ok(json!([{"kty": "OKP", "crv": "Ed25519", "x": X1}]), 600), Err("connection refused".into())]);
        let cache = DirectoryCache::new(fake.clone(), 4, 100);
        cache.resolve(URL).await;
        expire(&cache);
        match cache.resolve(URL).await {
            Resolution::Keys { dir, stale } => {
                assert!(stale);
                assert_eq!(dir.keys.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        // and the failure is negatively cached: no immediate refetch
        cache.resolve(URL).await;
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn newer_directory_without_the_key_removes_it() {
        let fake = Fake::new(vec![ok(json!([{"kty": "OKP", "crv": "Ed25519", "x": X1}]), 600), ok(json!([]), 600)]);
        let cache = DirectoryCache::new(fake, 4, 100);
        cache.resolve(URL).await;
        expire(&cache);
        match cache.resolve(URL).await {
            Resolution::Keys { dir, stale } => {
                assert!(!stale);
                assert!(dir.keys.is_empty());
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn rejects_wrong_status_media_type_and_kid() {
        let bad_status = Ok(HttpResponse { status: 302, content_type: None, cache_control: None, body: vec![] });
        let bad_type = Ok(HttpResponse { status: 200, content_type: Some("application/json".into()), cache_control: None, body: b"{\"keys\":[]}".to_vec() });
        for resp in [bad_status, bad_type] {
            let cache = DirectoryCache::new(Fake::new(vec![resp]), 4, 100);
            assert!(matches!(cache.resolve(URL).await, Resolution::Failed(_)));
        }
        let wrong_kid = ok(json!([{"kty": "OKP", "crv": "Ed25519", "x": X1, "kid": "my-label"}]), 600);
        let cache = DirectoryCache::new(Fake::new(vec![wrong_kid]), 4, 100);
        match cache.resolve(URL).await {
            Resolution::Keys { dir, .. } => {
                assert!(dir.keys.is_empty());
                assert_eq!(dir.skipped.len(), 1);
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn refuses_non_public_urls_without_fetching() {
        let fake = Fake::new(vec![]);
        let cache = DirectoryCache::new(fake.clone(), 4, 100);
        assert!(matches!(cache.resolve("https://169.254.169.254/latest").await, Resolution::Failed(_)));
        assert!(matches!(cache.resolve("http://agent.example/x").await, Resolution::Failed(_)));
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn identifier_drops_query_and_freshness_is_clamped() {
        let (fetch, ident) = normalize_signature_agent("https://Agent.Example:443/keys?v=2#frag").unwrap();
        assert_eq!(fetch.as_str(), "https://agent.example/keys?v=2");
        assert_eq!(ident, "https://agent.example/keys");
        assert_eq!(freshness(Some("max-age=5")), MIN_FRESHNESS);
        assert_eq!(freshness(Some("public, max-age=999999")), MAX_FRESHNESS);
        assert_eq!(freshness(Some("max-age=600")), Duration::from_secs(600));
        assert_eq!(freshness(None), DEFAULT_FRESHNESS);
    }
}
