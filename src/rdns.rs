//! Forward-confirmed reverse DNS (FCrDNS) for crawlers that do not sign.
//!
//! This is the check Google, Bing and others document for verifying their
//! crawlers: reverse-resolve the client IP to a host name, require the name
//! to end in the operator's domain (e.g. `googlebot.com`), then resolve the
//! name forward and require the original IP among the answers. The reverse
//! answer alone proves nothing (whoever controls the IP's PTR zone chooses
//! it); the forward step ties it to the operator's own DNS.
//!
//! Used only as a fallback when the client IP is outside the registry's
//! published ranges, so stale range lists do not turn real crawlers into
//! "impostors". Results are cached and lookups are budgeted, because the
//! request decides which IP we look up.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::net::BoxFuture;
use crate::state::Budget;

const LOOKUP_TIMEOUT: Duration = Duration::from_millis(1500);
const POSITIVE_TTL: Duration = Duration::from_secs(3600);
const NEGATIVE_TTL: Duration = Duration::from_secs(600);

pub trait Dns: Send + Sync {
    /// PTR lookup: the host name for an address.
    fn reverse(&self, ip: IpAddr) -> BoxFuture<'_, Result<String, String>>;
    /// A/AAAA lookup.
    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, String>>;
}

/// The operating system's resolver.
pub struct SystemDns;

impl Dns for SystemDns {
    fn reverse(&self, ip: IpAddr) -> BoxFuture<'_, Result<String, String>> {
        Box::pin(async move {
            let task = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip));
            match tokio::time::timeout(LOOKUP_TIMEOUT, task).await {
                Err(_) => Err("reverse lookup timed out".into()),
                Ok(Err(e)) => Err(format!("reverse lookup failed: {e}")),
                Ok(Ok(Err(e))) => Err(format!("no reverse DNS name: {e}")),
                Ok(Ok(Ok(name))) => Ok(name),
            }
        })
    }

    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            match tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name, 0))).await {
                Err(_) => Err("forward lookup timed out".into()),
                Ok(Err(e)) => Err(format!("forward lookup failed: {e}")),
                Ok(Ok(addrs)) => Ok(addrs.map(|a| a.ip()).collect()),
            }
        })
    }
}

fn under(host: &str, suffix: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let s = suffix.trim_end_matches('.').to_ascii_lowercase();
    h == s || h.ends_with(&format!(".{s}"))
}

/// (cached until, forward-confirmed host name or the reason it failed)
type CacheEntry = (Instant, Result<String, String>);

pub struct CrawlerDns {
    dns: Arc<dyn Dns>,
    cache: Mutex<HashMap<IpAddr, CacheEntry>>,
    budget: Budget,
    max_entries: usize,
}

impl CrawlerDns {
    pub fn new(dns: Arc<dyn Dns>, lookups_per_minute: u32) -> Self {
        CrawlerDns { dns, cache: Mutex::new(HashMap::new()), budget: Budget::new(lookups_per_minute), max_entries: 50_000 }
    }

    async fn confirmed_host(&self, ip: IpAddr) -> Result<String, String> {
        let now = Instant::now();
        if let Some((until, r)) = self.cache.lock().unwrap().get(&ip) {
            if now < *until {
                return r.clone();
            }
        }
        if !self.budget.take() {
            return Err("reverse DNS budget exhausted".into()); // not cached: transient
        }
        let result = async {
            let name = self.dns.reverse(ip).await?;
            if name.parse::<IpAddr>().is_ok() {
                return Err("address has no reverse DNS name".to_string());
            }
            let addrs = self.dns.forward(&name).await?;
            if addrs.contains(&ip) {
                Ok(name.trim_end_matches('.').to_ascii_lowercase())
            } else {
                Err(format!("{name} does not resolve back to {ip}"))
            }
        }
        .await;
        let ttl = if result.is_ok() { POSITIVE_TTL } else { NEGATIVE_TTL };
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= self.max_entries {
            cache.retain(|_, (until, _)| now < *until);
        }
        if cache.len() < self.max_entries {
            cache.insert(ip, (now + ttl, result.clone()));
        }
        result
    }

    /// Ok(host) when `ip` forward-confirms to a name under one of `suffixes`.
    pub async fn confirm(&self, ip: IpAddr, suffixes: &[String]) -> Result<String, String> {
        let host = self.confirmed_host(ip).await?;
        if suffixes.iter().any(|s| under(&host, s)) {
            Ok(host)
        } else {
            Err(format!("{ip} is {host}, which is not under {}", suffixes.join(", ")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fake {
        ptr: HashMap<IpAddr, String>,
        a: HashMap<String, Vec<IpAddr>>,
        calls: AtomicUsize,
    }

    impl Dns for Fake {
        fn reverse(&self, ip: IpAddr) -> BoxFuture<'_, Result<String, String>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let r = self.ptr.get(&ip).cloned().ok_or_else(|| "NXDOMAIN".to_string());
            Box::pin(async move { r })
        }
        fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
            let r = self.a.get(name).cloned().ok_or_else(|| "NXDOMAIN".to_string());
            Box::pin(async move { r })
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn fake() -> Arc<Fake> {
        Arc::new(Fake {
            ptr: HashMap::from([
                (ip("192.0.2.10"), "crawl-192-0-2-10.googlebot.com".to_string()),
                // attacker controls its own PTR record and points it at googlebot.com
                (ip("198.51.100.7"), "crawl-1.googlebot.com".to_string()),
                (ip("203.0.113.9"), "host.evil-googlebot.com".to_string()),
            ]),
            a: HashMap::from([
                ("crawl-192-0-2-10.googlebot.com".to_string(), vec![ip("192.0.2.10")]),
                ("crawl-1.googlebot.com".to_string(), vec![ip("192.0.2.99")]),
                ("host.evil-googlebot.com".to_string(), vec![ip("203.0.113.9")]),
            ]),
            calls: AtomicUsize::new(0),
        })
    }

    #[tokio::test]
    async fn forward_confirmation_is_required() {
        let f = fake();
        let c = CrawlerDns::new(f.clone(), 100);
        let g = vec!["googlebot.com".to_string()];
        assert_eq!(c.confirm(ip("192.0.2.10"), &g).await.unwrap(), "crawl-192-0-2-10.googlebot.com");
        assert!(c.confirm(ip("198.51.100.7"), &g).await.unwrap_err().contains("does not resolve back"), "a forged PTR alone is not enough");
        assert!(c.confirm(ip("203.0.113.9"), &g).await.is_err(), "suffix must be a real label boundary");
        assert!(c.confirm(ip("192.0.2.200"), &g).await.is_err());
        // cached: no new lookups
        let before = f.calls.load(Ordering::SeqCst);
        let _ = c.confirm(ip("192.0.2.10"), &g).await;
        let _ = c.confirm(ip("198.51.100.7"), &g).await;
        assert_eq!(f.calls.load(Ordering::SeqCst), before);
    }

    #[tokio::test]
    async fn lookups_are_budgeted() {
        let c = CrawlerDns::new(fake(), 1);
        let g = vec!["googlebot.com".to_string()];
        let _ = c.confirm(ip("192.0.2.200"), &g).await;
        assert!(c.confirm(ip("192.0.2.201"), &g).await.unwrap_err().contains("budget"));
    }
}
