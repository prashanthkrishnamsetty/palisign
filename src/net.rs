//! Outbound HTTPS for key-directory discovery, guarded against SSRF.
//!
//! The Signature-Agent URL comes from an untrusted request, so every fetch
//! follows draft-ietf-webbotauth-httpsig-protocol §6.7: HTTPS only, no
//! redirects, no proxies, bounded size and time, and no connections to
//! loopback, private, link-local or other non-public addresses. The DNS
//! resolver filters addresses before connecting, so DNS rebinding cannot
//! slip a private address in after the check.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub cache_control: Option<String>,
    pub body: Vec<u8>,
}

/// Fetches a URL. The real implementation is [`SafeHttpsTransport`]; tests
/// substitute an in-memory one.
pub trait Transport: Send + Sync {
    fn get<'a>(&'a self, url: &'a Url, accept: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>>;
}

#[derive(Clone, Copy, Debug)]
pub struct FetchLimits {
    pub max_bytes: usize,
    pub timeout: Duration,
}

impl Default for FetchLimits {
    fn default() -> Self {
        FetchLimits { max_bytes: 64 * 1024, timeout: Duration::from_secs(3) }
    }
}

/// Is this address on the public internet? Conservative: anything special
/// purpose, private, loopback, link-local, multicast, documentation or
/// reserved is rejected, including IPv4 embedded in IPv6.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0                                   // 0.0.0.0/8 "this network"
        || o[0] == 10                             // 10/8 private
        || (o[0] == 100 && (o[1] & 0xc0) == 64)   // 100.64/10 CGNAT
        || o[0] == 127                            // loopback
        || (o[0] == 169 && o[1] == 254)           // link-local (cloud metadata lives here)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)   // 172.16/12 private
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24 IETF assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 6to4 relay anycast
        || (o[0] == 192 && o[1] == 168)           // 192.168/16 private
        || (o[0] == 198 && (o[1] & 0xfe) == 18)   // 198.18/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)  // TEST-NET-3
        || o[0] >= 224) // multicast 224/4, reserved 240/4, broadcast
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    if s[0] == 0x0064 && s[1] == 0xff9b {
        // NAT64 64:ff9b::/96 (and the local-use 64:ff9b:1::/48): judge the embedded IPv4
        if s[2] != 0 {
            return false;
        }
        return is_public_v4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8));
    }
    if s[0] == 0x2002 {
        // 6to4: embedded IPv4 in segments 1-2
        return is_public_v4(Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8));
    }
    !(ip.is_unspecified()
        || ip.is_loopback()
        || s[0..6] == [0, 0, 0, 0, 0, 0]           // ::/96 IPv4-compatible (deprecated)
        || (s[0] == 0x0100 && s[1..4] == [0, 0, 0]) // 100::/64 discard
        || (s[0] == 0x2001 && s[1] < 0x0200)     // 2001::/23 IETF special purpose
        || (s[0] == 0x2001 && s[1] == 0x0db8)      // documentation
        || (s[0] & 0xfe00) == 0xfc00               // fc00::/7 unique local
        || (s[0] & 0xffc0) == 0xfe80               // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0               // fec0::/10 site-local (deprecated)
        || (s[0] & 0xff00) == 0xff00) // multicast
}

/// Reject URLs we will never fetch, before any network activity.
pub fn check_fetchable_url(url: &Url) -> Result<(), String> {
    if url.scheme() != "https" {
        return Err("directory URL must use https".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("directory URL must not carry credentials".into());
    }
    match url.host() {
        None => Err("directory URL has no host".into()),
        Some(Host::Ipv4(v4)) if !is_public_v4(v4) => Err(format!("directory host {v4} is not a public address")),
        Some(Host::Ipv6(v6)) if !is_public_v6(v6) => Err(format!("directory host {v6} is not a public address")),
        Some(Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") || d.ends_with(".localhost") => Err("directory host is localhost".into()),
        _ => Ok(()),
    }
}

/// DNS resolver that drops non-public addresses, and fails if none remain.
struct PublicOnlyResolver;

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?
                .filter(|a| is_public_ip(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} resolves only to non-public addresses").into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

pub struct SafeHttpsTransport {
    client: reqwest::Client,
    limits: FetchLimits,
}

impl SafeHttpsTransport {
    pub fn new(limits: FetchLimits) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(limits.timeout)
            .connect_timeout(limits.timeout)
            .dns_resolver(Arc::new(PublicOnlyResolver))
            .user_agent(concat!("Palisign/", env!("CARGO_PKG_VERSION"), " (key-directory-fetch)"))
            .build()
            .map_err(|e| format!("cannot build HTTP client: {e}"))?;
        Ok(SafeHttpsTransport { client, limits })
    }
}

impl Transport for SafeHttpsTransport {
    fn get<'a>(&'a self, url: &'a Url, accept: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
        Box::pin(async move {
            check_fetchable_url(url)?;
            let mut resp = self.client.get(url.clone()).header("accept", accept).send().await.map_err(|e| format!("fetch failed: {e}"))?;
            if resp.content_length().is_some_and(|n| n as usize > self.limits.max_bytes) {
                return Err(format!("directory is larger than {} bytes", self.limits.max_bytes));
            }
            let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
            let content_type = header("content-type");
            let cache_control = header("cache-control");
            let status = resp.status().as_u16();
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| format!("read failed: {e}"))? {
                if body.len() + chunk.len() > self.limits.max_bytes {
                    return Err(format!("directory is larger than {} bytes", self.limits.max_bytes));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(HttpResponse { status, content_type, cache_control, body })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn private_and_special_addresses_are_not_public() {
        for s in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "::127.0.0.1",
        ] {
            assert!(!is_public_ip(ip(s)), "{s} should be rejected");
        }
    }

    #[test]
    fn ordinary_public_addresses_pass() {
        for s in ["1.1.1.1", "8.8.8.8", "104.16.0.1", "172.32.0.1", "2606:4700::1111", "::ffff:1.1.1.1", "64:ff9b::808:808"] {
            assert!(is_public_ip(ip(s)), "{s} should be allowed");
        }
    }

    #[test]
    fn url_precheck() {
        let bad = [
            "http://example.com/x",
            "https://127.0.0.1/x",
            "https://[::1]/x",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/x",
            "https://a.localhost/x",
            "https://user:pw@example.com/x",
        ];
        for u in bad {
            assert!(check_fetchable_url(&Url::parse(u).unwrap()).is_err(), "{u}");
        }
        assert!(check_fetchable_url(&Url::parse("https://agent.example.com/.well-known/http-message-signatures-directory").unwrap()).is_ok());
    }
}
