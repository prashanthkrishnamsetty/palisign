//! API-key authentication for the decision and admin APIs.
//!
//! Keys are bearer tokens (`Authorization: Bearer psk_...`), the scheme the
//! Palisign developer docs already describe. Only SHA-256 hashes are
//! stored. Every configured key is compared in constant time, so timing
//! does not reveal which key, or how much of one, matched.
//!
//! Keys file (`PALISIGN_API_KEYS_FILE`), one key per line:
//!     <name> <scope[,scope]> <sha256-hex>
//! Scopes: `decide` (POST /v1/decisions) and `admin` (everything else
//! under /v1, /stats). `admin` implies `decide`.
//!
//! With no keys configured every protected route answers 401. That is the
//! fail-closed default, not an error.

use std::fs;
use std::path::Path;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use rand_core::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Decide,
    Admin,
}

#[derive(Clone, Debug)]
struct ApiKey {
    name: String,
    scopes: Vec<Scope>,
    hash: [u8; 32],
}

#[derive(Clone, Debug, Default)]
pub struct ApiKeys {
    keys: Vec<ApiKey>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    /// No or unknown credential: 401
    Unauthenticated,
    /// Valid key without the scope: 403
    Forbidden,
}

fn parse_scope(s: &str) -> Result<Scope, String> {
    match s {
        "decide" => Ok(Scope::Decide),
        "admin" => Ok(Scope::Admin),
        _ => Err(format!("unknown scope {s:?} (decide, admin)")),
    }
}

pub fn hash_key(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

/// A new random key and its keys-file line.
pub fn generate(name: &str, scopes: &str) -> Result<(String, String), String> {
    for s in scopes.split(',') {
        parse_scope(s)?;
    }
    if name.is_empty() || name.contains(char::is_whitespace) {
        return Err("key name must be non-empty with no spaces".into());
    }
    let mut raw = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut raw);
    let key = format!("psk_{}", B64URL.encode(raw));
    let line = format!("{name} {scopes} {}", hex::encode(hash_key(&key)));
    Ok((key, line))
}

impl ApiKeys {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut keys = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let [name, scopes, hash] = parts[..] else {
                return Err(format!("keys file line {}: expected `<name> <scopes> <sha256-hex>`", n + 1));
            };
            let scopes = scopes.split(',').map(parse_scope).collect::<Result<Vec<_>, _>>().map_err(|e| format!("keys file line {}: {e}", n + 1))?;
            let raw = hex::decode(hash).map_err(|_| format!("keys file line {}: hash is not hex", n + 1))?;
            let hash: [u8; 32] = raw.try_into().map_err(|_| format!("keys file line {}: hash is not 32 bytes", n + 1))?;
            keys.push(ApiKey { name: name.to_string(), scopes, hash });
        }
        Ok(ApiKeys { keys })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        Self::parse(&fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Check an `Authorization` header value. Returns the key's name.
    pub fn check(&self, authorization: Option<&str>, need: Scope) -> Result<String, AuthError> {
        let presented =
            authorization.and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer "))).map(str::trim).ok_or(AuthError::Unauthenticated)?;
        let h = hash_key(presented);
        let mut found: Option<&ApiKey> = None;
        for k in &self.keys {
            // no early exit: compare against every key
            if bool::from(k.hash.ct_eq(&h)) {
                found = Some(k);
            }
        }
        let k = found.ok_or(AuthError::Unauthenticated)?;
        if k.scopes.contains(&Scope::Admin) || k.scopes.contains(&need) {
            Ok(k.name.clone())
        } else {
            Err(AuthError::Forbidden)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_verify_with_scopes() {
        let (decide_key, decide_line) = generate("shop-backend", "decide").unwrap();
        let (admin_key, admin_line) = generate("ops", "admin").unwrap();
        let keys = ApiKeys::parse(&format!("# comment\n{decide_line}\n\n{admin_line}\n")).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys.check(Some(&format!("Bearer {decide_key}")), Scope::Decide).unwrap(), "shop-backend");
        assert_eq!(keys.check(Some(&format!("Bearer {decide_key}")), Scope::Admin), Err(AuthError::Forbidden));
        assert_eq!(keys.check(Some(&format!("Bearer {admin_key}")), Scope::Decide).unwrap(), "ops");
        assert_eq!(keys.check(Some("Bearer psk_wrong"), Scope::Decide), Err(AuthError::Unauthenticated));
        assert_eq!(keys.check(Some(&decide_key), Scope::Decide), Err(AuthError::Unauthenticated), "scheme is required");
        assert_eq!(keys.check(None, Scope::Decide), Err(AuthError::Unauthenticated));
    }

    #[test]
    fn empty_keys_reject_everything() {
        let keys = ApiKeys::default();
        assert_eq!(keys.check(Some("Bearer anything"), Scope::Decide), Err(AuthError::Unauthenticated));
    }

    #[test]
    fn malformed_files_are_errors() {
        assert!(ApiKeys::parse("a decide").is_err());
        assert!(ApiKeys::parse("a root 00").is_err());
        assert!(ApiKeys::parse("a decide zz").is_err());
        assert!(generate("bad name", "decide").is_err());
        assert!(generate("x", "superuser").is_err());
    }
}
