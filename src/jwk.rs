//! Ed25519 JSON Web Keys: parsing key directories and computing the JWK
//! SHA-256 thumbprint that Web Bot Auth uses as `keyid`.
//!
//! References: RFC 7517 (JWK), RFC 7638 (thumbprint), RFC 8037 (OKP keys,
//! Appendix A.3 thumbprint), draft-ietf-webbotauth-httpsig-protocol §5.2.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use ed25519_dalek::VerifyingKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Upper bound on keys accepted from one directory (draft §6.7 "Key count").
pub const MAX_KEYS_PER_DIRECTORY: usize = 64;

/// Thumbprints of keys published in specifications. They verify the spec's
/// examples, so anyone can sign with them. Draft §6.8: verifiers SHOULD
/// reject them in production.
pub const KNOWN_TEST_KEY_THUMBPRINTS: &[&str] = &[
    // RFC 9421 Appendix B.1.4 test-key-ed25519
    "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U",
];

#[derive(Clone, Debug)]
pub struct Ed25519Jwk {
    /// base64url (no padding) of the 32-byte public key
    pub x: String,
    pub key: VerifyingKey,
    pub thumbprint: String,
    pub nbf: Option<i64>,
    pub exp: Option<i64>,
}

impl Ed25519Jwk {
    pub fn from_verifying_key(key: VerifyingKey) -> Self {
        let x = B64URL.encode(key.as_bytes());
        let thumbprint = thumbprint_ed25519(&x);
        Ed25519Jwk { x, key, thumbprint, nbf: None, exp: None }
    }

    /// Whether the key's optional validity window (nbf/exp) covers `now`.
    pub fn usable_at(&self, now: i64) -> bool {
        self.nbf.is_none_or(|nbf| now >= nbf) && self.exp.is_none_or(|exp| now < exp)
    }

    pub fn is_known_test_key(&self) -> bool {
        KNOWN_TEST_KEY_THUMBPRINTS.contains(&self.thumbprint.as_str())
    }

    pub fn to_json(&self) -> Value {
        let mut v = json!({"kty": "OKP", "crv": "Ed25519", "x": self.x, "kid": self.thumbprint, "use": "sig"});
        if let Some(nbf) = self.nbf {
            v["nbf"] = json!(nbf);
        }
        if let Some(exp) = self.exp {
            v["exp"] = json!(exp);
        }
        v
    }
}

/// RFC 7638 thumbprint of an Ed25519 OKP key: SHA-256 over the required
/// members in lexicographic order with no whitespace, base64url encoded.
pub fn thumbprint_ed25519(x_b64url: &str) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64url}"}}"#);
    B64URL.encode(Sha256::digest(canonical.as_bytes()))
}

/// Parse one JWK. Returns Err with a reason for keys that are malformed or
/// not Ed25519, so the caller can skip them and keep the rest.
pub fn parse_jwk(v: &Value, require_kid_is_thumbprint: bool) -> Result<Ed25519Jwk, String> {
    let kty = v.get("kty").and_then(Value::as_str).unwrap_or("");
    let crv = v.get("crv").and_then(Value::as_str).unwrap_or("");
    if kty != "OKP" || crv != "Ed25519" {
        return Err(format!("unsupported key type kty={kty:?} crv={crv:?} (only OKP/Ed25519)"));
    }
    if v.get("d").is_some() {
        return Err("directory entry contains a private key member `d`".into());
    }
    if let Some(usage) = v.get("use").and_then(Value::as_str) {
        if usage != "sig" {
            return Err(format!("key use {usage:?} is not \"sig\""));
        }
    }
    let x = v.get("x").and_then(Value::as_str).ok_or("missing x")?;
    let raw = B64URL.decode(x.trim_end_matches('=')).map_err(|_| "x is not base64url".to_string())?;
    let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| "x is not 32 bytes".to_string())?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| "x is not a valid Ed25519 point".to_string())?;
    let mut jwk = Ed25519Jwk::from_verifying_key(key);
    if let Some(kid) = v.get("kid").and_then(Value::as_str) {
        if require_kid_is_thumbprint && kid != jwk.thumbprint {
            return Err(format!("kid {kid:?} is not the key's JWK thumbprint"));
        }
    }
    jwk.nbf = v.get("nbf").and_then(Value::as_i64);
    jwk.exp = v.get("exp").and_then(Value::as_i64);
    Ok(jwk)
}

/// Parse a JWK Set (`{"keys": [...]}`). Malformed entries are skipped and
/// reported; the set as a whole fails only if it is not a JWKS at all or
/// exceeds the key-count limit.
pub fn parse_jwks(v: &Value, require_kid_is_thumbprint: bool) -> Result<(Vec<Ed25519Jwk>, Vec<String>), String> {
    let keys = v.get("keys").and_then(Value::as_array).ok_or("not a JWK Set: missing \"keys\" array")?;
    if keys.len() > MAX_KEYS_PER_DIRECTORY {
        return Err(format!("directory lists {} keys (limit {MAX_KEYS_PER_DIRECTORY})", keys.len()));
    }
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        match parse_jwk(k, require_kid_is_thumbprint) {
            Ok(jwk) => out.push(jwk),
            Err(reason) => skipped.push(format!("key {i}: {reason}")),
        }
    }
    Ok((out, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8037_appendix_a3_thumbprint() {
        assert_eq!(thumbprint_ed25519("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    }

    #[test]
    fn rfc9421_test_key_matches_web_bot_auth_keyid() {
        let jwk = parse_jwk(&json!({"kty": "OKP", "crv": "Ed25519", "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}), true).unwrap();
        assert_eq!(jwk.thumbprint, "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U");
        assert!(jwk.is_known_test_key());
    }

    #[test]
    fn wrong_kid_and_private_keys_are_rejected() {
        let x = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
        assert!(parse_jwk(&json!({"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "label"}), true).is_err());
        assert!(parse_jwk(&json!({"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "label"}), false).is_ok());
        assert!(parse_jwk(&json!({"kty": "OKP", "crv": "Ed25519", "x": x, "d": "secret"}), false).is_err());
        assert!(parse_jwk(&json!({"kty": "RSA", "n": "x", "e": "AQAB"}), false).is_err());
    }

    #[test]
    fn jwks_skips_bad_entries_and_caps_size() {
        let good = json!({"kty": "OKP", "crv": "Ed25519", "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"});
        let (keys, skipped) = parse_jwks(&json!({"keys": [good, {"kty": "EC"}]}), true).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(skipped.len(), 1);
        let many: Vec<Value> = (0..=MAX_KEYS_PER_DIRECTORY).map(|_| json!({})).collect();
        assert!(parse_jwks(&json!({"keys": many}), true).is_err());
    }

    #[test]
    fn validity_window() {
        let mut jwk =
            parse_jwk(&json!({"kty": "OKP", "crv": "Ed25519", "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs", "nbf": 100, "exp": 200}), true).unwrap();
        assert!(!jwk.usable_at(99));
        assert!(jwk.usable_at(100));
        assert!(!jwk.usable_at(200));
        jwk.exp = None;
        assert!(jwk.usable_at(10_000));
    }
}
