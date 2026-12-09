//! Privacy Pass redemption (RFC 9576 architecture, RFC 9577 HTTP scheme,
//! RFC 9578 token type 0x0002, publicly verifiable blind RSA 2048).
//!
//! This is how Palisign recognizes a human without a CAPTCHA or a
//! fingerprint: an Issuer only hands out tokens after an Attester (for
//! example Apple's device attestation behind Private Access Tokens, or a
//! solved challenge) vouched for the client. The token proves that
//! attestation happened and nothing else. It is unlinkable, so it does not
//! identify the person.
//!
//! Challenges bind tokens to a time window through the redemption context
//! (RFC 9577 §2.1.1.2, "Context bound to a given time window"), so the
//! double-spend store only needs to remember two windows of nonces.

use base64::engine::general_purpose::{URL_SAFE as B64URL_PAD, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::spki::SubjectPublicKeyInfoRef;
use rsa::pkcs8::ObjectIdentifier;
use rsa::pss::{Signature as PssSignature, VerifyingKey as PssVerifyingKey};
use rsa::signature::Verifier;
use rsa::traits::PublicKeyParts;
use rsa::RsaPublicKey;
use sha2::{Digest, Sha256, Sha384};

pub const TOKEN_TYPE_BLIND_RSA: u16 = 0x0002;
const NK: usize = 256;
const NID: usize = 32;
pub const TOKEN_LEN: usize = 2 + 32 + 32 + NID + NK;
const TOKEN_INPUT_LEN: usize = 2 + 32 + 32 + NID;
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");

#[derive(Clone)]
pub struct Issuer {
    pub name: String,
    /// The SPKI DER exactly as published; the key id is its SHA-256.
    pub spki_der: Vec<u8>,
    pub key_id: [u8; 32],
    verifier: PssVerifyingKey<Sha384>,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer").field("name", &self.name).field("key_id", &hex::encode(self.key_id)).finish()
    }
}

impl Issuer {
    /// `token_key` is the base64url (padded or not) SPKI, as an Issuer
    /// directory publishes it. RFC 9578 requires the RSASSA-PSS OID; the
    /// rsaEncryption OID is also accepted for locally configured keys.
    pub fn new(name: &str, token_key_b64url: &str) -> Result<Self, String> {
        let der = B64URL.decode(token_key_b64url.trim().trim_end_matches('=')).map_err(|_| format!("issuer {name}: token key is not base64url"))?;
        Self::from_spki_der(name, &der)
    }

    pub fn from_spki_der(name: &str, der: &[u8]) -> Result<Self, String> {
        let spki = SubjectPublicKeyInfoRef::try_from(der).map_err(|e| format!("issuer {name}: bad SPKI: {e}"))?;
        if spki.algorithm.oid != RSASSA_PSS && spki.algorithm.oid != RSA_ENCRYPTION {
            return Err(format!("issuer {name}: key algorithm {} is not RSA", spki.algorithm.oid));
        }
        let key = RsaPublicKey::from_pkcs1_der(spki.subject_public_key.raw_bytes()).map_err(|e| format!("issuer {name}: bad RSA key: {e}"))?;
        if key.size() != NK {
            return Err(format!("issuer {name}: key is {} bits, token type 2 needs 2048", key.size() * 8));
        }
        Ok(Issuer {
            name: name.to_string(),
            spki_der: der.to_vec(),
            key_id: Sha256::digest(der).into(),
            verifier: PssVerifyingKey::<Sha384>::new_with_salt_len(key, 48),
        })
    }

    pub fn token_key_b64url(&self) -> String {
        B64URL_PAD.encode(&self.spki_der)
    }
}

/// RFC 9577 §2.1 TokenChallenge serialization.
pub fn token_challenge(issuer_name: &str, redemption_context: &[u8], origin_info: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&TOKEN_TYPE_BLIND_RSA.to_be_bytes());
    out.extend_from_slice(&(issuer_name.len() as u16).to_be_bytes());
    out.extend_from_slice(issuer_name.as_bytes());
    out.push(redemption_context.len() as u8);
    out.extend_from_slice(redemption_context);
    out.extend_from_slice(&(origin_info.len() as u16).to_be_bytes());
    out.extend_from_slice(origin_info.as_bytes());
    out
}

/// Verify one token against one issuer and one challenge (RFC 9578 §6.4).
pub fn verify_token(issuer: &Issuer, token: &[u8], challenge: &[u8]) -> Result<[u8; 32], String> {
    if token.len() != TOKEN_LEN {
        return Err(format!("token is {} bytes, expected {TOKEN_LEN}", token.len()));
    }
    if u16::from_be_bytes([token[0], token[1]]) != TOKEN_TYPE_BLIND_RSA {
        return Err("unsupported token type".into());
    }
    let nonce: [u8; 32] = token[2..34].try_into().unwrap();
    let challenge_digest = &token[34..66];
    let key_id = &token[66..98];
    if key_id != issuer.key_id {
        return Err("token was issued under a different key".into());
    }
    if challenge_digest != Sha256::digest(challenge).as_slice() {
        return Err("token does not answer this challenge".into());
    }
    let sig = PssSignature::try_from(&token[TOKEN_INPUT_LEN..]).map_err(|_| "malformed authenticator".to_string())?;
    issuer.verifier.verify(&token[..TOKEN_INPUT_LEN], &sig).map_err(|_| "authenticator does not verify".to_string())?;
    Ok(nonce)
}

/// Extract the token from `Authorization: PrivateToken token="..."`.
pub fn parse_authorization(value: &str) -> Option<Vec<u8>> {
    let rest = value.trim();
    let (scheme, params) = rest.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("PrivateToken") {
        return None;
    }
    for param in params.split(',') {
        let (k, v) = param.trim().split_once('=')?;
        if k.trim().eq_ignore_ascii_case("token") {
            let v = v.trim().trim_matches('"');
            return B64URL.decode(v.trim_end_matches('=')).ok();
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct Redeemed {
    pub issuer: String,
    pub nonce: [u8; 32],
    /// Window the challenge belonged to; the nonce must be remembered
    /// until this window and the next have passed.
    pub window: u64,
}

/// Origin-side Privacy Pass configuration.
pub struct PrivacyPass {
    pub issuers: Vec<Issuer>,
    pub origin_info: String,
    pub window_secs: u64,
    secret: [u8; 32],
}

impl PrivacyPass {
    pub fn new(issuers: Vec<Issuer>, origin_info: String, window_secs: u64, secret: [u8; 32]) -> Self {
        PrivacyPass { issuers, origin_info, window_secs: window_secs.max(60), secret }
    }

    pub fn window(&self, now_unix: i64) -> u64 {
        (now_unix.max(0) as u64) / self.window_secs
    }

    /// F(time window): a keyed hash, so clients cannot precompute contexts
    /// for future windows.
    pub fn redemption_context(&self, window: u64) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.secret);
        h.update(b"palisign/privacy-pass/redemption-context/v1");
        h.update(window.to_be_bytes());
        h.update((self.origin_info.len() as u32).to_be_bytes());
        h.update(self.origin_info.as_bytes());
        h.finalize().into()
    }

    /// Value for `WWW-Authenticate`, one challenge per configured issuer.
    pub fn www_authenticate(&self, now_unix: i64) -> Option<String> {
        if self.issuers.is_empty() {
            return None;
        }
        let ctx = self.redemption_context(self.window(now_unix));
        let parts: Vec<String> = self
            .issuers
            .iter()
            .map(|iss| {
                let ch = token_challenge(&iss.name, &ctx, &self.origin_info);
                format!("PrivateToken challenge=\"{}\", token-key=\"{}\"", B64URL_PAD.encode(ch), iss.token_key_b64url())
            })
            .collect();
        Some(parts.join(", "))
    }

    /// Verify a token against the current or previous window's challenge.
    /// Double-spend checking is the caller's job (it owns the nonce store).
    pub fn redeem(&self, token: &[u8], now_unix: i64) -> Result<Redeemed, String> {
        if token.len() < TOKEN_INPUT_LEN {
            return Err("token is too short".into());
        }
        let issuer = self.issuers.iter().find(|i| i.key_id == token[66..98]).ok_or("token is from an issuer this origin does not trust")?;
        let now_window = self.window(now_unix);
        let mut last_err = String::from("token does not answer a current challenge");
        for window in [now_window, now_window.saturating_sub(1)] {
            let ch = token_challenge(&issuer.name, &self.redemption_context(window), &self.origin_info);
            match verify_token(issuer, token, &ch) {
                Ok(nonce) => return Ok(Redeemed { issuer: issuer.name.clone(), nonce, window }),
                Err(e) if e.contains("challenge") => last_err = "token does not answer a current challenge".into(),
                Err(e) => return Err(e),
            }
        }
        Err(last_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::signature::RandomizedSigner;
    use serde_json::Value;

    #[test]
    fn rfc9578_type2_test_vectors() {
        let vectors: Vec<Value> = serde_json::from_str(include_str!("../testdata/rfc9578-type2-vectors.json")).unwrap();
        assert_eq!(vectors.len(), 5);
        for (i, v) in vectors.iter().enumerate() {
            let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
            let issuer = Issuer::from_spki_der("issuer.example", &h("pkI")).unwrap();
            let token = h("token");
            let challenge = h("token_challenge");
            let nonce = verify_token(&issuer, &token, &challenge).unwrap_or_else(|e| panic!("vector {}: {e}", i + 1));
            assert_eq!(nonce.to_vec(), h("nonce"));

            let mut flipped = token.clone();
            flipped[TOKEN_LEN - 1] ^= 1;
            assert!(verify_token(&issuer, &flipped, &challenge).is_err(), "vector {}: tampered authenticator", i + 1);
            let mut other_nonce = token.clone();
            other_nonce[5] ^= 1;
            assert!(verify_token(&issuer, &other_nonce, &challenge).is_err(), "vector {}: tampered nonce", i + 1);
            let mut other_challenge = challenge.clone();
            *other_challenge.last_mut().unwrap() ^= 1;
            assert!(verify_token(&issuer, &token, &other_challenge).is_err(), "vector {}: wrong challenge", i + 1);
        }
    }

    #[test]
    fn challenge_layout_matches_rfc9577() {
        let ch = token_challenge("issuer.example", &[], "origin.example");
        assert_eq!(hex::encode(&ch), "0002000e6973737565722e6578616d706c6500000e6f726967696e2e6578616d706c65");
    }

    #[test]
    fn authorization_header_parsing() {
        let raw = vec![7u8; 10];
        let padded = B64URL_PAD.encode(&raw);
        assert_eq!(parse_authorization(&format!("PrivateToken token=\"{padded}\"")), Some(raw.clone()));
        assert_eq!(parse_authorization(&format!("privatetoken token={}", B64URL.encode(&raw))), Some(raw));
        assert_eq!(parse_authorization("Bearer abc"), None);
    }

    fn demo_issuer() -> (rsa::RsaPrivateKey, Issuer) {
        let sk = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap();
        let der = sk.to_public_key().to_public_key_der().unwrap();
        let issuer = Issuer::from_spki_der("demo-issuer.example", der.as_bytes()).unwrap();
        (sk, issuer)
    }

    fn mint(sk: &rsa::RsaPrivateKey, issuer: &Issuer, challenge: &[u8], nonce: [u8; 32]) -> Vec<u8> {
        let mut input = Vec::new();
        input.extend_from_slice(&TOKEN_TYPE_BLIND_RSA.to_be_bytes());
        input.extend_from_slice(&nonce);
        input.extend_from_slice(&Sha256::digest(challenge));
        input.extend_from_slice(&issuer.key_id);
        let signer = rsa::pss::SigningKey::<Sha384>::new_with_salt_len(sk.clone(), 48);
        let sig = signer.sign_with_rng(&mut rand_core::OsRng, &input);
        input.extend_from_slice(&Box::<[u8]>::from(sig));
        input
    }

    #[test]
    fn time_window_binding() {
        let (sk, issuer) = demo_issuer();
        let pp = PrivacyPass::new(vec![issuer.clone()], "shop.example".into(), 3600, [9; 32]);
        let now = 1_800_000_000;
        let ch = token_challenge(&issuer.name, &pp.redemption_context(pp.window(now)), "shop.example");
        let token = mint(&sk, &issuer, &ch, [1; 32]);
        assert!(pp.redeem(&token, now).is_ok());
        assert!(pp.redeem(&token, now + 3600).is_ok(), "previous window still accepted");
        assert!(pp.redeem(&token, now + 7200).is_err(), "two windows later it is stale");
        let other_secret = PrivacyPass::new(vec![issuer], "shop.example".into(), 3600, [8; 32]);
        assert!(other_secret.redeem(&token, now).is_err());
        assert!(pp.www_authenticate(now).unwrap().starts_with("PrivateToken challenge=\""));
    }
}
