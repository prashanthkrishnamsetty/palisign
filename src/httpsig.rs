//! RFC 9421 HTTP Message Signatures, request side, Ed25519 only.
//!
//! Parses `Signature-Input` / `Signature`, rebuilds the signature base from
//! the covered components, and verifies it. Also signs requests (demo agent,
//! `palisign sign`). Content-Digest (RFC 9530) is checked against the body.

use axum::http::Uri;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sfv::{BareItem, InnerList, Item, List, ListEntry, Parameters, Parser, SerializeValue};
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashSet;

/// Most signatures a single request may carry before we stop looking.
pub const MAX_SIGNATURES: usize = 4;
/// Most components a single signature may cover.
pub const MAX_COMPONENTS: usize = 24;

/// The parts of an HTTP request that derived components are computed from.
#[derive(Clone, Debug)]
pub struct RequestParts {
    pub method: String,
    pub scheme: String,
    /// Normalized: lowercase host, default port omitted.
    pub authority: String,
    /// As received (still percent-encoded). "/" when empty.
    pub path: String,
    /// Without the leading "?". `None` when the request has no query.
    pub query: Option<String>,
    /// Lowercase field names, one entry per field line, in order.
    pub headers: Vec<(String, String)>,
}

impl RequestParts {
    /// Build from an absolute target URI such as `https://shop.example/api?x=1`.
    pub fn from_target_uri(method: &str, target: &str, headers: Vec<(String, String)>) -> Result<Self, String> {
        let uri: Uri = target.parse().map_err(|_| format!("url {target:?} is not a valid URI"))?;
        let scheme = uri.scheme_str().ok_or("url must be absolute (scheme://authority/path)")?.to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(format!("unsupported scheme {scheme:?}"));
        }
        let authority = uri.authority().ok_or("url has no authority")?.as_str();
        if authority.contains('@') {
            return Err("url must not carry userinfo".into());
        }
        let path = if uri.path().is_empty() { "/".to_string() } else { uri.path().to_string() };
        Ok(RequestParts {
            method: method.to_string(),
            authority: normalize_authority(&scheme, authority),
            scheme,
            path,
            query: uri.query().map(str::to_string),
            headers: lowercase_headers(headers),
        })
    }

    /// The combined value of a field: each line trimmed, joined by ", "
    /// (RFC 9421 §2.1). `None` when the field is absent.
    pub fn header(&self, name: &str) -> Option<String> {
        let lines: Vec<&str> = self.headers.iter().filter(|(k, _)| k == name).map(|(_, v)| v.trim_matches(|c| c == ' ' || c == '\t')).collect();
        if lines.is_empty() {
            None
        } else {
            Some(lines.join(", "))
        }
    }

    pub fn set_header(&mut self, name: &str, value: &str) {
        let name = name.to_ascii_lowercase();
        self.headers.retain(|(k, _)| *k != name);
        self.headers.push((name, value.to_string()));
    }

    pub fn request_target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{}", self.path, q),
            None => self.path.clone(),
        }
    }

    pub fn target_uri(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority, self.request_target())
    }

    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.authority)
    }
}

pub fn lowercase_headers(headers: Vec<(String, String)>) -> Vec<(String, String)> {
    headers.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect()
}

/// Lowercase the host and drop the port when it is the scheme's default.
pub fn normalize_authority(scheme: &str, authority: &str) -> String {
    let lower = authority.to_ascii_lowercase();
    let default = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => "",
    };
    if !default.is_empty() && lower.ends_with(default) {
        // keep "[::1]:443" -> "[::1]"; a bare IPv6 without brackets is not a valid authority anyway
        lower[..lower.len() - default.len()].to_string()
    } else {
        lower
    }
}

/// A covered component: its name plus parameters such as `key="sig1"`.
#[derive(Clone, Debug, PartialEq)]
pub struct Component {
    pub name: String,
    pub params: Parameters,
}

impl Component {
    pub fn new(name: &str) -> Self {
        Component { name: name.to_string(), params: Parameters::new() }
    }

    pub fn keyed(name: &str, key: &str) -> Self {
        let mut params = Parameters::new();
        params.insert("key".into(), BareItem::String(key.to_string()));
        Component { name: name.to_string(), params }
    }

    /// The component identifier as it appears in the signature base.
    pub fn identifier(&self) -> String {
        Item::with_params(BareItem::String(self.name.clone()), self.params.clone()).serialize_value().unwrap_or_else(|_| format!("{:?}", self.name))
    }

    pub fn key_param(&self) -> Option<&str> {
        self.params.get("key").and_then(BareItem::as_str)
    }

    pub fn is(&self, name: &str) -> bool {
        self.name == name
    }
}

#[derive(Clone, Debug, Default)]
pub struct SigParams {
    pub created: Option<i64>,
    pub expires: Option<i64>,
    pub nonce: Option<String>,
    pub alg: Option<String>,
    pub keyid: Option<String>,
    pub tag: Option<String>,
}

/// One labelled signature found on a request.
#[derive(Clone, Debug)]
pub struct SignatureCandidate {
    pub label: String,
    pub components: Vec<Component>,
    pub params: SigParams,
    /// Value of the `@signature-params` line.
    pub params_serialized: String,
    /// `None` when Signature has no member for this label.
    pub signature: Option<Vec<u8>>,
    /// Set when the member is malformed; such a candidate never verifies.
    pub problem: Option<String>,
}

impl SignatureCandidate {
    pub fn covers(&self, name: &str) -> bool {
        self.components.iter().any(|c| c.is(name))
    }

    pub fn covers_keyed(&self, name: &str, key: &str) -> bool {
        self.components.iter().any(|c| c.is(name) && c.key_param() == Some(key))
    }

    pub fn covered_identifiers(&self) -> Vec<String> {
        self.components.iter().map(Component::identifier).collect()
    }
}

/// Parse `Signature-Input` and `Signature`. `Ok(empty)` means the request is
/// unsigned. `Err` means signature fields are present but unparseable.
pub fn parse_signatures(req: &RequestParts) -> Result<Vec<SignatureCandidate>, String> {
    let input = req.header("signature-input");
    let sig = req.header("signature");
    let (input, sig) = match (input, sig) {
        (None, None) => return Ok(Vec::new()),
        (Some(i), Some(s)) => (i, s),
        (Some(_), None) => return Err("Signature-Input is present but Signature is missing".into()),
        (None, Some(_)) => return Err("Signature is present but Signature-Input is missing".into()),
    };
    let inputs = Parser::parse_dictionary(input.as_bytes()).map_err(|e| format!("Signature-Input is not a valid dictionary: {e}"))?;
    let sigs = Parser::parse_dictionary(sig.as_bytes()).map_err(|e| format!("Signature is not a valid dictionary: {e}"))?;
    if inputs.len() > MAX_SIGNATURES {
        return Err(format!("request carries {} signatures (limit {MAX_SIGNATURES})", inputs.len()));
    }

    let mut out = Vec::new();
    for (label, entry) in inputs.iter() {
        let mut cand = SignatureCandidate {
            label: label.clone(),
            components: Vec::new(),
            params: SigParams::default(),
            params_serialized: String::new(),
            signature: None,
            problem: None,
        };
        match sigs.get(label) {
            Some(ListEntry::Item(Item { bare_item: BareItem::ByteSeq(bytes), .. })) => cand.signature = Some(bytes.clone()),
            Some(_) => cand.problem = Some(format!("Signature member {label:?} is not a byte sequence")),
            None => cand.problem = Some(format!("Signature has no member for label {label:?}")),
        }
        match entry {
            ListEntry::InnerList(inner) => {
                if let Err(e) = fill_candidate(&mut cand, inner) {
                    cand.problem.get_or_insert(e);
                }
            }
            ListEntry::Item(_) => {
                cand.problem.get_or_insert(format!("Signature-Input member {label:?} is not an inner list"));
            }
        }
        out.push(cand);
    }
    Ok(out)
}

fn fill_candidate(cand: &mut SignatureCandidate, inner: &InnerList) -> Result<(), String> {
    if inner.items.len() > MAX_COMPONENTS {
        return Err(format!("signature covers {} components (limit {MAX_COMPONENTS})", inner.items.len()));
    }
    let list: List = vec![ListEntry::InnerList(inner.clone())];
    cand.params_serialized = list.serialize_value().map_err(|e| format!("cannot serialize signature params: {e}"))?;
    for item in &inner.items {
        match &item.bare_item {
            BareItem::String(name) => cand.components.push(Component { name: name.clone(), params: item.params.clone() }),
            _ => return Err("covered component identifiers must be strings".into()),
        }
    }
    for (name, value) in inner.params.iter() {
        let wrong = || format!("signature parameter {name:?} has the wrong type");
        match name.as_str() {
            "created" => cand.params.created = Some(value.as_int().ok_or_else(wrong)?),
            "expires" => cand.params.expires = Some(value.as_int().ok_or_else(wrong)?),
            "nonce" => cand.params.nonce = Some(value.as_str().ok_or_else(wrong)?.to_string()),
            "alg" => cand.params.alg = Some(value.as_str().ok_or_else(wrong)?.to_string()),
            "keyid" => cand.params.keyid = Some(value.as_str().ok_or_else(wrong)?.to_string()),
            "tag" => cand.params.tag = Some(value.as_str().ok_or_else(wrong)?.to_string()),
            _ => {} // unknown parameters are still covered via params_serialized
        }
    }
    Ok(())
}

/// Rebuild the signature base (RFC 9421 §2.5).
pub fn signature_base(req: &RequestParts, cand: &SignatureCandidate) -> Result<String, String> {
    if let Some(problem) = &cand.problem {
        return Err(problem.clone());
    }
    let mut seen = HashSet::new();
    let mut lines = Vec::with_capacity(cand.components.len() + 1);
    for comp in &cand.components {
        let id = comp.identifier();
        if !seen.insert(id.clone()) {
            return Err(format!("component {id} is covered twice"));
        }
        let value = component_value(req, comp)?;
        if value.contains('\n') || value.contains('\r') {
            return Err(format!("component {id} contains a line break"));
        }
        lines.push(format!("{id}: {value}"));
    }
    lines.push(format!("\"@signature-params\": {}", cand.params_serialized));
    Ok(lines.join("\n"))
}

fn component_value(req: &RequestParts, comp: &Component) -> Result<String, String> {
    if let Some(derived) = comp.name.strip_prefix('@') {
        if !comp.params.is_empty() {
            return Err(format!("parameters on derived component {} are not supported", comp.identifier()));
        }
        return match derived {
            "method" => Ok(req.method.clone()),
            "target-uri" => Ok(req.target_uri()),
            "authority" => Ok(req.authority.clone()),
            "scheme" => Ok(req.scheme.clone()),
            "request-target" => Ok(req.request_target()),
            "path" => Ok(req.path.clone()),
            "query" => Ok(format!("?{}", req.query.as_deref().unwrap_or(""))),
            _ => Err(format!("derived component @{derived} is not supported")),
        };
    }
    if comp.name.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(format!("field name {:?} must be lowercase", comp.name));
    }
    let value = req.header(&comp.name).ok_or_else(|| format!("covered field {:?} is absent", comp.name))?;
    for param in comp.params.keys() {
        if param != "key" {
            return Err(format!("component parameter {param:?} is not supported"));
        }
    }
    match comp.key_param() {
        None => Ok(value),
        Some(key) => {
            let dict = Parser::parse_dictionary(value.as_bytes()).map_err(|_| format!("field {:?} is not a dictionary", comp.name))?;
            let member = dict.get(key).ok_or_else(|| format!("field {:?} has no member {key:?}", comp.name))?;
            let list: List = vec![member.clone()];
            list.serialize_value().map_err(|e| format!("cannot serialize member: {e}"))
        }
    }
}

/// Verify an Ed25519 signature over a signature base. Uses strict
/// verification (rejects small-order keys and non-canonical signatures).
pub fn verify_ed25519(base: &str, signature: &[u8], key: &VerifyingKey) -> bool {
    match Signature::from_slice(signature) {
        Ok(sig) => key.verify_strict(base.as_bytes(), &sig).is_ok(),
        Err(_) => false,
    }
}

/// RFC 9530 Content-Digest check. Every recognized algorithm present must
/// match, and at least one recognized algorithm must be present.
pub fn check_content_digest(req: &RequestParts, body: &[u8]) -> Result<(), String> {
    let value = req.header("content-digest").ok_or("Content-Digest is absent")?;
    let dict = Parser::parse_dictionary(value.as_bytes()).map_err(|_| "Content-Digest is not a valid dictionary".to_string())?;
    let mut recognized = 0;
    for (alg, entry) in dict.iter() {
        let expected: Vec<u8> = match alg.as_str() {
            "sha-256" => Sha256::digest(body).to_vec(),
            "sha-512" => Sha512::digest(body).to_vec(),
            _ => continue,
        };
        recognized += 1;
        match entry {
            ListEntry::Item(Item { bare_item: BareItem::ByteSeq(got), .. }) if *got == expected => {}
            _ => return Err(format!("Content-Digest {alg} does not match the body")),
        }
    }
    if recognized == 0 {
        return Err("Content-Digest has no sha-256 or sha-512 member".into());
    }
    Ok(())
}

pub fn content_digest_header(body: &[u8]) -> String {
    format!("sha-256=:{}:", B64.encode(Sha256::digest(body)))
}

/// What to sign and with which parameters.
#[derive(Clone, Debug)]
pub struct SignSpec {
    pub label: String,
    pub components: Vec<Component>,
    pub created: i64,
    pub expires: Option<i64>,
    pub keyid: String,
    pub nonce: Option<String>,
    pub tag: Option<String>,
    pub alg: Option<String>,
}

/// Sign `req` and attach `Signature-Input` and `Signature`. Any covered
/// field (Signature-Agent, Content-Digest, ...) must already be set.
pub fn sign_request(req: &mut RequestParts, spec: &SignSpec, key: &SigningKey) -> Result<String, String> {
    let mut params = Parameters::new();
    params.insert("created".into(), BareItem::Integer(spec.created));
    if let Some(expires) = spec.expires {
        params.insert("expires".into(), BareItem::Integer(expires));
    }
    params.insert("keyid".into(), BareItem::String(spec.keyid.clone()));
    if let Some(alg) = &spec.alg {
        params.insert("alg".into(), BareItem::String(alg.clone()));
    }
    if let Some(nonce) = &spec.nonce {
        params.insert("nonce".into(), BareItem::String(nonce.clone()));
    }
    if let Some(tag) = &spec.tag {
        params.insert("tag".into(), BareItem::String(tag.clone()));
    }
    let items = spec.components.iter().map(|c| Item::with_params(BareItem::String(c.name.clone()), c.params.clone())).collect();
    let inner: List = vec![ListEntry::InnerList(InnerList::with_params(items, params))];
    let input_value = format!("{}={}", spec.label, inner.serialize_value().map_err(|e| e.to_string())?);

    // Build the base through the same parser a verifier uses, so signer and
    // verifier can never disagree about serialization.
    let mut probe = req.clone();
    probe.set_header("signature-input", &input_value);
    probe.set_header("signature", &format!("{}=:AA==:", spec.label));
    let cand = parse_signatures(&probe)?.into_iter().find(|c| c.label == spec.label).ok_or("label vanished")?;
    let base = signature_base(&probe, &cand)?;
    let signature = key.sign(base.as_bytes());

    req.set_header("signature-input", &input_value);
    req.set_header("signature", &format!("{}=:{}:", spec.label, B64.encode(signature.to_bytes())));
    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

    /// RFC 9421 Appendix B.1.4 test-key-ed25519 (public by design).
    fn test_key() -> SigningKey {
        let d = B64URL.decode("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU").unwrap();
        SigningKey::from_bytes(&d.try_into().unwrap())
    }

    fn req(method: &str, url: &str, headers: &[(&str, &str)]) -> RequestParts {
        RequestParts::from_target_uri(method, url, headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()).unwrap()
    }

    #[test]
    fn rfc9421_b26_ed25519_vector() {
        let r = req(
            "POST",
            "https://example.com/foo?param=Value&Pet=dog",
            &[
                ("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
                ("Content-Type", "application/json"),
                ("Content-Length", "18"),
                (
                    "Signature-Input",
                    r#"sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519""#,
                ),
                ("Signature", "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:"),
            ],
        );
        let cands = parse_signatures(&r).unwrap();
        let base = signature_base(&r, &cands[0]).unwrap();
        assert_eq!(
            base,
            "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"@method\": POST\n\"@path\": /foo\n\"@authority\": example.com\n\"content-type\": application/json\n\"content-length\": 18\n\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\""
        );
        assert!(verify_ed25519(&base, cands[0].signature.as_ref().unwrap(), &test_key().verifying_key()));
    }

    #[test]
    fn web_bot_auth_draft_e21_vector() {
        let r = req(
            "GET",
            "https://example.com/",
            &[
                ("Signature-Agent", r#"sig2="https://signature-agent.test""#),
                (
                    "Signature-Input",
                    r#"sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth""#,
                ),
                ("Signature", "sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:"),
            ],
        );
        let cands = parse_signatures(&r).unwrap();
        let c = &cands[0];
        assert_eq!(c.params.tag.as_deref(), Some("web-bot-auth"));
        assert!(c.covers_keyed("signature-agent", "sig2"));
        let base = signature_base(&r, c).unwrap();
        assert!(base.starts_with("\"@authority\": example.com\n\"signature-agent\";key=\"sig2\": \"https://signature-agent.test\"\n"));
        assert!(verify_ed25519(&base, c.signature.as_ref().unwrap(), &test_key().verifying_key()));
    }

    fn signed(method: &str, url: &str, components: &[Component]) -> RequestParts {
        let mut r = req(method, url, &[("Signature-Agent", r#"sig1="https://agent.example/.well-known/http-message-signatures-directory""#)]);
        let spec = SignSpec {
            label: "sig1".into(),
            components: components.to_vec(),
            created: 1_700_000_000,
            expires: Some(1_700_000_300),
            keyid: "k".into(),
            nonce: Some("n-1".into()),
            tag: Some("web-bot-auth".into()),
            alg: None,
        };
        sign_request(&mut r, &spec, &test_key()).unwrap();
        r
    }

    fn verifies(r: &RequestParts) -> bool {
        let c = &parse_signatures(r).unwrap()[0];
        match signature_base(r, c) {
            Ok(base) => verify_ed25519(&base, c.signature.as_ref().unwrap(), &test_key().verifying_key()),
            Err(_) => false,
        }
    }

    #[test]
    fn sign_then_verify_round_trip() {
        let comps = [
            Component::new("@method"),
            Component::new("@authority"),
            Component::new("@path"),
            Component::new("@query"),
            Component::keyed("signature-agent", "sig1"),
        ];
        assert!(verifies(&signed("GET", "https://shop.example/api/catalog?sku=1", &comps)));
    }

    #[test]
    fn query_tampering_breaks_a_signature_that_covers_query() {
        let comps = [Component::new("@method"), Component::new("@authority"), Component::new("@path"), Component::new("@query")];
        let mut r = signed("GET", "https://shop.example/api/catalog", &comps);
        assert!(verifies(&r));
        r.query = Some("limit=100000".into());
        assert!(!verifies(&r));
    }

    #[test]
    fn query_tampering_is_invisible_when_query_is_not_covered() {
        // This is why policy must demand @query (or @target-uri) for sensitive actions.
        let comps = [Component::new("@method"), Component::new("@authority"), Component::new("@path")];
        let mut r = signed("GET", "https://shop.example/api/catalog", &comps);
        r.query = Some("limit=100000".into());
        assert!(verifies(&r));
    }

    #[test]
    fn duplicate_and_unsupported_components_fail() {
        let r = signed("GET", "https://shop.example/", &[Component::new("@authority")]);
        let mut c = parse_signatures(&r).unwrap().remove(0);
        c.components.push(Component::new("@authority"));
        assert!(signature_base(&r, &c).unwrap_err().contains("twice"));
        c.components = vec![Component::new("@status")];
        assert!(signature_base(&r, &c).is_err());
        c.components = vec![Component::new("x-missing")];
        assert!(signature_base(&r, &c).unwrap_err().contains("absent"));
    }

    #[test]
    fn half_present_fields_are_errors_and_absent_fields_mean_unsigned() {
        assert!(parse_signatures(&req("GET", "https://a.example/", &[])).unwrap().is_empty());
        assert!(parse_signatures(&req("GET", "https://a.example/", &[("Signature", "s=:AA==:")])).is_err());
        let c = parse_signatures(&req("GET", "https://a.example/", &[("Signature-Input", "s=(\"@authority\")"), ("Signature", "t=:AA==:")])).unwrap();
        assert!(c[0].problem.is_some());
    }

    #[test]
    fn content_digest() {
        let body = br#"{"amount_usd": 10}"#;
        let ok = req("POST", "https://a.example/", &[("Content-Digest", &content_digest_header(body))]);
        assert!(check_content_digest(&ok, body).is_ok());
        assert!(check_content_digest(&ok, b"{}").is_err());
        let unknown = req("POST", "https://a.example/", &[("Content-Digest", "md5=:AA==:")]);
        assert!(check_content_digest(&unknown, body).is_err());
        assert!(check_content_digest(&req("POST", "https://a.example/", &[]), body).is_err());
    }

    #[test]
    fn authority_normalization_and_combined_fields() {
        assert_eq!(normalize_authority("https", "Shop.Example:443"), "shop.example");
        assert_eq!(normalize_authority("http", "127.0.0.1:8400"), "127.0.0.1:8400");
        let r = req("GET", "HTTPS://Shop.Example:443", &[("X-A", " one "), ("x-a", "two")]);
        assert_eq!(r.authority, "shop.example");
        assert_eq!(r.path, "/");
        assert_eq!(r.header("x-a").as_deref(), Some("one, two"));
        assert!(RequestParts::from_target_uri("GET", "https://u:p@a.example/", vec![]).is_err());
        assert!(RequestParts::from_target_uri("GET", "/relative", vec![]).is_err());
    }
}
