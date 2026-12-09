//! Append-only, hash-chained evidence log with signed heads.
//!
//! Each record's hash covers its canonical JSON (keys sorted, no
//! whitespace) including the previous record's hash and a sequence number.
//! On its own a hash chain only catches careless edits: someone who can
//! write the file can rewrite a record and recompute every later hash, or
//! cut the file short. So the server also signs the chain head
//! (`GET /v1/evidence/head`). Store heads somewhere the log's writers
//! cannot change (a SIEM, a ticket, a different account); verifying the
//! log against a stored head then detects rewrites and truncation of
//! everything up to that head.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const HEAD_CONTEXT: &str = "palisign-evidence-head/v1";

/// Canonical JSON: object keys sorted at every level, compact.
pub fn canonical(v: &Value) -> String {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), sort(&m[k]));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    // serde_json's Map keeps sorted order unless preserve_order is enabled;
    // if it is, insertion order above is already sorted.
    serde_json::to_string(&sort(v)).expect("JSON values serialize")
}

fn record_hash(record: &Map<String, Value>) -> String {
    let mut material = record.clone();
    material.remove("hash");
    hex::encode(Sha256::digest(canonical(&Value::Object(material)).as_bytes()))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedHead {
    pub seq: u64,
    pub hash: String,
    pub timestamp: String,
    /// base64url Ed25519 public key of the log's signer
    pub public_key: String,
    /// base64url signature over the head
    pub signature: String,
}

fn head_message(seq: u64, hash: &str, timestamp: &str) -> String {
    format!("{HEAD_CONTEXT}\n{seq}\n{hash}\n{timestamp}")
}

pub struct EvidenceLog {
    path: PathBuf,
    file: File,
    prev_hash: String,
    seq: u64,
    signer: SigningKey,
}

/// Load the signing key, creating it (mode 0600) if absent.
pub fn load_or_create_key(path: &Path) -> Result<(SigningKey, bool), String> {
    if path.exists() {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let raw = B64.decode(text.trim()).map_err(|_| format!("{}: not base64", path.display()))?;
        let seed: [u8; 32] = raw.try_into().map_err(|_| format!("{}: expected a 32-byte Ed25519 seed", path.display()))?;
        return Ok((SigningKey::from_bytes(&seed), false));
    }
    let key = SigningKey::generate(&mut rand_core::OsRng);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    f.write_all(B64.encode(key.to_bytes()).as_bytes()).map_err(|e| e.to_string())?;
    Ok((key, true))
}

impl EvidenceLog {
    /// Open (or create) the log. Refuses to continue a log whose chain is
    /// already broken: appending would make the break look legitimate.
    pub fn open(path: &Path, signer: SigningKey) -> Result<Self, String> {
        let (prev_hash, seq) = if path.exists() {
            let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let info = verify_chain(&text).map_err(|e| format!("evidence log {} is broken ({e}); move it aside to start a new one", path.display()))?;
            (info.last_hash, info.count)
        } else {
            (GENESIS.to_string(), 0)
        };
        let file = OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        Ok(EvidenceLog { path: path.to_path_buf(), file, prev_hash, seq, signer })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a record; returns (seq, hash). An error means the decision
    /// must not be reported as recorded. `durable` forces the write to disk
    /// (fsync) before returning; use it for records the server will rely on
    /// after a crash, such as spend.
    pub fn append(&mut self, record: Map<String, Value>) -> Result<(u64, String), String> {
        self.append_with(record, false)
    }

    pub fn append_durable(&mut self, record: Map<String, Value>) -> Result<(u64, String), String> {
        self.append_with(record, true)
    }

    fn append_with(&mut self, mut record: Map<String, Value>, durable: bool) -> Result<(u64, String), String> {
        let seq = self.seq + 1;
        record.insert("seq".into(), Value::from(seq));
        record.insert("timestamp".into(), Value::from(chrono::Utc::now().to_rfc3339()));
        record.insert("prev_hash".into(), Value::from(self.prev_hash.clone()));
        record.remove("hash");
        let hash = record_hash(&record);
        record.insert("hash".into(), Value::from(hash.clone()));
        let line = canonical(&Value::Object(record)) + "\n";
        self.file.write_all(line.as_bytes()).map_err(|e| format!("evidence write failed: {e}"))?;
        self.file.flush().map_err(|e| format!("evidence flush failed: {e}"))?;
        if durable {
            self.file.sync_data().map_err(|e| format!("evidence fsync failed: {e}"))?;
        }
        self.seq = seq;
        self.prev_hash = hash.clone();
        Ok((seq, hash))
    }

    pub fn public_key(&self) -> String {
        B64URL.encode(self.signer.verifying_key().as_bytes())
    }

    /// The log's signing key, also used to sign the writable registry.
    pub fn signer(&self) -> SigningKey {
        self.signer.clone()
    }

    pub fn head(&self) -> SignedHead {
        let timestamp = chrono::Utc::now().to_rfc3339();
        let sig = self.signer.sign(head_message(self.seq, &self.prev_hash, &timestamp).as_bytes());
        SignedHead { seq: self.seq, hash: self.prev_hash.clone(), timestamp, public_key: self.public_key(), signature: B64URL.encode(sig.to_bytes()) }
    }
}

#[derive(Debug)]
pub struct ChainInfo {
    pub count: u64,
    pub last_hash: String,
    hashes: Vec<String>,
}

/// Verify every record's hash and link. Records written before sequence
/// numbers existed (no `seq` field) are accepted as long as they link.
pub fn verify_chain(text: &str) -> Result<ChainInfo, String> {
    let mut prev = GENESIS.to_string();
    let mut hashes = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i as u64 + 1;
        if line.trim().is_empty() {
            return Err(format!("record {n}: blank line"));
        }
        let record: Map<String, Value> = match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(m)) => m,
            _ => return Err(format!("record {n}: not a JSON object")),
        };
        let stored = record.get("hash").and_then(Value::as_str).ok_or(format!("record {n}: no hash"))?.to_string();
        if record.get("prev_hash").and_then(Value::as_str) != Some(prev.as_str()) {
            return Err(format!("record {n}: prev_hash mismatch (chain broken)"));
        }
        if let Some(seq) = record.get("seq") {
            if seq.as_u64() != Some(n) {
                return Err(format!("record {n}: sequence number {seq} out of order"));
            }
        }
        if record_hash(&record) != stored {
            return Err(format!("record {n}: content hash mismatch (record tampered)"));
        }
        prev = stored.clone();
        hashes.push(stored);
    }
    Ok(ChainInfo { count: hashes.len() as u64, last_hash: prev, hashes })
}

/// Spend recorded today (UTC) in a verified log: (spend key, amount) for
/// every allowed decision that carried an amount. The log is the durable
/// record of spend, so daily caps survive restarts.
pub fn spend_today(text: &str) -> Vec<(String, f64)> {
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let mut out = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if v["decision"] != "allow" || !v["timestamp"].as_str().is_some_and(|t| t.starts_with(&today)) {
            continue;
        }
        let (Some(amount), Some(key)) = (v["amount_usd"].as_f64(), v["policy"]["spend_key"].as_str()) else { continue };
        if amount > 0.0 && amount.is_finite() {
            out.push((key.to_string(), amount));
        }
    }
    out
}

/// Check a head's signature. With `pinned_key`, the head must be signed by
/// that key; without it the head's own key is used (weaker, and reported).
pub fn verify_head(head: &SignedHead, pinned_key: Option<&str>) -> Result<(), String> {
    let key_b64 = pinned_key.unwrap_or(&head.public_key);
    if pinned_key.is_some_and(|k| k != head.public_key) {
        return Err("head was signed by a different key than the pinned one".into());
    }
    let raw = B64URL.decode(key_b64).map_err(|_| "public key is not base64url".to_string())?;
    let key = VerifyingKey::from_bytes(&raw.try_into().map_err(|_| "public key is not 32 bytes".to_string())?).map_err(|_| "bad public key".to_string())?;
    let sig = Signature::from_slice(&B64URL.decode(&head.signature).map_err(|_| "signature is not base64url".to_string())?)
        .map_err(|_| "malformed signature".to_string())?;
    key.verify_strict(head_message(head.seq, &head.hash, &head.timestamp).as_bytes(), &sig).map_err(|_| "head signature does not verify".to_string())
}

/// Chain is intact and contains the anchored head unchanged.
pub fn verify_against_head(info: &ChainInfo, head: &SignedHead) -> Result<(), String> {
    if head.seq == 0 {
        return Ok(());
    }
    match info.hashes.get(head.seq as usize - 1) {
        None => Err(format!("log has {} records but the anchored head is record {} (log was truncated)", info.count, head.seq)),
        Some(h) if *h != head.hash => Err(format!("record {} differs from the anchored head (history was rewritten)", head.seq)),
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(decision: &str, amount: f64) -> Map<String, Value> {
        json!({"decision": decision, "amount_usd": amount, "agent": {"id": "shopbot", "operator": "acme"}}).as_object().unwrap().clone()
    }

    fn rehash_from(lines: &mut [String], from: usize) {
        // An insider's rewrite: edit, then recompute every later hash.
        let mut prev =
            if from == 0 { GENESIS.to_string() } else { serde_json::from_str::<Value>(&lines[from - 1]).unwrap()["hash"].as_str().unwrap().to_string() };
        for line in lines.iter_mut().skip(from) {
            let mut m: Map<String, Value> = serde_json::from_str::<Value>(line).unwrap().as_object().unwrap().clone();
            m.insert("prev_hash".into(), Value::from(prev.clone()));
            m.remove("hash");
            let h = record_hash(&m);
            m.insert("hash".into(), Value::from(h.clone()));
            *line = canonical(&Value::Object(m));
            prev = h;
        }
    }

    fn setup(n: usize) -> (tempfile::TempDir, PathBuf, EvidenceLog) {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("evidence.log");
        let (key, created) = load_or_create_key(&d.path().join("evidence.key")).unwrap();
        assert!(created);
        let mut log = EvidenceLog::open(&path, key).unwrap();
        for i in 0..n {
            log.append(record("allow", i as f64)).unwrap();
        }
        (d, path, log)
    }

    #[test]
    fn chain_links_and_reopens() {
        let (d, path, log) = setup(3);
        let info = verify_chain(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(info.count, 3);
        drop(log);
        let (key, created) = load_or_create_key(&d.path().join("evidence.key")).unwrap();
        assert!(!created);
        let mut log = EvidenceLog::open(&path, key).unwrap();
        assert_eq!(log.append(record("deny", 1.0)).unwrap().0, 4);
        assert_eq!(verify_chain(&fs::read_to_string(&path).unwrap()).unwrap().count, 4);
    }

    #[test]
    fn careless_edit_is_caught_by_the_chain() {
        let (_d, path, _log) = setup(3);
        let text = fs::read_to_string(&path).unwrap().replace("\"amount_usd\":1.0", "\"amount_usd\":999999.0");
        assert!(verify_chain(&text).unwrap_err().contains("record 2"));
    }

    #[test]
    fn rewrite_and_truncation_pass_the_chain_but_fail_against_a_head() {
        let (_d, path, log) = setup(5);
        let head = log.head();
        verify_head(&head, Some(&log.public_key())).unwrap();
        let original: Vec<String> = fs::read_to_string(&path).unwrap().lines().map(str::to_string).collect();

        // rewrite record 2 and recompute later hashes: the chain alone is fooled
        let mut rewritten = original.clone();
        rewritten[1] = rewritten[1].replace("\"amount_usd\":1.0", "\"amount_usd\":999999.0");
        rehash_from(&mut rewritten, 1);
        let info = verify_chain(&rewritten.join("\n")).unwrap();
        assert!(verify_against_head(&info, &head).unwrap_err().contains("rewritten"));

        // truncate to 2 records: also fools the chain alone
        let info = verify_chain(&original[..2].join("\n")).unwrap();
        assert!(verify_against_head(&info, &head).unwrap_err().contains("truncated"));

        // the untouched log matches
        assert!(verify_against_head(&verify_chain(&original.join("\n")).unwrap(), &head).is_ok());
    }

    #[test]
    fn forged_heads_are_rejected() {
        let (_d, _path, log) = setup(2);
        let mut head = log.head();
        head.hash = GENESIS.into();
        assert!(verify_head(&head, None).is_err());
        let (_d2, _p2, other) = setup(2);
        let foreign = other.head();
        assert!(verify_head(&foreign, Some(&log.public_key())).is_err());
    }

    #[test]
    fn refuses_to_extend_a_broken_log() {
        let (d, path, log) = setup(2);
        drop(log);
        let text = fs::read_to_string(&path).unwrap().replace("allow", "deny");
        fs::write(&path, text).unwrap();
        let (key, _) = load_or_create_key(&d.path().join("evidence.key")).unwrap();
        assert!(EvidenceLog::open(&path, key).is_err());
    }

    #[test]
    fn legacy_rust_records_without_seq_still_verify() {
        // The 0.1 Rust server hashed compact sorted JSON without a seq field.
        let mut m = record("allow", 120.0);
        m.insert("timestamp".into(), Value::from("2026-11-30T00:00:00+00:00"));
        m.insert("prev_hash".into(), Value::from(GENESIS));
        let h = record_hash(&m);
        m.insert("hash".into(), Value::from(h));
        assert_eq!(verify_chain(&canonical(&Value::Object(m))).unwrap().count, 1);
    }
}

#[cfg(test)]
mod spend_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spend_is_rebuilt_from_todays_allowed_records() {
        let today = chrono::Utc::now().to_rfc3339();
        let lines = [
            json!({"decision": "allow", "amount_usd": 300.0, "timestamp": today, "policy": {"spend_key": "agent:shopbot"}}),
            json!({"decision": "deny", "amount_usd": 900.0, "timestamp": today, "policy": {"spend_key": "agent:shopbot"}}),
            json!({"decision": "allow", "amount_usd": 50.0, "timestamp": "2020-01-01T00:00:00+00:00", "policy": {"spend_key": "agent:shopbot"}}),
            json!({"decision": "allow", "amount_usd": 0.0, "timestamp": today, "policy": {"spend_key": "agent:shopbot"}}),
            json!({"event": "registry_change", "timestamp": today}),
        ];
        let text = lines.iter().map(|l| l.to_string()).collect::<Vec<_>>().join("\n");
        assert_eq!(spend_today(&text), vec![("agent:shopbot".to_string(), 300.0)]);
    }
}
