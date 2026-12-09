//! Runtime state: replay protection, rate limiting, spend tracking.
//!
//! All in-memory and per-process, with hard caps so a flood of distinct
//! keys cannot exhaust memory. Multi-node deployments need a shared store
//! with the same check-and-record semantics.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
pub enum NonceOutcome {
    Fresh,
    Replayed,
    /// The store is full of unexpired entries. Replay cannot be ruled out,
    /// so the caller must not treat the request as verified (draft
    /// webbotauth Appendix C.6).
    Unavailable,
}

/// Remembers nonces until the signature (or token) they came with expires.
pub struct NonceStore {
    seen: Mutex<HashMap<String, Instant>>,
    capacity: usize,
}

impl NonceStore {
    pub fn new(capacity: usize) -> Self {
        NonceStore { seen: Mutex::new(HashMap::new()), capacity }
    }

    /// Atomically check and record `key`, remembering it for `ttl`.
    pub fn check_and_record(&self, key: &str, ttl: Duration) -> NonceOutcome {
        let now = Instant::now();
        let mut seen = self.seen.lock().unwrap();
        if let Some(until) = seen.get(key) {
            if now < *until {
                return NonceOutcome::Replayed;
            }
        }
        if seen.len() >= self.capacity {
            seen.retain(|_, until| now < *until);
            if seen.len() >= self.capacity {
                return NonceOutcome::Unavailable;
            }
        }
        seen.insert(key.to_string(), now + ttl);
        NonceOutcome::Fresh
    }

    pub fn len(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Sliding one-minute window per key.
pub struct RateLimiter {
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
    max_keys: usize,
}

const WINDOW: Duration = Duration::from_secs(60);

impl RateLimiter {
    pub fn new(max_keys: usize) -> Self {
        RateLimiter { hits: Mutex::new(HashMap::new()), max_keys }
    }

    /// Record a hit; returns (within_limit, hits_in_window). Only hits up to
    /// limit+1 are stored, so a flooding key cannot grow without bound.
    pub fn hit(&self, key: &str, limit: u32) -> (bool, usize) {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap();
        if !hits.contains_key(key) && hits.len() >= self.max_keys {
            hits.retain(|_, w| w.back().is_some_and(|t| now.duration_since(*t) < WINDOW));
            if hits.len() >= self.max_keys {
                // Too many distinct callers in one minute: fail closed for new keys.
                return (false, usize::MAX);
            }
        }
        let window = hits.entry(key.to_string()).or_default();
        while window.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
            window.pop_front();
        }
        if window.len() <= limit as usize {
            window.push_back(now);
        }
        let count = window.len();
        (count <= limit as usize, count)
    }
}

/// Spend already counted against a daily cap, returned if the request ends
/// up denied.
#[derive(Debug)]
pub struct Reservation {
    key: String,
    day: String,
    amount: f64,
}

/// Cumulative spend per identity per UTC day.
pub struct SpendLedger {
    totals: Mutex<HashMap<(String, String), f64>>,
}

impl Default for SpendLedger {
    fn default() -> Self {
        SpendLedger { totals: Mutex::new(HashMap::new()) }
    }
}

fn today() -> String {
    chrono::Utc::now().format("%Y-%m-%d").to_string()
}

impl SpendLedger {
    /// Check the cap and record the spend in one step, so concurrent orders
    /// cannot both slip under it. Returns Ok(reservation) or Err(spent).
    pub fn try_reserve(&self, key: &str, amount: f64, cap: f64) -> Result<(Reservation, f64), f64> {
        let day = today();
        let mut totals = self.totals.lock().unwrap();
        totals.retain(|(_, d), _| *d >= day);
        let spent = totals.entry((key.to_string(), day.clone())).or_insert(0.0);
        let before = *spent;
        if before + amount > cap {
            return Err(before);
        }
        *spent += amount;
        Ok((Reservation { key: key.to_string(), day, amount }, before))
    }

    pub fn release(&self, r: Reservation) {
        if let Some(v) = self.totals.lock().unwrap().get_mut(&(r.key, r.day)) {
            *v = (*v - r.amount).max(0.0);
        }
    }

    /// Record spend that was not reserved (monitor mode lets denied orders
    /// through, and they still cost money).
    pub fn add(&self, key: &str, amount: f64) {
        if amount > 0.0 {
            *self.totals.lock().unwrap().entry((key.to_string(), today())).or_insert(0.0) += amount;
        }
    }

    pub fn spent_today(&self, key: &str) -> f64 {
        *self.totals.lock().unwrap().get(&(key.to_string(), today())).unwrap_or(&0.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_replay_and_expiry() {
        let s = NonceStore::new(10);
        assert_eq!(s.check_and_record("a", Duration::from_secs(60)), NonceOutcome::Fresh);
        assert_eq!(s.check_and_record("a", Duration::from_secs(60)), NonceOutcome::Replayed);
        assert_eq!(s.check_and_record("b", Duration::ZERO), NonceOutcome::Fresh);
        assert_eq!(s.check_and_record("b", Duration::ZERO), NonceOutcome::Fresh, "expired entries do not count");
    }

    #[test]
    fn full_nonce_store_fails_closed() {
        let s = NonceStore::new(2);
        s.check_and_record("a", Duration::from_secs(60));
        s.check_and_record("b", Duration::from_secs(60));
        assert_eq!(s.check_and_record("c", Duration::from_secs(60)), NonceOutcome::Unavailable);
    }

    #[test]
    fn rate_limit_is_per_key_and_bounded() {
        let r = RateLimiter::new(100);
        for i in 1..=3 {
            assert_eq!(r.hit("a", 3), (true, i));
        }
        assert_eq!(r.hit("a", 3), (false, 4));
        assert_eq!(r.hit("a", 3), (false, 4), "window stops growing past limit+1");
        assert_eq!(r.hit("b", 3), (true, 1), "other keys are unaffected");
    }

    #[test]
    fn rate_limiter_caps_distinct_keys() {
        let r = RateLimiter::new(2);
        r.hit("a", 5);
        r.hit("b", 5);
        assert!(!r.hit("c", 5).0);
        assert!(r.hit("a", 5).0, "existing keys keep working");
    }

    #[test]
    fn spend_reserve_release() {
        let l = SpendLedger::default();
        let (r1, before) = l.try_reserve("bot", 300.0, 800.0).unwrap();
        assert_eq!(before, 0.0);
        l.try_reserve("bot", 300.0, 800.0).unwrap();
        assert_eq!(l.try_reserve("bot", 300.0, 800.0).unwrap_err(), 600.0);
        l.release(r1);
        assert_eq!(l.spent_today("bot"), 300.0);
        l.add("bot", 50.0);
        assert_eq!(l.spent_today("bot"), 350.0);
    }
}
