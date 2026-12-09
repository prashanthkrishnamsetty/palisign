//! Runtime state: replay protection, rate limiting, spend tracking.
//!
//! All in-memory and per-process, with hard caps so a flood of distinct
//! keys cannot exhaust memory. Multi-node deployments need a shared store
//! with the same check-and-record semantics.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Rate-limit key for a client address. IPv6 is grouped by /64, the
/// smallest block a single subscriber usually gets, so one host cannot
/// mint unlimited keys from its prefix.
pub fn client_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("ip:{v4}"),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => format!("ip:{v4}"),
            None => {
                let s = v6.segments();
                format!("ip:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum NonceOutcome {
    Fresh,
    Replayed,
    /// The store is full of unexpired entries. Replay cannot be ruled out,
    /// so the caller must not treat the request as verified (draft
    /// webbotauth Appendix C.6).
    Unavailable,
    /// This owner already holds its quota of live nonces. Only the owner
    /// is refused, so one identity cannot fill the store for everyone.
    OverQuota,
}

struct NonceState {
    seen: HashMap<String, (Instant, String)>,
    per_owner: HashMap<String, usize>,
    last_prune: Instant,
}

/// Remembers nonces until the signature (or token) they came with expires.
/// Each nonce belongs to an owner (the signing key or token issuer), and
/// each owner may hold at most `owner_quota` live nonces.
pub struct NonceStore {
    state: Mutex<NonceState>,
    capacity: usize,
    owner_quota: usize,
}

const PRUNE_INTERVAL: Duration = Duration::from_secs(1);

impl NonceStore {
    pub fn new(capacity: usize, owner_quota: usize) -> Self {
        NonceStore {
            state: Mutex::new(NonceState { seen: HashMap::new(), per_owner: HashMap::new(), last_prune: Instant::now() - PRUNE_INTERVAL }),
            capacity,
            owner_quota: owner_quota.min(capacity),
        }
    }

    fn prune(st: &mut NonceState, now: Instant) {
        // full scans are O(n); never more than once a second, so a flood
        // of over-quota requests cannot turn pruning into a CPU drain
        if now.duration_since(st.last_prune) < PRUNE_INTERVAL {
            return;
        }
        st.last_prune = now;
        let mut expired: Vec<String> = Vec::new();
        for (k, (until, _)) in st.seen.iter() {
            if *until <= now {
                expired.push(k.clone());
            }
        }
        for k in expired {
            if let Some((_, owner)) = st.seen.remove(&k) {
                if let Some(c) = st.per_owner.get_mut(&owner) {
                    *c -= 1;
                    if *c == 0 {
                        st.per_owner.remove(&owner);
                    }
                }
            }
        }
    }

    /// Atomically check and record `key` for `owner`, remembering it for `ttl`.
    pub fn check_and_record(&self, owner: &str, key: &str, ttl: Duration) -> NonceOutcome {
        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        let full_key = format!("{owner}\u{0}{key}");
        if let Some((until, _)) = st.seen.get(&full_key) {
            if now < *until {
                return NonceOutcome::Replayed;
            }
        }
        if st.seen.len() >= self.capacity || st.per_owner.get(owner).copied().unwrap_or(0) >= self.owner_quota {
            Self::prune(&mut st, now);
        }
        if st.per_owner.get(owner).copied().unwrap_or(0) >= self.owner_quota {
            return NonceOutcome::OverQuota;
        }
        if st.seen.len() >= self.capacity {
            return NonceOutcome::Unavailable;
        }
        // a stale entry under the same key belongs to the same owner
        if st.seen.insert(full_key, (now + ttl, owner.to_string())).is_none() {
            *st.per_owner.entry(owner.to_string()).or_insert(0) += 1;
        }
        NonceOutcome::Fresh
    }

    pub fn len(&self) -> usize {
        self.state.lock().unwrap().seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Replay state, split so attacker-reachable partitions cannot exhaust
/// the one registered agents use.
pub struct NonceStores {
    /// Agents a registry lists. Bounded by the registry's size.
    pub listed: NonceStore,
    /// Agents verified only through their own directory: anyone can mint
    /// these identities, so they get a smaller, separate store.
    pub unlisted: NonceStore,
    /// Privacy Pass token nonces (double-spend).
    pub tokens: NonceStore,
}

impl Default for NonceStores {
    fn default() -> Self {
        NonceStores { listed: NonceStore::new(1_000_000, 100_000), unlisted: NonceStore::new(200_000, 2_000), tokens: NonceStore::new(500_000, 500_000) }
    }
}

/// Fixed-window counter for budgets such as "new directory fetches per
/// minute" where per-key fairness is handled elsewhere.
pub struct Budget {
    window: Mutex<(Instant, u32)>,
    per_minute: u32,
}

impl Budget {
    pub fn new(per_minute: u32) -> Self {
        Budget { window: Mutex::new((Instant::now(), 0)), per_minute }
    }

    /// Take one unit; false when this minute's budget is spent.
    pub fn take(&self) -> bool {
        let now = Instant::now();
        let mut w = self.window.lock().unwrap();
        if now.duration_since(w.0) >= WINDOW {
            *w = (now, 0);
        }
        if w.1 >= self.per_minute {
            return false;
        }
        w.1 += 1;
        true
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
        let s = NonceStore::new(10, 10);
        assert_eq!(s.check_and_record("k", "a", Duration::from_secs(60)), NonceOutcome::Fresh);
        assert_eq!(s.check_and_record("k", "a", Duration::from_secs(60)), NonceOutcome::Replayed);
        assert_eq!(s.check_and_record("other-key", "a", Duration::from_secs(60)), NonceOutcome::Fresh, "nonces are per owner");
        assert_eq!(s.check_and_record("k", "b", Duration::ZERO), NonceOutcome::Fresh);
        assert_eq!(s.check_and_record("k", "b", Duration::ZERO), NonceOutcome::Fresh, "expired entries do not count");
    }

    #[test]
    fn full_nonce_store_fails_closed() {
        let s = NonceStore::new(2, 2);
        s.check_and_record("x", "a", Duration::from_secs(60));
        s.check_and_record("y", "b", Duration::from_secs(60));
        assert_eq!(s.check_and_record("z", "c", Duration::from_secs(60)), NonceOutcome::Unavailable);
    }

    #[test]
    fn one_owner_cannot_fill_the_store() {
        let s = NonceStore::new(100, 3);
        for n in 0..3 {
            assert_eq!(s.check_and_record("attacker", &n.to_string(), Duration::from_secs(60)), NonceOutcome::Fresh);
        }
        assert_eq!(s.check_and_record("attacker", "3", Duration::from_secs(60)), NonceOutcome::OverQuota);
        assert_eq!(s.check_and_record("honest", "1", Duration::from_secs(60)), NonceOutcome::Fresh);
        assert_eq!(s.len(), 4);
    }

    #[test]
    fn quota_frees_up_as_nonces_expire() {
        let s = NonceStore::new(100, 1);
        assert_eq!(s.check_and_record("o", "a", Duration::ZERO), NonceOutcome::Fresh);
        assert_eq!(s.check_and_record("o", "b", Duration::from_secs(60)), NonceOutcome::Fresh, "expired nonce no longer counts");
    }

    #[test]
    fn ipv6_clients_are_grouped_by_64() {
        assert_eq!(client_key("2001:db8:1:2:aaaa::1".parse().unwrap()), client_key("2001:db8:1:2:bbbb::9".parse().unwrap()));
        assert_ne!(client_key("2001:db8:1:2::1".parse().unwrap()), client_key("2001:db8:1:3::1".parse().unwrap()));
        assert_eq!(client_key("::ffff:203.0.113.5".parse().unwrap()), "ip:203.0.113.5");
    }

    #[test]
    fn budget_caps_a_minute() {
        let b = Budget::new(2);
        assert!(b.take() && b.take());
        assert!(!b.take());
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
