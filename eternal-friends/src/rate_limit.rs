//! Lock-striped, bounded in-memory sliding-window rate limiter.
//!
//! Splits keys across 16 independent shards so concurrent requests from
//! different IPs or players rarely contend on the same mutex.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::Mutex;

const SHARDS: usize = 16;

/// Tracks per-key event timestamps within a rolling time window across 16 shards.
pub struct RateLimiter<K> {
    limit: usize,
    window_secs: u64,
    max_keys_per_shard: usize,
    hasher: RandomState,
    shards: [Mutex<HashMap<K, VecDeque<u64>>>; SHARDS],
}

impl<K: Eq + Hash> RateLimiter<K> {
    /// Creates a limiter allowing at most `limit` events per key per `window_secs`.
    pub fn new(limit: usize, window_secs: u64, max_keys: usize) -> Self {
        Self {
            limit,
            window_secs,
            max_keys_per_shard: (max_keys / SHARDS).max(1),
            hasher: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }

    fn shard_index(&self, key: &K) -> usize {
        (self.hasher.hash_one(key) as usize) & (SHARDS - 1)
    }

    /// Records an attempt for `key` at Unix timestamp `now`, returning `true`
    /// if allowed or `false` if the key has reached its cap for the window.
    pub fn check(&self, key: K, now: u64) -> bool {
        let idx = self.shard_index(&key);
        let mut buckets = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        let window = self.window_secs;
        if buckets.len() > self.max_keys_per_shard {
            buckets.retain(|_, times| {
                while times
                    .front()
                    .is_some_and(|&ts| ts.saturating_add(window) <= now)
                {
                    times.pop_front();
                }
                !times.is_empty()
            });
            // Hard cap against memory exhaustion even if all keys are active.
            if buckets.len() >= self.max_keys_per_shard && !buckets.contains_key(&key) {
                return false;
            }
        }
        let times = buckets.entry(key).or_default();
        while times
            .front()
            .is_some_and(|&ts| ts.saturating_add(window) <= now)
        {
            times.pop_front();
        }
        if times.len() >= self.limit {
            return false;
        }
        times.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_limit_then_blocks_until_window_expires() {
        let limiter = RateLimiter::new(2, 60, 100);
        assert!(limiter.check("a", 100));
        assert!(limiter.check("a", 120));
        assert!(!limiter.check("a", 159));
        assert!(limiter.check("a", 160));
        assert!(!limiter.check("a", 160));
    }

    #[test]
    fn isolates_keys_independently() {
        let limiter = RateLimiter::new(1, 60, 100);
        assert!(limiter.check("a", 10));
        assert!(!limiter.check("a", 10));
        assert!(limiter.check("b", 10));
    }

    #[test]
    fn prunes_expired_keys_when_shard_exceeds_cap() {
        let limiter = RateLimiter::new(1, 10, SHARDS * 2);
        let idx = limiter.shard_index(&999);
        // Insert keys that land in the same shard as `999` until it exceeds cap (2).
        let mut inserted = 0;
        for i in 0..1024u64 {
            if limiter.shard_index(&i) == idx {
                let _ = limiter.check(i, 1);
                inserted += 1;
                if inserted == 4 {
                    break;
                }
            }
        }
        // After t=50 every earlier key is expired and evicted on next check.
        assert!(limiter.check(999, 50));
        assert_eq!(limiter.shards[idx].lock().unwrap().len(), 1);
    }
}
