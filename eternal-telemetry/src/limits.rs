//! In-memory abuse protection (never persisted, never logs raw IPs).
//!
//! - [`EventRateLimiter`]: enforces per-`install_id` hourly event cap,
//!   per-`install_id` daily crash report cap, and a global hourly ceiling.
//!   When over the limit, the server answers `204` and drops the event so
//!   clients never retry in a loop.
//! - [`IpConnGuard`]: limits concurrent in-flight connections per client IP in
//!   memory only, keyed by a per-boot randomly salted `u64` hash so raw IP
//!   addresses are never stored or logged anywhere.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const SHARDS: usize = 16;
const MAX_TRACKED_INSTALLS: usize = 200_000;
const HOUR_SECS: u64 = 3_600;
const DAY_SECS: u64 = 86_400;

#[derive(Clone, Copy, Debug)]
pub struct RateLimits {
    pub events_per_install_hour: usize,
    pub crashes_per_install_day: usize,
    pub global_events_per_hour: usize,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            events_per_install_hour: 30,
            crashes_per_install_day: 10,
            global_events_per_hour: 10_000,
        }
    }
}

#[derive(Default)]
struct InstallHistory {
    events: VecDeque<u64>,
    crashes: VecDeque<u64>,
}

impl InstallHistory {
    fn prune(&mut self, now: u64) {
        while self
            .events
            .front()
            .is_some_and(|&ts| ts.saturating_add(HOUR_SECS) <= now)
        {
            self.events.pop_front();
        }
        while self
            .crashes
            .front()
            .is_some_and(|&ts| ts.saturating_add(DAY_SECS) <= now)
        {
            self.crashes.pop_front();
        }
    }

    fn is_empty(&self) -> bool {
        self.events.is_empty() && self.crashes.is_empty()
    }
}

pub struct EventRateLimiter {
    limits: RateLimits,
    hasher: RandomState,
    shards: [Mutex<HashMap<String, InstallHistory>>; SHARDS],
    global_hour: Mutex<VecDeque<u64>>,
}

impl EventRateLimiter {
    pub fn new(limits: RateLimits) -> Self {
        Self {
            limits,
            hasher: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            global_hour: Mutex::new(VecDeque::new()),
        }
    }

    /// Returns `true` when the event is within budget and records it, or
    /// `false` when it should be silently dropped (with a 2xx response).
    pub fn allow(&self, install_id: &str, is_crash: bool, now: u64) -> bool {
        // 1. Check global hourly budget first.
        {
            let mut global = self.global_hour.lock().unwrap_or_else(|e| e.into_inner());
            while global
                .front()
                .is_some_and(|&ts| ts.saturating_add(HOUR_SECS) <= now)
            {
                global.pop_front();
            }
            if global.len() >= self.limits.global_events_per_hour {
                return false;
            }
        }

        // 2. Check and update per-install shard.
        let shard_idx = (self.hasher.hash_one(install_id) as usize) & (SHARDS - 1);
        let max_per_shard = (MAX_TRACKED_INSTALLS / SHARDS).max(1);
        let mut map = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if map.len() > max_per_shard {
            map.retain(|_, h| {
                h.prune(now);
                !h.is_empty()
            });
            if map.len() >= max_per_shard && !map.contains_key(install_id) {
                return false;
            }
        }

        let entry = map.entry(install_id.to_owned()).or_default();
        entry.prune(now);
        if entry.events.len() >= self.limits.events_per_install_hour {
            return false;
        }
        if is_crash && entry.crashes.len() >= self.limits.crashes_per_install_day {
            return false;
        }
        entry.events.push_back(now);
        if is_crash {
            entry.crashes.push_back(now);
        }
        drop(map);

        // 3. Record against the global hourly budget.
        let mut global = self.global_hour.lock().unwrap_or_else(|e| e.into_inner());
        while global
            .front()
            .is_some_and(|&ts| ts.saturating_add(HOUR_SECS) <= now)
        {
            global.pop_front();
        }
        if global.len() >= self.limits.global_events_per_hour {
            return false;
        }
        global.push_back(now);
        true
    }
}

/// Concurrent connection / in-flight request limiter keyed only by a per-boot
/// salted hash of the client IP. Raw IPs are never stored or logged.
pub struct IpConnGuard {
    max_per_ip: usize,
    max_total: usize,
    hasher: RandomState,
    active: [Mutex<HashMap<u64, usize>>; SHARDS],
    total: AtomicUsize,
}

impl IpConnGuard {
    pub fn new(max_per_ip: usize, max_total: usize) -> Arc<Self> {
        Arc::new(Self {
            max_per_ip,
            max_total,
            hasher: RandomState::new(),
            active: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            total: AtomicUsize::new(0),
        })
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpConnPermit> {
        let prev = self.total.fetch_add(1, Ordering::Relaxed);
        if prev >= self.max_total {
            self.total.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        let hash = self.hasher.hash_one(ip);
        let shard = (hash as usize) & (SHARDS - 1);
        let mut map = self.active[shard].lock().unwrap_or_else(|e| e.into_inner());
        let count = map.entry(hash).or_insert(0);
        if *count >= self.max_per_ip {
            if *count == 0 {
                map.remove(&hash);
            }
            drop(map);
            self.total.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        *count += 1;
        Some(IpConnPermit {
            guard: Arc::clone(self),
            hash,
        })
    }

    fn release(&self, hash: u64) {
        let shard = (hash as usize) & (SHARDS - 1);
        let mut map = self.active[shard].lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&hash) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&hash);
            }
        }
        self.total.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct IpConnPermit {
    guard: Arc<IpConnGuard>,
    hash: u64,
}

impl Drop for IpConnPermit {
    fn drop(&mut self) {
        self.guard.release(self.hash);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn enforces_install_hourly_crash_daily_and_global_caps() {
        let rl = EventRateLimiter::new(RateLimits {
            events_per_install_hour: 3,
            crashes_per_install_day: 2,
            global_events_per_hour: 4,
        });
        assert!(rl.allow("id-1", true, 100));
        assert!(rl.allow("id-1", true, 101));
        // 3rd crash for id-1 exceeds daily crash limit (2)
        assert!(!rl.allow("id-1", true, 102));
        // Non-crash still allowed (3rd event for id-1 in hour)
        assert!(rl.allow("id-1", false, 103));
        // 4th event for id-1 exceeds hourly event limit (3)
        assert!(!rl.allow("id-1", false, 104));
        // Different install allowed until global hourly limit (4) is hit
        assert!(rl.allow("id-2", false, 105));
        assert!(!rl.allow("id-3", false, 106));
        // After an hour, global + hourly buckets reset, but crash daily still blocks id-1
        assert!(!rl.allow("id-1", true, 100 + HOUR_SECS + 10));
        assert!(rl.allow("id-1", false, 100 + HOUR_SECS + 10));
        // After a day, crash daily bucket resets
        assert!(rl.allow("id-1", true, 100 + DAY_SECS + 10));
    }

    #[test]
    fn ip_conn_guard_releases_on_drop() {
        let guard = IpConnGuard::new(2, 3);
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let p1 = guard.try_acquire(ip1).unwrap();
        let _p2 = guard.try_acquire(ip1).unwrap();
        assert!(guard.try_acquire(ip1).is_none());
        let _p3 = guard.try_acquire(ip2).unwrap();
        // Global limit (3) reached
        assert!(guard.try_acquire(ip2).is_none());
        drop(p1);
        assert!(guard.try_acquire(ip1).is_some());
    }
}
