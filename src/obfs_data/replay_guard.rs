use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const HELLO_NONCE_LEN: usize = 16;
type Nonce = [u8; HELLO_NONCE_LEN];

#[derive(Default)]
struct Seen {
    now: u64,
    nonces: HashSet<Nonce>,
    timestamps: BinaryHeap<Reverse<(u64, Nonce)>>,
}

impl Seen {
    fn insert(
        &mut self,
        nonce: Nonce,
        time_ms: u64,
        now: u64,
        window: u64,
        capacity: usize,
    ) -> bool {
        // Once a timestamp expires a clock rollback must not revive it.
        self.now = self.now.max(now);
        if self.now.abs_diff(time_ms) > window {
            return false;
        }
        let cutoff = self.now.saturating_sub(window);
        while let Some(&Reverse((ts, expired))) = self.timestamps.peek() {
            if ts >= cutoff {
                break;
            }
            self.timestamps.pop();
            self.nonces.remove(&expired);
        }
        if self.nonces.len() >= capacity || !self.nonces.insert(nonce) {
            return false;
        }
        self.timestamps.push(Reverse((time_ms, nonce)));
        true
    }
}

pub struct ReplayGuard {
    window_ms: u64,
    capacity: usize,
    seen: Mutex<Seen>,
}

impl ReplayGuard {
    pub fn new(window_ms: u64) -> Self {
        Self::with_limits(window_ms, crate::Limits::default())
    }

    pub fn with_limits(window_ms: u64, limits: crate::Limits) -> Self {
        Self::with_capacity(window_ms, limits.replay_nonces)
    }

    /// Reject new nonces at capacity until a live entry expires.
    pub fn with_capacity(window_ms: u64, capacity: usize) -> Self {
        Self {
            window_ms,
            capacity,
            seen: Mutex::default(),
        }
    }

    pub fn window_ms(&self) -> u64 {
        self.window_ms
    }

    fn now_ms() -> Option<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis()
            .try_into()
            .ok()
    }

    pub fn accept(&self, nonce: &[u8], time_ms: u64) -> bool {
        let Ok(nonce) = nonce.try_into() else {
            return false;
        };
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        let Some(now) = Self::now_ms() else {
            return false;
        };
        seen.insert(nonce, time_ms, now, self.window_ms, self.capacity)
    }

    pub fn current_time_ms() -> u64 {
        Self::now_ms().unwrap_or(0)
    }
}

#[test]
fn expiry_is_ordered_inclusive_and_survives_clock_rollback() {
    let mut seen = Seen::default();
    let mut accept = |id, ts, now| seen.insert([id; HELLO_NONCE_LEN], ts, now, 10, 2);
    assert!(accept(1, 110, 100));
    assert!(accept(2, 95, 100));
    assert!(!accept(3, 105, 105));
    assert!(accept(3, 106, 106));
    assert!(!accept(2, 95, 100));
    assert!(!accept(1, 110, 120));
    assert!(accept(4, 120, 120));
    assert!(accept(5, 121, 121));
    assert!(!accept(1, 110, 110));
}

#[test]
fn configured_guard_refuses_new_entries_at_capacity() {
    let limits = crate::MemoryLimits {
        replay_nonces: 1,
        ..Default::default()
    }
    .build()
    .unwrap();
    let guard = ReplayGuard::with_limits(60_000, limits);
    let now = ReplayGuard::current_time_ms();
    assert!(guard.accept(&[1; HELLO_NONCE_LEN], now));
    assert!(!guard.accept(&[2; HELLO_NONCE_LEN], now));
}
