use std::{collections::HashMap, net::IpAddr};

/// Failed attempts allowed per source within `WINDOW_SECS`.
const MAX_FAILURES: u32 = 5;
const WINDOW_SECS: u64 = 60;
/// Do not track more sources than this, so the limiter is not itself a way to
/// exhaust memory. Over the limit, old windows are dropped first.
const MAX_TRACKED: usize = 10_000;

/// Limits failed `Session.Auth` attempts per source address.
///
/// Tokens carry 256 bits of entropy so guessing is not realistic, this
/// bounds the load and noise an unauthenticated peer can cause.
#[derive(Default)]
pub(crate) struct Limiter {
    failures: HashMap<IpAddr, (u32, u64)>,
}

impl Limiter {
    /// Whether `source` may try right now.
    pub(crate) fn allowed(&self, source: IpAddr, now: u64) -> bool {
        match self.failures.get(&source) {
            Some((count, since)) if now < since + WINDOW_SECS => *count < MAX_FAILURES,
            _ => true,
        }
    }

    pub(crate) fn record_failure(&mut self, source: IpAddr, now: u64) {
        if self.failures.len() >= MAX_TRACKED {
            self.failures
                .retain(|_, (_, since)| now < *since + WINDOW_SECS);
            if self.failures.len() >= MAX_TRACKED {
                self.failures.clear();
            }
        }
        let entry = self.failures.entry(source).or_insert((0, now));
        if now >= entry.1 + WINDOW_SECS {
            *entry = (0, now);
        }
        entry.0 += 1;
    }

    pub(crate) fn record_success(&mut self, source: IpAddr) {
        self.failures.remove(&source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
    const B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

    #[test]
    fn blocks_after_too_many_failures_then_recovers() {
        let mut limiter = Limiter::default();
        for _ in 0..MAX_FAILURES {
            assert!(limiter.allowed(A, 100));
            limiter.record_failure(A, 100);
        }
        assert!(!limiter.allowed(A, 100));
        assert!(!limiter.allowed(A, 100 + WINDOW_SECS - 1));
        assert!(limiter.allowed(A, 100 + WINDOW_SECS));
    }

    #[test]
    fn sources_are_independent_and_success_resets() {
        let mut limiter = Limiter::default();
        for _ in 0..MAX_FAILURES {
            limiter.record_failure(A, 100);
        }
        assert!(!limiter.allowed(A, 100));
        assert!(limiter.allowed(B, 100));
        limiter.record_success(A);
        assert!(limiter.allowed(A, 100));
    }

    #[test]
    fn memory_is_bounded() {
        let mut limiter = Limiter::default();
        for n in 0..(MAX_TRACKED as u32 + 10) {
            limiter.record_failure(IpAddr::V4(n.into()), 100);
        }
        assert!(limiter.failures.len() <= MAX_TRACKED);
    }
}
