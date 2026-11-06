//! What to do about a session whose certificate may have been revoked.

use std::time::{Duration, Instant};

/// What authd said about a session's certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Check {
    Live,
    /// Revoked, superseded, expired or unknown to authd.
    Revoked,
    /// No answer.
    Unreachable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum End {
    Revoked,
    /// authd has been unreachable for longer than the grace period.
    AuthdUnreachable,
}

/// A session survives authd being unreachable for `grace` (a restart, a
/// network blip) but not forever, and never survives a revocation. A single
/// good answer ends the outage.
pub(crate) struct Watch {
    grace: Duration,
    down_since: Option<Instant>,
}

impl Watch {
    pub(crate) fn new(grace: Duration) -> Self {
        Self {
            grace,
            down_since: None,
        }
    }

    pub(crate) fn observe(&mut self, check: Check, now: Instant) -> Option<End> {
        match check {
            Check::Live => {
                self.down_since = None;
                None
            }
            Check::Revoked => Some(End::Revoked),
            Check::Unreachable => {
                let since = *self.down_since.get_or_insert(now);
                (now.duration_since(since) >= self.grace).then_some(End::AuthdUnreachable)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRACE: Duration = Duration::from_secs(300);

    #[test]
    fn revocation_is_immediate() {
        let mut watch = Watch::new(GRACE);
        let t = Instant::now();
        assert_eq!(watch.observe(Check::Live, t), None);
        assert_eq!(watch.observe(Check::Revoked, t), Some(End::Revoked));
    }

    #[test]
    fn an_outage_is_tolerated_for_the_grace_period_only() {
        let mut watch = Watch::new(GRACE);
        let t = Instant::now();
        assert_eq!(watch.observe(Check::Unreachable, t), None);
        assert_eq!(
            watch.observe(Check::Unreachable, t + Duration::from_secs(299)),
            None
        );
        assert_eq!(
            watch.observe(Check::Unreachable, t + GRACE),
            Some(End::AuthdUnreachable)
        );
    }

    #[test]
    fn a_good_answer_resets_the_outage() {
        let mut watch = Watch::new(GRACE);
        let t = Instant::now();
        watch.observe(Check::Unreachable, t);
        watch.observe(Check::Live, t + Duration::from_secs(200));
        // a new outage starts from scratch
        assert_eq!(
            watch.observe(Check::Unreachable, t + Duration::from_secs(250)),
            None
        );
        assert_eq!(
            watch.observe(Check::Unreachable, t + Duration::from_secs(500)),
            None
        );
        assert_eq!(
            watch.observe(Check::Unreachable, t + Duration::from_secs(550)),
            Some(End::AuthdUnreachable)
        );
    }

    #[test]
    fn revocation_during_an_outage_still_wins() {
        let mut watch = Watch::new(GRACE);
        let t = Instant::now();
        watch.observe(Check::Unreachable, t);
        assert_eq!(
            watch.observe(Check::Revoked, t + Duration::from_secs(10)),
            Some(End::Revoked)
        );
    }

    #[test]
    fn no_grace_means_no_tolerance() {
        let mut watch = Watch::new(Duration::ZERO);
        assert_eq!(
            watch.observe(Check::Unreachable, Instant::now()),
            Some(End::AuthdUnreachable)
        );
    }
}
