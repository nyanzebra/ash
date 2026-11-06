//! Small time formatting helpers (UTC, no dependencies).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn unix(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub fn now_unix() -> u64 {
    unix(SystemTime::now())
}

/// `2001-09-09 01:46:40Z`
pub fn utc(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX / 2);
    let rem = secs % 86_400;
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// `7h59m`, `12m`, `45s`
pub fn span(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        3600..=86_399 => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
        _ => format!("{}d{:02}h", s / 86_400, s % 86_400 / 3600),
    }
}

/// `2001-09-09 01:46:40Z (in 7h59m)`
pub fn expiry(not_after: SystemTime, now: SystemTime) -> String {
    let when = utc(unix(not_after));
    match not_after.duration_since(now) {
        Ok(left) => format!("{when} (in {})", span(left)),
        Err(_) => format!("{when} (expired)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00:00Z");
        assert_eq!(utc(1_000_000_000), "2001-09-09 01:46:40Z");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00Z");
        assert_eq!(utc(1_793_880_000), "2026-11-05 12:00:00Z");
    }

    #[test]
    fn formats_spans() {
        assert_eq!(span(Duration::from_secs(45)), "45s");
        assert_eq!(span(Duration::from_secs(720)), "12m");
        assert_eq!(span(Duration::from_secs(8 * 3600 - 60)), "7h59m");
        assert_eq!(span(Duration::from_secs(90 * 86_400)), "90d00h");
    }
}
