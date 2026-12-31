//! Minimal UTC wall-clock formatting without an external time dependency.
//!
//! Used by the visible text overlay and info bar, which only need a UTC
//! timestamp of the rendering moment.

use std::time::{SystemTime, UNIX_EPOCH};

/// Broken-down UTC date and time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UtcNow {
    pub(crate) year: i64,
    pub(crate) month: u32,
    pub(crate) day: u32,
    pub(crate) hour: u32,
    pub(crate) minute: u32,
    pub(crate) second: u32,
    pub(crate) millis: u32,
}

impl UtcNow {
    /// Current UTC wall-clock time.
    pub(crate) fn now() -> Self {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self::from_unix(elapsed.as_secs(), elapsed.subsec_millis())
    }

    /// Build from Unix seconds and milliseconds since the epoch.
    pub(crate) fn from_unix(secs: u64, millis: u32) -> Self {
        let days = (secs / 86_400) as i64;
        let secs_of_day = secs % 86_400;
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: (secs_of_day / 3_600) as u32,
            minute: ((secs_of_day % 3_600) / 60) as u32,
            second: (secs_of_day % 60) as u32,
            millis,
        }
    }

    /// `YYYY-MM-DD`
    pub(crate) fn date(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// `HH:MM:SS`
    pub(crate) fn time(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }

    /// `YYYY-MM-DD HH:MM:SS`
    pub(crate) fn timestamp(&self) -> String {
        format!("{} {}", self.date(), self.time())
    }

    /// `YYYY-MM-DD HH:MM:SS.mmm`
    pub(crate) fn timestamp_millis(&self) -> String {
        format!("{} {}.{:03}", self.date(), self.time(), self.millis)
    }
}

/// Convert days since 1970-01-01 to a proleptic Gregorian `(year, month, day)`.
///
/// Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_formats_as_utc() {
        let now = UtcNow::from_unix(0, 0);
        assert_eq!(now.date(), "1970-01-01");
        assert_eq!(now.time(), "00:00:00");
        assert_eq!(now.timestamp(), "1970-01-01 00:00:00");
        assert_eq!(now.timestamp_millis(), "1970-01-01 00:00:00.000");
    }

    #[test]
    fn known_dates_and_millis() {
        // 2000-01-01T00:00:00Z
        let y2k = UtcNow::from_unix(946_684_800, 7);
        assert_eq!(y2k.date(), "2000-01-01");
        assert_eq!(y2k.timestamp_millis(), "2000-01-01 00:00:00.007");

        // 2024-02-29T12:34:56.789Z (leap day)
        let leap = UtcNow::from_unix(1_709_210_096, 789);
        assert_eq!(leap.date(), "2024-02-29");
        assert_eq!(leap.time(), "12:34:56");
        assert_eq!(leap.timestamp(), "2024-02-29 12:34:56");
        assert_eq!(leap.timestamp_millis(), "2024-02-29 12:34:56.789");
    }
}
