//! Panic-free 5-field UTC cron expressions (`minute hour day month weekday`).
//!
//! Each field accepts `*`, `a`, `a-b`, `*/n`, `a-b/n` and comma-separated
//! lists. Weekday `0` and `7` are both Sunday. As in Vixie cron, when both the
//! day-of-month and weekday fields are restricted a day matching either fires.

use chrono::{DateTime, Datelike, Days, NaiveDate, NaiveDateTime, TimeDelta, Timelike, Utc};

/// Maximum byte length of a cron expression.
pub const MAX_CRON_EXPR_BYTES: usize = 128;
/// How far ahead [`CronSchedule::next_after`] searches. Covers leap days.
const HORIZON_DAYS: u64 = 5 * 366;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CronError {
    #[error("cron expression exceeds {MAX_CRON_EXPR_BYTES} bytes")]
    TooLong,
    #[error("cron expression needs exactly 5 fields: minute hour day month weekday")]
    FieldCount,
    #[error("invalid cron {field} field")]
    Field { field: &'static str },
    #[error("cron expression never matches a calendar date")]
    Unsatisfiable,
}

/// One parsed field: bit `n` set means value `n` matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Field {
    bits: u64,
    /// Written starting with `*`, which changes day-of-month/weekday combining.
    star: bool,
}

impl Field {
    fn parse(raw: &str, field: &'static str, min: u32, max: u32) -> Result<Self, CronError> {
        let invalid = CronError::Field { field };
        let number = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| s.parse::<u32>().ok())
                .flatten()
                .filter(|n| (min..=max).contains(n))
                .ok_or_else(|| invalid.clone())
        };
        let mut bits = 0_u64;
        for part in raw.split(',') {
            let (range, step) = match part.split_once('/') {
                Some((range, step)) => {
                    let step = step.parse::<usize>().ok().filter(|s| *s > 0);
                    (range, Some(step.ok_or_else(|| invalid.clone())?))
                }
                None => (part, None),
            };
            let (start, end) = if range == "*" {
                (min, max)
            } else if let Some((a, b)) = range.split_once('-') {
                (number(a)?, number(b)?)
            } else if step.is_none() {
                let n = number(range)?;
                (n, n)
            } else {
                return Err(invalid);
            };
            if start > end {
                return Err(invalid);
            }
            for n in (start..=end).step_by(step.unwrap_or(1)) {
                bits |= 1 << n;
            }
        }
        Ok(Self {
            bits,
            star: raw.starts_with('*'),
        })
    }

    const fn has(self, n: u32) -> bool {
        n < 64 && self.bits & (1 << n) != 0
    }
}

/// A validated cron expression with a cadence of at least one minute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CronSchedule {
    minute: Field,
    hour: Field,
    day: Field,
    month: Field,
    weekday: Field,
}

impl CronSchedule {
    /// Parses `expr`.
    ///
    /// # Errors
    ///
    /// Returns [`CronError`] on syntax errors, out-of-range values, or a date
    /// (such as 30 February) that never occurs.
    pub fn parse(expr: &str) -> Result<Self, CronError> {
        if expr.len() > MAX_CRON_EXPR_BYTES {
            return Err(CronError::TooLong);
        }
        let fields: Vec<&str> = expr.split_ascii_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields.as_slice() else {
            return Err(CronError::FieldCount);
        };
        let mut weekday = Field::parse(weekday, "weekday", 0, 7)?;
        if weekday.has(7) {
            weekday.bits |= 1;
        }
        let schedule = Self {
            minute: Field::parse(minute, "minute", 0, 59)?,
            hour: Field::parse(hour, "hour", 0, 23)?,
            day: Field::parse(day, "day", 1, 31)?,
            month: Field::parse(month, "month", 1, 12)?,
            weekday,
        };
        // Only a day-of-month restriction on its own can name an impossible date.
        let reachable = schedule.day.star
            || !schedule.weekday.star
            || (1..=12).filter(|m| schedule.month.has(*m)).any(|m| {
                let longest = match m {
                    2 => 29,
                    4 | 6 | 9 | 11 => 30,
                    _ => 31,
                };
                (1..=longest).any(|d| schedule.day.has(d))
            });
        if reachable {
            Ok(schedule)
        } else {
            Err(CronError::Unsatisfiable)
        }
    }

    fn matches_date(&self, date: NaiveDate) -> bool {
        let day = self.day.has(date.day());
        let weekday = self.weekday.has(date.weekday().num_days_from_sunday());
        let day_matches = if self.day.star || self.weekday.star {
            day && weekday
        } else {
            day || weekday
        };
        self.month.has(date.month()) && day_matches
    }

    /// The first matching minute strictly after `after`, or `None` when there
    /// is none within the search horizon.
    #[must_use]
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let first: NaiveDateTime = after
            .naive_utc()
            .with_second(0)?
            .with_nanosecond(0)?
            .checked_add_signed(TimeDelta::minutes(1))?;
        let mut date = first.date();
        for offset in 0..HORIZON_DAYS {
            if self.matches_date(date) {
                let (from_hour, from_minute) = if offset == 0 {
                    (first.hour(), first.minute())
                } else {
                    (0, 0)
                };
                for hour in (from_hour..24).filter(|h| self.hour.has(*h)) {
                    let start = if hour == from_hour { from_minute } else { 0 };
                    if let Some(minute) = (start..60).find(|m| self.minute.has(*m)) {
                        return Some(date.and_hms_opt(hour, minute, 0)?.and_utc());
                    }
                }
            }
            date = date.checked_add_days(Days::new(1))?;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_fire_times_and_rejections() {
        let next = |expr: &str, after: &str| {
            CronSchedule::parse(expr)
                .ok()
                .and_then(|s| s.next_after(after.parse().ok()?))
                .map(|t| t.to_rfc3339())
        };
        for (expr, after, want) in [
            (
                "* * * * *",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:01:00+00:00",
            ),
            (
                "*/15 9-17 * * 1-5",
                "2026-01-02T17:45:00Z",
                "2026-01-05T09:00:00+00:00",
            ),
            (
                "0 0 29 2 *",
                "2026-03-01T00:00:00Z",
                "2028-02-29T00:00:00+00:00",
            ),
            // Restricted day and weekday are OR-ed; 7 is Sunday.
            (
                "0 0 13 * 7",
                "2026-01-01T00:00:00Z",
                "2026-01-04T00:00:00+00:00",
            ),
        ] {
            assert_eq!(next(expr, after).as_deref(), Some(want), "{expr}");
        }
        for bad in [
            "",
            "* * * *",
            "60 * * * *",
            "*/0 * * * *",
            "5/2 * * * *",
            "0 0 30 2 *",
        ] {
            assert!(CronSchedule::parse(bad).is_err(), "{bad}");
        }
    }
}
