//! The self plan's schedule (ruling R-CRON): no cron crate. The self plan
//! runs daily at 02:15 UTC (`15 2 * * *`, fixed by migration 4101), so the
//! next run is computed by hand. User plans with their own cron arrive in
//! M4b.

use time::{Duration, OffsetDateTime, Time, UtcOffset};

/// The self plan's daily run time, UTC (`15 2 * * *`).
pub const SELF_HOUR: u8 = 2;
pub const SELF_MINUTE: u8 = 15;

/// The first `hour:minute` UTC strictly after `now`. An `hour` above 23 or a
/// `minute` above 59 is clamped.
#[must_use]
pub fn next_daily_utc(now: OffsetDateTime, hour: u8, minute: u8) -> OffsetDateTime {
    let now = now.to_offset(UtcOffset::UTC);
    let at = Time::from_hms(hour.min(23), minute.min(59), 0).unwrap_or(Time::MIDNIGHT);
    let today = now.date().with_time(at).assume_utc();
    if today > now {
        today
    } else {
        today + Duration::days(1)
    }
}

#[cfg(test)]
mod tests {
    use time::{Date, Month, PrimitiveDateTime};

    use super::*;

    fn utc(y: i32, m: Month, d: u8, h: u8, min: u8, s: u8) -> OffsetDateTime {
        PrimitiveDateTime::new(
            Date::from_calendar_date(y, m, d).unwrap(),
            Time::from_hms(h, min, s).unwrap(),
        )
        .assume_utc()
    }

    fn next(t: OffsetDateTime) -> OffsetDateTime {
        next_daily_utc(t, SELF_HOUR, SELF_MINUTE)
    }

    #[test]
    fn same_day_before_the_time() {
        assert_eq!(
            next(utc(2026, Month::June, 10, 0, 0, 0)),
            utc(2026, Month::June, 10, 2, 15, 0)
        );
        assert_eq!(
            next(utc(2026, Month::June, 10, 2, 14, 59)),
            utc(2026, Month::June, 10, 2, 15, 0)
        );
    }

    #[test]
    fn at_or_after_the_time_is_tomorrow() {
        assert_eq!(
            next(utc(2026, Month::June, 10, 2, 15, 0)),
            utc(2026, Month::June, 11, 2, 15, 0)
        );
        assert_eq!(
            next(utc(2026, Month::June, 10, 23, 59, 59)),
            utc(2026, Month::June, 11, 2, 15, 0)
        );
    }

    #[test]
    fn month_and_year_boundaries() {
        assert_eq!(
            next(utc(2026, Month::January, 31, 12, 0, 0)),
            utc(2026, Month::February, 1, 2, 15, 0)
        );
        assert_eq!(
            next(utc(2026, Month::April, 30, 3, 0, 0)),
            utc(2026, Month::May, 1, 2, 15, 0)
        );
        assert_eq!(
            next(utc(2026, Month::December, 31, 2, 15, 0)),
            utc(2027, Month::January, 1, 2, 15, 0)
        );
    }

    #[test]
    fn leap_days() {
        assert_eq!(
            next(utc(2028, Month::February, 28, 5, 0, 0)),
            utc(2028, Month::February, 29, 2, 15, 0)
        );
        assert_eq!(
            next(utc(2027, Month::February, 28, 5, 0, 0)),
            utc(2027, Month::March, 1, 2, 15, 0)
        );
    }

    #[test]
    fn other_offsets_are_read_as_utc() {
        // 01:00 at +05:00 is 20:00 UTC the day before.
        let t =
            utc(2026, Month::June, 10, 20, 0, 0).to_offset(UtcOffset::from_hms(5, 0, 0).unwrap());
        let n = next(t);
        assert_eq!(n, utc(2026, Month::June, 11, 2, 15, 0));
        assert_eq!(n.offset(), UtcOffset::UTC);
    }

    #[test]
    fn overdue_after_downtime_gives_one_future_slot() {
        let now = utc(2026, Month::June, 13, 9, 0, 0);
        let n = next(now);
        assert!(n > now && n - now <= Duration::days(1));
    }

    #[test]
    fn out_of_range_values_are_clamped() {
        assert_eq!(
            next_daily_utc(utc(2026, Month::June, 10, 0, 0, 0), 99, 99),
            utc(2026, Month::June, 10, 23, 59, 0)
        );
    }
}
