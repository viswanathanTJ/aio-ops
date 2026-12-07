//! `KeepPolicy` to rustic_core's `KeepOptions`.

use rustic_core::{KeepOptions, jiff::Span};

use crate::{engine::KeepPolicy, error::EngineError};

/// The rustic_core options for `keep`, or `None` when the policy keeps by
/// no rule (forget then removes nothing: `KeepOptions::apply` rejects an
/// empty policy, and "delete everything" is never what a zero policy means).
///
/// # Errors
/// `EngineError::Io` when `within_days` is out of range.
pub(crate) fn keep_options(keep: &KeepPolicy) -> Result<Option<KeepOptions>, EngineError> {
    // rustic_core counts are i32 with -1 meaning "all": clamp, never wrap.
    let n = |v: u32| (v > 0).then(|| i32::try_from(v).unwrap_or(i32::MAX));
    let within = match keep.within_days.filter(|d| *d > 0) {
        Some(d) => Some(
            Span::new()
                .try_days(i64::from(d))
                .map_err(|e| EngineError::Io(format!("invalid keep-within: {e}")))?,
        ),
        None => None,
    };
    let (last, daily, weekly, monthly) =
        (n(keep.last), n(keep.daily), n(keep.weekly), n(keep.monthly));
    if last.is_none()
        && daily.is_none()
        && weekly.is_none()
        && monthly.is_none()
        && within.is_none()
    {
        return Ok(None);
    }
    let mut opts = KeepOptions::default();
    opts.keep_last = last;
    opts.keep_daily = daily;
    opts.keep_weekly = weekly;
    opts.keep_monthly = monthly;
    opts.keep_within = within;
    Ok(Some(opts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_policy_is_none() {
        assert!(keep_options(&KeepPolicy::default()).unwrap().is_none());
        let p = KeepPolicy {
            within_days: Some(0),
            ..KeepPolicy::default()
        };
        assert!(keep_options(&p).unwrap().is_none());
    }

    #[test]
    fn maps_and_clamps() {
        let p = KeepPolicy {
            last: u32::MAX,
            daily: 7,
            weekly: 0,
            monthly: 12,
            within_days: Some(10),
        };
        let o = keep_options(&p).unwrap().unwrap();
        assert_eq!(o.keep_last, Some(i32::MAX));
        assert_eq!(o.keep_daily, Some(7));
        assert_eq!(o.keep_weekly, None);
        assert_eq!(o.keep_monthly, Some(12));
        assert_eq!(o.keep_within.unwrap().get_days(), 10);
    }

    #[test]
    fn huge_within_is_an_error() {
        let p = KeepPolicy {
            within_days: Some(u32::MAX),
            ..KeepPolicy::default()
        };
        assert!(keep_options(&p).is_err());
    }
}
