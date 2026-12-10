//! Retention: a plan's keep columns as the worker's [`KeepSpec`]. Pure.
//!
//! The worker forgets on each destination that saved a snapshot, within the
//! plan's snapshot group (`plan:<id>`).

use crate::PlanRow;
use crate::worker_proto::KeepSpec;

fn count(v: i64) -> u32 {
    u32::try_from(v.max(0)).unwrap_or(u32::MAX)
}

/// The plan's retention. The self plan gives last 0, daily 7, weekly 4,
/// monthly 6. Negative counts read as 0; `keep_within_days` of 0 or less
/// is none.
#[must_use]
pub fn plan_keep(plan: &PlanRow) -> KeepSpec {
    KeepSpec {
        last: count(plan.keep_last),
        daily: count(plan.keep_daily),
        weekly: count(plan.keep_weekly),
        monthly: count(plan.keep_monthly),
        within_days: plan.keep_within_days.filter(|d| *d > 0).map(count),
    }
}

/// Whether `k` keeps nothing at all.
#[must_use]
pub fn is_empty(k: &KeepSpec) -> bool {
    k.last == 0 && k.daily == 0 && k.weekly == 0 && k.monthly == 0 && k.within_days.is_none()
}

/// What a backup job carries: the plan's retention, or `None` (forget
/// nothing) when it keeps nothing, so an empty policy can never forget a
/// whole group.
#[must_use]
pub fn job_keep(plan: &PlanRow) -> Option<KeepSpec> {
    let k = plan_keep(plan);
    (!is_empty(&k)).then_some(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(last: i64, daily: i64, weekly: i64, monthly: i64, within: Option<i64>) -> PlanRow {
        PlanRow {
            id: crate::SELF_PLAN_ID.to_owned(),
            name: "aio-ops-self".to_owned(),
            kind: "self".to_owned(),
            app_ref: None,
            protects_production: false,
            enabled: true,
            schedule_kind: "cron".to_owned(),
            cron: Some("15 2 * * *".to_owned()),
            interval_min: None,
            timezone: "UTC".to_owned(),
            keep_last: last,
            keep_daily: daily,
            keep_weekly: weekly,
            keep_monthly: monthly,
            keep_within_days: within,
            stop_containers: false,
            next_run_at: None,
            created_by: "system".to_owned(),
            updated_at: 0,
        }
    }

    #[test]
    fn self_plan_keeps_7_daily_4_weekly_6_monthly() {
        let k = plan_keep(&plan(0, 7, 4, 6, None));
        assert_eq!(
            k,
            KeepSpec {
                last: 0,
                daily: 7,
                weekly: 4,
                monthly: 6,
                within_days: None
            }
        );
        assert_eq!(job_keep(&plan(0, 7, 4, 6, None)), Some(k));
    }

    #[test]
    fn counts_are_clamped() {
        let k = plan_keep(&plan(-1, i64::MAX, 0, 0, Some(3)));
        assert_eq!((k.last, k.daily, k.within_days), (0, u32::MAX, Some(3)));
        assert_eq!(plan_keep(&plan(0, 0, 0, 0, Some(0))).within_days, None);
        assert_eq!(plan_keep(&plan(0, 0, 0, 0, Some(-5))).within_days, None);
    }

    #[test]
    fn an_empty_policy_forgets_nothing() {
        assert!(is_empty(&plan_keep(&plan(0, 0, 0, 0, None))));
        assert_eq!(job_keep(&plan(0, 0, 0, 0, None)), None);
        assert_eq!(job_keep(&plan(-3, 0, 0, 0, Some(0))), None);
        assert!(job_keep(&plan(1, 0, 0, 0, None)).is_some());
        assert!(job_keep(&plan(0, 0, 0, 0, Some(1))).is_some());
    }
}
