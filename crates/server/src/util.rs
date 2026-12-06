//! Small helpers shared by routes and flows.

use std::net::IpAddr;

use ipnet::IpNet;

use crate::ApiError;

/// Logs `e` against `what` and answers the generic 500.
pub(crate) fn internal(e: impl std::fmt::Display, what: &str) -> ApiError {
    tracing::error!(error = %e, "{what}");
    ApiError::internal()
}

/// A write transaction opened with `BEGIN IMMEDIATE`.
pub(crate) type Tx = aio_ops_db::sqlx::Transaction<'static, aio_ops_db::sqlx::Sqlite>;

/// Starts the one write transaction a handler runs its change and audit row in.
pub(crate) async fn immediate(state: &crate::AppState) -> Result<Tx, ApiError> {
    state
        .db
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| internal(e, "cannot start a transaction"))
}

/// Commits `tx`; the change and its audit row land together or not at all.
pub(crate) async fn commit(tx: Tx) -> Result<(), ApiError> {
    tx.commit()
        .await
        .map_err(|e| internal(e, "cannot commit the change"))
}

/// Writes `entry` on `tx`; a failure is a 500 and the caller's rollback
/// takes the change with it.
pub(crate) async fn audit_in(
    state: &crate::AppState,
    tx: &mut Tx,
    entry: aio_ops_audit::AuditEntry,
) -> Result<(), ApiError> {
    state
        .audit
        .append_in(tx, entry)
        .await
        .map_err(|e| internal(e, "cannot write the audit entry"))?;
    Ok(())
}

/// Re-reads the acting user inside the write transaction and refuses unless
/// they are still an enabled owner. The extractor checked the role on another
/// connection; an owner demoted or disabled in between must not slip a change
/// through (TOCTOU).
pub(crate) async fn actor_still_owner(
    tx: &mut Tx,
    actor: &aio_ops_auth::User,
) -> Result<(), ApiError> {
    let now = aio_ops_auth::users::by_id(tx, &actor.id).await?;
    match now {
        Some(u) if u.role == aio_ops_auth::Role::Owner && u.disabled_at.is_none() => Ok(()),
        _ => Err(ApiError::forbidden("Only an owner can do this.")),
    }
}

/// Unix seconds as an RFC 3339 UTC string.
pub(crate) fn rfc3339(unix: i64) -> Result<String, ApiError> {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|e| internal(e, "bad timestamp"))?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|e| internal(e, "cannot format timestamp"))
}

/// `true` if `ip` looks like the reverse proxy rather than a visitor: loopback,
/// or inside `trusted_proxies`. That happens when the proxy does not send
/// `X-Forwarded-For`, and then every visitor shares this one address.
pub(crate) fn looks_like_proxy(trusted: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || trusted.iter().any(|n| n.contains(&ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_and_trusted_proxy_addresses_look_like_the_proxy() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "10.2.3.4"] {
            assert!(looks_like_proxy(&trusted, ip.parse().unwrap()), "{ip}");
        }
        for ip in ["203.0.113.5", "2001:db8::1"] {
            assert!(!looks_like_proxy(&trusted, ip.parse().unwrap()), "{ip}");
        }
    }
}
