// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The vault lane's startup hook and background tasks (contracts §d.4).

use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;

use aio_ops_auth::token::now_unix;
use aio_ops_core::Clock;
use aio_ops_hub::Hub;
use aio_ops_observe_api::Severity;
use aio_ops_secrets::{SecretError, VaultEvent};
use aio_ops_vault::import::{self, Pending};
use aio_ops_vault::store::VaultStore;
use aio_ops_vault::unlock::{CREDENTIAL_NAME, UnlockKeyError, load_unlock_key};
use serde_json::json;

use crate::AppState;

/// Event kind sent while the Vault is sealed (`kinds::vault`).
const SEALED: &str = "vault.sealed";

/// Runs once before the listener binds:
/// 1. turns core dumps off (a refusal is logged, never fatal);
/// 2. loads the unlock key; a refused key is logged by its reason (never its
///    bytes) and the Vault starts as if none were given;
/// 3. starts the store (keyring, stub rewrap, redaction feed);
/// 4. sends `vault.sealed` when sealed, and hooks later `Sealed` events to the
///    hub's event sink.
///
/// Only a database failure while starting the store fails startup.
pub async fn startup(state: &AppState) -> anyhow::Result<()> {
    if let Err(e) = aio_ops_vault::sys::disable_core_dumps() {
        tracing::warn!(error = %e, "could not turn core dumps off");
    }
    let creds = std::env::var_os("CREDENTIALS_DIRECTORY");
    let creds = creds.as_deref().map(Path::new);
    let uk = match load_unlock_key(&state.config, creds) {
        Ok(None) => {
            if let Some(dir_exists) =
                missing_credential(state.config.vault.unlock_key_file.as_deref(), creds)
            {
                tracing::warn!(
                    credential = CREDENTIAL_NAME,
                    dir_exists,
                    "systemd set CREDENTIALS_DIRECTORY but the {CREDENTIAL_NAME} credential is \
                     missing (mount propagation in a container?); starting without it"
                );
            }
            None
        }
        Ok(uk) => uk,
        Err(e) => {
            tracing::warn!(
                reason = reason_of(&e),
                error = %e,
                "the vault unlock key was refused; starting without it"
            );
            None
        }
    };
    let store = &state.vault.store;
    match store.start(uk).await {
        Ok(report) => {
            tracing::info!(
                state = ?report.state,
                initialized = report.initialized,
                migrated = report.migrated,
                reason = report.reason,
                "vault started"
            );
            if let Some(reason) = report.reason {
                emit_sealed(&state.hub, Some(reason)).await;
            }
        }
        Err(SecretError::Db(e)) => anyhow::bail!("vault start: database: {e}"),
        Err(e) => tracing::warn!(error = %e, "vault start failed; it stays as it is"),
    }
    install_hook(store, &state.hub);
    Ok(())
}

/// The purge's first run, after start.
const PURGE_FIRST_RUN: Duration = Duration::from_secs(60);
/// Then once a day.
const PURGE_INTERVAL: Duration = Duration::from_secs(86_400);

/// How often expired import previews (plaintext) are dropped (C44).
const PREVIEW_SWEEP: Duration = Duration::from_secs(60);

/// Starts the lane's background tasks: the daily purge of `.env` import
/// originals older than 90 days (`aio_ops_vault::import::purge_expired`,
/// one audited transaction per row), and a sweep of expired import previews
/// every 60 s, so a preview's plaintext never outlives its 10 minutes by
/// more than a minute. Errors are logged.
pub fn spawn(state: &AppState) {
    let sweep = state.clone();
    tokio::spawn(async move {
        sweep_previews(&sweep.vault.imports, &*sweep.clock, PREVIEW_SWEEP).await;
    });
    let state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(PURGE_FIRST_RUN).await;
        let mut tick = tokio::time::interval(PURGE_INTERVAL);
        loop {
            tick.tick().await;
            let now = now_unix(&*state.clock);
            match import::purge_expired(&state.db, &state.audit, now).await {
                Ok(p) if p.deleted > 0 || p.failed > 0 => tracing::info!(
                    deleted = p.deleted,
                    failed = p.failed,
                    "vault import originals purged"
                ),
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "vault import purge failed"),
            }
        }
    });
}

/// Drops expired previews every `period`, by the injected clock, forever.
async fn sweep_previews(imports: &Pending, clock: &dyn Clock, period: Duration) {
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let dropped = imports.sweep(now_unix(clock));
        if dropped > 0 {
            tracing::debug!(dropped, "expired vault import previews dropped");
        }
    }
}

/// systemd gave the server a credentials directory, yet the unlock key is not
/// in it and no `vault.unlock_key_file` is configured: usually a credential
/// mount that never reached the service (systemd under a container manager
/// with private mounts). `Some(whether the directory exists)` then, else
/// `None`. Looks at names only, never reads the key.
fn missing_credential(unlock_key_file: Option<&Path>, creds: Option<&Path>) -> Option<bool> {
    let dir = creds?;
    if unlock_key_file.is_some() || dir.join(CREDENTIAL_NAME).symlink_metadata().is_ok() {
        return None;
    }
    Some(dir.is_dir())
}

/// The variant name of `e` (`TooOpen`, `InsideDataDir`, …): a stable reason to
/// log next to the message. Built from `Debug`, which holds the path only.
fn reason_of(e: &UnlockKeyError) -> String {
    format!("{e:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// `reason` is one of the store's `REASON_*` codes (`null` if unknown).
async fn emit_sealed(hub: &Hub, reason: Option<&str>) {
    hub.events()
        .emit(
            SEALED,
            "vault",
            Severity::Critical,
            json!({ "reason": reason }),
        )
        .await;
}

/// Forwards each later `Sealed` to `hub.events()`, resolved when it fires.
/// Weak handles: the hub and `AppState` own the store, so strong ones would
/// make a cycle.
fn install_hook(store: &Arc<VaultStore>, hub: &Arc<Hub>) {
    let hub: Weak<Hub> = Arc::downgrade(hub);
    let weak_store: Weak<VaultStore> = Arc::downgrade(store);
    store.emit_hook(Arc::new(move |e| {
        if e != VaultEvent::Sealed {
            return;
        }
        let (Some(hub), Some(store)) = (hub.upgrade(), weak_store.upgrade()) else {
            return;
        };
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            tracing::warn!("vault sealed outside the runtime; event not sent");
            return;
        };
        let reason = store.sealed_reason();
        rt.spawn(async move { emit_sealed(&hub, reason).await });
    }));
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use aio_ops_vault::import::{ImportSource, PENDING_TTL_S, PendingImport, PrefixMap, TakeError};
    use time::OffsetDateTime;
    use zeroize::Zeroizing;

    use super::*;

    struct Fixed(Mutex<OffsetDateTime>);

    impl Clock for Fixed {
        fn now(&self) -> OffsetDateTime {
            *self.0.lock().unwrap()
        }
    }

    fn pending(id: &str, at: i64) -> PendingImport {
        PendingImport {
            id: id.to_owned(),
            project_id: "p".to_owned(),
            source: ImportSource::Paste,
            text: Zeroizing::new(String::from("LOG_LEVEL=debug")),
            map: PrefixMap::default(),
            created_at: at,
        }
    }

    /// C49: a credentials directory without the unlock key (and no
    /// `vault.unlock_key_file`) is reported, with whether the directory
    /// exists; every other case stays quiet.
    #[test]
    fn missing_credential_flags_an_empty_credentials_directory() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone");
        let kf = Path::new("/etc/aio-ops/vault.key");
        assert_eq!(missing_credential(None, Some(dir.path())), Some(true));
        assert_eq!(missing_credential(None, Some(&gone)), Some(false));
        assert_eq!(missing_credential(Some(kf), Some(dir.path())), None);
        assert_eq!(missing_credential(None, None), None);
        std::fs::write(dir.path().join(CREDENTIAL_NAME), [0u8; 32]).unwrap();
        assert_eq!(missing_credential(None, Some(dir.path())), None);
    }

    /// C44: the sweep drops an expired preview on its own (a later take
    /// finds nothing rather than an expired preview) and keeps a fresh one.
    #[tokio::test]
    async fn sweep_drops_expired_previews_on_its_own() {
        let t0 = 1_800_000_000;
        let clock = Arc::new(Fixed(Mutex::new(
            OffsetDateTime::from_unix_timestamp(t0).unwrap(),
        )));
        let imports = Arc::new(Pending::default());
        imports.put("old", pending("a", t0), t0);
        let later = t0 + PENDING_TTL_S + 1;
        *clock.0.lock().unwrap() = OffsetDateTime::from_unix_timestamp(later).unwrap();
        imports.put("new", pending("b", later), later);
        // `put` sweeps too: put the expired one back past it.
        imports.put("old", pending("a", t0), t0);

        let task = {
            let (imports, clock) = (imports.clone(), clock.clone());
            tokio::spawn(async move {
                sweep_previews(&imports, &*clock, Duration::from_millis(5)).await;
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        task.abort();
        assert_eq!(
            imports.take("old", "a", later).err(),
            Some(TakeError::NotFound)
        );
        assert!(imports.take("new", "b", later).is_ok());
    }
}
