// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! systemd calls for worker units over the system bus (zbus).
//!
//! The pinned zbus is built without its `proxy` feature (the shared
//! dependency line enables only `tokio`), so the Manager methods
//! (`StartTransientUnit`, `StopUnit`, `GetUnit`, `ResetFailedUnit`) and the
//! unit properties (`org.freedesktop.DBus.Properties.Get`) are plain method
//! calls instead of a `#[zbus::proxy]` trait.
//!
//! [`UnitBackend`] is the seam the handlers use; [`SystemdUnits`] is the
//! production backend.

use std::fmt;
use std::future::Future;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::time::Duration;

use aio_ops_proto::backup::JobPhase;
use zbus::{Connection, Fd, ObjectPath, OwnedObjectPath, Variant};

use super::jobs::Outcome;
use super::unit_spec::{PropValue, UnitSpec};

/// A boxed `Send` future, so [`UnitBackend`] stays object safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a systemd call failed. Never carries a property value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitError {
    /// No system bus, or it went away.
    Unavailable,
    /// The unit is not loaded.
    NotFound,
    /// A unit of that name already exists.
    Exists,
    /// Any other failure (a D-Bus error name or a short reason).
    Call(String),
}

impl fmt::Display for UnitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("systemd unavailable"),
            Self::NotFound => f.write_str("no such unit"),
            Self::Exists => f.write_str("unit exists"),
            Self::Call(e) => write!(f, "systemd call failed: {e}"),
        }
    }
}

/// The unit properties `JobStatus` reports from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitStatus {
    pub active_state: String,
    pub sub_state: String,
    /// The service `Result` (`success`, `exit-code`, `timeout`, ...).
    pub result: String,
    /// `ExecMainCode`: a `CLD_*` code; 1 (`CLD_EXITED`) means a normal exit.
    pub exec_main_code: i32,
    pub exec_main_status: i32,
    /// `MemoryPeak`, `None` when systemd does not report it.
    pub memory_peak: Option<u64>,
}

/// `CLD_EXITED`: the main process called `exit`.
const CLD_EXITED: i32 = 1;

impl UnitStatus {
    fn exit_status(&self) -> Option<i32> {
        (self.exec_main_code == CLD_EXITED).then_some(self.exec_main_status)
    }

    /// Whether the unit has ended and holds its final result: it failed, or
    /// its process exited (`RemainAfterExit=yes` keeps it `active/exited`).
    /// A loaded `inactive` unit has not started yet (the start job is still
    /// queued) unless a stop was asked for.
    #[must_use]
    pub fn ended(&self, cancel_requested: bool) -> bool {
        match (self.active_state.as_str(), self.sub_state.as_str()) {
            ("failed", _) | ("active", "exited") => true,
            ("inactive", _) => cancel_requested,
            _ => false,
        }
    }
}

/// The job phase for a unit in `st`. `cancel_requested` turns a stop into
/// `Cancelled`.
#[must_use]
pub fn phase(st: &UnitStatus, cancel_requested: bool) -> JobPhase {
    match (st.active_state.as_str(), st.sub_state.as_str()) {
        ("active", "exited") => {
            if st.result == "success" && st.exit_status() == Some(0) {
                JobPhase::Succeeded
            } else {
                JobPhase::Failed
            }
        }
        ("failed" | "inactive", _) if cancel_requested => JobPhase::Cancelled,
        ("failed", _) => JobPhase::Failed,
        ("activating" | "inactive", _) => JobPhase::Starting,
        _ => JobPhase::Running,
    }
}

/// The unit's phase, its exit status once it has ended, and its memory
/// peak so far.
#[must_use]
pub fn snapshot(st: &UnitStatus, cancel_requested: bool) -> Outcome {
    Outcome {
        phase: phase(st, cancel_requested),
        exit_status: st
            .ended(cancel_requested)
            .then(|| st.exit_status())
            .flatten(),
        memory_peak_bytes: st.memory_peak,
    }
}

/// The outcome of an ended unit, or `None` while it runs.
#[must_use]
pub fn outcome(st: &UnitStatus, cancel_requested: bool) -> Option<Outcome> {
    st.ended(cancel_requested)
        .then(|| snapshot(st, cancel_requested))
}

/// What the handlers need from systemd.
pub trait UnitBackend: Send + Sync + fmt::Debug {
    /// `StartTransientUnit(name, "fail", properties)`, with `stdin` as
    /// `StandardInputFileDescriptor`. `stdin` is closed when this returns.
    fn start<'a>(
        &'a self,
        spec: &'a UnitSpec,
        stdin: OwnedFd,
    ) -> BoxFuture<'a, Result<(), UnitError>>;
    /// `StopUnit(name, "replace")`.
    fn stop<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), UnitError>>;
    /// The unit's state; `NotFound` when it is not loaded.
    fn status<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<UnitStatus, UnitError>>;
    /// `ResetFailedUnit(name)`: lets systemd unload a failed unit.
    fn reset_failed<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), UnitError>>;
}

/// Unload an ended unit once its outcome is recorded: a failed one is
/// reset, an exited one (`RemainAfterExit=yes`) is stopped. Errors are
/// ignored: the unit then stays loaded until the next `JobStatus` for it.
pub async fn release(units: &dyn UnitBackend, name: &str, st: &UnitStatus) {
    let _ = if st.active_state == "failed" {
        units.reset_failed(name).await
    } else {
        units.stop(name).await
    };
}

const DEST: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
/// Each call stays well inside the agent's 4.5 s op limit.
const CALL_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// The production backend: the system bus, connected on first use and
/// reconnected when the connection has closed. Without a bus every call is
/// [`UnitError::Unavailable`].
pub struct SystemdUnits {
    conn: tokio::sync::Mutex<Option<Connection>>,
}

impl fmt::Debug for SystemdUnits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemdUnits").finish_non_exhaustive()
    }
}

impl Default for SystemdUnits {
    fn default() -> Self {
        Self::new()
    }
}

fn map_err(e: zbus::Error) -> UnitError {
    match e {
        zbus::Error::MethodError(name, _, _) => match name.as_str() {
            "org.freedesktop.systemd1.NoSuchUnit" => UnitError::NotFound,
            "org.freedesktop.systemd1.UnitExists" => UnitError::Exists,
            other => UnitError::Call(other.to_owned()),
        },
        zbus::Error::InputOutput(_) => UnitError::Unavailable,
        other => UnitError::Call(other.to_string()),
    }
}

fn variant<'a>(v: &'a PropValue, stdin: &'a OwnedFd) -> Variant<'a> {
    match v {
        PropValue::Str(x) => Variant::from(x.as_str()),
        PropValue::Bool(x) => Variant::from(*x),
        PropValue::U64(x) => Variant::from(*x),
        PropValue::I32(x) => Variant::from(*x),
        PropValue::Strs(x) => Variant::from(x.clone()),
        PropValue::Bytes(x) => Variant::from(x.clone()),
        PropValue::TmpFs(x) => Variant::from(x.clone()),
        PropValue::Binds(x) => Variant::from(x.clone()),
        PropValue::Exec(x) => Variant::from(x.clone()),
        PropValue::List(allow, x) => Variant::from((*allow, x.clone())),
        PropValue::StdinFd => Variant::from(Fd::from(stdin)),
    }
}

/// Strip any variant wrappers around a property value.
fn inner<'a, 'b>(v: &'b Variant<'a>) -> &'b Variant<'a> {
    match v {
        Variant::Variant(b) => inner(b),
        other => other,
    }
}

impl SystemdUnits {
    #[must_use]
    pub fn new() -> Self {
        Self {
            conn: tokio::sync::Mutex::new(None),
        }
    }

    /// A backend on an existing connection (another bus, for example).
    #[must_use]
    pub fn with_connection(conn: Connection) -> Self {
        Self {
            conn: tokio::sync::Mutex::new(Some(conn)),
        }
    }

    async fn conn(&self) -> Result<Connection, UnitError> {
        let mut slot = self.conn.lock().await;
        if let Some(c) = slot.as_ref().filter(|c| !c.is_closed()) {
            return Ok(c.clone());
        }
        let c = tokio::time::timeout(CONNECT_TIMEOUT, Connection::system())
            .await
            .map_err(|_| UnitError::Unavailable)?
            .map_err(|_| UnitError::Unavailable)?;
        *slot = Some(c.clone());
        Ok(c)
    }

    async fn call<B>(
        &self,
        path: &str,
        iface: &str,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message, UnitError>
    where
        B: serde::Serialize + zbus::DynamicType + Sync,
    {
        let conn = self.conn().await?;
        tokio::time::timeout(
            CALL_TIMEOUT,
            conn.call_method(Some(DEST), path, Some(iface), method, body),
        )
        .await
        .map_err(|_| UnitError::Call("timeout".to_owned()))?
        .map_err(map_err)
    }

    async fn get(
        &self,
        path: &ObjectPath<'_>,
        iface: &str,
        prop: &str,
    ) -> Result<zbus::Message, UnitError> {
        self.call(path.as_str(), PROPERTIES, "Get", &(iface, prop))
            .await
    }

    async fn get_str(
        &self,
        path: &ObjectPath<'_>,
        iface: &str,
        prop: &str,
    ) -> Result<String, UnitError> {
        let m = self.get(path, iface, prop).await?;
        let body = m.body();
        let v: Variant<'_> = body.deserialize().map_err(map_err)?;
        match inner(&v) {
            Variant::Str(s) => Ok(s.as_str().to_owned()),
            _ => Err(UnitError::Call(format!("{prop}: unexpected type"))),
        }
    }

    async fn get_i32(
        &self,
        path: &ObjectPath<'_>,
        iface: &str,
        prop: &str,
    ) -> Result<i32, UnitError> {
        let m = self.get(path, iface, prop).await?;
        let body = m.body();
        let v: Variant<'_> = body.deserialize().map_err(map_err)?;
        match inner(&v) {
            Variant::I32(x) => Ok(*x),
            _ => Err(UnitError::Call(format!("{prop}: unexpected type"))),
        }
    }

    /// `MemoryPeak`; absent, of another type or `u64::MAX` gives `None`.
    async fn memory_peak(&self, path: &ObjectPath<'_>) -> Option<u64> {
        let m = self.get(path, SERVICE_IFACE, "MemoryPeak").await.ok()?;
        let body = m.body();
        let v: Variant<'_> = body.deserialize().ok()?;
        match inner(&v) {
            Variant::U64(x) if *x != u64::MAX => Some(*x),
            _ => None,
        }
    }

    async fn do_start(&self, spec: &UnitSpec, stdin: OwnedFd) -> Result<(), UnitError> {
        let props: Vec<(&str, Variant<'_>)> = spec
            .properties
            .iter()
            .map(|(n, v)| (n.as_str(), variant(v, &stdin)))
            .collect();
        let aux: Vec<(&str, Vec<(&str, Variant<'_>)>)> = Vec::new();
        let r = self
            .call(
                MANAGER_PATH,
                MANAGER,
                "StartTransientUnit",
                &(spec.name.as_str(), "fail", props, aux),
            )
            .await;
        // systemd holds its own copy now; ours closes here on every path.
        drop(stdin);
        r.map(|_| ())
    }

    async fn do_status(&self, name: &str) -> Result<UnitStatus, UnitError> {
        let m = self
            .call(MANAGER_PATH, MANAGER, "GetUnit", &(name,))
            .await?;
        let path: OwnedObjectPath = m.body().deserialize().map_err(map_err)?;
        let path = path.as_ref();
        Ok(UnitStatus {
            active_state: self.get_str(&path, UNIT_IFACE, "ActiveState").await?,
            sub_state: self.get_str(&path, UNIT_IFACE, "SubState").await?,
            result: self.get_str(&path, SERVICE_IFACE, "Result").await?,
            exec_main_code: self.get_i32(&path, SERVICE_IFACE, "ExecMainCode").await?,
            exec_main_status: self.get_i32(&path, SERVICE_IFACE, "ExecMainStatus").await?,
            memory_peak: self.memory_peak(&path).await,
        })
    }
}

impl UnitBackend for SystemdUnits {
    fn start<'a>(
        &'a self,
        spec: &'a UnitSpec,
        stdin: OwnedFd,
    ) -> BoxFuture<'a, Result<(), UnitError>> {
        Box::pin(self.do_start(spec, stdin))
    }

    fn stop<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), UnitError>> {
        Box::pin(async move {
            self.call(MANAGER_PATH, MANAGER, "StopUnit", &(name, "replace"))
                .await
                .map(|_| ())
        })
    }

    fn status<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<UnitStatus, UnitError>> {
        Box::pin(self.do_status(name))
    }

    fn reset_failed<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), UnitError>> {
        Box::pin(async move {
            self.call(MANAGER_PATH, MANAGER, "ResetFailedUnit", &(name,))
                .await
                .map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(active: &str, sub: &str, result: &str, code: i32, status: i32) -> UnitStatus {
        UnitStatus {
            active_state: active.into(),
            sub_state: sub.into(),
            result: result.into(),
            exec_main_code: code,
            exec_main_status: status,
            memory_peak: Some(7),
        }
    }

    #[test]
    fn phase_from_unit_state() {
        // Values as read from systemd 262 for exit 0, exit 3 and a stop.
        let ok = st("active", "exited", "success", 1, 0);
        let bad = st("failed", "failed", "exit-code", 1, 3);
        let stopped = st("inactive", "dead", "success", 0, 0);
        assert_eq!(phase(&ok, false), JobPhase::Succeeded);
        assert_eq!(phase(&ok, true), JobPhase::Succeeded);
        assert_eq!(phase(&bad, false), JobPhase::Failed);
        assert_eq!(phase(&bad, true), JobPhase::Cancelled);
        assert_eq!(phase(&stopped, true), JobPhase::Cancelled);
        // Loaded but inactive: the start job is still queued.
        assert_eq!(phase(&stopped, false), JobPhase::Starting);
        assert!(!stopped.ended(false));
        assert!(stopped.ended(true));
        assert_eq!(
            phase(&st("active", "exited", "success", 1, 2), false),
            JobPhase::Failed
        );
        assert_eq!(
            phase(&st("activating", "start", "success", 0, 0), false),
            JobPhase::Starting
        );
        assert_eq!(
            phase(&st("active", "running", "success", 0, 0), false),
            JobPhase::Running
        );
        assert_eq!(
            phase(&st("deactivating", "stop-sigterm", "success", 0, 0), true),
            JobPhase::Running
        );
    }

    #[test]
    fn outcome_only_when_ended() {
        assert_eq!(
            outcome(&st("active", "running", "success", 0, 0), false),
            None
        );
        assert_eq!(
            outcome(&st("failed", "failed", "exit-code", 1, 3), false),
            Some(Outcome {
                phase: JobPhase::Failed,
                exit_status: Some(3),
                memory_peak_bytes: Some(7),
            })
        );
        // Killed by a signal: no exit status.
        let killed = outcome(&st("failed", "failed", "signal", 2, 9), false).unwrap();
        assert_eq!(killed.exit_status, None);
    }

    /// Sends the real worker property vector to the user's systemd
    /// (session bus), minus `User`/`Group`/capabilities and with the cache,
    /// repo and socket binds swapped for scratch dirs, then checks what the
    /// worker saw. Run: `cargo test -p aio-ops-agent --lib smoke_user_manager
    /// -- --ignored --nocapture` with `AIO_M4A_SCRATCH` set to a scratch dir
    /// outside `/home`, `/tmp` and the masked trees.
    #[tokio::test]
    #[ignore = "needs a systemd user session and a scratch dir"]
    async fn smoke_user_manager() {
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;

        use aio_ops_proto::backup::{Source, WorkerKind, WorkerStart};
        use aio_ops_proto::rooted::RootedPath;
        use aio_ops_proto::secret::SecretBytes;

        use super::super::dirs::Bases;
        use super::super::unit_spec::{BindMount, Resolved, unit_name, unit_spec};

        let scratch = PathBuf::from(std::env::var("AIO_M4A_SCRATCH").unwrap()).join("t8-smoke");
        let _ = std::fs::remove_dir_all(&scratch);
        let src = scratch.join("src");
        let out = scratch.join("out");
        for d in [src.join("visible"), src.join("hidden"), out.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(src.join("visible/f"), b"x").unwrap();
        std::fs::write(src.join("hidden/f"), b"x").unwrap();
        let exe = scratch.join("worker.sh");
        let s = src.display();
        let o = out.display();
        std::fs::write(
            &exe,
            format!(
                "#!/bin/sh\nread -r n\n{{\n echo \"arg=$1\"\n echo \"nonce_len=${{#n}}\"\n \
                 /usr/bin/ssh -V >/dev/null 2>&1 && echo ssh=ok || echo ssh=fail\n \
                 [ -r {s}/visible/f ] && echo visible=ok || echo visible=missing\n \
                 [ -r {s}/hidden/f ] && echo hidden=readable || echo hidden=masked\n \
                 [ -e /etc/hostname ] && echo etc_hostname=visible || echo etc_hostname=masked\n \
                 [ -r /etc/passwd ] && echo passwd=ok || echo passwd=missing\n \
                 [ -e /run/dbus/system_bus_socket ] && echo system_bus=visible || echo system_bus=masked\n \
                 getent hosts localhost >/dev/null && echo resolve=ok || echo resolve=fail\n \
                 grep Cpus_allowed_list /proc/self/status\n}} > {o}/result 2>&1\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();

        let job = ulid_like();
        let start = WorkerStart {
            job_id: job.clone(),
            kind: WorkerKind::Backup,
            sources: vec![Source::Path(RootedPath {
                root_id: 0,
                rel: "src".into(),
            })],
            local_repos: vec![],
            include_local_key: false,
            nonce: SecretBytes::from((0u8..32).map(|i| i ^ 0x33).collect::<Vec<u8>>()),
        };
        let resolved = Resolved {
            sources: vec![src.clone()],
            repos: vec![],
            deny_candidates: vec![src.join("hidden")],
            cpus: vec![0, 1, 2, 3],
        };
        let mut spec = unit_spec(&start, &resolved, &exe, &Bases::default());
        spec.properties.retain(|(n, _)| {
            !matches!(
                n.as_str(),
                "User" | "Group" | "AmbientCapabilities" | "CapabilityBoundingSet"
            )
        });
        for (n, v) in &mut spec.properties {
            if n == "BindPaths" {
                let o = out.to_string_lossy().into_owned();
                let b: BindMount = (o.clone(), o, false, 0x4000);
                *v = PropValue::Binds(vec![b]);
            }
        }
        let (r, mut w) = std::io::pipe().unwrap();
        std::io::Write::write_all(&mut w, format!("{}\n", "ab".repeat(32)).as_bytes()).unwrap();
        drop(w);

        let conn = Connection::session().await.unwrap();
        let units = SystemdUnits::with_connection(conn);
        let name = unit_name(&job);
        units.start(&spec, r.into()).await.unwrap();
        let first = units.status(&name).await.unwrap();
        eprintln!("right after start: {first:?}");
        let mut last = None;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let st = units.status(&name).await.unwrap();
            if st.ended(false) {
                last = Some(st);
                break;
            }
        }
        let st = last.expect("unit did not end");
        eprintln!("unit status: {st:?}");
        let result = std::fs::read_to_string(out.join("result")).unwrap_or_default();
        eprintln!("worker saw:\n{result}");
        release(&units, &name, &st).await;
        assert_eq!(phase(&st, false), JobPhase::Succeeded);
        for want in [
            "arg=backup-worker",
            "nonce_len=64",
            "ssh=ok",
            "visible=ok",
            "hidden=masked",
            "etc_hostname=masked",
            "passwd=ok",
            "system_bus=masked",
            "resolve=ok",
        ] {
            assert!(result.contains(want), "{want} missing");
        }
    }

    fn ulid_like() -> String {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let alphabet = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let mut v = t;
        let mut s = vec![b'0'; 26];
        for c in s.iter_mut().rev().take(25) {
            *c = alphabet[(v % 32) as usize];
            v /= 32;
        }
        String::from_utf8(s).unwrap()
    }

    #[test]
    fn dbus_errors_map_to_unit_errors() {
        assert_eq!(
            map_err(zbus::Error::InputOutput(std::sync::Arc::new(
                std::io::Error::other("x")
            ))),
            UnitError::Unavailable
        );
        assert!(matches!(
            map_err(zbus::Error::Failure("x".into())),
            UnitError::Call(_)
        ));
    }
}
