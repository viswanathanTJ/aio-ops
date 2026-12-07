// Scaffold-owned and frozen (contracts §g.4). Other lanes: do not edit.
//! An in-process fake of the root agent.
//!
//! It speaks the real framing and `Hello`, answers the core ops as the real
//! agent does (`core.rs`) and sends each group op to the lane's own file
//! (`observe.rs`, `deploy.rs`, `vault.rs`, `backup.rs`) together with the
//! lane's current scenario. A control socket at `<socket>.ctl` selects
//! scenarios: one JSON object per line, `{"lane":"observe","scenario":"x"}`,
//! answered with `{"ok":true}` or `{"ok":false,"error":"..."}`. Lane `core`
//! takes the core scenarios documented in `core.rs`.

mod backup;
mod core;
mod deploy;
mod observe;
mod vault;

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aio_ops_proto::{
    AgentError, Hello, Op, OpResult, Outcome, PROTOCOL_VERSION, Response, encode_frame, frame_len,
    parse_request,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};

/// Scenario a lane runs when none was selected.
const DEFAULT_SCENARIO: &str = "default";
/// Lanes the control socket accepts besides `core`.
const LANES: [&str; 4] = ["observe", "deploy", "vault", "backup"];

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Shared {
    core: Mutex<core::CoreScenarios>,
    lanes: Mutex<HashMap<String, String>>,
    requests: Mutex<HashMap<String, usize>>,
    connections: AtomicUsize,
    request_seen: Notify,
}

impl Shared {
    fn lane_scenario(&self, lane: &str) -> String {
        lock(&self.lanes)
            .get(lane)
            .cloned()
            .unwrap_or_else(|| DEFAULT_SCENARIO.to_owned())
    }

    fn requests(&self, name: &str) -> usize {
        lock(&self.requests).get(name).copied().unwrap_or(0)
    }

    fn select(&self, lane: &str, scenario: &str) -> Result<(), String> {
        match lane {
            "core" => {
                lock(&self.core).apply(scenario)?;
                if scenario == "reset" {
                    lock(&self.lanes).clear();
                }
                Ok(())
            }
            l if LANES.contains(&l) => {
                lock(&self.lanes).insert(l.to_owned(), scenario.to_owned());
                Ok(())
            }
            other => Err(format!("unknown lane {other:?}")),
        }
    }

    fn dispatch(&self, op: Op) -> Result<OpResult, AgentError> {
        match op {
            Op::Observe(o) => {
                observe::handle(o, &self.lane_scenario("observe")).map(OpResult::Observe)
            }
            Op::Deploy(o) => deploy::handle(o, &self.lane_scenario("deploy")).map(OpResult::Deploy),
            Op::Vault(o) => vault::handle(o, &self.lane_scenario("vault")).map(OpResult::Vault),
            Op::Backup(o) => backup::handle(o, &self.lane_scenario("backup")).map(OpResult::Backup),
            core_op => core::answer(&core_op)
                .ok_or_else(|| AgentError::Internal("op without a fake answer".to_owned())),
        }
    }
}

/// Entry point: [`FakeAgent::start`].
pub struct FakeAgent;

impl FakeAgent {
    /// Bind `socket` and `<socket>.ctl` and serve both until the handle is
    /// dropped. Must run inside a tokio runtime. Panics if a path cannot be
    /// bound: this is test support.
    #[must_use]
    pub fn start(socket: &Path) -> FakeAgentHandle {
        let ctl = ctl_path(socket);
        for p in [socket, ctl.as_path()] {
            let _ = std::fs::remove_file(p);
        }
        // Control socket first: once the agent socket exists, `.ctl` does too.
        let ctl_listener = UnixListener::bind(&ctl).expect("bind the control socket");
        let listener = UnixListener::bind(socket).expect("bind the agent socket");
        let shared = Arc::new(Shared::default());
        let tasks = vec![
            tokio::spawn(accept_loop(listener, shared.clone())),
            tokio::spawn(ctl_loop(ctl_listener, shared.clone())),
        ];
        FakeAgentHandle {
            socket: socket.to_owned(),
            ctl,
            shared,
            tasks,
        }
    }
}

fn ctl_path(socket: &Path) -> PathBuf {
    let mut p: OsString = socket.as_os_str().to_owned();
    p.push(".ctl");
    p.into()
}

/// A running fake agent; dropping it stops it and removes both sockets.
pub struct FakeAgentHandle {
    socket: PathBuf,
    ctl: PathBuf,
    shared: Arc<Shared>,
    tasks: Vec<JoinHandle<()>>,
}

impl FakeAgentHandle {
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The control socket, `<socket>.ctl`.
    #[must_use]
    pub fn ctl_socket(&self) -> &Path {
        &self.ctl
    }

    /// Select a scenario in-process; the same as a control-socket message.
    pub fn scenario(&self, lane: &str, scenario: &str) -> Result<(), String> {
        self.shared.select(lane, scenario)
    }

    /// The scenario a lane currently runs (`"default"` when none was selected).
    #[must_use]
    pub fn lane_scenario(&self, lane: &str) -> String {
        self.shared.lane_scenario(lane)
    }

    /// Requests received for the op with this [`Op::name`], dropped ones included.
    #[must_use]
    pub fn requests(&self, op_name: &str) -> usize {
        self.shared.requests(op_name)
    }

    /// Connections accepted so far.
    #[must_use]
    pub fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::SeqCst)
    }

    /// Wait until at least `n` requests for `op_name` have arrived.
    pub async fn wait_for_request(&self, op_name: &str, n: usize) {
        loop {
            let seen = self.shared.request_seen.notified();
            tokio::pin!(seen);
            seen.as_mut().enable();
            if self.shared.requests(op_name) >= n {
                return;
            }
            seen.await;
        }
    }
}

impl Drop for FakeAgentHandle {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_file(&self.ctl);
    }
}

async fn accept_loop(listener: UnixListener, shared: Arc<Shared>) {
    // Dropping the set (when this task is aborted) aborts the connections.
    let mut conns = JoinSet::new();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        shared.connections.fetch_add(1, Ordering::SeqCst);
        conns.spawn(serve_conn(shared.clone(), stream));
        while conns.try_join_next().is_some() {}
    }
}

async fn read_frame(s: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    s.read_exact(&mut header).await?;
    let len = frame_len(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await?;
    Ok(body)
}

async fn write_frame<T: Serialize>(s: &mut UnixStream, v: &T) -> io::Result<()> {
    s.write_all(&encode_frame(v)).await
}

async fn serve_conn(shared: Arc<Shared>, mut s: UnixStream) {
    // A closed or broken connection simply ends the task.
    let _ = serve_conn_inner(&shared, &mut s).await;
}

async fn serve_conn_inner(shared: &Shared, s: &mut UnixStream) -> io::Result<()> {
    let hello: Hello = serde_json::from_slice(&read_frame(s).await?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if hello.protocol != PROTOCOL_VERSION {
        let r = Response {
            id: 0,
            outcome: Outcome::Err(AgentError::VersionMismatch),
        };
        return write_frame(s, &r).await;
    }
    let mine = Hello {
        protocol: PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    write_frame(s, &mine).await?;
    loop {
        let body = match read_frame(s).await {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let req = match parse_request(&body) {
            Ok(r) => r,
            Err((id, e)) => {
                let r = Response {
                    id: id.unwrap_or(0),
                    outcome: Outcome::Err(e),
                };
                write_frame(s, &r).await?;
                continue;
            }
        };
        let name = req.op.name();
        *lock(&shared.requests).entry(name.to_owned()).or_default() += 1;
        shared.request_seen.notify_waiters();
        let action = lock(&shared.core).on_request(name);
        if action.drop_connection {
            return Ok(()); // no reply: the client sees a closed stream
        }
        if action.delay > Duration::ZERO {
            tokio::time::sleep(action.delay).await;
        }
        let outcome = match shared.dispatch(req.op) {
            Ok(r) => Outcome::Ok(r),
            Err(e) => Outcome::Err(e),
        };
        write_frame(
            s,
            &Response {
                id: req.id,
                outcome,
            },
        )
        .await?;
    }
}

#[derive(Deserialize)]
struct CtlRequest {
    lane: String,
    scenario: String,
}

#[derive(Serialize)]
struct CtlReply {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

async fn ctl_loop(listener: UnixListener, shared: Arc<Shared>) {
    let mut conns = JoinSet::new();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        conns.spawn(ctl_conn(shared.clone(), stream));
        while conns.try_join_next().is_some() {}
    }
}

async fn ctl_conn(shared: Arc<Shared>, stream: UnixStream) {
    let mut lines = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        match lines.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let result = serde_json::from_str::<CtlRequest>(&line)
            .map_err(|e| format!("bad control message: {e}"))
            .and_then(|r| shared.select(&r.lane, &r.scenario));
        let reply = match result {
            Ok(()) => CtlReply {
                ok: true,
                error: None,
            },
            Err(e) => CtlReply {
                ok: false,
                error: Some(e),
            },
        };
        let mut out = serde_json::to_vec(&reply).expect("reply serializes");
        out.push(b'\n');
        if lines.get_mut().write_all(&out).await.is_err() {
            return;
        }
    }
}
