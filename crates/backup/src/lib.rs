//! Server-side backup domain (M4a): row types and repositories over the
//! backup tables of migration 4101.
//!
//! Every repository function takes `db: &mut SqliteConnection`, so the
//! caller (a server route, the executor or the CLI) owns the transaction and
//! writes its audit row in it. This crate never depends on the server or on
//! the worker-side engine crate.
//!
//! [`worker_proto`], [`nonce`] and [`socket`] are the server's half of the
//! worker protocol over `backup.sock`. [`job`] drives one worker job over
//! it and the agent ([`agent::AgentPort`]); [`destinations`] is the
//! destinations service built on both. [`run`] executes backup runs (the
//! self plan in M4a) with [`selfdata`], [`keep`] and [`schedule`].

pub mod agent;
pub mod destinations;
pub mod ids;
pub mod job;
pub mod keep;
pub mod nonce;
pub mod repo;
pub mod run;
pub mod schedule;
pub mod selfdata;
pub mod socket;
pub mod worker_proto;

pub use repo::destinations::DestinationRow;
pub use repo::plans::PlanRow;
pub use repo::runs::{RunDestinationRow, RunFinish, RunRow};
pub use repo::snapshots::SnapshotRow;

/// Id of the self plan seeded by migration 4101.
pub const SELF_PLAN_ID: &str = "000000000000000000000000S1";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;

macro_rules! text_enum {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, sqlx::Type)]
        #[sqlx(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }
    };
}

text_enum! {
    /// Destination providers usable in M4a. `gdrive`, `dropbox` and
    /// `onedrive` are valid in the schema but rejected until M4e.
    Provider { Local => "local", S3 => "s3", Sftp => "sftp", Webdav => "webdav" }
}

impl Provider {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "local" => Ok(Self::Local),
            "s3" => Ok(Self::S3),
            "sftp" => Ok(Self::Sftp),
            "webdav" => Ok(Self::Webdav),
            "gdrive" | "dropbox" | "onedrive" => {
                Err(Error::Invalid(format!("provider {s} is not available yet")))
            }
            other => Err(Error::Invalid(format!("unknown provider {other}"))),
        }
    }
}

text_enum! {
    RunState {
        Queued => "queued", Running => "running", Succeeded => "succeeded",
        Partial => "partial", Failed => "failed", Skipped => "skipped",
        Cancelled => "cancelled",
    }
}

text_enum! {
    RunTrigger {
        Schedule => "schedule", Changed => "changed", Manual => "manual", Cli => "cli",
        PreDeploy => "pre_deploy", PreRestore => "pre_restore", RestoreTest => "restore_test",
    }
}

text_enum! {
    DestState {
        Pending => "pending", Running => "running", Ok => "ok",
        Failed => "failed", Skipped => "skipped",
    }
}
