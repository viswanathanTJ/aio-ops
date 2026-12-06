//! Wire-format goldens. The M0 strings were captured from the v0.0.1 code
//! (base commit 386a53d) before the protocol restructure and must never be
//! regenerated: they prove the M0 ops, results and errors keep their shape.

use aio_ops_proto::{
    AgentError, HostInfo, Op, OpResult, Outcome, PROTOCOL_VERSION, Refusal, Request, Response,
    backup, deploy, observe, vault,
};

fn host_info() -> HostInfo {
    HostInfo {
        hostname: "host.example.com".into(),
        os: "Linux".into(),
        kernel: "6.1.0".into(),
        arch: "x86_64".into(),
        uptime_s: 42,
    }
}

fn check<T>(value: &T, golden: &str)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    assert_eq!(serde_json::to_string(value).unwrap(), golden);
    let back: T = serde_json::from_str(golden).unwrap();
    assert_eq!(&back, value);
}

#[test]
fn m0_ops() {
    check(&Op::Ping, r#"{"type":"Ping"}"#);
    check(&Op::Version, r#"{"type":"Version"}"#);
    check(&Op::HostInfo, r#"{"type":"HostInfo"}"#);
}

#[test]
fn m0_results() {
    check(&OpResult::Pong, r#"{"type":"Pong"}"#);
    check(
        &OpResult::Version {
            version: "0.0.0-test".into(),
            protocol: 1,
        },
        r#"{"type":"Version","version":"0.0.0-test","protocol":1}"#,
    );
    check(
        &OpResult::HostInfo(host_info()),
        r#"{"type":"HostInfo","hostname":"host.example.com","os":"Linux","kernel":"6.1.0","arch":"x86_64","uptime_s":42}"#,
    );
}

#[test]
fn m0_errors() {
    check(&AgentError::Denied, r#"{"code":"denied"}"#);
    check(
        &AgentError::BadRequest("x".into()),
        r#"{"code":"bad_request","message":"x"}"#,
    );
    check(
        &AgentError::Internal("x".into()),
        r#"{"code":"internal","message":"x"}"#,
    );
    check(&AgentError::Timeout, r#"{"code":"timeout"}"#);
    check(
        &AgentError::VersionMismatch,
        r#"{"code":"version_mismatch"}"#,
    );
}

#[test]
fn m0_envelopes() {
    check(
        &Request {
            id: 7,
            op: Op::Ping,
        },
        r#"{"id":7,"op":{"type":"Ping"}}"#,
    );
    check(
        &Response {
            id: 2,
            outcome: Outcome::Ok(OpResult::Pong),
        },
        r#"{"id":2,"outcome":{"status":"ok","body":{"type":"Pong"}}}"#,
    );
    check(
        &Response {
            id: 3,
            outcome: Outcome::Err(AgentError::Denied),
        },
        r#"{"id":3,"outcome":{"status":"err","body":{"code":"denied"}}}"#,
    );
}

#[test]
fn scaffold_errors() {
    check(&AgentError::Busy, r#"{"code":"busy"}"#);
    check(
        &AgentError::Refused(Refusal {
            reason: "x".into(),
            detail: "y".into(),
        }),
        r#"{"code":"refused","message":{"reason":"x","detail":"y"}}"#,
    );
}

#[test]
fn protocol_version_is_core_rev_plus_lane_revs() {
    // Pins CORE_REV at 2 and the value as a sum, and survives a lane bumping
    // its own REV, so this frozen file never needs a lane edit.
    assert_eq!(
        PROTOCOL_VERSION,
        2 + observe::REV + deploy::REV + vault::REV + backup::REV
    );
}
