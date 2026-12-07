//! M0 ops through the public async `handle`: behaviour unchanged.

use aio_ops_agent::{AgentCtx, AgentRoots, Peer, handle};
use aio_ops_proto::{Op, OpResult, PROTOCOL_VERSION};

fn ctx() -> AgentCtx {
    AgentCtx::new(AgentRoots::default())
}

const PEER: Peer = Peer { uid: 0 };

#[tokio::test]
async fn ping_pongs() {
    assert_eq!(
        handle(&ctx(), PEER, Op::Ping).await.unwrap(),
        OpResult::Pong
    );
}

#[tokio::test]
async fn version_reports_package_and_protocol() {
    match handle(&ctx(), PEER, Op::Version).await.unwrap() {
        OpResult::Version { version, protocol } => {
            assert_eq!(version, env!("CARGO_PKG_VERSION"));
            assert_eq!(protocol, PROTOCOL_VERSION);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn host_info_is_filled() {
    match handle(&ctx(), PEER, Op::HostInfo).await.unwrap() {
        OpResult::HostInfo(h) => {
            assert!(!h.hostname.is_empty());
            assert!(!h.os.is_empty());
            assert!(!h.kernel.is_empty());
            assert_eq!(h.arch, std::env::consts::ARCH);
        }
        other => panic!("unexpected {other:?}"),
    }
}
