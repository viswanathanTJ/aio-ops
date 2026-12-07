// Scaffold-owned and frozen (contracts §g.4). Other lanes: do not edit.
//! Core ops and the core scenarios of the fake agent.
//!
//! Core scenarios arrive on the control socket as
//! `{"lane":"core","scenario":"<text>"}`:
//!
//! - `delay_ms:<n>[:<Op>]` delays every reply (or only replies to the op with
//!   that [`Op::name`]) by `n` ms until reset; `n` = 0 clears that delay.
//! - `drop_next[:<Op>]` closes the connection, without a reply, on the next
//!   matching request. One shot; queue several by repeating it.
//! - `reset` clears all core scenarios and every lane scenario.

use std::collections::HashMap;
use std::time::Duration;

use aio_ops_proto::{HostInfo, Op, OpResult, PROTOCOL_VERSION};

/// Answer `Ping`, `Version` and `HostInfo`; `None` for any other op.
pub fn answer(op: &Op) -> Option<OpResult> {
    match op {
        Op::Ping => Some(OpResult::Pong),
        Op::Version => Some(OpResult::Version {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: PROTOCOL_VERSION,
        }),
        Op::HostInfo => Some(OpResult::HostInfo(host_info())),
        _ => None,
    }
}

/// Fixed, recognisable host facts: the dashboard shows them in the browser tests.
pub fn host_info() -> HostInfo {
    HostInfo {
        hostname: "fake-host.example.com".to_owned(),
        os: "Fake Linux 1.0".to_owned(),
        kernel: "0.0.0-fake".to_owned(),
        arch: "x86_64".to_owned(),
        uptime_s: 93_784,
    }
}

/// What to do with one request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Action {
    pub delay: Duration,
    pub drop_connection: bool,
}

/// The active core scenarios.
#[derive(Debug, Default)]
pub struct CoreScenarios {
    /// Keyed by op name; `None` applies to every op.
    delays: HashMap<Option<String>, Duration>,
    /// One entry per pending drop, consumed in order by the first match.
    drops: Vec<Option<String>>,
}

impl CoreScenarios {
    /// Apply one scenario text. `Err` carries a message for the control reply.
    pub fn apply(&mut self, scenario: &str) -> Result<(), String> {
        let mut parts = scenario.splitn(3, ':');
        match (parts.next(), parts.next(), parts.next()) {
            (Some("reset"), None, None) => {
                self.delays.clear();
                self.drops.clear();
                Ok(())
            }
            (Some("drop_next"), op, None) => {
                self.drops.push(op.map(str::to_owned));
                Ok(())
            }
            (Some("delay_ms"), Some(ms), op) => {
                let ms: u64 = ms
                    .parse()
                    .map_err(|_| format!("delay_ms wants a number of ms, got {ms:?}"))?;
                let key = op.map(str::to_owned);
                if ms == 0 {
                    self.delays.remove(&key);
                } else {
                    self.delays.insert(key, Duration::from_millis(ms));
                }
                Ok(())
            }
            _ => Err(format!("unknown core scenario {scenario:?}")),
        }
    }

    /// Decide what happens to a request for `name`; consumes a matching drop.
    pub fn on_request(&mut self, name: &str) -> Action {
        if let Some(i) = self
            .drops
            .iter()
            .position(|d| d.as_deref().is_none_or(|n| n == name))
        {
            self.drops.remove(i);
            return Action {
                delay: Duration::ZERO,
                drop_connection: true,
            };
        }
        let delay = self
            .delays
            .get(&Some(name.to_owned()))
            .or_else(|| self.delays.get(&None))
            .copied()
            .unwrap_or_default();
        Action {
            delay,
            drop_connection: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_next_is_one_shot_and_scoped() {
        let mut c = CoreScenarios::default();
        c.apply("drop_next:Version").unwrap();
        assert!(!c.on_request("Ping").drop_connection);
        assert!(c.on_request("Version").drop_connection);
        assert!(!c.on_request("Version").drop_connection);
    }

    #[test]
    fn op_delay_beats_the_global_delay() {
        let mut c = CoreScenarios::default();
        c.apply("delay_ms:10").unwrap();
        c.apply("delay_ms:50:HostInfo").unwrap();
        assert_eq!(c.on_request("Ping").delay, Duration::from_millis(10));
        assert_eq!(c.on_request("HostInfo").delay, Duration::from_millis(50));
        c.apply("delay_ms:0:HostInfo").unwrap();
        assert_eq!(c.on_request("HostInfo").delay, Duration::from_millis(10));
        c.apply("reset").unwrap();
        assert_eq!(c.on_request("Ping"), Action::default());
    }

    #[test]
    fn bad_scenarios_are_rejected() {
        let mut c = CoreScenarios::default();
        for s in ["", "explode", "delay_ms", "delay_ms:x", "reset:now"] {
            assert!(c.apply(s).is_err(), "{s:?}");
        }
    }
}
