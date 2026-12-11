// Owned by M1 (contracts §h). Other lanes: do not edit.
// Names of the fake-agent scenarios for the `observe` lane, as selected with
// `fakeAgent.scenario('observe', name)`. One per scenario in
// crates/test-support/src/fake_agent/observe.rs.
export const observeScenarios = {
  /** `/` 58 of 160 GB and `/mnt/data` 84 of 100 GB. */
  default: 'default',
  /** `/` at 97 %. */
  diskFull: 'disk_full',
  /** `DiskUsage` fails with `internal: statvfs failed`. */
  error: 'error',
} as const;
