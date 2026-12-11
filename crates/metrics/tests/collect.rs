use std::{
    fs,
    path::{Path, PathBuf},
};

use aio_ops_metrics::{
    collect::{
        HostCollector, Sample, UNIT_BPS, UNIT_BYTES, UNIT_CELSIUS, UNIT_LOAD, UNIT_PCT,
        find_agent_pid,
    },
    proc::{ProcRoot, diskstats, facts, hwmon, loadavg, meminfo, netdev, stat, utmp},
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/proc")
}

fn t0() -> ProcRoot {
    ProcRoot::new(fixtures().join("t0"))
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let dest = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &dest);
        } else {
            fs::copy(e.path(), dest).unwrap();
        }
    }
}

/// A mutable fixture root: starts as `t0`, snapshots overlay on top.
struct Live {
    dir: tempfile::TempDir,
}

impl Live {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        copy_tree(&fixtures().join("t0"), dir.path());
        Self { dir }
    }
    fn root(&self) -> ProcRoot {
        ProcRoot::new(self.dir.path())
    }
    fn overlay(&self, snap: &str) {
        copy_tree(&fixtures().join(snap), self.dir.path());
    }
}

fn get(samples: &[Sample], key: &str) -> Option<f32> {
    samples
        .iter()
        .find(|s| s.key.as_str() == key)
        .map(|s| s.value)
}

fn has_prefix(samples: &[Sample], p: &str) -> bool {
    samples.iter().any(|s| s.key.as_str().starts_with(p))
}

#[test]
fn stat_parses_cores() {
    let s = stat::read(&t0()).unwrap();
    assert_eq!(s.cores.len(), 2);
    assert_eq!(s.total.total, 9760);
    assert_eq!(s.total.idle, 8200);
    assert_eq!(s.total.iowait, 200);
    assert_eq!(s.total.steal, 10);
    assert_eq!(s.cores[1].0, 1);
}

#[test]
fn loadavg_parses_three_values() {
    assert_eq!(loadavg::read(&t0()).unwrap(), [0.52, 0.34, 0.20]);
}

#[test]
fn meminfo_used_excludes_cache() {
    let m = meminfo::read(&t0()).unwrap();
    assert_eq!(m.used, 3_000_000 * 1024);
    assert_eq!(m.cache, 2_500_000 * 1024);
    assert_eq!(m.swap_used, 100_000 * 1024);
    assert!((m.used_pct() - 37.5).abs() < 0.01);
}

#[test]
fn netdev_skips_virtual_ifaces() {
    let names: Vec<_> = netdev::read(&t0()).into_iter().map(|i| i.name).collect();
    assert_eq!(names, ["eth0", "eth0.100"]);
}

#[test]
fn diskstats_whole_disks_only() {
    let d = diskstats::read(&t0());
    let names: Vec<_> = d.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["sda", "nvme0n1"]);
    assert_eq!(d[0].read_bytes, 20000 * 512);
    for (name, whole) in [
        ("sda", true),
        ("sda1", false),
        ("vda", true),
        ("vda2", false),
        ("nvme0n1", true),
        ("nvme0n1p3", false),
        ("mmcblk0", true),
        ("mmcblk0p1", false),
        ("mmcblk0boot0", false),
        ("mmcblk0boot1", false),
        ("mmcblk0rpmb", false),
        ("loop0", false),
        ("ram0", false),
        ("dm-0", false),
        ("sr0", false),
    ] {
        assert_eq!(diskstats::is_whole_disk(name), whole, "{name}");
    }
}

#[test]
fn hwmon_reads_temp_milli_c() {
    let t = hwmon::read(&t0());
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].sensor, "coretemp_package_id_0");
    assert_eq!(t[0].celsius, 45.0);
}

#[test]
fn utmp_counts_user_process() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("run")).unwrap();
    let mut bytes = Vec::new();
    for ty in [2i16, 7, 8, 7, 1] {
        let mut rec = vec![0u8; 384];
        rec[..2].copy_from_slice(&ty.to_le_bytes());
        bytes.extend(rec);
    }
    bytes.extend([0u8; 100]); // a torn trailing record is ignored
    fs::write(dir.path().join("run/utmp"), &bytes).unwrap();
    assert_eq!(utmp::count_users(&ProcRoot::new(dir.path())), 2);
    assert_eq!(
        utmp::count_users(&ProcRoot::new(dir.path().join("none"))),
        0
    );
}

#[test]
fn updates_available_parses_count_or_none() {
    assert_eq!(
        facts::parse_updates("\n7 updates can be applied.\n3 security\n"),
        Some(7)
    );
    assert_eq!(facts::parse_updates("0 updates can be applied.\n"), Some(0));
    assert_eq!(facts::parse_updates("\n"), None);
    assert_eq!(facts::parse_updates("garbage"), None);
    let f = facts::host_facts(&t0());
    assert_eq!(f.updates_pending, Some(7));
    assert!(f.reboot_required);
    assert_eq!((f.cpus, f.uptime_s, f.users), (2, 12345, 0));
    assert_eq!(f.mem_total, 8_000_000 * 1024);
    let none = facts::host_facts(&ProcRoot::new(fixtures().join("t1")));
    assert_eq!(none.updates_pending, None);
    assert!(!none.reboot_required);
}

#[test]
fn rates_from_two_snapshots() {
    let live = Live::new();
    let mut c = HostCollector::new(live.root());
    let first = c.sample(1000);
    assert_eq!(get(&first, "host.load.1"), Some(0.52));
    assert_eq!(get(&first, "host.mem.used_pct"), Some(37.5));
    assert_eq!(get(&first, "self.server_rss"), Some(20480.0 * 1024.0));
    assert_eq!(get(&first, "host.temp.coretemp_package_id_0"), Some(45.0));
    assert!(
        !has_prefix(&first, "host.net."),
        "no rate on the first call"
    );

    live.overlay("t1");
    let s = c.sample(1010);
    assert_eq!(get(&s, "host.net.eth0.rx_bps"), Some(10_000.0));
    assert_eq!(get(&s, "host.net.eth0.tx_bps"), Some(5_000.0));
    assert_eq!(get(&s, "host.net.eth0.100.rx_bps"), Some(2_000.0));
    assert_eq!(get(&s, "host.diskio.sda.read_bps"), Some(2_048_000.0));
    assert_eq!(get(&s, "host.diskio.sda.write_bps"), Some(1_024_000.0));
    assert_eq!(get(&s, "host.diskio.nvme0n1.read_bps"), Some(409_600.0));
    assert_eq!(get(&s, "host.cpu.total"), Some(42.0));
    assert_eq!(get(&s, "host.cpu.core.0"), Some(42.0));
    assert_eq!(get(&s, "host.cpu.iowait"), Some(3.0));
    assert_eq!(get(&s, "host.cpu.steal"), Some(1.0));
    assert_eq!(get(&s, "self.server_cpu_pct"), Some(5.0));
    for skipped in [
        "host.net.lo.",
        "host.net.veth",
        "host.net.br-",
        "host.net.docker0.",
    ] {
        assert!(!has_prefix(&s, skipped), "{skipped}");
    }
    for skipped in ["sda1", "nvme0n1p1", "loop0", "dm-0"] {
        assert!(
            !has_prefix(&s, &format!("host.diskio.{skipped}.")),
            "{skipped}"
        );
    }
}

#[test]
fn counter_reset_drops_one_sample() {
    let live = Live::new();
    let mut c = HostCollector::new(live.root());
    c.sample(1000);
    live.overlay("t1");
    assert!(get(&c.sample(1010), "host.net.eth0.rx_bps").is_some());

    live.overlay("t2");
    let reset = c.sample(1020);
    assert_eq!(get(&reset, "host.net.eth0.rx_bps"), None);
    assert_eq!(get(&reset, "host.diskio.sda.read_bps"), None);
    assert_eq!(get(&reset, "host.cpu.total"), None);
    assert_eq!(get(&reset, "self.server_cpu_pct"), None);
    assert!(
        get(&reset, "host.load.1").is_some(),
        "gauges are unaffected"
    );

    live.overlay("t1");
    let after = c.sample(1030);
    assert_eq!(get(&after, "host.net.eth0.rx_bps"), Some(105_000.0));
    assert!(get(&after, "host.cpu.total").is_some());
}

#[test]
fn gap_over_three_intervals_drops_the_sample() {
    let live = Live::new();
    let mut c = HostCollector::new(live.root());
    c.sample(1000);
    live.overlay("t1");
    // 31 s is more than 3 x 10 s.
    let s = c.sample(1031);
    assert_eq!(get(&s, "host.net.eth0.rx_bps"), None);
    assert_eq!(get(&s, "host.cpu.total"), None);

    // The guard's 30 s cadence is not a gap.
    let live = Live::new();
    let mut c = HostCollector::new(live.root());
    c.set_interval(30);
    c.sample(1000);
    live.overlay("t1");
    let s = c.sample(1030);
    assert!(get(&s, "host.net.eth0.rx_bps").is_some());
}

#[test]
fn temp_sampled_every_6th_call() {
    let mut c = HostCollector::new(t0());
    let key = "host.temp.coretemp_package_id_0";
    let seen: Vec<bool> = (0..13)
        .map(|i| get(&c.sample(1000 + i * 10), key).is_some())
        .collect();
    let want: Vec<bool> = (0..13).map(|i| i % 6 == 0).collect();
    assert_eq!(seen, want);
}

fn add_proc(root: &Path, pid: u32, argv: &[&str], uid: u32, rss_kb: u64) {
    let dir = root.join(format!("proc/{pid}"));
    fs::create_dir_all(&dir).unwrap();
    let mut cmd = Vec::new();
    for a in argv {
        cmd.extend(a.as_bytes());
        cmd.push(0);
    }
    fs::write(dir.join("cmdline"), cmd).unwrap();
    fs::write(
        dir.join("status"),
        format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nVmRSS:\t{rss_kb} kB\n"),
    )
    .unwrap();
}

#[test]
fn find_agent_pid_matches_cmdline() {
    let live = Live::new();
    let r = live.dir.path();
    assert_eq!(find_agent_pid(&live.root()), None);
    add_proc(r, 900, &["nginx", "-g", "daemon off;"], 0, 1000);
    add_proc(r, 1200, &["/usr/local/bin/aio-ops", "server"], 0, 1000);
    add_proc(r, 1300, &["/usr/local/bin/aio-ops", "agent"], 1000, 1000);
    assert_eq!(find_agent_pid(&live.root()), None, "wrong argv or uid");
    add_proc(
        r,
        1400,
        &["/usr/local/bin/aio-ops", "agent", "--x"],
        0,
        7168,
    );
    assert_eq!(find_agent_pid(&live.root()), Some(1400));
}

#[test]
fn agent_rss_sampled_when_agent_found_and_rescanned_every_5_min() {
    let live = Live::new();
    let r = live.dir.path();
    let mut c = HostCollector::new(live.root());
    assert_eq!(get(&c.sample(1000), "self.agent_rss"), None);
    add_proc(r, 1400, &["/usr/local/bin/aio-ops", "agent"], 0, 7168);
    // Not yet rescanned.
    assert_eq!(get(&c.sample(1010), "self.agent_rss"), None);
    assert_eq!(
        get(&c.sample(1300), "self.agent_rss"),
        Some(7168.0 * 1024.0)
    );
}

#[test]
fn units_use_the_ui_vocabulary() {
    let live = Live::new();
    let mut c = HostCollector::new(live.root());
    c.sample(1000);
    live.overlay("t1");
    let s = c.sample(1010);
    let unit = |k: &str| s.iter().find(|x| x.key.as_str() == k).unwrap().unit;
    assert_eq!(unit("host.cpu.total"), UNIT_PCT);
    assert_eq!(unit("host.mem.used_pct"), UNIT_PCT);
    assert_eq!(unit("self.server_cpu_pct"), UNIT_PCT);
    assert_eq!(unit("host.load.1"), UNIT_LOAD);
    assert_eq!(unit("host.mem.used"), UNIT_BYTES);
    assert_eq!(unit("self.server_rss"), UNIT_BYTES);
    assert_eq!(unit("host.net.eth0.rx_bps"), UNIT_BPS);
    assert_eq!(unit("host.diskio.sda.read_bps"), UNIT_BPS);
    assert_eq!(UNIT_PCT, "pct");
    assert_eq!(UNIT_BPS, "bps");
    assert_eq!(UNIT_CELSIUS, "celsius");
    let first = HostCollector::new(t0()).sample(1000);
    let temp = first
        .iter()
        .find(|x| x.key.as_str().starts_with("host.temp."))
        .unwrap();
    assert_eq!(temp.unit, UNIT_CELSIUS);
}
