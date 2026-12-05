use assert_cmd::Command;
use predicates::str::is_match;

fn aio_ops() -> Command {
    Command::cargo_bin("aio-ops").unwrap()
}

#[test]
fn version_prints_name_and_semver() {
    aio_ops()
        .arg("version")
        .assert()
        .success()
        .stdout(is_match(r"^aio-ops \d+\.\d+\.\d+\n$").unwrap());
}

#[test]
fn unknown_subcommand_exits_2() {
    aio_ops().arg("nope").assert().code(2);
}

#[test]
fn unimplemented_subcommand_exits_1() {
    aio_ops()
        .arg("server")
        .assert()
        .code(1)
        .stderr(predicates::str::contains("not implemented yet"));
}

#[test]
fn openapi_prints_the_document() {
    aio_ops()
        .arg("openapi")
        .assert()
        .success()
        .stdout(predicates::str::contains("\"/api/health\""))
        .stdout(predicates::str::contains("\"/api/host\""));
}
