// Help-text snapshots captured from base commit 386a53d (v0.0.1 code) before the
// scaffold changed the CLI. They are constants and must never be regenerated.
// Only help that no lane changes is pinned byte for byte. The root help is
// checked line by line so a lane's added subcommand cannot break it, and the
// `allowlist` and `setup-token` help belongs to the access lane (contracts §l
// A7), so it is not pinned here.
use clap::CommandFactory;

use aio_ops_cli::Cli;

fn render(args: &[&str]) -> String {
    let mut argv = vec!["aio-ops"];
    argv.extend_from_slice(args);
    argv.push("--help");
    let err = Cli::command()
        .bin_name("aio-ops")
        .try_get_matches_from(argv)
        .expect_err("--help exits with a display-help error");
    err.render().to_string()
}

const SNAPSHOTS: &[(&[&str], &str)] = &[
    (
        &["version"],
        r####"Print the version

Usage: aio-ops version

Options:
  -h, --help  Print help
"####,
    ),
    (
        &["server"],
        r####"Run the web server

Usage: aio-ops server [OPTIONS]

Options:
      --config <CONFIG>  Path to the config file
  -h, --help             Print help
"####,
    ),
    (
        &["agent"],
        r####"Run the privileged root agent

Usage: aio-ops agent [OPTIONS]

Options:
      --config <CONFIG>  Path to the config file
  -h, --help             Print help
"####,
    ),
    (
        &["user"],
        r####"List users and recover accounts (break-glass).

Break-glass: run as root over SSH. Works while the server runs.

Usage: aio-ops user <COMMAND>

Commands:
  list            List the users
  reset-passkeys  Reset a user's passkeys and print a link to enrol new ones
  help            Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["user", "list"],
        r####"List the users.

Break-glass: run as root over SSH. Works while the server runs.

Usage: aio-ops user list [OPTIONS]

Options:
      --config <CONFIG>
          Path to the config file

  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["user", "reset-passkeys"],
        r####"Reset a user's passkeys and print a link to enrol new ones.

Break-glass: run as root over SSH. Works while the server runs. It deletes the user's passkeys and recovery codes, signs them out everywhere and prints a single-use link, valid 30 minutes, where they register a new passkey. Any earlier link stops working.

Usage: aio-ops user reset-passkeys [OPTIONS] <USERNAME>

Arguments:
  <USERNAME>
          The user's username

Options:
      --config <CONFIG>
          Path to the config file

  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["audit"],
        r####"Verify or export the audit log (break-glass).

Break-glass: run as root over SSH. Works while the server runs.

Usage: aio-ops audit <COMMAND>

Commands:
  verify  Check the audit log's hash chain
  export  Write the whole audit log to stdout
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["audit", "verify"],
        r####"Check the audit log's hash chain.

Break-glass: run as root over SSH. Works while the server runs. Read only, writes no audit entry. Exits 0 when the chain is intact, 1 when it is broken.

Usage: aio-ops audit verify [OPTIONS]

Options:
      --config <CONFIG>
          Path to the config file

  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["audit", "export"],
        r####"Write the whole audit log to stdout.

Break-glass: run as root over SSH. Works while the server runs. The export is itself recorded in the audit log.

Usage: aio-ops audit export [OPTIONS] --format <FORMAT>

Options:
      --format <FORMAT>
          Output format
          
          [possible values: json, csv]

      --config <CONFIG>
          Path to the config file

  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["openapi"],
        r####"Print the OpenAPI document

Usage: aio-ops openapi

Options:
  -h, --help  Print help
"####,
    ),
    (
        &["agent-call"],
        r####"Send one operation to the agent (testing aid)

Usage: aio-ops agent-call [OPTIONS] <OP>

Arguments:
  <OP>  Operation name

Options:
      --socket <SOCKET>  Agent socket path
  -h, --help             Print help
"####,
    ),
];

/// The root help at the base commit, minus the access lane's `setup-token` and
/// `allowlist` lines; every line here must appear in this order, with any
/// run of spaces matching any other (a longer lane subcommand widens the
/// name column).
const ROOT_LINES: &[&str] = &[
    "Command-line interface for AIO Ops",
    "Usage: aio-ops <COMMAND>",
    "Commands:",
    "version Print the version",
    "server Run the web server",
    "agent Run the privileged root agent",
    "user List users and recover accounts (break-glass)",
    "audit Verify or export the audit log (break-glass)",
    "help Print this message or the help of the given subcommand(s)",
    "Options:",
    "-h, --help Print help",
    "-V, --version Print version",
];

#[test]
fn root_help_keeps_every_core_line_in_order() {
    let help = render(&[]);
    let lines: Vec<String> = help
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    let mut at = 0;
    for want in ROOT_LINES {
        match lines[at..].iter().position(|l| l == want) {
            Some(i) => at += i + 1,
            None => panic!("root help lacks {want:?} after line {at}:\n{help}"),
        }
    }
}

#[test]
fn every_existing_help_is_byte_identical_to_the_base_commit() {
    for (args, expected) in SNAPSHOTS {
        assert_eq!(&render(args), expected, "aio-ops {} --help", args.join(" "));
    }
}
