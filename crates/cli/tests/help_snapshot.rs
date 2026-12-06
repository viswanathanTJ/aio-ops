// Help-text snapshots captured from base commit 386a53d (v0.0.1 code) before the
// scaffold changed the CLI. They are constants and must never be regenerated:
// the scaffold adds lane command groups without changing any existing help text.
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
        &[],
        r####"Command-line interface for AIO Ops

Usage: aio-ops <COMMAND>

Commands:
  version      Print the version
  server       Run the web server
  agent        Run the privileged root agent
  setup-token  Print a fresh first-run setup link
  allowlist    Edit the IP allowlist (break-glass)
  user         List users and recover accounts (break-glass)
  audit        Verify or export the audit log (break-glass)
  help         Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
"####,
    ),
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
        &["setup-token"],
        r####"Print a fresh first-run setup link.

The link works for 30 minutes and replaces any earlier link, which stops working. Run it on the server, with sudo, while setup is open; once setup is complete it refuses.

Usage: aio-ops setup-token [OPTIONS]

Options:
      --config <CONFIG>
          Path to the config file

  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["allowlist"],
        r####"Edit the IP allowlist (break-glass).

Break-glass: run as root over SSH. Works while the server runs.

Usage: aio-ops allowlist <COMMAND>

Commands:
  add     Add an IP address or CIDR range to the allowlist
  list    List the allowlist
  remove  Remove an entry, by range or by id
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["allowlist", "add"],
        r####"Add an IP address or CIDR range to the allowlist.

Break-glass: run as root over SSH. Works while the server runs; the change applies to the next request.

Usage: aio-ops allowlist add [OPTIONS] <IP_OR_CIDR>

Arguments:
  <IP_OR_CIDR>
          An IP address or CIDR range, like 203.0.113.7 or 203.0.113.0/24

Options:
      --note <NOTE>
          A note shown next to the entry (at most 200 characters)

      --config <CONFIG>
          Path to the config file

  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["allowlist", "list"],
        r####"List the allowlist.

Break-glass: run as root over SSH. Works while the server runs. An empty list lets every IP in.

Usage: aio-ops allowlist list [OPTIONS]

Options:
      --config <CONFIG>
          Path to the config file

  -h, --help
          Print help (see a summary with '-h')
"####,
    ),
    (
        &["allowlist", "remove"],
        r####"Remove an entry, by range or by id.

Break-glass: run as root over SSH. Works while the server runs. Use it to get back in after a self-block: removing the last entry opens the panel to every IP.

Usage: aio-ops allowlist remove [OPTIONS] <IP_OR_CIDR_OR_ID>

Arguments:
  <IP_OR_CIDR_OR_ID>
          The range (any form that names it) or the entry id shown in the panel

Options:
      --config <CONFIG>
          Path to the config file

  -h, --help
          Print help (see a summary with '-h')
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

#[test]
fn every_existing_help_is_byte_identical_to_the_base_commit() {
    for (args, expected) in SNAPSHOTS {
        assert_eq!(&render(args), expected, "aio-ops {} --help", args.join(" "));
    }
}
