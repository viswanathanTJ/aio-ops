# Contributing to AIO Ops

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by` line certifying the
[DCO](https://developercertificate.org/). Use `git commit -s`.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/), for example
`feat(server): add health endpoint` or `fix(cli): exit 2 on bad URL`.
release-please builds the changelog from these messages.

## Releases

Releases are cut by release-please from the Conventional Commit history.
Merging its release pull request tags the release and the
`release-please` workflow attaches static musl tarballs (x86_64 and aarch64),
`SHA256SUMS` and a CycloneDX SBOM. Run the workflow manually with `dry_run`
checked to build and package without publishing.

`release-please-config.json` pins `release-as` to `0.0.1` for the first
release. Remove that key right after v0.0.1 ships, or every later release
would be forced to the same version.

## Make targets

| Target | What it does |
| --- | --- |
| `make fmt` | `cargo fmt --check` |
| `make lint` | clippy with `-D warnings` |
| `make test` | `cargo test --workspace` |
| `make web` | build the web UI |
| `make build` | release build (builds the web UI first) |
| `make e2e` | Playwright end-to-end tests |
| `make agent-test` | root-agent tests inside Docker |
| `make budgets` | binary size, memory, startup and UI size budgets |

Run `make fmt lint test` before opening a pull request.

## Tip: CARGO_TARGET_DIR

If the checkout lives on a slow or non-native filesystem (for example NTFS),
point cargo at a native directory:

```sh
export CARGO_TARGET_DIR=$HOME/.cache/aio-ops/target
```

Scripts honour this variable when locating the built binary.

## Tip: running `make agent-test` with podman

The root-agent tests build a container image. If `docker` is podman on your
machine, disable BuildKit so the build works:

```sh
DOCKER_BUILDKIT=0 make agent-test
```

Root-agent tests must only run in the container, never directly on a host.
