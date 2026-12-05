# Contributing to AIO Ops

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by` line certifying the
[DCO](https://developercertificate.org/). Use `git commit -s`.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/), for example
`feat(server): add health endpoint` or `fix(cli): exit 2 on bad URL`.
release-please builds the changelog from these messages.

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
| `make docs` | build the documentation book |

Run `make fmt lint test` before opening a pull request.

## Tip: CARGO_TARGET_DIR

If the checkout lives on a slow or non-native filesystem (for example NTFS),
point cargo at a native directory:

```sh
export CARGO_TARGET_DIR=$HOME/.cache/v2k-ops/target
```

Scripts honour this variable when locating the built binary.

## Tip: running `make agent-test` with podman

The root-agent tests build a container image. If `docker` is podman on your
machine, disable BuildKit so the build works:

```sh
DOCKER_BUILDKIT=0 make agent-test
```

Root-agent tests must only run in the container, never directly on a host.
