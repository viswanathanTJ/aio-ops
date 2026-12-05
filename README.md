# AIO Ops

AIO Ops is an open-source, single-binary control panel for one Linux server.
It replaces Coolify/Dokploy, Infisical, Uptime Kuma, Backrest and Beszel with
one small Rust program: deploys, secrets, uptime checks, backups and server
metrics in one place.

**Status: early development (M0).** Nothing is usable yet.

## Build

```sh
export CARGO_TARGET_DIR=$HOME/.cache/v2k-ops/target   # optional
make fmt lint test
cargo run -p aio-ops -- version
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The "AIO Ops" name and
logo are trademarks and are not licensed under Apache-2.0.

Repository: https://github.com/viswanathanTJ/v2k-ops
