# Changelog

## [0.2.0](https://github.com/viswanathanTJ/aio-ops/compare/v0.1.0...v0.2.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **backup:** agent protocol version 2 -> 3.

### Features

* **backup:** M4a backup engine, sandboxed worker and self-backup ([#26](https://github.com/viswanathanTJ/aio-ops/issues/26)) ([f25f9b2](https://github.com/viswanathanTJ/aio-ops/commit/f25f9b2d9a113193fd755e243d21b86412a370bb))
* **vault:** encrypted Vault core, step-up, dotenv import, CLI and Vault screen (M3a) ([#20](https://github.com/viswanathanTJ/aio-ops/issues/20)) ([66759ed](https://github.com/viswanathanTJ/aio-ops/commit/66759edc948c550e2409f0e647a0938d713028f5))

## [0.1.0](https://github.com/viswanathanTJ/aio-ops/compare/v0.0.2...v0.1.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **auth:** removed endpoints
    - POST /api/setup/allowlist
    - POST /api/setup/password
    - POST /api/setup/totp/start
    - POST /api/setup/totp/confirm
    with their handlers, AllowlistBody, AllowlistEntries, PasswordBody and
    their OpenAPI entries.

### Features

* **auth:** branded setup and passkey-first sign-in (M0d-2) ([#19](https://github.com/viswanathanTJ/aio-ops/issues/19)) ([f30a9bc](https://github.com/viswanathanTJ/aio-ops/commit/f30a9bcfc3d02602641340144b7cafa9fa8b3941))
* **observe:** M1a metrics foundation and overview dashboard ([#21](https://github.com/viswanathanTJ/aio-ops/issues/21)) ([8ab4dce](https://github.com/viswanathanTJ/aio-ops/commit/8ab4dcebc0695172fb2d41c51ebfd9dee512dd03))
* scaffold contracts for M1–M4 and M0d lanes ([#14](https://github.com/viswanathanTJ/aio-ops/issues/14)) ([7ed896a](https://github.com/viswanathanTJ/aio-ops/commit/7ed896ad0b081b29796aabad991a612cf6e41396))
* **web:** M0d-1 design tokens, motion and mobile shell ([#17](https://github.com/viswanathanTJ/aio-ops/issues/17)) ([3833aa6](https://github.com/viswanathanTJ/aio-ops/commit/3833aa69b3438dbfd39789fa560dc59112291c6e))

## [0.0.2](https://github.com/viswanathanTJ/aio-ops/compare/v0.0.1...v0.0.2) (2026-12-06)


### Bug Fixes

* **cli:** default to /etc/aio-ops/config.toml; README install guide ([#9](https://github.com/viswanathanTJ/aio-ops/issues/9)) ([8b4d08b](https://github.com/viswanathanTJ/aio-ops/commit/8b4d08b36744b68146f93a457696767660876a41))

## 0.0.1 (2026-12-06)


### Features

* M0a skeleton and delivery ([#1](https://github.com/viswanathanTJ/aio-ops/issues/1)) ([9b9ca1c](https://github.com/viswanathanTJ/aio-ops/commit/9b9ca1c96c23a15ec739c791c78dc2bb199e2e4d))
* M0b first-run setup and sign-in ([#6](https://github.com/viswanathanTJ/aio-ops/issues/6)) ([ce0bad4](https://github.com/viswanathanTJ/aio-ops/commit/ce0bad4d4dbca06e8a6813d66a8d87135b234bda))
* M0c users, roles, invites and audit log ([#7](https://github.com/viswanathanTJ/aio-ops/issues/7)) ([59d3df1](https://github.com/viswanathanTJ/aio-ops/commit/59d3df1d1f2e48149998e9317970db5531fd6d88))


### Bug Fixes

* **build:** drop the internal dependency version pin ([#8](https://github.com/viswanathanTJ/aio-ops/issues/8)) ([3f3b391](https://github.com/viswanathanTJ/aio-ops/commit/3f3b391d123ef1aa0d442d4763f9970db75a5ff3))
* **ci:** make release-please work with the virtual workspace ([#4](https://github.com/viswanathanTJ/aio-ops/issues/4)) ([9a98721](https://github.com/viswanathanTJ/aio-ops/commit/9a98721ee31fa980255f62e41392d94e35a989b9))

## Changelog

All notable changes to this project are documented in this file.
It is maintained automatically by release-please.
