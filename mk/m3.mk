# Owned by M3 (contracts §h). Other lanes: do not edit.
# M3 lane targets, included by the root Makefile.

.PHONY: m3-fuzz

# Fuzzes the `.env` codec for 60 s (needs a nightly toolchain and cargo-fuzz:
# `rustup toolchain install nightly --profile minimal`,
# `cargo install cargo-fuzz --locked`). Builds in fuzz/target.
m3-fuzz:
	cd fuzz && CARGO_TARGET_DIR=target cargo +nightly fuzz run dotenv -- -max_total_time=60
