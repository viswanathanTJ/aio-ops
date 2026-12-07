# Owned by M3 (contracts §h). Other lanes: do not edit.
# M3 lane targets, included by the root Makefile.

.PHONY: m3-fuzz

# Fuzzes the `.env` codec for 60 s (needs a nightly toolchain, cargo-fuzz and
# a C++ compiler for libFuzzer: `rustup toolchain install nightly --profile
# minimal`, `cargo install cargo-fuzz --locked`). New inputs go to the
# gitignored fuzz/corpus/dotenv; the committed seeds and dictionary are read.
# Builds in fuzz/target.
m3-fuzz:
	cd fuzz && mkdir -p corpus/dotenv && CARGO_TARGET_DIR=target cargo +nightly fuzz run dotenv corpus/dotenv seeds/dotenv -- -dict=dotenv.dict -max_len=262144 -rss_limit_mb=512 -max_total_time=60
