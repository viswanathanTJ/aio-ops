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

# The vault install test in a disposable container with systemd as PID 1
# (deploy/test/m3/): install.sh's credential and drop-in, the server reading
# the key through $CREDENTIALS_DIRECTORY, `aio-ops vault init|status|recover`.
# Builds the musl binary like agent-test (cargo-zigbuild; the UI is not
# needed). M3_ENGINE picks podman when present (CI sets M3_ENGINE=docker).
# Rootless podman boots systemd with --systemd=always but cannot give a
# service both RestrictAddressFamilies= and credentials, so run.sh clears
# that one line through a /run override (M3_RELAX_AF=1). Docker (CI) runs the
# shipped unit unchanged in a privileged container with the host cgroup
# namespace; its mounts start private, so run.sh makes / rshared as systemd
# does at boot on a real host (credential mounts need propagation).
# M3_BASE=debian:12-slim runs it on systemd 252.
M3_ENGINE ?= $(shell command -v podman >/dev/null 2>&1 && echo podman || echo docker)
M3_BASE ?= ubuntu:24.04
ifeq ($(M3_ENGINE),podman)
M3_RUN_FLAGS ?= --systemd=always
M3_EXEC_ENV ?= -e M3_RELAX_AF=1
else
M3_RUN_FLAGS ?= --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock --tmpfs /tmp
M3_EXEC_ENV ?=
endif
M3_IMAGE ?= aio-ops-m3-test
M3_CTX := $(CARGO_TARGET_DIR)/m3-container-ctx

.PHONY: m3-container-test
m3-container-test:
	cargo zigbuild --locked --release --target x86_64-unknown-linux-musl -p aio-ops
	rm -rf $(M3_CTX) && mkdir -p $(M3_CTX)/deploy/test/m3
	cp $(CARGO_TARGET_DIR)/x86_64-unknown-linux-musl/release/aio-ops $(M3_CTX)/aio-ops
	cp -r deploy/systemd deploy/config.example.toml deploy/install.sh $(M3_CTX)/deploy/
	cp deploy/test/m3/run.sh $(M3_CTX)/deploy/test/m3/
	$(M3_ENGINE) build --build-arg BASE=$(M3_BASE) -f deploy/test/m3/Dockerfile -t $(M3_IMAGE) $(M3_CTX)
	cid=$$($(M3_ENGINE) run -d $(M3_RUN_FLAGS) $(M3_IMAGE)) || exit 1; \
	rc=0; $(M3_ENGINE) exec $(M3_EXEC_ENV) $$cid bash /opt/aio-ops-test/deploy/test/m3/run.sh || rc=$$?; \
	$(M3_ENGINE) rm -f $$cid >/dev/null; exit $$rc
