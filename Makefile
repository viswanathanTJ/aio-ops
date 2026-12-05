# Each target runs the same command CI runs.
# Tip: on slow or non-native filesystems, export CARGO_TARGET_DIR=$HOME/.cache/aio-ops/target
CARGO_TARGET_DIR ?= target
export CARGO_TARGET_DIR

.PHONY: fmt lint test web build e2e agent-test budgets docs

fmt:
	cargo fmt --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

web:
	cd web && npm ci && npm run build

build: web
	cargo build --release --locked

e2e:
	cd e2e && npm ci && npx playwright test

agent-test:
	$(MAKE) web
	AIO_OPS_REQUIRE_UI=1 cargo zigbuild --release --target x86_64-unknown-linux-musl -p aio-ops
	docker build -f deploy/test/Dockerfile -t aio-ops-agent-test .
	docker run --rm aio-ops-agent-test

budgets:
	scripts/budgets.sh

docs:
	mdbook build docs/book
