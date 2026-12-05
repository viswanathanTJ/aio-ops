# Each target runs the same command CI runs.
# Tip: on slow or non-native filesystems, export CARGO_TARGET_DIR=$HOME/.cache/v2k-ops/target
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
	docker build -f docker/agent-test.Dockerfile -t aio-ops-agent-test .
	docker run --rm aio-ops-agent-test

budgets:
	scripts/check-budgets.sh

docs:
	mdbook build docs/book
