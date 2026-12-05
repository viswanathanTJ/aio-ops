# Each target runs the same command CI runs.
# Tip: on slow or non-native filesystems, export CARGO_TARGET_DIR=$HOME/.cache/v2k-ops/target
CARGO_TARGET_DIR ?= target
export CARGO_TARGET_DIR

.PHONY: fmt lint test web build e2e agent-test budgets docs sqlx-prepare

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

e2e: web
	AIO_OPS_REQUIRE_UI=1 cargo build -p aio-ops
	npm --prefix e2e ci
	npx --prefix e2e playwright install chromium
	npm --prefix e2e test

agent-test:
	$(MAKE) web
	AIO_OPS_REQUIRE_UI=1 cargo zigbuild --release --target x86_64-unknown-linux-musl -p aio-ops
	docker build -f deploy/test/Dockerfile -t aio-ops-agent-test .
	docker run --rm aio-ops-agent-test

budgets:
	scripts/budgets.sh

docs:
	mdbook build docs/book

# Regenerates the committed .sqlx/ offline query data from the migrations.
sqlx-prepare:
	@db=$$(mktemp --suffix=.db) && \
	export DATABASE_URL="sqlite://$$db" && \
	sqlx migrate run --source crates/db/migrations && \
	cargo sqlx prepare --workspace; \
	status=$$?; rm -f "$$db" "$$db-wal" "$$db-shm"; exit $$status
