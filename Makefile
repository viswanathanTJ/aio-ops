# Each target runs the same command CI runs.
# Tip: on slow or non-native filesystems, export CARGO_TARGET_DIR=$HOME/.cache/aio-ops/target
CARGO_TARGET_DIR ?= target
export CARGO_TARGET_DIR

.PHONY: fmt lint test web build e2e agent-test budgets sqlx-prepare

fmt:
	cargo fmt --check

lint:
	cargo clippy --locked --workspace --all-targets -- -D warnings

test:
	cargo test --locked --workspace

web:
	cd web && npm ci && npm run build

build: web
	AIO_OPS_REQUIRE_UI=1 cargo build --release --locked -p aio-ops

e2e: web
	AIO_OPS_REQUIRE_UI=1 cargo build --locked -p aio-ops --features e2e-test-hooks
	cargo build --locked -p aio-ops-test-support --bin aio-ops-fake-agent
	npm --prefix e2e ci
	npm --prefix e2e run install:browser
	npm --prefix e2e test

# Builds the musl binary, then runs the root-agent and install tests in a
# disposable container (never on this host).
AGENT_CTX := deploy/test/.ctx
agent-test:
	$(MAKE) web
	AIO_OPS_REQUIRE_UI=1 cargo zigbuild --locked --release --target x86_64-unknown-linux-musl -p aio-ops
	rm -rf $(AGENT_CTX) && mkdir -p $(AGENT_CTX)/deploy
	cp $(CARGO_TARGET_DIR)/x86_64-unknown-linux-musl/release/aio-ops $(AGENT_CTX)/aio-ops
	mkdir -p $(AGENT_CTX)/deploy/test
	cp -r deploy/systemd deploy/config.example.toml deploy/install.sh $(AGENT_CTX)/deploy/
	cp deploy/test/*.sh deploy/test/fake-agent.py $(AGENT_CTX)/deploy/test/
	docker build -f deploy/test/Dockerfile -t aio-ops-agent-test $(AGENT_CTX)
	docker run --rm aio-ops-agent-test bash deploy/test/agent-root.sh
	docker run --rm aio-ops-agent-test bash deploy/test/install-test.sh

budgets: web
	scripts/budgets.sh

# Regenerates the committed .sqlx/ offline query data from the migrations.
sqlx-prepare:
	@db=$$(mktemp --suffix=.db) && \
	export DATABASE_URL="sqlite://$$db" && \
	sqlx migrate run --source crates/db/migrations && \
	cargo sqlx prepare --workspace; \
	status=$$?; rm -f "$$db" "$$db-wal" "$$db-shm"; exit $$status

# Lane targets (prefixed with the lane name) live in mk/<lane>.mk.
-include mk/*.mk
