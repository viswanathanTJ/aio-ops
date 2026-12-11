# M1 lane targets (included by the root Makefile).
.PHONY: m1-agent-test m1-check

# The root-agent container test; agent-test runs deploy/test/agent-root.sh,
# which carries the M1 DiskUsage round trip.
m1-agent-test: agent-test

# Fast lane check: the metrics store tests (size math included) and the
# observe UI unit tests (components, overview, metrics page).
m1-check:
	cargo test --locked -p aio-ops-metrics
	cd web && npx vitest run src/lib/observe 'src/routes/(app)/Dashboard.test.ts'
