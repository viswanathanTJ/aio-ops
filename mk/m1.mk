# M1 lane targets (included by the root Makefile).
.PHONY: m1-agent-test

# The root-agent container test; agent-test runs deploy/test/agent-root.sh,
# which carries the M1 DiskUsage round trip.
m1-agent-test: agent-test
