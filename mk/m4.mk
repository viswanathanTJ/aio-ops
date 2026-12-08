# M4 (backup) lane targets. The same commands run in .github/workflows/ci-m4.yml.
.PHONY: m4-check-deps m4-interop

# The server and aio-ops-backup never link the backup engine (contracts g.3).
m4-check-deps:
	scripts/m4-check-engine-deps.sh

# RusticEngine against upstream restic 0.17 (pinned by digest), fs and S3.
m4-interop:
	scripts/m4-interop.sh
