# M4 (backup) lane targets. The same commands run in .github/workflows/ci-m4.yml.
.PHONY: m4-check-deps m4-interop m4-backup-test

# The server and aio-ops-backup never link the backup engine (contracts g.3).
m4-check-deps:
	scripts/m4-check-engine-deps.sh

# RusticEngine against upstream restic 0.17 (pinned by digest), fs and S3.
m4-interop:
	scripts/m4-interop.sh

# The sandbox container test: install hooks, the worker unit and its sandbox,
# the self backup to local + SFTP + WebDAV and recovery, in an Ubuntu 24.04
# container with systemd as PID 1 (deploy/test/m4/).
m4-backup-test:
	scripts/m4-backup-test.sh
