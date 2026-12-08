# Owned by M3 (contracts §h). Other lanes: do not edit.
# Disposable systemd (PID 1) image for the vault install test. Build context
# is filled by `make m3-container-test` with the prebuilt musl binary, a copy
# of deploy/ and run.sh. Spec §18.3 targets Ubuntu 24.04; BASE=debian:12-slim
# runs the same test on systemd 252.
ARG BASE=ubuntu:24.04
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv curl ca-certificates sqlite3 \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask getty.target console-getty.service systemd-logind.service systemd-udevd.service systemd-networkd-wait-online.service
# The binary lives outside /usr/local/bin so the test can prove install.sh places it.
COPY aio-ops /opt/aio-ops-test/bin/aio-ops
COPY deploy/ /opt/aio-ops-test/deploy/
WORKDIR /opt/aio-ops-test
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
