# M4 sandbox container test image (deploy/test/m4/run.sh): Ubuntu 24.04 with
# systemd as PID 1, an SFTP server (openssh-server) and a WebDAV server
# (apache2 with mod_dav), both from the Ubuntu archive. Build context is the
# scratch dir filled by scripts/m4-backup-test.sh: the musl aio-ops built
# with the m4-sandbox-test feature, the two test examples and deploy/.
FROM docker.io/library/ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus ca-certificates procps util-linux python3-minimal \
      sqlite3 openssh-server openssh-client apache2 apache2-utils curl \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/ssh/ssh_host_*key* \
 && a2enmod -q dav dav_fs auth_basic >/dev/null
# run.sh starts them after it has made their keys and config.
RUN systemctl disable apache2.service ssh.service ssh.socket 2>/dev/null; true
# The binary lives outside /usr/local/bin so the test proves install.sh places it.
COPY aio-ops /opt/aio-ops-test/bin/aio-ops
COPY m4-agent-probe m4-seed-destinations /opt/aio-ops-test/bin/
COPY deploy/ /opt/aio-ops-test/deploy/
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
