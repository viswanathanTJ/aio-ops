# Disposable root-agent test image. Build context is deploy/test/.ctx/, filled
# by `make agent-test` with the prebuilt musl binary and a copy of deploy/.
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd curl ca-certificates procps python3-minimal \
 && rm -rf /var/lib/apt/lists/*
# The binary lives outside /usr/local/bin so install-test.sh can prove install.sh places it.
COPY aio-ops /opt/aio-ops-test/bin/aio-ops
COPY deploy/ /opt/aio-ops-test/deploy/
WORKDIR /opt/aio-ops-test
# Default runs the agent test; install-test.sh runs in its own fresh container.
CMD ["bash", "deploy/test/agent-root.sh"]
