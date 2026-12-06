#!/usr/bin/env python3
"""A stand-in agent that speaks another protocol version.

Binds the Unix socket given as the only argument, sets it to 0660
root:aio-ops (as the real agent does) and answers every frame it receives
with a Hello whose protocol is 99, so the server reports the agent as a
version mismatch. Frames are a 4-byte big-endian length plus a JSON body.
Test aid for deploy/test/agent-root.sh; run as root inside the test container.
"""

import os
import shutil
import socketserver
import struct
import sys

FAKE_HELLO = b'{"protocol":99,"version":"0.0.0-fake"}'


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            header = read_exact(self.request, 4)
            if header is None:
                return
            (length,) = struct.unpack(">I", header)
            if length > 1 << 20 or read_exact(self.request, length) is None:
                return
            self.request.sendall(struct.pack(">I", len(FAKE_HELLO)) + FAKE_HELLO)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: fake-agent.py SOCKET_PATH")
    path = sys.argv[1]
    if os.path.exists(path):
        os.unlink(path)
    with Server(path, Handler) as server:
        shutil.chown(path, user="root", group="aio-ops")
        os.chmod(path, 0o660)
        server.serve_forever()


if __name__ == "__main__":
    main()
