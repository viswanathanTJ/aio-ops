#!/usr/bin/env python3
"""A stand-in agent that speaks another protocol version.

Binds the Unix socket given as the only argument, sets it to 0660
root:aio-ops (as the real agent does) and answers every frame it receives
with a Hello whose protocol is 99, so the server reports the agent as a
version mismatch. Frames are a 4-byte big-endian length plus a JSON body.
Test aid for deploy/test/agent-root.sh; run as root inside the test container.
"""

import grp
import os
import socket
import struct
import sys
import threading

# Only modules that python3-minimal ships: no shutil, no socketserver.
FAKE_HELLO = b'{"protocol":99,"version":"0.0.0-fake"}'


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def serve(conn):
    with conn:
        while True:
            header = read_exact(conn, 4)
            if header is None:
                return
            (length,) = struct.unpack(">I", header)
            if length > 1 << 20 or read_exact(conn, length) is None:
                return
            conn.sendall(struct.pack(">I", len(FAKE_HELLO)) + FAKE_HELLO)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: fake-agent.py SOCKET_PATH")
    path = sys.argv[1]
    # Bind under a temporary name, fix ownership and mode, then rename into
    # place: the server must never see the socket root-owned and unreadable
    # (it would report "down" until the next 5 s keepalive).
    tmp = path + ".new"
    for stale in (path, tmp):
        if os.path.lexists(stale):
            os.unlink(stale)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(tmp)
    os.chown(tmp, 0, grp.getgrnam("aio-ops").gr_gid)
    os.chmod(tmp, 0o660)
    server.listen(8)
    os.rename(tmp, path)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
