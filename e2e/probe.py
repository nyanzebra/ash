#!/usr/bin/env python3
"""Network probe, run *inside* an ASH session by the e2e tests.

probe.py connect HOST PORT [TIMEOUT]   prints "open" (exit 0) or "blocked: ..." (exit 1)
probe.py listen PORT SECONDS           prints "accepted IP:PORT" for every connection
"""

import socket
import sys
import time


def connect(host: str, port: int, timeout: float) -> int:
    try:
        socket.create_connection((host, port), timeout).close()
    except OSError as err:
        print(f"blocked: {err}")
        return 1
    print("open")
    return 0


def listen(port: int, seconds: float) -> int:
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    print("listening", flush=True)
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        srv.settimeout(left)
        try:
            conn, peer = srv.accept()
        except OSError:
            break
        print(f"accepted {peer[0]}:{peer[1]}", flush=True)
        conn.close()
    return 0


def main() -> int:
    match sys.argv[1:]:
        case ["connect", host, port, *rest]:
            return connect(host, int(port), float(rest[0]) if rest else 3.0)
        case ["listen", port, seconds]:
            return listen(int(port), float(seconds))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
