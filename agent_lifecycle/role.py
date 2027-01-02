"""A fixed role service: `python3 -ISB role.py SOCKET PROGRAM [ARG...]`.

systemd runs a root-owned copy of this one file as the role's own user. It
imports only the standard library, never this package or the broker's tree. It
connects to the broker and then becomes the app-server with that connection as
its stdio. `exec` keeps the pid, so the process the kernel reported at connect is
the one that answers.

The unit file fixes every argument. It sends nothing itself, takes nothing from
the broker and connects once: when the server ends, so does the service.
"""

import os
import socket
import sys
import time

WAIT = 30.0  # the broker unit may be started but not yet listening


def connect(path, wait=WAIT):
    end = time.monotonic() + wait
    while True:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(path)
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            if time.monotonic() >= end:
                raise
            time.sleep(0.2)


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) < 2 or not all(os.path.isabs(a) for a in arguments[:2]):
        print("usage: role SOCKET /absolute/program [ARG...]", file=sys.stderr)
        return 2
    path, program = arguments[0], arguments[1:]
    sock = connect(path)
    os.dup2(sock.fileno(), 0)
    os.dup2(sock.fileno(), 1)
    environment = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    os.execve(program[0], program, environment)


if __name__ == "__main__":
    sys.exit(main())
