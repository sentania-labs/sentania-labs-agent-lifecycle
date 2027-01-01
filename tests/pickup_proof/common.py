"""Line-delimited JSON between the proof processes. Control pipes carry no identity."""

import errno
import json
import os
import select
import socket
import subprocess
import sys
import time


class Channel:
    def __init__(self, sock):
        self.sock = sock
        self.buffer = b""

    def send(self, message):
        self.sock.sendall(json.dumps(message).encode() + b"\n")

    def has_line(self):
        return b"\n" in self.buffer

    def fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("control pipe closed")
        self.buffer += chunk

    def pop(self):
        line, self.buffer = self.buffer.split(b"\n", 1)
        return json.loads(line)

    def receive(self, timeout=None):
        end = None if timeout is None else time.monotonic() + timeout
        while not self.has_line():
            left = None if end is None else max(0, end - time.monotonic())
            if not select.select([self.sock], [], [], left)[0]:
                raise TimeoutError("control pipe")
            self.fill()
        return self.pop()


def broker_call(path, op, args):
    """One request on the broker socket. The kernel says who we are."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(15)
        sock.connect(path)
        channel = Channel(sock)
        channel.send({"op": op, "args": args})
        return channel.receive(15)


def peek(path):
    """Try to open broker state directly: {"read": ..., "write": ...}."""
    result = {}
    for label, flags in (("read", os.O_RDONLY), ("write", os.O_WRONLY)):
        try:
            os.close(os.open(path, flags))
            result[label] = "OPENED"
        except OSError as exc:
            result[label] = errno.errorcode[exc.errno]
    return result


def _child(function, *args):
    """Run one of the functions above in a subprocess, as a harness tool would."""
    code = (
        "import json,sys,common;"
        "print(json.dumps(getattr(common, sys.argv[1])(*json.loads(sys.argv[2]))))"
    )
    done = subprocess.run(
        [sys.executable, "-B", "-c", code, function, json.dumps(args)],
        env={"PYTHONPATH": os.path.dirname(os.path.abspath(__file__))},
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(done.stdout)


def client_handlers(broker):
    return {
        "op": lambda op, args: broker_call(broker, op, args),
        "peek": peek,
        "child_probe": lambda op, args: _child("broker_call", broker, op, args),
        "child_peek": lambda path: _child("peek", path),
    }


def run_commands(channel, handlers):
    """Serve the service process, one command at a time, until it hangs up."""
    while True:
        try:
            message = channel.receive()
        except ConnectionError:
            return
        try:
            result = handlers[message["cmd"]](**message["args"])
        except Exception as exc:
            channel.send({"error": f"{type(exc).__name__}: {exc}"})
            return  # fail closed: nothing more is done after a failure
        channel.send({"result": result})
