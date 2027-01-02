"""The commitment bridge across a Unix socket: one JSON request per connection.

The bridge owns Slack storage and runs under its own uid; the broker never opens
it. Each side checks the other's uid with the kernel. Handoffs stay sealed by the
bridge's own key, which this module never sees.

The receiver's process calls `serve_once`; the broker uses `BridgeLink`. Stdlib
only: nothing here imports the bridge or the router.
"""

import json
import socket
import struct

LIMIT = 4 * 1024 * 1024
TIMEOUT = 10.0
# method -> number of arguments
METHODS = {
    "pending": 0,
    "bind": 1,
    "overdue": 1,
    "bound": 1,
    "send": 1,
    "confirm": 1,
    "failure": 1,
    "returns": 0,
    "content": 1,  # sealed both ways: the text of one bound owner request
}


class BridgeUnavailable(Exception):
    """No answer to rely on. Anything sent may have been acted on."""


class NotQueued(Exception):
    """Nothing was queued and nothing will be posted."""


def _uid(connection):
    data = connection.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
    )
    return struct.unpack("3i", data)[1]


def _line(connection):
    data = b""
    while not data.endswith(b"\n"):
        chunk = connection.recv(65536)
        if not chunk or len(data) + len(chunk) > LIMIT:
            raise ValueError("no complete message")
        data += chunk
    return json.loads(data)


class BridgeLink:
    """The broker's side: the methods CommitmentBroker calls on its bridge."""

    def __init__(self, path, uid, timeout=TIMEOUT, peer_uid=_uid):
        self.path = path
        self.uid = uid
        self.timeout = timeout
        self.peer_uid = peer_uid

    def _call(self, method, *args):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(self.timeout)
            try:
                client.connect(self.path)
                if self.peer_uid(client) != self.uid:
                    raise OSError("the bridge socket is not the bridge's")
            except OSError:  # certainly nothing left
                if method == "send":
                    raise NotQueued("the bridge was not reached") from None
                raise BridgeUnavailable(method) from None
            try:
                request = {"method": method, "args": list(args)}
                client.sendall(json.dumps(request).encode() + b"\n")
                answer = _line(client)
                if answer["ok"] is True:
                    return answer["result"]
                refused = answer["error"]
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                raise BridgeUnavailable(method) from None
        if refused == "not_queued":
            raise NotQueued("refused before queueing")
        raise BridgeUnavailable(method)

    def pending(self):
        return self._call("pending")

    def bind(self, message):
        return self._call("bind", message)

    def overdue(self, message):
        return self._call("overdue", message)

    def bound(self, route):
        return self._call("bound", route) is True

    def send(self, message):
        return self._call("send", message)

    def confirm(self, receipt):
        return self._call("confirm", receipt)

    def failure(self, task):
        return self._call("failure", task)

    def returns(self):
        return [tuple(pair) for pair in self._call("returns")]

    def content(self, message):
        return self._call("content", message)


def serve_once(listener, bridge, broker_uid, not_queued, peer_uid=_uid):
    """The receiver's side. `not_queued` is the bridge's NotQueued.

    A caller that is not the broker is closed unanswered. No error text leaves.
    """
    connection, _ = listener.accept()
    with connection:
        connection.settimeout(TIMEOUT)
        try:
            if peer_uid(connection) != broker_uid:
                return
            try:
                request = _line(connection)
                method, args = request["method"], request["args"]
                if method not in METHODS or len(args) != METHODS[method]:
                    raise ValueError("unknown request")
                answer = {"ok": True, "result": getattr(bridge, method)(*args)}
            except not_queued:
                answer = {"ok": False, "error": "not_queued"}
            except Exception:
                answer = {"ok": False, "error": "refused"}
            connection.sendall(json.dumps(answer).encode() + b"\n")
        except OSError:
            pass  # the broker treats a lost answer as uncertain
