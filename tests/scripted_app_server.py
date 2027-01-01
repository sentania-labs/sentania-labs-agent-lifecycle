"""A stand-in for `codex app-server` over stdio. Not Codex, and no model.

usage: scripted_app_server.py MODE LOG [BROKER_SOCKET]
MODE: done (turns finish), prompt (an approval is left held), partial (a finished
turn, then the first 58 bytes of an approval; SIGUSR2 sends the rest), die (exits
on turn/start). Every line received is appended to LOG. On SIGUSR1 it sends
`ready` to the broker socket as itself and logs the answer.
"""

import json
import os
import signal
import socket
import sys

mode, log_path = sys.argv[1], sys.argv[2]
broker = sys.argv[3] if len(sys.argv) > 3 else None


def log(entry):
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def say(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def ready(*_):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.connect(broker)
        client.sendall(b'{"op": "ready", "args": {}}\n')
        log({"ready": json.loads(client.recv(4096))})


rest = ""


def finish(*_):
    sys.stdout.write(rest)
    sys.stdout.flush()


signal.signal(signal.SIGUSR1, ready)
signal.signal(signal.SIGUSR2, finish)
thread = f"thread-{os.getpid()}"
turns = 0

while True:
    line = sys.stdin.readline()
    if not line:
        break
    message = json.loads(line)
    log({"received": message})
    method, number = message.get("method"), message.get("id")
    if method == "initialize":
        say({"id": number, "result": {"userAgent": "agent_lifecycle/0.180.0 (x)"}})
    elif method == "thread/start":
        say({"id": number, "result": {"thread": {"id": thread}}})
    elif method == "turn/start":
        if mode == "die":
            os._exit(1)
        turns += 1
        turn = {"id": f"turn-{turns}"}
        params = {"threadId": thread, "turn": turn}
        say({"id": number, "result": {"turn": turn}})
        say({"method": "turn/started", "params": params})
        if mode == "prompt":
            say(
                {
                    "id": "approval-1",
                    "method": "item/commandExecution/requestApproval",
                    "params": {"threadId": thread, "turnId": turn["id"]},
                }
            )
        else:
            say({"method": "turn/completed", "params": params})
            if mode == "partial":
                prompt = json.dumps(
                    {
                        "id": "approval-1",
                        "method": "item/commandExecution/requestApproval",
                        "params": {"threadId": thread, "turnId": turn["id"]},
                    }
                ) + "\n"
                rest = prompt[58:]
                sys.stdout.write(prompt[:58])
                sys.stdout.flush()
