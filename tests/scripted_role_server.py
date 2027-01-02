"""A stand-in role app-server for --run. Not Codex, and no model.

usage: scripted_role_server.py MODE LOG [WORKER]
It reads each turn's text and makes the tool calls a well behaved agent would.
MODE: ok; prompt (an approval is left held and nothing else happens); ignore-root
(the turn asking for a root ends without a call); no-ack (a worker ignores its
wake); stuck (a worker is woken, then holds an approval); echo (a woken worker
passes the owner's words to every tool that takes a string); early (inbox right
after ready). Every line received and every tool answer is appended to LOG. Standard library only.
"""

import json
import os
import re
import sys

mode, log_path = sys.argv[1], sys.argv[2]
worker = sys.argv[3] if len(sys.argv) > 3 else None
thread = None
requests = 0


def log(entry):
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def say(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def script(text):
    """Yields (tool, arguments) and is sent each answer."""
    number = re.search(r"task(?:_id)? (\d+)", text)
    number = number and int(number.group(1))
    if text.startswith("Call the ready tool"):
        yield "ready", {}
        if mode == "early":  # asks for work in the same turn, released or not
            yield "inbox", {}
    elif "record_root" in text and mode != "ignore-root":
        request = re.search(r"request_id ([A-Za-z0-9._-]+?),", text).group(1)
        task = (yield "record_root", {"request_id": request})["result"]
        task = (
            yield "authorize",
            {"task_id": task["task_id"], "revision": task["revision"]},
        )["result"]
        yield "content", {"task_id": task["task_id"]}
        yield "assign", {
            "task_id": task["task_id"],
            "revision": task["revision"],
            "assignee": worker,
        }
    elif text.startswith("A stalled lead") and mode != "no-ack":
        found = yield "inbox", {}
        for incident in found["result"]["incidents"]:
            if incident["incident_id"] in text:
                yield "pickup", {
                    "incident_id": incident["incident_id"],
                    "attempt_id": incident["attempt_id"],
                }
    elif text.startswith("Routed work") and worker is not None:
        found = yield "inbox", {}
        for incident in found["result"]["incidents"]:
            if incident["pickable"]:
                yield "pickup", {
                    "incident_id": incident["incident_id"],
                    "attempt_id": incident["attempt_id"],
                }
    elif text.startswith("Routed work") and mode != "no-ack":
        found = yield "work", {}
        for task in found.get("result", {}).get("assignments", ()):
            asked = (yield "content", {"task_id": task["task_id"]}).get("result")
            ack = {
                "task_id": task["task_id"],
                "attempt_id": task["attempt_id"],
                "revision": task["revision"],
                "kind": "ack",
                "evidence": "",
            }
            if mode == "echo":
                words = asked["text"]
                yield "pickup", {"incident_id": words, "attempt_id": 1}
                yield "report", {**ack, "evidence": words}
                yield "request_review", {"task_id": task["task_id"], "status": words}
                continue
            yield "report", ack
            yield "request_review", {
                "task_id": task["task_id"],
                "status": "completed",
            }
    elif "reports it done" in text:
        yield "request_review", {"task_id": number, "status": "completed"}
    elif "is approved" in text:
        found = (yield "review", {"task_id": number})["result"]
        if "report complete" in text:
            task = (yield "inspect", {"task_id": number})["result"]
            yield "report", {
                "task_id": number,
                "attempt_id": task["attempt_id"],
                "revision": found["revision"],
                "kind": "complete",
                "evidence": found["evidence"],
            }
            yield "ready", {}
        else:
            yield "close", {
                "task_id": number,
                "revision": found["revision"],
                "evidence": found["evidence"],
            }


def call(turn, tool, arguments):
    global requests
    requests += 1
    say(
        {
            "id": f"tool-{requests}",
            "method": "item/tool/call",
            "params": {
                "threadId": thread,
                "turnId": turn["turn"]["id"],
                "callId": f"call-{requests}",
                "tool": tool,
                "arguments": arguments,
            },
        }
    )


def approval(turn):
    say(
        {
            "id": "approval-1",
            "method": "item/commandExecution/requestApproval",
            "params": {"threadId": thread, "turnId": turn["turn"]["id"]},
        }
    )


turns = 0
running = None  # (turn params, generator)
while True:
    line = sys.stdin.readline()
    if not line:
        break
    message = json.loads(line)
    log({"received": message})
    method, number = message.get("method"), message.get("id")
    if method is None and running:
        answer = json.loads(message["result"]["contentItems"][0]["text"])
        log({"answer": answer})
        turn, steps = running
        try:
            call(turn, *steps.send(answer))
        except (StopIteration, KeyError):  # a refusal ends the script
            running = None
            say({"method": "turn/completed", "params": turn})
    elif method == "initialize":
        say({"id": number, "result": {"userAgent": "agent_lifecycle/0.180.0 (x)"}})
    elif method == "thread/start":
        thread = f"thread-{os.getpid()}"
        say({"id": number, "result": {"thread": {"id": thread}}})
    elif method == "turn/start":
        turns += 1
        turn = {"threadId": thread, "turn": {"id": f"turn-{turns}"}}
        say({"id": number, "result": {"turn": turn["turn"]}})
        say({"method": "turn/started", "params": turn})
        text = message["params"]["input"][0]["text"]
        if mode == "prompt" or (mode == "stuck" and text.startswith("Routed work")):
            approval(turn)
            continue
        steps = script(text)
        try:
            first = next(steps)
        except StopIteration:
            say({"method": "turn/completed", "params": turn})
        else:
            running = (turn, steps)
            call(turn, *first)
