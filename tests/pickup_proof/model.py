"""SYNTHETIC model: a loopback Responses API stand-in. No credentials, no network.

It follows a fixed script, so it shows nothing about whether a real model would
act on a wake. The app-server, its turn and its tool dispatch are real.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USAGE = {
    "input_tokens": 0,
    "input_tokens_details": None,
    "output_tokens": 0,
    "output_tokens_details": None,
    "total_tokens": 0,
}


def _call(call_id, name, arguments):
    return {
        "type": "function_call",
        "call_id": call_id,
        "name": name,
        "arguments": json.dumps(arguments),
    }


def _say(text):
    return {
        "type": "message",
        "role": "assistant",
        "id": "msg-proof",
        "content": [{"type": "output_text", "text": text}],
    }


def _text(output):
    if isinstance(output, str):
        return output
    return "".join(part.get("text", "") for part in output)


class Model:
    def __init__(self, mode, wake_text):
        self.mode = mode  # "tool", or "text": claims pickup and calls nothing
        self.wake_text = wake_text
        self.errors = []
        self.requests = 0
        model = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_error(404)

            def do_POST(self):
                try:
                    if not self.path.endswith("/responses"):
                        raise ValueError(f"unexpected path {self.path}")
                    if self.headers.get("Content-Encoding"):
                        raise ValueError("compressed request")
                    if self.headers.get("Authorization"):
                        raise ValueError("a credential reached the synthetic model")
                    size = int(self.headers["Content-Length"])
                    item = model.next_item(json.loads(self.rfile.read(size)))
                except Exception as exc:
                    model.errors.append(f"{type(exc).__name__}: {exc}")
                    self.send_error(400)
                    return
                model.requests += 1
                response = {"id": f"resp-{model.requests}"}
                events = (
                    {"type": "response.created", "response": response},
                    {"type": "response.output_item.done", "item": item},
                    {"type": "response.completed", "response": {**response, "usage": USAGE}},
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                for event in events:
                    self.wfile.write(
                        f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()
                    )

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def next_item(self, body):
        tools = {tool.get("name") for tool in body.get("tools", ())}
        if not {"read_inbox", "pickup_incident"} <= tools:
            raise ValueError("the dynamic tools were not offered to the model")
        if self.wake_text not in json.dumps(body["input"]):
            raise ValueError("the wake text did not reach the model")
        outputs = {
            item["call_id"]: _text(item["output"])
            for item in body["input"]
            if item.get("type") == "function_call_output"
        }
        if self.mode == "text":
            return _say("I have picked up the incident.")
        if "inbox-1" not in outputs:
            return _call("inbox-1", "read_inbox", {})
        if "pickup-1" not in outputs:
            found = json.loads(outputs["inbox-1"])
            return _call(
                "pickup-1",
                "pickup_incident",
                {"incident_id": found["incident_id"], "attempt_id": found["attempt_id"]},
            )
        return _say("Done.")
