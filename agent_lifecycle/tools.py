"""The agent's native tools, and the durable record of what each call did.

The app-server asks its one client to run them (`item/tool/call`), so the launcher
is the only way in. A call is written down before it runs. One that was never
seen to finish stays `executing` and is never run again.

The request shapes follow codex app-server 0.180.0. `dynamicTools` needs
`experimentalApi`; the field is absent from the stable schema.
"""

import os
import sqlite3

READY_TEXT = "Call the ready tool once, then end your turn."


def _spec(name, description, **properties):
    return {
        "type": "function",
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": list(properties),
            "additionalProperties": False,
        },
    }


SPECS = (
    _spec("ready", "Say that you can take routed work."),
    _spec("inbox", "List your role's open incidents."),
    _spec(
        "pickup",
        "Take one incident listed by inbox.",
        incident_id={"type": "string"},
        attempt_id={"type": "integer"},
    ),
)
NAMES = frozenset(spec["name"] for spec in SPECS)


class CallLedger:
    """In the host's private directory. `process` is {"boot","pid","start"}."""

    def __init__(self, path):
        self.db = sqlite3.connect(path)
        os.chmod(path, 0o600)
        with self.db:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS calls (role TEXT, boot TEXT, pid INTEGER,"
                " start INTEGER, thread TEXT, turn TEXT, call TEXT, tool TEXT,"
                " incident TEXT, attempt INTEGER, status TEXT,"
                " PRIMARY KEY (role, boot, pid, start, thread, call))"
            )
            # Across processes and restarts: one pickup of an incident attempt.
            self.db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS one_pickup ON calls"
                " (role, incident, attempt) WHERE tool='pickup' AND status!='refused'"
            )
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS announcements (role TEXT, boot TEXT,"
                " pid INTEGER, start INTEGER, binding INTEGER, status TEXT,"
                " PRIMARY KEY (role, boot, pid, start, binding))"
            )
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS asks (role TEXT, boot TEXT, pid INTEGER,"
                " start INTEGER, key TEXT, status TEXT,"
                " PRIMARY KEY (role, boot, pid, start, key))"
            )

    def asked(self, role, process, key):
        """None, 'executing' (uncertain) or 'done'."""
        row = self.db.execute(
            "SELECT status FROM asks WHERE role=? AND boot=? AND pid=? AND start=?"
            " AND key=?",
            (*self._process(role, process), key),
        ).fetchone()
        return row and row[0]

    def ask(self, role, process, key, status):
        """As announce, for one named request to this process."""
        row = (*self._process(role, process), key)
        with self.db:
            if status is None:
                self.db.execute(
                    "DELETE FROM asks WHERE role=? AND boot=? AND pid=? AND start=?"
                    " AND key=?",
                    row,
                )
            else:
                self.db.execute(
                    "INSERT OR REPLACE INTO asks VALUES (?,?,?,?,?,?)", (*row, status)
                )

    @staticmethod
    def _process(role, process):
        return (role, process["boot"], process["pid"], process["start"])

    def claim(self, role, process, thread, turn, call, tool, incident, attempt):
        """None if this caller may run it now, else why not."""
        key = self._process(role, process)
        try:
            with self.db:
                self.db.execute(
                    "INSERT INTO calls VALUES (?,?,?,?,?,?,?,?,?,?,'executing')",
                    (*key, thread, turn, call, tool, incident, attempt),
                )
            return None
        except sqlite3.IntegrityError:
            pass
        if self.db.execute(
            "SELECT 1 FROM calls WHERE role=? AND boot=? AND pid=? AND start=?"
            " AND thread=? AND call=?",
            (*key, thread, call),
        ).fetchone():
            return "replayed-call"
        (status,) = self.db.execute(
            "SELECT status FROM calls WHERE role=? AND incident=? AND attempt=?"
            " AND tool='pickup' AND status!='refused'",
            (role, incident, attempt),
        ).fetchone()
        return "already-picked-up" if status == "done" else "uncertain-earlier-call"

    def settle(self, role, process, thread, call, status):
        with self.db:
            self.db.execute(
                "UPDATE calls SET status=? WHERE role=? AND boot=? AND pid=? AND start=?"
                " AND thread=? AND call=? AND status='executing'",
                (status, *self._process(role, process), thread, call),
            )

    def announced(self, role, process, binding):
        """None, 'executing' (uncertain) or 'done'."""
        row = self.db.execute(
            "SELECT status FROM announcements WHERE role=? AND boot=? AND pid=?"
            " AND start=? AND binding=?",
            (*self._process(role, process), binding),
        ).fetchone()
        return row and row[0]

    def announce(self, role, process, binding, status):
        """'executing' before the send, then 'done'; None if nothing was sent."""
        key = (*self._process(role, process), binding)
        with self.db:
            if status is None:
                self.db.execute(
                    "DELETE FROM announcements WHERE role=? AND boot=? AND pid=?"
                    " AND start=? AND binding=?",
                    key,
                )
            else:
                self.db.execute(
                    "INSERT OR REPLACE INTO announcements VALUES (?,?,?,?,?,?)",
                    (*key, status),
                )

    def close(self):
        self.db.close()
