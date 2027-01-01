"""Waking a recipient without guessing. Work is durable before any wake.

hc 0.1.23 cannot fence terminal.send, so nothing here uses it. With no waker,
work stays in the inbox and one escalation says the wake is unsupported.

CodexAppServerWake is a CANDIDATE, off by default and exercised only against
fixtures. The client it expects has not been checked against a real app server:

    version() -> str
    atomic_guard = True
    thread_state(thread_id) -> {"threadId","generation","exclusive",
                                "activeTurnId","pendingPrompt","draft"}
    turn_start(thread_id, text, guard)
    turn_steer(thread_id, expected_turn_id, text, guard)
    raise Refused only when nothing was or will be executed

`atomic_guard` promises that, in one step with dispatch, the client raises
Refused unless every field of `guard` still holds. Reading thread_state first
is not that. The app-server turn/start has no such precondition that we know
of, so a real client does not qualify and every wake is unsupported.

`eligible(key, recipient)` says the announced work is still waiting. Without
it nothing is sent.
"""

import sqlite3

TEXT = "Routed work is waiting in your inbox."
WOKEN = ("sent", "duplicate")


class Refused(Exception):
    pass


class CodexAppServerWake:
    def __init__(self, client, path, pinned_version, enabled=False, eligible=None):
        self.eligible = eligible
        self.client = client
        self.pinned_version = pinned_version
        self.enabled = enabled is True
        self.sessions = {}
        self.db = sqlite3.connect(path)
        with self.db:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS wakes (key TEXT PRIMARY KEY, recipient TEXT,"
                " thread TEXT, generation TEXT, status TEXT)"
            )

    def bind(self, recipient, thread_id, generation):
        """Host only. One thread belongs to one recipient."""
        if any(
            other != recipient and session[0] == thread_id
            for other, session in self.sessions.items()
        ):
            raise ValueError("thread already bound")
        self.sessions[recipient] = (thread_id, generation)

    def wake(self, key, recipient, generation):
        """sent, duplicate, deferred, stale, obsolete, unsupported or uncertain."""
        row = self._row(key)
        session = self.sessions.get(recipient)
        if row:
            if (row[0], row[2]) != (recipient, repr(generation)) or (
                session and row[1] != session[0]
            ):
                return "stale"
            if row[3] != "pending":  # never run a turn twice
                return {"sent": "duplicate", "obsolete": "obsolete"}.get(
                    row[3], "uncertain"
                )
        if (
            not self.enabled
            or not session
            or self.eligible is None
            or getattr(self.client, "atomic_guard", False) is not True
        ):
            return "unsupported"
        thread, bound = session
        if generation is None or generation != bound:
            return "stale"
        try:
            if self.client.version() != self.pinned_version:
                return "unsupported"
            state = self.client.thread_state(thread)
            if state["threadId"] != thread or state["generation"] != generation:
                return "stale"
            if state["exclusive"] is not True:
                return "unsupported"
            turn = state["activeTurnId"]
            clear = state["pendingPrompt"] is False and state["draft"] is False
        except Exception:
            clear, turn = False, None
        if self.sessions.get(recipient) != session:  # rebound while we looked
            return "stale"
        identity = (recipient, thread, repr(generation))
        try:
            waiting = self.eligible(key, recipient)
        except Exception:
            waiting = None  # unknown: keep it, send nothing
        if waiting is False:
            self._retire(key, identity)
            return "obsolete"
        if waiting is not True:
            clear = False
        if not clear:
            self._defer(key, identity)
            return self._standing(key, identity)
        # Durable and exclusive first: one caller, once, even after a crash.
        if not self._claim(key, identity):
            return self._standing(key, identity)
        guard = {
            "threadId": thread,
            "generation": generation,
            "exclusive": True,
            "activeTurnId": turn,
            "pendingPrompt": False,
            "draft": False,
        }
        try:
            if turn is None:
                self.client.turn_start(thread, TEXT, guard)
            else:
                self.client.turn_steer(thread, turn, TEXT, guard)
        except Refused:
            self._settle(key, identity, "pending")
            return "deferred"
        except Exception:
            return "uncertain"
        self._settle(key, identity, "sent")
        return "sent"

    def recheck(self):
        """Retry only wakes that certainly did not run."""
        rows = self.db.execute(
            "SELECT key, recipient FROM wakes WHERE status='pending' ORDER BY key"
        ).fetchall()
        results = {}
        for key, recipient in rows:
            session = self.sessions.get(recipient)
            results[key] = self.wake(key, recipient, session and session[1])
        return results

    # A row's identity (recipient, thread, generation) is written once. Only its
    # status moves, and each move is conditional on what it moves from.

    def _row(self, key):
        return self.db.execute(
            "SELECT recipient, thread, generation, status FROM wakes WHERE key=?",
            (key,),
        ).fetchone()

    def _defer(self, key, identity):
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO wakes VALUES (?,?,?,?,'pending')",
                (key, *identity),
            )

    def _retire(self, key, identity):
        """The work no longer waits. Only a wake that never ran is retired."""
        with self.db:
            self.db.execute(
                "UPDATE wakes SET status='obsolete' WHERE key=? AND recipient=?"
                " AND thread=? AND generation=? AND status='pending'",
                (key, *identity),
            )

    def _claim(self, key, identity):
        """True for exactly one caller: a new row, or this identity's pending one."""
        with self.db:
            if self.db.execute(
                "INSERT OR IGNORE INTO wakes VALUES (?,?,?,?,'uncertain')",
                (key, *identity),
            ).rowcount:
                return True
            return (
                self.db.execute(
                    "UPDATE wakes SET status='uncertain' WHERE key=? AND recipient=?"
                    " AND thread=? AND generation=? AND status='pending'",
                    (key, *identity),
                ).rowcount
                == 1
            )

    def _settle(self, key, identity, status):
        """Only the holder of the claim calls this."""
        with self.db:
            self.db.execute(
                "UPDATE wakes SET status=? WHERE key=? AND recipient=?"
                " AND thread=? AND generation=? AND status='uncertain'",
                (status, key, *identity),
            )

    def _standing(self, key, identity):
        """The answer for a caller that did not get to send."""
        row = self._row(key)
        if row[:3] != identity:
            return "stale"
        return {"pending": "deferred", "sent": "duplicate"}.get(row[3], "uncertain")

    def close(self):
        self.db.close()


class WakingTransport:
    """Deliver to the durable inbox, then try one safe wake."""

    def __init__(self, inbox, identity, router, registrar, waker=None):
        self.inbox = inbox
        self.identity = identity
        self.router = router
        self.registrar = registrar
        self.waker = waker

    def send(self, recipient, envelope):
        self.inbox.send(recipient, envelope)  # its refusals pass through
        outcome = "unsupported"
        if self.waker:
            try:
                outcome = self.waker.wake(
                    envelope["message_key"],
                    recipient,
                    self.identity.current(recipient),
                )
            except Exception:
                outcome = "uncertain"
        # Only assignments: escalating an unwoken escalation would never end.
        if outcome not in WOKEN and envelope.get("type") == "assignment":
            self.router.owed_wake(
                envelope["task"], envelope["attempt"], registrar=self.registrar
            )
