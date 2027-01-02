# Isolated pickup proofs

**Disabled baseline.** The private tests use broker operations for inbox and
readiness. A forced process replacement after the durable wake claim once allowed
a turn on the old session; a per-role gate now spans the last check and the send,
and worker readiness expires like a lead's. The corrected gate blocked the forced replacement.

`tests.test_three_uid` runs in the same container and needs no codex. It covers
`agent_lifecycle.launcher` with a scripted app-server; its host is the root
process, not a separate broker uid.

All five opt-in tests passed in a disposable container. The three pickup tests recorded
32 access denials across the three tests. An independent check of /proc after
each suite found zero processes under the three test UIDs, including zombies.
The scripted tool path picked up once. Text alone left the incident open.
A new process reading the wake ledger classified both turn replays as duplicates.

The runs used this lifecycle revision, routing 167f9b9, Codex CLI 0.180.0 and the local
Python 3.12 slim image
`sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76`.
The launcher now enters a shared working directory before dropping privileges
and waits for children to exit before checking for strays.

`tests.test_native_pickup` needs codex and runs the same way. It covers the real
`Launcher` with its native tools, host as root. The scripted provider used the
actual inbox response for pickup. One lead process and thread signaled readiness,
read the inbox and acknowledged the matching attempt. A stale attempt, an
unrelated caller and duplicate pickup before and after restart were refused.
The incident and task setup were synthetic. An independent run injected 12
wrong thread or turn identifiers into tool calls. All were refused.

**Run only in a private, disposable PID namespace**, such as the container below.
Never use `--pid=host`, and never run it as host root, including under
`sudo unshare --net`: that shares the host's processes. Cleanup signals only the
process groups the launcher started, and relies on the namespace's teardown for
anything that left them.

| Proof | Needs codex | Shows |
|---|---|---|
| `BrokerIsolationProof` | no | UID and process separation through the real broker |
| `HarnessTurnProof` | yes | a real app-server turn from wake to pickup |

## Roles

| Role | UID | Does | May open broker state |
|---|---|---|---|
| launcher (test runner) | 0 | builds the tree, starts the three, cleans up | not without `DAC_OVERRIDE` |
| broker (`service.py`) | 64101 | databases 0700, socket, router, wake ledger, checks | yes, only it |
| lead `boss` | 64102 | `launcher.py` holding app-server (turn proof) or `worker.py` (isolation) | no |
| worker `ann` | 64103 | `worker.py`, no model | no |

Override with `PICKUP_PROOF_UIDS=broker,lead,worker`. Each must have no account
and no processes.

## Requirements

- Docker with a local `python:3.12-slim` image (`--pull=never`).
- A private PID namespace (Docker's default). The test refuses one where PID 2 is
  `kthreadd`.
- Capabilities: `SETUID`, `SETGID`, `CHOWN`, `KILL`. Nothing else is needed.
- Loopback only. No mounts, no credentials.
- `/proof` (tmpfs, **exec**): `agent_lifecycle/ routing/ tests/ yaml/ bin/codex`.
- `/tmp`: tmpfs for the working tree.
- `bin/codex`: the native static Linux binary of `codex-cli 0.180.0` for the
  image's architecture. The npm `codex` script needs node, which the image lacks.

## Run

`$STAGE` holds the five `/proof` entries. Source goes in on stdin.

```sh
run_pickup_proof() {
  tar -C "$STAGE" --mode='a+rX,go-w' -c agent_lifecycle routing tests yaml bin |
  docker run --rm -i --init --pull=never \
    --network none \
    --read-only \
    --tmpfs /proof:rw,exec,nosuid,nodev,mode=0755,size=1g \
    --tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=256m \
    --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add KILL \
    --security-opt no-new-privileges \
    --pids-limit 256 \
    -e PYTHONPATH=/proof -e PYTHONDONTWRITEBYTECODE=1 \
    -e PATH=/proof/bin:/usr/local/bin:/usr/bin:/bin \
    -e AGENT_LIFECYCLE_PICKUP_PROOF=1 \
    python:3.12-slim \
    sh -c 'tar -x --no-same-owner -C /proof && cd /proof &&
           exec python3 -B -m unittest -v "$@"' sh "$1"
}

run_pickup_proof tests.test_isolated_pickup.BrokerIsolationProof   # no codex needed
run_pickup_proof tests.test_isolated_pickup.HarnessTurnProof
run_pickup_proof tests.test_three_uid
run_pickup_proof tests.test_native_pickup
run_pickup_proof tests.test_broker_feed     # no codex needed
```

`tests.test_broker_feed` runs `agent_lifecycle.runtime` as uid 64101 with no
capability, refuses it as root, and reads its metrics as uid 64103 in a
dedicated group while uid 64102 is denied. Its fixtures live under `/proof`.

For the isolation proof alone, leave `bin` out of the `tar` list.

Without the opt-in variable both skip. With it, a missing prerequisite fails with
`BLOCKED:`. A failed run prints the end of the lead's log.

## What the tests verify

Both:

- Lead, worker and a subprocess of each get `EACCES` reading or writing the
  broker databases, checked to exist.
- The worker, a lead subprocess and a wrong attempt cannot pick up.
- The bound lead signals `ready` and reads `inbox` over the broker socket. The
  worker and a lead subprocess cannot read it, and a worker subprocess cannot
  signal `ready`.
- The inbox lists the open incident and drops it only after pickup.
- Nothing under the three UIDs outlives a 15 second graceful shutdown.
- Pickup is the router's durable record, from the bound lead process.

Isolation only: pickup works after the broker state is reopened and survives
another reopen. No wake and no turn happen.

Turn only:

- A real `codex app-server` over private stdio, one ephemeral thread.
- The incident wake goes through broker, router and inbox to
  `CodexAppServerWake`, which starts exactly one turn on the resting thread.
- Draft, held prompt, stale generation and swapped thread start no turn.
- The wake ledger deduplicates in a new process and after a reopen.
- Pickup follows an `item/tool/call` matching that thread and turn. `sent` and
  model text (second test) leave it unpicked.

## Synthetic

| Piece | Stand-in |
|---|---|
| model | fixed script on loopback; no credentials |
| blocked worker, incident | worker process with no model; incident fed to `Supervisor._sync_routing` |
| root grant, lead binding, token | made by the broker role |
| draft, pending prompt | launcher flags; app-server has no draft, and no real prompt is raised |
| restart | broker objects and databases reopened, plus a new-process ledger read. The broker process itself does not restart |

## Missing primitives

- **Atomic wake guard.** `turn/start` has no precondition. `atomic_guard=True` is
  true only because this launcher serializes all client input. It does not carry
  over to a shared daemon, an attached TUI or an inherited session.
- **Conversation attestation.** The broker authenticates the launcher process.
  That a call came from this thread and turn rests on the launcher's own check.

`CodexAppServerWake` therefore stays a disabled candidate. A pass does not enable it.

## Version-specific behavior

Recheck these behaviors when upgrading the app-server.

- `thread/start` accepts `dynamicTools` with `experimentalApi`. The test exercises the running server directly.
- `thread/read` and `thread/loaded/list` work for an ephemeral thread, and the
  latter answers `{"data": [ids]}`.
- A custom provider with `requires_openai_auth = false` needs no login, sends no
  `Authorization` header and no compressed body, and accepts these SSE events.
- The model is offered dynamic tools as plain functions under their own names.
- The app-server starts on a read-only root with no capabilities.

## Other limits

- The routing copy is whatever is staged. It must have `lead_ready` and
  `lead_incidents`, which 32aaec8 does not; the revision is not enforced.
- `yaml` is staged but nothing in these proofs imports it.
- Nothing here exercises Herdr Core, `Manager`, a real model, approvals or
  `turn/steer`.
