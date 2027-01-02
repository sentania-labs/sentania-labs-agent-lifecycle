# `runtime --run`: service contract and inventory

Not activated, and not yet run against real Codex, real systemd or separate uids.

## What it does

The unprivileged broker serves fixed role units. It starts, signals and replaces
no process and holds no capability. It never touches a Herdr terminal. `--check`
and `--shadow` are unchanged.

## Units and argv

| Unit | User | Argv |
|---|---|---|
| `agent-broker-run.service` | `agent-broker` | `/usr/bin/flock --shared --nonblock --no-fork /opt/agent-pairs/.lock /usr/bin/python3 -B -s -m agent_lifecycle.runtime --run --manifest /etc/agent-lifecycle/runtime.json --run-manifest /etc/agent-lifecycle/run.json` |
| `agent-role@<role>.service` | `agent-role-<role>` | `/usr/bin/python3 -ISB /opt/agent-role/role.py /run/agent-broker-roles/roles.sock /usr/local/bin/codex app-server` |
| `agent-evidence-issuer.service` | root | `/usr/bin/python3 -B -s -m agent_lifecycle.issuer --manifest /etc/agent-lifecycle/runtime.json --run-manifest /etc/agent-lifecycle/run.json serve` |

- The issuer imports from a root-owned copy of the package. It is the only
  service here that runs as root; the broker gains nothing.
- `role.py` is a root-owned copy of `agent_lifecycle/role.py` from the verified
  release. It imports only the standard library.
- A role instance starts only if `/etc/agent-lifecycle/roles/<role>.enabled`
  exists. `<role>` must equal the manifest's role name.
- `codex` must be the native binary.
- The broker unit imports from `/opt/agent-broker-private/current`, which must
  hold the broker side of the inventory below.
- Both units are `Restart=no` and have no `[Install]` section.
- Do not run the shadow unit beside the run unit. The database lock refuses the
  second one.

## Accounts and paths (operator provisions)

| Path | Owner, mode | Use |
|---|---|---|
| `/etc/agent-lifecycle/runtime.json` | root, 0644 | as for shadow; `roles` must list **every** lead and worker |
| `/etc/agent-lifecycle/run.json` | root, 0644 | below |
| `/var/lib/agent-broker/state` | `agent-broker`, 0700 | databases, `workers.json`, `launches.json` |
| lead token files, handoff key | `agent-broker`, 0600 | the key is at least 32 ASCII bytes, shared with the bridge |
| `/run/agent-broker-roles` | `agent-broker:agent-roles`, 2750 | `roles.sock`, created 0660, and `ready.sock`, 0600; use tmpfiles.d |
| `/run/agent-metrics-feed` | `agent-broker:agent-metrics`, 2750 | unchanged |
| `/var/lib/agent-roles/<role>` | `agent-role-<role>`, 0700 | cwd, `HOME`, `codex/` |
| `/run/agent-work-release` | root, 0755 | `release.json`, see [Work release](#work-release); absent means no work |
| `/var/lib/agent-evidence` | root, 0755 | evidence records; absent means nothing completes |
| `/run/agent-review` | `agent-broker:agent-review`, 2750 | `reviews.json`, written 0640 for the reviewer; use tmpfiles.d |
| `/run/agent-issuer` | root, 0755 | `issuer.sock`, created `root:agent-review`, 0660 |
| bridge socket | bridge uid; broker may connect | served by the receiver |

`run.json`, all fields required. Two more are optional, see
[Stalled leads](#stalled-leads):

```json
{"version": 1,
 "codex_version": "0.180.0",
 "role_socket": "/run/agent-broker-roles/roles.sock",
 "bridge_socket": "/run/agent-bridge/commitments.sock",
 "bridge_uid": 2200,
 "handoff_key_file": "/var/lib/agent-broker/handoff.key",
 "policy": {"ops": ["change"]},
 "review": {"uid": 2300, "gid": 2300, "dir": "/run/agent-review",
            "socket": "/run/agent-issuer/issuer.sock", "ttl": 600},
 "roles": {"lead": {"cwd": "/var/lib/agent-roles/lead", "approval": "on-request", "sandbox": "workspace-write"},
           "slacker": {"cwd": "/var/lib/agent-roles/slacker", "approval": "on-request", "sandbox": "workspace-write"}}}
```

`approval` is `on-request` or `never`; `sandbox` is `read-only` or
`workspace-write`. `slacker` and `slack-responder` must be `workspace-write`, and
`slack-responder` must be `never`.

## Readiness

The run unit is `Type=notify`. The broker sends `READY=1` once `roles.sock` and
`ready.sock` both listen, so role units ordered after it start only then. This
says nothing about the roles. After starting them, ask as `agent-broker`, with
the same `PYTHONPATH` as the unit:

```sh
python3 -m agent_lifecycle.runtime --check-ready \
  --manifest /etc/agent-lifecycle/runtime.json \
  --run-manifest /etc/agent-lifecycle/run.json
```

Exit 0 prints the ready roles; exit 2 prints a reason. Role units are
`Type=exec` and may still be initializing, so one check waits for them: it asks
again, with a fresh nonce, every half second while the broker answers
`initializing`. The whole check is limited to 85 seconds
(`initializing-timeout`, or `timeout` for a broker that does not answer).

The broker says `initializing` only before every role has once been ready at the
same time, with no role lost, and while every role has either not connected or is soundly bound and
has not yet said `ready`. A role that ended, broke, lapsed or changed its
binding is `not-ready` at once. Nothing else is retried: no identity, protocol,
generation, replacement or malformed-reply refusal, and not a broker that is
absent or still activating.

`/run/agent-broker-roles/ready.sock` is `agent-broker`, 0600, beside the role
socket. The check requires:

- the kernel's peer credentials to be the broker uid and the `MainPID` of the
  active `agent-broker-run.service`, and the reply's invocation to be that
  unit's `InvocationID`, unchanged when the check ends;
- a fresh nonce echoed back;
- exactly the configured roles, each with a distinct process and thread, whose
  boot id, pid, start time and uid are current and whose pid is the `MainPID` of
  its active `agent-role@<role>.service`;
- in the broker, for every role, an unbroken channel, a thread bound to that
  process and an unexpired `still_ready()`.

It runs `systemctl show` to read unit state. It launches no role, consumes no
evidence and grants nothing. `still_ready()` drops a readiness that has already
lapsed, as it does on every sweep. The answer holds at the time it was given.

### Work release

No work moves until both are true: every configured role is ready at once, and
root has released this broker invocation on this boot. Until then the bridge is
not read, so no request is granted or offered, no return is sent or reconciled,
nothing is dispatched or woken, no review is published, the only turn asked for
is `ready`, and every other role tool is refused (`work-not-released`) without
being recorded. The sweep report shows `released`.

All work also needs a successful recovery (the bridge read) in the latest sweep:
offers, turns asked for, role tools (`not-recovered`, unrecorded), supervision,
review publication, wakes and dispatch. A failed recovery discards what it
offered. A failure, a release withdrawn, or a release that arrives after that
step was skipped, holds all of it until a later sweep recovers. The `ready`
handshake is never held. A sweep drops the last one's recovery as it begins; tool
calls already queued then run after its own recovery has an outcome. Saying `ready`
does not free an agent whose task is still claimed or being sent; the router
first expires that claim or marks the send uncertain.

Supervision is held too, because it writes to the work it watches: no incident,
correlation, stall, escalation or event is recorded, no task changes, and no
saved work is read for the report. What remains is health and identity: the
readiness check, the progress feed, the connected roles and `released` in the
sweep report, and each role's own identity and status. A first start still
enrolls identities that do not exist yet, which the router logs. `monitor.json`
is not written, so an unreleased broker shows the external monitor a stale or
missing file, never an empty all-clear.

The release is `/run/agent-work-release/release.json`, root's, mode 0644, in
root's 0755 directory (tmpfiles.d:
`d /run/agent-work-release 0755 root root -`):

```json
{"version": 1, "boot": "<boot_id>", "invocation": "<32 hex InvocationID>"}
```

It is written by a trusted root service that belongs to the deployment, not to
this package. Neither the broker nor a role can write it. That service may run
unattended, and must, in this order:

1. establish that the deployment is authorized and that every legacy writer of
   the production queue is stopped and cannot start again;
2. read the invocation and boot id:
   `systemctl show --property=InvocationID --value agent-broker-run.service` and
   `cat /proc/sys/kernel/random/boot_id`;
3. start each role unit (`systemctl start agent-role@<role>.service`), then
   require this to exit 0:

   ```sh
   runuser -u agent-broker -- env PYTHONPATH=/opt/agent-broker-private/current \
     /usr/bin/python3 -B -s -m agent_lifecycle.runtime --check-ready \
     --manifest /etc/agent-lifecycle/runtime.json \
     --run-manifest /etc/agent-lifecycle/run.json
   ```
4. write a new file in the same directory and rename it into place.

A restart in between leaves a release naming the old invocation, which opens
nothing. The broker cannot check step 1. It requires current readiness itself
before it opens.

The file is read each time, so removing it closes the gate. A role lost after
the gate opened leaves it open, for the incident and stalled-lead handling. A
replacement process closes it until every role is ready again, under the same
release. A broker restart starts closed and needs a new release. A role that
never becomes ready holds all work, including other teams', with deadline sweeps
and the watch on new bridge requests. `--check-ready` releases nothing.

## Admission and generation

A connection is accepted only if `SO_PEERCRED` names a role uid, the process is
that uid, its cgroup is exactly `/system.slice/agent-role@<role>.service`, and its
parent is pid 1. Its generation is (boot id, pid, start time). Every byte read
afterwards must carry that pid and uid in `SCM_CREDENTIALS`.

A role with a live or undeterminable process is refused a second connection. The
binding lasts as long as the channel; it is dropped when the channel breaks or
the process ends.

## Stop, restart, rollback

- Stopping the broker closes every channel. Each app-server then sees end of
  input. **Held approval prompts end with it.** They are never answered.
- After a broker restart an operator starts the role units again. A new process
  does not inherit its predecessor's assignments or uncertain calls.
- Drafts, uncertain wakes, calls and returns stay on disk and are not resent.
- Rollback: stop the run unit and its roles, start the shadow unit on the same
  state. Shadow enrolls, dispatches and returns nothing.
- Startup is refused (`identity-credential-mismatch`) if an enrolled identity's
  credential is missing or differs. Restore the exact credential. A changed lead
  token is refused too: there is no rotation procedure yet.

## Flow

1. The bridge's captured request is read by `CommitmentBroker.run_once()`.
2. The ready receiving lead gets one turn asking for `record_root`, then
   `authorize`, `content` and `assign`.
3. The worker is woken, calls `work`, `content`, `report` ack, then
   `request_review` with status `completed`.
4. Once approved, the worker gets one turn: `review`, then `report` complete.
5. The lead gets one turn asking it to verify, then `request_review`. Once
   approved, another: `review`, then `close`.
6. `run_once()` delivers the return through the bridge and reconciles it.

Each such turn is asked once per process (for an approval, once per record). If a
turn ends without the call, nothing asks again until that role is restarted; the
router's deadlines still escalate. A worker takes another assignment only after
calling `ready` again.

## Owner request text

The text stays in bridge storage. The handoff to `open_root` carries
`text_sha256`, and the root's payload is only `{"request_id", "text_sha256"}`. A
handoff without a digest is not offered.

`content(task_id)` serves the accountable lead, or the current assignee to whom
the live attempt was delivered. The broker sends the bridge
`seal(key, "content", {"request_id", "task"})` through the `content` method and
accepts only `seal(key, "content-reply", {"request_id", "task", "text"})` with
that id and task and a text matching the digest. The bridge checks the original
owner and the bound task before releasing it. The broker stores and logs none of
it.

## Supervision incidents

A worker with a live attempt whose process is gone, whose channel broke or who
holds a prompt is tied to that attempt as one incident (`incidents.json`). The
router wakes the ready lead, which uses `inbox` and `pickup`. Pickup ends only
the wake obligation. A gone process is listed as not pickable. The incident is
settled when the prompt clears or the attempt stops being live. No prompt is
answered.

## Stalled leads

Optional in `run.json`: `"coordinators": {"ops": "exec"}` names, per team, the
lead of **another** team; `"stall_after"` is 60 to 3600 seconds, default 600.

What a lead owes is read from the router: authorizing, assigning, deciding a
block, reconciling a held report or an uncertain delivery (a send past its lease
included), verifying a returned outcome, picking up a worker incident, and
answering a missed deadline or acknowledgement. Waiting on a dependency,
decision, child or held parent is not owed.

A lead whose process ended, whose channel broke or who holds a prompt is raised
at once; one that is connected or simply absent, after `stall_after` without
progress. There is one open incident per task, attempt and role, recording the
lead's process generation; a replacement that also stalls supersedes it. It
survives restarts. The coordinator gets one turn per process, uses `inbox` and
`pickup`, and pickup only records that it took responsibility. The incident
closes when the router shows nothing owed (`recovered`), the attempt, assignee
or process was replaced (`superseded`), or the coordinator or host states it was
dealt with (`reconcile_stall`, `reconciled`; API only, no agent tool). None of
this dispatches, resends or changes a task.

Without a coordinator the incident is recorded and listed as `uncoordinated`.

A lead waiting on the reviewer still counts as owing its verification.

### Handoffs without a root

Every grant whose root is not recorded is watched by grant id, role and the
SHA-256 of its originating route, from the router's first sight of it. It raises
one incident (`task_id` null, `attempt_id` 0) when the lead is unbound, ended,
broken or holding a prompt, when `stall_after` passes (an absent lead included),
or at the grant's deadline. One grant raises one incident, ever, whatever happens
to the lead process. It closes only when the router shows a root for that grant
with the same role and route, or by `reconcile_stall`. Reconciling neither
revokes the grant nor records work. Observation starts at `grant_root`: a request
the bridge has not yet had granted is not seen.

### External monitor

An open incident not picked up within `stall_after` is marked `escalated`, once.
The window starts when the incident opens and restarts when its coordinator is
replaced; an incident with no coordinator is marked after the same window. The
broker publishes marked, open incidents in `monitor.json` beside `metrics.prom`,
`agent-broker:agent-metrics` 0640, replaced atomically:

```json
{"schema_version": 1,
 "observed_utc": "2030-01-01T00:00:00+00:00",
 "missed_pickups": [{"incident_id": "stall-1", "role": "ops", "task_id": null,
   "attempt_id": 0, "grant_id": "g-1", "origin_digest": "<64 hex>",
   "coordinator": "coord", "picked_by": null,
   "opened": 1893456000.0, "escalated": 1893456600.0}]}
```

| Transition | Effect in the file |
|---|---|
| open, picked up within the window | never listed |
| window passes unpicked | listed from that sweep, `escalated` set |
| picked up after that | stays listed, `picked_by` set |
| coordinator replaced | `coordinator` changes, `picked_by` null again, `escalated` unchanged |
| recovered, superseded or reconciled | absent from the next file; no closing record |
| a superseded incident's successor | a new `incident_id` with its own window |

`opened` and `escalated` are epoch seconds and `observed_utc` is ISO 8601 UTC,
all from the broker's clock. The times of pickup and of a coordinator replacement
are not published. The file is rewritten on every successful watch (`--interval`,
1 to 30 s). `--shadow` does not write it, and `/run` is emptied at boot.

No second watcher is needed: the existing independent evaluator, outside every
role and the broker, reads this file. It must:

- alert once per (`incident_id`, `escalated`); both survive broker restarts, and
  an entry repeats in every file until its incident closes;
- treat `picked_by` as taken, not resolved;
- age `observed_utc` against its own clock and alert if the file goes stale or is
  missing, since a stopped broker or failing watch leaves it as it was;
- only notify a person. It has no operation here, and the file grants none.

This repository defines no alert rule, route or owner for the file.

## Evidence

`request_review(task_id, "completed")` records exactly what would be attested and
publishes it in `reviews.json`, keyed by the SHA-256 of that binding. The reviewer
checks the work by its own means and selects that digest:

```sh
python3 -m agent_lifecycle.issuer check <digest>    # reads only
python3 -m agent_lifecycle.issuer approve <digest>
```

Client and service both refuse a binding that does not have the selected digest.
The pilot has one outcome (`completed`, fixed by role, task, worker attempt and
origin) and one return, `Completed and verified.`. The issuer refuses any other.

Run it as the reviewer uid. The issuer accepts only that uid, as the kernel reports it,
and that uid can be no role, not the broker and not the bridge. Nothing is
approved by default, by timeout or by the broker. There is no reject command: an
unapproved request waits until the task's deadline escalates.

A completion or closure presents `ev-<32 hex>:<outcome sha256>`. The broker reads
`/var/lib/agent-evidence/ev-<32 hex>.json`, which only root can write, with
exactly these fields: `version` (1), `reference`, `stage` (`work`, `closure`),
`role`, `agent`, `generation` (the router identity generation), `task`, `attempt`
(0 for closure), `revision`, `outcome_sha256`, `origin`, `authority`,
`worker_attempt`, `summary_sha256` (root closure only), `review_sha256`,
`task_sha256`, `expected_sha256`, `observed_sha256`, `issued` and `expires`
(epoch seconds; `expires` is no later than the task record's). Every field must
match. A reference serves one binding. The broker does not read the task record,
target or authorization itself: a change to any of them after issuance does not
revoke a record, which lasts at most `review.ttl`. A retried approval that finds
a changed task record or result does revoke it.

Rollback: a record or `reviews.json` entry from the earlier format is refused,
and the earlier code refuses a new record. Stop the issuer and run units before
switching either way. Nothing in the state directory changes format.

Matching a record reserves its binding before the router applies it. If the
router never does (a refused summary, a state change, a crash) and the record
expires, a new record for the same binding replaces the reservation. An applied
one is never replaced.

### Task record and target

A digest alone selects and issues nothing. The one supported verification is the
content digest of an exact file. Someone independent of the broker and roles
manages, as root, for each stage of each task:

| Path | Owner, mode | Use |
|---|---|---|
| `/var/lib/agent-review-tasks` | root, 0755 | `<review digest>.json`, root, **0444**, at most 4096 bytes |
| `/var/lib/agent-review-targets` | root, 0755 | the actual artifacts, root, **0444**, at most 16 MiB |

A task record has exactly these fields: `version` (1), `kind`
(`artifact-sha256`), `binding` (the exact 13-field object under that digest),
`artifact` (one file name in the target directory), `expected_sha256`,
`not_before`, `expires` (epoch seconds). The binding carries stage, role, agent,
generation, task, attempt, worker attempt, revision, origin, authority, outcome
and summary digest. Write it to a new file; never edit one in place.

Both files must be regular, singly linked, not symlinks, and below directories
only root can change. The client reads both, reads them and `reviews.json` again
just before sending, and sends `approve`, `digest`, `binding`, `task_sha256`,
`observed_sha256` and `source_sha256` (of both files' identities). The service
reads both itself, requires the same three values, and reads both once more just
before it writes the record. Work and closure are read separately, and a closure
must expect the same digest as the work it accepts. Neither command prints
content. The reviewer's client runs only with `review.uid` and `review.gid` as
its every id and no other group.

The service also reads the published `reviews.json` and
`reviews-progress.json` itself, on receiving a request and again just before it
writes or repeats a record. The digest must still be there with its binding and
status (`stale-review`, `crossed-review`). Progress is `version` (1),
`instance`, `sequence` and `reviews_sha256` of the exact published bytes. The
broker raises the sequence about once a second, only after deriving the
publication from its router again. Each time, the service waits up to 5 seconds
to see the sequence advance in one instance over matching bytes
(`stale-progress`); file times are not consulted. A broker busy for longer than
that gets a refusal. Both files are in the broker's `review.dir` (2750, review
group), 0640, singly linked, at most 1 MiB (`unsafe-review`). A root unit
stripped of capabilities needs that group or `CAP_DAC_READ_SEARCH` to read them.

### Authorization

At both readings the service also requires
`/etc/agent-review-authorizations/<review digest>.json`: root, the directory
exactly **0700**, the file 0400 or 0444, singly linked. It has the fields of a
task record and must have the same JSON content (`unauthorized`). Only root
reads it; the reviewer's client never opens it.

- **Replaced before admission: accepted.** Each request, a retry included, reads
  the grant afresh. A grant replaced with the same bytes before that first
  reading is accepted: the client reports nothing about it and the service keeps
  no identity from earlier requests.
- **Changed between the two readings: refused.** Removal or different content is
  `unauthorized`. Any replacement, even with the same bytes, changes the file's
  identity and is `source-changed`.
- **Changed after the final reading: held off only by the lock.** A writer that
  takes it cannot change a grant until the record is durable or the earlier one
  is chosen. A root process that ignores the lock is not seen.
- **No revocation.** Withdrawing a grant stops later requests but does not revoke
  a record already issued, which keeps its original expiry.

#### Writer lock

The issuer and the grant writer each open the directory
(`O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`) and take `flock`
`LOCK_EX|LOCK_NB`. The issuer does every progress wait first. Holding the lock
it requires the descriptor and the path to be one `root:root` 0700 directory on
local ext4, xfs or tmpfs (`unauthorized`), reads progress, task record, target,
grant and expiry again, and then either renames the record into place and syncs
the evidence directory or returns the earlier reference. It does not wait for a
held lock: the request is refused `authorization-busy` and may be retried.

The writer, which is not part of this package, holds the lock through its fsync,
installs a grant without replacing anything, and withdraws one by replacing it
with a permanent zero-byte 0400 tombstone. A tombstone, like a missing or
unreadable grant, is `unauthorized` at both readings.

A crash releases the lock. A leftover `*.json.new` is not a record. A record
renamed but never answered is returned by a retry, which syncs the directory.

`serve` refuses to start unless the task, target and authorization directories
are protected (the last exactly 0700) and `review.uid`
is the one account with primary group `review.gid`, that group has no other
member, the account is in no other group, and the group is neither root's nor
`export_gid`. It sees only accounts and groups the host can list.

## No agent words

A role passes identifiers, revisions, a typed status and evidence references.
The authorize note and the ack and blocked evidence are fixed by the broker, as
are report keys. `pickup` accepts only an incident id the broker raised, or a
`stall-N` with its attempt that is open, unpicked and assigned to the caller as
its team's current coordinator. Anything else is refused before it is written.

## Not covered

- The reviewer itself. Who or what holds that uid, and how it checks work and
  reads the owner's request, is not built here. `reviews.json` carries no request
  text and no work product.
- Stalled leads reach only a configured coordinator.
- Nothing here writes task records or places artifacts. Whoever does is trusted,
  and a target proves nothing unless it was collected independently of the worker.
- A task record names its exact binding, so it can only be written after the
  request is published, and within the worker's lease.
- A matching content digest is all that is verified.
- Review must finish within the worker's task lease; nothing renews it.
- Incidents come from the role channels, not from the lifecycle manager.
- Terminal UIs attached to an app-server are unsupported, as before.

## Package inventory

Release archive: 22 modules in `agent_lifecycle/`: `__init__`, `__main__`,
`adapters`, `bridge_link`, `cli`, `config`, `evidence`, `herdr`, `issuer`,
`launcher`, `manager`, `observer`, `process`, `role`, `routing_broker`, `run`,
`runtime`, `service`, `state`, `supervision`, `tools`, `wake`. The unit files are
**not** in the archive.

| Side | Needs |
|---|---|
| broker | the lifecycle package; the 6 `routing` modules at the paired pin; `commitment_broker.py`, `commitment_handoff.py` |
| receiver (bridge uid) | `commitment_adapter.py`, `commitment_handoff.py`, `store.py`; `agent_lifecycle/bridge_link.py` with its package `__init__.py` |
| role unit | `role.py` alone |
| issuer (root) and reviewer | the lifecycle package; no routing or bridge code |

The broker never imports `commitment_adapter` or `store`. The receiver calls
`bridge_link.serve_once(listener, CommitmentBridge(...), broker_uid, NotQueued)`
in its own loop; that loop is not written here.

## Tests

`tests/run_required.py` covers `tests.test_run`, `tests.test_evidence` and
`tests.test_issuer`, with uids, units, root ownership, the reviewer's judgement
and the bridge's content replies simulated. The bridge proof is separate, and
needs a bridge that sends `text_sha256` and serves `content`:

```sh
BRIDGE_DIR=<agent-bridge> PYTHONPATH=<this>:<routing> python3 -B -m unittest tests.test_run_bridge
```
