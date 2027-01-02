# agent-lifecycle

Keeps at most one managed instance of each configured agent role running in
Herdr Core. It needs Linux (pidfd), Python 3.9+, PyYAML and the `hc` CLI, on the
same host and pid namespace as the agents. It does not use Slack, Kubernetes or
a local inference provider.

**Not yet run against a real Herdr Core or harness.** See "Unverified
assumptions" before installing.

## Configure

Start from `examples/agents.yaml` (every role disabled). Unknown fields are
rejected. All fields are required except `conversation`.

| Field | Values |
|---|---|
| `harness` | `claude`, `codex` |
| `cwd` | existing normalized absolute directory, no symlinks, not `/` |
| `model` | passed to the harness |
| `sandbox` | `claude`: `unsandboxed`. `codex`: `workspace-write` or `unsandboxed` |
| `approval` | `claude`: `on-request`. `codex`: `on-request`, or `never` with `workspace-write` only |
| `space`, `tab` | terminal labels; the pair must be unique |
| `enabled` | `true` or `false` |
| `resume` | `fresh` or `resume` |
| `conversation` | required for, and only for, `codex` with `resume`: the pinned session UUID |

Roles named `slacker` and `slack-responder` must be `workspace-write`, whatever
the harness, and `slack-responder` must also be `approval: never`, so both are
Codex roles. `never` means Codex does not ask and cannot leave its sandbox; it
approves nothing. These rules follow the role name, so a renamed role loses
them. `unsandboxed` turns the OS sandbox off. It does not skip permission
prompts, and the manager never answers one.

`space` and `tab` are recorded and verified as the labels `herdr.space` and
`herdr.tab`. The manager does not arrange windows.

## Operate

Run from this directory, or set `PYTHONPATH` to it:

```sh
python3 -m agent_lifecycle validate
python3 -m agent_lifecycle reconcile --dry-run
python3 -m agent_lifecycle reconcile
python3 -m agent_lifecycle status
python3 -m agent_lifecycle stop lead
python3 -m agent_lifecycle start lead [--new-conversation]
python3 -m agent_lifecycle release lead --confirm-terminated
python3 -m agent_lifecycle migrate old-name new-name --approve
python3 -m agent_lifecycle run --interval 15
```

Options: `--config` (default `~/.config/agent-lifecycle/agents.yaml`),
`--state-dir` (default `~/.agent-lifecycle`), `--hc`, `--dry-run`.
Exit codes: 0 fine, 1 a role needs attention, 2 bad configuration or state,
3 Core unavailable or its answers unusable.

`status` reads saved state only; `observed_at` says how old it is. `--dry-run`
writes no state and launches or signals nothing, but it does query Core, and an
`hc` query can start a stopped Core.

Use one state directory per Core. The lock, ownership and manual stops live there.

## Ownership

A launch is saved before Core is asked for it. The manager then owns that
instance and will not replace it until it has **evidence that it ended**:

- the verified process (boot id, pid, start time) is gone, or
- the host has rebooted since the launch, or
- Core holds a finished record with the launch token, for a process that was
  never verified, or
- you run `release`.

A terminal missing from `hc ls`, a lost reply from `hc run`, or elapsed time is
never evidence. The one exception to holding on: if `hc` itself could not be
executed, nothing was asked for, and the launch is retried.

| Condition | Meaning | What to do |
|---|---|---|
| `uncertain` | owned, never verified, not visible | make sure no such agent runs, then `release` |
| `unobserved` | the process is alive but Core does not list it | inspect Core |
| `stop-pending` | stop saved, end not yet established | wait, or end it by hand; `release` if it stays |
| `ambiguous` | something else claims the role, seat or conversation | close or relabel it |
| `occupied` | another record holds the space and tab | reconcile or `release` that role |
| `orphaned` | a removed role still holds an instance or a stop | restore it, `migrate` its stop, or end it and `release` |
| `migration-required` | a stopped or owned identity was removed or changed | `migrate` or `release` it |

## Renaming or moving a stopped role

A stop is bound to the role name, space, tab, directory and harness it was
issued against. If a role is removed while it holds a stop or an instance, or a
stopped role's identity is edited, **no role launches anything new** until you
resolve it. Running agents are not touched.

- `migrate OLD NEW --approve` carries the stop to `NEW`, which stays stopped
  until `start NEW`. Use the same name twice to approve a move of one role. It
  is refused while either role owns an instance.
- `release OLD --confirm-terminated` discards a removed role, including its stop.
- Or restore the old configuration.

`release` is refused while the instance is visible or its process is alive. For
a removed role it also discards that role's manual stop.

## Behaviour

- **Identity.** An instance must match the launch token, role, space and tab
  labels, working directory, harness, argument list (model, sandbox,
  conversation) and process. The pid Core reports must be your own process with
  the same command line.
- **Stop** is saved first, survives restarts and configuration changes, and is
  cleared only by `start`. It sends SIGTERM through a pidfd to the verified
  process, so a replacement at the same address or pid cannot be hit. It never
  uses `hc kill` or SIGKILL. An ambiguous or never-verified instance is not
  signalled. A pending stop repeats the signal on later passes.
- **Disabled** roles are never launched, and keep what they own.
- **Config changes.** Run `stop` before changing a running role's model, sandbox,
  directory or seat, or renaming it. Otherwise it is `ambiguous` or `occupied`.
- **Retry.** The first proven loss restarts at once; later ones wait 5 s, 10 s,
  20 s (50 to 100 percent jitter, capped at 300 s). Five failures without 300 s
  of health is `exhausted` until `start`.
- **Reporting.** `blocked` and `error` come only from the harness's own status.
  Time alone never marks an agent stalled. Changes are printed as JSON events
  (`journalctl --user -u agent-lifecycle`) and the last 200 are kept in state.
  There is no push notification.
- **Diagnostics** hold role names, addresses, counters and fixed text. The
  manager never reads a terminal's screen.

## State

`state.json` is mode 0600 in a 0700 directory, by default `~/.agent-lifecycle`.
Every directory above it must be owned by you or root, must not be a link, and
must not be writable by group or others unless sticky. So the default needs a
home directory that is not group-writable; `~/.local` and `~/.local/state` may
be, since state is not kept there. The installed code and configuration are not
checked this way. The whole file is validated before anything happens; a damaged, exposed or older-format file
stops the manager and is never reset. Deleting it forgets manual stops and
ownership.

## Limits of Herdr Core's available API

These shape the design. They are based on the `hc` manual and an interface
summary, not on a test against Core.

- **No process-bound or conditional kill.** `hc kill` takes only an address, so
  it is not used. Signalling relies on local Linux facilities instead, and ends
  only the foreground process. Its children may survive.
- **No idempotent launch.** `hc run` accepts no request id and a lost reply
  cannot be asked about. The launch token label is the only correlation, and an
  invisible launch needs `release`.
- **No authoritative absence.** Nothing says that an inventory is complete. A
  `not found` or a short list proves nothing.
- **No process start time**, so it is read from `/proc`. A process that dies
  before the first verification and leaves no finished record is `uncertain`.
- **No conversation id.** It is only what the launch arguments say. A switch
  inside the harness (`/clear`, `/resume`) is not detected. An unpinned Codex
  conversation cannot be identified at all.
- **Labels are not protected.** Anyone with access to Core can set them.
- **No atomic inventory.** Each terminal is read separately, so one that
  vanishes in between, or any single malformed record, even unrelated, fails the
  whole pass as `core-down`.
- **No compare-and-set on space and tab.** Seat occupancy is enforced only among
  users of this state directory and whatever labels are visible.

## Unverified assumptions

Check each against a disposable Core before relying on the manager.

1. `hc ls --all` prints a JSON list, exactly `{"terminals": [...]}`, or (hc
   0.1.23) exactly `{"terminals": [...], "hidden_finished": N}` with a
   non-negative integer `N`. Entries have `address`, and finished terminals are
   included. Any it hides are only counted, which is never evidence that an
   instance ended.
2. `hc get` prints `address`, `state` (`live`/`finished`) and `labels` (present
   even when empty). Live records also have `foreground` (null, or
   `pid`, `argv`, `cwd`) and may have `status{app,state}`. A stricter or
   different shape shows as `core-down`.
3. `hc run --bg --outlive-parent --name --label --cwd -- PROGRAM ARGS` prints
   JSON with `address` and runs the program directly, not through a template.
4. The harness stays the foreground process while it runs tools, and **keeps its
   command line**. If a harness rewrites its process title, every launch of it
   is `ambiguous`. `claude` must appear as `claude` or `node .../claude`.
5. `status.app` is `claude`, `claude-code`, `codex` or empty.
6. `claude` accepts `--session-id`, `--resume`, `--permission-mode default` and
   `--settings` with `sandbox.enabled`. `codex` accepts `--no-daemon`,
   `--sandbox`, `--ask-for-approval on-request|never` and a trailing
   `resume <id>`, and keeps that id.
7. Child terminals an agent starts do not copy its `herdr.space` and `herdr.tab`
   labels. If they do, the role turns `ambiguous` while they live.
8. A Core started by an `hc` call detaches from the caller's output pipes, and
   gives agents a usable environment despite the unit's short `PATH`.

## Pilot service (isolated fixtures only)

`service.py`, `wake.py` and `Observer.export` are not wired to the CLI or to any
unit; only the runtime above uses `Host` and `Observer.export`.

- `Observer.export` writes `agent_supervisor_` metrics: `live` (1 running, 0 confirmed exit,
  -1 identity unknown), `valid`, `observer_timestamp_seconds`, `sweep_age_seconds`, and
  `generation`, `sequence`, `last_success_timestamp_seconds` from the last validated progress
  (-1 if none). The generation is fixed per supervisor instance and rises across instances.
- `Manager(routed=host.incident_routing())` ties a blocked-worker incident to the task
  attempt dispatched to that exact process. The lead's `pickup` answers only that wake.

- `service.Host` assembles it. It needs its own uid, a 0700 database directory, and explicit
  `ProcessBindings.bind` calls by the host. It refuses an agent that shares its uid.
- A caller must be the bound process itself. A harness's tool subprocess is refused,
  because no independent per-conversation attestation exists yet.
- A bound lead uses `ready` to receive notifications and `inbox` to list its role's open
  incidents: incident, task and attempt identifiers and `pickable`. Reading consumes
  nothing and approves nothing.
- A `ready`, from a lead or a worker, holds only for that binding, process and lease, in
  the running broker. After an unbind, rebind, expiry or restart, notifications and
  assignments wait until it says `ready` again. A deferred wake is checked the same way on
  every retry, and only when the waker was given to `Host`.
- One gate per role is held from the last check through the send. Bind, unbind, session
  binding and draft changes take the same gate. Router decisions (cancel, authorize) do not.
- `launcher.Launcher` spawns a role's app-server under its own uid over a socket pair and is
  its only client. It binds the kernel's process identity, refuses a second live process per
  role or uid, answers no server request, steers no active turn and keeps the draft on disk.
  The launch intent is saved before the spawn; if the host dies before recording the
  process, that role and uid are refused until `release(role, confirm_terminated=True)`.
  Incomplete input from the server defers any send.
- `Launcher.recheck` moves a role's never-sent notifications to its new session once that
  session is ready. Assignments and anything claimed are never moved or replayed.
- The launcher tests use a scripted app-server. A separate private Codex 0.180.0
  run with a scripted provider verified draft deferral and an unanswered approval.
  Terminal UI drafts are invisible, so that transport is unsupported. Held prompts
  end with the host process.
- `Launcher(tools=True)`, off by default, gives a launched agent `ready`, `inbox` and
  `pickup` as app-server dynamic tools. Call `expose(host.serve())` before `launch`,
  `announce(role)` once to ask for the first `ready`, and `poll()` from the broker's
  thread. A call must come on the role's thread, in its active turn, with a new call
  id, under the registration the host started that turn with, still in lease. A
  rebind, even of the same process, ends the turn's authority. Everything read must
  carry the spawned process's kernel credentials, so `argv` must be the native binary.
  An incident attempt is picked up once; a call that was never seen to finish is
  never run again, and an operator has to resolve that incident. Tool subprocesses
  are still refused. `report`, `open`, `authorize`, `assign` and `close` have no tool.
  A draft, a held or half-received prompt, or an unsolicited turn runs nothing. A
  server request id used twice ends the channel without a reply. Only the asking
  thread can resolve a request; a resolved call is not run, or if already running
  is not answered.
  The isolated test in `tests/test_native_pickup.py` passed against Codex 0.180.0
  with a scripted provider and a synthetic incident. Production remains disabled.
- Such a waker's session must be bound with the agent's process generation
  (`identity.current(name)`). It wakes nothing while another process holds the name.
- `hc` sends are unsupported. `CodexAppServerWake` is a disabled candidate.
- The host must call `pump`, `deliver_returns` and `export`. Nothing schedules them.

## Runtime: run (not activated)

`--run` serves fixed role units from the unprivileged broker. Its service
contract, evidence issuer, limits and package inventory are in
[docs/RUN.md](docs/RUN.md).

## Runtime: check and shadow (not activated)

```sh
PYTHONPATH=<this>:<routing> python3 -B -m agent_lifecycle.runtime --check
PYTHONPATH=<this>:<routing> python3 -B -m agent_lifecycle.runtime --shadow --interval 10
```

`--manifest` defaults to `/etc/agent-lifecycle/runtime.json`; `--interval` is 1
to 30 seconds. It runs only as the unprivileged `agent-broker` named by
`broker_uid`. It refuses root and any inheritable, permitted, effective or
ambient capability. Exit 0 is a clean check or stop, 2 a refusal.

`--check` writes and starts nothing. `--shadow` assembles `Host` and publishes
the metrics. It starts no process, enrolls and registers nobody, dispatches
nothing, returns nothing and replaces nothing. It reports which returns are still
owed. On an empty `state_dir`, `Host` creates its empty databases. The scripted
launcher tests are separate; neither mode uses `Launcher`.

```json
{"version": 1,
 "broker_uid": 2000,
 "state_dir": "/var/lib/agent-broker/state",
 "export_dir": "/run/agent-metrics-feed",
 "export_gid": 2100,
 "routing_bindings": "/etc/routing/bindings.json",
 "teams": {"ops": {"lead": "lead", "workers": ["slacker"],
                   "token_file": "/var/lib/agent-broker/ops.token"}},
 "roles": {"slacker": {"uid": 2001}}}
```

- The manifest, the routing bindings and every directory above them are root's,
  writable by nobody else, and readable by the broker.
- `state_dir` (0700) and each token file (0600) are the broker's. Only root or
  the broker can change what is above them.
- Role uids are unique, not root and not the broker. Each is in exactly one team.
- `export_dir` is `agent-broker:agent-metrics`, mode exactly 2750. The broker
  need not be in `agent-metrics`, and that group must not be its own. Only the
  metrics reader joins it. `metrics.prom` inherits the group, is checked for it,
  and is replaced atomically at 0640. It needs no privilege. Because `/run` is
  emptied at boot, provision it, for example with tmpfiles.d:
  `d /run/agent-metrics-feed 2750 agent-broker agent-metrics -`.
  Do not `chmod` it as the broker: that can silently drop the setgid bit.

`metrics.prom` is Prometheus text, seven `agent_supervisor_` gauges. `generation`
is fixed for one runtime instance and rises across instances (it is seeded from
the observer's clock). `sequence` counts that instance's sweeps and restarts with
it. Both and `last_success_timestamp_seconds` are -1 until the observer has first
seen progress advance, on the second sweep. After a restart they keep the
previous instance's values until the new one's second sweep. The observer shares the runtime's process:
if it stops, the file stays as it was, so the monitor must age
`observer_timestamp_seconds` against its own clock. No HTTP server is included.
The metrics say nothing about any agent role.

`tests/test_runtime.py` simulates root ownership. The opt-in
`run_pickup_proof tests.test_broker_feed` uses real uids: root refusal, an
unprivileged broker, no child processes, restart, and the reader and an agent
under their own uids.

## Install (operator's decision)

```sh
mkdir -p ~/.local/share/agent-lifecycle ~/.config/agent-lifecycle ~/.config/systemd/user
cp -r agent_lifecycle ~/.local/share/agent-lifecycle/
cp examples/agents.yaml ~/.config/agent-lifecycle/   # then edit
cp systemd/agent-lifecycle.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now agent-lifecycle
```

The unit sets `KillMode=process` so stopping the manager never takes down a
Core it happened to start. Restart it after editing the configuration. Running
at boot without a login needs lingering, which this project does not change.

## Test

```sh
python3 -B -m unittest discover
```

Tests use temporary directories, an in-memory Core and process table, and a fake
`hc` script that starts harmless local processes and cleans them up.
