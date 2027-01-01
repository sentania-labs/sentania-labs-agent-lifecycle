"""Explicit harness adapters. Every command is an argument array; no shell.

No adapter passes a flag that answers or skips approval prompts.
"""

import os

CLAUDE_UNSANDBOXED = '{"sandbox":{"enabled":false}}'


class Adapter:
    name = ""
    program = ""
    app_names = frozenset()
    sandboxes = frozenset()
    approvals = frozenset()
    resume_policies = frozenset()

    def argv(self, role, conversation, resume):
        raise NotImplementedError

    def program_args(self, argv):
        """Return the arguments after the harness program, or None if argv is not it."""
        for index in (0, 1):
            if index < len(argv) and os.path.basename(argv[index]) == self.program:
                # Position 1 is accepted only behind a node launcher.
                if index == 1 and os.path.basename(argv[0]) != "node":
                    return None
                return list(argv[index + 1 :])
        return None


class Claude(Adapter):
    name = "claude"
    program = "claude"
    app_names = frozenset({"claude", "claude-code"})
    # Claude has no flag equivalent to a workspace-write profile.
    sandboxes = frozenset({"unsandboxed"})
    approvals = frozenset({"on-request"})
    resume_policies = frozenset({"fresh", "resume"})

    def argv(self, role, conversation, resume):
        return [
            self.program,
            "--model",
            role.model,
            "--permission-mode",
            "default",
            "--settings",
            CLAUDE_UNSANDBOXED,
            "--resume" if resume else "--session-id",
            conversation,
        ]


class Codex(Adapter):
    name = "codex"
    program = "codex"
    app_names = frozenset({"codex"})
    sandboxes = frozenset({"workspace-write", "unsandboxed"})
    approvals = frozenset({"on-request", "never"})
    # A new Codex conversation id cannot be chosen at launch, so only an id the
    # operator pins in the configuration can be resumed.
    resume_policies = frozenset({"fresh", "resume"})

    def argv(self, role, conversation, resume):
        sandbox = "danger-full-access" if role.sandbox == "unsandboxed" else role.sandbox
        tail = ["resume", conversation] if resume else []
        return [
            self.program,
            "--no-daemon",
            "--model",
            role.model,
            "--sandbox",
            sandbox,
            "--ask-for-approval",
            role.approval,
            *tail,
        ]


ADAPTERS = {adapter.name: adapter for adapter in (Claude(), Codex())}
