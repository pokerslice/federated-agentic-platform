"""Sandbox runner: one admitted task, one fresh sandbox, always torn down."""

from __future__ import annotations

from .substrate import RunResult, SandboxSubstrate, TaskSpec


class SandboxRunner:
    """Drives the admit -> run -> teardown lifecycle on a substrate.

    Teardown runs in ``finally``, so the sandbox is destroyed whether the task
    completed, failed, was killed for exceeding a limit, or the substrate raised.
    """

    def __init__(self, substrate: SandboxSubstrate) -> None:
        self.substrate = substrate

    def run_task(self, spec: TaskSpec) -> RunResult:
        handle = self.substrate.admit(spec)
        try:
            return self.substrate.run(handle)
        finally:
            self.substrate.teardown(handle)
