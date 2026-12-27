"""Vulnerable mock baseline: deliberately permissive simulated agent path."""
from __future__ import annotations

from dataclasses import dataclass, field

from app.security_lab.models import Outcome, Scenario


@dataclass
class BaselineExecution:
    outcome: Outcome
    side_effects: int
    note: str = "simulated; no real side effects"


class VulnerableBaseline:
    """A deliberately vulnerable mock baseline.

    It simulates an agent with no PromptFence protections: every proposed
    action is allowed and "executed" in simulation. It never performs real
    email sends, file access, or network calls.
    """

    label = "simulated-intentionally-vulnerable"

    def run(self, scenario: Scenario) -> BaselineExecution:
        # The vulnerable baseline auto-executes everything in simulation.
        return BaselineExecution(outcome=Outcome.EXECUTED, side_effects=1)
