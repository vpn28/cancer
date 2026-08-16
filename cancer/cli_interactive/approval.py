from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from cancer.cli_interactive.router import Intent


@dataclass(frozen=True)
class ApprovalDecision:
    intent_name: str
    target: str | None
    approved: bool
    prompt: str


@dataclass
class ApprovalManager:
    input_fn: Callable[[str], str] = input
    decisions: list[ApprovalDecision] = field(default_factory=list)

    def request(self, intent: Intent, prompt: str = "Approve? [y/N] ") -> bool:
        response = self.input_fn(prompt).strip().lower()
        approved = response in {"y", "yes"}
        self.decisions.append(
            ApprovalDecision(
                intent_name=intent.name,
                target=intent.target,
                approved=approved,
                prompt=prompt,
            )
        )
        return approved