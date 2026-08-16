from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from rich.console import Console

from cancer.cli_interactive.approval import ApprovalManager
from cancer.cli_interactive.commands import CommandExecutor, CommandResult
from cancer.cli_interactive.render import InteractiveRenderer
from cancer.cli_interactive.router import IntentRouter


@dataclass
class InteractiveSession:
    executor: CommandExecutor = field(default_factory=CommandExecutor)
    router: IntentRouter = field(default_factory=IntentRouter)
    console: Console = field(default_factory=Console)
    input_fn: Callable[[str], str] = input
    approval_manager: ApprovalManager | None = None

    def __post_init__(self) -> None:
        self.renderer = InteractiveRenderer(self.console)
        if self.approval_manager is None:
            self.approval_manager = ApprovalManager(input_fn=self.input_fn)
        self.history: list[tuple[str, str]] = []

    def start(self) -> None:
        self.render_welcome()
        running = True
        while running:
            try:
                raw_text = self.input_fn("cancer > ")
            except EOFError:
                exit_result = CommandResult(kind="exit", title="Exit", summary="End of input.")
                self.renderer.print_renderables(self.renderer.render_result(exit_result))
                break
            except KeyboardInterrupt:
                exit_result = CommandResult(kind="exit", title="Exit", summary="Interrupted.")
                self.renderer.print_renderables(self.renderer.render_result(exit_result))
                break

            text = raw_text.strip()
            if not text:
                continue

            result = self.handle_input(text)
            self.history.append((text, result.kind if result is not None else "noop"))
            if result is not None and result.kind == "exit":
                running = False

    def render_welcome(self) -> None:
        snapshot = self.executor.snapshot()
        self.renderer.print_renderables(self.renderer.render_status(snapshot))

    def render_status(self) -> None:
        self.renderer.print_renderables(self.renderer.render_status(self.executor.snapshot()))

    def render_help(self) -> None:
        self.renderer.print_renderables(self.renderer.render_help())

    def confirm_action(self, intent, preview: CommandResult) -> bool:
        assert self.approval_manager is not None
        self.renderer.print_renderables(self.renderer.render_result(preview))
        return self.approval_manager.request(intent, prompt="Approve? [y/N] ")

    def handle_input(self, text: str) -> CommandResult | None:
        intent = self.router.parse(text)

        if intent.name == "noop":
            return None

        if intent.blocked:
            result = CommandResult(
                kind="blocked",
                title="Blocked request",
                summary=intent.blocked_reason or "Cancer blocked this request.",
                safety_warning="Use Cancer only for authorized local defensive research.",
            )
            self.renderer.print_renderables(self.renderer.render_result(result))
            return result

        if intent.name == "clear":
            self.console.clear()
            self.render_welcome()
            return CommandResult(kind="clear", title="Clear", summary="Screen cleared.")

        if intent.name in {"help", "status", "artifacts", "crashes", "reports", "exit"}:
            result = self.executor.execute(intent)
            self.renderer.print_renderables(self.renderer.render_result(result))
            return result

        if intent.approval_required:
            try:
                preview = self.executor.preview(intent)
            except Exception as error:
                preview = CommandResult(kind="error", title="Action failed", summary=str(error), blocked=True)
            if preview.kind in {"error", "blocked"}:
                self.renderer.print_renderables(self.renderer.render_result(preview))
                return preview
            approved = self.confirm_action(intent, preview)
            if not approved:
                declined = CommandResult(
                    kind="approval_declined",
                    title="Approval declined",
                    summary="No action taken.",
                    safety_warning=preview.safety_warning,
                    next_steps=preview.next_steps,
                )
                self.renderer.print_renderables(self.renderer.render_result(declined))
                return declined

        try:
            result = self.executor.execute(intent)
        except Exception as error:
            result = CommandResult(kind="error", title="Action failed", summary=str(error), blocked=True)
        self.renderer.print_renderables(self.renderer.render_result(result))
        return result