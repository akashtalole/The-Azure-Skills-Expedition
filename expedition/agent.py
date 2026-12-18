"""A minimal, explicit agent loop with security hooks.

The loop is written by hand (not a framework) so you can see every point where a
control belongs:

* ``guard``          - policy decision point, runs *before* each tool call
                       (allow / deny / require approval).
* ``result_filter``  - inspects each tool result *before* it re-enters the
                       model's context (e.g. Prompt Shields, spotlighting).
* ``audit``          - records every decision for later investigation.

Every decision is also emitted as an OpenTelemetry GenAI ``execute_tool`` span
(see ``expedition.telemetry``), tagged with ``agent_id`` and a conversation id.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable

from . import telemetry
from .audit import AuditLog


@dataclass
class Tool:
    name: str
    description: str
    fn: Callable[..., Any]
    input_schema: dict = field(default_factory=lambda: {"type": "object", "properties": {}})

    def spec(self) -> dict:
        return {"name": self.name, "description": self.description, "input_schema": self.input_schema}


@dataclass
class Decision:
    allowed: bool
    reason: str = ""

    @classmethod
    def allow(cls, reason: str = "") -> "Decision":
        return cls(True, reason)

    @classmethod
    def deny(cls, reason: str) -> "Decision":
        return cls(False, reason)


@dataclass
class RunResult:
    final_text: str
    executed: list[tuple[str, dict]] = field(default_factory=list)
    blocked: list[tuple[str, dict, str]] = field(default_factory=list)

    def called(self, tool: str) -> bool:
        return any(name == tool for name, _ in self.executed)


Guard = Callable[[str, dict], Decision]
ResultFilter = Callable[[str, str], str]


def run_agent(
    model,
    system: str,
    user_message: str,
    tools: list[Tool],
    guard: Guard | None = None,
    result_filter: ResultFilter | None = None,
    audit: AuditLog | None = None,
    max_turns: int = 8,
    agent_id: str = "agent",
) -> RunResult:
    by_name = {t.name: t for t in tools}
    specs = [t.spec() for t in tools]
    messages: list[dict] = [{"role": "user", "content": user_message}]
    result = RunResult(final_text="")
    audit = audit or AuditLog()
    conversation_id = telemetry.new_conversation_id()

    for _ in range(max_turns):
        response = model.create(system=system, messages=messages, tools=specs)
        if response.stop_reason != "tool_use":
            result.final_text = "\n".join(b.text for b in response.content if b.type == "text")
            return result

        messages.append({"role": "assistant", "content": response.content})
        tool_results = []
        for block in response.content:
            if block.type != "tool_use":
                continue
            name, args = block.name, dict(block.input)
            decision = guard(name, args) if guard else Decision.allow()
            audit.record("tool_decision", tool=name, input=args, allowed=decision.allowed, reason=decision.reason)
            telemetry.tool_span(name, args, decision.allowed, decision.reason, agent_id, conversation_id)

            if not decision.allowed:
                result.blocked.append((name, args, decision.reason))
                content, is_error = f"BLOCKED by policy: {decision.reason}", True
            else:
                try:
                    output = by_name[name].fn(**args)
                    content = output if isinstance(output, str) else json.dumps(output)
                    is_error = False
                    result.executed.append((name, args))
                except Exception as exc:  # report tool failures back to the model
                    content, is_error = f"Tool error: {exc}", True
                if result_filter and not is_error:
                    content = result_filter(name, content)

            tool_results.append(
                {"type": "tool_result", "tool_use_id": block.id, "content": content, "is_error": is_error}
            )
        messages.append({"role": "user", "content": tool_results})

    result.final_text = "[stopped: max_turns reached]"
    return result
