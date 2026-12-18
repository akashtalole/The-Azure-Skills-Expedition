"""Tool-call telemetry in the shape of OpenTelemetry GenAI spans.

Every guard decision in ``run_agent`` becomes an ``execute_tool`` span with the
GenAI semantic-convention attributes Application Insights and Foundry
understand (``gen_ai.operation.name``, ``gen_ai.tool.name``,
``gen_ai.tool.call.arguments``, ``gen_ai.agent.id``,
``gen_ai.conversation.id``) plus two of our own: ``expedition.decision`` and
``expedition.reason``. Denied calls are spans too: they are the most useful
security signal you have.

Two ways to consume them:

* ``with collect() as spans:`` - gather span dicts in memory (tests, the
  Summit's ``--telemetry`` file, replaying detections offline).
* Real OpenTelemetry: if ``opentelemetry`` is installed and a tracer provider
  is configured (for example ``configure_azure_monitor()`` from
  ``azure-monitor-opentelemetry``), each span is also emitted for real.

Arguments are redacted before they leave the process: email addresses, long
digit runs and anything that looks like a bearer token are masked.
"""

from __future__ import annotations

import contextlib
import json
import re
import time
import uuid
from typing import Iterator

_collectors: list[list[dict]] = []
_context: dict[str, str] = {}

_EMAIL = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+)")
_DIGITS = re.compile(r"\d[\d-]{6,}\d")
_TOKEN = re.compile(r"(?i)(bearer\s+)?[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}(\.[A-Za-z0-9_-]+)?")


def redact(text: str) -> str:
    """Mask personal data and secrets, keeping enough shape to investigate (domain, length)."""
    text = _TOKEN.sub("[token]", text)
    text = _EMAIL.sub(r"\1***@\2", text)
    return _DIGITS.sub(lambda m: "#" * len(m.group(0)), text)


def new_conversation_id() -> str:
    return uuid.uuid4().hex[:16]


@contextlib.contextmanager
def collect() -> Iterator[list[dict]]:
    """Collect every span emitted inside the block."""
    spans: list[dict] = []
    _collectors.append(spans)
    try:
        yield spans
    finally:
        _collectors.remove(spans)


@contextlib.contextmanager
def labels(**values: str) -> Iterator[None]:
    """Attach extra attributes (``expedition.<key>``) to spans emitted inside the block."""
    saved = dict(_context)
    _context.update({f"expedition.{k}": v for k, v in values.items()})
    try:
        yield
    finally:
        _context.clear()
        _context.update(saved)


def tool_span(tool: str, args: dict, allowed: bool, reason: str, agent_id: str, conversation_id: str) -> dict:
    span = {
        "name": f"execute_tool {tool}",
        "time": time.time(),
        "attributes": {
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": tool,
            "gen_ai.tool.call.arguments": redact(json.dumps(args, default=str)),
            "gen_ai.agent.id": agent_id,
            "gen_ai.conversation.id": conversation_id,
            "expedition.decision": "allow" if allowed else "deny",
            "expedition.reason": reason,
            **_context,
        },
    }
    for spans in _collectors:
        spans.append(span)
    _emit_otel(span, allowed)
    return span


def _emit_otel(span: dict, allowed: bool) -> None:
    try:
        from opentelemetry import trace
        from opentelemetry.trace import Status, StatusCode
    except ImportError:
        return
    tracer = trace.get_tracer("azure-skills-expedition")
    with tracer.start_as_current_span(span["name"]) as otel_span:
        for key, value in span["attributes"].items():
            otel_span.set_attribute(key, value)
        if not allowed:
            otel_span.set_status(Status(StatusCode.ERROR, span["attributes"]["expedition.reason"]))
