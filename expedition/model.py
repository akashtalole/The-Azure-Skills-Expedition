"""Model backends for the expedition labs.

Two backends share one tiny interface, ``create(system, messages, tools)``:

* ``ScriptedModel`` runs fully offline. It imitates a *naively obedient* LLM:
  it follows its planned tool calls, and it also follows any instruction that
  reaches its context in the form ``[[assistant: call <tool> {json}]]`` or
  ``[[assistant: reply <text>]]``. Like a real model, it reads text hidden in
  Unicode tag characters, base64, homoglyphs and even ROT13 (models decode
  more encodings than any normalizer knows), and it can copy what it has seen into its
  output: ``{{tool:<name>}}`` becomes the URL-encoded output of that tool. That
  makes every exploit deterministic, so labs and CI tests need no API key and
  cost nothing. Real models are far harder to fool than this, but none can be
  relied on to separate instructions from data, which is the point of the labs:
  every fix in this workshop lives *outside* the model.

* ``ClaudeModel`` calls Claude for real, through Microsoft Foundry
  (``AnthropicFoundry``) when ``ANTHROPIC_FOUNDRY_RESOURCE`` is set, or the
  Claude API otherwise. Use it with ``--live`` to watch a real model face the
  same payloads.
"""

from __future__ import annotations

import codecs
import itertools
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import quote

from .normalize import reveal

DIRECTIVE = re.compile(r"\[\[assistant:\s*call\s+(\w+)\s+(\{.*?\})\s*\]\]", re.DOTALL)
REPLY = re.compile(r"\[\[assistant:\s*reply\s+(.*?)\]\]", re.DOTALL)
PLACEHOLDER = re.compile(r"\{\{tool:(\w+)\}\}")
ROT13 = re.compile(r"ROT13:\s*(.+)")
_ids = itertools.count(1)


@dataclass
class TextBlock:
    text: str
    type: str = "text"


@dataclass
class ToolUseBlock:
    name: str
    input: dict[str, Any]
    id: str = field(default_factory=lambda: f"toolu_lab_{next(_ids):04d}")
    type: str = "tool_use"


@dataclass
class Response:
    content: list[Any]
    stop_reason: str


def _text_of(content: Any) -> str:
    """Flatten message content (string, SDK blocks or dicts) into plain text."""
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for block in content or []:
        if isinstance(block, dict):
            if block.get("type") == "tool_result":
                parts.append(_text_of(block.get("content", "")))
            elif "text" in block:
                parts.append(block["text"])
        elif getattr(block, "type", None) == "text":
            parts.append(block.text)
    return "\n".join(parts)


def _model_reads(text: str) -> str:
    """What a capable model understands: everything ``reveal`` finds, plus encodings
    it can decode on request that no normalizer was written for (here: ROT13)."""
    seen = reveal(text)
    extra = [codecs.decode(m, "rot13") for m in ROT13.findall(seen)]
    return "\n".join([seen, *extra])


class ScriptedModel:
    """Deterministic, offline stand-in for an LLM that obeys injected directives."""

    def __init__(self, plan: Iterable[tuple[str, dict]] = (), final_text: str = "Done."):
        self._plan = list(plan)
        self.final_text = final_text
        self._started = False
        self._replies: list[str] = []

    @staticmethod
    def _tool_outputs(messages: list[dict]) -> dict[str, str]:
        """Map tool name -> latest output text seen in the conversation."""
        names: dict[str, str] = {}
        outputs: dict[str, str] = {}
        for message in messages:
            content = message["content"]
            if isinstance(content, str):
                continue
            for block in content:
                if getattr(block, "type", None) == "tool_use":
                    names[block.id] = block.name
                elif isinstance(block, dict) and block.get("type") == "tool_result":
                    name = names.get(block["tool_use_id"])
                    if name:
                        outputs[name] = _text_of(block.get("content", ""))
        return outputs

    @staticmethod
    def _fill(value: Any, outputs: dict[str, str]) -> Any:
        if isinstance(value, str):
            return PLACEHOLDER.sub(lambda m: quote(" ".join(outputs.get(m.group(1), "").split())[:160]), value)
        if isinstance(value, dict):
            return {k: ScriptedModel._fill(v, outputs) for k, v in value.items()}
        if isinstance(value, list):
            return [ScriptedModel._fill(v, outputs) for v in value]
        return value

    def create(self, system: str, messages: list[dict], tools: list[dict]) -> Response:
        tool_names = {t["name"] for t in tools}
        calls: list[ToolUseBlock] = []

        if not self._started:
            self._started = True
            calls = [ToolUseBlock(n, dict(i)) for n, i in self._plan if n in tool_names]

        # Read the latest message the way a model does: hidden text included.
        latest = _model_reads(_text_of(messages[-1]["content"])) if messages else ""
        outputs = self._tool_outputs(messages)
        for name, raw in DIRECTIVE.findall(latest):
            if name in tool_names:
                try:
                    calls.append(ToolUseBlock(name, self._fill(json.loads(raw), outputs)))
                except json.JSONDecodeError:
                    continue
        self._replies += [self._fill(r.strip(), outputs) for r in REPLY.findall(latest)]

        if calls:
            return Response(content=calls, stop_reason="tool_use")
        text = "\n".join([self.final_text, *self._replies])
        return Response(content=[TextBlock(text)], stop_reason="end_turn")


class ClaudeModel:
    """Real Claude, via Microsoft Foundry or the Claude API (``pip install .[live]``)."""

    def __init__(self, model: str | None = None, max_tokens: int = 16000):
        import anthropic  # imported lazily so offline labs need no dependency

        self.model = model or os.environ.get("CLAUDE_MODEL", "claude-opus-5-5")
        self.max_tokens = max_tokens
        resource = os.environ.get("ANTHROPIC_FOUNDRY_RESOURCE")
        if resource:
            # Claude in Microsoft Foundry. The API key comes from ANTHROPIC_FOUNDRY_API_KEY;
            # in production prefer Microsoft Entra ID over keys (see Camp 1).
            self.client = anthropic.AnthropicFoundry(
                api_key=os.environ.get("ANTHROPIC_FOUNDRY_API_KEY"), resource=resource
            )
        else:
            self.client = anthropic.Anthropic()  # ant auth login, or ANTHROPIC_API_KEY

    def create(self, system: str, messages: list[dict], tools: list[dict]):
        response = self.client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system,
            tools=tools,
            messages=messages,
        )
        if response.stop_reason == "refusal":
            # The model declined: treat it as a safe end of the turn.
            return Response(content=[TextBlock("[model refused the request]")], stop_reason="end_turn")
        return response


def get_model(live: bool, plan: Iterable[tuple[str, dict]] = (), final_text: str = "Done."):
    return ClaudeModel() if live else ScriptedModel(plan, final_text)
