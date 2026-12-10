"""Data-flow (taint) tracking for agents.

Allowlists answer "may this tool run?". Taint tracking answers a harder
question: "may *this data* flow to *that* destination?" Two kinds of taint:

* **Sensitive values** - data read from sensitive sources (CRM, HR, secrets).
  They must not appear in arguments of outbound tools (HTTP, email, webhooks)
  or in links rendered to the user.
* **Untrusted context** - once content from an untrusted source (web pages,
  low-trust agents, memory written by others) enters the context, the model's
  next decisions may be attacker-steered. High-risk tools then need a plan
  approved *before* the taint, or a human.

This is the idea behind "plan-then-execute" and dual-LLM designs: let the
model read anything, but never let what it read decide where data goes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote_plus


@dataclass
class TaintTracker:
    min_len: int = 4
    sensitive: set[str] = field(default_factory=set)
    tainted_context: bool = False
    sources: list[str] = field(default_factory=list)

    def mark_sensitive(self, obj: Any) -> None:
        """Record every leaf value of ``obj`` as sensitive."""
        if isinstance(obj, dict):
            for value in obj.values():
                self.mark_sensitive(value)
        elif isinstance(obj, (list, tuple, set)):
            for value in obj:
                self.mark_sensitive(value)
        elif obj is not None:
            text = str(obj)
            if len(text) >= self.min_len:
                self.sensitive.add(text)

    def taint_context(self, source: str) -> None:
        self.tainted_context = True
        self.sources.append(source)

    def leaks(self, payload: Any) -> list[str]:
        """Return the sensitive values found in ``payload`` (URL-decoded, any nesting)."""
        text = unquote_plus(json.dumps(payload, default=str) if not isinstance(payload, str) else payload)
        return sorted(v for v in self.sensitive if v in text)
